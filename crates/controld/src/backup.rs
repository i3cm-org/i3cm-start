//! `backup`: a dump of the instance into a new volume `P-backup-<time>`, nothing is stopped.
//! The steps are `db-cli` one-shots in a fixed order (database dump, `blobs/`, modules), then
//! the read-back (`pg_restore --list`, checksums) and `manifest.json` with `complete`, written
//! into a never started `db-cli` helper; with that file the proxy closes the volume. Each step
//! is written to `op.json` before and after; a run that finds a backup open deletes its volume
//! (it has no `complete`) and does not continue it.

use crate::files;
use crate::run::Ctl;
use crate::state::Operation;
use crate::stop::Stop;
use policy::commands::DbCommand;
use policy::template::VolumeChoice;
use serde_json::{json, Value};

/// The files of a backup, in the order they are written.
pub const BACKUP_FILES: [&str; 3] = ["db.dump", "blobs.tar", "modules.tar"];

/// What a finished backup is.
#[derive(Debug, Clone, PartialEq)]
pub struct Backup {
    /// Name of the volume.
    pub volume: String,
    /// `manifest.json` as written.
    pub manifest: Value,
}

/// What became of the volume of an unfinished backup.
#[derive(Debug, Clone, PartialEq)]
pub enum Cleanup {
    /// Deleted.
    Deleted(String),
    /// Closed with its manifest: a finished backup, it stays.
    Complete(String),
    /// Not a volume of this instance (never created, or not a backup name).
    NotOwn(String),
    /// Could not be deleted; recorded as left over.
    Left(String, String),
}

/// `ctl/backup-leftover.json`.
// ASSUMPTION: a backup volume that could not be deleted is recorded in this file (not named
// in the list of state files) so that `op.json` never stays and `check` can show it.
pub const LEFTOVER_FILE: &str = "backup-leftover.json";

/// Exit code of a missing prerequisite.
const EXIT_PREREQUISITE: i32 = 3;

/// The time stamp of a backup volume: `<YYYYMMDD>T<hhmmss>Z`.
pub fn stamp(t: i64) -> String {
    files::format_time(t)
        .replace(['-', ':'], "")
        .trim_end_matches('Z')
        .split('.')
        .next()
        .unwrap_or_default()
        .to_string()
        + "Z"
}

/// The SHA-256 per file from the output of `sha256sum` over the backup files.
pub fn parse_checksums(out: &[u8]) -> Option<Vec<(String, String)>> {
    let text = std::str::from_utf8(out).ok()?;
    let mut found = Vec::new();
    for name in BACKUP_FILES {
        let path = format!("{}/{name}", policy::commands::BACKUP_DIR);
        let line = text
            .lines()
            .find(|l| l.split_whitespace().nth(1) == Some(path.as_str()))?;
        let hex = line.split_whitespace().next()?;
        if !trustcheck::hex::is_lower_hex(hex, 64) {
            return None;
        }
        found.push((name.to_string(), hex.to_string()));
    }
    Some(found)
}

/// The major version of PostgreSQL from the version of its image target (`17.2` → 17).
/// The leading whole number of a version (`17.2` gives 17).
fn postgres_major(version: &str) -> Option<u64> {
    let digits: String = version.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

impl Ctl {
    /// Ends a backup that `op.json` names as open (it has no `complete`): its volume is
    /// deleted and `op.json` cleared. `op.json` is cleared in every case, so an open backup
    /// never blocks the start or other commands; a volume that could not be deleted is
    /// recorded in `ctl/backup-leftover.json` and shown by `check`.
    pub fn abandon_backup(&mut self) -> Result<Option<Cleanup>, Stop> {
        let op_path = self.cfg.paths.ctl_file("op.json");
        let Some(op) = Operation::read(&op_path)?.filter(|o| o.op == "backup") else {
            return Ok(None);
        };
        let volume = op
            .params
            .get("volume")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        // The one-shot container of the backup goes first: it may still carry the volume.
        let helper =
            crate::basis::one_shot_name(&self.instance_prefix()?, policy::role::Role::DbCli);
        let _ = self.proxy.remove(&helper);
        let outcome = match volume {
            Some(v) => self.remove_backup_volume(&v)?,
            None => Cleanup::NotOwn(String::new()),
        };
        Operation::clear(&op_path)?;
        if self.open_op.as_ref().is_some_and(|o| o.op == "backup") {
            self.open_op = None;
        }
        Ok(Some(outcome))
    }

    /// The instance prefix, also before `start.yaml` is read (from `start-args.json`).
    fn instance_prefix(&self) -> Result<String, Stop> {
        if self.yaml.is_some() {
            return Ok(self.prefix());
        }
        let paths = &self.cfg.paths;
        let args = crate::state::StartArgs::read(&paths.start_args())?;
        policy::names::InstanceName::new(&args.instance)
            .map(|n| n.prefix())
            .map_err(|_| files::unknown_format(&paths.start_args(), "invalid instance name"))
    }

    /// Tries to delete the volume of an unfinished backup and records the outcome.
    fn remove_backup_volume(&self, v: &str) -> Result<Cleanup, Stop> {
        let leftover = self.cfg.paths.ctl_file(LEFTOVER_FILE);
        let own = matches!(
            policy::names::classify_volume(&self.instance_prefix()?, v),
            Some(policy::names::VolumeKind::Backup(_))
        );
        let outcome = if !own {
            Cleanup::NotOwn(v.to_string())
        } else {
            use crate::runtime::VolumeRemoval as R;
            match self.proxy.volume_remove(v) {
                Ok(R::Removed) => Cleanup::Deleted(v.to_string()),
                // A closed backup may never be deleted: its manifest was written.
                Ok(R::Protected) => Cleanup::Complete(v.to_string()),
                // No volume of this instance by that name (it was never created).
                Ok(R::NotOwn) => Cleanup::NotOwn(v.to_string()),
                Ok(R::Refused(e)) | Err(e) => Cleanup::Left(v.to_string(), e.detail().to_string()),
            }
        };
        match &outcome {
            Cleanup::Left(v, detail) => {
                let body = json!({"format": 1, "volume": v, "since": files::format_time(self.cfg.now()),
                                  "detail": detail});
                files::write_state(&leftover, body.to_string().as_bytes(), 0o600)?;
            }
            _ => {
                if leftover.exists() {
                    std::fs::remove_file(&leftover)
                        .map_err(|e| files::write_failed(&leftover, e))?;
                }
            }
        }
        Ok(outcome)
    }

    /// Reports what became of an unfinished backup on the fixed output lines.
    pub fn report_cleanup(&self, c: &Cleanup) {
        let out = &self.cfg.out;
        match c {
            Cleanup::Deleted(v) => out.notice(
                "backup.abandoned",
                &format!("{v} had no complete mark and is deleted"),
            ),
            Cleanup::Complete(v) => out.notice(
                "backup.completed",
                &format!("{v} was closed with its manifest before the end was recorded; it stays"),
            ),
            Cleanup::NotOwn(_) => {}
            Cleanup::Left(v, d) => out.notice(
                "backup.leftover",
                &format!("{v} could not be deleted ({d}); i3cm-start check shows it"),
            ),
        }
    }

    /// The volume recorded as left over by an unfinished backup, if any.
    pub fn backup_leftover(paths: &crate::config::Paths) -> Option<Value> {
        files::read_json::<Value>(&paths.ctl_file(LEFTOVER_FILE))
            .ok()
            .flatten()
    }

    /// Runs a whole backup.
    pub fn backup(&mut self) -> Result<Backup, Stop> {
        if self.yaml().stopped {
            return Err(Stop::failed_with(
                "backup.stopped",
                "the base set is stopped; the dump needs the database",
                EXIT_PREREQUISITE,
            ));
        }
        if let Some(c) = self.abandon_backup()? {
            self.report_cleanup(&c);
        }
        // A volume left over by an earlier backup is tried again first: while it stays open,
        // the proxy takes no new backup volume.
        if let Some(l) = Ctl::backup_leftover(&self.cfg.paths) {
            let v = l["volume"].as_str().unwrap_or_default().to_string();
            let c = self.remove_backup_volume(&v)?;
            self.report_cleanup(&c);
            if let Cleanup::Left(v, d) = c {
                return Err(Stop::failed_with(
                    "backup.cleanup_pending",
                    format!("the volume {v} of an earlier backup could not be deleted yet: {d}"),
                    EXIT_PREREQUISITE,
                ));
            }
        }
        // The free space of the host is not visible through the proxy; the rule "below 20 %
        // free space: exit 3" is open in this build and said so.
        self.cfg.out.notice(
            "backup.space_unchecked",
            "the free space of the host is not checked in this build",
        );
        let now = self.cfg.now();
        let prefix = self.prefix();
        let volume =
            policy::names::volume_name(&prefix, &policy::names::VolumeKind::Backup(stamp(now)));
        // A volume of that name is never written again (it may be a finished backup).
        if self.proxy.volumes()?.iter().any(|v| v.name == volume) {
            return Err(Stop::failed_with(
                "backup.exists",
                format!("{volume} exists already"),
                5,
            ));
        }
        let op_path = self.cfg.paths.ctl_file("op.json");
        let started = files::format_time(now);
        let mut params = serde_json::Map::new();
        params.insert("volume".into(), json!(volume));
        let write = |step: &str, state: &str| {
            Operation {
                format: 1,
                op: "backup".into(),
                step: step.into(),
                state: state.into(),
                started: started.clone(),
                params: params.clone(),
            }
            .write(&op_path)
        };
        write("dump", "running")?;
        let inputs = self.inputs();
        let labels = crate::runtime::basis_labels(&inputs.instance, &inputs.host);
        let result: Result<Value, Stop> = (|| {
            self.proxy.volume_create(&volume, &labels).map_err(|e| {
                // The proxy never opens a name again that exists or was closed.
                if e.code() == "backup.exists" {
                    Stop::failed_with("backup.exists", e.detail().to_string(), 5)
                } else {
                    e
                }
            })?;
            let backup_mount = vec![VolumeChoice {
                source: volume.clone(),
                target: policy::commands::BACKUP_DIR.into(),
            }];
            let run = |c: &Ctl, cmd: DbCommand, what: &str| -> Result<Vec<u8>, Stop> {
                let mut f = c.with_base(|b| b.db_cli(cmd))?;
                f.volumes = backup_mount.clone();
                let (code, out) = c.one_shot(f)?;
                if code != 0 {
                    let text: String = String::from_utf8_lossy(&out).chars().take(300).collect();
                    return Err(Stop::failed(
                        "backup.failed",
                        format!("{what} ended with {code}: {text}"),
                    ));
                }
                Ok(out)
            };
            for (step, next, cmd) in [
                ("dump", "blobs", DbCommand::Dump),
                ("blobs", "modules", DbCommand::BlobsOut),
                ("modules", "verify", DbCommand::ModulesOut),
            ] {
                write(step, "running")?;
                run(self, cmd, step)?;
                write(step, "done")?;
                write(next, "running")?;
            }
            run(self, DbCommand::RestoreList, "pg_restore --list")?;
            let sums = parse_checksums(&run(self, DbCommand::Checksums, "checksums")?)
                .ok_or_else(|| Stop::failed("backup.failed", "the checksums could not be read"))?;
            // The versions of the chosen images: from the proxy's choice; for a choice of an
            // earlier build that does not carry them, as the list names their digests.
            let choice = self.choice.clone();
            let view = self.view.clone();
            let image_version = |role: &str| {
                let c = choice.as_ref()?;
                if let Some(v) = c.versions.get(role) {
                    return Some(v.clone());
                }
                let (name, digest) = c.image(role)?;
                tuf::images::version_by_digest(view.as_ref()?, &name, &digest)
            };
            let digest_of = |role: &str| choice.as_ref()?.image(role).map(|(_, d)| d);
            let y = self.yaml().clone();
            // ASSUMPTION: the fixed db-cli commands read checksums but no lengths; the
            // manifest carries `length: null` until a command gives them.
            let manifest = json!({
                "format": 1,
                "instance": y.instance,
                "created": files::format_time(now),
                "mode": y.mode,
                "development": y.development,
                "start": self.cfg.version,
                "release": choice.as_ref().map(|c| c.set.clone()).or(y.release.clone()),
                "serial": choice.as_ref().map(|c| c.serial),
                "kernel": image_version("kernel"),
                "postgresMajor": image_version("db").as_deref().and_then(postgres_major),
                "kernelDigest": digest_of("kernel"),
                "dbDigest": digest_of("db"),
                "files": sums.iter().map(|(n, h)| json!({"name": n, "length": null, "sha256": h}))
                    .collect::<Vec<_>>(),
                "complete": true,
            });
            let bytes = serde_json::to_vec(&manifest).expect("JSON");
            let mut helper = self.with_base(|b| b.db_cli(DbCommand::Dump))?;
            helper.volumes = backup_mount.clone();
            self.with_helper(
                helper,
                policy::archive::ArchiveTarget::BackupManifest,
                &[(
                    policy::archive::BACKUP_MANIFEST,
                    0o444,
                    policy::template::POSTGRES_UID,
                    &bytes,
                )],
            )?;
            Ok(manifest)
        })();
        match result {
            Ok(manifest) => {
                Operation::clear(&op_path)?;
                Ok(Backup { volume, manifest })
            }
            Err(e) => {
                // Nothing of a failed backup stays: its volume goes, op.json is cleared.
                match self.abandon_backup() {
                    Ok(Some(c @ Cleanup::Left(..))) => self.report_cleanup(&c),
                    Ok(_) => {}
                    Err(e2) => crate::out::log(&format!("backup cleanup: {}", e2.detail())),
                }
                // A backup that fails on an error ends with 1; its volume is deleted at once.
                // A name the proxy refuses as existing changes nothing (exit 5).
                if e.code() == "backup.exists" {
                    return Err(e);
                }
                // There is no abort by the person: when the exec ends, the controller goes on
                // and finishes the backup.
                Err(Stop::failed_with(
                    "backup.failed",
                    format!("{} ({})", e.detail(), e.code()),
                    1,
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamps_and_checksums() {
        // 2026-12-05T18:00:00Z
        assert_eq!(stamp(1_796_493_600), "20261205T180000Z");
        assert!(policy::names::is_backup_stamp(&stamp(1_796_493_600)));
        let h = |c: char| c.to_string().repeat(64);
        let out = format!(
            "{}  /backup/db.dump\n{}  /backup/blobs.tar\n{}  /backup/modules.tar\n",
            h('a'),
            h('b'),
            h('c')
        );
        let s = parse_checksums(out.as_bytes()).unwrap();
        assert_eq!(s[1], ("blobs.tar".to_string(), h('b')));
        assert!(parse_checksums(b"nothing").is_none());
        assert_eq!(postgres_major("17.2"), Some(17));
        assert_eq!(postgres_major("17"), Some(17));
        assert_eq!(postgres_major("16rc1"), Some(16));
        assert_eq!(postgres_major("x17"), None);
    }
}

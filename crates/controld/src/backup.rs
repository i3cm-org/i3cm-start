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
fn postgres_major(version: &str) -> Option<u64> {
    version.split('.').next()?.parse().ok()
}

impl Ctl {
    /// Deletes the volume of a backup that `op.json` names as open (it has no `complete`) and
    /// clears `op.json`. Returns the name of the deleted volume.
    pub fn abandon_backup(&mut self) -> Result<Option<String>, Stop> {
        let op_path = self.cfg.paths.ctl_file("op.json");
        let Some(op) = Operation::read(&op_path)?.filter(|o| o.op == "backup") else {
            return Ok(None);
        };
        let volume = op
            .params
            .get("volume")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        if let Some(v) = &volume {
            self.proxy.volume_remove(v)?;
        }
        Operation::clear(&op_path)?;
        if self.open_op.as_ref().is_some_and(|o| o.op == "backup") {
            self.open_op = None;
        }
        Ok(volume)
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
        if let Some(v) = self.abandon_backup()? {
            self.cfg.out.notice(
                "backup.abandoned",
                &format!("{v} had no complete mark and is deleted"),
            );
        }
        // ASSUMPTION: the free space of the host is not visible through the proxy; the rule
        // "below 20 % free space: exit 3" is not applied in this build.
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
        let result = (|| {
            self.proxy.volume_create(&volume, &labels)?;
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
            let release = self.release.clone();
            let image_version = |role: &str| {
                release
                    .as_ref()
                    .and_then(|r| r.images.get(role))
                    .map(|i| i.version.clone())
            };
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
                "release": y.release,
                "kernel": image_version("kernel"),
                "postgresMajor": image_version("db").as_deref().and_then(postgres_major),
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
                if let Err(e2) = self.abandon_backup() {
                    eprintln!("controller: backup cleanup: {}", e2.detail());
                }
                Err(e)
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
    }
}

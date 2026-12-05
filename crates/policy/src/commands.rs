//! Fixed command lists of the one-shot roles `kernel-cli` and `db-cli`.

use crate::names::{is_simple_name, split_package_file};
use crate::state::{Person, ProxyState};
use crate::{deny, Check};

/// Directory of the package volume inside the kernel containers.
pub const PKG_DIR: &str = "/i3cm/pkg";

/// A command of the kernel's command line (`i3cm-server <command>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelCommand {
    /// `init-tenant <m> --admin <login> [--development] [--time-zone <z>]`
    InitTenant {
        tenant: String,
        admin: String,
        development: bool,
        time_zone: Option<String>,
    },
    /// `module install /i3cm/pkg/<name>-<version>.tar.gz`
    ModuleInstall { file: String },
    /// `worker install /i3cm/pkg/<name>-<version>.tar.gz`
    WorkerInstall { file: String },
    /// `create-token <m> <login> --ttl 1`
    CreateToken { tenant: String, login: String },
    /// `invite <m> <login> [--ttl <h>]`
    Invite {
        tenant: String,
        login: String,
        ttl: Option<u32>,
    },
}

/// Highest `--ttl` (hours) accepted for `invite`.
// ASSUMPTION: the specification does not bound the lifetime of an invitation; 72 hours.
pub const MAX_INVITE_TTL_HOURS: u32 = 72;

/// Parses the arguments after `i3cm-server`.
// ASSUMPTION: options must appear in exactly the order the specification lists them.
pub fn parse_kernel_command(args: &[String]) -> Check<KernelCommand> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let name = |s: &str| -> Check<String> {
        if is_simple_name(s) {
            Ok(s.to_string())
        } else {
            deny(
                "cli.bad_argument",
                format!("argument {s:?} is not a valid name"),
            )
        }
    };
    match a.as_slice() {
        ["init-tenant", m, "--admin", login, rest @ ..] => {
            let (development, rest) = match rest {
                ["--development", r @ ..] => (true, r),
                r => (false, r),
            };
            let time_zone = match rest {
                [] => None,
                ["--time-zone", z] => {
                    if !is_time_zone(z) {
                        return deny("cli.bad_argument", "invalid time zone");
                    }
                    Some(z.to_string())
                }
                _ => return deny("cli.bad_argument", "unexpected options for init-tenant"),
            };
            Ok(KernelCommand::InitTenant {
                tenant: name(m)?,
                admin: name(login)?,
                development,
                time_zone,
            })
        }
        ["module", "install", path] => Ok(KernelCommand::ModuleInstall {
            file: package_path(path)?,
        }),
        ["worker", "install", path] => Ok(KernelCommand::WorkerInstall {
            file: package_path(path)?,
        }),
        ["create-token", m, login, "--ttl", "1"] => Ok(KernelCommand::CreateToken {
            tenant: name(m)?,
            login: name(login)?,
        }),
        ["invite", m, login] => Ok(KernelCommand::Invite {
            tenant: name(m)?,
            login: name(login)?,
            ttl: None,
        }),
        ["invite", m, login, "--ttl", h] => {
            let ttl: u32 = match h.parse() {
                Ok(v) if h.bytes().all(|c| c.is_ascii_digit()) => v,
                _ => return deny("cli.bad_argument", "invalid --ttl"),
            };
            if ttl == 0 || ttl > MAX_INVITE_TTL_HOURS {
                return deny("cli.bad_argument", "--ttl out of range");
            }
            Ok(KernelCommand::Invite {
                tenant: name(m)?,
                login: name(login)?,
                ttl: Some(ttl),
            })
        }
        _ => deny(
            "cli.command_not_allowed",
            "kernel command is not in the fixed list",
        ),
    }
}

fn package_path(path: &str) -> Check<String> {
    let Some(file) = path.strip_prefix(PKG_DIR).and_then(|p| p.strip_prefix('/')) else {
        return deny("cli.bad_argument", "package path must be under /i3cm/pkg/");
    };
    if split_package_file(file).is_none() {
        return deny(
            "cli.bad_argument",
            "package file must be <name>-<version>.tar.gz",
        );
    }
    Ok(file.to_string())
}

/// IANA zone name or `±HH:MM`.
pub fn is_time_zone(z: &str) -> bool {
    let b = z.as_bytes();
    if b.len() == 6 && (b[0] == b'+' || b[0] == b'-') && b[3] == b':' {
        let hh: Option<u32> = z[1..3].parse().ok();
        let mm: Option<u32> = z[4..6].parse().ok();
        return matches!((hh, mm), (Some(h), Some(m)) if h <= 14 && m <= 59)
            && b[1..3].iter().chain(&b[4..6]).all(u8::is_ascii_digit);
    }
    if b.is_empty() || b.len() > 64 || !b[0].is_ascii_alphabetic() {
        return false;
    }
    z.split('/').all(|part| {
        !part.is_empty()
            && part
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'+' | b'-'))
    })
}

/// Checks a parsed kernel command against the proxy state ("ready", persons, development).
pub fn check_kernel_command(state: &ProxyState, cmd: &KernelCommand) -> Check {
    let pair = |t: &str, l: &str| Person {
        tenant: t.to_string(),
        login: l.to_string(),
    };
    match cmd {
        KernelCommand::InitTenant { development, .. } => {
            if state.ready {
                return deny("cli.after_ready", "init-tenant is not allowed after ready");
            }
            if *development && !state.development {
                return deny(
                    "cli.not_development",
                    "init-tenant --development needs a development instance",
                );
            }
            Ok(())
        }
        KernelCommand::ModuleInstall { .. } | KernelCommand::WorkerInstall { .. } => Ok(()),
        KernelCommand::CreateToken { tenant, login } => {
            if state.ready && !state.persons.contains(&pair(tenant, login)) {
                return deny(
                    "cli.foreign_person",
                    "create-token after ready only for a pair the proxy keeps",
                );
            }
            Ok(())
        }
        KernelCommand::Invite { tenant, login, .. } => {
            let p = pair(tenant, login);
            if state.ready && !state.persons.contains(&p) && !state.invite_once.contains(&p) {
                return deny(
                    "cli.foreign_person",
                    "invite after ready only for a pair the proxy keeps or a one-time approval",
                );
            }
            Ok(())
        }
    }
}

/// How a `db-cli` command uses the volumes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupAccess {
    /// No backup volume.
    None,
    /// The backup volume is written (it must be the open one).
    Write,
    /// The backup volume is only read.
    Read,
}

/// One entry of the fixed `db-cli` list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbCommand {
    /// `pg_isready`
    Ready,
    /// Probe login.
    Probe,
    /// `pg_dump -Fc` to `/backup/db.dump`.
    Dump,
    /// `pg_restore` from `/backup/db.dump`.
    Restore,
    /// `pg_restore --list` (read-back check).
    RestoreList,
    /// `tar` of `blobs/` into the backup.
    BlobsOut,
    /// `tar` of the modules into the backup.
    ModulesOut,
    /// `tar` of `blobs/` from the backup.
    BlobsIn,
    /// `tar` of the modules from the backup.
    ModulesIn,
    /// Read checksums.
    Checksums,
}

/// All `db-cli` commands.
pub const DB_COMMANDS: [DbCommand; 10] = [
    DbCommand::Ready,
    DbCommand::Probe,
    DbCommand::Dump,
    DbCommand::Restore,
    DbCommand::RestoreList,
    DbCommand::BlobsOut,
    DbCommand::ModulesOut,
    DbCommand::BlobsIn,
    DbCommand::ModulesIn,
    DbCommand::Checksums,
];

/// Mount point of the backup volume in `db-cli`.
pub const BACKUP_DIR: &str = "/backup";
/// Mount point of `P_data` in kernel containers and `db-cli`.
pub const DATA_DIR: &str = "/var/lib/i3cm/data";
/// Mount point of `P_modules` in kernel containers and `db-cli`.
pub const MODULES_DIR: &str = "/var/lib/i3cm/modules";

impl DbCommand {
    /// The fixed argument vector (`Cmd`; the image's entrypoint stays).
    // ASSUMPTION: the specification names the programs but not their arguments; these are
    // the argument vectors we fix for each entry of the list.
    pub fn argv(self, prefix: &str) -> Vec<String> {
        let host = format!("{prefix}-basis-db");
        let conn = |prog: &str| -> Vec<String> {
            vec![
                prog.into(),
                "-h".into(),
                host.clone(),
                "-p".into(),
                "5432".into(),
                "-U".into(),
                "i3cm".into(),
                "-d".into(),
                "i3cm".into(),
            ]
        };
        match self {
            DbCommand::Ready => conn("pg_isready"),
            DbCommand::Probe => {
                let mut v = conn("psql");
                v.extend(["-w", "-c", "SELECT 1"].map(String::from));
                v
            }
            DbCommand::Dump => {
                let mut v = conn("pg_dump");
                v.extend(["-w", "-Fc", "-f", "/backup/db.dump"].map(String::from));
                v
            }
            DbCommand::Restore => {
                let mut v = conn("pg_restore");
                v.extend(
                    ["-w", "--no-owner", "--exit-on-error", "/backup/db.dump"].map(String::from),
                );
                v
            }
            DbCommand::RestoreList => ["pg_restore", "--list", "/backup/db.dump"]
                .map(String::from)
                .to_vec(),
            DbCommand::BlobsOut => ["tar", "-C", DATA_DIR, "-cf", "/backup/blobs.tar", "blobs"]
                .map(String::from)
                .to_vec(),
            DbCommand::ModulesOut => ["tar", "-C", MODULES_DIR, "-cf", "/backup/modules.tar", "."]
                .map(String::from)
                .to_vec(),
            DbCommand::BlobsIn => ["tar", "-C", DATA_DIR, "-xf", "/backup/blobs.tar"]
                .map(String::from)
                .to_vec(),
            DbCommand::ModulesIn => ["tar", "-C", MODULES_DIR, "-xf", "/backup/modules.tar"]
                .map(String::from)
                .to_vec(),
            DbCommand::Checksums => [
                "sha256sum",
                "/backup/db.dump",
                "/backup/blobs.tar",
                "/backup/modules.tar",
            ]
            .map(String::from)
            .to_vec(),
        }
    }

    /// How the command uses the backup volume.
    pub fn backup_access(self) -> BackupAccess {
        match self {
            DbCommand::Ready | DbCommand::Probe => BackupAccess::None,
            DbCommand::Dump | DbCommand::BlobsOut | DbCommand::ModulesOut => BackupAccess::Write,
            DbCommand::Restore
            | DbCommand::RestoreList
            | DbCommand::BlobsIn
            | DbCommand::ModulesIn
            | DbCommand::Checksums => BackupAccess::Read,
        }
    }

    /// Mount of `P_data`: `None` = not mounted, `Some(read_only)`.
    pub fn data_mount(self) -> Option<bool> {
        match self {
            DbCommand::BlobsOut => Some(true),
            DbCommand::BlobsIn => Some(false),
            _ => None,
        }
    }

    /// Mount of `P_modules`: `None` = not mounted, `Some(read_only)`.
    pub fn modules_mount(self) -> Option<bool> {
        match self {
            DbCommand::ModulesOut => Some(true),
            DbCommand::ModulesIn => Some(false),
            _ => None,
        }
    }

    /// Finds the command with exactly this argument vector.
    pub fn from_argv(prefix: &str, argv: &[String]) -> Option<DbCommand> {
        DB_COMMANDS.into_iter().find(|c| c.argv(prefix) == argv)
    }
}

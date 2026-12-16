//! Archives for `PUT /containers/{id}/archive` into never started helpers: `secret`, `pkg`,
//! and `db-cli` for the one `manifest.json` that closes a backup.
//!
//! An archive holds exactly one regular file in ustar format, with a name from a fixed list,
//! no path, a fixed owner and mode and no setuid bits. Everything else is denied: links,
//! devices, directories, extended headers, a second entry, trailing data.

use crate::json;
use crate::names::{is_lower_hex, split_package_file};
use crate::state::{ProxyState, Source};
use crate::template::{POSTGRES_UID, SERVICE_UID};
use crate::{deny, Check};
use sha2::{Digest, Sha256};

const BLOCK: usize = 512;

/// Largest secret file (64 KiB).
pub const MAX_SECRET_FILE: u64 = 64 * 1024;
/// Largest package file (256 MiB).
pub const MAX_PACKAGE_FILE: u64 = 256 * 1024 * 1024;
/// Largest signature file (4 KiB).
pub const MAX_SIGNATURE_FILE: u64 = 4 * 1024;
/// Name of the trusted keys file; its content is written by the proxy, never by the caller.
pub const TRUSTED_KEYS: &str = "trusted-keys";
/// Name of the manifest that closes a backup.
pub const BACKUP_MANIFEST: &str = "manifest.json";
/// Largest backup manifest (64 KiB).
pub const MAX_MANIFEST_FILE: u64 = 64 * 1024;

/// Where an archive goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveTarget {
    /// `secret` helper of a deployment: `P-E-secret` at `/run/secrets`.
    DeploymentSecret,
    /// `secret` helper of the base set: `P-basis-secret` at `/run/secrets`.
    BasisSecret,
    /// `pkg` helper: `P_pkg` at `/i3cm/pkg`.
    Pkg,
    /// `db-cli` helper carrying the open backup volume at `/backup`: `manifest.json` only.
    BackupManifest,
}

impl ArchiveTarget {
    /// The only accepted `path` query value.
    pub fn path(self) -> &'static str {
        match self {
            ArchiveTarget::DeploymentSecret | ArchiveTarget::BasisSecret => "/run/secrets",
            ArchiveTarget::Pkg => "/i3cm/pkg",
            ArchiveTarget::BackupManifest => crate::commands::BACKUP_DIR,
        }
    }

    /// Largest archive accepted for this target.
    pub fn max_archive(self) -> u64 {
        let file = match self {
            ArchiveTarget::Pkg => MAX_PACKAGE_FILE,
            _ => MAX_SECRET_FILE,
        };
        file + 4 * BLOCK as u64 + 10240
    }
}

/// The one entry of an accepted archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveEntry {
    /// File name.
    pub name: String,
    /// Mode (permission bits).
    pub mode: u32,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// Size of the content.
    pub size: u64,
    /// `true` for `trusted-keys`: the caller sent no content and the proxy writes it.
    pub proxy_fills: bool,
    /// For a package file: the list that released it (`None` for an approved development
    /// package and for other files).
    pub list: Option<crate::state::Source>,
    /// The archive rebuilt from the checked entry; the proxy forwards this, never the
    /// caller's bytes.
    pub archive: Vec<u8>,
}

fn field(h: &[u8], start: usize, len: usize) -> &[u8] {
    let f = &h[start..start + len];
    let end = f.iter().position(|&c| c == 0).unwrap_or(len);
    &f[..end]
}

fn octal(h: &[u8], start: usize, len: usize) -> Check<u64> {
    let raw = &h[start..start + len];
    if raw[0] & 0x80 != 0 {
        return deny("archive.invalid", "base-256 numbers are not accepted");
    }
    let s = std::str::from_utf8(field(h, start, len))
        .map_err(|_| crate::Denial {
            code: "archive.invalid",
            detail: "header number is not ASCII".into(),
        })?
        .trim_matches(' ');
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| crate::Denial {
        code: "archive.invalid",
        detail: "header number is not octal".into(),
    })
}

/// Expected owner, mode and size limit of a file, or a denial for a name not in the list.
fn file_rule(_state: &ProxyState, target: ArchiveTarget, name: &str) -> Check<(u32, u32, u64)> {
    match target {
        ArchiveTarget::DeploymentSecret => match name {
            TRUSTED_KEYS => Ok((SERVICE_UID, 0o444, 0)),
            "token" | "host-secret" => Ok((SERVICE_UID, 0o400, MAX_SECRET_FILE)),
            n if n.strip_prefix("secret.").is_some_and(is_manifest_name) => {
                Ok((SERVICE_UID, 0o400, MAX_SECRET_FILE))
            }
            _ => deny(
                "archive.name",
                format!("{name:?} is not an allowed secret file"),
            ),
        },
        ArchiveTarget::BasisSecret => match name {
            "db-password" => Ok((POSTGRES_UID, 0o400, 32)),
            "pgpass" => Ok((POSTGRES_UID, 0o600, 4096)),
            _ => deny(
                "archive.name",
                format!("{name:?} is not an allowed secret file"),
            ),
        },
        ArchiveTarget::Pkg => {
            if name == TRUSTED_KEYS {
                return Ok((0, 0o444, 0));
            }
            if let Some(pkg) = name.strip_suffix(".sig") {
                if split_package_file(pkg).is_some() {
                    return Ok((0, 0o444, MAX_SIGNATURE_FILE));
                }
            }
            if split_package_file(name).is_some() {
                return Ok((0, 0o444, MAX_PACKAGE_FILE));
            }
            deny(
                "archive.name",
                format!("{name:?} is not an allowed package file"),
            )
        }
        // The dumps are written by `db-cli`, which runs as the PostgreSQL user.
        ArchiveTarget::BackupManifest => match name {
            BACKUP_MANIFEST => Ok((POSTGRES_UID, 0o444, MAX_MANIFEST_FILE)),
            _ => deny(
                "archive.name",
                format!("{name:?}: only manifest.json goes into a backup"),
            ),
        },
    }
}

/// Name as in the drone manifest: `^[a-z][a-z0-9-]{0,31}$`.
fn is_manifest_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Checks an archive completely (header, content rules, trailer).
pub fn check_archive(
    state: &ProxyState,
    target: ArchiveTarget,
    bytes: &[u8],
) -> Check<ArchiveEntry> {
    if bytes.len() as u64 > target.max_archive() {
        return deny("archive.too_large", "archive exceeds the size limit");
    }
    if bytes.len() < 3 * BLOCK || !bytes.len().is_multiple_of(BLOCK) {
        return deny(
            "archive.invalid",
            "archive is not a sequence of 512-byte blocks",
        );
    }
    let h = &bytes[..BLOCK];
    if h.iter().all(|&c| c == 0) {
        return deny("archive.empty", "archive has no entry");
    }
    // Checksum: sum of all header bytes with the checksum field read as spaces.
    let stored = octal(h, 148, 8)?;
    let sum: u64 = h
        .iter()
        .enumerate()
        .map(|(i, &c)| {
            if (148..156).contains(&i) {
                32
            } else {
                u64::from(c)
            }
        })
        .sum();
    if stored != sum {
        return deny("archive.invalid", "header checksum mismatch");
    }
    let magic = &h[257..263];
    if magic != b"ustar\0" && magic != b"ustar " {
        return deny("archive.invalid", "not a ustar archive");
    }
    match h[156] {
        b'0' | 0 => {}
        b'1' => return deny("archive.link", "hard links are not accepted"),
        b'2' => return deny("archive.link", "symbolic links are not accepted"),
        b'3' | b'4' | b'6' => {
            return deny("archive.device", "device files and FIFOs are not accepted")
        }
        b'5' => return deny("archive.type", "directories are not accepted"),
        t => {
            return deny(
                "archive.type",
                format!(
                    "entry type {:?} is not accepted (extended headers included)",
                    t as char
                ),
            )
        }
    }
    if !field(h, 157, 100).is_empty() {
        return deny("archive.link", "a link name is not accepted");
    }
    if h[345..500].iter().any(|&c| c != 0) {
        return deny("archive.name", "a name prefix is not accepted");
    }
    let name = std::str::from_utf8(field(h, 0, 100)).map_err(|_| crate::Denial {
        code: "archive.name",
        detail: "file name is not UTF-8".into(),
    })?;
    if name.is_empty()
        || name.contains('/')
        || name == "."
        || name == ".."
        || !name.bytes().all(|c| c.is_ascii_graphic())
    {
        return deny(
            "archive.name",
            "file name must be a plain name without path",
        );
    }
    let mode = octal(h, 100, 8)?;
    if mode & 0o7000 != 0 {
        return deny(
            "archive.setuid",
            "setuid, setgid and sticky bits are not accepted",
        );
    }
    if mode & !0o107777 != 0 {
        return deny("archive.invalid", "unexpected mode bits");
    }
    let mode = (mode & 0o777) as u32;
    let uid = octal(h, 108, 8)?;
    let gid = octal(h, 116, 8)?;
    let size = octal(h, 124, 12)?;
    if octal(h, 329, 8)? != 0 || octal(h, 337, 8)? != 0 {
        return deny("archive.device", "device numbers are not accepted");
    }

    let (want_uid, want_mode, max_size) = file_rule(state, target, name)?;
    // The group equals the owner (build rules of the specification).
    if uid != u64::from(want_uid) || gid != u64::from(want_uid) {
        return deny("archive.owner", format!("{name}: owner must be {want_uid}"));
    }
    if mode != want_mode {
        return deny(
            "archive.mode",
            format!("{name}: mode must be {want_mode:o}"),
        );
    }
    let proxy_fills = name == TRUSTED_KEYS;
    if proxy_fills && size != 0 {
        return deny(
            "archive.trusted_keys",
            "trusted-keys is written by the proxy; content from the caller is refused",
        );
    }
    if size > max_size {
        return deny("archive.too_large", format!("{name}: file too large"));
    }
    if !proxy_fills && size == 0 {
        return deny("archive.empty", format!("{name}: file is empty"));
    }

    let start = BLOCK;
    let padded = size.div_ceil(BLOCK as u64) * BLOCK as u64;
    let end = start as u64 + padded;
    if end + 2 * BLOCK as u64 > bytes.len() as u64 {
        return deny("archive.invalid", "archive is truncated");
    }
    let content = &bytes[start..start + size as usize];
    if bytes[start + size as usize..].iter().any(|&c| c != 0) {
        return deny(
            "archive.entries",
            "the archive must contain exactly one entry",
        );
    }

    let list = check_content(state, target, name, content)?;
    Ok(ArchiveEntry {
        name: name.to_string(),
        mode,
        uid: want_uid,
        gid: want_uid,
        size,
        proxy_fills,
        list,
        archive: build_archive(name, mode, want_uid, want_uid, content),
    })
}

/// Checks the content; for a package file returns the list that released it.
fn check_content(
    state: &ProxyState,
    target: ArchiveTarget,
    name: &str,
    content: &[u8],
) -> Check<Option<Source>> {
    match (target, name) {
        (ArchiveTarget::BasisSecret, "db-password") => {
            if content.len() != 32 || !content.iter().all(u8::is_ascii_alphanumeric) {
                return deny(
                    "archive.content",
                    "db-password must be 32 characters [A-Za-z0-9]",
                );
            }
        }
        (ArchiveTarget::BasisSecret, "pgpass") => {
            // One line `P-basis-db:5432:i3cm:i3cm:<password>` (build rules of the specification).
            let p = state.prefix();
            let text = std::str::from_utf8(content).unwrap_or("");
            let line = text.strip_suffix('\n').unwrap_or(text);
            let ok = line
                .strip_prefix(&format!("{p}-basis-db:5432:i3cm:i3cm:"))
                .is_some_and(|pw| pw.len() == 32 && pw.bytes().all(|c| c.is_ascii_alphanumeric()));
            if !ok {
                return deny("archive.content", "pgpass does not have the fixed form");
            }
        }
        (ArchiveTarget::DeploymentSecret, "host-secret") => {
            // 64 lowercase hex digits, no newline (build rules of the specification).
            if !std::str::from_utf8(content).is_ok_and(|s| is_lower_hex(s, 64)) {
                return deny(
                    "archive.content",
                    "host-secret must be 64 lowercase hex digits",
                );
            }
        }
        (ArchiveTarget::Pkg, n) if n != TRUSTED_KEYS => return check_package(state, n, content),
        (ArchiveTarget::BackupManifest, _) => check_manifest(state, content)?,
        _ => {}
    }
    Ok(None)
}

/// `manifest.json`: strict JSON object with `format: 1` and `complete: true`; `instance` and
/// `start` of this instance and build; `kernelDigest` and `dbDigest` equal to the images of
/// the base containers `kernel` and `db` (running or stopped), and those belong to the choice or the
/// previous choice, whose `release`, `serial`, `kernel` and `postgresMajor` the manifest
/// names. The checksums in `files` come from `db-cli`; the proxy does not check them, nor
/// `mode`, `development` and `created`.
fn check_manifest(state: &ProxyState, content: &[u8]) -> Check {
    json::check_no_duplicate_keys(content).map_err(|e| crate::Denial {
        code: "archive.content",
        detail: format!("manifest.json: {e}"),
    })?;
    let v: serde_json::Value = serde_json::from_slice(content).map_err(|e| crate::Denial {
        code: "archive.content",
        detail: format!("manifest.json: {e}"),
    })?;
    let ok = v.get("format").and_then(serde_json::Value::as_u64) == Some(1)
        && v.get("complete").and_then(serde_json::Value::as_bool) == Some(true);
    if !ok {
        return deny(
            "archive.content",
            "manifest.json needs format 1 and complete true",
        );
    }
    let bad = |what: String| deny("archive.content", format!("manifest.json: {what}"));
    let Some(facts) = &state.manifest_facts else {
        return bad("the images of the base containers could not be compared".into());
    };
    let text = |k: &str| v.get(k).and_then(serde_json::Value::as_str);
    if text("instance") != Some(state.instance.as_str()) {
        return bad("instance is not this instance".into());
    }
    if text("start") != Some(facts.start.as_str()) {
        return bad(format!("start is not {}", facts.start));
    }
    let (Some(kernel), Some(db)) = (facts.running.get("kernel"), facts.running.get("db")) else {
        return bad("the kernel or the database container of the base set is missing".into());
    };
    if text("kernelDigest") != Some(kernel.as_str()) || text("dbDigest") != Some(db.as_str()) {
        return bad("kernelDigest and dbDigest are not the images of the base containers".into());
    }
    // Choice and previous choice may name the same images (a higher serial with the same
    // digests): the manifest may carry the values of either.
    let matching: Vec<_> = facts
        .choices
        .iter()
        .filter(|c| {
            c.kernel_digest.as_deref() == Some(kernel.as_str())
                && c.db_digest.as_deref() == Some(db.as_str())
        })
        .collect();
    let Some(first) = matching.first() else {
        return bad(
            "the images of the base containers belong to neither the choice nor the previous one"
                .into(),
        );
    };
    let same = |c: &crate::state::ChoiceFacts| {
        text("release") == Some(c.set.as_str())
            && v.get("serial").and_then(serde_json::Value::as_u64) == Some(c.serial)
            && v.get("kernel")
                == Some(&c.kernel.clone().map_or(serde_json::Value::Null, Into::into))
            && v.get("postgresMajor")
                == Some(&c.postgres_major.map_or(serde_json::Value::Null, Into::into))
    };
    if !matching.iter().any(|c| same(c)) {
        return bad(format!(
            "release, serial, kernel and postgresMajor are not those of {} serial {}",
            first.set, first.serial
        ));
    }
    Ok(())
}

/// A package file (or its signature) is accepted when a verified list names exactly this
/// file with this SHA-256 and length. Otherwise, on a development instance only, an unsigned
/// package file is accepted when a one-time approval names it with its SHA-256 and its name
/// lies under no module prefix.
fn check_package(state: &ProxyState, file: &str, content: &[u8]) -> Check<Option<Source>> {
    let hex: String = Sha256::digest(content)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if let Some(p) = state.package(file, &hex, content.len() as u64) {
        if !state.list_current(&p.source) {
            return deny(
                "list.expired",
                format!(
                    "the list {} that releases {file} is expired",
                    p.source.list_name()
                ),
            );
        }
        return Ok(Some(p.source.clone()));
    }
    if state.development && !file.ends_with(".sig") {
        if let Some((name, _)) = split_package_file(file) {
            let approved = state
                .dev_packages
                .iter()
                .any(|d| d.file == file && d.sha256 == hex);
            if approved && !state.under_module_prefix(name) {
                return Ok(None);
            }
        }
    }
    deny(
        "archive.package",
        "file is neither a package of a verified list (name, SHA-256, length) nor an approved development package",
    )
}

/// Builds a one-entry ustar archive (the proxy forwards archives rebuilt by this function).
pub fn build_archive(name: &str, mode: u32, uid: u32, gid: u32, content: &[u8]) -> Vec<u8> {
    let mut h = [0u8; BLOCK];
    h[..name.len().min(100)].copy_from_slice(&name.as_bytes()[..name.len().min(100)]);
    let put = |h: &mut [u8; BLOCK], start: usize, len: usize, v: u64| {
        let s = format!("{:0width$o}\0", v, width = len - 1);
        h[start..start + len].copy_from_slice(s.as_bytes());
    };
    put(&mut h, 100, 8, u64::from(mode));
    put(&mut h, 108, 8, u64::from(uid));
    put(&mut h, 116, 8, u64::from(gid));
    put(&mut h, 124, 12, content.len() as u64);
    put(&mut h, 136, 12, 0);
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    put(&mut h, 329, 8, 0);
    put(&mut h, 337, 8, 0);
    h[148..156].copy_from_slice(b"        ");
    let sum: u64 = h.iter().map(|&c| u64::from(c)).sum();
    let s = format!("{sum:06o}\0 ");
    h[148..156].copy_from_slice(s.as_bytes());
    let mut out = h.to_vec();
    out.extend_from_slice(content);
    let pad = (BLOCK - content.len() % BLOCK) % BLOCK;
    out.extend(std::iter::repeat_n(0u8, pad + 2 * BLOCK));
    out
}

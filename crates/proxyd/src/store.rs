//! The proxy's own files: `latch.json` and `trust.json`.
//!
//! Both are written as "temporary name, fsync, rename" (and the directory is synced), with
//! mode 0600. On reading, owner, mode and the `sha256` field are checked; any mismatch stops
//! the proxy (`state.bad_permissions`).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// Name of the latch file.
pub const LATCH: &str = "latch.json";
/// Name of the trust file.
pub const TRUST: &str = "trust.json";

/// A pair (tenant, login).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonDoc {
    /// Tenant.
    pub tenant: String,
    /// Login.
    pub login: String,
}

/// A one-time approval for an unsigned package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevPackageDoc {
    /// File name.
    pub file: String,
    /// SHA-256, lowercase hex.
    pub sha256: String,
}

/// An image of a verified list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageDoc {
    /// Canonical name.
    pub name: String,
    /// Short name of the list.
    pub source: String,
    /// Roles.
    pub roles: Vec<String>,
    /// Digests, `sha256:<hex>`.
    pub digests: Vec<String>,
}

/// A package file of a verified list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageDoc {
    /// File name.
    pub file: String,
    /// Short name of the list.
    pub source: String,
    /// SHA-256, lowercase hex.
    pub sha256: String,
    /// Length.
    pub length: u64,
}

/// A trusted registry prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryDoc {
    /// Prefix, ends with `/`.
    pub prefix: String,
    /// Short name of the list.
    pub source: String,
}

/// A trusted key for packages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleKeyDoc {
    /// Public key, hex.
    pub key: String,
    /// Short name of the list.
    pub source: String,
    /// Module prefix of the list (empty for i3cm-org).
    pub prefix: String,
}

/// `proxy/latch.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Latch {
    /// Always 1.
    pub format: u32,
    /// Instance name.
    pub instance: String,
    /// Modes (`solo`, `backend`); both during a switch.
    pub mode: Vec<String>,
    /// Development instance; immutable.
    pub development: bool,
    /// One-way flag.
    pub ready: bool,
    /// Local port.
    pub port: u16,
    /// HTTP port of the reverse proxy.
    pub http_port: u16,
    /// HTTPS port of the reverse proxy.
    pub https_port: u16,
    /// Public name.
    pub public_name: Option<String>,
    /// Behind a web server of the host.
    pub behind_proxy: bool,
    /// Pairs for `invite` and `create-token` after "ready".
    pub persons: Vec<PersonDoc>,
    /// One-time approvals for `invite`.
    pub invite_once: Vec<PersonDoc>,
    /// One-time approvals for unsigned packages.
    pub dev_packages: Vec<DevPackageDoc>,
    /// Images of the verified lists.
    pub images: Vec<ImageDoc>,
    /// Package files of the verified lists.
    pub packages: Vec<PackageDoc>,
    /// `targets` version per list when the tables were written.
    pub targets_version: BTreeMap<String, u64>,
    /// Module prefixes.
    pub module_prefixes: Vec<String>,
    /// Trusted registry prefixes.
    pub registries: Vec<RegistryDoc>,
    /// Trusted keys for packages.
    pub module_keys: Vec<ModuleKeyDoc>,
    /// Lists added but not confirmed.
    pub pending: Vec<Value>,
    /// Open backup volume.
    pub backup_open: Option<String>,
    /// SHA-256 over all fields before.
    #[serde(default)]
    pub sha256: String,
}

/// One list in `trust.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TrustListDoc {
    /// The last verified root document, exactly its bytes.
    pub root: String,
    /// Its version.
    pub root_version: u64,
    /// Last accepted `targets` version.
    pub targets_version: u64,
    /// Expiry of that `targets`.
    pub targets_expires: String,
}

/// `proxy/trust.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TrustDoc {
    /// Always 1.
    pub format: u32,
    /// Highest time seen.
    pub highest_time: String,
    /// Lists by short name.
    pub lists: BTreeMap<String, TrustListDoc>,
    /// SHA-256 over all fields before.
    #[serde(default)]
    pub sha256: String,
}

/// Errors of the store; all stop the proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreError {
    /// `state.bad_permissions`, `state.unknown_format`, `state.write`.
    pub code: &'static str,
    /// Detail.
    pub detail: String,
}

fn fail<T>(code: &'static str, detail: impl Into<String>) -> Result<T, StoreError> {
    Err(StoreError {
        code,
        detail: detail.into(),
    })
}

/// The checksum field: SHA-256 (hex) over the canonical JSON of the object without `sha256`.
// ASSUMPTION: "over all fields before" is read as the canonical JSON form (sorted keys, no
// whitespace) of the object without the field `sha256`.
pub fn checksum<T: Serialize>(doc: &T) -> String {
    let mut v = serde_json::to_value(doc).unwrap_or(Value::Null);
    if let Some(o) = v.as_object_mut() {
        o.remove("sha256");
    }
    let bytes = trustcheck::canonical::encode(&v).unwrap_or_default();
    trustcheck::hex::encode(&Sha256::digest(bytes))
}

/// Checks owner and mode of a file or directory.
pub fn check_mode(path: &Path, uid: u32, mode: u32) -> Result<(), StoreError> {
    let m = fs::symlink_metadata(path).map_err(|e| StoreError {
        code: "state.bad_permissions",
        detail: format!("{}: {e}", path.display()),
    })?;
    if m.file_type().is_symlink() {
        return fail(
            "state.bad_permissions",
            format!("{} is a link", path.display()),
        );
    }
    if m.uid() != uid || m.mode() & 0o7777 != mode {
        return fail(
            "state.bad_permissions",
            format!(
                "{}: owner {} mode {:o}, expected {} {:o}",
                path.display(),
                m.uid(),
                m.mode() & 0o7777,
                uid,
                mode
            ),
        );
    }
    Ok(())
}

/// Reads a document with checks; `Ok(None)` if the file does not exist.
pub fn read<T>(dir: &Path, name: &str, uid: u32) -> Result<Option<T>, StoreError>
where
    T: Serialize + for<'de> Deserialize<'de>,
{
    let path = dir.join(name);
    if !path.exists() && fs::symlink_metadata(&path).is_err() {
        return Ok(None);
    }
    check_mode(&path, uid, 0o600)?;
    let bytes = fs::read(&path).map_err(|e| StoreError {
        code: "state.bad_permissions",
        detail: format!("{name}: {e}"),
    })?;
    trustcheck::strict::check_no_duplicate_keys(&bytes).map_err(|e| StoreError {
        code: "state.bad_permissions",
        detail: format!("{name}: {e}"),
    })?;
    let raw: Value = serde_json::from_slice(&bytes).map_err(|e| StoreError {
        code: "state.bad_permissions",
        detail: format!("{name}: {e}"),
    })?;
    if raw["format"].as_u64() != Some(1) {
        return fail("state.unknown_format", format!("{name}: unknown format"));
    }
    let doc: T = serde_json::from_value(raw.clone()).map_err(|e| StoreError {
        code: "state.bad_permissions",
        detail: format!("{name}: {e}"),
    })?;
    if raw["sha256"].as_str() != Some(checksum(&doc).as_str()) {
        return fail(
            "state.bad_permissions",
            format!("{name}: checksum mismatch"),
        );
    }
    Ok(Some(doc))
}

/// Writes a document atomically: temporary file (0600), fsync, rename, fsync of the directory.
pub fn write<T: Serialize>(dir: &Path, name: &str, doc: &T) -> Result<(), StoreError> {
    let mut v = serde_json::to_value(doc).map_err(|e| StoreError {
        code: "state.write",
        detail: e.to_string(),
    })?;
    let sum = checksum(doc);
    if let Some(o) = v.as_object_mut() {
        o.insert("sha256".into(), Value::String(sum));
    }
    let bytes = serde_json::to_vec_pretty(&v).unwrap_or_default();
    let tmp = dir.join(format!(".{name}.tmp"));
    let werr = |e: std::io::Error| StoreError {
        code: "state.write",
        detail: format!("{name}: {e}"),
    };
    let _ = fs::remove_file(&tmp);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(werr)?;
    f.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(werr)?;
    f.write_all(&bytes).map_err(werr)?;
    f.sync_all().map_err(werr)?;
    drop(f);
    fs::rename(&tmp, dir.join(name)).map_err(werr)?;
    File::open(dir).and_then(|d| d.sync_all()).map_err(werr)?;
    Ok(())
}

/// Formats Unix seconds as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn format_time(t: i64) -> String {
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    // Civil from days (proleptic Gregorian).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_round_trip() {
        for t in [
            0i64,
            951_868_800,
            1_796_493_600,
            1_709_251_199,
            4_102_444_800,
        ] {
            assert_eq!(trustcheck::time::parse(&format_time(t)), Some(t));
        }
    }
}

//! Strict reading of the four kinds of target files the proxy takes over.
//!
//! Every file is JSON with `format` and `kind`; unknown fields and duplicate keys are errors.
//! The path decides the kind, and name and version inside the file must match the path.

use crate::{fail, hex, strict, Error, Result};
use serde::Deserialize;
use serde_json::Value;

/// Package of a module or worker: where it is, and its SHA-256 and length.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageRef {
    /// Download address (not used by the proxy).
    pub url: String,
    /// SHA-256, 64 lowercase hex digits.
    pub sha256: String,
    /// Length in bytes.
    pub length: u64,
}

/// `images/<name>/<version>.json`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ImageTarget {
    /// Always 1.
    pub format: u32,
    /// Always `image`.
    pub kind: String,
    /// Canonical image name without tag or digest.
    pub name: String,
    /// Version.
    pub version: String,
    /// `sha256:` and 64 lowercase hex digits.
    pub digest: String,
    /// Roles the image may take.
    pub roles: Vec<String>,
    /// Platforms (information only).
    #[serde(default)]
    pub platforms: Option<Value>,
    /// `own`, `foreign` or `mirror`.
    pub source: String,
    /// Origin of a mirrored image.
    #[serde(default)]
    pub origin: Option<String>,
    /// cosign key name or null.
    #[serde(default)]
    pub cosign_key: Option<String>,
    /// Asset volume name (role `assets` only).
    #[serde(default)]
    pub asset: Option<String>,
    /// Packed size per platform (information only).
    #[serde(default)]
    pub image_bytes: Option<Value>,
    /// Withdrawn.
    #[serde(default)]
    pub withdrawn: bool,
}

/// Kind of a package target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageKind {
    /// `modules/…`.
    Module,
    /// `workers/…`.
    Worker,
}

/// `modules/<name>/<version>.json` or `workers/<name>/<version>.json`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageTarget {
    /// Always 1.
    pub format: u32,
    /// `module` or `worker`.
    pub kind: String,
    /// Package name.
    pub name: String,
    /// Version.
    pub version: String,
    /// The package file `<name>-<version>.tar.gz`.
    pub package: PackageRef,
    /// Its signature `<name>-<version>.tar.gz.sig`.
    pub sig: PackageRef,
    /// Required modules (information only).
    #[serde(default)]
    pub requires: Option<Value>,
    /// Catalog summary (information only; modules only).
    #[serde(default)]
    pub summary: Option<Value>,
    /// Withdrawn.
    #[serde(default)]
    pub withdrawn: bool,
}

/// `reserved.json` (list of i3cm-org only).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Reserved {
    /// Always 1.
    pub format: u32,
    /// Always `reserved`.
    pub kind: String,
    /// Short names that lists of one's own may not use.
    pub short_names: Vec<String>,
    /// Module name prefixes reserved for i3cm-org.
    pub module_prefixes: Vec<String>,
}

/// A target file, read strictly.
#[derive(Debug, Clone, PartialEq)]
pub enum TargetFile {
    /// An image.
    Image(ImageTarget),
    /// A module or worker package.
    Package(PackageKind, PackageTarget),
    /// The reserved names.
    Reserved(Reserved),
}

fn read<T: serde::de::DeserializeOwned>(path: &str, bytes: &[u8]) -> Result<T> {
    strict::from_slice(bytes).map_err(|e| Error {
        code: "trust.target_invalid",
        detail: format!("{path}: {e}"),
    })
}

fn bad<T>(path: &str, what: &str) -> Result<T> {
    fail("trust.target_invalid", format!("{path}: {what}"))
}

// ASSUMPTION: a version in a target path is `[0-9A-Za-z.+-]`, starts with a digit and has at
// most 64 characters; the specification does not fix the grammar.
fn is_version(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.as_bytes()[0].is_ascii_digit()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'+' | b'-'))
}

fn check_package_ref(path: &str, r: &PackageRef, what: &str) -> Result<()> {
    if !hex::is_lower_hex(&r.sha256, 64) {
        return bad(
            path,
            &format!("{what}.sha256 is not 64 lowercase hex digits"),
        );
    }
    if r.length == 0 {
        return bad(path, &format!("{what}.length is zero"));
    }
    Ok(())
}

/// Reads a target file by its path.
// ASSUMPTION: `kind` is `image`, `module`, `worker` or `reserved`, and `format` is 1; the
// specification requires both fields without listing values.
pub fn parse_target_file(path: &str, bytes: &[u8]) -> Result<TargetFile> {
    if path == "reserved.json" {
        let r: Reserved = read(path, bytes)?;
        if r.format != 1 || r.kind != "reserved" {
            return bad(path, "format must be 1 and kind \"reserved\"");
        }
        return Ok(TargetFile::Reserved(r));
    }
    let Some(stem) = path.strip_suffix(".json") else {
        return bad(path, "not a JSON target");
    };
    let Some((dir, version)) = stem.rsplit_once('/') else {
        return bad(path, "not a known kind of target");
    };
    let (kind, name) = match dir.split_once('/') {
        Some(("images", n)) => ("image", n),
        Some(("modules", n)) => ("module", n),
        Some(("workers", n)) => ("worker", n),
        _ => {
            return fail(
                "trust.target_kind",
                format!(
                    "{path}: only images/, modules/, workers/ and reserved.json are taken over"
                ),
            )
        }
    };
    if !is_version(version) {
        return bad(path, "invalid version in path");
    }
    if kind == "image" {
        let t: ImageTarget = read(path, bytes)?;
        if t.format != 1 || t.kind != "image" {
            return bad(path, "format must be 1 and kind \"image\"");
        }
        if t.name != name || t.version != version {
            return bad(path, "name or version does not match the path");
        }
        let ok_digest = t
            .digest
            .strip_prefix("sha256:")
            .is_some_and(|h| hex::is_lower_hex(h, 64));
        if !ok_digest {
            return bad(path, "digest must be sha256: and 64 lowercase hex digits");
        }
        if !matches!(t.source.as_str(), "own" | "foreign" | "mirror") {
            return bad(path, "source must be own, foreign or mirror");
        }
        if t.roles.is_empty() {
            return bad(path, "roles must not be empty");
        }
        return Ok(TargetFile::Image(t));
    }
    if name.contains('/') {
        return bad(path, "package name must be one path segment");
    }
    let t: PackageTarget = read(path, bytes)?;
    if t.format != 1 || t.kind != kind {
        return bad(path, &format!("format must be 1 and kind \"{kind}\""));
    }
    if t.name != name || t.version != version {
        return bad(path, "name or version does not match the path");
    }
    if kind == "worker" && t.summary.is_some() {
        return bad(path, "summary is only allowed for modules");
    }
    check_package_ref(path, &t.package, "package")?;
    check_package_ref(path, &t.sig, "sig")?;
    let pk = if kind == "module" {
        PackageKind::Module
    } else {
        PackageKind::Worker
    };
    Ok(TargetFile::Package(pk, t))
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn image_target_reads_strictly() {
        let path = "images/ghcr.io/i3cm-org/i3cm-drone/0.2.0.json";
        let ok = format!(
            r#"{{"format":1,"kind":"image","name":"ghcr.io/i3cm-org/i3cm-drone","version":"0.2.0","digest":"{D}","roles":["drone"],"source":"own"}}"#
        );
        assert!(matches!(
            parse_target_file(path, ok.as_bytes()),
            Ok(TargetFile::Image(_))
        ));
        let unknown = ok.replace("\"source\"", "\"extra\":1,\"source\"");
        assert!(parse_target_file(path, unknown.as_bytes()).is_err());
        let dup = ok.replace(
            "\"source\":\"own\"",
            "\"source\":\"own\",\"source\":\"own\"",
        );
        assert!(parse_target_file(path, dup.as_bytes()).is_err());
        let other = "images/ghcr.io/i3cm-org/other/0.2.0.json";
        assert!(parse_target_file(other, ok.as_bytes()).is_err());
    }

    #[test]
    fn other_kinds_are_refused() {
        let e = parse_target_file("releases/2026.12.json", b"{}").unwrap_err();
        assert_eq!(e.code, "trust.target_kind");
        assert!(parse_target_file("keys/wasm-1.pub", b"x").is_err());
    }
}

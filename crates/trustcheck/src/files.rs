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

/// `start` of a release: the range of `i3cm-start` versions that may choose it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseStart {
    /// Lowest version.
    pub min: String,
    /// Highest version.
    pub max: String,
}

/// A reference from a release to an image target.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageRef {
    /// Canonical image name.
    pub name: String,
    /// Version of the image target.
    pub version: String,
}

/// `kernel` of a release.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ReleaseKernel {
    /// What the kernel of this release can do.
    pub features: Vec<String>,
    /// Release sets the kernel can be upgraded from.
    #[serde(default)]
    pub upgrades_from: Vec<String>,
}

/// `releases/<set>.json` (list of i3cm-org only).
// ASSUMPTION: the references per role are an object `images` (role name to name and version
// of an image target); the specification lists the references without naming the field.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseTarget {
    /// Always 2.
    pub format: u32,
    /// Always `release`.
    pub kind: String,
    /// Name of the set; equals the path.
    pub set: String,
    /// Serial number; never decreases.
    pub serial: u64,
    /// Versions of `i3cm-start` that may choose this release.
    pub start: ReleaseStart,
    /// Image per role.
    pub images: std::collections::BTreeMap<String, ImageRef>,
    /// The kernel.
    pub kernel: ReleaseKernel,
    /// Modules by name and version.
    #[serde(default)]
    pub modules: std::collections::BTreeMap<String, String>,
    /// Workers by name and version.
    #[serde(default)]
    pub workers: std::collections::BTreeMap<String, String>,
    /// Sources of the parts (information only).
    #[serde(default)]
    pub sources: Option<Value>,
    /// Withdrawn.
    pub withdrawn: bool,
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
    /// A release.
    Release(ReleaseTarget),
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

/// A release set name: `[a-z0-9][a-z0-9.-]*`, at most 64 characters.
fn is_set_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && (s.as_bytes()[0].is_ascii_lowercase() || s.as_bytes()[0].is_ascii_digit())
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'-'))
}

/// Reads a target file by its path.
// ASSUMPTION: `kind` is `image`, `module`, `worker`, `reserved` (format 1) or `release`
// (format 2).
pub fn parse_target_file(path: &str, bytes: &[u8]) -> Result<TargetFile> {
    if let Some(set) = path
        .strip_prefix("releases/")
        .and_then(|r| r.strip_suffix(".json"))
    {
        if !is_set_name(set) {
            return bad(path, "invalid release set name in path");
        }
        let r: ReleaseTarget = read(path, bytes)?;
        if r.format != 2 || r.kind != "release" {
            return bad(path, "format must be 2 and kind \"release\"");
        }
        if r.set != set {
            return bad(path, "set does not match the path");
        }
        if r.kernel.features.len() > 64 || r.kernel.features.iter().any(|f| !is_set_name(f)) {
            return bad(path, "invalid kernel features");
        }
        return Ok(TargetFile::Release(r));
    }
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
                    "{path}: only images/, modules/, workers/, releases/ and reserved.json are taken over"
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

/// Image roles a release must name; `ui` only when the kernel does not serve the UI itself.
pub const RELEASE_ROLES: [&str; 5] = ["db", "kernel", "proxy", "drone", "runner"];

/// Whether `v` is a version `major.minor.patch[-pre][+build]` (numbers without leading
/// zeros; identifiers of letters, digits and `-`). The choice of a release compares by the
/// same form.
pub fn is_semver(v: &str) -> bool {
    let ident =
        |i: &str| !i.is_empty() && i.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-');
    let (v, build) = match v.split_once('+') {
        Some((x, b)) => (x, Some(b)),
        None => (v, None),
    };
    if build.is_some_and(|b| !b.split('.').all(ident)) {
        return false;
    }
    let (core, pre) = match v.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (v, None),
    };
    if pre.is_some_and(|p| !p.split('.').all(ident)) {
        return false;
    }
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.bytes().all(|c| c.is_ascii_digit())
                && !(p.len() > 1 && p.starts_with('0'))
                && p.parse::<u64>().is_ok()
        })
}

/// Checks the references of a release against the target files of the same state: the keys
/// of `images` (mandatory `db`, `kernel`, `proxy`, `drone`, `runner`; `ui` exactly when
/// `kernel.features` does not name `ui-in-kernel`; `egress` optional; nothing else), each
/// pointing to an image target that carries the role and is not withdrawn; each module and
/// worker pointing to a target of its kind.
pub fn check_release(
    path: &str,
    r: &ReleaseTarget,
    files: &std::collections::BTreeMap<String, TargetFile>,
) -> Result<()> {
    // The range of i3cm-start must be readable: a range nobody can compare would match no
    // version and hide the release silently.
    for (k, v) in [("start.min", &r.start.min), ("start.max", &r.start.max)] {
        if !is_semver(v) {
            return bad(path, &format!("{k} is not a version: {v:?}"));
        }
    }
    let ui_in_kernel = r.kernel.features.iter().any(|f| f == "ui-in-kernel");
    for role in RELEASE_ROLES {
        if !r.images.contains_key(role) {
            return bad(path, &format!("images names no {role}"));
        }
    }
    if ui_in_kernel == r.images.contains_key("ui") {
        return bad(
            path,
            if ui_in_kernel {
                "images names ui although the kernel serves the UI"
            } else {
                "images names no ui although the kernel does not serve the UI"
            },
        );
    }
    for (role, i) in &r.images {
        if !RELEASE_ROLES.contains(&role.as_str()) && role != "ui" && role != "egress" {
            return bad(path, &format!("images names the unknown role {role}"));
        }
        let target = format!("images/{}/{}.json", i.name, i.version);
        // A release that is not withdrawn itself names no withdrawn target; a withdrawn
        // release may (the publisher withdraws an image together with its releases).
        match files.get(&target) {
            Some(TargetFile::Image(t)) if t.withdrawn && !r.withdrawn => {
                return bad(path, &format!("{role}: {target} is withdrawn"))
            }
            Some(TargetFile::Image(t)) if t.roles.iter().any(|x| x == role) => {}
            Some(TargetFile::Image(_)) => {
                return bad(
                    path,
                    &format!("{role}: {target} does not carry the role {role}"),
                )
            }
            _ => {
                return bad(
                    path,
                    &format!("{role}: {target} is not an image target of this state"),
                )
            }
        }
    }
    for (dir, kind, map) in [
        ("modules", PackageKind::Module, &r.modules),
        ("workers", PackageKind::Worker, &r.workers),
    ] {
        for (name, version) in map {
            let target = format!("{dir}/{name}/{version}.json");
            match files.get(&target) {
                Some(TargetFile::Package(k, t)) if *k == kind && t.withdrawn && !r.withdrawn => {
                    return bad(path, &format!("{target} is withdrawn"))
                }
                Some(TargetFile::Package(k, _)) if *k == kind => {}
                _ => return bad(path, &format!("{target} is not a target of this state")),
            }
        }
    }
    Ok(())
}

/// Checks that no two releases of a state carry the same `serial`.
pub fn check_serials<'a>(releases: impl IntoIterator<Item = (&'a str, u64)>) -> Result<()> {
    let mut seen: std::collections::BTreeMap<u64, &str> = std::collections::BTreeMap::new();
    for (path, serial) in releases {
        if let Some(other) = seen.insert(serial, path) {
            return fail(
                "trust.target_invalid",
                format!("{path} and {other} carry the same serial {serial}"),
            );
        }
    }
    Ok(())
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
        let e = parse_target_file("keys/cosign/1.json", b"{}").unwrap_err();
        assert_eq!(e.code, "trust.target_kind");
        assert!(parse_target_file("releases/2026.12.json", b"{}").is_err());
    }

    #[test]
    fn release_target_reads_strictly() {
        let path = "releases/2026.12.json";
        let ok = r#"{"format":2,"kind":"release","set":"2026.12","serial":3,"start":{"min":"0.1.0","max":"0.2.0"},"images":{"kernel":{"name":"ghcr.io/i3cm-org/i3cm-server","version":"0.12.0"}},"kernel":{"features":["cli-out","ui-in-kernel"],"upgradesFrom":["2026.11"]},"modules":{"base-mail":"1.4.0"},"withdrawn":false}"#;
        let TargetFile::Release(r) = parse_target_file(path, ok.as_bytes()).unwrap() else {
            panic!("not a release");
        };
        assert_eq!((r.serial, r.kernel.features.len()), (3, 2));
        for bad in [
            ok.replace("\"format\":2", "\"format\":1"),
            ok.replace("\"set\":\"2026.12\"", "\"set\":\"2026.11\""),
            ok.replace("\"withdrawn\":false", "\"withdrawn\":false,\"x\":1"),
            ok.replace("cli-out", "CLI out"),
        ] {
            assert!(parse_target_file(path, bad.as_bytes()).is_err(), "{bad}");
        }
        assert!(parse_target_file("releases/Bad.json", ok.as_bytes()).is_err());
    }
}

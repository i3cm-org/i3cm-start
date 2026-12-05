//! TUF metadata: the root chain, `targets` with one level of delegations, target files.

use crate::files::{parse_target_file, TargetFile};
use crate::{canonical, fail, hex, strict, time, Error, Result};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Largest metadata document (root, targets, delegated targets).
pub const MAX_METADATA: usize = 4 * 1024 * 1024;
/// Largest target file.
pub const MAX_TARGET_FILE: u64 = 1024 * 1024;
/// Longest root chain accepted in one update.
pub const MAX_ROOT_CHAIN: usize = 32;
/// Largest number of delegated roles.
pub const MAX_DELEGATIONS: usize = 32;

// The envelope (`signatures`, `signed`) and the signature objects are read strictly. Inside
// `signed` of root and targets, fields this crate does not know are accepted and ignored, as
// TUF requires and python-tuf does (it keeps them as `unrecognized_fields`, tooling adds `x-…`
// fields). They are still covered by the signatures, because they are part of the canonical
// bytes of `signed`. The fields that would restrict trust and are not supported
// (`path_hash_prefixes`) are refused explicitly. Our own target files stay strict.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    signatures: Vec<SignatureDoc>,
    signed: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignatureDoc {
    keyid: String,
    sig: String,
}

#[derive(Deserialize)]
struct KeyDoc {
    keytype: String,
    scheme: String,
    keyval: KeyVal,
}

#[derive(Deserialize)]
struct KeyVal {
    public: String,
}

#[derive(Deserialize)]
struct RoleDoc {
    keyids: Vec<String>,
    threshold: u32,
}

#[derive(Deserialize)]
struct RootSigned {
    #[serde(rename = "_type")]
    typ: String,
    spec_version: String,
    #[allow(dead_code)]
    consistent_snapshot: bool,
    version: u64,
    expires: String,
    keys: BTreeMap<String, KeyDoc>,
    roles: BTreeMap<String, RoleDoc>,
}

#[derive(Deserialize)]
struct TargetsSigned {
    #[serde(rename = "_type")]
    typ: String,
    spec_version: String,
    version: u64,
    expires: String,
    targets: BTreeMap<String, TargetDoc>,
    #[serde(default)]
    delegations: Option<Delegations>,
}

#[derive(Deserialize)]
struct TargetDoc {
    length: u64,
    hashes: BTreeMap<String, String>,
    #[serde(default)]
    #[allow(dead_code)]
    custom: Option<Value>,
}

#[derive(Deserialize)]
struct Delegations {
    keys: BTreeMap<String, KeyDoc>,
    roles: Vec<DelegatedRoleDoc>,
}

#[derive(Deserialize)]
struct DelegatedRoleDoc {
    name: String,
    keyids: Vec<String>,
    threshold: u32,
    terminating: bool,
    #[serde(default)]
    paths: Option<Vec<String>>,
    #[serde(default)]
    path_hash_prefixes: Option<Vec<String>>,
}

/// Keys and threshold of one role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleKeys {
    /// Key ids that may sign.
    pub keyids: Vec<String>,
    /// Number of distinct keys that must sign.
    pub threshold: u32,
}

/// A root the proxy trusts: its version, expiry, ed25519 keys and the roles `root` and
/// `targets`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedRoot {
    /// Version of the root.
    pub version: u64,
    /// Expiry, Unix seconds.
    pub expires: i64,
    /// SHA-256 (hex) of the document the root was read from.
    pub sha256: String,
    keys: BTreeMap<String, [u8; 32]>,
    root: RoleKeys,
    targets: RoleKeys,
    snapshot: RoleKeys,
    timestamp: RoleKeys,
}

impl TrustedRoot {
    /// Reads a root that is trusted by origin (for example built into the image). It must be
    /// signed by its own root role; its expiry is not checked here.
    pub fn from_trusted_bytes(bytes: &[u8]) -> Result<TrustedRoot> {
        let (env, root) = read_root(bytes)?;
        let msg = canonical::encode(&env.signed)?;
        check_threshold(&root.keys, &root.root, &env.signatures, &msg, "root")?;
        Ok(root)
    }

    /// The keys and threshold of the role `targets`.
    pub fn targets_role(&self) -> &RoleKeys {
        &self.targets
    }

    /// The keys and threshold of the role `root`.
    pub fn root_role(&self) -> &RoleKeys {
        &self.root
    }

    /// The keys and threshold of the role `snapshot`.
    pub fn snapshot_role(&self) -> &RoleKeys {
        &self.snapshot
    }

    /// The keys and threshold of the role `timestamp`.
    pub fn timestamp_role(&self) -> &RoleKeys {
        &self.timestamp
    }

    /// The public keys (ed25519, raw) of a top-level role, to see whether a new root
    /// changed them.
    pub fn role_public_keys(&self, role: &str) -> BTreeSet<[u8; 32]> {
        let r = match role {
            "root" => &self.root,
            "targets" => &self.targets,
            "snapshot" => &self.snapshot,
            "timestamp" => &self.timestamp,
            _ => return BTreeSet::new(),
        };
        r.keyids
            .iter()
            .filter_map(|id| self.keys.get(id).copied())
            .collect()
    }
}

/// The version of a root document, without checking it (to order a chain).
pub fn root_version(bytes: &[u8]) -> Result<u64> {
    read_root(bytes).map(|(_, r)| r.version)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(&Sha256::digest(bytes))
}

fn read_envelope(bytes: &[u8], what: &str) -> Result<Envelope> {
    if bytes.len() > MAX_METADATA {
        return fail("trust.too_large", format!("{what} is too large"));
    }
    strict::from_slice(bytes).map_err(|e| Error {
        code: "trust.invalid",
        detail: format!("{what}: {e}"),
    })
}

fn typed<T: serde::de::DeserializeOwned>(v: &Value, what: &str) -> Result<T> {
    serde_json::from_value(v.clone()).map_err(|e| Error {
        code: "trust.invalid",
        detail: format!("{what}: {e}"),
    })
}

// ASSUMPTION: only TUF specification version 1.x is accepted.
fn check_spec_version(v: &str, what: &str) -> Result<()> {
    let ok = v.strip_prefix("1.").is_some_and(|rest| {
        !rest.is_empty() && rest.bytes().all(|c| c.is_ascii_digit() || c == b'.')
    });
    if ok {
        Ok(())
    } else {
        fail(
            "trust.spec_version",
            format!("{what}: unsupported spec_version {v:?}"),
        )
    }
}

fn read_keys(keys: &BTreeMap<String, KeyDoc>, what: &str) -> Result<BTreeMap<String, [u8; 32]>> {
    let mut out = BTreeMap::new();
    for (id, k) in keys {
        // Keys of another type are kept out; they can never count toward a threshold.
        if k.keytype != "ed25519" || k.scheme != "ed25519" {
            continue;
        }
        let Some(public) = hex::decode::<32>(&k.keyval.public) else {
            return fail(
                "trust.invalid",
                format!("{what}: key {id} is not 64 lowercase hex digits"),
            );
        };
        out.insert(id.clone(), public);
    }
    Ok(out)
}

fn read_role(r: &RoleDoc, name: &str) -> Result<RoleKeys> {
    if r.threshold == 0 {
        return fail(
            "trust.invalid",
            format!("role {name}: threshold must be at least 1"),
        );
    }
    let unique: BTreeSet<&String> = r.keyids.iter().collect();
    if unique.len() != r.keyids.len() {
        return fail(
            "trust.invalid",
            format!("role {name}: a key id is listed twice"),
        );
    }
    Ok(RoleKeys {
        keyids: r.keyids.clone(),
        threshold: r.threshold,
    })
}

fn read_root(bytes: &[u8]) -> Result<(Envelope, TrustedRoot)> {
    let env = read_envelope(bytes, "root")?;
    let doc: RootSigned = typed(&env.signed, "root")?;
    if doc.typ != "root" {
        return fail("trust.type", "root: _type must be \"root\"");
    }
    check_spec_version(&doc.spec_version, "root")?;
    let Some(expires) = time::parse(&doc.expires) else {
        return fail("trust.invalid", "root: expires is not a valid time");
    };
    let names: BTreeSet<&str> = doc.roles.keys().map(String::as_str).collect();
    let want: BTreeSet<&str> = ["root", "snapshot", "targets", "timestamp"]
        .into_iter()
        .collect();
    if names != want {
        return fail(
            "trust.invalid",
            "root: roles must be exactly root, targets, snapshot and timestamp",
        );
    }
    let root = TrustedRoot {
        version: doc.version,
        expires,
        sha256: sha256_hex(bytes),
        keys: read_keys(&doc.keys, "root")?,
        root: read_role(&doc.roles["root"], "root")?,
        targets: read_role(&doc.roles["targets"], "targets")?,
        snapshot: read_role(&doc.roles["snapshot"], "snapshot")?,
        timestamp: read_role(&doc.roles["timestamp"], "timestamp")?,
    };
    Ok((env, root))
}

/// The one ed25519 check of this crate (strict: non-canonical signatures and small-order
/// keys are refused). Public so that test vectors run against exactly this function.
pub fn verify_ed25519(public: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    match VerifyingKey::from_bytes(public) {
        Ok(vk) => vk.verify_strict(msg, &Signature::from_bytes(sig)).is_ok(),
        Err(_) => false,
    }
}

/// Counts distinct keys of `role` with a valid signature over `msg`; fails below the
/// threshold.
fn check_threshold(
    keys: &BTreeMap<String, [u8; 32]>,
    role: &RoleKeys,
    sigs: &[SignatureDoc],
    msg: &[u8],
    what: &str,
) -> Result<()> {
    let mut good: BTreeSet<[u8; 32]> = BTreeSet::new();
    for s in sigs {
        if !role.keyids.contains(&s.keyid) {
            continue;
        }
        let Some(public) = keys.get(&s.keyid) else {
            continue;
        };
        let Some(sig) = hex::decode::<64>(&s.sig) else {
            continue;
        };
        // The key id is not recomputed from the key: the `keys` map is part of the signed
        // metadata, so an id is a label bound by the signature, and tooling differs in how it
        // derives ids. What counts toward the threshold is the key bytes: the same public key
        // under two ids counts once.
        if verify_ed25519(public, msg, &sig) {
            good.insert(*public);
        }
    }
    if good.len() as u64 >= u64::from(role.threshold) {
        Ok(())
    } else {
        fail(
            "trust.signature",
            format!(
                "{what}: {} of {} required signatures are valid",
                good.len(),
                role.threshold
            ),
        )
    }
}

/// Follows the root chain from `trusted`. Each new root must have version + 1 and be signed
/// by the threshold of the old root role and of its own root role. The final root must not
/// be expired at `now`.
pub fn update_root(trusted: &TrustedRoot, chain: &[&[u8]], now: i64) -> Result<TrustedRoot> {
    if chain.len() > MAX_ROOT_CHAIN {
        return fail("trust.too_large", "root chain is too long");
    }
    let mut current = trusted.clone();
    for bytes in chain {
        let (env, next) = read_root(bytes)?;
        if next.version != current.version + 1 {
            return fail(
                "trust.root_version",
                format!(
                    "root version {} does not follow {}",
                    next.version, current.version
                ),
            );
        }
        let msg = canonical::encode(&env.signed)?;
        check_threshold(
            &current.keys,
            &current.root,
            &env.signatures,
            &msg,
            "root (signed by the previous root)",
        )?;
        check_threshold(
            &next.keys,
            &next.root,
            &env.signatures,
            &msg,
            "root (signed by itself)",
        )?;
        current = next;
    }
    if current.expires <= now {
        return fail("trust.expired", "the root is expired");
    }
    Ok(current)
}

/// Length and SHA-256 of a target, as `targets` (or a delegated role) names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetInfo {
    /// Length in bytes.
    pub length: u64,
    /// SHA-256.
    pub sha256: [u8; 32],
}

fn read_target_map(
    map: &BTreeMap<String, TargetDoc>,
    what: &str,
) -> Result<BTreeMap<String, TargetInfo>> {
    let mut out = BTreeMap::new();
    for (path, doc) in map {
        if !is_target_path(path) {
            return fail(
                "trust.invalid",
                format!("{what}: invalid target path {path:?}"),
            );
        }
        let Some(sha256) = doc.hashes.get("sha256").and_then(|h| hex::decode::<32>(h)) else {
            return fail(
                "trust.invalid",
                format!("{what}: target {path} has no valid sha256"),
            );
        };
        out.insert(
            path.clone(),
            TargetInfo {
                length: doc.length,
                sha256,
            },
        );
    }
    Ok(out)
}

/// A relative path of `/`-separated, non-empty segments without `.` and `..`.
fn is_target_path(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 512
        && p.split('/').all(|s| {
            !s.is_empty()
                && s != "."
                && s != ".."
                && s.bytes().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'@' | b':')
                })
        })
}

struct Delegated {
    name: String,
    version: Option<u64>,
    paths: Vec<String>,
    terminating: bool,
    targets: Option<BTreeMap<String, TargetInfo>>,
}

/// Verified `targets` with its delegated roles.
pub struct VerifiedTargets {
    /// Version of `targets`.
    pub version: u64,
    /// Expiry of `targets`, Unix seconds.
    pub expires: i64,
    top: BTreeMap<String, TargetInfo>,
    delegated: Vec<Delegated>,
}

impl VerifiedTargets {
    /// Looks a target path up: first in `targets`, then in the delegated roles in their
    /// order; a terminating role whose patterns match ends the search.
    pub fn lookup(&self, path: &str) -> Option<&TargetInfo> {
        if let Some(t) = self.top.get(path) {
            return Some(t);
        }
        for d in &self.delegated {
            if !d.paths.iter().any(|p| path_matches(p, path)) {
                continue;
            }
            if let Some(t) = d.targets.as_ref().and_then(|m| m.get(path)) {
                return Some(t);
            }
            if d.terminating {
                return None;
            }
        }
        None
    }

    /// All target paths reachable through [`VerifiedTargets::lookup`].
    pub fn paths(&self) -> BTreeSet<String> {
        let mut all: BTreeSet<String> = self.top.keys().cloned().collect();
        for d in &self.delegated {
            if let Some(m) = &d.targets {
                all.extend(m.keys().filter(|p| self.lookup(p).is_some()).cloned());
            }
        }
        all
    }

    /// Names of the delegated roles.
    pub fn delegated_roles(&self) -> Vec<&str> {
        self.delegated.iter().map(|d| d.name.as_str()).collect()
    }

    /// Version of a delegated role whose metadata was given.
    pub fn delegated_version(&self, name: &str) -> Option<u64> {
        self.delegated
            .iter()
            .find(|d| d.name == name)
            .and_then(|d| d.version)
    }
}

/// Pattern match as TUF clients do it: pattern and path have the same number of `/`
/// segments, and each segment matches with `*` (any run of characters) and `?` (one).
// ASSUMPTION: character classes (`[...]`) are not supported; a pattern containing `[`
// never matches.
pub fn path_matches(pattern: &str, path: &str) -> bool {
    if pattern.contains('[') {
        return false;
    }
    let ps: Vec<&str> = pattern.split('/').collect();
    let ts: Vec<&str> = path.split('/').collect();
    ps.len() == ts.len()
        && ps
            .iter()
            .zip(&ts)
            .all(|(p, t)| glob(p.as_bytes(), t.as_bytes()))
}

fn glob(p: &[u8], t: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn read_targets_doc(bytes: &[u8], what: &str) -> Result<(Envelope, TargetsSigned, i64)> {
    let env = read_envelope(bytes, what)?;
    let doc: TargetsSigned = typed(&env.signed, what)?;
    if doc.typ != "targets" {
        return fail("trust.type", format!("{what}: _type must be \"targets\""));
    }
    check_spec_version(&doc.spec_version, what)?;
    let Some(expires) = time::parse(&doc.expires) else {
        return fail(
            "trust.invalid",
            format!("{what}: expires is not a valid time"),
        );
    };
    Ok((env, doc, expires))
}

/// Verifies `targets` against the root, and the delegated roles given by name. `targets`
/// must not be older than `min_version` and none of them may be expired at `now`.
// ASSUMPTION: delegated roles are checked for signature and expiry only; the proxy keeps no
// version per delegated role. Delegations of delegated roles are not followed.
pub fn verify_targets(
    root: &TrustedRoot,
    targets: &[u8],
    delegated: &BTreeMap<String, &[u8]>,
    min_version: u64,
    now: i64,
) -> Result<VerifiedTargets> {
    let (env, doc, expires) = read_targets_doc(targets, "targets")?;
    let msg = canonical::encode(&env.signed)?;
    check_threshold(&root.keys, &root.targets, &env.signatures, &msg, "targets")?;
    if doc.version < min_version {
        return fail(
            "trust.rollback",
            format!(
                "targets version {} is lower than the accepted {}",
                doc.version, min_version
            ),
        );
    }
    if expires <= now {
        return fail("trust.expired", "targets is expired");
    }
    let top = read_target_map(&doc.targets, "targets")?;

    let mut out_delegated = Vec::new();
    let mut seen = BTreeSet::new();
    if let Some(dl) = &doc.delegations {
        if dl.roles.len() > MAX_DELEGATIONS {
            return fail("trust.too_large", "too many delegated roles");
        }
        let keys = read_keys(&dl.keys, "delegations")?;
        for r in &dl.roles {
            if !is_role_name(&r.name) || !seen.insert(r.name.clone()) {
                return fail(
                    "trust.invalid",
                    format!("delegated role name {:?} is invalid or repeated", r.name),
                );
            }
            if r.path_hash_prefixes.is_some() {
                return fail(
                    "trust.unsupported",
                    format!(
                        "delegated role {}: path_hash_prefixes is not supported",
                        r.name
                    ),
                );
            }
            let role = read_role(
                &RoleDoc {
                    keyids: r.keyids.clone(),
                    threshold: r.threshold,
                },
                &r.name,
            )?;
            let mut targets = None;
            let mut delegated_version = None;
            if let Some(bytes) = delegated.get(&r.name) {
                let what = format!("delegated role {}", r.name);
                let (denv, ddoc, dexp) = read_targets_doc(bytes, &what)?;
                let dmsg = canonical::encode(&denv.signed)?;
                check_threshold(&keys, &role, &denv.signatures, &dmsg, &what)?;
                if dexp <= now {
                    return fail("trust.expired", format!("{what} is expired"));
                }
                let map = read_target_map(&ddoc.targets, &what)?;
                let paths = r.paths.clone().unwrap_or_default();
                // A delegated role may only name targets inside its own patterns.
                if let Some(p) = map
                    .keys()
                    .find(|p| !paths.iter().any(|pat| path_matches(pat, p)))
                {
                    return fail(
                        "trust.delegation",
                        format!("{what} names {p}, outside its paths"),
                    );
                }
                targets = Some(map);
                delegated_version = Some(ddoc.version);
            }
            out_delegated.push(Delegated {
                name: r.name.clone(),
                version: delegated_version,
                paths: r.paths.clone().unwrap_or_default(),
                terminating: r.terminating,
                targets,
            });
        }
    }
    if let Some(name) = delegated.keys().find(|n| !seen.contains(*n)) {
        return fail(
            "trust.delegation",
            format!("metadata for {name}, which targets does not delegate to"),
        );
    }
    Ok(VerifiedTargets {
        version: doc.version,
        expires,
        top,
        delegated: out_delegated,
    })
}

fn is_role_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s != "root"
        && s != "targets"
        && s != "snapshot"
        && s != "timestamp"
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        && !s.starts_with('.')
}

#[derive(Deserialize)]
struct MetaDoc {
    version: u64,
    #[serde(default)]
    length: Option<u64>,
    #[serde(default)]
    hashes: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize)]
struct MetaSigned {
    #[serde(rename = "_type")]
    typ: String,
    spec_version: String,
    version: u64,
    expires: String,
    meta: BTreeMap<String, MetaDoc>,
}

/// What `timestamp` or `snapshot` says about one metadata file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetaInfo {
    /// Version of the file.
    pub version: u64,
    /// Length, if given.
    pub length: Option<u64>,
    /// SHA-256, if given.
    pub sha256: Option<[u8; 32]>,
}

impl MetaInfo {
    /// Checks a fetched metadata file against length and hash, where they are given.
    pub fn check(&self, bytes: &[u8], what: &str) -> Result<()> {
        if self.length.is_some_and(|l| l != bytes.len() as u64) {
            return fail("trust.length", format!("{what}: length does not match"));
        }
        if self
            .sha256
            .is_some_and(|h| Sha256::digest(bytes).as_slice() != h)
        {
            return fail("trust.hash", format!("{what}: SHA-256 does not match"));
        }
        Ok(())
    }
}

/// A verified `timestamp` or `snapshot` (signature and form; versions and expiry are the
/// caller's to compare with what it trusted before).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMeta {
    /// Version of the document.
    pub version: u64,
    /// Expiry, Unix seconds.
    pub expires: i64,
    /// The files it names (`snapshot.json` for timestamp; `targets.json` and delegated
    /// roles for snapshot).
    pub meta: BTreeMap<String, MetaInfo>,
}

fn verify_meta(root: &TrustedRoot, bytes: &[u8], role: &str) -> Result<VerifiedMeta> {
    let env = read_envelope(bytes, role)?;
    let doc: MetaSigned = typed(&env.signed, role)?;
    if doc.typ != role {
        return fail("trust.type", format!("{role}: _type must be \"{role}\""));
    }
    check_spec_version(&doc.spec_version, role)?;
    let Some(expires) = time::parse(&doc.expires) else {
        return fail(
            "trust.invalid",
            format!("{role}: expires is not a valid time"),
        );
    };
    let msg = canonical::encode(&env.signed)?;
    let keys = if role == "timestamp" {
        &root.timestamp
    } else {
        &root.snapshot
    };
    check_threshold(&root.keys, keys, &env.signatures, &msg, role)?;
    let mut meta = BTreeMap::new();
    for (name, m) in doc.meta {
        let sha256 = match m.hashes.as_ref().and_then(|h| h.get("sha256")) {
            Some(h) => Some(hex::decode::<32>(h).ok_or_else(|| Error {
                code: "trust.invalid",
                detail: format!("{role}: invalid sha256 for {name}"),
            })?),
            None => None,
        };
        meta.insert(
            name,
            MetaInfo {
                version: m.version,
                length: m.length,
                sha256,
            },
        );
    }
    Ok(VerifiedMeta {
        version: doc.version,
        expires,
        meta,
    })
}

/// Verifies the signature and form of `timestamp`; it must name `snapshot.json`.
pub fn verify_timestamp(root: &TrustedRoot, bytes: &[u8]) -> Result<VerifiedMeta> {
    let t = verify_meta(root, bytes, "timestamp")?;
    if t.meta.len() != 1 || !t.meta.contains_key("snapshot.json") {
        return fail("trust.invalid", "timestamp must name exactly snapshot.json");
    }
    Ok(t)
}

/// Verifies the signature and form of `snapshot`; it must name `targets.json`.
pub fn verify_snapshot(root: &TrustedRoot, bytes: &[u8]) -> Result<VerifiedMeta> {
    let s = verify_meta(root, bytes, "snapshot")?;
    if !s.meta.contains_key("targets.json") {
        return fail("trust.invalid", "snapshot must name targets.json");
    }
    Ok(s)
}

/// Checks a target file against its length and SHA-256.
pub fn verify_file(info: &TargetInfo, bytes: &[u8], path: &str) -> Result<()> {
    if bytes.len() as u64 != info.length {
        return fail(
            "trust.length",
            format!("{path}: length does not match targets"),
        );
    }
    if Sha256::digest(bytes).as_slice() != info.sha256 {
        return fail(
            "trust.hash",
            format!("{path}: SHA-256 does not match targets"),
        );
    }
    Ok(())
}

/// What a trust update carries: the root chain from the version the proxy knows, `targets`,
/// delegated roles by name, and the target files to take over by target path.
#[derive(Debug, Clone, Default)]
pub struct UpdateInput<'a> {
    /// `<n>.root.json` for each version after the trusted one, in order.
    pub root_chain: Vec<&'a [u8]>,
    /// `targets.json`.
    pub targets: &'a [u8],
    /// Delegated targets metadata by role name.
    pub delegated: BTreeMap<String, &'a [u8]>,
    /// Target files by target path.
    pub files: BTreeMap<String, &'a [u8]>,
}

/// The result of a successful verification.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedUpdate {
    /// The root after the chain (the trusted one if the chain was empty).
    pub root: TrustedRoot,
    /// Version of `targets`.
    pub targets_version: u64,
    /// Expiry of `targets`, Unix seconds.
    pub targets_expires: i64,
    /// Every target file of the update, read strictly, by path.
    pub files: BTreeMap<String, TargetFile>,
    /// Target paths that `targets` names but the update did not carry.
    pub missing: BTreeSet<String>,
}

/// Verifies a whole update: root chain, `targets`, delegated roles and every file. One
/// failure fails the update; nothing is taken over partially.
pub fn verify_update(
    trusted: &TrustedRoot,
    min_targets_version: u64,
    now: i64,
    input: &UpdateInput<'_>,
) -> Result<VerifiedUpdate> {
    let root = update_root(trusted, &input.root_chain, now)?;
    let targets = verify_targets(
        &root,
        input.targets,
        &input.delegated,
        min_targets_version,
        now,
    )?;
    let mut files = BTreeMap::new();
    for (path, bytes) in &input.files {
        let Some(info) = targets.lookup(path) else {
            return fail(
                "trust.unknown_target",
                format!("{path} is not a target of this list"),
            );
        };
        if bytes.len() as u64 > MAX_TARGET_FILE {
            return fail("trust.too_large", format!("{path} is too large"));
        }
        verify_file(info, bytes, path)?;
        files.insert(path.clone(), parse_target_file(path, bytes)?);
    }
    let missing = targets
        .paths()
        .into_iter()
        .filter(|p| !input.files.contains_key(p))
        .collect();
    Ok(VerifiedUpdate {
        root,
        targets_version: targets.version,
        targets_expires: targets.expires,
        files,
        missing,
    })
}

#[cfg(test)]
mod tests {
    use super::path_matches;

    #[test]
    fn patterns() {
        assert!(path_matches("images/*", "images/a.json"));
        assert!(!path_matches("images/*", "images/a/b.json"));
        assert!(path_matches("images/*/*/*", "images/ghcr.io/x/1.json"));
        assert!(path_matches(
            "modules/acme-*/*",
            "modules/acme-mail/1.0.json"
        ));
        assert!(!path_matches(
            "modules/acme-*/*",
            "modules/base-mail/1.0.json"
        ));
        assert!(path_matches("a?c", "abc"));
        assert!(!path_matches("[a]", "a"));
    }
}

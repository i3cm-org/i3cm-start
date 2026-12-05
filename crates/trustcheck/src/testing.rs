//! Builders for signed test repositories. Only with the feature `testing`.
//!
//! Keys come from seeds the caller generates inside its tests; nothing here holds a key.

use crate::{canonical, hex};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// A test key from a 32-byte seed.
#[derive(Clone)]
pub struct TestKey {
    signing: SigningKey,
}

impl TestKey {
    /// A key from a seed.
    pub fn from_seed(seed: [u8; 32]) -> TestKey {
        TestKey {
            signing: SigningKey::from_bytes(&seed),
        }
    }

    /// Public key, lowercase hex.
    pub fn public_hex(&self) -> String {
        hex::encode(self.signing.verifying_key().as_bytes())
    }

    /// The key id: SHA-256 over the canonical key object.
    pub fn keyid(&self) -> String {
        let bytes = canonical::encode(&self.key_doc()).expect("key object is canonical");
        hex::encode(&Sha256::digest(bytes))
    }

    /// The key object as TUF writes it.
    pub fn key_doc(&self) -> Value {
        json!({"keytype": "ed25519", "scheme": "ed25519", "keyval": {"public": self.public_hex()}})
    }

    /// A signature object over the canonical form of `signed`.
    pub fn sign(&self, signed: &Value) -> Value {
        let msg = canonical::encode(signed).expect("signed is canonical");
        let sig = self.signing.sign(&msg);
        json!({"keyid": self.keyid(), "sig": hex::encode(&sig.to_bytes())})
    }
}

/// Wraps `signed` with signatures of `keys`.
pub fn envelope(signed: &Value, keys: &[&TestKey]) -> Vec<u8> {
    let sigs: Vec<Value> = keys.iter().map(|k| k.sign(signed)).collect();
    serde_json::to_vec(&json!({"signatures": sigs, "signed": signed})).expect("JSON")
}

/// `signed` of a root with the given root and targets keys (snapshot and timestamp reuse
/// the targets keys).
pub fn root_signed(version: u64, expires: &str, root: &[&TestKey], targets: &[&TestKey]) -> Value {
    let mut keys = serde_json::Map::new();
    for k in root.iter().chain(targets) {
        keys.insert(k.keyid(), k.key_doc());
    }
    let ids = |ks: &[&TestKey]| -> Vec<String> { ks.iter().map(|k| k.keyid()).collect() };
    json!({
        "_type": "root",
        "spec_version": "1.0.31",
        "consistent_snapshot": true,
        "version": version,
        "expires": expires,
        "keys": keys,
        "roles": {
            "root": {"keyids": ids(root), "threshold": 1},
            "targets": {"keyids": ids(targets), "threshold": 1},
            "snapshot": {"keyids": ids(targets), "threshold": 1},
            "timestamp": {"keyids": ids(targets), "threshold": 1}
        }
    })
}

/// The `targets` entry for a file.
pub fn target_entry(bytes: &[u8]) -> Value {
    json!({"length": bytes.len(), "hashes": {"sha256": hex::encode(&Sha256::digest(bytes))}})
}

/// `signed` of a targets document naming the given files.
pub fn targets_signed(version: u64, expires: &str, files: &BTreeMap<String, Vec<u8>>) -> Value {
    let mut t = serde_json::Map::new();
    for (p, b) in files {
        t.insert(p.clone(), target_entry(b));
    }
    json!({
        "_type": "targets",
        "spec_version": "1.0.31",
        "version": version,
        "expires": expires,
        "targets": t
    })
}

/// An image target file.
pub fn image_file(
    name: &str,
    version: &str,
    digest_hex: &str,
    roles: &[&str],
    source: &str,
) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "format": 1, "kind": "image", "name": name, "version": version,
        "digest": format!("sha256:{digest_hex}"), "roles": roles, "source": source,
        "platforms": ["linux/amd64"], "cosignKey": null, "withdrawn": false
    }))
    .expect("JSON")
}

/// A module or worker target file for a package with the given content and signature.
pub fn package_file(kind: &str, name: &str, version: &str, package: &[u8], sig: &[u8]) -> Vec<u8> {
    let r = |b: &[u8], suffix: &str| {
        json!({
            "url": format!("https://example.invalid/{name}-{version}.tar.gz{suffix}"),
            "sha256": hex::encode(&Sha256::digest(b)),
            "length": b.len()
        })
    };
    serde_json::to_vec(&json!({
        "format": 1, "kind": kind, "name": name, "version": version,
        "package": r(package, ""), "sig": r(sig, ".sig"), "withdrawn": false
    }))
    .expect("JSON")
}

/// A `reserved.json`.
pub fn reserved_file(short_names: &[&str], module_prefixes: &[&str]) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "format": 1, "kind": "reserved", "shortNames": short_names, "modulePrefixes": module_prefixes
    }))
    .expect("JSON")
}

/// `signed` of a root with a key set per role.
pub fn root_signed_roles(
    version: u64,
    expires: &str,
    root: &[&TestKey],
    targets: &[&TestKey],
    snapshot: &[&TestKey],
    timestamp: &[&TestKey],
) -> Value {
    let mut keys = serde_json::Map::new();
    for k in root.iter().chain(targets).chain(snapshot).chain(timestamp) {
        keys.insert(k.keyid(), k.key_doc());
    }
    let ids = |ks: &[&TestKey]| -> Vec<String> { ks.iter().map(|k| k.keyid()).collect() };
    json!({
        "_type": "root",
        "spec_version": "1.0.31",
        "consistent_snapshot": true,
        "version": version,
        "expires": expires,
        "keys": keys,
        "roles": {
            "root": {"keyids": ids(root), "threshold": 1},
            "targets": {"keyids": ids(targets), "threshold": 1},
            "snapshot": {"keyids": ids(snapshot), "threshold": 1},
            "timestamp": {"keyids": ids(timestamp), "threshold": 1}
        }
    })
}

/// `signed` of a timestamp naming a snapshot (with length and hash of its bytes).
pub fn timestamp_signed(
    version: u64,
    expires: &str,
    snapshot_version: u64,
    snapshot: &[u8],
) -> Value {
    json!({
        "_type": "timestamp",
        "spec_version": "1.0.31",
        "version": version,
        "expires": expires,
        "meta": {"snapshot.json": {
            "version": snapshot_version,
            "length": snapshot.len(),
            "hashes": {"sha256": hex::encode(&Sha256::digest(snapshot))}
        }}
    })
}

/// `signed` of a snapshot naming metadata files with their versions.
pub fn snapshot_signed(version: u64, expires: &str, meta: &BTreeMap<String, u64>) -> Value {
    let m: serde_json::Map<String, Value> = meta
        .iter()
        .map(|(k, v)| (k.clone(), json!({"version": v})))
        .collect();
    json!({
        "_type": "snapshot",
        "spec_version": "1.0.31",
        "version": version,
        "expires": expires,
        "meta": m
    })
}

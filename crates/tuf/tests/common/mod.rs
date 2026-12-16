//! A signed test repository in memory. All keys come from seeds made up here; they sign only
//! test data.
#![allow(dead_code)]

use serde_json::{json, Value};
use std::collections::BTreeMap;
use trustcheck::testing::{
    envelope, reserved_file, root_signed_roles, snapshot_signed, target_entry, targets_signed,
    timestamp_signed, TestKey,
};
use tuf::clock::ClockCheck;
use tuf::{format_time, MemoryRepo};

pub const DAY: i64 = 86_400;

pub fn now() -> i64 {
    trustcheck::time::parse("2026-12-05T12:00:00Z").unwrap()
}

pub fn at(t: i64) -> ClockCheck {
    ClockCheck {
        effective: t,
        highest: t,
        backwards: false,
    }
}

pub fn key(n: u8) -> TestKey {
    TestKey::from_seed([n; 32])
}

pub struct Delegation {
    pub name: String,
    pub key: TestKey,
    pub paths: Vec<String>,
    pub version: u64,
    pub expires: i64,
    pub files: BTreeMap<String, Vec<u8>>,
}

pub struct TestRepo {
    pub root_key: TestKey,
    pub targets_key: TestKey,
    pub snapshot_key: TestKey,
    pub timestamp_key: TestKey,
    pub roots: Vec<Vec<u8>>,
    pub targets_version: u64,
    pub snapshot_version: u64,
    pub timestamp_version: u64,
    pub targets_expires: i64,
    pub snapshot_expires: i64,
    pub timestamp_expires: i64,
    pub files: BTreeMap<String, Vec<u8>>,
    pub delegation: Option<Delegation>,
    pub mem: MemoryRepo,
}

pub fn digest(n: u8) -> String {
    format!("{:02x}", n).repeat(32)
}

impl TestRepo {
    /// A repository with root 1 and the given files, not yet published.
    pub fn new(files: BTreeMap<String, Vec<u8>>, root_expires: i64) -> TestRepo {
        let mut r = TestRepo {
            root_key: key(1),
            targets_key: key(2),
            snapshot_key: key(3),
            timestamp_key: key(4),
            roots: Vec::new(),
            targets_version: 1,
            snapshot_version: 1,
            timestamp_version: 1,
            targets_expires: now() + 180 * DAY,
            snapshot_expires: now() + 30 * DAY,
            timestamp_expires: now() + 7 * DAY,
            files,
            delegation: None,
            mem: MemoryRepo::new(),
        };
        let signed = r.root_doc(1, root_expires);
        r.roots.push(envelope(&signed, &[&r.root_key]));
        r
    }

    /// The list of i3cm-org with one image, one module and `reserved.json`.
    pub fn org() -> TestRepo {
        let mut files = BTreeMap::new();
        files.insert(
            "images/ghcr.io/i3cm-org/i3cm-drone/0.2.0.json".to_string(),
            trustcheck::testing::image_file(
                "ghcr.io/i3cm-org/i3cm-drone",
                "0.2.0",
                &digest(0xab),
                &["drone"],
                "own",
            ),
        );
        files.insert(
            "modules/base-mail/1.0.0.json".to_string(),
            trustcheck::testing::package_file("module", "base-mail", "1.0.0", b"pkg", b"sig"),
        );
        files.insert(
            "reserved.json".to_string(),
            reserved_file(&["acme2", "i3cm"], &["base"]),
        );
        files.insert(
            "keys/wasm-1.pub".to_string(),
            format!("{}\n", "5a".repeat(32)).into_bytes(),
        );
        TestRepo::new(files, now() + 365 * DAY)
    }

    pub fn root_doc(&self, version: u64, expires: i64) -> Value {
        root_signed_roles(
            version,
            &format_time(expires),
            &[&self.root_key],
            &[&self.targets_key],
            &[&self.snapshot_key],
            &[&self.timestamp_key],
        )
    }

    pub fn root1(&self) -> Vec<u8> {
        self.roots[0].clone()
    }

    /// Adds a new root signed by `signers`, with `self.root_key` etc. as its keys.
    pub fn push_root(&mut self, expires: i64, signers: &[&TestKey]) {
        let v = self.roots.len() as u64 + 1;
        let signed = self.root_doc(v, expires);
        self.roots.push(envelope(&signed, signers));
    }

    pub fn targets_doc(&self) -> Value {
        let mut t = targets_signed(
            self.targets_version,
            &format_time(self.targets_expires),
            &self.files,
        );
        if let Some(d) = &self.delegation {
            t["delegations"] = json!({
                "keys": {d.key.keyid(): d.key.key_doc()},
                "roles": [{
                    "name": d.name, "keyids": [d.key.keyid()], "threshold": 1,
                    "terminating": true, "paths": d.paths
                }]
            });
        }
        t
    }

    /// Writes everything to the in-memory repository, as the publishing workflow would.
    pub fn publish(&mut self) {
        for (i, r) in self.roots.iter().enumerate() {
            self.mem
                .put(&format!("metadata/{}.root.json", i + 1), r.clone());
        }
        let mut all = self.files.clone();
        let mut meta = BTreeMap::new();
        meta.insert("targets.json".to_string(), self.targets_version);
        if let Some(d) = &self.delegation {
            let mut signed = targets_signed(d.version, &format_time(d.expires), &d.files);
            signed["version"] = json!(d.version);
            self.mem.put(
                &format!("metadata/{}.{}.json", d.version, d.name),
                envelope(&signed, &[&d.key]),
            );
            meta.insert(format!("{}.json", d.name), d.version);
            all.extend(d.files.clone());
        }
        for (p, b) in &all {
            let e = target_entry(b);
            let hex = e["hashes"]["sha256"].as_str().unwrap().to_string();
            let url = match p.rsplit_once('/') {
                Some((dir, base)) => format!("targets/{dir}/{hex}.{base}"),
                None => format!("targets/{hex}.{p}"),
            };
            self.mem.put(&url, b.clone());
        }
        let targets = envelope(&self.targets_doc(), &[&self.targets_key]);
        self.mem.put(
            &format!("metadata/{}.targets.json", self.targets_version),
            targets,
        );
        let snap = envelope(
            &snapshot_signed(
                self.snapshot_version,
                &format_time(self.snapshot_expires),
                &meta,
            ),
            &[&self.snapshot_key],
        );
        self.mem.put(
            &format!("metadata/{}.snapshot.json", self.snapshot_version),
            snap.clone(),
        );
        let ts = envelope(
            &timestamp_signed(
                self.timestamp_version,
                &format_time(self.timestamp_expires),
                self.snapshot_version,
                &snap,
            ),
            &[&self.timestamp_key],
        );
        self.mem.put("metadata/timestamp.json", ts);
    }
}

pub fn org_config(anchor: Vec<u8>) -> tuf::ListConfig {
    tuf::ListConfig {
        short: "org".into(),
        anchor_root: anchor,
        kind: tuf::ListKind::Org {
            wasm_keys: vec!["5a".repeat(32)],
        },
    }
}

pub fn codes(o: &tuf::Outcome) -> Vec<&'static str> {
    o.reports.iter().map(|r| r.code).collect()
}

pub fn temp_dir(name: &str) -> std::path::PathBuf {
    let d = std::path::Path::new("/tmp").join(format!(
        "tuf-test-{}-{}-{name}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&d);
    d
}

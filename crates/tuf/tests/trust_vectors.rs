//! The client against repositories it did not make itself (`trust-vectors/` of this repository):
//!
//! - `python-tuf/`: a repository made with python-tuf (root chain over two versions, one
//!   delegated role, consistent snapshots) and variants that must be refused;
//! - `x8/` with `x8.json` (test X8): a list made by the signing tool of the list of i3cm-org,
//!   called as its workflows call it, in six stages with a change of the root and the timestamp
//!   key. `x8.json` names the cases below; each must exist here and pass;
//! - `entries.json`: the same entries checked by the signing tool of the list (made with it) and
//!   here by the reader of the proxy: what the tool signs, the proxy must take.
//!
//! None of these tests is ignored or skipped: the check `trust-vectors` of the CI runs them.

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use trustcheck::metadata::UpdateInput;
use trustcheck::TrustedRoot;
use tuf::clock::ClockCheck;
use tuf::{refresh, Cache, ListConfig, ListKind, MemoryRepo, Outcome};

fn base() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../trust-vectors")
}

fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, d: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for e in std::fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(root, &p, out);
            } else {
                let rel = p.strip_prefix(root).unwrap().to_str().unwrap().to_string();
                out.insert(rel, std::fs::read(&p).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    assert!(!out.is_empty(), "{} is empty", dir.display());
    out
}

fn mem(files: &BTreeMap<String, Vec<u8>>) -> MemoryRepo {
    let m = MemoryRepo::new();
    for (p, b) in files {
        m.put(p, b.clone());
    }
    m
}

fn at(t: i64) -> ClockCheck {
    ClockCheck {
        effective: t,
        highest: t,
        backwards: false,
    }
}

fn time(s: &str) -> i64 {
    trustcheck::time::parse(s).unwrap()
}

fn org(anchor: Vec<u8>, wasm: &str) -> ListConfig {
    ListConfig {
        short: "org".into(),
        anchor_root: anchor,
        kind: ListKind::Org {
            wasm_keys: vec![wasm.to_string()],
        },
    }
}

fn ok(o: &Outcome, what: &str) {
    assert!(o.updated, "{what}: {:?}", o.error);
    assert!(o.error.is_none(), "{what}: {:?}", o.error);
    assert!(!o.expired, "{what}: expired");
}

fn refused(o: &Outcome, what: &str) -> &'static str {
    assert!(!o.updated, "{what}: accepted, must be refused");
    o.error.as_ref().unwrap().code
}

fn versions(o: &Outcome) -> (u64, u64, u64, u64) {
    let v = o.view.as_ref().unwrap();
    (v.root.0, v.timestamp.0, v.snapshot.0, v.targets.0)
}

// ------------------------------------------------------------------ python-tuf

const PT_NOW: &str = "2026-12-07T12:00:00Z";
const PT_WASM: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

fn pt(name: &str) -> BTreeMap<String, Vec<u8>> {
    files(&base().join("python-tuf").join(name))
}

fn pt_refresh(name: &str, cache: &mut Cache) -> Outcome {
    let f = pt(name);
    let cfg = org(f["metadata/1.root.json"].clone(), PT_WASM);
    refresh(&cfg, &mem(&f), cache, at(time(PT_NOW)))
}

#[test]
fn python_tuf_repository_is_accepted() {
    let mut cache = Cache::default();
    let o = pt_refresh("good", &mut cache);
    ok(&o, "good");
    assert_eq!(versions(&o), (2, 2, 2, 2));
    let v = o.view.as_ref().unwrap();
    assert_eq!(v.delegated.keys().collect::<Vec<_>>(), vec!["drones"]);
    for p in [
        "reserved.json",
        "keys/wasm-1.pub",
        "images/ghcr.io/i3cm-org/i3cm-start/0.1.0.json",
        "images/ghcr.io/i3cm-org/i3cm-drone/0.2.0.json",
    ] {
        assert!(v.files.contains_key(p), "{p} missing");
    }
    // The proxy's own check takes the same state.
    let f = pt("good");
    let trusted = TrustedRoot::from_trusted_bytes(&f["metadata/1.root.json"]).unwrap();
    let delegated: BTreeMap<String, &[u8]> =
        [("drones".to_string(), f["metadata/2.drones.json"].as_slice())].into();
    let up = trustcheck::verify_update(
        &trusted,
        0,
        time(PT_NOW),
        &UpdateInput {
            root_chain: vec![&f["metadata/2.root.json"]],
            targets: &f["metadata/2.targets.json"],
            delegated,
            // Key targets are read by the controller only; the proxy takes the rest.
            files: v
                .files
                .iter()
                .filter(|(k, _)| !k.starts_with("keys/"))
                .map(|(k, b)| (k.clone(), b.as_slice()))
                .collect(),
        },
    )
    .unwrap();
    assert_eq!(up.root.version, 2);
}

#[test]
fn python_tuf_older_state_after_newer_is_a_rollback() {
    let mut cache = Cache::default();
    ok(&pt_refresh("old", &mut cache), "old first");
    ok(&pt_refresh("good", &mut cache), "good");
    let o = pt_refresh("old", &mut cache);
    assert_eq!(refused(&o, "old after good"), "trust.rollback");
}

#[test]
fn python_tuf_variants_are_refused() {
    for (name, code) in [
        ("byte-metadata", "trust.signature"),
        ("byte-target", "trust.hash"),
        ("expired", "trust.expired"),
        ("threshold", "trust.signature"),
    ] {
        let mut cache = Cache::default();
        let o = pt_refresh(name, &mut cache);
        assert_eq!(refused(&o, name), code, "{name}: {:?}", o.error);
    }
}

// ------------------------------------------------------------------ X8

const X8_WASM: &str = "5a83cb3b5329d7769b722e2c5e60c1b462a4cc4b3fa53591cd30431c05fc57d0";
const CASES: [&str; 6] = [
    "chain",
    "fresh-client",
    "proxy-update",
    "rollback",
    "root-needs-old-signature",
    "renewal",
];

struct X8 {
    stages: Vec<(String, i64)>,
}

impl X8 {
    fn load() -> X8 {
        let doc: Value =
            serde_json::from_slice(&std::fs::read(base().join("x8.json")).unwrap()).unwrap();
        // The tree x8/ is the one x8.json was written for.
        let mut h = Sha256::new();
        for (p, b) in files(&base().join("x8")) {
            h.update(format!(
                "{p}\0{}\n",
                trustcheck::hex::encode(&Sha256::digest(&b))
            ));
        }
        assert_eq!(
            trustcheck::hex::encode(&h.finalize()),
            doc["tree"].as_str().unwrap(),
            "x8/ differs from x8.json"
        );
        let names: Vec<&str> = doc["cases"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| {
                assert_eq!(v, "passed", "{k}");
                k.as_str()
            })
            .collect();
        let mut want = CASES.to_vec();
        want.sort_unstable();
        assert_eq!(names, want, "x8.json names other cases than this test");
        let files: Vec<&str> = doc["files"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        for f in [
            ".github/workflows/tuf-root.yml",
            ".github/workflows/tuf-publish.yml",
            ".github/workflows/tuf-timestamp.yml",
        ] {
            assert!(files.contains(&f), "x8.json does not pin {f}");
        }
        let stages = doc["stages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| {
                (
                    s["name"].as_str().unwrap().to_string(),
                    time(s["time"].as_str().unwrap()) + 3600,
                )
            })
            .collect();
        X8 { stages }
    }

    fn files(&self, i: usize) -> BTreeMap<String, Vec<u8>> {
        files(&base().join("x8").join(&self.stages[i].0))
    }

    fn root1(&self) -> Vec<u8> {
        self.files(0)["metadata/1.root.json"].clone()
    }

    fn run(&self, i: usize, cache: &mut Cache) -> Outcome {
        self.run_files(&self.files(i), self.stages[i].1, cache)
    }

    fn run_files(&self, f: &BTreeMap<String, Vec<u8>>, now: i64, cache: &mut Cache) -> Outcome {
        refresh(&org(self.root1(), X8_WASM), &mem(f), cache, at(now))
    }
}

fn case_chain(x: &X8) {
    let want = [
        (1, 1, 1, 1),
        (1, 2, 2, 2),
        (1, 3, 2, 2),
        (2, 4, 3, 3),
        (2, 5, 4, 4),
        (2, 6, 5, 5),
    ];
    assert_eq!(x.stages.len(), want.len());
    let mut cache = Cache::default();
    for (i, w) in want.iter().enumerate() {
        let o = x.run(i, &mut cache);
        ok(&o, &x.stages[i].0);
        assert_eq!(versions(&o), *w, "{}", x.stages[i].0);
    }
}

fn case_fresh_client(x: &X8) {
    let mut cache = Cache::default();
    let o = x.run(5, &mut cache);
    ok(&o, "latest stage from root 1");
    assert_eq!(versions(&o).0, 2);
    let v = o.view.unwrap();
    assert_eq!(v.files.len(), 9);
    let start: Value =
        serde_json::from_slice(&v.files["images/ghcr.io/i3cm-org/i3cm-start/0.1.1.json"]).unwrap();
    assert_eq!(start["roles"], serde_json::json!(["start"]));
    assert!(v.files.contains_key("releases/base.json"));
    assert!(v.files.contains_key("reserved.json"));
    assert!(v.files.contains_key("keys/cosign-1.pub"));
}

fn case_proxy_update(x: &X8) {
    let mut cache = Cache::default();
    let o = x.run(5, &mut cache);
    ok(&o, "latest stage");
    let f = x.files(5);
    let targets = format!("metadata/{}.targets.json", versions(&o).3);
    let trusted = TrustedRoot::from_trusted_bytes(&x.root1()).unwrap();
    let v = o.view.unwrap();
    let up = trustcheck::verify_update(
        &trusted,
        0,
        x.stages[5].1,
        &UpdateInput {
            root_chain: vec![&f["metadata/2.root.json"]],
            targets: &f[&targets],
            delegated: BTreeMap::new(),
            // Key targets are read by the controller only; the proxy takes the rest.
            files: v
                .files
                .iter()
                .filter(|(k, _)| !k.starts_with("keys/"))
                .map(|(k, b)| (k.clone(), b.as_slice()))
                .collect(),
        },
    )
    .unwrap();
    assert_eq!(up.root.version, 2);
}

fn case_rollback(x: &X8) {
    let mut cache = Cache::default();
    for i in 0..3 {
        ok(&x.run(i, &mut cache), &x.stages[i].0);
    }
    let o = x.run_files(&x.files(1), x.stages[2].1, &mut cache);
    assert_eq!(refused(&o, "stage 2 after stage 3"), "trust.rollback");
}

fn case_root_needs_old_signature(x: &X8) {
    let mut f = x.files(3);
    let mut doc: Value = serde_json::from_slice(&f["metadata/2.root.json"]).unwrap();
    let new_ids: Vec<Value> = doc["signed"]["roles"]["root"]["keyids"]
        .as_array()
        .unwrap()
        .clone();
    let sigs = doc["signatures"].as_array_mut().unwrap();
    assert_eq!(
        sigs.len(),
        2,
        "root 2 carries the old and the new signature"
    );
    sigs.retain(|s| new_ids.contains(&s["keyid"]));
    assert_eq!(sigs.len(), 1);
    f.insert(
        "metadata/2.root.json".into(),
        serde_json::to_vec(&doc).unwrap(),
    );
    let mut cache = Cache::default();
    let o = x.run_files(&f, x.stages[3].1, &mut cache);
    assert_eq!(refused(&o, "root 2 without the old key"), "trust.signature");
}

fn case_renewal(x: &X8) {
    let mut cache = Cache::default();
    let o = x.run(5, &mut cache);
    ok(&o, "after renewal");
    let now = x.stages[5].1;
    let v = o.view.unwrap();
    const DAY: i64 = 86_400;
    assert!(v.targets.1 - now > 170 * DAY, "targets renewed");
    assert!(v.snapshot.1 - now > 25 * DAY, "snapshot renewed");
    assert!(v.timestamp.1 - now > 6 * DAY, "timestamp renewed");
    // Without the renewal, the previous state would have expired by now.
    let mut old = Cache::default();
    let o = x.run_files(&x.files(4), now, &mut old);
    assert_eq!(
        refused(&o, "stage 5 at the time of stage 6"),
        "trust.expired"
    );
}

#[test]
fn x8_list_made_by_the_signing_tool_of_the_workflows() {
    let x = X8::load();
    for c in CASES {
        match c {
            "chain" => case_chain(&x),
            "fresh-client" => case_fresh_client(&x),
            "proxy-update" => case_proxy_update(&x),
            "rollback" => case_rollback(&x),
            "root-needs-old-signature" => case_root_needs_old_signature(&x),
            "renewal" => case_renewal(&x),
            _ => unreachable!(),
        }
        println!("x8 {c}: passed");
    }
}

// ------------------------------------------------------------------ entries, tool and proxy

/// What the proxy does with the files of a state: read each strictly, image names in
/// canonical form, every release against the others, serials unique.
fn proxy_reads(files: &BTreeMap<String, Vec<u8>>) -> Result<(), String> {
    use trustcheck::files::{check_release, check_serials, parse_target_file, TargetFile};
    let mut parsed = BTreeMap::new();
    for (path, bytes) in files {
        // Key targets are read by the controller only.
        if path.starts_with("keys/") {
            continue;
        }
        let f = parse_target_file(path, bytes).map_err(|e| format!("{}: {}", e.code, e.detail))?;
        if let TargetFile::Image(t) = &f {
            if policy::image::canonical_name(&t.name).ok().as_deref() != Some(t.name.as_str()) {
                return Err(format!(
                    "{path}: {:?} is not a canonical image name",
                    t.name
                ));
            }
        }
        parsed.insert(path.clone(), f);
    }
    for (path, f) in &parsed {
        if let TargetFile::Release(r) = f {
            check_release(path, r, &parsed).map_err(|e| e.detail)?;
        }
    }
    check_serials(parsed.iter().filter_map(|(p, f)| match f {
        TargetFile::Release(r) => Some((p.as_str(), r.serial)),
        _ => None,
    }))
    .map_err(|e| e.detail)
}

#[test]
fn entries_are_read_alike_by_the_list_and_the_proxy() {
    let doc: Value =
        serde_json::from_slice(&std::fs::read(base().join("entries.json")).unwrap()).unwrap();
    let x8: Value =
        serde_json::from_slice(&std::fs::read(base().join("x8.json")).unwrap()).unwrap();
    assert_eq!(
        doc["tool"], x8["files"]["tools/tufrepo.py"],
        "entries.json and x8.json were made with different signing tools"
    );
    let cases = doc["cases"].as_array().unwrap();
    let mut seen = BTreeMap::new();
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let expect = c["expect"].as_str().unwrap();
        let files: BTreeMap<String, Vec<u8>> = c["files"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().as_bytes().to_vec()))
            .collect();
        let got = proxy_reads(&files);
        match expect {
            // the tool accepts, so must the proxy; "tool-only": the tool is stricter on purpose
            "accept" | "tool-only" => assert!(got.is_ok(), "{name}: the proxy refuses {got:?}"),
            "both" => assert!(got.is_err(), "{name}: the tool refuses, the proxy accepts"),
            other => panic!("{name}: unknown expectation {other}"),
        }
        *seen.entry(expect).or_insert(0) += 1;
    }
    for k in ["accept", "both", "tool-only"] {
        assert!(seen.get(k).copied().unwrap_or(0) > 0, "no case {k}");
    }
}

// ------------------------------------------------------------------ built-in anchor

#[test]
fn built_in_root_is_version_1_of_the_list_and_signs_itself() {
    let root = std::fs::read(base().join("../trust/root.json")).unwrap();
    let r = TrustedRoot::from_trusted_bytes(&root).unwrap();
    assert_eq!(r.version, 1);
    // from_trusted_bytes checks the signature of the root by its own root key: without it, or
    // with one changed byte in it, the root is refused.
    let mut doc: Value = serde_json::from_slice(&root).unwrap();
    let sig = doc["signatures"][0]["sig"].as_str().unwrap().to_string();
    let flipped = format!(
        "{}{}",
        if sig.starts_with('0') { '1' } else { '0' },
        &sig[1..]
    );
    doc["signatures"][0]["sig"] = Value::String(flipped);
    assert!(TrustedRoot::from_trusted_bytes(&serde_json::to_vec(&doc).unwrap()).is_err());
    doc["signatures"] = serde_json::json!([]);
    assert!(TrustedRoot::from_trusted_bytes(&serde_json::to_vec(&doc).unwrap()).is_err());
    let wasm = std::fs::read_to_string(base().join("../trust/wasm-keys")).unwrap();
    assert!(wasm.lines().any(|l| l == X8_WASM));
    let registries = std::fs::read_to_string(base().join("../trust/registries")).unwrap();
    assert!(registries.lines().any(|l| l == "ghcr.io/i3cm-org/"));
}

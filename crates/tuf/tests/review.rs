//! Key rotation, hash mismatches, bounds, deadline, the proxy's view and the trust update
//! of a list of one's own run through the proxy's own verification.

mod common;

use common::*;
use serde_json::json;
use std::collections::BTreeMap;
use std::time::Duration;
use trustcheck::testing::{envelope, image_file, timestamp_signed};
use tuf::lists::{load_list, save_list, select_files, ListFile, OrgNames};
use tuf::proxy::{check_update_answer, ProxyTrust};
use tuf::transport::{check_resolved, classify_status, host_port, FetchError};
use tuf::{format_time, refresh, trust_update_body, Cache, Fetch};

#[test]
fn timestamp_key_rotation_resets_its_floor() {
    let mut repo = TestRepo::org();
    repo.timestamp_version = 5;
    repo.publish();
    let cfg = org_config(repo.root1());
    let mut cache = Cache::default();
    assert!(refresh(&cfg, &repo.mem, &mut cache, at(now())).updated);
    // Without a new key, a lower timestamp version is a rollback.
    repo.timestamp_version = 1;
    repo.publish();
    let o = refresh(&cfg, &repo.mem, &mut cache, at(now() + 60));
    assert_eq!(o.error.unwrap().code, "trust.rollback");
    // A new root with a new timestamp key: the count may start again.
    repo.timestamp_key = key(44);
    let rk = repo.root_key.clone();
    repo.push_root(now() + 365 * DAY, &[&rk]);
    repo.publish();
    let o = refresh(&cfg, &repo.mem, &mut cache, at(now() + 120));
    assert!(o.updated, "{:?}", o.error);
    assert_eq!(o.view.unwrap().timestamp.0, 1);
}

#[test]
fn snapshot_key_rotation_keeps_the_floor_of_delegated_roles() {
    let mut repo = TestRepo::org();
    let path = "images/ghcr.io/i3cm-org/i3cm-kernel/0.3.0.json".to_string();
    let mut dfiles = BTreeMap::new();
    dfiles.insert(
        path.clone(),
        image_file(
            "ghcr.io/i3cm-org/i3cm-kernel",
            "0.3.0",
            &digest(0xcd),
            &["kernel"],
            "own",
        ),
    );
    repo.delegation = Some(Delegation {
        name: "images".into(),
        key: key(7),
        paths: vec!["images/*/*/*/*".into()],
        version: 3,
        expires: now() + 90 * DAY,
        files: dfiles,
    });
    repo.snapshot_version = 4;
    repo.timestamp_version = 4;
    repo.publish();
    let cfg = org_config(repo.root1());
    let mut cache = Cache::default();
    assert!(refresh(&cfg, &repo.mem, &mut cache, at(now())).updated);
    // New snapshot key: the snapshot may count from 1 again, but the delegated role may not
    // go back from 3 to 2.
    repo.snapshot_key = key(45);
    let rk = repo.root_key.clone();
    repo.push_root(now() + 365 * DAY, &[&rk]);
    repo.snapshot_version = 1;
    repo.timestamp_version = 5;
    repo.delegation.as_mut().unwrap().version = 2;
    repo.publish();
    let o = refresh(&cfg, &repo.mem, &mut cache, at(now() + 60));
    assert_eq!(o.error.unwrap().code, "trust.rollback");
    // With the delegated role at 3 it goes through.
    repo.delegation.as_mut().unwrap().version = 3;
    repo.timestamp_version = 6;
    repo.publish();
    let o = refresh(&cfg, &repo.mem, &mut cache, at(now() + 120));
    assert!(o.updated, "{:?}", o.error);
    assert_eq!(o.view.unwrap().snapshot.0, 1);
}

#[test]
fn snapshot_must_match_timestamp() {
    let mut repo = TestRepo::org();
    repo.publish();
    let mut forged = repo
        .mem
        .get("metadata/1.snapshot.json", 1 << 20, Duration::from_secs(1));
    let b = forged.as_mut().unwrap();
    b.push(b' ');
    repo.mem.put("metadata/1.snapshot.json", b.clone());
    let o = refresh(
        &org_config(repo.root1()),
        &repo.mem,
        &mut Cache::default(),
        at(now()),
    );
    let e = o.error.unwrap();
    assert!(
        matches!(e.code, "trust.length" | "trust.hash" | "trust.too_large"),
        "{e:?}"
    );
}

/// Re-signs the snapshot with length and hash of `targets.json` and a new timestamp.
fn snapshot_with_hashes(repo: &TestRepo, targets_meta: serde_json::Value) {
    let snap = envelope(
        &json!({
            "_type": "snapshot", "spec_version": "1.0.31", "version": repo.snapshot_version,
            "expires": format_time(repo.snapshot_expires),
            "meta": {"targets.json": targets_meta}
        }),
        &[&repo.snapshot_key],
    );
    repo.mem.put(
        &format!("metadata/{}.snapshot.json", repo.snapshot_version),
        snap.clone(),
    );
    let ts = envelope(
        &timestamp_signed(
            repo.timestamp_version,
            &format_time(repo.timestamp_expires),
            repo.snapshot_version,
            &snap,
        ),
        &[&repo.timestamp_key],
    );
    repo.mem.put("metadata/timestamp.json", ts);
}

#[test]
fn targets_must_match_length_and_hash_in_snapshot() {
    let mut repo = TestRepo::org();
    repo.publish();
    let targets = repo
        .mem
        .get("metadata/1.targets.json", 1 << 22, Duration::from_secs(1))
        .unwrap();
    let e = trustcheck::testing::target_entry(&targets);
    let cfg = org_config(repo.root1());
    // Correct length and hash: accepted.
    snapshot_with_hashes(
        &repo,
        json!({"version": 1, "length": e["length"], "hashes": e["hashes"]}),
    );
    assert!(refresh(&cfg, &repo.mem, &mut Cache::default(), at(now())).updated);
    // Wrong length.
    snapshot_with_hashes(
        &repo,
        json!({"version": 1, "length": 5, "hashes": e["hashes"]}),
    );
    let o = refresh(&cfg, &repo.mem, &mut Cache::default(), at(now()));
    assert!(matches!(
        o.error.unwrap().code,
        "trust.length" | "trust.too_large"
    ));
    // Wrong hash.
    snapshot_with_hashes(
        &repo,
        json!({"version": 1, "length": e["length"], "hashes": {"sha256": "00".repeat(32)}}),
    );
    let o = refresh(&cfg, &repo.mem, &mut Cache::default(), at(now()));
    assert_eq!(o.error.unwrap().code, "trust.hash");
}

#[test]
fn delegated_role_missing_from_snapshot() {
    let mut repo = TestRepo::org();
    repo.delegation = Some(Delegation {
        name: "images".into(),
        key: key(7),
        paths: vec!["images/*/*/*/*".into()],
        version: 1,
        expires: now() + 90 * DAY,
        files: BTreeMap::new(),
    });
    repo.publish();
    // A snapshot naming only targets.json.
    snapshot_with_hashes(&repo, json!({"version": 1}));
    let o = refresh(
        &org_config(repo.root1()),
        &repo.mem,
        &mut Cache::default(),
        at(now()),
    );
    assert_eq!(o.error.unwrap().code, "trust.invalid");
}

#[test]
fn a_new_root_is_kept_when_a_later_step_fails() {
    let mut repo = TestRepo::org();
    repo.publish();
    let cfg = org_config(repo.root1());
    let mut cache = Cache::default();
    refresh(&cfg, &repo.mem, &mut cache, at(now()));
    let rk = repo.root_key.clone();
    repo.push_root(now() + 365 * DAY, &[&rk]);
    repo.publish();
    repo.mem.remove("metadata/timestamp.json");
    let o = refresh(&cfg, &repo.mem, &mut cache, at(now() + 60));
    assert_eq!(o.error.unwrap().code, "list.unreachable");
    assert!(cache.roots.contains_key(&2));
    // The old state still verifies under the new root (same keys).
    assert!(!o.expired);
}

#[test]
fn too_many_or_too_large_target_files_are_refused_before_fetching() {
    let mut repo = TestRepo::org();
    for i in 0..4100 {
        repo.files
            .insert(format!("modules/base-m{i}/1.0.0.json"), b"{}".to_vec());
    }
    repo.publish();
    repo.mem.take_log();
    let o = refresh(
        &org_config(repo.root1()),
        &repo.mem,
        &mut Cache::default(),
        at(now()),
    );
    assert_eq!(o.error.unwrap().code, "trust.too_large");
    assert!(repo
        .mem
        .take_log()
        .iter()
        .all(|p| !p.starts_with("targets/")));

    let mut repo = TestRepo::org();
    let big = vec![b' '; 1024 * 1024];
    for i in 0..17 {
        repo.files
            .insert(format!("modules/base-b{i}/1.0.0.json"), big.clone());
    }
    repo.publish();
    repo.mem.take_log();
    let o = refresh(
        &org_config(repo.root1()),
        &repo.mem,
        &mut Cache::default(),
        at(now()),
    );
    assert_eq!(o.error.unwrap().code, "trust.too_large");
    assert!(repo
        .mem
        .take_log()
        .iter()
        .all(|p| !p.starts_with("targets/")));
}

struct Slow<'a>(&'a tuf::MemoryRepo);

impl Fetch for Slow<'_> {
    fn get(&self, path: &str, limit: u64, timeout: Duration) -> Result<Vec<u8>, FetchError> {
        assert!(timeout <= Duration::from_secs(60));
        std::thread::sleep(Duration::from_millis(30));
        self.0.get(path, limit, timeout)
    }
}

#[test]
fn a_run_has_an_overall_deadline() {
    let mut repo = TestRepo::org();
    repo.publish();
    let o = tuf::client::refresh_within(
        &org_config(repo.root1()),
        &Slow(&repo.mem),
        &mut Cache::default(),
        at(now()),
        Duration::from_millis(50),
    );
    let e = o.error.unwrap();
    assert_eq!(e.code, "list.unreachable");
    assert!(e.detail.contains("used up"), "{}", e.detail);
}

#[test]
fn cache_save_recovers_from_a_crash_between_renames() {
    let mut repo = TestRepo::org();
    repo.publish();
    let mut cache = Cache::default();
    refresh(&org_config(repo.root1()), &repo.mem, &mut cache, at(now()));
    let dir = temp_dir("crash");
    cache.save(&dir).unwrap();
    std::fs::rename(dir.join("state"), dir.join("state.old")).unwrap();
    // A garbage state.new from the crashed save is also there.
    std::fs::create_dir(dir.join("state.new")).unwrap();
    let mut next = cache.clone();
    next.proxy_root_version = Some(9);
    next.save(&dir).unwrap();
    assert!(!dir.join("state.old").exists() && !dir.join("state.new").exists());
    assert_eq!(Cache::load(&dir).unwrap(), next);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn proxy_answers() {
    let t = ProxyTrust::parse(
        br#"{"highestTime":"2026-12-05T12:00:00Z","lists":{"org":{"rootVersion":3,"targetsVersion":88,"targetsExpires":"2027-06-01T00:00:00Z"}}}"#,
    )
    .unwrap();
    assert_eq!(t.root_version("org").unwrap(), 3);
    assert_eq!(
        t.root_version("acme").unwrap_err().code,
        "trust.unknown_list"
    );
    assert!(ProxyTrust::parse(br#"{"highestTime":"x","lists":{}}"#).is_err());
    assert!(
        ProxyTrust::parse(br#"{"highestTime":"2026-12-05T12:00:00Z","lists":{},"root":"x"}"#)
            .is_err()
    );

    let mut repo = TestRepo::org();
    repo.publish();
    let view = refresh(
        &org_config(repo.root1()),
        &repo.mem,
        &mut Cache::default(),
        at(now()),
    )
    .view
    .unwrap();
    let ok = br#"{"list":"org","rootVersion":1,"targetsVersion":1,"images":2,"packages":2,"dropped":[]}"#;
    check_update_answer("org", &view, ok).unwrap();
    let other = br#"{"list":"org","rootVersion":1,"targetsVersion":2,"images":2,"packages":2,"dropped":[]}"#;
    assert_eq!(
        check_update_answer("org", &view, other).unwrap_err().code,
        "trust.version_mismatch"
    );
}

#[test]
fn list_directory_keeps_a_copy_of_the_root() {
    let root = TestRepo::org().root1();
    let list = ListFile {
        format: 1,
        name: "acme".into(),
        url: "https://lists.acme.example/tuf/".into(),
        registries: vec!["registry.acme.example/i3cm/".into()],
        module_prefix: "acme-".into(),
        module_keys: vec![],
        root_sha256: trustcheck::testing::target_entry(&root)["hashes"]["sha256"]
            .as_str()
            .unwrap()
            .into(),
        pending: true,
        added: "2026-12-05T12:00:00Z".into(),
        confirmed: None,
    };
    let dir = temp_dir("listdir");
    save_list(&dir, &list, &root).unwrap();
    let (l, r) = load_list(&dir).unwrap();
    assert_eq!((l, r), (list.clone(), root.clone()));
    assert!(save_list(&dir, &list, b"other").is_err());
    std::fs::write(dir.join("root.json"), b"other").unwrap();
    assert_eq!(load_list(&dir).unwrap_err().code, "cache.invalid");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn transport_rules() {
    assert!(check_resolved("x.example", &[]).is_err());
    assert!(check_resolved("x.example", &["8.8.8.8:443".parse().unwrap()]).is_ok());
    assert!(check_resolved(
        "x.example",
        &[
            "8.8.8.8:443".parse().unwrap(),
            "127.0.0.1:443".parse().unwrap()
        ]
    )
    .is_err());
    assert!(check_resolved("x.example", &["[::ffff:192.168.0.1]:443".parse().unwrap()]).is_err());
    assert_eq!(classify_status("p", 200), Ok(()));
    assert_eq!(classify_status("p", 404), Err(FetchError::NotFound));
    for s in [301, 302, 307, 308, 500, 403] {
        assert!(matches!(
            classify_status("p", s),
            Err(FetchError::Failed(_))
        ));
    }
    assert_eq!(
        host_port("https://lists.acme.example:8443/tuf/").unwrap(),
        ("lists.acme.example".to_string(), 8443)
    );
    assert!(host_port("https://lists.acme.example:+443/tuf/").is_err());
    assert!(host_port("http://lists.acme.example/").is_err());
}

/// A proxy state that trusts the list of i3cm-org (the test repository) and the list `acme`.
fn proxy_state(org_root: &[u8], acme_root: &[u8]) -> policy::ProxyState {
    use policy::state::*;
    let lt = |r: &[u8], mp: Option<&str>| ListTrust {
        root: trustcheck::TrustedRoot::from_trusted_bytes(r).unwrap(),
        targets_version: 0,
        targets_expires: 0,
        module_prefix: mp.map(str::to_string),
    };
    let mut lists = BTreeMap::new();
    lists.insert("org".to_string(), lt(org_root, None));
    lists.insert("acme".to_string(), lt(acme_root, Some("acme-")));
    ProxyState {
        instance: policy::names::InstanceName::new("i3cm").unwrap(),
        host_id: None,
        modes: vec![Mode::Single],
        development: false,
        ready: false,
        port: 8090,
        http_port: 80,
        https_port: 443,
        public_name: None,
        behind_proxy: false,
        persons: vec![],
        invite_once: vec![],
        registries: vec![
            TrustedRegistry {
                prefix: "ghcr.io/i3cm-org/".into(),
                source: Source::Org,
            },
            TrustedRegistry {
                prefix: "registry.acme.example/i3cm/".into(),
                source: Source::List("acme".into()),
            },
        ],
        lists,
        images: vec![],
        packages: vec![],
        pulled_digests: vec![],
        module_prefixes: vec![ModulePrefix {
            prefix: "acme-".into(),
            source: Source::List("acme".into()),
        }],
        host_routes: vec![],
        dev_packages: vec![],
        backup_open: None,
        release_images: None,
        runtime: RuntimeKind::Podman,
        userns_blocks: true,
        block_limit: 4,
        deployments: vec![],
        features: Features::default(),
        now: now(),
        highest_time: now(),
        manifest_facts: None,
    }
}

#[test]
fn non_canonical_entries_are_dropped_and_the_rest_reaches_the_proxy() {
    let mut files = BTreeMap::new();
    files.insert(
        "images/registry.acme.example/i3cm/mailer/1.0.0.json".to_string(),
        image_file(
            "registry.acme.example/i3cm/mailer",
            "1.0.0",
            &digest(0x11),
            &["drone"],
            "own",
        ),
    );
    // Upper case: the proxy would refuse the whole update for it.
    files.insert(
        "images/registry.acme.example/i3cm/Mailer/1.0.0.json".to_string(),
        image_file(
            "registry.acme.example/i3cm/Mailer",
            "1.0.0",
            &digest(0x12),
            &["drone"],
            "own",
        ),
    );
    files.insert(
        "modules/acme-mail/1.0.0.json".to_string(),
        b"{\"format\":1,\"kind\":\"module\"}".to_vec(),
    );
    let mut repo = TestRepo::new(files, now() + 365 * DAY);
    repo.root_key = key(31);
    repo.roots.clear();
    let signed = repo.root_doc(1, now() + 365 * DAY);
    repo.roots.push(envelope(&signed, &[&repo.root_key]));
    repo.publish();
    let list = ListFile {
        format: 1,
        name: "acme".into(),
        url: "https://lists.acme.example/tuf/".into(),
        registries: vec!["registry.acme.example/i3cm/".into()],
        module_prefix: "acme-".into(),
        module_keys: vec![],
        root_sha256: String::new(),
        pending: false,
        added: "2026-12-05T12:00:00Z".into(),
        confirmed: Some("2026-12-05T12:00:00Z".into()),
    };
    let cfg = tuf::ListConfig {
        short: "acme".into(),
        anchor_root: repo.root1(),
        kind: tuf::ListKind::Own(list.clone()),
    };
    let mut cache = Cache::default();
    let view = refresh(&cfg, &repo.mem, &mut cache, at(now()))
        .view
        .unwrap();
    let org = OrgNames::default();
    let (_, dropped) = select_files("acme", Some(&list), &view, &org);
    let mut codes: Vec<&str> = dropped.iter().map(|d| d.code).collect();
    codes.sort();
    assert_eq!(codes, ["list.invalid_entry", "list.invalid_entry"]);
    let (body, _) = trust_update_body("acme", Some(&list), &cache, &view, &org, 1).unwrap();
    // The proxy's own verification takes the rest.
    let state = proxy_state(&TestRepo::org().root1(), &repo.root1());
    let u = policy::trust::check_trust_update(&state, &body).unwrap();
    assert_eq!(u.images.len(), 1);
    assert_eq!(u.images[0].name, "registry.acme.example/i3cm/mailer");
    assert!(u.dropped.is_empty());
    // Sent as is, the upper-case entry makes the proxy refuse everything.
    let mut v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let p = "images/registry.acme.example/i3cm/Mailer/1.0.0.json";
    v["files"][p] = json!(String::from_utf8(view.files[p].clone()).unwrap());
    let raw = serde_json::to_vec(&v).unwrap();
    assert!(policy::trust::check_trust_update(&state, &raw).is_err());
}

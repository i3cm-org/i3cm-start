mod common;

use common::*;
use std::collections::BTreeMap;
use trustcheck::testing::envelope;
use tuf::lists::OrgNames;
use tuf::{refresh, trust_update_body, Cache};

#[test]
fn first_fetch_verifies_everything_and_reports_fresh() {
    let mut repo = TestRepo::org();
    repo.publish();
    let mut cache = Cache::default();
    let o = refresh(&org_config(repo.root1()), &repo.mem, &mut cache, at(now()));
    assert!(o.updated, "{:?}", o.error);
    assert!(!o.expired && o.may_fetch());
    assert!(codes(&o).is_empty(), "{:?}", o.reports);
    let v = o.view.unwrap();
    assert_eq!(v.files.len(), 4);
    assert_eq!(
        (v.root.0, v.timestamp.0, v.snapshot.0, v.targets.0),
        (1, 1, 1, 1)
    );
    assert_eq!(cache.last_success, Some(now()));
}

#[test]
fn second_run_fetches_only_root_probe_and_timestamp() {
    let mut repo = TestRepo::org();
    repo.publish();
    let mut cache = Cache::default();
    let cfg = org_config(repo.root1());
    assert!(refresh(&cfg, &repo.mem, &mut cache, at(now())).updated);
    repo.mem.take_log();
    let o = refresh(&cfg, &repo.mem, &mut cache, at(now() + 3600));
    assert!(o.updated);
    assert_eq!(
        repo.mem.take_log(),
        vec!["metadata/2.root.json", "metadata/timestamp.json"]
    );
}

#[test]
fn cache_survives_save_and_load() {
    let mut repo = TestRepo::org();
    repo.publish();
    let cfg = org_config(repo.root1());
    let mut cache = Cache::default();
    assert!(refresh(&cfg, &repo.mem, &mut cache, at(now())).updated);
    cache.proxy_root_version = Some(1);
    let dir = temp_dir("cache");
    cache.save(&dir).unwrap();
    cache.save(&dir).unwrap();
    let loaded = Cache::load(&dir).unwrap();
    assert_eq!(loaded, cache);
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(dir.join("state"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
    // A crash between the two renames leaves `state.old`.
    std::fs::rename(dir.join("state"), dir.join("state.old")).unwrap();
    assert_eq!(Cache::load(&dir).unwrap(), cache);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn body_is_exactly_what_the_proxy_verifies() {
    let mut repo = TestRepo::org();
    repo.publish();
    let mut cache = Cache::default();
    let o = refresh(&org_config(repo.root1()), &repo.mem, &mut cache, at(now()));
    let view = o.view.unwrap();
    let (body, dropped) =
        trust_update_body("org", None, &cache, &view, &OrgNames::default(), 1).unwrap();
    assert!(dropped.is_empty());
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
    assert_eq!(
        keys,
        ["delegated", "files", "format", "list", "root", "targets"]
    );
    assert_eq!(v["format"], 1);
    assert_eq!(v["list"], "org");
    assert_eq!(v["root"].as_array().unwrap().len(), 0);
    let files = v["files"].as_object().unwrap();
    // keys/ never goes to the proxy.
    assert!(files.keys().all(|k| !k.starts_with("keys/")));
    assert!(files.contains_key("reserved.json"));
    // The documents are the exact bytes of the files.
    assert_eq!(
        v["targets"].as_str().unwrap().as_bytes(),
        cache.targets.as_ref().unwrap().as_slice()
    );
    let input = trustcheck::UpdateInput {
        root_chain: vec![],
        targets: v["targets"].as_str().unwrap().as_bytes(),
        delegated: BTreeMap::new(),
        files: files
            .iter()
            .map(|(k, s)| (k.clone(), s.as_str().unwrap().as_bytes()))
            .collect(),
    };
    let anchor = trustcheck::TrustedRoot::from_trusted_bytes(&repo.root1()).unwrap();
    let verified = trustcheck::verify_update(&anchor, 1, now(), &input).unwrap();
    assert_eq!(verified.files.len(), 3);
    assert_eq!(
        verified.missing.into_iter().collect::<Vec<_>>(),
        ["keys/wasm-1.pub"]
    );
}

#[test]
fn root_rotation_over_two_versions_with_next_key() {
    let mut repo = TestRepo::org();
    repo.publish();
    let cfg = org_config(repo.root1());
    let mut cache = Cache::default();
    assert!(refresh(&cfg, &repo.mem, &mut cache, at(now())).updated);
    // Version 2: the new root key, signed by the old and the new one.
    let old = repo.root_key.clone();
    repo.root_key = key(9);
    let next = repo.root_key.clone();
    repo.push_root(now() + 365 * DAY, &[&old, &next]);
    // Version 3: signed by the new key alone.
    repo.push_root(now() + 365 * DAY, &[&next]);
    repo.timestamp_version += 1;
    repo.publish();
    let o = refresh(&cfg, &repo.mem, &mut cache, at(now() + 60));
    assert!(o.updated, "{:?}", o.error);
    let view = o.view.unwrap();
    assert_eq!(view.root.0, 3);
    let (body, _) = trust_update_body("org", None, &cache, &view, &OrgNames::default(), 1).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let chain: Vec<&[u8]> = v["root"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().as_bytes())
        .collect();
    assert_eq!(chain.len(), 2);
    let anchor = trustcheck::TrustedRoot::from_trusted_bytes(&repo.root1()).unwrap();
    assert_eq!(
        trustcheck::metadata::update_root(&anchor, &chain, now())
            .unwrap()
            .version,
        3
    );
    // The proxy already at 2: only version 3 goes.
    let (body, _) = trust_update_body("org", None, &cache, &view, &OrgNames::default(), 2).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["root"].as_array().unwrap().len(), 1);
}

#[test]
fn root_signed_only_by_new_key_is_refused() {
    let mut repo = TestRepo::org();
    repo.publish();
    let cfg = org_config(repo.root1());
    let mut cache = Cache::default();
    refresh(&cfg, &repo.mem, &mut cache, at(now()));
    repo.root_key = key(9);
    let next = repo.root_key.clone();
    repo.push_root(now() + 365 * DAY, &[&next]);
    repo.publish();
    let o = refresh(&cfg, &repo.mem, &mut cache, at(now() + 60));
    assert_eq!(o.error.unwrap().code, "trust.signature");
    assert_eq!(o.view.unwrap().root.0, 1);
    assert!(!o.expired);
}

#[test]
fn delegation_of_images_to_a_second_role() {
    let mut repo = TestRepo::org();
    let path = "images/ghcr.io/i3cm-org/i3cm-kernel/0.3.0.json".to_string();
    let mut dfiles = BTreeMap::new();
    dfiles.insert(
        path.clone(),
        trustcheck::testing::image_file(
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
        version: 1,
        expires: now() + 90 * DAY,
        files: dfiles,
    });
    repo.publish();
    let cfg = org_config(repo.root1());
    let mut cache = Cache::default();
    let o = refresh(&cfg, &repo.mem, &mut cache, at(now()));
    assert!(o.updated, "{:?}", o.error);
    let view = o.view.unwrap();
    assert!(view.files.contains_key(&path));
    assert_eq!(view.delegated["images"].0, 1);
    let (body, _) = trust_update_body("org", None, &cache, &view, &OrgNames::default(), 1).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(v["delegated"]["images"].is_string());
    assert!(v["files"][&path].is_string());

    // The delegated role going back a version is a rollback.
    let d = repo.delegation.as_mut().unwrap();
    d.version = 2;
    repo.snapshot_version += 1;
    repo.timestamp_version += 1;
    repo.publish();
    assert!(refresh(&cfg, &repo.mem, &mut cache, at(now() + 60)).updated);
    repo.delegation.as_mut().unwrap().version = 1;
    repo.snapshot_version += 1;
    repo.timestamp_version += 1;
    repo.publish();
    let o = refresh(&cfg, &repo.mem, &mut cache, at(now() + 120));
    assert_eq!(o.error.unwrap().code, "trust.rollback");
    // The snapshot leaving out the delegated role is a rollback, too.
    repo.delegation = None;
    repo.snapshot_version += 1;
    repo.timestamp_version += 1;
    repo.publish();
    let o = refresh(&cfg, &repo.mem, &mut cache, at(now() + 180));
    assert_eq!(o.error.unwrap().code, "trust.rollback");
}

#[test]
fn rollback_of_timestamp_snapshot_and_targets() {
    let mut repo = TestRepo::org();
    repo.targets_version = 5;
    repo.snapshot_version = 5;
    repo.timestamp_version = 5;
    repo.publish();
    let cfg = org_config(repo.root1());
    let mut cache = Cache::default();
    assert!(refresh(&cfg, &repo.mem, &mut cache, at(now())).updated);

    // An older timestamp.
    repo.timestamp_version = 4;
    repo.publish();
    let o = refresh(&cfg, &repo.mem, &mut cache, at(now() + 60));
    assert_eq!(o.error.unwrap().code, "trust.rollback");

    // A newer timestamp naming an older snapshot.
    repo.timestamp_version = 6;
    repo.snapshot_version = 4;
    repo.publish();
    let o = refresh(&cfg, &repo.mem, &mut cache, at(now() + 60));
    assert_eq!(o.error.unwrap().code, "trust.rollback");

    // A newer snapshot naming older targets.
    repo.snapshot_version = 6;
    repo.targets_version = 4;
    repo.publish();
    let o = refresh(&cfg, &repo.mem, &mut cache, at(now() + 60));
    assert_eq!(o.error.unwrap().code, "trust.rollback");
    // The trusted state stays.
    let v = o.view.unwrap();
    assert_eq!((v.timestamp.0, v.snapshot.0, v.targets.0), (5, 5, 5));
    assert!(!o.expired);
}

#[test]
fn same_timestamp_version_keeps_the_trusted_one() {
    let mut repo = TestRepo::org();
    repo.publish();
    let cfg = org_config(repo.root1());
    let mut cache = Cache::default();
    refresh(&cfg, &repo.mem, &mut cache, at(now()));
    let before = cache.timestamp.clone();
    repo.timestamp_expires += 3600;
    repo.publish();
    let o = refresh(&cfg, &repo.mem, &mut cache, at(now() + 60));
    assert!(o.updated);
    assert_eq!(cache.timestamp, before);
}

#[test]
fn freeze_expired_timestamp_from_the_repository_is_refused() {
    let mut repo = TestRepo::org();
    repo.publish();
    let cfg = org_config(repo.root1());
    let mut cache = Cache::default();
    refresh(&cfg, &repo.mem, &mut cache, at(now()));
    // The repository keeps serving the same timestamp; eight days later it has expired.
    let o = refresh(&cfg, &repo.mem, &mut cache, at(now() + 8 * DAY));
    assert_eq!(o.error.as_ref().unwrap().code, "trust.expired");
    assert!(o.expired && !o.may_fetch());
    assert!(codes(&o).contains(&"list.expired"));
}

#[test]
fn expired_timestamp_without_network_then_with_network() {
    let mut repo = TestRepo::org();
    repo.publish();
    let cfg = org_config(repo.root1());
    let mut cache = Cache::default();
    refresh(&cfg, &repo.mem, &mut cache, at(now()));
    let later = now() + 8 * DAY;
    repo.mem.set_offline(true);
    let o = refresh(&cfg, &repo.mem, &mut cache, at(later));
    assert_eq!(o.error.as_ref().unwrap().code, "list.unreachable");
    assert!(o.expired);
    assert!(codes(&o).contains(&"list.expired"));
    // The daily workflow signed a new timestamp meanwhile; the network is back.
    repo.timestamp_version += 1;
    repo.timestamp_expires = later + 7 * DAY;
    repo.publish();
    repo.mem.set_offline(false);
    let o = refresh(&cfg, &repo.mem, &mut cache, at(later));
    assert!(o.updated && !o.expired, "{:?}", o.error);
    assert!(!codes(&o).contains(&"list.expired"));
}

#[test]
fn thirty_one_days_without_publication() {
    let mut repo = TestRepo::org();
    repo.publish();
    let cfg = org_config(repo.root1());
    let mut cache = Cache::default();
    refresh(&cfg, &repo.mem, &mut cache, at(now()));
    let later = now() + 31 * DAY;
    // Only timestamps were signed: the snapshot has expired.
    repo.timestamp_version += 1;
    repo.timestamp_expires = later + 7 * DAY;
    repo.publish();
    let o = refresh(&cfg, &repo.mem, &mut cache, at(later));
    assert_eq!(o.error.unwrap().code, "trust.expired");
    assert!(o.expired);
    // The daily workflow renewed the snapshot as well.
    repo.snapshot_version += 1;
    repo.snapshot_expires = later + 30 * DAY;
    repo.timestamp_version += 1;
    repo.publish();
    let o = refresh(&cfg, &repo.mem, &mut cache, at(later));
    assert!(o.updated && !o.expired, "{:?}", o.error);
}

#[test]
fn clock_set_back_fetches_nothing() {
    let mut repo = TestRepo::org();
    repo.publish();
    let cfg = org_config(repo.root1());
    let mut cache = Cache::default();
    refresh(&cfg, &repo.mem, &mut cache, at(now()));
    repo.mem.take_log();
    let clock = tuf::clock::check(now() - 2 * DAY, Some(now()));
    let o = refresh(&cfg, &repo.mem, &mut cache, clock);
    assert!(o.clock_backwards && !o.may_fetch());
    assert!(codes(&o).contains(&"clock.backwards"));
    assert!(repo.mem.take_log().is_empty());
    assert!(o.view.is_some());
}

#[test]
fn stored_root_with_same_version_and_other_content_is_replaced() {
    let mut repo = TestRepo::org();
    repo.publish();
    let other = envelope(&repo.root_doc(1, now() + 100 * DAY), &[&repo.root_key]);
    let mut cache = Cache::default();
    cache.roots.insert(1, other);
    let o = refresh(&org_config(repo.root1()), &repo.mem, &mut cache, at(now()));
    assert!(o.updated);
    assert!(codes(&o).contains(&"list.root_replaced"));
    assert_eq!(cache.roots[&1], repo.root1());
}

#[test]
fn volume_with_older_root_than_the_image() {
    let mut repo = TestRepo::org();
    repo.push_root(now() + 365 * DAY, &[&repo.root_key.clone()]);
    repo.publish();
    let mut cache = Cache::default();
    cache.roots.insert(1, repo.root1());
    let anchor = repo.roots[1].clone();
    let o = refresh(
        &org_config(anchor.clone()),
        &repo.mem,
        &mut cache,
        at(now()),
    );
    assert!(o.updated, "{:?}", o.error);
    assert_eq!(o.view.as_ref().unwrap().root.0, 2);
    assert!(!cache.roots.contains_key(&1));
    assert!(!codes(&o).contains(&"list.root_replaced"));
}

#[test]
fn stored_higher_root_with_broken_chain_falls_back_to_the_image() {
    let mut repo = TestRepo::org();
    repo.publish();
    let forged = envelope(&repo.root_doc(2, now() + 365 * DAY), &[&key(66)]);
    let mut cache = Cache::default();
    cache.roots.insert(2, forged);
    let o = refresh(&org_config(repo.root1()), &repo.mem, &mut cache, at(now()));
    assert!(o.updated);
    assert_eq!(o.view.unwrap().root.0, 1);
    assert!(!cache.roots.contains_key(&2));
}

#[test]
fn tampered_target_file_and_signature_are_refused() {
    let mut repo = TestRepo::org();
    repo.publish();
    let cfg = org_config(repo.root1());
    // A changed file under the name of the original.
    let path = "modules/base-mail/1.0.0.json";
    let b = &repo.files[path];
    let hex = trustcheck::testing::target_entry(b)["hashes"]["sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let mut changed = b.clone();
    changed[0] = b' ';
    repo.mem.put(
        &format!("targets/modules/base-mail/{hex}.1.0.0.json"),
        changed,
    );
    let o = refresh(&cfg, &repo.mem, &mut Cache::default(), at(now()));
    assert_eq!(o.error.unwrap().code, "trust.hash");
    assert!(o.expired && o.view.is_none());

    // targets signed with a foreign key.
    let mut repo = TestRepo::org();
    repo.publish();
    let bad = envelope(&repo.targets_doc(), &[&key(77)]);
    repo.mem.put("metadata/1.targets.json", bad.clone());
    // The snapshot names the length and hash of nothing here, so only the signature fails.
    let o = refresh(&cfg, &repo.mem, &mut Cache::default(), at(now()));
    assert_eq!(o.error.unwrap().code, "trust.signature");
}

#[test]
fn oversized_files_are_refused_before_reading() {
    let mut repo = TestRepo::org();
    repo.files.insert(
        "modules/base-big/1.0.0.json".into(),
        vec![b' '; 1024 * 1024 + 1],
    );
    repo.publish();
    let o = refresh(
        &org_config(repo.root1()),
        &repo.mem,
        &mut Cache::default(),
        at(now()),
    );
    assert_eq!(o.error.unwrap().code, "trust.too_large");
}

#[test]
fn expiring_and_root_expiring() {
    let mut repo = TestRepo::new(TestRepo::org().files.clone(), now() + 60 * DAY);
    repo.targets_expires = now() + 5 * DAY;
    repo.publish();
    let cfg = org_config(repo.root1());
    let mut cache = Cache::default();
    let o = refresh(&cfg, &repo.mem, &mut cache, at(now()));
    assert!(o.updated && !o.expired);
    let c = codes(&o);
    assert!(c.contains(&"list.expiring") && c.contains(&"list.root_expiring"));

    // No successful fetch for three days, otherwise fresh.
    let mut repo = TestRepo::org();
    repo.publish();
    let cfg = org_config(repo.root1());
    let mut cache = Cache::default();
    refresh(&cfg, &repo.mem, &mut cache, at(now()));
    repo.mem.set_offline(true);
    let o = refresh(&cfg, &repo.mem, &mut cache, at(now() + 2 * DAY));
    assert!(!codes(&o).contains(&"list.expiring"));
    let o = refresh(&cfg, &repo.mem, &mut cache, at(now() + 3 * DAY + 1));
    assert!(!o.expired);
    assert!(codes(&o).contains(&"list.expiring"));
}

#[test]
fn org_list_without_reserved_is_not_taken_over() {
    let mut repo = TestRepo::org();
    repo.files.remove("reserved.json");
    repo.publish();
    let o = refresh(
        &org_config(repo.root1()),
        &repo.mem,
        &mut Cache::default(),
        at(now()),
    );
    assert_eq!(o.error.unwrap().code, "trust.reserved_missing");
}

#[test]
fn unknown_wasm_key_is_reported() {
    let mut repo = TestRepo::org();
    repo.files
        .insert("keys/wasm-2.pub".into(), "11".repeat(32).into_bytes());
    repo.publish();
    let o = refresh(
        &org_config(repo.root1()),
        &repo.mem,
        &mut Cache::default(),
        at(now()),
    );
    assert!(o.updated);
    assert_eq!(codes(&o), ["list.wasm_key_unknown"]);
}

#[test]
fn root_chain_is_bounded_and_expired_root_refused() {
    let mut repo = TestRepo::org();
    repo.push_root(now() - DAY, &[&repo.root_key.clone()]);
    repo.publish();
    let o = refresh(
        &org_config(repo.root1()),
        &repo.mem,
        &mut Cache::default(),
        at(now()),
    );
    assert_eq!(o.error.unwrap().code, "trust.expired");
}

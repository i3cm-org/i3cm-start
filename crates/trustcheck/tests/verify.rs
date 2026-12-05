//! Verification of root chains, targets, delegations and target files with test keys
//! generated here.

use serde_json::{json, Value};
use std::collections::BTreeMap;
use trustcheck::metadata::{update_root, verify_targets};
use trustcheck::testing::*;
use trustcheck::{verify_update, TargetFile, TrustedRoot, UpdateInput};

const FAR: &str = "2030-01-01T00:00:00Z";
const PAST: &str = "2020-01-01T00:00:00Z";
/// 2026-12-05T18:00:00Z
const NOW: i64 = 1_796_493_600;
const DIGEST: &str = "1111111111111111111111111111111111111111111111111111111111111111";

fn key(n: u8) -> TestKey {
    let mut seed = [0u8; 32];
    seed[0] = n;
    seed[31] = 0xa5;
    TestKey::from_seed(seed)
}

struct Repo {
    root_key: TestKey,
    targets_key: TestKey,
    root_bytes: Vec<u8>,
}

fn repo() -> Repo {
    let root_key = key(1);
    let targets_key = key(2);
    let root_bytes = envelope(
        &root_signed(1, FAR, &[&root_key], &[&targets_key]),
        &[&root_key],
    );
    Repo {
        root_key,
        targets_key,
        root_bytes,
    }
}

fn trusted(r: &Repo) -> TrustedRoot {
    TrustedRoot::from_trusted_bytes(&r.root_bytes).unwrap()
}

fn files() -> BTreeMap<String, Vec<u8>> {
    let mut f = BTreeMap::new();
    f.insert(
        "images/ghcr.io/i3cm-org/i3cm-drone/0.2.0.json".to_string(),
        image_file(
            "ghcr.io/i3cm-org/i3cm-drone",
            "0.2.0",
            DIGEST,
            &["drone", "egress"],
            "own",
        ),
    );
    f.insert(
        "modules/mail/1.4.0.json".to_string(),
        package_file("module", "mail", "1.4.0", b"package", b"signature"),
    );
    f.insert(
        "reserved.json".to_string(),
        reserved_file(&["org"], &["base-", "mail-"]),
    );
    f
}

fn targets(r: &Repo, version: u64, expires: &str, f: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
    envelope(&targets_signed(version, expires, f), &[&r.targets_key])
}

fn input<'a>(targets: &'a [u8], f: &'a BTreeMap<String, Vec<u8>>) -> UpdateInput<'a> {
    UpdateInput {
        root_chain: vec![],
        targets,
        delegated: BTreeMap::new(),
        files: f.iter().map(|(k, v)| (k.clone(), v.as_slice())).collect(),
    }
}

#[test]
fn a_valid_update_is_accepted() {
    let r = repo();
    let f = files();
    let t = targets(&r, 5, FAR, &f);
    let u = verify_update(&trusted(&r), 4, NOW, &input(&t, &f)).unwrap();
    assert_eq!(u.targets_version, 5);
    assert_eq!(u.files.len(), 3);
    assert!(u.missing.is_empty());
    assert!(matches!(
        u.files["reserved.json"],
        TargetFile::Reserved(ref x) if x.module_prefixes == ["base-", "mail-"]
    ));
}

#[test]
fn trusted_root_must_be_self_signed() {
    let r = repo();
    let other = envelope(
        &root_signed(1, FAR, &[&r.root_key], &[&r.targets_key]),
        &[&key(9)],
    );
    assert_eq!(
        TrustedRoot::from_trusted_bytes(&other).unwrap_err().code,
        "trust.signature"
    );
}

#[test]
fn targets_signed_by_a_wrong_key_is_refused() {
    let r = repo();
    let f = files();
    let t = envelope(&targets_signed(5, FAR, &f), &[&key(9)]);
    let e = verify_update(&trusted(&r), 0, NOW, &input(&t, &f)).unwrap_err();
    assert_eq!(e.code, "trust.signature");
}

#[test]
fn targets_changed_after_signing_is_refused() {
    let r = repo();
    let f = files();
    let t = targets(&r, 5, FAR, &f);
    let mut v: Value = serde_json::from_slice(&t).unwrap();
    v["signed"]["version"] = json!(6);
    let t = serde_json::to_vec(&v).unwrap();
    let e = verify_update(&trusted(&r), 0, NOW, &input(&t, &f)).unwrap_err();
    assert_eq!(e.code, "trust.signature");
}

#[test]
fn signature_is_over_the_canonical_form_not_the_bytes() {
    let r = repo();
    let f = files();
    let t = targets(&r, 5, FAR, &f);
    let v: Value = serde_json::from_slice(&t).unwrap();
    let pretty = serde_json::to_vec_pretty(&v).unwrap();
    assert!(verify_update(&trusted(&r), 0, NOW, &input(&pretty, &f)).is_ok());
}

#[test]
fn targets_rollback_is_refused_but_equal_version_is_accepted() {
    let r = repo();
    let f = files();
    let t = targets(&r, 5, FAR, &f);
    assert_eq!(
        verify_update(&trusted(&r), 6, NOW, &input(&t, &f))
            .unwrap_err()
            .code,
        "trust.rollback"
    );
    assert!(verify_update(&trusted(&r), 5, NOW, &input(&t, &f)).is_ok());
}

#[test]
fn expired_targets_is_refused() {
    let r = repo();
    let f = files();
    let t = targets(&r, 5, PAST, &f);
    assert_eq!(
        verify_update(&trusted(&r), 0, NOW, &input(&t, &f))
            .unwrap_err()
            .code,
        "trust.expired"
    );
}

#[test]
fn expired_root_is_refused() {
    let r = repo();
    let root_bytes = envelope(
        &root_signed(1, PAST, &[&r.root_key], &[&r.targets_key]),
        &[&r.root_key],
    );
    let root = TrustedRoot::from_trusted_bytes(&root_bytes).unwrap();
    let f = files();
    let t = targets(&r, 5, FAR, &f);
    assert_eq!(
        verify_update(&root, 0, NOW, &input(&t, &f))
            .unwrap_err()
            .code,
        "trust.expired"
    );
}

#[test]
fn root_rotation_needs_old_and_new_signatures() {
    let r = repo();
    let new_root = key(3);
    let new_targets = key(4);
    let signed = root_signed(2, FAR, &[&new_root], &[&new_targets]);
    let both = envelope(&signed, &[&r.root_key, &new_root]);
    let rotated = update_root(&trusted(&r), &[&both], NOW).unwrap();
    assert_eq!(rotated.version, 2);

    // Targets signed by the new targets key are now valid, by the old one not.
    let f = files();
    let t_new = envelope(&targets_signed(1, FAR, &f), &[&new_targets]);
    assert!(verify_targets(&rotated, &t_new, &BTreeMap::new(), 0, NOW).is_ok());
    let t_old = targets(&r, 1, FAR, &f);
    assert!(verify_targets(&rotated, &t_old, &BTreeMap::new(), 0, NOW).is_err());

    let only_old = envelope(&signed, &[&r.root_key]);
    assert_eq!(
        update_root(&trusted(&r), &[&only_old], NOW)
            .unwrap_err()
            .code,
        "trust.signature"
    );
    let only_new = envelope(&signed, &[&new_root]);
    assert_eq!(
        update_root(&trusted(&r), &[&only_new], NOW)
            .unwrap_err()
            .code,
        "trust.signature"
    );
}

#[test]
fn root_chain_must_count_up_by_one() {
    let r = repo();
    let skip = envelope(
        &root_signed(3, FAR, &[&r.root_key], &[&r.targets_key]),
        &[&r.root_key],
    );
    assert_eq!(
        update_root(&trusted(&r), &[&skip], NOW).unwrap_err().code,
        "trust.root_version"
    );
    let same = envelope(
        &root_signed(1, FAR, &[&r.root_key], &[&r.targets_key]),
        &[&r.root_key],
    );
    assert_eq!(
        update_root(&trusted(&r), &[&same], NOW).unwrap_err().code,
        "trust.root_version"
    );
    let v2 = envelope(
        &root_signed(2, FAR, &[&r.root_key], &[&r.targets_key]),
        &[&r.root_key],
    );
    let v3 = envelope(
        &root_signed(3, FAR, &[&r.root_key], &[&r.targets_key]),
        &[&r.root_key],
    );
    assert_eq!(
        update_root(&trusted(&r), &[&v2, &v3], NOW).unwrap().version,
        3
    );
}

#[test]
fn intermediate_root_may_be_expired_but_not_the_last() {
    let r = repo();
    let v2 = envelope(
        &root_signed(2, PAST, &[&r.root_key], &[&r.targets_key]),
        &[&r.root_key],
    );
    let v3 = envelope(
        &root_signed(3, FAR, &[&r.root_key], &[&r.targets_key]),
        &[&r.root_key],
    );
    assert!(update_root(&trusted(&r), &[&v2, &v3], NOW).is_ok());
    assert_eq!(
        update_root(&trusted(&r), &[&v2], NOW).unwrap_err().code,
        "trust.expired"
    );
}

#[test]
fn threshold_counts_distinct_keys() {
    let r = repo();
    let k2 = key(5);
    let mut signed = root_signed(1, FAR, &[&r.root_key, &k2], &[&r.targets_key]);
    signed["roles"]["targets"]["threshold"] = json!(1);
    signed["roles"]["root"]["threshold"] = json!(2);
    let once = envelope(&signed, &[&r.root_key, &r.root_key]);
    assert_eq!(
        TrustedRoot::from_trusted_bytes(&once).unwrap_err().code,
        "trust.signature"
    );
    let twice = envelope(&signed, &[&r.root_key, &k2]);
    assert!(TrustedRoot::from_trusted_bytes(&twice).is_ok());
}

#[test]
fn file_with_wrong_hash_or_length_is_refused() {
    let r = repo();
    let f = files();
    let t = targets(&r, 5, FAR, &f);
    let mut changed = f.clone();
    let p = "modules/mail/1.4.0.json".to_string();
    let mut b = changed[&p].clone();
    let last = b.len() - 2;
    b[last] = b' ';
    changed.insert(p.clone(), b);
    assert_eq!(
        verify_update(&trusted(&r), 0, NOW, &input(&t, &changed))
            .unwrap_err()
            .code,
        "trust.hash"
    );
    let mut longer = f.clone();
    let mut b = longer[&p].clone();
    b.push(b' ');
    longer.insert(p, b);
    assert_eq!(
        verify_update(&trusted(&r), 0, NOW, &input(&t, &longer))
            .unwrap_err()
            .code,
        "trust.length"
    );
}

#[test]
fn file_not_in_targets_is_refused_and_missing_ones_are_reported() {
    let r = repo();
    let f = files();
    let t = targets(&r, 5, FAR, &f);
    let mut extra = f.clone();
    extra.insert("modules/other/1.0.json".into(), b"{}".to_vec());
    assert_eq!(
        verify_update(&trusted(&r), 0, NOW, &input(&t, &extra))
            .unwrap_err()
            .code,
        "trust.unknown_target"
    );
    let mut fewer = f.clone();
    fewer.remove("reserved.json");
    let u = verify_update(&trusted(&r), 0, NOW, &input(&t, &fewer)).unwrap();
    assert!(u.missing.contains("reserved.json"));
}

#[test]
fn duplicate_keys_in_metadata_are_refused() {
    let r = repo();
    let f = files();
    let t = targets(&r, 5, FAR, &f);
    let s = String::from_utf8(t).unwrap();
    let dup = s.replacen(
        "\"_type\":\"targets\"",
        "\"_type\":\"targets\",\"_type\":\"targets\"",
        1,
    );
    assert_eq!(
        verify_update(&trusted(&r), 0, NOW, &input(dup.as_bytes(), &f))
            .unwrap_err()
            .code,
        "trust.invalid"
    );
}

#[test]
fn unknown_fields_in_signed_are_accepted_and_still_signed() {
    let r = repo();
    let f = files();
    let mut signed = targets_signed(5, FAR, &f);
    signed["x-tuf-on-ci-expiry-period"] = json!(180);
    signed["unrecognized"] = json!({"a": [1, 2]});
    signed["targets"]["reserved.json"]["custom"] = json!({"x-note": "kept"});
    let t = envelope(&signed, &[&r.targets_key]);
    assert!(verify_update(&trusted(&r), 0, NOW, &input(&t, &f)).is_ok());
    // The unknown field is part of the signed bytes: changing it breaks the signature.
    let mut v: Value = serde_json::from_slice(&t).unwrap();
    v["signed"]["unrecognized"]["a"][0] = json!(9);
    let t2 = serde_json::to_vec(&v).unwrap();
    assert_eq!(
        verify_update(&trusted(&r), 0, NOW, &input(&t2, &f))
            .unwrap_err()
            .code,
        "trust.signature"
    );
}

#[test]
fn unknown_fields_in_the_envelope_are_refused() {
    let r = repo();
    let f = files();
    let t = targets(&r, 5, FAR, &f);
    let mut v: Value = serde_json::from_slice(&t).unwrap();
    v["extra"] = json!(1);
    let t = serde_json::to_vec(&v).unwrap();
    assert_eq!(
        verify_update(&trusted(&r), 0, NOW, &input(&t, &f))
            .unwrap_err()
            .code,
        "trust.invalid"
    );
}

#[test]
fn same_key_bytes_under_two_ids_count_once() {
    let r = repo();
    let k = key(5);
    let mut signed = root_signed(1, FAR, &[&r.root_key], &[&r.targets_key]);
    // The same public key once more under another id; the root role needs two keys.
    signed["keys"]["alias"] = k.key_doc();
    signed["keys"][k.keyid()] = k.key_doc();
    signed["roles"]["root"] = json!({"keyids": [k.keyid(), "alias"], "threshold": 2});
    let sig = k.sign(&signed);
    let mut alias = sig.clone();
    alias["keyid"] = json!("alias");
    let doc = serde_json::to_vec(&json!({"signatures": [sig, alias], "signed": signed})).unwrap();
    assert_eq!(
        TrustedRoot::from_trusted_bytes(&doc).unwrap_err().code,
        "trust.signature"
    );
}

#[test]
fn key_id_without_key_and_threshold_above_key_count() {
    let r = repo();
    let mut signed = root_signed(1, FAR, &[&r.root_key], &[&r.targets_key]);
    signed["roles"]["root"]["keyids"] = json!([r.root_key.keyid(), "missing"]);
    signed["roles"]["root"]["threshold"] = json!(2);
    let doc = envelope(&signed, &[&r.root_key]);
    assert_eq!(
        TrustedRoot::from_trusted_bytes(&doc).unwrap_err().code,
        "trust.signature"
    );
}

#[test]
fn root_rotation_with_a_changed_threshold() {
    let r = repo();
    let (a, b) = (key(11), key(12));
    // Version 2 needs two of {a, b}; it must be signed by the old root (1 of 1) and by
    // two of its own keys.
    let mut signed = root_signed(2, FAR, &[&a, &b], &[&r.targets_key]);
    signed["roles"]["root"]["threshold"] = json!(2);
    let one = envelope(&signed, &[&r.root_key, &a]);
    assert_eq!(
        update_root(&trusted(&r), &[&one], NOW).unwrap_err().code,
        "trust.signature"
    );
    let two = envelope(&signed, &[&r.root_key, &a, &b]);
    let v2 = update_root(&trusted(&r), &[&two], NOW).unwrap();
    assert_eq!(v2.root_role().threshold, 2);
    // Version 3 back to threshold 1 still needs two signatures of version 2.
    let s3 = root_signed(3, FAR, &[&a], &[&r.targets_key]);
    let weak = envelope(&s3, &[&a]);
    assert_eq!(
        update_root(&v2, &[&weak], NOW).unwrap_err().code,
        "trust.signature"
    );
    let strong = envelope(&s3, &[&a, &b]);
    assert_eq!(update_root(&v2, &[&strong], NOW).unwrap().version, 3);
}

#[test]
fn wrong_type_is_refused() {
    let r = repo();
    let f = files();
    let mut signed = targets_signed(5, FAR, &f);
    signed["_type"] = json!("snapshot");
    let t = envelope(&signed, &[&r.targets_key]);
    assert_eq!(
        verify_update(&trusted(&r), 0, NOW, &input(&t, &f))
            .unwrap_err()
            .code,
        "trust.type"
    );
}

#[test]
fn floats_in_signed_are_refused() {
    let r = repo();
    let f = files();
    let mut signed = targets_signed(5, FAR, &f);
    signed["targets"]["reserved.json"]["custom"] = json!({"x": 1.5});
    let t = envelope_raw(&signed, &r.targets_key);
    assert_eq!(
        verify_update(&trusted(&r), 0, NOW, &input(&t, &f))
            .unwrap_err()
            .code,
        "trust.canonical"
    );
}

/// An envelope with a dummy signature (for documents that have no canonical form).
fn envelope_raw(signed: &Value, k: &TestKey) -> Vec<u8> {
    let sig = json!({"keyid": k.keyid(), "sig": "00".repeat(64)});
    serde_json::to_vec(&json!({"signatures": [sig], "signed": signed})).unwrap()
}

fn delegating_targets(r: &Repo, dk: &TestKey, terminating: bool) -> Vec<u8> {
    let mut signed = targets_signed(5, FAR, &BTreeMap::new());
    let mut keys = serde_json::Map::new();
    keys.insert(dk.keyid(), dk.key_doc());
    signed["delegations"] = json!({
        "keys": keys,
        "roles": [{"name": "acme-modules", "keyids": [dk.keyid()], "threshold": 1,
                   "terminating": terminating, "paths": ["modules/*/*"]}]
    });
    envelope(&signed, &[&r.targets_key])
}

#[test]
fn delegated_role_is_followed_one_level() {
    let r = repo();
    let dk = key(7);
    let t = delegating_targets(&r, &dk, true);
    let mut df = BTreeMap::new();
    df.insert(
        "modules/mail/1.4.0.json".to_string(),
        package_file("module", "mail", "1.4.0", b"package", b"signature"),
    );
    let d = envelope(&targets_signed(1, FAR, &df), &[&dk]);
    let mut inp = input(&t, &df);
    inp.delegated.insert("acme-modules".into(), &d);
    let u = verify_update(&trusted(&r), 0, NOW, &inp).unwrap();
    assert!(u.files.contains_key("modules/mail/1.4.0.json"));

    // Signed by the top-level targets key instead of the delegated key: refused.
    let wrong = envelope(&targets_signed(1, FAR, &df), &[&r.targets_key]);
    inp.delegated.insert("acme-modules".into(), &wrong);
    assert_eq!(
        verify_update(&trusted(&r), 0, NOW, &inp).unwrap_err().code,
        "trust.signature"
    );
}

#[test]
fn delegated_role_may_not_name_paths_outside_its_patterns() {
    let r = repo();
    let dk = key(7);
    let t = delegating_targets(&r, &dk, true);
    let mut df = BTreeMap::new();
    df.insert(
        "images/ghcr.io/i3cm-org/i3cm-drone/0.2.0.json".to_string(),
        image_file(
            "ghcr.io/i3cm-org/i3cm-drone",
            "0.2.0",
            DIGEST,
            &["drone"],
            "own",
        ),
    );
    let d = envelope(&targets_signed(1, FAR, &df), &[&dk]);
    let mut inp = input(&t, &df);
    inp.delegated.insert("acme-modules".into(), &d);
    assert_eq!(
        verify_update(&trusted(&r), 0, NOW, &inp).unwrap_err().code,
        "trust.delegation"
    );
}

#[test]
fn metadata_for_an_unknown_delegation_is_refused() {
    let r = repo();
    let f = files();
    let t = targets(&r, 5, FAR, &f);
    let d = envelope(&targets_signed(1, FAR, &BTreeMap::new()), &[&key(7)]);
    let mut inp = input(&t, &f);
    inp.delegated.insert("nobody".into(), &d);
    assert_eq!(
        verify_update(&trusted(&r), 0, NOW, &inp).unwrap_err().code,
        "trust.delegation"
    );
}

#[test]
fn path_hash_prefixes_are_refused() {
    let r = repo();
    let dk = key(7);
    let mut signed = targets_signed(5, FAR, &BTreeMap::new());
    let mut keys = serde_json::Map::new();
    keys.insert(dk.keyid(), dk.key_doc());
    signed["delegations"] = json!({
        "keys": keys,
        "roles": [{"name": "bins", "keyids": [dk.keyid()], "threshold": 1,
                   "terminating": false, "path_hash_prefixes": ["00"]}]
    });
    let t = envelope(&signed, &[&r.targets_key]);
    let f = BTreeMap::new();
    assert_eq!(
        verify_update(&trusted(&r), 0, NOW, &input(&t, &f))
            .unwrap_err()
            .code,
        "trust.unsupported"
    );
}

#[test]
fn image_target_must_be_strict() {
    let r = repo();
    let mut f = BTreeMap::new();
    let p = "images/ghcr.io/i3cm-org/i3cm-drone/0.2.0.json".to_string();
    let bad = image_file(
        "ghcr.io/i3cm-org/i3cm-drone",
        "0.2.0",
        "XYZ",
        &["drone"],
        "own",
    );
    f.insert(p, bad);
    let t = targets(&r, 5, FAR, &f);
    assert_eq!(
        verify_update(&trusted(&r), 0, NOW, &input(&t, &f))
            .unwrap_err()
            .code,
        "trust.target_invalid"
    );
}

//! `POST /i3cm/trust-update`: the proxy verifies lists itself and rewrites its tables.
//! All keys are test keys generated in the tests.

mod common;
use common::*;
use policy::archive::{build_archive, check_archive, ArchiveTarget};
use policy::role::Role;
use policy::state::{ProxyState, Source};
use policy::trust::{check_trust_update, TrustUpdate};
use policy::{authorize, Forward, OwnOperation, Request};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use trustcheck::testing::{
    envelope, image_file, package_file, reserved_file, root_signed, targets_signed,
};

const NEW_DIGEST: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const PAST: &str = "2020-01-01T00:00:00Z";

type Files = BTreeMap<String, Vec<u8>>;

fn org_files() -> Files {
    let mut f = Files::new();
    f.insert(
        format!("images/{DRONE_IMAGE}/0.3.0.json"),
        image_file(
            DRONE_IMAGE,
            "0.3.0",
            NEW_DIGEST,
            &["drone", "egress", "relay", "secret"],
            "own",
        ),
    );
    f.insert(
        format!("images/{PG_IMAGE}/17.2.json"),
        image_file(PG_IMAGE, "17.2", NEW_DIGEST, &["db", "db-cli"], "foreign"),
    );
    f.insert(
        "modules/base-mail/1.4.0.json".into(),
        package_file("module", "base-mail", "1.4.0", b"mail package", b"mail sig"),
    );
    f.insert(
        "reserved.json".into(),
        reserved_file(&["org"], &["base-", "i3cm-", "tasks-"]),
    );
    f
}

fn body(
    list: &str,
    keys: u8,
    version: u64,
    expires: &str,
    files: &Files,
    chain: &[Vec<u8>],
) -> Vec<u8> {
    let targets = envelope(
        &targets_signed(version, expires, files),
        &[&test_key(keys + 1)],
    );
    body_raw(list, &targets, files, chain)
}

fn body_raw(list: &str, targets: &[u8], files: &Files, chain: &[Vec<u8>]) -> Vec<u8> {
    let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
    let f: BTreeMap<String, String> = files.iter().map(|(k, v)| (k.clone(), text(v))).collect();
    serde_json::to_vec(&json!({
        "format": 1,
        "list": list,
        "root": chain.iter().map(|c| text(c)).collect::<Vec<_>>(),
        "targets": text(targets),
        "files": f,
    }))
    .unwrap()
}

fn post(s: &ProxyState, body: &[u8]) -> Result<TrustUpdate, policy::Denial> {
    let req = Request {
        method: "POST",
        target: "/i3cm/trust-update",
        headers: &[("Content-Type", "application/json")],
        body,
    };
    match authorize(s, &view(s), &req)? {
        Forward::Own(OwnOperation::TrustUpdate(u)) => Ok(*u),
        other => panic!("expected the own operation, got {other:?}"),
    }
}

#[track_caller]
fn denied(r: Result<TrustUpdate, policy::Denial>, code: &str) {
    match r {
        Err(d) => assert_eq!(d.code, code, "denied, but with: {d}"),
        Ok(_) => panic!("expected denial {code}"),
    }
}

fn drone_with(s: &ProxyState, digest: &str) -> policy::Verdict {
    let (name, mut f) = free(s, Role::Drone);
    f.image = format!("{DRONE_IMAGE}@sha256:{digest}");
    create(s, &view(s), &name, &render_value(s, &f))
}

#[test]
fn org_update_rewrites_the_tables_without_merging() {
    let mut s = solo_dev();
    assert_allow(&drone_with(&s, DIGEST));
    let u = post(&s, &body("org", ORG_KEYS, 7, FAR, &org_files(), &[])).unwrap();
    assert!(u.dropped.is_empty(), "{:?}", u.dropped);
    assert_eq!(u.trust.targets_version, 7);
    s.apply_trust_update(u).unwrap();
    // The new digest is released, the old one is gone (it is missing from the new state).
    assert_allow(&drone_with(&s, NEW_DIGEST));
    assert_deny(&drone_with(&s, DIGEST), "image.digest");
    // Images of i3cm-org that the new state does not name are gone entirely.
    let (name, body) = valid(&s, Role::Kernel);
    assert_deny(&create(&s, &view(&s), &name, &body), "image.unknown");
    // The list of one's own keeps its entries.
    assert!(s.images.iter().any(|r| r.name == OWN_IMAGE));
    // Package files with name, SHA-256 and length.
    assert!(s
        .package("base-mail-1.4.0.tar.gz", &sha(b"mail package"), 12)
        .is_some());
    assert!(s
        .packages
        .iter()
        .any(|p| p.file == "base-mail-1.4.0.tar.gz.sig"));
    let a = build_archive("base-mail-1.4.0.tar.gz", 0o444, 0, 0, b"mail package");
    assert_eq!(
        check_archive(&s, ArchiveTarget::Pkg, &a).unwrap().list,
        Some(Source::Org)
    );
    // Module prefixes of i3cm-org come from reserved.json.
    assert!(s.under_module_prefix("tasks-x"));
    assert_eq!(s.lists["org"].targets_version, 7);
}

fn sha(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

#[test]
fn withdrawn_entries_are_not_taken_over() {
    let s = solo_dev();
    let mut f = org_files();
    let p = format!("images/{DRONE_IMAGE}/0.3.0.json");
    let mut v: Value = serde_json::from_slice(&f[&p]).unwrap();
    v["withdrawn"] = json!(true);
    f.insert(p, serde_json::to_vec(&v).unwrap());
    let u = post(&s, &body("org", ORG_KEYS, 7, FAR, &f, &[])).unwrap();
    assert!(!u.images.iter().any(|r| r.name == DRONE_IMAGE));
}

#[test]
fn org_update_needs_reserved_json() {
    let s = solo_dev();
    let all = org_files();
    let targets = envelope(&targets_signed(7, FAR, &all), &[&test_key(ORG_KEYS + 1)]);
    let mut fewer = all.clone();
    fewer.remove("reserved.json");
    denied(
        post(&s, &body_raw("org", &targets, &fewer, &[])),
        "trust.reserved_missing",
    );
}

#[test]
fn a_digest_the_controller_invents_is_refused() {
    let s = solo_dev();
    // Signed by a key that is not the targets key of the list.
    let f = org_files();
    let targets = envelope(&targets_signed(7, FAR, &f), &[&test_key(42)]);
    denied(
        post(&s, &body_raw("org", &targets, &f, &[])),
        "trust.signature",
    );
    // A file changed after signing.
    let targets = envelope(&targets_signed(7, FAR, &f), &[&test_key(ORG_KEYS + 1)]);
    let mut changed = f.clone();
    let p = format!("images/{DRONE_IMAGE}/0.3.0.json");
    changed.insert(
        p,
        image_file(
            DRONE_IMAGE,
            "0.3.0",
            OLD_DIGEST,
            &["drone", "egress", "relay", "secret"],
            "own",
        ),
    );
    denied(
        post(&s, &body_raw("org", &targets, &changed, &[])),
        "trust.hash",
    );
    // A file the targets do not name.
    let mut extra = f.clone();
    extra.insert(
        format!("images/{DRONE_IMAGE}/9.9.9.json"),
        image_file(DRONE_IMAGE, "9.9.9", OLD_DIGEST, &["drone"], "own"),
    );
    denied(
        post(&s, &body_raw("org", &targets, &extra, &[])),
        "trust.unknown_target",
    );
}

#[test]
fn rollback_and_expiry() {
    let mut s = solo_dev();
    s.lists.get_mut("org").unwrap().targets_version = 8;
    denied(
        post(&s, &body("org", ORG_KEYS, 7, FAR, &org_files(), &[])),
        "trust.rollback",
    );
    assert!(post(&s, &body("org", ORG_KEYS, 8, FAR, &org_files(), &[])).is_ok());

    let s = solo_dev();
    denied(
        post(&s, &body("org", ORG_KEYS, 7, PAST, &org_files(), &[])),
        "trust.expired",
    );
    // A clock set back does not revive expired metadata: the highest time seen counts.
    let mut s = solo_dev();
    s.now = 0;
    s.highest_time = trustcheck::time::parse("2031-01-01T00:00:00Z").unwrap();
    denied(
        post(&s, &body("org", ORG_KEYS, 7, FAR, &org_files(), &[])),
        "trust.expired",
    );
}

#[test]
fn applying_raises_the_highest_time() {
    let mut s = solo_dev();
    s.highest_time = 0;
    let u = post(&s, &body("org", ORG_KEYS, 7, FAR, &org_files(), &[])).unwrap();
    s.apply_trust_update(u).unwrap();
    assert_eq!(s.highest_time, NOW);
}

#[test]
fn root_rotation_through_the_chain() {
    let mut s = solo_dev();
    // Version 2: new root key 7 and targets key 8, signed by the old and the new root key.
    let (old, new_root, new_targets) = (test_key(ORG_KEYS), test_key(7), test_key(8));
    let signed = root_signed(2, FAR, &[&new_root], &[&new_targets]);
    let v2 = envelope(&signed, &[&old, &new_root]);
    let f = org_files();
    let targets = envelope(&targets_signed(1, FAR, &f), &[&new_targets]);
    let u = post(
        &s,
        &body_raw("org", &targets, &f, std::slice::from_ref(&v2)),
    )
    .unwrap();
    assert_eq!(u.trust.root.version, 2);
    s.apply_trust_update(u).unwrap();
    // The old targets key no longer counts.
    denied(
        post(&s, &body("org", ORG_KEYS, 2, FAR, &f, &[])),
        "trust.signature",
    );
    // A chain signed only by the new key is refused.
    let s = solo_dev();
    let only_new = envelope(&signed, &[&new_root]);
    denied(
        post(&s, &body_raw("org", &targets, &f, &[only_new])),
        "trust.signature",
    );
}

fn acme_files() -> Files {
    let mut f = Files::new();
    let img = |name: &str, roles: &[&str]| image_file(name, "1.0", NEW_DIGEST, roles, "own");
    f.insert(
        format!("images/{OWN_IMAGE}/1.0.json"),
        img(OWN_IMAGE, &["drone"]),
    );
    f.insert(
        "images/registry.acme.example/i3cm/egress/1.0.json".into(),
        img("registry.acme.example/i3cm/egress", &["egress"]),
    );
    f.insert(
        "images/registry.other.example/x/1.0.json".into(),
        img("registry.other.example/x", &["drone"]),
    );
    f.insert(
        format!("images/{DRONE_IMAGE}/1.0.json"),
        img(DRONE_IMAGE, &["drone"]),
    );
    f.insert(
        "modules/acme-crm/0.1.json".into(),
        package_file("module", "acme-crm", "0.1", b"crm", b"crm sig"),
    );
    f.insert(
        "modules/base-crm/0.1.json".into(),
        package_file("module", "base-crm", "0.1", b"crm", b"crm sig"),
    );
    f.insert("reserved.json".into(), reserved_file(&[], &["acme-"]));
    f
}

#[test]
fn own_list_namespace_rules() {
    let mut s = solo_dev();
    let u = post(&s, &body("acme", ACME_KEYS, 1, FAR, &acme_files(), &[])).unwrap();
    let codes: BTreeMap<String, &str> =
        u.dropped.iter().map(|d| (d.path.clone(), d.code)).collect();
    // Role outside drone, tool, assets.
    assert_eq!(
        codes["images/registry.acme.example/i3cm/egress/1.0.json"],
        "list.out_of_namespace"
    );
    // Outside the list's registry prefixes.
    assert_eq!(
        codes["images/registry.other.example/x/1.0.json"],
        "list.out_of_namespace"
    );
    // Under the prefix of i3cm-org.
    assert_eq!(
        codes[&format!("images/{DRONE_IMAGE}/1.0.json")],
        "list.out_of_namespace"
    );
    // Package outside the list's module prefix.
    assert_eq!(codes["modules/base-crm/0.1.json"], "list.out_of_namespace");
    // reserved.json belongs to i3cm-org only.
    assert_eq!(codes["reserved.json"], "list.out_of_namespace");
    assert_eq!(u.images.len(), 1);
    assert_eq!(u.packages.len(), 2);
    assert_eq!(u.module_prefixes.len(), 1);
    s.apply_trust_update(u).unwrap();
    // The own image takes `drone` with the new digest; the old own digest is gone.
    let (name, mut f) = free(&s, Role::Drone);
    f.image = format!("{OWN_IMAGE}@sha256:{NEW_DIGEST}");
    assert_allow(&create(&s, &view(&s), &name, &render_value(&s, &f)));
    f.image = format!("{OWN_IMAGE}@sha256:{DIGEST}");
    assert_deny(
        &create(&s, &view(&s), &name, &render_value(&s, &f)),
        "image.digest",
    );
    // Images of i3cm-org are untouched by the update of another list.
    assert_allow(&drone_with(&s, DIGEST));
}

#[test]
fn org_wins_over_an_own_list_later() {
    let mut s = solo_dev();
    let mut f = Files::new();
    f.insert(
        "modules/acme-crm/0.1.json".into(),
        package_file("module", "acme-crm", "0.1", b"crm", b"crm sig"),
    );
    let u = post(&s, &body("acme", ACME_KEYS, 1, FAR, &f, &[])).unwrap();
    s.apply_trust_update(u).unwrap();
    assert!(s.packages.iter().any(|p| p.file == "acme-crm-0.1.tar.gz"));
    // i3cm-org now reserves `acme-crm-`: the package of the own list is dropped.
    let mut org = org_files();
    org.insert(
        "reserved.json".into(),
        reserved_file(&[], &["base-", "acme-crm-"]),
    );
    let u = post(&s, &body("org", ORG_KEYS, 7, FAR, &org, &[])).unwrap();
    let dropped = s.apply_trust_update(u).unwrap();
    assert!(dropped
        .iter()
        .any(|d| d.code == "list.shadowed" && d.path == "acme-crm-0.1.tar.gz"));
    assert!(!s.packages.iter().any(|p| p.file.starts_with("acme-crm-")));
    // The own module prefix `acme-` contains `acme-crm-`: it releases no packages any more,
    // but stays and keeps blocking dev-install for its names.
    assert!(s
        .module_prefixes
        .iter()
        .any(|p| p.source == Source::List("acme".into())));
    assert!(s.under_module_prefix("acme-other"));
}

#[test]
fn org_image_name_shadows_an_own_entry() {
    let mut s = solo_dev();
    let mut org = org_files();
    // i3cm-org releases an image with the name the own list uses.
    org.insert(
        format!("images/{OWN_IMAGE}/2.0.json"),
        image_file(OWN_IMAGE, "2.0", NEW_DIGEST, &["drone"], "foreign"),
    );
    let u = post(&s, &body("org", ORG_KEYS, 7, FAR, &org, &[])).unwrap();
    let dropped = s.apply_trust_update(u).unwrap();
    assert!(dropped.iter().any(|d| d.path == OWN_IMAGE));
    assert!(!s
        .images
        .iter()
        .any(|r| r.name == OWN_IMAGE && r.source != Source::Org));
}

#[test]
fn unknown_list_and_bad_bodies() {
    let s = solo_dev();
    denied(
        post(&s, &body("nobody", ORG_KEYS, 1, FAR, &org_files(), &[])),
        "trust.unknown_list",
    );
    let good = body("org", ORG_KEYS, 7, FAR, &org_files(), &[]);
    let mut v: Value = serde_json::from_slice(&good).unwrap();
    v["extra"] = json!(1);
    denied(post(&s, &serde_json::to_vec(&v).unwrap()), "body.invalid");
    let text = String::from_utf8(good.clone()).unwrap();
    let dup = text.replacen("\"format\":1", "\"format\":1,\"format\":1", 1);
    denied(post(&s, dup.as_bytes()), "body.invalid");
    let mut v: Value = serde_json::from_slice(&good).unwrap();
    v["format"] = json!(2);
    denied(post(&s, &serde_json::to_vec(&v).unwrap()), "body.invalid");
}

#[test]
fn only_post_without_query_and_never_to_the_runtime() {
    let s = solo_dev();
    let good = body("org", ORG_KEYS, 7, FAR, &org_files(), &[]);
    for (method, target) in [
        ("GET", "/i3cm/trust-update"),
        ("PUT", "/i3cm/trust-update"),
        ("POST", "/i3cm/trust-update?list=org"),
    ] {
        let v = call_body(&s, &view(&s), method, target, &good);
        assert_deny(&v, "endpoint.not_allowed");
    }
    // Under the API prefix it is no endpoint at all.
    assert_deny(
        &call_body(&s, &view(&s), "POST", "/v1.44/i3cm/trust-update", &good),
        "endpoint.not_allowed",
    );
}

#[test]
fn unknown_role_in_an_image_target_refuses_the_update() {
    let s = solo_dev();
    let mut f = org_files();
    f.insert(
        format!("images/{DRONE_IMAGE}/0.4.0.json"),
        image_file(DRONE_IMAGE, "0.4.0", NEW_DIGEST, &["superuser"], "own"),
    );
    denied(
        post(&s, &body("org", ORG_KEYS, 7, FAR, &f, &[])),
        "trust.target_invalid",
    );
}

#[test]
fn check_trust_update_is_pure() {
    let s = solo_dev();
    let before = s.images.clone();
    let _ = check_trust_update(&s, &body("org", ORG_KEYS, 7, FAR, &org_files(), &[])).unwrap();
    assert_eq!(s.images, before);
}

// --- Check and apply against the same state; expiry; own lists against i3cm-org

#[test]
fn a_stale_apply_is_refused() {
    let mut s = solo_dev();
    let newer = post(&s, &body("org", ORG_KEYS, 7, FAR, &org_files(), &[])).unwrap();
    let older = post(&s, &body("org", ORG_KEYS, 6, FAR, &org_files(), &[])).unwrap();
    s.apply_trust_update(newer).unwrap();
    assert_eq!(s.apply_trust_update(older).unwrap_err().code, "trust.stale");
    assert_eq!(s.lists["org"].targets_version, 7);

    // The same for the root: an update checked before a rotation is refused afterwards.
    let mut s = solo_dev();
    let (old, new_root, new_targets) = (test_key(ORG_KEYS), test_key(7), test_key(8));
    let v2 = envelope(
        &root_signed(2, FAR, &[&new_root], &[&new_targets]),
        &[&old, &new_root],
    );
    let f = org_files();
    let t2 = envelope(&targets_signed(1, FAR, &f), &[&new_targets]);
    let rotated = post(&s, &body_raw("org", &t2, &f, &[v2])).unwrap();
    let before = post(&s, &body("org", ORG_KEYS, 9, FAR, &f, &[])).unwrap();
    s.apply_trust_update(rotated).unwrap();
    assert_eq!(
        s.apply_trust_update(before).unwrap_err().code,
        "trust.stale"
    );
    assert_eq!(s.lists["org"].root.version, 2);
}

#[test]
fn an_expired_list_releases_nothing() {
    let mut s = solo_dev();
    assert_allow(&drone_with(&s, DIGEST));
    s.lists.get_mut("org").unwrap().targets_expires = NOW;
    assert_deny(&drone_with(&s, DIGEST), "list.expired");
    // Only its own entries stop: the list of one's own still releases its image.
    let (name, mut f) = free(&s, Role::Drone);
    f.image = pinned(OWN_IMAGE);
    let v = view(&s);
    let verdict = create(&s, &v, &name, &render_value(&s, &f));
    assert_allow(&verdict);
    // Packages of an expired list are refused as well.
    s.packages.push(policy::state::PackageRule {
        file: "base-mail-1.0.tar.gz".into(),
        sha256: sha(b"gz"),
        length: 2,
        source: Source::Org,
    });
    let a = build_archive("base-mail-1.0.tar.gz", 0o444, 0, 0, b"gz");
    assert_eq!(
        check_archive(&s, ArchiveTarget::Pkg, &a).unwrap_err().code,
        "list.expired"
    );
}

#[test]
fn own_list_cannot_name_a_package_file_of_org_again() {
    let mut s = solo_dev();
    // i3cm-org lists `acme-tools-1.0` outside its reserved prefixes.
    let mut org = org_files();
    org.insert(
        "modules/acme-tools/1.0.json".into(),
        package_file("module", "acme-tools", "1.0", b"org build", b"org sig"),
    );
    let u = post(&s, &body("org", ORG_KEYS, 7, FAR, &org, &[])).unwrap();
    s.apply_trust_update(u).unwrap();
    let mut own = Files::new();
    own.insert(
        "modules/acme-tools/1.0.json".into(),
        package_file("module", "acme-tools", "1.0", b"other build", b"other sig"),
    );
    let u = post(&s, &body("acme", ACME_KEYS, 1, FAR, &own, &[])).unwrap();
    assert_eq!(u.dropped[0].code, "list.shadowed");
    assert!(u.packages.is_empty());
    s.apply_trust_update(u).unwrap();
    let a = build_archive("acme-tools-1.0.tar.gz", 0o444, 0, 0, b"other build");
    assert_eq!(
        check_archive(&s, ArchiveTarget::Pkg, &a).unwrap_err().code,
        "archive.package"
    );
}

#[test]
fn own_list_listed_first_loses_its_file_when_org_lists_it() {
    let mut s = solo_dev();
    let mut own = Files::new();
    own.insert(
        "modules/acme-tools/1.0.json".into(),
        package_file("module", "acme-tools", "1.0", b"other build", b"other sig"),
    );
    let u = post(&s, &body("acme", ACME_KEYS, 1, FAR, &own, &[])).unwrap();
    s.apply_trust_update(u).unwrap();
    let mut org = org_files();
    org.insert(
        "modules/acme-tools/1.0.json".into(),
        package_file("module", "acme-tools", "1.0", b"org build", b"org sig"),
    );
    let u = post(&s, &body("org", ORG_KEYS, 7, FAR, &org, &[])).unwrap();
    let dropped = s.apply_trust_update(u).unwrap();
    assert!(dropped.iter().any(|d| d.path == "acme-tools-1.0.tar.gz"));
    assert!(s
        .packages
        .iter()
        .filter(|p| p.file == "acme-tools-1.0.tar.gz")
        .all(|p| p.source == Source::Org));
}

#[test]
fn overlapping_own_prefix_releases_no_packages_but_blocks_dev_install() {
    let mut s = solo_dev();
    // i3cm-org reserves `acme-crm-`, inside the own prefix `acme-`.
    let mut org = org_files();
    org.insert(
        "reserved.json".into(),
        reserved_file(&[], &["base-", "acme-crm-"]),
    );
    let u = post(&s, &body("org", ORG_KEYS, 7, FAR, &org, &[])).unwrap();
    s.apply_trust_update(u).unwrap();
    let mut own = Files::new();
    own.insert(
        "modules/acme-mail/0.1.json".into(),
        package_file("module", "acme-mail", "0.1", b"mail", b"mail sig"),
    );
    let u = post(&s, &body("acme", ACME_KEYS, 1, FAR, &own, &[])).unwrap();
    assert!(u.packages.is_empty());
    assert!(u.dropped.iter().all(|d| d.code == "list.shadowed"));
    s.apply_trust_update(u).unwrap();
    assert!(s.under_module_prefix("acme-mail"));
}

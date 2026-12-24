mod common;

use common::*;
use serde_json::json;
use std::collections::BTreeMap;
use trustcheck::testing::{image_file, package_file};
use tuf::images::{plan_pull, ImagesFile};
use tuf::lists::{check_add_cert, check_fetched_list, select_files, AddCert, ListFile, OrgNames};
use tuf::{refresh, trust_update_body, Cache, ListConfig, ListKind};

fn org_names() -> OrgNames {
    let mut repo = TestRepo::org();
    repo.publish();
    let o = refresh(
        &org_config(repo.root1()),
        &repo.mem,
        &mut Cache::default(),
        at(now()),
    );
    OrgNames::from_view(&o.view.unwrap())
}

fn own_repo() -> TestRepo {
    let mut files = BTreeMap::new();
    let mut img = |path: &str, name: &str, roles: &[&str]| {
        files.insert(
            path.to_string(),
            image_file(name, "1.0.0", &digest(0x11), roles, "own"),
        );
    };
    img(
        "images/registry.acme.example/i3cm/mailer/1.0.0.json",
        "registry.acme.example/i3cm/mailer",
        &["drone"],
    );
    img(
        "images/registry.acme.example/i3cm/db/1.0.0.json",
        "registry.acme.example/i3cm/db",
        &["db"],
    );
    img(
        "images/registry.other.example/x/1.0.0.json",
        "registry.other.example/x",
        &["tool"],
    );
    files.insert(
        "modules/acme-mail/1.0.0.json".into(),
        package_file("module", "acme-mail", "1.0.0", b"p", b"s"),
    );
    files.insert(
        "modules/other-mail/1.0.0.json".into(),
        package_file("module", "other-mail", "1.0.0", b"p", b"s"),
    );
    files.insert(
        "releases/main.json".into(),
        serde_json::to_vec(&json!({"format": 2})).unwrap(),
    );
    files.insert("keys/wasm-1.pub".into(), "22".repeat(32).into_bytes());
    files.insert("keys/wasm-2.pub".into(), "33".repeat(32).into_bytes());
    let mut r = TestRepo::new(files, now() + 365 * DAY);
    r.root_key = key(21);
    r.targets_key = key(22);
    r.snapshot_key = key(23);
    r.timestamp_key = key(24);
    r.roots.clear();
    let signed = r.root_doc(1, now() + 365 * DAY);
    r.roots
        .push(trustcheck::testing::envelope(&signed, &[&r.root_key]));
    r
}

fn add<'a>(root: &'a [u8], sha: &'a str) -> AddCert<'a> {
    AddCert {
        name: "acme",
        url: "https://lists.acme.example/tuf/",
        registries: vec!["registry.acme.example/i3cm/".into()],
        module_prefix: None,
        module_keys: vec!["22".repeat(32)],
        expect_sha256: sha,
        root,
    }
}

fn sha(b: &[u8]) -> String {
    trustcheck::testing::target_entry(b)["hashes"]["sha256"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn add_cert_accepts_a_valid_list_and_the_list_is_filtered() {
    let org = org_names();
    let mut repo = own_repo();
    repo.publish();
    let root = repo.root1();
    let s = sha(&root);
    let (file, trusted) = check_add_cert(&add(&root, &s), &org, &[], now()).unwrap();
    assert_eq!(trusted.version, 1);
    assert!(file.pending && file.confirmed.is_none());
    assert_eq!(file.module_prefix, "acme-");
    // list.json round trip.
    let bytes = serde_json::to_vec(&file).unwrap();
    assert_eq!(ListFile::parse(&bytes).unwrap(), file);

    let cfg = ListConfig {
        short: "acme".into(),
        anchor_root: root.clone(),
        kind: ListKind::Own(file.clone()),
    };
    let mut cache = Cache::default();
    let o = refresh(&cfg, &repo.mem, &mut cache, at(now()));
    assert!(o.updated, "{:?}", o.error);
    // Not confirmed yet: no key counts, and no trust update is built.
    assert_eq!(codes(&o), ["list.key_unconfirmed", "list.key_unconfirmed"]);
    let view = o.view.unwrap();
    check_fetched_list(&file, &view).unwrap();
    assert_eq!(
        trust_update_body("acme", Some(&file), &cache, &view, &org, 1)
            .unwrap_err()
            .code,
        "trust.unknown_list"
    );
    let mut file = file;
    file.pending = false;
    file.confirmed = Some("2026-12-05T12:00:00Z".into());
    let cfg = ListConfig {
        kind: ListKind::Own(file.clone()),
        ..cfg
    };
    let o = refresh(&cfg, &repo.mem, &mut cache, at(now()));
    assert_eq!(codes(&o), ["list.key_unconfirmed"]);

    let (body, dropped) = trust_update_body("acme", Some(&file), &cache, &view, &org, 1).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let sent: Vec<&String> = v["files"].as_object().unwrap().keys().collect();
    assert_eq!(
        sent,
        [
            "images/registry.acme.example/i3cm/mailer/1.0.0.json",
            "modules/acme-mail/1.0.0.json"
        ]
    );
    let mut d: Vec<(&str, String)> = dropped
        .iter()
        .map(|r| (r.code, r.detail.split(": ").nth(1).unwrap().to_string()))
        .collect();
    d.sort();
    assert_eq!(
        d,
        [
            (
                "list.out_of_namespace",
                "images/registry.acme.example/i3cm/db/1.0.0.json".to_string()
            ),
            (
                "list.out_of_namespace",
                "images/registry.other.example/x/1.0.0.json".to_string()
            ),
            (
                "list.out_of_namespace",
                "modules/other-mail/1.0.0.json".to_string()
            ),
            ("list.out_of_namespace", "releases/main.json".to_string()),
        ]
    );
}

#[test]
fn add_cert_refusals() {
    let org = org_names();
    let repo = own_repo();
    let root = repo.root1();
    let s = sha(&root);
    let check = |a: AddCert<'_>, others: &[ListFile]| {
        check_add_cert(&a, &org, others, now())
            .err()
            .map(|e| e.code)
            .unwrap_or("accepted")
    };

    let mut a = add(&root, &s);
    a.expect_sha256 = "00";
    assert_eq!(check(a, &[]), "cert.sha256");
    for name in [
        "org",
        "dev",
        "a",
        "Acme",
        "acme_1",
        "toolongname123",
        "i3cm",
        "acme2",
    ] {
        let mut a = add(&root, &s);
        a.name = name;
        assert_eq!(check(a, &[]), "cert.name", "{name}");
    }
    for url in [
        "http://lists.acme.example/tuf/",
        "https://lists.acme.example/tuf",
        "https://user@lists.acme.example/tuf/",
        "https://10.0.0.1/tuf/",
        "https://lists.acme.example/tuf/?x=1",
        "https://lists.acme.example/tuf/\u{1b}[2K/",
        "https://lists.acme.example/t\u{fc}f/",
        "https://localhost/tuf/",
    ] {
        let mut a = add(&root, &s);
        a.url = url;
        assert_eq!(check(a, &[]), "cert.url", "{url}");
    }
    for reg in [
        "ghcr.io/i3cm-org/",
        "ghcr.io/i3cm-org/sub/",
        "ghcr.io/",
        "GHCR.IO/acme/",
        "ghcr.io:443/acme/",
        "registry.acme.example/i3cm",
        "docker.io/",
        "registry.acme.example/I3CM/",
    ] {
        let mut a = add(&root, &s);
        a.registries = vec![reg.into()];
        assert_eq!(check(a, &[]), "cert.registry", "{reg}");
    }
    // A prefix under which the list of i3cm-org names an image.
    let mut org2 = org.clone();
    org2.images
        .insert("registry.acme.example/i3cm/thing".into());
    let a = add(&root, &s);
    assert_eq!(
        check_add_cert(&a, &org2, &[], now()).unwrap_err().code,
        "cert.registry"
    );
    // Overlapping prefixes of two lists.
    let other = ListFile {
        format: 1,
        name: "beta".into(),
        url: "https://beta.example/".into(),
        registries: vec!["registry.acme.example/".into()],
        module_prefix: "beta-".into(),
        module_keys: vec![],
        root_sha256: "00".repeat(32),
        pending: false,
        added: "2026-12-01T00:00:00Z".into(),
        confirmed: Some("2026-12-01T00:00:00Z".into()),
    };
    assert_eq!(check(add(&root, &s), &[other]), "cert.registry");
    // Module prefix from reserved.json, or overlapping it.
    for p in ["base", "base-x", "Acme-"] {
        let mut a = add(&root, &s);
        a.module_prefix = Some(p.into());
        assert_eq!(check(a, &[]), "cert.module_prefix", "{p}");
    }
    // A reserved name inside the prefix does not matter.
    for p in ["acme-base-", "mybase"] {
        let mut a = add(&root, &s);
        a.module_prefix = Some(p.into());
        assert_eq!(check(a, &[]), "accepted", "{p}");
    }
    // The module prefix of another list of one's own, in both directions.
    let other_list = |prefix: &str| ListFile {
        format: 1,
        name: "beta".into(),
        url: "https://beta.example/".into(),
        registries: vec!["registry.beta.example/".into()],
        module_prefix: prefix.into(),
        module_keys: vec![],
        root_sha256: "00".repeat(32),
        pending: false,
        added: "2026-12-01T00:00:00Z".into(),
        confirmed: None,
    };
    for theirs in ["acme-x-", "acme", "acme-"] {
        assert_eq!(
            check(add(&root, &s), &[other_list(theirs)]),
            "cert.module_prefix",
            "{theirs}"
        );
    }
    assert_eq!(check(add(&root, &s), &[other_list("acmex-")]), "accepted");
    let mut a = add(&root, &s);
    a.module_keys = vec!["XY".into()];
    assert_eq!(check(a, &[]), "cert.module_key");
    // An expired root.
    let mut r2 = own_repo();
    r2.roots.clear();
    let signed = r2.root_doc(1, now() - 1);
    r2.roots
        .push(trustcheck::testing::envelope(&signed, &[&r2.root_key]));
    let root2 = r2.root1();
    let s2 = sha(&root2);
    assert_eq!(check(add(&root2, &s2), &[]), "cert.root");
}

#[test]
fn module_key_the_list_does_not_name() {
    let mut repo = own_repo();
    repo.publish();
    let root = repo.root1();
    let s = sha(&root);
    let mut a = add(&root, &s);
    a.module_keys = vec!["44".repeat(32)];
    let (file, _) = check_add_cert(&a, &org_names(), &[], now()).unwrap();
    let cfg = ListConfig {
        short: "acme".into(),
        anchor_root: root,
        kind: ListKind::Own(file.clone()),
    };
    let o = refresh(&cfg, &repo.mem, &mut Cache::default(), at(now()));
    assert_eq!(
        check_fetched_list(&file, &o.view.unwrap())
            .unwrap_err()
            .code,
        "cert.module_key"
    );
}

#[test]
fn later_org_entries_shadow_own_entries() {
    let mut repo = own_repo();
    repo.publish();
    let root = repo.root1();
    let s = sha(&root);
    let mut org = org_names();
    let (file, _) = check_add_cert(&add(&root, &s), &org, &[], now()).unwrap();
    let cfg = ListConfig {
        short: "acme".into(),
        anchor_root: root,
        kind: ListKind::Own(file.clone()),
    };
    let view = refresh(&cfg, &repo.mem, &mut Cache::default(), at(now()))
        .view
        .unwrap();
    org.images
        .insert("registry.acme.example/i3cm/mailer".into());
    org.packages.insert("acme-mail".into());
    let (sent, dropped) = select_files("acme", Some(&file), &view, &org);
    assert!(sent.is_empty());
    assert_eq!(
        dropped.iter().filter(|r| r.code == "list.shadowed").count(),
        2
    );
}

#[test]
fn plan_pull_and_images_file() {
    let mut repo = TestRepo::org();
    let signed_name = "ghcr.io/i3cm-org/i3cm-kernel";
    let target = |withdrawn: bool, key: Option<&str>| {
        serde_json::to_vec(&json!({
            "format": 1, "kind": "image", "name": signed_name, "version": "0.3.0",
            "digest": format!("sha256:{}", digest(0xcd)), "roles": ["kernel"],
            "source": "own", "cosignKey": key, "withdrawn": withdrawn
        }))
        .unwrap()
    };
    repo.files.insert(
        format!("images/{signed_name}/0.3.0.json"),
        target(false, Some("cosign-1")),
    );
    repo.files.insert(
        format!("images/{signed_name}/0.2.0.json"),
        serde_json::to_vec(&json!({
            "format": 1, "kind": "image", "name": signed_name, "version": "0.2.0",
            "digest": format!("sha256:{}", digest(0xce)), "roles": ["kernel"],
            "source": "own", "cosignKey": null, "withdrawn": true
        }))
        .unwrap(),
    );
    repo.files.insert(
        format!("images/{signed_name}/0.4.0.json"),
        serde_json::to_vec(&json!({
            "format": 1, "kind": "image", "name": signed_name, "version": "0.4.0",
            "digest": format!("sha256:{}", digest(0xcf)), "roles": ["kernel"],
            "source": "own", "cosignKey": "cosign-9", "withdrawn": false
        }))
        .unwrap(),
    );
    let pem = b"-----BEGIN PUBLIC KEY-----\ntest\n-----END PUBLIC KEY-----\n".to_vec();
    repo.files.insert("keys/cosign-1.pub".into(), pem.clone());
    repo.publish();
    let view = refresh(
        &org_config(repo.root1()),
        &repo.mem,
        &mut Cache::default(),
        at(now()),
    )
    .view
    .unwrap();
    let p = plan_pull(
        &view,
        "org",
        None,
        &OrgNames::default(),
        signed_name,
        "0.3.0",
    )
    .unwrap();
    assert_eq!(
        p.reference,
        format!("{signed_name}@sha256:{}", digest(0xcd))
    );
    assert_eq!(p.cosign_key, Some(pem));
    assert_eq!(
        plan_pull(
            &view,
            "org",
            None,
            &OrgNames::default(),
            signed_name,
            "0.2.0"
        )
        .unwrap_err()
        .code,
        "image.withdrawn"
    );
    assert_eq!(
        plan_pull(
            &view,
            "org",
            None,
            &OrgNames::default(),
            signed_name,
            "0.4.0"
        )
        .unwrap_err()
        .code,
        "image.signature"
    );
    assert_eq!(
        plan_pull(
            &view,
            "org",
            None,
            &OrgNames::default(),
            signed_name,
            "9.9.9"
        )
        .unwrap_err()
        .code,
        "image.unknown"
    );
    let p2 = plan_pull(
        &view,
        "org",
        None,
        &OrgNames::default(),
        "ghcr.io/i3cm-org/i3cm-drone",
        "0.2.0",
    )
    .unwrap();
    assert_eq!(p2.cosign_key, None);

    let mut f = ImagesFile::default();
    f.record_pull(&p.reference, now());
    f.record_pull(&p.reference, now() + 10);
    f.mark_wanted(&p.reference, now() + 20);
    assert_eq!(f.images.len(), 1);
    assert_eq!(f.images[0].pulled, "2026-12-05T12:00:00Z");
    assert_eq!(f.images[0].last_wanted, "2026-12-05T12:00:20Z");
    let bytes = f.render();
    let text = String::from_utf8(bytes.clone()).unwrap();
    assert!(text.contains("\"ref\"") && text.contains("\"lastWanted\""));
    assert_eq!(ImagesFile::parse(&bytes).unwrap(), f);
    assert!(ImagesFile::parse(br#"{"format":1,"images":[],"x":1}"#).is_err());
}

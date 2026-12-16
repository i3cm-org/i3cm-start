//! Archives into `secret` and `pkg`.

mod common;
use common::*;
use policy::archive::{build_archive, check_archive, ArchiveTarget};
use policy::role::Role;
use policy::state::{DevPackage, PackageRule, Source};
use sha2::{Digest, Sha256};

fn setup() -> (
    policy::ProxyState,
    policy::RuntimeView,
    String,
    String,
    String,
) {
    let s = solo_dev();
    let mut v = view(&s);
    let secret = add_container(
        &mut v,
        &s,
        "i3cm-d0000000001-secret-0a1b2c3d",
        E,
        Role::Secret,
        B,
    );
    let basis = add_container(
        &mut v,
        &s,
        "i3cm-basis-secret-0a1b2c3d",
        "basis",
        Role::Secret,
        0,
    );
    let pkg = add_container(&mut v, &s, "i3cm-basis-pkg-0a1b2c3d", "basis", Role::Pkg, 0);
    (s, v, secret, basis, pkg)
}

fn put(
    s: &policy::ProxyState,
    v: &policy::RuntimeView,
    id: &str,
    path: &str,
    body: &[u8],
) -> policy::Verdict {
    call_body(
        s,
        v,
        "PUT",
        &format!("/v1.44/containers/{id}/archive?path={path}"),
        body,
    )
}

/// Rewrites header bytes and fixes the checksum.
fn patch(mut a: Vec<u8>, f: impl FnOnce(&mut [u8])) -> Vec<u8> {
    f(&mut a[..512]);
    a[148..156].copy_from_slice(b"        ");
    let sum: u64 = a[..512].iter().map(|&c| u64::from(c)).sum();
    a[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    a
}

fn token() -> Vec<u8> {
    build_archive("token", 0o400, 10001, 10001, b"i3cm_token_value")
}

#[test]
fn secret_files_of_a_deployment() {
    let (s, v, secret, _, _) = setup();
    assert_allow(&put(&s, &v, &secret, "/run/secrets", &token()));
    let hs = build_archive(
        "host-secret",
        0o400,
        10001,
        10001,
        "ab".repeat(32).as_bytes(),
    );
    assert_allow(&put(&s, &v, &secret, "/run/secrets", &hs));
    let named = build_archive(
        "secret.smtp-credentials",
        0o400,
        10001,
        10001,
        br#"{"a":"b"}"#,
    );
    assert_allow(&put(&s, &v, &secret, "/run/secrets", &named));
}

#[test]
fn trusted_keys_without_content_is_filled_by_the_proxy() {
    let (s, _, _, _, _) = setup();
    let a = build_archive("trusted-keys", 0o444, 10001, 10001, b"");
    let e = check_archive(&s, ArchiveTarget::DeploymentSecret, &a).unwrap();
    assert!(e.proxy_fills);
    let a = build_archive("trusted-keys", 0o444, 0, 0, b"");
    assert!(
        check_archive(&s, ArchiveTarget::Pkg, &a)
            .unwrap()
            .proxy_fills
    );
}

#[test]
fn trusted_keys_with_content_via_secret() {
    let (s, v, secret, _, _) = setup();
    let a = build_archive("trusted-keys", 0o444, 10001, 10001, b"deadbeef\n");
    assert_deny(
        &put(&s, &v, &secret, "/run/secrets", &a),
        "archive.trusted_keys",
    );
}

#[test]
fn trusted_keys_with_content_via_pkg() {
    let (s, v, _, _, pkg) = setup();
    let a = build_archive("trusted-keys", 0o444, 0, 0, b"deadbeef\n");
    assert_deny(&put(&s, &v, &pkg, "/i3cm/pkg", &a), "archive.trusted_keys");
}

#[test]
fn base_set_secrets() {
    let (s, v, _, basis, _) = setup();
    let pw = build_archive("db-password", 0o400, 999, 999, PASSWORD.as_bytes());
    assert_allow(&put(&s, &v, &basis, "/run/secrets", &pw));
    let line = format!("i3cm-basis-db:5432:i3cm:i3cm:{PASSWORD}\n");
    let pgpass = build_archive("pgpass", 0o600, 999, 999, line.as_bytes());
    assert_allow(&put(&s, &v, &basis, "/run/secrets", &pgpass));
    let short = build_archive("db-password", 0o400, 999, 999, b"short");
    assert_deny(
        &put(&s, &v, &basis, "/run/secrets", &short),
        "archive.content",
    );
    // A token never goes into the base set's secret volume.
    let t = build_archive("token", 0o400, 999, 999, b"x");
    assert_deny(&put(&s, &v, &basis, "/run/secrets", &t), "archive.name");
}

#[test]
fn two_entries() {
    let (s, v, secret, _, _) = setup();
    let mut a = token();
    a.truncate(1024); // header + content block
    a.extend(build_archive("host-secret", 0o400, 10001, 10001, b"x"));
    assert_deny(&put(&s, &v, &secret, "/run/secrets", &a), "archive.entries");
}

#[test]
fn symlink_and_hardlink() {
    let (s, v, secret, _, _) = setup();
    let sym = patch(token(), |h| {
        h[156] = b'2';
        h[157..168].copy_from_slice(b"/etc/shadow");
    });
    assert_deny(&put(&s, &v, &secret, "/run/secrets", &sym), "archive.link");
    let hard = patch(token(), |h| h[156] = b'1');
    assert_deny(&put(&s, &v, &secret, "/run/secrets", &hard), "archive.link");
}

#[test]
fn path_with_dots() {
    let (s, v, secret, _, _) = setup();
    let a = build_archive("../token", 0o400, 10001, 10001, b"x");
    assert_deny(&put(&s, &v, &secret, "/run/secrets", &a), "archive.name");
    let a = build_archive("sub/token", 0o400, 10001, 10001, b"x");
    assert_deny(&put(&s, &v, &secret, "/run/secrets", &a), "archive.name");
}

#[test]
fn name_prefix_field() {
    let (s, v, secret, _, _) = setup();
    let a = patch(token(), |h| h[345..348].copy_from_slice(b"etc"));
    assert_deny(&put(&s, &v, &secret, "/run/secrets", &a), "archive.name");
}

#[test]
fn device_file() {
    let (s, v, secret, _, _) = setup();
    let a = patch(token(), |h| h[156] = b'3');
    assert_deny(&put(&s, &v, &secret, "/run/secrets", &a), "archive.device");
}

#[test]
fn extended_header() {
    let (s, v, secret, _, _) = setup();
    let a = patch(token(), |h| h[156] = b'x');
    assert_deny(&put(&s, &v, &secret, "/run/secrets", &a), "archive.type");
}

#[test]
fn setuid() {
    let (s, v, secret, _, _) = setup();
    let a = build_archive("token", 0o4400, 10001, 10001, b"x");
    assert_deny(&put(&s, &v, &secret, "/run/secrets", &a), "archive.setuid");
}

#[test]
fn wrong_name() {
    let (s, v, secret, _, _) = setup();
    let a = build_archive("authorized_keys", 0o400, 10001, 10001, b"x");
    assert_deny(&put(&s, &v, &secret, "/run/secrets", &a), "archive.name");
    let a = build_archive("secrets", 0o400, 10001, 10001, b"x");
    assert_deny(&put(&s, &v, &secret, "/run/secrets", &a), "archive.name");
}

#[test]
fn wrong_owner_and_mode() {
    let (s, v, secret, _, _) = setup();
    let a = build_archive("token", 0o400, 0, 0, b"x");
    assert_deny(&put(&s, &v, &secret, "/run/secrets", &a), "archive.owner");
    let a = build_archive("token", 0o644, 10001, 10001, b"x");
    assert_deny(&put(&s, &v, &secret, "/run/secrets", &a), "archive.mode");
}

#[test]
fn too_large() {
    let (s, v, secret, _, _) = setup();
    let a = build_archive("token", 0o400, 10001, 10001, &vec![b'a'; 64 * 1024 + 1]);
    assert_deny(
        &put(&s, &v, &secret, "/run/secrets", &a),
        "archive.too_large",
    );
}

#[test]
fn bad_checksum() {
    let (s, v, secret, _, _) = setup();
    let mut a = token();
    a[0] = b'T';
    assert_deny(&put(&s, &v, &secret, "/run/secrets", &a), "archive.invalid");
}

#[test]
fn target_in_a_foreign_volume() {
    let (s, mut v, _, _, _) = setup();
    let other = named_state("t2");
    let id = add_container(
        &mut v,
        &other,
        "i3cm-t2-d0000000001-secret-0a1b2c3d",
        E,
        Role::Secret,
        1,
    );
    assert_deny(
        &put(&s, &v, &id, "/run/secrets", &token()),
        "container.foreign",
    );
}

#[test]
fn only_into_never_started_helpers() {
    let (s, mut v, secret, _, _) = setup();
    let drone = add_container(&mut v, &s, "i3cm-d0000000001-drone", E, Role::Drone, B);
    assert_deny(
        &put(&s, &v, &drone, "/run/secrets", &token()),
        "archive.role",
    );
    v.containers
        .iter_mut()
        .find(|c| c.id == secret)
        .unwrap()
        .never_started = false;
    assert_deny(
        &put(&s, &v, &secret, "/run/secrets", &token()),
        "archive.started",
    );
}

#[test]
fn fixed_path() {
    let (s, v, secret, _, _) = setup();
    assert_deny(&put(&s, &v, &secret, "/", &token()), "archive.path");
    assert_deny(
        &put(&s, &v, &secret, "/run/secrets/..", &token()),
        "archive.path",
    );
}

fn sha(content: &[u8]) -> String {
    Sha256::digest(content)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn listed(s: &mut policy::ProxyState, file: &str, content: &[u8], source: Source) {
    s.packages.push(PackageRule {
        file: file.into(),
        sha256: sha(content),
        length: content.len() as u64,
        source,
    });
}

#[test]
fn packages() {
    let (mut s, v, _, _, pkg) = setup();
    listed(&mut s, "base-mail-1.2.3.tar.gz", b"gzip...", Source::Org);
    listed(&mut s, "base-mail-1.2.3.tar.gz.sig", b"sig", Source::Org);
    listed(
        &mut s,
        "acme-crm-0.1.tar.gz",
        b"gzip...",
        Source::List("acme".into()),
    );
    let a = build_archive("base-mail-1.2.3.tar.gz", 0o444, 0, 0, b"gzip...");
    assert_allow(&put(&s, &v, &pkg, "/i3cm/pkg", &a));
    let sig = build_archive("base-mail-1.2.3.tar.gz.sig", 0o444, 0, 0, b"sig");
    assert_allow(&put(&s, &v, &pkg, "/i3cm/pkg", &sig));
    let own = build_archive("acme-crm-0.1.tar.gz", 0o444, 0, 0, b"gzip...");
    let entry = check_archive(&s, ArchiveTarget::Pkg, &own).unwrap();
    assert_eq!(entry.list, Some(Source::List("acme".into())));
    let bad = build_archive("base-mail.zip", 0o444, 0, 0, b"x");
    assert_deny(&put(&s, &v, &pkg, "/i3cm/pkg", &bad), "archive.name");
    let big_sig = build_archive("base-mail-1.2.3.tar.gz.sig", 0o444, 0, 0, &[b'a'; 5000]);
    assert_deny(
        &put(&s, &v, &pkg, "/i3cm/pkg", &big_sig),
        "archive.too_large",
    );
}

#[test]
fn listed_package_must_match_name_hash_and_length() {
    let (mut s, v, _, _, pkg) = setup();
    listed(&mut s, "base-mail-1.2.3.tar.gz", b"gzip...", Source::Org);
    // A module prefix alone no longer makes a package listed.
    let other_version = build_archive("base-mail-1.2.4.tar.gz", 0o444, 0, 0, b"gzip...");
    assert_deny(
        &put(&s, &v, &pkg, "/i3cm/pkg", &other_version),
        "archive.package",
    );
    let other_content = build_archive("base-mail-1.2.3.tar.gz", 0o444, 0, 0, b"gzip!!!");
    assert_deny(
        &put(&s, &v, &pkg, "/i3cm/pkg", &other_content),
        "archive.package",
    );
    let longer = build_archive("base-mail-1.2.3.tar.gz", 0o444, 0, 0, b"gzip....");
    assert_deny(&put(&s, &v, &pkg, "/i3cm/pkg", &longer), "archive.package");
    // A signature needs its own entry.
    let sig = build_archive("base-mail-1.2.3.tar.gz.sig", 0o444, 0, 0, b"sig");
    assert_deny(&put(&s, &v, &pkg, "/i3cm/pkg", &sig), "archive.package");
}

#[test]
fn development_package_never_under_a_module_prefix() {
    let (mut s, v, _, _, pkg) = setup();
    for file in ["base-crm-0.1.0.tar.gz", "acme-crm-0.1.0.tar.gz"] {
        s.dev_packages.push(DevPackage {
            file: file.into(),
            sha256: sha(b"local"),
        });
        let a = build_archive(file, 0o444, 0, 0, b"local");
        assert_deny(&put(&s, &v, &pkg, "/i3cm/pkg", &a), "archive.package");
    }
    // `baseball` is not under `base-`.
    s.dev_packages.push(DevPackage {
        file: "baseball-0.1.0.tar.gz".into(),
        sha256: sha(b"local"),
    });
    let a = build_archive("baseball-0.1.0.tar.gz", 0o444, 0, 0, b"local");
    assert_allow(&put(&s, &v, &pkg, "/i3cm/pkg", &a));
}

#[test]
fn development_package_needs_its_approval() {
    let (mut s, v, _, _, pkg) = setup();
    let content = b"my local build";
    let a = build_archive("mymod-0.1.0.tar.gz", 0o444, 0, 0, content);
    assert_deny(&put(&s, &v, &pkg, "/i3cm/pkg", &a), "archive.package");
    let hex: String = Sha256::digest(content)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    s.dev_packages.push(DevPackage {
        file: "mymod-0.1.0.tar.gz".into(),
        sha256: hex.clone(),
    });
    assert_allow(&put(&s, &v, &pkg, "/i3cm/pkg", &a));
    // Another content under the approved name.
    let other = build_archive("mymod-0.1.0.tar.gz", 0o444, 0, 0, b"something else");
    assert_deny(&put(&s, &v, &pkg, "/i3cm/pkg", &other), "archive.package");
    // Not on an instance without development, even with an approval.
    s.development = false;
    assert_deny(&put(&s, &v, &pkg, "/i3cm/pkg", &a), "archive.package");
}

// --- manifest.json closes the open backup

const OPEN: &str = "i3cm-backup-20261205T180000Z";

fn backup_setup(
    read_only: bool,
    volume: &str,
) -> (policy::ProxyState, policy::RuntimeView, String) {
    let mut s = solo_dev();
    s.backup_open = Some(OPEN.into());
    s.manifest_facts = Some(facts());
    let mut v = view(&s);
    let id = add_container(
        &mut v,
        &s,
        "i3cm-basis-db-cli-0a1b2c3d",
        "basis",
        Role::DbCli,
        0,
    );
    let c = v.containers.last_mut().unwrap();
    c.never_started = true;
    c.mounts
        .insert("/backup".into(), (volume.to_string(), read_only));
    (s, v, id)
}

fn manifest(content: &[u8]) -> Vec<u8> {
    build_archive("manifest.json", 0o444, 999, 999, content)
}

const KERNEL_3: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";
const DB_3: &str = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const KERNEL_2: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

/// The choice (serial 3) and the previous one (serial 2, another kernel, the same db), and
/// the images of the choice running.
fn facts() -> policy::state::ManifestFacts {
    policy::state::ManifestFacts {
        start: "0.1.0".into(),
        choices: vec![
            policy::state::ChoiceFacts {
                set: "2026.12".into(),
                serial: 3,
                kernel: Some("0.11.3".into()),
                postgres_major: Some(17),
                kernel_digest: Some(KERNEL_3.into()),
                db_digest: Some(DB_3.into()),
            },
            policy::state::ChoiceFacts {
                set: "2026.12".into(),
                serial: 2,
                kernel: None,
                postgres_major: None,
                kernel_digest: Some(KERNEL_2.into()),
                db_digest: Some(DB_3.into()),
            },
        ],
        running: [("kernel", KERNEL_3), ("db", DB_3)]
            .into_iter()
            .map(|(r, d)| (r.to_string(), d.to_string()))
            .collect(),
    }
}

fn manifest_doc() -> serde_json::Value {
    serde_json::json!({"format": 1, "instance": "i3cm", "created": "2026-12-07T12:00:00Z",
        "mode": "single", "development": true, "start": "0.1.0", "release": "2026.12",
        "serial": 3, "kernel": "0.11.3", "postgresMajor": 17, "kernelDigest": KERNEL_3,
        "dbDigest": DB_3, "files": [], "complete": true})
}

const MANIFEST: &[u8] = br#"{"format":1,"instance":"i3cm","start":"0.1.0","release":"2026.12","serial":3,"kernel":"0.11.3","postgresMajor":17,"kernelDigest":"sha256:3333333333333333333333333333333333333333333333333333333333333333","dbDigest":"sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","files":[],"complete":true}"#;

#[test]
fn the_manifest_agrees_with_the_choice_and_the_running_images() {
    let (s, v, id) = backup_setup(false, OPEN);
    let check = |s: &policy::ProxyState, doc: &serde_json::Value| {
        put(
            s,
            &v,
            &id,
            "/backup",
            &manifest(&serde_json::to_vec(doc).unwrap()),
        )
    };
    assert!(matches!(check(&s, &manifest_doc()), policy::Verdict::Allow));
    for (key, value) in [
        ("serial", serde_json::json!(4)),
        ("kernelDigest", serde_json::json!(KERNEL_2)),
        ("instance", serde_json::json!("other")),
        ("start", serde_json::json!("0.2.0")),
        ("release", serde_json::json!("2026.11")),
        ("kernel", serde_json::json!(null)),
        ("postgresMajor", serde_json::json!(16)),
    ] {
        let mut doc = manifest_doc();
        doc[key] = value;
        assert_deny(&check(&s, &doc), "archive.content");
    }
    // The kernel still runs the image of the previous choice: the values of the previous
    // choice are taken, those of the choice are not.
    let mut prev = s.clone();
    let f = prev.manifest_facts.as_mut().unwrap();
    f.running.insert("kernel".into(), KERNEL_2.into());
    let mut doc = manifest_doc();
    doc["kernelDigest"] = serde_json::json!(KERNEL_2);
    assert_deny(&check(&prev, &doc), "archive.content");
    doc["serial"] = serde_json::json!(2);
    doc["kernel"] = serde_json::json!(null);
    doc["postgresMajor"] = serde_json::json!(null);
    assert!(matches!(check(&prev, &doc), policy::Verdict::Allow));
    // Choice and previous choice name the same images (a higher serial with the same
    // digests): the values of either are taken, others are not.
    let mut both = s.clone();
    both.manifest_facts.as_mut().unwrap().choices[1].kernel_digest = Some(KERNEL_3.into());
    assert!(matches!(
        check(&both, &manifest_doc()),
        policy::Verdict::Allow
    ));
    let mut doc = manifest_doc();
    doc["serial"] = serde_json::json!(2);
    doc["kernel"] = serde_json::json!(null);
    doc["postgresMajor"] = serde_json::json!(null);
    assert!(matches!(check(&both, &doc), policy::Verdict::Allow));
    doc["serial"] = serde_json::json!(1);
    assert_deny(&check(&both, &doc), "archive.content");
    // The kernel container is missing; an image outside both choices; no facts at all.
    let mut gone = s.clone();
    gone.manifest_facts
        .as_mut()
        .unwrap()
        .running
        .remove("kernel");
    assert_deny(&check(&gone, &manifest_doc()), "archive.content");
    let mut foreign = s.clone();
    let k = "sha256:".to_string() + &"9".repeat(64);
    foreign
        .manifest_facts
        .as_mut()
        .unwrap()
        .running
        .insert("kernel".into(), k.clone());
    let mut doc = manifest_doc();
    doc["kernelDigest"] = serde_json::json!(k);
    assert_deny(&check(&foreign, &doc), "archive.content");
    let mut none = s.clone();
    none.manifest_facts = None;
    assert_deny(&check(&none, &manifest_doc()), "archive.content");
}

#[test]
fn manifest_into_the_open_backup_closes_it() {
    let (s, v, id) = backup_setup(false, OPEN);
    let req = policy::Request {
        method: "PUT",
        target: &format!("/v1.44/containers/{id}/archive?path=/backup"),
        headers: &[],
        body: &manifest(MANIFEST),
    };
    match policy::authorize(&s, &v, &req).unwrap() {
        policy::Forward::Runtime { closes_backup, .. } => {
            assert_eq!(closes_backup.as_deref(), Some(OPEN))
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn manifest_only_once_and_only_into_the_open_backup() {
    // Already closed (no open backup).
    let (mut s, v, id) = backup_setup(false, OPEN);
    s.backup_open = None;
    assert_deny(
        &put(&s, &v, &id, "/backup", &manifest(MANIFEST)),
        "archive.backup",
    );
    // The helper carries another (closed) backup.
    let (s, v, id) = backup_setup(false, "i3cm-backup-20261204T180000Z");
    assert_deny(
        &put(&s, &v, &id, "/backup", &manifest(MANIFEST)),
        "archive.backup",
    );
    // Read only.
    let (s, v, id) = backup_setup(true, OPEN);
    assert_deny(
        &put(&s, &v, &id, "/backup", &manifest(MANIFEST)),
        "archive.backup",
    );
}

#[test]
fn manifest_name_owner_mode_and_content() {
    let (s, v, id) = backup_setup(false, OPEN);
    assert_deny(
        &put(&s, &v, &id, "/run/secrets", &manifest(MANIFEST)),
        "archive.path",
    );
    let other = build_archive("db.dump", 0o444, 999, 999, b"x");
    assert_deny(&put(&s, &v, &id, "/backup", &other), "archive.name");
    let root = build_archive("manifest.json", 0o444, 0, 0, MANIFEST);
    assert_deny(&put(&s, &v, &id, "/backup", &root), "archive.owner");
    let writable = build_archive("manifest.json", 0o644, 999, 999, MANIFEST);
    assert_deny(&put(&s, &v, &id, "/backup", &writable), "archive.mode");
    for bad in [
        &br#"{"format":1,"complete":false}"#[..],
        br#"{"format":2,"complete":true}"#,
        br#"{"format":1}"#,
        br#"{"format":1,"complete":true,"complete":true}"#,
        b"not json",
    ] {
        assert_deny(
            &put(&s, &v, &id, "/backup", &manifest(bad)),
            "archive.content",
        );
    }
    let big = format!(
        r#"{{"format":1,"complete":true,"x":"{}"}}"#,
        "a".repeat(70_000)
    );
    assert_deny(
        &put(&s, &v, &id, "/backup", &manifest(big.as_bytes())),
        "archive.too_large",
    );
}

#[test]
fn manifest_needs_a_never_started_db_cli() {
    let (s, mut v, id) = backup_setup(false, OPEN);
    v.containers.last_mut().unwrap().never_started = false;
    assert_deny(
        &put(&s, &v, &id, "/backup", &manifest(MANIFEST)),
        "archive.started",
    );
    // Not into a kernel-cli container.
    let (s, mut v, _) = backup_setup(false, OPEN);
    let k = add_container(
        &mut v,
        &s,
        "i3cm-basis-kernel-cli-0a1b2c3d",
        "basis",
        Role::KernelCli,
        0,
    );
    assert_deny(
        &put(&s, &v, &k, "/backup", &manifest(MANIFEST)),
        "archive.role",
    );
}

#[test]
fn helpers_are_never_started() {
    let (s, v, secret, basis, pkg) = setup();
    for id in [secret, basis, pkg] {
        assert_deny(
            &call(&s, &v, "POST", &format!("/v1.44/containers/{id}/start")),
            "start.never",
        );
    }
}

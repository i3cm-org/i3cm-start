//! C.25 and X10: archives into `secret` and `pkg`.

mod common;
use common::*;
use policy::archive::{build_archive, check_archive, ArchiveTarget};
use policy::role::Role;
use policy::state::DevPackage;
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
        1,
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
    let drone = add_container(&mut v, &s, "i3cm-d0000000001-drone", E, Role::Drone, 1);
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

#[test]
fn packages() {
    let (s, v, _, _, pkg) = setup();
    let a = build_archive("base-mail-1.2.3.tar.gz", 0o444, 0, 0, b"gzip...");
    assert_allow(&put(&s, &v, &pkg, "/i3cm/pkg", &a));
    let sig = build_archive("base-mail-1.2.3.tar.gz.sig", 0o444, 0, 0, b"sig");
    assert_allow(&put(&s, &v, &pkg, "/i3cm/pkg", &sig));
    let own = build_archive("acme-crm-0.1.tar.gz", 0o444, 0, 0, b"gzip...");
    assert_allow(&put(&s, &v, &pkg, "/i3cm/pkg", &own));
    let bad = build_archive("base-mail.zip", 0o444, 0, 0, b"x");
    assert_deny(&put(&s, &v, &pkg, "/i3cm/pkg", &bad), "archive.name");
    let big_sig = build_archive("base-mail-1.2.3.tar.gz.sig", 0o444, 0, 0, &[b'a'; 5000]);
    assert_deny(
        &put(&s, &v, &pkg, "/i3cm/pkg", &big_sig),
        "archive.too_large",
    );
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

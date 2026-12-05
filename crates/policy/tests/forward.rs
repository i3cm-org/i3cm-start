//! What the proxy forwards, and the review findings: empty fields, digests, image deletion,
//! subnets, list filters, own operations, assets, package prefixes, registry precedence.

mod common;
use common::*;
use policy::archive::{build_archive, check_archive, ArchiveTarget};
use policy::role::{Role, ALL_ROLES};
use policy::state::{ModulePrefix, Source, TrustedRegistry};
use policy::{authorize, Forward, OwnOperation, Request};
use serde_json::{json, Value};

fn fwd(
    state: &policy::ProxyState,
    view: &policy::RuntimeView,
    method: &str,
    target: &str,
    body: &[u8],
) -> Forward {
    authorize(
        state,
        view,
        &Request {
            method,
            target,
            headers: &[],
            body,
        },
    )
    .expect("allowed")
}

fn runtime(f: Forward) -> (String, String, Vec<u8>, bool) {
    match f {
        Forward::Runtime {
            method,
            target,
            body,
            filter_answer,
        } => (method, target, body, filter_answer),
        Forward::Own(op) => panic!("expected a runtime call, got {op:?}"),
    }
}

// --- F1: the forwarded body is the template, exactly

#[test]
fn every_allowed_create_forwards_exactly_the_template() {
    let mut states = vec![solo_dev(), backend()];
    let mut docker = solo_dev();
    docker.userns_blocks = false;
    docker.runtime = policy::state::RuntimeKind::Docker;
    states.push(docker);
    let mut allowed = 0;
    for s in &states {
        let mut s = s.clone();
        s.features.assets = true;
        let v = view(&s);
        for role in ALL_ROLES {
            let (name, f) = free(&s, role);
            let Ok(spec) = policy::template::render_with_hash(&s, &f) else {
                continue;
            };
            let body = serde_json::to_vec(&spec).unwrap();
            let target = format!("/v1.44/containers/create?name={name}");
            let r = authorize(
                &s,
                &v,
                &Request {
                    method: "POST",
                    target: &target,
                    headers: &[],
                    body: &body,
                },
            );
            let Ok(f) = r else { continue };
            let (_, _, out, _) = runtime(f);
            let sent: Value = serde_json::from_slice(&body).unwrap();
            let forwarded: Value = serde_json::from_slice(&out).unwrap();
            assert_eq!(sent, forwarded, "{role}");
            allowed += 1;
        }
    }
    assert!(allowed >= 30, "only {allowed} allowed");
}

#[test]
fn empty_fields_are_denied() {
    let s = solo_dev();
    for (ptr, val) in [
        ("/HostConfig/MaskedPaths", json!([])),
        ("/HostConfig/ReadonlyPaths", json!([])),
        ("/StopTimeout", json!(0)),
        ("/HostConfig/Binds", json!([])),
        ("/Tty", json!(false)),
        ("/HostConfig/OomKillDisable", json!(false)),
        ("/HostConfig/Init", json!(false)),
        ("/HostConfig/Dns", json!([])),
    ] {
        let (name, mut body) = valid(&s, Role::Db);
        set(&mut body, ptr, val);
        let r = create(&s, &view(&s), &name, &body);
        assert_deny(&r, "template.mismatch");
    }
}

#[test]
fn field_names_are_exact() {
    let s = solo_dev();
    let (name, body) = valid(&s, Role::Drone);
    let text = serde_json::to_string(&body).unwrap();
    for (from, to) in [
        ("\"User\":", "\"user\":"),
        ("\"Binds\"", "\"binds\""),
        ("\"Privileged\":", "\"privileged\":"),
        ("\"Privileged\":", "\"Privilegeſ\":"),
        ("\"Privileged\":", "\"PRIVILEGED\":"),
    ] {
        let changed = if text.contains(from) {
            text.replacen(from, to, 1)
        } else {
            text.replacen("{", &format!("{{{to}[\"/:/x\"],"), 1)
        };
        assert_deny(
            &create_raw(&s, &view(&s), &name, changed.as_bytes()),
            "body.invalid",
        );
    }
}

#[test]
fn escaped_and_nested_duplicates() {
    let s = solo_dev();
    let (name, body) = valid(&s, Role::Drone);
    let text = serde_json::to_string(&body).unwrap();
    let escaped = text.replacen(
        "\"User\":\"10001\"",
        "\"User\":\"10001\",\"\\u0055ser\":\"0\"",
        1,
    );
    assert_deny(
        &create_raw(&s, &view(&s), &name, escaped.as_bytes()),
        "body.invalid",
    );
    let nested = text.replacen(
        "\"ReadonlyRootfs\":true",
        "\"ReadonlyRootfs\":true,\"ReadonlyRootfs\":false",
        1,
    );
    assert_ne!(text, nested);
    assert_deny(
        &create_raw(&s, &view(&s), &name, nested.as_bytes()),
        "body.invalid",
    );
    let deep = text.replacen(
        "\"Aliases\":[\"drone\"]",
        "\"Aliases\":[\"drone\"],\"Aliases\":[\"kern\"]",
        1,
    );
    assert_ne!(text, deep);
    assert_deny(
        &create_raw(&s, &view(&s), &name, deep.as_bytes()),
        "body.invalid",
    );
}

#[test]
fn spec_label_must_be_the_hash_of_the_template() {
    let s = solo_dev();
    let (name, mut body) = valid(&s, Role::Drone);
    set(&mut body, "/Labels/i3cm.spec", json!(HASH));
    assert_deny(&create(&s, &view(&s), &name, &body), "label.spec");
}

#[test]
fn archives_are_forwarded_rebuilt() {
    let s = solo_dev();
    let mut v = view(&s);
    let id = add_container(
        &mut v,
        &s,
        "i3cm-d0000000001-secret-0a1b2c3d",
        E,
        Role::Secret,
        1,
    );
    let mut a = build_archive("token", 0o400, 10001, 10001, b"t0ken");
    // A GNU-style magic is accepted, but the forwarded archive is plain ustar.
    a[257..263].copy_from_slice(b"ustar ");
    a[148..156].copy_from_slice(b"        ");
    let sum: u64 = a[..512].iter().map(|&c| u64::from(c)).sum();
    a[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let target =
        "/v1.44/containers/i3cm-d0000000001-secret-0a1b2c3d/archive?path=/run/secrets".to_string();
    let (_, t, out, _) = runtime(fwd(&s, &v, "PUT", &target, &a));
    assert_eq!(out, build_archive("token", 0o400, 10001, 10001, b"t0ken"));
    assert_eq!(
        t,
        format!("/v1.44/containers/{id}/archive?path=%2Frun%2Fsecrets")
    );
}

#[test]
fn network_and_volume_bodies_are_rebuilt() {
    let s = solo_dev();
    let v = view(&s);
    let l = serde_json::to_value(labels(&s, "basis", None)).unwrap();
    let body = serde_json::to_vec(
        &json!({"Name": "i3cm-db", "Internal": true, "CheckDuplicate": true, "Labels": l}),
    )
    .unwrap();
    let (_, _, out, _) = runtime(fwd(&s, &v, "POST", "/v1.44/networks/create", &body));
    let out: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(
        out,
        json!({"Name": "i3cm-db", "Driver": "bridge", "Internal": true, "Labels": l})
    );
    let body =
        serde_json::to_vec(&json!({"Name": "i3cm_pgdata", "DriverOpts": {}, "Labels": l})).unwrap();
    let (_, _, out, _) = runtime(fwd(&s, &v, "POST", "/v1.44/volumes/create", &body));
    let out: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(
        out,
        json!({"Name": "i3cm_pgdata", "Driver": "local", "Labels": l})
    );
}

#[test]
fn container_names_are_forwarded_as_full_ids() {
    let s = solo_dev();
    let mut v = view(&s);
    let id = add_container(&mut v, &s, "i3cm-d0000000001-drone", E, Role::Drone, 1);
    let (m, t, body, _) = runtime(fwd(
        &s,
        &v,
        "POST",
        "/v1.44/containers/i3cm-d0000000001-drone/stop?t=30",
        b"",
    ));
    assert_eq!(
        (m.as_str(), t, body.len()),
        ("POST", format!("/v1.44/containers/{id}/stop?t=30"), 0)
    );
}

// --- F2: digests

#[test]
fn digest_not_in_a_verified_list() {
    let s = solo_dev();
    let other = "9".repeat(64);
    let (name, mut body) = valid(&s, Role::Db);
    set(
        &mut body,
        "/Image",
        json!(format!("{PG_IMAGE}@sha256:{other}")),
    );
    assert_deny(&create(&s, &view(&s), &name, &body), "image.digest");
    let t = format!("/v1.44/images/create?fromImage={PG_IMAGE}@sha256:{other}");
    assert_deny(&call(&s, &view(&s), "POST", &t), "image.digest");
}

#[test]
fn own_list_image_needs_a_released_digest() {
    let s = solo_dev();
    let t =
        format!("/v1.44/images/create?fromImage=registry.acme.example/i3cm/other@sha256:{DIGEST}");
    assert_deny(&call(&s, &view(&s), "POST", &t), "image.unknown");
}

// --- F4: image deletion

#[test]
fn delete_image_only_by_known_digest() {
    let s = solo_dev();
    let v = view(&s);
    assert_allow(&call(
        &s,
        &v,
        "DELETE",
        &format!("/v1.44/images/sha256:{DIGEST}"),
    ));
    assert_allow(&call(
        &s,
        &v,
        "DELETE",
        &format!("/v1.44/images/sha256:{OLD_DIGEST}"),
    ));
    assert_allow(&call(
        &s,
        &v,
        "DELETE",
        &format!("/v1.44/images/{}", pinned(DRONE_IMAGE)),
    ));
    assert_deny(
        &call(&s, &v, "DELETE", "/v1.44/images/nginx"),
        "image.no_digest",
    );
    assert_deny(
        &call(&s, &v, "DELETE", "/v1.44/images/ghcr.io/other/x:latest"),
        "image.no_digest",
    );
    assert_deny(
        &call(
            &s,
            &v,
            "DELETE",
            &format!("/v1.44/images/sha256:{}", "7".repeat(64)),
        ),
        "image.unknown",
    );
    assert_deny(
        &call(&s, &v, "DELETE", "/v1.44/images/sha256:abc"),
        "image.no_digest",
    );
}

// --- F3: subnets

#[test]
fn subnet_overlapping_the_host() {
    let s = solo_dev();
    let l = serde_json::to_value(labels(&s, "basis", None)).unwrap();
    for (subnet, ok) in [
        ("192.168.178.0/24", false),
        ("192.168.178.64/28", false),
        ("10.88.4.0/24", false),
        ("10.89.7.0/28", true),
        ("172.16.0.0/29", true),
    ] {
        let body = serde_json::to_vec(&json!({"Name": "i3cm-relay", "Internal": true, "Labels": l,
            "IPAM": {"Config": [{"Subnet": subnet}]}}))
        .unwrap();
        let r = call_body(&s, &view(&s), "POST", "/v1.44/networks/create", &body);
        if ok {
            assert_allow(&r);
        } else {
            assert_deny(&r, "network.subnet_overlap");
        }
    }
}

// --- F5: list calls

#[test]
fn list_calls_get_the_instance_filter() {
    let s = named_state("t1");
    let v = view(&s);
    let filter = "%7B%22label%22%3A%5B%22i3cm.instance%3Dt1%22%5D%7D";
    for path in ["containers/json", "networks", "volumes"] {
        let t = format!("/v1.44/{path}?filters=%7B%22label%22%3A%5B%22i3cm.instance%3Dt2%22%5D%7D");
        let (_, target, _, filter_answer) = runtime(fwd(&s, &v, "GET", &t, b""));
        assert!(target.contains(filter), "{target}");
        assert!(!target.contains("t2"), "{target}");
        assert!(filter_answer);
        let (_, target, _, _) = runtime(fwd(&s, &v, "GET", &format!("/v1.44/{path}"), b""));
        assert!(target.contains(filter), "{target}");
    }
}

// --- N4: own operations never reach the runtime

#[test]
fn own_operations_are_not_forwarded() {
    let mut s = solo_dev();
    s.features.cli_out = true;
    let mut v = view(&s);
    v.out_file_ready = true;
    assert_eq!(
        fwd(&s, &v, "POST", "/i3cm/self-connect", b""),
        Forward::Own(OwnOperation::SelfConnect)
    );
    assert_eq!(
        fwd(&s, &v, "POST", "/i3cm/take-file", b""),
        Forward::Own(OwnOperation::TakeFile)
    );
    // Under the version prefix they are not known.
    assert_deny(
        &call(&s, &v, "POST", "/v1.44/i3cm/self-connect"),
        "endpoint.not_allowed",
    );
}

// --- F6: assets from lists of one's own

#[test]
fn assets_from_an_own_list_never_run() {
    let mut s = solo_dev();
    s.features.assets = true;
    let (name, mut f) = free(&s, Role::Assets);
    f.image = pinned(OWN_IMAGE);
    assert_deny(
        &create(&s, &view(&s), &name, &render_value(&s, &f)),
        "image.role",
    );
}

// --- F7: package prefixes

#[test]
fn package_prefix_at_a_boundary_and_tied_to_its_list() {
    let mut s = solo_dev();
    s.module_prefixes.push(ModulePrefix {
        prefix: "zz".into(),
        source: Source::List("zz".into()),
    });
    // A list prefix overlapping one of i3cm-org is ignored.
    s.module_prefixes.push(ModulePrefix {
        prefix: "base-mail-".into(),
        source: Source::List("evil".into()),
    });
    let a = |n: &str| build_archive(n, 0o444, 0, 0, b"gz");
    let e = check_archive(&s, ArchiveTarget::Pkg, &a("zz-crm-1.0.tar.gz")).unwrap();
    assert_eq!(e.list, Some(Source::List("zz".into())));
    assert_eq!(
        check_archive(&s, ArchiveTarget::Pkg, &a("zzz-1.0.tar.gz"))
            .unwrap_err()
            .code,
        "archive.package"
    );
    assert_eq!(
        check_archive(&s, ArchiveTarget::Pkg, &a("baseball-1.0.tar.gz"))
            .unwrap_err()
            .code,
        "archive.package"
    );
    let e = check_archive(&s, ArchiveTarget::Pkg, &a("base-mail-1.0.tar.gz")).unwrap();
    assert_eq!(e.list, Some(Source::Org));
}

// --- N1: registry precedence

#[test]
fn own_prefix_under_the_org_prefix_is_ignored() {
    let mut s = solo_dev();
    s.registries.push(TrustedRegistry {
        prefix: "ghcr.io/i3cm-org/evil/".into(),
        source: Source::List("evil".into()),
    });
    assert_eq!(
        s.registry_for("ghcr.io/i3cm-org/evil/x").unwrap().source,
        Source::Org
    );
    s.registries.push(TrustedRegistry {
        prefix: "ghcr.io/".into(),
        source: Source::List("wide".into()),
    });
    assert!(s.registry_for("ghcr.io/someone/x").is_none());
}

// --- N3: path characters

#[test]
fn path_characters_outside_the_allowlist() {
    let s = solo_dev();
    let v = view(&s);
    for t in [
        "/v1.44/containers/a b/json",
        "/v1.44/containers/a\u{0}/json",
        "/v1.44/containers/ä/json",
        "/v1.44/containers/a*/json",
    ] {
        assert_deny(&call(&s, &v, "GET", t), "path.invalid");
    }
}

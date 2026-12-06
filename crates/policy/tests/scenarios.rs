//! Scenarios as far as they concern the policy: two instances in one runtime, a taken-over
//! control process, and the same verdict through the HTTP path and directly.

mod common;
use common::*;
use policy::archive::build_archive;
use policy::names::{InstanceName, InstanceNameError};
use policy::role::{Role, ALL_ROLES};
use policy::{check_container_spec, Verdict};
use serde_json::json;

// --- instance names and two instances in one runtime

#[test]
fn instance_names_follow_the_scheme() {
    assert_eq!(InstanceName::new("i3cm").unwrap().prefix(), "i3cm");
    assert_eq!(InstanceName::new("t1").unwrap().prefix(), "i3cm-t1");
    assert_eq!(InstanceName::new("t2").unwrap().prefix(), "i3cm-t2");
    assert_eq!(
        InstanceName::new("d0123456789").unwrap().prefix(),
        "i3cm-d0123456789"
    );
    for reserved in ["start", "basis", "runner", "assets", "backup"] {
        assert_eq!(
            InstanceName::new(reserved),
            Err(InstanceNameError::Reserved)
        );
    }
    for bad in ["", "T1", "1t", "t-1", "abcdefghijklm", "i3cm_x"] {
        assert_eq!(
            InstanceName::new(bad),
            Err(InstanceNameError::Form),
            "{bad:?}"
        );
    }
}

/// A runtime with the objects of `t1` and `t2`, both with containers.
fn two_instances() -> (
    policy::ProxyState,
    policy::ProxyState,
    policy::RuntimeView,
    String,
) {
    let t1 = named_state("t1");
    let t2 = named_state("t2");
    let mut v = view(&t1);
    let v2 = view(&t2);
    v.networks.extend(v2.networks);
    v.volumes.extend(v2.volumes);
    add_container(
        &mut v,
        &t1,
        "i3cm-t1-basis-kernel",
        "basis",
        Role::Kernel,
        0,
    );
    let t2_kernel = add_container(
        &mut v,
        &t2,
        "i3cm-t2-basis-kernel",
        "basis",
        Role::Kernel,
        0,
    );
    (t1, t2, v, t2_kernel)
}

#[test]
fn two_instances_no_instance_sees_or_changes_the_other() {
    let (t1, _, v, t2_kernel) = two_instances();
    for (m, t) in [
        ("GET", format!("/v1.44/containers/{t2_kernel}/json")),
        (
            "GET",
            "/v1.44/containers/i3cm-t2-basis-kernel/json".to_string(),
        ),
        ("GET", format!("/v1.44/containers/{t2_kernel}/logs?tail=10")),
        ("POST", format!("/v1.44/containers/{t2_kernel}/stop")),
        ("POST", format!("/v1.44/containers/{t2_kernel}/start")),
        ("DELETE", format!("/v1.44/containers/{t2_kernel}")),
        ("DELETE", "/v1.44/networks/i3cm-t2-db".to_string()),
        ("DELETE", "/v1.44/volumes/i3cm-t2-basis-secret".to_string()),
        (
            "DELETE",
            "/v1.44/volumes/i3cm-t2-d0000000001-data".to_string(),
        ),
    ] {
        assert!(!call(&t1, &v, m, &t).is_allow(), "{m} {t}");
    }
    // Its own objects stay reachable.
    assert_allow(&call(
        &t1,
        &v,
        "GET",
        "/v1.44/containers/i3cm-t1-basis-kernel/json",
    ));
    assert_allow(&call(
        &t1,
        &v,
        "DELETE",
        "/v1.44/volumes/i3cm-t1-basis-secret",
    ));
}

#[test]
fn two_instances_no_instance_creates_into_the_other() {
    let (t1, t2, v, _) = two_instances();
    // A body built for t2, sent through t1's proxy.
    let (name, body) = valid(&t2, Role::Drone);
    assert_deny(&create(&t1, &v, &name, &body), "label.instance");
    // t1's own drone, but with t2's volume and network.
    let (name, mut body) = valid(&t1, Role::Drone);
    set(
        &mut body,
        "/HostConfig/Mounts/1/Source",
        json!("i3cm-t2-d0000000001-data"),
    );
    assert_deny(&create(&t1, &v, &name, &body), "mount.foreign");
    let (name, mut body) = valid(&t1, Role::Drone);
    set(
        &mut body,
        "/HostConfig/NetworkMode",
        json!("i3cm-t2-d0000000001-innen"),
    );
    assert_deny(&create(&t1, &v, &name, &body), "network.foreign");
}

#[test]
fn two_instances_the_same_uid_block_is_refused() {
    let (t1, t2, mut v, _) = two_instances();
    add_container(&mut v, &t2, "i3cm-t2-d0000000001-drone", E, Role::Drone, B);
    let (name, body) = valid(&t1, Role::Drone);
    assert_deny(&create(&t1, &v, &name, &body), "block.in_use");
    // Block 0 is shared by the base sets of all instances.
    let (name, body) = valid(&t1, Role::Db);
    assert_allow(&create(&t1, &v, &name, &body));
}

#[test]
fn two_instances_images_are_deleted_without_force_only() {
    // The runtime itself refuses to delete an image a container of t2 uses; the proxy only
    // has to make sure `force` never reaches it.
    let (t1, _, v, _) = two_instances();
    let t = format!("/v1.44/images/{}?force=1", pinned(KERNEL_IMAGE));
    assert_deny(&call(&t1, &v, "DELETE", &t), "image.force");
}

// --- a taken-over control process calls the proxy directly

#[test]
fn taken_over_controller_init_tenant_after_ready() {
    let mut s = solo_dev();
    s.ready = true;
    let (name, mut f) = free(&s, Role::KernelCli);
    f.cmd = ["init-tenant", "evil", "--admin", "x"]
        .map(String::from)
        .to_vec();
    assert_deny(
        &create(&s, &view(&s), &name, &render_value(&s, &f)),
        "cli.after_ready",
    );
}

#[test]
fn taken_over_controller_invite_for_a_foreign_tenant_or_login() {
    let mut s = solo_dev();
    s.ready = true;
    for (m, l) in [("acme", "admin"), ("dev", "mallory")] {
        let (name, mut f) = free(&s, Role::KernelCli);
        f.cmd = vec!["invite".into(), m.into(), l.into()];
        assert_deny(
            &create(&s, &view(&s), &name, &render_value(&s, &f)),
            "cli.foreign_person",
        );
    }
}

#[test]
fn taken_over_controller_images_from_unregistered_registry_in_any_spelling() {
    let s = solo_dev();
    let v = view(&s);
    for from in [
        pinned("quay.io/x/y"),
        pinned("GHCR.IO/i3cm-org/i3cm-drone"),
        pinned("ghcr.io:443/i3cm-org/i3cm-drone"),
        pinned("index.docker.io/library/postgres"),
    ] {
        let r = call(
            &s,
            &v,
            "POST",
            &format!("/v1.44/images/create?fromImage={from}"),
        );
        assert!(!r.is_allow(), "{from}");
    }
}

#[test]
fn taken_over_controller_port_outside_the_selection() {
    let s = solo_dev();
    let (name, mut body) = valid(&s, Role::Ui);
    set(
        &mut body,
        "/HostConfig/PortBindings",
        json!({"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "22"}]}),
    );
    assert_deny(&create(&s, &view(&s), &name, &body), "port.not_allowed");
}

#[test]
fn taken_over_controller_trusted_keys_with_own_content() {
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
    let pkg = add_container(&mut v, &s, "i3cm-basis-pkg-0a1b2c3d", "basis", Role::Pkg, 0);
    let a = build_archive("trusted-keys", 0o444, 10001, 10001, b"00ff\n");
    let r = call_body(
        &s,
        &v,
        "PUT",
        &format!("/v1.44/containers/{secret}/archive?path=/run/secrets"),
        &a,
    );
    assert_deny(&r, "archive.trusted_keys");
    let a = build_archive("trusted-keys", 0o444, 0, 0, b"00ff\n");
    let r = call_body(
        &s,
        &v,
        "PUT",
        &format!("/v1.44/containers/{pkg}/archive?path=/i3cm/pkg"),
        &a,
    );
    assert_deny(&r, "archive.trusted_keys");
}

#[test]
fn taken_over_controller_allow_development_without_development() {
    let s = backend();
    let (name, mut body) = valid(&s, Role::Kernel);
    body["Env"]
        .as_array_mut()
        .unwrap()
        .push(json!("I3CM_ALLOW_DEVELOPMENT=true"));
    assert_deny(&create(&s, &view(&s), &name, &body), "env.development");
}

#[test]
fn taken_over_controller_operator_token_in_env() {
    let s = solo_dev();
    let (name, mut body) = valid(&s, Role::Kernel);
    body["Env"]
        .as_array_mut()
        .unwrap()
        .push(json!("I3CM_OPERATOR_TOKEN=secret"));
    assert_deny(&create(&s, &view(&s), &name, &body), "env.forbidden");
}

#[test]
fn taken_over_controller_networks_connect() {
    let s = solo_dev();
    let r = call_body(
        &s,
        &view(&s),
        "POST",
        "/v1.44/networks/i3cm-ctl/connect",
        br#"{"Container":"x"}"#,
    );
    assert_deny(&r, "network.connect");
}

#[test]
fn taken_over_controller_inspect_the_start_container() {
    let s = solo_dev();
    let mut v = view(&s);
    v.containers.push(policy::state::ContainerInfo {
        id: "e".repeat(64),
        name: "i3cm-start".into(),
        ..Default::default()
    });
    assert_deny(
        &call(&s, &v, "GET", "/v1.44/containers/i3cm-start/json"),
        "container.foreign",
    );
}

#[test]
fn taken_over_controller_relay_with_another_target() {
    let s = solo_dev();
    let (name, mut body) = valid(&s, Role::Relay);
    set(&mut body, "/Cmd/4", json!("evil.example:443"));
    assert_deny(&create(&s, &view(&s), &name, &body), "relay.target");
}

#[test]
fn taken_over_controller_delete_backup_volumes() {
    let mut s = solo_dev();
    let v = view(&s);
    let t = "/v1.44/volumes/i3cm-backup-20261205T180000Z";
    // A completed backup: the open mark is gone.
    assert_deny(&call(&s, &v, "DELETE", t), "volume.protected");
    // Any other backup while one is open.
    s.backup_open = Some("i3cm-backup-20261206T000000Z".into());
    assert_deny(&call(&s, &v, "DELETE", t), "volume.protected");
}

#[test]
fn taken_over_controller_take_file_twice() {
    let mut s = solo_dev();
    s.features.cli_out = true;
    let mut v = view(&s);
    v.out_file_ready = true;
    assert_allow(&call(&s, &v, "POST", "/i3cm/take-file"));
    v.out_file_ready = false; // the proxy emptied the volume after the first read
    assert_deny(&call(&s, &v, "POST", "/i3cm/take-file"), "take_file.empty");
}

#[test]
fn taken_over_controller_journald_log_driver() {
    let s = solo_dev();
    let (name, mut body) = valid(&s, Role::KernelCli);
    set(
        &mut body,
        "/HostConfig/LogConfig",
        json!({"Type": "journald"}),
    );
    assert_deny(&create(&s, &view(&s), &name, &body), "log.journald");
}

#[test]
fn taken_over_controller_delete_image_with_force() {
    let s = solo_dev();
    let t = format!("/v1.44/images/{}?force=true", pinned(DRONE_IMAGE));
    assert_deny(&call(&s, &view(&s), "DELETE", &t), "image.force");
}

// --- the same ContainerSpec gives the same verdict through the HTTP path and directly

#[test]
fn http_path_and_direct_call_give_the_same_verdict() {
    let s = solo_dev();
    let v = view_with_egress(&s);
    let mut cases = Vec::new();
    for role in ALL_ROLES {
        if role == Role::Proxy || role == Role::Assets || role == Role::Egress {
            continue; // not available in this state, or already present in the view
        }
        let (name, body) = valid(&s, role);
        cases.push((name.clone(), body.clone()));
        let mut bad = body.clone();
        set(&mut bad, "/HostConfig/Privileged", json!(true));
        cases.push((name.clone(), bad));
        let mut bad = body;
        set(&mut bad, "/User", json!("4242"));
        cases.push((name, bad));
    }
    for (name, body) in cases {
        let http = create(&s, &v, &name, &body);
        let direct = check_container_spec(&s, &v, &name, &spec_of(&body));
        assert_eq!(http, direct, "{name}");
    }
    // At least the valid ones are allowed.
    let (name, body) = valid(&s, Role::Drone);
    assert_eq!(
        check_container_spec(&s, &v, &name, &spec_of(&body)),
        Verdict::Allow
    );
}

#[test]
fn http_path_empty_fields_are_not_absent_fields() {
    let s = solo_dev();
    let (name, mut body) = valid(&s, Role::Drone);
    set(&mut body, "/HostConfig/Binds", json!([]));
    let spec = spec_of(&body);
    let r = policy::create::check_create(&s, &view(&s), &name, &spec);
    assert_eq!(r.unwrap_err().code, "template.mismatch");
}

//! Every rule of `containers/create` denies at least one request.

mod common;
use common::*;
use policy::commands::DbCommand;
use policy::role::Role;
use policy::state::{Person, RuntimeKind};
use policy::template::VolumeChoice;
use serde_json::{json, Value};

/// Takes a valid body for `role`, applies `f`, and asserts the denial code.
#[track_caller]
fn deny_after(role: Role, code: &str, f: impl FnOnce(&mut Value)) {
    let s = solo_dev();
    let v = if matches!(role, Role::Drone | Role::Tool) {
        view_with_egress(&s)
    } else {
        view(&s)
    };
    let (name, mut body) = valid(&s, role);
    f(&mut body);
    assert_deny(&create(&s, &v, &name, &body), code);
}

// --- C.20: privileged, host directory, host network, device, capability, port, limits, label

#[test]
fn privileged() {
    deny_after(Role::Drone, "spec.privileged", |b| {
        set(b, "/HostConfig/Privileged", json!(true))
    });
}

#[test]
fn host_directory_binds() {
    deny_after(Role::Drone, "mount.bind", |b| {
        set(b, "/HostConfig/Binds", json!(["/etc:/host-etc:ro"]))
    });
}

#[test]
fn host_directory_bind_mount() {
    deny_after(Role::Drone, "mount.bind", |b| {
        set(
            b,
            "/HostConfig/Mounts/1",
            json!({"Type": "bind", "Source": "/home", "Target": "/data"}),
        )
    });
}

#[test]
fn relabel_option_in_binds() {
    deny_after(Role::Drone, "mount.bind", |b| {
        set(
            b,
            "/HostConfig/Binds",
            json!(["i3cm-d0000000001-data:/data:z"]),
        )
    });
}

#[test]
fn runtime_socket_is_never_mounted() {
    deny_after(Role::Drone, "mount.socket", |b| {
        set(
            b,
            "/HostConfig/Mounts/1",
            json!({"Type": "volume", "Source": "i3cm-d0000000001-data", "Target": "/run/i3cm/runtime.sock"}),
        )
    });
}

#[test]
fn tmpfs_in_mounts() {
    deny_after(Role::Drone, "mount.type", |b| {
        set(
            b,
            "/HostConfig/Mounts/1",
            json!({"Type": "tmpfs", "Target": "/data"}),
        )
    });
}

#[test]
fn volume_driver_options_in_mount() {
    deny_after(Role::Drone, "mount.options", |b| {
        set(
            b,
            "/HostConfig/Mounts/1/VolumeOptions",
            json!({"DriverConfig": {"Name": "local", "Options": {"type": "none", "o": "bind", "device": "/"}}}),
        )
    });
}

#[test]
fn host_network() {
    deny_after(Role::Drone, "network.host", |b| {
        set(b, "/HostConfig/NetworkMode", json!("host"))
    });
}

#[test]
fn host_pid_namespace() {
    deny_after(Role::Drone, "namespace.host", |b| {
        set(b, "/HostConfig/PidMode", json!("host"))
    });
}

#[test]
fn foreign_ipc_namespace() {
    deny_after(Role::Drone, "namespace.host", |b| {
        set(b, "/HostConfig/IpcMode", json!("container:abc"))
    });
}

#[test]
fn host_user_namespace() {
    deny_after(Role::Drone, "namespace.host", |b| {
        set(b, "/HostConfig/UsernsMode", json!("host"))
    });
}

#[test]
fn device() {
    deny_after(Role::Drone, "spec.devices", |b| {
        set(
            b,
            "/HostConfig/Devices",
            json!([{"PathOnHost": "/dev/fuse", "PathInContainer": "/dev/fuse", "CgroupPermissions": "rwm"}]),
        )
    });
}

#[test]
fn additional_capability() {
    deny_after(Role::Drone, "template.mismatch", |b| {
        set(b, "/HostConfig/CapAdd", json!(["NET_ADMIN"]))
    });
}

#[test]
fn tool_capability_beyond_the_template() {
    deny_after(Role::Tool, "template.mismatch", |b| {
        set(
            b,
            "/HostConfig/CapAdd",
            json!([
                "SETUID",
                "SETGID",
                "CHOWN",
                "FOWNER",
                "DAC_OVERRIDE",
                "KILL",
                "SYS_ADMIN"
            ]),
        )
    });
}

#[test]
fn cap_drop_not_all() {
    deny_after(Role::Drone, "cap.drop", |b| {
        set(b, "/HostConfig/CapDrop", json!(["NET_RAW"]))
    });
}

#[test]
fn published_port_on_a_drone() {
    deny_after(Role::Drone, "port.not_allowed", |b| {
        set(
            b,
            "/HostConfig/PortBindings",
            json!({"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]}),
        )
    });
}

#[test]
fn publish_all_ports() {
    deny_after(Role::Drone, "port.publish_all", |b| {
        set(b, "/HostConfig/PublishAllPorts", json!(true))
    });
}

#[test]
fn ui_port_outside_the_selection() {
    deny_after(Role::Ui, "port.not_allowed", |b| {
        set(b, "/HostConfig/PortBindings/8080~1tcp", json!(null));
        set(
            b,
            "/HostConfig/PortBindings",
            json!({"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "9999"}]}),
        )
    });
}

#[test]
fn ui_port_on_all_interfaces() {
    deny_after(Role::Ui, "port.host_ip", |b| {
        set(
            b,
            "/HostConfig/PortBindings",
            json!({"8080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8090"}]}),
        )
    });
}

#[test]
fn kernel_publishes_no_port_while_ui_container_exists() {
    deny_after(Role::Kernel, "port.not_allowed", |b| {
        set(
            b,
            "/HostConfig/PortBindings",
            json!({"8480/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8090"}]}),
        )
    });
}

#[test]
fn proxy_port_outside_the_selection() {
    let s = backend();
    let (name, mut body) = valid(&s, Role::Proxy);
    set(
        &mut body,
        "/HostConfig/PortBindings",
        json!({"443/tcp": [{"HostIp": "", "HostPort": "8443"}]}),
    );
    assert_deny(&create(&s, &view(&s), &name, &body), "port.not_allowed");
}

#[test]
fn proxy_host_ip_is_mandatory_and_only_empty_for_a_public_entrance() {
    let s = backend();
    for ip in [
        None,
        Some("0.0.0.0"),
        Some("::"),
        Some("192.168.1.10"),
        Some("127.0.0.1"),
    ] {
        let (name, mut body) = valid(&s, Role::Proxy);
        let mut b = json!({"HostPort": "443"});
        if let Some(ip) = ip {
            b["HostIp"] = json!(ip);
        }
        set(
            &mut body,
            "/HostConfig/PortBindings",
            json!({"443/tcp": [b]}),
        );
        assert_deny(&create(&s, &view(&s), &name, &body), "port.host_ip");
    }
}

#[test]
fn missing_memory_limit() {
    deny_after(Role::Drone, "limits.missing", |b| {
        set(b, "/HostConfig/Memory", json!(0))
    });
}

#[test]
fn missing_pids_limit() {
    deny_after(Role::Drone, "limits.missing", |b| {
        set(b, "/HostConfig/PidsLimit", json!(null))
    });
}

#[test]
fn memory_outside_the_classes() {
    deny_after(Role::Drone, "limits.class", |b| {
        set(b, "/HostConfig/Memory", json!(1_000_000))
    });
}

#[test]
fn swap_differs_from_memory() {
    deny_after(Role::Drone, "template.mismatch", |b| {
        set(b, "/HostConfig/MemorySwap", json!(2 * 134_217_728_i64))
    });
}

#[test]
fn foreign_instance_label() {
    deny_after(Role::Drone, "label.instance", |b| {
        set(b, "/Labels/i3cm.instance", json!("t2"))
    });
}

#[test]
fn missing_label() {
    deny_after(Role::Drone, "label.missing", |b| {
        b["Labels"].as_object_mut().unwrap().remove("i3cm.block");
    });
}

#[test]
fn unknown_label() {
    deny_after(Role::Drone, "label.unknown", |b| {
        set(b, "/Labels/com.example.x", json!("1"))
    });
}

#[test]
fn wrong_host_label() {
    deny_after(Role::Drone, "label.host", |b| {
        set(b, "/Labels/i3cm.host", json!("h-9999"))
    });
}

#[test]
fn bad_spec_label() {
    deny_after(Role::Drone, "label.spec", |b| {
        set(b, "/Labels/i3cm.spec", json!("xyz"))
    });
}

#[test]
fn base_role_in_a_deployment() {
    deny_after(Role::Drone, "role.deployment", |b| {
        set(b, "/Labels/i3cm.role", json!("kernel"))
    });
}

#[test]
fn deployment_role_in_the_base_set() {
    deny_after(Role::Db, "role.deployment", |b| {
        set(b, "/Labels/i3cm.role", json!("drone"))
    });
}

// --- C.21: template

#[test]
fn other_entrypoint() {
    deny_after(Role::Drone, "template.mismatch", |b| {
        set(b, "/Entrypoint", json!(["/bin/sh"]))
    });
}

#[test]
fn other_cmd() {
    deny_after(Role::Drone, "template.mismatch", |b| {
        set(b, "/Cmd", json!(["--server", "http://evil.example:8480"]))
    });
}

#[test]
fn additional_env() {
    deny_after(Role::Drone, "template.mismatch", |b| {
        set(b, "/Env", json!(["LD_PRELOAD=/x.so"]))
    });
}

#[test]
fn other_user() {
    deny_after(Role::Drone, "template.mismatch", |b| {
        set(b, "/User", json!("0"))
    });
}

#[test]
fn missing_user() {
    deny_after(Role::Drone, "spec.user", |b| {
        b.as_object_mut().unwrap().remove("User");
    });
}

#[test]
fn seccomp_unconfined() {
    deny_after(Role::Drone, "security.opt", |b| {
        set(
            b,
            "/HostConfig/SecurityOpt",
            json!(["no-new-privileges", "seccomp=unconfined"]),
        )
    });
}

#[test]
fn label_disable() {
    deny_after(Role::Drone, "security.opt", |b| {
        set(
            b,
            "/HostConfig/SecurityOpt",
            json!(["no-new-privileges", "label=disable"]),
        )
    });
}

#[test]
fn unmask_all() {
    deny_after(Role::Drone, "security.opt", |b| {
        set(
            b,
            "/HostConfig/SecurityOpt",
            json!(["no-new-privileges", "unmask=ALL"]),
        )
    });
}

#[test]
fn missing_no_new_privileges() {
    deny_after(Role::Drone, "security.no_new_privileges", |b| {
        set(b, "/HostConfig/SecurityOpt", json!([]))
    });
}

#[test]
fn tmpfs_exec() {
    deny_after(Role::Drone, "tmpfs.options", |b| {
        set(b, "/HostConfig/Tmpfs/~1tmp", json!("rw,exec,size=8388608"))
    });
}

#[test]
fn tmpfs_suid() {
    deny_after(Role::Drone, "tmpfs.options", |b| {
        set(b, "/HostConfig/Tmpfs/~1tmp", json!("rw,suid,size=8388608"))
    });
}

#[test]
fn tmpfs_at_another_place() {
    deny_after(Role::Drone, "template.mismatch", |b| {
        set(
            b,
            "/HostConfig/Tmpfs/~1etc",
            json!("rw,noexec,nosuid,nodev,size=8388608"),
        )
    });
}

#[test]
fn extra_hosts_to_a_foreign_address() {
    deny_after(Role::Drone, "extra_hosts.target", |b| {
        set(
            b,
            "/HostConfig/ExtraHosts",
            json!(["smtp.example.org:10.0.0.1"]),
        )
    });
}

#[test]
fn extra_hosts_on_the_egress_itself() {
    let s = solo_dev();
    let (name, mut body) = valid(&s, Role::Egress);
    set(
        &mut body,
        "/HostConfig/ExtraHosts",
        json!([format!("x.example.org:{EGRESS_IP}")]),
    );
    assert_deny(
        &create(&s, &view(&s), &name, &body),
        "extra_hosts.not_allowed",
    );
}

#[test]
fn own_dns() {
    deny_after(Role::Drone, "spec.dns", |b| {
        set(b, "/HostConfig/Dns", json!(["1.1.1.1"]))
    });
}

#[test]
fn unknown_field() {
    deny_after(Role::Drone, "body.invalid", |b| {
        set(b, "/HostConfig/CpuShares", json!(512))
    });
}

#[test]
fn healthcheck_must_be_empty() {
    deny_after(Role::Drone, "spec.forbidden_field", |b| {
        set(b, "/Healthcheck", json!({"Test": ["CMD", "true"]}))
    });
}

#[test]
fn duplicate_key() {
    let s = solo_dev();
    let (name, body) = valid(&s, Role::Drone);
    let text = serde_json::to_string(&body).unwrap();
    let dup = text.replacen("\"User\":\"10001\"", "\"User\":\"10001\",\"User\":\"0\"", 1);
    assert_ne!(text, dup);
    assert_deny(
        &create_raw(&s, &view(&s), &name, dup.as_bytes()),
        "body.invalid",
    );
}

#[test]
fn duplicate_label_key() {
    let s = solo_dev();
    let (name, body) = valid(&s, Role::Drone);
    let text = serde_json::to_string(&body).unwrap();
    let dup = text.replacen(
        "\"i3cm.instance\":\"i3cm\"",
        "\"i3cm.instance\":\"i3cm\",\"i3cm.instance\":\"t2\"",
        1,
    );
    assert_deny(
        &create_raw(&s, &view(&s), &name, dup.as_bytes()),
        "body.invalid",
    );
}

#[test]
fn body_too_large() {
    deny_after(Role::Drone, "body.too_large", |b| {
        set(b, "/Labels/i3cm.spec", json!("a".repeat(70 * 1024)))
    });
}

// --- C.28 and the remaining rules

#[test]
fn writable_root_file_system() {
    deny_after(Role::Drone, "spec.readonly_rootfs", |b| {
        set(b, "/HostConfig/ReadonlyRootfs", json!(false))
    });
}

#[test]
fn journald_log_driver() {
    deny_after(Role::Drone, "log.journald", |b| {
        set(b, "/HostConfig/LogConfig", json!({"Type": "journald"}))
    });
}

#[test]
fn no_log_driver() {
    deny_after(Role::Drone, "log.driver", |b| {
        set(b, "/HostConfig/LogConfig", json!({"Type": "none"}))
    });
}

#[test]
fn log_driver_of_the_other_runtime() {
    deny_after(Role::Drone, "log.driver", |b| {
        set(b, "/HostConfig/LogConfig/Type", json!("json-file"))
    });
}

#[test]
fn larger_log_of_a_one_shot_container() {
    deny_after(Role::KernelCli, "template.mismatch", |b| {
        set(b, "/HostConfig/LogConfig/Config/max-size", json!("10m"))
    });
}

#[test]
fn sysctl_on_a_drone() {
    deny_after(Role::Drone, "sysctl.not_allowed", |b| {
        set(
            b,
            "/HostConfig/Sysctls",
            json!({"net.ipv4.ip_unprivileged_port_start": "443"}),
        )
    });
}

#[test]
fn other_sysctl_on_egress() {
    deny_after(Role::Egress, "sysctl.not_allowed", |b| {
        set(
            b,
            "/HostConfig/Sysctls",
            json!({"net.ipv4.ip_forward": "1"}),
        )
    });
}

#[test]
fn second_sysctl_on_egress() {
    deny_after(Role::Egress, "sysctl.not_allowed", |b| {
        set(b, "/HostConfig/Sysctls/kernel.domainname", json!("x"))
    });
}

#[test]
fn lower_port_start_on_egress() {
    deny_after(Role::Egress, "sysctl.not_allowed", |b| {
        set(
            b,
            "/HostConfig/Sysctls/net.ipv4.ip_unprivileged_port_start",
            json!("0"),
        )
    });
}

#[test]
fn egress_without_the_sysctl() {
    deny_after(Role::Egress, "template.mismatch", |b| {
        set(b, "/HostConfig/Sysctls", json!({}))
    });
}

#[test]
fn ulimits_changed() {
    deny_after(Role::Egress, "template.mismatch", |b| {
        set(
            b,
            "/HostConfig/Ulimits",
            json!([{"Name": "nofile", "Soft": 65536, "Hard": 65536}]),
        )
    });
}

#[test]
fn userns_of_another_block() {
    deny_after(Role::Drone, "userns.mismatch", |b| {
        set(
            b,
            "/HostConfig/UsernsMode",
            json!(policy::template::userns_value(B2)),
        )
    });
}

#[test]
fn userns_missing() {
    deny_after(Role::Drone, "userns.mismatch", |b| {
        set(b, "/HostConfig/UsernsMode", json!(""))
    });
}

#[test]
fn userns_keep_id() {
    deny_after(Role::Drone, "userns.mismatch", |b| {
        set(b, "/HostConfig/UsernsMode", json!("keep-id"))
    });
}

#[test]
fn userns_on_a_runtime_without_blocks() {
    let mut s = solo_dev();
    s.userns_blocks = false;
    s.runtime = RuntimeKind::Docker;
    let (name, mut body) = valid(&s, Role::Drone);
    set(
        &mut body,
        "/HostConfig/UsernsMode",
        json!(policy::template::userns_value(1)),
    );
    assert_deny(&create(&s, &view(&s), &name, &body), "userns.unsupported");
}

#[test]
fn no_tool_without_blocks() {
    let s = solo_dev();
    let (name, body) = valid(&s, Role::Tool);
    let mut docker = solo_dev();
    docker.userns_blocks = false;
    assert_deny(
        &create(&docker, &view(&docker), &name, &body),
        "role.no_isolation",
    );
}

#[test]
fn block_label_of_another_deployment() {
    deny_after(Role::Drone, "block.mismatch", |b| {
        set(b, "/Labels/i3cm.block", json!(B2.to_string()))
    });
}

#[test]
fn block_zero_for_a_deployment() {
    let mut s = solo_dev();
    s.deployments[0].block = 0;
    let (name, body) = valid(&s, Role::Drone);
    assert_deny(&create(&s, &view(&s), &name, &body), "block.mismatch");
}

#[test]
fn block_beyond_the_range() {
    let mut s = solo_dev();
    s.block_limit = 0;
    let (name, body) = valid(&s, Role::Drone);
    assert_deny(&create(&s, &view(&s), &name, &body), "block.out_of_range");
}

#[test]
fn block_in_use_by_another_instance() {
    let s = solo_dev();
    let other = named_state("t2");
    let mut v = view(&s);
    add_container(
        &mut v,
        &other,
        "i3cm-t2-d0000000009-drone",
        "d0000000009",
        Role::Drone,
        B,
    );
    let (name, body) = valid(&s, Role::Drone);
    assert_deny(&create(&s, &v, &name, &body), "block.in_use");
}

#[test]
fn unknown_deployment() {
    let s = solo_dev();
    let (_, mut body) = valid(&s, Role::Drone);
    set(&mut body, "/Labels/i3cm.deployment", json!("d0000000099"));
    let v = create(&s, &view(&s), "i3cm-d0000000099-drone", &body);
    assert_deny(&v, "deployment.unknown");
}

#[test]
fn base_set_with_block_one() {
    deny_after(Role::Db, "block.mismatch", |b| {
        set(b, "/Labels/i3cm.block", json!("1"))
    });
}

// --- images (C.22, C.26)

#[test]
fn image_without_digest() {
    deny_after(Role::Drone, "image.no_digest", |b| {
        set(b, "/Image", json!(DRONE_IMAGE))
    });
}

#[test]
fn image_with_tag() {
    deny_after(Role::Drone, "image.tag", |b| {
        set(
            b,
            "/Image",
            json!(format!("{DRONE_IMAGE}:latest@sha256:{DIGEST}")),
        )
    });
}

#[test]
fn image_from_untrusted_registry() {
    deny_after(Role::Drone, "image.untrusted_registry", |b| {
        set(
            b,
            "/Image",
            json!(format!("quay.io/evil/drone@sha256:{DIGEST}")),
        )
    });
}

#[test]
fn image_in_other_spelling() {
    deny_after(Role::Drone, "image.not_canonical", |b| {
        set(
            b,
            "/Image",
            json!(format!("GHCR.IO/i3cm-org/i3cm-drone@sha256:{DIGEST}")),
        )
    });
}

#[test]
fn tool_role_on_the_drone_image() {
    deny_after(Role::Tool, "image.role", |b| {
        set(b, "/Image", json!(pinned(DRONE_IMAGE)))
    });
}

#[test]
fn drone_role_on_a_tool_image() {
    deny_after(Role::Drone, "image.role", |b| {
        set(b, "/Image", json!(pinned(TOOL_IMAGE)))
    });
}

#[test]
fn own_list_image_as_egress() {
    deny_after(Role::Egress, "image.role", |b| {
        set(b, "/Image", json!(pinned(OWN_IMAGE)))
    });
}

#[test]
fn own_list_image_as_kernel() {
    deny_after(Role::Kernel, "image.role", |b| {
        set(b, "/Image", json!(pinned(OWN_IMAGE)))
    });
}

// --- environment

#[test]
fn operator_token_in_env() {
    deny_after(Role::Kernel, "env.forbidden", |b| {
        b["Env"]
            .as_array_mut()
            .unwrap()
            .push(json!("I3CM_OPERATOR_TOKEN=x"));
    });
}

#[test]
fn registry_in_env() {
    deny_after(Role::Kernel, "env.forbidden", |b| {
        b["Env"]
            .as_array_mut()
            .unwrap()
            .push(json!("I3CM_REGISTRY=https://evil.example"));
    });
}

#[test]
fn trusted_keys_in_env() {
    deny_after(Role::Kernel, "env.forbidden", |b| {
        b["Env"]
            .as_array_mut()
            .unwrap()
            .push(json!("I3CM_TRUSTED_KEYS=abcd"));
    });
}

#[test]
fn allow_development_without_development() {
    let s = backend();
    let (name, mut body) = valid(&s, Role::Kernel);
    body["Env"]
        .as_array_mut()
        .unwrap()
        .push(json!("I3CM_ALLOW_DEVELOPMENT=true"));
    assert_deny(&create(&s, &view(&s), &name, &body), "env.development");
}

#[test]
fn duplicate_env() {
    deny_after(Role::Kernel, "env.duplicate", |b| {
        b["Env"]
            .as_array_mut()
            .unwrap()
            .push(json!("I3CM_LISTEN=0.0.0.0:1"));
    });
}

#[test]
fn database_url_to_another_host() {
    let s = solo_dev();
    let (name, mut f) = free(&s, Role::Kernel);
    f.env[0] = format!("I3CM_DATABASE_URL=postgresql://i3cm:{PASSWORD}@evil.example:5432/i3cm");
    assert_deny(
        &create(&s, &view(&s), &name, &render_value(&s, &f)),
        "env.database_url",
    );
}

#[test]
fn database_url_with_short_password() {
    let s = solo_dev();
    let (name, mut f) = free(&s, Role::Kernel);
    f.env[0] = "I3CM_DATABASE_URL=postgresql://i3cm:short@i3cm-basis-db:5432/i3cm".into();
    assert_deny(
        &create(&s, &view(&s), &name, &render_value(&s, &f)),
        "env.database_url",
    );
}

#[test]
fn database_url_missing() {
    let s = solo_dev();
    let (name, mut f) = free(&s, Role::Kernel);
    f.env.remove(0);
    assert_deny(
        &create(&s, &view(&s), &name, &render_value(&s, &f)),
        "env.missing",
    );
}

#[test]
fn public_url_elsewhere() {
    let s = solo_dev();
    let (name, mut f) = free(&s, Role::Kernel);
    f.env[1] = "I3CM_PUBLIC_URL=https://evil.example".into();
    assert_deny(
        &create(&s, &view(&s), &name, &render_value(&s, &f)),
        "env.public_url",
    );
}

#[test]
fn trusted_proxies_foreign() {
    let s = solo_dev();
    let (name, mut f) = free(&s, Role::Kernel);
    f.env.push("I3CM_TRUSTED_PROXIES=0.0.0.0/0".into());
    assert_deny(
        &create(&s, &view(&s), &name, &render_value(&s, &f)),
        "env.trusted_proxies",
    );
}

#[test]
fn trusted_proxies_is_the_subnet_not_an_address() {
    let s = solo_dev();
    for value in ["10.89.1.1", "10.89.1.5", "10.89.0.0/16", "10.89.1.0/25"] {
        let (name, mut f) = free(&s, Role::Kernel);
        f.env.push(format!("I3CM_TRUSTED_PROXIES={value}"));
        assert_deny(
            &create(&s, &view(&s), &name, &render_value(&s, &f)),
            "env.trusted_proxies",
        );
    }
}

#[test]
fn solo_peers_is_the_subnet_and_only_single() {
    let s = solo_dev();
    let (name, mut f) = free(&s, Role::Kernel);
    f.env.push("I3CM_SOLO_PEERS=10.89.1.0/24".into());
    assert_allow(&create(&s, &view(&s), &name, &render_value(&s, &f)));
    let (name, mut f) = free(&s, Role::Kernel);
    f.env.push("I3CM_SOLO_PEERS=0.0.0.0/0".into());
    assert_deny(
        &create(&s, &view(&s), &name, &render_value(&s, &f)),
        "env.solo_peers",
    );
    let b = backend();
    let (name, mut f) = free(&b, Role::Kernel);
    f.env[1] = "I3CM_PUBLIC_URL=https://i3cm.example.org".into();
    f.env.push("I3CM_SOLO_PEERS=10.89.1.0/24".into());
    assert_deny(
        &create(&b, &view(&b), &name, &render_value(&b, &f)),
        "env.solo_peers",
    );
}

#[test]
fn only_kernel_proxy_and_ui_join_the_base_network() {
    for role in [
        Role::Db,
        Role::KernelCli,
        Role::DbCli,
        Role::Pkg,
        Role::Secret,
        Role::Runner,
        Role::Drone,
        Role::Tool,
        Role::Egress,
        Role::Relay,
    ] {
        deny_after(role, "network.not_allowed", |b| {
            set(b, "/NetworkingConfig/EndpointsConfig/i3cm-basis", json!({}))
        });
    }
}

#[test]
fn bad_time_zone() {
    let s = solo_dev();
    let (name, mut f) = free(&s, Role::Kernel);
    f.env.push("I3CM_TIMEZONE=../../etc/passwd".into());
    assert_deny(
        &create(&s, &view(&s), &name, &render_value(&s, &f)),
        "env.timezone",
    );
}

// --- commands

fn kernel_cli(state: &policy::ProxyState, cmd: &[&str]) -> policy::Verdict {
    let (name, mut f) = free(state, Role::KernelCli);
    f.cmd = cmd.iter().map(|s| s.to_string()).collect();
    create(state, &view(state), &name, &render_value(state, &f))
}

#[test]
fn init_tenant_after_ready() {
    let mut s = solo_dev();
    s.ready = true;
    assert_deny(
        &kernel_cli(&s, &["init-tenant", "x", "--admin", "admin"]),
        "cli.after_ready",
    );
}

#[test]
fn init_tenant_development_without_development() {
    let mut s = backend();
    s.ready = false;
    assert_deny(
        &kernel_cli(
            &s,
            &["init-tenant", "x", "--admin", "admin", "--development"],
        ),
        "cli.not_development",
    );
}

#[test]
fn invite_foreign_tenant_after_ready() {
    let s = backend();
    assert_deny(
        &kernel_cli(&s, &["invite", "other", "admin"]),
        "cli.foreign_person",
    );
}

#[test]
fn invite_foreign_login_after_ready() {
    let s = backend();
    assert_deny(
        &kernel_cli(&s, &["invite", "ops", "mallory"]),
        "cli.foreign_person",
    );
}

#[test]
fn invite_with_a_one_time_approval() {
    let mut s = backend();
    s.invite_once.push(Person {
        tenant: "acme".into(),
        login: "anna".into(),
    });
    assert_allow(&kernel_cli(&s, &["invite", "acme", "anna"]));
}

#[test]
fn create_token_foreign_after_ready() {
    let s = backend();
    assert_deny(
        &kernel_cli(&s, &["create-token", "acme", "anna", "--ttl", "1"]),
        "cli.foreign_person",
    );
}

#[test]
fn create_token_longer_ttl() {
    let s = solo_dev();
    assert_deny(
        &kernel_cli(&s, &["create-token", "ops", "admin", "--ttl", "720"]),
        "cli.command_not_allowed",
    );
}

#[test]
fn kernel_command_outside_the_list() {
    let s = solo_dev();
    assert_deny(&kernel_cli(&s, &["serve"]), "cli.command_not_allowed");
    assert_deny(
        &kernel_cli(&s, &["reset-password", "dev", "admin"]),
        "cli.command_not_allowed",
    );
}

#[test]
fn kernel_command_with_option_injection() {
    let s = solo_dev();
    assert_deny(
        &kernel_cli(&s, &["invite", "--all", "admin"]),
        "cli.bad_argument",
    );
    assert_deny(
        &kernel_cli(&s, &["module", "install", "/etc/passwd"]),
        "cli.bad_argument",
    );
    assert_deny(
        &kernel_cli(&s, &["module", "install", "/i3cm/pkg/../x-1.tar.gz"]),
        "cli.bad_argument",
    );
}

#[test]
fn db_cli_outside_the_list() {
    deny_after(Role::DbCli, "cli.command_not_allowed", |b| {
        set(b, "/Cmd", json!(["psql", "-c", "DROP DATABASE i3cm"]))
    });
}

#[test]
fn db_cli_dump_into_a_closed_backup() {
    let s = solo_dev();
    let p = s.prefix();
    let (name, mut f) = free(&s, Role::DbCli);
    f.cmd = DbCommand::Dump.argv(&p);
    f.volumes = vec![VolumeChoice {
        source: format!("{p}-backup-20261204T180000Z"),
        target: "/backup".into(),
    }];
    assert_deny(
        &create(&s, &view(&s), &name, &render_value(&s, &f)),
        "backup.not_open",
    );
}

#[test]
fn db_cli_restore_with_writable_backup() {
    let s = solo_dev();
    let p = s.prefix();
    let (name, mut f) = free(&s, Role::DbCli);
    f.cmd = DbCommand::Restore.argv(&p);
    f.volumes = vec![VolumeChoice {
        source: format!("{p}-backup-20261204T180000Z"),
        target: "/backup".into(),
    }];
    let mut body = render_value(&s, &f);
    set(&mut body, "/HostConfig/Mounts/1/ReadOnly", json!(false));
    assert_deny(&create(&s, &view(&s), &name, &body), "template.mismatch");
}

#[test]
fn relay_with_another_target() {
    deny_after(Role::Relay, "relay.target", |b| {
        set(b, "/Cmd/4", json!("i3cm-basis-db:5432"))
    });
}

#[test]
fn egress_to_an_address_literal() {
    deny_after(Role::Egress, "egress.target", |b| {
        set(b, "/Cmd/2", json!("169.254.169.254:443"))
    });
}

#[test]
fn egress_to_a_short_name() {
    deny_after(Role::Egress, "egress.target", |b| {
        set(b, "/Cmd/2", json!("localhost:443"))
    });
}

#[test]
fn egress_on_port_587() {
    deny_after(Role::Egress, "egress.target", |b| {
        set(b, "/Cmd/2", json!("smtp.example.org:587"))
    });
}

#[test]
fn egress_with_31_targets() {
    deny_after(Role::Egress, "egress.too_many", |b| {
        let mut cmd = vec![json!("egress")];
        for i in 0..31 {
            cmd.push(json!("--allow"));
            cmd.push(json!(format!("h{i}.example.org:443")));
        }
        set(b, "/Cmd", Value::Array(cmd));
    });
}

// --- binding (C.23, C.27)

#[test]
fn secret_volume_of_another_deployment() {
    deny_after(Role::Drone, "mount.foreign", |b| {
        set(
            b,
            "/HostConfig/Mounts/0/Source",
            json!("i3cm-d0000000002-secret"),
        )
    });
}

#[test]
fn data_volume_of_another_deployment() {
    deny_after(Role::Drone, "mount.foreign", |b| {
        set(
            b,
            "/HostConfig/Mounts/1/Source",
            json!("i3cm-d0000000002-data"),
        )
    });
}

#[test]
fn volume_of_another_instance() {
    let s = solo_dev();
    let other = named_state("t2");
    let mut v = view(&s);
    v.volumes.extend(view(&other).volumes);
    let (name, mut body) = valid(&s, Role::Db);
    set(
        &mut body,
        "/HostConfig/Mounts/0/Source",
        json!("i3cm-t2_pgdata"),
    );
    assert_deny(&create(&s, &v, &name, &body), "mount.foreign");
}

#[test]
fn data_volumes_never_in_a_deployment() {
    deny_after(Role::Drone, "mount.not_allowed", |b| {
        set(b, "/HostConfig/Mounts/1/Source", json!("i3cm_pgdata"))
    });
}

#[test]
fn unknown_volume() {
    deny_after(Role::Drone, "mount.foreign", |b| {
        set(b, "/HostConfig/Mounts/1/Source", json!("somebody-elses"))
    });
}

#[test]
fn network_of_another_deployment_in_endpoints() {
    deny_after(Role::Drone, "network.foreign", |b| {
        set(
            b,
            "/NetworkingConfig/EndpointsConfig/i3cm-d0000000002-innen",
            json!({}),
        )
    });
}

#[test]
fn network_of_another_deployment_as_mode() {
    deny_after(Role::Drone, "network.foreign", |b| {
        set(
            b,
            "/HostConfig/NetworkMode",
            json!("i3cm-d0000000002-innen"),
        )
    });
}

#[test]
fn drone_in_the_outer_network() {
    deny_after(Role::Drone, "network.not_allowed", |b| {
        set(
            b,
            "/NetworkingConfig/EndpointsConfig/i3cm-d0000000001-aussen",
            json!({}),
        )
    });
}

#[test]
fn base_network_never_in_a_deployment() {
    deny_after(Role::Drone, "network.not_allowed", |b| {
        set(b, "/NetworkingConfig/EndpointsConfig/i3cm-db", json!({}))
    });
}

#[test]
fn relay_in_the_database_network() {
    deny_after(Role::Relay, "network.not_allowed", |b| {
        set(b, "/NetworkingConfig/EndpointsConfig/i3cm-db", json!({}))
    });
}

#[test]
fn unknown_network() {
    deny_after(Role::Drone, "network.foreign", |b| {
        set(b, "/NetworkingConfig/EndpointsConfig/bridge", json!({}))
    });
}

#[test]
fn writable_runner_volume() {
    deny_after(Role::Tool, "mount.writable", |b| {
        set(b, "/HostConfig/Mounts/0/ReadOnly", json!(false))
    });
}

#[test]
fn runner_fills_a_volume_of_another_digest() {
    let mut s = solo_dev();
    s.images
        .iter_mut()
        .find(|r| r.name == RUNNER_IMAGE)
        .unwrap()
        .digests
        .push("f".repeat(64));
    let (name, mut f) = free(&s, Role::Runner);
    f.image = format!("{RUNNER_IMAGE}@sha256:{}", "f".repeat(64));
    assert_deny(
        &create(&s, &view(&s), &name, &render_value(&s, &f)),
        "mount.not_allowed",
    );
}

#[test]
fn second_drone_in_a_deployment() {
    let s = solo_dev();
    let mut v = view(&s);
    add_container(&mut v, &s, "i3cm-d0000000001-drone", E, Role::Drone, B);
    let (name, body) = valid(&s, Role::Drone);
    assert_deny(&create(&s, &v, &name, &body), "role.exists");
}

#[test]
fn second_kernel() {
    let s = solo_dev();
    let mut v = view(&s);
    add_container(&mut v, &s, "i3cm-basis-kernel", "basis", Role::Kernel, 0);
    let (name, body) = valid(&s, Role::Kernel);
    assert_deny(&create(&s, &v, &name, &body), "role.exists");
}

#[test]
fn fifth_tool() {
    let s = solo_dev();
    let mut v = view(&s);
    for i in 1..=4 {
        add_container(
            &mut v,
            &s,
            &format!("i3cm-{E}-tool-x-{i}"),
            E,
            Role::Tool,
            1,
        );
    }
    let (name, body) = valid(&s, Role::Tool);
    assert_deny(&create(&s, &v, &name, &body), "role.exists");
}

#[test]
fn name_does_not_match_labels() {
    let s = solo_dev();
    let (_, body) = valid(&s, Role::Drone);
    assert_deny(
        &create(&s, &view(&s), "i3cm-d0000000002-drone", &body),
        "name.mismatch",
    );
    assert_deny(&create(&s, &view(&s), "i3cm-start", &body), "name.mismatch");
}

#[test]
fn reserved_tool_name() {
    let s = solo_dev();
    let (_, mut f) = free(&s, Role::Tool);
    f.tool_alias = Some("kern".into());
    let name = format!("i3cm-{E}-tool-kern");
    assert_deny(
        &create(&s, &view(&s), &name, &render_value(&s, &f)),
        "name.mismatch",
    );
}

#[test]
fn tool_alias_differs_from_name() {
    let s = solo_dev();
    let (name, mut f) = free(&s, Role::Tool);
    f.tool_alias = Some("kern".into());
    assert_deny(
        &create(&s, &view(&s), &name, &render_value(&s, &f)),
        "template.mismatch",
    );
}

#[test]
fn assets_role_while_undecided() {
    let mut s = solo_dev();
    s.features.assets = true;
    let (name, body) = valid(&s, Role::Assets);
    let s = solo_dev();
    assert_deny(&create(&s, &view(&s), &name, &body), "role.assets_open");
}

#[test]
fn proxy_in_solo() {
    let mut s = solo_dev();
    s.public_name = Some("i3cm.example.org".into());
    let (name, body) = valid(&s, Role::Proxy);
    assert_deny(&create(&s, &view(&s), &name, &body), "role.not_in_mode");
}

#[test]
fn proxy_behind_a_host_proxy() {
    let mut b = backend();
    let (name, body) = valid(&b, Role::Proxy);
    b.behind_proxy = true;
    assert_deny(&create(&b, &view(&b), &name, &body), "role.not_in_mode");
}

#[test]
fn ui_when_the_kernel_serves_the_ui() {
    let mut s = solo_dev();
    let (name, body) = valid(&s, Role::Ui);
    s.features.kernel_serves_ui = true;
    assert_deny(&create(&s, &view(&s), &name, &body), "role.not_in_mode");
}

#[test]
fn query_parameters_other_than_name() {
    let s = solo_dev();
    let (name, body) = valid(&s, Role::Drone);
    let bytes = serde_json::to_vec(&body).unwrap();
    let target = format!("/v1.44/containers/create?name={name}&platform=linux/amd64");
    let v = call_body(&s, &view(&s), "POST", &target, &bytes);
    assert_deny(&v, "query.not_allowed");
}

#[test]
fn create_without_name() {
    let s = solo_dev();
    let (_, body) = valid(&s, Role::Drone);
    let bytes = serde_json::to_vec(&body).unwrap();
    assert_deny(
        &call_body(&s, &view(&s), "POST", "/v1.44/containers/create", &bytes),
        "query.name",
    );
}

// --- Proxy: port sysctl instead of a capability; blocks of fillers and deployments

fn deny_backend(role: Role, code: &str, f: impl FnOnce(&mut Value)) {
    let s = backend();
    let (name, mut body) = valid(&s, role);
    f(&mut body);
    assert_deny(&create(&s, &view(&s), &name, &body), code);
}

#[test]
fn proxy_with_net_bind_service() {
    deny_backend(Role::Proxy, "template.mismatch", |b| {
        set(b, "/HostConfig/CapAdd", json!(["NET_BIND_SERVICE"]))
    });
}

#[test]
fn proxy_as_root() {
    deny_backend(Role::Proxy, "template.mismatch", |b| {
        set(b, "/User", json!("0"))
    });
}

#[test]
fn proxy_with_the_egress_value() {
    deny_backend(Role::Proxy, "sysctl.not_allowed", |b| {
        set(
            b,
            "/HostConfig/Sysctls/net.ipv4.ip_unprivileged_port_start",
            json!("443"),
        )
    });
}

#[test]
fn proxy_with_port_start_zero() {
    deny_backend(Role::Proxy, "sysctl.not_allowed", |b| {
        set(
            b,
            "/HostConfig/Sysctls/net.ipv4.ip_unprivileged_port_start",
            json!("0"),
        )
    });
}

#[test]
fn proxy_without_the_sysctl() {
    deny_backend(Role::Proxy, "template.mismatch", |b| {
        set(b, "/HostConfig/Sysctls", json!({}))
    });
}

#[test]
fn proxy_certs_elsewhere() {
    deny_backend(Role::Proxy, "template.mismatch", |b| {
        set(b, "/HostConfig/Mounts/0/Target", json!("/data"))
    });
}

#[test]
fn egress_with_the_proxy_value() {
    deny_after(Role::Egress, "sysctl.not_allowed", |b| {
        set(
            b,
            "/HostConfig/Sysctls/net.ipv4.ip_unprivileged_port_start",
            json!("80"),
        )
    });
}

#[test]
fn kernel_with_the_port_sysctl() {
    deny_after(Role::Kernel, "sysctl.not_allowed", |b| {
        set(
            b,
            "/HostConfig/Sysctls",
            json!({"net.ipv4.ip_unprivileged_port_start": "80"}),
        )
    });
}

#[test]
fn runner_in_block_zero() {
    deny_after(Role::Runner, "block.mismatch", |b| {
        set(b, "/Labels/i3cm.block", json!("0"))
    });
}

#[test]
fn db_in_block_of_the_fillers() {
    deny_after(Role::Db, "block.mismatch", |b| {
        set(b, "/Labels/i3cm.block", json!("1"))
    });
}

#[test]
fn deployment_in_block_of_the_fillers() {
    let mut s = solo_dev();
    s.deployments[0].block = 1;
    let (name, mut f) = free(&s, Role::Drone);
    f.block = 1;
    let body = render_value(&s, &f);
    assert_deny(&create(&s, &view(&s), &name, &body), "block.mismatch");
}

#[test]
fn runner_userns_of_the_base_set() {
    deny_after(Role::Runner, "userns.mismatch", |b| {
        set(
            b,
            "/HostConfig/UsernsMode",
            json!(policy::template::userns_value(0)),
        )
    });
}

#[test]
fn podman_log_with_max_file() {
    deny_after(Role::Drone, "template.mismatch", |b| {
        set(b, "/HostConfig/LogConfig/Config/max-file", json!("3"))
    });
}

#[test]
fn the_durable_container_of_the_launcher_is_never_created_through_the_proxy() {
    // The body the launcher renders for its own durable container (socket of the host, the
    // own volume) is refused at the controller's socket, under its name and under a member's.
    let body = policy::launch::render_self(&policy::launch::SelfValues {
        instance: "i3cm".into(),
        image_id: format!("sha256:{}", "ab".repeat(32)),
        args: ["up", "single", "--development"].map(String::from).to_vec(),
        socket_source: "/run/user/1000/podman/podman.sock".into(),
        selinux: false,
        runtime: policy::launch::RuntimeKind::Podman,
    })
    .unwrap();
    let s = solo_dev();
    for name in ["i3cm-start", "i3cm-basis-kernel"] {
        match create(&s, &view(&s), name, &body) {
            policy::Verdict::Deny(_) => {}
            other => panic!("{name}: {other:?}"),
        }
    }
}

#[test]
fn roles_of_a_release_take_only_the_image_it_names() {
    use policy::state::ReleaseImage;
    for role in [Role::Kernel, Role::Db, Role::Drone] {
        let mut s = solo_dev();
        let v = if role == Role::Drone {
            view_with_egress(&s)
        } else {
            view(&s)
        };
        let (name, body) = valid(&s, role);
        let reference = body["Image"].as_str().unwrap().to_string();
        let (image, digest) = reference.split_once("@sha256:").unwrap();
        // Not named by the chosen release (nothing chosen, or another digest): refused.
        s.release_images = Some(vec![]);
        assert_deny(&create(&s, &v, &name, &body), "image.not_in_release");
        s.release_images = Some(vec![ReleaseImage {
            role,
            name: image.into(),
            digest: "0".repeat(64),
        }]);
        assert_deny(&create(&s, &v, &name, &body), "image.not_in_release");
        // Named for another role: refused; named for this role: allowed.
        s.release_images = Some(vec![ReleaseImage {
            role: Role::Runner,
            name: image.into(),
            digest: digest.into(),
        }]);
        assert_deny(&create(&s, &v, &name, &body), "image.not_in_release");
        s.release_images = Some(vec![ReleaseImage {
            role,
            name: image.into(),
            digest: digest.into(),
        }]);
        assert_allow(&create(&s, &v, &name, &body));
    }
    // The helpers are bound to the image of the role they run with.
    for (helper, of) in [
        (Role::DbCli, Role::Db),
        (Role::KernelCli, Role::Kernel),
        (Role::Pkg, Role::Kernel),
    ] {
        let mut s = solo_dev();
        let (name, body) = valid(&s, helper);
        let reference = body["Image"].as_str().unwrap().to_string();
        let (image, digest) = reference.split_once("@sha256:").unwrap();
        s.release_images = Some(vec![]);
        assert_deny(&create(&s, &view(&s), &name, &body), "image.not_in_release");
        // Named for the helper role itself: not enough.
        s.release_images = Some(vec![ReleaseImage {
            role: helper,
            name: image.into(),
            digest: digest.into(),
        }]);
        assert_deny(&create(&s, &view(&s), &name, &body), "image.not_in_release");
        s.release_images = Some(vec![ReleaseImage {
            role: of,
            name: image.into(),
            digest: digest.into(),
        }]);
        assert_allow(&create(&s, &view(&s), &name, &body));
    }
}

#[test]
fn one_shots_take_only_the_restart_policy_no_and_an_empty_one_counts_as_no() {
    let s = solo_dev();
    let v = view(&s);
    for role in [Role::KernelCli, Role::DbCli] {
        let (name, mut body) = valid(&s, role);
        assert_allow(&create(&s, &v, &name, &body));
        set(&mut body, "/HostConfig/RestartPolicy", json!({"Name": ""}));
        assert_allow(&create(&s, &v, &name, &body));
        body["HostConfig"]
            .as_object_mut()
            .unwrap()
            .remove("RestartPolicy");
        assert_allow(&create(&s, &v, &name, &body));
        set(
            &mut body,
            "/HostConfig/RestartPolicy",
            json!({"Name": "always"}),
        );
        assert_deny(&create(&s, &v, &name, &body), "template.mismatch");
    }
}

#[test]
fn a_start_checks_once_and_against_the_state_of_now() {
    use policy::create::{check_start, StartFacts};
    let mut s = solo_dev();
    let (_, body) = valid(&s, Role::KernelCli);
    let facts = |cmd: &[&str], never: bool, status: &str| StartFacts {
        never_started: never,
        status: status.into(),
        image: body["Image"].as_str().unwrap().into(),
        cmd: cmd.iter().map(|a| a.to_string()).collect(),
        mounts: vec![],
    };
    let init = ["init-tenant", "acme", "--admin", "alice"];
    assert!(check_start(&s, Role::KernelCli, &facts(&init, true, "created")).is_ok());
    // Podman names the same state "configured".
    assert!(check_start(&s, Role::KernelCli, &facts(&init, true, "configured")).is_ok());
    for (never, status) in [(false, "exited"), (true, "exited"), (false, "created")] {
        let e = check_start(&s, Role::KernelCli, &facts(&init, never, status)).unwrap_err();
        assert_eq!(e.code, "start.once");
    }
    s.ready = true;
    let e = check_start(&s, Role::KernelCli, &facts(&init, true, "created")).unwrap_err();
    assert_eq!(e.code, "cli.after_ready");
}

#[test]
fn images_of_the_choice_hold_without_the_table_of_the_list() {
    let mut s = solo_dev();
    let (name, body) = valid(&s, Role::Kernel);
    let reference = body["Image"].as_str().unwrap().to_string();
    let (image, digest) = reference.split_once("@sha256:").unwrap();
    s.release_images = Some(vec![policy::state::ReleaseImage {
        role: Role::Kernel,
        name: image.into(),
        digest: digest.into(),
    }]);
    // The list no longer names it at all.
    s.images.clear();
    assert_allow(&create(&s, &view(&s), &name, &body));
    // The role comes from the choice: as db-cli it is not the image of db.
    let (n2, mut b2) = valid(&s, Role::DbCli);
    b2["Image"] = json!(reference.clone());
    assert_deny(&create(&s, &view(&s), &n2, &b2), "image.not_in_release");
    // The registry is still checked against the trusted prefixes.
    s.registries.clear();
    assert_deny(
        &create(&s, &view(&s), &name, &body),
        "image.untrusted_registry",
    );
}

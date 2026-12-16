//! Every role with its valid template is allowed.

mod common;
use common::*;
use policy::commands::{DbCommand, DB_COMMANDS};
use policy::role::Role;
use policy::state::{Mode, RuntimeKind};
use policy::template::VolumeChoice;
use serde_json::json;

fn allow(state: &policy::ProxyState, view: &policy::RuntimeView, role: Role) {
    let (name, body) = valid(state, role);
    assert_allow(&create(state, view, &name, &body));
}

#[test]
fn db() {
    let s = solo_dev();
    allow(&s, &view(&s), Role::Db);
}

#[test]
fn kernel_solo_without_published_port() {
    // Without the kernel serving the UI, the ui container publishes the port.
    let s = solo_dev();
    allow(&s, &view(&s), Role::Kernel);
}

#[test]
fn kernel_solo_serving_the_ui_publishes_the_port() {
    let mut s = solo_dev();
    s.features.kernel_serves_ui = true;
    let (name, mut f) = free(&s, Role::Kernel);
    f.publish = true;
    let body = render_value(&s, &f);
    assert_eq!(
        body["HostConfig"]["PortBindings"]["8480/tcp"][0],
        json!({"HostIp": "127.0.0.1", "HostPort": "8090"})
    );
    assert_allow(&create(&s, &view(&s), &name, &body));
}

#[test]
fn kernel_backend_with_https_public_url() {
    let s = backend();
    let (name, mut f) = free(&s, Role::Kernel);
    f.env[1] = "I3CM_PUBLIC_URL=https://i3cm.example.org".into();
    assert_allow(&create(&s, &view(&s), &name, &render_value(&s, &f)));
}

#[test]
fn kernel_with_trusted_proxy_and_time_zone() {
    let s = backend();
    let mut v = view(&s);
    let p = s.prefix();
    add_container(
        &mut v,
        &s,
        &format!("{p}-basis-proxy"),
        "basis",
        Role::Proxy,
        0,
    );
    v.containers
        .last_mut()
        .unwrap()
        .addresses
        .insert(format!("{p}-basis"), "10.89.2.5".into());
    let (name, mut f) = free(&s, Role::Kernel);
    f.env = vec![
        database_url(&s),
        "I3CM_PUBLIC_URL=https://i3cm.example.org".into(),
        "I3CM_TRUSTED_PROXIES=10.89.1.0/24".into(),
        "I3CM_TIMEZONE=Europe/Berlin".into(),
    ];
    assert_allow(&create(&s, &v, &name, &render_value(&s, &f)));
}

#[test]
fn kernel_cli_every_command_before_ready() {
    let s = solo_dev();
    let v = view(&s);
    for cmd in [
        vec![
            "init-tenant",
            "dev",
            "--admin",
            "admin",
            "--development",
            "--time-zone",
            "UTC",
        ],
        vec!["init-tenant", "ops", "--admin", "admin"],
        vec!["module", "install", "/i3cm/pkg/base-mail-1.2.3.tar.gz"],
        vec!["worker", "install", "/i3cm/pkg/base-ocr-0.4.tar.gz"],
        vec!["create-token", "ops", "admin", "--ttl", "1"],
        vec!["invite", "dev", "admin"],
        vec!["invite", "dev", "someone", "--ttl", "24"],
    ] {
        let (name, mut f) = free(&s, Role::KernelCli);
        f.cmd = cmd.iter().map(|s| s.to_string()).collect();
        let body = render_value(&s, &f);
        assert_allow(&create(&s, &v, &name, &body));
    }
}

#[test]
fn kernel_cli_after_ready_for_known_persons() {
    let mut s = solo_dev();
    s.ready = true;
    let v = view(&s);
    for cmd in [
        vec!["invite", "dev", "admin"],
        vec!["create-token", "ops", "admin", "--ttl", "1"],
        vec!["module", "install", "/i3cm/pkg/base-mail-1.2.3.tar.gz"],
    ] {
        let (name, mut f) = free(&s, Role::KernelCli);
        f.cmd = cmd.iter().map(|s| s.to_string()).collect();
        assert_allow(&create(&s, &v, &name, &render_value(&s, &f)));
    }
}

#[test]
fn kernel_cli_with_out_volume() {
    let mut s = solo_dev();
    s.features.cli_out = true;
    let (name, mut f) = free(&s, Role::KernelCli);
    f.volumes = vec![VolumeChoice {
        source: format!("{}-basis-out", s.prefix()),
        target: "/i3cm/out".into(),
    }];
    assert_allow(&create(&s, &view(&s), &name, &render_value(&s, &f)));
}

#[test]
fn proxy_in_backend() {
    let s = backend();
    let (name, body) = valid(&s, Role::Proxy);
    assert_eq!(
        body["HostConfig"]["PortBindings"]["443/tcp"][0]["HostPort"],
        "443"
    );
    assert_allow(&create(&s, &view(&s), &name, &body));
}

#[test]
fn proxy_with_other_ports() {
    let mut s = backend();
    s.http_port = 8080;
    s.https_port = 8443;
    allow(&s, &view(&s), Role::Proxy);
}

#[test]
fn ui_publishes_the_port_in_solo() {
    let s = solo_dev();
    allow(&s, &view(&s), Role::Ui);
}

#[test]
fn ui_in_backend_publishes_nothing() {
    let s = backend();
    let (name, mut f) = free(&s, Role::Ui);
    f.publish = false;
    assert_allow(&create(&s, &view(&s), &name, &render_value(&s, &f)));
}

#[test]
fn db_cli_every_command() {
    let mut s = solo_dev();
    let p = s.prefix();
    let open = format!("{p}-backup-20261205T180000Z");
    s.backup_open = Some(open.clone());
    let v = view(&s);
    for c in DB_COMMANDS {
        let (name, mut f) = free(&s, Role::DbCli);
        f.cmd = c.argv(&p);
        if c.backup_access() != policy::commands::BackupAccess::None {
            f.volumes = vec![VolumeChoice {
                source: open.clone(),
                target: "/backup".into(),
            }];
        }
        let verdict = create(&s, &v, &name, &render_value(&s, &f));
        assert!(verdict.is_allow(), "{c:?}: {verdict:?}");
    }
}

#[test]
fn db_cli_reads_a_closed_backup() {
    let s = solo_dev();
    let p = s.prefix();
    let (name, mut f) = free(&s, Role::DbCli);
    f.cmd = DbCommand::Restore.argv(&p);
    f.volumes = vec![VolumeChoice {
        source: format!("{p}-backup-20261204T180000Z"),
        target: "/backup".into(),
    }];
    assert_allow(&create(&s, &view(&s), &name, &render_value(&s, &f)));
}

#[test]
fn pkg() {
    let s = solo_dev();
    allow(&s, &view(&s), Role::Pkg);
}

#[test]
fn secret_of_a_deployment() {
    let s = solo_dev();
    allow(&s, &view(&s), Role::Secret);
}

#[test]
fn secret_of_the_base_set() {
    let s = solo_dev();
    let (_, mut f) = free(&s, Role::Secret);
    f.deployment = policy::names::Deployment::Basis;
    f.block = 0;
    let name = format!("{}-basis-secret-0a1b2c3d", s.prefix());
    let body = render_value(&s, &f);
    assert_eq!(
        body["HostConfig"]["Mounts"][0]["Source"],
        "i3cm-basis-secret"
    );
    assert_allow(&create(&s, &view(&s), &name, &body));
}

#[test]
fn runner() {
    let s = solo_dev();
    allow(&s, &view(&s), Role::Runner);
}

#[test]
fn assets_once_decided() {
    let mut s = solo_dev();
    s.features.assets = true;
    allow(&s, &view(&s), Role::Assets);
}

#[test]
fn drone_with_data_and_extra_hosts() {
    let s = solo_dev();
    let (name, mut f) = free(&s, Role::Drone);
    f.extra_hosts = vec![format!("smtp.example.org:{EGRESS_IP}")];
    assert_allow(&create(
        &s,
        &view_with_egress(&s),
        &name,
        &render_value(&s, &f),
    ));
}

#[test]
fn drone_without_data() {
    let s = solo_dev();
    let (name, mut f) = free(&s, Role::Drone);
    f.volumes.clear();
    assert_allow(&create(&s, &view(&s), &name, &render_value(&s, &f)));
}

#[test]
fn drone_from_a_list_of_ones_own() {
    let s = solo_dev();
    let (name, mut f) = free(&s, Role::Drone);
    f.image = pinned(OWN_IMAGE);
    assert_allow(&create(&s, &view(&s), &name, &render_value(&s, &f)));
}

#[test]
fn tool() {
    let s = solo_dev();
    allow(&s, &view(&s), Role::Tool);
}

#[test]
fn tool_with_plain_name() {
    let s = solo_dev();
    let (_, mut f) = free(&s, Role::Tool);
    f.tool_alias = Some("ocr".into());
    let name = format!("{}-{E}-tool-ocr", s.prefix());
    assert_allow(&create(&s, &view(&s), &name, &render_value(&s, &f)));
}

#[test]
fn egress() {
    let s = solo_dev();
    let (name, body) = valid(&s, Role::Egress);
    assert_eq!(
        body["HostConfig"]["Sysctls"],
        json!({"net.ipv4.ip_unprivileged_port_start": "443"})
    );
    assert_eq!(body["HostConfig"]["Ulimits"][0]["Hard"], 4096);
    assert_allow(&create(&s, &view(&s), &name, &body));
}

#[test]
fn relay() {
    let s = solo_dev();
    let (name, body) = valid(&s, Role::Relay);
    assert_eq!(body["Cmd"][4], "i3cm-basis-kernel:8480");
    assert_allow(&create(&s, &view(&s), &name, &body));
}

#[test]
fn docker_without_blocks_for_drone_egress_relay() {
    let mut s = solo_dev();
    s.runtime = RuntimeKind::Docker;
    s.userns_blocks = false;
    let v = view(&s);
    for role in [
        Role::Db,
        Role::Kernel,
        Role::Drone,
        Role::Egress,
        Role::Relay,
    ] {
        let (name, body) = valid(&s, role);
        assert!(body["HostConfig"].get("UsernsMode").is_none());
        assert_eq!(body["HostConfig"]["LogConfig"]["Type"], "json-file");
        assert_allow(&create(&s, &v, &name, &body));
    }
}

#[test]
fn second_instance_uses_its_prefix() {
    let s = named_state("t2");
    assert_eq!(s.prefix(), "i3cm-t2");
    let v = view(&s);
    for role in [Role::Db, Role::Kernel, Role::Drone, Role::Relay] {
        allow(&s, &v, role);
    }
}

#[test]
fn during_a_mode_switch_both_modes_count() {
    let mut s = solo_dev();
    s.modes = vec![Mode::Single, Mode::Backend];
    s.public_name = Some("i3cm.example.org".into());
    let v = view(&s);
    allow(&s, &v, Role::Ui);
    allow(&s, &v, Role::Proxy);
}

#[test]
fn golden_drone_template() {
    let s = solo_dev();
    let (_, body) = valid(&s, Role::Drone);
    let expected = json!({
        "User": "10001",
        "Entrypoint": ["/i3cm/i3cm-drone"],
        "Cmd": ["--server", "http://kern:8480", "--token-file", "/run/secrets/token"],
        "Image": pinned(DRONE_IMAGE),
        "Labels": {
            "i3cm.block": "2", "i3cm.deployment": E, "i3cm.host": "", "i3cm.instance": "i3cm",
            "i3cm.role": "drone",
            "i3cm.spec": policy::template::spec_hash(&s, &free(&s, Role::Drone).1).unwrap()
        },
        "HostConfig": {
            "NetworkMode": "i3cm-d0000000001-innen",
            "RestartPolicy": {"Name": "no"},
            "Mounts": [
                {"Type": "volume", "Source": "i3cm-d0000000001-secret", "Target": "/run/secrets", "ReadOnly": true},
                {"Type": "volume", "Source": "i3cm-d0000000001-data", "Target": "/data", "ReadOnly": false}
            ],
            "CapDrop": ["ALL"],
            "CgroupnsMode": "private",
            "ExtraHosts": [],
            "IpcMode": "private",
            "Privileged": false,
            "ReadonlyRootfs": true,
            "SecurityOpt": ["no-new-privileges"],
            "Tmpfs": {"/tmp": "rw,noexec,nosuid,nodev,size=8388608"},
            "UsernsMode": "auto:size=65536,uidmapping=0:131073:65536,gidmapping=0:131073:65536",
            "Memory": 134217728, "MemorySwap": 134217728, "NanoCpus": 500000000, "PidsLimit": 128,
            "Ulimits": [{"Name": "nofile", "Soft": 1024, "Hard": 1024}],
            "LogConfig": {"Type": "k8s-file", "Config": {"max-size": "10m"}}
        },
        "NetworkingConfig": {"EndpointsConfig": {"i3cm-d0000000001-innen": {"Aliases": ["drone"]}}}
    });
    assert_eq!(body, expected);
}

// --- Round of fixes from the build: proxy, helpers, blocks, logs

#[test]
fn proxy_runs_unprivileged_with_the_port_sysctl() {
    let s = backend();
    let (name, body) = valid(&s, Role::Proxy);
    assert_eq!(body["User"], "10001");
    assert!(body["HostConfig"].get("CapAdd").is_none());
    assert_eq!(body["HostConfig"]["CapDrop"], json!(["ALL"]));
    assert_eq!(
        body["HostConfig"]["Sysctls"],
        json!({"net.ipv4.ip_unprivileged_port_start": "80"})
    );
    assert_eq!(body["HostConfig"]["Mounts"][0]["Target"], "/certs");
    assert_eq!(body["HostConfig"]["Mounts"][0]["Source"], "i3cm_certs");
    let env: Vec<&str> = body["Env"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e.as_str().unwrap())
        .collect();
    assert!(env.contains(&"XDG_DATA_HOME=/certs"));
    assert!(env.contains(&"XDG_CONFIG_HOME=/tmp"));
    assert!(env.contains(&"I3CM_PUBLIC_NAME=i3cm.example.org"));
    // Published on all interfaces of the host: HostIp given, and empty.
    assert_eq!(
        body["HostConfig"]["PortBindings"]["80/tcp"][0]["HostIp"],
        ""
    );
    assert_allow(&create(&s, &view(&s), &name, &body));
}

#[test]
fn helper_entry_points() {
    let s = solo_dev();
    let (_, pkg) = valid(&s, Role::Pkg);
    assert_eq!(pkg["Entrypoint"], json!(["i3cm-server"]));
    assert!(pkg.get("Cmd").is_none());
    let (_, secret) = valid(&s, Role::Secret);
    assert_eq!(secret["Entrypoint"], json!(["/i3cm/i3cm-egress"]));
    assert!(secret.get("Cmd").is_none());
    let (_, runner) = valid(&s, Role::Runner);
    assert_eq!(runner["Entrypoint"], json!(["/i3cm/i3cm-runner"]));
    assert_eq!(runner["Cmd"], json!(["install", "/target"]));
}

#[test]
fn fillers_run_in_block_one() {
    let mut s = solo_dev();
    s.features.assets = true;
    for role in [Role::Runner, Role::Assets] {
        let (name, body) = valid(&s, role);
        assert_eq!(body["Labels"]["i3cm.block"], "1");
        assert_eq!(
            body["HostConfig"]["UsernsMode"],
            policy::template::userns_value(1)
        );
        assert_allow(&create(&s, &view(&s), &name, &body));
    }
}

#[test]
fn log_options_per_runtime() {
    let mut s = solo_dev();
    let (_, podman) = valid(&s, Role::Drone);
    assert_eq!(
        podman["HostConfig"]["LogConfig"],
        json!({"Type": "k8s-file", "Config": {"max-size": "10m"}})
    );
    let (_, podman_cli) = valid(&s, Role::DbCli);
    assert_eq!(
        podman_cli["HostConfig"]["LogConfig"],
        json!({"Type": "k8s-file", "Config": {"max-size": "64k"}})
    );
    s.runtime = RuntimeKind::Docker;
    s.userns_blocks = false;
    let (name, docker) = valid(&s, Role::Db);
    assert_eq!(
        docker["HostConfig"]["LogConfig"],
        json!({"Type": "json-file", "Config": {"max-size": "10m", "max-file": "3"}})
    );
    assert_allow(&create(&s, &view(&s), &name, &docker));
    let (_, docker_cli) = valid(&s, Role::KernelCli);
    assert_eq!(
        docker_cli["HostConfig"]["LogConfig"],
        json!({"Type": "json-file", "Config": {"max-size": "64k", "max-file": "1"}})
    );
}

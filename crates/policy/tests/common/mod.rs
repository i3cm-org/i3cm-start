//! Fixtures shared by the integration tests.
#![allow(dead_code)]

use policy::names::Deployment;
use policy::names::{
    network_name, volume_name, DeploymentId, InstanceName, Labels, NetworkKind, VolumeKind,
    LABEL_BLOCK, LABEL_DEPLOYMENT, LABEL_HOST, LABEL_INSTANCE, LABEL_ROLE, LABEL_SPEC,
};
use policy::role::Role;
use policy::state::{
    ContainerInfo, Features, ImageRule, Ipv4Net, KnownDeployment, ListTrust, Mode, ModulePrefix,
    NetworkInfo, Person, ProxyState, RuntimeKind, RuntimeView, Source, TrustedRegistry, VolumeInfo,
};
use policy::template::{render_with_hash, FreeValues, SizeClass, VolumeChoice};
use policy::{check_request, ContainerSpec, Request, Verdict};
use serde_json::Value;
use std::collections::BTreeMap;
use trustcheck::testing::{envelope, root_signed, TestKey};
use trustcheck::TrustedRoot;

pub const E: &str = "d0000000001";
pub const E2: &str = "d0000000002";
pub const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
pub const OLD_DIGEST: &str = "1111111111111111111111111111111111111111111111111111111111111111";
pub const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub const PASSWORD: &str = "Abcdefghijklmnopqrstuvwxyz012345";
pub const KERNEL_IMAGE: &str = "ghcr.io/i3cm-org/i3cm-base";
pub const DRONE_IMAGE: &str = "ghcr.io/i3cm-org/i3cm-drone";
pub const RUNNER_IMAGE: &str = "ghcr.io/i3cm-org/i3cm-runner";
pub const UI_IMAGE: &str = "ghcr.io/i3cm-org/i3cm-ui";
pub const PG_IMAGE: &str = "docker.io/library/postgres";
pub const CADDY_IMAGE: &str = "docker.io/library/caddy";
pub const TOOL_IMAGE: &str = "docker.io/jbarlow83/ocrmypdf";
pub const ASSETS_IMAGE: &str = "ghcr.io/i3cm-org/docling-models";
pub const OWN_IMAGE: &str = "registry.acme.example/i3cm/mailer";
pub const EGRESS_IP: &str = "10.89.5.2";
/// UID block of deployment `E`.
pub const B: u32 = 2;
/// UID block of deployment `E2`.
pub const B2: u32 = 3;
/// 2026-12-05T18:00:00Z
pub const NOW: i64 = 1_796_493_600;
pub const FAR: &str = "2030-01-01T00:00:00Z";

/// A test key generated here from a small number; never a real key.
pub fn test_key(n: u8) -> TestKey {
    let mut seed = [0x5au8; 32];
    seed[0] = n;
    TestKey::from_seed(seed)
}

/// Root key and targets key of a test list: `test_key(n)` and `test_key(n + 1)`.
pub fn root_bytes(n: u8, version: u64) -> Vec<u8> {
    let (rk, tk) = (test_key(n), test_key(n + 1));
    envelope(&root_signed(version, FAR, &[&rk], &[&tk]), &[&rk])
}

pub fn trusted_root(n: u8) -> TrustedRoot {
    TrustedRoot::from_trusted_bytes(&root_bytes(n, 1)).unwrap()
}

/// Key number of the list of i3cm-org and of the list `acme`.
pub const ORG_KEYS: u8 = 1;
pub const ACME_KEYS: u8 = 3;

pub fn pinned(name: &str) -> String {
    format!("{name}@sha256:{DIGEST}")
}

pub fn did(s: &str) -> DeploymentId {
    DeploymentId::new(s).unwrap()
}

/// A development instance `i3cm` in `single`, before "ready", on rootless Podman.
pub fn solo_dev() -> ProxyState {
    named_state("i3cm")
}

pub fn named_state(instance: &str) -> ProxyState {
    let org = |p: &str| TrustedRegistry {
        prefix: p.to_string(),
        source: Source::Org,
    };
    let rule = |name: &str, roles: &[Role]| ImageRule {
        name: name.to_string(),
        roles: roles.to_vec(),
        digests: vec![DIGEST.to_string()],
        source: if name == OWN_IMAGE {
            Source::List("acme".into())
        } else {
            Source::Org
        },
    };
    let mut lists = BTreeMap::new();
    lists.insert(
        "org".to_string(),
        ListTrust {
            root: trusted_root(ORG_KEYS),
            targets_version: 0,
            targets_expires: trustcheck::time::parse(FAR).unwrap(),
            module_prefix: None,
        },
    );
    lists.insert(
        "acme".to_string(),
        ListTrust {
            root: trusted_root(ACME_KEYS),
            targets_version: 0,
            targets_expires: trustcheck::time::parse(FAR).unwrap(),
            module_prefix: Some("acme".into()),
        },
    );
    ProxyState {
        instance: InstanceName::new(instance).unwrap(),
        host_id: None,
        modes: vec![Mode::Single],
        development: true,
        ready: false,
        port: 8090,
        http_port: 80,
        https_port: 443,
        public_name: None,
        behind_proxy: false,
        persons: vec![
            Person {
                tenant: "ops".into(),
                login: "admin".into(),
            },
            Person {
                tenant: "dev".into(),
                login: "admin".into(),
            },
        ],
        invite_once: vec![],
        registries: vec![
            org("ghcr.io/i3cm-org/"),
            org("docker.io/library/"),
            org("docker.io/jbarlow83/"),
            TrustedRegistry {
                prefix: "registry.acme.example/i3cm/".into(),
                source: Source::List("acme".into()),
            },
        ],
        lists,
        packages: vec![],
        images: vec![
            rule(KERNEL_IMAGE, &[Role::Kernel, Role::KernelCli, Role::Pkg]),
            rule(PG_IMAGE, &[Role::Db, Role::DbCli]),
            rule(UI_IMAGE, &[Role::Ui]),
            rule(CADDY_IMAGE, &[Role::Proxy]),
            rule(
                DRONE_IMAGE,
                &[Role::Drone, Role::Secret, Role::Egress, Role::Relay],
            ),
            rule(RUNNER_IMAGE, &[Role::Runner]),
            rule(TOOL_IMAGE, &[Role::Tool]),
            rule(ASSETS_IMAGE, &[Role::Assets]),
            rule(OWN_IMAGE, &[Role::Drone, Role::Assets]),
        ],
        pulled_digests: vec![OLD_DIGEST.to_string()],
        module_prefixes: vec![
            ModulePrefix {
                prefix: "base-".into(),
                source: Source::Org,
            },
            ModulePrefix {
                prefix: "i3cm-".into(),
                source: Source::Org,
            },
            ModulePrefix {
                prefix: "acme-".into(),
                source: Source::List("acme".into()),
            },
        ],
        host_routes: vec![
            Ipv4Net::parse("192.168.178.0/24").unwrap(),
            Ipv4Net::parse("10.88.0.0/16").unwrap(),
        ],
        dev_packages: vec![],
        backup_open: None,
        release_images: None,
        runtime: RuntimeKind::Podman,
        userns_blocks: true,
        block_limit: 16,
        deployments: vec![
            KnownDeployment {
                id: did(E),
                block: B,
            },
            KnownDeployment {
                id: did(E2),
                block: B2,
            },
        ],
        features: Features::default(),
        now: NOW,
        highest_time: NOW,
        manifest_facts: None,
    }
}

/// A backend with its own reverse proxy, after "ready".
pub fn backend() -> ProxyState {
    let mut s = solo_dev();
    s.modes = vec![Mode::Backend];
    s.development = false;
    s.ready = true;
    s.public_name = Some("i3cm.example.org".into());
    s.host_id = Some("h-0001".into());
    s
}

pub fn labels(state: &ProxyState, deployment: &str, block: Option<u32>) -> Labels {
    let mut l = Labels::new();
    l.insert(LABEL_INSTANCE.into(), state.instance.as_str().into());
    l.insert(LABEL_HOST.into(), state.host_label().into());
    l.insert(LABEL_DEPLOYMENT.into(), deployment.into());
    if let Some(b) = block {
        l.insert(LABEL_BLOCK.into(), b.to_string());
    }
    l
}

pub fn container_labels(state: &ProxyState, deployment: &str, role: Role, block: u32) -> Labels {
    let mut l = labels(state, deployment, Some(block));
    l.insert(LABEL_ROLE.into(), role.as_str().into());
    l.insert(LABEL_SPEC.into(), HASH.into());
    l
}

/// Networks and volumes of the base set and of deployments `E` and `E2`.
pub fn view(state: &ProxyState) -> RuntimeView {
    let p = state.prefix();
    let mut v = RuntimeView::default();
    let mut add_net = |kind: NetworkKind, dep: &str| {
        let name = network_name(&p, &kind);
        v.networks.push(NetworkInfo {
            id: format!("net-{name}"),
            name,
            labels: labels(state, dep, None),
            internal: kind.internal(),
            gateway: Some("10.89.1.1".into()),
            subnet: Some("10.89.1.0/24".into()),
        });
    };
    add_net(NetworkKind::Db, "basis");
    add_net(NetworkKind::Basis, "basis");
    add_net(NetworkKind::Ctl, "basis");
    add_net(NetworkKind::Relay, "basis");
    for e in [E, E2] {
        add_net(NetworkKind::Inner(did(e)), e);
        add_net(NetworkKind::Outer(did(e)), e);
    }
    let mut add_vol = |kind: VolumeKind, dep: &str, block: Option<u32>| {
        v.volumes.push(VolumeInfo {
            name: volume_name(&p, &kind),
            labels: labels(state, dep, block),
        });
    };
    for k in [
        VolumeKind::PgData,
        VolumeKind::Modules,
        VolumeKind::Data,
        VolumeKind::Pkg,
        VolumeKind::Certs,
        VolumeKind::BasisSecret,
        VolumeKind::BasisOut,
        VolumeKind::Runner(DIGEST[..12].to_string()),
        VolumeKind::Assets(DIGEST[..12].to_string()),
        VolumeKind::Backup("20261205T180000Z".into()),
        VolumeKind::Backup("20261204T180000Z".into()),
    ] {
        add_vol(k, "basis", None);
    }
    for (e, b) in [(E, B), (E2, B2)] {
        add_vol(VolumeKind::DeploymentSecret(did(e)), e, Some(b));
        add_vol(VolumeKind::DeploymentData(did(e)), e, Some(b));
    }
    v
}

/// Adds a container to the view.
pub fn add_container(
    v: &mut RuntimeView,
    state: &ProxyState,
    name: &str,
    deployment: &str,
    role: Role,
    block: u32,
) -> String {
    let id = format!("{:0>64}", v.containers.len() + 1);
    v.containers.push(ContainerInfo {
        id: id.clone(),
        name: name.to_string(),
        labels: container_labels(state, deployment, role, block),
        never_started: role.never_started(),
        logs_taken: false,
        addresses: Default::default(),
        mounts: Default::default(),
    });
    id
}

/// The view with the egress container of `E` (for `ExtraHosts`).
pub fn view_with_egress(state: &ProxyState) -> RuntimeView {
    let mut v = view(state);
    add_container(
        &mut v,
        state,
        &format!("{}-{E}-egress", state.prefix()),
        E,
        Role::Egress,
        B,
    );
    let inner = format!("{}-{E}-innen", state.prefix());
    v.containers
        .last_mut()
        .unwrap()
        .addresses
        .insert(inner, EGRESS_IP.into());
    v
}

pub fn database_url(state: &ProxyState) -> String {
    format!(
        "I3CM_DATABASE_URL=postgresql://i3cm:{PASSWORD}@{}-basis-db:5432/i3cm",
        state.prefix()
    )
}

/// Free values of a valid request for `role`, and its container name.
pub fn free(state: &ProxyState, role: Role) -> (String, FreeValues) {
    let p = state.prefix();
    let basis = |r: Role| FreeValues {
        role: r,
        deployment: Deployment::Basis,
        spec_hash: HASH.into(),
        block: 0,
        image: String::new(),
        class: SizeClass::M,
        env: vec![],
        cmd: vec![],
        extra_hosts: vec![],
        publish: false,
        volumes: vec![],
        tool_alias: None,
    };
    let dep = |r: Role| FreeValues {
        deployment: Deployment::Id(did(E)),
        block: B,
        class: SizeClass::S,
        ..basis(r)
    };
    let one_shot = |r: Role| format!("{p}-basis-{}-0a1b2c3d", r.as_str());
    match role {
        Role::Db => (
            format!("{p}-basis-db"),
            FreeValues {
                image: pinned(PG_IMAGE),
                ..basis(role)
            },
        ),
        Role::Kernel => (
            format!("{p}-basis-kernel"),
            FreeValues {
                image: pinned(KERNEL_IMAGE),
                class: SizeClass::L,
                env: vec![
                    database_url(state),
                    format!("I3CM_PUBLIC_URL=http://localhost:{}", state.port),
                ],
                ..basis(role)
            },
        ),
        Role::KernelCli => (
            one_shot(role),
            FreeValues {
                image: pinned(KERNEL_IMAGE),
                env: vec![database_url(state)],
                cmd: ["init-tenant", "dev", "--admin", "admin", "--development"]
                    .map(String::from)
                    .to_vec(),
                ..basis(role)
            },
        ),
        Role::Proxy => (
            format!("{p}-basis-proxy"),
            FreeValues {
                image: pinned(CADDY_IMAGE),
                class: SizeClass::S,
                env: vec![format!(
                    "I3CM_PUBLIC_NAME={}",
                    state.public_name.clone().unwrap_or_default()
                )],
                ..basis(role)
            },
        ),
        Role::Ui => (
            format!("{p}-basis-ui"),
            FreeValues {
                image: pinned(UI_IMAGE),
                class: SizeClass::S,
                publish: true,
                ..basis(role)
            },
        ),
        Role::DbCli => (
            one_shot(role),
            FreeValues {
                image: pinned(PG_IMAGE),
                cmd: policy::commands::DbCommand::Ready.argv(&p),
                ..basis(role)
            },
        ),
        Role::Pkg => (
            one_shot(role),
            FreeValues {
                image: pinned(KERNEL_IMAGE),
                class: SizeClass::S,
                ..basis(role)
            },
        ),
        Role::Secret => (
            format!("{p}-{E}-secret-0a1b2c3d"),
            FreeValues {
                image: pinned(DRONE_IMAGE),
                ..dep(role)
            },
        ),
        Role::Runner => (
            one_shot(role),
            FreeValues {
                image: pinned(RUNNER_IMAGE),
                class: SizeClass::S,
                block: 1,
                volumes: vec![VolumeChoice {
                    source: format!("{p}-runner-{}", &DIGEST[..12]),
                    target: "/target".into(),
                }],
                ..basis(role)
            },
        ),
        Role::Assets => (
            one_shot(role),
            FreeValues {
                image: pinned(ASSETS_IMAGE),
                class: SizeClass::S,
                block: 1,
                volumes: vec![VolumeChoice {
                    source: format!("{p}-assets-{}", &DIGEST[..12]),
                    target: "/target".into(),
                }],
                ..basis(role)
            },
        ),
        Role::Drone => (
            format!("{p}-{E}-drone"),
            FreeValues {
                image: pinned(DRONE_IMAGE),
                volumes: vec![VolumeChoice {
                    source: format!("{p}-{E}-data"),
                    target: "/data".into(),
                }],
                ..dep(role)
            },
        ),
        Role::Tool => (
            format!("{p}-{E}-tool-ocr-1"),
            FreeValues {
                image: pinned(TOOL_IMAGE),
                class: SizeClass::L,
                volumes: vec![VolumeChoice {
                    source: format!("{p}-runner-{}", &DIGEST[..12]),
                    target: "/i3cm".into(),
                }],
                tool_alias: Some("ocr-1".into()),
                ..dep(role)
            },
        ),
        Role::Egress => (
            format!("{p}-{E}-egress"),
            FreeValues {
                image: pinned(DRONE_IMAGE),
                cmd: [
                    "egress",
                    "--allow",
                    "smtp.example.org:465",
                    "--allow",
                    "imap.example.org:993",
                ]
                .map(String::from)
                .to_vec(),
                ..dep(role)
            },
        ),
        Role::Relay => (
            format!("{p}-{E}-relay"),
            FreeValues {
                image: pinned(DRONE_IMAGE),
                ..dep(role)
            },
        ),
    }
}

/// A valid create body for `role`, as JSON value, and its container name.
pub fn valid(state: &ProxyState, role: Role) -> (String, Value) {
    let (name, f) = free(state, role);
    (name, render_value(state, &f))
}

pub fn render_value(state: &ProxyState, f: &FreeValues) -> Value {
    let spec = render_with_hash(state, f).expect("template renders");
    serde_json::to_value(&spec).unwrap()
}

pub fn create(state: &ProxyState, view: &RuntimeView, name: &str, body: &Value) -> Verdict {
    let bytes = serde_json::to_vec(body).unwrap();
    create_raw(state, view, name, &bytes)
}

pub fn create_raw(state: &ProxyState, view: &RuntimeView, name: &str, body: &[u8]) -> Verdict {
    let target = format!("/v1.44/containers/create?name={name}");
    let headers = [("Content-Type", "application/json")];
    check_request(
        state,
        view,
        &Request {
            method: "POST",
            target: &target,
            headers: &headers,
            body,
        },
    )
}

pub fn call(state: &ProxyState, view: &RuntimeView, method: &str, target: &str) -> Verdict {
    call_body(state, view, method, target, b"")
}

pub fn call_body(
    state: &ProxyState,
    view: &RuntimeView,
    method: &str,
    target: &str,
    body: &[u8],
) -> Verdict {
    check_request(
        state,
        view,
        &Request {
            method,
            target,
            headers: &[],
            body,
        },
    )
}

/// Asserts a denial with the given code.
#[track_caller]
pub fn assert_deny(v: &Verdict, code: &str) {
    match v {
        Verdict::Deny(d) => assert_eq!(d.code, code, "denied, but with: {d}"),
        Verdict::Allow => panic!("expected denial {code}, got Allow"),
    }
}

#[track_caller]
pub fn assert_allow(v: &Verdict) {
    if let Verdict::Deny(d) = v {
        panic!("expected Allow, got {d}");
    }
}

/// Sets a JSON pointer, creating objects on the way.
pub fn set(v: &mut Value, pointer: &str, new: Value) {
    let mut cur = v;
    let parts: Vec<String> = pointer
        .trim_start_matches('/')
        .split('/')
        .map(|p| p.replace("~1", "/").replace("~0", "~"))
        .collect();
    for (i, part) in parts.iter().enumerate() {
        if i == parts.len() - 1 {
            match cur {
                Value::Object(o) => {
                    o.insert(part.clone(), new);
                }
                Value::Array(a) => {
                    let idx: usize = part.parse().unwrap();
                    a[idx] = new;
                }
                _ => panic!("cannot set {pointer}"),
            }
            return;
        }
        cur = match cur {
            Value::Object(o) => o
                .entry(part.clone())
                .or_insert_with(|| Value::Object(Default::default())),
            Value::Array(a) => &mut a[part.parse::<usize>().unwrap()],
            _ => panic!("cannot walk {pointer}"),
        };
    }
}

pub fn spec_of(v: &Value) -> ContainerSpec {
    serde_json::from_value(v.clone()).unwrap()
}

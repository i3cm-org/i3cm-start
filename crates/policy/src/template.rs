//! Fixed templates per role.
//!
//! [`render`] fills a role's template with the free values. The proxy compares the request
//! with the rendered template and forwards the rendered template, never the request. The
//! control process can use the same function to build its requests.

use crate::commands::{BackupAccess, DbCommand, DATA_DIR, MODULES_DIR, PKG_DIR};
use crate::names::{
    network_name, volume_name, Deployment, Labels, NetworkKind, VolumeKind, LABEL_BLOCK,
    LABEL_DEPLOYMENT, LABEL_HOST, LABEL_INSTANCE, LABEL_ROLE, LABEL_SPEC,
};
use crate::role::Role;
use crate::spec::{
    ContainerSpec, Empty, EndpointSettings, HostConfig, LogConfig, Mount, NetworkingConfig,
    PortBinding, RestartPolicy, Ulimit,
};
use crate::state::ProxyState;
use crate::{deny, Check};
use std::collections::BTreeMap;

/// UID of `postgres` in the release's PostgreSQL image (Debian variant).
pub const POSTGRES_UID: u32 = 999;
/// UID of the kernel, the drone and the helpers.
pub const SERVICE_UID: u32 = 10001;
/// UID of nginx in the UI image.
// ASSUMPTION: the UI image runs nginx as the unprivileged user of the official image (101)
// and listens on 8080 inside the container; the specification only says "not as root".
pub const NGINX_UID: u32 = 101;
/// Port of nginx inside the UI container.
pub const UI_CONTAINER_PORT: u16 = 8080;
/// Port of the kernel.
pub const KERNEL_PORT: u16 = 8480;
/// Mount point of the secret volume.
pub const SECRETS_DIR: &str = "/run/secrets";
/// Mount point of the certificate volume of the reverse proxy.
pub const CERTS_DIR: &str = "/certs";
/// Fixed environment of the reverse proxy.
pub const PROXY_FIXED_ENV: [&str; 2] = ["XDG_DATA_HOME=/certs", "XDG_CONFIG_HOME=/tmp"];
/// The one sysctl the proxy accepts: `80` for `proxy`, `443` for `egress`.
pub const UNPRIVILEGED_PORT_SYSCTL: &str = "net.ipv4.ip_unprivileged_port_start";
/// Mount point of the result volume of the kernel command line.
// ASSUMPTION: the specification names the volume `P-basis-out` but not its mount point.
pub const OUT_DIR: &str = "/i3cm/out";
/// Mount point of a volume being filled by `runner` or `assets`.
pub const TARGET_DIR: &str = "/target";
/// Mount point of the runner volume in a tool container.
pub const RUNNER_DIR: &str = "/i3cm";
/// Parent of asset volumes in a tool container.
pub const ASSETS_DIR: &str = "/i3cm/assets";
/// Mount point of a drone's data volume.
pub const DRONE_DATA_DIR: &str = "/data";
/// Size of `/tmp` where the template has one, except the drone's.
// ASSUMPTION: the specification fixes 8 MiB only for the drone; other roles get 64 MiB.
pub const TMP_SIZE: u64 = 64 * 1024 * 1024;
/// Size of the drone's `/tmp`.
pub const DRONE_TMP_SIZE: u64 = 8 * 1024 * 1024;

/// Capabilities of the role `tool`.
pub const TOOL_CAPS: [&str; 6] = [
    "SETUID",
    "SETGID",
    "CHOWN",
    "FOWNER",
    "DAC_OVERRIDE",
    "KILL",
];

/// Size class with its limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizeClass {
    S,
    M,
    L,
}

impl SizeClass {
    /// Memory limit in bytes (swap equals memory).
    pub fn memory(self) -> i64 {
        match self {
            SizeClass::S => 128 << 20,
            SizeClass::M => 768 << 20,
            SizeClass::L => 4 << 30,
        }
    }
    /// CPU limit in units of 10^-9 CPUs.
    pub fn nano_cpus(self) -> i64 {
        match self {
            SizeClass::S => 500_000_000,
            SizeClass::M => 1_000_000_000,
            SizeClass::L => 2_000_000_000,
        }
    }
    /// Process limit.
    pub fn pids(self) -> i64 {
        match self {
            SizeClass::S => 128,
            SizeClass::M => 256,
            SizeClass::L => 512,
        }
    }
    /// Size of `/work` in a tool container.
    pub fn work_tmpfs(self) -> u64 {
        match self {
            SizeClass::S => 64 << 20,
            SizeClass::M => 1 << 30,
            SizeClass::L => 3 << 30,
        }
    }
    /// The class whose memory limit is exactly `memory`.
    pub fn from_memory(memory: i64) -> Option<SizeClass> {
        [SizeClass::S, SizeClass::M, SizeClass::L]
            .into_iter()
            .find(|c| c.memory() == memory)
    }
}

/// A volume mount whose source the control process chooses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeChoice {
    /// Volume name.
    pub source: String,
    /// Mount point; decides which rule applies.
    pub target: String,
}

/// The free values of a create request. Everything else comes from the template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreeValues {
    /// Role.
    pub role: Role,
    /// Owner.
    pub deployment: Deployment,
    /// Value of the `i3cm.spec` label.
    pub spec_hash: String,
    /// Number of the UID block.
    pub block: u32,
    /// Image reference `<canonical name>@sha256:<digest>`.
    pub image: String,
    /// Size class.
    pub class: SizeClass,
    /// Free environment entries `KEY=value` (kernel, kernel-cli, proxy).
    pub env: Vec<String>,
    /// Free command: arguments of `kernel-cli`, argv of `db-cli`, full `Cmd` of `egress`.
    pub cmd: Vec<String>,
    /// `ExtraHosts` of `drone` and `tool`.
    pub extra_hosts: Vec<String>,
    /// Publish the UI port (`kernel`, `ui`).
    pub publish: bool,
    /// Volumes whose source is chosen.
    pub volumes: Vec<VolumeChoice>,
    /// Network alias and host name of a tool container.
    pub tool_alias: Option<String>,
}

/// The `UsernsMode` value of block `n`.
pub fn userns_value(n: u32) -> String {
    let b = 1 + 65536u64 * u64::from(n);
    format!("auto:size=65536,uidmapping=0:{b}:65536,gidmapping=0:{b}:65536")
}

/// Options of a tmpfs mount.
pub fn tmpfs_options(size: u64) -> String {
    format!("rw,noexec,nosuid,nodev,size={size}")
}

/// Options of `/work` in a tool container.
// ASSUMPTION: the concept exempts `/work` from "noexec,nosuid,nodev"; we drop only `noexec`
// (the runner executes there) and keep `nosuid,nodev`.
pub fn work_tmpfs_options(size: u64) -> String {
    format!("rw,nosuid,nodev,mode=711,size={size}")
}

/// Limit of open files per role.
// ASSUMPTION: the specification fixes `nofile` 4096 for `egress` only. We use 4096 for
// `egress`, `relay` (same program), `kernel` and `db`, and 1024 for every other role.
pub fn nofile(role: Role) -> i64 {
    match role {
        Role::Egress | Role::Relay | Role::Kernel | Role::Db => 4096,
        _ => 1024,
    }
}

/// The log configuration of a role on the given runtime: Docker keeps `max-file` files of
/// `max-size`; Podman's `k8s-file` knows no number of files (it keeps the current file and at
/// most one rotated one), so only `max-size` is set there.
pub fn log_config(state: &ProxyState, role: Role) -> LogConfig {
    let mut cfg = BTreeMap::new();
    let (size, files) = if role.small_log() {
        ("64k", "1")
    } else {
        ("10m", "3")
    };
    cfg.insert("max-size".to_string(), size.to_string());
    if state.runtime == crate::state::RuntimeKind::Docker {
        cfg.insert("max-file".to_string(), files.to_string());
    }
    LogConfig {
        r#type: Some(state.runtime.log_driver().to_string()),
        config: Some(cfg),
    }
}

/// The expected labels.
pub fn labels(state: &ProxyState, free: &FreeValues) -> Labels {
    let mut l = Labels::new();
    l.insert(LABEL_INSTANCE.into(), state.instance.as_str().into());
    l.insert(LABEL_HOST.into(), state.host_label().into());
    l.insert(LABEL_DEPLOYMENT.into(), free.deployment.as_str().into());
    l.insert(LABEL_ROLE.into(), free.role.as_str().into());
    l.insert(LABEL_SPEC.into(), free.spec_hash.clone());
    l.insert(LABEL_BLOCK.into(), free.block.to_string());
    l
}

fn vol(source: String, target: &str, read_only: bool) -> Mount {
    Mount {
        r#type: Some("volume".into()),
        source: Some(source),
        target: Some(target.into()),
        read_only: Some(read_only),
        ..Mount::default()
    }
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

/// The fixed environment of `kernel` and `kernel-cli`.
pub fn kernel_fixed_env() -> Vec<String> {
    strings(&[
        "I3CM_LISTEN=0.0.0.0:8480",
        "I3CM_DATA_DIR=/var/lib/i3cm/data",
        "I3CM_MODULES_DIR=/var/lib/i3cm/modules",
        "I3CM_TRUSTED_KEYS_FILE=/i3cm/pkg/trusted-keys",
    ])
}

/// Environment entries set only on a development instance.
pub const DEVELOPMENT_ENV: [&str; 2] = ["I3CM_ALLOW_DEVELOPMENT=true", "I3CM_DEV_HTTP=true"];

fn choice<'a>(free: &'a FreeValues, target: &str) -> Option<&'a VolumeChoice> {
    free.volumes.iter().find(|v| v.target == target)
}

/// Renders the template of `free.role`.
pub fn render(state: &ProxyState, free: &FreeValues) -> Check<ContainerSpec> {
    let p = state.prefix();
    let role = free.role;
    let e = match &free.deployment {
        Deployment::Id(e) => Some(e.clone()),
        Deployment::Basis => None,
    };
    let need_e = || -> Check<crate::names::DeploymentId> {
        match &e {
            Some(e) => Ok(e.clone()),
            None => deny(
                "label.deployment",
                format!("role {role} needs a deployment"),
            ),
        }
    };
    let class = match role {
        // ASSUMPTION: helpers and the outbound path have a fixed class S; the specification
        // only says the proxy accepts values from a fixed selection.
        Role::Pkg | Role::Secret | Role::Runner | Role::Assets | Role::Egress | Role::Relay => {
            SizeClass::S
        }
        _ => free.class,
    };

    let mut spec = ContainerSpec {
        image: Some(free.image.clone()),
        labels: Some(labels(state, free)),
        ..ContainerSpec::default()
    };
    let mut hc = HostConfig {
        cap_drop: Some(vec!["ALL".into()]),
        security_opt: Some(vec!["no-new-privileges".into()]),
        readonly_rootfs: Some(true),
        privileged: Some(false),
        restart_policy: Some(RestartPolicy {
            name: Some("no".into()),
            maximum_retry_count: None,
        }),
        ipc_mode: Some("private".into()),
        cgroupns_mode: Some("private".into()),
        memory: Some(class.memory()),
        memory_swap: Some(class.memory()),
        nano_cpus: Some(class.nano_cpus()),
        pids_limit: Some(class.pids()),
        ulimits: Some(vec![Ulimit {
            name: "nofile".into(),
            soft: nofile(role),
            hard: nofile(role),
        }]),
        log_config: Some(log_config(state, role)),
        // ASSUMPTION: where the runtime accepts blocks, every role carries its block (block 0
        // for the base set); elsewhere no role sets `UsernsMode`.
        userns_mode: state.userns_blocks.then(|| userns_value(free.block)),
        ..HostConfig::default()
    };
    let mut mounts: Vec<Mount> = Vec::new();
    // ASSUMPTION: tmpfs mounts go through `HostConfig.Tmpfs` with explicit options (the
    // `Mounts` form cannot say noexec/nosuid/nodev on every runtime); `Mounts` holds volumes.
    let mut tmpfs: BTreeMap<String, String> = BTreeMap::new();
    // (network, aliases); the first one is also NetworkMode.
    // ASSUMPTION: aliases in the inner network: `drone`, `egress`, `kern` (relay) and the
    // tool's logical name; no aliases elsewhere (containers resolve by name).
    let mut nets: Vec<(String, Vec<String>)> = Vec::new();
    let mut ports: BTreeMap<String, Vec<PortBinding>> = BTreeMap::new();

    let net = |k: NetworkKind| network_name(&p, &k);
    let volume = |k: VolumeKind| volume_name(&p, &k);

    match role {
        Role::Db => {
            spec.user = Some(POSTGRES_UID.to_string());
            spec.env = Some(strings(&[
                "POSTGRES_DB=i3cm",
                "POSTGRES_USER=i3cm",
                "POSTGRES_PASSWORD_FILE=/run/secrets/db-password",
                "PGDATA=/var/lib/postgresql/data/pgdata",
            ]));
            mounts.push(vol(
                volume(VolumeKind::PgData),
                "/var/lib/postgresql/data",
                false,
            ));
            mounts.push(vol(volume(VolumeKind::BasisSecret), SECRETS_DIR, true));
            tmpfs.insert("/run/postgresql".into(), tmpfs_options(TMP_SIZE));
            tmpfs.insert("/tmp".into(), tmpfs_options(TMP_SIZE));
            nets.push((net(NetworkKind::Db), vec![]));
        }
        Role::Kernel | Role::KernelCli => {
            spec.user = Some(SERVICE_UID.to_string());
            spec.entrypoint = Some(vec!["i3cm-server".into()]);
            spec.cmd = Some(if role == Role::Kernel {
                vec!["serve".into()]
            } else {
                free.cmd.clone()
            });
            let mut env = kernel_fixed_env();
            env.extend(free.env.iter().cloned());
            if state.development {
                env.extend(DEVELOPMENT_ENV.iter().map(|s| s.to_string()));
            }
            spec.env = Some(env);
            mounts.push(vol(volume(VolumeKind::Modules), MODULES_DIR, false));
            mounts.push(vol(volume(VolumeKind::Data), DATA_DIR, false));
            mounts.push(vol(volume(VolumeKind::Pkg), PKG_DIR, true));
            tmpfs.insert("/tmp".into(), tmpfs_options(TMP_SIZE));
            if role == Role::Kernel {
                nets.push((net(NetworkKind::Db), vec![]));
                nets.push((net(NetworkKind::Basis), vec![]));
                nets.push((net(NetworkKind::Ctl), vec![]));
                nets.push((net(NetworkKind::Relay), vec![]));
                if free.publish {
                    publish_local(&mut spec, &mut ports, state.port, KERNEL_PORT);
                }
            } else {
                if let Some(out) = choice(free, OUT_DIR) {
                    mounts.push(vol(out.source.clone(), OUT_DIR, false));
                }
                nets.push((net(NetworkKind::Db), vec![]));
            }
        }
        Role::Proxy => {
            let Some(public) = &state.public_name else {
                return deny("role.not_in_mode", "proxy needs a public name");
            };
            // Runs as 10001 without capabilities; binds 80 and 443 through the network sysctl
            // in its own network namespace.
            spec.user = Some(SERVICE_UID.to_string());
            hc.sysctls = Some(
                [(UNPRIVILEGED_PORT_SYSCTL.to_string(), "80".to_string())]
                    .into_iter()
                    .collect(),
            );
            // ASSUMPTION: command line of the official Caddy image; ACME address and own
            // certificate are open until the reverse proxy is built.
            spec.cmd = Some(vec![
                "caddy".into(),
                "reverse-proxy".into(),
                "--from".into(),
                public.clone(),
                "--to".into(),
                format!("{p}-basis-kernel:{KERNEL_PORT}"),
            ]);
            let mut env = free.env.clone();
            env.extend(PROXY_FIXED_ENV.iter().map(|s| s.to_string()));
            spec.env = Some(env);
            mounts.push(vol(volume(VolumeKind::Certs), CERTS_DIR, false));
            tmpfs.insert("/tmp".into(), tmpfs_options(TMP_SIZE));
            nets.push((net(NetworkKind::Basis), vec![]));
            spec.exposed_ports = Some(
                [
                    ("80/tcp".to_string(), Empty {}),
                    ("443/tcp".to_string(), Empty {}),
                ]
                .into_iter()
                .collect(),
            );
            ports.insert(
                "80/tcp".into(),
                vec![PortBinding {
                    host_ip: None,
                    host_port: Some(state.http_port.to_string()),
                }],
            );
            ports.insert(
                "443/tcp".into(),
                vec![PortBinding {
                    host_ip: None,
                    host_port: Some(state.https_port.to_string()),
                }],
            );
        }
        Role::Ui => {
            spec.user = Some(NGINX_UID.to_string());
            // ASSUMPTION: the variable that carries the fixed upstream into the nginx template.
            spec.env = Some(vec![format!(
                "I3CM_UPSTREAM={p}-basis-kernel:{KERNEL_PORT}"
            )]);
            tmpfs.insert("/var/cache/nginx".into(), tmpfs_options(TMP_SIZE));
            tmpfs.insert("/var/run".into(), tmpfs_options(TMP_SIZE));
            tmpfs.insert("/tmp".into(), tmpfs_options(TMP_SIZE));
            nets.push((net(NetworkKind::Basis), vec![]));
            if free.publish {
                publish_local(&mut spec, &mut ports, state.port, UI_CONTAINER_PORT);
            }
        }
        Role::DbCli => {
            let Some(cmd) = DbCommand::from_argv(&p, &free.cmd) else {
                return deny(
                    "cli.command_not_allowed",
                    "db-cli command is not in the fixed list",
                );
            };
            spec.user = Some(POSTGRES_UID.to_string());
            spec.cmd = Some(free.cmd.clone());
            spec.env = Some(vec!["PGPASSFILE=/run/secrets/pgpass".into()]);
            mounts.push(vol(volume(VolumeKind::BasisSecret), SECRETS_DIR, true));
            match cmd.backup_access() {
                BackupAccess::None => {}
                access => {
                    let Some(b) = choice(free, crate::commands::BACKUP_DIR) else {
                        return deny("mount.missing", "db-cli command needs the backup volume");
                    };
                    mounts.push(vol(
                        b.source.clone(),
                        crate::commands::BACKUP_DIR,
                        access == BackupAccess::Read,
                    ));
                }
            }
            if let Some(ro) = cmd.data_mount() {
                mounts.push(vol(volume(VolumeKind::Data), DATA_DIR, ro));
            }
            if let Some(ro) = cmd.modules_mount() {
                mounts.push(vol(volume(VolumeKind::Modules), MODULES_DIR, ro));
            }
            tmpfs.insert("/tmp".into(), tmpfs_options(TMP_SIZE));
            nets.push((net(NetworkKind::Db), vec![]));
        }
        Role::Pkg => {
            // Never started; the entry point only exists because the runtimes refuse a
            // container without a command.
            spec.user = Some(SERVICE_UID.to_string());
            spec.entrypoint = Some(vec!["i3cm-server".into()]);
            mounts.push(vol(volume(VolumeKind::Pkg), PKG_DIR, false));
        }
        Role::Secret => {
            spec.user = Some(SERVICE_UID.to_string());
            // Never started; `i3cm-egress` without arguments ends at once and opens nothing.
            spec.entrypoint = Some(vec!["/i3cm/i3cm-egress".into()]);
            let source = match &e {
                Some(e) => volume(VolumeKind::DeploymentSecret(e.clone())),
                None => volume(VolumeKind::BasisSecret),
            };
            mounts.push(vol(source, SECRETS_DIR, false));
        }
        Role::Runner | Role::Assets => {
            spec.user = Some(SERVICE_UID.to_string());
            if role == Role::Runner {
                spec.entrypoint = Some(vec!["/i3cm/i3cm-runner".into()]);
                spec.cmd = Some(vec!["install".into(), TARGET_DIR.into()]);
            }
            let Some(t) = choice(free, TARGET_DIR) else {
                return deny("mount.missing", "the volume to fill is missing");
            };
            mounts.push(vol(t.source.clone(), TARGET_DIR, false));
        }
        Role::Drone => {
            let e = need_e()?;
            spec.user = Some(SERVICE_UID.to_string());
            spec.entrypoint = Some(vec!["/i3cm/i3cm-drone".into()]);
            spec.cmd = Some(strings(&[
                "--server",
                "http://kern:8480",
                "--token-file",
                "/run/secrets/token",
            ]));
            mounts.push(vol(
                volume(VolumeKind::DeploymentSecret(e.clone())),
                SECRETS_DIR,
                true,
            ));
            if choice(free, DRONE_DATA_DIR).is_some() {
                mounts.push(vol(
                    volume(VolumeKind::DeploymentData(e.clone())),
                    DRONE_DATA_DIR,
                    false,
                ));
            }
            tmpfs.insert("/tmp".into(), tmpfs_options(DRONE_TMP_SIZE));
            nets.push((net(NetworkKind::Inner(e)), vec!["drone".into()]));
            hc.extra_hosts = Some(free.extra_hosts.clone());
        }
        Role::Tool => {
            let e = need_e()?;
            let Some(alias) = &free.tool_alias else {
                return deny("name.invalid", "tool container needs its logical name");
            };
            spec.user = Some("0".into());
            spec.hostname = Some(alias.clone());
            hc.cap_add = Some(strings(&TOOL_CAPS));
            spec.entrypoint = Some(vec!["/i3cm/i3cm-runner".into()]);
            let Some(r) = choice(free, RUNNER_DIR) else {
                return deny("mount.missing", "tool container needs the runner volume");
            };
            mounts.push(vol(r.source.clone(), RUNNER_DIR, true));
            for a in free
                .volumes
                .iter()
                .filter(|v| v.target.starts_with(&format!("{ASSETS_DIR}/")))
            {
                mounts.push(vol(a.source.clone(), &a.target, true));
            }
            tmpfs.insert("/work".into(), work_tmpfs_options(class.work_tmpfs()));
            nets.push((net(NetworkKind::Inner(e)), vec![alias.clone()]));
            hc.extra_hosts = Some(free.extra_hosts.clone());
        }
        Role::Egress => {
            let e = need_e()?;
            spec.user = Some(SERVICE_UID.to_string());
            spec.entrypoint = Some(vec!["/i3cm/i3cm-egress".into()]);
            spec.cmd = Some(free.cmd.clone());
            hc.sysctls = Some(
                [(UNPRIVILEGED_PORT_SYSCTL.to_string(), "443".to_string())]
                    .into_iter()
                    .collect(),
            );
            nets.push((net(NetworkKind::Inner(e.clone())), vec!["egress".into()]));
            nets.push((net(NetworkKind::Outer(e)), vec![]));
        }
        Role::Relay => {
            let e = need_e()?;
            spec.user = Some(SERVICE_UID.to_string());
            spec.entrypoint = Some(vec!["/i3cm/i3cm-egress".into()]);
            spec.cmd = Some(vec![
                "relay".into(),
                "--listen".into(),
                format!("0.0.0.0:{KERNEL_PORT}"),
                "--to".into(),
                format!("{p}-basis-kernel:{KERNEL_PORT}"),
            ]);
            nets.push((net(NetworkKind::Inner(e)), vec!["kern".into()]));
            nets.push((net(NetworkKind::Relay), vec![]));
        }
    }

    hc.mounts = Some(mounts);
    hc.tmpfs = Some(tmpfs);
    if !ports.is_empty() {
        hc.port_bindings = Some(ports);
    }
    if nets.is_empty() {
        hc.network_mode = Some("none".into());
    } else {
        hc.network_mode = Some(nets[0].0.clone());
        let eps = nets
            .into_iter()
            .map(|(name, aliases)| {
                (
                    name,
                    EndpointSettings {
                        aliases: (!aliases.is_empty()).then_some(aliases),
                        ..EndpointSettings::default()
                    },
                )
            })
            .collect();
        spec.networking_config = Some(NetworkingConfig {
            endpoints_config: Some(eps),
        });
    }
    spec.host_config = Some(hc);
    Ok(spec)
}

/// The value of the `i3cm.spec` label: SHA-256 (hex) of the rendered template with the spec
/// label itself set to the empty string.
// ASSUMPTION: the specification says "hash over the filled-in template" without fixing the
// bytes; we hash the JSON body this library renders, with an empty spec label.
pub fn spec_hash(state: &ProxyState, free: &FreeValues) -> Check<String> {
    use sha2::{Digest, Sha256};
    let mut f = free.clone();
    f.spec_hash = String::new();
    let body = render(state, &f)?.to_json();
    Ok(Sha256::digest(&body)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// Renders the template with the spec label set to [`spec_hash`]; what the control process
/// sends.
pub fn render_with_hash(state: &ProxyState, free: &FreeValues) -> Check<ContainerSpec> {
    let mut f = free.clone();
    f.spec_hash = spec_hash(state, free)?;
    render(state, &f)
}

fn publish_local(
    spec: &mut ContainerSpec,
    ports: &mut BTreeMap<String, Vec<PortBinding>>,
    host_port: u16,
    container_port: u16,
) {
    let key = format!("{container_port}/tcp");
    spec.exposed_ports = Some([(key.clone(), Empty {})].into_iter().collect());
    ports.insert(
        key,
        vec![PortBinding {
            host_ip: Some("127.0.0.1".into()),
            host_port: Some(host_port.to_string()),
        }],
    );
}

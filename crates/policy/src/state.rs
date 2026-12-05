//! Inputs of the policy: the proxy's own state and its view of the runtime.

use crate::names::{
    DeploymentId, InstanceName, Labels, LABEL_DEPLOYMENT, LABEL_INSTANCE, LABEL_ROLE,
};
use crate::role::Role;
use std::collections::BTreeMap;

/// Operating mode of the instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Single seat.
    Solo,
    /// Backend for several people.
    Backend,
}

/// Kind of container runtime behind the socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeKind {
    /// Podman (rootless), compatible API.
    Podman,
    /// Docker, compatible API.
    Docker,
}

impl RuntimeKind {
    /// The log driver the templates use on this runtime.
    pub fn log_driver(self) -> &'static str {
        match self {
            RuntimeKind::Podman => "k8s-file",
            RuntimeKind::Docker => "json-file",
        }
    }
}

/// A pair (tenant, login).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    /// Tenant name.
    pub tenant: String,
    /// Login.
    pub login: String,
}

/// Where trust in a registry prefix comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// The signed list of i3cm-org built into the image.
    Org,
    /// A confirmed list of one's own, by its short name.
    List(String),
}

/// A trusted registry prefix (canonical, ends with `/`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedRegistry {
    /// Prefix such as `ghcr.io/i3cm-org/`.
    pub prefix: String,
    /// Origin of the trust.
    pub source: Source,
}

/// Roles an image of the i3cm-org list may take ("the image decides the role").
// ASSUMPTION: the proxy state in the specification lists trusted registry prefixes but no
// table from image name to roles, although the image must decide which role is allowed. The
// proxy is given such a table from the trusted release data (not from the control process).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRule {
    /// Canonical image name without digest.
    pub name: String,
    /// Roles this image may take.
    pub roles: Vec<Role>,
}

/// A deployment the proxy knows, with its UID block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownDeployment {
    /// Deployment id.
    pub id: DeploymentId,
    /// Number of its UID block (`n >= 1`).
    pub block: u32,
}

/// A one-time approval for an unsigned package (`dev-install`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevPackage {
    /// File name `<name>-<version>.tar.gz`.
    pub file: String,
    /// SHA-256 of the file, 64 lowercase hex digits.
    pub sha256: String,
}

/// Optional capabilities of the kernel release and open decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Features {
    /// The kernel serves the browser UI itself; there is no `ui` container.
    pub kernel_serves_ui: bool,
    /// The kernel command line writes results to a file (`--out`); enables `P-basis-out`
    /// and `take_file`.
    pub cli_out: bool,
    /// Asset volumes for tools are decided; enables the role `assets`.
    pub assets: bool,
}

/// The proxy's own state. Set by PID 1 and the admin socket, never by the control process.
#[derive(Debug, Clone)]
pub struct ProxyState {
    /// Instance name; only objects with this `i3cm.instance` label are visible.
    pub instance: InstanceName,
    /// Id of the host object; `None` before the host is registered (label empty).
    pub host_id: Option<String>,
    /// Modes; during a switch both are listed.
    pub modes: Vec<Mode>,
    /// Development instance; immutable after the first start.
    pub development: bool,
    /// One-way flag "ready".
    pub ready: bool,
    /// Port of the UI at `127.0.0.1` (`solo`, `--behind-proxy`).
    pub port: u16,
    /// HTTP port of the reverse proxy.
    pub http_port: u16,
    /// HTTPS port of the reverse proxy.
    pub https_port: u16,
    /// Public name of a backend.
    pub public_name: Option<String>,
    /// Backend behind a web server of the host.
    pub behind_proxy: bool,
    /// Pairs for which `invite` and `create-token --ttl 1` are allowed after "ready".
    pub persons: Vec<Person>,
    /// One-time approvals for `invite` of another pair.
    pub invite_once: Vec<Person>,
    /// Trusted registry prefixes.
    pub registries: Vec<TrustedRegistry>,
    /// Roles per image of the i3cm-org list.
    pub images: Vec<ImageRule>,
    /// Package name prefixes of i3cm-org modules.
    pub org_module_prefixes: Vec<String>,
    /// Package name prefixes of confirmed lists of one's own.
    pub list_module_prefixes: Vec<String>,
    /// One-time approvals for unsigned packages.
    pub dev_packages: Vec<DevPackage>,
    /// Name of the backup volume being written, if any.
    pub backup_open: Option<String>,
    /// Kind of runtime.
    pub runtime: RuntimeKind,
    /// The runtime accepts a fixed UID block per container (`UsernsMode`).
    pub userns_blocks: bool,
    /// Highest block number the host's subordinate ID range allows.
    pub block_limit: u32,
    /// Deployments of this instance with their block.
    pub deployments: Vec<KnownDeployment>,
    /// Optional features.
    pub features: Features,
}

impl ProxyState {
    /// The instance prefix `P`.
    pub fn prefix(&self) -> String {
        self.instance.prefix()
    }

    /// Whether the given mode is (one of) the current modes.
    pub fn has_mode(&self, mode: Mode) -> bool {
        self.modes.contains(&mode)
    }

    /// Whether labels carry this instance.
    pub fn owns(&self, labels: &Labels) -> bool {
        labels.get(LABEL_INSTANCE).map(String::as_str) == Some(self.instance.as_str())
    }

    /// The block of a known deployment.
    pub fn block_of(&self, id: &DeploymentId) -> Option<u32> {
        self.deployments
            .iter()
            .find(|d| &d.id == id)
            .map(|d| d.block)
    }

    /// The value the host label must have.
    pub fn host_label(&self) -> &str {
        self.host_id.as_deref().unwrap_or("")
    }

    /// The trusted registry entry whose prefix covers a canonical image name.
    pub fn registry_for(&self, name: &str) -> Option<&TrustedRegistry> {
        self.registries
            .iter()
            .filter(|r| r.prefix.ends_with('/') && name.starts_with(&r.prefix))
            .max_by_key(|r| r.prefix.len())
    }
}

/// A container as the proxy read it from the runtime.
#[derive(Debug, Clone, Default)]
pub struct ContainerInfo {
    /// Full id (64 hex).
    pub id: String,
    /// Name without leading `/`.
    pub name: String,
    /// Labels.
    pub labels: Labels,
    /// Never started (state `created`).
    pub never_started: bool,
    /// For `kernel-cli`: its logs were already read once.
    pub logs_taken: bool,
    /// Address per network name.
    pub addresses: BTreeMap<String, String>,
}

impl ContainerInfo {
    /// The role label, parsed.
    pub fn role(&self) -> Option<Role> {
        self.labels.get(LABEL_ROLE).and_then(|r| Role::parse(r))
    }

    /// The deployment label.
    pub fn deployment(&self) -> Option<&str> {
        self.labels.get(LABEL_DEPLOYMENT).map(String::as_str)
    }
}

/// A volume as the proxy read it from the runtime.
#[derive(Debug, Clone, Default)]
pub struct VolumeInfo {
    /// Name.
    pub name: String,
    /// Labels.
    pub labels: Labels,
}

/// A network as the proxy read it from the runtime.
#[derive(Debug, Clone, Default)]
pub struct NetworkInfo {
    /// Full id.
    pub id: String,
    /// Name.
    pub name: String,
    /// Labels.
    pub labels: Labels,
    /// Created as internal.
    pub internal: bool,
    /// Gateway address, if known.
    pub gateway: Option<String>,
}

/// What the proxy read from the runtime before deciding. Contains objects of all instances;
/// the policy filters by label itself.
#[derive(Debug, Clone, Default)]
pub struct RuntimeView {
    /// All containers of the runtime.
    pub containers: Vec<ContainerInfo>,
    /// All volumes of the runtime.
    pub volumes: Vec<VolumeInfo>,
    /// All networks of the runtime.
    pub networks: Vec<NetworkInfo>,
    /// `P-basis-out` holds a result file that was not taken yet.
    pub out_file_ready: bool,
}

impl RuntimeView {
    /// A container by exact full id or exact name.
    pub fn container(&self, id_or_name: &str) -> Option<&ContainerInfo> {
        self.containers
            .iter()
            .find(|c| c.id == id_or_name || c.name == id_or_name)
    }

    /// A volume by exact name.
    pub fn volume(&self, name: &str) -> Option<&VolumeInfo> {
        self.volumes.iter().find(|v| v.name == name)
    }

    /// A network by exact full id or exact name.
    pub fn network(&self, id_or_name: &str) -> Option<&NetworkInfo> {
        self.networks
            .iter()
            .find(|n| n.id == id_or_name || n.name == id_or_name)
    }
}

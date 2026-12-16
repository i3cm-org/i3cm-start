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
    Single,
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

impl Source {
    /// The short name of the list.
    pub fn list_name(&self) -> &str {
        match self {
            Source::Org => ORG_LIST,
            Source::List(n) => n,
        }
    }

    /// The source of a list by its short name (`org` is the list of i3cm-org).
    pub fn of_list(name: &str) -> Source {
        if name == ORG_LIST {
            Source::Org
        } else {
            Source::List(name.to_string())
        }
    }
}

/// Short name of the list of i3cm-org.
pub const ORG_LIST: &str = "org";

/// A trusted registry prefix (canonical, ends with `/`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedRegistry {
    /// Prefix such as `ghcr.io/i3cm-org/`.
    pub prefix: String,
    /// Origin of the trust.
    pub source: Source,
}

/// An image of a verified list: the roles it may take ("the image decides the role") and the
/// digests that are released for it.
///
/// The proxy fills this table itself from lists it verified (see [`crate::trust`]); the
/// control process never writes it. Withdrawn images are not listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRule {
    /// Canonical image name without digest.
    pub name: String,
    /// Roles this image may take.
    pub roles: Vec<Role>,
    /// Released digests (64 lowercase hex digits each).
    pub digests: Vec<String>,
    /// The list that released it.
    pub source: Source,
}

/// An image the chosen release (or the previous choice) names for a role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseImage {
    /// The role.
    pub role: Role,
    /// Canonical name without digest.
    pub name: String,
    /// 64 lowercase hex digits.
    pub digest: String,
}

/// A package file of a verified list: the only files `pkg` accepts besides approved
/// development packages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageRule {
    /// File name: `<name>-<version>.tar.gz` or `<name>-<version>.tar.gz.sig`.
    pub file: String,
    /// SHA-256, 64 lowercase hex digits.
    pub sha256: String,
    /// Length in bytes.
    pub length: u64,
    /// The list that released it.
    pub source: Source,
}

/// What the proxy keeps per trusted list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListTrust {
    /// The trusted root of the list; advanced only through a verified root chain.
    pub root: trustcheck::TrustedRoot,
    /// Version of the last accepted `targets` (0 before the first update).
    pub targets_version: u64,
    /// Expiry of the last accepted `targets`, Unix seconds (0 before the first update).
    pub targets_expires: i64,
    /// For a list of one's own: its module prefix from `confirm-cert` (with or without the
    /// final `-`). `None` for the list of i3cm-org, whose prefixes come from `reserved.json`.
    pub module_prefix: Option<String>,
}

/// A package name prefix of a trusted list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModulePrefix {
    /// Prefix; it ends with `-` (a prefix without it is treated as `<prefix>-`).
    pub prefix: String,
    /// The list that owns it.
    pub source: Source,
}

impl ModulePrefix {
    /// The prefix with its boundary `-`.
    pub fn bounded(&self) -> String {
        if self.prefix.ends_with('-') {
            self.prefix.clone()
        } else {
            format!("{}-", self.prefix)
        }
    }
}

/// An IPv4 network in CIDR form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Net {
    /// Network address.
    pub addr: std::net::Ipv4Addr,
    /// Prefix length (0 to 32).
    pub len: u8,
}

impl Ipv4Net {
    /// Parses `a.b.c.d/n`.
    pub fn parse(s: &str) -> Option<Ipv4Net> {
        let (a, l) = s.split_once('/')?;
        if !l.bytes().all(|c| c.is_ascii_digit()) || l.is_empty() || l.len() > 2 {
            return None;
        }
        let len: u8 = l.parse().ok()?;
        (len <= 32).then_some(Ipv4Net {
            addr: a.parse().ok()?,
            len,
        })
    }

    fn mask(len: u8) -> u32 {
        if len == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(len))
        }
    }

    /// Whether two networks share at least one address.
    pub fn overlaps(&self, other: &Ipv4Net) -> bool {
        let m = Self::mask(self.len.min(other.len));
        (u32::from(self.addr) & m) == (u32::from(other.addr) & m)
    }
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
    /// Port of the UI at `127.0.0.1` (`single`, `--behind-proxy`).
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
    /// Trusted lists by short name (`org` for the list of i3cm-org).
    pub lists: BTreeMap<String, ListTrust>,
    /// Roles and released digests per image of the verified lists.
    pub images: Vec<ImageRule>,
    /// Package files of the verified lists.
    pub packages: Vec<PackageRule>,
    /// Digests of images this instance pulled and may delete again.
    pub pulled_digests: Vec<String>,
    /// Module name prefixes: from `reserved.json` of i3cm-org and the prefixes of the lists of
    /// one's own. They only block `dev-install`: a name under one of them is never a
    /// development package.
    pub module_prefixes: Vec<ModulePrefix>,
    /// Networks and routes of the host; no subnet of the instance may overlap them.
    pub host_routes: Vec<Ipv4Net>,
    /// One-time approvals for unsigned packages.
    pub dev_packages: Vec<DevPackage>,
    /// Name of the backup volume being written, if any.
    pub backup_open: Option<String>,
    /// The images of the chosen release and of the previous choice; the roles of the base
    /// set, `drone` and `runner` take only these. `None`: not checked (outside the proxy).
    pub release_images: Option<Vec<ReleaseImage>>,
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
    /// Clock of the host, Unix seconds, read by the proxy for this decision.
    pub now: i64,
    /// Highest time the proxy has seen so far (clock values and accepted metadata); a clock
    /// set back does not revive expired metadata.
    pub highest_time: i64,
    /// What the manifest of a backup is checked against; filled by the proxy only for the
    /// `PUT` of the manifest (it reads the images of the base containers under the gate). Without it no
    /// manifest is taken.
    pub manifest_facts: Option<ManifestFacts>,
}

/// The facts a backup manifest must agree with.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ManifestFacts {
    /// The version of `i3cm-start` that runs.
    pub start: String,
    /// The choice, then the previous choice.
    pub choices: Vec<ChoiceFacts>,
    /// Digest (`sha256:<hex>`) of the image of the base containers `kernel` and
    /// `db`, as the runtime names them (`inspect`); a missing role means no such container
    /// or an image without digest.
    pub running: BTreeMap<String, String>,
}

/// One release choice as the manifest names it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChoiceFacts {
    /// Set.
    pub set: String,
    /// Serial.
    pub serial: u64,
    /// Version of the kernel image, if the choice knows it.
    pub kernel: Option<String>,
    /// Leading whole number of the version of the `db` image, if the choice knows it.
    pub postgres_major: Option<u64>,
    /// Digest (`sha256:<hex>`) of the `kernel` image of the choice.
    pub kernel_digest: Option<String>,
    /// Digest (`sha256:<hex>`) of the `db` image of the choice.
    pub db_digest: Option<String>,
}

/// The leading whole number of a version (`17.2` → 17).
pub fn postgres_major(version: &str) -> Option<u64> {
    let digits: String = version.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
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
    ///
    /// A prefix of i3cm-org always wins; a prefix of a list of one's own that lies under, or
    /// contains, a prefix of i3cm-org is ignored.
    pub fn registry_for(&self, name: &str) -> Option<&TrustedRegistry> {
        let covers = |r: &&TrustedRegistry| r.prefix.ends_with('/') && name.starts_with(&r.prefix);
        let org: Vec<&TrustedRegistry> = self
            .registries
            .iter()
            .filter(|r| r.source == Source::Org)
            .collect();
        if let Some(r) = org
            .iter()
            .copied()
            .filter(covers)
            .max_by_key(|r| r.prefix.len())
        {
            return Some(r);
        }
        self.registries
            .iter()
            .filter(|r| r.source != Source::Org)
            .filter(|r| {
                !org.iter()
                    .any(|o| o.prefix.starts_with(&r.prefix) || r.prefix.starts_with(&o.prefix))
            })
            .filter(covers)
            .max_by_key(|r| r.prefix.len())
    }

    /// The rule that releases this digest of a canonical image name; `Err(true)` if the
    /// name is known with other digests only, `Err(false)` if the name is unknown.
    pub fn image_rule(&self, name: &str, digest: &str) -> Result<&ImageRule, bool> {
        let mut known = false;
        for r in self.images.iter().filter(|r| r.name == name) {
            known = true;
            if r.digests.iter().any(|d| d == digest) {
                return Ok(r);
            }
        }
        Err(known)
    }

    /// Whether a digest is released in a verified list or was pulled by this instance.
    pub fn knows_digest(&self, digest: &str) -> bool {
        self.pulled_digests.iter().any(|d| d == digest)
            || self
                .images
                .iter()
                .any(|r| r.digests.iter().any(|d| d == digest))
    }

    /// Whether a package name lies under any module prefix (at a `-` boundary).
    pub fn under_module_prefix(&self, package: &str) -> bool {
        self.module_prefixes
            .iter()
            .filter(|p| !p.prefix.trim_end_matches('-').is_empty())
            .any(|p| package.starts_with(&p.bounded()))
    }

    /// The package entry with exactly this file name, SHA-256 and length.
    pub fn package(&self, file: &str, sha256: &str, length: u64) -> Option<&PackageRule> {
        self.packages
            .iter()
            .find(|p| p.file == file && p.sha256 == sha256 && p.length == length)
    }

    /// Whether the `targets` of a list is still valid at [`ProxyState::effective_time`]. An
    /// expired list holds only its own entries: its images and packages are not released
    /// until a new verified state arrives. A list the proxy does not know is never current.
    pub fn list_current(&self, source: &Source) -> bool {
        self.lists
            .get(source.list_name())
            .is_some_and(|l| l.targets_expires > self.effective_time())
    }

    /// The time against which expiry is checked: the later of the host clock and the highest
    /// time seen.
    pub fn effective_time(&self) -> i64 {
        self.now.max(self.highest_time)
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
    /// Volume mounts: mount point → (volume name, read only).
    pub mounts: BTreeMap<String, (String, bool)>,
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
    /// The first IPv4 subnet (`a.b.c.d/n`), if known.
    pub subnet: Option<String>,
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

/// Suffixes (after the instance prefix) of the volumes that hold data.
pub const DATA_VOLUME_SUFFIXES: [&str; 3] = ["_pgdata", "_modules", "_data"];

impl RuntimeView {
    /// The data volumes of the instance (`P_pgdata`, `P_modules`, `P_data`) the runtime
    /// holds, by exact name **and** the label of the instance; a volume of the same name
    /// without the label does not count.
    pub fn data_volumes(&self, instance: &InstanceName) -> Vec<String> {
        let prefix = instance.prefix();
        DATA_VOLUME_SUFFIXES
            .iter()
            .map(|s| format!("{prefix}{s}"))
            .filter(|n| {
                self.volumes.iter().any(|v| {
                    &v.name == n
                        && v.labels.get(LABEL_INSTANCE).map(String::as_str)
                            == Some(instance.as_str())
                })
            })
            .collect()
    }

    /// "Containers of the instance": every container with the label of the instance,
    /// whatever its role and deployment (base set, entrance, deployments, relays, one-shot
    /// containers). `reset-state` asks for none to be left (R2, R6).
    pub fn instance_containers(&self, instance: &InstanceName) -> Vec<String> {
        self.containers
            .iter()
            .filter(|c| c.labels.get(LABEL_INSTANCE).map(String::as_str) == Some(instance.as_str()))
            .map(|c| c.name.clone())
            .collect()
    }

    /// "Created": a container of the roles `db`, `kernel` or `ui` in the deployment `basis`
    /// with the label of the instance, or one of the data volumes (by name and label).
    /// Networks, the package volume, the volume of the secrets, one-shot containers and
    /// backups do not count. Before "ready" the choice of a release is fixed once something
    /// is created; the proxy (`release.fixed`) and the controller (the list stage and its
    /// messages) ask this one function.
    pub fn created(&self, instance: &InstanceName) -> bool {
        let base = self.containers.iter().any(|c| {
            c.labels.get(LABEL_INSTANCE).map(String::as_str) == Some(instance.as_str())
                && c.labels.get(LABEL_DEPLOYMENT).map(String::as_str) == Some(crate::names::BASIS)
                && matches!(
                    c.labels.get(LABEL_ROLE).map(String::as_str),
                    Some("db" | "kernel" | "ui")
                )
        });
        base || !self.data_volumes(instance).is_empty()
    }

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

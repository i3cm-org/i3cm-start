//! The containers of the base set as the controller renders them: the same templates and the
//! same hash (`i3cm.spec`) the proxy checks, from the free values the controller chooses.
//!
//! The controller cannot read the proxy's state. It renders with a mirror of it built from
//! what it knows itself: `start.yaml`, the probe of the runtime and the features of the
//! chosen release. Where the mirror and the proxy disagree, the proxy refuses the request
//! (`template.mismatch`, `label.spec`), never the other way round.

use crate::state::{StartYaml, BACKEND, SINGLE};
use policy::commands::DbCommand;
use policy::names::{Deployment, InstanceName};
use policy::state::{Features, Mode, ProxyState, RuntimeKind};
use policy::template::{FreeValues, SizeClass};
use policy::{ContainerSpec, Role};
use std::collections::BTreeMap;

/// What the rendering depends on besides the free values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inputs {
    /// Instance name.
    pub instance: String,
    /// Host id; empty before the host object exists.
    pub host: String,
    /// Kind of runtime.
    pub runtime: RuntimeKind,
    /// The runtime takes a fixed UID block per container (Podman).
    pub userns_blocks: bool,
    /// Development instance.
    pub development: bool,
    /// Profile.
    pub mode: String,
    /// Port at `127.0.0.1`.
    pub port: u16,
    /// Public name.
    pub public_name: Option<String>,
    /// Behind a web server of the host.
    pub behind_proxy: bool,
    /// HTTP port.
    pub http_port: u16,
    /// HTTPS port.
    pub https_port: u16,
    /// Features of the chosen release.
    pub features: Vec<String>,
    /// The IPv4 subnet of `P-basis`, once the network exists (`I3CM_SOLO_PEERS`).
    pub basis_subnet: Option<String>,
}

impl Inputs {
    /// The inputs from `start.yaml`, the runtime and the release.
    pub fn new(y: &StartYaml, runtime: RuntimeKind, features: &[String]) -> Inputs {
        Inputs {
            instance: y.instance.clone(),
            host: String::new(),
            runtime,
            userns_blocks: runtime == RuntimeKind::Podman,
            development: y.development,
            mode: y.mode.clone(),
            port: y.port,
            public_name: y.public_name.clone(),
            behind_proxy: y.behind_proxy,
            http_port: y.http_port,
            https_port: y.https_port,
            features: features.to_vec(),
            basis_subnet: None,
        }
    }

    /// The instance prefix `P`.
    pub fn prefix(&self) -> String {
        InstanceName::new(&self.instance)
            .map(|n| n.prefix())
            .unwrap_or_else(|_| "i3cm".into())
    }

    /// Whether the kernel serves the UI itself (no `ui` container).
    pub fn kernel_serves_ui(&self) -> bool {
        self.features.iter().any(|f| f == "ui-in-kernel")
    }

    /// The mirror of the proxy state that rendering needs.
    pub fn mirror(&self) -> ProxyState {
        let mode = match self.mode.as_str() {
            BACKEND => Mode::Backend,
            _ => Mode::Single,
        };
        ProxyState {
            instance: InstanceName::new(&self.instance)
                .unwrap_or_else(|_| InstanceName::new("i3cm").expect("default name")),
            host_id: (!self.host.is_empty()).then(|| self.host.clone()),
            modes: vec![mode],
            development: self.development,
            ready: false,
            port: self.port,
            http_port: self.http_port,
            https_port: self.https_port,
            public_name: self.public_name.clone(),
            behind_proxy: self.behind_proxy,
            persons: vec![],
            invite_once: vec![],
            registries: vec![],
            lists: BTreeMap::new(),
            images: vec![],
            packages: vec![],
            pulled_digests: vec![],
            module_prefixes: vec![],
            host_routes: vec![],
            dev_packages: vec![],
            backup_open: None,
            release_images: None,
            runtime: self.runtime,
            userns_blocks: self.userns_blocks,
            block_limit: 1,
            deployments: vec![],
            features: Features {
                kernel_serves_ui: self.kernel_serves_ui(),
                cli_out: self.features.iter().any(|f| f == "cli-out"),
                assets: false,
            },
            now: 0,
            highest_time: 0,
            manifest_facts: None,
        }
    }

    /// `I3CM_PUBLIC_URL`.
    pub fn public_url(&self) -> String {
        match (&self.public_name, self.mode.as_str()) {
            (Some(n), BACKEND) => format!("https://{n}"),
            _ => format!("http://localhost:{}", self.port),
        }
    }
}

/// The image references of the base set, `<name>@sha256:<hex>`, by role.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Images {
    /// `db` and `db-cli`.
    pub db: String,
    /// `kernel`, `kernel-cli` and `pkg`.
    pub kernel: String,
    /// `ui`, if the kernel does not serve it.
    pub ui: Option<String>,
    /// The drone image: `secret` helpers.
    pub drone: String,
}

/// Size class by the name in `start.yaml`.
pub fn class(name: &str) -> SizeClass {
    match name {
        "S" => SizeClass::S,
        "L" => SizeClass::L,
        _ => SizeClass::M,
    }
}

fn free(role: Role, image: &str, class: SizeClass) -> FreeValues {
    FreeValues {
        role,
        deployment: Deployment::Basis,
        spec_hash: String::new(),
        block: 0,
        image: image.to_string(),
        class,
        env: vec![],
        cmd: vec![],
        extra_hosts: vec![],
        publish: false,
        volumes: vec![],
        tool_alias: None,
    }
}

/// `I3CM_DATABASE_URL` with the password.
pub fn database_url(prefix: &str, password: &str) -> String {
    format!("postgresql://i3cm:{password}@{prefix}-basis-db:5432/i3cm")
}

/// The free environment of `kernel` and `kernel-cli`, in the order the proxy checks it.
// `I3CM_TRUSTED_PROXIES` is not set in this build stage: it comes with the entrance.
pub fn kernel_env(inputs: &Inputs, password: &str, time_zone: &str) -> Vec<String> {
    vec![
        format!(
            "I3CM_DATABASE_URL={}",
            database_url(&inputs.prefix(), password)
        ),
        format!("I3CM_PUBLIC_URL={}", inputs.public_url()),
        format!("I3CM_TIMEZONE={time_zone}"),
    ]
}

/// The containers of the base set the controller keeps running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Member {
    /// Database.
    Db,
    /// Kernel.
    Kernel,
    /// User interface (only without the feature `ui-in-kernel`).
    Ui,
}

impl Member {
    /// The role.
    pub fn role(self) -> Role {
        match self {
            Member::Db => Role::Db,
            Member::Kernel => Role::Kernel,
            Member::Ui => Role::Ui,
        }
    }

    /// The container name.
    pub fn name(self, prefix: &str) -> String {
        format!("{prefix}-basis-{}", self.role())
    }
}

/// Everything rendering a member of the base set needs.
#[derive(Debug, Clone)]
pub struct BaseSet<'a> {
    /// Inputs.
    pub inputs: &'a Inputs,
    /// Images.
    pub images: &'a Images,
    /// Settings.
    pub yaml: &'a StartYaml,
    /// The database password.
    pub password: &'a str,
}

impl BaseSet<'_> {
    /// The members in start order.
    pub fn members(&self) -> Vec<Member> {
        let mut m = vec![Member::Db, Member::Kernel];
        if !self.inputs.kernel_serves_ui() && self.images.ui.is_some() {
            m.push(Member::Ui);
        }
        m
    }

    /// The free values of a member.
    pub fn free(&self, m: Member) -> FreeValues {
        match m {
            Member::Db => free(Role::Db, &self.images.db, class(&self.yaml.limits.db)),
            Member::Kernel => {
                let mut f = free(
                    Role::Kernel,
                    &self.images.kernel,
                    class(&self.yaml.limits.kernel),
                );
                f.env = kernel_env(self.inputs, self.password, &self.yaml.time_zone);
                // In a container the kernel refuses every sign-in over local HTTP unless it
                // knows where such connections come from: from `ui`, in the base network,
                // whose port is bound to 127.0.0.1. The place is fixed: the proxy fills in
                // the template in its own order (before the time zone) and compares hashes.
                if let (SINGLE, Some(net)) = (self.inputs.mode.as_str(), &self.inputs.basis_subnet)
                {
                    let at = f
                        .env
                        .iter()
                        .position(|e| e.starts_with("I3CM_TIMEZONE="))
                        .unwrap_or(f.env.len());
                    f.env.insert(at, format!("I3CM_SOLO_PEERS={net}"));
                }
                // The kernel publishes the port only when it serves the UI itself.
                f.publish = self.inputs.kernel_serves_ui() && self.inputs.mode == SINGLE;
                f
            }
            Member::Ui => {
                let mut f = free(
                    Role::Ui,
                    self.images.ui.as_deref().unwrap_or(""),
                    class(&self.yaml.limits.ui),
                );
                f.publish = self.inputs.mode == SINGLE || self.inputs.behind_proxy;
                f
            }
        }
    }

    /// The rendered body with the hash label, and the hash.
    pub fn render(&self, m: Member) -> Result<(ContainerSpec, String), policy::Denial> {
        render(self.inputs, &self.free(m))
    }

    /// The free values of a `kernel-cli` one-shot.
    pub fn kernel_cli(&self, args: Vec<String>) -> FreeValues {
        let mut f = free(Role::KernelCli, &self.images.kernel, SizeClass::M);
        f.env = kernel_env(self.inputs, self.password, &self.yaml.time_zone);
        f.cmd = args;
        f
    }

    /// The free values of a `db-cli` one-shot.
    pub fn db_cli(&self, cmd: DbCommand) -> FreeValues {
        let mut f = free(Role::DbCli, &self.images.db, SizeClass::S);
        f.cmd = cmd.argv(&self.inputs.prefix());
        f
    }

    /// The free values of the `secret` helper of the base set.
    pub fn secret_helper(&self) -> FreeValues {
        free(Role::Secret, &self.images.drone, SizeClass::S)
    }

    /// The free values of the `pkg` helper.
    pub fn pkg_helper(&self) -> FreeValues {
        free(Role::Pkg, &self.images.kernel, SizeClass::S)
    }
}

/// Renders free values with the hash label; returns the body and the hash.
pub fn render(inputs: &Inputs, f: &FreeValues) -> Result<(ContainerSpec, String), policy::Denial> {
    let state = inputs.mirror();
    let spec = policy::template::render_with_hash(&state, f)?;
    let hash = spec
        .labels
        .as_ref()
        .and_then(|l| l.get(policy::names::LABEL_SPEC))
        .cloned()
        .unwrap_or_default();
    Ok((spec, hash))
}

/// Name of a one-shot container or helper of the base set: `P-basis-<role>-<8 hex>`.
pub fn one_shot_name(prefix: &str, role: Role) -> String {
    let hex = crate::files::random_hex(8).unwrap_or_else(|_| "00000000".into());
    format!("{prefix}-basis-{role}-{hex}")
}

/// Whether a container name is a one-shot or helper of the base set.
pub fn is_one_shot(prefix: &str, name: &str) -> bool {
    [Role::KernelCli, Role::DbCli, Role::Secret, Role::Pkg]
        .iter()
        .any(|r| {
            name.strip_prefix(&format!("{prefix}-basis-{r}-"))
                .is_some_and(|h| policy::names::is_lower_hex(h, 8))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{StartArgs, StartYaml};

    fn yaml() -> StartYaml {
        let a: StartArgs = serde_json::from_value(serde_json::json!({
            "format": 1, "mode": "single", "development": true, "tenant": "dev", "login": "admin",
            "port": 8090, "publicName": null, "operator": null, "behindProxy": false,
            "httpPort": 80, "httpsPort": 443, "tlsCert": false, "instance": "i3cm",
            "avoidSubnets": [], "restore": null
        }))
        .unwrap();
        StartYaml::from_args(&a).unwrap()
    }

    #[test]
    fn hashes_are_stable_and_depend_on_the_values() {
        let y = yaml();
        let inputs = Inputs::new(&y, RuntimeKind::Podman, &[]);
        let d = "a".repeat(64);
        let images = Images {
            db: format!("docker.io/library/postgres@sha256:{d}"),
            kernel: format!("ghcr.io/i3cm-org/i3cm-base@sha256:{d}"),
            ui: Some(format!("ghcr.io/i3cm-org/i3cm-ui@sha256:{d}")),
            drone: format!("ghcr.io/i3cm-org/i3cm-drone@sha256:{d}"),
        };
        let pw = "A".repeat(32);
        let b = BaseSet {
            inputs: &inputs,
            images: &images,
            yaml: &y,
            password: &pw,
        };
        assert_eq!(b.members(), [Member::Db, Member::Kernel, Member::Ui]);
        let (s1, h1) = b.render(Member::Kernel).unwrap();
        let (_, h2) = b.render(Member::Kernel).unwrap();
        assert_eq!(h1, h2);
        assert!(policy::names::is_lower_hex(&h1, 64));
        assert!(s1
            .env
            .unwrap()
            .iter()
            .any(|e| e == "I3CM_PUBLIC_URL=http://localhost:8090"));
        // The names the images read: the UI's kernel address, and where sign-ins come from.
        let (ui, _) = b.render(Member::Ui).unwrap();
        assert_eq!(
            ui.env.unwrap(),
            ["I3CM_KERNEL_URL=http://i3cm-basis-kernel:8480"]
        );
        let mut with_net = inputs.clone();
        with_net.basis_subnet = Some("10.89.1.0/24".into());
        let bn = BaseSet {
            inputs: &with_net,
            ..b.clone()
        };
        let (k, hn) = bn.render(Member::Kernel).unwrap();
        assert!(k
            .env
            .unwrap()
            .contains(&"I3CM_SOLO_PEERS=10.89.1.0/24".to_string()));
        assert_ne!(hn, h1);
        let cli = bn.kernel_cli(vec!["invite".into()]);
        assert!(!cli.env.iter().any(|e| e.starts_with("I3CM_SOLO_PEERS")));
        let mut backend = with_net.clone();
        backend.mode = crate::state::BACKEND.into();
        let bb = BaseSet {
            inputs: &backend,
            ..b.clone()
        };
        assert!(!bb
            .free(Member::Kernel)
            .env
            .iter()
            .any(|e| e.starts_with("I3CM_SOLO_PEERS")));
        let pw2 = "B".repeat(32);
        let b2 = BaseSet {
            password: &pw2,
            ..b.clone()
        };
        assert_ne!(b2.render(Member::Kernel).unwrap().1, h1);
        assert_eq!(Member::Ui.name("i3cm"), "i3cm-basis-ui");
        let n = one_shot_name("i3cm", Role::KernelCli);
        assert!(is_one_shot("i3cm", &n), "{n}");
        assert!(!is_one_shot("i3cm", "i3cm-basis-kernel"));
    }
}

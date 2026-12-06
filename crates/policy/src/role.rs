//! Roles of containers.

/// Every container that `i3cm-start` creates has exactly one role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Role {
    /// PostgreSQL of the base set.
    Db,
    /// The i3cm kernel (`i3cm-server serve`).
    Kernel,
    /// One-shot container running one command of the kernel's command line.
    KernelCli,
    /// Reverse proxy of a backend (not with `--behind-proxy`).
    Proxy,
    /// nginx image of the browser UI (only while the kernel does not serve the UI itself).
    Ui,
    /// One-shot container running one fixed PostgreSQL client command.
    DbCli,
    /// Never started helper that receives package files into the package volume.
    Pkg,
    /// Never started helper that receives secret files into a secret volume.
    Secret,
    /// Fills a runner volume (`i3cm-runner install /target`).
    Runner,
    /// Fills an asset volume (models for tools).
    Assets,
    /// The drone of a deployment.
    Drone,
    /// A tool container of a deployment.
    Tool,
    /// Outbound TLS gateway of a deployment.
    Egress,
    /// Relay from a deployment's inner network to the kernel.
    Relay,
}

/// All roles, in a fixed order.
pub const ALL_ROLES: [Role; 14] = [
    Role::Db,
    Role::Kernel,
    Role::KernelCli,
    Role::Proxy,
    Role::Ui,
    Role::DbCli,
    Role::Pkg,
    Role::Secret,
    Role::Runner,
    Role::Assets,
    Role::Drone,
    Role::Tool,
    Role::Egress,
    Role::Relay,
];

impl Role {
    /// The label value.
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Db => "db",
            Role::Kernel => "kernel",
            Role::KernelCli => "kernel-cli",
            Role::Proxy => "proxy",
            Role::Ui => "ui",
            Role::DbCli => "db-cli",
            Role::Pkg => "pkg",
            Role::Secret => "secret",
            Role::Runner => "runner",
            Role::Assets => "assets",
            Role::Drone => "drone",
            Role::Tool => "tool",
            Role::Egress => "egress",
            Role::Relay => "relay",
        }
    }

    /// Parses a label value.
    pub fn parse(s: &str) -> Option<Role> {
        ALL_ROLES.iter().copied().find(|r| r.as_str() == s)
    }

    /// Roles that belong to the base set (`i3cm.deployment=basis`). The fillers `runner` and
    /// `assets` belong to it too, but run in their own UID block 1.
    pub fn allowed_in_basis(self) -> bool {
        matches!(
            self,
            Role::Db
                | Role::Kernel
                | Role::KernelCli
                | Role::Proxy
                | Role::Ui
                | Role::DbCli
                | Role::Pkg
                | Role::Secret
                | Role::Runner
                | Role::Assets
        )
    }

    /// Roles that belong to a deployment.
    pub fn allowed_in_deployment(self) -> bool {
        matches!(
            self,
            Role::Drone | Role::Tool | Role::Egress | Role::Relay | Role::Secret
        )
    }

    /// Containers of these roles are never started.
    pub fn never_started(self) -> bool {
        matches!(self, Role::Pkg | Role::Secret)
    }

    /// One-shot roles: their admissibility depends on the state of the proxy, so a start
    /// repeats the checks of the create against the state of now, and they start only once.
    pub fn once(self) -> bool {
        matches!(self, Role::KernelCli | Role::DbCli)
    }

    /// One-shot roles whose logs may carry a token: small log file.
    pub fn small_log(self) -> bool {
        matches!(self, Role::KernelCli | Role::DbCli)
    }

    /// Base-set roles that exist at most once per instance.
    pub fn singleton_in_basis(self) -> bool {
        matches!(self, Role::Db | Role::Kernel | Role::Proxy | Role::Ui)
    }

    /// Roles an image from a list of one's own may take.
    pub fn allowed_for_own_list(self) -> bool {
        matches!(self, Role::Drone | Role::Tool | Role::Assets)
    }
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

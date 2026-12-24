//! Rules of the `i3cm-start` socket proxy.
//!
//! `i3cm-start` is the one container that may talk to the container runtime. Inside it, the
//! proxy (`proxyd`) holds the runtime socket and forwards only calls that this library allows;
//! the control process (`controld`) decides what should run and talks to the proxy only.
//!
//! This crate is pure: it reads no files, opens no sockets and keeps no state. Everything it
//! needs comes in as values:
//!
//! - [`state::ProxyState`]: the proxy's own state (instance, mode, ports, trusted registries,
//!   known deployments with their UID block, ...);
//! - [`state::RuntimeView`]: what the proxy has read from the runtime (containers, volumes and
//!   networks with their labels);
//! - the request: method, target, headers and body ([`request::Request`]), or a neutral
//!   [`spec::ContainerSpec`] for `containers/create`.
//!
//! The tables of released images and package files are filled only from lists the proxy
//! verified itself ([`trust`], with the crate `trustcheck`), never by the control process.
//!
//! Every check ends in a [`Verdict`]: [`Verdict::Allow`] or [`Verdict::Deny`] with a reason.
//! What is not explicitly allowed is denied.

pub mod archive;
pub mod commands;
pub mod create;
pub mod host;
pub mod image;
mod json;
pub mod launch;
pub mod names;
pub mod net;
pub mod release;
pub mod request;
pub mod role;
pub mod spec;
pub mod state;
pub mod template;
pub mod text;
pub mod trust;

/// `CAP_SETGID` and `CAP_SETUID`: the only capabilities the container of i3cm-start keeps
/// (bits of a capability set as `/proc/<pid>/status` shows it).
pub const SETID_CAPS: u64 = (1 << 6) | (1 << 7);

pub use create::check_container_spec;
pub use request::{authorize, check_request, Forward, OwnOperation, Request};
pub use role::Role;
pub use spec::ContainerSpec;
pub use state::{ProxyState, RuntimeView};

/// Why a call was denied: a stable code for logs and tests, and a human-readable detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    /// Stable, dotted code, e.g. `image.untrusted_registry`.
    pub code: &'static str,
    /// What exactly was wrong; never contains secret values.
    pub detail: String,
}

impl std::fmt::Display for Denial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

/// The result of a check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The call may be forwarded (for `containers/create`: as re-rendered from the template).
    Allow,
    /// The call must not reach the runtime.
    Deny(Denial),
}

impl Verdict {
    /// `true` for [`Verdict::Allow`].
    pub fn is_allow(&self) -> bool {
        matches!(self, Verdict::Allow)
    }

    /// The denial, if any.
    pub fn denial(&self) -> Option<&Denial> {
        match self {
            Verdict::Allow => None,
            Verdict::Deny(d) => Some(d),
        }
    }

    /// The code of the denial, if any.
    pub fn code(&self) -> Option<&'static str> {
        self.denial().map(|d| d.code)
    }
}

impl From<Result<(), Denial>> for Verdict {
    fn from(r: Result<(), Denial>) -> Self {
        match r {
            Ok(()) => Verdict::Allow,
            Err(d) => Verdict::Deny(d),
        }
    }
}

/// Result type used inside the crate.
pub type Check<T = ()> = Result<T, Denial>;

pub(crate) fn deny<T>(code: &'static str, detail: impl Into<String>) -> Check<T> {
    Err(Denial {
        code,
        detail: detail.into(),
    })
}

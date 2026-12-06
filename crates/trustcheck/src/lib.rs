//! Offline verification of signed lists for the `i3cm-start` socket proxy.
//!
//! The proxy keeps its own table of released images and packages. It fills that table only
//! from lists it has verified itself, so a compromised control process cannot release a
//! digest. This crate does that verification without network and without TLS:
//!
//! - the root chain from the trusted root (each new root signed by the old one and by itself,
//!   version + 1; the final root not expired);
//! - `targets` (ed25519 over the canonical JSON form of `signed`, threshold of the role;
//!   version not lower than the last accepted one; not expired), with delegated roles one
//!   level deep;
//! - each target file (length and SHA-256 from `targets`, strict reading of the four kinds:
//!   `images/…`, `modules/…`, `workers/…`, `reserved.json`, and `releases/…`).
//!
//! The proxy does not check `snapshot` and `timestamp`; the full client in the control process
//! does, with [`metadata::verify_timestamp`] and [`metadata::verify_snapshot`] from here, so
//! that all signature checks live in this one crate.

pub mod canonical;
pub mod files;
pub mod hex;
pub mod metadata;
pub mod strict;
#[cfg(feature = "testing")]
pub mod testing;
pub mod time;
pub mod version;

pub use files::{
    ImageTarget, PackageKind, PackageRef, PackageTarget, ReleaseTarget, Reserved, TargetFile,
};
pub use metadata::{verify_update, TargetInfo, TrustedRoot, UpdateInput, VerifiedUpdate};

/// Why verification failed: a stable code and a human-readable detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// Stable, dotted code, e.g. `trust.signature`.
    pub code: &'static str,
    /// What exactly was wrong.
    pub detail: String,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for Error {}

/// Result type of this crate.
pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn fail<T>(code: &'static str, detail: impl Into<String>) -> Result<T> {
    Err(Error {
        code,
        detail: detail.into(),
    })
}

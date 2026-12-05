//! The controller's TUF client for the signed lists of `i3cm-start`.
//!
//! It runs the whole client workflow against a TUF repository with consistent snapshots
//! (`metadata/<n>.root.json`, `timestamp.json`, `<n>.snapshot.json`, `<n>.targets.json`,
//! delegated roles one level deep, target files under `targets/` with their SHA-256 before the
//! file name), keeps the trusted state in a cache directory, protects against rollback and
//! freeze, reports the freshness of a list, and produces the body the controller hands to the
//! socket proxy (`POST /i3cm/trust-update`).
//!
//! Every signature and format check is done by `trustcheck`, the same crate the proxy uses;
//! this crate adds the order of the workflow, version and expiry bookkeeping, and transport.
//! The network sits behind [`transport::Fetch`]; the real HTTPS transport is behind the
//! feature `https`.

pub mod body;
pub mod cache;
pub mod client;
pub mod clock;
pub mod images;
pub mod lists;
pub mod net;
pub mod proxy;
pub mod transport;

pub use body::trust_update_body;
pub use cache::Cache;
pub use client::{refresh, ListConfig, ListKind, Outcome, Report, TrustedView};
pub use transport::{Fetch, FetchError, MemoryRepo};

/// Base address of the list of i3cm-org, built into the image.
pub const ORG_BASE_URL: &str = "https://raw.githubusercontent.com/i3cm-org/i3cm-registry/tuf/";

/// Why something failed: a stable, dotted code and a human-readable detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// Stable code, e.g. `trust.rollback`.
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

impl From<trustcheck::Error> for Error {
    fn from(e: trustcheck::Error) -> Error {
        Error {
            code: e.code,
            detail: e.detail,
        }
    }
}

/// Result type of this crate.
pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn fail<T>(code: &'static str, detail: impl Into<String>) -> Result<T> {
    Err(Error {
        code,
        detail: detail.into(),
    })
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    trustcheck::hex::encode(&Sha256::digest(bytes))
}

/// Seconds in a day.
pub(crate) const DAY: i64 = 86_400;

/// Formats Unix seconds as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn format_time(t: i64) -> String {
    let days = t.div_euclid(DAY);
    let secs = t.rem_euclid(DAY);
    // Civil from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn time_round_trip() {
        for s in [
            "1970-01-01T00:00:00Z",
            "2000-02-29T12:34:56Z",
            "2026-12-05T18:00:00Z",
            "2100-03-01T00:00:00Z",
        ] {
            let t = trustcheck::time::parse(s).unwrap();
            assert_eq!(super::format_time(t), s);
        }
    }
}

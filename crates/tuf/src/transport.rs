//! How the client reaches a repository: a small trait, an in-memory repository for tests, and
//! (feature `https`) the real transport.

use std::collections::BTreeMap;
use std::sync::Mutex;

/// Why a fetch did not return a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    /// The repository answered that the file does not exist (HTTP 404).
    NotFound,
    /// The file is larger than the limit the client set.
    TooLarge,
    /// Anything else: no network, TLS, another status, a timeout.
    Failed(String),
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FetchError::NotFound => f.write_str("not found"),
            FetchError::TooLarge => f.write_str("larger than the limit"),
            FetchError::Failed(e) => f.write_str(e),
        }
    }
}

/// Fetches files of one repository by their path relative to its base address.
pub trait Fetch {
    /// Returns the bytes of `path`, at most `limit` of them; a longer file is
    /// [`FetchError::TooLarge`].
    fn get(&self, path: &str, limit: u64) -> Result<Vec<u8>, FetchError>;
}

/// A repository in memory: files by path, with a switch to simulate a lost network. It records
/// every path asked for.
#[derive(Default)]
pub struct MemoryRepo {
    files: Mutex<BTreeMap<String, Vec<u8>>>,
    offline: Mutex<bool>,
    log: Mutex<Vec<String>>,
}

impl MemoryRepo {
    /// An empty repository.
    pub fn new() -> MemoryRepo {
        MemoryRepo::default()
    }

    /// Adds or replaces a file.
    pub fn put(&self, path: &str, bytes: Vec<u8>) {
        self.files
            .lock()
            .expect("lock")
            .insert(path.to_string(), bytes);
    }

    /// Removes a file.
    pub fn remove(&self, path: &str) {
        self.files.lock().expect("lock").remove(path);
    }

    /// Simulates a lost (`true`) or restored (`false`) network.
    pub fn set_offline(&self, offline: bool) {
        *self.offline.lock().expect("lock") = offline;
    }

    /// The paths asked for so far, then clears the record.
    pub fn take_log(&self) -> Vec<String> {
        std::mem::take(&mut *self.log.lock().expect("lock"))
    }
}

impl Fetch for MemoryRepo {
    fn get(&self, path: &str, limit: u64) -> Result<Vec<u8>, FetchError> {
        self.log.lock().expect("lock").push(path.to_string());
        if *self.offline.lock().expect("lock") {
            return Err(FetchError::Failed("network unreachable".into()));
        }
        match self.files.lock().expect("lock").get(path) {
            None => Err(FetchError::NotFound),
            Some(b) if b.len() as u64 > limit => Err(FetchError::TooLarge),
            Some(b) => Ok(b.clone()),
        }
    }
}

#[cfg(feature = "https")]
pub use https::HttpsFetch;

#[cfg(feature = "https")]
mod https {
    //! Blocking HTTPS with `ureq` 2 and rustls, trusting the built-in Mozilla roots
    //! (`webpki-roots`). Chosen because it is small, synchronous (no async runtime in a
    //! process that does one request at a time), needs no system OpenSSL or certificate
    //! store (the image is `FROM scratch`), and lets us plug in our own resolver: the host is
    //! resolved once per transport, every address must be public, and connections go only to
    //! those addresses. Redirects are never followed.

    use super::{Fetch, FetchError};
    use crate::net::is_public;
    use std::io::Read;
    use std::net::{SocketAddr, ToSocketAddrs};
    use std::time::Duration;

    /// HTTPS transport for one repository base address (ending in `/`).
    pub struct HttpsFetch {
        base: String,
        agent: ureq::Agent,
    }

    struct Pinned {
        netloc: String,
        addrs: Vec<SocketAddr>,
    }

    impl ureq::Resolver for Pinned {
        fn resolve(&self, netloc: &str) -> std::io::Result<Vec<SocketAddr>> {
            if netloc == self.netloc {
                Ok(self.addrs.clone())
            } else {
                Err(std::io::Error::other(format!(
                    "{netloc} is not the host of this repository"
                )))
            }
        }
    }

    impl HttpsFetch {
        /// Checks the base address (`https`, a DNS name, ending in `/`, no credentials, no
        /// query), resolves the host once and keeps only that resolution.
        // ASSUMPTION: every address the name resolves to must be public; one private address
        // refuses the whole name rather than being skipped.
        pub fn new(base: &str) -> Result<HttpsFetch, FetchError> {
            crate::lists::check_url(base).map_err(|e| FetchError::Failed(e.detail))?;
            let rest = base.strip_prefix("https://").unwrap_or(base);
            let hostport = rest.split('/').next().unwrap_or("");
            let (host, port) = match hostport.rsplit_once(':') {
                Some((h, p)) => (h, p.parse::<u16>().unwrap_or(443)),
                None => (hostport, 443),
            };
            let addrs: Vec<SocketAddr> = (host, port)
                .to_socket_addrs()
                .map_err(|e| FetchError::Failed(format!("cannot resolve {host}: {e}")))?
                .collect();
            if addrs.is_empty() {
                return Err(FetchError::Failed(format!("{host} has no address")));
            }
            if let Some(a) = addrs.iter().find(|a| !is_public(a.ip())) {
                return Err(FetchError::Failed(format!(
                    "{host} resolves to the non-public address {}",
                    a.ip()
                )));
            }
            let netloc = format!("{host}:{port}");
            let agent = ureq::AgentBuilder::new()
                .https_only(true)
                .redirects(0)
                .timeout_connect(Duration::from_secs(10))
                .timeout(Duration::from_secs(60))
                .resolver(Pinned { netloc, addrs })
                .build();
            Ok(HttpsFetch {
                base: base.to_string(),
                agent,
            })
        }
    }

    impl Fetch for HttpsFetch {
        fn get(&self, path: &str, limit: u64) -> Result<Vec<u8>, FetchError> {
            let url = format!("{}{}", self.base, path);
            let resp = match self.agent.get(&url).call() {
                Ok(r) => r,
                Err(ureq::Error::Status(404, _)) => return Err(FetchError::NotFound),
                Err(ureq::Error::Status(code, _)) => {
                    return Err(FetchError::Failed(format!("{path}: HTTP {code}")))
                }
                Err(e) => return Err(FetchError::Failed(format!("{path}: {e}"))),
            };
            if resp.status() != 200 {
                return Err(FetchError::Failed(format!(
                    "{path}: HTTP {} (redirects are not followed)",
                    resp.status()
                )));
            }
            let mut out = Vec::new();
            resp.into_reader()
                .take(limit.saturating_add(1))
                .read_to_end(&mut out)
                .map_err(|e| FetchError::Failed(format!("{path}: {e}")))?;
            if out.len() as u64 > limit {
                return Err(FetchError::TooLarge);
            }
            Ok(out)
        }
    }
}

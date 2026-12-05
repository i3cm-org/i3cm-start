//! How the client reaches a repository: a small trait, an in-memory repository for tests, and
//! (feature `https`) the real transport.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;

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
    /// Returns the bytes of `path`, at most `limit` of them (a longer file is
    /// [`FetchError::TooLarge`]), within `timeout`.
    fn get(&self, path: &str, limit: u64, timeout: Duration) -> Result<Vec<u8>, FetchError>;
}

/// Checks what a name resolved to: at least one address, and every address public.
// ASSUMPTION: one non-public address refuses the whole name rather than being skipped.
pub fn check_resolved(host: &str, addrs: &[SocketAddr]) -> Result<(), FetchError> {
    if addrs.is_empty() {
        return Err(FetchError::Failed(format!("{host} has no address")));
    }
    match addrs.iter().find(|a| !crate::net::is_public(a.ip())) {
        Some(a) => Err(FetchError::Failed(format!(
            "{host} resolves to the non-public address {}",
            a.ip()
        ))),
        None => Ok(()),
    }
}

/// Splits a checked base address into host and port.
pub fn host_port(base: &str) -> Result<(String, u16), FetchError> {
    crate::lists::check_url(base).map_err(|e| FetchError::Failed(e.detail))?;
    let rest = base.strip_prefix("https://").unwrap_or(base);
    let hostport = rest.split('/').next().unwrap_or("");
    match hostport.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.len() <= 5 && p.bytes().all(|c| c.is_ascii_digit()) => {
            match p.parse::<u16>() {
                Ok(n) if n > 0 => Ok((h.to_string(), n)),
                _ => Err(FetchError::Failed(format!("invalid port in {base}"))),
            }
        }
        Some(_) => Err(FetchError::Failed(format!("invalid port in {base}"))),
        None => Ok((hostport.to_string(), 443)),
    }
}

/// How an HTTP status is taken: 200 is the file, 404 is "not found", everything else (also
/// every redirect, which is never followed) is a failure.
pub fn classify_status(path: &str, status: u16) -> Result<(), FetchError> {
    match status {
        200 => Ok(()),
        404 => Err(FetchError::NotFound),
        s if (300..400).contains(&s) => Err(FetchError::Failed(format!(
            "{path}: HTTP {s} (redirects are not followed)"
        ))),
        s => Err(FetchError::Failed(format!("{path}: HTTP {s}"))),
    }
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
    fn get(&self, path: &str, limit: u64, _timeout: Duration) -> Result<Vec<u8>, FetchError> {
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

    use super::{check_resolved, classify_status, host_port, Fetch, FetchError};
    use std::io::Read;
    use std::net::{SocketAddr, ToSocketAddrs};
    use std::time::Duration;

    /// HTTPS transport for one repository base address (ending in `/`). Make a new one for
    /// each run of the workflow: the name is resolved once, here.
    pub struct HttpsFetch {
        base: String,
        agent: ureq::Agent,
    }

    pub(super) struct Pinned {
        pub(super) netloc: String,
        pub(super) addrs: Vec<SocketAddr>,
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
        pub fn new(base: &str) -> Result<HttpsFetch, FetchError> {
            let (host, port) = host_port(base)?;
            let addrs: Vec<SocketAddr> = (host.as_str(), port)
                .to_socket_addrs()
                .map_err(|e| FetchError::Failed(format!("cannot resolve {host}: {e}")))?
                .collect();
            check_resolved(&host, &addrs)?;
            Ok(Self::pinned(base, &host, port, addrs))
        }

        pub(super) fn pinned(base: &str, host: &str, port: u16, addrs: Vec<SocketAddr>) -> Self {
            let agent = ureq::AgentBuilder::new()
                .https_only(true)
                .redirects(0)
                .timeout_connect(Duration::from_secs(10))
                .timeout(Duration::from_secs(60))
                .resolver(Pinned {
                    netloc: format!("{host}:{port}"),
                    addrs,
                })
                .build();
            HttpsFetch {
                base: base.to_string(),
                agent,
            }
        }
    }

    impl Fetch for HttpsFetch {
        fn get(&self, path: &str, limit: u64, timeout: Duration) -> Result<Vec<u8>, FetchError> {
            let url = format!("{}{}", self.base, path);
            let resp = match self.agent.get(&url).timeout(timeout).call() {
                Ok(r) => r,
                Err(ureq::Error::Status(code, _)) => {
                    classify_status(path, code)?;
                    return Err(FetchError::Failed(format!("{path}: HTTP {code}")));
                }
                Err(e) => return Err(FetchError::Failed(format!("{path}: {e}"))),
            };
            classify_status(path, resp.status())?;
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

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::Write;

        #[test]
        fn resolver_answers_only_for_its_host() {
            let p = Pinned {
                netloc: "lists.example.org:443".into(),
                addrs: vec!["8.8.8.8:443".parse().unwrap()],
            };
            use ureq::Resolver;
            assert_eq!(p.resolve("lists.example.org:443").unwrap().len(), 1);
            assert!(p.resolve("other.example.org:443").is_err());
            assert!(p.resolve("lists.example.org:8443").is_err());
        }

        #[test]
        fn plain_http_and_redirects_are_not_followed() {
            // A plain TCP listener on loopback, pinned as the repository's address: the
            // transport must refuse to talk anything but TLS to it, and never follow the
            // redirect it would send.
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap();
            std::thread::spawn(move || {
                for s in l.incoming().take(2) {
                    let mut s = s.unwrap();
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf);
                    let _ = s.write_all(
                        b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/\r\nContent-Length: 0\r\n\r\n",
                    );
                }
            });
            let f = HttpsFetch::pinned(
                &format!("https://lists.example.org:{}/", addr.port()),
                "lists.example.org",
                addr.port(),
                vec![addr],
            );
            let e = f
                .get("metadata/timestamp.json", 1024, Duration::from_secs(5))
                .unwrap_err();
            assert!(matches!(e, FetchError::Failed(_)), "{e:?}");
        }
    }
}

//! Where the controller finds things, and what it uses to reach the outside. Everything is
//! injectable so that tests run against fakes.

use crate::out::Out;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Name of the directory of the command socket below `/run/i3cm`.
// ASSUMPTION: the command socket lives in `/run/i3cm/ctl/` (owner 10001, mode 0700): the
// controller has no write access to `/run/i3cm` itself, which must stay 0:0 0755.
pub const CTL_SOCKET_DIR: &str = "ctl";
/// File name of the command socket.
pub const CTL_SOCKET_NAME: &str = "ctl.sock";

/// The paths of the controller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    /// `/run/i3cm`: `start-args.json`, `proxy.sock`, and the directory of `ctl.sock`.
    pub run: PathBuf,
    /// `/var/lib/i3cm-start`: the state volume; the controller owns `ctl/` below it.
    pub state: PathBuf,
    /// `/i3cm/trust`: the trust anchors built into the image.
    pub trust: PathBuf,
}

impl Paths {
    /// The paths in the container.
    pub fn container() -> Paths {
        Paths {
            run: "/run/i3cm".into(),
            state: "/var/lib/i3cm-start".into(),
            trust: "/i3cm/trust".into(),
        }
    }

    /// `ctl/`.
    pub fn ctl(&self) -> PathBuf {
        self.state.join("ctl")
    }
    /// A file below `ctl/` (a fixed name of this build).
    pub fn ctl_file(&self, name: &'static str) -> PathBuf {
        self.ctl().join(name)
    }
    /// `ctl/secrets/`.
    pub fn secrets(&self) -> PathBuf {
        self.ctl().join("secrets")
    }
    /// A file below `ctl/secrets/` with a fixed name of this build.
    pub fn secret(&self, name: &'static str) -> PathBuf {
        self.secrets().join(name)
    }
    /// A file below `ctl/secrets/` with a checked name.
    pub fn secret_file(&self, name: &crate::names::FileName) -> PathBuf {
        self.secrets().join(name.as_str())
    }
    /// `start-args.json` written by PID 1.
    pub fn start_args(&self) -> PathBuf {
        self.run.join("start-args.json")
    }
    /// The proxy socket.
    pub fn proxy_socket(&self) -> PathBuf {
        self.run.join("proxy.sock")
    }
    /// The directory of the command socket: `/run/i3cm` belongs to user 0 with mode 0755,
    /// so the controller binds its socket in a directory of its own that PID 1 creates for
    /// it (owner 10001, mode 0700).
    pub fn ctl_socket_dir(&self) -> PathBuf {
        self.run.join(CTL_SOCKET_DIR)
    }
    /// The command socket the controller serves.
    pub fn ctl_socket(&self) -> PathBuf {
        self.ctl_socket_dir().join(CTL_SOCKET_NAME)
    }
    /// `ctl/trust/org/`.
    pub fn trust_org(&self) -> PathBuf {
        self.ctl().join("trust").join("org")
    }
    /// `ctl/trust/lists/`: the lists of one's own, one directory each.
    pub fn trust_lists(&self) -> PathBuf {
        self.ctl().join("trust").join("lists")
    }
    /// `ctl/incoming/`: what a command hands over from stdin (a root, a package), written by
    /// the command as the controller's user and removed once used.
    pub fn incoming(&self) -> PathBuf {
        self.ctl().join("incoming")
    }
    /// A file below `ctl/incoming/` with a checked name.
    pub fn incoming_file(&self, name: &crate::names::FileName) -> PathBuf {
        self.incoming().join(name.as_str())
    }
    /// The directory of a list of one's own below `ctl/trust/lists/`.
    pub fn list_dir(&self, name: &crate::names::ShortName) -> PathBuf {
        self.trust_lists().join(name.as_str())
    }
    /// The admin socket of the proxy (owner 0; only the `exec` side as user 0 uses it).
    pub fn admin_socket(&self) -> PathBuf {
        self.run.join("proxy-admin.sock")
    }
    /// `ctl/log/`.
    pub fn log(&self) -> PathBuf {
        self.ctl().join("log")
    }
}

/// The outside world: the signed list, registries and package downloads.
pub trait Sources: Send + Sync {
    /// A transport for the list of i3cm-org; a new one for each run of the workflow.
    fn list(&self) -> Result<Box<dyn tuf::Fetch>, String>;
    /// A transport for a list of one's own at `url` (the address entered with `add-cert`).
    fn own_list(&self, url: &str) -> Result<Box<dyn tuf::Fetch>, String>;
    /// HTTPS for registries (signatures of images).
    fn registry(&self) -> &dyn cosign::registry::Http;
    /// HTTPS for package downloads.
    fn download(&self) -> &dyn cosign::registry::Http;
}

/// The real sources (HTTPS, public addresses only).
#[cfg(feature = "https")]
#[derive(Default)]
pub struct Https {
    http: cosign::registry::UreqHttp,
}

#[cfg(feature = "https")]
impl Sources for Https {
    fn list(&self) -> Result<Box<dyn tuf::Fetch>, String> {
        tuf::transport::HttpsFetch::new(tuf::ORG_BASE_URL)
            .map(|f| Box::new(f) as Box<dyn tuf::Fetch>)
            .map_err(|e| e.to_string())
    }
    fn own_list(&self, url: &str) -> Result<Box<dyn tuf::Fetch>, String> {
        tuf::transport::HttpsFetch::new(url)
            .map(|f| Box::new(f) as Box<dyn tuf::Fetch>)
            .map_err(|e| e.to_string())
    }
    fn registry(&self) -> &dyn cosign::registry::Http {
        &self.http
    }
    fn download(&self) -> &dyn cosign::registry::Http {
        &self.http
    }
}

/// Sources that reach nothing: a build without the HTTPS transports.
pub struct Offline;

struct NoHttp;

impl cosign::registry::Http for NoHttp {
    fn get(
        &self,
        url: &str,
        _headers: &[(&str, &str)],
        _limit: usize,
        _timeout: Duration,
    ) -> Result<cosign::registry::Response, String> {
        Err(format!("{url}: this build has no HTTPS transport"))
    }
}

impl Sources for Offline {
    fn list(&self) -> Result<Box<dyn tuf::Fetch>, String> {
        Err("this build has no HTTPS transport".into())
    }
    fn own_list(&self, _url: &str) -> Result<Box<dyn tuf::Fetch>, String> {
        Err("this build has no HTTPS transport".into())
    }
    fn registry(&self) -> &dyn cosign::registry::Http {
        &NoHttp
    }
    fn download(&self) -> &dyn cosign::registry::Http {
        &NoHttp
    }
}

/// The default sources of this build.
pub fn default_sources() -> Arc<dyn Sources> {
    #[cfg(feature = "https")]
    {
        Arc::new(Https::default())
    }
    #[cfg(not(feature = "https"))]
    {
        Arc::new(Offline)
    }
}

/// Times the controller waits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Times {
    /// Retry of a missing prerequisite or a failed stage.
    pub retry: Duration,
    /// Interval of the reconcile.
    pub reconcile: Duration,
    /// Polling interval while waiting for a container or the kernel.
    pub poll: Duration,
    /// Deadline for the database and the kernel to become healthy.
    pub healthy: Duration,
    /// Deadline for a one-shot container to end.
    pub one_shot: Duration,
    /// After the process began: how long the proxy may stay without an answer with `ready`
    /// before `waiting proxy.unavailable` is shown (the children start together).
    pub proxy_quiet: Duration,
    /// First wait before asking the proxy again; it doubles up to [`Times::proxy_retry_max`].
    pub proxy_retry: Duration,
    /// Longest wait between two questions to the proxy.
    pub proxy_retry_max: Duration,
}

impl Default for Times {
    fn default() -> Self {
        Times {
            retry: Duration::from_secs(60),
            reconcile: Duration::from_secs(300),
            poll: Duration::from_secs(1),
            healthy: Duration::from_secs(120),
            one_shot: Duration::from_secs(600),
            proxy_quiet: Duration::from_secs(10),
            proxy_retry: Duration::from_secs(1),
            proxy_retry_max: Duration::from_secs(30),
        }
    }
}

/// Everything the controller runs with.
#[derive(Clone)]
pub struct Config {
    /// Paths.
    pub paths: Paths,
    /// `host:port` of the kernel; `None`: `<prefix>-basis-kernel:8480`.
    pub kernel: Option<String>,
    /// The output lines.
    pub out: Out,
    /// The clock (Unix seconds).
    pub now: Arc<dyn Fn() -> i64 + Send + Sync>,
    /// Times.
    pub times: Times,
    /// The outside world.
    pub sources: Arc<dyn Sources>,
    /// The own version (for the choice of the release).
    pub version: String,
}

/// The host clock.
pub fn system_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl Config {
    /// The configuration in the container.
    pub fn container(version: &str) -> Config {
        Config {
            paths: Paths::container(),
            kernel: None,
            out: Out::stdout(),
            now: Arc::new(system_now),
            times: Times::default(),
            sources: default_sources(),
            version: version.to_string(),
        }
    }

    /// Current time.
    pub fn now(&self) -> i64 {
        (self.now)()
    }
}

/// Creates a directory with `mode` if it is missing (owner is the caller).
pub fn ensure_dir(p: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    match std::fs::DirBuilder::new().mode(mode).create(p) {
        Ok(()) => std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

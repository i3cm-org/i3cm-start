//! What PID 1 hands to the proxy: `/run/i3cm/proxyd.json` (owner 0, mode 0600), read
//! strictly, and the trust anchors built into the image.

use crate::store::{check_mode, StoreError};
use crate::FirstStart;
use policy::state::Ipv4Net;
use serde::Deserialize;
use std::path::{Path, PathBuf};

/// Path of the settings file.
pub const SETTINGS_PATH: &str = "/run/i3cm/proxyd.json";
/// The root of the list of i3cm-org, below `trustDir`.
// `registries` and `wasm-keys` hold one entry per line; `#` starts a comment.
pub const BUILTIN_ROOT: &str = "root.json";
/// Registry prefixes of the list of i3cm-org, below `trustDir`.
pub const BUILTIN_REGISTRIES: &str = "registries";
/// Package keys of i3cm-org, below `trustDir`.
pub const BUILTIN_MODULE_KEYS: &str = "wasm-keys";
/// Largest number of `--avoid-subnet` entries.
pub const MAX_AVOID_SUBNETS: usize = 8;

/// The settings file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Settings {
    /// Always 1.
    pub format: u32,
    /// Instance name.
    pub instance: String,
    /// Modes.
    pub mode: Vec<String>,
    /// Development instance.
    pub development: bool,
    /// Local port.
    pub port: u16,
    /// HTTP port.
    pub http_port: u16,
    /// HTTPS port.
    pub https_port: u16,
    /// Public name.
    pub public_name: Option<String>,
    /// Behind a web server of the host.
    pub behind_proxy: bool,
    /// `--avoid-subnet` (IPv4 CIDR).
    pub avoid_subnets: Vec<String>,
    /// Group of the controller.
    pub controller_gid: u32,
    /// `/var/lib/i3cm-start/proxy`.
    pub state_dir: PathBuf,
    /// `/run/i3cm`.
    pub run_dir: PathBuf,
    /// The runtime socket.
    pub runtime_socket: PathBuf,
    /// The trust anchors in the image (`/i3cm/trust/`): `root.json`, `wasm-keys`,
    /// `registries`.
    pub trust_dir: PathBuf,
    /// What PID 1 read about itself before it limited itself; missing when it could not.
    #[serde(default)]
    pub container: Option<ContainerSelf>,
}

/// What PID 1 read in its own `/proc/self/status` before it limited itself: the effect of
/// the start command, whatever its spelling.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ContainerSelf {
    /// `NoNewPrivs` was 1.
    #[serde(default)]
    pub no_new_privs: Option<bool>,
    /// `CapBnd`, hex as in the status file.
    #[serde(default)]
    pub cap_bnd: Option<String>,
}

fn bad(detail: String) -> StoreError {
    StoreError {
        code: "settings.invalid",
        detail,
    }
}

impl Settings {
    /// Reads the file: owner `uid`, mode 0600, strict JSON, format 1, valid subnets.
    pub fn read(path: &Path, uid: u32) -> Result<Settings, StoreError> {
        check_mode(path, uid, 0o600)?;
        let bytes = std::fs::read(path).map_err(|e| bad(e.to_string()))?;
        let s: Settings = trustcheck::strict::from_slice(&bytes).map_err(bad)?;
        if s.format != 1 {
            return Err(StoreError {
                code: "state.unknown_format",
                detail: "proxyd.json: unknown format".into(),
            });
        }
        s.subnets()?;
        if let Some(m) = s.mode.iter().find(|m| crate::parse_mode(m).is_none()) {
            return Err(bad(format!("unknown mode {m:?}")));
        }
        Ok(s)
    }

    /// The subnets to avoid, parsed.
    pub fn subnets(&self) -> Result<Vec<Ipv4Net>, StoreError> {
        if self.avoid_subnets.len() > MAX_AVOID_SUBNETS {
            return Err(bad("more than eight avoided subnets".into()));
        }
        self.avoid_subnets
            .iter()
            .map(|n| Ipv4Net::parse(n).ok_or_else(|| bad(format!("invalid subnet {n:?}"))))
            .collect()
    }

    /// The settings of a first start.
    pub fn first_start(&self) -> FirstStart {
        FirstStart {
            instance: self.instance.clone(),
            mode: self.mode.clone(),
            development: self.development,
            port: self.port,
            http_port: self.http_port,
            https_port: self.https_port,
            public_name: self.public_name.clone(),
            behind_proxy: self.behind_proxy,
        }
    }
}

/// Lines of a list file of the image, without comments and empty lines.
pub fn list_file(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_files() {
        assert_eq!(
            list_file("# keys\nabc\n\n  def  # second\n"),
            vec!["abc".to_string(), "def".to_string()]
        );
    }
}

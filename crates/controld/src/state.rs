//! The controller's state files in `ctl/`: the start arguments PID 1 hands over,
//! `start.yaml`, `stage.json`, `issued.json`, `op.json`, and the lock file.

use crate::files::{self, parse_json, read_optional, to_json, unknown_format, write_state};
use crate::stop::Stop;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

/// The profile value in state files and on the command line (`up single`).
pub const SINGLE: &str = "single";
/// The other profile.
pub const BACKEND: &str = "backend";

/// The start arguments, as PID 1 wrote them to `/run/i3cm/start-args.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct StartArgs {
    /// Always 1.
    pub format: u32,
    /// `single`, `backend`, or `null` (continue in the saved profile).
    pub mode: Option<String>,
    /// `--development`.
    pub development: bool,
    /// `--tenant` (with its default).
    pub tenant: Option<String>,
    /// `--login`.
    pub login: String,
    /// `--port`.
    pub port: u16,
    /// `--name`.
    pub public_name: Option<String>,
    /// `--operator`.
    pub operator: Option<String>,
    /// `--behind-proxy`.
    pub behind_proxy: bool,
    /// `--http-port`.
    pub http_port: u16,
    /// `--https-port`.
    pub https_port: u16,
    /// `--tls-cert`.
    pub tls_cert: bool,
    /// `--instance`.
    pub instance: String,
    /// `--avoid-subnet`; read on every start, never compared.
    pub avoid_subnets: Vec<String>,
    /// `--restore`.
    pub restore: Option<String>,
}

impl StartArgs {
    /// Reads the file strictly.
    pub fn read(path: &Path) -> Result<StartArgs, Stop> {
        let Some(bytes) = read_optional(path)? else {
            return Err(Stop::waiting(
                "start.args_missing",
                format!("{} is missing", path.display()),
                "start the container through its entry point (PID 1 writes the start arguments)",
            ));
        };
        let a: StartArgs = parse_json(path, &bytes)?;
        match a.mode.as_deref() {
            None | Some(SINGLE) | Some(BACKEND) => Ok(a),
            Some(m) => Err(invalid_mode(path, m)),
        }
    }
}

/// A profile this build does not know, such as `solo` from an older build: the state is read
/// strictly and not migrated.
fn invalid_mode(path: &Path, mode: &str) -> Stop {
    Stop::halt(
        "state.invalid",
        format!(
            "{}: unknown profile {mode:?}; the profiles are \"single\" and \"backend\"",
            path.display()
        ),
        "this state is not taken over: set the instance up anew (remove its containers and \
         volumes with your runtime, then start with `up single …` or `up backend …`)",
    )
}

/// Size classes of the base set.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Database.
    pub db: String,
    /// Kernel.
    pub kernel: String,
    /// Entrance (reverse proxy).
    pub proxy: String,
    /// User interface.
    pub ui: String,
}

/// `ctl/start.yaml`: the settings of the start. No secrets.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct StartYaml {
    /// Always 1.
    pub format: u32,
    /// Instance name.
    pub instance: String,
    /// Profile: `single` or `backend`.
    pub mode: String,
    /// Development instance.
    pub development: bool,
    /// `loopback` or `public`.
    pub listen: String,
    /// `none`, `acme`, `cert` or `external`.
    pub tls: String,
    /// Port at `127.0.0.1`.
    pub port: u16,
    /// Public name.
    pub public_name: Option<String>,
    /// Behind a web server of the host.
    pub behind_proxy: bool,
    /// HTTP port of the entrance.
    pub http_port: u16,
    /// HTTPS port of the entrance.
    pub https_port: u16,
    /// Own certificate.
    pub tls_cert: bool,
    /// Working tenant the start creates.
    pub tenant: Option<String>,
    /// Login of the first person.
    pub login: String,
    /// Second name for `login`; only read.
    pub operator: Option<String>,
    /// Name of the operator tenant; `null` while there is none (build stage without it).
    pub operator_tenant: Option<String>,
    /// The chosen release; `null` until the list stage chose one.
    pub release: Option<String>,
    /// The release before the running one (set by `upgrade`, which is not in this build:
    /// always `null` here); its images stay in use for seven days.
    #[serde(default)]
    pub previous_release: Option<PreviousRelease>,
    /// `stop-all` is in force.
    pub stopped: bool,
    /// Time zone of the kernel.
    pub time_zone: String,
    /// Size classes of the base set.
    pub limits: Limits,
}

/// `previousRelease` of `start.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PreviousRelease {
    /// Name of the set.
    pub set: String,
    /// Image references `<name>@sha256:<hex>`.
    pub images: Vec<String>,
    /// Since when it is the previous one.
    pub since: String,
}

/// The order of the keys in the file.
const KEYS: [&str; 21] = [
    "format",
    "instance",
    "mode",
    "development",
    "listen",
    "tls",
    "port",
    "publicName",
    "behindProxy",
    "httpPort",
    "httpsPort",
    "tlsCert",
    "tenant",
    "login",
    "operator",
    "operatorTenant",
    "release",
    "previousRelease",
    "stopped",
    "timeZone",
    "limits",
];

/// `listen` and `tls` as the switches set them.
pub fn listen_tls(mode: &str, behind_proxy: bool, tls_cert: bool) -> (&'static str, &'static str) {
    match (mode, behind_proxy, tls_cert) {
        (SINGLE, _, _) => ("loopback", "none"),
        (_, true, _) => ("loopback", "external"),
        (_, false, true) => ("public", "cert"),
        _ => ("public", "acme"),
    }
}

impl StartYaml {
    /// The settings of a first start.
    pub fn from_args(a: &StartArgs) -> Option<StartYaml> {
        let mode = a.mode.clone()?;
        let (listen, tls) = listen_tls(&mode, a.behind_proxy, a.tls_cert);
        Some(StartYaml {
            format: 1,
            instance: a.instance.clone(),
            listen: listen.into(),
            tls: tls.into(),
            development: a.development,
            port: a.port,
            public_name: a.public_name.clone(),
            behind_proxy: a.behind_proxy,
            http_port: a.http_port,
            https_port: a.https_port,
            tls_cert: a.tls_cert,
            tenant: a.tenant.clone(),
            login: a.login.clone(),
            operator: a.operator.clone(),
            // ASSUMPTION: without an operator tenant in this build stage (kernel 0.11.3) the
            // field is `null`; the proposed name `ops` is set once the stage creates it.
            operator_tenant: None,
            release: None,
            previous_release: None,
            stopped: false,
            // ASSUMPTION: time zone `UTC` and the size classes db M, kernel L, entrance S,
            // ui S; the specification names the fields but no defaults.
            time_zone: "UTC".into(),
            limits: Limits {
                db: "M".into(),
                kernel: "L".into(),
                proxy: "S".into(),
                ui: "S".into(),
            },
            mode,
        })
    }

    /// The file: one key per line, each value in JSON notation (valid YAML).
    // ASSUMPTION: `start.yaml` is written as a YAML subset, one `key: value` per line with the
    // value in JSON notation, and read back with exactly this grammar; nothing else is
    // accepted.
    pub fn render(&self) -> Vec<u8> {
        let v = serde_json::to_value(self).expect("JSON");
        let mut out = String::from("# Settings of the start of i3cm-start. No secrets.\n");
        for k in KEYS {
            out.push_str(&format!("{k}: {}\n", v[k]));
        }
        out.into_bytes()
    }

    /// Reads the file strictly.
    pub fn parse(path: &Path, bytes: &[u8]) -> Result<StartYaml, Stop> {
        let text = std::str::from_utf8(bytes).map_err(|e| unknown_format(path, e))?;
        let mut map = Map::new();
        for (i, l) in text.lines().enumerate() {
            let l = l.trim_end();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            let Some((k, v)) = l.split_once(": ") else {
                return Err(unknown_format(path, format!("line {}: no key", i + 1)));
            };
            let value: Value = serde_json::from_str(v)
                .map_err(|e| unknown_format(path, format!("line {}: {e}", i + 1)))?;
            if map.insert(k.to_string(), value).is_some() {
                return Err(unknown_format(path, format!("{k} given twice")));
            }
        }
        if map.get("format").and_then(Value::as_u64) != Some(1) {
            return Err(unknown_format(path, "unknown format"));
        }
        let y: StartYaml =
            serde_json::from_value(Value::Object(map)).map_err(|e| unknown_format(path, e))?;
        if y.mode != SINGLE && y.mode != BACKEND {
            return Err(invalid_mode(path, &y.mode));
        }
        Ok(y)
    }

    /// Reads `start.yaml`, if it exists.
    pub fn read(path: &Path) -> Result<Option<StartYaml>, Stop> {
        match read_optional(path)? {
            None => Ok(None),
            Some(b) => StartYaml::parse(path, &b).map(Some),
        }
    }

    /// Writes `start.yaml` (mode 0600).
    pub fn write(&self, path: &Path) -> Result<(), Stop> {
        write_state(path, &self.render(), 0o600)
    }

    /// The address of the instance.
    pub fn address(&self) -> String {
        match (&self.public_name, self.listen.as_str(), self.behind_proxy) {
            (Some(n), _, _) if self.mode == BACKEND => format!("https://{n}"),
            _ => format!("http://localhost:{}", self.port),
        }
    }

    /// Compares the start arguments with the saved settings. `--avoid-subnet` and
    /// `--restore` never count; a start without a profile continues in the saved one.
    /// `listen` and `tls` must also agree with the switches they follow from.
    pub fn differences(&self, a: &StartArgs) -> Vec<&'static str> {
        let mut d = Vec::new();
        let (listen, tls) = listen_tls(&self.mode, self.behind_proxy, self.tls_cert);
        if self.listen != listen {
            d.push("listen");
        }
        if self.tls != tls {
            d.push("tls");
        }
        let Some(mode) = &a.mode else {
            return d;
        };
        if *mode != self.mode {
            d.push("mode");
        }
        if a.instance != self.instance {
            d.push("instance");
        }
        if a.development != self.development {
            d.push("development");
        }
        if a.port != self.port {
            d.push("port");
        }
        if a.public_name != self.public_name {
            d.push("publicName");
        }
        if a.behind_proxy != self.behind_proxy {
            d.push("behindProxy");
        }
        if a.http_port != self.http_port {
            d.push("httpPort");
        }
        if a.https_port != self.https_port {
            d.push("httpsPort");
        }
        if a.tls_cert != self.tls_cert {
            d.push("tlsCert");
        }
        if a.tenant != self.tenant {
            d.push("tenant");
        }
        if a.login != self.login {
            d.push("login");
        }
        d
    }
}

/// One entry of `stage.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StageEntry {
    /// `S0` … `S10`.
    pub id: String,
    /// Start time.
    pub started: String,
    /// End time.
    pub finished: Option<String>,
    /// `ok`, `failed` or `halted`.
    pub result: Option<String>,
    /// Code of the error.
    pub error: Option<String>,
}

/// `ctl/stage.json`: the log of the start.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
pub struct StageLog {
    /// Always 1.
    pub format: u32,
    /// Number of the run.
    pub run: u64,
    /// The instance reached "ready".
    pub ready: bool,
    /// When S0 caught this file up with the ready state of the proxy (all stages up to S10
    /// written as `ok` with that time); `null` otherwise. Missing in a file of an earlier
    /// build.
    #[serde(default)]
    pub recovered: Option<String>,
    /// Set at the first `basis.drift` before "ready" with its detail: from then on no pass
    /// creates anything, also when the container is gone, until `reset-state` sets `ctl/`
    /// aside with this file. Missing in a file of an earlier build and while unset.
    #[serde(
        default,
        rename = "basisDrift",
        skip_serializing_if = "Option::is_none"
    )]
    pub basis_drift: Option<String>,
    /// The latest entry per stage.
    pub stages: Vec<StageEntry>,
    /// Package files installed by the package stage, each as `<file>@sha256:<hex>` (an
    /// entry without the checksum, from an earlier build, never matches).
    // ASSUMPTION: the kernel 0.11.3 has no `module list`, and the proxy does not read files
    // out of a volume; the controller keeps the installed files with their SHA-256 here and
    // compares name, version and SHA-256 against the list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<String>,
    /// The choice (`<set> <serial>`) the packages were installed under; they count only for
    /// that choice.
    #[serde(
        default,
        rename = "packagesFor",
        skip_serializing_if = "Option::is_none"
    )]
    pub packages_for: Option<String>,
}

impl StageLog {
    /// Reads the log; a missing file is an empty log.
    pub fn read(path: &Path) -> Result<StageLog, Stop> {
        Ok(files::read_json(path)?.unwrap_or(StageLog {
            format: 1,
            ..StageLog::default()
        }))
    }

    /// Writes it (0600).
    pub fn write(&self, path: &Path) -> Result<(), Stop> {
        write_state(path, &to_json(self), 0o600)
    }

    /// Whether stage `id` ended `ok`.
    pub fn done(&self, id: &str) -> bool {
        self.stages
            .iter()
            .any(|s| s.id == id && s.result.as_deref() == Some("ok"))
    }

    /// Records the start of stage `id`.
    pub fn begin(&mut self, id: &str, now: &str) {
        self.stages.retain(|s| s.id != id);
        self.stages.push(StageEntry {
            id: id.into(),
            started: now.into(),
            finished: None,
            result: None,
            error: None,
        });
    }

    /// Records the end of stage `id`.
    pub fn end(&mut self, id: &str, now: &str, result: &str, error: Option<&str>) {
        if let Some(s) = self.stages.iter_mut().find(|s| s.id == id) {
            s.finished = Some(now.into());
            s.result = Some(result.into());
            s.error = error.map(str::to_string);
        }
    }

    /// The last stage that ended `ok`, by number.
    pub fn last_done(&self) -> Option<String> {
        self.stages
            .iter()
            .filter(|s| s.result.as_deref() == Some("ok"))
            .max_by_key(|s| {
                s.id.get(1..)
                    .and_then(|n| n.parse::<u32>().ok())
                    .unwrap_or(0)
            })
            .map(|s| s.id.clone())
    }
}

/// One start token of `issued.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct IssuedToken {
    /// Tenant.
    pub tenant: String,
    /// Login.
    pub login: String,
    /// Id of the token in the kernel.
    pub token_id: String,
    /// File name below `ctl/secrets/`.
    pub file: String,
    /// When it was issued.
    pub issued: String,
}

/// `ctl/secrets/issued.json`: the start tokens and their marks; only S7 to S9.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Issued {
    /// Always 1.
    pub format: u32,
    /// The tokens.
    pub tokens: Vec<IssuedToken>,
}

impl Issued {
    /// Reads the file; missing is empty.
    pub fn read(path: &Path) -> Result<Issued, Stop> {
        Ok(files::read_json(path)?.unwrap_or(Issued {
            format: 1,
            tokens: Vec::new(),
        }))
    }

    /// Writes it (0600).
    pub fn write(&self, path: &Path) -> Result<(), Stop> {
        write_state(path, &to_json(self), 0o600)
    }
}

/// `ctl/op.json`: a multi-step operation in progress.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    /// Always 1.
    pub format: u32,
    /// `kernel-restart`, `repair`, …
    pub op: String,
    /// The step.
    pub step: String,
    /// `running` or `done`.
    pub state: String,
    /// Start time.
    pub started: String,
    /// Parameters.
    pub params: Map<String, Value>,
}

/// The operations this build knows.
pub const KNOWN_OPS: [&str; 7] = [
    "mode-backend",
    "mode-single",
    "upgrade",
    "restore",
    "backup",
    "kernel-restart",
    "repair",
];

impl Operation {
    /// Reads `op.json`; an unknown `op` stops with `state.unknown_format`.
    pub fn read(path: &Path) -> Result<Option<Operation>, Stop> {
        let Some(op) = files::read_json::<Operation>(path)? else {
            return Ok(None);
        };
        if !KNOWN_OPS.contains(&op.op.as_str()) || !matches!(op.state.as_str(), "running" | "done")
        {
            return Err(unknown_format(
                path,
                format!("unknown operation {:?}", op.op),
            ));
        }
        Ok(Some(op))
    }

    /// Writes it (0600).
    pub fn write(&self, path: &Path) -> Result<(), Stop> {
        write_state(path, &to_json(self), 0o600)
    }

    /// Removes it.
    pub fn clear(path: &Path) -> Result<(), Stop> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(files::write_failed(path, e)),
        }
    }
}

/// The lock file: exactly one controller per volume.
pub struct Lock {
    _file: std::fs::File,
    /// Path of the lock file.
    pub path: PathBuf,
}

impl Lock {
    /// Takes the lock or stops with `state.second_controller`.
    pub fn take(path: &Path) -> Result<Lock, Stop> {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)
            .map_err(|e| files::write_failed(path, e))?;
        // SAFETY: flock on a file descriptor this function owns.
        let r = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if r != 0 {
            return Err(Stop::halt(
                "state.second_controller",
                format!("{} is held by another controller", path.display()),
                "end the other controller of this volume",
            ));
        }
        Ok(Lock {
            _file: f,
            path: path.to_path_buf(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn args(mode: Option<&str>) -> StartArgs {
        StartArgs {
            format: 1,
            mode: mode.map(str::to_string),
            development: true,
            tenant: Some("dev".into()),
            login: "admin".into(),
            port: 8090,
            public_name: None,
            operator: None,
            behind_proxy: false,
            http_port: 80,
            https_port: 443,
            tls_cert: false,
            instance: "i3cm".into(),
            avoid_subnets: vec![],
            restore: None,
        }
    }

    #[test]
    fn start_yaml_round_trip_and_compare() {
        let d = crate::testutil::temp_dir("yaml");
        let p = d.join("start.yaml");
        let a = args(Some(SINGLE));
        let y = StartYaml::from_args(&a).unwrap();
        y.write(&p).unwrap();
        let back = StartYaml::read(&p).unwrap().unwrap();
        assert_eq!(back, y);
        assert_eq!(back.address(), "http://localhost:8090");
        assert!(back.differences(&a).is_empty());
        let mut other = a.clone();
        other.avoid_subnets = vec!["10.0.0.0/8".into()];
        other.restore = Some("x".into());
        assert!(back.differences(&other).is_empty());
        other.port = 9000;
        assert_eq!(back.differences(&other), ["port"]);
        assert!(back.differences(&args(None)).is_empty());
        // A broken or unknown file stops.
        std::fs::write(&p, "format: 1\nnope: 2\n").unwrap();
        assert_eq!(
            StartYaml::read(&p).unwrap_err().code(),
            "state.unknown_format"
        );
        std::fs::write(
            &p,
            String::from_utf8(y.render())
                .unwrap()
                .replace("format: 1", "format: 2"),
        )
        .unwrap();
        assert_eq!(
            StartYaml::read(&p).unwrap_err().code(),
            "state.unknown_format"
        );
        // A profile written by an older build (`solo`) is not migrated.
        std::fs::write(
            &p,
            String::from_utf8(y.render())
                .unwrap()
                .replace("mode: \"single\"", "mode: \"solo\""),
        )
        .unwrap();
        assert_eq!(StartYaml::read(&p).unwrap_err().code(), "state.invalid");
        // `listen` that does not follow from the switches.
        let mut bad = y.clone();
        bad.listen = "public".into();
        assert_eq!(bad.differences(&args(None)), ["listen"]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn stage_log_and_lock() {
        let d = crate::testutil::temp_dir("stage");
        let p = d.join("stage.json");
        let mut s = StageLog::read(&p).unwrap();
        s.begin("S0", "t0");
        s.end("S0", "t1", "ok", None);
        s.begin("S4", "t2");
        s.end("S4", "t3", "ok", None);
        s.write(&p).unwrap();
        let back = StageLog::read(&p).unwrap();
        assert!(back.done("S4") && !back.done("S5"));
        assert_eq!(back.last_done().as_deref(), Some("S4"));
        // An id nobody writes ends no command.
        let mut odd = back.clone();
        for id in ["", "\u{fc}"] {
            odd.stages[0].id = id.into();
            odd.stages[0].result = Some("ok".into());
            assert_eq!(odd.last_done().as_deref(), Some("S4"));
        }
        let lock = Lock::take(&d.join("lock")).unwrap();
        assert_eq!(
            Lock::take(&d.join("lock")).err().unwrap().code(),
            "state.second_controller"
        );
        drop(lock);
        Lock::take(&d.join("lock")).unwrap();
        // op.json with an unknown operation.
        let op = d.join("op.json");
        std::fs::write(
            &op,
            r#"{"format":1,"op":"fly","step":"x","state":"running","started":"t","params":{}}"#,
        )
        .unwrap();
        assert_eq!(
            Operation::read(&op).unwrap_err().code(),
            "state.unknown_format"
        );
        std::fs::remove_dir_all(&d).unwrap();
    }
}

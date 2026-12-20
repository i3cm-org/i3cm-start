//! A fake runtime on a Unix socket that records every request, and a proxy started on
//! temporary directories. All keys are test keys generated here; never real keys.

#![allow(dead_code)]

use proxyd::{start, Config, FirstStart, Running};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use trustcheck::testing::{
    envelope, image_file, package_file, reserved_file, root_signed, targets_signed, TestKey,
};

/// 2026-12-05T18:00:00Z
pub const NOW: i64 = 1_796_493_600;
pub const FAR: &str = "2030-01-01T00:00:00Z";
pub const DIGEST: &str = "2222222222222222222222222222222222222222222222222222222222222222";
pub const DRONE_IMAGE: &str = "ghcr.io/i3cm-org/i3cm-drone";
pub const PG_IMAGE: &str = "docker.io/library/postgres";
pub const OWN_ID: &str = "c0ffee000000000000000000000000000000000000000000000000000000beef";
pub const SOCKET_MOUNT: &str = "/run/i3cm/runtime.sock";

/// A test key generated here from a small number.
pub fn test_key(n: u8) -> TestKey {
    let mut seed = [0x5au8; 32];
    seed[0] = n;
    TestKey::from_seed(seed)
}

pub fn root_bytes(n: u8, version: u64) -> Vec<u8> {
    let (rk, tk) = (test_key(n), test_key(n + 1));
    envelope(&root_signed(version, FAR, &[&rk], &[&tk]), &[&rk])
}

pub type Files = BTreeMap<String, Vec<u8>>;

pub fn org_files() -> Files {
    let mut f = Files::new();
    f.insert(
        format!("images/{DRONE_IMAGE}/0.3.0.json"),
        image_file(
            DRONE_IMAGE,
            "0.3.0",
            DIGEST,
            &["drone", "egress", "relay", "secret"],
            "own",
        ),
    );
    f.insert(
        format!("images/{PG_IMAGE}/17.2.json"),
        image_file(PG_IMAGE, "17.2", DIGEST, &["db", "db-cli"], "foreign"),
    );
    f.insert(
        "modules/base-mail/1.4.0.json".into(),
        package_file("module", "base-mail", "1.4.0", b"mail package", b"mail sig"),
    );
    f.insert(
        "reserved.json".into(),
        reserved_file(&["org"], &["base-", "i3cm-", "tasks-"]),
    );
    f
}

/// The files of the list of i3cm-org with every image a release names.
pub fn org_files_for_releases() -> Files {
    let mut f = org_files();
    for (name, roles) in [
        (
            "ghcr.io/i3cm-org/i3cm-base",
            &["kernel", "kernel-cli", "pkg"][..],
        ),
        ("ghcr.io/i3cm-org/i3cm-ui", &["ui"][..]),
        ("ghcr.io/i3cm-org/i3cm-proxy", &["proxy"][..]),
        ("ghcr.io/i3cm-org/i3cm-runner", &["runner"][..]),
    ] {
        f.insert(
            format!("images/{name}/1.0.0.json"),
            image_file(name, "1.0.0", DIGEST, roles, "own"),
        );
    }
    f
}

/// A release target of the list of i3cm-org (its images are in [`org_files_for_releases`]).
pub fn release_file(set: &str, serial: u64, features: &[&str], withdrawn: bool) -> Vec<u8> {
    let mut images = json!({
        "db": {"name": PG_IMAGE, "version": "17.2"},
        "kernel": {"name": "ghcr.io/i3cm-org/i3cm-base", "version": "1.0.0"},
        "proxy": {"name": "ghcr.io/i3cm-org/i3cm-proxy", "version": "1.0.0"},
        "drone": {"name": DRONE_IMAGE, "version": "0.3.0"},
        "runner": {"name": "ghcr.io/i3cm-org/i3cm-runner", "version": "1.0.0"},
    });
    if !features.contains(&"ui-in-kernel") {
        images["ui"] = json!({"name": "ghcr.io/i3cm-org/i3cm-ui", "version": "1.0.0"});
    }
    serde_json::to_vec(&json!({
        "format": 2, "kind": "release", "set": set, "serial": serial,
        "start": {"min": "0.1.0", "max": "0.9.0"},
        "images": images,
        "kernel": {"features": features, "upgradesFrom": []},
        "withdrawn": withdrawn
    }))
    .unwrap()
}

/// Body of `POST /i3cm/trust-update` for the list of i3cm-org (keys 1 and 2).
pub fn org_update(version: u64, files: &Files) -> Vec<u8> {
    let targets = envelope(&targets_signed(version, FAR, files), &[&test_key(2)]);
    let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
    let f: BTreeMap<String, String> = files.iter().map(|(k, v)| (k.clone(), text(v))).collect();
    serde_json::to_vec(&json!({
        "format": 1,
        "list": "org",
        "root": [],
        "targets": text(&targets),
        "files": f,
    }))
    .unwrap()
}

/// One request the fake runtime received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Recorded {
    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap()
    }
}

/// Overrides answers of the fake runtime; `None` keeps the default answer.
pub type Handler = Arc<dyn Fn(&Recorded) -> Option<(u16, Vec<u8>)> + Send + Sync>;

/// The fake runtime.
pub struct FakeRuntime {
    pub socket: PathBuf,
    pub seen: Arc<Mutex<Vec<Recorded>>>,
    pub containers: Arc<Mutex<Value>>,
    pub volumes: Arc<Mutex<Value>>,
}

impl FakeRuntime {
    /// Requests other than the reads the proxy makes for its view.
    pub fn changes(&self) -> Vec<Recorded> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|r| !is_view_read(r))
            .cloned()
            .collect()
    }
    pub fn all(&self) -> Vec<Recorded> {
        self.seen.lock().unwrap().clone()
    }
    pub fn clear(&self) {
        self.seen.lock().unwrap().clear();
    }
}

pub fn is_view_read(r: &Recorded) -> bool {
    // The read-back of a created volume is the proxy's own check, not a change.
    let volume_read = r.target.starts_with("/v1.44/volumes/");
    r.method == "GET"
        && (volume_read
            || matches!(
                r.target.as_str(),
                "/v1.44/containers/json?all=1"
                    | "/v1.44/volumes"
                    | "/v1.44/networks"
                    | "/v1.44/version"
                    | "/v1.44/images/json"
            ))
}

fn read_request(s: &UnixStream) -> Option<Recorded> {
    let mut r = BufReader::new(s);
    let mut line = String::new();
    r.read_line(&mut line).ok()?;
    let mut parts = line.trim_end().split(' ');
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = Vec::new();
    let mut length = 0usize;
    loop {
        let mut l = String::new();
        r.read_line(&mut l).ok()?;
        let l = l.trim_end();
        if l.is_empty() {
            break;
        }
        let (k, v) = l.split_once(':')?;
        if k.eq_ignore_ascii_case("content-length") {
            length = v.trim().parse().ok()?;
        }
        headers.push((k.to_string(), v.trim().to_string()));
    }
    let mut body = vec![0; length];
    r.read_exact(&mut body).ok()?;
    Some(Recorded {
        method,
        target,
        headers,
        body,
    })
}

/// Default answers: an empty runtime that is Podman, plus the proxy's own container.
pub fn default_answer(containers: &Value, volumes: &Value, r: &Recorded) -> (u16, Vec<u8>) {
    let j = |v: Value| serde_json::to_vec(&v).unwrap();
    match (r.method.as_str(), r.path()) {
        ("GET", "/v1.44/version") => (200, j(json!({"Components": [{"Name": "Podman Engine"}]}))),
        ("GET", "/v1.44/containers/json") => (200, j(containers.clone())),
        ("GET", "/v1.44/volumes") => (200, j(volumes.clone())),
        ("GET", "/v1.44/networks") => (
            200,
            j(json!([{
                "Id": "ctl0", "Name": "i3cm-ctl", "Internal": true,
                "Labels": {"i3cm.instance": "i3cm", "i3cm.host": "", "i3cm.deployment": "basis"},
                "IPAM": {"Config": [{"Subnet": "10.89.9.0/24", "Gateway": "10.89.9.1"}]}
            }])),
        ),
        ("GET", "/v1.44/images/json") => (200, j(json!([]))),
        ("GET", p) if p == format!("/v1.44/containers/{OWN_ID}/json") => (
            200,
            j(json!({
                "Id": OWN_ID,
                "Mounts": [{"Type": "bind", "Destination": SOCKET_MOUNT}],
                "NetworkSettings": {"Networks": {}}
            })),
        ),
        ("POST", _) => (201, j(json!({"Id": "new"}))),
        // A volume read back after its create: the one just created, with the label.
        ("GET", p) if p.starts_with("/v1.44/volumes/") => (
            200,
            j(json!({"Name": p.trim_start_matches("/v1.44/volumes/"),
                     "Labels": {"i3cm.instance": "i3cm"}})),
        ),
        _ => (200, j(json!({}))),
    }
}

/// Starts a fake runtime in `dir`. `handler` may override answers (return `None` for the
/// default).
pub fn fake_runtime(dir: &Path, handler: Option<Handler>) -> FakeRuntime {
    let socket = dir.join("runtime.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let containers = Arc::new(Mutex::new(json!([])));
    let volumes = Arc::new(Mutex::new(json!({"Volumes": []})));
    let (seen2, containers2, volumes2) = (seen.clone(), containers.clone(), volumes.clone());
    std::thread::spawn(move || {
        for s in listener.incoming() {
            let Ok(s) = s else { continue };
            let (seen, containers, volumes, handler) = (
                seen2.clone(),
                containers2.clone(),
                volumes2.clone(),
                handler.clone(),
            );
            std::thread::spawn(move || {
                let Some(req) = read_request(&s) else { return };
                seen.lock().unwrap().push(req.clone());
                let (status, body) = handler.as_ref().and_then(|h| h(&req)).unwrap_or_else(|| {
                    default_answer(&containers.lock().unwrap(), &volumes.lock().unwrap(), &req)
                });
                let mut w = &s;
                let _ = write!(
                    w,
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = w.write_all(&body);
            });
        }
    });
    FakeRuntime {
        socket,
        seen,
        containers,
        volumes,
    }
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A fresh temporary directory (0700) below /tmp (not TMPDIR: socket paths must stay short).
pub fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let d =
        std::path::Path::new("/tmp").join(format!("proxyd-test-{}-{tag}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    d
}

/// Directories of one test: `state` (0700), `run`, and the fake runtime.
pub struct Env {
    pub base: PathBuf,
    pub state: PathBuf,
    pub run: PathBuf,
    pub runtime: FakeRuntime,
    pub log: Arc<Mutex<Vec<u8>>>,
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

pub fn env(tag: &str) -> Env {
    env_with(tag, None)
}

pub fn env_with(tag: &str, handler: Option<Handler>) -> Env {
    let base = temp_dir(tag);
    let state = base.join("state");
    let run = base.join("run");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::create_dir(&run).unwrap();
    let runtime = fake_runtime(&base, handler);
    Env {
        base,
        state,
        run,
        runtime,
        log: Arc::new(Mutex::new(Vec::new())),
    }
}

struct SharedLog(Arc<Mutex<Vec<u8>>>);

impl Write for SharedLog {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn uid() -> u32 {
    std::fs::metadata("/proc/self").map(|m| m.uid()).unwrap()
}

impl Env {
    pub fn config(&self, development: bool) -> Config {
        self.config_at(development, NOW)
    }

    pub fn config_at(&self, development: bool, now: i64) -> Config {
        let log = self.log.clone();
        Config {
            state_dir: self.state.clone(),
            run_dir: self.run.clone(),
            runtime_socket: self.runtime.socket.clone(),
            controller_gid: None,
            controller_uid: uid(),
            admin_uid: uid(),
            owner_uid: uid(),
            builtin_org_root: root_bytes(1, 1),
            builtin_registries: vec!["ghcr.io/i3cm-org/".into(), "docker.io/library/".into()],
            builtin_module_keys: vec![test_key(9).public_hex()],
            first_start: FirstStart {
                instance: "i3cm".into(),
                mode: vec!["single".into()],
                development,
                port: 8090,
                http_port: 80,
                https_port: 443,
                public_name: None,
                behind_proxy: false,
            },
            container: None,
            own_container: OWN_ID.into(),
            socket_mount: SOCKET_MOUNT.into(),
            avoid_subnets: vec![],
            block_limit: Some(16),
            clock: Arc::new(move || now),
            boot_clock: Arc::new(proxyd::boot_seconds),
            gate_wait: proxyd::GATE_WAIT,
            gate_runtime_deadline: proxyd::GATE_RUNTIME_DEADLINE,
            gate_refuse_max: proxyd::GATE_REFUSE_MAX,
            answer_timeout: proxyd::ANSWER_TIMEOUT,
            highest_time_interval: Duration::from_secs(3600),
            probe_ttl: proxyd::PROBE_TTL,
            request_deadline: Duration::from_secs(5),
            max_ctl_connections: 64,
            max_admin_connections: 8,
            log: Arc::new(Mutex::new(Box::new(SharedLog(log)))),
        }
    }

    pub fn start(&self) -> Running {
        start(self.config(true)).unwrap()
    }

    pub fn log_lines(&self) -> Vec<Value> {
        String::from_utf8(self.log.lock().unwrap().clone())
            .unwrap()
            .lines()
            .filter_map(|l| l.strip_prefix("proxy: "))
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }
}

/// A raw exchange on a socket; returns status and body.
pub fn raw(socket: &Path, request: &[u8]) -> (u16, Vec<u8>) {
    let mut s = UnixStream::connect(socket).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let _ = s.write_all(request);
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out);
    let status = text
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let (head, body) = match out.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(i) => (text[..i].to_ascii_lowercase(), out[i + 4..].to_vec()),
        None => (String::new(), Vec::new()),
    };
    if head.contains("transfer-encoding: chunked") {
        return (status, dechunk(&body));
    }
    (status, body)
}

/// Decodes a chunked body; stops at the first malformed or missing chunk.
pub fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(i) = b.windows(2).position(|w| w == b"\r\n") {
        let Ok(n) = usize::from_str_radix(std::str::from_utf8(&b[..i]).unwrap_or("x"), 16) else {
            break;
        };
        if n == 0 || b.len() < i + 2 + n {
            break;
        }
        out.extend_from_slice(&b[i + 2..i + 2 + n]);
        b = &b[(i + 4 + n).min(b.len())..];
    }
    out
}

/// A well-formed request with a body.
pub fn send(socket: &Path, method: &str, target: &str, body: &[u8]) -> (u16, Value) {
    let mut req = format!(
        "{method} {target} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
    )
    .into_bytes();
    if !body.is_empty() || method == "POST" || method == "PUT" {
        req.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    req.extend_from_slice(b"\r\n");
    req.extend_from_slice(body);
    let (status, body) = raw(socket, &req);
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

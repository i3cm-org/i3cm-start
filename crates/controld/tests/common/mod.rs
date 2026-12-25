//! Fakes for the controller tests: a signed list in memory, a fake proxy on a Unix socket
//! (it checks every runtime call with the real policy and keeps an in-memory runtime), and a
//! fake kernel on 127.0.0.1. All keys sign only test data.
#![allow(dead_code)]

use controld::config::{Config, Paths, Sources, Times};
use controld::out::Out;
use policy::names::LABEL_ROLE;
use policy::state::{ImageRule, PackageRule, Person, ProxyState, RuntimeView, Source};
use policy::{ContainerSpec, Forward, OwnOperation, Role};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use trustcheck::testing::{
    envelope, image_file, package_file, reserved_file, root_signed_roles, snapshot_signed,
    target_entry, targets_signed, timestamp_signed, TestKey,
};
use tuf::{format_time, MemoryRepo};

pub const DAY: i64 = 86_400;
pub const PG: &str = "docker.io/library/postgres";
pub const BASE: &str = "ghcr.io/i3cm-org/i3cm-base";
pub const UI: &str = "ghcr.io/i3cm-org/i3cm-ui";
pub const DRONE: &str = "ghcr.io/i3cm-org/i3cm-drone";
pub const PROXY: &str = "ghcr.io/i3cm-org/i3cm-proxy";
pub const RUNNER: &str = "ghcr.io/i3cm-org/i3cm-runner";
pub const START: &str = "ghcr.io/i3cm-org/i3cm-start";
pub const PKG: &[u8] = b"mail package bytes";
pub const SIG: &[u8] = b"mail signature";

pub fn now() -> i64 {
    trustcheck::time::parse("2026-12-05T12:00:00Z").unwrap()
}

pub fn digest(n: u8) -> String {
    format!("{n:02x}").repeat(32)
}

fn key(n: u8) -> TestKey {
    TestKey::from_seed([n; 32])
}

// ------------------------------------------------------------------ the signed list

pub struct TestRepo {
    pub keys: [TestKey; 4],
    pub root: Vec<u8>,
    pub files: BTreeMap<String, Vec<u8>>,
    pub mem: Arc<MemoryRepo>,
}

pub fn release_file(set: &str, serial: u64, features: &[&str], withdrawn: bool) -> Vec<u8> {
    let mut images = json!({
        "db": {"name": PG, "version": "17.2"},
        "kernel": {"name": BASE, "version": "0.11.3"},
        "drone": {"name": DRONE, "version": "0.3.0"},
        "proxy": {"name": PROXY, "version": "1.0.0"},
        "runner": {"name": RUNNER, "version": "0.1.0"},
    });
    if !features.contains(&"ui-in-kernel") {
        images["ui"] = json!({"name": UI, "version": "0.11.3"});
    }
    serde_json::to_vec(&json!({
        "format": 2, "kind": "release", "set": set, "serial": serial,
        "start": {"min": "0.1.0", "max": "0.9.0"},
        "images": images,
        "kernel": {"features": features, "upgradesFrom": []},
        "modules": {"base-mail": "1.4.0"},
        "withdrawn": withdrawn
    }))
    .unwrap()
}

pub fn org_files() -> BTreeMap<String, Vec<u8>> {
    let mut f = BTreeMap::new();
    let mut img = |name: &str, version: &str, d: u8, roles: &[&str], source: &str| {
        f.insert(
            format!("images/{name}/{version}.json"),
            image_file(name, version, &digest(d), roles, source),
        );
    };
    img(PG, "17.2", 0x11, &["db", "db-cli"], "foreign");
    img(
        BASE,
        "0.11.3",
        0x22,
        &["kernel", "kernel-cli", "pkg"],
        "own",
    );
    img(UI, "0.11.3", 0x33, &["ui"], "own");
    img(
        DRONE,
        "0.3.0",
        0x44,
        &["drone", "egress", "relay", "secret"],
        "own",
    );
    img(PROXY, "1.0.0", 0x55, &["proxy"], "own");
    img(RUNNER, "0.1.0", 0x66, &["runner"], "own");
    img(START, "0.1.0", 0x77, &["start"], "own");
    f.insert(
        "modules/base-mail/1.4.0.json".into(),
        package_file("module", "base-mail", "1.4.0", PKG, SIG),
    );
    f.insert(
        "reserved.json".into(),
        reserved_file(&["org"], &["base-", "i3cm-", "tasks-"]),
    );
    f.insert(
        "releases/2026.12.json".into(),
        release_file("2026.12", 3, &[], false),
    );
    f
}

impl TestRepo {
    pub fn new(files: BTreeMap<String, Vec<u8>>) -> TestRepo {
        TestRepo::with_keys(files, 1)
    }

    /// A repository signed by the keys from seed `first` to `first + 3`.
    pub fn with_keys(files: BTreeMap<String, Vec<u8>>, first: u8) -> TestRepo {
        let keys = [key(first), key(first + 1), key(first + 2), key(first + 3)];
        let signed = root_signed_roles(
            1,
            &format_time(now() + 365 * DAY),
            &[&keys[0]],
            &[&keys[1]],
            &[&keys[2]],
            &[&keys[3]],
        );
        let root = envelope(&signed, &[&keys[0]]);
        let mut r = TestRepo {
            keys,
            root,
            files,
            mem: Arc::new(MemoryRepo::new()),
        };
        r.publish(1);
        r
    }

    /// Writes the metadata and targets in version `v` (targets, snapshot, timestamp).
    pub fn publish(&mut self, v: u64) {
        self.mem.put("metadata/1.root.json", self.root.clone());
        for (p, b) in &self.files {
            let e = target_entry(b);
            let hex = e["hashes"]["sha256"].as_str().unwrap().to_string();
            let url = match p.rsplit_once('/') {
                Some((dir, base)) => format!("targets/{dir}/{hex}.{base}"),
                None => format!("targets/{hex}.{p}"),
            };
            self.mem.put(&url, b.clone());
        }
        let targets = envelope(
            &targets_signed(v, &format_time(now() + 180 * DAY), &self.files),
            &[&self.keys[1]],
        );
        self.mem.put(&format!("metadata/{v}.targets.json"), targets);
        let mut meta = BTreeMap::new();
        meta.insert("targets.json".to_string(), v);
        let snap = envelope(
            &snapshot_signed(v, &format_time(now() + 30 * DAY), &meta),
            &[&self.keys[2]],
        );
        self.mem
            .put(&format!("metadata/{v}.snapshot.json"), snap.clone());
        let ts = envelope(
            &timestamp_signed(v, &format_time(now() + 7 * DAY), v, &snap),
            &[&self.keys[3]],
        );
        self.mem.put("metadata/timestamp.json", ts);
    }
}

struct SharedRepo(Arc<MemoryRepo>);

impl tuf::Fetch for SharedRepo {
    fn get(&self, path: &str, limit: u64, timeout: Duration) -> Result<Vec<u8>, tuf::FetchError> {
        self.0.get(path, limit, timeout)
    }
}

pub struct TestSources {
    pub repo: Arc<MemoryRepo>,
    pub downloads: Mutex<BTreeMap<String, Vec<u8>>>,
    pub fetched: Mutex<Vec<String>>,
    /// How often the list was fetched.
    pub list_fetches: AtomicU32,
    /// Lists of one's own, by address.
    pub own: Mutex<BTreeMap<String, Arc<MemoryRepo>>>,
}

impl cosign::registry::Http for TestSources {
    fn get(
        &self,
        url: &str,
        _h: &[(&str, &str)],
        _limit: usize,
        _t: Duration,
    ) -> Result<cosign::registry::Response, String> {
        self.fetched.lock().unwrap().push(url.to_string());
        match self.downloads.lock().unwrap().get(url) {
            Some(b) => Ok(cosign::registry::Response {
                status: 200,
                www_authenticate: None,
                body: b.clone(),
            }),
            None => Ok(cosign::registry::Response {
                status: 404,
                www_authenticate: None,
                body: vec![],
            }),
        }
    }
}

impl Sources for TestSources {
    fn list(&self) -> Result<Box<dyn tuf::Fetch>, String> {
        self.list_fetches.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(SharedRepo(self.repo.clone())))
    }
    fn own_list(&self, url: &str) -> Result<Box<dyn tuf::Fetch>, String> {
        match self.own.lock().unwrap().get(url) {
            Some(r) => Ok(Box::new(SharedRepo(r.clone()))),
            None => Err(format!("{url}: unreachable")),
        }
    }
    fn registry(&self) -> &dyn cosign::registry::Http {
        self
    }
    fn download(&self) -> &dyn cosign::registry::Http {
        self
    }
}

// ------------------------------------------------------------------ the fake world

#[derive(Debug, Clone)]
pub struct Token {
    pub token: String,
    pub id: String,
    pub tenant: String,
    pub revoked: bool,
    /// The account (as the kernel's id).
    pub account: String,
    /// Creation time, as the kernel writes it.
    pub created: String,
}

impl World {
    /// A new token of `account` in `tenant`, created `n` seconds after the fixed time.
    pub fn issue(&mut self, tenant: &str, account: &str) -> Token {
        let n = self.tokens.len() + 1;
        let t = Token {
            token: format!("i3cm_start_token_{n}"),
            id: format!("tok-{n}"),
            tenant: tenant.to_string(),
            revoked: false,
            account: account.to_string(),
            // With a fraction, as the kernel writes it.
            created: format!(
                "{}.{n:03}Z",
                controld::files::format_time(now() + n as i64).trim_end_matches('Z')
            ),
        };
        self.tokens.push(t.clone());
        t
    }
}

/// The account of the first person of a tenant in the fake kernel.
pub fn admin_account(tenant: &str) -> String {
    format!("acc-{tenant}-admin")
}

#[derive(Debug, Clone)]
pub struct Box_ {
    pub status: String,
    pub exit: i64,
    pub logs: Vec<u8>,
    pub spec: ContainerSpec,
}

/// Everything the fakes share.
pub struct World {
    pub state: ProxyState,
    pub view: RuntimeView,
    pub boxes: BTreeMap<String, Box_>,
    pub images: BTreeSet<String>,
    /// (volume, file) → (mode, uid, content).
    pub files: BTreeMap<(String, String), (u32, u32, Vec<u8>)>,
    /// Every request to the proxy: method and target.
    pub requests: Vec<(String, String)>,
    pub tenants: BTreeSet<String>,
    pub tokens: Vec<Token>,
    pub installed: Vec<String>,
    /// What `GET /i3cm/self` says about the own container.
    pub durable: bool,
    pub hardened: bool,
    pub invites: u32,
    pub kernel_cli: Vec<Vec<String>>,
    /// Commands of db-cli one-shots (but checksums).
    pub db_cli: Vec<Vec<String>>,
    /// The runtime refuses to delete volumes (in use).
    pub volume_in_use: bool,
    /// A started db-cli helper keeps running (a writer of a backup).
    pub db_cli_keeps_running: bool,
    /// The registry has no image to pull.
    pub pull_fails: bool,
    /// The code `check-create` refuses with.
    pub check_create_refuses: Option<String>,
    /// The runtime fails to start the kernel.
    pub kernel_start_fails: bool,
    pub trust_updates: u32,
    pub release: Option<String>,
    /// `listed` of `GET /i3cm/self`.
    pub listed: String,
    /// `reset` of `GET /i3cm/self` (the id of a begun reset-state).
    pub reset: Option<String>,
    /// The answer of `/version`.
    pub version: Value,
    /// The answer of `/info`.
    pub info: Value,
    /// The answer of `GET /v1.44/libpod/info` (status and body); the path without the version
    /// prefix answers 404, as on Podman.
    pub libpod_info: (u16, Vec<u8>),
    /// Calls of `GET /i3cm/runtime-distribution` the fake proxy answered.
    pub distribution_calls: u32,
    /// An answer of the fake proxy to `GET /i3cm/runtime-distribution` in place of its own
    /// judgement (status and body).
    pub distribution_answer: Option<(u16, Vec<u8>)>,
    /// The kernel answers `/health` only while its container runs.
    pub kernel_up: bool,
    /// `GET /v1/me` says `syncing` this many more times; `GET /v1/tokens` answers 503
    /// meanwhile.
    pub syncing: u32,
    /// `StartedAt` of the containers started here (id → time), one nanosecond apart.
    pub started: BTreeMap<String, String>,
    /// Calls of `GET /i3cm/runtime-ids`, and an answer in place of the real reading.
    pub ids_calls: u32,
    pub ids_answer: Option<(u16, Vec<u8>)>,
    /// The start of the UI fails this many times more.
    pub ui_start_fails: u32,
    /// The networks name an IPv6 subnet before the IPv4 one.
    pub ipv6_first: bool,
    /// Creating a container of this name fails once (500).
    pub fail_create: BTreeSet<String>,
    /// Every request that reached the runtime behind the real proxy: method, target, body.
    pub runtime_requests: Vec<(String, String, Vec<u8>)>,
    /// One-shot exit codes by first argument (default 0).
    pub exit_by_cmd: BTreeMap<String, i64>,
    /// Names that are taken by objects of another instance.
    pub foreign_names: BTreeSet<String>,
    /// Names whose create succeeds but answers with a plain 409 (an own repetition).
    pub race_create: BTreeSet<String>,
    /// Repo digests of the own image, as the runtime behind the real proxy reports them.
    pub own_repo_digests: Vec<String>,
    /// The runtime behind the real proxy answers the lists of containers only after this
    /// long (a runtime that does not answer within the deadline of the gate).
    pub lists_hang: Option<Duration>,
    /// Every request to the kernel is appended to this file at once (for a controller in a
    /// child process, whose world ends with it).
    pub kernel_log: Option<PathBuf>,
    /// The kernel takes requests and never answers.
    pub kernel_silent: bool,
    /// Requests of the controller whose method and path stand here get no answer until the
    /// entry is gone (a run held at a chosen call).
    pub hold: BTreeSet<(String, String)>,
    /// Requests of the controller whose method and path stand here end with 500.
    pub refuse: BTreeSet<(String, String)>,
    /// How many requests were held.
    pub held: u32,
    next: u32,
}

impl World {
    pub fn changes(&self) -> Vec<(String, String)> {
        self.requests
            .iter()
            .filter(|(m, t)| m != "GET" && !t.starts_with("/i3cm/") && !t.contains("/version"))
            .cloned()
            .collect()
    }

    fn id(&mut self) -> String {
        self.next += 1;
        format!("{:064x}", self.next)
    }

    /// The runtime (re)started a container now.
    pub fn mark_started(&mut self, id: &str) {
        let last = self.started.values().max().cloned().unwrap_or_default();
        let n: u64 = last.get(20..29).and_then(|s| s.parse().ok()).unwrap_or(0);
        self.started
            .insert(id.into(), format!("2026-12-05T12:00:00.{:09}Z", n + 1));
    }

    fn container_name(&self, id_or_name: &str) -> Option<String> {
        self.view.container(id_or_name).map(|c| c.name.clone())
    }

    pub fn container(&self, name: &str) -> Option<&policy::state::ContainerInfo> {
        self.view.containers.iter().find(|c| c.name == name)
    }

    pub fn status(&self, name: &str) -> Option<String> {
        let id = self.container(name)?.id.clone();
        self.boxes.get(&id).map(|b| b.status.clone())
    }
}

pub type Shared = Arc<Mutex<World>>;

fn image_rules(files: &BTreeMap<String, Vec<u8>>) -> (Vec<ImageRule>, Vec<PackageRule>) {
    let mut images = Vec::new();
    let mut packages = Vec::new();
    for (p, b) in files {
        match trustcheck::files::parse_target_file(p, b) {
            Ok(trustcheck::files::TargetFile::Image(t)) => images.push(ImageRule {
                name: t.name,
                roles: t.roles.iter().filter_map(|r| Role::parse(r)).collect(),
                digests: vec![t.digest.trim_start_matches("sha256:").to_string()],
                source: Source::Org,
            }),
            Ok(trustcheck::files::TargetFile::Package(_, t)) => {
                for (file, r) in [
                    (format!("{}-{}.tar.gz", t.name, t.version), &t.package),
                    (format!("{}-{}.tar.gz.sig", t.name, t.version), &t.sig),
                ] {
                    packages.push(PackageRule {
                        file,
                        sha256: r.sha256.clone(),
                        length: r.length,
                        source: Source::Org,
                    });
                }
            }
            _ => {}
        }
    }
    (images, packages)
}

// ------------------------------------------------------------------ HTTP plumbing

pub struct Req {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub fn read_req(r: &mut impl BufRead) -> Option<Req> {
    let mut line = String::new();
    r.read_line(&mut line).ok()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = Vec::new();
    loop {
        let mut l = String::new();
        r.read_line(&mut l).ok()?;
        let l = l.trim_end().to_string();
        if l.is_empty() {
            break;
        }
        let (k, v) = l.split_once(':')?;
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }
    let len: usize = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0; len];
    r.read_exact(&mut body).ok()?;
    Some(Req {
        method,
        target,
        headers,
        body,
    })
}

pub fn write_resp(w: &mut impl Write, status: u16, body: &[u8]) {
    let _ = write!(
        w,
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = w.write_all(body);
    let _ = w.flush();
}

fn deny(code: &str, msg: &str) -> (u16, Vec<u8>) {
    (
        403,
        json!({"code": code, "message": msg})
            .to_string()
            .into_bytes(),
    )
}

fn ok(v: Value) -> (u16, Vec<u8>) {
    (200, v.to_string().into_bytes())
}

// ------------------------------------------------------------------ the fake proxy

fn untar(b: &[u8]) -> Option<(String, u32, u32, Vec<u8>)> {
    let h = b.get(..512)?;
    let field = |a: usize, n: usize| -> String {
        String::from_utf8_lossy(&h[a..a + n])
            .trim_matches(|c: char| c == '\0' || c == ' ')
            .to_string()
    };
    let name = field(0, 100);
    let mode = u32::from_str_radix(&field(100, 8), 8).ok()?;
    let uid = u32::from_str_radix(&field(108, 8), 8).ok()?;
    let size = usize::from_str_radix(&field(124, 12), 8).ok()?;
    Some((name, mode, uid, b.get(512..512 + size)?.to_vec()))
}

fn mux(stdout: &[u8]) -> Vec<u8> {
    let mut v = vec![1, 0, 0, 0];
    v.extend_from_slice(&(stdout.len() as u32).to_be_bytes());
    v.extend_from_slice(stdout);
    v
}

fn run_one_shot(w: &mut World, role: Role, cmd: &[String], env: &[String]) -> (i64, Vec<u8>) {
    let first = cmd.first().cloned().unwrap_or_default();
    if let Some(code) = w.exit_by_cmd.get(&first) {
        return (*code, b"failed\n".to_vec());
    }
    match role {
        Role::DbCli if first == "sha256sum" => {
            let out: String = cmd[1..]
                .iter()
                .map(|p| format!("{}  {p}\n", "ab".repeat(32)))
                .collect();
            (0, out.into_bytes())
        }
        Role::DbCli => {
            w.db_cli.push(cmd.to_vec());
            (0, b"accepting connections\n".to_vec())
        }
        Role::KernelCli => {
            assert!(
                env.iter()
                    .any(|e| e.starts_with("I3CM_DATABASE_URL=postgresql://i3cm:")),
                "kernel-cli without database URL"
            );
            w.kernel_cli.push(cmd.to_vec());
            let a: Vec<&str> = cmd.iter().map(String::as_str).collect();
            match a.as_slice() {
                ["init-tenant", m, "--admin", _login, ..] => {
                    if !w.tenants.insert(m.to_string()) {
                        return (1, b"tenant exists\n".to_vec());
                    }
                    let t = w.issue(m, &admin_account(m));
                    // Another account of the tenant gets a newer token, and one is revoked:
                    // the administrator sees both in the list.
                    w.issue(m, "acc-other");
                    let r = w.issue(m, &admin_account(m));
                    for x in w.tokens.iter_mut().filter(|x| x.id == r.id) {
                        x.revoked = true;
                    }
                    let out = serde_json::to_string_pretty(&json!({
                        "tenant": m, "root_room": "r", "admin_account": "a",
                        "admin_group": "g", "token": t.token
                    }))
                    .unwrap();
                    (0, format!("{out}\n").into_bytes())
                }
                ["create-token", m, _login, "--ttl", "1"] => {
                    if !w.tenants.contains(*m) {
                        return (1, b"no tenant\n".to_vec());
                    }
                    let t = w.issue(m, &admin_account(m));
                    (0, format!("{}\n", t.token).into_bytes())
                }
                ["module" | "worker", "install", path] => {
                    let file = path.rsplit('/').next().unwrap().to_string();
                    assert!(
                        w.files.contains_key(&("i3cm_pkg".into(), file.clone())),
                        "package not in the volume"
                    );
                    w.installed.push(file);
                    (0, b"installed\n".to_vec())
                }
                ["invite", _m, _login, ..] => {
                    w.invites += 1;
                    (
                        0,
                        format!("http://localhost:8090/#invite=secret{}\n", w.invites).into_bytes(),
                    )
                }
                _ => (2, b"unknown\n".to_vec()),
            }
        }
        _ => (0, vec![]),
    }
}

fn runtime(w: &mut World, method: &str, target: &str, body: &[u8]) -> (u16, Vec<u8>) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let path = path.trim_start_matches("/v1.44");
    let q: BTreeMap<String, String> = query
        .split('&')
        .filter(|s| !s.is_empty())
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_string(), urldecode(v)))
        .collect();
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    match (method, segs.as_slice()) {
        ("GET", ["version"]) => ok(w.version.clone()),
        ("GET", ["info"]) => ok(w.info.clone()),
        ("GET", ["containers", "json"]) => {
            let v: Vec<Value> = w
                .view
                .containers
                .iter()
                .filter(|c| w.state.owns(&c.labels))
                .map(|c| {
                    json!({"Id": c.id, "Names": [format!("/{}", c.name)],
                           "State": w.boxes[&c.id].status, "Labels": c.labels})
                })
                .collect();
            ok(json!(v))
        }
        ("POST", ["containers", "create"]) => {
            let name = q["name"].clone();
            if w.fail_create.remove(&name) {
                return (500, br#"{"message":"storage full"}"#.to_vec());
            }
            // The proxy answers a foreign name itself; the runtime's own conflict is plain.
            if w.foreign_names.contains(&name) {
                return (409, br#"{"code":"state.foreign_container"}"#.to_vec());
            }
            if w.view.container(&name).is_some() {
                return (409, br#"{"message":"name in use"}"#.to_vec());
            }
            let raced = w.race_create.remove(&name);
            let spec = ContainerSpec::from_json(body).expect("spec");
            let id = w.id();
            let labels = spec.labels.clone().unwrap_or_default();
            w.view.containers.push(policy::state::ContainerInfo {
                id: id.clone(),
                name,
                labels,
                never_started: true,
                ..Default::default()
            });
            w.boxes.insert(
                id.clone(),
                Box_ {
                    status: "created".into(),
                    exit: 0,
                    logs: vec![],
                    spec,
                },
            );
            if raced {
                // Created, but the answer is the conflict of a repetition.
                return (409, br#"{"message":"name in use"}"#.to_vec());
            }
            (201, json!({"Id": id}).to_string().into_bytes())
        }
        ("GET", ["containers", id, "json"]) => {
            let info = w.view.container(id).unwrap().clone();
            let c = info.id.clone();
            let b = &w.boxes[&c];
            let started = if info.never_started {
                "0001-01-01T00:00:00Z"
            } else {
                w.started
                    .get(&c)
                    .map(String::as_str)
                    .unwrap_or("2026-12-05T12:00:00Z")
            };
            let mounts: Vec<Value> = b
                .spec
                .host()
                .mounts
                .iter()
                .flatten()
                .map(|m| {
                    json!({"Type": "volume", "Name": m.source, "Destination": m.target,
                           "RW": !m.read_only.unwrap_or(false)})
                })
                .collect();
            ok(json!({"Id": c,
                "State": {"Status": b.status, "ExitCode": b.exit, "OOMKilled": false,
                          "StartedAt": started},
                "Config": {"Image": b.spec.image, "Cmd": b.spec.cmd},
                "Mounts": mounts}))
        }
        ("POST", ["containers", id, "start"]) => {
            let name = w.container_name(id).unwrap();
            let c = w
                .view
                .containers
                .iter_mut()
                .find(|c| c.name == name)
                .unwrap();
            c.never_started = false;
            let cid = c.id.clone();
            let role = c.role().unwrap();
            let b = w.boxes.get(&cid).unwrap().clone();
            if b.status == "running" {
                return (304, vec![]);
            }
            match role {
                Role::DbCli if w.db_cli_keeps_running => {
                    w.boxes.get_mut(&cid).unwrap().status = "running".into();
                }
                Role::KernelCli | Role::DbCli => {
                    let cmd = b.spec.cmd.clone().unwrap_or_default();
                    let env = b.spec.env.clone().unwrap_or_default();
                    let (exit, out) = run_one_shot(w, role, &cmd, &env);
                    let b = w.boxes.get_mut(&cid).unwrap();
                    b.status = "exited".into();
                    b.exit = exit;
                    b.logs = out;
                }
                Role::Ui if w.ui_start_fails > 0 => {
                    w.ui_start_fails -= 1;
                    return (500, br#"{"message":"cannot start"}"#.to_vec());
                }
                Role::Kernel if w.kernel_start_fails => {
                    return (500, br#"{"message":"cannot start"}"#.to_vec());
                }
                _ => {
                    w.boxes.get_mut(&cid).unwrap().status = "running".into();
                    w.mark_started(&cid);
                    if role == Role::Kernel {
                        w.kernel_up = true;
                    }
                }
            }
            (204, vec![])
        }
        ("POST", ["containers", id, "stop"]) => {
            let name = w.container_name(id).unwrap();
            let c = w.container(&name).unwrap().clone();
            let b = w.boxes.get_mut(&c.id).unwrap();
            if b.status != "running" {
                return (304, vec![]);
            }
            b.status = "exited".into();
            if c.role() == Some(Role::Kernel) {
                w.kernel_up = false;
            }
            (204, vec![])
        }
        ("DELETE", ["containers", id]) => {
            let name = w.container_name(id).unwrap();
            let c = w.container(&name).unwrap().clone();
            w.view.containers.retain(|x| x.id != c.id);
            w.boxes.remove(&c.id);
            (204, vec![])
        }
        ("GET", ["containers", id, "logs"]) => {
            let name = w.container_name(id).unwrap();
            let c = w
                .view
                .containers
                .iter_mut()
                .find(|c| c.name == name)
                .unwrap();
            c.logs_taken = true;
            let id = c.id.clone();
            (200, mux(&w.boxes[&id].logs))
        }
        ("PUT", ["containers", id, "archive"]) => {
            let name = w.container_name(id).unwrap();
            let c = w.container(&name).unwrap().clone();
            let backup = w.boxes[&c.id]
                .spec
                .host_config
                .as_ref()
                .and_then(|h| h.mounts.clone())
                .unwrap_or_default()
                .iter()
                .find(|m| m.target.as_deref() == Some("/backup"))
                .and_then(|m| m.source.clone())
                .unwrap_or_default();
            let volume = match c.role() {
                Some(Role::Secret) => "i3cm-basis-secret",
                Some(Role::Pkg) => "i3cm_pkg",
                Some(Role::DbCli) => backup.as_str(),
                _ => panic!("archive into {name}"),
            }
            .to_string();
            let (file, mode, uid, content) = untar(body).expect("tar");
            let content = if file == "trusted-keys" {
                b"5a5a\n".to_vec()
            } else {
                content
            };
            w.files.insert((volume, file), (mode, uid, content));
            (200, vec![])
        }
        ("POST", ["images", "create"]) if w.pull_fails => {
            (404, br#"{"message":"manifest unknown"}"#.to_vec())
        }
        ("POST", ["images", "create"]) => {
            w.images.insert(q["fromImage"].clone());
            (200, br#"{"status":"done"}"#.to_vec())
        }
        ("GET", ["images", rest @ .., "json"]) => {
            let r = rest.join("/");
            if w.images.contains(&r) {
                ok(json!({"Id": "sha256:x", "RepoDigests": [r]}))
            } else {
                (404, br#"{"message":"no such image"}"#.to_vec())
            }
        }
        ("DELETE", ["images", rest @ ..]) => {
            let r = rest.join("/");
            assert!(!q.contains_key("force"), "images are deleted without force");
            if !w.images.contains(&r) {
                return (404, br#"{"message":"no such image"}"#.to_vec());
            }
            if w.boxes
                .values()
                .any(|b| b.spec.image.as_deref() == Some(r.as_str()))
            {
                return (
                    409,
                    br#"{"message":"image is in use by a container"}"#.to_vec(),
                );
            }
            w.images.remove(&r);
            ok(json!([{"Untagged": r}]))
        }
        ("GET", ["networks"]) => ok(json!(w
            .view
            .networks
            .iter()
            .filter(|n| w.state.owns(&n.labels))
            .map(|n| json!({"Name": n.name, "Labels": n.labels,
                "IPAM": {"Config": subnets(w.ipv6_first, json!({"Subnet": n.subnet}))}}))
            .collect::<Vec<_>>())),
        ("POST", ["networks", "create"]) => {
            let v: Value = serde_json::from_slice(body).unwrap();
            let name = v["Name"].as_str().unwrap().to_string();
            if w.foreign_names.contains(&name) {
                return (409, br#"{"code":"state.foreign_container"}"#.to_vec());
            }
            let labels = serde_json::from_value(v["Labels"].clone()).unwrap_or_default();
            let id = w.id();
            let subnet = format!("10.89.{}.0/24", w.view.networks.len());
            w.view.networks.push(policy::state::NetworkInfo {
                id: id.clone(),
                name,
                labels,
                internal: v["Internal"].as_bool().unwrap_or(false),
                gateway: None,
                subnet: Some(subnet),
            });
            (201, json!({"Id": id}).to_string().into_bytes())
        }
        ("GET", ["volumes"]) => ok(json!({"Volumes": w
            .view
            .volumes
            .iter()
            .filter(|n| w.state.owns(&n.labels))
            .map(|n| json!({"Name": n.name, "Labels": n.labels}))
            .collect::<Vec<_>>()})),
        ("DELETE", ["volumes", _]) if w.volume_in_use => {
            (409, br#"{"message":"volume is in use"}"#.to_vec())
        }
        ("DELETE", ["volumes", name]) => {
            let before = w.view.volumes.len();
            w.view.volumes.retain(|v| v.name != *name);
            if w.view.volumes.len() == before {
                return (404, br#"{"message":"no such volume"}"#.to_vec());
            }
            (204, vec![])
        }
        ("POST", ["volumes", "create"]) => {
            let v: Value = serde_json::from_slice(body).unwrap();
            let name = v["Name"].as_str().unwrap().to_string();
            // Like the runtime: an existing volume is returned as it is.
            if w.view.volumes.iter().any(|x| x.name == name) {
                return (201, json!({"Name": name}).to_string().into_bytes());
            }
            let labels = serde_json::from_value(v["Labels"].clone()).unwrap_or_default();
            w.view.volumes.push(policy::state::VolumeInfo {
                name: name.clone(),
                labels,
            });
            (201, json!({"Name": name}).to_string().into_bytes())
        }
        _ => (
            404,
            json!({"message": format!("fake: {method} {path}")})
                .to_string()
                .into_bytes(),
        ),
    }
}

fn urldecode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap()
}

fn proxy_answer(w: &mut World, req: &Req) -> (u16, Vec<u8>) {
    w.requests.push((req.method.clone(), req.target.clone()));
    let path = req.target.split('?').next().unwrap_or("");
    match (req.method.as_str(), path) {
        ("GET", "/i3cm/trust") => {
            let release = w.release.as_ref().map(|set| {
                let r = |name: &str, d: u8| format!("{name}@sha256:{}", digest(d));
                json!({"set": set, "serial": 3, "features": [], "images": {
                    "db": r(PG, 0x11), "kernel": r(BASE, 0x22), "ui": r(UI, 0x33),
                    "drone": r(DRONE, 0x44), "proxy": r(PROXY, 0x55), "runner": r(RUNNER, 0x66)}})
            });
            return ok(json!({
                "highestTime": format_time(now()),
                "lists": {"org": {"rootVersion": 1, "targetsVersion": 0,
                                  "targetsExpires": format_time(now())}},
                "release": release,
                "previousRelease": null,
            }));
        }
        ("POST", "/i3cm/trust-update") => {
            w.trust_updates += 1;
            let v: Value = serde_json::from_slice(&req.body).unwrap();
            let targets: Value = serde_json::from_str(v["targets"].as_str().unwrap()).unwrap();
            return ok(json!({"list": "org", "rootVersion": 1,
                             "targetsVersion": targets["signed"]["version"]}));
        }
        ("POST", "/i3cm/check-create") => {
            if let Some(code) = w.check_create_refuses.clone() {
                return deny(&code, "refused by the test");
            }
            return ok(json!({"allowed": true}));
        }
        ("POST", "/i3cm/release") => {
            let v: Value = serde_json::from_slice(&req.body).unwrap();
            w.release = v["set"].as_str().map(str::to_string);
            return ok(json!({"set": v["set"], "serial": 3, "features": []}));
        }
        ("GET", "/i3cm/self") => {
            return ok(json!({"ready": w.state.ready, "reset": w.reset,
                             "imageId": "sha256:aa", "repoDigests": [],
                             "listed": w.listed, "version": "0.1.0",
                             "durable": w.durable, "hardened": w.hardened}))
        }
        ("POST", "/i3cm/persons") => {
            if w.state.ready {
                return deny("persons.after_ready", "after ready");
            }
            let v: Value = serde_json::from_slice(&req.body).unwrap();
            w.state.persons = v["persons"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| Person {
                    tenant: p["tenant"].as_str().unwrap().into(),
                    login: p["login"].as_str().unwrap().into(),
                })
                .collect();
            return ok(json!({"persons": w.state.persons.len()}));
        }
        ("GET", "/i3cm/runtime-ids") => {
            w.ids_calls += 1;
            if let Some(a) = &w.ids_answer {
                return a.clone();
            }
            let read = serde_json::from_slice::<Value>(&w.libpod_info.1)
                .map_err(|e| e.to_string())
                .and_then(|v| policy::host::subordinate_ids_from_libpod(&v));
            return match read {
                Ok(i) => ok(json!({"uids": i.uids, "gids": i.gids})),
                Err(e) => (
                    502,
                    json!({"code": "runtime.ids_unreadable", "message": e})
                        .to_string()
                        .into_bytes(),
                ),
            };
        }
        ("GET", "/i3cm/runtime-distribution") => {
            // As the real proxy: only on Podman, read strictly from the libpod answer.
            w.distribution_calls += 1;
            if let Some(a) = &w.distribution_answer {
                return a.clone();
            }
            let podman = w.version["Components"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|c| c["Name"].as_str() == Some("Podman Engine"));
            if !podman {
                return (
                    409,
                    json!({"code": "runtime.not_podman", "message": "not Podman"})
                        .to_string()
                        .into_bytes(),
                );
            }
            let read = (w.libpod_info.0 == 200)
                .then(|| serde_json::from_slice::<Value>(&w.libpod_info.1).ok())
                .flatten()
                .ok_or_else(|| "no answer".to_string())
                .and_then(|v| policy::host::distribution_from_libpod(&v));
            return match read {
                Ok(d) => ok(json!({"distribution": d.distribution, "variant": d.variant})),
                Err(e) => (
                    502,
                    json!({"code": "runtime.distribution_unreadable", "message": e})
                        .to_string()
                        .into_bytes(),
                ),
            };
        }
        ("POST", "/i3cm/ready") => {
            w.state.ready = true;
            w.reset = None;
            return ok(json!({"ready": true}));
        }
        _ => {}
    }
    let headers: Vec<(&str, &str)> = req
        .headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let r = policy::Request {
        method: &req.method,
        target: &req.target,
        headers: &headers,
        body: &req.body,
    };
    match policy::authorize(&w.state, &w.view, &r) {
        Err(d) => deny(d.code, &d.detail),
        Ok(Forward::Own(OwnOperation::SelfConnect)) => ok(json!({"connected": true})),
        Ok(Forward::Own(_)) => deny("fake.own", "not handled"),
        Ok(Forward::Runtime {
            method,
            target,
            body,
            ..
        }) => runtime(w, &method, &target, &body),
    }
}

pub struct Fakes {
    pub world: Shared,
    pub dir: PathBuf,
    pub repo: TestRepo,
    pub sources: Arc<TestSources>,
    pub kernel_addr: String,
    pub out: Out,
    /// The real proxy, when the test runs against it.
    pub proxyd: Option<proxyd::Running>,
    /// The configuration of the real proxy (for a restart of it).
    pub proxy_cfg: Option<proxyd::Config>,
    /// Seconds the real proxy's clock runs ahead of `now()`.
    pub proxy_ahead: Arc<std::sync::atomic::AtomicI64>,
}

/// The id of the container of i3cm-start in the fake runtime.
pub const OWN_ID: &str = "c0ffee000000000000000000000000000000000000000000000000000000beef";

/// The fake runtime as the real proxy sees it on its runtime socket: what the policy would
/// pass is answered by the same fake world; the proxy's own reads (its own container,
/// network and volume inspection) are added here. Every request is recorded.
fn subnets(ipv6_first: bool, v4: Value) -> Value {
    if ipv6_first {
        json!([{"Subnet": "fd00:89::/64", "Gateway": "fd00:89::1"}, v4])
    } else {
        json!([v4])
    }
}

fn raw_runtime(w: &mut World, method: &str, target: &str, body: &[u8]) -> (u16, Vec<u8>) {
    w.runtime_requests
        .push((method.to_string(), target.to_string(), body.to_vec()));
    let path = target.split('?').next().unwrap_or("");
    // Podman registers the libpod info only with the version prefix.
    match (method, path) {
        ("GET", "/v1.44/libpod/info") => return w.libpod_info.clone(),
        ("GET", "/libpod/info") => return (404, b"{}".to_vec()),
        _ => {}
    }
    let p = path.trim_start_matches("/v1.44");
    match (method, p) {
        ("GET", "/info") => return ok(w.info.clone()),
        ("GET", "/images/json") => return ok(json!([])),
        ("GET", "/containers/json") => {
            let v: Vec<Value> = w
                .view
                .containers
                .iter()
                .map(|c| {
                    let mounts: Vec<Value> = w.boxes[&c.id]
                        .spec
                        .host_config
                        .as_ref()
                        .and_then(|h| h.mounts.clone())
                        .unwrap_or_default()
                        .iter()
                        .filter(|m| m.r#type.as_deref() == Some("volume"))
                        .map(|m| {
                            json!({"Type": "volume", "Name": m.source, "Destination": m.target,
                                        "RW": m.read_only != Some(true)})
                        })
                        .collect();
                    json!({"Id": c.id, "Names": [format!("/{}", c.name)], "Created": now(),
                       "State": w.boxes[&c.id].status, "Labels": c.labels,
                       "Mounts": mounts, "NetworkSettings": {"Networks": {}}})
                })
                .collect();
            return ok(json!(v));
        }
        ("GET", "/networks") => {
            let v: Vec<Value> = w
                .view
                .networks
                .iter()
                .enumerate()
                .map(|(i, n)| {
                    json!({"Id": n.id, "Name": n.name, "Labels": n.labels,
                    "Internal": n.internal,
                    "IPAM": {"Config": subnets(w.ipv6_first,
                        json!({"Subnet": format!("10.89.{i}.0/24"),
                               "Gateway": format!("10.89.{i}.1")}))}})
                })
                .collect();
            return ok(json!(v));
        }
        _ => {}
    }
    if method == "GET" && p == format!("/containers/{OWN_ID}/json") {
        return ok(json!({
            "Id": OWN_ID, "Name": "/i3cm-start", "Image": format!("sha256:{}", "a".repeat(64)),
            "Mounts": [{"Type": "bind", "Destination": "/run/i3cm/runtime.sock"}],
            "NetworkSettings": {"Networks": {}}
        }));
    }
    if method == "GET" && p == format!("/images/sha256:{}/json", "a".repeat(64)) {
        return ok(json!({"Id": format!("sha256:{}", "a".repeat(64)),
                         "RepoDigests": w.own_repo_digests}));
    }
    if method == "POST" && p.starts_with("/networks/") && p.ends_with("/connect") {
        return (200, vec![]);
    }
    if method == "GET" && p.starts_with("/volumes/") {
        let name = p.trim_start_matches("/volumes/");
        return match w.view.volumes.iter().find(|v| v.name == name) {
            Some(v) => ok(json!({"Name": v.name, "Labels": v.labels})),
            None => (404, br#"{"message":"no such volume"}"#.to_vec()),
        };
    }
    runtime(w, method, target, body)
}

fn serve_runtime(world: Shared, sock: &Path) {
    let l = UnixListener::bind(sock).unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(s) = s else { continue };
            let world = world.clone();
            std::thread::spawn(move || {
                let mut r = BufReader::new(s.try_clone().unwrap());
                let Some(req) = read_req(&mut r) else { return };
                let hang = world.lock().unwrap().lists_hang;
                if let Some(d) = hang {
                    if req.method == "GET"
                        && req.target.split('?').next() == Some("/v1.44/containers/json")
                    {
                        std::thread::sleep(d);
                    }
                }
                let (status, body) = {
                    let mut w = world.lock().unwrap();
                    raw_runtime(&mut w, &req.method, &req.target, &req.body)
                };
                let mut s: UnixStream = s;
                write_resp(&mut s, status, &body);
            });
        }
    });
}

struct NoLog;
impl std::io::Write for NoLog {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

static N: AtomicU32 = AtomicU32::new(0);

pub fn temp_dir(tag: &str) -> PathBuf {
    // Below /tmp on purpose, not TMPDIR, and kept short: the sockets below it must stay
    // within the 108 bytes of a socket path. Process id and counter keep the name unique.
    let tag: String = tag.chars().take(12).collect();
    let d = std::path::Path::new("/tmp").join(format!(
        "cit-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

pub fn start_args(mode: Option<&str>) -> Value {
    json!({
        "format": 1, "mode": mode, "development": true, "tenant": "dev", "login": "admin",
        "port": 8090, "publicName": null, "operator": null, "behindProxy": false,
        "httpPort": 80, "httpsPort": 443, "tlsCert": false, "instance": "i3cm",
        "avoidSubnets": [], "restore": null
    })
}

fn serve_kernel(world: Shared) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(s) = s else { continue };
            let world = world.clone();
            std::thread::spawn(move || {
                let mut r = BufReader::new(s.try_clone().unwrap());
                let Some(req) = read_req(&mut r) else { return };
                let (log, silent) = {
                    let w = world.lock().unwrap();
                    (w.kernel_log.clone(), w.kernel_silent)
                };
                if let Some(p) = log {
                    use std::io::Write as _;
                    if let Ok(mut f) = std::fs::OpenOptions::new()
                        .append(true)
                        .create(true)
                        .open(p)
                    {
                        let _ = writeln!(f, "{} {}", req.method, req.target);
                    }
                }
                if silent {
                    std::thread::sleep(Duration::from_secs(3600));
                    return;
                }
                let mut w = world.lock().unwrap();
                let bearer = req
                    .headers
                    .iter()
                    .find(|(k, _)| k == "authorization")
                    .and_then(|(_, v)| v.strip_prefix("Bearer "))
                    .map(str::to_string);
                let live = |w: &World| {
                    bearer.as_ref().and_then(|b| {
                        w.tokens
                            .iter()
                            .find(|t| &t.token == b && !t.revoked)
                            .cloned()
                    })
                };
                let (status, body) = if !w.kernel_up {
                    (503, b"down".to_vec())
                } else {
                    match (req.method.as_str(), req.target.as_str()) {
                        ("GET", "/health") => (200, b"ok".to_vec()),
                        ("GET", "/v1/me") => match live(&w) {
                            Some(t) => {
                                let syncing = w.syncing > 0;
                                w.syncing = w.syncing.saturating_sub(1);
                                ok(json!({"id": t.account, "_tenant":
                                    {"id": "t", "name": t.tenant, "syncing": syncing}}))
                            }
                            None => (401, br#"{"error_id":"auth.invalid"}"#.to_vec()),
                        },
                        ("GET", "/v1/tokens") if w.syncing > 0 => {
                            (503, br#"{"error_id":"tenant.syncing"}"#.to_vec())
                        }
                        // The first person is an administrator: the whole tenant, in the
                        // kernel's form.
                        ("GET", "/v1/tokens") => match live(&w) {
                            Some(me) => {
                                let expires = controld::files::format_time(now() + 86_400);
                                let list: Vec<Value> = w
                                    .tokens
                                    .iter()
                                    .filter(|t| t.tenant == me.tenant)
                                    .map(|t| {
                                        json!({"id": t.id, "account": t.account, "label": null,
                                        "createdAt": t.created, "expiresAt": expires,
                                        "revokedAt": if t.revoked { json!(t.created) } else { Value::Null },
                                        "lastUsed": null, "kind": "bearer"})
                                    })
                                    .collect();
                                ok(Value::Array(list))
                            }
                            None => (401, vec![]),
                        },
                        ("DELETE", p) if p.starts_with("/v1/tokens/") => {
                            let id = p.trim_start_matches("/v1/tokens/").to_string();
                            match live(&w) {
                                // An administrator may revoke any token of the tenant.
                                Some(t)
                                    if w.tokens
                                        .iter()
                                        .any(|x| x.id == id && x.tenant == t.tenant) =>
                                {
                                    for x in w.tokens.iter_mut().filter(|x| x.id == id) {
                                        x.revoked = true;
                                    }
                                    (204, vec![])
                                }
                                Some(_) => (404, vec![]),
                                None => (401, vec![]),
                            }
                        }
                        _ => (404, vec![]),
                    }
                };
                drop(w);
                let mut s = s;
                write_resp(&mut s, status, &body);
            });
        }
    });
    addr
}

fn serve_proxy(world: Shared, sock: &Path) {
    let l = UnixListener::bind(sock).unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(s) = s else { continue };
            let world = world.clone();
            std::thread::spawn(move || {
                let mut r = BufReader::new(s.try_clone().unwrap());
                let Some(req) = read_req(&mut r) else { return };
                let path = req.target.split('?').next().unwrap_or("").to_string();
                let key = (req.method.clone(), path);
                let mut counted = false;
                loop {
                    let mut w = world.lock().unwrap();
                    if !w.hold.contains(&key) {
                        break;
                    }
                    if !counted {
                        w.held += 1;
                        counted = true;
                    }
                    drop(w);
                    std::thread::sleep(Duration::from_millis(5));
                }
                let (status, body) = {
                    let mut w = world.lock().unwrap();
                    if w.refuse.contains(&key) {
                        (
                            500,
                            br#"{"code":"list.expired","message":"refused"}"#.to_vec(),
                        )
                    } else {
                        proxy_answer(&mut w, &req)
                    }
                };
                let mut s: UnixStream = s;
                write_resp(&mut s, status, &body);
            });
        }
    });
}

impl Fakes {
    pub fn new(tag: &str) -> Fakes {
        Fakes::with_files(tag, org_files())
    }

    pub fn with_files(tag: &str, files: BTreeMap<String, Vec<u8>>) -> Fakes {
        Fakes::build(tag, files, false)
    }

    /// The fakes with the real proxy between the controller and the fake runtime.
    pub fn with_real_proxy(tag: &str) -> Fakes {
        Fakes::build(tag, org_files(), true)
    }

    fn build(tag: &str, files: BTreeMap<String, Vec<u8>>, real: bool) -> Fakes {
        let proxy_ahead = Arc::new(std::sync::atomic::AtomicI64::new(0));
        let dir = temp_dir(tag);
        for d in ["run", "state", "trust"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        // The directory of the command socket, as PID 1 prepares it.
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(dir.join("run").join(controld::config::CTL_SOCKET_DIR))
                .unwrap();
        }
        let repo = TestRepo::new(files.clone());
        std::fs::write(dir.join("trust/root.json"), &repo.root).unwrap();
        std::fs::write(
            dir.join("trust/wasm-keys"),
            format!("{}\n", "5a".repeat(32)),
        )
        .unwrap();
        // The proxy's state as it would be after the trust update and the release.
        let args: controld::state::StartArgs =
            serde_json::from_value(start_args(Some("single"))).unwrap();
        let yaml = controld::state::StartYaml::from_args(&args).unwrap();
        let inputs = controld::basis::Inputs::new(&yaml, policy::state::RuntimeKind::Podman, &[]);
        let mut state = inputs.mirror();
        let (images, packages) = image_rules(&files);
        state.images = images;
        state.packages = packages;
        state.registries = ["ghcr.io/i3cm-org/", "docker.io/library/"]
            .iter()
            .map(|p| policy::state::TrustedRegistry {
                prefix: p.to_string(),
                source: Source::Org,
            })
            .collect();
        state.lists.insert(
            "org".into(),
            policy::state::ListTrust {
                root: trustcheck::TrustedRoot::from_trusted_bytes(&repo.root).unwrap(),
                targets_version: 1,
                targets_expires: now() + 180 * DAY,
                module_prefix: None,
            },
        );
        state.now = now();
        state.highest_time = now();
        let world = Arc::new(Mutex::new(World {
            state,
            view: RuntimeView::default(),
            boxes: BTreeMap::new(),
            images: BTreeSet::new(),
            files: BTreeMap::new(),
            requests: vec![],
            tenants: BTreeSet::new(),
            tokens: vec![],
            syncing: 0,
            started: BTreeMap::new(),
            ids_calls: 0,
            ids_answer: None,
            ui_start_fails: 0,
            ipv6_first: false,
            fail_create: BTreeSet::new(),
            runtime_requests: vec![],
            installed: vec![],
            durable: true,
            hardened: true,
            invites: 0,
            kernel_cli: vec![],
            db_cli: vec![],
            volume_in_use: false,
            db_cli_keeps_running: false,
            pull_fails: false,
            check_create_refuses: None,
            kernel_start_fails: false,
            trust_updates: 0,
            release: None,
            listed: "unverifiable".into(),
            reset: None,
            version: json!({"Version": "5.4.2", "ApiVersion": "1.41",
                "Components": [{"Name": "Podman Engine", "Version": "5.4.2"}]}),
            info: json!({"SecurityOptions": ["name=seccomp,profile=default", "name=rootless"]}),
            libpod_info: ok(json!({"host": {"distribution":
                {"distribution": "debian", "version": "13"}}})),
            distribution_calls: 0,
            distribution_answer: None,
            kernel_up: false,
            exit_by_cmd: BTreeMap::new(),
            foreign_names: BTreeSet::new(),
            race_create: BTreeSet::new(),
            own_repo_digests: vec![],
            lists_hang: None,
            kernel_log: None,
            kernel_silent: false,
            hold: BTreeSet::new(),
            refuse: BTreeSet::new(),
            held: 0,
            next: 0,
        }));
        let proxyd = if real {
            // The real proxy starts on its first start, as PID 1 would hand it over (the
            // world's own copy of the proxy state only filters what the runtime lists).
            let state_dir = dir.join("state/proxy");
            {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .recursive(true)
                    .create(&state_dir)
                    .unwrap();
            }
            serve_runtime(world.clone(), &dir.join("runtime.sock"));
            let me = std::fs::metadata("/proc/self").map(|m| {
                use std::os::unix::fs::MetadataExt;
                m.uid()
            });
            let me = me.unwrap();
            let cfg = proxyd::Config {
                state_dir,
                run_dir: dir.join("run"),
                runtime_socket: dir.join("runtime.sock"),
                controller_gid: None,
                controller_uid: me,
                admin_uid: me,
                owner_uid: me,
                builtin_org_root: repo.root.clone(),
                builtin_registries: vec!["ghcr.io/i3cm-org/".into(), "docker.io/library/".into()],
                builtin_module_keys: vec!["5a".repeat(32)],
                first_start: proxyd::FirstStart {
                    instance: "i3cm".into(),
                    mode: vec!["single".into()],
                    development: true,
                    port: 8090,
                    http_port: 80,
                    https_port: 443,
                    public_name: None,
                    behind_proxy: false,
                },
                container: None,
                own_container: OWN_ID.into(),
                socket_mount: "/run/i3cm/runtime.sock".into(),
                avoid_subnets: vec![],
                block_limit: Some(16),
                clock: {
                    let ahead = proxy_ahead.clone();
                    Arc::new(move || now() + ahead.load(std::sync::atomic::Ordering::SeqCst))
                },
                boot_clock: std::sync::Arc::new(proxyd::boot_seconds),
                gate_wait: proxyd::GATE_WAIT,
                gate_runtime_deadline: proxyd::GATE_RUNTIME_DEADLINE,
                gate_refuse_max: proxyd::GATE_REFUSE_MAX,
                answer_timeout: proxyd::ANSWER_TIMEOUT,
                highest_time_interval: Duration::from_secs(3600),
                probe_ttl: proxyd::PROBE_TTL,
                request_deadline: Duration::from_secs(10),
                max_ctl_connections: 64,
                max_admin_connections: 8,
                log: Arc::new(Mutex::new(Box::new(NoLog))),
            };
            Some(cfg)
        } else {
            serve_proxy(world.clone(), &dir.join("run/proxy.sock"));
            None
        };
        let proxy_cfg = proxyd.clone();
        let proxyd = proxyd.map(|cfg| proxyd::start(cfg).unwrap());
        let kernel_addr = serve_kernel(world.clone());
        let mut downloads = BTreeMap::new();
        downloads.insert(
            "https://example.invalid/base-mail-1.4.0.tar.gz".to_string(),
            PKG.to_vec(),
        );
        downloads.insert(
            "https://example.invalid/base-mail-1.4.0.tar.gz.sig".to_string(),
            SIG.to_vec(),
        );
        let sources = Arc::new(TestSources {
            repo: repo.mem.clone(),
            downloads: Mutex::new(downloads),
            fetched: Mutex::new(vec![]),
            list_fetches: AtomicU32::new(0),
            own: Mutex::new(BTreeMap::new()),
        });
        let f = Fakes {
            proxy_cfg,
            proxy_ahead,
            world,
            dir,
            repo,
            sources,
            kernel_addr,
            out: Out::memory(),
            proxyd,
        };
        f.write_args(start_args(Some("single")));
        f
    }

    /// Puts a never started container into the runtime directly (as if it were created
    /// earlier, under another state of the proxy); its id.
    pub fn put_container(&self, name: &str, spec: ContainerSpec) -> String {
        let mut w = self.w();
        let id = w.id();
        w.view.containers.push(policy::state::ContainerInfo {
            id: id.clone(),
            name: name.into(),
            labels: spec.labels.clone().unwrap_or_default(),
            never_started: true,
            ..Default::default()
        });
        w.boxes.insert(
            id.clone(),
            Box_ {
                status: "created".into(),
                exit: 0,
                logs: vec![],
                spec,
            },
        );
        id
    }

    /// Starts the real proxy anew (what it keeps only in memory is gone).
    pub fn restart_proxy(&mut self) {
        let cfg = self.proxy_cfg.clone().expect("a real proxy");
        self.proxyd = Some(proxyd::start(cfg).unwrap());
    }

    pub fn write_args(&self, v: Value) {
        std::fs::write(self.dir.join("run/start-args.json"), v.to_string()).unwrap();
    }

    pub fn config(&self) -> Config {
        Config {
            paths: Paths {
                run: self.dir.join("run"),
                state: self.dir.join("state"),
                trust: self.dir.join("trust"),
            },
            kernel: Some(self.kernel_addr.clone()),
            out: self.out.clone(),
            now: Arc::new(now),
            times: Times {
                retry: Duration::ZERO,
                reconcile: Duration::from_millis(50),
                poll: Duration::from_millis(5),
                healthy: Duration::from_secs(5),
                one_shot: Duration::from_secs(5),
                proxy_quiet: Duration::from_millis(300),
                proxy_retry: Duration::from_millis(20),
                proxy_retry_max: Duration::from_millis(100),
            },
            sources: self.sources.clone(),
            version: "0.1.0".into(),
        }
    }

    pub fn ctl(&self, name: &str) -> PathBuf {
        self.dir.join("state/ctl").join(name)
    }

    pub fn w(&self) -> std::sync::MutexGuard<'_, World> {
        self.world.lock().unwrap()
    }

    pub fn lines(&self) -> Vec<String> {
        self.out.lines()
    }
}

impl Drop for Fakes {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn role_of(c: &policy::state::ContainerInfo) -> String {
    c.labels.get(LABEL_ROLE).cloned().unwrap_or_default()
}

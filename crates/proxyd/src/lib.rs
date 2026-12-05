//! The `i3cm-start` socket proxy (`proxyd`).
//!
//! It is the only process that holds the runtime socket. It listens on two Unix sockets:
//!
//! - `proxy.sock` (owner 0, group of the controller, 0660): calls of the controller. Every
//!   call goes through [`policy::authorize`]; only the request the policy rebuilt reaches the
//!   runtime, never the caller's bytes. The proxy's own operations (`self-connect`,
//!   `take-file`, `trust-update`, and the few state calls of the controller) never reach the
//!   runtime as such.
//! - `proxy-admin.sock` (owner 0, 0600): commands that change trust or authority of the proxy.
//!
//! HTTP/1.1, one request per connection, standard library only. The proxy opens no network
//! port. Its own state lives in `latch.json` and `trust.json` ([`store`]).

pub mod http;
pub mod runtime;
pub mod store;
pub mod view;

use http::{content_length, error_body, read_body, read_head, write_response, Head, HttpError};
use policy::archive::{build_archive, ArchiveTarget, TRUSTED_KEYS};
use policy::names::{
    classify_volume, network_name, split_package_file, DeploymentId, InstanceName, NetworkKind,
    VolumeKind, LABEL_BLOCK, LABEL_DEPLOYMENT,
};
use policy::role::Role;
use policy::state::{
    DevPackage, Features, ImageRule, Ipv4Net, KnownDeployment, ListTrust, Mode, ModulePrefix,
    PackageRule, Person, ProxyState, RuntimeKind, RuntimeView, Source, TrustedRegistry, ORG_LIST,
};
use policy::trust::{MAX_TRUST_UPDATE, TRUST_UPDATE_PATH};
use policy::{Forward, OwnOperation, Request};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufReader, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use store::{
    format_time, DevPackageDoc, ImageDoc, Latch, ModuleKeyDoc, PackageDoc, PersonDoc, RegistryDoc,
    StoreError, TrustDoc, TrustListDoc, LATCH, TRUST,
};
use trustcheck::TrustedRoot;

/// Name of the controller socket.
pub const PROXY_SOCKET: &str = "proxy.sock";
/// Name of the admin socket.
pub const ADMIN_SOCKET: &str = "proxy-admin.sock";
/// Own operation of the controller: set "ready" (one way).
pub const READY_PATH: &str = "/i3cm/ready";
/// Own operation of the controller: set the persons (only before "ready").
pub const PERSONS_PATH: &str = "/i3cm/persons";
/// Own operation of the controller: announce a deployment with its UID block.
pub const DEPLOYMENT_PATH: &str = "/i3cm/deployment";
/// Largest result file of `take_file`.
pub const MAX_TAKE_FILE: usize = 16 * 1024;
/// Largest number of connections handled at once.
// ASSUMPTION: 64; further connections get 503 at once.
pub const MAX_CONNECTIONS: usize = 64;
/// Time a client has to send its request.
// ASSUMPTION: 30 seconds per read; a slow client cannot hold a thread for long.
pub const CLIENT_TIMEOUT: Duration = Duration::from_secs(30);
/// Mount point of the result volume in the helper `take_file` reads from.
const OUT_DIR: &str = "/i3cm/out";

/// The settings PID 1 gives on the first start; afterwards they live in `latch.json`.
#[derive(Debug, Clone)]
pub struct FirstStart {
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
}

/// Where the log lines go.
pub type LogSink = Arc<Mutex<Box<dyn Write + Send>>>;

/// Configuration of the proxy.
#[derive(Clone)]
pub struct Config {
    /// `/var/lib/i3cm-start/proxy` (owner 0, 0700).
    pub state_dir: PathBuf,
    /// `/run/i3cm`.
    pub run_dir: PathBuf,
    /// The runtime socket.
    pub runtime_socket: PathBuf,
    /// Group of the controller; gets the controller socket (0660).
    pub controller_gid: Option<u32>,
    /// Expected owner of the proxy's files (0 in the container).
    pub owner_uid: u32,
    /// The root of the list of i3cm-org built into the image.
    pub builtin_org_root: Vec<u8>,
    /// Registry prefixes of the list of i3cm-org built into the image.
    pub builtin_registries: Vec<String>,
    /// Package keys of i3cm-org built into the image.
    pub builtin_module_keys: Vec<String>,
    /// Settings of the first start.
    pub first_start: FirstStart,
    /// Id or name of the proxy's own container (from `/etc/hostname`).
    pub own_container: String,
    /// Where the runtime socket is mounted in the own container (identifies it).
    pub socket_mount: String,
    /// Features of the release.
    pub features: Features,
    /// Highest UID block the host allows.
    pub block_limit: u32,
    /// Networks and routes of the host besides the networks of the runtime.
    pub host_routes: Vec<Ipv4Net>,
    /// Id of the host object.
    pub host_id: Option<String>,
    /// Clock, Unix seconds.
    pub clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    /// Interval of writing `highestTime` (one hour).
    pub highest_time_interval: Duration,
    /// Log sink (one JSON line per decision).
    pub log: LogSink,
}

/// What the runtime is.
#[derive(Debug, Clone, Copy)]
struct Probe {
    runtime: RuntimeKind,
    userns_blocks: bool,
}

struct Inner {
    latch: Latch,
    trust: TrustDoc,
    lists: BTreeMap<String, ListTrust>,
    deployments: Vec<KnownDeployment>,
    logs_taken: BTreeSet<String>,
    out_taken: BTreeSet<String>,
    probe: Option<Probe>,
}

/// The running proxy.
pub struct Proxy {
    cfg: Config,
    inner: Mutex<Inner>,
    connections: AtomicUsize,
}

fn source_of(name: &str) -> Source {
    Source::of_list(name)
}

fn parse_mode(m: &str) -> Option<Mode> {
    match m {
        "solo" => Some(Mode::Solo),
        "backend" => Some(Mode::Backend),
        _ => None,
    }
}

fn bounded(p: &str) -> String {
    if p.ends_with('-') {
        p.to_string()
    } else {
        format!("{p}-")
    }
}

impl Proxy {
    /// Opens the proxy: checks the state directory, loads `trust.json` and `latch.json` (or
    /// creates them on the first start) and applies the rules for a restart.
    pub fn open(cfg: Config) -> Result<Arc<Proxy>, StoreError> {
        store::check_mode(&cfg.state_dir, cfg.owner_uid, 0o700)?;
        let builtin =
            TrustedRoot::from_trusted_bytes(&cfg.builtin_org_root).map_err(|e| StoreError {
                code: "state.bad_root",
                detail: e.to_string(),
            })?;
        let now = (cfg.clock)();
        let stored: Option<TrustDoc> = store::read(&cfg.state_dir, TRUST, cfg.owner_uid)?;
        let mut lists = BTreeMap::new();
        let mut trust = TrustDoc {
            format: 1,
            highest_time: format_time(now),
            lists: BTreeMap::new(),
            sha256: String::new(),
        };
        let builtin_doc = TrustListDoc {
            root: String::from_utf8_lossy(&cfg.builtin_org_root).into_owned(),
            root_version: builtin.version,
            targets_version: 0,
            targets_expires: format_time(0),
        };
        if let Some(doc) = &stored {
            // ASSUMPTION: the highest time of a valid file is kept even when the built-in
            // root replaces the stored one; only a missing file starts from the clock.
            let highest = trustcheck::time::parse(&doc.highest_time).unwrap_or(0);
            trust.highest_time = format_time(highest.max(now));
            for (name, l) in &doc.lists {
                let parsed = TrustedRoot::from_trusted_bytes(l.root.as_bytes());
                // ASSUMPTION: the specification falls back to the built-in root with
                // targets version 0 also when the stored root has the same version. That
                // would allow an older `targets` after every restart; when the stored
                // root is byte for byte the built-in one, its targets version is kept.
                let use_stored = if name == ORG_LIST {
                    l.root_version > builtin.version
                        || (l.root_version == builtin.version
                            && l.root.as_bytes() == cfg.builtin_org_root.as_slice())
                } else {
                    true
                };
                match (use_stored, parsed) {
                    (true, Ok(root)) => {
                        lists.insert(
                            name.clone(),
                            ListTrust {
                                root,
                                targets_version: l.targets_version,
                                targets_expires: trustcheck::time::parse(&l.targets_expires)
                                    .unwrap_or(0),
                                module_prefix: None,
                            },
                        );
                        trust.lists.insert(name.clone(), l.clone());
                    }
                    (true, Err(e)) => {
                        return Err(StoreError {
                            code: "state.bad_permissions",
                            detail: format!("trust.json: root of {name}: {e}"),
                        })
                    }
                    (false, _) => {}
                }
            }
        }
        if !lists.contains_key(ORG_LIST) {
            lists.insert(
                ORG_LIST.to_string(),
                ListTrust {
                    root: builtin.clone(),
                    targets_version: 0,
                    targets_expires: 0,
                    module_prefix: None,
                },
            );
            trust.lists.insert(ORG_LIST.to_string(), builtin_doc);
        }

        let latch: Option<Latch> = store::read(&cfg.state_dir, LATCH, cfg.owner_uid)?;
        let mut latch = match latch {
            Some(l) => l,
            None => first_latch(&cfg),
        };
        // Tables count only if their list is in trust.json with a targets version not lower
        // than when they were written.
        let valid: BTreeSet<String> = latch
            .targets_version
            .iter()
            .filter(|(name, v)| lists.get(*name).is_some_and(|l| l.targets_version >= **v))
            .map(|(n, _)| n.clone())
            .collect();
        latch.images.retain(|i| valid.contains(&i.source));
        latch.packages.retain(|p| valid.contains(&p.source));
        latch.targets_version.retain(|n, _| valid.contains(n));
        if !valid.contains(ORG_LIST) {
            let own: Vec<String> = latch
                .module_keys
                .iter()
                .filter(|k| k.source != ORG_LIST)
                .map(|k| bounded(&k.prefix))
                .collect();
            latch.module_prefixes.retain(|p| own.contains(&bounded(p)));
        }
        for k in &latch.module_keys {
            if k.source != ORG_LIST && !k.prefix.is_empty() {
                if let Some(l) = lists.get_mut(&k.source) {
                    l.module_prefix = Some(k.prefix.clone());
                }
            }
        }
        store::write(&cfg.state_dir, TRUST, &trust)?;
        store::write(&cfg.state_dir, LATCH, &latch)?;
        trust.sha256 = store::checksum(&trust);
        latch.sha256 = store::checksum(&latch);
        Ok(Arc::new(Proxy {
            cfg,
            inner: Mutex::new(Inner {
                latch,
                trust,
                lists,
                deployments: Vec::new(),
                logs_taken: BTreeSet::new(),
                out_taken: BTreeSet::new(),
                probe: None,
            }),
            connections: AtomicUsize::new(0),
        }))
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn log(&self, socket: &str, method: &str, path: &str, verdict: &str, code: &str, status: u16) {
        let mut path: String = path.chars().take(256).collect();
        if path.chars().any(char::is_control) {
            path = "<invalid>".into();
        }
        let line = json!({
            "t": format_time((self.cfg.clock)()),
            "socket": socket,
            "method": method.chars().take(16).collect::<String>(),
            "path": path,
            "verdict": verdict,
            "code": code,
            "status": status,
        });
        if let Ok(mut w) = self.cfg.log.lock() {
            let _ = writeln!(w, "{line}");
            let _ = w.flush();
        }
    }

    fn probe(&self) -> Probe {
        if let Some(p) = self.lock().probe {
            return p;
        }
        // ASSUMPTION: Podman is recognised by the component "Podman Engine" in `/version`;
        // on Podman the fixed UID block per container is used (until the pre-test decides
        // otherwise), on Docker never.
        let podman = runtime::call(
            &self.cfg.runtime_socket,
            "GET",
            "/v1.44/version",
            b"",
            "application/json",
        )
        .ok()
        .filter(|r| r.status == 200)
        .and_then(|r| serde_json::from_slice::<Value>(&r.body).ok())
        .map(|v| {
            v["Components"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|c| c["Name"].as_str() == Some("Podman Engine"))
        });
        let Some(podman) = podman else {
            return Probe {
                runtime: RuntimeKind::Podman,
                userns_blocks: false,
            };
        };
        let p = Probe {
            runtime: if podman {
                RuntimeKind::Podman
            } else {
                RuntimeKind::Docker
            },
            userns_blocks: podman,
        };
        self.lock().probe = Some(p);
        p
    }

    /// The policy state from the files, the probe and (optionally) the view of the runtime.
    fn state(
        &self,
        inner: &Inner,
        probe: Probe,
        view: Option<(&RuntimeView, &[Ipv4Net])>,
    ) -> ProxyState {
        let l = &inner.latch;
        let own_prefixes: BTreeMap<String, String> = l
            .module_keys
            .iter()
            .filter(|k| k.source != ORG_LIST && !k.prefix.is_empty())
            .map(|k| (bounded(&k.prefix), k.source.clone()))
            .collect();
        let person = |p: &PersonDoc| Person {
            tenant: p.tenant.clone(),
            login: p.login.clone(),
        };
        let mut deployments = inner.deployments.clone();
        let mut host_routes = self.cfg.host_routes.clone();
        let instance = InstanceName::new(&l.instance)
            .unwrap_or_else(|_| InstanceName::new("i3cm").expect("default instance name is valid"));
        if let Some((v, subnets)) = view {
            host_routes.extend_from_slice(subnets);
            // Deployments the runtime already knows by their labels.
            // ASSUMPTION: after a restart of the proxy the blocks of existing deployments
            // are taken from the labels of this instance's objects (they could only be
            // created while the deployment was announced); announcements are kept in memory.
            let labelled = v
                .containers
                .iter()
                .map(|c| &c.labels)
                .chain(v.volumes.iter().map(|x| &x.labels));
            for labels in labelled {
                if labels
                    .get(policy::names::LABEL_INSTANCE)
                    .map(String::as_str)
                    != Some(instance.as_str())
                {
                    continue;
                }
                let (Some(d), Some(b)) = (labels.get(LABEL_DEPLOYMENT), labels.get(LABEL_BLOCK))
                else {
                    continue;
                };
                let (Some(id), Some(block)) = (DeploymentId::new(d), policy::names::parse_block(b))
                else {
                    continue;
                };
                if !deployments.iter().any(|k| k.id == id) {
                    deployments.push(KnownDeployment { id, block });
                }
            }
        }
        ProxyState {
            instance,
            host_id: self.cfg.host_id.clone(),
            modes: l.mode.iter().filter_map(|m| parse_mode(m)).collect(),
            development: l.development,
            ready: l.ready,
            port: l.port,
            http_port: l.http_port,
            https_port: l.https_port,
            public_name: l.public_name.clone(),
            behind_proxy: l.behind_proxy,
            persons: l.persons.iter().map(person).collect(),
            invite_once: l.invite_once.iter().map(person).collect(),
            registries: l
                .registries
                .iter()
                .map(|r| TrustedRegistry {
                    prefix: r.prefix.clone(),
                    source: source_of(&r.source),
                })
                .collect(),
            lists: inner.lists.clone(),
            images: l
                .images
                .iter()
                .map(|i| ImageRule {
                    name: i.name.clone(),
                    roles: i.roles.iter().filter_map(|r| Role::parse(r)).collect(),
                    digests: i
                        .digests
                        .iter()
                        .map(|d| d.trim_start_matches("sha256:").to_string())
                        .collect(),
                    source: source_of(&i.source),
                })
                .collect(),
            packages: l
                .packages
                .iter()
                .map(|p| PackageRule {
                    file: p.file.clone(),
                    sha256: p.sha256.clone(),
                    length: p.length,
                    source: source_of(&p.source),
                })
                .collect(),
            pulled_digests: Vec::new(),
            module_prefixes: l
                .module_prefixes
                .iter()
                .map(|p| ModulePrefix {
                    prefix: bounded(p),
                    source: own_prefixes
                        .get(&bounded(p))
                        .map(|s| source_of(s))
                        .unwrap_or(Source::Org),
                })
                .collect(),
            host_routes,
            dev_packages: l
                .dev_packages
                .iter()
                .map(|d| DevPackage {
                    file: d.file.clone(),
                    sha256: d.sha256.clone(),
                })
                .collect(),
            backup_open: l.backup_open.clone(),
            runtime: probe.runtime,
            userns_blocks: probe.userns_blocks,
            block_limit: self.cfg.block_limit,
            deployments,
            features: self.cfg.features,
            now: (self.cfg.clock)(),
            highest_time: trustcheck::time::parse(&inner.trust.highest_time).unwrap_or(0),
        }
    }

    /// Writes `latch.json` from a changed copy and takes it over only when the write worked.
    fn commit_latch(&self, inner: &mut Inner, latch: Latch) -> Result<(), StoreError> {
        store::write(&self.cfg.state_dir, LATCH, &latch)?;
        inner.latch = latch;
        inner.latch.sha256 = store::checksum(&inner.latch);
        Ok(())
    }

    /// Raises `highestTime` from the clock and writes `trust.json`.
    pub fn refresh_highest_time(&self) -> Result<(), StoreError> {
        let mut inner = self.lock();
        let now = (self.cfg.clock)();
        let old = trustcheck::time::parse(&inner.trust.highest_time).unwrap_or(0);
        if now <= old {
            return Ok(());
        }
        let mut trust = inner.trust.clone();
        trust.highest_time = format_time(now);
        store::write(&self.cfg.state_dir, TRUST, &trust)?;
        trust.sha256 = store::checksum(&trust);
        inner.trust = trust;
        Ok(())
    }

    /// A copy of the latch (for tests and the admin state call).
    pub fn latch(&self) -> Latch {
        self.lock().latch.clone()
    }

    /// A copy of the trust file content.
    pub fn trust(&self) -> TrustDoc {
        self.lock().trust.clone()
    }
}

fn first_latch(cfg: &Config) -> Latch {
    let f = &cfg.first_start;
    Latch {
        format: 1,
        instance: f.instance.clone(),
        mode: f.mode.clone(),
        development: f.development,
        ready: false,
        port: f.port,
        http_port: f.http_port,
        https_port: f.https_port,
        public_name: f.public_name.clone(),
        behind_proxy: f.behind_proxy,
        persons: vec![],
        invite_once: vec![],
        dev_packages: vec![],
        images: vec![],
        packages: vec![],
        targets_version: BTreeMap::new(),
        module_prefixes: vec![],
        registries: cfg
            .builtin_registries
            .iter()
            .map(|p| RegistryDoc {
                prefix: p.clone(),
                source: ORG_LIST.into(),
            })
            .collect(),
        module_keys: cfg
            .builtin_module_keys
            .iter()
            .map(|k| ModuleKeyDoc {
                key: k.clone(),
                source: ORG_LIST.into(),
                prefix: String::new(),
            })
            .collect(),
        pending: vec![],
        backup_open: None,
        sha256: String::new(),
    }
}

/// An answer to the caller.
struct Answer {
    status: u16,
    content_type: String,
    body: Vec<u8>,
    verdict: &'static str,
    code: String,
}

impl Answer {
    fn deny(status: u16, code: &str, detail: &str) -> Answer {
        Answer {
            status,
            content_type: "application/json".into(),
            body: error_body(code, detail),
            verdict: "deny",
            code: code.to_string(),
        }
    }
    fn json(status: u16, v: Value) -> Answer {
        Answer {
            status,
            content_type: "application/json".into(),
            body: serde_json::to_vec(&v).unwrap_or_default(),
            verdict: "allow",
            code: String::new(),
        }
    }
    fn from_denial(d: &policy::Denial) -> Answer {
        Answer::deny(403, d.code, &d.detail)
    }
    fn from_http(e: &HttpError) -> Answer {
        Answer::deny(e.status, e.code, &e.detail)
    }
    fn from_store(e: &StoreError) -> Answer {
        Answer::deny(500, e.code, &e.detail)
    }
}

fn runtime_failed(e: &runtime::RuntimeError) -> Answer {
    Answer::deny(502, "runtime.unavailable", &e.0)
}

/// Body limit and whether `Content-Length` is required, decided from method and path.
fn body_limit(method: &str, path: &str) -> (u64, bool) {
    if path == TRUST_UPDATE_PATH {
        (MAX_TRUST_UPDATE as u64, true)
    } else if method == "PUT" && path.ends_with("/archive") {
        (ArchiveTarget::Pkg.max_archive(), true)
    } else {
        (policy::spec::MAX_JSON_BODY as u64, false)
    }
}

fn parse_strict<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T, Answer> {
    trustcheck::strict::from_slice(body).map_err(|e| Answer::deny(400, "body.invalid", &e))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PersonsBody {
    persons: Vec<PersonDoc>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeploymentBody {
    id: String,
    block: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ModeBody {
    mode: Vec<String>,
}

fn valid_persons(p: &[PersonDoc]) -> bool {
    p.iter().all(|x| {
        policy::names::is_simple_name(&x.tenant) && policy::names::is_simple_name(&x.login)
    })
}

/// The one regular file of a tar archive (directories skipped), at most `max` bytes.
fn single_file(tar: &[u8], max: usize) -> Option<Vec<u8>> {
    let mut pos = 0;
    let mut found: Option<Vec<u8>> = None;
    while pos + 512 <= tar.len() {
        let h = &tar[pos..pos + 512];
        if h.iter().all(|&c| c == 0) {
            break;
        }
        let size_field = std::str::from_utf8(&h[124..136]).ok()?;
        let size = usize::from_str_radix(size_field.trim_matches(['\0', ' ']), 8).ok()?;
        let start = pos + 512;
        let end = start.checked_add(size)?;
        if end > tar.len() {
            return None;
        }
        match h[156] {
            b'5' => {}
            b'0' | 0 => {
                if found.is_some() || size > max {
                    return None;
                }
                found = Some(tar[start..end].to_vec());
            }
            _ => return None,
        }
        pos = start + size.div_ceil(512) * 512;
    }
    found
}

/// Content of `trusted-keys`: for the kernel (`pkg`) only keys of lists of one's own, for a
/// drone all keys, those of i3cm-org first.
// ASSUMPTION: each key is written as a comment line `# <short name>` followed by the key
// line; without keys of one's own the kernel's file holds one comment line. Keys bound to a
// prefix (a later kernel feature) are not written yet.
fn trusted_keys(keys: &[ModuleKeyDoc], for_kernel: bool) -> Vec<u8> {
    let mut out = String::new();
    let mut ordered: Vec<&ModuleKeyDoc> = keys
        .iter()
        .filter(|k| !for_kernel || k.source != ORG_LIST)
        .collect();
    ordered.sort_by_key(|k| k.source != ORG_LIST);
    for k in &ordered {
        out.push_str(&format!("# {}\n{}\n", k.source, k.key));
    }
    if ordered.is_empty() {
        out.push_str("# no trusted keys of lists of one's own\n");
    }
    out.into_bytes()
}

impl Proxy {
    fn handle_controller(&self, head: &Head, body: &[u8]) -> Answer {
        let path = head.path();
        match path {
            READY_PATH | PERSONS_PATH | DEPLOYMENT_PATH => self.controller_state_call(head, body),
            TRUST_UPDATE_PATH => self.trust_update(head, body),
            _ => self.policy_call(head, body),
        }
    }

    // ASSUMPTION: the specification says the controller sets "ready" once and the persons
    // before "ready", and that deployments have a block, without naming the calls. These are
    // own operations of the proxy on the controller socket; none reaches the runtime.
    fn controller_state_call(&self, head: &Head, body: &[u8]) -> Answer {
        if head.method != "POST" || head.target.contains('?') {
            return Answer::deny(
                403,
                "endpoint.not_allowed",
                "own operations are POST without query",
            );
        }
        match head.path() {
            READY_PATH => {
                if !body.is_empty() {
                    return Answer::deny(403, "body.not_allowed", "ready takes no body");
                }
                let mut inner = self.lock();
                let mut latch = inner.latch.clone();
                latch.ready = true;
                match self.commit_latch(&mut inner, latch) {
                    Ok(()) => Answer::json(200, json!({"ready": true})),
                    Err(e) => Answer::from_store(&e),
                }
            }
            PERSONS_PATH => {
                let b: PersonsBody = match parse_strict(body) {
                    Ok(b) => b,
                    Err(a) => return a,
                };
                if !valid_persons(&b.persons) || b.persons.len() > 8 {
                    return Answer::deny(403, "persons.invalid", "invalid tenant or login");
                }
                let mut inner = self.lock();
                if inner.latch.ready {
                    return Answer::deny(
                        403,
                        "persons.after_ready",
                        "after ready the persons change only at the admin socket",
                    );
                }
                let mut latch = inner.latch.clone();
                latch.persons = b.persons;
                match self.commit_latch(&mut inner, latch) {
                    Ok(()) => Answer::json(200, json!({"persons": inner.latch.persons.len()})),
                    Err(e) => Answer::from_store(&e),
                }
            }
            _ => {
                let b: DeploymentBody = match parse_strict(body) {
                    Ok(b) => b,
                    Err(a) => return a,
                };
                let Some(id) = DeploymentId::new(&b.id) else {
                    return Answer::deny(403, "deployment.invalid", "invalid deployment id");
                };
                if b.block < policy::create::FIRST_DEPLOYMENT_BLOCK
                    || b.block > self.cfg.block_limit
                {
                    return Answer::deny(403, "block.out_of_range", "block out of range");
                }
                let (view, _) = match view::read_view(&self.cfg.runtime_socket) {
                    Ok(v) => v,
                    Err(e) => return runtime_failed(&e),
                };
                let mut inner = self.lock();
                let instance = inner.latch.instance.clone();
                // The block must not be carried by another deployment of any instance.
                let clash = view
                    .containers
                    .iter()
                    .map(|c| &c.labels)
                    .chain(view.volumes.iter().map(|v| &v.labels))
                    .any(|l| {
                        l.get(LABEL_BLOCK)
                            .and_then(|x| policy::names::parse_block(x))
                            == Some(b.block)
                            && (l.get(policy::names::LABEL_INSTANCE) != Some(&instance)
                                || l.get(LABEL_DEPLOYMENT) != Some(&b.id))
                    });
                let other = inner
                    .deployments
                    .iter()
                    .any(|d| (d.id == id) != (d.block == b.block));
                if clash || other {
                    return Answer::deny(403, "block.in_use", "the block or the id is taken");
                }
                if !inner.deployments.iter().any(|d| d.id == id) {
                    inner
                        .deployments
                        .push(KnownDeployment { id, block: b.block });
                }
                Answer::json(200, json!({"id": b.id, "block": b.block}))
            }
        }
    }

    /// `POST /i3cm/trust-update`: one lock from reading the state to writing the files.
    fn trust_update(&self, head: &Head, body: &[u8]) -> Answer {
        let probe = self.probe();
        let headers: Vec<(&str, &str)> = head
            .headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let req = Request {
            method: &head.method,
            target: &head.target,
            headers: &headers,
            body,
        };
        let mut inner = self.lock();
        let state = self.state(&inner, probe, None);
        let update = match policy::authorize(&state, &RuntimeView::default(), &req) {
            Ok(Forward::Own(OwnOperation::TrustUpdate(u))) => *u,
            Ok(_) => return Answer::deny(500, "internal", "unexpected forward"),
            Err(d) => return Answer::from_denial(&d),
        };
        let list = update.list.clone();
        let checked_dropped = update.dropped.clone();
        let mut next = state.clone();
        let later_dropped = match next.apply_trust_update(update) {
            Ok(d) => d,
            Err(d) => return Answer::from_denial(&d),
        };
        let lt = &next.lists[&list];
        // The new root document: the last of the chain, or the one kept so far.
        let chain_last = serde_json::from_slice::<Value>(body)
            .ok()
            .and_then(|v| v["root"].as_array().and_then(|a| a.last().cloned()))
            .and_then(|v| v.as_str().map(str::to_string));
        let root_doc = match chain_last {
            Some(d) => d,
            None => match inner.trust.lists.get(&list) {
                Some(l) => l.root.clone(),
                None => return Answer::deny(500, "internal", "no root document for the list"),
            },
        };
        let mut trust = inner.trust.clone();
        trust.highest_time = format_time(next.highest_time);
        trust.lists.insert(
            list.clone(),
            TrustListDoc {
                root: root_doc,
                root_version: lt.root.version,
                targets_version: lt.targets_version,
                targets_expires: format_time(lt.targets_expires),
            },
        );
        let mut latch = inner.latch.clone();
        latch.images = next
            .images
            .iter()
            .map(|i| ImageDoc {
                name: i.name.clone(),
                source: i.source.list_name().to_string(),
                roles: i.roles.iter().map(|r| r.as_str().to_string()).collect(),
                digests: i.digests.iter().map(|d| format!("sha256:{d}")).collect(),
            })
            .collect();
        latch.packages = next
            .packages
            .iter()
            .map(|p| PackageDoc {
                file: p.file.clone(),
                source: p.source.list_name().to_string(),
                sha256: p.sha256.clone(),
                length: p.length,
            })
            .collect();
        latch.module_prefixes = next
            .module_prefixes
            .iter()
            .map(ModulePrefix::bounded)
            .collect();
        latch
            .targets_version
            .insert(list.clone(), lt.targets_version);
        // Write order: trust.json first, then latch.json.
        if let Err(e) = store::write(&self.cfg.state_dir, TRUST, &trust) {
            return Answer::from_store(&e);
        }
        trust.sha256 = store::checksum(&trust);
        inner.trust = trust;
        inner.lists = next.lists.clone();
        if let Err(e) = self.commit_latch(&mut inner, latch) {
            return Answer::from_store(&e);
        }
        let dropped: Vec<Value> = checked_dropped
            .iter()
            .chain(later_dropped.iter())
            .map(|d| json!({"list": d.list, "path": d.path, "code": d.code}))
            .collect();
        Answer::json(
            200,
            json!({
                "list": list,
                "rootVersion": next.lists[&list].root.version,
                "targetsVersion": next.lists[&list].targets_version,
                "images": next.images.iter().filter(|i| i.source.list_name() == list).count(),
                "packages": next.packages.iter().filter(|p| p.source.list_name() == list).count(),
                "dropped": dropped,
            }),
        )
    }

    fn take_file_helper<'v>(
        &self,
        inner: &Inner,
        state: &ProxyState,
        view: &'v RuntimeView,
    ) -> Option<&'v policy::state::ContainerInfo> {
        let out = policy::names::volume_name(&state.prefix(), &VolumeKind::BasisOut);
        view.containers.iter().find(|c| {
            state.owns(&c.labels)
                && c.never_started
                && c.mounts.get(OUT_DIR).map(|(v, _)| v) == Some(&out)
                && !inner.out_taken.contains(&c.id)
        })
    }

    fn policy_call(&self, head: &Head, body: &[u8]) -> Answer {
        let probe = self.probe();
        let (mut view, subnets) = match view::read_view(&self.cfg.runtime_socket) {
            Ok(v) => v,
            Err(e) => return runtime_failed(&e),
        };
        let pulled = if head.method == "DELETE" && head.path().starts_with("/v1.44/images/") {
            match view::read_image_digests(&self.cfg.runtime_socket) {
                Ok(d) => d,
                Err(e) => return runtime_failed(&e),
            }
        } else {
            Vec::new()
        };
        let (state, helper_id) = {
            let inner = self.lock();
            let mut state = self.state(&inner, probe, Some((&view, &subnets)));
            state.pulled_digests = pulled;
            for c in &mut view.containers {
                c.logs_taken = inner.logs_taken.contains(&c.id);
            }
            let helper = self
                .take_file_helper(&inner, &state, &view)
                .map(|c| c.id.clone());
            (state, helper)
        };
        view.out_file_ready = state.features.cli_out && helper_id.is_some();
        let headers: Vec<(&str, &str)> = head
            .headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let req = Request {
            method: &head.method,
            target: &head.target,
            headers: &headers,
            body,
        };
        let forward = match policy::authorize(&state, &view, &req) {
            Ok(f) => f,
            Err(d) => return Answer::from_denial(&d),
        };
        match forward {
            Forward::Own(OwnOperation::SelfConnect) => self.self_connect(&state),
            Forward::Own(OwnOperation::TakeFile) => match helper_id {
                Some(id) => self.take_file(&id),
                None => Answer::deny(403, "take_file.empty", "no result file"),
            },
            Forward::Own(OwnOperation::TrustUpdate(_)) => {
                Answer::deny(500, "internal", "trust-update outside its lock")
            }
            Forward::Runtime {
                method,
                target,
                body,
                filter_answer,
                closes_backup,
            } => self.forward(
                &state,
                &view,
                &method,
                &target,
                body,
                filter_answer,
                closes_backup,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn forward(
        &self,
        state: &ProxyState,
        view: &RuntimeView,
        method: &str,
        target: &str,
        mut body: Vec<u8>,
        filter_answer: bool,
        closes_backup: Option<String>,
    ) -> Answer {
        let is_archive = method == "PUT" && target.contains("/archive?");
        // `trusted-keys` arrives without content; the proxy writes it from its own keys.
        if is_archive
            && body.len() >= 512
            && body[..TRUSTED_KEYS.len()] == *TRUSTED_KEYS.as_bytes()
            && body[TRUSTED_KEYS.len()] == 0
        {
            let for_kernel = target.contains("path=%2Fi3cm%2Fpkg");
            let keys = self.lock().latch.module_keys.clone();
            let (uid, mode) = if for_kernel {
                (0, 0o444)
            } else {
                (policy::template::SERVICE_UID, 0o444)
            };
            body = build_archive(
                TRUSTED_KEYS,
                mode,
                uid,
                uid,
                &trusted_keys(&keys, for_kernel),
            );
        }
        let content_type = if is_archive {
            "application/x-tar"
        } else {
            "application/json"
        };
        let resp = match runtime::call(
            &self.cfg.runtime_socket,
            method,
            target,
            &body,
            content_type,
        ) {
            Ok(r) => r,
            Err(e) => return runtime_failed(&e),
        };
        let ok = (200..300).contains(&resp.status);
        if ok {
            self.after_success(state, view, method, target, &body, closes_backup);
        }
        let mut out_body = resp.body;
        if filter_answer && ok {
            match filter_list(state, &out_body) {
                Some(b) => out_body = b,
                None => {
                    return Answer::deny(502, "runtime.invalid_answer", "list answer is not JSON")
                }
            }
        }
        Answer {
            status: resp.status,
            content_type: resp
                .content_type
                .unwrap_or_else(|| "application/json".into()),
            body: out_body,
            verdict: "allow",
            code: String::new(),
        }
    }

    fn after_success(
        &self,
        state: &ProxyState,
        view: &RuntimeView,
        method: &str,
        target: &str,
        body: &[u8],
        closes_backup: Option<String>,
    ) {
        let path = target.split('?').next().unwrap_or("");
        let mut inner = self.lock();
        if let Some(name) = closes_backup {
            if inner.latch.backup_open.as_deref() == Some(name.as_str()) {
                let mut latch = inner.latch.clone();
                latch.backup_open = None;
                let _ = self.commit_latch(&mut inner, latch);
            }
        }
        if method == "POST" && path == "/v1.44/volumes/create" {
            let name = serde_json::from_slice::<Value>(body)
                .ok()
                .and_then(|v| v["Name"].as_str().map(str::to_string));
            if let Some(name) = name {
                if let Some(VolumeKind::Backup(_)) = classify_volume(&state.prefix(), &name) {
                    let mut latch = inner.latch.clone();
                    latch.backup_open = Some(name);
                    let _ = self.commit_latch(&mut inner, latch);
                }
            }
        }
        if method == "GET" && path.starts_with("/v1.44/containers/") && path.ends_with("/logs") {
            let id = path.split('/').nth(3).unwrap_or("");
            // ASSUMPTION: "logs of kernel-cli are read once" is kept in memory; after a restart
            // of the proxy they could be read once more.
            if view
                .container(id)
                .is_some_and(|c| c.role() == Some(Role::KernelCli))
            {
                inner.logs_taken.insert(id.to_string());
            }
        }
    }

    fn self_connect(&self, state: &ProxyState) -> Answer {
        let target = format!("/v1.44/containers/{}/json", self.cfg.own_container);
        let resp = match runtime::call(
            &self.cfg.runtime_socket,
            "GET",
            &target,
            b"",
            "application/json",
        ) {
            Ok(r) if r.status == 200 => r,
            Ok(r) => {
                return Answer::deny(502, "self_connect.inspect", &format!("status {}", r.status))
            }
            Err(e) => return runtime_failed(&e),
        };
        let Ok(me) = serde_json::from_slice::<Value>(&resp.body) else {
            return Answer::deny(502, "runtime.invalid_answer", "inspect is not JSON");
        };
        // The own container is the one that carries the runtime socket.
        let holds_socket = me["Mounts"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|m| m["Destination"].as_str() == Some(self.cfg.socket_mount.as_str()));
        let Some(id) = me["Id"].as_str().filter(|_| holds_socket) else {
            return Answer::deny(
                403,
                "self_connect.not_self",
                "the own container is not identified",
            );
        };
        let ctl = network_name(&state.prefix(), &NetworkKind::Ctl);
        if me["NetworkSettings"]["Networks"].get(&ctl).is_some() {
            return Answer::json(200, json!({"connected": true, "changed": false}));
        }
        let body = serde_json::to_vec(&json!({"Container": id})).unwrap_or_default();
        let target = format!("/v1.44/networks/{ctl}/connect");
        match runtime::call(
            &self.cfg.runtime_socket,
            "POST",
            &target,
            &body,
            "application/json",
        ) {
            Ok(r) if (200..300).contains(&r.status) => {
                Answer::json(200, json!({"connected": true, "changed": true}))
            }
            Ok(r) => Answer::deny(502, "self_connect.failed", &format!("status {}", r.status)),
            Err(e) => runtime_failed(&e),
        }
    }

    // ASSUMPTION: the result is read from a never started helper of this instance that
    // carries `P-basis-out` at `/i3cm/out`; it is given out once per helper. Emptying the
    // volume afterwards is left to removing that helper and the volume (the compatible API
    // cannot delete a file).
    fn take_file(&self, id: &str) -> Answer {
        let target = format!("/v1.44/containers/{id}/archive?path=%2Fi3cm%2Fout");
        let resp = match runtime::call(
            &self.cfg.runtime_socket,
            "GET",
            &target,
            b"",
            "application/json",
        ) {
            Ok(r) if r.status == 200 => r,
            Ok(r) => return Answer::deny(502, "take_file.failed", &format!("status {}", r.status)),
            Err(e) => return runtime_failed(&e),
        };
        let Some(content) = single_file(&resp.body, MAX_TAKE_FILE) else {
            return Answer::deny(
                403,
                "take_file.invalid",
                "the result volume does not hold exactly one small file",
            );
        };
        self.lock().out_taken.insert(id.to_string());
        Answer {
            status: 200,
            content_type: "application/octet-stream".into(),
            body: content,
            verdict: "allow",
            code: String::new(),
        }
    }

    fn handle_admin(&self, head: &Head, body: &[u8]) -> Answer {
        let path = head.path();
        if head.target.contains('?') {
            return Answer::deny(403, "endpoint.not_allowed", "admin commands take no query");
        }
        if head.method == "GET" && path == "/admin/state" {
            let mut v = serde_json::to_value(self.latch()).unwrap_or(Value::Null);
            if let Some(o) = v.as_object_mut() {
                o.remove("sha256");
            }
            return Answer::json(200, v);
        }
        if head.method != "POST" {
            return Answer::deny(403, "endpoint.not_allowed", "not an admin command");
        }
        let mut inner = self.lock();
        let mut latch = inner.latch.clone();
        match path {
            "/admin/dev-install" => {
                let d: DevPackageDoc = match parse_strict(body) {
                    Ok(d) => d,
                    Err(a) => return a,
                };
                if !latch.development {
                    return Answer::deny(
                        403,
                        "admin.not_development",
                        "not a development instance",
                    );
                }
                let Some((name, _)) = split_package_file(&d.file) else {
                    return Answer::deny(403, "admin.invalid", "invalid package file name");
                };
                if !trustcheck::hex::is_lower_hex(&d.sha256, 64) {
                    return Answer::deny(403, "admin.invalid", "invalid SHA-256");
                }
                let probe = inner.probe.unwrap_or(Probe {
                    runtime: RuntimeKind::Podman,
                    userns_blocks: false,
                });
                if self.state(&inner, probe, None).under_module_prefix(name) {
                    return Answer::deny(
                        403,
                        "admin.reserved",
                        "the name lies under a module prefix",
                    );
                }
                if !latch.dev_packages.contains(&d) {
                    latch.dev_packages.push(d);
                }
            }
            "/admin/invite" => {
                let p: PersonDoc = match parse_strict(body) {
                    Ok(p) => p,
                    Err(a) => return a,
                };
                if !valid_persons(std::slice::from_ref(&p)) {
                    return Answer::deny(403, "admin.invalid", "invalid tenant or login");
                }
                if !latch.invite_once.contains(&p) {
                    latch.invite_once.push(p);
                }
            }
            "/admin/persons" => {
                let b: PersonsBody = match parse_strict(body) {
                    Ok(b) => b,
                    Err(a) => return a,
                };
                if !valid_persons(&b.persons) {
                    return Answer::deny(403, "admin.invalid", "invalid tenant or login");
                }
                latch.persons = b.persons;
            }
            "/admin/reset-state" => {
                if !body.is_empty() {
                    return Answer::deny(403, "body.not_allowed", "reset-state takes no body");
                }
                latch.ready = false;
            }
            "/admin/mode" => {
                let b: ModeBody = match parse_strict(body) {
                    Ok(b) => b,
                    Err(a) => return a,
                };
                let set: BTreeSet<&String> = b.mode.iter().collect();
                if b.mode.is_empty()
                    || set.len() != b.mode.len()
                    || b.mode.iter().any(|m| parse_mode(m).is_none())
                {
                    return Answer::deny(403, "admin.invalid", "mode is solo and/or backend");
                }
                latch.mode = b.mode;
            }
            _ => return Answer::deny(403, "endpoint.not_allowed", "not an admin command"),
        }
        match self.commit_latch(&mut inner, latch) {
            Ok(()) => Answer::json(200, json!({"ok": true})),
            Err(e) => Answer::from_store(&e),
        }
    }

    fn serve_connection(&self, stream: UnixStream, admin: bool) {
        let socket = if admin { "admin" } else { "ctl" };
        stream.set_read_timeout(Some(CLIENT_TIMEOUT)).ok();
        stream.set_write_timeout(Some(CLIENT_TIMEOUT)).ok();
        let mut reader = BufReader::new(&stream);
        let (method, path, answer) = match read_head(&mut reader) {
            Err(e) => (String::new(), String::new(), Answer::from_http(&e)),
            Ok(head) => {
                let (limit, required) = if admin {
                    (policy::spec::MAX_JSON_BODY as u64, false)
                } else {
                    body_limit(&head.method, head.path())
                };
                let answer = match content_length(&head, limit, required)
                    .and_then(|n| read_body(&mut reader, n))
                {
                    Err(mut e) => {
                        if head.path() == TRUST_UPDATE_PATH && e.status == 413 {
                            e.code = "trust.too_large";
                        }
                        Answer::from_http(&e)
                    }
                    Ok(body) if admin => self.handle_admin(&head, &body),
                    Ok(body) => self.handle_controller(&head, &body),
                };
                (head.method.clone(), head.path().to_string(), answer)
            }
        };
        self.log(
            socket,
            &method,
            &path,
            answer.verdict,
            &answer.code,
            answer.status,
        );
        let mut w = &stream;
        let _ = write_response(&mut w, answer.status, &answer.content_type, &answer.body);
    }
}

/// Keeps only objects with the instance label in a list answer.
fn filter_list(state: &ProxyState, body: &[u8]) -> Option<Vec<u8>> {
    let mut v: Value = serde_json::from_slice(body).ok()?;
    let keep = |o: &Value| {
        o["Labels"][policy::names::LABEL_INSTANCE].as_str() == Some(state.instance.as_str())
    };
    if let Some(a) = v.as_array_mut() {
        a.retain(keep);
    } else {
        v.get_mut("Volumes")?.as_array_mut()?.retain(keep);
    }
    serde_json::to_vec(&v).ok()
}

/// Paths of the two sockets of a running proxy.
pub struct Running {
    /// The proxy.
    pub proxy: Arc<Proxy>,
    /// `proxy.sock`.
    pub controller_socket: PathBuf,
    /// `proxy-admin.sock`.
    pub admin_socket: PathBuf,
}

fn bind(path: &PathBuf, mode: u32, gid: Option<u32>) -> std::io::Result<UnixListener> {
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if m.file_type().is_socket() {
            std::fs::remove_file(path)?;
        } else {
            return Err(std::io::Error::other(
                "socket path exists and is not a socket",
            ));
        }
    }
    // With the usual umask a fresh socket is not writable (connectable) by others; the mode
    // is narrowed or widened right after binding.
    let l = UnixListener::bind(path)?;
    if let Some(g) = gid {
        std::os::unix::fs::chown(path, None, Some(g))?;
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(l)
}

fn accept_loop(proxy: Arc<Proxy>, listener: UnixListener, admin: bool) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        if proxy.connections.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            proxy.connections.fetch_sub(1, Ordering::SeqCst);
            let mut w = &stream;
            let _ = write_response(
                &mut w,
                503,
                "application/json",
                &error_body("busy", "too many connections"),
            );
            continue;
        }
        let p = proxy.clone();
        std::thread::spawn(move || {
            p.serve_connection(stream, admin);
            p.connections.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

/// Opens the proxy, binds both sockets and serves them in background threads; also starts
/// the hourly refresh of `highestTime`.
pub fn start(cfg: Config) -> Result<Running, String> {
    let proxy = Proxy::open(cfg).map_err(|e| format!("{}: {}", e.code, e.detail))?;
    let controller_socket = proxy.cfg.run_dir.join(PROXY_SOCKET);
    let admin_socket = proxy.cfg.run_dir.join(ADMIN_SOCKET);
    let ctl = bind(&controller_socket, 0o660, proxy.cfg.controller_gid)
        .map_err(|e| format!("{PROXY_SOCKET}: {e}"))?;
    let adm = bind(&admin_socket, 0o600, None).map_err(|e| format!("{ADMIN_SOCKET}: {e}"))?;
    let (p1, p2, p3) = (proxy.clone(), proxy.clone(), proxy.clone());
    std::thread::spawn(move || accept_loop(p1, ctl, false));
    std::thread::spawn(move || accept_loop(p2, adm, true));
    std::thread::spawn(move || loop {
        std::thread::sleep(p3.cfg.highest_time_interval);
        if let Err(e) = p3.refresh_highest_time() {
            p3.log("timer", "", "", "error", e.code, 500);
        }
    });
    Ok(Running {
        proxy,
        controller_socket,
        admin_socket,
    })
}

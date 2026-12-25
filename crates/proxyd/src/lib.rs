//! The `i3cm-start` socket proxy (`proxyd`).
//!
//! It is the only process that holds the runtime socket. It listens on two Unix sockets:
//!
//! - `proxy.sock` (owner 0, group of the controller, 0660; caller UID checked): calls of the
//!   controller. Every runtime call goes through [`policy::authorize`]; only the request the
//!   policy rebuilt reaches the runtime, never the caller's bytes. The proxy's own operations
//!   (`/i3cm/…`) never reach the runtime as such.
//! - `proxy-admin.sock` (owner 0, 0600; caller UID checked): commands that change trust or
//!   authority of the proxy (`/admin/…`).
//!
//! HTTP/1.1, one request per connection, standard library only. The proxy opens no network
//! port. Its own state lives in `latch.json`, `trust.json` and `images.json` ([`store`]).

pub mod admin;
pub mod ctl;
pub mod entry;
pub mod http;
pub mod runtime;
pub mod server;
pub mod settings;
pub mod store;
pub mod view;

pub use server::{start, Running};

use http::error_body;
use policy::names::{DeploymentId, InstanceName, LABEL_BLOCK, LABEL_DEPLOYMENT, LABEL_INSTANCE};
use policy::role::Role;
use policy::state::{
    DevPackage, Features, ImageRule, Ipv4Net, KnownDeployment, ListTrust, Mode, ModulePrefix,
    PackageRule, Person, ProxyState, RuntimeKind, RuntimeView, Source, TrustedRegistry, ORG_LIST,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use store::{
    format_time, Latch, ModuleKeyDoc, PersonDoc, PulledFile, RegistryDoc, StoreError, TrustDoc,
    TrustListDoc, LATCH, PULLED, TRUST,
};
use trustcheck::TrustedRoot;

/// Name of the controller socket.
pub const PROXY_SOCKET: &str = "proxy.sock";
/// Name of the admin socket.
pub const ADMIN_SOCKET: &str = "proxy-admin.sock";
/// UID of the controller (only caller at `proxy.sock`).
pub const CONTROLLER_UID: u32 = 10001;
/// Largest result file of `take_file`.
pub const MAX_TAKE_FILE: usize = 16 * 1024;
/// Largest number of connections at `proxy.sock`; further ones get 503 at once.
pub const MAX_CTL_CONNECTIONS: usize = 64;
/// Largest number of connections at `proxy-admin.sock` (counted apart, so the controller
/// cannot lock the admin socket out).
// ASSUMPTION: 8.
pub const MAX_ADMIN_CONNECTIONS: usize = 8;
/// Longest wait for a client to take one write of an answer; then the connection is closed
/// and the gate set free.
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(60);
/// After a writer gave up, how long new changing calls are turned away at most (as long as
/// the longest stop); a `reset-*` that gets the gate ends it earlier.
pub const GATE_REFUSE_MAX: Duration = Duration::from_secs(600);
/// Longest wait of `reset-state`, `reset-abort` and `reset-done` for the gate.
pub const GATE_WAIT: Duration = Duration::from_secs(30);
/// Deadline for reading the data volumes under the gate.
pub const GATE_RUNTIME_DEADLINE: Duration = Duration::from_secs(10);
/// Longest wait for one read from a client.
pub const CLIENT_TIMEOUT: Duration = Duration::from_secs(30);
/// Time a client has for the whole request (head and body).
// ASSUMPTION: 60 seconds for head and body together; a package of 256 MiB over a local
// socket takes far less.
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(60);
/// How long a probe of the runtime is reused.
// ASSUMPTION: 60 seconds; a changed runtime version is noticed within a minute.
pub const PROBE_TTL: Duration = Duration::from_secs(60);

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
    /// The only UID accepted at `proxy.sock` (10001).
    pub controller_uid: u32,
    /// The only UID accepted at `proxy-admin.sock` (0).
    pub admin_uid: u32,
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
    /// What PID 1 read about itself before it limited itself (`container` in the settings
    /// file); `None` when it is not there.
    pub container: Option<settings::ContainerSelf>,
    /// `--avoid-subnet`, read at every start.
    pub avoid_subnets: Vec<Ipv4Net>,
    /// Id or name of the proxy's own container (from `/etc/hostname`).
    pub own_container: String,
    /// Where the runtime socket is mounted in the own container (identifies it).
    pub socket_mount: String,
    /// Highest UID block; `None`: read from the runtime.
    pub block_limit: Option<u32>,
    /// Clock, Unix seconds.
    pub clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    /// Monotonic clock that counts while the host sleeps (`CLOCK_BOOTTIME`), seconds; see
    /// [`boot_seconds`].
    pub boot_clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    /// Interval of writing `highestTime` (one hour).
    pub highest_time_interval: Duration,
    /// How long a probe of the runtime, and the distribution read with it, is reused
    /// ([`PROBE_TTL`]).
    pub probe_ttl: Duration,
    /// Time a client has for one request.
    pub request_deadline: Duration,
    /// Longest wait of `reset-state`, `reset-abort` and `reset-done` for the gate
    /// ([`GATE_WAIT`]).
    pub gate_wait: Duration,
    /// Deadline for reading the data volumes under the gate ([`GATE_RUNTIME_DEADLINE`]).
    pub gate_runtime_deadline: Duration,
    /// After a writer gave up, how long new changing calls are turned away at most
    /// ([`GATE_REFUSE_MAX`]).
    pub gate_refuse_max: Duration,
    /// Time a client has to take one write of an answer ([`ANSWER_TIMEOUT`]).
    pub answer_timeout: Duration,
    /// Connections at `proxy.sock`.
    pub max_ctl_connections: usize,
    /// Connections at `proxy-admin.sock`.
    pub max_admin_connections: usize,
    /// Log sink (one line per decision, `proxy: ` and JSON).
    pub log: LogSink,
}

/// What the runtime is.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Probe {
    pub(crate) runtime: RuntimeKind,
    pub(crate) userns_blocks: bool,
    pub(crate) block_limit: u32,
    at: Instant,
}

pub(crate) struct Inner {
    pub(crate) latch: Latch,
    pub(crate) trust: TrustDoc,
    pub(crate) pulled: PulledFile,
    pub(crate) lists: BTreeMap<String, ListTrust>,
    pub(crate) deployments: Vec<KnownDeployment>,
    pub(crate) logs_taken: BTreeSet<String>,
    /// One-shot containers whose create took a one-time approval: container id and the time
    /// of the approval (in memory only; gone with a restart of the proxy).
    pub(crate) once_approved: BTreeMap<String, String>,
    /// The monotonic time (`CLOCK_BOOTTIME`) of every open one-time approval, by its id;
    /// in memory only, so after a restart of the proxy open approvals are expired.
    pub(crate) approval_marks: BTreeMap<String, i64>,
    /// Memory holds a closed backup that latch.json does not yet (its write failed).
    pub(crate) latch_unwritten: bool,
    /// What the runtime said about the own container and its image, read once per process
    /// (`Err` for a container that is not identified).
    pub(crate) own_self: Option<Result<OwnSelf, ()>>,
    probe: Option<Probe>,
    /// The distribution of a Podman in rootful mode (`GET /v1.44/libpod/info`), held with the
    /// time of the probe it was read under: it expires with that probe, and with every
    /// `GET /info` the controller reads, so that a class is never judged from a fresh `/info`
    /// and an older distribution.
    distribution: Option<(Instant, policy::host::Distribution)>,
}

/// The own container and its image, as read once from the runtime.
#[derive(Debug, Clone)]
pub(crate) struct OwnSelf {
    pub(crate) image_id: String,
    pub(crate) repo_digests: Vec<String>,
    pub(crate) durable: bool,
    pub(crate) hardened: bool,
}

/// The running proxy.
pub struct Proxy {
    pub(crate) cfg: Config,
    pub(crate) inner: Mutex<Inner>,
    pub(crate) take_lock: Mutex<()>,
    /// Held from the checks before a backup volume is recorded as open until its creation
    /// is read back.
    pub(crate) backup_lock: Mutex<()>,
    /// Read by every changing call of the controller from its check of the window to its
    /// answer; written by `reset-state` while it records the reset.
    pub(crate) gate: std::sync::RwLock<()>,
    /// Writers waiting for the gate; changing calls that come meanwhile are refused at once
    /// (checked before the gate is taken, never while it is held).
    pub(crate) writers_waiting: AtomicUsize,
    /// After a writer gave up (`reset.busy`): until when new changing calls are still turned
    /// away. It ends only when a `reset-*` gets the gate or the time runs out (the repeated
    /// command must find the gate empty).
    pub(crate) refusing_until: Mutex<Option<Instant>>,
    pub(crate) ctl_connections: AtomicUsize,
    pub(crate) admin_connections: AtomicUsize,
    pub(crate) halted: AtomicBool,
    /// Clock value when the proxy started (for `logs.stale`).
    pub(crate) started: i64,
}

/// Seconds of `CLOCK_BOOTTIME`: monotonic, and it counts while the host sleeps.
pub fn boot_seconds() -> i64 {
    #[repr(C)]
    struct Timespec {
        tv_sec: i64,
        tv_nsec: i64,
    }
    extern "C" {
        fn clock_gettime(clock: i32, tp: *mut Timespec) -> i32;
    }
    const CLOCK_BOOTTIME: i32 = 7;
    let mut t = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `t` is a valid, writable timespec for the duration of the call.
    let rc = unsafe { clock_gettime(CLOCK_BOOTTIME, &mut t) };
    if rc == 0 {
        t.tv_sec
    } else {
        // No such clock: no approval can be measured, so none is open.
        i64::MIN
    }
}

impl Inner {
    /// Whether an approval is open by both measurements: its time against
    /// `max(clock, highestTime)`, and its monotonic mark against `boot`.
    pub(crate) fn approval_open(&self, id: &str, at: &str, now: i64, boot: i64) -> bool {
        admin::entry_live(id, at, now)
            && self
                .approval_marks
                .get(id)
                .is_some_and(|m| boot != i64::MIN && boot >= *m && boot - *m < admin::APPROVAL_TTL)
    }

    /// The moment approvals are written at and measured against: the clock, or the highest
    /// time seen when the clock lags behind it.
    pub(crate) fn approval_now(&self, clock: i64) -> i64 {
        clock.max(trustcheck::time::parse(&self.trust.highest_time).unwrap_or(0))
    }
}

/// The images of the chosen release and of the previous choice, per role.
fn release_images(l: &store::Latch) -> Vec<policy::state::ReleaseImage> {
    l.previous_release
        .iter()
        .chain(std::iter::once(&l.release))
        .flat_map(|r| r.images.iter())
        .filter_map(|(role, reference)| {
            let role = policy::role::Role::parse(role)?;
            let (name, digest) = reference.split_once("@sha256:")?;
            Some(policy::state::ReleaseImage {
                role,
                name: name.to_string(),
                digest: digest.to_string(),
            })
        })
        .collect()
}

pub(crate) fn source_of(name: &str) -> Source {
    Source::of_list(name)
}

pub(crate) fn parse_mode(m: &str) -> Option<Mode> {
    match m {
        "single" => Some(Mode::Single),
        "backend" => Some(Mode::Backend),
        _ => None,
    }
}

pub(crate) fn bounded(p: &str) -> String {
    if p.ends_with('-') {
        p.to_string()
    } else {
        format!("{p}-")
    }
}

/// An answer to the caller.
pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) content_type: String,
    pub(crate) body: Vec<u8>,
    pub(crate) verdict: &'static str,
    pub(crate) code: String,
    /// A body handed on from the runtime as a stream (then `body` is empty).
    pub(crate) stream: Option<Box<runtime::Streamed>>,
}

impl Answer {
    pub(crate) fn deny(status: u16, code: &str, detail: &str) -> Answer {
        Answer {
            status,
            content_type: "application/json".into(),
            body: error_body(code, detail),
            verdict: "deny",
            code: code.to_string(),
            stream: None,
        }
    }
    pub(crate) fn json(status: u16, v: Value) -> Answer {
        Answer {
            status,
            content_type: "application/json".into(),
            body: serde_json::to_vec(&v).unwrap_or_default(),
            verdict: "allow",
            code: String::new(),
            stream: None,
        }
    }
    pub(crate) fn from_denial(d: &policy::Denial) -> Answer {
        Answer::deny(403, d.code, &d.detail)
    }
    pub(crate) fn from_http(e: &http::HttpError) -> Answer {
        Answer::deny(e.status, e.code, &e.detail)
    }
    pub(crate) fn from_store(e: &StoreError) -> Answer {
        Answer::deny(500, e.code, &e.detail)
    }
    pub(crate) fn runtime(e: &runtime::RuntimeError) -> Answer {
        Answer::deny(502, "runtime.unavailable", &e.0)
    }

    fn busy() -> Answer {
        Answer::deny(
            409,
            "reset.busy",
            "a reset is waiting for calls under way; try again",
        )
    }
}

impl Proxy {
    /// The read side of the gate for a changing call. In this order: the refusal is
    /// checked (a writer waits, or a writer gave up less than `gate_refuse_max` ago and no
    /// `reset-*` got the gate since), then the read side is taken; the guard sets it free on
    /// every exit, also when the call fails or its connection breaks. So the gate runs empty
    /// and the repeated command gets it.
    pub(crate) fn read_gate(&self) -> Result<std::sync::RwLockReadGuard<'_, ()>, Answer> {
        if self.writers_waiting.load(Ordering::SeqCst) > 0 {
            return Err(Answer::busy());
        }
        {
            let mut until = self
                .refusing_until
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(t) = *until {
                if Instant::now() < t {
                    return Err(Answer::busy());
                }
                *until = None;
            }
        }
        Ok(self.gate.read().unwrap_or_else(|p| p.into_inner()))
    }

    /// The write side of the gate, waited for at most `gate_wait`; otherwise
    /// `409 reset.busy` and nothing changed.
    pub(crate) fn write_gate(&self) -> Result<std::sync::RwLockWriteGuard<'_, ()>, Answer> {
        self.writers_waiting.fetch_add(1, Ordering::SeqCst);
        let deadline = Instant::now() + self.cfg.gate_wait;
        let got = loop {
            match self.gate.try_write() {
                Ok(g) => break Ok(g),
                Err(std::sync::TryLockError::Poisoned(p)) => break Ok(p.into_inner()),
                Err(std::sync::TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        // The refusal begins with the first writer that gives up; a
                        // repetition does not lengthen it.
                        let mut until = self
                            .refusing_until
                            .lock()
                            .unwrap_or_else(|p| p.into_inner());
                        if until.is_none_or(|t| Instant::now() >= t) {
                            *until = Some(Instant::now() + self.cfg.gate_refuse_max);
                        }
                        drop(until);
                        break Err(Answer::deny(
                            409,
                            "reset.busy",
                            "calls are still under way; try again",
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        };
        if got.is_ok() {
            *self
                .refusing_until
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = None;
        }
        self.writers_waiting.fetch_sub(1, Ordering::SeqCst);
        got
    }
}

/// A list of one's own (`ownLists` of `latch.json`): added with `cert-add`, confirmed with
/// `cert-confirm`. Its root here is the one that counts.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CertDoc {
    /// Short name.
    pub name: String,
    /// Address of the list.
    pub url: String,
    /// Registry prefixes.
    pub registries: Vec<String>,
    /// Module prefix.
    pub module_prefix: String,
    /// Package keys (hex).
    pub module_keys: Vec<String>,
    /// SHA-256 of the root document.
    pub root_sha256: String,
    /// Root document, exactly its bytes.
    pub root: String,
    /// Confirmed with `cert-confirm`.
    pub confirmed: bool,
}

/// The entries of `ownLists`.
pub fn certs(latch: &Latch) -> Vec<CertDoc> {
    latch.own_lists.clone()
}

/// The features of the kernel the proxy acts on, from the verified release.
// ASSUMPTION: `ui-in-kernel` enables a kernel serving the UI and `cli-out` the result file;
// asset volumes stay closed until they are decided (no feature of the kernel names them).
pub(crate) fn features_of(names: &[String]) -> Features {
    Features {
        kernel_serves_ui: names.iter().any(|n| n == "ui-in-kernel"),
        cli_out: names.iter().any(|n| n == "cli-out"),
        assets: false,
    }
}

fn invalid(detail: String) -> StoreError {
    StoreError {
        code: "state.invalid",
        detail,
    }
}

impl Proxy {
    /// Opens the proxy: checks the state directory, loads `trust.json`, `latch.json` and
    /// `images.json` (or creates them on the first start) and applies the rules for a
    /// restart: targets versions and `highestTime` never fall while one of the files names
    /// them.
    pub fn open(cfg: Config) -> Result<Arc<Proxy>, StoreError> {
        store::check_mode(&cfg.state_dir, cfg.owner_uid, 0o700)?;
        let builtin =
            TrustedRoot::from_trusted_bytes(&cfg.builtin_org_root).map_err(|e| StoreError {
                code: "state.bad_root",
                detail: e.to_string(),
            })?;
        let now = (cfg.clock)();
        let stored: Option<TrustDoc> = store::read(&cfg.state_dir, TRUST, cfg.owner_uid)?;
        let stored_latch: Option<Latch> = store::read(&cfg.state_dir, LATCH, cfg.owner_uid)?;
        let pulled: PulledFile =
            store::read(&cfg.state_dir, PULLED, cfg.owner_uid)?.unwrap_or(PulledFile {
                format: 1,
                ..PulledFile::default()
            });
        if let Some(m) = stored_latch
            .iter()
            .flat_map(|l| l.mode.iter())
            .find(|m| parse_mode(m).is_none())
        {
            // A state that says `solo` (or anything else) is read strictly: no migration.
            return Err(invalid(format!("latch.json: unknown mode {m:?}")));
        }
        let had_latch = stored_latch.is_some();
        let mut latch = stored_latch.unwrap_or_else(|| first_latch(&cfg));
        latch.avoid_subnets = cfg
            .avoid_subnets
            .iter()
            .map(|n| format!("{}/{}", n.addr, n.len))
            .collect();
        let floor = |name: &str| -> u64 {
            if had_latch {
                latch.targets_version.get(name).copied().unwrap_or(0)
            } else {
                0
            }
        };
        let highest = stored
            .as_ref()
            .and_then(|d| trustcheck::time::parse(&d.highest_time))
            .unwrap_or(0)
            .max(now);
        let mut trust = TrustDoc {
            format: 1,
            highest_time: format_time(highest),
            lists: BTreeMap::new(),
            sha256: String::new(),
        };
        let mut lists = BTreeMap::new();
        let mut root_replaced = false;
        // The list of i3cm-org.
        let stored_org = stored.as_ref().and_then(|d| d.lists.get(ORG_LIST));
        let (org_root, org_doc) = match stored_org {
            Some(l) if l.root_version > builtin.version => {
                let root = TrustedRoot::from_trusted_bytes(l.root.as_bytes())
                    .map_err(|e| invalid(format!("trust.json: root of org: {e}")))?;
                (root, l.clone())
            }
            Some(l) => {
                root_replaced = l.root_version == builtin.version
                    && l.root.as_bytes() != cfg.builtin_org_root.as_slice();
                (
                    builtin.clone(),
                    TrustListDoc {
                        root: String::from_utf8_lossy(&cfg.builtin_org_root).into_owned(),
                        root_version: builtin.version,
                        targets_version: l.targets_version,
                        targets_expires: l.targets_expires.clone(),
                    },
                )
            }
            None => (
                builtin.clone(),
                TrustListDoc {
                    root: String::from_utf8_lossy(&cfg.builtin_org_root).into_owned(),
                    root_version: builtin.version,
                    targets_version: floor(ORG_LIST),
                    targets_expires: format_time(0),
                },
            ),
        };
        lists.insert(
            ORG_LIST.to_string(),
            ListTrust {
                root: org_root,
                targets_version: org_doc.targets_version,
                targets_expires: trustcheck::time::parse(&org_doc.targets_expires).unwrap_or(0),
                module_prefix: None,
            },
        );
        trust.lists.insert(ORG_LIST.to_string(), org_doc);
        // Lists of one's own: from trust.json, or from the confirmed entry in latch.json with
        // the floor recorded there.
        let confirmed: BTreeMap<String, CertDoc> = certs(&latch)
            .into_iter()
            .filter(|c| c.confirmed)
            .map(|c| (c.name.clone(), c))
            .collect();
        let mut own_docs: BTreeMap<String, TrustListDoc> = stored
            .as_ref()
            .map(|d| {
                d.lists
                    .iter()
                    .filter(|(n, _)| n.as_str() != ORG_LIST)
                    .map(|(n, l)| (n.clone(), l.clone()))
                    .collect()
            })
            .unwrap_or_default();
        for (name, c) in &confirmed {
            if !own_docs.contains_key(name) {
                let root = TrustedRoot::from_trusted_bytes(c.root.as_bytes())
                    .map_err(|e| invalid(format!("latch.json: root of {name}: {e}")))?;
                own_docs.insert(
                    name.clone(),
                    TrustListDoc {
                        root: c.root.clone(),
                        root_version: root.version,
                        targets_version: floor(name),
                        targets_expires: format_time(0),
                    },
                );
            }
        }
        for (name, l) in own_docs {
            let root = TrustedRoot::from_trusted_bytes(l.root.as_bytes())
                .map_err(|e| invalid(format!("trust.json: root of {name}: {e}")))?;
            lists.insert(
                name.clone(),
                ListTrust {
                    root,
                    targets_version: l.targets_version,
                    targets_expires: trustcheck::time::parse(&l.targets_expires).unwrap_or(0),
                    module_prefix: confirmed
                        .get(&name)
                        .map(|c| c.module_prefix.clone())
                        .filter(|p| !p.is_empty()),
                },
            );
            trust.lists.insert(name, l);
        }
        // ASSUMPTION: registries, keys and prefixes of a list the proxy no longer trusts are
        // dropped (they would otherwise stay in `trusted-keys`).
        let known = |s: &str| s == ORG_LIST || lists.contains_key(s);
        latch.registries.retain(|r| known(&r.source));
        latch.module_keys.retain(|k| known(&k.source));
        // Tables count only if their list's targets version is not lower than when they were
        // written.
        let valid: BTreeSet<String> = latch
            .targets_version
            .iter()
            .filter(|(name, v)| lists.get(*name).is_some_and(|l| l.targets_version >= **v))
            .map(|(n, _)| n.clone())
            .collect();
        latch.images.retain(|i| valid.contains(&i.source));
        latch.packages.retain(|p| valid.contains(&p.source));
        latch.targets_version.retain(|n, _| valid.contains(n));
        let own_prefixes: Vec<String> = confirmed
            .values()
            .filter(|c| lists.contains_key(&c.name))
            .map(|c| bounded(&c.module_prefix))
            .collect();
        if !valid.contains(ORG_LIST) {
            latch
                .module_prefixes
                .retain(|p| own_prefixes.contains(&bounded(p)));
        }
        store::write(&cfg.state_dir, TRUST, &trust)?;
        store::write(&cfg.state_dir, LATCH, &latch)?;
        store::write(&cfg.state_dir, PULLED, &pulled)?;
        trust.sha256 = store::checksum(&trust)?;
        latch.sha256 = store::checksum(&latch)?;
        let proxy = Arc::new(Proxy {
            cfg,
            inner: Mutex::new(Inner {
                latch,
                trust,
                pulled,
                lists,
                deployments: Vec::new(),
                logs_taken: BTreeSet::new(),
                once_approved: BTreeMap::new(),
                approval_marks: BTreeMap::new(),
                own_self: None,
                latch_unwritten: false,
                probe: None,
                distribution: None,
            }),
            take_lock: Mutex::new(()),
            backup_lock: Mutex::new(()),
            gate: std::sync::RwLock::new(()),
            writers_waiting: AtomicUsize::new(0),
            refusing_until: Mutex::new(None),
            ctl_connections: AtomicUsize::new(0),
            admin_connections: AtomicUsize::new(0),
            halted: AtomicBool::new(false),
            started: now,
        });
        if root_replaced {
            proxy.log_event(
                "list.root_replaced",
                "the stored root of org differs from the built-in one",
            );
        }
        Ok(proxy)
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn write_line(&self, line: &str) {
        // JSON leaves DEL, C1 and the direction marks as they are.
        let line = policy::text::visible_line(line);
        let ok = match self.cfg.log.lock() {
            Ok(mut w) => writeln!(w, "proxy: {line}").and_then(|_| w.flush()).is_ok(),
            Err(_) => false,
        };
        if !ok {
            eprintln!("proxy: {line}");
        }
    }

    /// One line per decision: time, socket, method, path (without query), verdict, code.
    pub(crate) fn log(
        &self,
        socket: &str,
        method: &str,
        path: &str,
        verdict: &str,
        code: &str,
        status: u16,
    ) {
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
        self.write_line(&line.to_string());
    }

    /// An event without a request (start, timer, halt).
    pub(crate) fn log_event(&self, code: &str, detail: &str) {
        let line = json!({
            "t": format_time((self.cfg.clock)()),
            "event": code,
            "detail": detail,
        });
        self.write_line(&line.to_string());
    }

    /// The line on stderr for a change at the admin socket.
    pub(crate) fn log_admin(&self, call: &str) {
        self.write_line(&format!("admin {call}"));
    }

    /// Stops the proxy from answering: memory and disk may disagree.
    pub(crate) fn halt(&self, detail: &str) {
        self.halted.store(true, Ordering::SeqCst);
        self.log_event("state.halted", detail);
    }

    /// Whether the proxy has halted.
    pub fn is_halted(&self) -> bool {
        self.halted.load(Ordering::SeqCst)
    }

    /// The probe of the runtime, reused for a minute; a failure is not cached.
    pub(crate) fn probe(&self) -> Result<Probe, runtime::RuntimeError> {
        let ttl = self.cfg.probe_ttl;
        if let Some(p) = self.lock().probe.filter(|p| p.at.elapsed() < ttl) {
            return Ok(p);
        }
        let v = view::get(&self.cfg.runtime_socket, "/v1.44/version")?;
        // Podman is recognised by the component "Podman Engine" in `/version`; on Podman the
        // fixed UID block per container is used, on Docker never.
        let podman = v["Components"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|c| c["Name"].as_str() == Some("Podman Engine"));
        let block_limit = match self.cfg.block_limit {
            Some(b) => b,
            None => view::get(&self.cfg.runtime_socket, "/v1.44/info")
                .map(|i| block_limit_from_info(&i))
                .unwrap_or(1),
        };
        let p = Probe {
            runtime: if podman {
                RuntimeKind::Podman
            } else {
                RuntimeKind::Docker
            },
            userns_blocks: podman,
            block_limit,
            at: Instant::now(),
        };
        self.lock().probe = Some(p);
        Ok(p)
    }

    /// Drops the held distribution: the controller reads `/info` anew.
    pub(crate) fn forget_distribution(&self) {
        self.lock().distribution = None;
    }

    /// `GET /i3cm/runtime-distribution`: `distribution` and `variant` of `host.distribution`
    /// in `GET /v1.44/libpod/info`, read by the proxy itself (the libpod API stays closed to
    /// the controller). Only on Podman: on Docker `409 runtime.not_podman` without asking the
    /// runtime. Held as long as the probe it was read under and until the controller reads
    /// `/info` again; an unreadable answer is not held.
    pub(crate) fn runtime_distribution(&self) -> Answer {
        use policy::host::{
            distribution_from_libpod, DISTRIBUTION_UNREADABLE, LIBPOD_INFO, NOT_PODMAN,
        };
        let probe = match self.probe() {
            Ok(p) => p,
            Err(e) => return Answer::runtime(&e),
        };
        if probe.runtime != RuntimeKind::Podman {
            return Answer::deny(
                409,
                NOT_PODMAN,
                "the runtime is not Podman; it has no libpod distribution",
            );
        }
        let answer = |d: &policy::host::Distribution| {
            Answer::json(
                200,
                json!({"distribution": d.distribution, "variant": d.variant}),
            )
        };
        if let Some((at, d)) = &self.lock().distribution {
            if *at == probe.at {
                return answer(d);
            }
        }
        let read = view::get(&self.cfg.runtime_socket, LIBPOD_INFO)
            .map_err(|e| e.0)
            .and_then(|v| distribution_from_libpod(&v));
        match read {
            Ok(d) => {
                let a = answer(&d);
                self.lock().distribution = Some((probe.at, d));
                a
            }
            // A runtime that is gone says nothing about its distribution; the probe above may
            // still be held from a minute ago.
            Err(e)
                if std::os::unix::net::UnixStream::connect(&self.cfg.runtime_socket).is_err() =>
            {
                Answer::runtime(&runtime::RuntimeError(format!("GET {LIBPOD_INFO}: {e}")))
            }
            Err(e) => Answer::deny(
                502,
                DISTRIBUTION_UNREADABLE,
                &format!("GET {LIBPOD_INFO}: {e}"),
            ),
        }
    }

    /// `GET /i3cm/runtime-ids`: how many subordinate UIDs and GIDs a Podman can map
    /// (`host.idMappings` of `GET /v1.44/libpod/info`), as two numbers. On Docker
    /// `409 runtime.not_podman` without asking the runtime. Read anew each time.
    pub(crate) fn runtime_ids(&self) -> Answer {
        use policy::host::{subordinate_ids_from_libpod, IDS_UNREADABLE, LIBPOD_INFO, NOT_PODMAN};
        match self.probe() {
            Ok(p) if p.runtime == RuntimeKind::Podman => {}
            Ok(_) => {
                return Answer::deny(
                    409,
                    NOT_PODMAN,
                    "the runtime is not Podman; it has no libpod ID mappings",
                )
            }
            Err(e) => return Answer::runtime(&e),
        }
        match view::get(&self.cfg.runtime_socket, LIBPOD_INFO)
            .map_err(|e| e.0)
            .and_then(|v| subordinate_ids_from_libpod(&v))
        {
            Ok(i) => Answer::json(200, json!({"uids": i.uids, "gids": i.gids})),
            Err(e)
                if std::os::unix::net::UnixStream::connect(&self.cfg.runtime_socket).is_err() =>
            {
                Answer::runtime(&runtime::RuntimeError(format!("GET {LIBPOD_INFO}: {e}")))
            }
            Err(e) => Answer::deny(502, IDS_UNREADABLE, &format!("GET {LIBPOD_INFO}: {e}")),
        }
    }

    /// The policy state from the files, the probe and (optionally) the view of the runtime.
    pub(crate) fn state(
        &self,
        inner: &Inner,
        probe: Probe,
        view: Option<(&RuntimeView, &[Ipv4Net])>,
    ) -> ProxyState {
        let l = &inner.latch;
        let own_prefixes: BTreeMap<String, String> = certs(l)
            .into_iter()
            .filter(|c| c.confirmed && !c.module_prefix.is_empty())
            .map(|c| (bounded(&c.module_prefix), c.name))
            .collect();
        let now = inner.approval_now((self.cfg.clock)());
        let boot = (self.cfg.boot_clock)();
        let person = |p: &PersonDoc| Person {
            tenant: p.tenant.clone(),
            login: p.login.clone(),
        };
        let mut deployments = inner.deployments.clone();
        let mut host_routes = self.cfg.avoid_subnets.clone();
        let instance = InstanceName::new(&l.instance)
            .unwrap_or_else(|_| InstanceName::new("i3cm").expect("default instance name is valid"));
        if let Some((v, subnets)) = view {
            host_routes.extend_from_slice(subnets);
            // Deployments the runtime already knows by their labels (after a restart of the
            // proxy the announcements are read back from the labels).
            let labelled = v
                .containers
                .iter()
                .map(|c| &c.labels)
                .chain(v.volumes.iter().map(|x| &x.labels));
            for labels in labelled {
                if labels.get(LABEL_INSTANCE).map(String::as_str) != Some(instance.as_str()) {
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
            host_id: Some(l.host.clone()).filter(|h| !h.is_empty()),
            modes: l.mode.iter().filter_map(|m| parse_mode(m)).collect(),
            development: l.development,
            ready: l.ready,
            port: l.port,
            http_port: l.http_port,
            https_port: l.https_port,
            public_name: l.public_name.clone(),
            behind_proxy: l.behind_proxy,
            persons: l.persons.iter().map(person).collect(),
            invite_once: l
                .invite_once
                .iter()
                .filter(|o| inner.approval_open(&o.id, &o.at, now, boot))
                .map(|o| Person {
                    tenant: o.tenant.clone(),
                    login: o.login.clone(),
                })
                .collect(),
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
            pulled_digests: inner
                .pulled
                .images
                .iter()
                .map(|p| p.digest.trim_start_matches("sha256:").to_string())
                .collect(),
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
                .filter(|d| inner.approval_open(&d.id, &d.at, now, boot))
                .map(|d| DevPackage {
                    file: d.file.clone(),
                    sha256: d.sha256.clone(),
                })
                .collect(),
            backup_open: l.backup_open.clone(),
            release_images: Some(release_images(l)),
            runtime: probe.runtime,
            userns_blocks: probe.userns_blocks,
            block_limit: probe.block_limit,
            deployments,
            features: features_of(&l.release.features),
            now: (self.cfg.clock)(),
            highest_time: trustcheck::time::parse(&inner.trust.highest_time).unwrap_or(0),
            manifest_facts: None,
        }
    }

    /// Writes changed documents (order: trust.json, latch.json, images.json) and takes them
    /// into memory only when all of them are durable. On a failure the files already
    /// written are written back to the state in memory; if that fails too, the proxy halts.
    pub(crate) fn persist(
        &self,
        inner: &mut Inner,
        trust: Option<TrustDoc>,
        latch: Option<Latch>,
        pulled: Option<PulledFile>,
    ) -> Result<(), Answer> {
        let dir = &self.cfg.state_dir;
        let mut touched: Vec<&str> = Vec::new();
        let mut result = Ok(());
        for name in [TRUST, LATCH, PULLED] {
            let r = match name {
                TRUST => trust.as_ref().map(|d| store::write(dir, name, d)),
                LATCH => latch.as_ref().map(|d| store::write(dir, name, d)),
                _ => pulled.as_ref().map(|d| store::write(dir, name, d)),
            };
            match r {
                None => {}
                Some(Ok(())) => touched.push(name),
                Some(Err(e)) => {
                    // A failure after the rename leaves the new file in place.
                    if e.code == store::WRITE_UNSURE {
                        touched.push(name);
                    }
                    result = Err(e);
                    break;
                }
            }
        }
        if let Err(e) = result {
            for name in touched {
                let back = match name {
                    TRUST => store::write(dir, name, &inner.trust),
                    LATCH => store::write(dir, name, &inner.latch),
                    _ => store::write(dir, name, &inner.pulled),
                };
                if let Err(b) = back {
                    self.halt(&format!(
                        "{name}: {}: rollback failed: {}",
                        e.detail, b.detail
                    ));
                    break;
                }
            }
            return Err(Answer::from_store(&e));
        }
        if let Some(mut t) = trust {
            t.sha256 = store::checksum(&t).unwrap_or_default();
            inner.trust = t;
        }
        if let Some(mut l) = latch {
            l.sha256 = store::checksum(&l).unwrap_or_default();
            // The mark of an approval goes with the approval.
            inner.approval_marks.retain(|id, _| {
                l.invite_once.iter().any(|o| &o.id == id)
                    || l.dev_packages.iter().any(|d| &d.id == id)
            });
            inner.latch = l;
        }
        if let Some(mut p) = pulled {
            p.sha256 = store::checksum(&p).unwrap_or_default();
            inner.pulled = p;
        }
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
        self.persist(&mut inner, Some(trust), None, None)
            .map_err(|a| StoreError {
                code: "state.write",
                detail: String::from_utf8_lossy(&a.body).into_owned(),
            })
    }

    /// Open connections at `proxy.sock` and `proxy-admin.sock`.
    pub fn open_connections(&self) -> (usize, usize) {
        (
            self.ctl_connections.load(Ordering::SeqCst),
            self.admin_connections.load(Ordering::SeqCst),
        )
    }

    /// A copy of the latch.
    pub fn latch(&self) -> Latch {
        self.lock().latch.clone()
    }

    /// A copy of the trust file content.
    pub fn trust(&self) -> TrustDoc {
        self.lock().trust.clone()
    }

    /// A copy of the record of pulled images.
    pub fn pulled(&self) -> PulledFile {
        self.lock().pulled.clone()
    }
}

/// Highest UID block from `GET /info`. A runtime without `name=rootless` in its answer
/// (Podman in rootful mode inside a podman machine; root on the host is refused before) has
/// no subordinate range: its blocks would count in the UIDs of the VM, so the limit is 1
/// (base set and fillers, no deployment) until a test on a real machine shows what holds.
// ASSUMPTION: the size of the subordinate UID range is taken from an ID mapping in the
// answer (`host.idMappings.uidmap` or `IDMappings.UIDMap`, entries above container id 0); if
// the answer names none, the limit is 1 (base set and fillers, no deployment) until the
// pre-test shows where the compatible API names it.
pub fn block_limit_from_info(info: &Value) -> u32 {
    if !policy::host::reports_rootless(info) {
        return 1;
    }
    let maps = [
        &info["host"]["idMappings"]["uidmap"],
        &info["IDMappings"]["UIDMap"],
    ];
    for m in maps {
        let Some(entries) = m.as_array() else {
            continue;
        };
        let total: u64 = entries
            .iter()
            .filter(|e| {
                e["container_id"]
                    .as_u64()
                    .or_else(|| e["ContainerID"].as_u64())
                    .unwrap_or(0)
                    >= 1
            })
            .map(|e| {
                e["size"]
                    .as_u64()
                    .or_else(|| e["Size"].as_u64())
                    .unwrap_or(0)
            })
            .sum();
        let blocks = total / 65_536;
        if blocks >= 1 {
            return (blocks - 1).min(u64::from(u32::MAX)) as u32;
        }
    }
    1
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
        own_lists: vec![],
        host: String::new(),
        release: store::ReleaseDoc::default(),
        releases: vec![],
        backup_open: None,
        backup_closed_up_to: String::new(),
        previous_release: None,
        serial_floor: 0,
        reset: None,
        release_once: vec![],
        rejoin_once: vec![],
        avoid_subnets: vec![],
        sha256: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_limits() {
        let i = json!({"SecurityOptions": ["name=rootless"], "host": {"idMappings": {"uidmap": [
            {"container_id": 0, "host_id": 1000, "size": 1},
            {"container_id": 1, "host_id": 100000, "size": 65536 * 5}
        ]}}});
        assert_eq!(block_limit_from_info(&i), 4);
        assert_eq!(block_limit_from_info(&json!({})), 1);
        let mut rootful = i.clone();
        rootful["SecurityOptions"] = json!(["name=seccomp,profile=default"]);
        assert_eq!(block_limit_from_info(&rootful), 1);
    }

    /// A proxy on a fresh state directory under `/tmp`, without any runtime behind it.
    fn bare_proxy(tag: &str) -> (Arc<Proxy>, PathBuf) {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use trustcheck::testing::{envelope, root_signed, TestKey};
        let dir = PathBuf::from(format!("/tmp/i3cm-gate-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("state")).unwrap();
        std::fs::create_dir_all(dir.join("run")).unwrap();
        std::fs::set_permissions(dir.join("state"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        let uid = std::fs::metadata("/proc/self").unwrap().uid();
        let key = |n: u8| {
            let mut seed = [0x5au8; 32];
            seed[0] = n;
            TestKey::from_seed(seed)
        };
        let (rk, tk) = (key(1), key(2));
        let root = envelope(
            &root_signed(1, "2030-01-01T00:00:00Z", &[&rk], &[&tk]),
            &[&rk],
        );
        let cfg = Config {
            state_dir: dir.join("state"),
            run_dir: dir.join("run"),
            runtime_socket: dir.join("runtime.sock"),
            controller_gid: None,
            controller_uid: uid,
            admin_uid: uid,
            owner_uid: uid,
            builtin_org_root: root,
            builtin_registries: vec!["ghcr.io/i3cm-org/".into()],
            builtin_module_keys: vec![],
            first_start: FirstStart {
                instance: "i3cm".into(),
                mode: vec!["single".into()],
                development: false,
                port: 8090,
                http_port: 80,
                https_port: 443,
                public_name: None,
                behind_proxy: false,
            },
            container: None,
            own_container: "own".into(),
            socket_mount: "/run/i3cm/runtime.sock".into(),
            avoid_subnets: vec![],
            block_limit: Some(16),
            clock: Arc::new(|| 1_796_493_600),
            boot_clock: Arc::new(boot_seconds),
            gate_wait: Duration::from_millis(200),
            gate_runtime_deadline: GATE_RUNTIME_DEADLINE,
            gate_refuse_max: GATE_REFUSE_MAX,
            answer_timeout: ANSWER_TIMEOUT,
            highest_time_interval: Duration::from_secs(3600),
            probe_ttl: PROBE_TTL,
            request_deadline: Duration::from_secs(5),
            max_ctl_connections: 4,
            max_admin_connections: 4,
            log: Arc::new(Mutex::new(Box::new(std::io::sink()))),
        };
        (Proxy::open(cfg).unwrap(), dir)
    }

    /// A line of the log carries no character that moves the cursor; the value stays the same.
    #[test]
    fn a_log_line_moves_no_cursor() {
        struct Sink(Arc<Mutex<Vec<u8>>>);
        impl Write for Sink {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let (proxy, dir) = bare_proxy("logline");
        let seen = Arc::new(Mutex::new(Vec::new()));
        *proxy.cfg.log.lock().unwrap() = Box::new(Sink(seen.clone()));
        let detail = "a\u{1b}[2K\u{9b}1G\u{7f}\u{202e}b\nc";
        proxy.log_event("x.y", detail);
        proxy.log("ctl", "GET", "/v1\u{202e}", "deny", "x.y", 403);
        proxy.log_admin("a\nproxy: b\u{9b}");
        let text = String::from_utf8(seen.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{text:?}");
        for l in &lines {
            assert!(
                !l.contains(|c: char| c.is_control() || c == '\u{202e}'),
                "{l:?}"
            );
        }
        let v: Value = serde_json::from_str(lines[0].strip_prefix("proxy: ").unwrap()).unwrap();
        assert_eq!(v["detail"], detail);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The gate without a window: a thread ends in a panic while it holds the write side.
    /// The poisoned gate still hands out both sides, and a refusal is not left behind.
    #[test]
    fn a_poisoned_gate_still_hands_out_both_sides() {
        let (proxy, dir) = bare_proxy("poison");
        let p = proxy.clone();
        let ended = std::thread::spawn(move || {
            let _w = p.write_gate().ok().unwrap();
            panic!("ends while it holds the write side");
        })
        .join();
        assert!(ended.is_err());
        assert!(proxy.gate.is_poisoned());
        {
            let r = proxy.read_gate();
            assert!(r.is_ok(), "the read side after the panic");
        }
        {
            let w = proxy.write_gate();
            assert!(w.is_ok(), "the write side after the panic");
        }
        let r = proxy.read_gate();
        assert!(r.is_ok(), "the read side after a writer had it again");
        drop(r);
        let _ = std::fs::remove_dir_all(dir);
    }
}

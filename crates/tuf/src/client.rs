//! The client workflow: anchor, root chain, `timestamp`, snapshot, `targets` with delegated
//! roles, target files; then the freshness of the list.

use crate::cache::Cache;
use crate::clock::ClockCheck;
use crate::lists::ListFile;
use crate::transport::{Fetch, FetchError};
use crate::{fail, Error, Result, DAY};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};
use trustcheck::metadata::{
    update_root, verify_file, verify_snapshot, verify_targets, verify_timestamp, MetaInfo,
    VerifiedMeta, VerifiedTargets, MAX_METADATA, MAX_ROOT_CHAIN, MAX_TARGET_FILE,
};
use trustcheck::TrustedRoot;

// `timestamp.json` is small; 64 KiB is the limit before its length is known.
const MAX_TIMESTAMP: u64 = 64 * 1024;

/// Most target files of one list.
// ASSUMPTION: 4096 files and 16 MiB in all (the size of the trust update the proxy takes);
// checked before the first target file is fetched, also before a list is confirmed.
pub const MAX_TARGET_FILES: usize = 4096;
/// Largest sum of the lengths of all target files of one list.
pub const MAX_TARGET_BYTES: u64 = 16 * 1024 * 1024;
/// Time one run of the workflow may take in all.
// ASSUMPTION: five minutes per list; each single fetch gets at most 60 seconds of it.
pub const REFRESH_DEADLINE: Duration = Duration::from_secs(300);
const FETCH_TIMEOUT: Duration = Duration::from_secs(60);

/// A fetcher with an overall deadline.
struct Timed<'a> {
    fetch: &'a dyn Fetch,
    until: Instant,
}

impl Timed<'_> {
    fn get(&self, path: &str, limit: u64) -> std::result::Result<Vec<u8>, FetchError> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(FetchError::Failed(
                "the time for this run of the workflow is used up".into(),
            ));
        }
        self.fetch.get(path, limit, left.min(FETCH_TIMEOUT))
    }
}

/// Which list this is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListKind {
    /// The list of i3cm-org, with the WASM keys built into the image (lowercase hex).
    Org {
        /// Keys from `trust/wasm-keys`.
        wasm_keys: Vec<String>,
    },
    /// A list of one's own, as entered with `add-cert`.
    Own(ListFile),
}

/// What the client needs to know about a list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListConfig {
    /// Short name (`org` for the list of i3cm-org).
    pub short: String,
    /// The root the list is anchored in: built into the image for `org`; the root given to
    /// `add-cert` for a list of one's own.
    pub anchor_root: Vec<u8>,
    /// Kind of list.
    pub kind: ListKind,
}

/// A message for the report, `status` and the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Stable code, e.g. `list.expiring`.
    pub code: &'static str,
    /// What exactly.
    pub detail: String,
}

/// The verified state of a list as the controller uses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedView {
    /// Version and expiry of the root.
    pub root: (u64, i64),
    /// Version and expiry of `timestamp`.
    pub timestamp: (u64, i64),
    /// Version and expiry of the snapshot.
    pub snapshot: (u64, i64),
    /// Version and expiry of `targets`.
    pub targets: (u64, i64),
    /// Version and expiry of each delegated role.
    pub delegated: BTreeMap<String, (u64, i64)>,
    /// Every target file of the list, verified, by target path.
    pub files: BTreeMap<String, Vec<u8>>,
}

impl TrustedView {
    /// The earliest expiry of all roles.
    pub fn earliest_expiry(&self) -> i64 {
        self.delegated
            .values()
            .map(|d| d.1)
            .chain([
                self.root.1,
                self.timestamp.1,
                self.snapshot.1,
                self.targets.1,
            ])
            .min()
            .unwrap_or(i64::MIN)
    }

    /// A public key the list names under `keys/<name>.pub` (e.g. `cosign-1`).
    pub fn key(&self, name: &str) -> Option<&[u8]> {
        self.files
            .get(&format!("keys/{name}.pub"))
            .map(Vec::as_slice)
    }
}

/// The result of one run of the workflow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Short name of the list.
    pub list: String,
    /// The workflow went through and the cache now holds a new trusted state.
    pub updated: bool,
    /// Why it did not, if it did not.
    pub error: Option<Error>,
    /// A role of the trusted state has expired (or there is no trusted state): nothing new
    /// is fetched or installed from this list.
    pub expired: bool,
    /// The host clock is set back: nothing new is fetched.
    pub clock_backwards: bool,
    /// Messages: `list.root_replaced`, `list.expiring`, `list.root_expiring`,
    /// `list.expired`, `clock.backwards`, `list.wasm_key_unknown`, `list.key_unconfirmed`.
    pub reports: Vec<Report>,
    /// The trusted state after the run (new or old), if there is one.
    pub view: Option<TrustedView>,
}

impl Outcome {
    /// Whether new images or packages from this list may be fetched or installed now.
    pub fn may_fetch(&self) -> bool {
        !self.expired && !self.clock_backwards && self.view.is_some()
    }
}

fn fetch_err(path: &str, e: FetchError) -> Error {
    match e {
        // ASSUMPTION: a missing required file and a lost network both leave the list
        // unreachable; only the detail differs.
        FetchError::NotFound => Error {
            code: "list.unreachable",
            detail: format!("{path}: not found"),
        },
        FetchError::TooLarge => Error {
            code: "trust.too_large",
            detail: format!("{path} is larger than allowed"),
        },
        FetchError::Failed(d) => Error {
            code: "list.unreachable",
            detail: format!("{path}: {d}"),
        },
    }
}

/// Version and expiry from the `signed` part of a document that trustcheck already verified.
fn version_expires(bytes: &[u8]) -> Option<(u64, i64)> {
    let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let s = v.get("signed")?;
    Some((
        s.get("version")?.as_u64()?,
        trustcheck::time::parse(s.get("expires")?.as_str()?)?,
    ))
}

/// Versions the trusted state reached; a new state may not go below them.
#[derive(Default)]
struct Floors {
    timestamp: Option<u64>,
    timestamp_snapshot: Option<u64>,
    snapshot_meta: BTreeMap<String, u64>,
    targets: u64,
    delegated: BTreeMap<String, u64>,
}

fn verify_cached_targets(
    root: &TrustedRoot,
    cache: &Cache,
) -> Option<(VerifiedTargets, BTreeMap<String, Vec<u8>>)> {
    let tb = cache.targets.as_ref()?;
    let refs: BTreeMap<String, &[u8]> = cache
        .delegated
        .iter()
        .map(|(k, v)| (k.clone(), v.as_slice()))
        .collect();
    // Expiry is not checked here (`i64::MIN`): the cache only gives floors and the old state.
    match verify_targets(root, tb, &refs, 0, i64::MIN) {
        Ok(t) => Some((t, cache.delegated.clone())),
        Err(_) => verify_targets(root, tb, &BTreeMap::new(), 0, i64::MIN)
            .ok()
            .map(|t| (t, BTreeMap::new())),
    }
}

fn floors(root: &TrustedRoot, cache: &Cache) -> Floors {
    let mut f = Floors::default();
    if let Some(ts) = cache
        .timestamp
        .as_ref()
        .and_then(|b| verify_timestamp(root, b).ok())
    {
        f.timestamp = Some(ts.version);
        f.timestamp_snapshot = ts.meta.get("snapshot.json").map(|m| m.version);
    }
    if let Some(s) = cache
        .snapshot
        .as_ref()
        .and_then(|b| verify_snapshot(root, b).ok())
    {
        f.snapshot_meta = s.meta.iter().map(|(k, v)| (k.clone(), v.version)).collect();
        f.snapshot_meta.insert("snapshot.json".into(), s.version);
    }
    if let Some((t, d)) = verify_cached_targets(root, cache) {
        f.targets = t.version;
        for name in d.keys() {
            if let Some(v) = t.delegated_version(name) {
                f.delegated.insert(name.clone(), v);
            }
        }
    }
    f
}

/// Chooses the anchor: the configured root, or a higher cached root reached from it over the
/// chain. Rewrites `cache.roots` to start at the anchor.
fn anchor(cfg: &ListConfig, cache: &mut Cache, reports: &mut Vec<Report>) -> Result<TrustedRoot> {
    let builtin = TrustedRoot::from_trusted_bytes(&cfg.anchor_root)?;
    let b = builtin.version;
    let highest = cache.roots.keys().next_back().copied();
    let mut root = builtin.clone();
    if let Some(h) = highest {
        if h > b {
            let chain: Option<Vec<&[u8]>> = (b + 1..=h)
                .map(|v| cache.roots.get(&v).map(Vec::as_slice))
                .collect();
            // Expiry is checked after the chain was followed online, not here.
            if let Some(r) = chain.and_then(|c| update_root(&builtin, &c, i64::MIN).ok()) {
                root = r;
            }
        } else if h == b && cache.roots[&h] != cfg.anchor_root {
            reports.push(Report {
                code: "list.root_replaced",
                detail: format!(
                    "list {}: the stored root {h} differs from the built-in one; the built-in root applies",
                    cfg.short
                ),
            });
        }
    }
    let top = root.version;
    cache.roots.retain(|v, _| *v > b && *v <= top);
    cache.roots.insert(b, cfg.anchor_root.clone());
    Ok(root)
}

struct Fetched {
    timestamp: Vec<u8>,
    snapshot: Vec<u8>,
    targets: Vec<u8>,
    delegated: BTreeMap<String, Vec<u8>>,
    files: BTreeMap<String, Vec<u8>>,
}

fn get_meta(
    fetch: &Timed<'_>,
    path: &str,
    info: &MetaInfo,
    cached: Option<&Vec<u8>>,
) -> Result<Vec<u8>> {
    if let Some(c) = cached {
        if version_expires(c).map(|v| v.0) == Some(info.version) && info.check(c, path).is_ok() {
            return Ok(c.clone());
        }
    }
    let limit = info
        .length
        .unwrap_or(MAX_METADATA as u64)
        .min(MAX_METADATA as u64);
    let b = fetch.get(path, limit).map_err(|e| fetch_err(path, e))?;
    info.check(&b, path)?;
    Ok(b)
}

/// The consistent-snapshot name of a target file: its SHA-256 before the file name.
pub fn target_url_path(path: &str, sha256: &[u8; 32]) -> String {
    let hex = trustcheck::hex::encode(sha256);
    match path.rsplit_once('/') {
        Some((dir, base)) => format!("targets/{dir}/{hex}.{base}"),
        None => format!("targets/{hex}.{path}"),
    }
}

fn check_version(what: &str, got: u64, want: u64) -> Result<()> {
    if got == want {
        Ok(())
    } else {
        fail(
            "trust.invalid",
            format!("{what} has version {got}, but {want} is expected"),
        )
    }
}

fn check_not_expired(what: &str, expires: i64, now: i64) -> Result<()> {
    if expires <= now {
        fail("trust.expired", format!("{what} is expired"))
    } else {
        Ok(())
    }
}

fn run(
    cfg: &ListConfig,
    fetch: &Timed<'_>,
    cache: &mut Cache,
    root: &mut TrustedRoot,
    floors: &mut Floors,
    now: i64,
) -> Result<Fetched> {
    // Root chain. Each new root is kept at once, even if a later step fails.
    let start = root.version;
    loop {
        let next = root.version + 1;
        if (next - start) as usize > MAX_ROOT_CHAIN {
            return fail("trust.too_large", "root chain is too long");
        }
        let path = format!("metadata/{next}.root.json");
        match fetch.get(&path, MAX_METADATA as u64) {
            Ok(b) => {
                let r = update_root(root, &[&b], i64::MIN)?;
                // A new key for timestamp or snapshot voids the trusted timestamp and
                // snapshot, and with them their floors (recovery from a compromised key, as
                // the TUF specification describes). The floors of `targets` and of the
                // delegated roles stay: they are kept apart from the snapshot.
                if r.role_public_keys("timestamp") != root.role_public_keys("timestamp")
                    || r.role_public_keys("snapshot") != root.role_public_keys("snapshot")
                {
                    floors.timestamp = None;
                    floors.timestamp_snapshot = None;
                    floors.snapshot_meta.clear();
                    // Deleted from the cache too, so that a run failing later does not
                    // bring the old floors back.
                    cache.timestamp = None;
                    cache.snapshot = None;
                }
                cache.roots.insert(next, b);
                *root = r;
            }
            Err(FetchError::NotFound) => break,
            Err(e) => return Err(fetch_err(&path, e)),
        }
    }
    check_not_expired("the root", root.expires, now)?;

    // Timestamp.
    let path = "metadata/timestamp.json";
    let mut tb = fetch
        .get(path, MAX_TIMESTAMP)
        .map_err(|e| fetch_err(path, e))?;
    let mut ts: VerifiedMeta = verify_timestamp(root, &tb)?;
    if let Some(fv) = floors.timestamp {
        if ts.version < fv {
            return fail(
                "trust.rollback",
                format!("timestamp version {} is lower than {fv}", ts.version),
            );
        }
        if ts.version == fv {
            // Same version: the trusted timestamp stays.
            if let Some(c) = cache.timestamp.as_ref() {
                if let Ok(old) = verify_timestamp(root, c) {
                    tb = c.clone();
                    ts = old;
                }
            }
        }
    }
    let snap_info = ts.meta["snapshot.json"].clone();
    if floors
        .timestamp_snapshot
        .is_some_and(|f| snap_info.version < f)
    {
        return fail(
            "trust.rollback",
            "timestamp names an older snapshot than the trusted one",
        );
    }
    check_not_expired("timestamp", ts.expires, now)?;

    // Snapshot.
    let path = format!("metadata/{}.snapshot.json", snap_info.version);
    let sb = get_meta(fetch, &path, &snap_info, cache.snapshot.as_ref())?;
    let snap = verify_snapshot(root, &sb)?;
    check_version("snapshot", snap.version, snap_info.version)?;
    for (name, v) in &floors.snapshot_meta {
        if name == "snapshot.json" {
            if snap.version < *v {
                return fail("trust.rollback", "snapshot version went backwards");
            }
            continue;
        }
        match snap.meta.get(name) {
            None => return fail("trust.rollback", format!("snapshot no longer names {name}")),
            Some(m) if m.version < *v => {
                return fail(
                    "trust.rollback",
                    format!("snapshot names {name} at version {}, below {v}", m.version),
                )
            }
            _ => {}
        }
    }
    check_not_expired("snapshot", snap.expires, now)?;

    // Targets, first without and then with the delegated roles it names.
    let ti = snap.meta["targets.json"].clone();
    let path = format!("metadata/{}.targets.json", ti.version);
    let targets_b = get_meta(fetch, &path, &ti, cache.targets.as_ref())?;
    let pre = verify_targets(root, &targets_b, &BTreeMap::new(), floors.targets, now)?;
    check_version("targets", pre.version, ti.version)?;
    let mut delegated = BTreeMap::new();
    for role in pre.delegated_roles() {
        let key = format!("{role}.json");
        let Some(mi) = snap.meta.get(&key) else {
            return fail(
                "trust.invalid",
                format!("snapshot does not name the delegated role {role}"),
            );
        };
        let path = format!("metadata/{}.{role}.json", mi.version);
        let b = get_meta(fetch, &path, mi, cache.delegated.get(role))?;
        delegated.insert(role.to_string(), b);
    }
    let refs: BTreeMap<String, &[u8]> = delegated
        .iter()
        .map(|(k, v)| (k.clone(), v.as_slice()))
        .collect();
    let vt = verify_targets(root, &targets_b, &refs, floors.targets, now)?;
    for name in delegated.keys() {
        let got = vt.delegated_version(name).unwrap_or(0);
        check_version(
            &format!("delegated role {name}"),
            got,
            snap.meta[&format!("{name}.json")].version,
        )?;
        if floors.delegated.get(name).is_some_and(|f| got < *f) {
            return fail(
                "trust.rollback",
                format!("delegated role {name} went back to version {got}"),
            );
        }
    }

    // Bounds on number and size before anything is fetched.
    let paths = vt.paths();
    if paths.len() > MAX_TARGET_FILES {
        return fail(
            "trust.too_large",
            format!("the list names {} target files", paths.len()),
        );
    }
    let total: u64 = paths
        .iter()
        .filter_map(|p| vt.lookup(p))
        .map(|i| i.length)
        .fold(0u64, u64::saturating_add);
    if total > MAX_TARGET_BYTES {
        return fail(
            "trust.too_large",
            format!("the target files of the list sum to {total} bytes"),
        );
    }

    // Target files: a cached file with the right hash is reused.
    let mut files = BTreeMap::new();
    for path in paths {
        let info = vt.lookup(&path).expect("path from paths()");
        if info.length > MAX_TARGET_FILE {
            return fail("trust.too_large", format!("{path} is too large"));
        }
        if !crate::cache::is_safe_path(&path) {
            return fail("trust.invalid", format!("invalid target path {path:?}"));
        }
        if let Some(c) = cache.files.get(&path) {
            if verify_file(info, c, &path).is_ok() {
                files.insert(path, c.clone());
                continue;
            }
        }
        let url = target_url_path(&path, &info.sha256);
        let b = fetch
            .get(&url, info.length)
            .map_err(|e| fetch_err(&url, e))?;
        verify_file(info, &b, &path)?;
        files.insert(path, b);
    }
    // ASSUMPTION: a state of the list of i3cm-org without `reserved.json` is not taken over
    // at all, since the proxy would refuse it and the block for module prefixes would vanish.
    if matches!(cfg.kind, ListKind::Org { .. }) && !files.contains_key("reserved.json") {
        return fail(
            "trust.reserved_missing",
            "the list of i3cm-org names no reserved.json",
        );
    }
    Ok(Fetched {
        timestamp: tb,
        snapshot: sb,
        targets: targets_b,
        delegated,
        files,
    })
}

/// Builds the view of the trusted state in `cache`, verifying every document again.
fn view_of(root: &TrustedRoot, cache: &Cache) -> Option<TrustedView> {
    let ts = verify_timestamp(root, cache.timestamp.as_ref()?).ok()?;
    let snap = verify_snapshot(root, cache.snapshot.as_ref()?).ok()?;
    let (vt, delegated) = verify_cached_targets(root, cache)?;
    let mut files = BTreeMap::new();
    for path in vt.paths() {
        let info = vt.lookup(&path)?;
        let b = cache.files.get(&path)?;
        verify_file(info, b, &path).ok()?;
        files.insert(path, b.clone());
    }
    let mut d = BTreeMap::new();
    for (name, b) in &delegated {
        d.insert(name.clone(), version_expires(b)?);
    }
    Some(TrustedView {
        root: (root.version, root.expires),
        timestamp: (ts.version, ts.expires),
        snapshot: (snap.version, snap.expires),
        targets: (vt.version, vt.expires),
        delegated: d,
        files,
    })
}

/// Runs the workflow once for one list and updates `cache`. `clock` comes from
/// [`crate::clock::check`].
///
/// The caller saves the cache after every run, also after a failed one: a new root is kept
/// as soon as it is verified, even if a later step fails. If the new root changed the key of
/// `timestamp` or `snapshot` and the run failed after that, the old state no longer verifies
/// and the list counts as expired until a run succeeds (fail closed).
pub fn refresh(
    cfg: &ListConfig,
    fetch: &dyn Fetch,
    cache: &mut Cache,
    clock: ClockCheck,
) -> Outcome {
    refresh_within(cfg, fetch, cache, clock, REFRESH_DEADLINE)
}

/// [`refresh`] with another overall deadline.
pub fn refresh_within(
    cfg: &ListConfig,
    fetch: &dyn Fetch,
    cache: &mut Cache,
    clock: ClockCheck,
    budget: Duration,
) -> Outcome {
    let timed = Timed {
        fetch,
        until: Instant::now() + budget,
    };
    let now = clock.effective;
    let mut reports = Vec::new();
    let mut out = Outcome {
        list: cfg.short.clone(),
        updated: false,
        error: None,
        expired: true,
        clock_backwards: clock.backwards,
        reports: Vec::new(),
        view: None,
    };
    if clock.backwards {
        reports.push(Report {
            code: "clock.backwards",
            detail: "the host clock lags more than 24 hours behind the highest time seen; set the \
                     clock (or remove clock.json if the highest time itself is wrong)"
                .into(),
        });
    }
    let mut root = match anchor(cfg, cache, &mut reports) {
        Ok(r) => r,
        Err(e) => {
            out.error = Some(e);
            out.reports = reports;
            return out;
        }
    };
    let mut fl = floors(&root, cache);
    // ASSUMPTION: with the clock set back, the client does not go online at all ("nothing is
    // fetched"); the old state is reported as it is.
    let result = if clock.backwards {
        Err(Error {
            code: "clock.backwards",
            detail: "no list is fetched while the clock is set back".into(),
        })
    } else {
        run(cfg, &timed, cache, &mut root, &mut fl, now)
    };
    match result {
        Ok(f) => {
            cache.timestamp = Some(f.timestamp);
            cache.snapshot = Some(f.snapshot);
            cache.targets = Some(f.targets);
            cache.delegated = f.delegated;
            cache.files = f.files;
            cache.last_success = Some(now);
            out.updated = true;
        }
        Err(e) => out.error = Some(e),
    }
    out.view = view_of(&root, cache);
    match &out.view {
        Some(v) if v.earliest_expiry() > now => out.expired = false,
        _ => {
            reports.push(Report {
                code: "list.expired",
                detail: format!(
                    "list {}: a role has expired and no new state could be fetched{}",
                    cfg.short,
                    out.error
                        .as_ref()
                        .map(|e| format!(" ({e})"))
                        .unwrap_or_default()
                ),
            });
        }
    }
    if let Some(v) = &out.view {
        let stale = cache.last_success.is_none_or(|t| now - t >= 3 * DAY);
        let soon = v.targets.1 - now < 7 * DAY || v.snapshot.1 - now < 7 * DAY;
        if !out.expired && (stale || soon) {
            reports.push(Report {
                code: "list.expiring",
                detail: format!(
                    "list {}: {}",
                    cfg.short,
                    if stale {
                        "no successful fetch for 3 days"
                    } else {
                        "targets or snapshot expires in under 7 days"
                    }
                ),
            });
        }
        if v.root.1 - now < 90 * DAY {
            reports.push(Report {
                code: "list.root_expiring",
                detail: format!("list {}: the root expires in under 90 days", cfg.short),
            });
        }
        key_reports(cfg, v, &mut reports);
    }
    out.reports = reports;
    out
}

/// Public keys for packages: the list of i3cm-org only informs (the image carries the keys);
/// a list of one's own counts only with keys confirmed at `add-cert`.
fn key_reports(cfg: &ListConfig, v: &TrustedView, reports: &mut Vec<Report>) {
    let known: BTreeSet<String> = match &cfg.kind {
        ListKind::Org { wasm_keys } => wasm_keys.iter().cloned().collect(),
        // Keys of a list that is not confirmed do not count yet.
        ListKind::Own(l) if l.pending => BTreeSet::new(),
        ListKind::Own(l) => l.module_keys.iter().cloned().collect(),
    };
    for (path, b) in &v.files {
        let is_wasm = path
            .strip_prefix("keys/wasm-")
            .and_then(|r| r.strip_suffix(".pub"))
            .is_some();
        if !is_wasm {
            continue;
        }
        let key = String::from_utf8_lossy(b).trim().to_string();
        if known.contains(&key) {
            continue;
        }
        let code = match cfg.kind {
            ListKind::Org { .. } => "list.wasm_key_unknown",
            // ASSUMPTION: the specification asks for a report without naming a code.
            ListKind::Own(_) => "list.key_unconfirmed",
        };
        reports.push(Report {
            code,
            detail: format!("list {}: {path} is not a trusted key", cfg.short),
        });
    }
}

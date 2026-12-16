//! `proxy.sock`: the controller's calls. Runtime calls go through the policy; the proxy's own
//! operations (`/i3cm/…`) never reach the runtime as such.

use crate::http::{content_length, read_body, Head, HttpError};
use crate::store::{format_time, ImageDoc, PackageDoc, PersonDoc, PulledDoc, TrustListDoc};
use crate::view::{read_view, ViewData};
use crate::{certs, runtime, Answer, Inner, Probe, Proxy, MAX_TAKE_FILE};
use policy::archive::{build_archive, ArchiveTarget, TRUSTED_KEYS};
use policy::names::{
    classify_volume, network_name, volume_name, DeploymentId, NetworkKind, VolumeKind, LABEL_BLOCK,
    LABEL_DEPLOYMENT, LABEL_HOST, LABEL_INSTANCE, LABEL_ROLE,
};
use policy::request::{normalize_path, parse_query, ALLOWED_HEADERS};
use policy::request::{SELF_CONNECT_PATH, TAKE_FILE_PATH};
use policy::role::Role;
use policy::state::{KnownDeployment, ModulePrefix, ProxyState, RuntimeView, ORG_LIST};
use policy::trust::{MAX_TRUST_UPDATE, TRUST_UPDATE_PATH};
use policy::{Forward, OwnOperation, Request};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::BufRead;

/// Own operation of the controller: set "ready" (one way).
pub const READY_PATH: &str = "/i3cm/ready";
/// Own operation of the controller: set the persons (only before "ready").
pub const PERSONS_PATH: &str = "/i3cm/persons";
/// Own operation of the controller: announce a deployment with its UID block.
pub const DEPLOYMENT_PATH: &str = "/i3cm/deployment";
/// Own operation of the controller: read the versions and times of the trusted lists.
pub const TRUST_PATH: &str = "/i3cm/trust";
/// Own operation of the controller: set the id of the host object (once).
pub const HOST_PATH: &str = "/i3cm/host";
/// Own operation of the controller: choose the release whose kernel features apply.
pub const RELEASE_PATH: &str = "/i3cm/release";
/// Own operation of the controller: the id and repo digests of the own image, compared with
/// the verified list of i3cm-org.
pub const SELF_PATH: &str = "/i3cm/self";
/// Own operation of the controller: the check of a create of the base set, without effect.
pub const CHECK_CREATE_PATH: &str = "/i3cm/check-create";
/// Own operation of the controller: `distribution` and `variant` of a Podman in rootful mode,
/// read by the proxy from `GET /v1.44/libpod/info` (the libpod API stays closed otherwise).
pub const RUNTIME_DISTRIBUTION_PATH: &str = "/i3cm/runtime-distribution";
/// Largest number of persons.
pub const MAX_PERSONS: usize = 8;
/// Mount point of the result volume in the proxy's own helper.
const OUT_DIR: &str = "/i3cm/out";
/// Largest JSON body.
const JSON_LIMIT: u64 = policy::spec::MAX_JSON_BODY as u64;

pub(crate) fn parse_strict<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T, Answer> {
    trustcheck::strict::from_slice(body).map_err(|e| Answer::deny(400, "body.invalid", &e))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PersonsBody {
    pub(crate) persons: Vec<PersonDoc>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostBody {
    host: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ReleaseBody {
    set: String,
    /// Drop the previous choice (only for the set chosen now).
    #[serde(default)]
    drop_previous: bool,
    /// Keep the previous choice; the choice displaced now is dropped instead.
    #[serde(default)]
    keep_previous: bool,
}

/// An id of the host object: `[A-Za-z0-9._-]`, 1 to 64 characters.
// ASSUMPTION: the form of the host id is not fixed; it must be a plain label value.
fn is_host_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeploymentBody {
    id: String,
    block: u32,
}

pub(crate) fn valid_persons(p: &[PersonDoc]) -> bool {
    p.iter().all(|x| {
        policy::names::is_simple_name(&x.tenant) && policy::names::is_simple_name(&x.login)
    })
}

fn headers_of(head: &Head) -> Vec<(&str, &str)> {
    head.headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect()
}

/// Checks that cost nothing: headers, query syntax and the path, before any body byte is read
/// and before the runtime is asked.
fn precheck(head: &Head) -> Result<(), Answer> {
    for (name, _) in &head.headers {
        let lower = name.to_ascii_lowercase();
        if lower == "x-registry-auth" || lower == "x-registry-config" {
            return Err(Answer::deny(
                403,
                "header.registry_auth",
                "registry credentials are never forwarded",
            ));
        }
        if !ALLOWED_HEADERS.contains(&lower.as_str()) {
            return Err(Answer::deny(
                403,
                "header.not_allowed",
                &format!("header {name} is not allowed"),
            ));
        }
    }
    let query = head.target.split_once('?').map(|(_, q)| q);
    parse_query(query).map_err(|d| Answer::from_denial(&d))?;
    Ok(())
}

fn body(
    head: &Head,
    reader: &mut impl BufRead,
    limit: u64,
    required: bool,
) -> Result<Vec<u8>, HttpError> {
    content_length(head, limit, required).and_then(|n| read_body(reader, n))
}

/// The one regular file of a tar archive (directories skipped): `Ok(None)` for no file,
/// `Err` for more than one, another kind, or a file above `max`.
fn single_file(tar: &[u8], max: usize) -> Result<Option<Vec<u8>>, ()> {
    let mut pos = 0;
    let mut found: Option<Vec<u8>> = None;
    while pos + 512 <= tar.len() {
        let h = &tar[pos..pos + 512];
        if h.iter().all(|&c| c == 0) {
            break;
        }
        let size_field = std::str::from_utf8(&h[124..136]).map_err(|_| ())?;
        let size =
            usize::from_str_radix(size_field.trim_matches(['\0', ' ']), 8).map_err(|_| ())?;
        let start = pos + 512;
        let end = start.checked_add(size).ok_or(())?;
        if end > tar.len() {
            return Err(());
        }
        match h[156] {
            b'5' => {}
            b'0' | 0 => {
                if found.is_some() || size > max {
                    return Err(());
                }
                found = Some(tar[start..end].to_vec());
            }
            _ => return Err(()),
        }
        pos = start + size.div_ceil(512) * 512;
    }
    Ok(found)
}

/// Name and content of the one entry of an archive the policy rebuilt.
fn archive_entry(tar: &[u8]) -> Option<(String, Vec<u8>)> {
    let h = tar.get(..512)?;
    let name_end = h[..100].iter().position(|&c| c == 0).unwrap_or(100);
    let name = std::str::from_utf8(&h[..name_end]).ok()?.to_string();
    let content = single_file(tar, usize::MAX).ok()??;
    Some((name, content))
}

/// Content of `trusted-keys`: for the kernel (`pkg`) only keys of lists of one's own, for a
/// drone all keys, those of i3cm-org first; each key as a comment `# <short name>` and a key
/// line. Keys of lists the proxy no longer trusts are left out.
fn trusted_keys(inner: &Inner, for_kernel: bool) -> Vec<u8> {
    let mut out = String::new();
    let mut ordered: Vec<_> = inner
        .latch
        .module_keys
        .iter()
        .filter(|k| !for_kernel || k.source != ORG_LIST)
        .filter(|k| k.source == ORG_LIST || inner.lists.contains_key(&k.source))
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

/// Keeps only objects with the instance label in a list answer.
fn filter_list(state: &ProxyState, body: &[u8]) -> Option<Vec<u8>> {
    let mut v: Value = serde_json::from_slice(body).ok()?;
    let keep = |o: &Value| o["Labels"][LABEL_INSTANCE].as_str() == Some(state.instance.as_str());
    if let Some(a) = v.as_array_mut() {
        a.retain(keep);
    } else {
        v.get_mut("Volumes")?.as_array_mut()?.retain(keep);
    }
    serde_json::to_vec(&v).ok()
}

/// `sha256:<hex>` named in an image reference (pull or delete target).
/// An answer of the runtime, whole or as a stream.
enum Reply {
    Whole(runtime::Response),
    Stream(runtime::Streamed),
}

impl Reply {
    fn status(&self) -> u16 {
        match self {
            Reply::Whole(r) => r.status,
            Reply::Stream(s) => s.status,
        }
    }
}

/// Answers the proxy holds in memory to check them: lists and `inspect` (`…/json`), `info`,
/// `top`.
fn is_checked_answer(method: &str, path: &str) -> bool {
    method == "GET"
        && (path.ends_with("/json")
            || path.ends_with("/info")
            || path.ends_with("/top")
            || is_object_inspect(method, path))
}

/// `GET /networks/{id}` or `GET /volumes/{name}`: inspect of an object the proxy filters by
/// the label of the instance.
fn is_object_inspect(method: &str, path: &str) -> bool {
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    method == "GET" && matches!(segs.as_slice(), [_, "networks" | "volumes", id] if !id.is_empty())
}

/// Whether one of the repo digests of the own image is an image of `i3cm-start` in the
/// verified list of i3cm-org: `yes`, `no`, or `unverifiable` (no repo digests, or no list
/// verified yet).
// ASSUMPTION: an entry counts only if its canonical name ends in `/i3cm-start` and its source
// is the list of i3cm-org.
pub(crate) fn listed(repo_digests: &[String], images: &[ImageDoc], verified: bool) -> &'static str {
    if repo_digests.is_empty() || !verified {
        return "unverifiable";
    }
    let hit = repo_digests.iter().any(|rd| {
        let Some((name, digest)) = rd.split_once('@') else {
            return false;
        };
        let Ok(name) = policy::image::canonical_name(name) else {
            return false;
        };
        images.iter().any(|i| {
            i.source == ORG_LIST
                && i.name == name
                && i.name.ends_with("/i3cm-start")
                && i.digests.iter().any(|d| d == digest)
        })
    });
    if hit {
        "yes"
    } else {
        "no"
    }
}

/// Whether the own container comes back on its own: `RestartPolicy: always`, or a unit of
/// the service manager runs it.
// ASSUMPTION: a unit is recognised by the label Podman sets on a container run from a unit
// (`PODMAN_SYSTEMD_UNIT`); Docker has no such mark.
pub(crate) fn durable(me: &Value) -> bool {
    me["HostConfig"]["RestartPolicy"]["Name"].as_str() == Some("always")
        || me["Config"]["Labels"]["PODMAN_SYSTEMD_UNIT"]
            .as_str()
            .is_some_and(|u| !u.is_empty())
}

/// Whether the own container runs with the hardening of the documented command: read-only
/// root, every capability dropped but `SETUID` and `SETGID`, `no-new-privileges`, not
/// privileged.
pub(crate) fn hardened(me: &Value) -> bool {
    let hc = &me["HostConfig"];
    let strings = |v: &Value| -> Vec<String> {
        v.as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str())
            .map(|x| x.trim_start_matches("CAP_").to_ascii_uppercase())
            .collect()
    };
    let dropped_all = strings(&hc["CapDrop"]).iter().any(|c| c == "ALL");
    let added_ok = strings(&hc["CapAdd"])
        .iter()
        .all(|c| c == "SETUID" || c == "SETGID");
    let nnp = hc["SecurityOpt"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| x.as_str())
        .any(|o| {
            o == "no-new-privileges"
                || o == "no-new-privileges:true"
                || o == "no-new-privileges=true"
        });
    hc["ReadonlyRootfs"] == true && hc["Privileged"] != true && dropped_all && added_ok && nnp
}

fn digest_in(text: &str) -> Option<String> {
    let i = text.find("sha256:")?;
    let hex = text.get(i + 7..i + 7 + 64)?;
    trustcheck::hex::is_lower_hex(hex, 64).then(|| format!("sha256:{hex}"))
}

impl Proxy {
    /// Writes latch.json again when a former write failed after a backup was closed.
    fn write_latch_again(&self) {
        let mut inner = self.lock();
        if inner.latch_unwritten {
            let latch = inner.latch.clone();
            if self.persist(&mut inner, None, Some(latch), None).is_ok() {
                inner.latch_unwritten = false;
            }
        }
    }
}

/// Longest `t` of a stop in the window of a reset, seconds.
pub const WINDOW_MAX_STOP: u64 = 10;

/// The answer to every changing call while a reset-state is begun.
fn window_answer() -> Answer {
    Answer::deny(
        409,
        "reset.in_progress",
        "a reset-state is begun; only reading calls and stop pass until it ends",
    )
}

impl Proxy {
    /// The window of a begun reset-state: only `GET` and `stop` of a container (the policy
    /// admits only containers of this instance; never the own container) pass.
    fn window(&self, head: &Head) -> Option<Answer> {
        if self.lock().latch.reset.is_none() || head.method == "GET" {
            return None;
        }
        let path = head.path();
        if head.method == "POST" {
            if let Ok(segs) = normalize_path(path) {
                // In the window a stop is taken only with `t` of at most 10 s, or without `t`
                // (the runtime's own 10 s then, the templates set no StopTimeout): every
                // holder of the gate is done within the wait of reset-abort and reset-done.
                // Judged on the decoded query, as the policy and the runtime read it: no key,
                // or exactly `t` with one to four digits (the reading of the policy); a query
                // the policy refuses never passes.
                let short =
                    parse_query(head.target.split_once('?').map(|(_, q)| q)).is_ok_and(|q| {
                        q.iter().all(|(k, v)| {
                            k == "t"
                                && policy::request::stop_grace(v)
                                    .is_some_and(|t| t <= WINDOW_MAX_STOP)
                        })
                    });
                if path.starts_with("/v1.44/")
                    && segs.len() == 3
                    && segs[0] == "containers"
                    && segs[2] == "stop"
                    && !self.cfg.own_container.starts_with(segs[1].as_str())
                    && short
                {
                    return None;
                }
            }
        }
        Some(window_answer())
    }

    /// Runs a call that may change something under the read side of the gate, after its
    /// body is read: the window is checked again there, and `reset-state` (which takes the
    /// write side) waits for calls already past the check. Reading calls pass as they are.
    fn gated(&self, head: &Head, f: impl FnOnce() -> Answer) -> Answer {
        if head.method == "GET" {
            return f();
        }
        let _gate = match self.read_gate() {
            Ok(g) => g,
            Err(a) => return a,
        };
        if let Some(a) = self.window(head) {
            return a;
        }
        f()
    }

    pub(crate) fn handle_ctl(&self, head: &Head, reader: &mut impl BufRead) -> Answer {
        let path = head.path();
        if path == "/admin" || path.starts_with("/admin/") {
            return Answer::deny(
                403,
                "endpoint.not_allowed",
                "admin commands are not served here",
            );
        }
        if let Err(a) = precheck(head) {
            return a;
        }
        if let Some(a) = self.window(head) {
            return a;
        }
        self.write_latch_again();
        match path {
            TRUST_PATH => match body(head, reader, JSON_LIMIT, false) {
                Ok(b) if b.is_empty() && head.method == "GET" && !head.target.contains('?') => {
                    self.trust_state()
                }
                Ok(_) => Answer::deny(
                    403,
                    "endpoint.not_allowed",
                    "the trust state is read with GET, without query or body",
                ),
                Err(e) => Answer::from_http(&e),
            },
            SELF_PATH => match body(head, reader, JSON_LIMIT, false) {
                Ok(b) if b.is_empty() && head.method == "GET" && !head.target.contains('?') => {
                    self.own_image()
                }
                Ok(_) => Answer::deny(
                    403,
                    "endpoint.not_allowed",
                    "the own image is read with GET, without query or body",
                ),
                Err(e) => Answer::from_http(&e),
            },
            RUNTIME_DISTRIBUTION_PATH => match body(head, reader, JSON_LIMIT, false) {
                Ok(b) if b.is_empty() && head.method == "GET" && !head.target.contains('?') => {
                    self.runtime_distribution()
                }
                Ok(_) => Answer::deny(
                    403,
                    "endpoint.not_allowed",
                    "the distribution is read with GET, without query or body",
                ),
                Err(e) => Answer::from_http(&e),
            },
            READY_PATH | PERSONS_PATH | DEPLOYMENT_PATH | HOST_PATH | RELEASE_PATH => {
                match body(head, reader, JSON_LIMIT, false) {
                    Ok(b) => self.gated(head, || self.controller_state_call(head, &b)),
                    Err(e) => Answer::from_http(&e),
                }
            }
            TRUST_UPDATE_PATH => match body(head, reader, MAX_TRUST_UPDATE as u64, true) {
                Ok(b) => self.gated(head, || self.trust_update(head, &b)),
                Err(mut e) => {
                    if e.status == 413 {
                        e.code = "trust.too_large";
                    }
                    Answer::from_http(&e)
                }
            },
            CHECK_CREATE_PATH => match body(head, reader, JSON_LIMIT, false) {
                Ok(b) => self.gated(head, || self.check_create(head, &b)),
                Err(e) => Answer::from_http(&e),
            },
            SELF_CONNECT_PATH | TAKE_FILE_PATH => match body(head, reader, JSON_LIMIT, false) {
                Ok(b) => self.gated(head, || self.policy_call(head, &b, None)),
                Err(e) => Answer::from_http(&e),
            },
            _ => {
                let segs = match normalize_path(path) {
                    Ok(s) => s,
                    Err(d) => return Answer::from_denial(&d),
                };
                if head.method == "PUT"
                    && segs.len() == 3
                    && segs[0] == "containers"
                    && segs[2] == "archive"
                {
                    // Decide the target before buffering a large archive.
                    let data = match read_view(&self.cfg.runtime_socket) {
                        Ok(d) => d,
                        Err(e) => return Answer::runtime(&e),
                    };
                    let limit = match self.archive_limit(&data.view, &segs[1]) {
                        Ok(l) => l,
                        Err(a) => return a,
                    };
                    match body(head, reader, limit, true) {
                        Ok(b) => self.gated(head, || self.policy_call(head, &b, Some(data))),
                        Err(e) => Answer::from_http(&e),
                    }
                } else {
                    match body(head, reader, JSON_LIMIT, false) {
                        Ok(b) => self.gated(head, || self.policy_call(head, &b, None)),
                        Err(e) => Answer::from_http(&e),
                    }
                }
            }
        }
    }

    /// The body limit of an archive for a container: only never started `pkg`, `secret` and
    /// `db-cli` helpers of this instance take archives.
    fn archive_limit(&self, view: &RuntimeView, id: &str) -> Result<u64, Answer> {
        let instance = self.lock().latch.instance.clone();
        let Some(c) = view
            .container(id)
            .filter(|c| c.labels.get(LABEL_INSTANCE) == Some(&instance))
        else {
            return Err(Answer::deny(
                403,
                "container.foreign",
                "container does not belong to this instance",
            ));
        };
        let target = match (c.role(), c.deployment()) {
            (Some(Role::Pkg), Some("basis")) => ArchiveTarget::Pkg,
            (Some(Role::Secret), Some("basis")) => ArchiveTarget::BasisSecret,
            (Some(Role::Secret), Some(_)) => ArchiveTarget::DeploymentSecret,
            (Some(Role::DbCli), Some("basis")) => ArchiveTarget::BackupManifest,
            _ => {
                return Err(Answer::deny(
                    403,
                    "archive.role",
                    "archives go only into secret, pkg and db-cli helpers",
                ))
            }
        };
        if !c.never_started {
            return Err(Answer::deny(
                403,
                "archive.started",
                "the helper must never have been started",
            ));
        }
        Ok(target.max_archive())
    }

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
                // "ready" never ends a begun reset-state (the window refuses it anyway).
                if inner.latch.reset.is_some() {
                    return window_answer();
                }
                if !inner.latch.ready {
                    let mut latch = inner.latch.clone();
                    latch.ready = true;
                    if let Err(a) = self.persist(&mut inner, None, Some(latch), None) {
                        return a;
                    }
                }
                Answer::json(200, json!({"ready": true}))
            }
            PERSONS_PATH => {
                let b: PersonsBody = match parse_strict(body) {
                    Ok(b) => b,
                    Err(a) => return a,
                };
                if !valid_persons(&b.persons) || b.persons.len() > MAX_PERSONS {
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
                let n = b.persons.len();
                let mut latch = inner.latch.clone();
                latch.persons = b.persons;
                match self.persist(&mut inner, None, Some(latch), None) {
                    Ok(()) => Answer::json(200, json!({ "persons": n })),
                    Err(a) => a,
                }
            }
            HOST_PATH => self.set_host(body),
            RELEASE_PATH => self.choose_release(body),
            _ => self.announce_deployment(body),
        }
    }

    /// `GET /i3cm/trust`: versions and times only; no documents, keys or tables.
    fn trust_state(&self) -> Answer {
        let inner = self.lock();
        let lists: serde_json::Map<String, Value> = inner
            .lists
            .iter()
            .map(|(name, l)| {
                (
                    name.clone(),
                    json!({
                        "rootVersion": l.root.version,
                        "targetsVersion": l.targets_version,
                        "targetsExpires": format_time(l.targets_expires),
                    }),
                )
            })
            .collect();
        // The choice and the previous choice: set, serial, features and images, as the state
        // holds them; the controller renders only from these.
        let brief = |r: &crate::store::ReleaseDoc| {
            (!r.set.is_empty()).then(|| {
                json!({"set": r.set, "serial": r.serial, "features": r.features,
                       "images": r.images, "versions": r.versions})
            })
        };
        Answer::json(
            200,
            json!({
                "highestTime": inner.trust.highest_time,
                "lists": lists,
                "serialFloor": inner.latch.effective_floor(),
                "release": brief(&inner.latch.release),
                "previousRelease": inner.latch.previous_release.as_ref().and_then(brief),
            }),
        )
    }

    /// `GET /i3cm/self`: reads the own container and its image (built-in calls, outside the
    /// label filter) and compares the repo digests with the verified list of i3cm-org.
    fn own_image(&self) -> Answer {
        // `ready` and `reset` are told also when the own container is not identified: the
        // controller checks a begun reset-state with them.
        let (ready, reset) = {
            let inner = self.lock();
            (
                inner.latch.ready,
                inner.latch.reset.as_ref().map(|r| r.id.clone()),
            )
        };
        let with_state = |mut a: Answer| {
            if let Ok(mut v) = serde_json::from_slice::<Value>(&a.body) {
                v["ready"] = json!(ready);
                v["reset"] = json!(reset);
                a.body = serde_json::to_vec(&v).unwrap_or_default();
            }
            a
        };
        // The runtime is asked once per process; a failure to read is asked again.
        let cached = self.lock().own_self.clone();
        let own = match cached {
            Some(o) => o,
            None => match self.read_own_self() {
                Ok(o) => {
                    self.lock().own_self = Some(o.clone());
                    o
                }
                Err(a) => return with_state(a),
            },
        };
        let Ok(own) = own else {
            return with_state(Answer::deny(
                403,
                "self.not_self",
                "the own container is not identified",
            ));
        };
        let inner = self.lock();
        let verified = inner
            .latch
            .targets_version
            .get(ORG_LIST)
            .copied()
            .unwrap_or(0)
            > 0;
        let listed = listed(&own.repo_digests, &inner.latch.images, verified);
        Answer::json(
            200,
            json!({
                "ready": ready,
                "reset": reset,
                "imageId": own.image_id,
                "repoDigests": own.repo_digests,
                "listed": listed,
                "version": env!("CARGO_PKG_VERSION"),
                "durable": own.durable,
                "hardened": own.hardened,
            }),
        )
    }

    /// Reads the own container and its image from the runtime: `Ok(Err(()))` for a container
    /// that is not the own one (no socket mount, no image id with a digest).
    fn read_own_self(&self) -> Result<Result<crate::OwnSelf, ()>, Answer> {
        let target = format!("/v1.44/containers/{}/json", self.cfg.own_container);
        let me = crate::view::get(&self.cfg.runtime_socket, &target)
            .map_err(|e| Answer::deny(502, "self.inspect", &e.0))?;
        let holds_socket = me["Mounts"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|m| m["Destination"].as_str() == Some(self.cfg.socket_mount.as_str()));
        let Some(image_id) = me["Image"]
            .as_str()
            .filter(|i| holds_socket && digest_in(i).as_deref() == Some(*i))
        else {
            return Ok(Err(()));
        };
        let image = crate::view::get(
            &self.cfg.runtime_socket,
            &format!("/v1.44/images/{image_id}/json"),
        )
        .map_err(|e| Answer::deny(502, "self.inspect", &e.0))?;
        let repo_digests: Vec<String> = image["RepoDigests"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|d| d.as_str().map(str::to_string))
            .collect();
        Ok(Ok(crate::OwnSelf {
            image_id: image_id.to_string(),
            repo_digests,
            durable: durable(&me),
            hardened: hardened(&me),
        }))
    }

    /// `POST /i3cm/host`: once, while the field is empty.
    fn set_host(&self, body: &[u8]) -> Answer {
        let b: HostBody = match parse_strict(body) {
            Ok(b) => b,
            Err(a) => return a,
        };
        if !is_host_id(&b.host) {
            return Answer::deny(403, "host.invalid", "invalid host id");
        }
        let mut inner = self.lock();
        if !inner.latch.host.is_empty() {
            return Answer::deny(
                403,
                "host.set",
                "the host id is set; only reset-state clears it",
            );
        }
        let mut latch = inner.latch.clone();
        latch.host = b.host.clone();
        match self.persist(&mut inner, None, Some(latch), None) {
            Ok(()) => Answer::json(200, json!({"host": b.host})),
            Err(a) => a,
        }
    }

    /// `POST /i3cm/release`: the features come from the release target the proxy verified
    /// itself; the serial never falls.
    fn choose_release(&self, body: &[u8]) -> Answer {
        let b: ReleaseBody = match parse_strict(body) {
            Ok(b) => b,
            Err(a) => return a,
        };
        if b.keep_previous && b.drop_previous {
            return Answer::deny(
                400,
                "body.invalid",
                "keepPrevious and dropPrevious exclude each other",
            );
        }
        // Whether something of the instance is created is read from the runtime only when
        // the rule needs it, and never while the state lock is held; the decision is then
        // taken again with the answer.
        let mut created = None;
        loop {
            match self.choose_release_with(&b, created) {
                Ok(a) => return a,
                Err(NeedsView) => match self.instance_view() {
                    Ok(v) => created = Some(v.created(&self.instance_name())),
                    Err(a) => return a,
                },
            }
        }
    }

    fn choose_release_with(
        &self,
        b: &ReleaseBody,
        created: Option<bool>,
    ) -> Result<Answer, NeedsView> {
        let mut inner = self.lock();
        let current = inner.latch.release.clone();
        let answer = |d: &crate::store::ReleaseDoc| {
            Answer::json(
                200,
                json!({"set": d.set, "serial": d.serial, "features": d.features}),
            )
        };
        // dropPrevious with the set of the existing choice is decided at the state, before
        // the table of the list: it holds also when the list has raised, withdrawn or struck
        // the set meanwhile, and the answer names the choice.
        if b.drop_previous && !current.set.is_empty() && current.set == b.set {
            if inner.latch.previous_release.is_some() {
                let mut latch = inner.latch.clone();
                latch.previous_release = None;
                if let Err(a) = self.persist(&mut inner, None, Some(latch), None) {
                    return Ok(a);
                }
            }
            return Ok(answer(&current));
        }
        let listed = inner
            .latch
            .releases
            .iter()
            .find(|r| r.set == b.set)
            .cloned();
        // The set of the existing choice that the list struck or withdrew: decided at the
        // state, 200 with the choice and no change (it stays in use).
        if !current.set.is_empty()
            && current.set == b.set
            && listed.as_ref().is_none_or(|r| r.withdrawn)
        {
            return Ok(answer(&current));
        }
        let Some(r) = listed else {
            return Ok(Answer::deny(
                403,
                "release.unknown",
                "the verified list of i3cm-org names no such release",
            ));
        };
        if r.withdrawn {
            return Ok(Answer::deny(
                403,
                "release.withdrawn",
                "the release is withdrawn",
            ));
        }
        // The existing choice itself (same set, same serial): only dropPrevious acts, and an
        // empty images (from an earlier build) is filled once; keepPrevious has no effect.
        if !current.set.is_empty() && current.set == r.set && current.serial == r.serial {
            let mut latch = inner.latch.clone();
            let mut changed = false;
            if b.drop_previous && latch.previous_release.is_some() {
                latch.previous_release = None;
                changed = true;
            }
            if latch.release.images.is_empty() && !r.images.is_empty() {
                latch.release.images = r.images.clone();
                changed = true;
            }
            // The versions (state of an earlier build) are filled only from the same set,
            // serial and digests.
            if latch.release.versions.is_empty()
                && !r.versions.is_empty()
                && latch.release.images == r.images
            {
                latch.release.versions = r.versions.clone();
                changed = true;
            }
            if changed {
                if let Err(a) = self.persist(&mut inner, None, Some(latch), None) {
                    return Ok(a);
                }
            }
            return Ok(answer(&current));
        }
        if b.drop_previous && current.set != r.set {
            return Ok(Answer::deny(
                403,
                "release.drop_other",
                "the previous choice is dropped only together with the set chosen now",
            ));
        }
        // After "ready" every other choice (another set, or the same with a higher serial)
        // needs an approval of the person; the admin call that gives it is not built yet,
        // so none exists. With no choice yet, the first one is taken once.
        if inner.latch.ready && !current.set.is_empty() {
            return Ok(Answer::deny(
                403,
                "release.not_approved",
                "after ready another release is chosen only with an approval",
            ));
        }
        // The first choice after ready is taken without an approval only if it is the one
        // the shared rule gives for the own version (the controller chooses by the same).
        if inner.latch.ready {
            let candidates: Vec<policy::release::Candidate> = inner
                .latch
                .releases
                .iter()
                .map(|t| policy::release::Candidate {
                    set: &t.set,
                    serial: t.serial,
                    withdrawn: t.withdrawn,
                    start: t.start.as_ref().map(|s| (s.min.as_str(), s.max.as_str())),
                })
                .collect();
            if policy::release::choose(&candidates, env!("CARGO_PKG_VERSION")) != Some(&r.set) {
                return Ok(Answer::deny(
                    403,
                    "release.not_approved",
                    "the first choice after ready is only the release the list gives for this version",
                ));
            }
        }
        // Before ready, what is created fixes the choice: another set or a higher serial is
        // refused while a base container or a data volume of the instance exists. With an
        // empty choice the first one is always taken (there is nothing to compare with).
        if !inner.latch.ready && !current.set.is_empty() {
            match created {
                None => return Err(NeedsView),
                Some(true) => {
                    return Ok(Answer::deny(
                        409,
                        "release.fixed",
                        "before ready the choice stays while objects of the instance exist",
                    ))
                }
                Some(false) => {}
            }
        }
        // The serial never falls below the bound in effect: the serial of the choice, or
        // after a reset-state emptied it, the bound kept in `serialFloor`.
        if r.serial < inner.latch.effective_floor()
            || (r.serial == current.serial && !current.set.is_empty() && current.set != r.set)
        {
            return Ok(Answer::deny(
                403,
                "release.stale",
                "the serial of the release is lower than the current one, or taken by another set",
            ));
        }
        let had_out = crate::features_of(&inner.latch.release.features).cli_out;
        let mut latch = inner.latch.clone();
        let chosen = crate::store::ReleaseDoc {
            set: r.set.clone(),
            serial: r.serial,
            features: r.features.clone(),
            images: r.images.clone(),
            versions: r.versions.clone(),
        };
        if b.drop_previous {
            latch.previous_release = None;
        } else if inner.latch.ready && r.serial > current.serial && !current.set.is_empty() {
            // After ready, a higher serial pushes the choice so far to the previous one; with
            // keepPrevious an existing previous one stays and the displaced choice goes
            // (without a previous one the switch has no effect). Before ready a displaced
            // choice never becomes the previous one: nothing was created with it.
            if !(b.keep_previous && latch.previous_release.is_some()) {
                latch.previous_release = Some(current);
            }
        }
        latch.release = chosen.clone();
        if let Err(a) = self.persist(&mut inner, None, Some(latch), None) {
            return Ok(a);
        }
        drop(inner);
        // The result volume exists only with the feature; it appears when the feature does.
        if !had_out && crate::features_of(&r.features).cli_out {
            self.renew_out_volume_at_start();
        }
        Ok(answer(&chosen))
    }

    fn announce_deployment(&self, body: &[u8]) -> Answer {
        let b: DeploymentBody = match parse_strict(body) {
            Ok(b) => b,
            Err(a) => return a,
        };
        let Some(id) = DeploymentId::new(&b.id) else {
            return Answer::deny(403, "deployment.invalid", "invalid deployment id");
        };
        let probe = match self.probe() {
            Ok(p) => p,
            Err(e) => return Answer::runtime(&e),
        };
        if b.block < policy::create::FIRST_DEPLOYMENT_BLOCK || b.block > probe.block_limit {
            return Answer::deny(403, "block.out_of_range", "block out of range");
        }
        let data = match read_view(&self.cfg.runtime_socket) {
            Ok(v) => v,
            Err(e) => return Answer::runtime(&e),
        };
        let mut inner = self.lock();
        let instance = inner.latch.instance.clone();
        let labels = data
            .view
            .containers
            .iter()
            .map(|c| &c.labels)
            .chain(data.view.volumes.iter().map(|v| &v.labels));
        let mut clash = false;
        for l in labels {
            let block = l
                .get(LABEL_BLOCK)
                .and_then(|x| policy::names::parse_block(x));
            let mine =
                l.get(LABEL_INSTANCE) == Some(&instance) && l.get(LABEL_DEPLOYMENT) == Some(&b.id);
            // The block carried by any other deployment of any instance, or this deployment's
            // objects carrying another block.
            if (block == Some(b.block) && !mine) || (mine && block.is_some_and(|x| x != b.block)) {
                clash = true;
            }
        }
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

    /// `POST /i3cm/trust-update`: one lock from reading the state to writing the files; the
    /// result is taken into memory only after both files are durable.
    fn trust_update(&self, head: &Head, body: &[u8]) -> Answer {
        let probe = match self.probe() {
            Ok(p) => p,
            Err(e) => return Answer::runtime(&e),
        };
        let headers = headers_of(head);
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
        let releases = update.releases.clone();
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
        let root_doc =
            match chain_last.or_else(|| inner.trust.lists.get(&list).map(|l| l.root.clone())) {
                Some(d) => d,
                None => return Answer::deny(500, "internal", "no root document for the list"),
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
        if list == ORG_LIST {
            latch.releases = releases
                .iter()
                .map(|r| crate::store::ReleaseTableDoc {
                    set: r.set.clone(),
                    serial: r.serial,
                    features: r.features.clone(),
                    withdrawn: r.withdrawn,
                    images: r
                        .images
                        .iter()
                        .map(|(role, (n, d))| (role.clone(), format!("{n}@sha256:{d}")))
                        .collect(),
                    start: Some(crate::store::StartDoc {
                        min: r.start.0.clone(),
                        max: r.start.1.clone(),
                    }),
                    versions: r.versions.clone(),
                })
                .collect();
        }
        // Write order: trust.json, then latch.json; memory follows only when both are durable.
        if let Err(a) = self.persist(&mut inner, Some(trust), Some(latch), None) {
            return a;
        }
        inner.lists = next.lists.clone();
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

    /// `POST /i3cm/check-create?name=…`: the same check as a create of a member of the base
    /// set, without effect: nothing goes to the runtime, no approval is taken, the state
    /// stays. The container of the same name, and only it, is taken as gone (it is the one
    /// to be replaced). The body (it carries environment values) is never logged.
    fn check_create(&self, head: &Head, body: &[u8]) -> Answer {
        if head.method != "POST" {
            return Answer::deny(403, "endpoint.not_allowed", "check-create is POST");
        }
        // Without a query it is judged as the create itself would be.
        let query = head.target.split_once('?').map(|(_, q)| q);
        let name = match parse_query(query) {
            Ok(q) => q.get("name").cloned().unwrap_or_default(),
            Err(d) => return Answer::from_denial(&d),
        };
        let v: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => return Answer::deny(400, "body.invalid", &e.to_string()),
        };
        let role = v["Labels"][LABEL_ROLE].as_str().and_then(Role::parse);
        let basis = v["Labels"][LABEL_DEPLOYMENT].as_str() == Some("basis");
        if !(basis && role.is_some_and(Role::singleton_in_basis)) {
            return Answer::deny(
                403,
                "endpoint.not_allowed",
                "check-create is only for members of the base set",
            );
        }
        let probe = match self.probe() {
            Ok(p) => p,
            Err(e) => return Answer::runtime(&e),
        };
        let ViewData {
            mut view, subnets, ..
        } = match read_view(&self.cfg.runtime_socket) {
            Ok(v) => v,
            Err(e) => return Answer::runtime(&e),
        };
        let state = {
            let inner = self.lock();
            self.state(&inner, probe, Some((&view, &subnets)))
        };
        // A name taken by an object without the label of this instance comes first, as at
        // the create; only then is the container of the same name taken out of the view.
        if !name.is_empty() && foreign_object(&state, &view, "container", &name) {
            return foreign_answer(&name);
        }
        view.containers.retain(|c| c.name != name);
        let target = match query {
            Some(q) => format!("/v1.44/containers/create?{q}"),
            None => "/v1.44/containers/create".to_string(),
        };
        let headers = headers_of(head);
        let req = Request {
            method: "POST",
            target: &target,
            headers: &headers,
            body,
        };
        match policy::authorize(&state, &view, &req) {
            Ok(Forward::Runtime { .. }) => Answer::json(200, json!({"allowed": true})),
            Ok(_) => Answer::deny(403, "endpoint.not_allowed", "not a create"),
            Err(d) => Answer::from_denial(&d),
        }
    }

    /// Whether the call puts an archive into the `db-cli` helper of the base set (the
    /// manifest of a backup).
    fn is_manifest_target(&self, head: &Head, view: &RuntimeView) -> bool {
        let Ok(segs) = normalize_path(head.path()) else {
            return false;
        };
        segs.len() == 3
            && segs[0] == "containers"
            && segs[2] == "archive"
            && view.container(&segs[1]).is_some_and(|c| {
                c.role() == Some(Role::DbCli) && c.deployment() == Some(policy::names::BASIS)
            })
    }

    /// The facts the manifest must agree with: the own version, the choice and the previous
    /// choice, and the images of the running `kernel` and `db` of the base set, as `inspect`
    /// names them (within the runtime deadline of the gate; otherwise `502
    /// runtime.unavailable`, repeatable).
    fn manifest_facts(
        &self,
        state: &ProxyState,
        view: &RuntimeView,
        choices: &[crate::store::ReleaseDoc],
    ) -> Result<policy::state::ManifestFacts, Answer> {
        let digest = |reference: &str| {
            reference
                .split_once('@')
                .map(|(_, d)| d.to_string())
                .filter(|d| d.starts_with("sha256:"))
        };
        let deadline = std::time::Instant::now() + self.cfg.gate_runtime_deadline;
        let mut running = std::collections::BTreeMap::new();
        for role in [Role::Kernel, Role::Db] {
            let Some(c) = view.containers.iter().find(|c| {
                state.owns(&c.labels)
                    && c.role() == Some(role)
                    && c.deployment() == Some(policy::names::BASIS)
            }) else {
                continue;
            };
            let left = deadline
                .saturating_duration_since(std::time::Instant::now())
                .max(std::time::Duration::from_millis(1));
            let r = runtime::get_by(
                &self.cfg.runtime_socket,
                &format!("/v1.44/containers/{}/json", c.id),
                left,
            )
            .map_err(|e| Answer::runtime(&e))?;
            if r.status == 404 {
                continue;
            }
            if r.status != 200 {
                return Err(Answer::deny(
                    502,
                    "runtime.unavailable",
                    &format!("inspect of {}: status {}", c.name, r.status),
                ));
            }
            let v: Value = serde_json::from_slice(&r.body)
                .map_err(|e| Answer::deny(502, "runtime.unavailable", &e.to_string()))?;
            if let Some(d) = v["Config"]["Image"].as_str().and_then(digest) {
                running.insert(role.as_str().to_string(), d);
            }
        }
        Ok(policy::state::ManifestFacts {
            start: env!("CARGO_PKG_VERSION").to_string(),
            choices: choices
                .iter()
                .map(|r| policy::state::ChoiceFacts {
                    set: r.set.clone(),
                    serial: r.serial,
                    kernel: r.versions.get("kernel").cloned(),
                    postgres_major: r
                        .versions
                        .get("db")
                        .and_then(|v| policy::state::postgres_major(v)),
                    kernel_digest: r.images.get("kernel").and_then(|i| digest(i)),
                    db_digest: r.images.get("db").and_then(|i| digest(i)),
                })
                .collect(),
            running,
        })
    }

    fn policy_call(&self, head: &Head, body: &[u8], data: Option<ViewData>) -> Answer {
        let probe = match self.probe() {
            Ok(p) => p,
            Err(e) => return Answer::runtime(&e),
        };
        let data = match data {
            Some(d) => d,
            None => match read_view(&self.cfg.runtime_socket) {
                Ok(v) => v,
                Err(e) => return Answer::runtime(&e),
            },
        };
        let ViewData {
            mut view,
            subnets,
            created,
        } = data;
        let (mut state, choices) = {
            let inner = self.lock();
            let state = self.state(&inner, probe, Some((&view, &subnets)));
            for c in &mut view.containers {
                c.logs_taken = inner.logs_taken.contains(&c.id);
            }
            let choices: Vec<crate::store::ReleaseDoc> = std::iter::once(&inner.latch.release)
                .chain(inner.latch.previous_release.iter())
                .filter(|r| !r.set.is_empty())
                .cloned()
                .collect();
            (state, choices)
        };
        // The manifest of a backup is checked against the choice and the images of the base containers;
        // they are read here, under the gate, only for this call.
        if head.method == "PUT" && self.is_manifest_target(head, &view) {
            match self.manifest_facts(&state, &view, &choices) {
                Ok(f) => state.manifest_facts = Some(f),
                Err(a) => return a,
            }
        }
        let out = volume_name(&state.prefix(), &VolumeKind::BasisOut);
        view.out_file_ready =
            state.features.cli_out && view.volume(&out).is_some_and(|v| state.owns(&v.labels));
        let headers = headers_of(head);
        let req = Request {
            method: &head.method,
            target: &head.target,
            headers: &headers,
            body,
        };
        // The open backup volume is deleted, and the runtime does not know it (a crash
        // between the entry and the create): the entry is cleared, nothing is left to delete.
        if head.method == "DELETE" {
            let path = head.target.split('?').next().unwrap_or("");
            if let Some(name) = path.strip_prefix("/v1.44/volumes/") {
                if state.backup_open.as_deref() == Some(name) && view.volume(name).is_none() {
                    return self.clear_backup_open(name);
                }
            }
        }
        let forward = match policy::authorize(&state, &view, &req) {
            Ok(f) => f,
            Err(d) => return Answer::from_denial(&d),
        };
        match forward {
            Forward::Own(OwnOperation::SelfConnect) => self.self_connect(&state),
            Forward::Own(OwnOperation::TakeFile) => self.take_file(probe),
            Forward::Own(OwnOperation::TrustUpdate(_)) => {
                Answer::deny(500, "internal", "trust-update outside its lock")
            }
            Forward::Runtime {
                method,
                target,
                body,
                filter_answer,
                closes_backup,
            } => {
                let call = RuntimeCall {
                    method,
                    target,
                    body,
                    filter_answer,
                    closes_backup,
                };
                self.forward(&state, &view, &created, call)
            }
        }
    }

    /// Takes the oldest open approval matching a `kernel-cli invite` for a pair the proxy
    /// does not keep (after "ready"), or an upload of an unlisted file into `pkg`. Without a
    /// matching approval the call is refused; two calls never share one approval.
    fn take_approval(
        &self,
        view: &RuntimeView,
        method: &str,
        segs: &[&str],
        body: &[u8],
    ) -> Result<Option<String>, Answer> {
        enum Need {
            Invite(PersonDoc),
            Dev(String, String),
        }
        let need = if method == "POST" && segs == ["containers", "create"] {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            if v["Labels"][LABEL_ROLE].as_str() != Some(Role::KernelCli.as_str()) {
                return Ok(None);
            }
            let args: Vec<String> = v["Cmd"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|a| a.as_str().map(str::to_string))
                .collect();
            match policy::commands::parse_kernel_command(&args) {
                Ok(policy::commands::KernelCommand::Invite { tenant, login, .. }) => {
                    Need::Invite(PersonDoc { tenant, login })
                }
                _ => return Ok(None),
            }
        } else if method == "PUT"
            && segs.len() == 3
            && segs[0] == "containers"
            && segs[2] == "archive"
            && view
                .container(segs[1])
                .is_some_and(|c| c.role() == Some(Role::Pkg))
        {
            let Some((name, content)) = archive_entry(body) else {
                return Ok(None);
            };
            if name == TRUSTED_KEYS {
                return Ok(None);
            }
            Need::Dev(name, trustcheck::hex::encode(&Sha256::digest(&content)))
        } else {
            return Ok(None);
        };
        let mut inner = self.lock();
        let now = inner.approval_now((self.cfg.clock)());
        let boot = (self.cfg.boot_clock)();
        let mut latch = inner.latch.clone();
        let taken = match &need {
            Need::Invite(p) => {
                if !latch.ready || latch.persons.contains(p) {
                    return Ok(None);
                }
                let at = latch
                    .invite_once
                    .iter()
                    .enumerate()
                    .filter(|(_, o)| {
                        o.tenant == p.tenant
                            && o.login == p.login
                            && inner.approval_open(&o.id, &o.at, now, boot)
                    })
                    .min_by(|a, b| a.1.at.cmp(&b.1.at))
                    .map(|(i, _)| i);
                at.map(|i| latch.invite_once.remove(i))
                    .map(|o| o.at.clone())
            }
            Need::Dev(file, hex) => {
                if latch
                    .packages
                    .iter()
                    .any(|p| &p.file == file && &p.sha256 == hex)
                {
                    return Ok(None);
                }
                let at = latch
                    .dev_packages
                    .iter()
                    .enumerate()
                    .filter(|(_, o)| {
                        &o.file == file
                            && &o.sha256 == hex
                            && inner.approval_open(&o.id, &o.at, now, boot)
                    })
                    .min_by(|a, b| a.1.at.cmp(&b.1.at))
                    .map(|(i, _)| i);
                at.map(|i| latch.dev_packages.remove(i))
                    .map(|o| o.at.clone())
            }
        };
        let Some(at) = taken else {
            return Err(match need {
                Need::Invite(_) => Answer::deny(
                    403,
                    "cli.foreign_person",
                    "invite after ready only for a pair the proxy keeps or a one-time approval",
                ),
                Need::Dev(..) => Answer::deny(
                    403,
                    "archive.package",
                    "the file is neither listed nor approved once",
                ),
            });
        };
        self.persist(&mut inner, None, Some(latch), None)?;
        Ok(matches!(need, Need::Invite(_)).then_some(at))
    }

    fn forward(
        &self,
        state: &ProxyState,
        view: &RuntimeView,
        created: &std::collections::BTreeMap<String, i64>,
        call: RuntimeCall,
    ) -> Answer {
        let RuntimeCall {
            method,
            target,
            mut body,
            filter_answer,
            closes_backup,
        } = call;
        let path = target.split('?').next().unwrap_or("").to_string();
        let segs: Vec<&str> = path.split('/').skip(2).collect();
        // A name taken by an object without the label of this instance: the proxy answers
        // itself. The view is the whole runtime, compared by the exact name (the runtime's own
        // name filter matches parts of names).
        let creates = created_object(&method, &path, &target, &body);
        if let Some((kind, name)) = &creates {
            if foreign_object(state, view, kind, name) {
                return foreign_answer(name);
            }
        }
        let is_archive = method == "PUT" && segs.len() == 3 && segs[2] == "archive";
        // `trusted-keys` arrives without content; the proxy writes it from its own keys.
        if is_archive {
            if let Some((name, _)) = archive_entry(&body) {
                if name == TRUSTED_KEYS {
                    let for_kernel = view
                        .container(segs[1])
                        .is_some_and(|c| c.role() == Some(Role::Pkg));
                    let uid = if for_kernel {
                        0
                    } else {
                        policy::template::SERVICE_UID
                    };
                    let content = trusted_keys(&self.lock(), for_kernel);
                    body = build_archive(TRUSTED_KEYS, 0o444, uid, uid, &content);
                }
            }
        }
        // A one-time approval the call needs is taken before the runtime sees the call, and
        // it is not put back if the call fails.
        let approved_at = match self.take_approval(view, &method, &segs, &body) {
            Ok(a) => a,
            Err(a) => return a,
        };
        // A start: one-shot containers start once and pass the checks of the create again,
        // against the state of now; every role's image is checked against the choice. The
        // check and the start run under the lock that also guards opening and closing a
        // backup.
        let mut start_guard = None;
        let mut started_once: Option<String> = None;
        // Closing a backup with manifest.json: under the same lock, the name must still be
        // open (of two PUTs only the first sees it open) and no running container of the
        // instance may carry the volume writable.
        if let Some(name) = &closes_backup {
            start_guard = Some(self.backup_lock.lock().unwrap_or_else(|p| p.into_inner()));
            if self.lock().latch.backup_open.as_deref() != Some(name.as_str()) {
                return Answer::deny(403, "archive.backup", "no backup is open");
            }
            match self.writer_running(state, name) {
                Ok(false) => {}
                Ok(true) => {
                    return Answer::deny(
                        409,
                        "backup.writer_running",
                        "a running container carries the backup volume writable",
                    )
                }
                Err(a) => return a,
            }
        }
        // Deleting the open backup volume strikes it from backupOpen: under the same lock, and
        // only while it is still open (a backup closed meanwhile is never deleted).
        if method == "DELETE" {
            if let Some(name) = path.strip_prefix("/v1.44/volumes/") {
                if let Some(VolumeKind::Backup(_)) = classify_volume(&state.prefix(), name) {
                    start_guard = Some(self.backup_lock.lock().unwrap_or_else(|p| p.into_inner()));
                    if self.lock().latch.backup_open.as_deref() != Some(name) {
                        return Answer::deny(
                            403,
                            "volume.protected",
                            "backups are never deleted, except the open one",
                        );
                    }
                }
            }
        }
        if method == "POST" && segs.len() == 3 && segs[0] == "containers" && segs[2] == "start" {
            start_guard = Some(self.backup_lock.lock().unwrap_or_else(|p| p.into_inner()));
            match self.check_start(state, view, segs[1]) {
                Ok(id) => started_once = id,
                Err(a) => return a,
            }
        }
        // Logs of kernel-cli: never for containers created before this proxy started, and
        // only once (the slot is taken before the call).
        let mut logs_slot: Option<String> = None;
        if method == "GET" && segs.len() == 3 && segs[0] == "containers" && segs[2] == "logs" {
            if let Some(c) = view
                .container(segs[1])
                .filter(|c| c.role() == Some(Role::KernelCli))
            {
                if created.get(&c.id).copied().unwrap_or(0) < self.started {
                    return Answer::deny(
                        403,
                        "logs.stale",
                        "the container is older than the proxy; remove it and repeat the step",
                    );
                }
                let mut inner = self.lock();
                if !inner.logs_taken.insert(c.id.clone()) {
                    return Answer::deny(
                        403,
                        "logs.once",
                        "logs of a kernel-cli container are read only once",
                    );
                }
                logs_slot = Some(c.id.clone());
            }
        }
        // A backup volume is recorded as open before it is created, under three conditions;
        // checks, entry and create run under one lock.
        let mut opened_backup: Option<String> = None;
        let mut _backup_guard = None;
        if method == "POST" && path == "/v1.44/volumes/create" {
            let name = serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|v| v["Name"].as_str().map(str::to_string));
            if let Some(name) = name {
                if let Some(VolumeKind::Backup(_)) = classify_volume(&state.prefix(), &name) {
                    _backup_guard =
                        Some(self.backup_lock.lock().unwrap_or_else(|p| p.into_inner()));
                    if let Err(a) = self.open_backup(&name) {
                        return a;
                    }
                    opened_backup = Some(name);
                }
            }
        }
        let content_type = if is_archive {
            "application/x-tar"
        } else {
            "application/json"
        };
        // A fresh `/info` for the controller: the held distribution goes with it, so the
        // class of the runtime is judged from answers of the same moment.
        if method == "GET" && segs.as_slice() == ["info"] {
            self.forget_distribution();
        }
        // Answers the proxy filters or checks are held in memory (at most 8 MiB); all
        // others go on as a stream with a running limit.
        let buffered = filter_answer || is_checked_answer(&method, &path);
        let resp = if buffered {
            runtime::call(
                &self.cfg.runtime_socket,
                &method,
                &target,
                &body,
                content_type,
            )
            .map(Reply::Whole)
        } else {
            runtime::call_stream(
                &self.cfg.runtime_socket,
                &method,
                &target,
                &body,
                content_type,
            )
            .map(Reply::Stream)
        };
        let ok = matches!(&resp, Ok(r) if (200..300).contains(&r.status()));
        if !ok {
            let mut inner = self.lock();
            if let Some(id) = &logs_slot {
                inner.logs_taken.remove(id);
            }
            drop(inner);
            // The create failed, or the runtime does not know the open volume it was asked to
            // delete: the entry is cleared.
            let gone = matches!(&resp, Ok(r) if r.status() == 404) && method == "DELETE";
            let name = opened_backup.clone().or_else(|| {
                path.strip_prefix("/v1.44/volumes/")
                    .filter(|_| gone)
                    .map(str::to_string)
            });
            if let Some(name) = name {
                self.forget_backup_open(&name);
            }
        }
        let resp = match resp {
            Ok(r) => r,
            Err(e) => return Answer::runtime(&e),
        };
        // A volume create returns an existing volume of the same name silently: the proxy
        // reads it back and checks the label. A foreign one is neither used nor deleted.
        if ok {
            if let Some(("volume", name)) = creates.as_ref().map(|(k, n)| (*k, n)) {
                let owned = crate::view::get(
                    &self.cfg.runtime_socket,
                    &format!("/v1.44/volumes/{}", percent(name)),
                )
                .is_ok_and(|v| {
                    v["Name"].as_str() == Some(name.as_str())
                        && state.owns(&crate::view::labels(&v["Labels"]))
                });
                // A backup volume also carries the role label the proxy set itself.
                let backup_labelled = opened_backup.is_none()
                    || crate::view::get(
                        &self.cfg.runtime_socket,
                        &format!("/v1.44/volumes/{}", percent(name)),
                    )
                    .is_ok_and(|v| v["Labels"][LABEL_ROLE].as_str() == Some("backup"));
                if !owned || !backup_labelled {
                    if let Some(open) = &opened_backup {
                        self.forget_backup_open(open);
                    }
                    return foreign_answer(name);
                }
            }
        }
        if ok {
            if let Err(a) = self.after_success(&method, &path, &target, closes_backup) {
                return a;
            }
        }
        if let Some(id) = started_once {
            self.lock().once_approved.remove(&id);
        }
        // The create took a one-time approval: exactly this container passes the check for
        // its pair at its start, once and until the approval expires.
        if ok && method == "POST" && path == "/v1.44/containers/create" {
            if let Some(at) = approved_at {
                let name = parse_query(target.split_once('?').map(|(_, q)| q))
                    .ok()
                    .and_then(|q| q.get("name").cloned())
                    .unwrap_or_default();
                if let Ok(v) = crate::view::get(
                    &self.cfg.runtime_socket,
                    &format!("/v1.44/containers/{}/json", percent(&name)),
                ) {
                    if let Some(id) = v["Id"].as_str() {
                        self.lock().once_approved.insert(id.to_string(), at);
                    }
                }
            }
        }
        drop(start_guard);
        let resp = match resp {
            Reply::Whole(r) => r,
            Reply::Stream(st) => {
                if st.length.is_some_and(|n| n > runtime::MAX_STREAMED) {
                    return Answer::deny(
                        502,
                        "runtime.too_large",
                        "the answer of the runtime exceeds the limit",
                    );
                }
                return Answer {
                    status: st.status,
                    content_type: st
                        .content_type
                        .clone()
                        .unwrap_or_else(|| "application/json".into()),
                    body: Vec::new(),
                    verdict: "allow",
                    code: String::new(),
                    stream: Some(Box::new(st)),
                };
            }
        };
        let mut out_body = resp.body;
        // Checked answers are valid JSON; an inspected network or volume carries the label
        // of this instance, or it is answered as not there.
        if ok && is_checked_answer(&method, &path) {
            let Ok(v) = serde_json::from_slice::<Value>(&out_body) else {
                return Answer::deny(502, "runtime.invalid_answer", "the answer is not JSON");
            };
            if is_object_inspect(&method, &path) && !state.owns(&crate::view::labels(&v["Labels"]))
            {
                return Answer::deny(404, "object.not_found", "no such object");
            }
        }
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
            stream: None,
        }
    }

    /// Whether a running container of this instance carries the volume writable (read from
    /// the runtime now, only running containers).
    fn writer_running(&self, state: &ProxyState, volume: &str) -> Result<bool, Answer> {
        let v = crate::view::get(&self.cfg.runtime_socket, "/v1.44/containers/json")
            .map_err(|e| Answer::runtime(&e))?;
        Ok(v.as_array().into_iter().flatten().any(|c| {
            state.owns(&crate::view::labels(&c["Labels"]))
                && c["State"].as_str().is_none_or(|s| s == "running")
                && c["Mounts"].as_array().into_iter().flatten().any(|m| {
                    m["Name"].as_str() == Some(volume) && m["RW"].as_bool().unwrap_or(true)
                })
        }))
    }

    /// The check of a start, read with `inspect`: the id of a one-shot container that may
    /// start (its approval is used up by the start), or `None` for other roles.
    fn check_start(
        &self,
        state: &ProxyState,
        view: &RuntimeView,
        id: &str,
    ) -> Result<Option<String>, Answer> {
        let Some((cid, role)) = view
            .container(id)
            .and_then(|c| c.role().map(|r| (c.id.clone(), r)))
        else {
            return Ok(None);
        };
        let v = crate::view::get(
            &self.cfg.runtime_socket,
            &format!("/v1.44/containers/{cid}/json"),
        )
        .map_err(|e| Answer::deny(502, "runtime.inspect", &e.0))?;
        let strings = |x: &Value| -> Vec<String> {
            x.as_array()
                .into_iter()
                .flatten()
                .filter_map(|a| a.as_str().map(str::to_string))
                .collect()
        };
        let started_at = v["State"]["StartedAt"].as_str().unwrap_or("");
        let facts = policy::create::StartFacts {
            // ASSUMPTION: a start time that is missing, empty or of the year 1 is the zero
            // time (Docker writes 0001-01-01T00:00:00Z, Podman the same in its compatible
            // answer).
            never_started: started_at.is_empty() || started_at.starts_with("0001-01-01"),
            status: v["State"]["Status"].as_str().unwrap_or("").to_string(),
            image: v["Config"]["Image"].as_str().unwrap_or("").to_string(),
            cmd: strings(&v["Config"]["Cmd"]),
            mounts: v["Mounts"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|m| m["Type"].as_str() == Some("volume"))
                .map(|m| {
                    (
                        m["Name"].as_str().unwrap_or("").to_string(),
                        m["Destination"].as_str().unwrap_or("").to_string(),
                        !m["RW"].as_bool().unwrap_or(false),
                    )
                })
                .collect(),
        };
        let mut st = state.clone();
        {
            let inner = self.lock();
            let now = inner.approval_now((self.cfg.clock)());
            st.ready = inner.latch.ready;
            st.backup_open = inner.latch.backup_open.clone();
            if role.once() {
                // Only the approval this container took at its create counts.
                st.invite_once.clear();
                let approved = inner
                    .once_approved
                    .get(&cid)
                    .is_some_and(|at| crate::admin::approval_live(at, now));
                if approved {
                    if let Ok(policy::commands::KernelCommand::Invite { tenant, login, .. }) =
                        policy::commands::parse_kernel_command(&facts.cmd)
                    {
                        st.invite_once.push(policy::state::Person { tenant, login });
                    }
                }
            }
        }
        policy::create::check_start(&st, role, &facts).map_err(|d| Answer::from_denial(&d))?;
        Ok(role.once().then_some(cid))
    }

    /// Records a backup volume as open: the runtime must not know the name, the name must be
    /// above every closed one, and no other backup may be open.
    fn open_backup(&self, name: &str) -> Result<(), Answer> {
        let exists = || {
            Answer::deny(
                409,
                "backup.exists",
                "a backup volume of this name exists or existed",
            )
        };
        match runtime::call(
            &self.cfg.runtime_socket,
            "GET",
            &format!("/v1.44/volumes/{}", percent(name)),
            b"",
            "application/json",
        ) {
            Ok(r) if r.status == 404 => {}
            Ok(r) if (200..300).contains(&r.status) => return Err(exists()),
            Ok(r) => {
                return Err(Answer::deny(
                    502,
                    "runtime.error",
                    &format!("the runtime answered {} for the volume", r.status),
                ))
            }
            Err(e) => return Err(Answer::runtime(&e)),
        }
        // ASSUMPTION: the time in the name may lie at most 60 s ahead of the clock (the same
        // allowance as for approvals); a name far in the future would close every later
        // backup for good, since backupClosedUpTo never falls.
        let stamp = name
            .rsplit_once("-backup-")
            .and_then(|(_, t)| policy::names::backup_stamp_rfc3339(t))
            .and_then(|t| trustcheck::time::parse(&t));
        if stamp.is_none_or(|t| t > (self.cfg.clock)() + 60) {
            return Err(Answer::deny(
                403,
                "backup.name_invalid",
                "the time in the name of the backup lies in the future",
            ));
        }
        let mut inner = self.lock();
        if name <= inner.latch.backup_closed_up_to.as_str() {
            return Err(exists());
        }
        if inner.latch.backup_open.is_some() {
            return Err(Answer::deny(
                403,
                "backup.open",
                "another backup volume is still open",
            ));
        }
        let mut latch = inner.latch.clone();
        latch.backup_open = Some(name.to_string());
        self.persist(&mut inner, None, Some(latch), None)
    }

    /// Clears `backupOpen` if it names this volume; a failure to write is logged.
    fn forget_backup_open(&self, name: &str) {
        let mut inner = self.lock();
        if inner.latch.backup_open.as_deref() != Some(name) {
            return;
        }
        let mut latch = inner.latch.clone();
        latch.backup_open = None;
        if self.persist(&mut inner, None, Some(latch), None).is_err() {
            drop(inner);
            self.log_event("state.write", "could not clear backupOpen");
        }
    }

    /// The answer to deleting the open backup volume the runtime does not know.
    fn clear_backup_open(&self, name: &str) -> Answer {
        let _guard = self.backup_lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut inner = self.lock();
        if inner.latch.backup_open.as_deref() != Some(name) {
            return Answer::deny(
                403,
                "volume.protected",
                "backups are never deleted, except the open one",
            );
        }
        let mut latch = inner.latch.clone();
        latch.backup_open = None;
        if let Err(a) = self.persist(&mut inner, None, Some(latch), None) {
            return a;
        }
        Answer::json(200, json!({ "cleared": true }))
    }

    /// Bookkeeping after a successful runtime call; a failure to persist is answered with 500
    /// and logged (the runtime has acted already).
    fn after_success(
        &self,
        method: &str,
        path: &str,
        target: &str,
        closes_backup: Option<String>,
    ) -> Result<(), Answer> {
        let mut inner = self.lock();
        let mut latch = inner.latch.clone();
        let mut pulled = inner.pulled.clone();
        let (mut latch_changed, mut pulled_changed) = (false, false);
        let closing = closes_backup.is_some();
        if let Some(name) = closes_backup {
            if latch.backup_open.as_deref() == Some(name.as_str()) {
                latch.backup_open = None;
                latch_changed = true;
            }
            // Closed for good: this name and every smaller one are never opened again.
            if name > latch.backup_closed_up_to {
                latch.backup_closed_up_to = name;
                latch_changed = true;
            }
        }
        // The open backup volume deleted (an abandoned backup): no backup is open any more.
        if method == "DELETE" {
            if let Some(name) = path.strip_prefix("/v1.44/volumes/") {
                if latch.backup_open.as_deref() == Some(name) {
                    latch.backup_open = None;
                    latch_changed = true;
                }
            }
        }
        if method == "POST" && path == "/v1.44/images/create" {
            let query = target.split_once('?').map(|(_, q)| q);
            let from = parse_query(query)
                .ok()
                .and_then(|q| q.get("fromImage").cloned());
            if let Some(d) = from.as_deref().and_then(digest_in) {
                if !pulled.images.iter().any(|p| p.digest == d) {
                    pulled.images.push(PulledDoc {
                        digest: d,
                        pulled: format_time((self.cfg.clock)()),
                    });
                    pulled_changed = true;
                }
            }
        }
        if method == "DELETE" && path.starts_with("/v1.44/images/") {
            if let Some(d) = digest_in(path) {
                let before = pulled.images.len();
                pulled.images.retain(|p| p.digest != d);
                pulled_changed |= pulled.images.len() != before;
            }
        }
        if !latch_changed && !pulled_changed {
            return Ok(());
        }
        let r = self.persist(
            &mut inner,
            None,
            latch_changed.then_some(latch.clone()),
            pulled_changed.then_some(pulled),
        );
        // The volume is closed at the runtime (manifest.json is written, it cannot be taken
        // back): in memory it counts as closed at once, and latch.json is written again at
        // the next own call.
        if r.is_err() && closing {
            inner.latch.backup_open = latch.backup_open.clone();
            inner.latch.backup_closed_up_to = latch.backup_closed_up_to.clone();
            inner.latch_unwritten = true;
        }
        drop(inner);
        if let Err(a) = &r {
            self.log_event(&a.code, "bookkeeping after a runtime call failed");
        }
        r
    }

    fn self_connect(&self, state: &ProxyState) -> Answer {
        let target = format!("/v1.44/containers/{}/json", self.cfg.own_container);
        let me = match crate::view::get(&self.cfg.runtime_socket, &target) {
            Ok(v) => v,
            Err(e) => return Answer::deny(502, "self_connect.inspect", &e.0),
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
            return Answer::json(200, json!({"connected": true}));
        }
        let body = serde_json::to_vec(&json!({ "Container": id })).unwrap_or_default();
        let target = format!("/v1.44/networks/{ctl}/connect");
        match runtime::call(
            &self.cfg.runtime_socket,
            "POST",
            &target,
            &body,
            "application/json",
        ) {
            Ok(r) if (200..300).contains(&r.status) => {
                Answer::json(200, json!({"connected": true}))
            }
            Ok(r) => Answer::deny(502, "self_connect.failed", &format!("status {}", r.status)),
            Err(e) => Answer::runtime(&e),
        }
    }

    fn call_ok(
        &self,
        method: &str,
        target: &str,
        body: &[u8],
    ) -> Result<runtime::Response, Answer> {
        match runtime::call(
            &self.cfg.runtime_socket,
            method,
            target,
            body,
            "application/json",
        ) {
            Ok(r) if (200..300).contains(&r.status) => Ok(r),
            Ok(r) => Err(Answer::deny(
                502,
                "take_file.failed",
                &format!(
                    "{method} {}: status {}",
                    target.split('?').next().unwrap_or(""),
                    r.status
                ),
            )),
            Err(e) => Err(Answer::runtime(&e)),
        }
    }

    fn out_labels(&self) -> Value {
        let inner = self.lock();
        json!({
            LABEL_INSTANCE: inner.latch.instance,
            LABEL_HOST: inner.latch.host.clone(),
            LABEL_DEPLOYMENT: "basis",
        })
    }

    /// Deletes and recreates the empty result volume.
    fn renew_out_volume(&self, name: &str) -> Result<(), Answer> {
        match runtime::call(
            &self.cfg.runtime_socket,
            "DELETE",
            &format!("/v1.44/volumes/{name}"),
            b"",
            "application/json",
        ) {
            Ok(r) if (200..300).contains(&r.status) || r.status == 404 => {}
            Ok(r) => {
                return Err(Answer::deny(
                    502,
                    "take_file.failed",
                    &format!("removing the result volume: status {}", r.status),
                ))
            }
            Err(e) => return Err(Answer::runtime(&e)),
        }
        let body = serde_json::to_vec(&json!({
            "Name": name, "Driver": "local", "Labels": self.out_labels()
        }))
        .unwrap_or_default();
        self.call_ok("POST", "/v1.44/volumes/create", &body)
            .map(|_| ())
    }

    /// At start: renew the result volume if no container carries it (an unclaimed result is
    /// gone; the controller repeats the step).
    pub(crate) fn renew_out_volume_at_start(&self) {
        if !crate::features_of(&self.lock().latch.release.features).cli_out {
            return;
        }
        let prefix = policy::names::InstanceName::new(&self.lock().latch.instance)
            .map(|i| i.prefix())
            .unwrap_or_default();
        let name = volume_name(&prefix, &VolumeKind::BasisOut);
        let carried = match read_view(&self.cfg.runtime_socket) {
            Ok(d) => d
                .view
                .containers
                .iter()
                .any(|c| c.mounts.values().any(|(v, _)| v == &name)),
            Err(e) => {
                self.log_event("runtime.unavailable", &e.0);
                return;
            }
        };
        if !carried {
            if let Err(a) = self.renew_out_volume(&name) {
                self.log_event(&a.code, "could not renew the result volume at start");
            }
        }
    }

    /// `take_file`: the proxy creates a never started helper on the result volume, reads the
    /// one file, removes the helper, removes the volume and creates it empty; only then it
    /// answers. "Once" follows without remembered state.
    // ASSUMPTION: the helper uses an image the verified lists release for `kernel-cli` (never
    // started, so its content does not matter); while any container carries the volume the
    // call is refused (`out.busy`): the controller removes `kernel-cli` first.
    fn take_file(&self, probe: Probe) -> Answer {
        let _serial = self.take_lock.lock().unwrap_or_else(|p| p.into_inner());
        let data = match read_view(&self.cfg.runtime_socket) {
            Ok(d) => d,
            Err(e) => return Answer::runtime(&e),
        };
        let (state, image) = {
            let inner = self.lock();
            let state = self.state(&inner, probe, None);
            let image = state
                .images
                .iter()
                .find(|i| i.roles.contains(&Role::KernelCli) && !i.digests.is_empty())
                .map(|i| format!("{}@sha256:{}", i.name, i.digests[0]));
            (state, image)
        };
        let prefix = state.prefix();
        let out = volume_name(&prefix, &VolumeKind::BasisOut);
        if !data
            .view
            .volume(&out)
            .is_some_and(|v| state.owns(&v.labels))
        {
            return Answer::deny(404, "out.empty", "there is no result file");
        }
        if data
            .view
            .containers
            .iter()
            .any(|c| c.mounts.values().any(|(v, _)| v == &out))
        {
            return Answer::deny(
                409,
                "out.busy",
                "a container still carries the result volume",
            );
        }
        let Some(image) = image else {
            return Answer::deny(503, "out.no_image", "no released image for the helper");
        };
        let helper = format!("{prefix}-basis-take-file");
        let delete_helper = || {
            let _ = runtime::call(
                &self.cfg.runtime_socket,
                "DELETE",
                &format!("/v1.44/containers/{helper}"),
                b"",
                "application/json",
            );
        };
        delete_helper();
        let mut labels = self.out_labels();
        labels[LABEL_ROLE] = json!("take-file");
        let create = serde_json::to_vec(&json!({
            "Image": image,
            "Labels": labels,
            "NetworkDisabled": true,
            "HostConfig": {
                "NetworkMode": "none",
                "ReadonlyRootfs": true,
                "Mounts": [{"Type": "volume", "Source": out, "Target": OUT_DIR, "ReadOnly": true}]
            }
        }))
        .unwrap_or_default();
        if let Err(a) = self.call_ok(
            "POST",
            &format!("/v1.44/containers/create?name={helper}"),
            &create,
        ) {
            return a;
        }
        let read = self.call_ok(
            "GET",
            &format!("/v1.44/containers/{helper}/archive?path=%2Fi3cm%2Fout"),
            b"",
        );
        delete_helper();
        let tar = match read {
            Ok(r) => r.body,
            Err(a) => return a,
        };
        let content = single_file(&tar, MAX_TAKE_FILE);
        if let Ok(None) = content {
            return Answer::deny(404, "out.empty", "there is no result file");
        }
        // Valid or not, the result is given out at most once.
        if let Err(a) = self.renew_out_volume(&out) {
            return a;
        }
        match content {
            Ok(Some(c)) => Answer {
                status: 200,
                content_type: "application/octet-stream".into(),
                body: c,
                verdict: "allow",
                code: String::new(),
                stream: None,
            },
            _ => Answer::deny(
                403,
                "take_file.invalid",
                "the result volume did not hold exactly one small file",
            ),
        }
    }

    /// The trusted keys a drone gets, as the proxy would write them (for `cert-*` tests and
    /// the admin state).
    pub fn trusted_keys_for_drone(&self) -> Vec<u8> {
        trusted_keys(&self.lock(), false)
    }

    /// Whether a list is pending (not confirmed).
    pub fn is_pending(&self, name: &str) -> bool {
        certs(&self.lock().latch)
            .iter()
            .any(|c| c.name == name && !c.confirmed)
    }
}

struct RuntimeCall {
    method: String,
    target: String,
    body: Vec<u8>,
    filter_answer: bool,
    closes_backup: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digests_and_archives() {
        let hex = "a".repeat(64);
        assert_eq!(
            digest_in(&format!("docker.io/library/x@sha256:{hex}")),
            Some(format!("sha256:{hex}"))
        );
        assert_eq!(digest_in("sha256:abc"), None);
        let a = build_archive("x.txt", 0o644, 1, 1, b"hello");
        assert_eq!(archive_entry(&a), Some(("x.txt".into(), b"hello".to_vec())));
        assert_eq!(single_file(&[0u8; 1024], 10), Ok(None));
    }
}

#[cfg(test)]
mod self_tests {
    use super::*;

    #[test]
    fn durable_and_hardened_from_the_own_container() {
        let good = json!({
            "HostConfig": {"RestartPolicy": {"Name": "always"}, "ReadonlyRootfs": true,
                "CapDrop": ["ALL"], "CapAdd": ["CAP_SETUID", "CAP_SETGID"],
                "SecurityOpt": ["no-new-privileges", "label=disable"], "Privileged": false},
            "Config": {"Labels": {}}
        });
        assert!(durable(&good) && hardened(&good));
        let mut v = good.clone();
        v["HostConfig"]["RestartPolicy"]["Name"] = json!("no");
        assert!(!durable(&v));
        v["Config"]["Labels"]["PODMAN_SYSTEMD_UNIT"] = json!("i3cm-start.service");
        assert!(durable(&v));
        for (k, bad) in [
            ("ReadonlyRootfs", json!(false)),
            ("CapDrop", json!([])),
            ("CapAdd", json!(["SETUID", "NET_ADMIN"])),
            ("SecurityOpt", json!(["label=disable"])),
            ("Privileged", json!(true)),
        ] {
            let mut v = good.clone();
            v["HostConfig"][k] = bad;
            assert!(!hardened(&v), "{k}");
        }
    }

    #[test]
    fn own_image_against_the_list() {
        let d = format!("sha256:{}", "a".repeat(64));
        let images = vec![ImageDoc {
            name: "ghcr.io/i3cm-org/i3cm-start".into(),
            source: ORG_LIST.into(),
            roles: vec![],
            digests: vec![d.clone()],
        }];
        let rd = |n: &str, d: &str| vec![format!("{n}@{d}")];
        assert_eq!(
            listed(&rd("ghcr.io/i3cm-org/i3cm-start", &d), &images, true),
            "yes"
        );
        let other = format!("sha256:{}", "b".repeat(64));
        assert_eq!(
            listed(&rd("ghcr.io/i3cm-org/i3cm-start", &other), &images, true),
            "no"
        );
        assert_eq!(listed(&[], &images, true), "unverifiable");
        assert_eq!(
            listed(&rd("ghcr.io/i3cm-org/i3cm-start", &d), &images, false),
            "unverifiable"
        );
        // A listed digest under another image name does not count.
        let mut kernel = images.clone();
        kernel[0].name = "ghcr.io/i3cm-org/i3cm-kernel".into();
        assert_eq!(
            listed(&rd("ghcr.io/i3cm-org/i3cm-kernel", &d), &kernel, true),
            "no"
        );
        // From another list: no.
        let mut own = images.clone();
        own[0].source = "acme".into();
        assert_eq!(
            listed(&rd("ghcr.io/i3cm-org/i3cm-start", &d), &own, true),
            "no"
        );
    }
}

/// The kind and name of the object a call creates, if it creates one.
fn created_object(
    method: &str,
    path: &str,
    target: &str,
    body: &[u8],
) -> Option<(&'static str, String)> {
    if method != "POST" {
        return None;
    }
    match path {
        "/v1.44/containers/create" => {
            let query = target.split_once('?').map(|(_, q)| q);
            parse_query(query)
                .ok()
                .and_then(|q| q.get("name").cloned())
                .map(|n| ("container", n))
        }
        "/v1.44/networks/create" | "/v1.44/volumes/create" => {
            let kind = if path.contains("networks") {
                "network"
            } else {
                "volume"
            };
            serde_json::from_slice::<Value>(body)
                .ok()
                .and_then(|v| v["Name"].as_str().map(str::to_string))
                .map(|n| (kind, n))
        }
        _ => None,
    }
}

/// Whether an object of that exact name exists without the label of this instance.
fn foreign_object(state: &ProxyState, view: &RuntimeView, kind: &str, name: &str) -> bool {
    match kind {
        "container" => view
            .containers
            .iter()
            .any(|c| c.name == name && !state.owns(&c.labels)),
        "network" => view
            .networks
            .iter()
            .any(|n| n.name == name && !state.owns(&n.labels)),
        _ => view
            .volumes
            .iter()
            .any(|v| v.name == name && !state.owns(&v.labels)),
    }
}

fn foreign_answer(name: &str) -> Answer {
    Answer::deny(
        409,
        "state.foreign_container",
        &format!("the name {name} is taken by an object without the label of this instance"),
    )
}

/// Percent-encodes a name for a path segment (names of the instance are plain; anything
/// else is encoded).
fn percent(name: &str) -> String {
    name.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// The decision on a release choice needs the runtime's listing (outside the state lock).
struct NeedsView;

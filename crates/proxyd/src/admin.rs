//! `proxy-admin.sock`: commands over `exec` as UID 0. Every change writes `latch.json` (and
//! `trust.json` where trust changes) and a line `proxy: admin <call>`.

use crate::ctl::{parse_strict, valid_persons};
use crate::http::{content_length, read_body, Head};
use crate::store::{
    format_time, DevOnceDoc, DevPackageDoc, InviteOnceDoc, ModuleKeyDoc, PersonDoc, RegistryDoc,
    TrustListDoc,
};
use crate::{bounded, certs, Answer, CertDoc, Proxy};
use policy::names::split_package_file;
use policy::state::{ListTrust, ORG_LIST};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::BufRead;
use trustcheck::TrustedRoot;

/// Largest body at the admin socket (a root document fits).
// ASSUMPTION: 1 MiB.
pub const MAX_ADMIN_BODY: u64 = 1024 * 1024;
/// The prefix no list of one's own may touch.
const ORG_REGISTRY: &str = "ghcr.io/i3cm-org/";

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CertAddBody {
    name: String,
    url: String,
    registries: Vec<String>,
    module_prefix: String,
    module_keys: Vec<String>,
    root: String,
}

/// What a person was shown and confirmed: every value of the entry, none may be left out.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CertConfirmBody {
    name: String,
    url: String,
    registries: Vec<String>,
    module_prefix: String,
    module_keys: Vec<String>,
    root_sha256: String,
}

/// Whether an entry holds exactly these values (lists in their order).
fn same_values(
    c: &CertDoc,
    url: &str,
    registries: &[String],
    module_prefix: &str,
    module_keys: &[String],
    root_sha256: &str,
) -> bool {
    c.url == url
        && c.registries == registries
        && c.module_prefix == module_prefix
        && c.module_keys == module_keys
        && c.root_sha256 == root_sha256
}

fn name_taken() -> Answer {
    Answer::deny(
        409,
        "cert.name_taken",
        "a list with this name exists with other data",
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NameBody {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdBody {
    id: String,
}

/// The id of a reset: 8 to 64 characters of `[a-z0-9]`.
// ASSUMPTION: the form of the id is not fixed; the controller makes 32 hex digits.
pub fn valid_reset_id(id: &str) -> bool {
    trustcheck::hex::is_lower_hex(id, 32)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListBody {
    list: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeBody {
    kind: String,
    id: String,
}

/// Lifetime of a one-time approval (seconds).
pub const APPROVAL_TTL: i64 = 600;

/// Most open approvals of one kind.
pub const MAX_APPROVALS: usize = 8;

/// Whether an approval given at `at` is still open at `now`.
pub fn approval_live(at: &str, now: i64) -> bool {
    trustcheck::time::parse(at).is_some_and(|t| t <= now && now - t < APPROVAL_TTL)
}

/// An approval entry counts only with its id and its time (an entry of an earlier build
/// without them is expired).
pub fn entry_live(id: &str, at: &str, now: i64) -> bool {
    !id.is_empty() && approval_live(at, now)
}

fn too_many() -> Answer {
    Answer::deny(
        403,
        "admin.too_many",
        "8 one-time approvals of this kind are open; wait 10 minutes or revoke one",
    )
}

fn invalid(detail: &str) -> Answer {
    Answer::deny(403, "admin.invalid", detail)
}

fn is_short_name(s: &str) -> bool {
    let b = s.as_bytes();
    (2..=12).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

/// Two prefixes overlap if one starts with the other.
fn overlaps(a: &str, b: &str) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

impl Proxy {
    pub(crate) fn handle_admin(&self, head: &Head, reader: &mut impl BufRead) -> Answer {
        let body =
            match content_length(head, MAX_ADMIN_BODY, false).and_then(|n| read_body(reader, n)) {
                Ok(b) => b,
                Err(e) => return Answer::from_http(&e),
            };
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
        if head.method != "POST" || !path.starts_with("/admin/") {
            return Answer::deny(403, "endpoint.not_allowed", "not an admin command");
        }
        let call = &path["/admin/".len()..];
        // Every changing admin call runs under the read side of the gate, after its body is
        // read; in the window only the calls of the reset itself are taken. Those three take
        // the write side themselves.
        let resetting = matches!(call, "reset-state" | "reset-abort" | "reset-done");
        let _gate = if resetting {
            None
        } else {
            match self.read_gate() {
                Ok(g) => Some(g),
                Err(a) => return a,
            }
        };
        if !resetting && self.lock().latch.reset.is_some() {
            return Answer::deny(
                409,
                "reset.in_progress",
                "a reset-state is begun; only the calls of the reset are taken",
            );
        }
        let answer = match call {
            "dev-install" => self.dev_install(&body),
            "invite" => self.invite_once(&body),
            "revoke-once" => self.revoke_once(&body),
            // Not built yet: the commands that would use them (`mode`, `adopt`, `rejoin`,
            // `upgrade`) do not exist in this build.
            "persons" | "mode" | "release-approve" | "rejoin" => Answer::deny(
                403,
                "admin.not_built",
                "this admin call is blocked until the command that uses it is built",
            ),
            "reset-state" => self.reset_state(&body),
            "reset-abort" => self.reset_abort(&body),
            "reset-done" => self.reset_done(&body),
            "forget-list-versions" => self.forget_list_versions(&body),
            "cert-add" => self.cert_add(&body),
            "cert-confirm" => self.cert_confirm(&body),
            "cert-remove" => self.cert_remove(&body),
            _ => return Answer::deny(403, "endpoint.not_allowed", "not an admin command"),
        };
        if answer.status == 200 {
            self.log_admin(call);
        }
        answer
    }

    /// `POST /admin/forget-list-versions {list}`: the targets version of this one list goes
    /// back to 0; nothing else changes (the chain of roots and the highest time stay).
    fn forget_list_versions(&self, body: &[u8]) -> Answer {
        let b: ListBody = match parse_strict(body) {
            Ok(b) => b,
            Err(a) => return a,
        };
        let mut inner = self.lock();
        if !inner.lists.contains_key(&b.list) {
            return Answer::deny(403, "trust.unknown_list", "the proxy knows no such list");
        }
        let mut latch = inner.latch.clone();
        if let Some(v) = latch.targets_version.get_mut(&b.list) {
            *v = 0;
        }
        let mut trust = inner.trust.clone();
        if let Some(l) = trust.lists.get_mut(&b.list) {
            l.targets_version = 0;
        }
        if let Err(a) = self.persist(&mut inner, Some(trust), Some(latch), None) {
            return a;
        }
        if let Some(l) = inner.lists.get_mut(&b.list) {
            l.targets_version = 0;
        }
        Answer::json(200, json!({ "list": b.list, "targetsVersion": 0 }))
    }

    /// A new id for a one-time approval: 128 random bits.
    fn approval_id(&self) -> Result<String, Answer> {
        let mut b = [0u8; 16];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b))
            .map_err(|e| Answer::deny(500, "random.unavailable", &e.to_string()))?;
        Ok(trustcheck::hex::encode(&b))
    }

    /// `POST /admin/invite {tenant, login}`: a new one-time approval with its own id.
    fn invite_once(&self, body: &[u8]) -> Answer {
        let p: PersonDoc = match parse_strict(body) {
            Ok(p) => p,
            Err(a) => return a,
        };
        if !valid_persons(std::slice::from_ref(&p)) {
            return invalid("invalid tenant or login");
        }
        let id = match self.approval_id() {
            Ok(id) => id,
            Err(a) => return a,
        };
        let mut inner = self.lock();
        // An approval is written at the moment it is measured against (the clock, or the
        // highest time when the clock lags behind), and marked with the monotonic clock.
        let now = inner.approval_now((self.cfg.clock)());
        let boot = (self.cfg.boot_clock)();
        let mut latch = inner.latch.clone();
        latch
            .invite_once
            .retain(|o| inner.approval_open(&o.id, &o.at, now, boot));
        if latch.invite_once.len() >= MAX_APPROVALS {
            return too_many();
        }
        latch.invite_once.push(InviteOnceDoc {
            id: id.clone(),
            tenant: p.tenant,
            login: p.login,
            at: format_time(now),
        });
        match self.persist(&mut inner, None, Some(latch), None) {
            Ok(()) => {
                inner.approval_marks.insert(id.clone(), boot);
                Answer::json(200, json!({ "id": id }))
            }
            Err(a) => a,
        }
    }

    /// `POST /admin/revoke-once {kind, id}`: strikes exactly this approval; a missing one
    /// (used, expired) is no error.
    fn revoke_once(&self, body: &[u8]) -> Answer {
        let b: RevokeBody = match parse_strict(body) {
            Ok(b) => b,
            Err(a) => return a,
        };
        if !trustcheck::hex::is_lower_hex(&b.id, 32) {
            return invalid("invalid id");
        }
        let mut inner = self.lock();
        let mut latch = inner.latch.clone();
        let changed = match b.kind.as_str() {
            "invite" => {
                let n = latch.invite_once.len();
                latch.invite_once.retain(|o| o.id != b.id);
                n != latch.invite_once.len()
            }
            "dev" => {
                let n = latch.dev_packages.len();
                latch.dev_packages.retain(|o| o.id != b.id);
                n != latch.dev_packages.len()
            }
            _ => return invalid("kind is invite or dev"),
        };
        if changed {
            if let Err(a) = self.persist(&mut inner, None, Some(latch), None) {
                return a;
            }
        }
        Answer::json(200, json!({ "revoked": changed }))
    }

    fn dev_install(&self, body: &[u8]) -> Answer {
        let d: DevPackageDoc = match parse_strict(body) {
            Ok(d) => d,
            Err(a) => return a,
        };
        let id = match self.approval_id() {
            Ok(id) => id,
            Err(a) => return a,
        };
        let mut inner = self.lock();
        let now = inner.approval_now((self.cfg.clock)());
        let boot = (self.cfg.boot_clock)();
        let mut latch = inner.latch.clone();
        if !latch.development {
            return Answer::deny(403, "admin.not_development", "not a development instance");
        }
        let Some((name, _)) = split_package_file(&d.file) else {
            return invalid("invalid package file name");
        };
        if !trustcheck::hex::is_lower_hex(&d.sha256, 64) {
            return invalid("invalid SHA-256");
        }
        let n = bounded(name);
        if latch
            .module_prefixes
            .iter()
            .any(|p| n.starts_with(&bounded(p)))
        {
            return Answer::deny(403, "admin.reserved", "the name lies under a module prefix");
        }
        latch
            .dev_packages
            .retain(|o| inner.approval_open(&o.id, &o.at, now, boot));
        if latch.dev_packages.len() >= MAX_APPROVALS {
            return too_many();
        }
        latch.dev_packages.push(DevOnceDoc {
            id: id.clone(),
            file: d.file,
            sha256: d.sha256,
            at: format_time(now),
        });
        match self.persist(&mut inner, None, Some(latch), None) {
            Ok(()) => {
                inner.approval_marks.insert(id.clone(), boot);
                Answer::json(200, json!({ "id": id }))
            }
            Err(a) => a,
        }
    }

    /// R2 of `reset-state {id}`: the proxy checks itself that no data volume and no
    /// container of the instance is left, records the reset with a snapshot of `ready`,
    /// `persons`, `host`, `release` and `previousRelease`, and sets the instance back to
    /// "before ready": persons, one-time approvals, development packages, the host and the
    /// choice of the release are emptied. The serial of the choice stays as the lower bound
    /// (`serialFloor`), written before the choice is emptied; the snapshot does not carry it.
    /// The lists and their versions stay.
    fn reset_state(&self, body: &[u8]) -> Answer {
        let b: IdBody = match parse_strict(body) {
            Ok(b) => b,
            Err(a) => return a,
        };
        if !valid_reset_id(&b.id) {
            return Answer::deny(400, "body.invalid", "the id is 32 lowercase hex digits");
        }
        // No changing call is under way while the reset is checked and recorded; calls
        // that come later see it. The wait is bounded (30 s), then 409 reset.busy.
        let _gate = match self.write_gate() {
            Ok(g) => g,
            Err(a) => return a,
        };
        let view = match self.instance_view() {
            Ok(v) => v,
            Err(a) => return a,
        };
        let instance = self.instance_name();
        let found = view.data_volumes(&instance);
        if !found.is_empty() {
            return Answer::deny(
                403,
                "reset.data_present",
                &format!("data volumes exist: {}", found.join(", ")),
            );
        }
        let containers = view.instance_containers(&instance);
        if !containers.is_empty() {
            return Answer::deny(
                403,
                "reset.containers_present",
                &format!(
                    "containers of the instance exist: {}; nothing was changed",
                    containers.join(", ")
                ),
            );
        }
        let mut inner = self.lock();
        match &inner.latch.reset {
            Some(r) if r.id == b.id => return Answer::json(200, json!({"id": b.id})),
            Some(_) => {
                return Answer::deny(409, "reset.in_progress", "another reset-state is begun")
            }
            None => {}
        }
        let mut latch = inner.latch.clone();
        latch.reset = Some(crate::store::ResetDoc {
            id: b.id.clone(),
            at: crate::store::format_time((self.cfg.clock)()),
            ready: latch.ready,
            persons: latch.persons.clone(),
            host: latch.host.clone(),
            release: Some(latch.release.clone()),
            previous_release: latch.previous_release.clone(),
        });
        latch.serial_floor = latch.effective_floor();
        latch.ready = false;
        latch.persons.clear();
        latch.invite_once.clear();
        latch.dev_packages.clear();
        latch.host.clear();
        latch.release = crate::store::ReleaseDoc::default();
        latch.previous_release = None;
        if let Err(a) = self.persist(&mut inner, None, Some(latch), None) {
            return a;
        }
        Answer::json(200, json!({"id": b.id}))
    }

    /// `reset-abort {id}`: the proxy restores `ready`, `persons`, `host`, `release` and
    /// `previousRelease` from its own snapshot and ends the reset; nothing comes from the
    /// controller.
    fn reset_abort(&self, body: &[u8]) -> Answer {
        let b: IdBody = match parse_strict(body) {
            Ok(b) => b,
            Err(a) => return a,
        };
        let _gate = match self.write_gate() {
            Ok(g) => g,
            Err(a) => return a,
        };
        let mut inner = self.lock();
        let Some(r) = inner.latch.reset.clone() else {
            return Answer::json(200, json!({"reset": null}));
        };
        if r.id != b.id {
            return Answer::deny(409, "reset.in_progress", "another reset-state is begun");
        }
        let mut latch = inner.latch.clone();
        latch.ready = r.ready;
        latch.persons = r.persons;
        latch.host = r.host;
        if let Some(release) = r.release {
            latch.release = release;
            latch.previous_release = r.previous_release;
        }
        latch.reset = None;
        if let Err(a) = self.persist(&mut inner, None, Some(latch), None) {
            return a;
        }
        Answer::json(200, json!({"reset": null, "restored": true}))
    }

    /// `reset-done {id}` (R6): ends the reset if the id matches and still no data volume
    /// exists; otherwise nothing.
    fn reset_done(&self, body: &[u8]) -> Answer {
        let b: IdBody = match parse_strict(body) {
            Ok(b) => b,
            Err(a) => return a,
        };
        let _gate = match self.write_gate() {
            Ok(g) => g,
            Err(a) => return a,
        };
        let begun = self
            .lock()
            .latch
            .reset
            .as_ref()
            .is_some_and(|r| r.id == b.id);
        if begun {
            let view = match self.instance_view() {
                Ok(v) => v,
                Err(a) => return a,
            };
            let instance = self.instance_name();
            let found = view.data_volumes(&instance);
            if !found.is_empty() {
                return Answer::deny(
                    403,
                    "reset.data_present",
                    &format!(
                        "data volumes exist: {}; end the reset with reset-state --abort",
                        found.join(", ")
                    ),
                );
            }
            let containers = view.instance_containers(&instance);
            if !containers.is_empty() {
                return Answer::deny(
                    403,
                    "reset.containers_present",
                    &format!(
                        "containers of the instance exist: {}; remove them, or end the reset with reset-state --abort",
                        containers.join(", ")
                    ),
                );
            }
        }
        let mut inner = self.lock();
        if inner.latch.reset.as_ref().is_some_and(|r| r.id == b.id) {
            let mut latch = inner.latch.clone();
            latch.reset = None;
            if let Err(a) = self.persist(&mut inner, None, Some(latch), None) {
                return a;
            }
        }
        Answer::json(
            200,
            json!({"reset": inner.latch.reset.as_ref().map(|r| r.id.clone())}),
        )
    }

    /// The containers and volumes the runtime holds (of every instance; the functions of
    /// the policy filter by label), read under the gate with a deadline for both reads
    /// together: a runtime that does not answer gives 502 and nothing changed.
    pub(crate) fn instance_view(&self) -> Result<policy::state::RuntimeView, Answer> {
        let deadline = std::time::Instant::now() + self.cfg.gate_runtime_deadline;
        let get = |target: &str| -> Result<Value, Answer> {
            let left = deadline
                .saturating_duration_since(std::time::Instant::now())
                .max(std::time::Duration::from_millis(1));
            let r = crate::runtime::get_by(&self.cfg.runtime_socket, target, left)
                .map_err(|e| Answer::runtime(&e))?;
            if r.status != 200 {
                return Err(Answer::deny(
                    502,
                    "runtime.unavailable",
                    &format!("{target}: status {}", r.status),
                ));
            }
            serde_json::from_slice(&r.body)
                .map_err(|e| Answer::deny(502, "runtime.unavailable", &e.to_string()))
        };
        let containers = crate::view::parse_containers(&get("/v1.44/containers/json?all=1")?);
        let volumes = crate::view::parse_volumes(&get("/v1.44/volumes")?);
        Ok(policy::state::RuntimeView {
            containers,
            volumes,
            ..Default::default()
        })
    }

    /// The instance name of the state.
    pub(crate) fn instance_name(&self) -> policy::names::InstanceName {
        let instance = self.lock().latch.instance.clone();
        policy::names::InstanceName::new(&instance).unwrap_or_else(|_| {
            policy::names::InstanceName::new("i3cm").expect("default instance name is valid")
        })
    }

    /// `cert-add`: the checks that need no network; the list becomes pending.
    // ASSUMPTION: reserved short names of the list of i3cm-org are checked by the command
    // (it holds `reserved.json`); the proxy checks `org`, `dev`, the form, the namespace
    // rules and the root document.
    /// The checks of a list of one's own that need no network, against the state as it is
    /// now: at `cert-add` and again at `cert-confirm`. Prefixes are compared with every other
    /// list, pending ones included.
    fn offline_checks(
        &self,
        inner: &crate::Inner,
        name: &str,
        registries: &[String],
        module_prefix: &str,
        module_keys: &[String],
        root: &TrustedRoot,
    ) -> Result<(), Answer> {
        let effective =
            (self.cfg.clock)().max(trustcheck::time::parse(&inner.trust.highest_time).unwrap_or(0));
        if root.expires <= effective {
            return Err(invalid("the root is expired"));
        }
        if registries.is_empty() || registries.len() > 16 {
            return Err(invalid("one to sixteen registry prefixes"));
        }
        let others: Vec<(String, String)> = inner
            .latch
            .registries
            .iter()
            .filter(|r| r.source != name)
            .map(|r| (r.prefix.clone(), r.source.clone()))
            .collect();
        // Prefixes of pending lists of other names count as well.
        let pending: Vec<(String, String)> = certs(&inner.latch)
            .into_iter()
            .filter(|c| !c.confirmed && c.name != name)
            .flat_map(|c| {
                c.registries
                    .iter()
                    .map(|r| (r.clone(), c.name.clone()))
                    .collect::<Vec<_>>()
            })
            .collect();
        let others: Vec<(String, String)> = others.into_iter().chain(pending).collect();
        for p in registries {
            // Exactly one slash at the end: "x//" would bound nothing more than "x/".
            let canonical = p.ends_with('/')
                && !p.ends_with("//")
                && policy::image::canonical_name(p.trim_end_matches('/'))
                    .ok()
                    .as_deref()
                    == Some(p.trim_end_matches('/'));
            if !canonical {
                return Err(invalid(&format!(
                    "{p:?} is not a canonical registry prefix"
                )));
            }
            if overlaps(p, ORG_REGISTRY) {
                return Err(invalid("a prefix may not touch the prefix of i3cm-org"));
            }
            if others.iter().any(|(o, s)| s != ORG_LIST && overlaps(p, o)) {
                return Err(invalid("the prefix overlaps the prefix of another list"));
            }
            if inner
                .latch
                .images
                .iter()
                .any(|i| i.source == ORG_LIST && i.name.starts_with(p.as_str()))
            {
                return Err(invalid("an image of i3cm-org lies under the prefix"));
            }
        }
        let mp = bounded(module_prefix);
        // The prefix is mandatory and names something: "-" alone would cover every module.
        if module_prefix.is_empty()
            || mp.trim_end_matches('-').is_empty()
            || !mp
                .trim_end_matches('-')
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        {
            return Err(invalid("invalid module prefix"));
        }
        let own_prefixes: BTreeSet<String> = certs(&inner.latch)
            .iter()
            .filter(|c| c.name != name)
            .map(|c| bounded(&c.module_prefix))
            .collect();
        if inner
            .latch
            .module_prefixes
            .iter()
            .map(|p| bounded(p))
            .filter(|p| !own_prefixes.contains(p))
            .any(|r| overlaps(&mp, &r))
        {
            return Err(invalid("the module prefix touches a reserved prefix"));
        }
        if own_prefixes.iter().any(|o| overlaps(&mp, o)) {
            return Err(invalid("the module prefix overlaps another list"));
        }
        if module_keys.len() > 16
            || module_keys
                .iter()
                .any(|k| !trustcheck::hex::is_lower_hex(k, 64))
        {
            return Err(invalid("at most sixteen ed25519 keys, hex"));
        }
        Ok(())
    }

    fn cert_add(&self, body: &[u8]) -> Answer {
        let b: CertAddBody = match parse_strict(body) {
            Ok(b) => b,
            Err(a) => return a,
        };
        if !is_short_name(&b.name) || b.name == ORG_LIST || b.name == "dev" {
            return invalid("short name must be [a-z][a-z0-9]{1,11}, not org or dev");
        }
        if !b.url.starts_with("https://")
            || b.url.len() > 2048
            || !b.url.bytes().all(|c| c.is_ascii_graphic())
        {
            return invalid("the address must be https, in visible ASCII characters");
        }
        let root = match TrustedRoot::from_trusted_bytes(b.root.as_bytes()) {
            Ok(r) => r,
            Err(e) => return invalid(&format!("root: {e}")),
        };
        let mut inner = self.lock();
        if let Err(a) = self.offline_checks(
            &inner,
            &b.name,
            &b.registries,
            &b.module_prefix,
            &b.module_keys,
            &root,
        ) {
            return a;
        }
        // The same list with the same root again changes nothing; other data under the same
        // name is a named case for the person (remove it first).
        if let Some(c) = certs(&inner.latch).iter().find(|c| c.name == b.name) {
            let same = same_values(
                c,
                &b.url,
                &b.registries,
                &b.module_prefix,
                &b.module_keys,
                &root.sha256,
            );
            return if same {
                Answer::json(
                    200,
                    json!({"name": b.name, "pending": !c.confirmed, "unchanged": true,
                           "rootSha256": root.sha256}),
                )
            } else {
                name_taken()
            };
        }
        if inner.lists.contains_key(&b.name) {
            return name_taken();
        }
        let cert = CertDoc {
            name: b.name.clone(),
            url: b.url,
            registries: b.registries,
            module_prefix: b.module_prefix,
            module_keys: b.module_keys,
            root_sha256: root.sha256.clone(),
            root: b.root,
            confirmed: false,
        };
        let mut latch = inner.latch.clone();
        latch.own_lists.push(cert);
        match self.persist(&mut inner, None, Some(latch), None) {
            Ok(()) => Answer::json(
                200,
                json!({"name": b.name, "pending": true, "rootSha256": root.sha256}),
            ),
            Err(a) => a,
        }
    }

    fn cert_confirm(&self, body: &[u8]) -> Answer {
        let b: CertConfirmBody = match parse_strict(body) {
            Ok(b) => b,
            Err(a) => return a,
        };
        let mut inner = self.lock();
        let all = certs(&inner.latch);
        let Some(cert) = all.iter().find(|c| c.name == b.name).cloned() else {
            return Answer::deny(404, "cert.not_pending", "no pending list with this name");
        };
        // Under the lock that is held until the list is in force: what was confirmed is what
        // the person saw, not what stands under the name by now.
        if !same_values(
            &cert,
            &b.url,
            &b.registries,
            &b.module_prefix,
            &b.module_keys,
            &b.root_sha256,
        ) {
            return name_taken();
        }
        if cert.confirmed {
            return Answer::json(
                200,
                json!({"name": cert.name, "confirmed": true, "unchanged": true}),
            );
        }
        let root = match TrustedRoot::from_trusted_bytes(cert.root.as_bytes()) {
            Ok(r) => r,
            Err(e) => return invalid(&format!("root: {e}")),
        };
        // The checks without network again, against the state at the time of confirmation.
        if let Err(a) = self.offline_checks(
            &inner,
            &cert.name,
            &cert.registries,
            &cert.module_prefix,
            &cert.module_keys,
            &root,
        ) {
            return a;
        }
        let mut latch = inner.latch.clone();
        latch.own_lists = all
            .iter()
            .map(|c| {
                let mut c = c.clone();
                if c.name == cert.name {
                    c.confirmed = true;
                }
                c
            })
            .collect();
        for p in &cert.registries {
            latch.registries.push(RegistryDoc {
                prefix: p.clone(),
                source: cert.name.clone(),
            });
        }
        for k in &cert.module_keys {
            latch.module_keys.push(ModuleKeyDoc {
                key: k.clone(),
                source: cert.name.clone(),
                prefix: cert.module_prefix.clone(),
            });
        }
        let mp = bounded(&cert.module_prefix);
        if !latch.module_prefixes.iter().any(|p| bounded(p) == mp) {
            latch.module_prefixes.push(mp);
        }
        let mut trust = inner.trust.clone();
        trust.lists.insert(
            cert.name.clone(),
            TrustListDoc {
                root: cert.root.clone(),
                root_version: root.version,
                targets_version: 0,
                targets_expires: format_time(0),
            },
        );
        if let Err(a) = self.persist(&mut inner, Some(trust), Some(latch), None) {
            return a;
        }
        inner.lists.insert(
            cert.name.clone(),
            ListTrust {
                root,
                targets_version: 0,
                targets_expires: 0,
                module_prefix: Some(cert.module_prefix.clone()),
            },
        );
        Answer::json(200, json!({"name": cert.name, "confirmed": true}))
    }

    fn cert_remove(&self, body: &[u8]) -> Answer {
        let b: NameBody = match parse_strict(body) {
            Ok(b) => b,
            Err(a) => return a,
        };
        if b.name == ORG_LIST {
            return invalid("the list of i3cm-org cannot be removed");
        }
        let mut inner = self.lock();
        let all = certs(&inner.latch);
        let known = all.iter().any(|c| c.name == b.name) || inner.lists.contains_key(&b.name);
        if !known {
            return Answer::deny(404, "cert.unknown", "no list with this name");
        }
        let prefix = all
            .iter()
            .find(|c| c.name == b.name)
            .map(|c| bounded(&c.module_prefix));
        let mut latch = inner.latch.clone();
        latch.own_lists = all.iter().filter(|c| c.name != b.name).cloned().collect();
        latch.registries.retain(|r| r.source != b.name);
        latch.module_keys.retain(|k| k.source != b.name);
        latch.images.retain(|i| i.source != b.name);
        latch.packages.retain(|p| p.source != b.name);
        latch.targets_version.remove(&b.name);
        if let Some(p) = prefix {
            latch.module_prefixes.retain(|x| bounded(x) != p);
        }
        let mut trust = inner.trust.clone();
        trust.lists.remove(&b.name);
        if let Err(a) = self.persist(&mut inner, Some(trust), Some(latch), None) {
            return a;
        }
        inner.lists.remove(&b.name);
        Answer::json(200, json!({"name": b.name, "removed": true}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approvals_live_ten_minutes_and_never_from_the_future() {
        let at = "2026-12-05T12:00:00Z";
        let t = trustcheck::time::parse(at).unwrap();
        assert!(approval_live(at, t));
        assert!(approval_live(at, t + APPROVAL_TTL - 1));
        assert!(!approval_live(at, t + APPROVAL_TTL));
        // A time ahead of the moment of measuring counts as expired (no tolerance).
        assert!(!approval_live(at, t - 1));
        // Entries without id or time are expired.
        assert!(!entry_live("", at, t));
        assert!(!entry_live("ab", "", t));
        assert!(entry_live("ab", at, t));
    }
}

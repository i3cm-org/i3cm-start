//! `proxy-admin.sock`: commands over `exec` as UID 0. Every change writes `latch.json` (and
//! `trust.json` where trust changes) and a line `proxy: admin <call>`.

use crate::ctl::{parse_strict, valid_persons, PersonsBody, MAX_PERSONS};
use crate::http::{content_length, read_body, Head};
use crate::store::{
    format_time, DevOnceDoc, DevPackageDoc, InviteOnceDoc, ModuleKeyDoc, PersonDoc, RegistryDoc,
    TrustListDoc,
};
use crate::{bounded, certs, parse_mode, Answer, CertDoc, Proxy};
use policy::names::split_package_file;
use policy::state::{ListTrust, Mode, ORG_LIST};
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
struct ModeBody {
    mode: Vec<String>,
    public_name: Option<String>,
    behind_proxy: bool,
    port: u16,
    http_port: u16,
    https_port: u16,
}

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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NameBody {
    name: String,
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
    trustcheck::time::parse(at).is_some_and(|t| t <= now + 60 && now - t < APPROVAL_TTL)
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
        let answer = match call {
            "dev-install" => self.dev_install(&body),
            "invite" => self.invite_once(&body),
            "revoke-once" => self.revoke_once(&body),
            "persons" => self.change_latch(&body, |latch, b: PersonsBody| {
                if !valid_persons(&b.persons) || b.persons.len() > MAX_PERSONS {
                    return Err(invalid("invalid tenant or login"));
                }
                latch.persons = b.persons;
                Ok(())
            }),
            "mode" => self.change_latch(&body, |latch, b: ModeBody| {
                let set: BTreeSet<&String> = b.mode.iter().collect();
                if b.mode.is_empty()
                    || set.len() != b.mode.len()
                    || b.mode.iter().any(|m| parse_mode(m).is_none())
                {
                    return Err(invalid("mode is solo and/or backend"));
                }
                let backend = b.mode.iter().any(|m| parse_mode(m) == Some(Mode::Backend));
                if backend && latch.development {
                    return Err(Answer::deny(
                        403,
                        "admin.development_backend",
                        "a development instance never becomes a backend",
                    ));
                }
                if let Some(n) = &b.public_name {
                    if !policy::names::is_fqdn(n) {
                        return Err(invalid("publicName is not a valid name"));
                    }
                }
                // ASSUMPTION: a backend needs a public name (the start command requires
                // `--name`); all ports must be set.
                if backend && b.public_name.is_none() {
                    return Err(invalid("a backend needs publicName"));
                }
                if b.port == 0 || b.http_port == 0 || b.https_port == 0 {
                    return Err(invalid("ports must be set"));
                }
                latch.mode = b.mode;
                latch.public_name = b.public_name;
                latch.behind_proxy = b.behind_proxy;
                latch.port = b.port;
                latch.http_port = b.http_port;
                latch.https_port = b.https_port;
                Ok(())
            }),
            "reset-state" => self.reset_state(&body),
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

    /// Parses the body and changes a copy of the latch; writes it when the change is valid.
    fn change_latch<T: for<'de> Deserialize<'de>>(
        &self,
        body: &[u8],
        f: impl FnOnce(&mut crate::store::Latch, T) -> Result<(), Answer>,
    ) -> Answer {
        let b: T = match parse_strict(body) {
            Ok(b) => b,
            Err(a) => return a,
        };
        let mut inner = self.lock();
        let mut latch = inner.latch.clone();
        if let Err(a) = f(&mut latch, b) {
            return a;
        }
        match self.persist(&mut inner, None, Some(latch), None) {
            Ok(()) => Answer::json(200, json!({"ok": true})),
            Err(a) => a,
        }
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
        let now = (self.cfg.clock)();
        let mut inner = self.lock();
        let mut latch = inner.latch.clone();
        latch.invite_once.retain(|o| approval_live(&o.at, now));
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
            Ok(()) => Answer::json(200, json!({ "id": id })),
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
        let now = (self.cfg.clock)();
        let mut inner = self.lock();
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
        latch.dev_packages.retain(|o| approval_live(&o.at, now));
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
            Ok(()) => Answer::json(200, json!({ "id": id })),
            Err(a) => a,
        }
    }

    /// `ready` false; persons, one-time approvals and development packages emptied; the
    /// targets version of every list set to 0.
    fn reset_state(&self, body: &[u8]) -> Answer {
        if !body.is_empty() {
            return Answer::deny(403, "body.not_allowed", "reset-state takes no body");
        }
        let mut inner = self.lock();
        let mut latch = inner.latch.clone();
        latch.ready = false;
        latch.persons.clear();
        latch.invite_once.clear();
        latch.dev_packages.clear();
        latch.host.clear();
        for v in latch.targets_version.values_mut() {
            *v = 0;
        }
        let mut trust = inner.trust.clone();
        for l in trust.lists.values_mut() {
            l.targets_version = 0;
        }
        if let Err(a) = self.persist(&mut inner, Some(trust), Some(latch), None) {
            return a;
        }
        for l in inner.lists.values_mut() {
            l.targets_version = 0;
        }
        Answer::json(200, json!({"ok": true}))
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
            let canonical = p.ends_with('/')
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
        if module_prefix.is_empty()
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
            || b.url.contains(char::is_whitespace)
        {
            return invalid("the address must be https");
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
            let same = c.url == b.url
                && c.registries == b.registries
                && c.module_prefix == b.module_prefix
                && c.module_keys == b.module_keys
                && c.root_sha256 == root.sha256;
            return if same {
                Answer::json(
                    200,
                    json!({"name": b.name, "pending": !c.confirmed, "unchanged": true,
                           "rootSha256": root.sha256}),
                )
            } else {
                Answer::deny(
                    409,
                    "cert.name_taken",
                    "a list with this name exists with other data",
                )
            };
        }
        if inner.lists.contains_key(&b.name) {
            return Answer::deny(
                409,
                "cert.name_taken",
                "a list with this name exists with other data",
            );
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
        let b: NameBody = match parse_strict(body) {
            Ok(b) => b,
            Err(a) => return a,
        };
        let mut inner = self.lock();
        let all = certs(&inner.latch);
        let Some(cert) = all
            .iter()
            .find(|c| c.name == b.name && !c.confirmed)
            .cloned()
        else {
            return Answer::deny(404, "cert.not_pending", "no pending list with this name");
        };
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

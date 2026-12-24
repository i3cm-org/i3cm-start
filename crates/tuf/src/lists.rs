//! Lists of one's own: `list.json`, the checks of `add-cert`, and which entries of such a list
//! are passed on (namespace, allowed roles, entries shadowed by the list of i3cm-org).

use crate::client::{Report, TrustedView};
use crate::{fail, Result};
use policy::Role;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use trustcheck::files::{parse_target_file, TargetFile};
use trustcheck::TrustedRoot;

/// The registry prefix that belongs to i3cm-org alone.
pub const ORG_REGISTRY: &str = "ghcr.io/i3cm-org/";

/// `ctl/trust/lists/<short>/list.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ListFile {
    /// Always 1.
    pub format: u32,
    /// Short name.
    pub name: String,
    /// Base address of the repository (https, ending in `/`).
    pub url: String,
    /// Registry prefixes (canonical, ending in `/`).
    pub registries: Vec<String>,
    /// Prefix of package names.
    pub module_prefix: String,
    /// Confirmed ed25519 keys for packages (lowercase hex).
    pub module_keys: Vec<String>,
    /// SHA-256 of the root given to `add-cert`.
    pub root_sha256: String,
    /// Entered but not yet confirmed.
    pub pending: bool,
    /// When it was entered.
    pub added: String,
    /// When it was confirmed.
    pub confirmed: Option<String>,
}

impl ListFile {
    /// Reads `list.json` strictly.
    pub fn parse(bytes: &[u8]) -> Result<ListFile> {
        let l: ListFile = trustcheck::strict::from_slice(bytes).map_err(|e| crate::Error {
            code: "cache.invalid",
            detail: format!("list.json: {e}"),
        })?;
        if l.format != 1 {
            return fail("cache.invalid", "list.json: format must be 1");
        }
        Ok(l)
    }
}

/// What `add-cert` was given.
#[derive(Debug, Clone)]
pub struct AddCert<'a> {
    /// `--name`.
    pub name: &'a str,
    /// `--url`.
    pub url: &'a str,
    /// `--registry`, one or more.
    pub registries: Vec<String>,
    /// `--module-prefix`; default: the short name and `-`.
    pub module_prefix: Option<String>,
    /// `--module-key`, zero or more.
    pub module_keys: Vec<String>,
    /// `--expect-sha256`.
    pub expect_sha256: &'a str,
    /// The root, read from stdin.
    pub root: &'a [u8],
}

/// What the list of i3cm-org reserves and names, for the checks on lists of one's own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OrgNames {
    /// `shortNames` of `reserved.json`.
    pub short_names: BTreeSet<String>,
    /// `modulePrefixes` of `reserved.json`.
    pub module_prefixes: Vec<String>,
    /// Names of all images.
    pub images: BTreeSet<String>,
    /// Names of all packages.
    pub packages: BTreeSet<String>,
}

impl OrgNames {
    /// Collects the names from the verified state of the list of i3cm-org.
    pub fn from_view(org: &TrustedView) -> OrgNames {
        let mut n = OrgNames::default();
        for (path, b) in &org.files {
            match parse_target_file(path, b) {
                Ok(TargetFile::Reserved(r)) => {
                    n.short_names.extend(r.short_names);
                    n.module_prefixes.extend(r.module_prefixes);
                }
                Ok(TargetFile::Image(t)) => {
                    n.images.insert(t.name);
                }
                Ok(TargetFile::Package(_, t)) => {
                    n.packages.insert(t.name);
                }
                Ok(TargetFile::Release(_)) | Err(_) => {}
            }
        }
        n
    }
}

fn bounded(p: &str) -> String {
    if p.ends_with('-') {
        p.to_string()
    } else {
        format!("{p}-")
    }
}

fn is_short_name(s: &str) -> bool {
    let b = s.as_bytes();
    (2..=12).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

fn is_module_prefix(p: &str) -> bool {
    let b = p.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Checks a base address: `https://<host>[:port]/<path>/`, without credentials, query or
/// fragment.
// ASSUMPTION: the host must be a DNS name (an IP literal is refused), and the address must
// end in `/` so that file paths are appended unambiguously.
pub fn check_url(url: &str) -> Result<()> {
    let Some(rest) = url.strip_prefix("https://") else {
        return fail("cert.url", "the address must use https");
    };
    // Visible ASCII only: a person confirms the address as a terminal shows it.
    if !rest.bytes().all(|c| c.is_ascii_graphic()) {
        return fail(
            "cert.url",
            "the address must consist of visible ASCII characters",
        );
    }
    if rest.contains(['@', '?', '#', '\\']) {
        return fail(
            "cert.url",
            "the address must not carry credentials, a query or a fragment",
        );
    }
    let (hostport, path) = rest.split_once('/').unwrap_or((rest, ""));
    if !format!("/{path}").ends_with('/') {
        return fail("cert.url", "the address must end in '/'");
    }
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (hostport, None),
    };
    if port.is_some_and(|p| {
        p.is_empty() || !p.bytes().all(|c| c.is_ascii_digit()) || p.parse::<u16>().is_err()
    }) {
        return fail("cert.url", "invalid port");
    }
    let labels: Vec<&str> = host.split('.').collect();
    let ok = labels.len() >= 2
        && host.len() <= 253
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
        && labels
            .last()
            .is_some_and(|l| l.bytes().any(|c| c.is_ascii_lowercase()));
    if !ok {
        return fail("cert.url", "the host must be a lowercase DNS name");
    }
    Ok(())
}

/// Checks a registry prefix of a list of one's own.
pub fn check_registry_prefix(p: &str, org: &OrgNames, others: &[ListFile]) -> Result<()> {
    let Some(stem) = p.strip_suffix('/') else {
        return fail("cert.registry", format!("{p}: a prefix must end in '/'"));
    };
    // A name below the prefix must already be canonical.
    let probe = format!("{p}x");
    if stem.is_empty() || policy::image::canonical_name(&probe).ok().as_deref() != Some(&probe) {
        return fail(
            "cert.registry",
            format!("{p}: not a canonical registry prefix"),
        );
    }
    if p.starts_with(ORG_REGISTRY) || ORG_REGISTRY.starts_with(p) {
        return fail(
            "cert.registry",
            format!("{p} overlaps the registry of i3cm-org"),
        );
    }
    if let Some(o) = others
        .iter()
        .flat_map(|l| l.registries.iter().map(move |r| (l, r)))
        .find(|(_, r)| r.starts_with(p) || p.starts_with(r.as_str()))
    {
        return fail(
            "cert.registry",
            format!("{p} overlaps {} of the list {}", o.1, o.0.name),
        );
    }
    if let Some(i) = org.images.iter().find(|i| i.starts_with(p)) {
        return fail(
            "cert.registry",
            format!("the list of i3cm-org names {i} under {p}"),
        );
    }
    Ok(())
}

/// Checks a module prefix: it overlaps neither a prefix of `reserved.json` nor the prefix of
/// another list of one's own, in either direction, at the `-` boundary. A reserved name
/// inside the prefix (`acme-base-`) does not matter.
pub fn check_module_prefix(p: &str, org: &OrgNames, others: &[ListFile]) -> Result<()> {
    if !is_module_prefix(p) {
        return fail("cert.module_prefix", format!("{p:?} is not a valid prefix"));
    }
    let bp = bounded(p);
    let taken = org
        .module_prefixes
        .iter()
        .map(|r| (r.as_str(), "reserved"))
        .chain(
            others
                .iter()
                .map(|l| (l.module_prefix.as_str(), l.name.as_str())),
        );
    for (r, owner) in taken {
        let br = bounded(r);
        if bp.starts_with(&br) || br.starts_with(&bp) {
            return fail(
                "cert.module_prefix",
                format!("{p} overlaps the prefix {r} ({owner})"),
            );
        }
    }
    Ok(())
}

/// The offline checks of `add-cert` (step 1). The caller then fetches the list with the
/// returned root as anchor and calls [`check_fetched_list`].
// ASSUMPTION: the error codes `cert.*` are not named by the specification.
pub fn check_add_cert(
    req: &AddCert<'_>,
    org: &OrgNames,
    others: &[ListFile],
    now: i64,
) -> Result<(ListFile, TrustedRoot)> {
    if !is_short_name(req.name) || req.name == "org" || req.name == "dev" {
        return fail(
            "cert.name",
            format!("{:?} is not a valid short name", req.name),
        );
    }
    if org.short_names.contains(req.name) || others.iter().any(|l| l.name == req.name) {
        return fail("cert.name", format!("{} is reserved or in use", req.name));
    }
    let sha = crate::sha256_hex(req.root);
    if !req.expect_sha256.eq_ignore_ascii_case(&sha) {
        return fail("cert.sha256", "the root does not match --expect-sha256");
    }
    check_url(req.url)?;
    let root = TrustedRoot::from_trusted_bytes(req.root).map_err(|e| crate::Error {
        code: "cert.root",
        detail: e.to_string(),
    })?;
    if root.expires <= now {
        return fail("cert.root", "the root is expired");
    }
    if req.registries.is_empty() {
        return fail("cert.registry", "at least one --registry is required");
    }
    for p in &req.registries {
        check_registry_prefix(p, org, others)?;
    }
    let module_prefix = req
        .module_prefix
        .clone()
        .unwrap_or_else(|| format!("{}-", req.name));
    check_module_prefix(&module_prefix, org, others)?;
    for k in &req.module_keys {
        if !trustcheck::hex::is_lower_hex(k, 64) {
            return fail(
                "cert.module_key",
                format!("{k:?} is not an ed25519 key in hex"),
            );
        }
    }
    let file = ListFile {
        format: 1,
        name: req.name.to_string(),
        url: req.url.to_string(),
        registries: req.registries.clone(),
        module_prefix,
        module_keys: req.module_keys.clone(),
        root_sha256: sha,
        pending: true,
        added: crate::format_time(now),
        confirmed: None,
    };
    Ok((file, root))
}

/// After the first fetch: every `--module-key` must be named by the list under
/// `keys/wasm-<n>.pub`. Keys the list names beyond them are reported by the client.
pub fn check_fetched_list(list: &ListFile, view: &TrustedView) -> Result<()> {
    let named: BTreeSet<String> = view
        .files
        .iter()
        .filter(|(p, _)| p.starts_with("keys/wasm-") && p.ends_with(".pub"))
        .map(|(_, b)| String::from_utf8_lossy(b).trim().to_string())
        .collect();
    if let Some(k) = list.module_keys.iter().find(|k| !named.contains(*k)) {
        return fail(
            "cert.module_key",
            format!("the list does not name the key {k}"),
        );
    }
    Ok(())
}

fn drop(out: &mut Vec<Report>, code: &'static str, list: &str, path: &str, why: String) {
    out.push(Report {
        code,
        detail: format!("list {list}: {path}: {why}"),
    });
}

/// The target files of a list that go to the proxy, and the entries dropped with a report.
///
/// For the list of i3cm-org: `images/`, `modules/`, `workers/`, `releases/` and
/// `reserved.json`. For a list of one's own: `images/` in the roles `drone`, `tool`,
/// `assets` and under one of its registry prefixes, `modules/` and `workers/` under its
/// module prefix; nothing the list of i3cm-org names itself. `keys/` never goes to the
/// proxy. An entry the proxy could not read (also an image name not in canonical form) is
/// dropped as `list.invalid_entry`, so that the rest of the list still applies.
pub fn select_files<'a>(
    short: &str,
    own: Option<&ListFile>,
    view: &'a TrustedView,
    org: &OrgNames,
) -> (BTreeMap<String, &'a [u8]>, Vec<Report>) {
    let mut sent = BTreeMap::new();
    let mut dropped = Vec::new();
    for (path, b) in &view.files {
        let top = path.split('/').next().unwrap_or("");
        if top == "keys" {
            continue;
        }
        let allowed = match own {
            None => {
                matches!(top, "images" | "modules" | "workers" | "releases")
                    || path == "reserved.json"
            }
            Some(_) => matches!(top, "images" | "modules" | "workers"),
        };
        if !allowed {
            if own.is_some() {
                drop(
                    &mut dropped,
                    "list.out_of_namespace",
                    short,
                    path,
                    "a list of one's own may not carry this".into(),
                );
            }
            continue;
        }
        let file = match parse_target_file(path, b) {
            Ok(f) => f,
            Err(e) => {
                drop(&mut dropped, "list.invalid_entry", short, path, e.detail);
                continue;
            }
        };
        match file {
            TargetFile::Image(t) => {
                if policy::image::canonical_name(&t.name).ok().as_deref() != Some(t.name.as_str()) {
                    drop(
                        &mut dropped,
                        "list.invalid_entry",
                        short,
                        path,
                        format!("{:?} is not a canonical image name", t.name),
                    );
                    continue;
                }
                if let Some(own) = own {
                    let bad_role = t
                        .roles
                        .iter()
                        .find(|r| !Role::parse(r).is_some_and(|r| r.allowed_for_own_list()));
                    if let Some(r) = bad_role {
                        drop(
                            &mut dropped,
                            "list.out_of_namespace",
                            short,
                            path,
                            format!("role {r} is not open to lists of one's own"),
                        );
                        continue;
                    }
                    if !own
                        .registries
                        .iter()
                        .any(|p| t.name.starts_with(p.as_str()))
                    {
                        drop(
                            &mut dropped,
                            "list.out_of_namespace",
                            short,
                            path,
                            format!("{} is not under a registry prefix of this list", t.name),
                        );
                        continue;
                    }
                    if org.images.contains(&t.name) || t.name.starts_with(ORG_REGISTRY) {
                        drop(
                            &mut dropped,
                            "list.shadowed",
                            short,
                            path,
                            format!("{} is named by the list of i3cm-org", t.name),
                        );
                        continue;
                    }
                }
            }
            TargetFile::Package(_, t) => {
                if let Some(own) = own {
                    if !t.name.starts_with(&bounded(&own.module_prefix)) {
                        drop(
                            &mut dropped,
                            "list.out_of_namespace",
                            short,
                            path,
                            format!("{} is not under the module prefix", t.name),
                        );
                        continue;
                    }
                    let reserved = org
                        .module_prefixes
                        .iter()
                        .any(|r| t.name.starts_with(&bounded(r)));
                    if reserved || org.packages.contains(&t.name) {
                        drop(
                            &mut dropped,
                            "list.shadowed",
                            short,
                            path,
                            format!("{} belongs to i3cm-org", t.name),
                        );
                        continue;
                    }
                }
            }
            TargetFile::Reserved(_) | TargetFile::Release(_) => {
                if own.is_some() {
                    drop(
                        &mut dropped,
                        "list.out_of_namespace",
                        short,
                        path,
                        "only the list of i3cm-org carries this".into(),
                    );
                    continue;
                }
            }
        }
        sent.insert(path.clone(), b.as_slice());
    }
    (sent, dropped)
}

/// Writes `list.json` and the copy of the root (`root.json`) of a list of one's own into
/// its directory (0700; files 0600, written under a temporary name and renamed).
pub fn save_list(dir: &Path, list: &ListFile, root: &[u8]) -> Result<()> {
    if crate::sha256_hex(root) != list.root_sha256 {
        return fail(
            "cert.root",
            "the root does not match rootSha256 of the list",
        );
    }
    let io = |e: std::io::Error| crate::Error {
        code: "cache.io",
        detail: format!("{}: {e}", dir.display()),
    };
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(io)?;
    for (name, bytes) in [
        ("root.json", root.to_vec()),
        ("list.json", serde_json::to_vec(list).expect("JSON")),
    ] {
        let tmp = dir.join(format!(".{name}.tmp"));
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(io)?;
        f.write_all(&bytes).and_then(|_| f.sync_all()).map_err(io)?;
        std::fs::rename(&tmp, dir.join(name)).map_err(io)?;
    }
    Ok(())
}

/// Reads `list.json` and `root.json` of a list of one's own; the root must match
/// `rootSha256`.
pub fn load_list(dir: &Path) -> Result<(ListFile, Vec<u8>)> {
    let read = |name: &str| {
        std::fs::read(dir.join(name)).map_err(|e| crate::Error {
            code: "cache.io",
            detail: format!("{name}: {e}"),
        })
    };
    let list = ListFile::parse(&read("list.json")?)?;
    let root = read("root.json")?;
    if crate::sha256_hex(&root) != list.root_sha256 {
        return fail("cache.invalid", "root.json does not match rootSha256");
    }
    Ok((list, root))
}

//! Checks of HTTP requests to the proxy: path normalization, the list of allowed endpoints,
//! query parameters, headers and bodies.

use crate::archive::{check_archive, ArchiveTarget};
use crate::create::check_create;
use crate::image::parse_pinned;
use crate::json;
use crate::names::{
    check_label_keys, classify_network, classify_volume, parse_block, Deployment, NetworkKind,
    VolumeKind, LABEL_BLOCK, LABEL_DEPLOYMENT, LABEL_HOST, LABEL_INSTANCE, LABEL_ROLE,
};
use crate::role::Role;
use crate::spec::{ContainerSpec, MAX_JSON_BODY};
use crate::state::{ContainerInfo, Mode, ProxyState, RuntimeView};
use crate::trust::{check_trust_update, TrustUpdate, TRUST_UPDATE_PATH};
use crate::{deny, Check, Verdict};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

/// The one accepted API version prefix: `v1.44`, the first version of the compatible API that
/// accepts several networks in `EndpointsConfig` at create time (the kernel needs four, and
/// `networks/connect` is closed). Podman's compatible API accepts any version prefix.
pub const API_VERSION: &str = "v1.44";

/// Path of the proxy's own operation `self_connect` (no Docker path; built by the proxy).
pub const SELF_CONNECT_PATH: &str = "/i3cm/self-connect";
/// Path of the proxy's own operation `take_file` (no Docker path; built by the proxy).
pub const TAKE_FILE_PATH: &str = "/i3cm/take-file";

/// Highest `tail` for logs.
// Value from the build rules of the specification.
pub const MAX_LOG_TAIL: u64 = 10_000;
/// Highest stop grace in seconds (the manifest allows `stopGrace` up to 600).
pub const MAX_STOP_GRACE: u64 = 600;

/// Headers a request may carry.
// The headers an HTTP/1.1 client needs; everything else is denied (build rules of the specification).
pub const ALLOWED_HEADERS: [&str; 7] = [
    "host",
    "user-agent",
    "accept",
    "accept-encoding",
    "content-type",
    "content-length",
    "connection",
];

/// An HTTP request as the proxy received it from the control process.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// Method, upper case.
    pub method: &'a str,
    /// Request target: path and optional query.
    pub target: &'a str,
    /// Header names and values.
    pub headers: &'a [(&'a str, &'a str)],
    /// Body.
    pub body: &'a [u8],
}

/// What the proxy does with an allowed request. It never forwards the caller's target or
/// body as received: the target is rebuilt from the checked parts, and every body is the one
/// rendered by this library.
///
/// The proxy itself must still enforce HTTP framing (one request per message, a
/// `Content-Length` that matches the body) before calling the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Forward {
    /// One of the proxy's own operations; nothing of the request goes to the runtime.
    Own(OwnOperation),
    /// A call to the runtime.
    Runtime {
        /// Method.
        method: String,
        /// Rebuilt target (path and query).
        target: String,
        /// Rebuilt body (empty for calls without body).
        body: Vec<u8>,
        /// List call: the proxy must drop every object of the answer that does not carry
        /// the instance label (see [`ProxyState::owns`]), in addition to the label filter
        /// set in `target`.
        filter_answer: bool,
        /// After a successful answer, the proxy clears `backupOpen` (this call wrote
        /// `manifest.json` into the named backup volume; one way, never undone).
        closes_backup: Option<String>,
    },
}

/// The proxy's own operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnOperation {
    /// Connect the proxy's own container to `P-ctl`.
    SelfConnect,
    /// Read the one result file from `P-basis-out` once.
    TakeFile,
    /// Take over a verified list; apply with [`ProxyState::apply_trust_update`].
    TrustUpdate(Box<TrustUpdate>),
}

/// Checks a request.
pub fn check_request(state: &ProxyState, view: &RuntimeView, req: &Request<'_>) -> Verdict {
    authorize(state, view, req).map(|_| ()).into()
}

/// Checks a request and returns what to forward.
pub fn authorize(state: &ProxyState, view: &RuntimeView, req: &Request<'_>) -> Check<Forward> {
    check(state, view, req)
}

type Query = BTreeMap<String, String>;

fn check(state: &ProxyState, view: &RuntimeView, req: &Request<'_>) -> Check<Forward> {
    for (name, _) in req.headers {
        let lower = name.to_ascii_lowercase();
        if lower == "x-registry-auth" || lower == "x-registry-config" {
            return deny(
                "header.registry_auth",
                "registry credentials are never forwarded",
            );
        }
        if !ALLOWED_HEADERS.contains(&lower.as_str()) {
            return deny(
                "header.not_allowed",
                format!("header {name} is not allowed"),
            );
        }
    }
    let (path, query) = match req.target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (req.target, None),
    };
    let query = parse_query(query)?;

    // The proxy's own operations.
    if path == SELF_CONNECT_PATH || path == TAKE_FILE_PATH {
        if req.method != "POST" || !query.is_empty() || !req.body.is_empty() {
            return deny("endpoint.not_allowed", "own operations take no arguments");
        }
        return if path == SELF_CONNECT_PATH {
            self_connect(state, view).map(|_| Forward::Own(OwnOperation::SelfConnect))
        } else {
            take_file(state, view).map(|_| Forward::Own(OwnOperation::TakeFile))
        };
    }
    if path == TRUST_UPDATE_PATH {
        if req.method != "POST" || !query.is_empty() {
            return deny(
                "endpoint.not_allowed",
                "trust-update is a POST without query",
            );
        }
        return check_trust_update(state, req.body)
            .map(|u| Forward::Own(OwnOperation::TrustUpdate(Box::new(u))));
    }

    let segs = normalize_path(path)?;
    let segs: Vec<&str> = segs.iter().map(String::as_str).collect();
    let method = req.method;
    // Overrides of the default forward (same path, re-encoded query, no body).
    let mut body_out: Vec<u8> = Vec::new();
    let mut segs_out: Vec<String> = segs.iter().map(|s| s.to_string()).collect();
    let mut query_out = query.clone();
    let mut filter_answer = false;
    let mut closes_backup: Option<String> = None;
    let instance_filter = || -> String {
        // List calls get exactly this filter; a filter of the caller is replaced (build rules of the specification).
        serde_json::json!({ "label": [format!("{LABEL_INSTANCE}={}", state.instance.as_str())] })
            .to_string()
    };

    let no_body = || -> Check {
        if req.body.is_empty() {
            Ok(())
        } else {
            deny("body.not_allowed", "this call takes no body")
        }
    };

    let result: Check = match (method, segs.as_slice()) {
        ("GET", ["_ping"] | ["version"] | ["info"]) => {
            only_keys(&query, &[])?;
            no_body()
        }
        ("GET", ["containers", "json"]) => {
            only_keys(&query, &["all", "filters"])?;
            query_out.insert("filters".into(), instance_filter());
            filter_answer = true;
            no_body()
        }
        ("POST", ["containers", "create"]) => {
            only_keys(&query, &["name"])?;
            let Some(name) = query.get("name") else {
                return deny("query.name", "a container name is required");
            };
            let spec = ContainerSpec::from_json(req.body)?;
            body_out = check_create(state, view, name, &spec)?.to_json();
            Ok(())
        }
        ("GET", ["containers", id, "json"]) => {
            only_keys(&query, &[])?;
            no_body()?;
            own_container(state, view, id).map(|_| ())
        }
        ("GET", ["containers", id, "logs"]) => {
            only_keys(
                &query,
                &[
                    "stdout",
                    "stderr",
                    "timestamps",
                    "tail",
                    "since",
                    "until",
                    "follow",
                ],
            )?;
            no_body()?;
            let c = own_container(state, view, id)?;
            if query.get("follow").is_some_and(|v| !is_false(v)) {
                return deny("logs.follow", "logs are read without follow");
            }
            match query.get("tail") {
                Some(t) if t.parse::<u64>().is_ok_and(|n| n <= MAX_LOG_TAIL) => {}
                _ => return deny("logs.limit", "logs need a numeric tail within the limit"),
            }
            if c.role() == Some(Role::KernelCli) && c.logs_taken {
                return deny(
                    "logs.once",
                    "logs of a kernel-cli container are read only once",
                );
            }
            Ok(())
        }
        ("GET", ["containers", id, "stats"]) => {
            only_keys(&query, &["stream", "one-shot"])?;
            no_body()?;
            own_container(state, view, id)?;
            match query.get("stream") {
                Some(v) if is_false(v) => Ok(()),
                _ => deny("stats.stream", "stats are read with stream=false"),
            }
        }
        ("GET", ["containers", id, "top"]) => {
            only_keys(&query, &["ps_args"])?;
            no_body()?;
            own_container(state, view, id)?;
            if query.get("ps_args").map(String::as_str) != Some("-eo huser,hgroup,pid") {
                return deny("top.args", "top only with the fixed arguments");
            }
            Ok(())
        }
        ("POST", ["containers", id, "start"]) => {
            only_keys(&query, &[])?;
            no_body()?;
            let c = own_container(state, view, id)?;
            match c.role() {
                Some(r) if r.never_started() => deny(
                    "start.never",
                    format!("containers of role {r} are never started"),
                ),
                Some(_) => Ok(()),
                None => deny("label.role", "container without a role"),
            }
        }
        ("POST", ["containers", id, "stop"]) => {
            only_keys(&query, &["t"])?;
            no_body()?;
            own_container(state, view, id)?;
            if let Some(t) = query.get("t") {
                if !stop_grace(t).is_some_and(|n| n <= MAX_STOP_GRACE) {
                    return deny("query.invalid", "stop grace out of range");
                }
            }
            Ok(())
        }
        ("DELETE", ["containers", id]) => {
            // No `force` and no `v` (build rules of the specification).
            only_keys(&query, &[])?;
            no_body()?;
            own_container(state, view, id).map(|_| ())
        }
        ("PUT", ["containers", id, "archive"]) => {
            only_keys(&query, &["path"])?;
            let c = own_container(state, view, id)?;
            let target = match (c.role(), c.deployment()) {
                (Some(Role::Pkg), Some("basis")) => ArchiveTarget::Pkg,
                (Some(Role::Secret), Some("basis")) => ArchiveTarget::BasisSecret,
                (Some(Role::Secret), Some(_)) => ArchiveTarget::DeploymentSecret,
                (Some(Role::DbCli), Some("basis")) => ArchiveTarget::BackupManifest,
                _ => {
                    return deny(
                        "archive.role",
                        "archives go only into secret, pkg and db-cli helpers",
                    )
                }
            };
            if !c.never_started {
                return deny("archive.started", "the helper must never have been started");
            }
            if query.get("path").map(String::as_str) != Some(target.path()) {
                return deny("archive.path", "the archive path is fixed");
            }
            if target == ArchiveTarget::BackupManifest {
                // Only into the open backup volume, mounted writable at the backup path.
                let Some(open) = &state.backup_open else {
                    return deny("archive.backup", "no backup is open");
                };
                if c.mounts.get(target.path()) != Some(&(open.clone(), false)) {
                    return deny(
                        "archive.backup",
                        "the helper does not carry the open backup volume writable",
                    );
                }
                closes_backup = Some(open.clone());
            }
            body_out = check_archive(state, target, req.body)?.archive;
            Ok(())
        }
        ("GET" | "HEAD", ["containers", _, "archive"]) => deny(
            "archive.read",
            "reading archives is never allowed (only the proxy's own take_file)",
        ),
        ("POST", ["images", "create"]) => {
            for k in query.keys() {
                if k != "fromImage" {
                    return deny(
                        "query.not_allowed",
                        format!("query parameter {k} is not allowed"),
                    );
                }
            }
            no_body()?;
            let Some(from) = query.get("fromImage") else {
                return deny("query.missing", "fromImage is required");
            };
            check_pull(state, from)
        }
        ("GET", ["images", "json"]) => {
            only_keys(&query, &["all", "filters", "digests"])?;
            no_body()
        }
        ("GET", ["images", rest @ .., "json"]) if !rest.is_empty() => {
            only_keys(&query, &[])?;
            no_body()
        }
        ("DELETE", ["images", rest @ ..]) if !rest.is_empty() => {
            no_body()?;
            check_image_delete(state, &rest.join("/"))?;
            only_keys(&query, &["force", "noprune"])?;
            if query.get("force").is_some_and(|v| !is_false(v)) {
                return deny("image.force", "images are deleted without force");
            }
            if query.get("noprune").is_some_and(|v| !is_false(v)) {
                return deny("query.not_allowed", "noprune is not allowed");
            }
            Ok(())
        }
        ("POST", ["networks", "create"]) => {
            only_keys(&query, &[])?;
            body_out = check_network_create(state, req.body)?;
            Ok(())
        }
        ("GET", ["networks"]) => {
            only_keys(&query, &["filters"])?;
            query_out.insert("filters".into(), instance_filter());
            filter_answer = true;
            no_body()
        }
        // Inspect of a network or volume: the proxy holds the answer, checks it is JSON and
        // answers 404 for an object without the label of this instance.
        ("GET", ["networks", _] | ["volumes", _]) => {
            only_keys(&query, &[])?;
            no_body()
        }
        ("DELETE", ["networks", id]) => {
            only_keys(&query, &[])?;
            no_body()?;
            match view.network(id) {
                Some(n) if state.owns(&n.labels) => Ok(()),
                _ => deny(
                    "network.foreign",
                    "network does not belong to this instance",
                ),
            }
        }
        ("POST", ["networks", _, "connect" | "disconnect"]) => deny(
            "network.connect",
            "networks/connect is closed; the proxy connects only itself (self_connect)",
        ),
        ("POST", ["volumes", "create"]) => {
            only_keys(&query, &[])?;
            body_out = check_volume_create(state, req.body)?;
            Ok(())
        }
        ("GET", ["volumes"]) => {
            only_keys(&query, &["filters"])?;
            query_out.insert("filters".into(), instance_filter());
            filter_answer = true;
            no_body()
        }
        ("DELETE", ["volumes", name]) => {
            only_keys(&query, &[])?;
            no_body()?;
            check_volume_delete(state, view, name)
        }
        (_, [first, ..]) => deny(
            "endpoint.not_allowed",
            format!("{method} /{first}/... is not an allowed call"),
        ),
        _ => deny("endpoint.not_allowed", "not an allowed call"),
    };
    result?;
    // Container ids are forwarded resolved to the full id.
    if segs_out.len() >= 2
        && segs_out[0] == "containers"
        && segs_out[1] != "json"
        && segs_out[1] != "create"
    {
        if let Some(c) = view.container(&segs_out[1]) {
            segs_out[1] = c.id.clone();
        }
    }
    let mut target = format!("/{API_VERSION}/{}", segs_out.join("/"));
    if !query_out.is_empty() {
        let q: Vec<String> = query_out
            .iter()
            .map(|(k, v)| format!("{}={}", encode(k), encode(v)))
            .collect();
        target.push('?');
        target.push_str(&q.join("&"));
    }
    Ok(Forward::Runtime {
        method: method.to_string(),
        target,
        body: body_out,
        filter_answer,
        closes_backup,
    })
}

/// Percent-encodes everything except unreserved characters.
fn encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn is_false(v: &str) -> bool {
    matches!(v, "0" | "false" | "False" | "FALSE")
}

fn only_keys(query: &Query, allowed: &[&str]) -> Check {
    for k in query.keys() {
        if !allowed.contains(&k.as_str()) {
            return deny(
                "query.not_allowed",
                format!("query parameter {k} is not allowed"),
            );
        }
    }
    Ok(())
}

/// Splits and checks the path: exactly the version prefix, no `//`, no `.` or `..`, no
/// percent encoding, never `/libpod/`.
pub fn normalize_path(path: &str) -> Check<Vec<String>> {
    if !path.starts_with('/') {
        return deny("path.invalid", "path must be absolute");
    }
    if path.contains('%') {
        return deny(
            "path.encoded",
            "percent encoding is not accepted in the path",
        );
    }
    if path.contains('#') || path.contains('\\') {
        return deny("path.invalid", "invalid character in path");
    }
    let segs: Vec<&str> = path[1..].split('/').collect();
    if segs.iter().any(|s| {
        !s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'@' | b'-'))
    }) {
        return deny(
            "path.invalid",
            "path segment with a character outside [A-Za-z0-9._:@-]",
        );
    }
    if segs.iter().any(|s| s.is_empty()) {
        return deny("path.invalid", "empty path segment (// or trailing /)");
    }
    if segs.iter().any(|s| *s == "." || *s == "..") {
        return deny("path.dots", "dot segments are not accepted");
    }
    if segs.iter().any(|s| s.eq_ignore_ascii_case("libpod")) {
        return deny("path.libpod", "the libpod API is closed");
    }
    if segs.first() != Some(&API_VERSION) {
        return deny(
            "path.version",
            format!("path must start with /{API_VERSION}/"),
        );
    }
    if segs.len() < 2 {
        return deny("path.invalid", "path has no endpoint");
    }
    Ok(segs[1..].iter().map(|s| s.to_string()).collect())
}

/// The grace of a `stop` (`t`, decoded): one to four decimal digits, nothing else (no sign,
/// no space). The proxy's window reads it with the same function.
pub fn stop_grace(t: &str) -> Option<u64> {
    if (1..=4).contains(&t.len()) && t.bytes().all(|c| c.is_ascii_digit()) {
        t.parse().ok()
    } else {
        None
    }
}

/// Parses the query: `key=value` pairs, percent and `+` decoded, no duplicate keys.
pub fn parse_query(query: Option<&str>) -> Check<Query> {
    let mut out = Query::new();
    let Some(q) = query else { return Ok(out) };
    if q.is_empty() {
        return Ok(out);
    }
    for pair in q.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let k = decode(k)?;
        let v = decode(v)?;
        if k.is_empty() {
            return deny("query.invalid", "empty query key");
        }
        if out.insert(k.clone(), v).is_some() {
            return deny(
                "query.duplicate",
                format!("query parameter {k} given twice"),
            );
        }
    }
    Ok(out)
}

fn decode(s: &str) -> Check<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = b
                    .get(i + 1..i + 3)
                    .and_then(|h| std::str::from_utf8(h).ok());
                let Some(v) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) else {
                    return deny("query.invalid", "invalid percent encoding in query");
                };
                out.push(v);
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    let s = String::from_utf8(out).map_err(|_| crate::Denial {
        code: "query.invalid",
        detail: "query is not UTF-8".into(),
    })?;
    if s.chars().any(char::is_control) {
        return deny("query.invalid", "control character in query");
    }
    Ok(s)
}

// `{id}` must be the exact full id or exact name of a container of this
// instance; the proxy forwards the resolved full id (build rules of the specification).
fn own_container<'v>(
    state: &ProxyState,
    view: &'v RuntimeView,
    id: &str,
) -> Check<&'v ContainerInfo> {
    match view.container(id) {
        Some(c) if state.owns(&c.labels) => Ok(c),
        _ => deny(
            "container.foreign",
            "container does not belong to this instance",
        ),
    }
}

fn check_pull(state: &ProxyState, from: &str) -> Check {
    let image = parse_pinned(from)?;
    // An image of the choice is pulled by name and digest even when the list no longer
    // names it or has expired.
    if crate::create::in_choice(state, &image) {
        return crate::create::check_chosen(state, &image);
    }
    crate::create::check_released(state, &image).map(|_| ())
}

/// `DELETE /images/{ref}` only by digest (`sha256:<hex>` or `<name>@sha256:<hex>`), and only
/// for a digest a verified list releases or this instance pulled.
fn check_image_delete(state: &ProxyState, reference: &str) -> Check {
    let digest = match reference.strip_prefix("sha256:") {
        Some(hex) => hex.to_string(),
        None => {
            parse_pinned(reference)
                .map_err(|_| crate::Denial {
                    code: "image.no_digest",
                    detail: "images are deleted only by digest".into(),
                })?
                .digest
        }
    };
    if !crate::names::is_lower_hex(&digest, 64) {
        return deny("image.no_digest", "images are deleted only by digest");
    }
    if !state.knows_digest(&digest) {
        return deny("image.unknown", "the digest is not known to this instance");
    }
    Ok(())
}

fn self_connect(state: &ProxyState, view: &RuntimeView) -> Check {
    let name = crate::names::network_name(&state.prefix(), &NetworkKind::Ctl);
    match view.network(&name) {
        Some(n)
            if state.owns(&n.labels)
                && n.internal
                && n.labels.get(LABEL_DEPLOYMENT).map(String::as_str) == Some("basis") =>
        {
            Ok(())
        }
        _ => deny(
            "self_connect.no_network",
            "the internal control network does not exist",
        ),
    }
}

fn take_file(state: &ProxyState, view: &RuntimeView) -> Check {
    if !state.features.cli_out {
        return deny("take_file.unavailable", "the kernel has no result files");
    }
    if !view.out_file_ready {
        return deny(
            "take_file.empty",
            "there is no result file to take (taken already?)",
        );
    }
    Ok(())
}

fn parse_strict<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Check<T> {
    if body.len() > MAX_JSON_BODY {
        return deny("body.too_large", "request body exceeds 64 KiB");
    }
    json::check_no_duplicate_keys(body).map_err(|e| crate::Denial {
        code: "body.invalid",
        detail: e,
    })?;
    serde_json::from_slice(body).map_err(|e| crate::Denial {
        code: "body.invalid",
        detail: e.to_string(),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct NetworkCreate {
    name: String,
    #[serde(default)]
    driver: Option<String>,
    #[serde(default)]
    internal: Option<bool>,
    #[serde(default)]
    labels: Option<BTreeMap<String, String>>,
    #[serde(default)]
    check_duplicate: Option<bool>,
    #[serde(default, rename = "EnableIPv6")]
    enable_ipv6: Option<bool>,
    #[serde(default, rename = "IPAM")]
    ipam: Option<Ipam>,
    #[serde(default)]
    options: Option<Value>,
    #[serde(default)]
    attachable: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct Ipam {
    #[serde(default)]
    driver: Option<String>,
    #[serde(default)]
    config: Option<Vec<IpamConfig>>,
    #[serde(default)]
    options: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct IpamConfig {
    subnet: String,
}

fn check_object_labels(
    state: &ProxyState,
    labels: &Option<BTreeMap<String, String>>,
    owner: &Deployment,
    block_required: bool,
) -> Check {
    let Some(labels) = labels else {
        return deny("label.missing", "the object carries no labels");
    };
    // Networks and volumes carry instance, host and deployment; volumes of a deployment
    // also the block (build rules of the specification).
    if block_required {
        check_label_keys(
            labels,
            &[LABEL_INSTANCE, LABEL_HOST, LABEL_DEPLOYMENT, LABEL_BLOCK],
            &[],
        )?;
    } else {
        check_label_keys(labels, &[LABEL_INSTANCE, LABEL_HOST, LABEL_DEPLOYMENT], &[])?;
    }
    if labels[LABEL_INSTANCE] != state.instance.as_str() {
        return deny(
            "label.instance",
            "the instance label names another instance",
        );
    }
    if labels[LABEL_HOST] != state.host_label() {
        return deny("label.host", "the host label does not match the host");
    }
    if labels[LABEL_DEPLOYMENT] != owner.as_str() {
        return deny(
            "label.deployment",
            "the deployment label does not match the name",
        );
    }
    if let Deployment::Id(e) = owner {
        let Some(known) = state.block_of(e) else {
            return deny(
                "deployment.unknown",
                "the deployment is not known to the proxy",
            );
        };
        if block_required && labels.get(LABEL_BLOCK).and_then(|b| parse_block(b)) != Some(known) {
            return deny(
                "block.mismatch",
                "the block label does not belong to this deployment",
            );
        }
    }
    Ok(())
}

fn check_network_create(state: &ProxyState, body: &[u8]) -> Check<Vec<u8>> {
    let n: NetworkCreate = parse_strict(body)?;
    let Some(kind) = classify_network(&state.prefix(), &n.name) else {
        return deny(
            "network.name",
            format!("{:?} is not a network name of this instance", n.name),
        );
    };
    check_object_labels(state, &n.labels, &kind.owner(), false)?;
    if n.driver.as_deref().unwrap_or("bridge") != "bridge" {
        return deny("network.driver", "only the bridge driver is allowed");
    }
    if n.options.as_ref().is_some_and(|o| !json::is_empty(o)) {
        return deny("network.options", "driver options are not allowed");
    }
    if n.enable_ipv6 == Some(true) || n.attachable == Some(true) {
        return deny(
            "network.options",
            "EnableIPv6 and Attachable are not allowed",
        );
    }
    let _ = n.check_duplicate;
    if n.internal.unwrap_or(false) != kind.internal() {
        return deny(
            "network.internal",
            format!(
                "network {} must {}be internal",
                n.name,
                if kind.internal() { "" } else { "not " }
            ),
        );
    }
    let mut subnets = Vec::new();
    if let Some(ipam) = &n.ipam {
        // Default IPAM, private IPv4 subnets from /24 to /29 that overlap no network or
        // route of the host (build rules of the specification).
        if ipam.driver.as_deref().unwrap_or("default") != "default"
            || ipam.options.as_ref().is_some_and(|o| !json::is_empty(o))
        {
            return deny(
                "network.ipam",
                "only the default IPAM driver without options",
            );
        }
        for c in ipam.config.iter().flatten() {
            let Some(net) = crate::state::Ipv4Net::parse(&c.subnet) else {
                return deny("network.ipam", "subnet must be a private IPv4 /24 to /29");
            };
            if !(24..=29).contains(&net.len) || !net.addr.is_private() {
                return deny("network.ipam", "subnet must be a private IPv4 /24 to /29");
            }
            if state.host_routes.iter().any(|r| r.overlaps(&net)) {
                return deny(
                    "network.subnet_overlap",
                    "subnet overlaps a network of the host",
                );
            }
            subnets.push(serde_json::json!({ "Subnet": c.subnet }));
        }
    }
    let mut out = serde_json::json!({
        "Name": n.name,
        "Driver": "bridge",
        "Internal": kind.internal(),
        "Labels": n.labels,
    });
    if !subnets.is_empty() {
        out["IPAM"] = serde_json::json!({ "Driver": "default", "Config": subnets });
    }
    Ok(out.to_string().into_bytes())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct VolumeCreate {
    name: String,
    #[serde(default)]
    driver: Option<String>,
    #[serde(default)]
    driver_opts: Option<Value>,
    #[serde(default)]
    labels: Option<BTreeMap<String, String>>,
}

fn check_volume_create(state: &ProxyState, body: &[u8]) -> Check<Vec<u8>> {
    let v: VolumeCreate = parse_strict(body)?;
    if v.driver.as_deref().unwrap_or("local") != "local" {
        return deny("volume.driver", "only the local driver is allowed");
    }
    if v.driver_opts.as_ref().is_some_and(|o| !json::is_empty(o)) {
        return deny(
            "volume.options",
            "driver options are never allowed (host directories)",
        );
    }
    let Some(kind) = classify_volume(&state.prefix(), &v.name) else {
        return deny(
            "volume.name",
            format!("{:?} is not a volume name of this instance", v.name),
        );
    };
    // On a ready instance no data volume comes into being: they are created before "ready"
    // (the database stage) and never after, whatever the controller computes.
    if state.ready
        && matches!(
            kind,
            VolumeKind::PgData | VolumeKind::Modules | VolumeKind::Data
        )
    {
        return deny(
            "volume.after_ready",
            format!(
                "{} is a data volume; on a ready instance it is never created",
                v.name
            ),
        );
    }
    let owner = kind.owner();
    let block_required = matches!(owner, Deployment::Id(_));
    let mut labels = v.labels.clone();
    // A backup volume carries the role label `backup`; the proxy sets it itself.
    let backup = matches!(kind, VolumeKind::Backup(_));
    if backup {
        if let Some(l) = labels.as_mut() {
            if l.get(LABEL_ROLE).is_some_and(|r| r != "backup") {
                return deny("label.role", "a backup volume carries only the role backup");
            }
            l.remove(LABEL_ROLE);
        }
    }
    check_object_labels(state, &labels, &owner, block_required)?;
    if backup {
        if let Some(l) = labels.as_mut() {
            l.insert(LABEL_ROLE.into(), "backup".into());
        }
    }
    match &kind {
        VolumeKind::BasisOut => deny(
            "volume.proxy_only",
            "the result volume is created and removed only by the proxy",
        ),
        VolumeKind::Certs if !state.has_mode(Mode::Backend) => deny(
            "volume.not_available",
            "certificates exist only in a backend",
        ),
        VolumeKind::Assets(_) if !state.features.assets => {
            deny("role.assets_open", "asset volumes are not decided yet")
        }
        // ASSUMPTION: only one backup is written at a time; the proxy records the new
        // volume as the open one after this call.
        VolumeKind::Backup(_) if state.backup_open.is_some() => {
            deny("backup.open", "another backup volume is still open")
        }
        _ => Ok(()),
    }?;
    let out = serde_json::json!({ "Name": v.name, "Driver": "local", "Labels": labels });
    Ok(out.to_string().into_bytes())
}

fn check_volume_delete(state: &ProxyState, view: &RuntimeView, name: &str) -> Check {
    let Some(v) = view.volume(name).filter(|v| state.owns(&v.labels)) else {
        return deny("volume.foreign", "volume does not belong to this instance");
    };
    let Some(kind) = classify_volume(&state.prefix(), &v.name) else {
        return deny("volume.foreign", "not a volume of this instance");
    };
    if kind.never_deleted() {
        return deny(
            "volume.protected",
            "data, package and certificate volumes are never deleted",
        );
    }
    if kind == VolumeKind::BasisOut {
        return deny(
            "volume.proxy_only",
            "the result volume is created and removed only by the proxy",
        );
    }
    if let VolumeKind::Backup(_) = kind {
        if state.backup_open.as_deref() != Some(name) {
            return deny(
                "volume.protected",
                "backups are never deleted, except the open one",
            );
        }
    }
    Ok(())
}

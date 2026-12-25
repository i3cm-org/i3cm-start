//! The operations on the runtime, through the proxy (`proxy.sock`): the compatible adapter.
//! No other module of the controller knows paths or bodies of the Docker-compatible API.
//! The proxy's own calls (`/i3cm/…`) live here too.

use crate::http::{self, Endpoint, Request, Response};
use crate::stop::Stop;
use policy::names::Labels;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The fixed API prefix.
pub const API: &str = "/v1.44";

/// What the runtime is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    /// Podman (the component "Podman Engine" in `/version`), else Docker.
    pub podman: bool,
    /// Version of Podman, or of the Docker engine.
    pub version: String,
    /// `ApiVersion` of the answer.
    pub api_version: String,
}

/// Lowest Podman version.
pub const MIN_PODMAN: [u64; 2] = [5, 0];
/// Lowest Docker API version.
pub const MIN_DOCKER_API: [u64; 2] = [1, 44];

/// Numeric parts of a dotted version (`5.4.2` → `[5, 4, 2]`); text after a part ends it.
pub fn version_parts(v: &str) -> Vec<u64> {
    v.split('.')
        .map(|p| {
            p.chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse::<u64>()
                .unwrap_or(0)
        })
        .collect()
}

/// Whether version `v` is at least `min`.
pub fn at_least(v: &str, min: &[u64]) -> bool {
    let mut p = version_parts(v);
    p.resize(min.len().max(p.len()), 0);
    p.as_slice() >= min
}

impl Probe {
    /// Reads `/version`.
    pub fn from_version(v: &Value) -> Probe {
        let podman = v["Components"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|c| c["Name"].as_str() == Some("Podman Engine"));
        Probe {
            podman: podman.is_some(),
            version: podman
                .and_then(|c| c["Version"].as_str())
                .or_else(|| v["Version"].as_str())
                .unwrap_or("")
                .to_string(),
            api_version: v["ApiVersion"].as_str().unwrap_or("").to_string(),
        }
    }

    /// The runtime kind for the templates.
    pub fn kind(&self) -> policy::state::RuntimeKind {
        if self.podman {
            policy::state::RuntimeKind::Podman
        } else {
            policy::state::RuntimeKind::Docker
        }
    }

    /// `runtime.too_old` when below the lowest version.
    pub fn check(&self) -> Result<(), Stop> {
        let (ok, found, want) = if self.podman {
            (
                at_least(&self.version, &MIN_PODMAN),
                &self.version,
                "Podman 5.0",
            )
        } else {
            (
                at_least(&self.api_version, &MIN_DOCKER_API),
                &self.api_version,
                "Docker 25.0 (API 1.44)",
            )
        };
        if ok {
            Ok(())
        } else {
            Err(Stop::waiting(
                "runtime.too_old",
                format!("found {found}, need at least {want}"),
                format!("update the container runtime to at least {want}"),
            ))
        }
    }
}

/// A container as a list shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Container {
    /// Full id.
    pub id: String,
    /// Name without `/`.
    pub name: String,
    /// `created`, `running`, `exited`, …
    pub state: String,
    /// Labels.
    pub labels: Labels,
}

impl Container {
    /// A label.
    pub fn label(&self, k: &str) -> Option<&str> {
        self.labels.get(k).map(String::as_str)
    }
}

/// The state of one container from `inspect`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerState {
    /// `created`, `running`, `exited`, …
    pub status: String,
    /// Exit code (0 while running).
    pub exit_code: i64,
    /// Ended for lack of memory.
    pub oom: bool,
}

/// A named object (network or volume) with its labels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// Name.
    pub name: String,
    /// Labels.
    pub labels: Labels,
}

/// The adapter on `proxy.sock`.
#[derive(Debug, Clone)]
pub struct Proxy {
    /// Path of the socket.
    pub socket: PathBuf,
    /// Timeout of one call.
    pub timeout: Duration,
}

fn labels_of(v: &Value) -> Labels {
    v.as_object()
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

/// What became of an image the controller asked to remove.
#[derive(Debug)]
pub enum ImageRemoval {
    /// Removed.
    Removed,
    /// Not there (any more).
    Gone,
    /// A container uses it; it stays.
    InUse,
    /// The proxy or the runtime refused otherwise.
    Refused(Stop),
}

/// A container or volume name goes into the path of a request only in the form the runtime
/// gives names: `[A-Za-z0-9][A-Za-z0-9_.-]*`, at most 128 bytes.
pub fn object_name(name: &str) -> Result<&str, Stop> {
    let b = name.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= 128
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(c));
    if ok {
        Ok(name)
    } else {
        Err(Stop::failed(
            "call.invalid",
            format!(
                "{:?} is not a name of a container or volume",
                name.escape_debug().to_string()
            ),
        ))
    }
}

/// What became of a volume the controller asked to remove.
#[derive(Debug)]
pub enum VolumeRemoval {
    /// Removed, or not there.
    Removed,
    /// The proxy never deletes it (data, or a closed backup).
    Protected,
    /// Not a volume of this instance.
    NotOwn,
    /// The proxy or the runtime refused otherwise (in use, runtime error).
    Refused(Stop),
}

/// Percent-encodes a query value.
pub fn encode(s: &str) -> String {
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

/// Splits the multiplexed log stream of a container without terminal; returns stdout.
/// A stream that is not multiplexed is returned as it is.
pub fn demux_stdout(raw: &[u8]) -> Vec<u8> {
    let looks_muxed = raw.len() >= 8 && matches!(raw[0], 0..=2) && raw[1..4] == [0, 0, 0];
    if !looks_muxed {
        return raw.to_vec();
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i + 8 <= raw.len() {
        let stream = raw[i];
        let n = u32::from_be_bytes([raw[i + 4], raw[i + 5], raw[i + 6], raw[i + 7]]) as usize;
        let end = (i + 8 + n).min(raw.len());
        if stream == 1 {
            out.extend_from_slice(&raw[i + 8..end]);
        }
        i = end;
    }
    out
}

/// Deadline of one pull of an image.
// ASSUMPTION: 30 minutes for one image through the proxy.
pub const PULL_TIMEOUT: Duration = Duration::from_secs(1800);

impl Proxy {
    /// The adapter on the socket at `socket`.
    pub fn new(socket: &Path) -> Proxy {
        Proxy {
            socket: socket.to_path_buf(),
            timeout: Duration::from_secs(600),
        }
    }

    /// One call; a transport failure is `runtime.unreachable`.
    pub fn call(&self, method: &str, target: &str, body: &[u8]) -> Result<Response, Stop> {
        let req = Request::new(method, target)
            .body(body)
            .timeout(self.timeout);
        http::send(&Endpoint::Unix(self.socket.clone()), &req).map_err(|e| {
            Stop::failed_with("runtime.unreachable", format!("{method} {target}: {e}"), 1)
        })
    }

    /// A call with a binary body.
    pub fn call_binary(
        &self,
        method: &str,
        target: &str,
        body: &[u8],
        content_type: &str,
    ) -> Result<Response, Stop> {
        let req = Request::new(method, target)
            .body(body)
            .content_type(content_type)
            .timeout(self.timeout);
        http::send(&Endpoint::Unix(self.socket.clone()), &req)
            .map_err(|e| Stop::failed("runtime.unreachable", format!("{method} {target}: {e}")))
    }

    /// A refusal of the proxy or the runtime as a failure.
    pub fn refused(what: &str, r: &Response) -> Stop {
        let code = r.code().unwrap_or_else(|| format!("http.{}", r.status));
        let msg = r
            .json()
            .and_then(|v| v["message"].as_str().map(str::to_string))
            .unwrap_or_else(|| String::from_utf8_lossy(&r.body).chars().take(300).collect());
        Stop::failed(
            leak_code(&code),
            format!("{what}: {} {code}: {msg}", r.status),
        )
    }

    fn json_ok(&self, method: &str, target: &str, body: &[u8]) -> Result<Value, Stop> {
        let r = self.call(method, target, body)?;
        if !r.ok() {
            return Err(Proxy::refused(&format!("{method} {target}"), &r));
        }
        if r.body.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&r.body)
            .map_err(|e| Stop::failed("runtime.invalid_answer", format!("{method} {target}: {e}")))
    }

    /// `GET /version`.
    pub fn probe(&self) -> Result<Probe, Stop> {
        let v = self.json_ok("GET", &format!("{API}/version"), &[])?;
        Ok(Probe::from_version(&v))
    }

    /// `GET /info`.
    pub fn info(&self) -> Result<Value, Stop> {
        self.json_ok("GET", &format!("{API}/info"), &[])
    }

    /// `GET /i3cm/runtime-distribution`: the distribution of a Podman in rootful mode, read by
    /// the proxy (the controller never calls below `/libpod/`). The outer error is no answer
    /// at all, or the proxy's word that the runtime itself gave none (`runtime.unavailable`:
    /// the runtime dropped out, which says nothing about its distribution); the inner one the
    /// code of the proxy (or of an answer that is not two strings), which the rule counts as
    /// root on the host.
    pub fn runtime_distribution(&self) -> Result<Result<policy::host::Distribution, String>, Stop> {
        let r = self.call("GET", "/i3cm/runtime-distribution", &[])?;
        if !r.ok() && r.code().as_deref() == Some("runtime.unavailable") {
            return Err(Proxy::refused("GET /i3cm/runtime-distribution", &r));
        }
        if !r.ok() {
            return Ok(Err(r
                .code()
                .unwrap_or_else(|| format!("http.{}", r.status))));
        }
        let v: Value = match serde_json::from_slice(&r.body) {
            Ok(v) => v,
            Err(_) => return Ok(Err("runtime.invalid_answer".into())),
        };
        match (v["distribution"].as_str(), v["variant"].as_str()) {
            (Some(d), Some(var)) => Ok(Ok(policy::host::Distribution {
                distribution: policy::host::cut(d),
                variant: policy::host::cut(var),
            })),
            _ => Ok(Err("runtime.invalid_answer".into())),
        }
    }

    /// `GET /i3cm/runtime-ids`: the subordinate IDs of a Podman; `None` if they cannot be told
    /// (an answer without them bars nothing: the start then shows what the runtime says). An
    /// error is no answer at all, or a runtime that dropped out.
    pub fn subordinate_ids(&self) -> Result<Option<policy::host::SubordinateIds>, Stop> {
        let r = self.call("GET", "/i3cm/runtime-ids", &[])?;
        if !r.ok() && r.code().as_deref() == Some("runtime.unavailable") {
            return Err(Proxy::refused("GET /i3cm/runtime-ids", &r));
        }
        let v = if r.ok() { r.json() } else { None };
        Ok(
            v.and_then(|v| match (v["uids"].as_u64(), v["gids"].as_u64()) {
                (Some(uids), Some(gids)) => Some(policy::host::SubordinateIds { uids, gids }),
                _ => None,
            }),
        )
    }

    /// The class of the runtime after the rule (`policy::host::runtime_class`): reads `/info`
    /// and, only for Podman without `name=rootless`, the distribution through the proxy. An
    /// error is no answer from the proxy at all.
    pub fn runtime_class(&self, podman: bool) -> Result<policy::host::RuntimeClass, Stop> {
        let info = self.info()?;
        let mut no_answer = None;
        let class =
            policy::host::runtime_class(podman, &info, || match self.runtime_distribution() {
                Ok(d) => d,
                Err(e) => {
                    let detail = e.detail().to_string();
                    no_answer = Some(e);
                    Err(detail)
                }
            });
        match no_answer {
            Some(e) => Err(e),
            None => Ok(class),
        }
    }

    /// All containers of the instance (the proxy filters by label).
    pub fn containers(&self) -> Result<Vec<Container>, Stop> {
        let v = self.json_ok("GET", &format!("{API}/containers/json?all=1"), &[])?;
        Ok(v.as_array()
            .into_iter()
            .flatten()
            .map(|c| Container {
                id: c["Id"].as_str().unwrap_or("").to_string(),
                name: c["Names"]
                    .as_array()
                    .and_then(|n| n.first())
                    .and_then(|n| n.as_str())
                    .unwrap_or("")
                    .trim_start_matches('/')
                    .to_string(),
                state: c["State"].as_str().unwrap_or("").to_string(),
                labels: labels_of(&c["Labels"]),
            })
            .collect())
    }

    /// `inspect` of a container; `None` when the proxy does not show it.
    pub fn inspect(&self, name: &str) -> Result<Option<Value>, Stop> {
        object_name(name)?;
        let r = self.call("GET", &format!("{API}/containers/{name}/json"), &[])?;
        match r.status {
            404 => Ok(None),
            _ if r.ok() => Ok(r.json()),
            _ => Err(Proxy::refused("inspect", &r)),
        }
    }

    /// The state of a container.
    pub fn state(&self, name: &str) -> Result<Option<ContainerState>, Stop> {
        Ok(self.inspect(name)?.map(|v| ContainerState {
            status: v["State"]["Status"].as_str().unwrap_or("").to_string(),
            exit_code: v["State"]["ExitCode"].as_i64().unwrap_or(0),
            oom: v["State"]["OOMKilled"].as_bool().unwrap_or(false),
        }))
    }

    /// `POST /containers/create`. The proxy answers `409 state.foreign_container` itself when
    /// the name is taken by an object without the label of this instance. A `409` of the
    /// runtime alone does not mean "foreign" (it may be the controller's own repetition or a
    /// left-over of its own): the container is read through the proxy, which shows only
    /// objects with the label; seen, it is ours and its id is returned; unseen, it is foreign.
    pub fn create(&self, name: &str, spec: &policy::ContainerSpec) -> Result<String, Stop> {
        let body = spec.to_json();
        let r = self.call(
            "POST",
            &format!("{API}/containers/create?name={}", encode(name)),
            &body,
        )?;
        if r.status == 409 {
            if !is_foreign(&r) {
                if let Some(v) = self.inspect(name)? {
                    return Ok(v["Id"].as_str().unwrap_or_default().to_string());
                }
            }
            return Err(foreign_object(name));
        }
        if !r.ok() {
            return Err(Proxy::refused(&format!("create {name}"), &r));
        }
        Ok(r.json()
            .and_then(|v| v["Id"].as_str().map(str::to_string))
            .unwrap_or_default())
    }

    /// `POST /i3cm/check-create`: whether the proxy would admit this create (the container
    /// of the same name taken as gone), without effect. A refusal of the create is exit 3;
    /// a reset under way (`reset.busy`, `reset.in_progress`) is exit 5 and repeatable; a
    /// proxy or runtime that cannot answer (5xx, transport) is exit 1.
    pub fn check_create(&self, name: &str, spec: &policy::ContainerSpec) -> Result<(), Stop> {
        let r = self.call(
            "POST",
            &format!("/i3cm/check-create?name={}", encode(name)),
            &spec.to_json(),
        )?;
        if r.ok() {
            return Ok(());
        }
        let refused = Proxy::refused(&format!("check-create {name}"), &r);
        let exit = match refused.code() {
            "reset.busy" | "reset.in_progress" => 5,
            _ if r.status >= 500 => 1,
            _ => 3,
        };
        Err(Stop::failed_with(
            refused.code(),
            refused.detail().to_string(),
            exit,
        ))
    }

    /// `POST /containers/{name}/start`; "already started" counts as done.
    pub fn start(&self, name: &str) -> Result<(), Stop> {
        object_name(name)?;
        let r = self.call("POST", &format!("{API}/containers/{name}/start"), &[])?;
        if r.ok() || r.status == 304 {
            Ok(())
        } else {
            Err(Proxy::refused(&format!("start {name}"), &r))
        }
    }

    /// `POST /containers/{name}/stop?t=<grace>`; "already stopped" counts as done.
    pub fn stop(&self, name: &str, grace: u64) -> Result<(), Stop> {
        object_name(name)?;
        let r = self.call(
            "POST",
            &format!("{API}/containers/{name}/stop?t={grace}"),
            &[],
        )?;
        if r.ok() || r.status == 304 {
            Ok(())
        } else {
            Err(Proxy::refused(&format!("stop {name}"), &r))
        }
    }

    /// `DELETE /containers/{name}` (without `force`); "not there" counts as done.
    pub fn remove(&self, name: &str) -> Result<(), Stop> {
        object_name(name)?;
        let r = self.call("DELETE", &format!("{API}/containers/{name}"), &[])?;
        if r.ok() || r.status == 404 {
            Ok(())
        } else {
            Err(Proxy::refused(&format!("remove {name}"), &r))
        }
    }

    /// `DELETE /volumes/{name}`. The proxy lets the controller delete only volumes it may
    /// (of the backups only the open one).
    pub fn volume_remove(&self, name: &str) -> Result<VolumeRemoval, Stop> {
        object_name(name)?;
        let r = self.call("DELETE", &format!("{API}/volumes/{name}"), &[])?;
        Ok(if r.ok() || r.status == 404 {
            VolumeRemoval::Removed
        } else {
            match r.code().as_deref() {
                Some("volume.protected") => VolumeRemoval::Protected,
                Some("volume.foreign") => VolumeRemoval::NotOwn,
                _ => VolumeRemoval::Refused(Proxy::refused(&format!("remove volume {name}"), &r)),
            }
        })
    }

    /// The standard output of a container, at most `tail` lines, without following.
    pub fn logs(&self, name: &str, tail: u64) -> Result<Vec<u8>, Stop> {
        object_name(name)?;
        let r = self.call(
            "GET",
            &format!("{API}/containers/{name}/logs?stdout=1&stderr=0&tail={tail}"),
            &[],
        )?;
        if !r.ok() {
            return Err(Proxy::refused(&format!("logs {name}"), &r));
        }
        Ok(demux_stdout(&r.body))
    }

    /// `PUT /containers/{name}/archive?path=<dir>`: one file into a never started helper.
    pub fn put_archive(&self, name: &str, dir: &str, tar: &[u8]) -> Result<(), Stop> {
        object_name(name)?;
        let r = self.call_binary(
            "PUT",
            &format!("{API}/containers/{name}/archive?path={}", encode(dir)),
            tar,
            "application/x-tar",
        )?;
        if r.ok() {
            Ok(())
        } else {
            Err(Proxy::refused(&format!("archive into {name}"), &r))
        }
    }

    /// Whether the image `<name>@sha256:<hex>` is present, and its id.
    pub fn image(&self, reference: &str) -> Result<Option<Value>, Stop> {
        let r = self.call("GET", &format!("{API}/images/{reference}/json"), &[])?;
        match r.status {
            404 => Ok(None),
            _ if r.ok() => Ok(r.json()),
            _ => Err(Proxy::refused("image", &r)),
        }
    }

    /// `DELETE /images/<name>@sha256:<hex>`, always without `force`: the runtime refuses an
    /// image any container uses (`InUse`), also a stopped one of another instance.
    pub fn remove_image(&self, reference: &str) -> Result<ImageRemoval, Stop> {
        let r = self.call("DELETE", &format!("{API}/images/{reference}"), &[])?;
        Ok(match r.status {
            404 => ImageRemoval::Gone,
            409 => ImageRemoval::InUse,
            _ if r.ok() => ImageRemoval::Removed,
            _ => ImageRemoval::Refused(Proxy::refused(&format!("remove {reference}"), &r)),
        })
    }

    /// `POST /images/create?fromImage=<reference>`; the progress stream is information only.
    pub fn pull(&self, reference: &str) -> Result<(), Stop> {
        // A pull streams its progress for as long as the download takes: a deadline of its
        // own, longer than that of other calls.
        let mut p = self.clone();
        p.timeout = p.timeout.max(PULL_TIMEOUT);
        let r = p.call(
            "POST",
            &format!("{API}/images/create?fromImage={}", encode(reference)),
            &[],
        )?;
        if r.ok() {
            Ok(())
        } else {
            Err(Proxy::refused(&format!("pull {reference}"), &r))
        }
    }

    /// Networks of the instance.
    pub fn networks(&self) -> Result<Vec<Named>, Stop> {
        let v = self.json_ok("GET", &format!("{API}/networks"), &[])?;
        Ok(named(&v))
    }

    /// The first IPv4 subnet of a network of the instance, as `address/length`; `None` if the
    /// network does not exist. The proxy reads the same field for its own comparison.
    pub fn network_subnet(&self, name: &str) -> Result<Option<String>, Stop> {
        let v = self.json_ok("GET", &format!("{API}/networks"), &[])?;
        let Some(net) = v
            .as_array()
            .into_iter()
            .flatten()
            .find(|n| n["Name"].as_str() == Some(name))
        else {
            return Ok(None);
        };
        net["IPAM"]["Config"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|c| c["Subnet"].as_str().and_then(policy::state::Ipv4Net::parse))
            .map(|n| Some(format!("{}/{}", n.addr, n.len)))
            .next()
            .ok_or_else(|| {
                Stop::failed(
                    "network.no_subnet",
                    format!("the runtime names no IPv4 subnet of the network {name}"),
                )
            })
    }

    /// Volumes of the instance.
    pub fn volumes(&self) -> Result<Vec<Named>, Stop> {
        let v = self.json_ok("GET", &format!("{API}/volumes"), &[])?;
        Ok(named(&v["Volumes"]))
    }

    /// Creates a network of the instance.
    pub fn network_create(&self, name: &str, internal: bool, labels: &Labels) -> Result<(), Stop> {
        let body =
            json!({"Name": name, "Driver": "bridge", "Internal": internal, "Labels": labels});
        let r = self.call(
            "POST",
            &format!("{API}/networks/create"),
            body.to_string().as_bytes(),
        )?;
        // A plain 409 is a network of the same name; whether it is ours, the listing through
        // the proxy (with the label) tells afterwards.
        if r.status == 409 && is_foreign(&r) {
            Err(foreign_object(name))
        } else if r.ok() || r.status == 409 {
            Ok(())
        } else {
            Err(Proxy::refused(&format!("network {name}"), &r))
        }
    }

    /// Creates a volume of the instance.
    pub fn volume_create(&self, name: &str, labels: &Labels) -> Result<(), Stop> {
        let body = json!({"Name": name, "Driver": "local", "Labels": labels});
        let r = self.call(
            "POST",
            &format!("{API}/volumes/create"),
            body.to_string().as_bytes(),
        )?;
        if r.status == 409 && is_foreign(&r) {
            Err(foreign_object(name))
        } else if r.ok() {
            Ok(())
        } else {
            Err(Proxy::refused(&format!("volume {name}"), &r))
        }
    }

    /// `POST /i3cm/self-connect`.
    pub fn self_connect(&self) -> Result<(), Stop> {
        self.json_ok("POST", "/i3cm/self-connect", &[]).map(|_| ())
    }

    /// `GET /i3cm/trust`: versions of the lists, the choice and the previous choice.
    pub fn trust(&self) -> Result<tuf::proxy::ProxyTrust, Stop> {
        let r = self.call("GET", "/i3cm/trust", &[])?;
        if r.ok() {
            tuf::proxy::ProxyTrust::parse(&r.body).map_err(|e| Stop::failed(e.code, e.detail))
        } else {
            Err(Proxy::refused("trust", &r))
        }
    }

    /// `POST /i3cm/trust-update`; the raw answer.
    pub fn trust_update(&self, body: &[u8]) -> Result<Response, Stop> {
        self.call("POST", "/i3cm/trust-update", body)
    }

    /// `POST /i3cm/release`; the raw answer.
    pub fn release(&self, set: &str) -> Result<Response, Stop> {
        self.call(
            "POST",
            "/i3cm/release",
            json!({ "set": set }).to_string().as_bytes(),
        )
    }

    /// `GET /i3cm/self`.
    pub fn own_image(&self) -> Result<Value, Stop> {
        self.json_ok("GET", "/i3cm/self", &[])
    }

    /// `ready` and the id of a begun `reset-state` from `GET /i3cm/self` (told also when the
    /// proxy cannot identify the own container).
    pub fn reset_of_proxy(&self) -> Result<(bool, Option<String>), Stop> {
        let r = self.call("GET", "/i3cm/self", &[])?;
        let v: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
        match v["ready"].as_bool() {
            Some(ready) => Ok((ready, v["reset"].as_str().map(str::to_string))),
            None => Err(Proxy::refused("self", &r)),
        }
    }

    /// `ready` and a begun reset from `GET /i3cm/self`, asked with a short deadline at the
    /// begin of every run. Without an answer that carries `ready` (no socket, no answer in
    /// time, an invalid answer) the state is unknown, never "not ready":
    /// `proxy.unavailable`.
    pub fn ready_of_proxy(&self, deadline: Duration) -> Result<(bool, Option<String>), Stop> {
        let unavailable = |detail: String| {
            Stop::waiting(
                "proxy.unavailable",
                detail,
                "wait; the proxy of i3cm-start is started again by the container if it ends",
            )
        };
        let req = Request::new("GET", "/i3cm/self").timeout(deadline);
        let r = http::send(&Endpoint::Unix(self.socket.clone()), &req)
            .map_err(|e| unavailable(format!("GET /i3cm/self: {e}")))?;
        let v: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
        match v["ready"].as_bool() {
            Some(ready) => Ok((ready, v["reset"].as_str().map(str::to_string))),
            None => Err(unavailable(format!(
                "GET /i3cm/self: an answer without ready (status {})",
                r.status
            ))),
        }
    }

    /// `POST /i3cm/persons`.
    pub fn persons(&self, persons: &[(String, String)]) -> Result<(), Stop> {
        let p: Vec<Value> = persons
            .iter()
            .map(|(t, l)| json!({"tenant": t, "login": l}))
            .collect();
        self.json_ok(
            "POST",
            "/i3cm/persons",
            json!({ "persons": p }).to_string().as_bytes(),
        )
        .map(|_| ())
    }

    /// `POST /i3cm/ready`.
    pub fn ready(&self) -> Result<(), Stop> {
        self.json_ok("POST", "/i3cm/ready", &[]).map(|_| ())
    }
}

fn named(v: &Value) -> Vec<Named> {
    v.as_array()
        .into_iter()
        .flatten()
        .map(|n| Named {
            name: n["Name"].as_str().unwrap_or("").to_string(),
            labels: labels_of(&n["Labels"]),
        })
        .collect()
}

/// Codes of the proxy and the runtime are not known at compile time; the few the controller
/// acts on are mapped to static codes, all others become `runtime.refused`.
pub fn leak_code(code: &str) -> &'static str {
    const KNOWN: &[&str] = &[
        "logs.stale",
        "logs.once",
        "trust.chain_missing",
        "trust.stale",
        "trust.too_large",
        "trust.unknown_list",
        "trust.reserved_missing",
        "trust.target_invalid",
        "trust.signature",
        "trust.expired",
        "release.unknown",
        "release.withdrawn",
        "release.gone",
        "release.stale",
        "persons.after_ready",
        "list.expired",
        "image.unknown",
        "image.digest",
        "template.mismatch",
        "label.spec",
        "runtime.too_large",
        "endpoint.not_allowed",
        "start.never",
        "self.not_self",
        "self.inspect",
        "backup.exists",
        "backup.open",
        "backup.name_invalid",
        "backup.writer_running",
        "start.once",
        "image.not_in_release",
        "image.untrusted_registry",
        "image.role",
        "role.exists",
        "reset.in_progress",
        "reset.busy",
        "release.not_approved",
        "volume.protected",
        "volume.after_ready",
        "release.fixed",
        "runtime.unavailable",
        "reset.containers_present",
        "proxy.unavailable",
    ];
    KNOWN
        .iter()
        .find(|k| **k == code)
        .copied()
        .unwrap_or("runtime.refused")
}

/// Labels of a network or volume of the base set.
pub fn basis_labels(instance: &str, host: &str) -> Labels {
    let mut l = BTreeMap::new();
    l.insert(policy::names::LABEL_INSTANCE.into(), instance.into());
    l.insert(policy::names::LABEL_HOST.into(), host.into());
    l.insert(policy::names::LABEL_DEPLOYMENT.into(), "basis".into());
    l
}

/// The proxy's own answer for a name taken by an object without the label of this instance.
fn is_foreign(r: &Response) -> bool {
    r.code().as_deref() == Some("state.foreign_container")
}

/// The named case for a foreign object under a name of the instance.
pub fn foreign_object(name: &str) -> Stop {
    Stop::halt(
        "state.foreign_container",
        format!("the name {name} is taken by an object without the label of this instance"),
        format!("remove or rename {name}; nothing was changed"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert!(at_least("5.4.2", &MIN_PODMAN));
        assert!(at_least("5.0", &MIN_PODMAN));
        assert!(!at_least("4.9.4", &MIN_PODMAN));
        assert!(at_least("1.44", &MIN_DOCKER_API));
        assert!(at_least("1.47", &MIN_DOCKER_API));
        assert!(!at_least("1.43", &MIN_DOCKER_API));
        let p = Probe::from_version(&json!({
            "Version": "5.4.2", "ApiVersion": "1.41",
            "Components": [{"Name": "Podman Engine", "Version": "5.4.2"}]
        }));
        assert!(p.podman && p.check().is_ok());
        let d = Probe::from_version(&json!({"Version": "24.0.7", "ApiVersion": "1.43"}));
        assert_eq!(d.check().unwrap_err().code(), "runtime.too_old");
    }

    #[test]
    fn log_streams() {
        let mut raw = vec![1, 0, 0, 0, 0, 0, 0, 3];
        raw.extend_from_slice(b"abc");
        raw.extend_from_slice(&[2, 0, 0, 0, 0, 0, 0, 2]);
        raw.extend_from_slice(b"xx");
        raw.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 1]);
        raw.extend_from_slice(b"d");
        assert_eq!(demux_stdout(&raw), b"abcd");
        assert_eq!(demux_stdout(b"plain text"), b"plain text");
    }

    #[test]
    fn object_names_in_paths() {
        assert!(object_name("i3cm-basis-kernel").is_ok());
        assert!(object_name("i3cm_pgdata").is_ok());
        assert!(object_name(&"a".repeat(64)).is_ok());
        let long = "a".repeat(129);
        for bad in [
            "",
            "..",
            "../containers/x",
            "a/b",
            "a?b",
            "a\0b",
            "-a",
            long.as_str(),
        ] {
            assert!(object_name(bad).is_err(), "{bad:?}");
        }
    }
}

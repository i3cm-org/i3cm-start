//! The launcher: the template `self` of the durable container and the list `launch` of the
//! runtime calls the launcher may make.
//!
//! A container started without the state volume does not manage the instance. It creates
//! the durable container from the fixed template `self`, hands over, and only reads its
//! output afterwards. Until the hand-over it talks to the runtime socket directly, but only
//! with the calls of [`check_launch`]; everything else is denied before it reaches the
//! socket.
//!
//! Neither the template nor the list is reachable through the proxy: they are not a
//! [`crate::Role`], so `containers/create` at the proxy's socket never renders them.

use crate::request::{normalize_path, parse_query};
use crate::{deny, Check, Verdict};
use serde_json::{json, Value};

/// Label on the durable container and its volume: the instance name.
pub const LABEL_START: &str = "i3cm.start";
/// Mount point of the runtime socket in the durable container.
pub const SELF_SOCKET: &str = "/run/i3cm/runtime.sock";
/// Mount point of the state volume.
pub const SELF_STATE: &str = "/var/lib/i3cm-start";
/// Stop timeout of the durable container, in seconds.
pub const SELF_STOP_TIMEOUT: u64 = 30;

/// The runtime behind the socket, as far as the template depends on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeKind {
    /// Podman (Docker-compatible API).
    Podman,
    /// Docker.
    Docker,
}

/// What the template `self` is filled with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfValues {
    /// Instance name.
    pub instance: String,
    /// Id of the launcher's own image, `sha256:<64 hex>` (never a tag).
    pub image_id: String,
    /// Arguments of the durable container (`up <profile> …`, without `--replace`).
    pub args: Vec<String>,
    /// Source of the runtime socket on the host (read from the launcher's own mount).
    pub socket_source: String,
    /// Whether the runtime reports SELinux.
    pub selinux: bool,
    /// The runtime.
    pub runtime: RuntimeKind,
}

/// Name of the durable container: `i3cm-start` or `i3cm-start-<instance>`.
pub fn container_name(instance: &str) -> String {
    if instance == "i3cm" {
        "i3cm-start".into()
    } else {
        format!("i3cm-start-{instance}")
    }
}

/// Name of the state volume: `i3cm-start-state` or `i3cm-start-<instance>-state`.
pub fn volume_name(instance: &str) -> String {
    format!("{}-state", container_name(instance))
}

fn is_image_id(s: &str) -> bool {
    s.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
}

fn is_container_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// Renders the body of `POST /containers/create` for the durable container.
pub fn render_self(v: &SelfValues) -> Check<Value> {
    if crate::names::InstanceName::new(&v.instance).is_err() {
        return deny("launch.instance", "invalid instance name");
    }
    if !is_image_id(&v.image_id) {
        return deny(
            "launch.image",
            "the image is named by its id, never by a tag",
        );
    }
    if v.args
        .iter()
        .any(|a| a == "--replace" || a.starts_with("--replace="))
    {
        return deny("launch.args", "the durable container never gets --replace");
    }
    if v.args.iter().any(|a| a.chars().any(char::is_control)) {
        return deny("launch.args", "control character in an argument");
    }
    if !v.socket_source.starts_with('/') || v.socket_source.contains("..") {
        return deny(
            "launch.socket",
            "the socket source must be an absolute path",
        );
    }
    let mut security = vec![json!("no-new-privileges")];
    if v.selinux {
        security.push(json!("label=disable"));
    }
    // ASSUMPTION: under Podman the durable container joins the network `podman`, under Docker
    // the default `bridge`; both are bridge networks the proxy can later connect to `P-ctl`.
    let network = match v.runtime {
        RuntimeKind::Podman => "podman",
        RuntimeKind::Docker => "bridge",
    };
    Ok(json!({
        "Image": v.image_id,
        "Cmd": v.args,
        "Labels": { LABEL_START: v.instance },
        "StopTimeout": SELF_STOP_TIMEOUT,
        "HostConfig": {
            "RestartPolicy": {"Name": "always"},
            "ReadonlyRootfs": true,
            "Tmpfs": {"/run": "rw,nosuid,nodev", "/tmp": "rw,nosuid,nodev"},
            "CapDrop": ["ALL"],
            "CapAdd": ["SETUID", "SETGID"],
            "SecurityOpt": security,
            "NetworkMode": network,
            "Mounts": [
                {"Type": "bind", "Source": v.socket_source, "Target": SELF_SOCKET},
                {"Type": "volume", "Source": volume_name(&v.instance), "Target": SELF_STATE},
            ],
        },
    }))
}

/// What the launcher knows when it makes a call; filled step by step (L2: own ids, L3: the
/// container found, L5: the container created).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchState {
    /// Instance name.
    pub instance: String,
    /// Id of the launcher's own container (from `/etc/hostname`, confirmed).
    pub own_container: String,
    /// Id of the launcher's own image.
    pub own_image: Option<String>,
    /// Id of the durable container found in L3.
    pub found: Option<String>,
    /// Id of the container the launcher's own `create` returned (L5).
    pub created: Option<String>,
    /// `--replace` was given.
    pub replace: bool,
    /// The rendered template `self`, once known.
    pub self_body: Option<Value>,
}

/// Checks one call of the launcher against the list `launch`.
pub fn check_launch(s: &LaunchState, method: &str, target: &str, body: &[u8]) -> Verdict {
    match launch_call(s, method, target, body) {
        Ok(()) => Verdict::Allow,
        Err(d) => Verdict::Deny(d),
    }
}

fn launch_call(s: &LaunchState, method: &str, target: &str, body: &[u8]) -> Check {
    // The one call of the libpod API in the list: the distribution of a Podman in rootful
    // mode (is it a podman machine?), exactly this form, without query and body. Every other
    // path below `/libpod/` stays closed (`path.libpod` below).
    if method == "GET" && target == crate::host::LIBPOD_INFO {
        return if body.is_empty() {
            Ok(())
        } else {
            deny("launch.body", "no body allowed here")
        };
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    let segs = normalize_path(path)?;
    let q = parse_query(query)?;
    let segs: Vec<&str> = segs.iter().map(String::as_str).collect();
    let no_query = || -> Check {
        if q.is_empty() {
            Ok(())
        } else {
            deny("launch.query", "no query allowed here")
        }
    };
    let no_body = || -> Check {
        if body.is_empty() {
            Ok(())
        } else {
            deny("launch.body", "no body allowed here")
        }
    };
    let name = container_name(&s.instance);
    let is = |id: &Option<String>, x: &str| id.as_deref() == Some(x);
    let ours = |x: &str| is(&s.created, x) || is(&s.found, x);
    match (method, segs.as_slice()) {
        ("GET", ["version"]) | ("GET", ["info"]) => {
            no_query()?;
            no_body()
        }
        ("GET", ["containers", id, "json"]) if *id == s.own_container || is(&s.found, id) => {
            no_query()?;
            no_body()
        }
        ("GET", ["images", id, "json"]) if is(&s.own_image, id) => {
            no_query()?;
            no_body()
        }
        ("GET", ["containers", "json"]) => {
            no_body()?;
            let want = json!({"name": [name]});
            let filters = q.get("filters").map(|f| serde_json::from_str::<Value>(f));
            let all = q.get("all").map(String::as_str);
            let keys_ok = q.keys().all(|k| k == "filters" || k == "all");
            match (filters, all) {
                (Some(Ok(f)), Some("true") | Some("1") | None) if f == want && keys_ok => Ok(()),
                _ => deny(
                    "launch.filter",
                    format!("the list needs exactly the filter on the name {name}"),
                ),
            }
        }
        ("GET", ["volumes", v]) if *v == volume_name(&s.instance) => {
            no_query()?;
            no_body()
        }
        ("POST", ["volumes", "create"]) => {
            no_query()?;
            let want = json!({"Name": volume_name(&s.instance),
                              "Labels": {LABEL_START: s.instance}});
            match serde_json::from_slice::<Value>(body) {
                Ok(b) if b == want => Ok(()),
                _ => deny("launch.volume", "only the state volume with its label"),
            }
        }
        ("POST", ["containers", "create"]) => {
            if q.len() != 1 || q.get("name") != Some(&name) {
                return deny("launch.name", format!("the container is named {name}"));
            }
            let Some(want) = &s.self_body else {
                return deny("launch.order", "the template self is not rendered yet");
            };
            match serde_json::from_slice::<Value>(body) {
                Ok(b) if &b == want => Ok(()),
                _ => deny("launch.template", "only the template self"),
            }
        }
        ("POST", ["containers", id, "start"]) if ours(id) => {
            no_query()?;
            no_body()
        }
        ("POST", ["containers", id, "attach"]) if ours(id) => {
            no_body()?;
            let want: [(&str, &str); 3] = [("stream", "1"), ("stdout", "1"), ("stderr", "1")];
            let ok = q.len() == 3
                && want
                    .iter()
                    .all(|(k, v)| q.get(*k).map(String::as_str) == Some(*v));
            if ok {
                Ok(())
            } else {
                deny(
                    "launch.attach",
                    "attach only with stream=1&stdout=1&stderr=1",
                )
            }
        }
        ("POST", ["containers", id, "stop"]) if s.replace && is(&s.found, id) => {
            no_body()?;
            if q.len() == 1 && q.get("t").map(String::as_str) == Some("30") {
                Ok(())
            } else {
                deny("launch.stop", "stop only with t=30")
            }
        }
        ("DELETE", ["containers", id]) if s.replace && is(&s.found, id) => {
            no_body()?;
            no_query()
        }
        _ => deny(
            "launch.not_allowed",
            format!("{method} {path} is not in the list launch"),
        ),
    }
    .and_then(|()| {
        // Ids in paths are full ids (or the image id); a short or foreign id never matches.
        let id_ok = segs.iter().all(|seg| {
            !(seg.len() >= 12 && seg.bytes().all(|c| c.is_ascii_hexdigit())) || is_container_id(seg)
        });
        if id_ok {
            Ok(())
        } else {
            deny("launch.id", "only full container ids")
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const FOUND: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const NEW: &str = "3333333333333333333333333333333333333333333333333333333333333333";

    fn image() -> String {
        format!("sha256:{}", "4".repeat(64))
    }

    fn values() -> SelfValues {
        SelfValues {
            instance: "i3cm".into(),
            image_id: image(),
            args: ["up", "single", "--development"].map(String::from).to_vec(),
            socket_source: "/run/user/1000/podman/podman.sock".into(),
            selinux: false,
            runtime: RuntimeKind::Podman,
        }
    }

    fn state() -> LaunchState {
        LaunchState {
            instance: "i3cm".into(),
            own_container: OWN.into(),
            own_image: Some(image()),
            found: None,
            created: None,
            replace: false,
            self_body: Some(render_self(&values()).unwrap()),
        }
    }

    fn allow(s: &LaunchState, m: &str, t: &str, b: &[u8]) -> bool {
        check_launch(s, m, t, b).is_allow()
    }

    #[test]
    fn the_template_self() {
        let b = render_self(&values()).unwrap();
        assert_eq!(b["Image"], json!(image()));
        assert_eq!(b["HostConfig"]["RestartPolicy"]["Name"], "always");
        assert_eq!(b["HostConfig"]["ReadonlyRootfs"], true);
        assert_eq!(b["HostConfig"]["CapDrop"], json!(["ALL"]));
        assert_eq!(b["HostConfig"]["CapAdd"], json!(["SETUID", "SETGID"]));
        assert_eq!(b["HostConfig"]["SecurityOpt"], json!(["no-new-privileges"]));
        assert_eq!(b["HostConfig"]["NetworkMode"], "podman");
        assert_eq!(b["Labels"], json!({"i3cm.start": "i3cm"}));
        assert_eq!(b["StopTimeout"], 30);
        assert_eq!(b["HostConfig"]["Mounts"][0]["Target"], SELF_SOCKET);
        assert_eq!(b["HostConfig"]["Mounts"][1]["Source"], "i3cm-start-state");
        assert!(b["HostConfig"].get("PortBindings").is_none());
        let mut v = values();
        v.selinux = true;
        v.runtime = RuntimeKind::Docker;
        let b = render_self(&v).unwrap();
        assert_eq!(b["HostConfig"]["SecurityOpt"][1], "label=disable");
        assert_eq!(b["HostConfig"]["NetworkMode"], "bridge");
        for bad in [
            SelfValues {
                image_id: "ghcr.io/i3cm-org/i3cm-start:0.1".into(),
                ..values()
            },
            SelfValues {
                args: vec!["up".into(), "--replace".into()],
                ..values()
            },
            SelfValues {
                socket_source: "run/podman.sock".into(),
                ..values()
            },
            SelfValues {
                instance: "Bad".into(),
                ..values()
            },
        ] {
            assert!(render_self(&bad).is_err(), "{bad:?}");
        }
        assert_eq!(container_name("prod"), "i3cm-start-prod");
        assert_eq!(volume_name("prod"), "i3cm-start-prod-state");
    }

    #[test]
    fn the_list_launch() {
        let mut s = state();
        assert!(allow(&s, "GET", "/v1.44/version", b""));
        assert!(allow(&s, "GET", "/v1.44/info", b""));
        // Only this form of the libpod API: the distribution of Podman in rootful mode.
        assert!(allow(&s, "GET", "/v1.44/libpod/info", b""));
        assert!(allow(
            &s,
            "GET",
            &format!("/v1.44/containers/{OWN}/json"),
            b""
        ));
        assert!(allow(
            &s,
            "GET",
            &format!("/v1.44/images/{}/json", image()),
            b""
        ));
        let filter = "filters=%7B%22name%22%3A%5B%22i3cm-start%22%5D%7D&all=true";
        assert!(allow(
            &s,
            "GET",
            &format!("/v1.44/containers/json?{filter}"),
            b""
        ));
        assert!(allow(&s, "GET", "/v1.44/volumes/i3cm-start-state", b""));
        let vol = br#"{"Name":"i3cm-start-state","Labels":{"i3cm.start":"i3cm"}}"#;
        assert!(allow(&s, "POST", "/v1.44/volumes/create", vol));
        let body = serde_json::to_vec(s.self_body.as_ref().unwrap()).unwrap();
        assert!(allow(
            &s,
            "POST",
            "/v1.44/containers/create?name=i3cm-start",
            &body
        ));
        // Before create returned an id, nothing can be started.
        assert!(!allow(
            &s,
            "POST",
            &format!("/v1.44/containers/{NEW}/start"),
            b""
        ));
        s.created = Some(NEW.into());
        assert!(allow(
            &s,
            "POST",
            &format!("/v1.44/containers/{NEW}/start"),
            b""
        ));
        assert!(allow(
            &s,
            "POST",
            &format!("/v1.44/containers/{NEW}/attach?stream=1&stdout=1&stderr=1"),
            b""
        ));
        // Without --replace no stop or delete.
        s.found = Some(FOUND.into());
        assert!(!allow(
            &s,
            "POST",
            &format!("/v1.44/containers/{FOUND}/stop?t=30"),
            b""
        ));
        assert!(!allow(
            &s,
            "DELETE",
            &format!("/v1.44/containers/{FOUND}"),
            b""
        ));
        s.replace = true;
        assert!(allow(
            &s,
            "POST",
            &format!("/v1.44/containers/{FOUND}/stop?t=30"),
            b""
        ));
        assert!(allow(
            &s,
            "DELETE",
            &format!("/v1.44/containers/{FOUND}"),
            b""
        ));
    }

    #[test]
    fn everything_else_is_denied() {
        let mut s = state();
        s.found = Some(FOUND.into());
        s.replace = true;
        let body = serde_json::to_vec(s.self_body.as_ref().unwrap()).unwrap();
        let mut other = s.self_body.clone().unwrap();
        other["HostConfig"]["Privileged"] = json!(true);
        let other = serde_json::to_vec(&other).unwrap();
        for (m, t, b) in [
            ("GET", "/v1.44/containers/json".to_string(), &b""[..]),
            ("GET", "/v1.44/containers/json?filters=%7B%7D".into(), b""),
            ("GET", "/v1.44/networks".into(), b""),
            ("GET", "/v1.44/volumes/other".into(), b""),
            ("GET", format!("/v1.44/containers/{NEW}/json"), b""),
            ("GET", "/v1.44/images/json".into(), b""),
            (
                "POST",
                "/v1.44/containers/create?name=other".into(),
                &body[..],
            ),
            (
                "POST",
                "/v1.44/containers/create?name=i3cm-start".into(),
                &other[..],
            ),
            (
                "POST",
                "/v1.44/volumes/create".into(),
                br#"{"Name":"i3cm-start-state"}"#,
            ),
            ("DELETE", format!("/v1.44/containers/{FOUND}?force=1"), b""),
            ("POST", format!("/v1.44/containers/{FOUND}/stop"), b""),
            (
                "POST",
                format!("/v1.44/containers/{FOUND}/attach?stream=1&stdin=1"),
                b"",
            ),
            ("POST", format!("/v1.44/containers/{OWN}/start"), b""),
            ("POST", "/v1.44/containers/2222/start".into(), b""),
            ("GET", "/v1.44/libpod/info".into(), b"{}"),
            ("GET", "/v1.44/libpod/info?x=1".into(), b""),
            ("GET", "/v1.44/libpod/info?".into(), b""),
            ("GET", "/libpod/info".into(), b""),
            ("GET", "/v1.43/libpod/info".into(), b""),
            ("GET", "/v5.0.0/libpod/info".into(), b""),
            ("GET", "/v1.44/libpod/info/".into(), b""),
            ("GET", "/v1.44/libpod/version".into(), b""),
            ("GET", "/v1.44/libpod/containers/json".into(), b""),
            ("GET", "/v1.44/LIBPOD/info".into(), b""),
            ("POST", "/v1.44/libpod/info".into(), b""),
            ("GET", "/v1.43/version".into(), b""),
            ("POST", format!("/v1.44/containers/{FOUND}/exec"), b""),
            ("GET", "/v1.44/version".into(), b"{}"),
            ("POST", "/v1.44/images/create?fromImage=x".into(), b""),
        ] {
            assert!(!allow(&s, m, &t, b), "{m} {t}");
        }
    }
}

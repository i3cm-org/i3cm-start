//! Containers without root: the runtime must report itself as rootless in the compatible
//! `/info`. A Docker daemon as root (also Docker Desktop) and Podman in rootful mode wait with
//! `runtime.root_socket` before anything is created; Docker rootless starts with a notice.

mod common;

use common::*;
use controld::commands::Shared;
use controld::ctlsock::CommandRequest;
use controld::run::Ctl;
use serde_json::{json, Value};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

fn docker() -> Value {
    json!({"Version": "27.3.1", "ApiVersion": "1.47", "Components": [{"Name": "Engine"}]})
}

fn podman() -> Value {
    json!({"Version": "5.4.2", "ApiVersion": "1.41",
        "Components": [{"Name": "Podman Engine", "Version": "5.4.2"}]})
}

/// The answers of `/info` the rule refuses, with the `/version` that goes with them.
fn refused() -> Vec<(&'static str, Value, Value)> {
    vec![
        (
            "Docker with a daemon as root",
            docker(),
            json!({"SecurityOptions": ["name=seccomp,profile=builtin", "name=cgroupns"]}),
        ),
        ("an answer without the entry", docker(), json!({})),
        (
            "a daemon as root that says it is Docker Desktop",
            docker(),
            json!({"SecurityOptions": ["name=seccomp,profile=builtin", "name=cgroupns"],
                "OperatingSystem": "Docker Desktop", "Name": "docker-desktop"}),
        ),
        (
            "Podman in rootful mode",
            podman(),
            json!({"SecurityOptions": ["name=seccomp,profile=default", "name=selinux"]}),
        ),
    ]
}

fn waits_before_anything(f: &Fakes, what: &str) {
    let e = Ctl::new(f.config()).run().unwrap_err();
    assert_eq!(e.code(), "runtime.root_socket", "{what}: {e}");
    for w in [
        "Podman rootless",
        "Docker rootless",
        "podman machine",
        "Windows",
        "not tested yet",
    ] {
        assert!(e.next().contains(w), "{what}: {w} in {}", e.next());
    }
    assert!(f.w().changes().is_empty(), "{what}: {:?}", f.w().changes());
    assert!(!f.ctl("start.yaml").exists(), "{what}");
}

#[test]
fn a_runtime_with_root_waits_and_nothing_is_created() {
    for (what, version, info) in refused() {
        let f = Fakes::new("root-socket");
        {
            let mut w = f.w();
            w.version = version;
            w.info = info;
        }
        waits_before_anything(&f, what);
    }
}

#[test]
fn the_rule_reads_info_through_the_real_proxy() {
    let f = Fakes::with_real_proxy("root-socket-real");
    f.w().info = json!({"SecurityOptions": ["name=seccomp,profile=default"]});
    let e = Ctl::new(f.config()).run().unwrap_err();
    assert_eq!(e.code(), "runtime.root_socket", "{e}");
    assert!(
        !f.w().runtime_requests.iter().any(|(m, _, _)| m != "GET"),
        "{:?}",
        f.w().runtime_requests
    );
    assert!(!f
        .w()
        .runtime_requests
        .iter()
        .any(|(_, t, _)| t.contains("/libpod/")));
    // Rootless: the same start goes on.
    f.w().info = json!({"SecurityOptions": ["name=seccomp,profile=default", "name=rootless"]});
    Ctl::new(f.config())
        .run()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
}

#[test]
fn docker_rootless_starts_with_one_notice() {
    let f = Fakes::new("docker-rootless");
    {
        let mut w = f.w();
        w.version = docker();
        w.info = json!({"SecurityOptions":
            ["name=seccomp,profile=builtin", "name=rootless", "name=cgroupns"]});
        // The fake proxy judges as the real one would on Docker.
        w.state.runtime = policy::state::RuntimeKind::Docker;
        w.state.userns_blocks = false;
    }
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let lines = f.lines();
    let notices: Vec<_> = lines
        .iter()
        .filter(|l| l.contains("runtime.no_signature_check"))
        .collect();
    assert_eq!(notices.len(), 1, "{lines:#?}");
    assert!(
        notices[0].starts_with("i3cm-start: notice runtime.no_signature_check "),
        "{lines:#?}"
    );
    assert!(
        !lines.iter().any(|l| l.contains("root_socket")),
        "{lines:#?}"
    );
}

#[test]
fn check_names_the_runtime_with_root_as_missing() {
    let f = Fakes::new("check-root");
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let s = Shared::new(
        f.config(),
        Arc::new(Mutex::new(c)),
        Arc::new(AtomicBool::new(true)),
    );
    let check = || {
        s.handle(CommandRequest {
            command: "check".into(),
            ..Default::default()
        })
    };
    let a = check();
    assert_eq!(a.code, 0, "{a:?}");
    let items = a.data["items"].as_array().unwrap().clone();
    assert!(items
        .iter()
        .any(|i| i["id"] == "runtime.rootless" && i["state"] == "ok"));
    f.w().info = json!({"SecurityOptions": ["name=seccomp,profile=default"]});
    let a = check();
    assert_eq!(
        (a.code, a.id.as_deref()),
        (3, Some("check.missing")),
        "{a:?}"
    );
    assert!(a.data["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["id"] == "runtime.root_socket" && i["state"] == "missing"));
    // Docker rootless: a notice, not a missing prerequisite.
    {
        let mut w = f.w();
        w.version = docker();
        w.info = json!({"SecurityOptions": ["name=rootless"]});
    }
    let a = check();
    assert_eq!(a.code, 0, "{a:?}");
    assert!(a.data["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["id"] == "runtime.rootless"
            && i["state"] == "notice"
            && i["code"] == "runtime.no_signature_check"));
}

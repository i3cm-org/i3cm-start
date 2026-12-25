//! Containers without root, or root only inside the VM of Docker Desktop or of a podman
//! machine. Root on the host, and every half, contradictory or unreadable answer, waits with
//! `runtime.root_socket` before anything is created; Docker rootless and Docker Desktop start
//! with a notice that Docker checks no signatures; the two runtimes with root in a VM start
//! with the notice `runtime.root_in_vm`. Judged on recorded answers of real runtimes
//! (`crates/policy/tests/fixtures/runtime/`).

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

fn recording(name: &str) -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../policy/tests/fixtures/runtime")
        .join(name);
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

fn recordings() -> Vec<(String, Value)> {
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../policy/tests/fixtures/runtime");
    let mut out: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".json"))
        .map(|n| {
            let v = recording(&n);
            (n, v)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn is_podman(version: &Value) -> bool {
    version["Components"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|c| c["Name"].as_str() == Some("Podman Engine"))
}

/// Puts a recording into the fake world; on Docker the fake proxy judges as the real one.
fn use_recording(f: &Fakes, r: &Value) {
    let mut w = f.w();
    w.version = r["version"].clone();
    w.info = r["info"].clone();
    w.libpod_info = if r["libpod_info"].is_null() {
        (404, b"{}".to_vec())
    } else {
        // The recorded user has too few subordinate IDs; that has its own test below.
        let mut l = r["libpod_info"].clone();
        for map in ["uidmap", "gidmap"] {
            if let Some(size) = l.pointer_mut(&format!("/host/idMappings/{map}/1/size")) {
                *size = json!(65_536);
            }
        }
        (200, serde_json::to_vec(&l).unwrap())
    };
    if !is_podman(&r["version"]) {
        w.state.runtime = policy::state::RuntimeKind::Docker;
        w.state.userns_blocks = false;
    }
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
            "a daemon as root that says it is Docker Desktop, with another name",
            docker(),
            json!({"SecurityOptions": ["name=seccomp,profile=builtin", "name=cgroupns"],
                "OperatingSystem": "Docker Desktop", "Name": "build-host", "OSType": "linux"}),
        ),
        (
            "Podman in rootful mode on a Linux host",
            podman(),
            json!({"SecurityOptions": ["name=seccomp,profile=default", "name=selinux"]}),
        ),
    ]
}

fn waits_before_anything(f: &Fakes, what: &str, podman: bool) {
    let e = Ctl::new(f.config()).run().unwrap_err();
    assert_eq!(e.code(), "runtime.root_socket", "{what}: {e}");
    let words: &[&str] = if podman {
        &[
            "podman machine set --rootful=false",
            "$XDG_RUNTIME_DIR/podman/podman.sock",
            "Docker Desktop",
            "not tested yet",
        ]
    } else {
        &[
            "Docker rootless",
            "Podman rootless",
            "~/.docker/desktop/docker.sock",
            "podman machine",
            "not tested yet",
        ]
    };
    for w in words {
        assert!(e.next().contains(w), "{what}: {w} in {}", e.next());
    }
    // In the durable container the next step ends with the way back.
    assert!(
        e.next()
            .ends_with(&format!(". {}", policy::host::ROOT_SOCKET_WAY_BACK)),
        "{what}: {}",
        e.next()
    );
    assert!(!e.next().contains("6.0"), "{what}");
    assert!(f.w().changes().is_empty(), "{what}: {:?}", f.w().changes());
    assert!(!f.ctl("start.yaml").exists(), "{what}");
    assert!(
        !f.lines().iter().any(|l| l.contains("runtime.root_in_vm")),
        "{what}"
    );
}

#[test]
fn a_runtime_with_root_waits_and_nothing_is_created() {
    for (what, version, info) in refused() {
        let f = Fakes::new("root-socket");
        let podman = is_podman(&version);
        {
            let mut w = f.w();
            w.version = version;
            w.info = info;
        }
        waits_before_anything(&f, what, podman);
    }
}

#[test]
fn every_recording_starts_or_waits_after_its_class() {
    for (n, r) in recordings() {
        let f = Fakes::new("recording");
        use_recording(&f, &r);
        let podman = is_podman(&r["version"]);
        match r["expect"].as_str().unwrap() {
            "root" => waits_before_anything(&f, &n, podman),
            expect => {
                let mut c = Ctl::new(f.config());
                c.run()
                    .unwrap_or_else(|e| panic!("{n}: {e}\n{:#?}", f.lines()));
                c.run()
                    .unwrap_or_else(|e| panic!("{n}: {e}\n{:#?}", f.lines()));
                let lines = f.lines();
                let count = |code: &str| lines.iter().filter(|l| l.contains(code)).count();
                let in_vm: Vec<_> = lines
                    .iter()
                    .filter(|l| l.starts_with("i3cm-start: notice runtime.root_in_vm "))
                    .collect();
                match expect {
                    "root-in-vm docker-desktop" => {
                        assert_eq!(in_vm.len(), 1, "{n}: {lines:#?}");
                        assert!(in_vm[0].contains("Docker Desktop"), "{n}");
                        assert_eq!(count("runtime.no_signature_check"), 1, "{n}");
                    }
                    "root-in-vm podman-machine" => {
                        assert_eq!(in_vm.len(), 1, "{n}: {lines:#?}");
                        assert!(in_vm[0].contains("podman machine"), "{n}");
                        assert_eq!(count("runtime.no_signature_check"), 0, "{n}");
                    }
                    "rootless" => {
                        assert!(in_vm.is_empty(), "{n}");
                        assert_eq!(
                            count("runtime.no_signature_check"),
                            usize::from(!podman),
                            "{n}"
                        );
                    }
                    other => panic!("{n}: {other}"),
                }
                assert_eq!(count("root_socket"), 0, "{n}");
                // The distribution is asked only of Podman with root.
                let asked = f.w().distribution_calls > 0;
                assert_eq!(asked, podman && expect != "rootless", "{n}");
                // The subordinate IDs only of Podman without root.
                assert_eq!(f.w().ids_calls > 0, podman && expect == "rootless", "{n}");
                // The label of Docker Desktop (a path with the person's name) is in no output
                // and in no file of the state.
                assert!(
                    !lines.iter().any(|l| l.contains("com.docker.desktop")),
                    "{n}"
                );
                assert!(!grep_dir(&f.dir, "com.docker.desktop"), "{n}");
            }
        }
    }
}

/// Whether any file below `dir` contains `needle`.
fn grep_dir(dir: &std::path::Path, needle: &str) -> bool {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return false;
    };
    rd.flatten().any(|e| {
        let p = e.path();
        match e.file_type() {
            Ok(t) if t.is_dir() => grep_dir(&p, needle),
            Ok(t) if t.is_file() => std::fs::read(&p)
                .map(|b| String::from_utf8_lossy(&b).contains(needle))
                .unwrap_or(false),
            _ => false,
        }
    })
}

#[test]
fn rootless_wins_over_every_recording() {
    for (n, mut r) in recordings() {
        r["info"]["SecurityOptions"]
            .as_array_mut()
            .unwrap()
            .push(json!("name=rootless"));
        let f = Fakes::new("rootless-wins");
        use_recording(&f, &r);
        Ctl::new(f.config())
            .run()
            .unwrap_or_else(|e| panic!("{n}: {e}\n{:#?}", f.lines()));
        assert!(
            !f.lines().iter().any(|l| l.contains("runtime.root_in_vm")),
            "{n}"
        );
        assert_eq!(f.w().distribution_calls, 0, "{n}");
    }
}

#[test]
fn unreadable_distributions_wait_with_the_ways_out_for_podman() {
    let r = recording("podman-machine-rootful-macos.json");
    for (what, answer) in [
        (
            "variant as a number",
            (
                200,
                br#"{"host":{"distribution":{"distribution":"fedora","variant":44}}}"#.to_vec(),
            ),
        ),
        ("not JSON", (200, b"fedora".to_vec())),
        ("no host.distribution", (200, br#"{"host":{}}"#.to_vec())),
        ("no answer", (500, b"{}".to_vec())),
    ] {
        let f = Fakes::new("distribution-unreadable");
        use_recording(&f, &r);
        f.w().libpod_info = answer;
        let e = Ctl::new(f.config()).run().unwrap_err();
        assert_eq!(e.code(), "runtime.root_socket", "{what}");
        assert!(e.detail().contains("could not be read"), "{what}: {e}");
        assert!(
            e.detail().contains("runtime.distribution_unreadable"),
            "{what}: {e}"
        );
        assert!(
            e.next().contains("podman machine set --rootful=false"),
            "{what}"
        );
    }
}

#[test]
fn a_runtime_that_drops_out_before_the_distribution_is_unreachable() {
    // The proxy's own word that the runtime gave no answer is not a statement about the
    // distribution: no refusal with the ways out for Podman, but `runtime.unreachable`.
    let unavailable = (
        502,
        json!({"code": "runtime.unavailable", "message": "connection refused"})
            .to_string()
            .into_bytes(),
    );
    let f = Fakes::new("distribution-dropped");
    use_recording(&f, &recording("podman-machine-rootful-macos.json"));
    f.w().distribution_answer = Some(unavailable.clone());
    let e = Ctl::new(f.config()).run().unwrap_err();
    assert_eq!(e.code(), "runtime.unreachable", "{e}");
    assert!(
        e.detail().contains("/i3cm/runtime-distribution"),
        "{}",
        e.detail()
    );
    assert!(f.w().changes().is_empty(), "{:?}", f.w().changes());
    assert!(!f.lines().iter().any(|l| l.contains("root_socket")));
    // `check`: open, and the text names the call that failed, not `/info`.
    let f = Fakes::new("distribution-dropped-check");
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    use_recording(&f, &recording("podman-machine-rootful-macos.json"));
    f.w().distribution_answer = Some(unavailable);
    let s = Shared::new(
        f.config(),
        Arc::new(Mutex::new(c)),
        Arc::new(AtomicBool::new(true)),
    );
    let a = s.handle(CommandRequest {
        command: "check".into(),
        ..Default::default()
    });
    assert_eq!(a.code, 3, "{a:?}");
    let item = a.data["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == "runtime.rootless")
        .cloned()
        .unwrap();
    assert_eq!(item["state"], "open", "{item}");
    let next = item["next"].as_str().unwrap();
    assert!(
        next.starts_with("the runtime's answer could not be read")
            && next.contains("/i3cm/runtime-distribution")
            && !next.contains("/info gave"),
        "{next}"
    );
    // Its own refusals stay what they were: 502 runtime.distribution_unreadable waits with
    // runtime.root_socket (see unreadable_distributions_wait_with_the_ways_out_for_podman).
}

#[test]
fn values_of_the_runtime_stay_one_short_clean_line() {
    let r = recording("docker-desktop-macos.json");
    for os in [
        "Docker\nDesktop".to_string(),
        "x".repeat(300),
        "\u{1b}[31mDocker Desktop".to_string(),
    ] {
        let f = Fakes::new("runtime-values");
        use_recording(&f, &r);
        f.w().info["OperatingSystem"] = json!(os);
        let e = Ctl::new(f.config()).run().unwrap_err();
        assert_eq!(e.code(), "runtime.root_socket");
        for t in [e.detail(), e.next()] {
            assert!(!t.chars().any(|c| c.is_control()), "{t:?}");
            assert!(!t.contains(&"x".repeat(65)), "{t}");
            assert!(!t.contains("com.docker.desktop"), "{t}");
        }
    }
}

#[test]
fn the_rule_reads_through_the_real_proxy() {
    let f = Fakes::with_real_proxy("root-socket-real");
    f.w().info = json!({"SecurityOptions": ["name=seccomp,profile=default"]});
    let e = Ctl::new(f.config()).run().unwrap_err();
    assert_eq!(e.code(), "runtime.root_socket", "{e}");
    assert!(
        !f.w().runtime_requests.iter().any(|(m, _, _)| m != "GET"),
        "{:?}",
        f.w().runtime_requests
    );
    // Podman with root: the proxy, not the controller, read the distribution, in exactly the
    // form with the prefix.
    let libpod: Vec<String> = f
        .w()
        .runtime_requests
        .iter()
        .filter(|(_, t, _)| t.contains("/libpod/"))
        .map(|(m, t, _)| format!("{m} {t}"))
        .collect();
    assert_eq!(libpod, vec!["GET /v1.44/libpod/info"]);
    // Rootless: the same start goes on.
    f.w().info = json!({"SecurityOptions": ["name=seccomp,profile=default", "name=rootless"]});
    Ctl::new(f.config())
        .run()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
}

#[test]
fn a_podman_machine_starts_through_the_real_proxy() {
    let f = Fakes::with_real_proxy("podman-machine-real");
    let r = recording("podman-machine-rootful-wsl.json");
    {
        let mut w = f.w();
        w.info = r["info"].clone();
        w.libpod_info = (200, serde_json::to_vec(&r["libpod_info"]).unwrap());
    }
    Ctl::new(f.config())
        .run()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let lines = f.lines();
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.starts_with("i3cm-start: notice runtime.root_in_vm ")
                && l.contains("podman machine"))
            .count(),
        1,
        "{lines:#?}"
    );
    assert!(!lines
        .iter()
        .any(|l| l.contains("runtime.no_signature_check")));
    let libpod: Vec<String> = f
        .w()
        .runtime_requests
        .iter()
        .filter(|(_, t, _)| t.contains("libpod"))
        .map(|(m, t, _)| format!("{m} {t}"))
        .collect();
    assert!(!libpod.is_empty());
    assert!(
        libpod.iter().all(|t| t == "GET /v1.44/libpod/info"),
        "{libpod:?}"
    );
    // The controller itself never reaches the libpod API.
    let p = controld::runtime::Proxy::new(&f.config().paths.proxy_socket());
    for t in ["/v1.44/libpod/info", "/libpod/info"] {
        let a = p.call("GET", t, b"").unwrap();
        assert_eq!(
            (a.status, a.code().as_deref()),
            (403, Some("path.libpod")),
            "{t}"
        );
    }
}

/// Docker Desktop (recording 1) through the real proxy: the start runs; exactly one notice
/// `runtime.root_in_vm` naming Docker Desktop and one `runtime.no_signature_check`, also after
/// a second pass of the same process; no call with `libpod` reaches the runtime; `check`
/// gives the notice.
#[test]
fn docker_desktop_starts_through_the_real_proxy() {
    let f = Fakes::with_real_proxy("docker-desktop-real");
    use_recording(&f, &recording("docker-desktop-macos.json"));
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let lines = f.lines();
    let in_vm: Vec<_> = lines
        .iter()
        .filter(|l| l.starts_with("i3cm-start: notice runtime.root_in_vm "))
        .collect();
    assert_eq!(in_vm.len(), 1, "{lines:#?}");
    assert!(in_vm[0].contains("Docker Desktop"), "{lines:#?}");
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.starts_with("i3cm-start: notice runtime.no_signature_check "))
            .count(),
        1,
        "{lines:#?}"
    );
    assert!(
        !f.w()
            .runtime_requests
            .iter()
            .any(|(_, t, _)| t.contains("libpod")),
        "{:?}",
        f.w().runtime_requests
    );
    let s = Shared::new(
        f.config(),
        Arc::new(Mutex::new(c)),
        Arc::new(AtomicBool::new(true)),
    );
    let a = s.handle(CommandRequest {
        command: "check".into(),
        ..Default::default()
    });
    assert_eq!(a.code, 0, "{a:?}");
    assert!(a.data["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["id"] == "runtime.rootless"
            && i["state"] == "notice"
            && i["code"] == "runtime.root_in_vm"));
}

/// The recording of Docker Desktop with one of its two marks changed, through the real proxy:
/// `waiting runtime.root_socket`, no create at the runtime, start.yaml missing.
#[test]
fn an_ambiguous_docker_desktop_waits_through_the_real_proxy() {
    for (n, (field, value)) in [
        ("Name", "build-host"),
        ("OperatingSystem", "Ubuntu 24.04.1 LTS"),
    ]
    .into_iter()
    .enumerate()
    {
        let f = Fakes::with_real_proxy(&format!("docker-desktop-ambiguous-{n}"));
        let mut r = recording("docker-desktop-macos.json");
        r["info"][field] = json!(value);
        use_recording(&f, &r);
        let e = Ctl::new(f.config()).run().unwrap_err();
        assert_eq!(e.code(), "runtime.root_socket", "{field}: {e}");
        assert!(e.detail().contains(value), "{field}: {e}");
        assert!(
            e.next()
                .ends_with(&format!(". {}", policy::host::ROOT_SOCKET_WAY_BACK)),
            "{field}: {}",
            e.next()
        );
        assert!(
            matches!(e, controld::stop::Stop::Waiting { .. }),
            "{field}: {e}"
        );
        assert!(
            !f.w()
                .runtime_requests
                .iter()
                .any(|(m, t, _)| m == "POST" && t.contains("/create")),
            "{field}: {:?}",
            f.w().runtime_requests
        );
        assert!(!f.ctl("start.yaml").exists(), "{field}");
        assert!(
            !f.lines().iter().any(|l| l.contains("runtime.root_in_vm")),
            "{field}"
        );
    }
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
    assert_eq!(f.w().distribution_calls, 0);
}

#[test]
fn commands_in_a_container_that_waits_for_another_runtime() {
    use std::time::{Duration, Instant};
    let f = Fakes::new("wait-root");
    let mut cfg = f.config();
    cfg.times.retry = Duration::from_millis(50);
    let sock = cfg.paths.ctl_socket();
    f.w().info = json!({"SecurityOptions": ["name=seccomp,profile=default"]});
    std::thread::spawn(move || {
        let _ = controld::drive(&cfg);
    });
    let until = |what: &str, done: &dyn Fn() -> bool| {
        let end = Instant::now() + Duration::from_secs(20);
        while !done() {
            assert!(Instant::now() < end, "{what}: {:#?}", f.lines());
            std::thread::sleep(Duration::from_millis(2));
        }
    };
    // As the exec side calls.
    let call = |name: &str, json: bool| {
        let mut req = CommandRequest {
            command: name.into(),
            ..Default::default()
        };
        if json {
            req.options.insert("--json".into(), vec!["".into()]);
        }
        controld::ctlsock::call(&sock, &req, Duration::from_secs(10)).unwrap()
    };
    until("the wait", &|| {
        f.lines()
            .iter()
            .any(|l| l.starts_with("i3cm-start: waiting runtime.root_socket"))
    });
    let way_back = policy::host::ROOT_SOCKET_WAY_BACK;
    for json in [false, true] {
        let a = call("check", json);
        assert_eq!(
            (a.code, a.id.as_deref()),
            (3, Some("check.missing")),
            "{a:?}"
        );
        let items: Vec<_> = a.data["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|i| i["id"] == "runtime.root_socket")
            .cloned()
            .collect();
        assert_eq!(items.len(), 1, "{a:?}");
        assert_eq!(items[0]["state"], "missing");
        assert!(items[0]["next"].as_str().unwrap().ends_with(way_back));
        assert!(a.text.contains(way_back), "{}", a.text);
        let b = call("status", json);
        let c = call("stop-all", json);
        for x in [&b, &c] {
            assert_eq!(
                (x.code, x.id.as_deref()),
                (3, Some("runtime.root_socket")),
                "{x:?}"
            );
            assert!(x.next.ends_with(way_back), "{x:?}");
        }
        assert!(b.data.get("stage").is_some(), "{b:?}");
        assert_eq!(b.data["waiting"]["next"], json!(c.next));
        for x in [&a, &b, &c] {
            let t = format!("{x:?}");
            assert!(!t.contains("start.in_stage"), "{t}");
            assert!(!t.contains("i3cm-start: ready"), "{t}");
        }
    }
    // While a further run is held in the middle of S0 the wait still holds.
    let held = ("GET".to_string(), "/v1.44/info".to_string());
    f.w().hold.insert(held.clone());
    until("a held run", &|| f.w().held > 0);
    let a = call("stop-all", false);
    assert_eq!(
        (a.code, a.id.as_deref()),
        (3, Some("runtime.root_socket")),
        "{a:?}"
    );
    // The cause is gone; the run is held in a later stage: the start runs and does not wait.
    let later = ("POST".to_string(), "/v1.44/volumes/create".to_string());
    {
        let mut w = f.w();
        w.info = json!({"SecurityOptions": ["name=seccomp,profile=default", "name=rootless"]});
        w.held = 0;
        w.hold.insert(later);
        w.hold.remove(&held);
    }
    until("a run held after S0", &|| f.w().held > 0);
    let a = call("status", false);
    assert_eq!(
        (a.code, a.id.as_deref()),
        (10, Some("start.in_stage")),
        "{a:?}"
    );
    assert_eq!(call("stop-all", false).code, 5);
    f.w().hold.clear();
    until("ready", &|| {
        f.lines().iter().any(|l| l.starts_with("i3cm-start: ready"))
    });
    until("status 0", &|| call("status", false).code == 0);
    let a = call("stop-all", false);
    assert_ne!(a.id.as_deref(), Some("runtime.root_socket"), "{a:?}");
}

#[test]
fn check_names_the_class_of_the_runtime() {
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
    let items = |a: &controld::ctlsock::Answer| a.data["items"].as_array().unwrap().clone();
    let a = check();
    assert_eq!(a.code, 0, "{a:?}");
    assert!(items(&a)
        .iter()
        .any(|i| i["id"] == "runtime.rootless" && i["state"] == "ok"));
    f.w().info = json!({"SecurityOptions": ["name=seccomp,profile=default"]});
    let a = check();
    assert_eq!(
        (a.code, a.id.as_deref()),
        (3, Some("check.missing")),
        "{a:?}"
    );
    let item = items(&a)
        .into_iter()
        .find(|i| i["id"] == "runtime.root_socket" && i["state"] == "missing")
        .unwrap();
    // The next step ends with the way back, in --json and in the text.
    let next = item["next"].as_str().unwrap();
    assert!(
        next.ends_with(&format!(". {}", policy::host::ROOT_SOCKET_WAY_BACK)),
        "{next}"
    );
    assert!(
        a.text.contains(policy::host::ROOT_SOCKET_WAY_BACK),
        "{}",
        a.text
    );
    // A podman machine in rootful mode: a notice, the exit as without it.
    use_recording(&f, &recording("podman-machine-rootful-macos.json"));
    let a = check();
    assert_eq!(a.code, 0, "{a:?}");
    assert!(items(&a).iter().any(|i| i["id"] == "runtime.rootless"
        && i["state"] == "notice"
        && i["code"] == "runtime.root_in_vm"));
    assert!(!items(&a)
        .iter()
        .any(|i| i["id"] == "runtime.no_signature_check"));
    // Docker Desktop: two notices; the label appears nowhere.
    use_recording(&f, &recording("docker-desktop-wsl2.json"));
    let a = check();
    assert_eq!(a.code, 0, "{a:?}");
    assert!(items(&a).iter().any(|i| i["id"] == "runtime.rootless"
        && i["state"] == "notice"
        && i["code"] == "runtime.root_in_vm"));
    assert!(items(&a)
        .iter()
        .any(|i| i["id"] == "runtime.no_signature_check" && i["state"] == "notice"));
    assert!(!format!("{a:?}").contains("com.docker.desktop"));
    // Docker Desktop for Windows containers: missing, with its own sentence.
    f.w().info["OSType"] = json!("windows");
    let a = check();
    assert_eq!(a.code, 3, "{a:?}");
    let item = items(&a)
        .into_iter()
        .find(|i| i["id"] == "runtime.root_socket")
        .unwrap();
    assert!(item["detail"]
        .as_str()
        .unwrap()
        .contains("Windows containers"));
    assert!(item["next"]
        .as_str()
        .unwrap()
        .contains("switch Docker Desktop to Linux containers"));
    assert!(item["next"]
        .as_str()
        .unwrap()
        .ends_with(policy::host::ROOT_SOCKET_WAY_BACK));
    // Docker rootless: a notice, not a missing prerequisite.
    {
        let mut w = f.w();
        w.version = docker();
        w.info = json!({"SecurityOptions": ["name=rootless"]});
    }
    let a = check();
    assert_eq!(a.code, 0, "{a:?}");
    assert!(items(&a).iter().any(|i| i["id"] == "runtime.rootless"
        && i["state"] == "notice"
        && i["code"] == "runtime.no_signature_check"));
}

#[test]
fn too_few_subordinate_ids_wait_before_anything_is_created() {
    let r = recording("podman-rootless-linux.json");
    let f = Fakes::with_real_proxy("sub-ids");
    use_recording(&f, &r);
    let enough = f.w().libpod_info.clone();
    f.w().libpod_info = (200, serde_json::to_vec(&r["libpod_info"]).unwrap());
    let e = Ctl::new(f.config()).run().unwrap_err();
    assert_eq!(e.code(), "runtime.subordinate_ids", "{e}");
    assert!(e.detail().contains("55000 subordinate UIDs"), "{e}");
    assert!(e.next().contains("usermod --add-subuids"), "{e}");
    assert!(f.w().changes().is_empty() && f.w().view.containers.is_empty());
    // With enough of them the start runs; a ready instance goes on when they shrink, and
    // `check` names them.
    f.w().libpod_info = enough.clone();
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let few = (200, serde_json::to_vec(&r["libpod_info"]).unwrap());
    f.w().libpod_info = few.clone();
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let s = Shared::new(
        f.config(),
        Arc::new(Mutex::new(c)),
        Arc::new(AtomicBool::new(true)),
    );
    for (answer, code, state) in [
        (few, 3, "missing"),
        (enough, 0, "ok"),
        ((500, b"{}".to_vec()), 0, "notice"),
    ] {
        f.w().libpod_info = answer;
        let a = s.handle(CommandRequest {
            command: "check".into(),
            ..Default::default()
        });
        let items = a.data["items"].as_array().unwrap();
        let item = items
            .iter()
            .find(|i| i["id"] == "runtime.subordinate_ids")
            .unwrap();
        assert_eq!((a.code, item["state"].as_str()), (code, Some(state)));
    }
}

#[test]
fn stage_0_tells_too_few_unknown_and_no_answer_apart() {
    let code = |c: &str| {
        json!({ "code": c, "message": "x" })
            .to_string()
            .into_bytes()
    };
    let ids = |uids: u64, gids: u64| {
        let b = json!({"uids": uids, "gids": gids}).to_string();
        (200, b.into_bytes())
    };
    for (what, answer, want) in [
        ("exactly enough", ids(65_536, 65_536), None),
        ("GIDs", ids(65_536, 65_535), Some("runtime.subordinate_ids")),
        ("UIDs", ids(65_535, 65_536), Some("runtime.subordinate_ids")),
        ("not named", (502, code("runtime.ids_unreadable")), None),
        (
            "dropped out",
            (502, code("runtime.unavailable")),
            Some("runtime.unreachable"),
        ),
    ] {
        let f = Fakes::new("sub-ids-s0");
        f.w().ids_answer = Some(answer);
        let r = Ctl::new(f.config()).run();
        assert_eq!(r.as_ref().err().map(|e| e.code()), want, "{what}: {r:?}");
        assert_eq!(f.w().changes().is_empty(), want.is_some(), "{what}");
    }
}

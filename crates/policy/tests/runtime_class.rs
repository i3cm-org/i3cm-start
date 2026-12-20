//! The class of the runtime, judged on recorded answers (`tests/fixtures/runtime/`): Docker
//! Desktop and a podman machine in rootful mode start, root on a Linux host and every half,
//! contradictory or unreadable answer is refused.

use policy::host::{
    distribution_from_libpod, root_socket_detail, root_socket_next, runtime_class, Distribution,
    RuntimeClass, Vm, Why,
};
use serde_json::{json, Value};
use std::path::PathBuf;

fn fixtures() -> Vec<(String, Value)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/runtime");
    let mut out: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .map(|p| {
            let v: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
            (p.file_name().unwrap().to_string_lossy().into_owned(), v)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(out.len(), 11);
    out
}

fn fixture(name: &str) -> Value {
    fixtures()
        .into_iter()
        .find(|(n, _)| n == name)
        .unwrap_or_else(|| panic!("{name}"))
        .1
}

fn is_podman(version: &Value) -> bool {
    version["Components"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|c| c["Name"].as_str() == Some("Podman Engine"))
}

/// Judges a recorded answer; the distribution comes from the recorded libpod answer, read as
/// the proxy reads it. Also says whether the distribution was asked.
fn judge(f: &Value) -> (RuntimeClass, bool) {
    let mut asked = false;
    let class = runtime_class(is_podman(&f["version"]), &f["info"], || {
        asked = true;
        distribution_from_libpod(&f["libpod_info"])
    });
    (class, asked)
}

fn name(c: &RuntimeClass) -> &'static str {
    match c {
        RuntimeClass::Rootless => "rootless",
        RuntimeClass::RootInVm(Vm::DockerDesktop) => "root-in-vm docker-desktop",
        RuntimeClass::RootInVm(Vm::PodmanMachine) => "root-in-vm podman-machine",
        RuntimeClass::Root(_) => "root",
    }
}

fn refused(c: RuntimeClass) -> Why {
    match c {
        RuntimeClass::Root(w) => w,
        other => panic!("refused expected, got {other:?}"),
    }
}

#[test]
fn every_recording_gets_its_class() {
    for (n, f) in fixtures() {
        let (class, asked) = judge(&f);
        assert_eq!(name(&class), f["expect"].as_str().unwrap(), "{n}");
        // The distribution is asked only of Podman without name=rootless.
        let podman_with_root = is_podman(&f["version"]) && f["expect"] != "rootless";
        assert_eq!(asked, podman_with_root, "{n}");
        // No recording carries the name of a person or of a computer of one.
        let text = f.to_string();
        assert!(
            !text.contains("/Users/") || text.contains("/Users/user/"),
            "{n}"
        );
    }
}

#[test]
fn rootless_wins_over_every_recording() {
    for (n, mut f) in fixtures() {
        f["info"]["SecurityOptions"]
            .as_array_mut()
            .unwrap()
            .push(json!("name=rootless"));
        let (class, asked) = judge(&f);
        assert_eq!(class, RuntimeClass::Rootless, "{n}");
        assert!(!asked, "{n}");
    }
}

#[test]
fn older_machines_and_own_wsl_distributions_name_every_way_out() {
    for n in [
        "podman-machine-rootful-old.json",
        "podman-machine-rootful-old-wsl.json",
        "podman-rootful-linux.json",
    ] {
        let why = refused(judge(&fixture(n)).0);
        let d = root_socket_detail(&why);
        let next = root_socket_next(&why);
        assert!(d.contains("variant \""), "{n}: {d}");
        for w in [
            "podman machine set --rootful=false",
            "$XDG_RUNTIME_DIR/podman/podman.sock",
            "Docker Desktop",
        ] {
            assert!(next.contains(w), "{n}: {w}");
        }
        assert!(!d.contains("6.0") && !next.contains("6.0"), "{n}");
    }
    // variant "container" with a WSL kernel: an old machine and an own distribution look the
    // same from outside.
    let f = fixture("podman-machine-rootful-old-wsl.json");
    assert!(f["info"]["KernelVersion"]
        .as_str()
        .unwrap()
        .ends_with("-WSL2"));
    let why = refused(judge(&f).0);
    assert!(root_socket_detail(&why).contains("variant \"container\""));
}

#[test]
fn docker_as_root_on_linux_names_the_ways_for_docker() {
    let why = refused(judge(&fixture("docker-root-linux.json")).0);
    let d = root_socket_detail(&why);
    assert!(
        d.contains("OperatingSystem \"Debian GNU/Linux 13 (trixie)\""),
        "{d}"
    );
    assert!(!d.contains("contradictory"), "{d}");
    let next = root_socket_next(&why);
    for w in [
        "Docker rootless",
        "Podman rootless",
        "~/.docker/desktop/docker.sock",
        "podman machine",
    ] {
        assert!(next.contains(w), "{w}");
    }
}

/// The half and contradictory answers, each refused with the field that does not fit.
#[test]
fn half_answers_are_refused_with_field_and_value() {
    let dd = fixture("docker-desktop-macos.json");
    let pm = fixture("podman-machine-rootful-macos.json");
    let docker_case = |patch: Value, want: &str| {
        let mut f = dd.clone();
        for (k, v) in patch.as_object().unwrap() {
            f["info"][k] = v.clone();
        }
        let why = refused(judge(&f).0);
        let d = root_socket_detail(&why);
        assert!(d.contains(want), "{patch}: {d}");
        (why, d)
    };
    let (_, d) = docker_case(json!({"Name": "build-host"}), "Name \"build-host\"");
    assert!(d.contains("contradictory"), "{d}");
    docker_case(
        json!({"OperatingSystem": "Ubuntu 24.04.1 LTS"}),
        "OperatingSystem \"Ubuntu 24.04.1 LTS\"",
    );
    docker_case(
        json!({"OperatingSystem": "Docker Desktop (containerized)"}),
        "OperatingSystem \"Docker Desktop (containerized)\"",
    );
    docker_case(
        json!({"OperatingSystem": "Docker Desktop (error determining if containerized)"}),
        "OperatingSystem \"Docker Desktop (error determining if containerized)\"",
    );
    docker_case(
        json!({"OperatingSystem": "docker desktop"}),
        "OperatingSystem \"docker desktop\"",
    );
    docker_case(json!({"OSType": "plan9"}), "OSType \"plan9\"");
    docker_case(json!({"OSType": null}), "OSType (missing)");
    let (why, d) = docker_case(json!({"OSType": "windows"}), "Windows containers");
    assert!(!d.contains("contradictory"), "{d}");
    assert!(root_socket_next(&why).contains("switch Docker Desktop to Linux containers"));
    // Both fields right, but /version names Podman: judged as Podman.
    let mut f = dd.clone();
    f["version"] = pm["version"].clone();
    f["libpod_info"] = json!({"host": {"distribution": {"distribution": "debian"}}});
    assert!(matches!(refused(judge(&f).0), Why::Podman { .. }));
    // Docker whose libpod answer would say podman-machine-os: never asked, refused.
    let mut f = fixture("docker-root-linux.json");
    f["libpod_info"] = pm["libpod_info"].clone();
    let (class, asked) = judge(&f);
    assert!(matches!(class, RuntimeClass::Root(Why::Docker { .. })));
    assert!(!asked);
    // Podman, variant and distribution in every other form.
    for (dist, variant) in [
        (json!("fedora"), json!("Podman-Machine-OS")),
        (json!("fedora"), json!("podman-machine-os ")),
        (json!("rhel"), json!("podman-machine-os")),
        (json!("Fedora"), json!("podman-machine-os")),
    ] {
        let mut f = pm.clone();
        f["libpod_info"]["host"]["distribution"]["distribution"] = dist.clone();
        f["libpod_info"]["host"]["distribution"]["variant"] = variant.clone();
        let why = refused(judge(&f).0);
        assert!(matches!(why, Why::Podman { .. }), "{dist} {variant}");
        assert!(root_socket_next(&why).contains("podman machine set --rootful=false"));
    }
    // variant as a number, and libpod answers without host.distribution: unreadable.
    for lp in [
        json!({"host": {"distribution": {"distribution": "fedora", "variant": 44}}}),
        json!({"host": {}}),
        json!(null),
        json!("not an object"),
    ] {
        let mut f = pm.clone();
        f["libpod_info"] = lp.clone();
        let why = refused(judge(&f).0);
        assert!(matches!(why, Why::PodmanUnreadable(_)), "{lp}");
        assert!(root_socket_detail(&why).contains("could not be read"));
        assert!(root_socket_next(&why).contains("podman machine set --rootful=false"));
    }
    // No answer at all (the proxy's code).
    let why = refused(runtime_class(true, &pm["info"], || {
        Err("runtime.distribution_unreadable".into())
    }));
    assert!(root_socket_detail(&why).contains("runtime.distribution_unreadable"));
}

#[test]
fn values_of_the_runtime_are_cut_and_cleaned_in_the_message() {
    let dd = fixture("docker-desktop-macos.json");
    for os in [
        "Docker\nDesktop".to_string(),
        "x".repeat(300),
        "\u{1b}[31mDocker Desktop".to_string(),
    ] {
        let mut f = dd.clone();
        f["info"]["OperatingSystem"] = json!(os);
        let why = refused(judge(&f).0);
        for t in [root_socket_detail(&why), root_socket_next(&why)] {
            assert!(!t.chars().any(|c| c.is_control()), "{t:?}");
            assert!(!t.contains(&"x".repeat(65)), "{t}");
        }
    }
    // The label is never read into a message.
    for (n, f) in fixtures() {
        let (class, _) = judge(&f);
        if let RuntimeClass::Root(why) = class {
            for t in [root_socket_detail(&why), root_socket_next(&why)] {
                assert!(!t.contains("com.docker.desktop"), "{n}");
            }
        }
    }
    let long = runtime_class(true, &json!({}), || {
        Ok(Distribution {
            distribution: "f".repeat(64),
            variant: "v".repeat(64),
        })
    });
    assert!(matches!(long, RuntimeClass::Root(Why::Podman { .. })));
}

/// The way back belongs to the controller, not to the next step itself: no text of
/// `root_socket_next` names removing the container (the starter gives the same step and
/// leaves no container); the controller's form ends with the sentence of the way back.
#[test]
fn the_way_back_is_appended_only_in_the_container() {
    use policy::host::{root_socket_next_in_container, ROOT_SOCKET_WAY_BACK};
    assert_eq!(
        ROOT_SOCKET_WAY_BACK,
        "First, before you change the runtime, remove this container on the runtime it runs \
         on: it keeps the socket it was created with and does not go on by itself. Afterwards \
         run the start command again with the new socket"
    );
    let whys = [
        Why::Docker {
            operating_system: "Ubuntu".into(),
            name: "host".into(),
        },
        Why::DockerContradictory {
            matching: ("OperatingSystem", "Docker Desktop".into()),
            other: ("Name", "build-host".into()),
            expected: "docker-desktop",
        },
        Why::WindowsContainers,
        Why::Podman {
            distribution: "fedora".into(),
            variant: "".into(),
        },
        Why::PodmanUnreadable("runtime.unavailable".into()),
    ];
    for why in &whys {
        let next = root_socket_next(why);
        assert!(!next.contains("remove this container"), "{next}");
        assert_eq!(
            root_socket_next_in_container(why),
            format!("{next}. {ROOT_SOCKET_WAY_BACK}")
        );
    }
}

/// The captured answer of Podman rootless: `Labels: null` and a `host.distribution` without
/// `variant` are taken; the class comes from `name=rootless`, and the distribution is not
/// asked for. Read on its own, the distribution is not a podman machine and not unreadable.
#[test]
fn the_captured_podman_rootless_answer_is_taken_as_it_is() {
    let f = fixture("podman-rootless-linux.json");
    assert!(f["info"]["Labels"].is_null());
    assert!(f["libpod_info"]["host"]["distribution"]
        .get("variant")
        .is_none());
    let (class, asked) = judge(&f);
    assert_eq!(class, RuntimeClass::Rootless);
    assert!(!asked);
    let d = distribution_from_libpod(&f["libpod_info"]).unwrap();
    assert_eq!(
        (d.distribution.as_str(), d.variant.as_str()),
        ("debian", "")
    );
    // Without `name=rootless` the same answer is Podman with root, not a podman machine.
    let mut rootful = f.clone();
    rootful["info"]["SecurityOptions"] = json!(["name=seccomp,profile=default"]);
    let (class, asked) = judge(&rootful);
    assert!(asked);
    assert!(
        matches!(class, RuntimeClass::Root(Why::Podman { .. })),
        "{class:?}"
    );
}

//! The commands on the command socket.

mod common;

use common::*;
use controld::commands::Shared;
use controld::ctlsock::{Answer, CommandRequest};
use controld::run::Ctl;
use controld::stop::Stop;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

fn shared(f: &Fakes, start: bool) -> Shared {
    let mut c = Ctl::new(f.config());
    let ready = start;
    if start {
        c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    }
    Shared::new(
        f.config(),
        Arc::new(Mutex::new(c)),
        Arc::new(AtomicBool::new(ready)),
    )
}

fn cmd(name: &str, positional: &[&str], options: &[(&str, &str)]) -> CommandRequest {
    let mut o = BTreeMap::new();
    for (k, v) in options {
        o.entry(k.to_string())
            .or_insert_with(Vec::new)
            .push(v.to_string());
    }
    CommandRequest {
        command: name.into(),
        positional: positional.iter().map(|s| s.to_string()).collect(),
        options: o,
        ..Default::default()
    }
}

fn run(s: &Shared, name: &str, positional: &[&str], options: &[(&str, &str)]) -> Answer {
    s.handle(cmd(name, positional, options))
}

#[test]
fn status_check_catalog_and_list_certs_read_only() {
    let f = Fakes::new("cmd-read");
    let s = shared(&f, true);
    let before = f.w().changes().len();
    let a = run(&s, "status", &[], &[("--resources", "")]);
    assert_eq!(a.code, 0, "{a:?}");
    assert_eq!(a.data["mode"], "single");
    assert_eq!(a.data["ready"], true);
    assert_eq!(a.data["stage"], "S10");
    assert_eq!(a.data["release"], "2026.12");
    assert_eq!(a.data["basis"].as_array().unwrap().len(), 3);
    assert_eq!(a.data["lists"][0]["state"], "fresh");
    assert_eq!(a.data["resources"]["volumes"].as_array().unwrap().len(), 5);
    let secrets = a.data["secrets"].as_array().unwrap();
    assert!(secrets
        .iter()
        .any(|p| p.as_str().unwrap().ends_with("invite-dev-admin.txt")));
    let all = serde_json::to_string(&a).unwrap();
    assert!(!all.contains("#invite=") && !all.contains("i3cm_start_token"));
    assert!(a.text.contains("i3cm-basis-kernel"));

    let a = run(&s, "check", &[], &[]);
    assert_eq!(a.code, 0, "{a:?}");
    assert!(a.data["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["id"] == "runtime.version" && i["state"] == "ok"));
    f.w().version = serde_json::json!({"Version": "24.0.7", "ApiVersion": "1.43"});
    let a = run(&s, "check", &[], &[]);
    assert_eq!((a.code, a.id.as_deref()), (3, Some("check.missing")));

    let a = run(&s, "catalog", &[], &[]);
    assert_eq!(a.code, 0);
    let e = a.data["entries"].as_array().unwrap();
    let mail = e.iter().find(|x| x["name"] == "base-mail").unwrap();
    assert_eq!(mail["inRelease"], true);
    assert!(e
        .iter()
        .any(|x| x["kind"] == "image" && x["name"] == BASE && x["inRelease"] == true));
    assert!(e.iter().any(|x| x["name"] == PROXY));

    let a = run(&s, "list-certs", &[], &[]);
    assert_eq!(a.code, 0);
    assert_eq!(a.data["lists"][0]["name"], "org");
    assert_eq!(a.data["lists"][0]["version"], 1);
    assert_eq!(
        f.w().changes().len(),
        before,
        "reading commands change nothing"
    );
    assert!(!f.ctl("log/host-actions.jsonl").exists());
}

#[test]
fn stop_all_and_start_all() {
    let f = Fakes::new("cmd-stop");
    let s = shared(&f, true);
    let a = run(&s, "stop-all", &[], &[]);
    assert_eq!(a.code, 0, "{a:?}");
    for n in ["i3cm-basis-ui", "i3cm-basis-kernel", "i3cm-basis-db"] {
        assert_eq!(f.w().status(n).as_deref(), Some("exited"), "{n}");
    }
    assert!(std::fs::read_to_string(f.ctl("start.yaml"))
        .unwrap()
        .contains("stopped: true"));
    // Twice: 0. The reconcile starts nothing.
    assert_eq!(run(&s, "stop-all", &[], &[]).code, 0);
    assert_eq!(
        s.ctl.lock().unwrap().reconcile().unwrap().skipped,
        Some("stopped")
    );
    assert_eq!(f.w().status("i3cm-basis-db").as_deref(), Some("exited"));
    let a = run(&s, "start-all", &[], &[]);
    assert_eq!(a.code, 0, "{a:?}");
    for n in ["i3cm-basis-ui", "i3cm-basis-kernel", "i3cm-basis-db"] {
        assert_eq!(f.w().status(n).as_deref(), Some("running"), "{n}");
    }
    assert!(std::fs::read_to_string(f.ctl("start.yaml"))
        .unwrap()
        .contains("stopped: false"));
    assert_eq!(run(&s, "start-all", &[], &[]).code, 0);
    let log = std::fs::read_to_string(f.ctl("log/host-actions.jsonl")).unwrap();
    assert_eq!(log.lines().count(), 4);
    let first: serde_json::Value = serde_json::from_str(log.lines().next().unwrap()).unwrap();
    assert_eq!(first["format"], 1);
    assert_eq!(first["cmd"], "stop-all");
    assert_eq!(first["args"], serde_json::json!({}));
    assert_eq!(
        (first["exit"].as_i64(), first["error"].is_null()),
        (Some(0), true)
    );
    assert!(first["t"].is_string() && first.get("detail").is_some());
    // A rerun of the start after stop-all does not start the base set.
    run(&s, "stop-all", &[], &[]);
    drop(s);
    let mut c = Ctl::new(f.config());
    c.run().unwrap();
    assert_eq!(f.w().status("i3cm-basis-kernel").as_deref(), Some("exited"));
    assert!(f
        .lines()
        .iter()
        .any(|l| l.starts_with("i3cm-start: notice basis.stopped")));
}

#[test]
fn invite_issues_a_new_link_and_prints_it_only_on_request() {
    let f = Fakes::new("cmd-invite");
    let s = shared(&f, true);
    let a = run(&s, "invite", &[], &[("--tenant", "dev")]);
    assert_eq!(a.code, 0, "{a:?}");
    assert!(a.secret.is_none());
    assert!(!serde_json::to_string(&a).unwrap().contains("#invite="));
    let link = std::fs::read_to_string(f.ctl("secrets/invite-dev-admin.txt")).unwrap();
    assert!(link.ends_with("#invite=secret2"), "{link}");
    let a = run(
        &s,
        "invite",
        &["admin"],
        &[("--print", ""), ("--ttl", "24")],
    );
    assert_eq!(a.code, 0);
    assert!(a.secret.as_deref().unwrap().contains("#invite=secret3"));
    assert_eq!(a.data["hours"], 24);
    assert_eq!(a.data["previousRevoked"], false);
    assert!(f
        .w()
        .kernel_cli
        .last()
        .unwrap()
        .ends_with(&["--ttl".to_string(), "24".to_string()]));
    // Another account needs --tenant; with it, an approval at the admin socket.
    let a = run(&s, "invite", &["someone"], &[]);
    assert_eq!((a.code, a.id.as_deref()), (2, Some("call.invalid")));
    let a = run(&s, "invite", &["someone"], &[("--tenant", "dev")]);
    assert_eq!((a.code, a.id.as_deref()), (3, Some("invite.not_allowed")));
    let a = run(&s, "invite", &[], &[("--print", ""), ("--json", "")]);
    assert_eq!((a.code, a.id.as_deref()), (2, Some("call.invalid")));
    assert_eq!(run(&s, "invite", &[], &[("--ttl", "73")]).code, 2);
    assert_eq!(run(&s, "invite", &[], &[("--operator", "")]).code, 3);
}

#[test]
fn repair_shows_drift_and_recreates_only_with_confirm() {
    let f = Fakes::new("cmd-repair");
    let s = shared(&f, true);
    let a = run(&s, "repair", &[], &[]);
    assert_eq!((a.code, a.text.as_str()), (0, "no drift\n"));
    let old = {
        let mut w = f.w();
        let k = w
            .view
            .containers
            .iter_mut()
            .find(|c| c.name == "i3cm-basis-kernel")
            .unwrap();
        k.labels.insert("i3cm.spec".into(), "0".repeat(64));
        k.id.clone()
    };
    let a = run(&s, "repair", &[], &[]);
    assert_eq!(a.code, 0, "{a:?}");
    assert!(a.text.contains("i3cm-basis-kernel: image "), "{}", a.text);
    assert_eq!(a.data["drift"][0]["replaceable"], true);
    assert_eq!(f.w().container("i3cm-basis-kernel").unwrap().id, old);
    let a = run(&s, "repair", &[], &[("--confirm", "")]);
    assert_eq!(a.code, 0, "{a:?}");
    let w = f.w();
    let k = w.container("i3cm-basis-kernel").unwrap();
    assert_ne!(k.id, old);
    assert_ne!(k.labels["i3cm.spec"], "0".repeat(64));
    assert_eq!(w.status("i3cm-basis-kernel").as_deref(), Some("running"));
    // The UI knows the address of the old kernel only: it was restarted after the new one.
    let ui = &w.container("i3cm-basis-ui").unwrap().id;
    assert!(w.started[ui] > w.started[&k.id]);
    drop(w);
    assert!(!f.ctl("op.json").exists());
    assert_eq!(run(&s, "repair", &[], &[]).text, "no drift\n");
}

#[test]
fn a_new_subnet_of_the_base_network_is_drift_until_repair() {
    let f = Fakes::new("cmd-subnet");
    let s = shared(&f, true);
    let set = |net: Option<&str>| {
        let mut w = f.w();
        let n = w
            .view
            .networks
            .iter_mut()
            .find(|n| n.name == "i3cm-basis")
            .unwrap();
        n.subnet = net.map(str::to_string);
    };
    set(Some("10.99.7.0/24"));
    let a = run(&s, "repair", &[], &[]);
    assert_eq!(a.data["drift"].as_array().unwrap().len(), 1, "{a:?}");
    let a = run(&s, "repair", &[], &[("--confirm", "")]);
    assert_eq!(a.code, 0, "{a:?}");
    {
        let w = f.w();
        let id = &w.container("i3cm-basis-kernel").unwrap().id;
        let env = w.boxes[id].spec.env.clone().unwrap();
        assert!(env.contains(&"I3CM_SOLO_PEERS=10.99.7.0/24".to_string()));
    }
    assert_eq!(run(&s, "repair", &[], &[]).text, "no drift\n");
    // Without an IPv4 subnet the kernel is not rendered at all.
    set(None);
    let a = run(&s, "repair", &[], &[]);
    assert_ne!(a.code, 0);
    assert!(format!("{a:?}").contains("network.no_subnet"), "{a:?}");
}

#[test]
fn a_failed_repair_is_continued_by_the_same_command_and_by_a_restart() {
    let f = Fakes::new("cmd-repair2");
    let s = shared(&f, true);
    let spoil = |f: &Fakes| {
        let mut w = f.w();
        let k = w
            .view
            .containers
            .iter_mut()
            .find(|c| c.name == "i3cm-basis-kernel")
            .unwrap();
        k.labels.insert("i3cm.spec".into(), "0".repeat(64));
    };
    spoil(&f);
    // The new container cannot be created: the old one is gone, op.json stays open and
    // names the container.
    f.w().fail_create.insert("i3cm-basis-kernel".into());
    let a = run(&s, "repair", &[], &[("--confirm", "")]);
    assert_eq!(
        (a.code, a.id.as_deref()),
        (1, Some("repair.incomplete")),
        "{a:?}"
    );
    assert!(f.w().container("i3cm-basis-kernel").is_none());
    assert!(f
        .lines()
        .iter()
        .any(|l| l.starts_with("i3cm-start: waiting repair.incomplete i3cm-basis-kernel")));
    let op: serde_json::Value =
        serde_json::from_slice(&std::fs::read(f.ctl("op.json")).unwrap()).unwrap();
    assert_eq!(
        (op["op"].as_str(), op["step"].as_str(), op["state"].as_str()),
        (Some("repair"), Some("i3cm-basis-kernel"), Some("running"))
    );
    assert!(op["params"]["incomplete"].is_string(), "{op}");
    let st = run(&s, "status", &[], &[]);
    assert!(st.text.contains("repair.incomplete"), "{}", st.text);
    // The reconcile tries to create the missing container in every pass; while the
    // runtime refuses, the base set is left alone and the reason is said once.
    f.w().fail_create.insert("i3cm-basis-kernel".into());
    {
        let mut c = s.ctl.lock().unwrap();
        assert_eq!(c.reconcile().unwrap().skipped, Some("operation"));
    }
    let skipped: Vec<_> = f
        .lines()
        .into_iter()
        .filter(|l| l.contains("notice reconcile.skipped"))
        .collect();
    assert_eq!(skipped.len(), 1, "{skipped:?}");
    // No drift is left to see, but the same command continues.
    let a = run(&s, "repair", &[], &[]);
    assert_eq!(a.code, 0, "{a:?}");
    assert!(a.text.contains("open repair of i3cm-basis-kernel"));
    let a = run(&s, "repair", &[], &[("--confirm", "")]);
    assert_eq!(a.code, 0, "{a:?}");
    assert_eq!(
        f.w().status("i3cm-basis-kernel").as_deref(),
        Some("running")
    );
    assert!(!f.ctl("op.json").exists());
    // The reconcile alone finishes it as well, once the runtime takes the create.
    spoil(&f);
    f.w().fail_create.insert("i3cm-basis-kernel".into());
    assert_eq!(run(&s, "repair", &[], &[("--confirm", "")]).code, 1);
    {
        let mut c = s.ctl.lock().unwrap();
        assert_eq!(c.reconcile().unwrap().skipped, None);
    }
    assert_eq!(
        f.w().status("i3cm-basis-kernel").as_deref(),
        Some("running")
    );
    assert!(!f.ctl("op.json").exists());
    // A restart of the controller in an open repair finishes it as well.
    spoil(&f);
    f.w().fail_create.insert("i3cm-basis-kernel".into());
    assert_ne!(run(&s, "repair", &[], &[("--confirm", "")]).code, 0);
    drop(s);
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert_eq!(
        f.w().status("i3cm-basis-kernel").as_deref(),
        Some("running")
    );
    assert!(!f.ctl("op.json").exists());
    assert!(f
        .lines()
        .iter()
        .any(|l| l.contains("notice repair.continued")));
}

#[test]
fn exit_codes_while_the_start_runs_and_unknown_ones_are_not_implemented() {
    let f = Fakes::new("cmd-stage");
    let s = shared(&f, false);
    // While the start runs and does not wait: status 10 with its output, every other
    // command 5; `check` runs.
    let a = run(&s, "status", &[], &[("--json", "")]);
    assert_eq!((a.code, a.id.as_deref()), (10, Some("start.in_stage")));
    assert!(a.data.get("stage").is_some(), "{a:?}");
    for c in ["stop-all", "repair", "catalog", "list-certs", "invite"] {
        let a = run(&s, c, &[], &[]);
        assert_eq!(
            (a.code, a.id.as_deref()),
            (5, Some("start.in_stage")),
            "{c}"
        );
    }
    let a = run(&s, "check", &[], &[]);
    assert_ne!(a.id.as_deref(), Some("start.in_stage"), "{a:?}");
    assert!(a.data["items"].is_array(), "{a:?}");
    // After ready, while another holder has the operation lock.
    s.ready.store(true, Ordering::SeqCst);
    let guard = s.ctl.lock().unwrap();
    assert_eq!(run(&s, "repair", &[], &[]).id.as_deref(), Some("ctl.busy"));
    drop(guard);
    // An open operation: status 10, other changing commands 5.
    std::fs::create_dir_all(f.dir.join("state/ctl")).unwrap();
    std::fs::write(
        f.ctl("op.json"),
        r#"{"format":1,"op":"repair","step":"i3cm-basis-ui","state":"running","started":"t","params":{}}"#,
    )
    .unwrap();
    assert_eq!(run(&s, "status", &[], &[]).code, 10);
    assert_eq!(run(&s, "stop-all", &[], &[]).code, 5);
    std::fs::remove_file(f.ctl("op.json")).unwrap();
    let a = run(&s, "restore", &[], &[]);
    assert_eq!(
        (a.code, a.id.as_deref()),
        (1, Some("command.not_implemented"))
    );
}

fn image_wait() -> Stop {
    Stop::waiting("image.not_available", "no image", "load the image")
}

#[test]
fn while_the_start_waits_commands_name_the_wait_and_check_runs() {
    let f = Fakes::new("cmd-wait");
    let s = shared(&f, false);
    let set = |e: Option<Stop>| *s.wait_state.lock().unwrap() = e.map(|e| (Some(2), e));
    set(Some(image_wait()));
    // A pass holds the operation lock; no command waits for it.
    let guard = s.ctl.lock().unwrap();
    let a = run(&s, "check", &[], &[]);
    assert_eq!(
        (a.code, a.id.as_deref()),
        (3, Some("check.missing")),
        "{a:?}"
    );
    let items = a.data["items"].as_array().unwrap();
    let own: Vec<_> = items
        .iter()
        .filter(|i| i["id"] == "image.not_available")
        .collect();
    assert_eq!(own.len(), 1, "{a:?}");
    assert_eq!(own[0]["state"], "missing");
    assert_eq!(own[0]["detail"], "no image");
    assert_eq!(own[0]["next"], "load the image");
    for c in ["catalog", "list-certs", "repair", "invite", "stop-all"] {
        let a = run(&s, c, &[], &[]);
        assert_eq!(
            (a.code, a.id.as_deref(), a.detail.as_str(), a.next.as_str()),
            (3, Some("image.not_available"), "no image", "load the image"),
            "{c}"
        );
    }
    for o in [vec![], vec![("--json", "")]] {
        let a = run(&s, "status", &[], &o);
        assert_eq!(
            (a.code, a.id.as_deref()),
            (3, Some("image.not_available")),
            "{a:?}"
        );
        assert!(a.data.get("stage").is_some(), "{a:?}");
        assert_eq!(
            a.data["waiting"],
            serde_json::json!({"code": "image.not_available", "detail": "no image",
                "next": "load the image"})
        );
        assert!(
            a.text
                .contains("image.not_available: no image; next: load the image"),
            "{}",
            a.text
        );
    }
    drop(guard);
    // Without an answer of the proxy that comes first.
    s.proxy_down.store(true, Ordering::SeqCst);
    for c in ["status", "check", "stop-all"] {
        let a = run(&s, c, &[], &[]);
        assert_eq!(
            (a.code, a.id.as_deref()),
            (3, Some("proxy.unavailable")),
            "{c}"
        );
    }
    s.proxy_down.store(false, Ordering::SeqCst);
    // A named case comes before both.
    *s.halted.lock().unwrap() = Some(Stop::halt("state.partial_data", "d", "n"));
    for c in ["status", "check", "stop-all"] {
        let a = run(&s, c, &[], &[]);
        assert_eq!(
            (a.code, a.id.as_deref()),
            (4, Some("state.partial_data")),
            "{c}"
        );
    }
    // The controller rests with reset.finishing: the branch of a halt, `check` does not run.
    *s.halted.lock().unwrap() = Some(Stop::waiting("reset.finishing", "d", "n"));
    let a = run(&s, "check", &[], &[]);
    assert_eq!((a.code, a.id.as_deref()), (3, Some("reset.finishing")));
    assert!(a.data.get("items").is_none(), "{a:?}");
    assert_eq!(run(&s, "status", &[], &[]).code, 4);
    assert_eq!(run(&s, "status", &[], &[("--json", "")]).code, 0);
    *s.halted.lock().unwrap() = None;
    // After ready the wait counts no more.
    s.ready.store(true, Ordering::SeqCst);
    let a = run(&s, "check", &[], &[]);
    assert!(
        !a.data["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == "image.not_available"),
        "{a:?}"
    );
    assert_ne!(
        run(&s, "status", &[], &[]).id.as_deref(),
        Some("image.not_available")
    );
}

#[test]
fn a_wait_ends_with_its_own_stage_and_on_a_failure() {
    let f = Fakes::new("cmd-wait-end");
    let s = shared(&f, false);
    let noted = || s.wait_state.lock().unwrap().clone();
    let held = |method: &str, path: &str| {
        let mut w = f.w();
        w.held = 0;
        w.hold = [(method.to_string(), path.to_string())].into();
    };
    let until_held = || {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while f.w().held == 0 {
            assert!(std::time::Instant::now() < end, "{:#?}", f.lines());
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    };
    // S0 waits, then S2: the wait of S2 takes the place.
    f.w().info = serde_json::json!({"SecurityOptions": ["name=seccomp,profile=default"]});
    let e = s.ctl.lock().unwrap().run().unwrap_err();
    assert_eq!(e.code(), "runtime.root_socket");
    assert_eq!(noted(), Some((Some(0), e)));
    f.w().info =
        serde_json::json!({"SecurityOptions": ["name=seccomp,profile=default", "name=rootless"]});
    f.w().images.clear();
    f.w().pull_fails = true;
    let e = s.ctl.lock().unwrap().run().unwrap_err();
    assert_eq!(noted(), Some((Some(2), e.clone())), "{:#?}", f.lines());
    // In the next run S0 and S1 end ok and S2 runs: S2 still waits. Once S2 ended ok, a
    // later stage runs and nothing waits.
    held("POST", "/v1.44/images/create");
    f.w().pull_fails = false;
    std::thread::scope(|scope| {
        let t = scope.spawn(|| s.ctl.lock().unwrap().run());
        until_held();
        let in_s2 = noted();
        held("POST", "/v1.44/volumes/create");
        until_held();
        let after_s2 = noted();
        f.w().hold.clear();
        t.join().unwrap().unwrap();
        assert_eq!(in_s2, Some((Some(2), e)));
        assert_eq!(after_s2, None);
    });
    // Outside a stage: noted without a number; proxy.unavailable and reset.finishing are not.
    s.note_end_of_run(&image_wait());
    assert_eq!(noted(), Some((None, image_wait())));
    s.clear_wait();
    for code in ["proxy.unavailable", "reset.finishing"] {
        s.note_end_of_run(&Stop::waiting(code, "d", "n"));
        assert_eq!(noted(), None, "{code}");
    }
}

#[test]
fn a_run_that_fails_without_a_class_ends_the_wait() {
    use std::time::{Duration, Instant};
    let f = Fakes::new("cmd-wait-fail");
    f.w().images.clear();
    f.w().pull_fails = true;
    let mut cfg = f.config();
    cfg.times.retry = Duration::from_millis(50);
    let sock = cfg.paths.ctl_socket();
    std::thread::spawn(move || {
        let _ = controld::drive(&cfg);
    });
    let line = |start: &str| {
        let end = Instant::now() + Duration::from_secs(20);
        while !f.lines().iter().any(|l| l.starts_with(start)) {
            assert!(Instant::now() < end, "{start}: {:#?}", f.lines());
            std::thread::sleep(Duration::from_millis(2));
        }
    };
    let status =
        || controld::ctlsock::call(&sock, &cmd("status", &[], &[]), Duration::from_secs(10));
    line("i3cm-start: waiting image.not_available");
    let a = status().unwrap();
    assert_eq!(
        (a.code, a.id.as_deref()),
        (3, Some("image.not_available")),
        "{a:?}"
    );
    // S0 fails now at the list of the volumes, so S2 is not reached again.
    f.w().refuse.insert(("GET".into(), "/v1.44/volumes".into()));
    line("i3cm-start: notice list.expired");
    let a = status().unwrap();
    assert_eq!(
        (a.code, a.id.as_deref()),
        (10, Some("start.in_stage")),
        "{a:?}"
    );
}

#[test]
fn refusals_are_logged_once_an_hour_with_a_count() {
    use std::sync::atomic::AtomicI64;
    let f = Fakes::new("cmd-log");
    let clock = Arc::new(AtomicI64::new(now()));
    let mut cfg = f.config();
    let c2 = clock.clone();
    cfg.now = Arc::new(move || c2.load(Ordering::SeqCst));
    let s = Shared::new(
        cfg.clone(),
        Arc::new(Mutex::new(Ctl::new(cfg))),
        Arc::new(AtomicBool::new(false)),
    );
    std::fs::create_dir_all(f.ctl("log")).unwrap();
    for _ in 0..5 {
        assert_eq!(run(&s, "stop-all", &[], &[]).code, 5);
    }
    // Reading commands are not logged.
    run(&s, "status", &[], &[]);
    let read = || -> Vec<serde_json::Value> {
        std::fs::read_to_string(f.ctl("log/host-actions.jsonl"))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    };
    let lines = read();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["error"], "start.in_stage");
    assert_eq!(lines[0]["exit"], 5);
    clock.fetch_add(3600, Ordering::SeqCst);
    s.flush_actions();
    let lines = read();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[1]["repeated"], 4);
    assert_eq!(lines[1]["cmd"], "stop-all");
    assert_eq!(lines[1]["error"], "start.in_stage");
    assert_eq!(lines[1]["exit"], 5);
    // Refused while the start waits: the code of the wait and exit 3.
    *s.wait_state.lock().unwrap() = Some((Some(2), image_wait()));
    run(&s, "stop-all", &[], &[]);
    let last = read().pop().unwrap();
    assert_eq!(last["error"], "image.not_available");
    assert_eq!(last["exit"], 3);
    s.clear_wait();
    // Options keep their values, flags are true.
    run(
        &s,
        "invite",
        &["admin"],
        &[("--tenant", "dev"), ("--print", "")],
    );
    let last = read().pop().unwrap();
    assert_eq!(
        last["args"],
        serde_json::json!({"tenant": "dev", "print": true, "positional": ["admin"]})
    );
    // Above 16 MiB refusals are no longer written; log.full is said once.
    let p = f.ctl("log/host-actions.jsonl");
    let big = controld::actions::MAX_BYTES + 1;
    std::fs::OpenOptions::new()
        .write(true)
        .open(&p)
        .unwrap()
        .set_len(big)
        .unwrap();
    run(&s, "repair", &[], &[]);
    run(&s, "start-all", &[], &[]);
    assert_eq!(std::fs::metadata(&p).unwrap().len(), big);
    let full: Vec<_> = f
        .lines()
        .into_iter()
        .filter(|l| l.contains("notice log.full"))
        .collect();
    assert_eq!(full.len(), 1);
}

#[test]
fn commands_travel_over_the_socket() {
    let f = Fakes::new("cmd-sock");
    let s = shared(&f, true);
    let sock = f.config().paths.ctl_socket();
    // SAFETY: getuid has no preconditions.
    let me = unsafe { libc::getuid() };
    controld::ctlsock::serve(&sock, vec![me], move |r| s.handle(r)).unwrap();
    let a = controld::ctlsock::call(
        &sock,
        &cmd("status", &[], &[("--json", "")]),
        std::time::Duration::from_secs(10),
    )
    .unwrap();
    assert_eq!(a.code, 0);
    assert_eq!(a.data["instance"], "i3cm");
}

#[test]
fn version_names_the_release_and_answers_always() {
    let f = Fakes::new("cmd-version");
    // Before the start: only the own version.
    let s = shared(&f, false);
    let a = run(&s, "version", &[], &[]);
    assert_eq!(a.code, 0, "{a:?}");
    assert_eq!(a.data["release"]["verified"], false);
    // After the start: the verified release and the pulled images.
    let s = shared(&f, true);
    let a = run(&s, "version", &[], &[]);
    assert_eq!(a.code, 0, "{a:?}");
    assert_eq!(a.data["release"]["verified"], true);
    assert!(a.data["release"]["set"].is_string());
    assert!(a.data["release"]["images"]["kernel"]
        .as_str()
        .unwrap()
        .contains("@sha256:"));
    assert!(!a.data["images"].as_array().unwrap().is_empty());
    assert!(a.text.contains("release "));
    // In a halt as well.
    *s.halted.lock().unwrap() = Some(controld::stop::Stop::halt("clock.backwards", "x", "y"));
    assert_eq!(run(&s, "status", &[], &[]).code, 4);
    assert_eq!(run(&s, "version", &[], &[]).code, 0);
}

#[test]
fn restart_rule_and_hardening_of_the_own_container_are_notices() {
    let f = Fakes::new("cmd-self");
    {
        let mut w = f.w();
        w.durable = false;
        w.hardened = false;
    }
    let s = shared(&f, true);
    let lines = f.lines();
    for code in ["start.not_durable", "start.not_hardened"] {
        assert_eq!(
            lines.iter().filter(|l| l.contains(code)).count(),
            1,
            "{code}: {lines:#?}"
        );
    }
    let a = run(&s, "check", &[], &[]);
    assert_eq!(a.code, 0, "notices are no missing prerequisite: {a:?}");
    let items = a.data["items"].as_array().unwrap();
    let item = |id: &str| items.iter().find(|i| i["id"] == id).unwrap().clone();
    assert_eq!(item("start.durable")["state"], "notice");
    assert_eq!(item("start.hardened")["code"], "start.not_hardened");
    f.w().durable = true;
    assert_eq!(
        item_state(&run(&s, "check", &[], &[]), "start.durable"),
        "ok"
    );
}

fn item_state(a: &Answer, id: &str) -> String {
    a.data["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == id)
        .unwrap()["state"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn a_reset_under_way_ends_repair_with_exit_5_and_nothing_deleted() {
    let f = Fakes::new("cmd-repair-busy");
    let s = shared(&f, true);
    {
        let mut w = f.w();
        let k = w
            .view
            .containers
            .iter_mut()
            .find(|c| c.name == "i3cm-basis-kernel")
            .unwrap();
        k.labels.insert("i3cm.spec".into(), "0".repeat(64));
    }
    let before = f.w().container("i3cm-basis-kernel").unwrap().id.clone();
    for (code, exit) in [
        ("reset.busy", 5),
        ("reset.in_progress", 5),
        ("role.exists", 3),
    ] {
        f.w().check_create_refuses = Some(code.into());
        let a = run(&s, "repair", &[], &[("--confirm", "")]);
        assert_eq!((a.code, a.id.as_deref()), (exit, Some(code)), "{a:?}");
        assert_eq!(
            f.w().container("i3cm-basis-kernel").map(|c| c.id.clone()),
            Some(before.clone())
        );
        assert!(!f.ctl("op.json").exists());
    }
}

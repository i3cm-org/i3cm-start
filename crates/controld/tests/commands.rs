//! The commands on the command socket.

mod common;

use common::*;
use controld::commands::Shared;
use controld::ctlsock::{Answer, CommandRequest};
use controld::run::Ctl;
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
    assert_eq!(a.data["mode"], "solo");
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
    assert!(f
        .w()
        .kernel_cli
        .last()
        .unwrap()
        .ends_with(&["--ttl".to_string(), "24".to_string()]));
    let a = run(&s, "invite", &["someone"], &[]);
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
    assert_eq!((a.code, a.id.as_deref()), (8, Some("confirm.missing")));
    assert!(a.text.contains("i3cm-basis-kernel"));
    assert_eq!(f.w().container("i3cm-basis-kernel").unwrap().id, old);
    let a = run(&s, "repair", &[], &[("--confirm", "")]);
    assert_eq!(a.code, 0, "{a:?}");
    let w = f.w();
    let k = w.container("i3cm-basis-kernel").unwrap();
    assert_ne!(k.id, old);
    assert_ne!(k.labels["i3cm.spec"], "0".repeat(64));
    assert_eq!(w.status("i3cm-basis-kernel").as_deref(), Some("running"));
    drop(w);
    assert!(!f.ctl("op.json").exists());
    assert_eq!(run(&s, "repair", &[], &[]).text, "no drift\n");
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
    assert_ne!(a.code, 0, "{a:?}");
    assert!(f.w().container("i3cm-basis-kernel").is_none());
    let op: serde_json::Value =
        serde_json::from_slice(&std::fs::read(f.ctl("op.json")).unwrap()).unwrap();
    assert_eq!(
        (op["op"].as_str(), op["step"].as_str(), op["state"].as_str()),
        (Some("repair"), Some("i3cm-basis-kernel"), Some("running"))
    );
    // The reconcile leaves the base set alone and says so once.
    {
        let mut c = s.ctl.lock().unwrap();
        assert_eq!(c.reconcile().unwrap().skipped, Some("operation"));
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
    assert_eq!(a.code, 8, "{a:?}");
    assert!(a.text.contains("open repair of i3cm-basis-kernel"));
    let a = run(&s, "repair", &[], &[("--confirm", "")]);
    assert_eq!(a.code, 0, "{a:?}");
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
    // While the start runs: status 10 with its output, every other command 5.
    let a = run(&s, "status", &[], &[("--json", "")]);
    assert_eq!((a.code, a.id.as_deref()), (10, Some("start.in_stage")));
    assert!(a.data.get("stage").is_some(), "{a:?}");
    for c in [
        "stop-all",
        "repair",
        "check",
        "catalog",
        "list-certs",
        "invite",
    ] {
        let a = run(&s, c, &[], &[]);
        assert_eq!(
            (a.code, a.id.as_deref()),
            (5, Some("start.in_stage")),
            "{c}"
        );
    }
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
    let a = run(&s, "backup", &[], &[]);
    assert_eq!(
        (a.code, a.id.as_deref()),
        (1, Some("command.not_implemented"))
    );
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

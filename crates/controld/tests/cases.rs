//! Named cases (exit 4), missing prerequisites and the start arguments.

mod common;

use common::*;
use controld::run::Ctl;
use controld::state::{Lock, StageLog};
use controld::stop::Stop;

fn run(f: &Fakes) -> Result<String, Stop> {
    Ctl::new(f.config()).run()
}

fn ready(f: &Fakes) {
    run(f).unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
}

#[test]
fn a_command_socket_that_cannot_be_bound_ends_the_controller() {
    let f = Fakes::new("ctlsock");
    let dir = f.config().paths.ctl_socket_dir();
    std::fs::remove_dir(&dir).unwrap();
    assert_eq!(controld::main(f.config()), 4);
    assert!(f
        .lines()
        .iter()
        .any(|l| l.starts_with("i3cm-start: halted ctl.socket ")));
}

#[test]
fn changed_arguments_halt_and_the_controller_ends_with_exit_4() {
    let f = Fakes::new("differ");
    ready(&f);
    let mut a = start_args(Some("single"));
    a["port"] = 9000.into();
    f.write_args(a);
    let e = run(&f).unwrap_err();
    assert_eq!(e.code(), "start.args_differ");
    assert!(e.detail().contains("port"), "{e}");
    // The controller does not end: it rests and keeps serving the command socket.
    let shared = controld::drive(&f.config()).unwrap_or_else(|c| panic!("ended with {c}"));
    assert!(f
        .lines()
        .iter()
        .any(|l| l.starts_with("i3cm-start: halted start.args_differ ")));
    let sock = f.config().paths.ctl_socket();
    let call = |name: &str, json: bool| {
        let mut options = std::collections::BTreeMap::new();
        if json {
            options.insert("--json".to_string(), vec![String::new()]);
        }
        let req = controld::ctlsock::CommandRequest {
            command: name.into(),
            positional: vec![],
            options,
            ..Default::default()
        };
        controld::ctlsock::call(&sock, &req, std::time::Duration::from_secs(10)).unwrap()
    };
    let a = call("status", false);
    assert_eq!((a.code, a.id.as_deref()), (4, Some("start.args_differ")));
    assert!(a.text.contains("halted"), "{}", a.text);
    let a = call("status", true);
    assert_eq!(a.code, 0);
    assert_eq!(a.data["halted"]["code"], "start.args_differ");
    for c in ["stop-all", "check", "invite"] {
        let a = call(c, false);
        assert_eq!(
            (a.code, a.id.as_deref()),
            (4, Some("start.args_differ")),
            "{c}"
        );
    }
    shared.ctl.lock().unwrap().release_lock();
    // --avoid-subnet does not count, and a start without a profile continues.
    let mut a = start_args(Some("single"));
    a["avoidSubnets"] = serde_json::json!(["10.10.0.0/16"]);
    f.write_args(a);
    ready(&f);
    f.write_args(start_args(None));
    ready(&f);
}

#[test]
fn a_first_start_without_profile_halts() {
    let f = Fakes::new("nomode");
    f.write_args(start_args(None));
    let e = run(&f).unwrap_err();
    assert_eq!(e.code(), "start.no_mode");
    assert_eq!(e.exit_code(), 4);
    assert!(!f.ctl("start.yaml").exists());
    assert!(f.w().changes().is_empty());
}

#[test]
fn data_without_state_halts_and_touches_nothing() {
    let f = Fakes::new("datanostate");
    {
        let mut w = f.w();
        let labels = controld::runtime::basis_labels("i3cm", "");
        w.view.volumes.push(policy::state::VolumeInfo {
            name: "i3cm_pgdata".into(),
            labels,
        });
    }
    let e = run(&f).unwrap_err();
    assert_eq!(e.code(), "state.data_without_state");
    assert!(!f.ctl("start.yaml").exists());
    assert!(f.w().changes().is_empty());
}

#[test]
fn a_second_controller_halts() {
    let f = Fakes::new("second");
    std::fs::create_dir_all(f.dir.join("state/ctl")).unwrap();
    let _held = Lock::take(&f.ctl("lock")).unwrap();
    assert_eq!(run(&f).unwrap_err().code(), "state.second_controller");
    // Without the lock nothing is written.
    assert!(!f.ctl("stage.json").exists());
}

#[test]
fn temporaries_go_and_the_run_is_counted_once_per_process() {
    let f = Fakes::new("tmp");
    std::fs::create_dir_all(f.dir.join("state/ctl/secrets")).unwrap();
    let tmp = f.ctl("secrets/.db-password.tmp-4242");
    std::fs::write(&tmp, "half").unwrap();
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert!(!tmp.exists());
    c.run().unwrap();
    assert_eq!(StageLog::read(&f.ctl("stage.json")).unwrap().run, 1);
    // The second run of the same process did not fetch the list again.
    use std::sync::atomic::Ordering;
    assert_eq!(f.sources.list_fetches.load(Ordering::SeqCst), 1);
}

#[test]
fn an_unknown_format_halts_and_is_not_overwritten() {
    let f = Fakes::new("format");
    std::fs::create_dir_all(f.dir.join("state/ctl")).unwrap();
    let bad = r#"{"format":2,"run":1,"ready":false,"stages":[]}"#;
    std::fs::write(f.ctl("stage.json"), bad).unwrap();
    assert_eq!(run(&f).unwrap_err().code(), "state.unknown_format");
    assert_eq!(std::fs::read_to_string(f.ctl("stage.json")).unwrap(), bad);
    std::fs::write(
        f.ctl("stage.json"),
        r#"{"format":1,"run":1,"ready":false,"stages":[]}"#,
    )
    .unwrap();
    std::fs::write(f.ctl("start.yaml"), "format: 7\n").unwrap();
    assert_eq!(run(&f).unwrap_err().code(), "state.unknown_format");
    std::fs::remove_file(f.ctl("start.yaml")).unwrap();
    std::fs::write(
        f.ctl("op.json"),
        r#"{"format":1,"op":"teleport","step":"a","state":"running","started":"t","params":{}}"#,
    )
    .unwrap();
    assert_eq!(run(&f).unwrap_err().code(), "state.unknown_format");
}

#[test]
fn a_foreign_object_under_our_name_halts() {
    let f = Fakes::new("foreign");
    {
        let mut w = f.w();
        let mut labels = controld::runtime::basis_labels("other", "");
        labels.insert("x".into(), "y".into());
        w.view.volumes.push(policy::state::VolumeInfo {
            name: "i3cm_modules".into(),
            labels,
        });
    }
    let e = run(&f).unwrap_err();
    assert_eq!(e.code(), "state.foreign_container", "{e}");
    assert!(e.detail().contains("i3cm_modules"));
    // A container name taken by someone else.
    let g = Fakes::new("foreign2");
    g.w().foreign_names.insert("i3cm-basis-db".into());
    assert_eq!(run(&g).unwrap_err().code(), "state.foreign_container");
}

#[test]
fn a_plain_conflict_on_create_is_not_foreign_when_the_container_is_ours() {
    let f = Fakes::new("race");
    f.w().race_create.insert("i3cm-basis-db".into());
    run(&f).unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert!(f.w().container("i3cm-basis-db").is_some());
}

#[test]
fn state_without_data_halts() {
    let f = Fakes::new("nodata");
    ready(&f);
    // Only part of the data volumes missing: no command removes data.
    f.w().view.volumes.retain(|v| v.name != "i3cm_data");
    assert_eq!(run(&f).unwrap_err().code(), "state.partial_data");
    // All three missing: the state without data.
    f.w()
        .view
        .volumes
        .retain(|v| !["i3cm_pgdata", "i3cm_modules"].contains(&v.name.as_str()));
    assert_eq!(run(&f).unwrap_err().code(), "state.state_without_data");
}

#[test]
fn a_begun_reset_halts_only_in_the_checked_directory() {
    const ID: &str = "abcdef0123456789abcdef0123456789";
    let f = Fakes::new("reset-incomplete");
    ready(&f);
    // The proxy holds a reset, and nothing is set aside under its id: ctl/ is the old one.
    f.w().reset = Some(ID.into());
    f.w().state.ready = false;
    assert_eq!(run(&f).unwrap_err().code(), "state.reset_incomplete");
    // Set aside under the id, and a new ctl/ (R5): the controller waits for the end; the
    // first line of the new log names the reset and the set-aside directory.
    let aside = format!("ctl.discarded-20261205T120000Z-{ID}");
    std::fs::rename(f.dir.join("state/ctl"), f.dir.join("state").join(&aside)).unwrap();
    std::fs::create_dir_all(f.dir.join("state/ctl")).unwrap();
    f.w()
        .view
        .volumes
        .retain(|v| !["i3cm_pgdata", "i3cm_modules", "i3cm_data"].contains(&v.name.as_str()));
    let e = run(&f).unwrap_err();
    assert_eq!((e.code(), e.exit_code()), ("reset.finishing", 3), "{e}");
    let log = std::fs::read_to_string(f.ctl("log/host-actions.jsonl")).unwrap();
    let first: serde_json::Value = serde_json::from_str(log.lines().next().unwrap()).unwrap();
    assert_eq!(first["cmd"], "reset-state");
    assert_eq!(first["detail"]["setAside"], aside.as_str());
    // R6 ended it: the start begins at S0 on the new ctl/.
    f.w().reset = None;
    run(&f).unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert!(
        std::fs::read_to_string(f.ctl("log/host-actions.jsonl"))
            .unwrap()
            .lines()
            .count()
            >= 1
    );
}

#[test]
fn an_old_runtime_is_a_missing_prerequisite() {
    let f = Fakes::new("old");
    f.w().version = serde_json::json!({"Version": "24.0.7", "ApiVersion": "1.43"});
    let e = run(&f).unwrap_err();
    assert_eq!(e.code(), "runtime.too_old");
    assert_eq!(e.exit_code(), 3);
    let out = f.out.clone();
    assert!(!controld::report(&out, &e));
    assert!(out
        .lines()
        .iter()
        .any(|l| l.starts_with("i3cm-start: waiting runtime.too_old ")));
}

#[test]
fn no_admissible_release_is_a_missing_prerequisite() {
    let mut files = org_files();
    files.insert(
        "releases/2026.12.json".into(),
        release_file("2026.12", 3, &[], true),
    );
    let f = Fakes::with_files("norelease", files);
    let e = run(&f).unwrap_err();
    assert_eq!(e.code(), "start.no_release");
    assert_eq!(e.exit_code(), 3, "waiting, not a halt");
    let log = StageLog::read(&f.ctl("stage.json")).unwrap();
    assert!(log.done("S0") && !log.done("S1"));
    assert_eq!(
        log.stages
            .iter()
            .find(|s| s.id == "S1")
            .unwrap()
            .result
            .as_deref(),
        Some("failed")
    );
}

#[test]
fn a_clock_set_back_halts() {
    let f = Fakes::new("clock");
    std::fs::create_dir_all(f.dir.join("state/ctl")).unwrap();
    std::fs::write(f.ctl("clock.json"), tuf::clock::render(now() + 3 * DAY)).unwrap();
    assert_eq!(run(&f).unwrap_err().code(), "clock.backwards");
}

#[test]
fn an_unlisted_own_image_is_a_notice_in_single() {
    let f = Fakes::new("unlisted");
    f.w().listed = "no".into();
    ready(&f);
    assert!(f
        .lines()
        .iter()
        .any(|l| l.starts_with("i3cm-start: notice start.self_unlisted ")));
}

#[test]
fn a_failed_stage_is_resumed_where_it_stood() {
    let f = Fakes::new("resume");
    f.w().exit_by_cmd.insert("invite".into(), 1);
    let e = run(&f).unwrap_err();
    assert_eq!(e.code(), "invite.failed");
    let log = StageLog::read(&f.ctl("stage.json")).unwrap();
    assert!(log.done("S9") && !log.done("S10") && !log.ready);
    f.w().exit_by_cmd.clear();
    let tenants_before = f.w().tenants.len();
    ready(&f);
    let w = f.w();
    assert_eq!(w.tenants.len(), tenants_before);
    assert_eq!(w.installed.len(), 1);
    assert_eq!(w.invites, 1);
}

#[test]
fn a_lost_start_token_is_replaced_by_create_token() {
    let f = Fakes::new("lost");
    // The tenant exists already (an earlier run ended before the token was stored).
    f.w().tenants.insert("dev".into());
    ready(&f);
    let w = f.w();
    let firsts: Vec<_> = w.kernel_cli.iter().map(|c| c[0].clone()).collect();
    assert_eq!(firsts, ["module", "init-tenant", "create-token", "invite"]);
    assert!(w.tokens.iter().all(|t| t.revoked));
}

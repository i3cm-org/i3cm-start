//! "Before ready" is what the proxy says: the data volumes on a ready instance, the state
//! volume from two states, the proxy that does not answer, and stage.json caught up.

mod common;

use common::*;
use controld::run::Ctl;
use controld::state::StageLog;
use controld::stop::Stop;
use std::time::Duration;

const DATA: [&str; 3] = ["i3cm_pgdata", "i3cm_modules", "i3cm_data"];

fn run(f: &Fakes) -> Result<String, Stop> {
    Ctl::new(f.config()).run()
}

fn ready(f: &Fakes) {
    run(f).unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
}

fn drop_data(f: &Fakes) {
    f.w()
        .view
        .volumes
        .retain(|v| !DATA.contains(&v.name.as_str()));
}

/// Calls at the proxy that create a volume.
fn volume_creates(f: &Fakes) -> usize {
    f.w()
        .requests
        .iter()
        .filter(|(m, t)| m == "POST" && t.starts_with("/v1.44/volumes/create"))
        .count()
}

#[test]
fn a_ready_proxy_without_data_volumes_halts_and_creates_nothing() {
    let f = Fakes::new("ready-without-data");
    ready(&f);
    // The proxy holds "ready", stage.json is gone, all data volumes are gone.
    std::fs::remove_file(f.ctl("stage.json")).unwrap();
    drop_data(&f);
    let before = volume_creates(&f);
    let e = run(&f).unwrap_err();
    assert_eq!(e.code(), "state.ready_without_data", "{e}");
    assert_eq!(e.next(), "nothing was created");
    assert!(!e.detail().contains("reset-state"), "{e}");
    assert_eq!(volume_creates(&f), before, "no volume is created");
    assert!(!f.ctl("stage.json").exists(), "stage.json stays as it is");
    // The same with a stage.json that holds the database stage: the state without data,
    // and the message names the containers of the instance that are still there.
    std::fs::write(
        f.ctl("stage.json"),
        r#"{"format":1,"run":1,"ready":false,"stages":[
            {"id":"S4","started":"t","finished":"t","result":"ok","error":null}]}"#,
    )
    .unwrap();
    let stage_before = std::fs::read(f.ctl("stage.json")).unwrap();
    let e = run(&f).unwrap_err();
    assert_eq!(e.code(), "state.state_without_data", "{e}");
    assert!(e.detail().contains("i3cm-basis-kernel"), "{e}");
    assert_eq!(volume_creates(&f), before);
    // On a ready instance the halt writes no file of the state: no entry S0 in stage.json.
    assert_eq!(
        std::fs::read(f.ctl("stage.json")).unwrap(),
        stage_before,
        "stage.json stays as it is"
    );
    // A volume of the same name without the label of the instance does not count.
    std::fs::remove_file(f.ctl("stage.json")).unwrap();
    f.w().view.volumes.push(policy::state::VolumeInfo {
        name: "i3cm_pgdata".into(),
        labels: Default::default(),
    });
    let e = run(&f).unwrap_err();
    assert_eq!(e.code(), "state.ready_without_data", "{e}");
    assert_eq!(volume_creates(&f), before);
}

#[test]
fn a_ready_proxy_with_part_of_the_data_volumes_writes_no_state_file() {
    let f = Fakes::new("ready-partial-data");
    ready(&f);
    // The proxy holds "ready", stage.json is gone, one data volume is gone.
    std::fs::remove_file(f.ctl("stage.json")).unwrap();
    f.w().view.volumes.retain(|v| v.name != "i3cm_modules");
    let yaml = std::fs::read(f.ctl("start.yaml")).unwrap();
    let clock = std::fs::read(f.ctl("clock.json")).unwrap();
    let before = volume_creates(&f);
    let e = run(&f).unwrap_err();
    assert_eq!(e.code(), "state.partial_data", "{e}");
    assert_eq!(volume_creates(&f), before, "no volume is created");
    assert!(!f.ctl("stage.json").exists(), "stage.json stays missing");
    assert_eq!(std::fs::read(f.ctl("start.yaml")).unwrap(), yaml);
    assert_eq!(std::fs::read(f.ctl("clock.json")).unwrap(), clock);
}

#[test]
fn a_data_volume_missing_while_running_halts_without_creating_it_again() {
    let f = Fakes::new("ready-volume-gone");
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    f.w().view.volumes.retain(|v| v.name != "i3cm_modules");
    let before = volume_creates(&f);
    let e = c.reconcile().unwrap_err();
    assert_eq!(e.code(), "state.partial_data", "{e}");
    assert_eq!(volume_creates(&f), before);
    drop_data(&f);
    let e = c.reconcile().unwrap_err();
    assert_eq!(e.code(), "state.state_without_data", "{e}");
    assert_eq!(volume_creates(&f), before);
}

#[test]
fn stage_json_ready_and_a_proxy_that_is_not_halts() {
    let f = Fakes::new("ready-mismatch");
    ready(&f);
    // An older proxy state beside a newer ctl/: the proxy does not hold "ready".
    f.w().state.ready = false;
    let before = f.w().requests.len();
    let e = run(&f).unwrap_err();
    assert_eq!(e.code(), "state.ready_mismatch", "{e}");
    // No stage after S0 ran: no list fetch handed to the proxy, nothing created.
    let after: Vec<(String, String)> = f.w().requests[before..].to_vec();
    assert!(
        after
            .iter()
            .all(|(m, t)| m == "GET" && !t.starts_with("/i3cm/trust")),
        "{after:?}"
    );
    // Without data volumes the same holds (the proxy and the stages decide nothing here).
    drop_data(&f);
    assert_eq!(run(&f).unwrap_err().code(), "state.ready_mismatch");
}

#[test]
fn stage_json_is_caught_up_from_a_ready_proxy() {
    let f = Fakes::new("ready-catch-up");
    ready(&f);
    std::fs::remove_file(f.ctl("stage.json")).unwrap();
    let before = volume_creates(&f);
    run(&f).unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert_eq!(
        volume_creates(&f),
        before,
        "the resume creates no data volume"
    );
    let log = StageLog::read(&f.ctl("stage.json")).unwrap();
    assert!(log.ready);
    let at = log.recovered.clone().expect("recovered is set");
    for id in controld::run::STAGES {
        let s = log.stages.iter().find(|s| s.id == id).expect(id);
        assert_eq!(s.result.as_deref(), Some("ok"), "{id}");
        assert_eq!(s.started, at, "{id}");
        assert_eq!(s.finished.as_deref(), Some(at.as_str()), "{id}");
    }
    assert!(log.stages.iter().all(|s| s.id != "S8"));
    // A ready instance whose file is complete is not caught up again.
    run(&f).unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let again = StageLog::read(&f.ctl("stage.json")).unwrap();
    assert_eq!(again.recovered, Some(at));
}

#[test]
fn without_an_answer_of_the_proxy_no_stage_runs() {
    let f = Fakes::new("proxy-unavailable");
    let sock = f.config().paths.proxy_socket();
    let away = sock.with_extension("away");
    std::fs::rename(&sock, &away).unwrap();
    let e = run(&f).unwrap_err();
    assert_eq!((e.code(), e.exit_code()), ("proxy.unavailable", 3), "{e}");
    assert!(f.w().requests.is_empty(), "nothing reached the proxy");
    assert!(!f.ctl("stage.json").exists(), "no stage ran");
    // A path that is no socket gives no answer either.
    std::fs::write(&sock, b"").unwrap();
    assert_eq!(run(&f).unwrap_err().code(), "proxy.unavailable");
    std::fs::remove_file(&sock).unwrap();
    // The proxy answers with `ready: true`, and no data volume exists: the named case.
    std::fs::rename(&away, &sock).unwrap();
    f.w().state.ready = true;
    assert_eq!(run(&f).unwrap_err().code(), "state.ready_without_data");
    assert_eq!(volume_creates(&f), 0);
}

fn waiting_lines(f: &Fakes) -> usize {
    f.lines()
        .iter()
        .filter(|l| l.starts_with("i3cm-start: waiting proxy.unavailable"))
        .count()
}

#[test]
fn the_proxy_answering_late_at_the_begin_is_quiet() {
    // The quiet period of the test configuration is 300 ms.
    let f = Fakes::new("proxy-late");
    let sock = f.config().paths.proxy_socket();
    let away = sock.with_extension("away");
    std::fs::rename(&sock, &away).unwrap();
    let cfg = f.config();
    std::thread::spawn(move || {
        let _ = controld::drive(&cfg);
    });
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(waiting_lines(&f), 0, "{:#?}", f.lines());
    std::fs::rename(&away, &sock).unwrap();
    let until = std::time::Instant::now() + Duration::from_secs(20);
    while !f.lines().iter().any(|l| l.starts_with("i3cm-start: ready")) {
        assert!(std::time::Instant::now() < until, "{:#?}", f.lines());
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(waiting_lines(&f), 0, "{:#?}", f.lines());
}

#[test]
fn the_proxy_staying_away_is_shown_after_the_quiet_period_once() {
    let f = Fakes::new("proxy-away");
    let sock = f.config().paths.proxy_socket();
    std::fs::rename(&sock, sock.with_extension("away")).unwrap();
    let cfg = f.config();
    std::thread::spawn(move || {
        let _ = controld::drive(&cfg);
    });
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(waiting_lines(&f), 0, "{:#?}", f.lines());
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(waiting_lines(&f), 1, "{:#?}", f.lines());
    // Commands end with exit 3 and the same code meanwhile.
    let req = controld::ctlsock::CommandRequest {
        command: "status".into(),
        ..Default::default()
    };
    let a = controld::ctlsock::call(
        &f.config().paths.ctl_socket(),
        &req,
        Duration::from_secs(10),
    )
    .unwrap();
    assert_eq!(
        (a.code, a.id.as_deref()),
        (3, Some("proxy.unavailable")),
        "{a:?}"
    );
    assert!(f.w().requests.is_empty());
}

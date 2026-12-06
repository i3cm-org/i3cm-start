//! The reconcile of the base set after "ready".

mod common;

use common::*;
use controld::run::Ctl;

fn ready(f: &Fakes) -> Ctl {
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    c
}

#[test]
fn missing_and_stopped_members_come_back_drift_is_only_reported() {
    let f = Fakes::new("rec");
    let mut c = ready(&f);
    let pass = c.reconcile().unwrap();
    assert_eq!(pass, Default::default(), "nothing to do right after ready");
    {
        let mut w = f.w();
        // The ui container is gone, the db stopped, the kernel's spec label changed.
        let ui = w.container("i3cm-basis-ui").unwrap().id.clone();
        w.view.containers.retain(|c| c.id != ui);
        w.boxes.remove(&ui);
        let db = w.container("i3cm-basis-db").unwrap().id.clone();
        w.boxes.get_mut(&db).unwrap().status = "exited".into();
        let k = w
            .view
            .containers
            .iter_mut()
            .find(|c| c.name == "i3cm-basis-kernel")
            .unwrap();
        k.labels.insert("i3cm.spec".into(), "0".repeat(64));
    }
    let before = f.w().changes().len();
    let pass = c.reconcile().unwrap();
    assert_eq!(pass.created, ["i3cm-basis-ui"]);
    assert_eq!(pass.started, ["i3cm-basis-db"]);
    assert_eq!(pass.drift, ["i3cm-basis-kernel"]);
    let w = f.w();
    assert_eq!(w.status("i3cm-basis-db").as_deref(), Some("running"));
    assert_eq!(w.status("i3cm-basis-ui").as_deref(), Some("running"));
    // The drifting kernel was neither removed nor recreated.
    assert!(!w.changes()[before..]
        .iter()
        .any(|(m, t)| m == "DELETE" || t.contains("name=i3cm-basis-kernel")));
    drop(w);
    let drift_lines = |f: &Fakes| {
        f.lines()
            .iter()
            .filter(|l| l.starts_with("i3cm-start: notice basis.drift i3cm-basis-kernel"))
            .count()
    };
    let n = drift_lines(&f);
    assert!(n >= 1);
    c.reconcile().unwrap();
    assert_eq!(drift_lines(&f), n, "drift is reported once, not every pass");
}

#[test]
fn stop_all_and_open_operations_keep_the_reconcile_away() {
    let f = Fakes::new("rec2");
    let mut c = ready(&f);
    let db = f.w().container("i3cm-basis-db").unwrap().id.clone();
    f.w().boxes.get_mut(&db).unwrap().status = "exited".into();
    // stop-all is in force.
    let path = f.ctl("start.yaml");
    let y = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, y.replace("stopped: false", "stopped: true")).unwrap();
    assert_eq!(c.reconcile().unwrap().skipped, Some("stopped"));
    std::fs::write(&path, &y).unwrap();
    // An open operation.
    std::fs::write(
        f.ctl("op.json"),
        r#"{"format":1,"op":"repair","step":"replace","state":"running","started":"t","params":{}}"#,
    )
    .unwrap();
    assert_eq!(c.reconcile().unwrap().skipped, Some("operation"));
    assert_eq!(f.w().status("i3cm-basis-db").as_deref(), Some("exited"));
    std::fs::remove_file(f.ctl("op.json")).unwrap();
    assert_eq!(c.reconcile().unwrap().started, ["i3cm-basis-db"]);
}

#[test]
fn lost_data_volumes_halt_the_reconcile() {
    let f = Fakes::new("rec3");
    let mut c = ready(&f);
    f.w().view.volumes.retain(|v| v.name != "i3cm_pgdata");
    assert_eq!(
        c.reconcile().unwrap_err().code(),
        "state.state_without_data"
    );
}

#[test]
fn the_connection_to_the_kernel_network_is_renewed_when_the_kernel_is_unreachable() {
    let f = Fakes::new("rec4");
    let mut c = ready(&f);
    f.w().kernel_up = false;
    let before = f.w().requests.len();
    c.reconcile().unwrap();
    let w = f.w();
    assert!(w.requests[before..]
        .iter()
        .any(|(m, t)| m == "POST" && t == "/i3cm/self-connect"));
}

#[test]
fn the_list_is_fetched_again_hourly_and_the_release_stays() {
    use std::sync::atomic::Ordering;
    let f = Fakes::new("rec-list");
    let mut c = ready(&f);
    c.reconcile().unwrap();
    assert_eq!(f.sources.list_fetches.load(Ordering::SeqCst), 1);
    let lines = f.lines().len();
    c.forget_list_fetch();
    let pass = c.reconcile().unwrap();
    assert_eq!(pass, Default::default());
    assert_eq!(f.sources.list_fetches.load(Ordering::SeqCst), 2);
    // No stage line and no repeated notice about the own image.
    let new = &f.lines()[lines..];
    assert!(new.iter().all(|l| !l.contains("self_")), "{new:?}");
}

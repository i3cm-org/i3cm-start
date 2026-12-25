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
    assert_eq!(c.reconcile().unwrap_err().code(), "state.partial_data");
    f.w()
        .view
        .volumes
        .retain(|v| v.name != "i3cm_modules" && v.name != "i3cm_data");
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

#[test]
fn images_this_instance_no_longer_needs_are_removed_by_digest() {
    let f = Fakes::new("rec-images");
    let mut c = ready(&f);
    let wanted = c.wanted_images();
    assert!(!wanted.is_empty());
    let r = |n: u8| format!("ghcr.io/i3cm-org/old@sha256:{}", digest(n));
    let days = |d: i64| tuf::format_time(now() - d * 86_400);
    {
        let mut w = f.w();
        for n in [0x51, 0x52, 0x53] {
            w.images.insert(r(n));
            w.state.pulled_digests.push(digest(n));
        }
        // 0x54 is known to the proxy but no longer at the runtime; 0x7e is unknown to it.
        w.state.pulled_digests.push(digest(0x54));
        // 0x53 is used by a container (of whatever instance).
        let b = w.boxes.values_mut().next().unwrap();
        b.spec.image = Some(r(0x53));
    }
    let entry = |reference: &str, last: &str| serde_json::json!({"ref": reference, "pulled": days(30), "lastWanted": last});
    let file = serde_json::json!({"format": 1, "images": [
        entry(&wanted[0], &days(30)),
        entry(&r(0x51), &days(8)),
        entry(&r(0x52), &days(2)),
        entry(&r(0x53), &days(8)),
        entry(&r(0x54), &days(8)),
        entry(&r(0x7e), &days(8)),
    ]});
    std::fs::write(f.ctl("images.json"), file.to_string()).unwrap();
    let pass = c.reconcile().unwrap();
    assert_eq!(pass.images_removed, [r(0x51), r(0x54)]);
    assert!(!f.w().images.contains(&r(0x51)));
    assert!(
        f.w().images.contains(&r(0x52)),
        "named seven days ago at most"
    );
    assert!(f.w().images.contains(&r(0x53)), "in use");
    let left =
        tuf::images::ImagesFile::parse(&std::fs::read(f.ctl("images.json")).unwrap()).unwrap();
    let refs: Vec<&str> = left.images.iter().map(|e| e.reference.as_str()).collect();
    assert_eq!(refs, [wanted[0].as_str(), &r(0x52), &r(0x53), &r(0x7e)]);
    // The image the desired state names got a new lastWanted.
    let w0 = &left.images[0];
    assert!(trustcheck::time::parse(&w0.last_wanted).unwrap() >= now() - 60);
    // Every delete went by digest and without force.
    for (m, t) in f.w().requests.iter() {
        if m == "DELETE" && t.contains("/images/") {
            assert!(t.contains("@sha256:") && !t.contains("force"), "{t}");
        }
    }
    // The unknown digest was refused by the proxy and reported; a second pass removes
    // nothing more.
    assert!(
        f.lines().iter().any(|l| l.contains("image.unknown")),
        "{:#?}",
        f.lines()
    );
    assert!(c.reconcile().unwrap().images_removed.is_empty());
}

#[test]
fn no_image_is_removed_while_the_base_set_is_stopped() {
    let f = Fakes::new("rec-images-stopped");
    let mut c = ready(&f);
    let r = format!("ghcr.io/i3cm-org/old@sha256:{}", digest(0x61));
    {
        let mut w = f.w();
        w.images.insert(r.clone());
        w.state.pulled_digests.push(digest(0x61));
    }
    let file = serde_json::json!({"format": 1, "images": [
        {"ref": r, "pulled": tuf::format_time(now() - 30 * 86_400),
         "lastWanted": tuf::format_time(now() - 30 * 86_400)}]});
    std::fs::write(f.ctl("images.json"), file.to_string()).unwrap();
    let path = f.ctl("start.yaml");
    let mut y = controld::state::StartYaml::read(&path).unwrap().unwrap();
    y.stopped = true;
    y.write(&path).unwrap();
    let pass = c.reconcile().unwrap();
    assert_eq!(pass.skipped, Some("stopped"));
    assert!(f.w().images.contains(&r));
}

#[test]
fn the_ui_is_restarted_once_after_the_runtime_restarted_the_kernel() {
    let f = Fakes::new("rec-ui");
    let mut c = ready(&f);
    let id = |n: &str| f.w().container(n).unwrap().id.clone();
    let (kernel, ui) = (id("i3cm-basis-kernel"), id("i3cm-basis-ui"));
    let notices = || {
        f.lines()
            .iter()
            .filter(|l| l.starts_with("i3cm-start: notice ui.restarted"))
            .count()
    };
    // The first start restarts the kernel after the packages, and then the UI.
    let first = f.w().started[&ui].clone();
    assert!(first > f.w().started[&kernel]);
    assert_eq!(notices(), 1);
    c.reconcile().unwrap();
    assert_eq!((f.w().started[&ui].clone(), notices()), (first, 1));
    f.w().mark_started(&kernel);
    c.reconcile().unwrap();
    {
        let w = f.w();
        assert!(w.started[&ui] > w.started[&kernel]);
        assert_eq!(w.status("i3cm-basis-ui").as_deref(), Some("running"));
    }
    let after = f.w().started[&ui].clone();
    c.reconcile().unwrap();
    assert_eq!((f.w().started[&ui].clone(), notices()), (after, 2));
    // While stop-all is in force nothing is restarted.
    f.w().mark_started(&kernel);
    let before = f.w().started[&ui].clone();
    let path = f.ctl("start.yaml");
    let y = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, y.replace("stopped: false", "stopped: true")).unwrap();
    c.reconcile().unwrap();
    assert_eq!(f.w().started[&ui], before);
}

#[test]
fn a_clock_set_back_neither_repeats_nor_hides_the_restart_of_the_ui() {
    let f = Fakes::new("rec-clock");
    let mut c = ready(&f);
    let id = |n: &str| f.w().container(n).unwrap().id.clone();
    let (kernel, ui) = (id("i3cm-basis-kernel"), id("i3cm-basis-ui"));
    let at = |id: &str, t: &str| f.w().started.insert(id.into(), t.into());
    let time = |id: &str| f.w().started[id].clone();
    // The kernel was started while the clock was ahead, the UI follows after it is set back.
    at(&kernel, "2030-01-01T00:00:00Z");
    c.reconcile().unwrap();
    assert!(time(&ui).starts_with("2026-12-05T12:00:00."), "restarted");
    at(&ui, "2026-12-05T13:00:00Z");
    c.reconcile().unwrap();
    let once = time(&ui);
    c.reconcile().unwrap();
    assert_eq!(time(&ui), once, "one restart, not one in every pass");
    // The clock is set back, then the kernel starts anew: older on paper, still a new start.
    at(&kernel, "2020-01-01T00:00:00Z");
    c.reconcile().unwrap();
    assert_ne!(time(&ui), once);
}

#[test]
fn a_ui_that_does_not_start_again_is_told_and_comes_back() {
    let f = Fakes::new("rec-ui-fails");
    let mut c = ready(&f);
    let id = |n: &str| f.w().container(n).unwrap().id.clone();
    let kernel = id("i3cm-basis-kernel");
    // One failure is repeated at once.
    f.w().mark_started(&kernel);
    f.w().ui_start_fails = 1;
    c.reconcile().unwrap();
    assert_eq!(f.w().status("i3cm-basis-ui").as_deref(), Some("running"));
    // Two: the line names the UI, and the next pass starts it.
    f.w().mark_started(&kernel);
    f.w().ui_start_fails = 2;
    c.reconcile().unwrap();
    assert_eq!(f.w().status("i3cm-basis-ui").as_deref(), Some("exited"));
    assert!(
        f.lines()
            .iter()
            .any(|l| l.contains("i3cm-basis-ui could not be restarted")),
        "{:#?}",
        f.lines()
    );
    assert_eq!(c.reconcile().unwrap().started, ["i3cm-basis-ui"]);
}

//! The controller against the real proxy: `proxyd` runs between the controller and a fake
//! runtime, so the contract between both (answers of the own calls, what the policy lets
//! through) is checked, not only against a fake of the proxy written with the controller.

mod common;

use common::*;
use controld::run::Ctl;
use controld::state::StageLog;

/// Requests that changed something at the runtime.
fn runtime_changes(f: &Fakes) -> Vec<(String, String)> {
    f.w()
        .runtime_requests
        .iter()
        .filter(|(m, _, _)| m != "GET")
        .map(|(m, t, _)| (m.clone(), t.clone()))
        .collect()
}

#[test]
fn the_start_runs_through_the_real_proxy() {
    let f = Fakes::with_real_proxy("real-proxy");
    let addr = Ctl::new(f.config())
        .run()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert_eq!(addr, "http://localhost:8090");
    let log = StageLog::read(&f.ctl("stage.json")).unwrap();
    for s in ["S0", "S1", "S2", "S3", "S4", "S5", "S6", "S7", "S9", "S10"] {
        assert!(log.done(s), "{s}");
    }
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    let latch = proxy.latch();
    assert!(latch.ready, "the proxy knows the instance is ready");
    assert_eq!(latch.targets_version.get("org"), Some(&1));
    // Every change at the runtime came through the proxy's decisions: only calls of the
    // documented kinds, and every created object carries the label of the instance.
    let changes = runtime_changes(&f);
    assert!(!changes.is_empty());
    for (m, t) in &changes {
        let path = t.split('?').next().unwrap();
        let known = [
            "/v1.44/containers/create",
            "/v1.44/images/create",
            "/v1.44/networks/create",
            "/v1.44/volumes/create",
        ];
        assert!(
            known.contains(&path)
                || path.ends_with("/start")
                || path.ends_with("/stop")
                || path.ends_with("/archive")
                || path.ends_with("/connect")
                || (m == "DELETE" && path.starts_with("/v1.44/containers/")),
            "{m} {t}"
        );
    }
    for (m, t, body) in f.w().runtime_requests.iter() {
        if m == "POST" && t.contains("/create") && !t.contains("/images/") {
            let v: serde_json::Value = serde_json::from_slice(body).unwrap();
            assert_eq!(v["Labels"]["i3cm.instance"], "i3cm", "{t}");
        }
    }
    // A rerun changes nothing at the runtime but starting what stands (nothing here).
    let before = runtime_changes(&f).len();
    Ctl::new(f.config())
        .run()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let after = runtime_changes(&f);
    assert!(
        after[before..]
            .iter()
            .all(|(m, t)| m == "POST" && t.ends_with("/connect")),
        "{:?}",
        &after[before..]
    );
}

#[test]
fn what_the_proxy_denies_never_reaches_the_runtime() {
    let f = Fakes::with_real_proxy("real-proxy-deny");
    Ctl::new(f.config())
        .run()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let p = controld::runtime::Proxy::new(&f.config().paths.proxy_socket());
    let before = f.w().runtime_requests.len();
    let attempts: [(&str, &str, &[u8]); 6] = [
        // A privileged container under the name of a member.
        (
            "POST",
            "/v1.44/containers/create?name=i3cm-basis-x",
            br#"{"Image":"docker.io/library/postgres:17.2","HostConfig":{"Privileged":true}}"#,
        ),
        // Removing the own container, and an exec into the kernel.
        (
            "DELETE",
            &format!("/v1.44/containers/{OWN_ID}?force=1"),
            b"",
        ),
        (
            "POST",
            "/v1.44/containers/i3cm-basis-kernel/exec",
            br#"{"Cmd":["sh"]}"#,
        ),
        // A pull of an image the list does not name.
        (
            "POST",
            "/v1.44/images/create?fromImage=docker.io%2Flibrary%2Fbusybox%3Alatest",
            b"",
        ),
        // Persons after ready, and removing the data volume.
        (
            "POST",
            "/i3cm/persons",
            br#"{"persons":[{"tenant":"x","login":"y"}]}"#,
        ),
        ("DELETE", "/v1.44/volumes/i3cm_pgdata", b""),
    ];
    for (m, t, b) in attempts {
        let r = p.call(m, t, b).unwrap();
        assert!(r.status >= 400, "{m} {t}: {}", r.status);
    }
    let after: Vec<_> = f.w().runtime_requests[before..]
        .iter()
        .filter(|(m, _, _)| m != "GET")
        .map(|(m, t, _)| format!("{m} {t}"))
        .collect();
    assert!(after.is_empty(), "{after:?}");
}

#[test]
fn a_withdrawn_running_release_stays_and_is_fetched_hourly() {
    use std::sync::atomic::Ordering;
    let mut f = Fakes::with_real_proxy("real-proxy-withdrawn");
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let set = f.proxyd.as_ref().unwrap().proxy.latch().release.set.clone();
    assert_eq!(set, "2026.12");
    // The list withdraws the running release.
    f.repo.files.insert(
        "releases/2026.12.json".into(),
        release_file("2026.12", 3, &[], true),
    );
    f.repo.publish(2);
    let fetches = f.sources.list_fetches.load(Ordering::SeqCst);
    c.forget_list_fetch();
    c.reconcile()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert_eq!(f.sources.list_fetches.load(Ordering::SeqCst), fetches + 1);
    let latch = f.proxyd.as_ref().unwrap().proxy.latch();
    assert_eq!(
        latch.targets_version.get("org"),
        Some(&2),
        "the new list was taken"
    );
    assert_eq!(
        latch.release.set, "2026.12",
        "the proxy keeps the running release"
    );
    let withdrawn = |f: &Fakes| {
        f.lines()
            .iter()
            .filter(|l| l.contains("basis.withdrawn"))
            .count()
    };
    assert_eq!(withdrawn(&f), 1);
    // The fetch counts as done: the next pass within the hour fetches nothing and says
    // nothing again; the next hour fetches, but the notice is not repeated.
    c.reconcile().unwrap();
    assert_eq!(f.sources.list_fetches.load(Ordering::SeqCst), fetches + 1);
    c.forget_list_fetch();
    c.reconcile().unwrap();
    assert_eq!(f.sources.list_fetches.load(Ordering::SeqCst), fetches + 2);
    assert_eq!(withdrawn(&f), 1);
}

#[test]
fn the_own_image_listed_or_not_through_the_real_proxy() {
    // Listed: the repo digest of the own image is the i3cm-start image of the list.
    let f = Fakes::with_real_proxy("real-proxy-self-yes");
    f.w().own_repo_digests = vec![format!("{START}@sha256:{}", digest(0x77))];
    Ctl::new(f.config())
        .run()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert!(
        f.lines().iter().all(|l| !l.contains("start.self_")),
        "{:#?}",
        f.lines()
    );
    // Not listed: another digest.
    let g = Fakes::with_real_proxy("real-proxy-self-no");
    g.w().own_repo_digests = vec![format!("{START}@sha256:{}", digest(0x78))];
    Ctl::new(g.config())
        .run()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", g.lines()));
    assert!(g
        .lines()
        .iter()
        .any(|l| l
            == "i3cm-start: notice start.self_unlisted the own image is not named by the list"));
}

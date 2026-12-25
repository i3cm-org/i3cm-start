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
    // A rerun changes nothing at the runtime but starting what stands (nothing here) and
    // writing trusted-keys afresh through a pkg helper (at every process start).
    let before = runtime_changes(&f).len();
    Ctl::new(f.config())
        .run()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let after = runtime_changes(&f);
    assert!(
        after[before..]
            .iter()
            .all(|(m, t)| (m == "POST" && t.ends_with("/connect"))
                || t.contains("basis-pkg-")
                || t.contains("archive?path=%2Fi3cm%2Fpkg")
                || (m == "DELETE" && t.starts_with("/v1.44/containers/"))),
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
            .filter(|l| l.contains("release.withdrawn"))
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

#[test]
fn a_backup_is_written_checked_and_closed() {
    use controld::commands::Shared;
    use controld::ctlsock::CommandRequest;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};
    let f = Fakes::with_real_proxy("backup");
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let s = Shared::new(
        f.config(),
        Arc::new(Mutex::new(c)),
        Arc::new(AtomicBool::new(true)),
    );
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    let backup = || {
        s.handle(CommandRequest {
            command: "backup".into(),
            positional: vec![],
            options: Default::default(),
            ..Default::default()
        })
    };
    let backups = |f: &Fakes| -> Vec<String> {
        f.w()
            .view
            .volumes
            .iter()
            .filter(|v| v.name.starts_with("i3cm-backup-"))
            .map(|v| v.name.clone())
            .collect()
    };
    // A failing dump leaves nothing behind.
    f.w().exit_by_cmd.insert("pg_dump".into(), 1);
    let a = backup();
    assert_eq!(
        (a.code, a.id.as_deref()),
        (1, Some("backup.failed")),
        "{a:?}"
    );
    assert!(backups(&f).is_empty());
    assert!(proxy.latch().backup_open.is_none());
    assert!(!f.ctl("op.json").exists());
    f.w().exit_by_cmd.clear();
    // A whole backup.
    let a = backup();
    assert_eq!(a.code, 0, "{a:?}\n{:#?}", f.lines());
    let volume = a.data["volume"].as_str().unwrap().to_string();
    assert_eq!(backups(&f), std::slice::from_ref(&volume));
    // The proxy set the role label itself and recorded the name as closed.
    let labels = f
        .w()
        .view
        .volumes
        .iter()
        .find(|v| v.name == volume)
        .map(|v| v.labels.clone())
        .unwrap();
    assert_eq!(labels.get("i3cm.role").map(String::as_str), Some("backup"));
    assert_eq!(proxy.latch().backup_closed_up_to, volume);
    assert!(f
        .lines()
        .iter()
        .any(|l| l.contains("backup.space_unchecked")));
    let (mode, uid, manifest) = f
        .w()
        .files
        .get(&(volume.clone(), "manifest.json".to_string()))
        .cloned()
        .expect("manifest");
    assert_eq!((mode, uid), (0o444, 999));
    let m: serde_json::Value = serde_json::from_slice(&manifest).unwrap();
    assert_eq!(m["complete"], true);
    assert_eq!(m["release"], "2026.12");
    assert_eq!(m["postgresMajor"], 17);
    assert_eq!(m["serial"], 3);
    assert_eq!(m["kernel"], "0.11.3");
    assert_eq!(m["kernelDigest"], format!("sha256:{}", digest(0x22)));
    assert_eq!(m["dbDigest"], format!("sha256:{}", digest(0x11)));
    assert_eq!(m["files"].as_array().unwrap().len(), 3);
    // The proxy closed the volume with the manifest; op.json is empty.
    assert!(proxy.latch().backup_open.is_none());
    assert!(!f.ctl("op.json").exists());
    let firsts: Vec<String> = f.w().db_cli.iter().map(|c| c[0].clone()).collect();
    assert!(
        firsts.ends_with(&[
            "pg_dump".into(),
            "tar".into(),
            "tar".into(),
            "pg_restore".into()
        ]),
        "{firsts:?}"
    );
    // The same name again is never written.
    let a = backup();
    if a.code != 0 {
        assert_eq!(a.id.as_deref(), Some("backup.exists"), "{a:?}");
    }
    // A closed backup cannot be deleted through the proxy.
    let c = s.ctl.lock().unwrap();
    assert!(matches!(
        c.proxy.volume_remove(&volume),
        Ok(controld::runtime::VolumeRemoval::Protected)
    ));
    drop(c);
    let log = std::fs::read_to_string(f.ctl("log/host-actions.jsonl")).unwrap();
    assert!(log.contains("\"backup\""));
}

#[test]
fn an_interrupted_backup_is_deleted_by_the_next_run() {
    let f = Fakes::with_real_proxy("backup-cut");
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    // A backup cut off after its volume exists: op.json names it.
    let name = format!("i3cm-backup-{}", controld::backup::stamp(now() - 3600));
    c.proxy
        .volume_create(&name, &controld::runtime::basis_labels("i3cm", ""))
        .unwrap();
    std::fs::write(
        f.ctl("op.json"),
        serde_json::json!({"format": 1, "op": "backup", "step": "dump", "state": "running",
            "started": tuf::format_time(now()), "params": {"volume": name}})
        .to_string(),
    )
    .unwrap();
    f.w().exit_by_cmd.clear();
    drop(c);
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert!(f.w().view.volumes.iter().all(|v| v.name != name));
    assert!(f
        .proxyd
        .as_ref()
        .unwrap()
        .proxy
        .latch()
        .backup_open
        .is_none());
    assert!(!f.ctl("op.json").exists());
    assert!(f.lines().iter().any(|l| l.contains("backup.abandoned")));
}

fn op_backup(f: &Fakes, volume: &str) {
    std::fs::write(
        f.ctl("op.json"),
        serde_json::json!({"format": 1, "op": "backup", "step": "verify", "state": "running",
            "started": tuf::format_time(now()), "params": {"volume": volume}})
        .to_string(),
    )
    .unwrap();
}

fn command(name: &str) -> controld::ctlsock::CommandRequest {
    controld::ctlsock::CommandRequest {
        command: name.into(),
        positional: vec![],
        options: Default::default(),
        ..Default::default()
    }
}

fn shared_of(f: &Fakes, c: Ctl) -> controld::commands::Shared {
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};
    controld::commands::Shared::new(
        f.config(),
        Arc::new(Mutex::new(c)),
        Arc::new(AtomicBool::new(true)),
    )
}

#[test]
fn an_open_backup_never_blocks_the_start() {
    let f = Fakes::with_real_proxy("backup-unblock");
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let s = shared_of(&f, c);
    // (a) A finished backup whose end was not recorded: it stays, op.json goes.
    let a = s.handle(command("backup"));
    assert_eq!(a.code, 0, "{a:?}");
    let done = a.data["volume"].as_str().unwrap().to_string();
    op_backup(&f, &done);
    drop(s);
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert!(!f.ctl("op.json").exists());
    assert!(f.w().view.volumes.iter().any(|v| v.name == done));
    assert!(
        f.lines().iter().any(|l| l.contains("backup.completed")),
        "{:#?}",
        f.lines()
    );
    // (b) A volume that was never created, and a name that is no backup volume.
    for v in ["i3cm-backup-20200101T000000Z", "i3cm_pgdata"] {
        op_backup(&f, v);
        drop(c);
        c = Ctl::new(f.config());
        c.run()
            .unwrap_or_else(|e| panic!("{v}: {e}\n{:#?}", f.lines()));
        assert!(!f.ctl("op.json").exists(), "{v}");
    }
    assert!(f.w().view.volumes.iter().any(|v| v.name == "i3cm_pgdata"));
    // (c) The open volume cannot be deleted: op.json still goes, the volume is a leftover.
    // Every closed name is lower: a closed backup is never opened again.
    let open = format!("i3cm-backup-{}", controld::backup::stamp(now() + 3600));
    f.proxy_ahead
        .store(3600, std::sync::atomic::Ordering::SeqCst);
    c.proxy
        .volume_create(&open, &controld::runtime::basis_labels("i3cm", ""))
        .unwrap();
    op_backup(&f, &open);
    f.w().volume_in_use = true;
    drop(c);
    // From here on the controller's clock, and the proxy's, are two hours later.
    f.proxy_ahead
        .store(7200, std::sync::atomic::Ordering::SeqCst);
    let mut later = f.config();
    later.now = std::sync::Arc::new(|| now() + 7200);
    let mut c = Ctl::new(later);
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert!(!f.ctl("op.json").exists());
    assert!(f.lines().iter().any(|l| l.contains("backup.leftover")));
    let s = shared_of(&f, c);
    let a = s.handle(command("check"));
    let item = a.data["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == "backup.leftover")
        .cloned()
        .unwrap();
    assert_eq!(item["volume"], open.as_str(), "{item}");
    // Other changing commands are not blocked.
    assert_eq!(s.handle(command("stop-all")).code, 0);
    assert_eq!(s.handle(command("start-all")).code, 0);
    // The next backup tries the leftover first; it still stays.
    let a = s.handle(command("backup"));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (3, Some("backup.cleanup_pending")),
        "{a:?}"
    );
    // Once the runtime lets it go, the next backup deletes it and runs.
    f.w().volume_in_use = false;
    let a = s.handle(command("backup"));
    assert_eq!(a.code, 0, "{a:?}");
    let last = a.data["volume"].as_str().unwrap().to_string();
    assert!(f.w().view.volumes.iter().all(|v| v.name != open));
    let a = s.handle(command("check"));
    assert!(a.data["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["id"] == "backup.leftover" && i["state"] == "ok"));
    // A closed backup removed behind the proxy's back is not opened again under its name.
    f.w().view.volumes.retain(|v| v.name != done);
    let err = s
        .ctl
        .lock()
        .unwrap()
        .proxy
        .volume_create(&done, &controld::runtime::basis_labels("i3cm", ""))
        .unwrap_err();
    assert_eq!(err.code(), "backup.exists", "{err}");
    // The command meets the proxy's refusal (the controller does not see the volume): its
    // code gives exit 5.
    f.w().view.volumes.retain(|v| v.name != last);
    let a = s.handle(command("backup"));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (5, Some("backup.exists")),
        "{a:?}"
    );
    assert!(!f.ctl("op.json").exists());
}

fn open_kernel_restart(f: &Fakes) {
    std::fs::write(
        f.ctl("op.json"),
        serde_json::json!({"format": 1, "op": "kernel-restart", "step": "restart",
            "state": "running", "started": tuf::format_time(now()), "params": {}})
        .to_string(),
    )
    .unwrap();
}

#[test]
fn an_open_kernel_restart_is_continued_only_by_the_commands_that_may() {
    let f = Fakes::with_real_proxy("kr-continue");
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    // The kernel stands, the restart is open.
    c.proxy.stop("i3cm-basis-kernel", 1).unwrap();
    open_kernel_restart(&f);
    let s = shared_of(&f, c);
    for name in ["stop-all", "backup"] {
        let a = s.handle(command(name));
        assert_eq!(
            (a.code, a.id.as_deref()),
            (5, Some("ctl.busy")),
            "{name}: {a:?}"
        );
    }
    let mut repair = command("repair");
    let a = s.handle(repair.clone());
    assert_eq!(a.code, 5, "{a:?}");
    repair
        .options
        .insert("--confirm".into(), vec![String::new()]);
    let a = s.handle(repair);
    assert_eq!(a.code, 0, "{a:?}");
    assert!(!f.ctl("op.json").exists());
    assert!(f.w().kernel_up);
    // start-all continues it as well; and so does the reconcile.
    for how in ["start-all", "reconcile"] {
        s.ctl
            .lock()
            .unwrap()
            .proxy
            .stop("i3cm-basis-kernel", 1)
            .unwrap();
        open_kernel_restart(&f);
        if how == "start-all" {
            assert_eq!(s.handle(command("start-all")).code, 0);
        } else {
            s.ctl.lock().unwrap().reconcile().unwrap();
        }
        assert!(!f.ctl("op.json").exists(), "{how}");
        assert!(f.w().kernel_up, "{how}");
    }
}

/// The code of the proxy in a refusal: the word after the status.
fn refused_code(e: &controld::stop::Stop) -> Option<String> {
    let words: Vec<&str> = e.detail().split_whitespace().collect();
    let i = words
        .iter()
        .position(|w| w.len() == 3 && w.bytes().all(|b| b.is_ascii_digit()))?;
    words
        .get(i + 1)
        .map(|s| s.trim_end_matches(':').to_string())
}

fn admin_call(f: &Fakes, path: &str, body: &serde_json::Value) -> (u16, serde_json::Value) {
    use controld::http::{self, Endpoint, Request};
    let b = body.to_string();
    let r = http::send(
        &Endpoint::Unix(f.dir.join("run").join(proxyd::ADMIN_SOCKET)),
        &Request::new("POST", path)
            .body(b.as_bytes())
            .timeout(std::time::Duration::from_secs(10)),
    )
    .unwrap();
    (r.status, r.json().unwrap_or(serde_json::Value::Null))
}

fn proxy_call(f: &Fakes, method: &str, path: &str) -> (u16, serde_json::Value) {
    use controld::http::{self, Endpoint, Request};
    let r = http::send(
        &Endpoint::Unix(f.dir.join("run").join(proxyd::PROXY_SOCKET)),
        &Request::new(method, path).timeout(std::time::Duration::from_secs(10)),
    )
    .unwrap();
    (r.status, r.json().unwrap_or(serde_json::Value::Null))
}

#[test]
fn one_shot_containers_start_once_and_are_checked_again_at_the_start() {
    let mut f = Fakes::with_real_proxy("once");
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let latch = f.proxyd.as_ref().unwrap().proxy.latch();
    assert!(latch.ready);
    let own = latch.persons[0].clone();
    let kernel_cli = |c: &Ctl, args: &[&str]| {
        let free = c
            .with_base(|b| b.kernel_cli(args.iter().map(|a| a.to_string()).collect()))
            .unwrap();
        c.render(&free).unwrap()
    };
    let code = |e: controld::stop::Stop| refused_code(&e);
    // init-tenant and an invite for a foreign pair, created before "ready", started after.
    let spec = kernel_cli(&c, &["init-tenant", "other", "--admin", "root"]);
    f.put_container("i3cm-basis-kernel-cli-0000000a", spec);
    let e = c.proxy.start("i3cm-basis-kernel-cli-0000000a").unwrap_err();
    assert_eq!(code(e).as_deref(), Some("cli.after_ready"));
    let spec = kernel_cli(&c, &["invite", &own.tenant, "stranger"]);
    f.put_container("i3cm-basis-kernel-cli-0000000b", spec);
    let e = c.proxy.start("i3cm-basis-kernel-cli-0000000b").unwrap_err();
    assert_eq!(code(e).as_deref(), Some("cli.foreign_person"));
    // The same helper twice: the second start is refused.
    let name = "i3cm-basis-kernel-cli-0000000c";
    c.proxy
        .create(name, &kernel_cli(&c, &["invite", &own.tenant, &own.login]))
        .unwrap();
    c.proxy.start(name).unwrap();
    let e = c.proxy.start(name).unwrap_err();
    assert_eq!(code(e).as_deref(), Some("start.once"));
    // restart is no call of the controller.
    let (s, _) = proxy_call(&f, "POST", &format!("/v1.44/containers/{name}/restart"));
    assert_eq!(s, 403);
    // A helper with an approval: its create takes it, it starts once.
    let pair = serde_json::json!({"tenant": own.tenant, "login": "guest"});
    assert_eq!(admin_call(&f, "/admin/invite", &pair).0, 200);
    let name = "i3cm-basis-kernel-cli-0000000d";
    c.proxy
        .create(name, &kernel_cli(&c, &["invite", &own.tenant, "guest"]))
        .unwrap();
    c.proxy.start(name).unwrap();
    let e = c.proxy.start(name).unwrap_err();
    assert_eq!(code(e).as_deref(), Some("start.once"));
    // A restart of the proxy between create and start: the approval is gone with it.
    assert_eq!(admin_call(&f, "/admin/invite", &pair).0, 200);
    let name = "i3cm-basis-kernel-cli-0000000e";
    c.proxy
        .create(name, &kernel_cli(&c, &["invite", &own.tenant, "guest"]))
        .unwrap();
    f.restart_proxy();
    let e = c.proxy.start(name).unwrap_err();
    assert_eq!(code(e).as_deref(), Some("cli.foreign_person"));
    // The command that ran the helper reports the failure (the invite command runs it as a
    // one-shot): see the tests of invite; here the reconcile removes the left-over.
    let s = shared_of(&f, c);
    s.ctl.lock().unwrap().reconcile().unwrap();
    assert!(f
        .w()
        .view
        .containers
        .iter()
        .all(|x| !x.name.starts_with("i3cm-basis-kernel-cli-")));
}

/// A manifest that names what runs: this instance, this version of `i3cm-start` and the
/// choice whose kernel and database images the base set runs.
fn manifest_of(proxy: &proxyd::Proxy) -> Vec<u8> {
    let l = proxy.latch();
    let r = &l.release;
    let major = r
        .versions
        .get("db")
        .and_then(|v| policy::state::postgres_major(v));
    let digest = |role: &str| {
        r.images
            .get(role)
            .and_then(|i| i.split_once('@'))
            .map(|(_, d)| d.to_string())
    };
    serde_json::to_vec(&serde_json::json!({
        "format": 1,
        "instance": l.instance,
        "start": env!("CARGO_PKG_VERSION"),
        "release": r.set,
        "serial": r.serial,
        "kernel": r.versions.get("kernel"),
        "postgresMajor": major,
        "kernelDigest": digest("kernel"),
        "dbDigest": digest("db"),
        "complete": true,
    }))
    .unwrap()
}

#[test]
fn closing_a_backup_and_starting_a_writer_exclude_each_other() {
    use policy::commands::DbCommand;
    use policy::template::VolumeChoice;
    let f = Fakes::with_real_proxy("backup-writer");
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    let labels = controld::runtime::basis_labels("i3cm", "");
    let helper = |c: &Ctl, volume: &str| {
        let mut free = c.with_base(|b| b.db_cli(DbCommand::Dump)).unwrap();
        free.volumes = vec![VolumeChoice {
            source: volume.into(),
            target: policy::commands::BACKUP_DIR.into(),
        }];
        c.render(&free).unwrap()
    };
    let manifest = policy::archive::build_archive(
        policy::archive::BACKUP_MANIFEST,
        0o444,
        policy::template::POSTGRES_UID,
        policy::template::POSTGRES_UID,
        &manifest_of(proxy),
    );
    let code = |e: controld::stop::Stop| refused_code(&e);
    // (a) A writer created while the backup is open, started after the manifest.
    let first = format!("i3cm-backup-{}", controld::backup::stamp(now()));
    c.proxy.volume_create(&first, &labels).unwrap();
    c.proxy
        .create("i3cm-basis-db-cli-000000a1", &helper(&c, &first))
        .unwrap();
    c.proxy
        .create("i3cm-basis-db-cli-000000a2", &helper(&c, &first))
        .unwrap();
    c.proxy
        .create("i3cm-basis-db-cli-000000a3", &helper(&c, &first))
        .unwrap();
    c.proxy
        .put_archive(
            "i3cm-basis-db-cli-000000a2",
            policy::commands::BACKUP_DIR,
            &manifest,
        )
        .unwrap();
    assert!(proxy.latch().backup_open.is_none());
    let e = c.proxy.start("i3cm-basis-db-cli-000000a1").unwrap_err();
    assert_eq!(code(e).as_deref(), Some("backup.not_open"));
    // (d) A second PUT after the first closed it: refused.
    let e = c
        .proxy
        .put_archive(
            "i3cm-basis-db-cli-000000a3",
            policy::commands::BACKUP_DIR,
            &manifest,
        )
        .unwrap_err();
    assert_eq!(code(e).as_deref(), Some("archive.backup"));
    // (b) A running writer when the manifest comes: 409, the backup stays open.
    let second = format!("i3cm-backup-{}", controld::backup::stamp(now() + 30));
    c.proxy.volume_create(&second, &labels).unwrap();
    let id = {
        c.proxy
            .create("i3cm-basis-db-cli-000000b1", &helper(&c, &second))
            .unwrap();
        c.proxy.start("i3cm-basis-db-cli-000000b1").unwrap();
        f.w()
            .view
            .container("i3cm-basis-db-cli-000000b1")
            .unwrap()
            .id
            .clone()
    };
    f.w().boxes.get_mut(&id).unwrap().status = "running".into();
    c.proxy
        .create("i3cm-basis-db-cli-000000b2", &helper(&c, &second))
        .unwrap();
    let e = c
        .proxy
        .put_archive(
            "i3cm-basis-db-cli-000000b2",
            policy::commands::BACKUP_DIR,
            &manifest,
        )
        .unwrap_err();
    assert_eq!(code(e).as_deref(), Some("backup.writer_running"));
    assert_eq!(proxy.latch().backup_open.as_deref(), Some(second.as_str()));
    // The writer ended: now the manifest closes it.
    f.w().boxes.get_mut(&id).unwrap().status = "exited".into();
    c.proxy
        .put_archive(
            "i3cm-basis-db-cli-000000b2",
            policy::commands::BACKUP_DIR,
            &manifest,
        )
        .unwrap();
    assert!(proxy.latch().backup_open.is_none());
    assert_eq!(proxy.latch().backup_closed_up_to, second);
}

#[test]
fn a_newer_release_after_ready_is_told_and_a_foreign_kernel_image_is_refused() {
    let mut f = Fakes::with_real_proxy("release-newer");
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let proxy = || f.proxyd.as_ref().unwrap().proxy.latch();
    let serial = proxy().release.serial;
    // The list names the same set with a higher serial: not taken, a notice, no error.
    // Its kernel is another version, released in the list.
    let mut rel: serde_json::Value =
        serde_json::from_slice(&release_file("2026.12", serial + 1, &[], false)).unwrap();
    rel["images"]["kernel"]["version"] = serde_json::json!("0.11.4");
    f.repo.files.insert(
        format!("images/{BASE}/0.11.4.json"),
        trustcheck::testing::image_file(
            BASE,
            "0.11.4",
            &digest(0x99),
            &["kernel", "kernel-cli", "pkg"],
            "own",
        ),
    );
    f.repo.files.insert(
        "releases/2026.12.json".into(),
        serde_json::to_vec(&rel).unwrap(),
    );
    f.repo.publish(2);
    c.forget_list_fetch();
    c.reconcile()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert_eq!(proxy().release.serial, serial, "nothing written");
    let newer = |f: &Fakes| {
        f.lines()
            .iter()
            .filter(|l| l.starts_with("i3cm-start: notice release.newer"))
            .count()
    };
    assert_eq!(newer(&f), 1);
    c.forget_list_fetch();
    c.reconcile().unwrap();
    assert_eq!(newer(&f), 1, "told once");
    let s = shared_of(&f, c);
    let st = s.handle(command("status"));
    assert_eq!(st.code, 0, "{st:?}");
    assert_eq!(
        st.data["releaseChosen"],
        serde_json::json!({"set": "2026.12", "serial": serial})
    );
    assert!(st.data["releaseNewer"]
        .as_str()
        .unwrap()
        .contains("2026.12"));
    // A kernel-cli with a kernel image that neither choice names.
    let c = s.ctl.lock().unwrap();
    let free = c
        .with_base(|b| b.kernel_cli(vec!["status".into()]))
        .unwrap();
    let mut spec = c.render(&free).unwrap();
    let image = spec.image.clone().unwrap();
    let (name, _) = image.split_once("@sha256:").unwrap();
    spec.image = Some(format!("{name}@sha256:{}", digest(0x99)));
    let e = c
        .proxy
        .create("i3cm-basis-kernel-cli-0000000f", &spec)
        .unwrap_err();
    assert_eq!(
        refused_code(&e).as_deref(),
        Some("image.not_in_release"),
        "{e}"
    );
}

#[test]
fn the_reconcile_starts_nothing_before_s1() {
    let f = Fakes::with_real_proxy("reconcile-before-s1");
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    drop(c);
    // A new process that has not passed S1 yet.
    let mut fresh = Ctl::new(f.config());
    let before = runtime_changes(&f).len();
    let pass = fresh.reconcile().unwrap();
    assert_eq!(pass.skipped, Some("stages"), "{pass:?}");
    assert!(pass.created.is_empty() && pass.started.is_empty());
    assert_eq!(runtime_changes(&f).len(), before);
}

/// A call at the controller socket with a body; status and JSON answer.
fn proxy_send(
    f: &Fakes,
    method: &str,
    target: &str,
    body: &[u8],
    ctype: &str,
) -> (u16, serde_json::Value) {
    use controld::http::{self, Endpoint, Request};
    let r = http::send(
        &Endpoint::Unix(f.dir.join("run").join(proxyd::PROXY_SOCKET)),
        &Request::new(method, target)
            .header("Content-Type", ctype)
            .body(body)
            .timeout(std::time::Duration::from_secs(20)),
    )
    .unwrap();
    (r.status, r.json().unwrap_or(serde_json::Value::Null))
}

#[test]
fn w1_closing_starting_and_deleting_at_once_exclude_each_other() {
    use policy::commands::DbCommand;
    use policy::template::VolumeChoice;
    let f = Fakes::with_real_proxy("w1-parallel");
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    f.w().db_cli_keeps_running = true;
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    let labels = controld::runtime::basis_labels("i3cm", "");
    let helper = |c: &Ctl, volume: &str| {
        let mut free = c.with_base(|b| b.db_cli(DbCommand::Dump)).unwrap();
        free.volumes = vec![VolumeChoice {
            source: volume.into(),
            target: policy::commands::BACKUP_DIR.into(),
        }];
        c.render(&free).unwrap()
    };
    let manifest = policy::archive::build_archive(
        policy::archive::BACKUP_MANIFEST,
        0o444,
        policy::template::POSTGRES_UID,
        policy::template::POSTGRES_UID,
        &manifest_of(proxy),
    );
    let put = |n: &str| {
        proxy_send(
            &f,
            "PUT",
            &format!("/v1.44/containers/{n}/archive?path=/backup"),
            &manifest,
            "application/x-tar",
        )
    };
    let mut seen = std::collections::BTreeMap::<String, u32>::new();
    for i in 0..150i64 {
        let vol = format!(
            "i3cm-backup-{}",
            controld::backup::stamp(now() - 4000 + i * 2)
        );
        c.proxy.volume_create(&vol, &labels).unwrap();
        let names: Vec<String> = (0..3)
            .map(|k| format!("i3cm-basis-db-cli-{:08x}", 0x1000 + i * 4 + k))
            .collect();
        for n in &names {
            c.proxy.create(n, &helper(&c, &vol)).unwrap();
        }
        // Every fourth round the open volume is deleted at the same time.
        let delete = i % 4 == 3;
        let gate = std::sync::Barrier::new(if delete { 4 } else { 3 });
        let (start, p1, p2, del) = std::thread::scope(|s| {
            let a = s.spawn(|| {
                gate.wait();
                proxy_send(
                    &f,
                    "POST",
                    &format!("/v1.44/containers/{}/start", names[0]),
                    b"",
                    "application/json",
                )
            });
            let b = s.spawn(|| {
                gate.wait();
                put(&names[1])
            });
            let d = s.spawn(|| {
                gate.wait();
                put(&names[2])
            });
            let e = delete.then(|| {
                s.spawn(|| {
                    gate.wait();
                    proxy_send(&f, "DELETE", &format!("/v1.44/volumes/{vol}"), b"", "")
                })
            });
            (
                a.join().unwrap(),
                b.join().unwrap(),
                d.join().unwrap(),
                e.map(|e| e.join().unwrap()),
            )
        });
        let started = start.0 == 204;
        let closed = [&p1, &p2].iter().filter(|r| r.0 == 200).count();
        let deleted = del.as_ref().is_some_and(|d| d.0 == 204);
        let wins = started as usize + closed + deleted as usize;
        let what = format!(
            "start {} {} | put {} {} | put {} {} | delete {:?}",
            start.0,
            start.1["code"],
            p1.0,
            p1.1["code"],
            p2.0,
            p2.1["code"],
            del.as_ref().map(|d| (d.0, d.1["code"].clone()))
        );
        assert!(closed <= 1, "two closes: {what}");
        // A delete may come after a start won (the volume is still open): only a close
        // excludes both others.
        assert!(!(closed == 1 && (started || deleted)), "{what}");
        assert!(wins >= 1, "nothing won: {what}");
        let l = proxy.latch();
        if closed == 1 {
            assert!(
                l.backup_open.is_none() && l.backup_closed_up_to == vol,
                "{what}"
            );
        }
        if deleted {
            assert!(
                l.backup_open.is_none() && l.backup_closed_up_to != vol,
                "{what}"
            );
        }
        *seen
            .entry(format!("start={started} closed={closed} deleted={deleted}"))
            .or_default() += 1;
        // Clean up: the writer ends; a backup still open is closed.
        let wid = f.w().view.container(&names[0]).unwrap().id.clone();
        f.w().boxes.get_mut(&wid).unwrap().status = "exited".into();
        if proxy.latch().backup_open.is_some() {
            let n = format!("i3cm-basis-db-cli-{:08x}", 0x1000 + i * 4 + 3);
            c.proxy.create(&n, &helper(&c, &vol)).unwrap();
            c.proxy
                .put_archive(&n, policy::commands::BACKUP_DIR, &manifest)
                .unwrap_or_else(|e| panic!("{e}"));
        }
        let all = f.w().view.containers.clone();
        for x in all
            .iter()
            .filter(|x| x.name.starts_with("i3cm-basis-db-cli-"))
        {
            let _ = c.proxy.remove(&x.name);
        }
    }
    eprintln!("{seen:?}");
}

#[test]
fn the_begin_of_a_reset_and_changing_calls_at_once_never_overlap() {
    let f = Fakes::with_real_proxy("window-parallel");
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let proxy = &f.proxyd.as_ref().unwrap().proxy;
    let data = ["i3cm_pgdata", "i3cm_modules", "i3cm_data"];
    // Data volumes come into being only before "ready": the race is run on an instance set
    // back by a whole reset-state (containers and data volumes removed first).
    f.w()
        .view
        .containers
        .retain(|c| c.labels.get("i3cm.instance").map(String::as_str) != Some("i3cm"));
    f.w()
        .view
        .volumes
        .retain(|v| !data.contains(&v.name.as_str()));
    let first = format!("{:032x}", 9999);
    for call in ["/admin/reset-state", "/admin/reset-done"] {
        assert_eq!(
            admin_call(&f, call, &serde_json::json!({ "id": first })).0,
            200
        );
    }
    assert!(!proxy.latch().ready && proxy.latch().reset.is_none());
    let bodies: Vec<String> = data
        .iter()
        .map(|n| {
            serde_json::json!({"Name": n, "Labels": controld::runtime::basis_labels("i3cm", "")})
                .to_string()
        })
        .collect();
    let mut seen = std::collections::BTreeMap::<String, u32>::new();
    for round in 0..40 {
        f.w()
            .view
            .volumes
            .retain(|v| !data.contains(&v.name.as_str()));
        let id = format!("{round:032x}");
        let gate = std::sync::Barrier::new(1 + bodies.len());
        let (r2, creates) = std::thread::scope(|s| {
            let r = s.spawn(|| {
                gate.wait();
                admin_call(&f, "/admin/reset-state", &serde_json::json!({ "id": id }))
            });
            let cs: Vec<_> = bodies
                .iter()
                .map(|b| {
                    let gate = &gate;
                    let f = &f;
                    s.spawn(move || {
                        gate.wait();
                        proxy_send(
                            f,
                            "POST",
                            "/v1.44/volumes/create",
                            b.as_bytes(),
                            "application/json",
                        )
                    })
                })
                .collect();
            (
                r.join().unwrap(),
                cs.into_iter()
                    .map(|c| c.join().unwrap())
                    .collect::<Vec<_>>(),
            )
        });
        let created = creates.iter().filter(|c| c.0 == 201).count();
        let what = format!(
            "R2 {} {} | creates {:?}",
            r2.0,
            r2.1["code"],
            creates
                .iter()
                .map(|c| (c.0, c.1["code"].clone()))
                .collect::<Vec<_>>()
        );
        if r2.0 == 200 {
            // Recorded: no create got through, before or after.
            assert_eq!(created, 0, "{what}");
            assert!(
                f.w()
                    .view
                    .volumes
                    .iter()
                    .all(|v| !data.contains(&v.name.as_str())),
                "{what}"
            );
            // Refused in the window, or at once while R2 waited for the gate.
            assert!(
                creates
                    .iter()
                    .all(|c| c.1["code"] == "reset.in_progress" || c.1["code"] == "reset.busy"),
                "{what}"
            );
            assert_eq!(
                admin_call(&f, "/admin/reset-abort", &serde_json::json!({ "id": id })).0,
                200
            );
        } else {
            assert_eq!(
                (r2.0, r2.1["code"].as_str()),
                (403, Some("reset.data_present")),
                "{what}"
            );
            assert!(created >= 1, "{what}");
            assert!(proxy.latch().reset.is_none(), "{what}");
        }
        assert!(!proxy.latch().ready, "{what}");
        *seen
            .entry(format!("R2 {} created {created}", r2.0))
            .or_default() += 1;
    }
    eprintln!("{seen:?}");
}

/// The list raises the serial of the chosen set with another kernel image.
fn raise_serial(f: &mut Fakes, serial: u64) {
    let mut rel: serde_json::Value =
        serde_json::from_slice(&release_file("2026.12", serial, &[], false)).unwrap();
    rel["images"]["kernel"]["version"] = serde_json::json!("0.11.4");
    f.repo.files.insert(
        format!("images/{BASE}/0.11.4.json"),
        trustcheck::testing::image_file(
            BASE,
            "0.11.4",
            &digest(0x99),
            &["kernel", "kernel-cli", "pkg"],
            "own",
        ),
    );
    f.repo.files.insert(
        "releases/2026.12.json".into(),
        serde_json::to_vec(&rel).unwrap(),
    );
}

#[test]
fn a_restart_after_a_higher_serial_renders_from_the_choice() {
    let mut f = Fakes::with_real_proxy("choice-restart-higher-serial");
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let serial = f.proxyd.as_ref().unwrap().proxy.latch().release.serial;
    drop(c);
    raise_serial(&mut f, serial + 1);
    f.repo.publish(2);
    // A new process of the controller.
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let choice = c.choice.clone().unwrap();
    assert_eq!(choice.serial, serial);
    assert!(
        c.images.kernel.ends_with(&digest(0x22)),
        "{}",
        c.images.kernel
    );
    assert!(f
        .lines()
        .iter()
        .any(|l| l.starts_with("i3cm-start: notice release.newer")));
    // No drift because of the list, and nothing of the new serial was pulled.
    c.forget_list_fetch();
    let pass = c.reconcile().unwrap();
    assert!(pass.drift.is_empty(), "{pass:?}");
    assert!(!f.lines().iter().any(|l| l.contains("basis.drift")));
    assert!(!f.w().images.iter().any(|i| i.contains(&digest(0x99))));
    // A helper renders with the image of the choice and is taken.
    let own = f.proxyd.as_ref().unwrap().proxy.latch().persons[0].clone();
    let free = c
        .with_base(|b| b.kernel_cli(vec!["invite".into(), own.tenant.clone(), own.login.clone()]))
        .unwrap();
    let spec = c.render(&free).unwrap();
    c.proxy
        .create("i3cm-basis-kernel-cli-000000e1", &spec)
        .unwrap_or_else(|e| panic!("{e}"));
}
#[test]
fn s2_takes_the_chosen_image_from_the_list_from_the_host_or_by_its_digest() {
    let mut f = Fakes::with_real_proxy("s2-order");
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    drop(c);
    // The list no longer names the kernel image of the choice.
    f.repo.files.remove(&format!("images/{BASE}/0.11.3.json"));
    raise_serial(&mut f, 4);
    f.repo.publish(2);
    let kernel = format!("{BASE}@sha256:{}", digest(0x22));
    // Present on the host: enough.
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    drop(c);
    // Not on the host: pulled by name and digest.
    f.w().images.remove(&kernel);
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert!(f.w().images.contains(&kernel));
    drop(c);
    // Nowhere: the stage waits and names role, name and digest; running containers stay.
    f.w().images.remove(&kernel);
    f.w().pull_fails = true;
    let mut c = Ctl::new(f.config());
    let e = c.run().unwrap_err();
    assert_eq!((e.code(), e.exit_code()), ("image.not_available", 3), "{e}");
    assert!(
        e.detail().contains("kernel") && e.detail().contains(&digest(0x22)),
        "{e}"
    );
    assert_eq!(
        f.w().status("i3cm-basis-kernel").as_deref(),
        Some("running")
    );
    // The person loads it; the next pass goes on.
    f.w().images.insert(kernel.clone());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert!(!f.w().images.iter().any(|i| i.contains(&digest(0x99))));
}

#[test]
fn images_of_the_choice_hold_without_the_list_and_check_create_has_no_effect() {
    let mut f = Fakes::with_real_proxy("choice-images-without-list");
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    // A trust update strikes the kernel digest of the choice.
    f.repo.files.remove(&format!("images/{BASE}/0.11.3.json"));
    raise_serial(&mut f, 4);
    f.repo.publish(2);
    c.forget_list_fetch();
    c.reconcile()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let spec = c
        .render(
            &c.with_base(|b| b.free(controld::basis::Member::Kernel))
                .unwrap(),
        )
        .unwrap();
    // check-create: the kernel of the same name counts as gone; nothing changes.
    let before = (
        f.proxyd.as_ref().unwrap().proxy.latch(),
        runtime_changes(&f).len(),
    );
    c.proxy
        .check_create("i3cm-basis-kernel", &spec)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(runtime_changes(&f).len(), before.1);
    assert_eq!(f.proxyd.as_ref().unwrap().proxy.latch(), before.0);
    // A second container of the role still counts.
    let other = f.put_container("i3cm-basis-kernel-old", spec.clone());
    let e = c
        .proxy
        .check_create("i3cm-basis-kernel", &spec)
        .unwrap_err();
    assert_eq!(refused_code(&e).as_deref(), Some("role.exists"), "{e}");
    f.w().view.containers.retain(|x| x.id != other);
    // A container of the same name without the label of the instance comes first.
    let label = {
        let mut w = f.w();
        let k = w
            .view
            .containers
            .iter_mut()
            .find(|x| x.name == "i3cm-basis-kernel")
            .unwrap();
        k.labels.remove("i3cm.instance").unwrap()
    };
    let e = c
        .proxy
        .check_create("i3cm-basis-kernel", &spec)
        .unwrap_err();
    assert_eq!(
        refused_code(&e).as_deref(),
        Some("state.foreign_container"),
        "{e}"
    );
    f.w()
        .view
        .containers
        .iter_mut()
        .find(|x| x.name == "i3cm-basis-kernel")
        .unwrap()
        .labels
        .insert("i3cm.instance".into(), label);
    // A helper of the choice is created with the struck digest.
    let own = f.proxyd.as_ref().unwrap().proxy.latch().persons[0].clone();
    let free = c
        .with_base(|b| b.kernel_cli(vec!["invite".into(), own.tenant.clone(), own.login.clone()]))
        .unwrap();
    c.proxy
        .create("i3cm-basis-kernel-cli-000000e2", &c.render(&free).unwrap())
        .unwrap_or_else(|e| panic!("{e}"));
    // Also behind the expiry of the list.
    f.proxy_ahead
        .store(40 * 86_400, std::sync::atomic::Ordering::SeqCst);
    let free = c
        .with_base(|b| b.kernel_cli(vec!["invite".into(), own.tenant.clone(), own.login.clone()]))
        .unwrap();
    c.proxy
        .create("i3cm-basis-kernel-cli-000000e3", &c.render(&free).unwrap())
        .unwrap_or_else(|e| panic!("{e}"));
    c.proxy
        .check_create("i3cm-basis-kernel", &spec)
        .unwrap_or_else(|e| panic!("{e}"));
}

/// The kernel's container differs from its template (its spec label is spoiled).
fn spoil_kernel(f: &Fakes) {
    let mut w = f.w();
    let k = w
        .view
        .containers
        .iter_mut()
        .find(|c| c.name == "i3cm-basis-kernel")
        .unwrap();
    k.labels.insert("i3cm.spec".into(), "0".repeat(64));
}

fn confirm(name: &str) -> controld::ctlsock::CommandRequest {
    let mut r = command(name);
    r.options.insert("--confirm".into(), vec![String::new()]);
    r
}

#[test]
fn repair_checks_before_it_deletes_and_renders_from_the_choice() {
    let mut f = Fakes::with_real_proxy("choice-repair-checks-first");
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    // The list strikes the kernel digest of the choice and raises the serial.
    f.repo.files.remove(&format!("images/{BASE}/0.11.3.json"));
    raise_serial(&mut f, 4);
    f.repo.publish(2);
    c.forget_list_fetch();
    c.reconcile()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let s = shared_of(&f, c);
    let kernel_image = format!("{BASE}@sha256:{}", digest(0x22));
    let kernel_id = || f.w().container("i3cm-basis-kernel").map(|c| c.id.clone());
    // Without drift repair changes nothing.
    assert_eq!(s.handle(confirm("repair")).code, 0);
    // The image of the new kernel is missing: exit 3, nothing stopped or deleted.
    spoil_kernel(&f);
    let before = kernel_id().unwrap();
    f.w().images.remove(&kernel_image);
    let a = s.handle(confirm("repair"));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (3, Some("image.not_available")),
        "{a:?}"
    );
    assert_eq!(kernel_id().as_deref(), Some(before.as_str()));
    assert_eq!(
        f.w().status("i3cm-basis-kernel").as_deref(),
        Some("running")
    );
    // The person loads it; repair recreates the kernel with the image of the choice.
    f.w().images.insert(kernel_image.clone());
    let a = s.handle(confirm("repair"));
    assert_eq!(a.code, 0, "{a:?}");
    assert_ne!(kernel_id().as_deref(), Some(before.as_str()));
    let box_image = {
        let w = f.w();
        let id = w.container("i3cm-basis-kernel").unwrap().id.clone();
        w.boxes[&id].spec.image.clone()
    };
    assert_eq!(box_image.as_deref(), Some(kernel_image.as_str()));
    // The runtime refuses the create after the delete: exit 1, op.json stays open, and
    // repair --confirm continues.
    spoil_kernel(&f);
    f.w().fail_create.insert("i3cm-basis-kernel".into());
    let a = s.handle(confirm("repair"));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (1, Some("repair.incomplete")),
        "{a:?}"
    );
    assert!(kernel_id().is_none());
    assert!(f.ctl("op.json").exists());
    // The list also expires meanwhile: the digest of the choice still holds.
    f.proxy_ahead
        .store(40 * 86_400, std::sync::atomic::Ordering::SeqCst);
    let a = s.handle(confirm("repair"));
    assert_eq!(a.code, 0, "{a:?}");
    assert!(kernel_id().is_some());
    assert!(!f.ctl("op.json").exists());
    // A kernel with an image outside both choices is never replaced.
    spoil_kernel(&f);
    let foreign = format!("{BASE}@sha256:{}", digest(0x99));
    {
        let mut w = f.w();
        let id = w.container("i3cm-basis-kernel").unwrap().id.clone();
        w.boxes.get_mut(&id).unwrap().spec.image = Some(foreign.clone());
    }
    let before = kernel_id().unwrap();
    // Shown without --confirm: one row with replaceable: false and the code, exit 0.
    let a = s.handle(command("repair"));
    assert_eq!(a.code, 0, "{a:?}");
    let row = &a.data["drift"][0];
    assert_eq!(row["name"], "i3cm-basis-kernel");
    assert_eq!(row["image"], foreign.as_str());
    assert_eq!(row["replaceable"], false);
    assert_eq!(row["code"], "image.not_in_release");
    assert!(a.text.contains("replaceable: false"), "{}", a.text);
    let a = s.handle(confirm("repair"));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (3, Some("image.not_in_release")),
        "{a:?}"
    );
    assert_eq!(kernel_id().as_deref(), Some(before.as_str()));
    assert!(!f.ctl("op.json").exists());
    assert!(!f.lines().iter().any(|l| l.contains("image.digest")));
    // kernel-restart checks only the kernel image and stops nothing without it.
    let e = s.ctl.lock().unwrap().restart_kernel().unwrap_err();
    assert_eq!((e.code(), e.exit_code()), ("image.not_in_release", 3));
    assert_eq!(
        f.w().status("i3cm-basis-kernel").as_deref(),
        Some("running")
    );
    assert!(!f.ctl("op.json").exists());
}

#[test]
fn a_struck_or_withdrawn_set_keeps_the_choice_after_a_restart() {
    for case in ["struck", "withdrawn"] {
        let mut f = Fakes::with_real_proxy(&format!("choice-struck-or-withdrawn-{case}"));
        let mut c = Ctl::new(f.config());
        c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
        let before = f.proxyd.as_ref().unwrap().proxy.latch().release.clone();
        drop(c);
        if case == "struck" {
            f.repo.files.remove("releases/2026.12.json");
        } else {
            raise_serial(&mut f, before.serial + 1);
            let mut rel: serde_json::Value =
                serde_json::from_slice(&f.repo.files["releases/2026.12.json"]).unwrap();
            rel["withdrawn"] = serde_json::json!(true);
            f.repo.files.insert(
                "releases/2026.12.json".into(),
                serde_json::to_vec(&rel).unwrap(),
            );
        }
        f.repo.publish(2);
        let mut c = Ctl::new(f.config());
        c.run()
            .unwrap_or_else(|e| panic!("{case}: {e}\n{:#?}", f.lines()));
        let code = if case == "struck" {
            "release.unknown"
        } else {
            "release.withdrawn"
        };
        assert!(
            f.lines()
                .iter()
                .any(|l| l.starts_with(&format!("i3cm-start: notice {code}"))),
            "{case}: {:#?}",
            f.lines()
        );
        assert_eq!(f.proxyd.as_ref().unwrap().proxy.latch().release, before);
        assert!(c.images.kernel.ends_with(&digest(0x22)));
        c.forget_list_fetch();
        let pass = c.reconcile().unwrap();
        assert!(pass.drift.is_empty(), "{case}: {pass:?}");
        let s = shared_of(&f, c);
        let a = s.handle(confirm("repair"));
        assert_eq!(a.code, 0, "{case}: {a:?}");
        assert_eq!(a.data["drift"], serde_json::json!([]), "{case}");
    }
}

#[test]
fn repair_replaces_database_kernel_and_ui_without_role_exists() {
    let f = Fakes::with_real_proxy("choice-repair-all-members");
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let names = ["i3cm-basis-db", "i3cm-basis-kernel", "i3cm-basis-ui"];
    let ids = |f: &Fakes| -> Vec<Option<String>> {
        names
            .iter()
            .map(|n| f.w().container(n).map(|c| c.id.clone()))
            .collect()
    };
    for n in names {
        let mut w = f.w();
        let k = w.view.containers.iter_mut().find(|c| c.name == n).unwrap();
        k.labels.insert("i3cm.spec".into(), "0".repeat(64));
    }
    let before = ids(&f);
    assert!(before.iter().all(Option::is_some), "{before:?}");
    let s = shared_of(&f, c);
    let a = s.handle(confirm("repair"));
    assert_eq!(a.code, 0, "{a:?}");
    let after = ids(&f);
    for (b, a) in before.iter().zip(&after) {
        assert!(a.is_some() && a != b, "{before:?} {after:?}");
    }
    assert!(!f.lines().iter().any(|l| l.contains("role.exists")));
}

#[test]
fn repair_before_the_images_are_taken_renders_nothing() {
    let mut f = Fakes::with_real_proxy("repair-early");
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    drop(c);
    spoil_kernel(&f);
    let before = f.w().container("i3cm-basis-kernel").unwrap().id.clone();
    // A process that has not taken the list yet.
    let s = shared_of(&f, Ctl::new(f.config()));
    let a = s.handle(confirm("repair"));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (3, Some("start.no_release")),
        "{a:?}"
    );
    drop(s);
    // A process whose stage Images waits: the list no longer names the kernel image, the
    // host lost it and the registry has it no more.
    f.repo.files.remove(&format!("images/{BASE}/0.11.3.json"));
    raise_serial(&mut f, 4);
    f.repo.publish(2);
    f.w()
        .images
        .remove(&format!("{BASE}@sha256:{}", digest(0x22)));
    f.w().pull_fails = true;
    let mut c = Ctl::new(f.config());
    assert_eq!(c.run().unwrap_err().code(), "image.not_available");
    let s = shared_of(&f, c);
    let a = s.handle(confirm("repair"));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (3, Some("image.not_available")),
        "{a:?}"
    );
    assert_eq!(
        f.w().container("i3cm-basis-kernel").map(|c| c.id.clone()),
        Some(before)
    );
    assert!(!f.ctl("op.json").exists());
}

#[test]
fn a_second_repair_continues_the_open_one_without_widening_it() {
    let f = Fakes::with_real_proxy("repair-keep-names");
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let s = shared_of(&f, c);
    spoil_kernel(&f);
    f.w().fail_create.insert("i3cm-basis-kernel".into());
    assert_eq!(s.handle(confirm("repair")).code, 1);
    // Meanwhile the database drifts as well; the next call finishes the open repair only.
    {
        let mut w = f.w();
        let k = w
            .view
            .containers
            .iter_mut()
            .find(|c| c.name == "i3cm-basis-db")
            .unwrap();
        k.labels.insert("i3cm.spec".into(), "0".repeat(64));
    }
    let db = f.w().container("i3cm-basis-db").unwrap().id.clone();
    let a = s.handle(confirm("repair"));
    assert_eq!(a.code, 0, "{a:?}");
    assert_eq!(
        a.data["containers"],
        serde_json::json!(["i3cm-basis-kernel"])
    );
    assert_eq!(
        f.w().container("i3cm-basis-db").map(|c| c.id.clone()),
        Some(db)
    );
    // The next call takes the remaining drift.
    let a = s.handle(confirm("repair"));
    assert_eq!(a.code, 0, "{a:?}");
    assert_eq!(a.data["containers"], serde_json::json!(["i3cm-basis-db"]));
}

fn kernel_image_of(f: &Fakes) -> Option<String> {
    let w = f.w();
    let id = w.container("i3cm-basis-kernel")?.id.clone();
    w.boxes[&id].spec.image.clone()
}

#[test]
fn before_ready_what_is_created_fixes_the_choice_and_a_foreign_image_never_becomes_ready() {
    let mut f = Fakes::with_real_proxy("choice-fixed");
    // The first start stops in the kernel stage, before ready: the kernel container
    // carries the image of serial 3.
    f.w().kernel_start_fails = true;
    let mut c = Ctl::new(f.config());
    assert!(c.run().is_err());
    drop(c);
    f.w().kernel_start_fails = false;
    // Something is created, so the controller keeps the choice for this start: the higher
    // serial makes the package stage wait with release.gone.
    raise_serial(&mut f, 4);
    f.repo.publish(2);
    let mut c = Ctl::new(f.config());
    let e = c.run().unwrap_err();
    assert_eq!(e.code(), "release.gone", "{e}");
    // The proxy itself refuses the higher serial while objects exist; the choice stays,
    // without a previous one.
    let r = c
        .proxy
        .call("POST", "/i3cm/release", br#"{"set":"2026.12"}"#)
        .unwrap();
    assert_eq!(r.status, 409, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json().unwrap()["code"], "release.fixed");
    let l = f.proxyd.as_ref().unwrap().proxy.latch();
    assert_eq!(l.release.serial, 3);
    assert!(l.previous_release.is_none());
    assert!(!l.ready);
    drop(c);
    // A state with an empty choice (as an earlier build could leave it): the first choice
    // is taken although objects exist, without a previous one. The kernel container carries
    // an image this choice does not name: the instance does not become ready, and the way
    // out named is only the one with the person.
    let dir = f.dir.join("state/proxy");
    let uid = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&dir).unwrap().uid()
    };
    let mut l: proxyd::store::Latch = proxyd::store::read(&dir, proxyd::store::LATCH, uid)
        .unwrap()
        .unwrap();
    l.release = proxyd::store::ReleaseDoc::default();
    l.previous_release = None;
    proxyd::store::write(&dir, proxyd::store::LATCH, &l).unwrap();
    f.restart_proxy();
    let mut c = Ctl::new(f.config());
    let e = c.run().unwrap_err();
    assert_eq!(e.code(), "basis.drift", "{e}");
    assert!(e.detail().contains("i3cm-basis-kernel"), "{e}");
    assert!(e.next().contains("reset-state --confirm"), "{e}");
    assert!(!e.next().contains("repair"), "{e}");
    let l = f.proxyd.as_ref().unwrap().proxy.latch();
    assert_eq!(l.release.serial, 4);
    assert!(l.previous_release.is_none());
    assert!(!l.ready);
    assert!(!c.log.done("S6"));
    drop(c);
    // The wait holds: stage.json keeps the drift, and with only the drifting container
    // removed the next process still waits and creates nothing (no kernel of the choice on
    // the old data volumes).
    let log: StageLog =
        serde_json::from_slice(&std::fs::read(f.ctl("stage.json")).unwrap()).unwrap();
    assert!(
        log.basis_drift
            .as_deref()
            .is_some_and(|d| d.contains("i3cm-basis-kernel")),
        "{log:?}"
    );
    f.w()
        .view
        .containers
        .retain(|c| c.name != "i3cm-basis-kernel");
    let before = runtime_changes(&f).len();
    let mut c = Ctl::new(f.config());
    let e = c.run().unwrap_err();
    assert_eq!(e.code(), "basis.drift", "{e}");
    assert!(e.detail().contains("until reset-state --confirm"), "{e}");
    assert!(e.next().contains("reset-state --confirm"), "{e}");
    // Nothing is created or started (S0 may connect the controller's own container to its
    // network, as in every pass).
    let changes = runtime_changes(&f);
    let made: Vec<_> = changes[before..]
        .iter()
        .filter(|(_, t)| t.contains("/create") || t.ends_with("/start"))
        .collect();
    assert!(made.is_empty(), "{made:?}");
    assert!(f.w().container("i3cm-basis-kernel").is_none());
    assert!(!c.log.done("S6"));
    assert!(!f.proxyd.as_ref().unwrap().proxy.latch().ready);
    drop(c);
    // Containers and data volumes removed, then the reset (R2, R3 sets ctl/ aside with the
    // marker, R6): the instance comes up clean with the images of the new choice.
    let data = ["i3cm_pgdata", "i3cm_modules", "i3cm_data"];
    f.w()
        .view
        .containers
        .retain(|c| c.labels.get("i3cm.instance").map(String::as_str) != Some("i3cm"));
    f.w()
        .view
        .volumes
        .retain(|v| !data.contains(&v.name.as_str()));
    let id = format!("{:032x}", 31);
    assert_eq!(
        admin_call(&f, "/admin/reset-state", &serde_json::json!({ "id": id })).0,
        200
    );
    std::fs::rename(f.dir.join("state/ctl"), f.dir.join("state/ctl.old")).unwrap();
    assert_eq!(
        admin_call(&f, "/admin/reset-done", &serde_json::json!({ "id": id })).0,
        200
    );
    std::fs::create_dir_all(f.dir.join("state/ctl")).unwrap();
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert!(c.log.basis_drift.is_none());
    let l = f.proxyd.as_ref().unwrap().proxy.latch();
    assert!(l.ready);
    assert_eq!(l.release.serial, 4);
    let new = format!("{BASE}@sha256:{}", digest(0x99));
    assert_eq!(kernel_image_of(&f).as_deref(), Some(new.as_str()));
}

/// The log of the real proxy, written into the record of the runtime requests: one entry
/// `("LOG", line)` per decision, in the same order as the calls at the runtime.
struct LogIntoWorld {
    world: Shared,
    buf: Vec<u8>,
}

impl std::io::Write for LogIntoWorld {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(b);
        while let Some(n) = self.buf.iter().position(|c| *c == b'\n') {
            let line: Vec<u8> = self.buf.drain(..=n).collect();
            let line = String::from_utf8_lossy(&line).trim_end().to_string();
            self.world
                .lock()
                .unwrap()
                .runtime_requests
                .push(("LOG".into(), line, vec![]));
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// X27 (17) through S1 of the controller. Before ready, with an empty choice and a created
/// kernel container (as an earlier build or a reset could leave it), S1 asks the proxy for the
/// release: the proxy takes the first choice without reading the runtime, the run gets past
/// S1 (here: to ready), and no line names `release.gone`. What this shows is that no
/// `release.gone` arises and that the call reads no list of containers; the deadline of the
/// gate with a silent runtime is shown at the proxy itself (`own_ops.rs`,
/// `a_silent_runtime_gives_runtime_unavailable_and_never_release_fixed`), since with an empty
/// choice the proxy never asks. The slow lists below only make a read of the runtime in the
/// call fail visibly (`502`, so the run would stop in S1).
#[test]
fn an_empty_choice_is_taken_through_s1_without_release_gone() {
    let mut f = Fakes::with_real_proxy("choice-empty-silent");
    f.w().kernel_start_fails = true;
    let mut c = Ctl::new(f.config());
    assert!(c.run().is_err());
    drop(c);
    f.w().kernel_start_fails = false;
    let dir = f.dir.join("state/proxy");
    let uid = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&dir).unwrap().uid()
    };
    let mut l: proxyd::store::Latch = proxyd::store::read(&dir, proxyd::store::LATCH, uid)
        .unwrap()
        .unwrap();
    l.release = proxyd::store::ReleaseDoc::default();
    l.previous_release = None;
    proxyd::store::write(&dir, proxyd::store::LATCH, &l).unwrap();
    {
        let cfg = f.proxy_cfg.as_mut().unwrap();
        cfg.gate_runtime_deadline = std::time::Duration::from_millis(100);
        cfg.log = std::sync::Arc::new(std::sync::Mutex::new(Box::new(LogIntoWorld {
            world: f.world.clone(),
            buf: vec![],
        })));
    }
    f.restart_proxy();
    let from = f.w().runtime_requests.len();
    f.w().lists_hang = Some(std::time::Duration::from_millis(300));
    let r = Ctl::new(f.config()).run();
    f.w().lists_hang = None;
    r.unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert!(
        !f.lines().iter().any(|l| l.contains("release.gone")),
        "{:#?}",
        f.lines()
    );
    // The call arrived at the proxy and was answered with 200; between the decision before
    // it and its own, the runtime saw no list of containers.
    let seen: Vec<(String, String)> = f.w().runtime_requests[from..]
        .iter()
        .map(|(m, t, _)| (m.clone(), t.clone()))
        .collect();
    let is_release = |(m, t): &(String, String)| {
        m == "LOG" && t.contains(r#""method":"POST""#) && t.contains(r#""path":"/i3cm/release""#)
    };
    let releases: Vec<usize> = (0..seen.len()).filter(|i| is_release(&seen[*i])).collect();
    assert!(!releases.is_empty(), "no POST /i3cm/release: {seen:#?}");
    for at in releases {
        assert!(seen[at].1.contains(r#""status":200"#), "{}", seen[at].1);
        let start = seen[..at]
            .iter()
            .rposition(|(m, _)| m == "LOG")
            .map(|i| i + 1)
            .unwrap_or(0);
        let lists: Vec<&(String, String)> = seen[start..at]
            .iter()
            .filter(|(m, t)| m == "GET" && t.contains("/containers/json"))
            .collect();
        assert!(lists.is_empty(), "the release read the runtime: {lists:?}");
    }
    let l = f.proxyd.as_ref().unwrap().proxy.latch();
    assert_eq!(l.release.serial, 3);
    assert!(l.previous_release.is_none());
}

/// A start with a profile on a ready proxy without `ctl/` and without data volumes: the halt
/// `state.ready_without_data` writes no file of the state (neither start.yaml nor stage.json
/// nor clock.json).
#[test]
fn a_ready_proxy_without_data_halts_before_start_yaml() {
    let f = Fakes::with_real_proxy("ready-without-data-real");
    Ctl::new(f.config())
        .run()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    std::fs::remove_dir_all(f.dir.join("state/ctl")).unwrap();
    f.w()
        .view
        .volumes
        .retain(|v| !["i3cm_pgdata", "i3cm_modules", "i3cm_data"].contains(&v.name.as_str()));
    let creates = runtime_changes(&f).len();
    let e = Ctl::new(f.config()).run().unwrap_err();
    assert_eq!(e.code(), "state.ready_without_data", "{e}");
    for name in ["start.yaml", "stage.json", "clock.json"] {
        assert!(!f.ctl(name).exists(), "{name} was written");
    }
    let after = runtime_changes(&f);
    assert!(
        !after[creates..]
            .iter()
            .any(|(m, t)| m == "POST" && t.contains("/volumes/create")),
        "{:?}",
        &after[creates..]
    );
}

/// stage.json caught up in a pass that halts later in S0 (the clock lags more than 24 hours
/// behind clock.json): S0 stays `ok`, `recovered` keeps the time of the first pass, and over
/// both passes there is exactly one line `notice start.recovered`.
#[test]
fn a_caught_up_stage_json_keeps_s0_ok_when_s0_halts_later() {
    let f = Fakes::with_real_proxy("catch-up-clock");
    Ctl::new(f.config())
        .run()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    std::fs::remove_file(f.ctl("stage.json")).unwrap();
    let ahead = now() + 25 * 3600;
    std::fs::write(f.ctl("clock.json"), tuf::clock::render(ahead)).unwrap();
    let e = Ctl::new(f.config()).run().unwrap_err();
    assert_eq!(e.code(), "clock.backwards", "{e}");
    let log = StageLog::read(&f.ctl("stage.json")).unwrap();
    assert!(log.ready);
    let at = log.recovered.clone().expect("recovered is set");
    let s0 = log.stages.iter().find(|s| s.id == "S0").unwrap();
    assert_eq!(s0.result.as_deref(), Some("ok"));
    // Every stage up to S10 `ok`, all with the same time, the time of `recovered`.
    for id in controld::run::STAGES {
        assert!(log.done(id), "{id}");
        let s = log.stages.iter().find(|s| s.id == id).unwrap();
        assert_eq!(s.started, at, "{id}");
        assert_eq!(s.finished.as_deref(), Some(at.as_str()), "{id}");
    }
    // The second pass with a clock in order (clock.json replaced).
    std::fs::write(f.ctl("clock.json"), tuf::clock::render(now())).unwrap();
    Ctl::new(f.config())
        .run()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let log = StageLog::read(&f.ctl("stage.json")).unwrap();
    assert_eq!(log.recovered, Some(at));
    let recovered = f
        .lines()
        .iter()
        .filter(|l| l.starts_with("i3cm-start: notice start.recovered"))
        .count();
    assert_eq!(recovered, 1, "{:#?}", f.lines());
}

#[test]
fn a_container_with_the_image_of_the_previous_choice_is_kept_replaced_and_cleaned_up_last() {
    let mut f = Fakes::with_real_proxy("previous-choice");
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    drop(c);
    let old = format!("{BASE}@sha256:{}", digest(0x22));
    let new = format!("{BASE}@sha256:{}", digest(0x99));
    assert_eq!(kernel_image_of(&f).as_deref(), Some(old.as_str()));
    raise_serial(&mut f, 4);
    f.repo.publish(2);
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    drop(c);
    // A choice changed after ready by another way (as an upgrade with an approval will):
    // the proxy's state carries serial 4 as the choice and serial 3 as the previous one.
    let dir = f.dir.join("state/proxy");
    let uid = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&dir).unwrap().uid()
    };
    let mut l: proxyd::store::Latch = proxyd::store::read(&dir, proxyd::store::LATCH, uid)
        .unwrap()
        .unwrap();
    assert!(l.ready);
    let row = l
        .releases
        .iter()
        .find(|r| r.set == "2026.12")
        .unwrap()
        .clone();
    assert_eq!(row.serial, 4);
    l.previous_release = Some(l.release.clone());
    l.release = proxyd::store::ReleaseDoc {
        set: row.set,
        serial: row.serial,
        features: row.features,
        images: row.images,
        versions: row.versions,
    };
    proxyd::store::write(&dir, proxyd::store::LATCH, &l).unwrap();
    f.restart_proxy();
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert_eq!(c.choice.as_ref().unwrap().serial, 4);
    assert_eq!(c.previous_choice.as_ref().unwrap().serial, 3);
    assert!(c.in_choices(&old) && c.in_choices(&new));
    // The kernel still runs the previous image: drift that repair may replace.
    assert_eq!(kernel_image_of(&f).as_deref(), Some(old.as_str()));
    assert!(f
        .lines()
        .iter()
        .any(|l| l.contains("basis.drift") && l.contains("repair replaces it")));
    // The images of both choices are wanted: an old lastWanted removes neither.
    let path = f.ctl("images.json");
    let mut file = tuf::images::ImagesFile::parse(&std::fs::read(&path).unwrap()).unwrap();
    for e in &mut file.images {
        e.last_wanted = tuf::format_time(now() - 30 * 86_400);
    }
    std::fs::write(&path, file.render()).unwrap();
    let wanted = c.wanted_images();
    assert!(wanted.contains(&old) && wanted.contains(&new), "{wanted:?}");
    let removed = c.clean_images().unwrap();
    assert!(
        !removed.contains(&old) && !removed.contains(&new),
        "{removed:?}"
    );
    assert!(f.w().images.contains(&old));
    // repair replaces it with the image of the choice.
    let s = shared_of(&f, c);
    let a = s.handle(confirm("repair"));
    assert_eq!(a.code, 0, "{a:?}");
    assert_eq!(kernel_image_of(&f).as_deref(), Some(new.as_str()));
    // dropPrevious with the set of the choice, through the real proxy: 200 with the choice,
    // also after the list raised, withdrew or struck the set.
    let proxy = s.ctl.lock().unwrap().proxy.clone();
    let drop_previous = |f: &Fakes| {
        let r = proxy
            .call(
                "POST",
                "/i3cm/release",
                br#"{"set":"2026.12","dropPrevious":true}"#,
            )
            .unwrap();
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let v = r.json().unwrap();
        assert_eq!(
            (v["set"].as_str(), v["serial"].as_u64()),
            (Some("2026.12"), Some(4))
        );
        assert!(f
            .proxyd
            .as_ref()
            .unwrap()
            .proxy
            .latch()
            .previous_release
            .is_none());
    };
    drop_previous(&f);
    for (n, case) in [(3, "raised"), (4, "withdrawn"), (5, "struck")] {
        match case {
            "raised" => raise_serial(&mut f, 5),
            "withdrawn" => {
                let mut rel: serde_json::Value =
                    serde_json::from_slice(&f.repo.files["releases/2026.12.json"]).unwrap();
                rel["withdrawn"] = serde_json::json!(true);
                f.repo.files.insert(
                    "releases/2026.12.json".into(),
                    serde_json::to_vec(&rel).unwrap(),
                );
            }
            _ => {
                f.repo.files.remove("releases/2026.12.json");
            }
        }
        f.repo.publish(n);
        let mut c = s.ctl.lock().unwrap();
        c.forget_list_fetch();
        c.reconcile()
            .unwrap_or_else(|e| panic!("{case}: {e}\n{:#?}", f.lines()));
        drop(c);
        // The proxy took the list (its targets version rose).
        let t = f.proxyd.as_ref().unwrap().proxy.trust();
        assert_eq!(t.lists["org"].targets_version, n, "{case}");
        drop_previous(&f);
    }
}

fn spoil(f: &Fakes, name: &str) {
    let mut w = f.w();
    let k = w
        .view
        .containers
        .iter_mut()
        .find(|c| c.name == name)
        .unwrap();
    k.labels.insert("i3cm.spec".into(), "0".repeat(64));
}

#[test]
fn the_check_of_a_later_name_keeps_an_earlier_one_from_being_replaced() {
    let f = Fakes::with_real_proxy("precheck-many");
    let mut c = Ctl::new(f.config());
    c.run().unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let s = shared_of(&f, c);
    let ids = |f: &Fakes| {
        ["i3cm-basis-db", "i3cm-basis-kernel"].map(|n| f.w().container(n).map(|c| c.id.clone()))
    };
    // The database comes first in the list, the kernel second; only the kernel's image is
    // missing on the host.
    spoil(&f, "i3cm-basis-db");
    spoil(&f, "i3cm-basis-kernel");
    let before = ids(&f);
    let kernel = format!("{BASE}@sha256:{}", digest(0x22));
    f.w().images.remove(&kernel);
    let a = s.handle(confirm("repair"));
    assert_eq!(
        (a.code, a.id.as_deref()),
        (3, Some("image.not_available")),
        "{a:?}"
    );
    assert_eq!(a.data["containers"], serde_json::Value::Null);
    assert_eq!(ids(&f), before, "nothing replaced");
    assert_eq!(f.w().status("i3cm-basis-db").as_deref(), Some("running"));
    assert!(!f.ctl("op.json").exists());
    // check-create refuses the kernel (a second container of its role): again nothing is
    // stopped or deleted, the database included.
    f.w().images.insert(kernel);
    let spec = {
        let c = s.ctl.lock().unwrap();
        c.render(
            &c.with_base(|b| b.free(controld::basis::Member::Kernel))
                .unwrap(),
        )
        .unwrap()
    };
    let other = f.put_container("i3cm-basis-kernel-old", spec);
    let a = s.handle(confirm("repair"));
    assert_eq!((a.code, a.id.as_deref()), (3, Some("role.exists")), "{a:?}");
    assert_eq!(ids(&f), before, "nothing replaced");
    assert!(!f.ctl("op.json").exists());
    // Without the second container both are replaced.
    f.w().view.containers.retain(|x| x.id != other);
    let a = s.handle(confirm("repair"));
    assert_eq!(a.code, 0, "{a:?}");
    let after = ids(&f);
    assert!(
        after[0] != before[0] && after[1] != before[1],
        "{before:?} {after:?}"
    );
}

#[test]
fn reset_state_empties_the_choice_and_keeps_its_serial_as_the_lower_bound() {
    let mut f = Fakes::with_real_proxy("serial-floor");
    Ctl::new(f.config())
        .run()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let latch = |f: &Fakes| f.proxyd.as_ref().unwrap().proxy.latch();
    // On a ready instance a data volume is refused before the runtime sees the call.
    let before = runtime_changes(&f).len();
    let body = serde_json::json!({"Name": "i3cm_pgdata",
                                  "Labels": controld::runtime::basis_labels("i3cm", "")});
    let (st, v) = proxy_send(
        &f,
        "POST",
        "/v1.44/volumes/create",
        body.to_string().as_bytes(),
        "application/json",
    );
    assert_eq!((st, v["code"].as_str()), (403, Some("volume.after_ready")));
    assert_eq!(runtime_changes(&f).len(), before);
    // A state without a lower bound does not write the field (the checksum of a file of an
    // earlier build stays valid).
    let file = f.dir.join("state/proxy").join(proxyd::store::LATCH);
    assert!(!std::fs::read_to_string(&file)
        .unwrap()
        .contains("serialFloor"));
    // R2 with a container of the instance left: refused, the message names it, nothing
    // changed.
    let data = ["i3cm_pgdata", "i3cm_modules", "i3cm_data"];
    f.w()
        .view
        .volumes
        .retain(|v| !data.contains(&v.name.as_str()));
    let id = format!("{:032x}", 1);
    let (st, v) = admin_call(&f, "/admin/reset-state", &serde_json::json!({ "id": id }));
    assert_eq!(
        (st, v["code"].as_str()),
        (403, Some("reset.containers_present"))
    );
    assert!(
        v["message"].as_str().unwrap().contains("i3cm-basis-ui"),
        "{v}"
    );
    let l = latch(&f);
    assert!(l.reset.is_none() && l.ready && l.release.set == "2026.12");
    // Without containers: the choice is emptied, its serial stays as the lower bound.
    f.w()
        .view
        .containers
        .retain(|c| c.labels.get("i3cm.instance").map(String::as_str) != Some("i3cm"));
    let (st, _) = admin_call(&f, "/admin/reset-state", &serde_json::json!({ "id": id }));
    assert_eq!(st, 200);
    let l = latch(&f);
    assert!(l.release.set.is_empty() && l.previous_release.is_none());
    assert_eq!(l.serial_floor, 3);
    assert_eq!(
        l.reset.as_ref().unwrap().release.as_ref().unwrap().serial,
        3
    );
    let (_, t) = proxy_call(&f, "GET", "/i3cm/trust");
    assert_eq!(t["serialFloor"], 3);
    assert!(t["release"].is_null());
    // --abort brings the choice back; the bound stays.
    let (st, _) = admin_call(&f, "/admin/reset-abort", &serde_json::json!({ "id": id }));
    assert_eq!(st, 200);
    let l = latch(&f);
    assert_eq!((l.release.set.as_str(), l.release.serial), ("2026.12", 3));
    assert_eq!(l.serial_floor, 3);
    // A whole reset, then a bound above every release of the list: the new start waits
    // with start.no_release and names the bound and the highest serial on offer.
    let id = format!("{:032x}", 2);
    for call in ["/admin/reset-state", "/admin/reset-done"] {
        assert_eq!(
            admin_call(&f, call, &serde_json::json!({ "id": id })).0,
            200
        );
    }
    let dir = f.dir.join("state/proxy");
    let me = std::fs::metadata(&dir).map(|m| {
        use std::os::unix::fs::MetadataExt;
        m.uid()
    });
    let mut l: proxyd::store::Latch = proxyd::store::read(&dir, proxyd::store::LATCH, me.unwrap())
        .unwrap()
        .unwrap();
    l.serial_floor = 7;
    proxyd::store::write(&dir, proxyd::store::LATCH, &l).unwrap();
    f.restart_proxy();
    let (_, t) = proxy_call(&f, "GET", "/i3cm/trust");
    assert_eq!(t["serialFloor"], 7);
    std::fs::rename(f.dir.join("state/ctl"), f.dir.join("state/ctl.old")).unwrap();
    let e = Ctl::new(f.config()).run().unwrap_err();
    assert_eq!(e.code(), "start.no_release", "{e}");
    assert!(
        e.detail().contains("at least 7") && e.detail().contains("highest it offers is 3"),
        "{e}"
    );
    assert!(latch(&f).release.set.is_empty());
}

#[test]
fn an_ipv6_subnet_named_first_does_not_part_controller_and_proxy() {
    let f = Fakes::with_real_proxy("real-ipv6");
    f.w().ipv6_first = true;
    Ctl::new(f.config())
        .run()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let w = f.w();
    let id = &w.container("i3cm-basis-kernel").unwrap().id;
    let env = w.boxes[id].spec.env.clone().unwrap();
    assert!(
        env.iter().any(|e| e.starts_with("I3CM_SOLO_PEERS=10.89.")),
        "{env:?}"
    );
}

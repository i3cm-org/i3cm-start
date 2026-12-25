//! The controller's own calls `GET /i3cm/trust`, `POST /i3cm/host` and `POST /i3cm/release`.

mod common;

use common::*;
use serde_json::{json, Value};

fn get(socket: &std::path::Path, target: &str) -> (u16, Value) {
    let req = format!("GET {target} HTTP/1.1\r\nHost: x\r\n\r\n");
    let (s, b) = raw(socket, req.as_bytes());
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

#[test]
fn trust_state_has_only_versions_and_times() {
    let e = env("trust-state");
    let r = e.start();
    let (s, b) = get(&r.controller_socket, "/i3cm/trust");
    assert_eq!(s, 200, "{b}");
    assert_eq!(b["lists"]["org"]["rootVersion"], 1);
    assert_eq!(b["lists"]["org"]["targetsVersion"], 0);
    assert!(b["highestTime"].is_string());
    let (s, _) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/trust-update",
        &org_update(7, &org_files()),
    );
    assert_eq!(s, 200);
    let (_, b) = get(&r.controller_socket, "/i3cm/trust");
    let org = b["lists"]["org"].as_object().unwrap();
    let mut keys: Vec<&String> = org.keys().collect();
    keys.sort();
    assert_eq!(keys, ["rootVersion", "targetsExpires", "targetsVersion"]);
    assert_eq!(org["targetsVersion"], 7);
    assert!(!String::from_utf8(serde_json::to_vec(&b).unwrap())
        .unwrap()
        .contains("signatures"));
    // Only GET, no query, no body.
    assert_eq!(
        send(&r.controller_socket, "POST", "/i3cm/trust", b"").0,
        403
    );
    assert_eq!(get(&r.controller_socket, "/i3cm/trust?x=1").0, 403);
    // Never at the runtime.
    assert!(e.runtime.all().iter().all(|x| !x.path().contains("i3cm")));
}

#[test]
fn host_is_set_once() {
    let e = env("host");
    let r = e.start();
    for bad in [
        &br#"{"host":""}"#[..],
        br#"{"host":"a b"}"#,
        br#"{"host":"x","y":1}"#,
    ] {
        assert_ne!(send(&r.controller_socket, "POST", "/i3cm/host", bad).0, 200);
    }
    let (s, b) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/host",
        br#"{"host":"h-0a1b2c"}"#,
    );
    assert_eq!((s, b["host"].as_str()), (200, Some("h-0a1b2c")));
    assert_eq!(r.proxy.latch().host, "h-0a1b2c");
    let (s, b) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/host",
        br#"{"host":"other"}"#,
    );
    assert_eq!((s, b["code"].as_str()), (403, Some("host.set")));
    // New objects now need the label.
    let vol = |host: &str| {
        serde_json::to_vec(&json!({"Name": "i3cm_pgdata", "Labels": {
            "i3cm.instance": "i3cm", "i3cm.host": host, "i3cm.deployment": "basis"}}))
        .unwrap()
    };
    let create = |b: &[u8]| send(&r.controller_socket, "POST", "/v1.44/volumes/create", b).0;
    assert_eq!(create(&vol("")), 403);
    assert_eq!(create(&vol("h-0a1b2c")), 201);
    // Only reset-state clears it.
    assert_eq!(
        send(
            &r.admin_socket,
            "POST",
            "/admin/reset-state",
            br#"{"id":"abcdef12abcdef12abcdef12abcdef12"}"#
        )
        .0,
        200
    );
    assert_eq!(r.proxy.latch().host, "");
    let host = || {
        send(
            &r.controller_socket,
            "POST",
            "/i3cm/host",
            br#"{"host":"other"}"#,
        )
        .0
    };
    // In the window of the reset nothing is set; after its end, once.
    assert_eq!(host(), 409);
    assert_eq!(
        send(
            &r.admin_socket,
            "POST",
            "/admin/reset-done",
            br#"{"id":"abcdef12abcdef12abcdef12abcdef12"}"#
        )
        .0,
        200
    );
    assert_eq!(host(), 200);
}

#[test]
fn release_features_come_from_the_verified_target() {
    let e = env("release");
    let r = e.start();
    let rel = |set: &str| format!(r#"{{"set":"{set}"}}"#).into_bytes();
    let (s, b) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/release",
        &rel("2026.12"),
    );
    assert_eq!((s, b["code"].as_str()), (403, Some("release.unknown")));
    let mut files = org_files_for_releases();
    files.insert(
        "releases/2026.12.json".into(),
        release_file("2026.12", 5, &["cli-out", "events"], false),
    );
    files.insert(
        "releases/2026.11.json".into(),
        release_file("2026.11", 4, &["events"], false),
    );
    files.insert(
        "releases/2026.10.json".into(),
        release_file("2026.10", 6, &[], true),
    );
    assert_eq!(
        send(
            &r.controller_socket,
            "POST",
            "/i3cm/trust-update",
            &org_update(1, &files)
        )
        .0,
        200
    );
    let (s, b) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/release",
        &rel("2026.12"),
    );
    assert_eq!(s, 200, "{b}");
    assert_eq!(
        b,
        json!({"set": "2026.12", "serial": 5, "features": ["cli-out", "events"]})
    );
    assert_eq!(r.proxy.latch().release.serial, 5);
    // The choice carries the version per image, also in the state the controller reads.
    let (s, t) = send(&r.controller_socket, "GET", "/i3cm/trust", b"");
    assert_eq!(s, 200);
    assert_eq!(t["release"]["versions"]["kernel"], "1.0.0", "{t}");
    assert_eq!(
        r.proxy
            .latch()
            .release
            .versions
            .get("kernel")
            .map(String::as_str),
        Some("1.0.0")
    );
    // The serial never falls; a withdrawn release is refused.
    let (s, b) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/release",
        &rel("2026.11"),
    );
    assert_eq!((s, b["code"].as_str()), (403, Some("release.stale")));
    let (s, b) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/release",
        &rel("2026.10"),
    );
    assert_eq!((s, b["code"].as_str()), (403, Some("release.withdrawn")));
    // The controller cannot hand over features itself.
    let (s, _) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/release",
        br#"{"set":"2026.12","features":["ui-in-kernel"]}"#,
    );
    assert_eq!(s, 400);
    // A malformed release target fails the whole update.
    let mut bad = org_files();
    bad.insert("releases/2026.13.json".into(), b"{\"format\":2}".to_vec());
    let (s, b) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/trust-update",
        &org_update(2, &bad),
    );
    assert_eq!((s, b["code"].as_str()), (403, Some("trust.target_invalid")));
    // The list withdraws, then strikes the set of the choice: asking for it is decided at
    // the state, 200 with the choice and nothing changed.
    let mut withdrawn = files.clone();
    withdrawn.insert(
        "releases/2026.12.json".into(),
        release_file("2026.12", 7, &["cli-out", "events"], true),
    );
    let mut struck = files.clone();
    struck.remove("releases/2026.12.json");
    for (v, f) in [(2, withdrawn), (3, struck)] {
        let (s, b) = send(
            &r.controller_socket,
            "POST",
            "/i3cm/trust-update",
            &org_update(v, &f),
        );
        assert_eq!(s, 200, "{b}");
        let before = r.proxy.latch();
        let (s, b) = send(
            &r.controller_socket,
            "POST",
            "/i3cm/release",
            br#"{"set":"2026.12","keepPrevious":true}"#,
        );
        assert_eq!(s, 200, "{v}: {b}");
        assert_eq!(
            (b["set"].as_str(), b["serial"].as_u64()),
            (Some("2026.12"), Some(5))
        );
        assert_eq!(r.proxy.latch().release, before.release);
        assert_eq!(r.proxy.latch().previous_release, before.previous_release);
    }
}

#[test]
fn answers_are_streamed_unless_checked() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    static BIG: AtomicBool = AtomicBool::new(false);
    let big = 9 * 1024 * 1024;
    let handler: Handler = Arc::new(move |r: &Recorded| {
        if !BIG.load(Ordering::SeqCst) {
            return None;
        }
        match r.path() {
            "/v1.44/_ping" | "/v1.44/images/json" => Some((200, vec![b' '; big])),
            _ => None,
        }
    });
    let e = env_with("stream", Some(handler));
    let r = e.start();
    BIG.store(true, Ordering::SeqCst);
    // Not checked by the proxy: passed on, larger than the buffered limit.
    let req = b"GET /v1.44/_ping HTTP/1.1\r\nHost: x\r\n\r\n";
    let (s, b) = raw(&r.controller_socket, req);
    assert_eq!(s, 200);
    assert_eq!(b.len(), big);
    // A list the proxy filters: held in memory, so the limit applies.
    let req = b"GET /v1.44/images/json HTTP/1.1\r\nHost: x\r\n\r\n";
    let (s, _) = raw(&r.controller_socket, req);
    assert_eq!(s, 502);
    BIG.store(false, Ordering::SeqCst);
}

#[test]
fn releases_are_checked_against_the_state_they_come_with() {
    let e = env("releasecheck");
    let r = e.start();
    let update = |files: &Files| {
        send(
            &r.controller_socket,
            "POST",
            "/i3cm/trust-update",
            &org_update(1, files),
        )
    };
    // Two releases with the same serial: the whole update is refused.
    let mut files = org_files_for_releases();
    files.insert(
        "releases/2026.12.json".into(),
        release_file("2026.12", 5, &[], false),
    );
    files.insert(
        "releases/2026.11.json".into(),
        release_file("2026.11", 5, &[], false),
    );
    let (s, b) = update(&files);
    assert_eq!(
        (s, b["code"].as_str()),
        (403, Some("trust.target_invalid")),
        "{b}"
    );
    // A release whose image is not in the state is no release; the rest is taken over.
    let mut files = org_files();
    files.insert(
        "releases/2026.12.json".into(),
        release_file("2026.12", 5, &[], false),
    );
    let (s, b) = update(&files);
    assert_eq!(s, 200, "{b}");
    let (s, b) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/release",
        br#"{"set":"2026.12"}"#,
    );
    assert_eq!(
        (s, b["code"].as_str()),
        (403, Some("release.unknown")),
        "{b}"
    );
}

#[test]
fn the_choice_carries_its_images_and_the_previous_one() {
    let e = env("previous");
    let r = e.start();
    let choose = |body: &str| {
        send(
            &r.controller_socket,
            "POST",
            "/i3cm/release",
            body.as_bytes(),
        )
    };
    let mut files = org_files_for_releases();
    for (set, serial) in [("2026.10", 4), ("2026.11", 5), ("2026.12", 6)] {
        files.insert(
            format!("releases/{set}.json"),
            release_file(set, serial, &[], false),
        );
    }
    let update = |n: u64, files: &Files| {
        send(
            &r.controller_socket,
            "POST",
            "/i3cm/trust-update",
            &org_update(n, files),
        )
        .0
    };
    assert_eq!(update(1, &files), 200);
    assert_eq!(choose(r#"{"set":"2026.10"}"#).0, 200);
    let l = r.proxy.latch();
    assert_eq!(
        l.release.images["kernel"],
        format!("ghcr.io/i3cm-org/i3cm-base@sha256:{DIGEST}")
    );
    assert!(l.previous_release.is_none());
    // Before ready, with nothing of the instance created, a higher serial replaces the
    // choice; the displaced choice does not become the previous one (no container carried
    // it), with or without keepPrevious.
    assert_eq!(choose(r#"{"set":"2026.11"}"#).0, 200);
    assert!(r.proxy.latch().previous_release.is_none());
    assert_eq!(choose(r#"{"set":"2026.12","keepPrevious":true}"#).0, 200);
    let l = r.proxy.latch();
    assert_eq!(l.release.set, "2026.12");
    assert!(l.previous_release.is_none());
    // dropPrevious only together with the set chosen now.
    let (s, b) = choose(r#"{"set":"2026.11","dropPrevious":true}"#);
    assert_eq!(s, 403, "{b}");
    assert_eq!(choose(r#"{"set":"2026.12","dropPrevious":true}"#).0, 200);
    assert!(r.proxy.latch().previous_release.is_none());
    // The choice survives a later state that no longer names it.
    let mut later = org_files_for_releases();
    later.insert(
        "releases/2027.01.json".into(),
        release_file("2027.01", 6, &[], false),
    );
    assert_eq!(update(2, &later), 200);
    assert_eq!(r.proxy.latch().release.images.len(), 6);
    // Another set with the same serial: stale.
    let (s, b) = choose(r#"{"set":"2027.01"}"#);
    assert_eq!((s, b["code"].as_str()), (403, Some("release.stale")), "{b}");
}

#[test]
fn after_ready_another_release_needs_an_approval() {
    let e = env("release-ready");
    let r = e.start();
    let choose = |body: &str| {
        send(
            &r.controller_socket,
            "POST",
            "/i3cm/release",
            body.as_bytes(),
        )
    };
    let mut files = org_files_for_releases();
    for (set, serial) in [("2026.10", 4), ("2026.11", 5)] {
        files.insert(
            format!("releases/{set}.json"),
            release_file(set, serial, &[], false),
        );
    }
    let (s, b) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/trust-update",
        &org_update(1, &files),
    );
    assert_eq!(s, 200, "{b}");
    assert_eq!(choose(r#"{"set":"2026.10"}"#).0, 200);
    let (s, b) = send(&r.controller_socket, "POST", "/i3cm/ready", b"");
    assert_eq!(s, 200, "{b}");
    // The same set again: allowed (a restart chooses it anew).
    assert_eq!(choose(r#"{"set":"2026.10"}"#).0, 200);
    // Another set after "ready": refused, nothing changed.
    let (s, b) = choose(r#"{"set":"2026.11"}"#);
    assert_eq!(
        (s, b["code"].as_str()),
        (403, Some("release.not_approved")),
        "{b}"
    );
    let l = r.proxy.latch();
    assert_eq!(l.release.set, "2026.10");
    assert!(l.previous_release.is_none());
}

#[test]
fn the_versions_of_one_list_are_forgotten_by_the_admin_call() {
    let e = env("forget-versions");
    let r = e.start();
    let update = |n: u64| {
        send(
            &r.controller_socket,
            "POST",
            "/i3cm/trust-update",
            &org_update(n, &org_files()),
        )
    };
    assert_eq!(update(7).0, 200);
    // A lower version is stale before the call.
    let (s, b) = update(3);
    assert_ne!(s, 200, "{b}");
    let forget = |list: &str| {
        let body = serde_json::to_vec(&json!({ "list": list })).unwrap();
        send(
            &r.admin_socket,
            "POST",
            "/admin/forget-list-versions",
            &body,
        )
    };
    // Only the admin socket knows the call.
    let body = serde_json::to_vec(&json!({"list": "org"})).unwrap();
    assert_ne!(
        send(
            &r.controller_socket,
            "POST",
            "/admin/forget-list-versions",
            &body
        )
        .0,
        200
    );
    assert_eq!(
        get(&r.controller_socket, "/i3cm/trust").1["lists"]["org"]["targetsVersion"],
        7
    );
    // A list the proxy does not know.
    let (s, b) = forget("nope");
    assert_eq!(
        (s, b["code"].as_str()),
        (403, Some("trust.unknown_list")),
        "{b}"
    );
    let (s, b) = forget("org");
    assert_eq!(s, 200, "{b}");
    assert_eq!(b["targetsVersion"], 0);
    let (_, t) = get(&r.controller_socket, "/i3cm/trust");
    assert_eq!(t["lists"]["org"]["targetsVersion"], 0);
    assert_eq!(t["lists"]["org"]["rootVersion"], 1, "the root stays");
    // Kept across a restart of the proxy.
    drop(r);
    let p = proxyd::Proxy::open(e.config(true)).unwrap();
    assert_eq!(p.latch().targets_version["org"], 0);
    drop(p);
    // The lower version is taken now.
    let r = e.start();
    let (s, b) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/trust-update",
        &org_update(3, &org_files()),
    );
    assert_eq!(s, 200, "{b}");
}

#[test]
fn the_choice_of_a_release_before_and_after_ready() {
    let e = env("release-rules");
    let r = e.start();
    let choose = |body: &str| {
        send(
            &r.controller_socket,
            "POST",
            "/i3cm/release",
            body.as_bytes(),
        )
    };
    let update = |n: u64, rels: &[(&str, u64)], f: &dyn Fn(&mut Value)| {
        let mut files = org_files_for_releases();
        let runner = "ghcr.io/i3cm-org/i3cm-runner";
        files.insert(
            format!("images/{runner}/1.0.1.json"),
            trustcheck::testing::image_file(runner, "1.0.1", &"3".repeat(64), &["runner"], "own"),
        );
        for (set, serial) in rels {
            let mut v: Value =
                serde_json::from_slice(&release_file(set, *serial, &[], false)).unwrap();
            f(&mut v);
            files.insert(
                format!("releases/{set}.json"),
                serde_json::to_vec(&v).unwrap(),
            );
        }
        let (s, b) = send(
            &r.controller_socket,
            "POST",
            "/i3cm/trust-update",
            &org_update(n, &files),
        );
        assert_eq!(s, 200, "{b}");
    };
    let same = |_: &mut Value| {};
    update(1, &[("2026.10", 4), ("2026.11", 9)], &same);
    // No choice yet: the trust state names none; the first choice passes without approval.
    let (_, t) = get(&r.controller_socket, "/i3cm/trust");
    assert!(
        t["release"].is_null() && t["previousRelease"].is_null(),
        "{t}"
    );
    assert_eq!(choose(r#"{"set":"2026.10"}"#).0, 200);
    // Both switches together: refused.
    let (s, b) = choose(r#"{"set":"2026.10","keepPrevious":true,"dropPrevious":true}"#);
    assert_eq!((s, b["code"].as_str()), (400, Some("body.invalid")), "{b}");
    // Before ready, with nothing created, a higher serial is taken; the choice so far does
    // not become the previous one.
    update(2, &[("2026.10", 6), ("2026.11", 9)], &same);
    assert_eq!(choose(r#"{"set":"2026.10","keepPrevious":true}"#).0, 200);
    let (_, t) = get(&r.controller_socket, "/i3cm/trust");
    let brief = |v: &Value| json!({"set": v["set"], "serial": v["serial"]});
    assert_eq!(brief(&t["release"]), json!({"set": "2026.10", "serial": 6}));
    assert!(t["previousRelease"].is_null(), "{t}");
    assert!(t["release"]["images"]["kernel"].is_string(), "{t}");
    assert_eq!(
        send(&r.controller_socket, "POST", "/i3cm/ready", b"").0,
        200
    );
    // The same serial with other images in the table: accepted, nothing written.
    let before = r.proxy.latch();
    update(3, &[("2026.10", 6), ("2026.11", 9)], &|v| {
        v["images"]["runner"]["version"] = json!("1.0.1");
    });
    assert_eq!(choose(r#"{"set":"2026.10"}"#).0, 200);
    let l = r.proxy.latch();
    assert_eq!(
        (&l.release, &l.previous_release),
        (&before.release, &before.previous_release)
    );
    // dropPrevious with another set: refused; with the existing choice: no approval needed.
    let (s, b) = choose(r#"{"set":"2026.11","dropPrevious":true}"#);
    assert_eq!(
        (s, b["code"].as_str()),
        (403, Some("release.drop_other")),
        "{b}"
    );
    assert_eq!(choose(r#"{"set":"2026.10","dropPrevious":true}"#).0, 200);
    assert!(r.proxy.latch().previous_release.is_none());
    // After ready: the same set with a higher serial, and another set, need an approval.
    update(4, &[("2026.10", 7), ("2026.11", 9)], &same);
    for body in [r#"{"set":"2026.10"}"#, r#"{"set":"2026.11"}"#] {
        let (s, b) = choose(body);
        assert_eq!(
            (s, b["code"].as_str()),
            (403, Some("release.not_approved")),
            "{body}: {b}"
        );
    }
    let l = r.proxy.latch();
    assert_eq!((l.release.set.as_str(), l.release.serial), ("2026.10", 6));
    assert!(l.previous_release.is_none());
    // dropPrevious with the existing choice is decided at the state: raised, withdrawn or
    // struck by the list, the answer is 200 with the choice.
    for (n, rels, withdrawn) in [
        (5, &[("2026.10", 8), ("2026.11", 9)][..], false),
        (6, &[("2026.10", 8), ("2026.11", 9)][..], true),
        (7, &[("2026.11", 9)][..], false),
    ] {
        update(n, rels, &|v| {
            if v["set"] == "2026.10" {
                v["withdrawn"] = json!(withdrawn);
            }
        });
        let (s, b) = choose(r#"{"set":"2026.10","dropPrevious":true}"#);
        assert_eq!(s, 200, "{n}: {b}");
        assert_eq!(
            (b["set"].as_str(), b["serial"].as_u64()),
            (Some("2026.10"), Some(6))
        );
    }
}

#[test]
fn the_first_choice_after_ready_is_only_the_release_for_the_own_version() {
    let e = env("release-first");
    let r = e.start();
    let mut files = org_files_for_releases();
    for (set, serial, min, max) in [
        ("2026.10", 4, "0.1.0", "0.9.0"),
        // The highest serial does not admit this version.
        ("2026.12", 9, "9.0.0", "9.9.9"),
    ] {
        let mut v: Value = serde_json::from_slice(&release_file(set, serial, &[], false)).unwrap();
        v["start"] = json!({"min": min, "max": max});
        files.insert(
            format!("releases/{set}.json"),
            serde_json::to_vec(&v).unwrap(),
        );
    }
    let (s, b) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/trust-update",
        &org_update(1, &files),
    );
    assert_eq!(s, 200, "{b}");
    assert_eq!(
        send(&r.controller_socket, "POST", "/i3cm/ready", b"").0,
        200
    );
    let choose = |set: &str| {
        send(
            &r.controller_socket,
            "POST",
            "/i3cm/release",
            format!(r#"{{"set":"{set}"}}"#).as_bytes(),
        )
    };
    let (s, b) = choose("2026.12");
    assert_eq!(
        (s, b["code"].as_str()),
        (403, Some("release.not_approved")),
        "{b}"
    );
    let (s, b) = choose("2026.10");
    assert_eq!(s, 200, "{b}");
}

/// A state of an earlier build: the choice without the version per image. Asking for the
/// existing choice fills it, only while the list names the same set, serial and digests.
#[test]
fn versions_of_a_choice_from_an_earlier_build_are_filled_from_the_same_release() {
    let e = env("versions-fill");
    let r = e.start();
    let mut files = org_files_for_releases();
    files.insert(
        "releases/2026.12.json".into(),
        release_file("2026.12", 5, &[], false),
    );
    let update = |r: &proxyd::Running, v: u64, f: &Files| {
        let (s, b) = send(
            &r.controller_socket,
            "POST",
            "/i3cm/trust-update",
            &org_update(v, f),
        );
        assert_eq!(s, 200, "{b}");
    };
    let choose = |r: &proxyd::Running| {
        let (s, b) = send(
            &r.controller_socket,
            "POST",
            "/i3cm/release",
            br#"{"set":"2026.12"}"#,
        );
        assert_eq!(s, 200, "{b}");
    };
    update(&r, 1, &files);
    choose(&r);
    assert!(!r.proxy.latch().release.versions.is_empty());
    drop(r);
    // Rewrite the state as an earlier build left it: no versions.
    let strip = || {
        let mut latch: proxyd::store::Latch = proxyd::store::read(&e.state, "latch.json", uid())
            .unwrap()
            .unwrap();
        latch.release.versions.clear();
        proxyd::store::write(&e.state, "latch.json", &latch).unwrap();
    };
    strip();
    let run = |n: &str| {
        let dir = e.run.join(n);
        std::fs::create_dir(&dir).unwrap();
        let mut cfg = e.config(true);
        cfg.run_dir = dir;
        proxyd::start(cfg).unwrap()
    };
    let r = run("second");
    assert!(r.proxy.latch().release.versions.is_empty());
    let (_, t) = send(&r.controller_socket, "GET", "/i3cm/trust", b"");
    assert!(
        t["release"]["versions"]
            .as_object()
            .is_none_or(|o| o.is_empty()),
        "{t}"
    );
    // The same set, serial and digests: filled, nothing else changes.
    let before = r.proxy.latch().release;
    choose(&r);
    let after = r.proxy.latch().release;
    assert_eq!(
        after.versions.get("kernel").map(String::as_str),
        Some("1.0.0")
    );
    assert_eq!(
        (after.set.as_str(), after.serial, &after.images),
        (before.set.as_str(), before.serial, &before.images)
    );
    let (_, t) = send(&r.controller_socket, "GET", "/i3cm/trust", b"");
    assert_eq!(t["release"]["versions"]["kernel"], "1.0.0", "{t}");
    drop(r);
    // The list names the set with the same serial but another kernel digest: not filled.
    strip();
    let r = run("third");
    let mut other = files.clone();
    let kernel = other
        .keys()
        .find(|k| k.starts_with("images/ghcr.io/i3cm-org/i3cm-base/"))
        .cloned()
        .unwrap();
    other.insert(
        kernel.clone(),
        trustcheck::testing::image_file(
            "ghcr.io/i3cm-org/i3cm-base",
            "1.0.0",
            &"9".repeat(64),
            &["kernel", "kernel-cli", "pkg"],
            "own",
        ),
    );
    update(&r, 2, &other);
    choose(&r);
    assert!(r.proxy.latch().release.versions.is_empty());
}

// ------------------------------------------------------------ GET /i3cm/runtime-distribution

fn recording(name: &str) -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../policy/tests/fixtures/runtime")
        .join(name);
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

/// A fake runtime that answers `/version` as `version` and `GET /v1.44/libpod/info` with
/// `libpod`; the path without the prefix answers 404, as on Podman.
fn distribution_env(tag: &str, version: Value, libpod: (u16, Vec<u8>)) -> Env {
    let handler: Handler = std::sync::Arc::new(move |r: &Recorded| match r.path() {
        "/v1.44/version" => Some((200, serde_json::to_vec(&version).unwrap())),
        "/v1.44/libpod/info" => Some(libpod.clone()),
        "/libpod/info" => Some((404, b"{}".to_vec())),
        _ => None,
    });
    env_with(tag, Some(handler))
}

fn libpod_reads(e: &Env) -> Vec<String> {
    e.runtime
        .all()
        .iter()
        .filter(|r| r.target.contains("libpod"))
        .map(|r| format!("{} {}", r.method, r.target))
        .collect()
}

#[test]
fn the_distribution_of_a_podman_machine_is_read_once_per_probe() {
    let f = recording("podman-machine-rootful-macos.json");
    let e = distribution_env(
        "distribution",
        f["version"].clone(),
        (200, serde_json::to_vec(&f["libpod_info"]).unwrap()),
    );
    let mut cfg = e.config(true);
    cfg.probe_ttl = std::time::Duration::from_millis(400);
    let r = proxyd::start(cfg).unwrap();
    let (s, v) = get(&r.controller_socket, "/i3cm/runtime-distribution");
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        v,
        json!({"distribution": "fedora", "variant": "podman-machine-os"})
    );
    // Within the life of the probe the runtime is not asked again.
    assert_eq!(
        get(&r.controller_socket, "/i3cm/runtime-distribution").0,
        200
    );
    assert_eq!(libpod_reads(&e), vec!["GET /v1.44/libpod/info"]);
    // After the probe expired, it is.
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert_eq!(
        get(&r.controller_socket, "/i3cm/runtime-distribution").0,
        200
    );
    assert_eq!(
        libpod_reads(&e),
        vec!["GET /v1.44/libpod/info", "GET /v1.44/libpod/info"]
    );
    // The libpod API stays closed to the controller, with and without the prefix.
    for t in ["/v1.44/libpod/info", "/libpod/info"] {
        let (s, v) = get(&r.controller_socket, t);
        assert_eq!((s, v["code"].as_str()), (403, Some("path.libpod")), "{t}");
    }
    assert_eq!(libpod_reads(&e).len(), 2);
    // Only GET, without query or body; not at the admin socket.
    let (s, v) = get(&r.controller_socket, "/i3cm/runtime-distribution?x=1");
    assert_eq!((s, v["code"].as_str()), (403, Some("endpoint.not_allowed")));
    let (s, _) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/runtime-distribution",
        b"",
    );
    assert_eq!(s, 403);
    let (s, v) = get(&r.admin_socket, "/i3cm/runtime-distribution");
    assert_eq!(
        (s, v["code"].as_str()),
        (403, Some("endpoint.not_allowed")),
        "{v}"
    );
    assert_eq!(libpod_reads(&e).len(), 2);
}

#[test]
fn a_fresh_info_drops_the_held_distribution() {
    // The controller judges the class from `/info` and the distribution of the same moment:
    // each `GET /info` it reads drops what the proxy held.
    let f = recording("podman-machine-rootful-macos.json");
    let e = distribution_env(
        "distribution-info",
        f["version"].clone(),
        (200, serde_json::to_vec(&f["libpod_info"]).unwrap()),
    );
    let r = e.start();
    let ok = |r: &proxyd::Running| {
        let (s, v) = get(&r.controller_socket, "/i3cm/runtime-distribution");
        assert_eq!(s, 200, "{v}");
    };
    ok(&r);
    ok(&r);
    assert_eq!(libpod_reads(&e).len(), 1);
    assert_eq!(get(&r.controller_socket, "/v1.44/info").0, 200);
    ok(&r);
    assert_eq!(libpod_reads(&e).len(), 2);
    ok(&r);
    assert_eq!(libpod_reads(&e).len(), 2);
}

#[test]
fn docker_desktop_gets_no_tool_container() {
    // The proxy's own probe of a recorded Docker Desktop: Docker, no UID block per
    // deployment, so the role `tool` is refused before anything else about the container.
    let f = recording("docker-desktop-macos.json");
    let (version, info) = (f["version"].clone(), f["info"].clone());
    let handler: Handler = std::sync::Arc::new(move |r: &Recorded| match r.path() {
        "/v1.44/version" => Some((200, serde_json::to_vec(&version).unwrap())),
        "/v1.44/info" => Some((200, serde_json::to_vec(&info).unwrap())),
        _ => None,
    });
    let e = env_with("desktop-tool", Some(handler));
    let mut cfg = e.config(true);
    cfg.block_limit = None;
    let r = proxyd::start(cfg).unwrap();
    let body = json!({
        "Image": format!("ghcr.io/i3cm-org/tool@sha256:{}", "3".repeat(64)),
        "User": "10000:10000",
        "Labels": {
            "i3cm.instance": "i3cm", "i3cm.host": "", "i3cm.deployment": "d0000000001",
            "i3cm.role": "tool", "i3cm.spec": "a".repeat(64), "i3cm.block": "2"
        },
        "HostConfig": {
            "ReadonlyRootfs": true, "CapDrop": ["ALL"],
            "SecurityOpt": ["no-new-privileges"], "LogConfig": {"Type": "json-file"},
            "Memory": 268435456, "MemorySwap": 268435456, "NanoCpus": 500000000,
            "PidsLimit": 128, "Ulimits": [{"Name": "nofile", "Soft": 1024, "Hard": 1024}]
        }
    });
    let (s, v) = send(
        &r.controller_socket,
        "POST",
        "/v1.44/containers/create?name=i3cm-d0000000001-tool",
        &serde_json::to_vec(&body).unwrap(),
    );
    assert_eq!(
        (s, v["code"].as_str()),
        (403, Some("role.no_isolation")),
        "{v}"
    );
    assert!(
        e.runtime.all().iter().all(|r| r.method == "GET"),
        "{:?}",
        e.runtime.all()
    );
}

#[test]
fn on_docker_the_distribution_is_refused_without_asking_the_runtime() {
    let f = recording("docker-desktop-macos.json");
    let e = distribution_env(
        "distribution-docker",
        f["version"].clone(),
        (
            200,
            serde_json::to_vec(&recording("podman-machine-rootful-macos.json")["libpod_info"])
                .unwrap(),
        ),
    );
    let r = e.start();
    let (s, v) = get(&r.controller_socket, "/i3cm/runtime-distribution");
    assert_eq!((s, v["code"].as_str()), (409, Some("runtime.not_podman")));
    assert!(libpod_reads(&e).is_empty(), "{:?}", libpod_reads(&e));
}

#[test]
fn an_unreadable_distribution_is_502_and_not_held() {
    let podman = recording("podman-machine-rootful-macos.json")["version"].clone();
    let big = {
        let mut v = recording("podman-machine-rootful-macos.json")["libpod_info"].clone();
        v["host"]["padding"] = json!("x".repeat(proxyd::runtime::MAX_BUFFERED + 1));
        serde_json::to_vec(&v).unwrap()
    };
    for (what, answer) in [
        (
            "variant as a number",
            (
                200,
                br#"{"host":{"distribution":{"distribution":"fedora","variant":44}}}"#.to_vec(),
            ),
        ),
        (
            "distribution as null",
            (
                200,
                br#"{"host":{"distribution":{"distribution":null}}}"#.to_vec(),
            ),
        ),
        ("no host.distribution", (200, br#"{"host":{}}"#.to_vec())),
        ("not JSON", (200, b"fedora".to_vec())),
        ("no answer", (500, b"{}".to_vec())),
        ("larger than the limit", (200, big)),
    ] {
        let e = distribution_env("distribution-bad", podman.clone(), answer);
        let r = e.start();
        for _ in 0..2 {
            let (s, v) = get(&r.controller_socket, "/i3cm/runtime-distribution");
            assert_eq!(
                (s, v["code"].as_str()),
                (502, Some("runtime.distribution_unreadable")),
                "{what}"
            );
        }
        assert_eq!(libpod_reads(&e).len(), 2, "{what}: a failure is not held");
        assert!(
            libpod_reads(&e)
                .iter()
                .all(|t| t == "GET /v1.44/libpod/info"),
            "{what}"
        );
    }
}

/// The runtime goes away while the proxy still holds its probe: that is no word about the
/// distribution, so it must not read as a runtime with root on the host.
#[test]
fn a_runtime_that_is_gone_is_unavailable_and_not_unreadable() {
    let f = recording("podman-machine-rootful-macos.json");
    let e = distribution_env(
        "distribution-gone",
        f["version"].clone(),
        (500, b"{}".to_vec()),
    );
    let r = e.start();
    let ask = || {
        let (s, v) = get(&r.controller_socket, "/i3cm/runtime-distribution");
        (s, v["code"].as_str().unwrap_or("").to_string())
    };
    assert_eq!(ask(), (502, "runtime.distribution_unreadable".into()));
    std::fs::remove_file(&e.runtime.socket).unwrap();
    assert_eq!(ask(), (502, "runtime.unavailable".into()));
}

#[test]
fn the_distribution_is_answered_in_the_window_of_a_reset() {
    let f = recording("podman-machine-rootful-wsl.json");
    let e = distribution_env(
        "distribution-reset",
        f["version"].clone(),
        (200, serde_json::to_vec(&f["libpod_info"]).unwrap()),
    );
    let r = e.start();
    assert_eq!(
        send(
            &r.admin_socket,
            "POST",
            "/admin/reset-state",
            br#"{"id":"abcdef12abcdef12abcdef12abcdef12"}"#
        )
        .0,
        200
    );
    let (s, v) = get(&r.controller_socket, "/i3cm/runtime-distribution");
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["variant"], "podman-machine-os");
}

#[test]
fn podman_rootful_in_a_vm_gets_at_most_one_block() {
    for n in [
        "podman-machine-rootful-macos.json",
        "podman-machine-rootful-wsl.json",
    ] {
        let mut info = recording(n)["info"].clone();
        // Even an answer that named a subordinate range.
        info["host"] = json!({"idMappings": {"uidmap": [
            {"container_id": 1, "host_id": 100000, "size": 65536 * 8}]}});
        assert!(proxyd::block_limit_from_info(&info) <= 1, "{n}");
    }
}

/// Before ready, the rule that fixes the choice reads the runtime under the gate within its
/// deadline. A runtime that does not answer the lists of containers gives `502
/// runtime.unavailable` in time, never `release.fixed`, and the choice stays as it was. With
/// an empty choice the runtime is not asked at all: the first choice is taken.
#[test]
fn a_silent_runtime_gives_runtime_unavailable_and_never_release_fixed() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    let silent = std::sync::Arc::new(AtomicBool::new(false));
    let s2 = silent.clone();
    let handler: Handler = std::sync::Arc::new(move |r: &Recorded| {
        if r.method == "GET" && r.path() == "/v1.44/containers/json" && s2.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1500));
        }
        None
    });
    let e = env_with("release-silent", Some(handler));
    let mut cfg = e.config(true);
    let deadline = Duration::from_millis(300);
    cfg.gate_runtime_deadline = deadline;
    let r = proxyd::start(cfg).unwrap();
    let choose = |body: &str| {
        send(
            &r.controller_socket,
            "POST",
            "/i3cm/release",
            body.as_bytes(),
        )
    };
    let update = |n: u64, serial: u64| {
        let mut files = org_files_for_releases();
        files.insert(
            "releases/2026.10.json".into(),
            release_file("2026.10", serial, &[], false),
        );
        let (s, b) = send(
            &r.controller_socket,
            "POST",
            "/i3cm/trust-update",
            &org_update(n, &files),
        );
        assert_eq!(s, 200, "{b}");
    };
    update(1, 4);
    silent.store(true, Ordering::SeqCst);
    // Empty choice: taken without asking the runtime.
    let t = Instant::now();
    let (s, b) = choose(r#"{"set":"2026.10"}"#);
    assert_eq!(s, 200, "{b}");
    assert!(t.elapsed() < Duration::from_millis(1000));
    let (_, trust) = get(&r.controller_socket, "/i3cm/trust");
    assert_eq!(trust["release"]["serial"], json!(4), "{trust}");
    assert!(trust["previousRelease"].is_null(), "{trust}");
    // A higher serial before ready needs the view: the runtime stays silent.
    update(2, 6);
    let t = Instant::now();
    let (s, b) = choose(r#"{"set":"2026.10"}"#);
    let took = t.elapsed();
    assert_eq!(
        (s, b["code"].as_str()),
        (502, Some("runtime.unavailable")),
        "{b}"
    );
    assert!(took < deadline + Duration::from_millis(700), "{took:?}");
    let (_, trust) = get(&r.controller_socket, "/i3cm/trust");
    assert_eq!(trust["release"]["serial"], json!(4), "{trust}");
    assert!(trust["previousRelease"].is_null(), "{trust}");
    // Repeatable: with an answering runtime and nothing created, the higher serial is taken.
    silent.store(false, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(1600));
    let (s, b) = choose(r#"{"set":"2026.10"}"#);
    assert_eq!(s, 200, "{b}");
    let (_, trust) = get(&r.controller_socket, "/i3cm/trust");
    assert_eq!(trust["release"]["serial"], json!(6), "{trust}");
}

/// `hardened` is judged by the effect: the recordings of the own container under Podman
/// (`CapDrop` written out, `CapAdd` empty) and Docker (`CapDrop: ["ALL"]`) are both
/// hardened; each missing part of the hardening is not.
#[test]
fn hardened_is_judged_by_the_effect_not_by_the_spelling() {
    use proxyd::ctl::hardened;
    use proxyd::settings::ContainerSelf;
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/self");
    for file in ["podman-self.json", "docker-self.json"] {
        let rec: Value = serde_json::from_slice(&std::fs::read(dir.join(file)).unwrap()).unwrap();
        assert!(rec["source"].is_string(), "{file}");
        let me = &rec["inspect"];
        let c: ContainerSelf = serde_json::from_value(rec["container"].clone()).unwrap();
        assert!(hardened(me, Some(&c)), "{file}");
        let mut v = me.clone();
        v["HostConfig"]["ReadonlyRootfs"] = json!(false);
        assert!(!hardened(&v, Some(&c)), "{file}: ReadonlyRootfs false");
        let mut v = me.clone();
        v["HostConfig"]["Privileged"] = json!(true);
        assert!(!hardened(&v, Some(&c)), "{file}: Privileged");
        let off = ContainerSelf {
            no_new_privs: Some(false),
            ..c.clone()
        };
        assert!(!hardened(me, Some(&off)), "{file}: noNewPrivs false");
        let wide = ContainerSelf {
            cap_bnd: Some("00000000000000e0".into()),
            ..c.clone()
        };
        assert!(!hardened(me, Some(&wide)), "{file}: one more capability");
        for part in [
            ContainerSelf {
                no_new_privs: None,
                ..c.clone()
            },
            ContainerSelf {
                cap_bnd: None,
                ..c.clone()
            },
        ] {
            assert!(!hardened(me, Some(&part)), "{file}: {part:?}");
        }
        assert!(!hardened(me, None), "{file}: no container");
        // The spelling of the command plays no part.
        let mut v = me.clone();
        v["HostConfig"]["CapDrop"] = json!([]);
        v["HostConfig"]["CapAdd"] = json!(["NET_ADMIN"]);
        v["HostConfig"]["SecurityOpt"] = json!([]);
        assert!(hardened(&v, Some(&c)), "{file}: spelling");
    }
}

#[test]
fn the_subordinate_ids_are_two_numbers_and_only_of_podman() {
    let f = recording("podman-rootless-linux.json");
    let libpod = serde_json::to_vec(&f["libpod_info"]).unwrap();
    let ask = |tag: &str, version: Value, answer: (u16, Vec<u8>)| {
        let e = distribution_env(tag, version, answer);
        let r = proxyd::start(e.config(true)).unwrap();
        let (s, v) = get(&r.controller_socket, "/i3cm/runtime-ids");
        let before = libpod_reads(&e).len();
        for req in [
            "GET /i3cm/runtime-ids?x=1 HTTP/1.1\r\nHost: x\r\n\r\n",
            "POST /i3cm/runtime-ids HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
            "GET /i3cm/runtime-ids HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}",
        ] {
            assert_eq!(raw(&r.controller_socket, req.as_bytes()).0, 403, "{req}");
        }
        let (q, a) = get(&r.admin_socket, "/i3cm/runtime-ids");
        assert_eq!((q, a["code"].as_str()), (403, Some("endpoint.not_allowed")));
        assert_eq!(libpod_reads(&e).len(), before);
        (s, v, libpod_reads(&e).len())
    };
    let podman = f["version"].clone();
    let (s, v, _) = ask("ids", podman.clone(), (200, libpod));
    assert_eq!((s, v), (200, json!({"uids": 55000, "gids": 55000})));
    let (s, v, _) = ask("ids-none", podman, (200, b"{}".to_vec()));
    assert_eq!(
        (s, v["code"].as_str()),
        (502, Some("runtime.ids_unreadable"))
    );
    let docker = json!({"Version": "28.0.0", "ApiVersion": "1.48",
        "Components": [{"Name": "Engine", "Version": "28.0.0"}]});
    let (s, v, reads) = ask("ids-docker", docker, (200, b"{}".to_vec()));
    assert_eq!(
        (s, v["code"].as_str(), reads),
        (409, Some("runtime.not_podman"), 0)
    );
}

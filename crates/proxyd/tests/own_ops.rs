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
            br#"{"id":"abcdef12"}"#
        )
        .0,
        200
    );
    assert_eq!(r.proxy.latch().host, "");
    assert_eq!(
        send(
            &r.controller_socket,
            "POST",
            "/i3cm/host",
            br#"{"host":"other"}"#
        )
        .0,
        200
    );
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
    // A higher serial pushes the choice so far to the previous one.
    assert_eq!(choose(r#"{"set":"2026.11"}"#).0, 200);
    assert_eq!(r.proxy.latch().previous_release.unwrap().set, "2026.10");
    // keepPrevious: the previous stays, the displaced choice goes.
    assert_eq!(choose(r#"{"set":"2026.12","keepPrevious":true}"#).0, 200);
    let l = r.proxy.latch();
    assert_eq!(
        (
            l.release.set.as_str(),
            l.previous_release.unwrap().set.as_str()
        ),
        ("2026.12", "2026.10")
    );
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

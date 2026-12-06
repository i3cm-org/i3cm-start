//! The proxy against a fake runtime: only the rebuilt request reaches the runtime, denied
//! calls never do, transport limits apply before reading, and the trust files survive a
//! restart. All keys are test keys generated in the tests.

mod common;
use common::*;
use serde_json::{json, Value};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::Arc;

fn basis_labels() -> Value {
    json!({"i3cm.instance": "i3cm", "i3cm.host": "", "i3cm.deployment": "basis"})
}

#[test]
fn sockets_have_their_modes() {
    let e = env("modes");
    let r = e.start();
    let m = |p: &std::path::Path| std::fs::metadata(p).unwrap().mode() & 0o777;
    assert_eq!(m(&r.controller_socket), 0o660);
    assert_eq!(m(&r.admin_socket), 0o600);
    for f in ["trust.json", "latch.json"] {
        let md = std::fs::metadata(e.state.join(f)).unwrap();
        assert_eq!(md.mode() & 0o777, 0o600, "{f}");
        assert_eq!(md.uid(), uid());
    }
}

#[test]
fn state_dir_with_wrong_mode_stops_the_proxy() {
    let e = env("dirmode");
    std::fs::set_permissions(&e.state, std::fs::Permissions::from_mode(0o750)).unwrap();
    let err = proxyd::Proxy::open(e.config(true)).err().unwrap();
    assert_eq!(err.code, "state.bad_permissions");
}

#[test]
fn forwarded_body_is_the_rebuilt_one() {
    let e = env("rebuild");
    let r = e.start();
    // Extra whitespace, other key order and an empty option: the runtime gets the template.
    let sent = format!(
        "{{ \"Labels\": {}, \"DriverOpts\": {{}}, \"Name\": \"i3cm_pgdata\" }}",
        basis_labels()
    );
    let (status, _) = send(
        &r.controller_socket,
        "POST",
        "/v1.44/volumes/create",
        sent.as_bytes(),
    );
    assert_eq!(status, 201);
    let changes = e.runtime.changes();
    assert_eq!(changes.len(), 1, "{changes:?}");
    let got = &changes[0];
    assert_eq!(
        (got.method.as_str(), got.target.as_str()),
        ("POST", "/v1.44/volumes/create")
    );
    let expected = serde_json::to_vec(
        &json!({"Name": "i3cm_pgdata", "Driver": "local", "Labels": basis_labels()}),
    )
    .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&got.body).unwrap(),
        serde_json::from_slice::<Value>(&expected).unwrap()
    );
    assert_ne!(got.body, sent.as_bytes());
    // Only the proxy's own headers reach the runtime.
    let names: Vec<String> = got
        .headers
        .iter()
        .map(|(k, _)| k.to_ascii_lowercase())
        .collect();
    assert_eq!(
        names,
        [
            "host",
            "user-agent",
            "connection",
            "content-type",
            "content-length"
        ]
    );
}

#[test]
fn network_create_is_rebuilt() {
    let e = env("network");
    let r = e.start();
    let sent = serde_json::to_vec(
        &json!({"Name": "i3cm-db", "Internal": true, "CheckDuplicate": true, "Labels": basis_labels()}),
    )
    .unwrap();
    let (status, _) = send(
        &r.controller_socket,
        "POST",
        "/v1.44/networks/create",
        &sent,
    );
    assert_eq!(status, 201);
    let c = e.runtime.changes();
    assert_eq!(c.len(), 1);
    assert_eq!(
        serde_json::from_slice::<Value>(&c[0].body).unwrap(),
        json!({"Name": "i3cm-db", "Driver": "bridge", "Internal": true, "Labels": basis_labels()})
    );
}

#[test]
fn list_calls_get_the_filter_and_the_answer_is_filtered() {
    let e = env("list");
    *e.runtime.containers.lock().unwrap() = json!([
        {"Id": "a", "Names": ["/i3cm-db"], "Labels": {"i3cm.instance": "i3cm"}, "State": "running"},
        {"Id": "b", "Names": ["/other-db"], "Labels": {"i3cm.instance": "other"}, "State": "running"},
        {"Id": "c", "Names": ["/foreign"], "Labels": {}, "State": "running"}
    ]);
    let r = e.start();
    let foreign =
        "/v1.44/containers/json?filters=%7B%22label%22%3A%5B%22i3cm.instance%3Dother%22%5D%7D";
    let (status, body) = send(&r.controller_socket, "GET", foreign, b"");
    assert_eq!(status, 200);
    let ids: Vec<&str> = body
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["Id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["a"]);
    let forwarded: Vec<Recorded> = e
        .runtime
        .all()
        .into_iter()
        .filter(|x| x.target.starts_with("/v1.44/containers/json?filters"))
        .collect();
    assert_eq!(forwarded.len(), 1);
    assert!(
        !forwarded[0].target.contains("other"),
        "{}",
        forwarded[0].target
    );
    assert!(
        forwarded[0].target.contains("i3cm.instance%3Di3cm"),
        "{}",
        forwarded[0].target
    );
}

/// Calls from a taken-over controller (as far as they reach the proxy): all denied, none
/// reaches the runtime, each one logged.
#[test]
fn denied_calls_never_reach_the_runtime() {
    let e = env("deny");
    let r = e.start();
    let journald = serde_json::to_vec(&json!({
        "Image": "docker.io/library/postgres@sha256:2222222222222222222222222222222222222222222222222222222222222222",
        "HostConfig": {"LogConfig": {"Type": "journald"}}
    }))
    .unwrap();
    let cases: Vec<(&str, String, Vec<u8>)> = vec![
        ("POST", "/v1.44/networks/i3cm-ctl/connect".into(), br#"{"Container":"x"}"#.to_vec()),
        ("GET", "/v1.43/containers/json".into(), vec![]),
        ("GET", "/v1.44/containers/../../v1.44/info".into(), vec![]),
        ("GET", "/v1.44/containers/%2e%2e/json".into(), vec![]),
        ("GET", "/libpod/containers/json".into(), vec![]),
        ("POST", "/v1.44/images/create?fromImage=GHCR.IO/evil/x".into(), vec![]),
        ("POST", "/v1.44/images/create?fromImage=index.docker.io/library/postgres:17".into(), vec![]),
        ("POST", "/v1.44/containers/create?name=i3cm-db".into(), journald),
        ("DELETE", "/v1.44/images/postgres?force=1".into(), vec![]),
        ("DELETE", "/v1.44/images/docker.io/library/postgres".into(), vec![]),
        ("DELETE", "/v1.44/volumes/i3cm-backup-20261205T180000Z".into(), vec![]),
        ("GET", "/v1.44/containers/i3cm-start/json".into(), vec![]),
        ("GET", "/v1.44/containers/x/archive?path=%2F".into(), vec![]),
        ("POST", "/v1.44/volumes/create".into(), serde_json::to_vec(&json!({
            "Name": "other_pgdata", "Labels": basis_labels()})).unwrap()),
        ("POST", "/v1.44/volumes/create".into(), serde_json::to_vec(&json!({
            "Name": "i3cm_pgdata", "Driver": "local", "DriverOpts": {"type": "none", "device": "/", "o": "bind"},
            "Labels": basis_labels()})).unwrap()),
        ("POST", "/i3cm/take-file".into(), vec![]),
        ("POST", "/v1.44/i3cm/self-connect".into(), vec![]),
        ("POST", "/i3cm/trust-update".into(), b"{}".to_vec()),
    ];
    for (m, t, b) in &cases {
        let (status, body) = send(&r.controller_socket, m, t, b);
        assert!((400..500).contains(&status), "{m} {t}: {status} {body}");
    }
    assert!(e.runtime.changes().is_empty(), "{:?}", e.runtime.changes());
    let denies = e
        .log_lines()
        .into_iter()
        .filter(|l| l["verdict"] == "deny")
        .count();
    assert_eq!(denies, cases.len());
}

#[test]
fn foreign_headers_are_refused() {
    let e = env("headers");
    let r = e.start();
    for h in [
        "X-Registry-Auth: e30=",
        "Upgrade: tcp",
        "Transfer-Encoding: chunked",
    ] {
        let req = format!("GET /v1.44/containers/json HTTP/1.1\r\nHost: x\r\n{h}\r\n\r\n");
        let (status, _) = raw(&r.controller_socket, req.as_bytes());
        assert!((400..500).contains(&status), "{h}: {status}");
    }
    assert!(e.runtime.changes().is_empty());
}

#[test]
fn chunked_and_oversized_bodies_are_refused_before_reading() {
    let e = env("limits");
    let r = e.start();
    // Chunked: refused from the head alone.
    let req = b"POST /v1.44/volumes/create HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    assert_eq!(raw(&r.controller_socket, req).0, 411);
    // Oversized: a declared length above the limit is refused without sending the body.
    let req = format!(
        "POST /v1.44/volumes/create HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
        64 * 1024 + 1
    );
    assert_eq!(raw(&r.controller_socket, req.as_bytes()).0, 413);
    // trust-update: the limit is 16 MiB and Content-Length is required.
    let req = format!(
        "POST /i3cm/trust-update HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
        16 * 1024 * 1024 + 1
    );
    let (status, body) = raw(&r.controller_socket, req.as_bytes());
    assert_eq!(status, 413);
    assert!(String::from_utf8_lossy(&body).contains("trust.too_large"));
    let req = b"POST /i3cm/trust-update HTTP/1.1\r\nHost: x\r\n\r\n";
    assert_eq!(raw(&r.controller_socket, req).0, 411);
    // A body shorter than declared.
    let req = b"POST /v1.44/volumes/create HTTP/1.1\r\nHost: x\r\nContent-Length: 50\r\n\r\n{}";
    assert_eq!(raw(&r.controller_socket, req).0, 400);
    // Two Content-Length headers.
    let req =
        b"POST /v1.44/volumes/create HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}";
    assert_eq!(raw(&r.controller_socket, req).0, 400);
    // A huge head.
    let req = format!(
        "GET /v1.44/_ping HTTP/1.1\r\nA: {}\r\n\r\n",
        "x".repeat(20_000)
    );
    assert_eq!(raw(&r.controller_socket, req.as_bytes()).0, 431);
    // Garbage.
    assert_eq!(raw(&r.controller_socket, b"\x00\x01\x02\r\n\r\n").0, 400);
    assert!(e.runtime.all().is_empty(), "{:?}", e.runtime.all());
}

#[test]
fn trust_update_fills_tables_and_survives_a_restart() {
    let e = env("trust");
    let r = e.start();
    let (status, body) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/trust-update",
        &org_update(2, &org_files()),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["targetsVersion"], 2);
    assert_eq!(body["images"], 2);
    assert_eq!(body["packages"], r.proxy.latch().packages.len());
    // Nothing of a trust update reaches the runtime.
    assert!(e.runtime.changes().is_empty());
    let latch = r.proxy.latch();
    assert_eq!(latch.images.len(), 2);
    assert_eq!(latch.targets_version["org"], 2);
    assert_eq!(r.proxy.trust().lists["org"].targets_version, 2);

    // Restart: both files are read back and the tables count.
    let p = proxyd::Proxy::open(e.config(true)).unwrap();
    assert_eq!(p.latch().images, latch.images);
    assert_eq!(p.latch().packages, latch.packages);
    assert_eq!(p.trust().lists["org"].targets_version, 2);

    // An older targets version is refused after the restart.
    drop(r);
    let e2_run = e.run.join("second");
    std::fs::create_dir(&e2_run).unwrap();
    let mut cfg = e.config(true);
    cfg.run_dir = e2_run;
    let r2 = proxyd::start(cfg).unwrap();
    let (status, body) = send(
        &r2.controller_socket,
        "POST",
        "/i3cm/trust-update",
        &org_update(1, &org_files()),
    );
    assert_eq!(status, 403, "{body}");
}

#[test]
fn lost_trust_file_keeps_the_floor_from_the_latch() {
    let e = env("notrust");
    let r = e.start();
    let (status, _) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/trust-update",
        &org_update(3, &org_files()),
    );
    assert_eq!(status, 200);
    // trust.json lost: the built-in root, the targets version of the latch as floor, and
    // the tables stay; an older targets is refused.
    std::fs::remove_file(e.state.join("trust.json")).unwrap();
    drop(r);
    let mut cfg = e.config(true);
    cfg.run_dir = e.run.join("again");
    std::fs::create_dir(&cfg.run_dir).unwrap();
    let r2 = proxyd::start(cfg).unwrap();
    let p = &r2.proxy;
    assert_eq!(p.latch().images.len(), 2);
    assert_eq!(p.trust().lists["org"].targets_version, 3);
    assert_eq!(p.trust().lists["org"].root_version, 1);
    let (status, body) = send(
        &r2.controller_socket,
        "POST",
        "/i3cm/trust-update",
        &org_update(2, &org_files()),
    );
    assert_eq!(status, 403, "{body}");
    assert!(
        body["code"].as_str().unwrap().starts_with("trust."),
        "{body}"
    );
    // Both files lost: a first start.
    std::fs::remove_file(e.state.join("trust.json")).unwrap();
    std::fs::remove_file(e.state.join("latch.json")).unwrap();
    let p = proxyd::Proxy::open(e.config(true)).unwrap();
    assert_eq!(p.trust().lists["org"].targets_version, 0);
    assert!(p.latch().images.is_empty());
}

#[test]
fn damaged_files_stop_the_proxy() {
    let e = env("damaged");
    let r = e.start();
    let (status, _) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/trust-update",
        &org_update(1, &org_files()),
    );
    assert_eq!(status, 200);
    let latch = e.state.join("latch.json");
    let text = std::fs::read_to_string(&latch).unwrap();
    // Edited content with the old checksum.
    std::fs::write(
        &latch,
        text.replace("\"development\": true", "\"development\": false"),
    )
    .unwrap();
    assert_eq!(
        proxyd::Proxy::open(e.config(true)).err().unwrap().code,
        "state.bad_permissions"
    );
    // Right content, wrong mode.
    std::fs::write(&latch, &text).unwrap();
    std::fs::set_permissions(&latch, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        proxyd::Proxy::open(e.config(true)).err().unwrap().code,
        "state.bad_permissions"
    );
    std::fs::set_permissions(&latch, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(proxyd::Proxy::open(e.config(true)).is_ok());
    // Unknown format.
    let trust = e.state.join("trust.json");
    let t = std::fs::read_to_string(&trust).unwrap();
    std::fs::write(&trust, t.replacen("\"format\": 1", "\"format\": 2", 1)).unwrap();
    assert_eq!(
        proxyd::Proxy::open(e.config(true)).err().unwrap().code,
        "state.unknown_format"
    );
}

#[test]
fn concurrent_trust_updates_are_serialised() {
    let e = env("concurrent");
    let r = Arc::new(e.start());
    let mut threads = Vec::new();
    for v in 1..=8u64 {
        let r = r.clone();
        threads.push(std::thread::spawn(move || {
            let (status, body) = send(
                &r.controller_socket,
                "POST",
                "/i3cm/trust-update",
                &org_update(v, &org_files()),
            );
            (v, status, body)
        }));
    }
    let results: Vec<(u64, u16, Value)> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    // Whatever the order: version 8 always succeeds, the end state is version 8, and the
    // files read back.
    assert!(
        results.iter().any(|(v, s, _)| *v == 8 && *s == 200),
        "{results:?}"
    );
    for (_, s, b) in &results {
        assert!(*s == 200 || *s == 403, "{s} {b}");
    }
    assert_eq!(
        r.proxy.trust().lists["org"].targets_version,
        8,
        "{results:?}"
    );
    assert_eq!(r.proxy.latch().targets_version["org"], 8);
    let p = proxyd::Proxy::open(e.config(true)).unwrap();
    assert_eq!(p.trust().lists["org"].targets_version, 8);
}

#[test]
fn highest_time_is_refreshed_and_never_falls() {
    let e = env("time");
    proxyd::Proxy::open(e.config_at(true, NOW)).unwrap();
    let later = proxyd::Proxy::open(e.config_at(true, NOW + 7200)).unwrap();
    assert_eq!(
        later.trust().highest_time,
        proxyd::store::format_time(NOW + 7200)
    );
    // A clock set back does not lower it.
    let back = proxyd::Proxy::open(e.config_at(true, NOW - 86_400)).unwrap();
    assert_eq!(
        back.trust().highest_time,
        proxyd::store::format_time(NOW + 7200)
    );
    back.refresh_highest_time().unwrap();
    assert_eq!(
        back.trust().highest_time,
        proxyd::store::format_time(NOW + 7200)
    );
}

#[test]
fn ready_is_one_way_and_persons_only_before() {
    let e = env("ready");
    let r = e.start();
    let persons = br#"{"persons":[{"tenant":"ops","login":"admin"}]}"#;
    assert_eq!(
        send(&r.controller_socket, "POST", "/i3cm/persons", persons).0,
        200
    );
    assert_eq!(
        send(&r.controller_socket, "POST", "/i3cm/ready", b"").0,
        200
    );
    assert!(r.proxy.latch().ready);
    assert_eq!(
        send(&r.controller_socket, "POST", "/i3cm/persons", persons).0,
        403
    );
    // Only the admin socket goes back.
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
    assert!(!r.proxy.latch().ready);
    // Admin commands are not known at the controller socket.
    assert_eq!(
        send(
            &r.controller_socket,
            "POST",
            "/admin/reset-state",
            br#"{"id":"abcdef12abcdef12abcdef12abcdef12"}"#
        )
        .0,
        403
    );
    assert!(e.runtime.changes().is_empty());
    // reset-state also empties the persons; in its window nothing is set, after its end
    // (before "ready") the controller sets them again.
    assert!(r.proxy.latch().persons.is_empty());
    assert_eq!(
        send(&r.controller_socket, "POST", "/i3cm/persons", persons).0,
        409
    );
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
    assert_eq!(
        send(&r.controller_socket, "POST", "/i3cm/persons", persons).0,
        200
    );
    let p = proxyd::Proxy::open(e.config(true)).unwrap();
    assert_eq!(p.latch().persons.len(), 1);
}

#[test]
fn deployments_need_a_free_block() {
    let e = env("deploy");
    let r = e.start();
    let d = |id: &str, b: u32| serde_json::to_vec(&json!({"id": id, "block": b})).unwrap();
    assert_eq!(
        send(
            &r.controller_socket,
            "POST",
            "/i3cm/deployment",
            &d("d0000000001", 2)
        )
        .0,
        200
    );
    assert_eq!(
        send(
            &r.controller_socket,
            "POST",
            "/i3cm/deployment",
            &d("d0000000001", 2)
        )
        .0,
        200
    );
    assert_eq!(
        send(
            &r.controller_socket,
            "POST",
            "/i3cm/deployment",
            &d("d0000000002", 2)
        )
        .0,
        403
    );
    assert_eq!(
        send(
            &r.controller_socket,
            "POST",
            "/i3cm/deployment",
            &d("d0000000001", 3)
        )
        .0,
        403
    );
    assert_eq!(
        send(
            &r.controller_socket,
            "POST",
            "/i3cm/deployment",
            &d("d0000000003", 1)
        )
        .0,
        403
    );
    assert_eq!(
        send(
            &r.controller_socket,
            "POST",
            "/i3cm/deployment",
            &d("d0000000003", 17)
        )
        .0,
        403
    );
    assert!(e.runtime.changes().is_empty());
    // A volume of the deployment is allowed now, with the block label.
    let mut l = basis_labels();
    l["i3cm.deployment"] = json!("d0000000001");
    l["i3cm.block"] = json!("2");
    let v = serde_json::to_vec(&json!({"Name": "i3cm-d0000000001-data", "Labels": l})).unwrap();
    assert_eq!(
        send(&r.controller_socket, "POST", "/v1.44/volumes/create", &v).0,
        201
    );
}

#[test]
fn self_connect_is_built_by_the_proxy() {
    let e = env("self");
    let r = e.start();
    let (status, body) = send(&r.controller_socket, "POST", "/i3cm/self-connect", b"");
    assert_eq!(status, 200, "{body}");
    let c = e.runtime.changes();
    let connect: Vec<&Recorded> = c.iter().filter(|x| x.method == "POST").collect();
    assert_eq!(connect.len(), 1, "{c:?}");
    assert_eq!(connect[0].target, "/v1.44/networks/i3cm-ctl/connect");
    assert_eq!(
        serde_json::from_slice::<Value>(&connect[0].body).unwrap(),
        json!({"Container": OWN_ID})
    );
    // A body is refused.
    assert_eq!(
        send(&r.controller_socket, "POST", "/i3cm/self-connect", b"{}").0,
        403
    );
}

#[test]
fn the_own_image_is_read_by_the_proxy() {
    let image = format!("sha256:{}", "1".repeat(64));
    let digest = format!("sha256:{}", "2".repeat(64));
    let (i2, d2) = (image.clone(), digest.clone());
    let handler: Handler = Arc::new(move |r: &Recorded| {
        let j = |v: Value| serde_json::to_vec(&v).unwrap();
        if r.path() == format!("/v1.44/containers/{OWN_ID}/json") {
            return Some((
                200,
                j(json!({"Id": OWN_ID, "Image": i2,
                    "Mounts": [{"Type": "bind", "Destination": SOCKET_MOUNT}]})),
            ));
        }
        (r.path() == format!("/v1.44/images/{i2}/json")).then(|| {
            (
                200,
                j(json!({"Id": i2, "RepoDigests": [format!("ghcr.io/i3cm-org/i3cm-start@{d2}")]})),
            )
        })
    });
    let e = env_with("ownimage", Some(handler));
    let r = e.start();
    e.runtime.clear();
    let (status, body) = send(&r.controller_socket, "GET", "/i3cm/self", b"");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["imageId"], json!(image));
    assert_eq!(
        body["repoDigests"],
        json!([format!("ghcr.io/i3cm-org/i3cm-start@{digest}")])
    );
    // No list verified yet: not verifiable.
    assert_eq!(body["listed"], "unverifiable");
    assert!(e.runtime.all().iter().all(|x| x.method == "GET"));
    // The runtime is asked once per process of the proxy.
    let asked = e.runtime.all().len();
    let (status, again) = send(&r.controller_socket, "GET", "/i3cm/self", b"");
    assert_eq!((status, &again), (200, &body));
    assert_eq!(e.runtime.all().len(), asked);
    assert_eq!(send(&r.controller_socket, "POST", "/i3cm/self", b"").0, 403);
    assert_eq!(
        send(&r.controller_socket, "GET", "/i3cm/self?x=1", b"").0,
        403
    );
}

#[test]
fn self_connect_refuses_a_container_without_the_socket() {
    let handler: Handler = Arc::new(|r: &Recorded| {
        (r.path() == format!("/v1.44/containers/{OWN_ID}/json")).then(|| {
            (
                200,
                serde_json::to_vec(&json!({"Id": OWN_ID, "Mounts": []})).unwrap(),
            )
        })
    });
    let e = env_with("notself", Some(handler));
    let r = e.start();
    assert_eq!(
        send(&r.controller_socket, "POST", "/i3cm/self-connect", b"").0,
        403
    );
    // The error form of GET /i3cm/self carries ready and reset.
    let (status, me) = send(&r.controller_socket, "GET", "/i3cm/self", b"");
    assert_eq!((status, me["code"].as_str()), (403, Some("self.not_self")));
    assert_eq!(
        (&me["ready"], &me["reset"]),
        (&json!(false), &Value::Null),
        "{me}"
    );
    assert!(me["message"].is_string());
    assert!(e.runtime.changes().iter().all(|x| x.method == "GET"));
}

#[test]
fn admin_socket_commands() {
    let e = env("admin");
    let r = e.start();
    let dev = br#"{"file":"my-tool-0.1.0.tar.gz","sha256":"0000000000000000000000000000000000000000000000000000000000000000"}"#;
    let (s, b) = send(&r.admin_socket, "POST", "/admin/dev-install", dev);
    assert_eq!(s, 200, "{b}");
    assert_eq!(r.proxy.latch().dev_packages.len(), 1);
    let invite = br#"{"tenant":"main","login":"eve"}"#;
    assert_eq!(
        send(&r.admin_socket, "POST", "/admin/invite", invite).0,
        200
    );
    // Calls for commands not built yet are blocked, whatever the body.
    for call in ["persons", "mode", "release-approve", "rejoin"] {
        let (s, b) = send(&r.admin_socket, "POST", &format!("/admin/{call}"), b"{}");
        assert_eq!(
            (s, b["code"].as_str()),
            (403, Some("admin.not_built")),
            "{call}"
        );
    }
    assert_eq!(send(&r.admin_socket, "POST", "/admin/unknown", b"").0, 403);
    let (s, state) = send(&r.admin_socket, "GET", "/admin/state", b"");
    assert_eq!(s, 200);
    assert_eq!(state["mode"], json!(["solo"]));
    assert_eq!(state["port"], 8090);
    assert!(state.get("sha256").is_none());
    // reset-state empties the approvals.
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
    let l = r.proxy.latch();
    assert!(l.dev_packages.is_empty() && l.invite_once.is_empty() && l.persons.is_empty());
    // The proxy read the volumes itself; it changed nothing at the runtime.
    assert!(e.runtime.changes().is_empty());
    let admin_lines = String::from_utf8(e.log.lock().unwrap().clone()).unwrap();
    assert!(admin_lines.contains("proxy: admin dev-install"));
    assert!(admin_lines.contains("proxy: admin reset-state"));
}

#[test]
fn a_reset_has_an_id_a_snapshot_and_an_abort() {
    let e = env("reset-id");
    let r = e.start();
    let admin = |path: &str, body: &str| send(&r.admin_socket, "POST", path, body.as_bytes());
    let persons = br#"{"persons":[{"tenant":"main","login":"anna"}]}"#;
    assert_eq!(
        send(&r.controller_socket, "POST", "/i3cm/persons", persons).0,
        200
    );
    assert_eq!(
        send(
            &r.controller_socket,
            "POST",
            "/i3cm/host",
            br#"{"host":"h1"}"#
        )
        .0,
        200
    );
    assert_eq!(
        send(&r.controller_socket, "POST", "/i3cm/ready", b"").0,
        200
    );
    let version = r.proxy.latch().targets_version.clone();
    // Without an id, or with a malformed one: refused.
    assert_eq!(admin("/admin/reset-state", "").0, 400);
    assert_eq!(admin("/admin/reset-state", r#"{"id":"X"}"#).0, 400);
    assert_eq!(
        admin(
            "/admin/reset-state",
            r#"{"id":"abcdef12abcdef12abcdef12abcdef12"}"#
        )
        .0,
        200
    );
    let l = r.proxy.latch();
    assert!(!l.ready && l.persons.is_empty() && l.host.is_empty());
    assert_eq!(l.targets_version, version, "the versions of the lists stay");
    assert_eq!(
        l.reset.as_ref().unwrap().id,
        "abcdef12abcdef12abcdef12abcdef12"
    );
    // The same id again changes nothing; another one is refused.
    assert_eq!(
        admin(
            "/admin/reset-state",
            r#"{"id":"abcdef12abcdef12abcdef12abcdef12"}"#
        )
        .0,
        200
    );
    assert_eq!(
        admin(
            "/admin/reset-state",
            r#"{"id":"12345678123456781234567812345678"}"#
        )
        .0,
        409
    );
    assert_eq!(
        admin(
            "/admin/reset-abort",
            r#"{"id":"12345678123456781234567812345678"}"#
        )
        .0,
        409
    );
    // GET /i3cm/self names the id (the own container is not identified here).
    let (_, me) = send(&r.controller_socket, "GET", "/i3cm/self", b"");
    assert_eq!(
        (me["reset"].as_str(), me["ready"].as_bool()),
        (Some("abcdef12abcdef12abcdef12abcdef12"), Some(false))
    );
    // The abort restores the snapshot from before.
    assert_eq!(
        admin(
            "/admin/reset-abort",
            r#"{"id":"abcdef12abcdef12abcdef12abcdef12"}"#
        )
        .0,
        200
    );
    let l = r.proxy.latch();
    assert!(l.ready && l.reset.is_none() && l.host == "h1");
    assert_eq!(l.persons.len(), 1);
    assert_eq!(
        admin(
            "/admin/reset-abort",
            r#"{"id":"abcdef12abcdef12abcdef12abcdef12"}"#
        )
        .0,
        200
    );
    // reset-done ends it only with its id; "ready" never ends it (refused in the window).
    assert_eq!(
        admin(
            "/admin/reset-state",
            r#"{"id":"abcdef12abcdef12abcdef12abcdef12"}"#
        )
        .0,
        200
    );
    assert_eq!(
        admin(
            "/admin/reset-done",
            r#"{"id":"12345678123456781234567812345678"}"#
        )
        .0,
        200
    );
    assert!(r.proxy.latch().reset.is_some());
    assert_eq!(
        admin(
            "/admin/reset-done",
            r#"{"id":"abcdef12abcdef12abcdef12abcdef12"}"#
        )
        .0,
        200
    );
    assert!(r.proxy.latch().reset.is_none());
    assert_eq!(
        admin(
            "/admin/reset-state",
            r#"{"id":"abcdef34abcdef34abcdef34abcdef34"}"#
        )
        .0,
        200
    );
    let (s, b) = send(&r.controller_socket, "POST", "/i3cm/ready", b"");
    assert_eq!((s, b["code"].as_str()), (409, Some("reset.in_progress")));
    assert!(r.proxy.latch().reset.is_some());
}

#[test]
fn a_reset_is_refused_while_data_volumes_exist() {
    let handler: Handler = Arc::new(|r: &Recorded| match (r.method.as_str(), r.path()) {
        ("GET", "/v1.44/volumes") => Some((
            200,
            serde_json::to_vec(&json!({"Volumes": [{"Name": "i3cm_pgdata", "Labels": {
                "i3cm.instance": "i3cm", "i3cm.host": "", "i3cm.deployment": "basis"}}]}))
            .unwrap(),
        )),
        _ => None,
    });
    let e = env_with("reset-data", Some(handler));
    let r = proxyd::start(e.config(true)).unwrap();
    let (s, b) = send(
        &r.admin_socket,
        "POST",
        "/admin/reset-state",
        br#"{"id":"abcdef12abcdef12abcdef12abcdef12"}"#,
    );
    assert_eq!(
        (s, b["code"].as_str()),
        (403, Some("reset.data_present")),
        "{b}"
    );
    assert!(r.proxy.latch().reset.is_none());
}

#[test]
fn reset_done_checks_the_data_volumes_again() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let data = Arc::new(AtomicBool::new(false));
    let d2 = data.clone();
    let handler: Handler = Arc::new(move |r: &Recorded| match (r.method.as_str(), r.path()) {
        ("GET", "/v1.44/volumes") if d2.load(Ordering::SeqCst) => Some((
            200,
            serde_json::to_vec(&json!({"Volumes": [{"Name": "i3cm_pgdata", "Labels": {
                "i3cm.instance": "i3cm", "i3cm.host": "", "i3cm.deployment": "basis"}}]}))
            .unwrap(),
        )),
        _ => None,
    });
    let e = env_with("reset-done-data", Some(handler));
    let r = proxyd::start(e.config(true)).unwrap();
    let id = br#"{"id":"abcdef12abcdef12abcdef12abcdef12"}"#;
    assert_eq!(
        send(&r.admin_socket, "POST", "/admin/reset-state", id).0,
        200
    );
    // Data volumes were restored in the meantime: the reset stays open.
    data.store(true, Ordering::SeqCst);
    let (s, b) = send(&r.admin_socket, "POST", "/admin/reset-done", id);
    assert_eq!(
        (s, b["code"].as_str()),
        (403, Some("reset.data_present")),
        "{b}"
    );
    assert!(r.proxy.latch().reset.is_some());
    // --abort leads back.
    assert_eq!(
        send(&r.admin_socket, "POST", "/admin/reset-abort", id).0,
        200
    );
    assert!(r.proxy.latch().reset.is_none());
}

#[test]
fn dev_install_only_on_development_instances() {
    let e = env("nodev");
    let r = proxyd::start(e.config(false)).unwrap();
    let dev = br#"{"file":"my-tool-0.1.0.tar.gz","sha256":"0000000000000000000000000000000000000000000000000000000000000000"}"#;
    assert_eq!(
        send(&r.admin_socket, "POST", "/admin/dev-install", dev).0,
        403
    );
}

#[test]
fn log_lines_are_json_without_bodies() {
    let e = env("log");
    let r = e.start();
    let secret = "Abcdefghijklmnopqrstuvwxyz012345";
    let body =
        serde_json::to_vec(&json!({"Name": "i3cm_pgdata", "Labels": {"x": secret}})).unwrap();
    send(&r.controller_socket, "POST", "/v1.44/volumes/create", &body);
    send(
        &r.controller_socket,
        "GET",
        &format!("/v1.44/containers/json?x={secret}"),
        b"",
    );
    let text = String::from_utf8(e.log.lock().unwrap().clone()).unwrap();
    assert!(!text.contains(secret), "{text}");
    for l in e.log_lines() {
        for k in ["t", "socket", "method", "path", "verdict", "code", "status"] {
            assert!(l.get(k).is_some(), "{l}");
        }
    }
}

#[test]
fn runtime_down_is_a_bad_gateway() {
    let e = env("down");
    let r = e.start();
    std::fs::remove_file(&e.runtime.socket).unwrap();
    let (s, _) = send(&r.controller_socket, "GET", "/v1.44/containers/json", b"");
    assert_eq!(s, 502);
}

fn helper(id: &str, name: &str, deployment: &str, role: &str, block: u32) -> Value {
    json!({
        "Id": id, "Names": [format!("/{name}")], "State": "created",
        "Labels": {
            "i3cm.instance": "i3cm", "i3cm.host": "", "i3cm.deployment": deployment,
            "i3cm.role": role, "i3cm.spec": "a".repeat(64), "i3cm.block": block.to_string()
        }
    })
}

/// `trusted-keys` arrives empty; the proxy writes its content (X5: own content is refused).
#[test]
fn trusted_keys_are_written_by_the_proxy() {
    use policy::archive::build_archive;
    let e = env("keys");
    let pkg = format!("{:0>64}", 1);
    let secret = format!("{:0>64}", 2);
    *e.runtime.containers.lock().unwrap() = json!([
        helper(&pkg, "i3cm-basis-pkg-0a1b2c3d", "basis", "pkg", 0),
        helper(
            &secret,
            "i3cm-d0000000001-secret-0a1b2c3d",
            "d0000000001",
            "secret",
            2
        ),
    ]);
    let r = e.start();
    let empty = build_archive("trusted-keys", 0o444, 0, 0, b"");
    let t = "/v1.44/containers/i3cm-basis-pkg-0a1b2c3d/archive?path=/i3cm/pkg";
    let (s, b) = send(&r.controller_socket, "PUT", t, &empty);
    assert!((200..300).contains(&s), "{s} {b}");
    let empty = build_archive("trusted-keys", 0o444, 10001, 10001, b"");
    let t = "/v1.44/containers/i3cm-d0000000001-secret-0a1b2c3d/archive?path=/run/secrets";
    let (s, b) = send(&r.controller_socket, "PUT", t, &empty);
    assert!((200..300).contains(&s), "{s} {b}");
    let c = e.runtime.changes();
    assert_eq!(c.len(), 2, "{c:?}");
    let key = test_key(9).public_hex();
    // The kernel gets only keys of lists of one's own (none here); the drone gets all.
    assert_eq!(
        c[0].target,
        format!("/v1.44/containers/{pkg}/archive?path=%2Fi3cm%2Fpkg")
    );
    assert!(!String::from_utf8_lossy(&c[0].body).contains(&key));
    assert_eq!(
        c[1].target,
        format!("/v1.44/containers/{secret}/archive?path=%2Frun%2Fsecrets")
    );
    assert_eq!(
        c[1].body,
        build_archive(
            "trusted-keys",
            0o444,
            10001,
            10001,
            format!("# org\n{key}\n").as_bytes()
        )
    );
    // Own content is refused and does not reach the runtime.
    e.runtime.clear();
    let own = build_archive("trusted-keys", 0o444, 10001, 10001, b"evil key\n");
    assert_eq!(send(&r.controller_socket, "PUT", t, &own).0, 403);
    assert!(e.runtime.changes().is_empty());
}

#[test]
fn backup_volume_opens_and_persists() {
    use std::sync::atomic::{AtomicBool, Ordering};
    // The runtime knows a volume only after its create; with `foreign` it lacks the role.
    let created = Arc::new(AtomicBool::new(false));
    let foreign = Arc::new(AtomicBool::new(false));
    let (c2, f2) = (created.clone(), foreign.clone());
    let handler: Handler = Arc::new(move |r: &Recorded| {
        let j = |v: Value| serde_json::to_vec(&v).unwrap();
        match (r.method.as_str(), r.path()) {
            ("POST", "/v1.44/volumes/create") => {
                c2.store(true, Ordering::SeqCst);
                Some((201, j(json!({}))))
            }
            ("GET", p) if p.starts_with("/v1.44/volumes/i3cm-backup-") => {
                if !c2.load(Ordering::SeqCst) {
                    return Some((404, j(json!({"message": "no such volume"}))));
                }
                let mut labels = json!({"i3cm.instance": "i3cm", "i3cm.host": "",
                    "i3cm.deployment": "basis", "i3cm.role": "backup"});
                if f2.load(Ordering::SeqCst) {
                    labels.as_object_mut().unwrap().remove("i3cm.role");
                }
                Some((
                    200,
                    j(json!({"Name": p.trim_start_matches("/v1.44/volumes/"), "Labels": labels})),
                ))
            }
            _ => None,
        }
    });
    let e = env_with("backup", Some(handler));
    let r = proxyd::start(e.config(true)).unwrap();
    let create = |name: &str| {
        let v = serde_json::to_vec(&json!({"Name": name, "Labels": basis_labels()})).unwrap();
        send(&r.controller_socket, "POST", "/v1.44/volumes/create", &v)
    };
    let name = "i3cm-backup-20261205T180000Z";
    let (s, b) = create(name);
    assert_eq!(s, 201, "{b}");
    assert_eq!(r.proxy.latch().backup_open.as_deref(), Some(name));
    // The create carried the role label the proxy set itself.
    let sent = e
        .runtime
        .changes()
        .into_iter()
        .find(|c| c.path() == "/v1.44/volumes/create")
        .unwrap();
    let body: Value = serde_json::from_slice(&sent.body).unwrap();
    assert_eq!(body["Labels"]["i3cm.role"], "backup");
    let p = proxyd::Proxy::open(e.config(true)).unwrap();
    assert_eq!(p.latch().backup_open.as_deref(), Some(name));
    drop(p);
    // A second one while this is open: refused.
    created.store(false, Ordering::SeqCst);
    let (s, b) = create("i3cm-backup-20261205T180010Z");
    assert_eq!((s, b["code"].as_str()), (403, Some("backup.open")), "{b}");
    // Deleting the open volume the runtime does not know: 200 and the entry is cleared.
    let (s, b) = send(
        &r.controller_socket,
        "DELETE",
        &format!("/v1.44/volumes/{name}"),
        b"",
    );
    assert_eq!(s, 200, "{b}");
    assert!(r.proxy.latch().backup_open.is_none());
    // A time in the name more than 60 s ahead of the clock: refused, nothing opened.
    for far in [
        "i3cm-backup-20261205T180101Z",
        "i3cm-backup-99991231T235959Z",
    ] {
        let (s, b) = create(far);
        assert_eq!(
            (s, b["code"].as_str()),
            (403, Some("backup.name_invalid")),
            "{far}: {b}"
        );
        assert!(r.proxy.latch().backup_open.is_none());
    }
    assert!(e
        .runtime
        .changes()
        .iter()
        .all(|c| !c.path().contains("T180101Z") && !c.path().contains("99991231")));
    // A name the runtime knows: 409 backup.exists, no entry.
    created.store(true, Ordering::SeqCst);
    let (s, b) = create("i3cm-backup-20261205T180020Z");
    assert_eq!((s, b["code"].as_str()), (409, Some("backup.exists")), "{b}");
    assert!(r.proxy.latch().backup_open.is_none());
    // A created volume without the role label: the entry is taken back.
    created.store(false, Ordering::SeqCst);
    foreign.store(true, Ordering::SeqCst);
    let (s, b) = create("i3cm-backup-20261205T180030Z");
    assert_eq!(
        (s, b["code"].as_str()),
        (409, Some("state.foreign_container")),
        "{b}"
    );
    assert!(r.proxy.latch().backup_open.is_none());
    // A label of another role is refused before the runtime.
    let mut labels = basis_labels();
    labels["i3cm.role"] = json!("db");
    let v = serde_json::to_vec(&json!({"Name": "i3cm-backup-20261205T180040Z", "Labels": labels}))
        .unwrap();
    assert_eq!(
        send(&r.controller_socket, "POST", "/v1.44/volumes/create", &v).0,
        403
    );
}

/// take_file: the proxy creates its own helper, reads the one file, removes the helper,
/// removes the volume and creates it empty; a second call finds nothing.
#[test]
fn take_file_once() {
    use policy::archive::build_archive;
    use std::sync::atomic::{AtomicBool, Ordering};
    let taken = Arc::new(AtomicBool::new(false));
    let t2 = taken.clone();
    let handler: Handler = Arc::new(move |r: &Recorded| {
        let j = |v: Value| serde_json::to_vec(&v).unwrap();
        match (r.method.as_str(), r.path()) {
            ("GET", "/v1.44/volumes") => Some((
                200,
                j(json!({"Volumes": [{"Name": "i3cm-basis-out", "Labels": {
                    "i3cm.instance": "i3cm", "i3cm.host": "", "i3cm.deployment": "basis"}}]})),
            )),
            ("GET", "/v1.44/containers/i3cm-basis-take-file/archive") => {
                if t2.swap(true, Ordering::SeqCst) {
                    Some((200, vec![0u8; 1024]))
                } else {
                    Some((
                        200,
                        build_archive("result.json", 0o644, 10001, 10001, b"{\"ok\":true}"),
                    ))
                }
            }
            _ => None,
        }
    });
    let e = env_with("take", Some(handler));
    let r = proxyd::start(e.config(true)).unwrap();
    // Without the feature `cli-out` there is no result volume and no take_file.
    assert!(e.runtime.changes().is_empty());
    let (s, _) = send(&r.controller_socket, "POST", "/i3cm/take-file", b"");
    assert_eq!(s, 403);
    let mut files = org_files_for_releases();
    // The kernel image of the release first without the role of the helper.
    files.insert(
        "images/ghcr.io/i3cm-org/i3cm-base/1.0.0.json".into(),
        trustcheck::testing::image_file(
            "ghcr.io/i3cm-org/i3cm-base",
            "1.0.0",
            DIGEST,
            &["kernel"],
            "own",
        ),
    );
    files.insert(
        "releases/2026.12.json".into(),
        release_file("2026.12", 1, &["cli-out"], false),
    );
    let (s, b) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/trust-update",
        &org_update(1, &files),
    );
    assert_eq!(s, 200, "{b}");
    e.runtime.clear();
    let (s, b) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/release",
        br#"{"set":"2026.12"}"#,
    );
    assert_eq!(s, 200, "{b}");
    assert_eq!(b["features"], json!(["cli-out"]));
    // The volume appears with the feature (no container carried it).
    let start: Vec<String> = e
        .runtime
        .changes()
        .iter()
        .map(|x| format!("{} {}", x.method, x.path()))
        .collect();
    assert_eq!(
        start,
        [
            "DELETE /v1.44/volumes/i3cm-basis-out",
            "POST /v1.44/volumes/create"
        ]
    );
    e.runtime.clear();
    // Without a released image for the helper: refused, nothing changed.
    let (s, b) = send(&r.controller_socket, "POST", "/i3cm/take-file", b"");
    assert_eq!((s, b["code"].as_str()), (503, Some("out.no_image")));
    assert!(e.runtime.changes().is_empty());
    files.insert(
        "images/ghcr.io/i3cm-org/i3cm-base/1.0.0.json".into(),
        trustcheck::testing::image_file(
            "ghcr.io/i3cm-org/i3cm-base",
            "1.0.0",
            DIGEST,
            &["kernel", "kernel-cli", "pkg"],
            "own",
        ),
    );
    let (s, b) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/trust-update",
        &org_update(2, &files),
    );
    assert_eq!(s, 200, "{b}");
    e.runtime.clear();
    let (s, body) = raw(
        &r.controller_socket,
        b"POST /i3cm/take-file HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(s, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(body, b"{\"ok\":true}");
    let steps: Vec<String> = e
        .runtime
        .changes()
        .iter()
        .map(|x| format!("{} {}", x.method, x.path()))
        .collect();
    assert_eq!(
        steps,
        [
            "DELETE /v1.44/containers/i3cm-basis-take-file",
            "POST /v1.44/containers/create",
            "GET /v1.44/containers/i3cm-basis-take-file/archive",
            "DELETE /v1.44/containers/i3cm-basis-take-file",
            "DELETE /v1.44/volumes/i3cm-basis-out",
            "POST /v1.44/volumes/create",
        ]
    );
    let create = &e.runtime.changes()[1];
    let v: Value = serde_json::from_slice(&create.body).unwrap();
    assert_eq!(v["HostConfig"]["Mounts"][0]["ReadOnly"], true);
    assert_eq!(v["HostConfig"]["NetworkMode"], "none");
    // A second time: the volume is empty.
    let (s, b) = send(&r.controller_socket, "POST", "/i3cm/take-file", b"");
    assert_eq!((s, b["code"].as_str()), (404, Some("out.empty")));
}

#[test]
fn take_file_refused_while_the_volume_is_carried() {
    let e = env("busy");
    let mut h = helper(
        &format!("{:0>64}", 7),
        "i3cm-basis-kernel-cli-0a1b2c3d",
        "basis",
        "kernel-cli",
        0,
    );
    h["Mounts"] = json!([{"Type": "volume", "Name": "i3cm-basis-out", "Destination": "/i3cm/out", "RW": true}]);
    *e.runtime.containers.lock().unwrap() = json!([h]);
    let handler_vol = json!({"Volumes": [{"Name": "i3cm-basis-out", "Labels": {
        "i3cm.instance": "i3cm", "i3cm.host": "", "i3cm.deployment": "basis"}}]});
    *e.runtime.volumes.lock().unwrap() = handler_vol;
    let r = proxyd::start(e.config(true)).unwrap();
    let mut files = org_files_for_releases();
    files.insert(
        "releases/2026.12.json".into(),
        release_file("2026.12", 1, &["cli-out"], false),
    );
    let upd = org_update(1, &files);
    assert_eq!(
        send(&r.controller_socket, "POST", "/i3cm/trust-update", &upd).0,
        200
    );
    let rel = br#"{"set":"2026.12"}"#;
    assert_eq!(
        send(&r.controller_socket, "POST", "/i3cm/release", rel).0,
        200
    );
    // Carried: not renewed.
    assert!(e.runtime.changes().is_empty());
    let (s, b) = send(&r.controller_socket, "POST", "/i3cm/take-file", b"");
    assert_eq!((s, b["code"].as_str()), (409, Some("out.busy")), "{b}");
    assert!(e.runtime.changes().is_empty());
    // The controller may neither create nor delete the result volume.
    let v =
        serde_json::to_vec(&json!({"Name": "i3cm-basis-out", "Labels": basis_labels()})).unwrap();
    assert_eq!(
        send(&r.controller_socket, "POST", "/v1.44/volumes/create", &v).0,
        403
    );
    assert_eq!(
        send(
            &r.controller_socket,
            "DELETE",
            "/v1.44/volumes/i3cm-basis-out",
            b""
        )
        .0,
        403
    );
    assert!(e.runtime.changes().is_empty());
}

#[test]
fn names_taken_by_foreign_objects_are_answered_by_the_proxy() {
    // A foreign volume and a foreign network under names of the instance, and a volume whose
    // name contains one of ours (the runtime's name filter would match it).
    let e = env("foreign");
    *e.runtime.volumes.lock().unwrap() = json!({"Volumes": [
        {"Name": "i3cm_pgdata", "Labels": {}},
        {"Name": "i3cm_modules-old", "Labels": {}}
    ]});
    let r = e.start();
    let vol =
        |name: &str| serde_json::to_vec(&json!({"Name": name, "Labels": basis_labels()})).unwrap();
    let (s, b) = send(
        &r.controller_socket,
        "POST",
        "/v1.44/volumes/create",
        &vol("i3cm_pgdata"),
    );
    assert_eq!(
        (s, b["code"].as_str()),
        (409, Some("state.foreign_container"))
    );
    assert!(
        e.runtime.changes().is_empty(),
        "nothing reached the runtime"
    );
    // Exact comparison: a similar name does not make ours foreign.
    let (s, _) = send(
        &r.controller_socket,
        "POST",
        "/v1.44/volumes/create",
        &vol("i3cm_modules"),
    );
    assert_eq!(s, 201);
}

#[test]
fn a_volume_returned_silently_without_the_label_is_foreign() {
    // The runtime answers the create with an existing volume that has no label (it was not in
    // the view yet: a race with a third party).
    let handler: Handler = Arc::new(|r: &Recorded| {
        (r.method == "GET" && r.path() == "/v1.44/volumes/i3cm_data")
            .then(|| (200, br#"{"Name":"i3cm_data","Labels":{}}"#.to_vec()))
    });
    let e = env_with("foreign-late", Some(handler));
    let r = e.start();
    let body = serde_json::to_vec(&json!({"Name": "i3cm_data", "Labels": basis_labels()})).unwrap();
    let (s, b) = send(&r.controller_socket, "POST", "/v1.44/volumes/create", &body);
    assert_eq!(
        (s, b["code"].as_str()),
        (409, Some("state.foreign_container"))
    );
    // Neither used nor deleted.
    assert!(e.runtime.changes().iter().all(|c| c.method != "DELETE"));
}

#[test]
fn inspect_of_networks_and_volumes_is_checked_and_filtered() {
    let handler: Handler = Arc::new(|r: &Recorded| match r.path() {
        "/v1.44/networks/i3cm-P-ctl" => Some((
            200,
            serde_json::to_vec(&json!({"Name": "i3cm-P-ctl", "Labels": basis_labels()})).unwrap(),
        )),
        "/v1.44/networks/other-net" => Some((
            200,
            serde_json::to_vec(&json!({"Name": "other-net", "Labels": {"i3cm.instance": "other"}}))
                .unwrap(),
        )),
        "/v1.44/volumes/i3cm_pgdata" => Some((
            200,
            serde_json::to_vec(&json!({"Name": "i3cm_pgdata", "Labels": basis_labels()})).unwrap(),
        )),
        "/v1.44/volumes/broken" => Some((200, b"not json".to_vec())),
        "/v1.44/info" => Some((200, b"{oops".to_vec())),
        _ => None,
    });
    let e = env_with("inspect", Some(handler));
    let r = e.start();
    let get = |t: &str| send(&r.controller_socket, "GET", t, b"");
    let (s, b) = get("/v1.44/networks/i3cm-P-ctl");
    assert_eq!((s, b["Name"].as_str()), (200, Some("i3cm-P-ctl")), "{b}");
    let (s, b) = get("/v1.44/volumes/i3cm_pgdata");
    assert_eq!(s, 200, "{b}");
    // Without the label of the instance: as if not there.
    let (s, b) = get("/v1.44/networks/other-net");
    assert_eq!(
        (s, b["code"].as_str()),
        (404, Some("object.not_found")),
        "{b}"
    );
    // Not JSON: refused.
    let (s, b) = get("/v1.44/volumes/broken");
    assert_eq!(
        (s, b["code"].as_str()),
        (502, Some("runtime.invalid_answer")),
        "{b}"
    );
    let (s, b) = get("/v1.44/info");
    assert_eq!(
        (s, b["code"].as_str()),
        (502, Some("runtime.invalid_answer")),
        "{b}"
    );
    // A query or a body is not part of an inspect.
    assert_eq!(get("/v1.44/networks/i3cm-P-ctl?verbose=1").0, 403);
}

#[test]
fn one_time_approvals_have_an_id_a_limit_and_an_expiry() {
    use std::sync::atomic::{AtomicI64, Ordering};
    let e = env("approvals");
    let clock = Arc::new(AtomicI64::new(NOW));
    let mut cfg = e.config(true);
    let c2 = clock.clone();
    cfg.clock = Arc::new(move || c2.load(Ordering::SeqCst));
    let r = proxyd::start(cfg).unwrap();
    let invite = br#"{"tenant":"main","login":"eve"}"#;
    // Two calls for the same pair: two entries with two ids.
    let (s, a) = send(&r.admin_socket, "POST", "/admin/invite", invite);
    assert_eq!(s, 200, "{a}");
    let (_, b) = send(&r.admin_socket, "POST", "/admin/invite", invite);
    let (ia, ib) = (a["id"].as_str().unwrap(), b["id"].as_str().unwrap());
    assert_eq!(ia.len(), 32);
    assert_ne!(ia, ib);
    assert_eq!(r.proxy.latch().invite_once.len(), 2);
    // revoke-once strikes exactly this one; again: 200 without effect.
    let revoke = |id: &str| serde_json::to_vec(&json!({"kind": "invite", "id": id})).unwrap();
    let (s, v) = send(&r.admin_socket, "POST", "/admin/revoke-once", &revoke(ia));
    assert_eq!((s, v["revoked"].as_bool()), (200, Some(true)));
    let (s, v) = send(&r.admin_socket, "POST", "/admin/revoke-once", &revoke(ia));
    assert_eq!((s, v["revoked"].as_bool()), (200, Some(false)));
    let l = r.proxy.latch();
    assert_eq!(l.invite_once.len(), 1);
    assert_eq!(l.invite_once[0].id, ib);
    // At most 8 open of one kind.
    for _ in 0..7 {
        assert_eq!(
            send(&r.admin_socket, "POST", "/admin/invite", invite).0,
            200
        );
    }
    let (s, v) = send(&r.admin_socket, "POST", "/admin/invite", invite);
    assert_eq!((s, v["code"].as_str()), (403, Some("admin.too_many")));
    // After 10 minutes they are gone, and new ones are taken again.
    clock.store(NOW + 601, Ordering::SeqCst);
    assert_eq!(
        send(&r.admin_socket, "POST", "/admin/invite", invite).0,
        200
    );
    assert_eq!(r.proxy.latch().invite_once.len(), 1);
    // dev-install answers an id too; revoke-once with the kind dev.
    let dev = br#"{"file":"my-tool-0.1.0.tar.gz","sha256":"0000000000000000000000000000000000000000000000000000000000000000"}"#;
    let (s, d) = send(&r.admin_socket, "POST", "/admin/dev-install", dev);
    assert_eq!(s, 200, "{d}");
    let body = serde_json::to_vec(&json!({"kind": "dev", "id": d["id"]})).unwrap();
    assert_eq!(
        send(&r.admin_socket, "POST", "/admin/revoke-once", &body).0,
        200
    );
    assert!(r.proxy.latch().dev_packages.is_empty());
    let bad = br#"{"kind":"other","id":"00000000000000000000000000000000"}"#;
    assert_eq!(
        send(&r.admin_socket, "POST", "/admin/revoke-once", bad).0,
        403
    );
}

#[test]
fn approvals_expire_by_the_monotonic_clock_as_well_and_with_a_restart() {
    use std::sync::atomic::{AtomicI64, Ordering};
    let e = env("approvals-boot");
    let boot = Arc::new(AtomicI64::new(1_000));
    let config = || {
        let mut cfg = e.config(true);
        let b = boot.clone();
        cfg.boot_clock = Arc::new(move || b.load(Ordering::SeqCst));
        cfg
    };
    let r = proxyd::start(config()).unwrap();
    let invite = br#"{"tenant":"main","login":"eve"}"#;
    for _ in 0..8 {
        assert_eq!(
            send(&r.admin_socket, "POST", "/admin/invite", invite).0,
            200
        );
    }
    let (s, v) = send(&r.admin_socket, "POST", "/admin/invite", invite);
    assert_eq!((s, v["code"].as_str()), (403, Some("admin.too_many")));
    // The wall clock stands (behind the highest time, say), the monotonic one runs on:
    // after 10 minutes they are gone.
    boot.store(1_600, Ordering::SeqCst);
    assert_eq!(
        send(&r.admin_socket, "POST", "/admin/invite", invite).0,
        200
    );
    assert_eq!(r.proxy.latch().invite_once.len(), 1);
    // After a restart of the proxy open approvals are expired.
    for _ in 0..7 {
        assert_eq!(
            send(&r.admin_socket, "POST", "/admin/invite", invite).0,
            200
        );
    }
    drop(r);
    let r = proxyd::start(config()).unwrap();
    assert_eq!(
        send(&r.admin_socket, "POST", "/admin/invite", invite).0,
        200
    );
    assert_eq!(r.proxy.latch().invite_once.len(), 1);
}

//! Socket-level behaviour: framing, limits, deadlines, the caller check, partial write
//! failures, links at the state files, pulled digests, kernel-cli logs and the lists of
//! one's own. All keys are test keys generated in the tests.

mod common;
use common::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::{Duration, Instant};
use trustcheck::testing::{envelope, image_file, targets_signed};

const OTHER: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const FOREIGN: &str = "4444444444444444444444444444444444444444444444444444444444444444";

fn basis_labels() -> Value {
    json!({"i3cm.instance": "i3cm", "i3cm.host": "", "i3cm.deployment": "basis"})
}

fn pg_files(digest: &str) -> Files {
    let mut f = org_files();
    f.insert(
        format!("images/{PG_IMAGE}/17.2.json"),
        image_file(PG_IMAGE, "17.2", digest, &["db", "db-cli"], "foreign"),
    );
    f
}

#[test]
fn content_length_with_transfer_encoding_and_twice() {
    let e = env("cl-te");
    let r = e.start();
    let req = b"POST /v1.44/volumes/create HTTP/1.1\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}";
    assert_eq!(raw(&r.controller_socket, req).0, 411);
    let req =
        b"POST /v1.44/volumes/create HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}";
    assert_eq!(raw(&r.controller_socket, req).0, 400);
    let req = b"GET /v1.44/containers/json\x00 HTTP/1.1\r\n\r\n";
    assert_eq!(raw(&r.controller_socket, req).0, 400);
    assert!(e.runtime.all().is_empty());
}

#[test]
fn pipelined_requests_are_never_forwarded() {
    let e = env("pipeline");
    let r = e.start();
    let first = format!("{{\"Name\":\"i3cm_pgdata\",\"Labels\":{}}}", basis_labels());
    let second = "DELETE /v1.44/volumes/i3cm_pgdata HTTP/1.1\r\nHost: x\r\n\r\n";
    let req = format!(
        "POST /v1.44/volumes/create HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{first}{second}",
        first.len()
    );
    let (status, _) = raw(&r.controller_socket, req.as_bytes());
    assert_eq!(status, 201);
    let changes = e.runtime.changes();
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0].method, "POST");
}

#[test]
fn connection_limit_and_separate_admin_slots() {
    let e = env("limit");
    let mut cfg = e.config(true);
    cfg.max_ctl_connections = 2;
    let r = proxyd::start(cfg).unwrap();
    let idle: Vec<UnixStream> = (0..2)
        .map(|_| UnixStream::connect(&r.controller_socket).unwrap())
        .collect();
    let deadline = Instant::now() + Duration::from_secs(5);
    while r.proxy.open_connections().0 < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let (s, b) = send(&r.controller_socket, "GET", "/v1.44/containers/json", b"");
    assert_eq!((s, b["code"].as_str()), (503, Some("busy")));
    // The admin socket has its own slots.
    assert_eq!(send(&r.admin_socket, "GET", "/admin/state", b"").0, 200);
    drop(idle);
    // Slots come back when the connections end (also by error).
    let deadline = Instant::now() + Duration::from_secs(10);
    while r.proxy.open_connections() != (0, 0) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(r.proxy.open_connections(), (0, 0));
    assert_eq!(
        send(&r.controller_socket, "GET", "/v1.44/containers/json", b"").0,
        200
    );
}

#[test]
fn slow_clients_hit_the_request_deadline() {
    let e = env("slow");
    let mut cfg = e.config(true);
    cfg.request_deadline = Duration::from_millis(800);
    let r = proxyd::start(cfg).unwrap();
    let mut s = UnixStream::connect(&r.controller_socket).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let started = Instant::now();
    // One byte every 200 ms: each read is quick, the whole request is not.
    for b in b"GET /v1.44/containers/json HTTP/1.1\r\nHost: x\r\n" {
        if s.write_all(&[*b]).is_err() {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
        if started.elapsed() > Duration::from_secs(3) {
            break;
        }
    }
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out);
    assert!(text.starts_with("HTTP/1.1 408"), "{text}");
    assert!(started.elapsed() < Duration::from_secs(4));
    assert!(e.runtime.all().is_empty());
}

#[test]
fn only_the_expected_uid_may_call() {
    let e = env("peer");
    let mut cfg = e.config(true);
    cfg.controller_uid = uid().wrapping_add(1);
    cfg.admin_uid = uid().wrapping_add(1);
    let r = proxyd::start(cfg).unwrap();
    let (s, b) = send(&r.controller_socket, "GET", "/v1.44/containers/json", b"");
    assert_eq!((s, b["code"].as_str()), (403, Some("peer.not_allowed")));
    let (s, _) = send(
        &r.admin_socket,
        "POST",
        "/admin/reset-state",
        br#"{"id":"abcdef12abcdef12abcdef12abcdef12"}"#,
    );
    assert_eq!(s, 403);
    assert!(e.runtime.all().is_empty());
}

#[test]
fn own_operations_need_their_exact_form() {
    let e = env("ownform");
    let r = e.start();
    for (m, t) in [
        ("POST", "/i3cm/ready?x=1"),
        ("GET", "/i3cm/ready"),
        ("POST", "/v1.44/i3cm/ready"),
        ("PUT", "/i3cm/persons"),
        ("POST", "/admin/state"),
    ] {
        let (s, b) = send(&r.controller_socket, m, t, b"");
        assert_eq!(s, 403, "{m} {t}: {b}");
    }
    assert!(!r.proxy.latch().ready);
    assert!(e.runtime.changes().is_empty());
}

#[test]
fn partial_write_failure_leaves_memory_and_disk_alike() {
    let e = env("partial");
    let r = e.start();
    let (s, _) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/trust-update",
        &org_update(1, &org_files()),
    );
    assert_eq!(s, 200);
    let trust_before = std::fs::read(e.state.join("trust.json")).unwrap();
    // latch.json cannot be replaced: trust.json is written back, memory stays.
    let latch = e.state.join("latch.json");
    let saved = std::fs::read(&latch).unwrap();
    std::fs::remove_file(&latch).unwrap();
    std::fs::create_dir(&latch).unwrap();
    std::fs::write(latch.join("block"), b"x").unwrap();
    let (s, b) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/trust-update",
        &org_update(2, &org_files()),
    );
    assert_eq!(s, 500, "{b}");
    assert_eq!(r.proxy.trust().lists["org"].targets_version, 1);
    assert_eq!(r.proxy.latch().targets_version["org"], 1);
    assert_eq!(
        std::fs::read(e.state.join("trust.json")).unwrap(),
        trust_before
    );
    assert!(!r.proxy.is_halted());
    std::fs::remove_dir_all(&latch).unwrap();
    std::fs::write(&latch, saved).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&latch, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (s, b) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/trust-update",
        &org_update(2, &org_files()),
    );
    assert_eq!(s, 200, "{b}");
    assert!(proxyd::Proxy::open(e.config(true)).is_ok());
}

#[test]
fn links_at_the_state_files_stop_the_proxy() {
    for name in ["latch.json", "trust.json", "images.json"] {
        let e = env("links");
        drop(proxyd::Proxy::open(e.config(true)).unwrap());
        let path = e.state.join(name);
        let target = e.base.join("elsewhere.json");
        std::fs::rename(&path, &target).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let err = proxyd::Proxy::open(e.config(true)).err().unwrap();
        assert_eq!(err.code, "state.bad_permissions", "{name}");
    }
}

/// `DELETE /images` only for digests a verified list names or this instance pulled; the
/// record of pulled digests is the proxy's own.
#[test]
fn delete_image_only_for_pulled_or_listed_digests() {
    let e = env("pulled");
    let r = e.start();
    let (s, _) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/trust-update",
        &org_update(1, &pg_files(OTHER)),
    );
    assert_eq!(s, 200);
    let pull = format!("/v1.44/images/create?fromImage={PG_IMAGE}@sha256:{OTHER}");
    let (s, b) = send(&r.controller_socket, "POST", &pull, b"");
    assert_eq!(s, 201, "{b}");
    assert_eq!(r.proxy.pulled().images[0].digest, format!("sha256:{OTHER}"));
    // The list moves on; the pulled digest stays deletable, a foreign one never.
    let (s, _) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/trust-update",
        &org_update(2, &pg_files(DIGEST)),
    );
    assert_eq!(s, 200);
    e.runtime.clear();
    let (s, b) = send(
        &r.controller_socket,
        "DELETE",
        &format!("/v1.44/images/sha256:{FOREIGN}"),
        b"",
    );
    assert_eq!((s, b["code"].as_str()), (403, Some("image.unknown")));
    assert!(e.runtime.changes().is_empty());
    // A restart keeps the record.
    let p = proxyd::Proxy::open(e.config(true)).unwrap();
    assert_eq!(p.pulled().images.len(), 1);
    drop(p);
    let (s, b) = send(
        &r.controller_socket,
        "DELETE",
        &format!("/v1.44/images/sha256:{OTHER}"),
        b"",
    );
    assert_eq!(s, 200, "{b}");
    assert!(r.proxy.pulled().images.is_empty());
    let (s, _) = send(
        &r.controller_socket,
        "DELETE",
        &format!("/v1.44/images/sha256:{OTHER}"),
        b"",
    );
    assert_eq!(s, 403);
}

fn kernel_cli(id: &str, created: i64) -> Value {
    json!({
        "Id": id, "Names": ["/i3cm-basis-kernel-cli-0a1b2c3d"], "State": "exited", "Created": created,
        "Labels": {
            "i3cm.instance": "i3cm", "i3cm.host": "", "i3cm.deployment": "basis",
            "i3cm.role": "kernel-cli", "i3cm.spec": "a".repeat(64), "i3cm.block": "0"
        }
    })
}

#[test]
fn kernel_cli_logs_once_and_never_from_before_the_start() {
    let e = env("logs");
    let old = format!("{:0>64}", 1);
    let new = format!("{:0>64}", 2);
    *e.runtime.containers.lock().unwrap() =
        json!([kernel_cli(&old, NOW - 10), kernel_cli(&new, NOW + 5)]);
    let r = e.start();
    let logs = |id: &str| format!("/v1.44/containers/{id}/logs?stdout=1&tail=100");
    let (s, b) = send(&r.controller_socket, "GET", &logs(&old), b"");
    assert_eq!((s, b["code"].as_str()), (403, Some("logs.stale")));
    // Concurrent reads: exactly one gets the logs.
    let r = Arc::new(r);
    let threads: Vec<_> = (0..6)
        .map(|_| {
            let (r, t) = (r.clone(), logs(&new));
            std::thread::spawn(move || send(&r.controller_socket, "GET", &t, b"").0)
        })
        .collect();
    let codes: Vec<u16> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(codes.iter().filter(|c| **c == 200).count(), 1, "{codes:?}");
    assert_eq!(codes.iter().filter(|c| **c == 403).count(), 5, "{codes:?}");
    let forwarded = e
        .runtime
        .changes()
        .iter()
        .filter(|x| x.path().ends_with("/logs"))
        .count();
    assert_eq!(forwarded, 1);
}

#[test]
fn subnets_avoid_runtime_networks_and_host_networks() {
    let e = env("subnets");
    let mut cfg = e.config(true);
    cfg.avoid_subnets = vec![policy::state::Ipv4Net::parse("192.168.178.0/24").unwrap()];
    let r = proxyd::start(cfg).unwrap();
    assert_eq!(r.proxy.latch().avoid_subnets, ["192.168.178.0/24"]);
    let net = |subnet: &str| {
        serde_json::to_vec(&json!({
            "Name": "i3cm-db", "Internal": true, "Labels": basis_labels(),
            "IPAM": {"Config": [{"Subnet": subnet}]}
        }))
        .unwrap()
    };
    for overlapping in ["192.168.178.0/25", "10.89.9.0/24"] {
        let (s, b) = send(
            &r.controller_socket,
            "POST",
            "/v1.44/networks/create",
            &net(overlapping),
        );
        assert_eq!(s, 403, "{overlapping}: {b}");
    }
    assert!(e.runtime.changes().is_empty());
    let (s, b) = send(
        &r.controller_socket,
        "POST",
        "/v1.44/networks/create",
        &net("10.89.10.0/24"),
    );
    assert_eq!(s, 201, "{b}");
}

fn acme_update(version: u64) -> Vec<u8> {
    let mut files = BTreeMap::new();
    files.insert(
        "images/registry.acme.example/i3cm/mailer/1.0.0.json".to_string(),
        image_file(
            "registry.acme.example/i3cm/mailer",
            "1.0.0",
            DIGEST,
            &["drone"],
            "own",
        ),
    );
    let targets = envelope(&targets_signed(version, FAR, &files), &[&test_key(4)]);
    let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
    let f: BTreeMap<String, String> = files.iter().map(|(k, v)| (k.clone(), text(v))).collect();
    serde_json::to_vec(&json!({
        "format": 1, "list": "acme", "root": [], "targets": text(&targets), "files": f
    }))
    .unwrap()
}

/// The body of `cert-confirm` from what the proxy shows of the entry.
fn confirm_body(admin: &std::path::Path, name: &str) -> Vec<u8> {
    let (s, state) = send(admin, "GET", "/admin/state", b"");
    assert_eq!(s, 200, "{state}");
    let lists = state["ownLists"].as_array().unwrap();
    let c = lists.iter().find(|c| c["name"] == name).unwrap();
    let mut b = json!({});
    for k in [
        "name",
        "url",
        "registries",
        "modulePrefix",
        "moduleKeys",
        "rootSha256",
    ] {
        b[k] = c[k].clone();
    }
    serde_json::to_vec(&b).unwrap()
}

#[test]
fn a_confirmation_counts_only_for_exactly_the_values_shown() {
    let e = env("certshown");
    let r = e.start();
    let (k7, k8) = (test_key(7).public_hex(), test_key(8).public_hex());
    let post = |path: &str, v: &Value| {
        let (s, b) = send(
            &r.admin_socket,
            "POST",
            path,
            &serde_json::to_vec(v).unwrap(),
        );
        (s, b["code"].as_str().unwrap_or_default().to_string(), b)
    };
    let add = |registries: &[&str], keys: &[&str]| {
        let (s, _, b) = post(
            "/admin/cert-add",
            &json!({
                "name": "acme", "url": "https://lists.acme.example/i3cm",
                "registries": registries, "modulePrefix": "acme-", "moduleKeys": keys,
                "root": String::from_utf8(root_bytes(3, 1)).unwrap()
            }),
        );
        assert_eq!(s, 200, "{b}");
    };
    let confirm = |v: &Value| {
        let (s, code, _) = post("/admin/cert-confirm", v);
        (s, code)
    };
    let only_noted = |what: &str| {
        let l = r.proxy.latch();
        assert!(r.proxy.is_pending("acme"), "{what}");
        assert!(l.registries.iter().all(|x| x.source != "acme"), "{what}");
        assert!(l.module_keys.iter().all(|x| x.source != "acme"), "{what}");
        assert!(!r.proxy.trust().lists.contains_key("acme"), "{what}");
    };
    let (r1, r2) = ("registry.acme.example/a/", "registry.acme.example/b/");
    // An address a terminal would not show as it is does not get in.
    let (s, code, _) = post(
        "/admin/cert-add",
        &json!({
            "name": "acme", "url": "https://lists.acme.example/\u{1b}[2K",
            "registries": [r1], "modulePrefix": "acme-", "moduleKeys": [],
            "root": String::from_utf8(root_bytes(3, 1)).unwrap()
        }),
    );
    assert_eq!((s, code.as_str()), (403, "admin.invalid"));
    add(&[r1, r2], &[&k7, &k8]);
    let shown: Value = serde_json::from_slice(&confirm_body(&r.admin_socket, "acme")).unwrap();
    // Every value is required.
    let bad = (400, "body.invalid".to_string());
    assert_eq!(confirm(&json!({"name": "acme"})), bad);
    for k in [
        "url",
        "registries",
        "modulePrefix",
        "moduleKeys",
        "rootSha256",
    ] {
        let mut v = shown.clone();
        v.as_object_mut().unwrap().remove(k);
        assert_eq!(confirm(&v), bad, "{k}");
        only_noted(k);
    }
    // One value differs.
    let taken = (409, "cert.name_taken".to_string());
    for (k, other) in [
        ("url", json!("https://lists.other.example/i3cm")),
        ("registries", json!([r1, "registry.acme.example/c/"])),
        ("registries", json!([r2, r1])),
        ("modulePrefix", json!("acmo-")),
        ("moduleKeys", json!([k7])),
        ("moduleKeys", json!([k8, k7])),
        ("moduleKeys", json!([k7.to_uppercase(), k8])),
        ("rootSha256", json!("0".repeat(64))),
    ] {
        let mut v = shown.clone();
        v[k] = other;
        assert_eq!(confirm(&v), taken, "{k}: {}", v[k]);
        only_noted(k);
    }
    // The list was taken out and entered again with other values since it was shown.
    let name = json!({"name": "acme"});
    assert_eq!(post("/admin/cert-remove", &name).0, 200);
    // Two registries and two keys, confirmed as shown, each once.
    add(&[r1, r2], &[&k7, &k8]);
    assert_eq!(confirm(&shown).0, 200);
    let l = r.proxy.latch();
    assert_eq!(
        l.registries.iter().filter(|x| x.source == "acme").count(),
        2
    );
    assert_eq!(
        l.module_keys.iter().filter(|x| x.source == "acme").count(),
        2
    );
    assert_eq!(post("/admin/cert-remove", &name).0, 200);
    let r3 = "registry.acme.example/c/";
    add(&[r3], &[&k8]);
    assert_eq!(confirm(&shown), taken);
    only_noted("entered again");
    // The values as they are now; the same once more changes nothing.
    let now: Value = serde_json::from_slice(&confirm_body(&r.admin_socket, "acme")).unwrap();
    assert_eq!(confirm(&now).0, 200);
    assert!(!r.proxy.is_pending("acme"));
    let before = serde_json::to_value(r.proxy.latch()).unwrap();
    let (s, _, b) = post("/admin/cert-confirm", &now);
    assert_eq!((s, b["unchanged"].as_bool()), (200, Some(true)), "{b}");
    assert_eq!(confirm(&shown), taken);
    assert_eq!(serde_json::to_value(r.proxy.latch()).unwrap(), before);
    let l = r.proxy.latch();
    assert_eq!(
        l.registries.iter().filter(|x| x.source == "acme").count(),
        1
    );
    assert_eq!(
        l.module_keys.iter().filter(|x| x.source == "acme").count(),
        1
    );
    let mut other = now.clone();
    other["name"] = json!("other");
    assert_eq!(confirm(&other), (404, "cert.not_pending".to_string()));
}

#[test]
fn lists_of_ones_own_are_added_confirmed_and_removed() {
    let e = env("certs");
    let r = e.start();
    let acme_key = test_key(7).public_hex();
    let add = |name: &str, registry: &str| {
        serde_json::to_vec(&json!({
            "name": name, "url": "https://lists.acme.example/i3cm",
            "registries": [registry], "modulePrefix": "acme-",
            "moduleKeys": [acme_key], "root": String::from_utf8(root_bytes(3, 1)).unwrap()
        }))
        .unwrap()
    };
    // Namespace rules without network.
    for (name, registry) in [
        ("org", "registry.acme.example/i3cm/"),
        ("dev", "registry.acme.example/i3cm/"),
        ("acme", "ghcr.io/i3cm-org/x/"),
        ("acme", "ghcr.io/"),
        ("acme", "Registry.acme.example/i3cm/"),
        ("acme", "registry.acme.example/i3cm"),
    ] {
        let (s, b) = send(
            &r.admin_socket,
            "POST",
            "/admin/cert-add",
            &add(name, registry),
        );
        assert_eq!(s, 403, "{name} {registry}: {b}");
    }
    let (s, b) = send(
        &r.admin_socket,
        "POST",
        "/admin/cert-add",
        &add("acme", "registry.acme.example/i3cm/"),
    );
    assert_eq!(s, 200, "{b}");
    assert!(r.proxy.is_pending("acme"));
    let own = &r.proxy.latch().own_lists[0];
    assert_eq!(own.root_sha256, b["rootSha256"].as_str().unwrap());
    assert!(!own.confirmed);
    // The same list again changes nothing; other data under the name is a named case.
    let (s, b) = send(
        &r.admin_socket,
        "POST",
        "/admin/cert-add",
        &add("acme", "registry.acme.example/i3cm/"),
    );
    assert_eq!((s, b["unchanged"].as_bool()), (200, Some(true)), "{b}");
    let (s, b) = send(
        &r.admin_socket,
        "POST",
        "/admin/cert-add",
        &add("acme", "registry.acme.example/other/"),
    );
    assert_eq!(
        (s, b["code"].as_str()),
        (409, Some("cert.name_taken")),
        "{b}"
    );
    assert_eq!(r.proxy.latch().own_lists.len(), 1);
    // Pending: nothing in force, a trust update of the list is refused.
    let (s, b) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/trust-update",
        &acme_update(1),
    );
    assert_eq!((s, b["code"].as_str()), (403, Some("trust.unknown_list")));
    assert!(!String::from_utf8(r.proxy.trusted_keys_for_drone())
        .unwrap()
        .contains(&acme_key));
    let (s, _) = send(
        &r.admin_socket,
        "POST",
        "/admin/cert-confirm",
        &confirm_body(&r.admin_socket, "acme"),
    );
    assert_eq!(s, 200);
    assert!(!r.proxy.is_pending("acme"));
    let keys = String::from_utf8(r.proxy.trusted_keys_for_drone()).unwrap();
    let org_at = keys.find(&test_key(9).public_hex()).unwrap();
    let acme_at = keys.find(&acme_key).unwrap();
    assert!(org_at < acme_at, "{keys}");
    assert!(r
        .proxy
        .latch()
        .module_prefixes
        .contains(&"acme-".to_string()));
    let (s, b) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/trust-update",
        &acme_update(1),
    );
    assert_eq!(s, 200, "{b}");
    assert_eq!(b["images"], 1);
    // A restart without trust.json takes the root of the confirmed entry and the floor.
    drop(proxyd::Proxy::open(e.config(true)).unwrap());
    // Removal takes everything away.
    let (s, _) = send(
        &r.admin_socket,
        "POST",
        "/admin/cert-remove",
        br#"{"name":"acme"}"#,
    );
    assert_eq!(s, 200);
    let l = r.proxy.latch();
    assert!(l.registries.iter().all(|x| x.source != "acme"));
    assert!(l.module_keys.iter().all(|x| x.source != "acme"));
    assert!(l.images.iter().all(|x| x.source != "acme"));
    assert!(!r.proxy.trust().lists.contains_key("acme"));
    let (s, _) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/trust-update",
        &acme_update(2),
    );
    assert_eq!(s, 403);
}

#[test]
fn confirmed_list_survives_a_lost_trust_file() {
    let e = env("certfloor");
    let r = e.start();
    let add = serde_json::to_vec(&json!({
        "name": "acme", "url": "https://lists.acme.example/i3cm",
        "registries": ["registry.acme.example/i3cm/"], "modulePrefix": "acme-",
        "moduleKeys": [test_key(7).public_hex()], "root": String::from_utf8(root_bytes(3, 1)).unwrap()
    }))
    .unwrap();
    assert_eq!(
        send(&r.admin_socket, "POST", "/admin/cert-add", &add).0,
        200
    );
    assert_eq!(
        send(
            &r.admin_socket,
            "POST",
            "/admin/cert-confirm",
            &confirm_body(&r.admin_socket, "acme")
        )
        .0,
        200
    );
    assert_eq!(
        send(
            &r.controller_socket,
            "POST",
            "/i3cm/trust-update",
            &acme_update(4)
        )
        .0,
        200
    );
    std::fs::remove_file(e.state.join("trust.json")).unwrap();
    let p = proxyd::Proxy::open(e.config(true)).unwrap();
    assert_eq!(p.trust().lists["acme"].targets_version, 4);
    assert_eq!(p.latch().images.len(), 1);
    drop(p);
    // A state that names the profile `solo` (an older build) is read strictly: no migration.
    let mut latch: proxyd::store::Latch = proxyd::store::read(&e.state, "latch.json", uid())
        .unwrap()
        .unwrap();
    latch.mode = vec!["solo".into()];
    proxyd::store::write(&e.state, "latch.json", &latch).unwrap();
    let err = proxyd::Proxy::open(e.config(true)).err().unwrap();
    assert_eq!(err.code, "state.invalid", "{}", err.detail);
    assert!(err.detail.contains("solo"), "{}", err.detail);
}

#[test]
fn settings_file_is_read_strictly() {
    use proxyd::settings::Settings;
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("settings");
    let path = dir.join("proxyd.json");
    let doc = json!({
        "format": 1, "instance": "i3cm", "mode": ["single"], "development": true,
        "port": 8090, "httpPort": 80, "httpsPort": 443, "publicName": null,
        "behindProxy": false, "avoidSubnets": ["192.168.178.0/24"], "controllerGid": 10001,
        "stateDir": "/var/lib/i3cm-start/proxy", "runDir": "/run/i3cm",
        "runtimeSocket": "/run/i3cm/runtime.sock", "trustDir": "/i3cm/trust/"
    });
    let write = |v: &Value, mode: u32| {
        std::fs::write(&path, serde_json::to_vec(v).unwrap()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    write(&doc, 0o600);
    let s = Settings::read(&path, uid()).unwrap();
    assert_eq!(s.subnets().unwrap().len(), 1);
    write(&doc, 0o644);
    assert_eq!(
        Settings::read(&path, uid()).err().unwrap().code,
        "state.bad_permissions"
    );
    // Host and kernel features are not settings of PID 1.
    for field in ["host", "features"] {
        let mut extra = doc.clone();
        extra[field] = json!("x");
        write(&extra, 0o600);
        assert_eq!(
            Settings::read(&path, uid()).err().unwrap().code,
            "settings.invalid"
        );
    }
    let mut extra = doc.clone();
    extra["token"] = json!("x");
    write(&extra, 0o600);
    assert_eq!(
        Settings::read(&path, uid()).err().unwrap().code,
        "settings.invalid"
    );
    let mut solo = doc.clone();
    solo["mode"] = json!(["solo"]);
    write(&solo, 0o600);
    assert_eq!(
        Settings::read(&path, uid()).err().unwrap().code,
        "settings.invalid"
    );
    let mut bad = doc.clone();
    bad["avoidSubnets"] = json!(["10.0.0.0/33"]);
    write(&bad, 0o600);
    assert!(Settings::read(&path, uid()).is_err());
    // What PID 1 read about itself: known, optional, strict inside.
    assert!(s.container.is_none());
    let mut with = doc.clone();
    with["container"] = json!({"noNewPrivs": true, "capBnd": "00000000000000c0"});
    write(&with, 0o600);
    let c = Settings::read(&path, uid()).unwrap().container.unwrap();
    assert_eq!(c.no_new_privs, Some(true));
    assert_eq!(c.cap_bnd.as_deref(), Some("00000000000000c0"));
    with["container"]["capEff"] = json!("0");
    write(&with, 0o600);
    assert_eq!(
        Settings::read(&path, uid()).err().unwrap().code,
        "settings.invalid"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn prefixes_are_checked_against_pending_lists_too() {
    let e = env("certpending");
    let r = e.start();
    let add = |name: &str, registry: &str, prefix: &str| {
        serde_json::to_vec(&json!({
            "name": name, "url": "https://lists.acme.example/i3cm",
            "registries": [registry], "modulePrefix": prefix,
            "moduleKeys": [], "root": String::from_utf8(root_bytes(3, 1)).unwrap()
        }))
        .unwrap()
    };
    // The module prefix is mandatory and names something; a registry prefix ends in one
    // slash.
    for (registry, prefix) in [
        ("registry.acme.example/i3cm/", ""),
        ("registry.acme.example/i3cm/", "-"),
        ("registry.acme.example/i3cm/", "--"),
        ("registry.acme.example/i3cm//", "acme-"),
    ] {
        let (s, v) = send(
            &r.admin_socket,
            "POST",
            "/admin/cert-add",
            &add("acme", registry, prefix),
        );
        assert_eq!(
            (s, v["code"].as_str()),
            (403, Some("admin.invalid")),
            "{registry} {prefix}: {v}"
        );
    }
    let mut missing: Value =
        serde_json::from_slice(&add("acme", "registry.acme.example/i3cm/", "acme-")).unwrap();
    missing.as_object_mut().unwrap().remove("modulePrefix");
    let (s, _) = send(
        &r.admin_socket,
        "POST",
        "/admin/cert-add",
        &serde_json::to_vec(&missing).unwrap(),
    );
    assert_eq!(s, 400);
    let a = add("acme", "registry.acme.example/i3cm/", "acme-");
    assert_eq!(send(&r.admin_socket, "POST", "/admin/cert-add", &a).0, 200);
    // A second pending list with an overlapping registry or module prefix: refused.
    for b in [
        add("other", "registry.acme.example/i3cm/sub/", "other-"),
        add("other", "registry.other.example/i3cm/", "acme-x-"),
    ] {
        let (s, v) = send(&r.admin_socket, "POST", "/admin/cert-add", &b);
        assert_eq!(s, 403, "{v}");
        assert!(v["message"].as_str().unwrap().contains("overlaps"), "{v}");
    }
    // Lists that do not touch: both are taken and confirmed (the checks run again then).
    let ok = add("other", "registry.other.example/i3cm/", "other-");
    let (s, v) = send(&r.admin_socket, "POST", "/admin/cert-add", &ok);
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        send(
            &r.admin_socket,
            "POST",
            "/admin/cert-confirm",
            &confirm_body(&r.admin_socket, "acme")
        )
        .0,
        200
    );
    assert_eq!(
        send(
            &r.admin_socket,
            "POST",
            "/admin/cert-confirm",
            &confirm_body(&r.admin_socket, "other")
        )
        .0,
        200
    );
}

#[test]
fn the_window_of_a_reset_lets_only_reading_and_stop_pass() {
    let e = env("window");
    let r = e.start();
    let id = br#"{"id":"abcdef12abcdef12abcdef12abcdef12"}"#;
    assert_eq!(
        send(&r.admin_socket, "POST", "/admin/reset-state", id).0,
        200
    );
    let persons = br#"{"persons":[{"tenant":"acme","login":"alice"}]}"#.to_vec();
    let create = serde_json::to_vec(&json!({"Image": "x"})).unwrap();
    let own_stop = format!("/v1.44/containers/{OWN_ID}/stop");
    let calls: Vec<(&str, &str, Vec<u8>)> = vec![
        ("POST", "/i3cm/persons", persons),
        ("POST", "/i3cm/ready", vec![]),
        ("POST", "/i3cm/host", br#"{"host":"h1"}"#.to_vec()),
        ("POST", "/i3cm/release", br#"{"set":"2026.10"}"#.to_vec()),
        ("POST", "/i3cm/trust-update", org_update(1, &org_files())),
        (
            "POST",
            "/i3cm/deployment",
            br#"{"id":"mail","block":2}"#.to_vec(),
        ),
        ("POST", "/i3cm/self-connect", vec![]),
        ("POST", "/i3cm/take-file", vec![]),
        (
            "POST",
            "/v1.44/containers/create?name=i3cm-basis-kernel",
            create,
        ),
        ("POST", "/v1.44/containers/abc/start", vec![]),
        ("POST", "/v1.44/containers/abc/kill", vec![]),
        ("DELETE", "/v1.44/containers/abc", vec![]),
        (
            "POST",
            "/v1.44/volumes/create",
            br#"{"Name":"i3cm_data"}"#.to_vec(),
        ),
        ("DELETE", "/v1.44/volumes/i3cm_data", vec![]),
        // Every PUT and DELETE the policy admits at all (pinned in the policy's tests).
        (
            "PUT",
            "/v1.44/containers/abc/archive?path=/x",
            vec![0; 1024],
        ),
        ("DELETE", "/v1.44/images/abc", vec![]),
        ("DELETE", "/v1.44/networks/i3cm-basis", vec![]),
        // The own container is never stopped through the window.
        ("POST", &own_stop, vec![]),
    ];
    for (m, t, b) in &calls {
        let (s, v) = send(&r.controller_socket, m, t, b);
        assert_eq!(
            (s, v["code"].as_str()),
            (409, Some("reset.in_progress")),
            "{m} {t}: {v}"
        );
    }
    assert!(e.runtime.changes().is_empty());
    let l = r.proxy.latch();
    assert!(!l.ready && l.persons.is_empty() && l.host.is_empty());
    assert_eq!(l.reset.unwrap().id, "abcdef12abcdef12abcdef12abcdef12");
    // Reading calls pass, and stop reaches the policy (an unknown container: not 409).
    assert_eq!(send(&r.controller_socket, "GET", "/i3cm/trust", b"").0, 200);
    let (s, _) = send(&r.controller_socket, "GET", "/v1.44/containers/json", b"");
    assert_eq!(s, 200);
    let (s, v) = send(
        &r.controller_socket,
        "POST",
        "/v1.44/containers/abc/stop",
        b"",
    );
    assert_ne!(s, 409, "{v}");
    // The admin socket ends it; then the calls pass again.
    assert_eq!(
        send(&r.admin_socket, "POST", "/admin/reset-done", id).0,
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
}

#[test]
fn a_pending_list_is_checked_again_against_an_org_update_at_its_confirmation() {
    let e = env("cert-recheck");
    let r = e.start();
    let add = serde_json::to_vec(&json!({
        "name": "acme", "url": "https://lists.acme.example/i3cm",
        "registries": ["docker.io/library/acme/"], "modulePrefix": "acme-",
        "moduleKeys": [], "root": String::from_utf8(root_bytes(3, 1)).unwrap()
    }))
    .unwrap();
    let (s, b) = send(&r.admin_socket, "POST", "/admin/cert-add", &add);
    assert_eq!(s, 200, "{b}");
    // The list of i3cm-org now names an image under the prefix of the pending list.
    let mut files = org_files();
    let name = "docker.io/library/acme/tool";
    files.insert(
        format!("images/{name}/1.0.0.json"),
        trustcheck::testing::image_file(name, "1.0.0", DIGEST, &["tool"], "foreign"),
    );
    let (s, b) = send(
        &r.controller_socket,
        "POST",
        "/i3cm/trust-update",
        &org_update(1, &files),
    );
    assert_eq!(s, 200, "{b}");
    let (s, b) = send(
        &r.admin_socket,
        "POST",
        "/admin/cert-confirm",
        &confirm_body(&r.admin_socket, "acme"),
    );
    assert_eq!((s, b["code"].as_str()), (403, Some("admin.invalid")), "{b}");
    assert!(r.proxy.is_pending("acme"));
}

/// Sends the head of a request and holds its body back.
fn hold(socket: &std::path::Path, method: &str, target: &str, len: usize) -> UnixStream {
    let mut s = UnixStream::connect(socket).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(20)))
        .unwrap();
    write!(
        s,
        "{method} {target} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {len}\r\n\r\n"
    )
    .unwrap();
    s.flush().unwrap();
    s
}

/// Sends the held body; status and JSON answer.
fn finish(mut s: UnixStream, body: &[u8]) -> (u16, Value) {
    // A call refused before its body has closed the connection already.
    let _ = s.write_all(body);
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).to_string();
    let status = text
        .split(' ')
        .nth(1)
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let body = text.split_once("\r\n\r\n").map(|x| x.1).unwrap_or("");
    (status, serde_json::from_str(body).unwrap_or(Value::Null))
}

#[test]
fn calls_whose_body_arrives_after_the_begin_of_a_reset_are_refused() {
    let e = env("window-held");
    let r = e.start();
    let sock = r.controller_socket.clone();
    let calls: Vec<(&str, &str, Vec<u8>)> = vec![
        (
            "POST",
            "/i3cm/persons",
            br#"{"persons":[{"tenant":"acme","login":"mallory"}]}"#.to_vec(),
        ),
        ("POST", "/i3cm/host", br#"{"host":"h1"}"#.to_vec()),
        ("POST", "/i3cm/release", br#"{"set":"2026.10"}"#.to_vec()),
        ("POST", "/i3cm/trust-update", org_update(1, &org_files())),
        (
            "POST",
            "/v1.44/containers/create?name=i3cm-basis-kernel",
            serde_json::to_vec(&json!({"Image": "x"})).unwrap(),
        ),
        (
            "POST",
            "/v1.44/volumes/create",
            br#"{"Name":"i3cm_data"}"#.to_vec(),
        ),
        (
            "PUT",
            "/v1.44/containers/abc/archive?path=/backup",
            vec![b'x'; 16],
        ),
    ];
    // The heads arrive before the reset begins.
    let held: Vec<_> = calls
        .iter()
        .map(|(m, t, b)| hold(&sock, m, t, b.len()))
        .collect();
    std::thread::sleep(std::time::Duration::from_millis(300));
    e.runtime.clear();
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
    for (s, (m, t, b)) in held.into_iter().zip(&calls) {
        let (status, v) = finish(s, b);
        // The archive is refused before its body (no such container) or by the window;
        // never taken.
        assert!(
            (status, v["code"].as_str()) == (409, Some("reset.in_progress"))
                || (*m == "PUT" && status == 403),
            "{m} {t}: {status} {v}"
        );
    }
    assert!(e.runtime.changes().is_empty(), "{:?}", e.runtime.changes());
    let l = r.proxy.latch();
    assert!(l.persons.is_empty() && l.host.is_empty() && l.release.set.is_empty());
}

#[test]
fn a_waiting_reset_turns_new_changing_calls_away_and_the_admin_socket_keeps_the_window() {
    let (hold, handler) = Hold::new();
    let e = env_with("gate-wait", Some(handler));
    let r = e.start();
    let sock = r.controller_socket.clone();
    let admin = r.admin_socket.clone();
    // A changing call holds the gate while the runtime is held.
    let s1 = sock.clone();
    let first = hold.hold(move || {
        send(
            &s1,
            "POST",
            "/v1.44/containers/create?name=i3cm-basis-kernel",
            br#"{"Image":"x"}"#,
        )
    });
    // R2 waits for the gate ...
    let a2 = admin.clone();
    let reset = std::thread::spawn(move || {
        send(
            &a2,
            "POST",
            "/admin/reset-state",
            br#"{"id":"abcdef12abcdef12abcdef12abcdef12"}"#,
        )
    });
    // ... and as soon as it waits, a new changing call is turned away at once, at either
    // socket.
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let (s, v) = send(&sock, "POST", "/i3cm/host", br#"{"host":"h1"}"#);
        if (s, v["code"].as_str()) == (409, Some("reset.busy")) {
            break;
        }
        assert!(Instant::now() < until, "R2 never waited: {s} {v}");
        std::thread::sleep(Duration::from_millis(5));
    }
    let t = Instant::now();
    let (s, v) = send(
        &admin,
        "POST",
        "/admin/invite",
        br#"{"tenant":"acme","login":"bob"}"#,
    );
    assert_eq!((s, v["code"].as_str()), (409, Some("reset.busy")), "{v}");
    assert!(t.elapsed() < Duration::from_millis(1000));
    hold.let_go();
    first.join().unwrap();
    assert_eq!(reset.join().unwrap().0, 200);
    // In the window the admin socket takes only the calls of the reset.
    let (s, v) = send(
        &admin,
        "POST",
        "/admin/invite",
        br#"{"tenant":"acme","login":"bob"}"#,
    );
    assert_eq!(
        (s, v["code"].as_str()),
        (409, Some("reset.in_progress")),
        "{v}"
    );
    let (s, v) = send(
        &admin,
        "POST",
        "/admin/forget-list-versions",
        br#"{"list":"org"}"#,
    );
    assert_eq!(
        (s, v["code"].as_str()),
        (409, Some("reset.in_progress")),
        "{v}"
    );
    assert_eq!(send(&admin, "GET", "/admin/state", b"").0, 200);
    let (s, _) = send(
        &admin,
        "POST",
        "/admin/reset-abort",
        br#"{"id":"abcdef12abcdef12abcdef12abcdef12"}"#,
    );
    assert_eq!(s, 200);
    assert!(r.proxy.latch().reset.is_none());
}

#[test]
fn an_admin_invite_begun_before_a_reset_is_refused_after_it() {
    let e = env("admin-held");
    let r = e.start();
    let body = br#"{"tenant":"acme","login":"bob"}"#;
    // Whether the proxy read the head before R2 or after it, the body comes after R2.
    let held = hold(&r.admin_socket, "POST", "/admin/invite", body.len());
    let (s, v) = send(
        &r.admin_socket,
        "POST",
        "/admin/reset-state",
        br#"{"id":"abcdef12abcdef12abcdef12abcdef12"}"#,
    );
    assert_eq!(s, 200, "{v}");
    let (s, v) = finish(held, body);
    assert_eq!(
        (s, v["code"].as_str()),
        (409, Some("reset.in_progress")),
        "{v}"
    );
    assert!(r.proxy.latch().invite_once.is_empty());
}

/// A fake runtime whose container list waits, once switched on, until the test lets it go;
/// `entered` tells the test that a call reached it (and so holds the gate).
struct Hold {
    on: Arc<std::sync::atomic::AtomicBool>,
    entered: Arc<std::sync::atomic::AtomicBool>,
    release: Arc<std::sync::atomic::AtomicBool>,
}

impl Hold {
    fn new() -> (Hold, Handler) {
        use std::sync::atomic::{AtomicBool, Ordering};
        let h = Hold {
            on: Arc::new(AtomicBool::new(false)),
            entered: Arc::new(AtomicBool::new(false)),
            release: Arc::new(AtomicBool::new(false)),
        };
        let (on, entered, release) = (h.on.clone(), h.entered.clone(), h.release.clone());
        let handler: Handler = Arc::new(move |r: &Recorded| {
            if r.method == "GET"
                && r.path() == "/v1.44/containers/json"
                && on.load(Ordering::SeqCst)
            {
                entered.store(true, Ordering::SeqCst);
                let until = Instant::now() + Duration::from_secs(20);
                while !release.load(Ordering::SeqCst) && Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            None
        });
        (h, handler)
    }

    /// Switches the hold on and starts `call` in a thread; returns once it holds the gate.
    fn hold<T: Send + 'static>(
        &self,
        call: impl FnOnce() -> T + Send + 'static,
    ) -> std::thread::JoinHandle<T> {
        use std::sync::atomic::Ordering;
        self.entered.store(false, Ordering::SeqCst);
        self.release.store(false, Ordering::SeqCst);
        self.on.store(true, Ordering::SeqCst);
        let t = std::thread::spawn(call);
        let until = Instant::now() + Duration::from_secs(10);
        while !self.entered.load(Ordering::SeqCst) {
            assert!(Instant::now() < until, "the call never reached the runtime");
            std::thread::sleep(Duration::from_millis(2));
        }
        t
    }

    fn let_go(&self) {
        use std::sync::atomic::Ordering;
        self.on.store(false, Ordering::SeqCst);
        self.release.store(true, Ordering::SeqCst);
    }
}

#[test]
fn the_wait_for_the_gate_ends_in_reset_busy_for_each_writer() {
    let (hold, handler) = Hold::new();
    let e = env_with("gate-expiry", Some(handler));
    let mut cfg = e.config(true);
    cfg.gate_wait = Duration::from_millis(300);
    let refuse_max = Duration::from_millis(600);
    cfg.gate_refuse_max = refuse_max;
    let r = proxyd::start(cfg).unwrap();
    let (sock, admin) = (r.controller_socket.clone(), r.admin_socket.clone());
    let id = br#"{"id":"abcdef12abcdef12abcdef12abcdef12"}"#;
    let busy = |path: &str| {
        let t = Instant::now();
        let (s, v) = send(&admin, "POST", path, id);
        assert_eq!(
            (s, v["code"].as_str()),
            (409, Some("reset.busy")),
            "{path}: {v}"
        );
        assert!(t.elapsed() >= Duration::from_millis(300), "{path}");
        assert!(t.elapsed() < Duration::from_secs(5), "{path}");
    };
    // R2 against a changing call under way: refused after the wait, nothing recorded.
    let s1 = sock.clone();
    let holder = hold.hold(move || {
        send(
            &s1,
            "POST",
            "/v1.44/containers/create?name=i3cm-basis-kernel",
            br#"{"Image":"x"}"#,
        )
    });
    busy("/admin/reset-state");
    assert!(r.proxy.latch().reset.is_none());
    hold.let_go();
    holder.join().unwrap();
    assert_eq!(send(&admin, "POST", "/admin/reset-state", id).0, 200);
    // In the window a stop holds the gate; reset-abort and reset-done wait and give up.
    for path in ["/admin/reset-abort", "/admin/reset-done"] {
        let s2 = sock.clone();
        let holder = hold.hold(move || send(&s2, "POST", "/v1.44/containers/abc/stop", b""));
        let gave_up = Instant::now();
        busy(path);
        assert!(r.proxy.latch().reset.is_some(), "{path}");
        hold.let_go();
        holder.join().unwrap();
        // The last holder is done, and the refusal holds on: it ends only when a reset-*
        // gets the gate or after gate_refuse_max.
        let (s, v) = send(&sock, "POST", "/v1.44/containers/abc/stop", b"");
        assert_eq!((s, v["code"].as_str()), (409, Some("reset.busy")), "{v}");
        // The refusal begins when the writer gives up (after gate_wait) and lasts
        // gate_refuse_max; wait past both with room to spare.
        let left = (gave_up + Duration::from_millis(300) + refuse_max + Duration::from_millis(500))
            .saturating_duration_since(Instant::now());
        std::thread::sleep(left);
    }
    assert_eq!(send(&admin, "POST", "/admin/reset-abort", id).0, 200);
    assert!(r.proxy.latch().reset.is_none());
}

/// A changing call whose client goes away while the runtime still works holds the gate
/// until the runtime has answered, and not a moment longer: then a reset-state gets the gate
/// at once, the window turns changing calls away, and after reset-abort they pass again.
#[test]
fn a_holder_whose_connection_breaks_sets_the_gate_free_with_the_answer_of_the_runtime() {
    let (hold, handler) = Hold::new();
    let e = env_with("gate-broken", Some(handler));
    let mut cfg = e.config(true);
    cfg.gate_wait = Duration::from_secs(5);
    let r = proxyd::start(cfg).unwrap();
    let (sock, admin) = (r.controller_socket.clone(), r.admin_socket.clone());
    let id = br#"{"id":"abcdef12abcdef12abcdef12abcdef12"}"#;
    // The client sends a stop and closes its connection while the runtime holds.
    let s1 = sock.clone();
    let holder = hold.hold(move || {
        let mut c = std::os::unix::net::UnixStream::connect(&s1).unwrap();
        c.write_all(
            b"POST /v1.44/containers/abc/stop HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
        )
        .unwrap();
        c.flush().unwrap();
        drop(c);
    });
    holder.join().unwrap();
    // The reset waits: the stop still holds the gate while the runtime works.
    let a1 = admin.clone();
    let reset = std::thread::spawn(move || {
        let (s, v) = send(&a1, "POST", "/admin/reset-state", id);
        (s, v, Instant::now())
    });
    std::thread::sleep(Duration::from_millis(400));
    assert!(
        !reset.is_finished(),
        "the gate was free while the runtime still worked"
    );
    assert!(r.proxy.latch().reset.is_none());
    let let_go = Instant::now();
    hold.let_go();
    let (s, v, at) = reset.join().unwrap();
    assert_eq!(s, 200, "{v}");
    assert!(
        at.duration_since(let_go) < Duration::from_secs(1),
        "the reset got the gate only {:?} after the runtime answered",
        at.duration_since(let_go)
    );
    // In the window a changing call is turned away (not reset.busy) ...
    let create = || {
        send(
            &sock,
            "POST",
            "/v1.44/containers/create?name=i3cm-basis-kernel",
            br#"{"Image":"x"}"#,
        )
    };
    let (s, v) = create();
    assert_eq!(
        (s, v["code"].as_str()),
        (409, Some("reset.in_progress")),
        "{v}"
    );
    // ... and after reset-abort it passes the gate again.
    assert_eq!(send(&admin, "POST", "/admin/reset-abort", id).0, 200);
    assert!(r.proxy.latch().reset.is_none());
    let (s, v) = create();
    assert!(
        !matches!(v["code"].as_str(), Some("reset.busy" | "reset.in_progress")),
        "{s} {v}"
    );
}

#[test]
fn the_data_volumes_are_read_within_their_deadline() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let slow = Arc::new(AtomicBool::new(false));
    let s2 = slow.clone();
    let handler: Handler = Arc::new(move |r: &Recorded| {
        if r.method == "GET" && r.path() == "/v1.44/volumes" && s2.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(800));
        }
        None
    });
    let e = env_with("gate-volumes", Some(handler));
    let mut cfg = e.config(true);
    cfg.gate_runtime_deadline = Duration::from_millis(200);
    let r = proxyd::start(cfg).unwrap();
    slow.store(true, Ordering::SeqCst);
    let t = Instant::now();
    let (s, v) = send(
        &r.admin_socket,
        "POST",
        "/admin/reset-state",
        br#"{"id":"abcdef12abcdef12abcdef12abcdef12"}"#,
    );
    assert_eq!(
        (s, v["code"].as_str()),
        (502, Some("runtime.unavailable")),
        "{v}"
    );
    assert!(t.elapsed() < Duration::from_millis(700));
    assert!(r.proxy.latch().reset.is_none());
    slow.store(false, Ordering::SeqCst);
}

#[test]
fn an_answer_nobody_takes_is_dropped_after_its_deadline() {
    let e = env("answer-deadline");
    // A long list of containers of the instance: more than the socket buffers hold.
    let many: Vec<Value> = (0..300)
        .map(|i| {
            json!({"Id": format!("{i:064x}"), "Names": [format!("/i3cm-x-{i}")],
                   "State": "running",
                   "Labels": {"i3cm.instance": "i3cm", "i3cm.note": "x".repeat(8 * 1024)}})
        })
        .collect();
    *e.runtime.containers.lock().unwrap() = Value::Array(many);
    let mut cfg = e.config(true);
    cfg.answer_timeout = Duration::from_millis(200);
    let r = proxyd::start(cfg).unwrap();
    let mut s = UnixStream::connect(&r.controller_socket).unwrap();
    write!(
        s,
        "GET /v1.44/containers/json?all=1 HTTP/1.1\r\nHost: x\r\n\r\n"
    )
    .unwrap();
    // Nobody reads for a while: the proxy gives up the write and closes.
    std::thread::sleep(Duration::from_millis(1500));
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut got = Vec::new();
    let _ = s.read_to_end(&mut got);
    let text = String::from_utf8_lossy(&got);
    let length: usize = text
        .lines()
        .find_map(|l| {
            l.strip_prefix("Content-Length: ")
                .or(l.strip_prefix("content-length: "))
        })
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(usize::MAX);
    let body = got
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| got.len() - p - 4)
        .unwrap_or(0);
    assert!(body < length, "the whole answer of {length} bytes arrived");
    // The proxy serves the next caller.
    assert_eq!(send(&r.controller_socket, "GET", "/i3cm/trust", b"").0, 200);
}

#[test]
fn after_a_writer_gave_up_the_gate_runs_empty_and_reset_calls_still_wait() {
    let (hold, handler) = Hold::new();
    let e = env_with("gate-refuse", Some(handler));
    let mut cfg = e.config(true);
    cfg.gate_wait = Duration::from_millis(300);
    let r = proxyd::start(cfg).unwrap();
    let (sock, admin) = (r.controller_socket.clone(), r.admin_socket.clone());
    let id = br#"{"id":"abcdef12abcdef12abcdef12abcdef12"}"#;
    let s1 = sock.clone();
    let holder = hold.hold(move || {
        send(
            &s1,
            "POST",
            "/v1.44/containers/create?name=i3cm-basis-kernel",
            br#"{"Image":"x"}"#,
        )
    });
    let (s, v) = send(&admin, "POST", "/admin/reset-state", id);
    assert_eq!((s, v["code"].as_str()), (409, Some("reset.busy")), "{v}");
    // While the holder holds: new changing calls are turned away at once, at both sockets.
    let t = Instant::now();
    let (s, v) = send(&sock, "POST", "/i3cm/host", br#"{"host":"h1"}"#);
    assert_eq!((s, v["code"].as_str()), (409, Some("reset.busy")), "{v}");
    let (s, v) = send(
        &admin,
        "POST",
        "/admin/invite",
        br#"{"tenant":"acme","login":"bob"}"#,
    );
    assert_eq!((s, v["code"].as_str()), (409, Some("reset.busy")), "{v}");
    assert!(t.elapsed() < Duration::from_millis(250));
    // The calls of the reset are not turned away: they wait for the gate themselves.
    let t = Instant::now();
    let (s, v) = send(&admin, "POST", "/admin/reset-state", id);
    assert_eq!((s, v["code"].as_str()), (409, Some("reset.busy")), "{v}");
    assert!(t.elapsed() >= Duration::from_millis(300));
    // Once the holder is done, the gate is free: R2 gets it at once, and the refusal ends.
    hold.let_go();
    holder.join().unwrap();
    let t = Instant::now();
    assert_eq!(send(&admin, "POST", "/admin/reset-state", id).0, 200);
    assert!(t.elapsed() < Duration::from_millis(250));
    assert!(r.proxy.latch().reset.is_some());
    // In the window a stop passes the window without t or with t of at most 10, not with 30.
    // The window reads the query decoded, as the policy and the runtime do.
    for (query, in_window) in [
        ("", false),
        ("?t=10", false),
        ("?t=%31%30", false),
        ("?%74=5", false),
        ("?t=30", true),
        ("?t=x", true),
        ("?%74=600", true),
        ("?t=%36%30%30", true),
        ("?t=+600", true),
        ("?t=%2B5", true),
        ("?t=", true),
        ("?T=5", true),
        ("?%54=600", true),
        ("?t=5&x=1", true),
    ] {
        let target = format!("/v1.44/containers/abc/stop{query}");
        let (s, v) = send(&sock, "POST", &target, b"");
        assert_eq!(
            v["code"].as_str() == Some("reset.in_progress"),
            in_window,
            "{target}: {s} {v}"
        );
    }
    // A key given twice, also once encoded, never reaches the runtime.
    for query in ["?t=5&t=5", "?t=5&%74=600", "?t=%zz"] {
        let target = format!("/v1.44/containers/abc/stop{query}");
        let (s, v) = send(&sock, "POST", &target, b"");
        assert!((400..500).contains(&s), "{target}: {s} {v}");
        assert!(
            !e.runtime
                .all()
                .iter()
                .any(|r| r.path().ends_with("/stop") && r.target.contains("600")),
            "{target}"
        );
    }
    assert_eq!(send(&admin, "POST", "/admin/reset-abort", id).0, 200);
    // After the refusal: changing calls are taken again.
    let (s, v) = send(&sock, "POST", "/i3cm/host", br#"{"host":"h1"}"#);
    assert_eq!(s, 200, "{v}");
}

#[test]
fn an_answer_nobody_takes_does_not_hold_the_gate() {
    use std::io::Write;
    let e = env("gate-untaken");
    let mut cfg = e.config(true);
    cfg.gate_wait = Duration::from_millis(300);
    let r = proxyd::start(cfg).unwrap();
    // A changing call whose answer is never read; the connection stays open.
    let mut s = std::os::unix::net::UnixStream::connect(&r.controller_socket).unwrap();
    s.write_all(
        b"POST /v1.44/containers/abc/stop HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let t = Instant::now();
    let (st, v) = send(
        &r.admin_socket,
        "POST",
        "/admin/reset-state",
        br#"{"id":"abcdef12abcdef12abcdef12abcdef12"}"#,
    );
    assert_eq!(st, 200, "{v}");
    assert!(t.elapsed() < Duration::from_millis(250));
    drop(s);
}

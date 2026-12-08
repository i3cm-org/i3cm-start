//! The other endpoints: paths, queries, headers, images, networks, volumes, own operations.

mod common;
use common::*;
use policy::role::Role;
use policy::{check_request, Request};
use serde_json::json;

fn get(target: &str) -> policy::Verdict {
    let s = solo_dev();
    call(&s, &view(&s), "GET", target)
}

// --- paths

#[test]
fn info_endpoints() {
    for t in ["/v1.44/_ping", "/v1.44/version", "/v1.44/info"] {
        assert_allow(&get(t));
    }
}

#[test]
fn libpod_is_closed() {
    assert_deny(&get("/v1.44/libpod/info"), "path.libpod");
    let s = solo_dev();
    let v = view(&s);
    assert_deny(
        &call(&s, &v, "POST", "/v1.44/libpod/containers/create"),
        "path.libpod",
    );
    assert_deny(
        &call(&s, &v, "POST", "/v1.44/libpod/play/kube"),
        "path.libpod",
    );
    assert_deny(
        &call(&s, &v, "POST", "/libpod/containers/create"),
        "path.libpod",
    );
}

#[test]
fn double_slash() {
    let s = solo_dev();
    assert_deny(
        &call(&s, &view(&s), "POST", "/v1.44//containers/create"),
        "path.invalid",
    );
}

#[test]
fn percent_encoding() {
    assert_deny(&get("/v1.44/containers/%2e%2e/json"), "path.encoded");
}

#[test]
fn dot_segments() {
    assert_deny(&get("/v1.44/containers/../info"), "path.dots");
    assert_deny(&get("/v1.44/./info"), "path.dots");
}

#[test]
fn wrong_version_prefix() {
    assert_deny(&get("/v1.41/info"), "path.version");
    assert_deny(&get("/info"), "path.version");
    assert_deny(&get("/v1.44.0/info"), "path.version");
}

#[test]
fn trailing_slash() {
    assert_deny(&get("/v1.44/info/"), "path.invalid");
}

#[test]
fn wrong_name_in_query() {
    let s = solo_dev();
    let (_, body) = valid(&s, Role::Drone);
    assert_deny(
        &create(&s, &view(&s), "i3cm-d0000000001-tool-x", &body),
        "name.mismatch",
    );
}

// --- headers and queries

#[test]
fn unknown_header() {
    let s = solo_dev();
    let v = check_request(
        &s,
        &view(&s),
        &Request {
            method: "GET",
            target: "/v1.44/info",
            headers: &[("X-Forwarded-For", "1.2.3.4")],
            body: b"",
        },
    );
    assert_deny(&v, "header.not_allowed");
}

#[test]
fn duplicate_query_key() {
    assert_deny(
        &get("/v1.44/containers/json?all=1&all=0"),
        "query.duplicate",
    );
}

#[test]
fn unknown_query_key() {
    assert_deny(&get("/v1.44/info?x=1"), "query.not_allowed");
}

#[test]
fn body_on_a_get() {
    let s = solo_dev();
    assert_deny(
        &call_body(&s, &view(&s), "GET", "/v1.44/info", b"{}"),
        "body.not_allowed",
    );
}

// --- never allowed

#[test]
fn never_allowed_calls() {
    let s = solo_dev();
    let mut v = view(&s);
    let id = add_container(&mut v, &s, "i3cm-d0000000001-drone", E, Role::Drone, B);
    for (m, t) in [
        ("POST", format!("/v1.44/containers/{id}/exec")),
        ("POST", format!("/v1.44/containers/{id}/attach")),
        ("POST", format!("/v1.44/commit?container={id}")),
        ("POST", format!("/v1.44/containers/{id}/update")),
        ("POST", format!("/v1.44/containers/{id}/rename?name=x")),
        ("POST", format!("/v1.44/containers/{id}/kill")),
        ("POST", format!("/v1.44/containers/{id}/restart")),
        ("POST", format!("/v1.44/containers/{id}/pause")),
        ("GET", format!("/v1.44/containers/{id}/export")),
        ("POST", "/v1.44/build".to_string()),
        ("POST", "/v1.44/images/load".to_string()),
        ("POST", format!("/v1.44/images/{DRONE_IMAGE}/tag?repo=x")),
        ("POST", format!("/v1.44/images/{DRONE_IMAGE}/push")),
        ("POST", "/v1.44/containers/prune".to_string()),
        ("POST", "/v1.44/volumes/prune".to_string()),
        ("POST", "/v1.44/swarm/init".to_string()),
        ("GET", "/v1.44/plugins".to_string()),
        ("POST", "/v1.44/auth".to_string()),
        ("GET", "/v1.44/events".to_string()),
        ("GET", "/v1.44/system/df".to_string()),
    ] {
        let verdict = call(&s, &v, m, &t);
        assert!(!verdict.is_allow(), "{m} {t} must be denied");
    }
}

#[test]
fn import_via_images_create() {
    let s = solo_dev();
    let v = call(
        &s,
        &view(&s),
        "POST",
        "/v1.44/images/create?fromSrc=-&repo=x",
    );
    assert_deny(&v, "query.not_allowed");
}

#[test]
fn networks_connect_is_closed() {
    let s = solo_dev();
    let mut v = view(&s);
    let id = add_container(&mut v, &s, "i3cm-d0000000001-drone", E, Role::Drone, B);
    let body = serde_json::to_vec(&json!({"Container": id})).unwrap();
    let r = call_body(&s, &v, "POST", "/v1.44/networks/i3cm-db/connect", &body);
    assert_deny(&r, "network.connect");
    let r = call_body(&s, &v, "POST", "/v1.44/networks/i3cm-db/disconnect", &body);
    assert_deny(&r, "network.connect");
}

// --- containers by id

fn with_containers() -> (policy::ProxyState, policy::RuntimeView, Vec<String>) {
    let s = solo_dev();
    let mut v = view(&s);
    let drone = add_container(&mut v, &s, "i3cm-d0000000001-drone", E, Role::Drone, B);
    let secret = add_container(
        &mut v,
        &s,
        "i3cm-d0000000001-secret-0a1b2c3d",
        E,
        Role::Secret,
        1,
    );
    let pkg = add_container(&mut v, &s, "i3cm-basis-pkg-0a1b2c3d", "basis", Role::Pkg, 0);
    let cli = add_container(
        &mut v,
        &s,
        "i3cm-basis-kernel-cli-0a1b2c3d",
        "basis",
        Role::KernelCli,
        0,
    );
    // The i3cm-start container itself carries no label.
    v.containers.push(policy::state::ContainerInfo {
        id: "f".repeat(64),
        name: "i3cm-start".into(),
        ..Default::default()
    });
    (s, v, vec![drone, secret, pkg, cli])
}

#[test]
fn inspect_own_container() {
    let (s, v, ids) = with_containers();
    assert_allow(&call(
        &s,
        &v,
        "GET",
        &format!("/v1.44/containers/{}/json", ids[0]),
    ));
    assert_allow(&call(
        &s,
        &v,
        "GET",
        "/v1.44/containers/i3cm-d0000000001-drone/json",
    ));
}

#[test]
fn inspect_the_start_container() {
    let (s, v, _) = with_containers();
    assert_deny(
        &call(&s, &v, "GET", "/v1.44/containers/i3cm-start/json"),
        "container.foreign",
    );
    let t = format!("/v1.44/containers/{}/json", "f".repeat(64));
    assert_deny(&call(&s, &v, "GET", &t), "container.foreign");
}

#[test]
fn id_prefix_is_not_resolved() {
    let (s, v, ids) = with_containers();
    let t = format!("/v1.44/containers/{}/json", &ids[0][..12]);
    assert_deny(&call(&s, &v, "GET", &t), "container.foreign");
}

#[test]
fn container_list() {
    assert_allow(&get(
        "/v1.44/containers/json?all=1&filters=%7B%22label%22%3A%5B%22i3cm.instance%3Di3cm%22%5D%7D",
    ));
}

#[test]
fn logs() {
    let (s, mut v, ids) = with_containers();
    let t = |id: &str, q: &str| format!("/v1.44/containers/{id}/logs?{q}");
    assert_allow(&call(
        &s,
        &v,
        "GET",
        &t(&ids[0], "stdout=1&stderr=1&tail=200"),
    ));
    assert_deny(
        &call(&s, &v, "GET", &t(&ids[0], "stdout=1&follow=1&tail=200")),
        "logs.follow",
    );
    assert_deny(&call(&s, &v, "GET", &t(&ids[0], "stdout=1")), "logs.limit");
    assert_deny(&call(&s, &v, "GET", &t(&ids[0], "tail=all")), "logs.limit");
    assert_allow(&call(&s, &v, "GET", &t(&ids[3], "stdout=1&tail=100")));
    v.containers[3].logs_taken = true;
    assert_deny(
        &call(&s, &v, "GET", &t(&ids[3], "stdout=1&tail=100")),
        "logs.once",
    );
}

#[test]
fn stats() {
    let (s, v, ids) = with_containers();
    let t = |q: &str| format!("/v1.44/containers/{}/stats{q}", ids[0]);
    assert_allow(&call(&s, &v, "GET", &t("?stream=false")));
    assert_deny(&call(&s, &v, "GET", &t("")), "stats.stream");
    assert_deny(&call(&s, &v, "GET", &t("?stream=true")), "stats.stream");
}

#[test]
fn top_with_fixed_arguments_only() {
    let (s, v, ids) = with_containers();
    let t = |q: &str| format!("/v1.44/containers/{}/top?ps_args={q}", ids[0]);
    assert_allow(&call(&s, &v, "GET", &t("-eo%20huser,hgroup,pid")));
    assert_allow(&call(&s, &v, "GET", &t("-eo+huser,hgroup,pid")));
    assert_deny(&call(&s, &v, "GET", &t("aux")), "top.args");
    let t2 = format!("/v1.44/containers/{}/top", ids[0]);
    assert_deny(&call(&s, &v, "GET", &t2), "top.args");
}

#[test]
fn start_stop_delete() {
    let (s, v, ids) = with_containers();
    assert_allow(&call(
        &s,
        &v,
        "POST",
        &format!("/v1.44/containers/{}/start", ids[0]),
    ));
    assert_allow(&call(
        &s,
        &v,
        "POST",
        &format!("/v1.44/containers/{}/stop?t=30", ids[0]),
    ));
    // `t` is one to four decimal digits, decoded: no sign, no space, no fifth digit.
    for t in ["99999", "%2B5", "+5", "%205", "5%20", "", "-1", "00005"] {
        assert_deny(
            &call(
                &s,
                &v,
                "POST",
                &format!("/v1.44/containers/{}/stop?t={t}", ids[0]),
            ),
            "query.invalid",
        );
    }
    for t in ["%35", "0", "0600"] {
        assert_allow(&call(
            &s,
            &v,
            "POST",
            &format!("/v1.44/containers/{}/stop?t={t}", ids[0]),
        ));
    }
    assert_allow(&call(
        &s,
        &v,
        "DELETE",
        &format!("/v1.44/containers/{}", ids[0]),
    ));
    assert_deny(
        &call(
            &s,
            &v,
            "DELETE",
            &format!("/v1.44/containers/{}?force=1", ids[0]),
        ),
        "query.not_allowed",
    );
}

#[test]
fn secret_and_pkg_are_never_started() {
    let (s, v, ids) = with_containers();
    assert_deny(
        &call(
            &s,
            &v,
            "POST",
            &format!("/v1.44/containers/{}/start", ids[1]),
        ),
        "start.never",
    );
    assert_deny(
        &call(
            &s,
            &v,
            "POST",
            &format!("/v1.44/containers/{}/start", ids[2]),
        ),
        "start.never",
    );
}

#[test]
fn reading_an_archive_is_closed() {
    let (s, v, ids) = with_containers();
    let t = format!("/v1.44/containers/{}/archive?path=/run/secrets", ids[1]);
    assert_deny(&call(&s, &v, "GET", &t), "archive.read");
    assert_deny(&call(&s, &v, "HEAD", &t), "archive.read");
}

// --- images

fn pull(state: &policy::ProxyState, from: &str) -> policy::Verdict {
    call(
        state,
        &view(state),
        "POST",
        &format!("/v1.44/images/create?fromImage={from}"),
    )
}

#[test]
fn pull_pinned_image() {
    let s = solo_dev();
    assert_allow(&pull(&s, &pinned(DRONE_IMAGE)));
    assert_allow(&pull(&s, &pinned(PG_IMAGE)));
    assert_allow(&pull(&s, &pinned(OWN_IMAGE)));
}

#[test]
fn pull_without_digest() {
    let s = solo_dev();
    assert_deny(&pull(&s, DRONE_IMAGE), "image.no_digest");
    assert_deny(
        &pull(&s, &format!("{DRONE_IMAGE}:latest")),
        "image.no_digest",
    );
}

#[test]
fn pull_from_untrusted_registry() {
    let s = solo_dev();
    assert_deny(
        &pull(&s, &pinned("quay.io/i3cm-org/i3cm-drone")),
        "image.untrusted_registry",
    );
    assert_deny(
        &pull(&s, &pinned("ghcr.io/i3cm-org-evil/x")),
        "image.untrusted_registry",
    );
}

#[test]
fn pull_in_other_spellings() {
    let s = solo_dev();
    for name in [
        "GHCR.IO/i3cm-org/i3cm-drone",
        "ghcr.io:443/i3cm-org/i3cm-drone",
        "ghcr.io./i3cm-org/i3cm-drone",
        "index.docker.io/library/postgres",
        "registry-1.docker.io/library/postgres",
        "docker.io/postgres",
        "ghcr.io/I3CM-ORG/i3cm-drone",
    ] {
        assert_deny(&pull(&s, &pinned(name)), "image.not_canonical");
    }
}

#[test]
fn pull_with_port_or_at_trick() {
    let s = solo_dev();
    assert_deny(
        &pull(&s, &pinned("ghcr.io:5000/i3cm-org/i3cm-drone")),
        "image.untrusted_registry",
    );
    assert_deny(
        &pull(
            &s,
            &format!("ghcr.io/i3cm-org@evil.example/x@sha256:{DIGEST}"),
        ),
        "image.no_digest",
    );
    assert_deny(
        &pull(&s, &pinned("evil.example/ghcr.io/i3cm-org/i3cm-drone")),
        "image.untrusted_registry",
    );
    assert_deny(&pull(&s, &pinned("postgres")), "image.no_registry");
}

#[test]
fn pull_unknown_org_image() {
    let s = solo_dev();
    assert_deny(
        &pull(&s, &pinned("ghcr.io/i3cm-org/unlisted")),
        "image.unknown",
    );
}

#[test]
fn pull_with_extra_query() {
    let s = solo_dev();
    let t = format!(
        "/v1.44/images/create?fromImage={}&tag=latest",
        pinned(DRONE_IMAGE)
    );
    assert_deny(&call(&s, &view(&s), "POST", &t), "query.not_allowed");
    let t = format!(
        "/v1.44/images/create?fromImage={}&platform=linux/arm64",
        pinned(DRONE_IMAGE)
    );
    assert_deny(&call(&s, &view(&s), "POST", &t), "query.not_allowed");
}

#[test]
fn pull_with_registry_auth() {
    let s = solo_dev();
    let t = format!("/v1.44/images/create?fromImage={}", pinned(DRONE_IMAGE));
    let v = check_request(
        &s,
        &view(&s),
        &Request {
            method: "POST",
            target: &t,
            headers: &[("X-Registry-Auth", "e30=")],
            body: b"",
        },
    );
    assert_deny(&v, "header.registry_auth");
}

#[test]
fn image_list_inspect_delete() {
    let s = solo_dev();
    let v = view(&s);
    assert_allow(&call(&s, &v, "GET", "/v1.44/images/json"));
    assert_allow(&call(
        &s,
        &v,
        "GET",
        &format!("/v1.44/images/{}/json", pinned(DRONE_IMAGE)),
    ));
    assert_allow(&call(
        &s,
        &v,
        "DELETE",
        &format!("/v1.44/images/{}", pinned(DRONE_IMAGE)),
    ));
    assert_allow(&call(
        &s,
        &v,
        "DELETE",
        &format!("/v1.44/images/{}?force=false", pinned(DRONE_IMAGE)),
    ));
    assert_deny(
        &call(
            &s,
            &v,
            "DELETE",
            &format!("/v1.44/images/{}?force=true", pinned(DRONE_IMAGE)),
        ),
        "image.force",
    );
}

// --- networks

fn net_create(state: &policy::ProxyState, body: serde_json::Value) -> policy::Verdict {
    let bytes = serde_json::to_vec(&body).unwrap();
    call_body(
        state,
        &view(state),
        "POST",
        "/v1.44/networks/create",
        &bytes,
    )
}

fn net_labels(state: &policy::ProxyState, dep: &str) -> serde_json::Value {
    serde_json::to_value(labels(state, dep, None)).unwrap()
}

#[test]
fn create_networks() {
    let s = solo_dev();
    let l = net_labels(&s, "basis");
    assert_allow(&net_create(
        &s,
        json!({"Name": "i3cm-db", "Driver": "bridge", "Internal": true, "Labels": l}),
    ));
    assert_allow(&net_create(
        &s,
        json!({"Name": "i3cm-basis", "Driver": "bridge", "Labels": l}),
    ));
    assert_allow(&net_create(
        &s,
        json!({"Name": "i3cm-ctl", "Internal": true, "Labels": l}),
    ));
    let le = net_labels(&s, E);
    assert_allow(&net_create(
        &s,
        json!({"Name": "i3cm-d0000000001-innen", "Internal": true, "Labels": le}),
    ));
    assert_allow(&net_create(
        &s,
        json!({"Name": "i3cm-d0000000001-aussen", "Labels": le}),
    ));
    assert_allow(&net_create(
        &s,
        json!({"Name": "i3cm-relay", "Internal": true, "Labels": l,
               "IPAM": {"Driver": "default", "Config": [{"Subnet": "10.89.7.0/28"}]}}),
    ));
}

#[test]
fn create_network_denials() {
    let s = solo_dev();
    let l = net_labels(&s, "basis");
    assert_deny(
        &net_create(
            &s,
            json!({"Name": "i3cm-evil", "Internal": true, "Labels": l}),
        ),
        "network.name",
    );
    assert_deny(
        &net_create(
            &s,
            json!({"Name": "i3cm-db", "Driver": "macvlan", "Internal": true, "Labels": l}),
        ),
        "network.driver",
    );
    assert_deny(
        &net_create(
            &s,
            json!({"Name": "i3cm-db", "Internal": true, "Labels": l,
                               "Options": {"com.docker.network.bridge.name": "br0"}}),
        ),
        "network.options",
    );
    assert_deny(
        &net_create(&s, json!({"Name": "i3cm-db", "Labels": l})),
        "network.internal",
    );
    assert_deny(
        &net_create(
            &s,
            json!({"Name": "i3cm-basis", "Internal": true, "Labels": l}),
        ),
        "network.internal",
    );
    assert_deny(
        &net_create(
            &s,
            json!({"Name": "i3cm-db", "Internal": true, "Labels": net_labels(&s, E)}),
        ),
        "label.deployment",
    );
    let mut foreign = l.clone();
    foreign["i3cm.instance"] = json!("t2");
    assert_deny(
        &net_create(
            &s,
            json!({"Name": "i3cm-db", "Internal": true, "Labels": foreign}),
        ),
        "label.instance",
    );
    assert_deny(
        &net_create(
            &s,
            json!({"Name": "i3cm-d0000000099-innen", "Internal": true,
                               "Labels": net_labels(&s, "d0000000099")}),
        ),
        "deployment.unknown",
    );
    assert_deny(
        &net_create(
            &s,
            json!({"Name": "i3cm-relay", "Internal": true, "Labels": l,
                               "IPAM": {"Config": [{"Subnet": "8.8.8.0/24"}]}}),
        ),
        "network.ipam",
    );
    assert_deny(
        &net_create(
            &s,
            json!({"Name": "i3cm-relay", "Internal": true, "Labels": l, "Scope": "swarm"}),
        ),
        "body.invalid",
    );
}

#[test]
fn delete_networks() {
    let s = solo_dev();
    let mut v = view(&s);
    v.networks.extend(view(&named_state("t2")).networks);
    assert_allow(&call(
        &s,
        &v,
        "DELETE",
        "/v1.44/networks/i3cm-d0000000001-innen",
    ));
    assert_deny(
        &call(&s, &v, "DELETE", "/v1.44/networks/i3cm-t2-db"),
        "network.foreign",
    );
    assert_deny(
        &call(&s, &v, "DELETE", "/v1.44/networks/bridge"),
        "network.foreign",
    );
}

// --- volumes

fn vol_create(state: &policy::ProxyState, body: serde_json::Value) -> policy::Verdict {
    let bytes = serde_json::to_vec(&body).unwrap();
    call_body(state, &view(state), "POST", "/v1.44/volumes/create", &bytes)
}

#[test]
fn no_data_volume_is_created_on_a_ready_instance() {
    let mut s = solo_dev();
    let l = net_labels(&s, "basis");
    for name in ["i3cm_pgdata", "i3cm_modules", "i3cm_data"] {
        let body = json!({"Name": name, "Driver": "local", "Labels": l});
        assert_allow(&vol_create(&s, body.clone()));
        s.ready = true;
        assert_deny(&vol_create(&s, body), "volume.after_ready");
        s.ready = false;
    }
    // Other volumes of the base set stay possible after "ready".
    s.ready = true;
    assert_allow(&vol_create(&s, json!({"Name": "i3cm_pkg", "Labels": l})));
    assert_allow(&vol_create(
        &s,
        json!({"Name": "i3cm-basis-secret", "Labels": l}),
    ));
}

#[test]
fn create_volumes() {
    let s = solo_dev();
    let l = net_labels(&s, "basis");
    assert_allow(&vol_create(
        &s,
        json!({"Name": "i3cm_pgdata", "Driver": "local", "Labels": l}),
    ));
    assert_allow(&vol_create(
        &s,
        json!({"Name": "i3cm-basis-secret", "Labels": l}),
    ));
    assert_allow(&vol_create(
        &s,
        json!({"Name": "i3cm-backup-20261206T010203Z", "Labels": l}),
    ));
    assert_allow(&vol_create(
        &s,
        json!({"Name": format!("i3cm-runner-{}", &DIGEST[..12]), "Labels": l}),
    ));
    let le = serde_json::to_value(labels(&s, E, Some(B))).unwrap();
    assert_allow(&vol_create(
        &s,
        json!({"Name": "i3cm-d0000000001-secret", "Labels": le}),
    ));
}

#[test]
fn create_volume_denials() {
    let s = solo_dev();
    let l = net_labels(&s, "basis");
    // Volume with driver options (a host directory in disguise).
    assert_deny(
        &vol_create(
            &s,
            json!({"Name": "i3cm_pgdata", "Labels": l,
                               "DriverOpts": {"type": "none", "o": "bind", "device": "/"}}),
        ),
        "volume.options",
    );
    assert_deny(
        &vol_create(
            &s,
            json!({"Name": "i3cm_pgdata", "Driver": "nfs", "Labels": l}),
        ),
        "volume.driver",
    );
    assert_deny(
        &vol_create(&s, json!({"Name": "anything", "Labels": l})),
        "volume.name",
    );
    assert_deny(
        &vol_create(&s, json!({"Name": "i3cm-backup-2026", "Labels": l})),
        "volume.name",
    );
    // The deployment's volume needs the block label of the deployment.
    let le = net_labels(&s, E);
    assert_deny(
        &vol_create(&s, json!({"Name": "i3cm-d0000000001-data", "Labels": le})),
        "label.missing",
    );
    let wrong = serde_json::to_value(labels(&s, E, Some(B2))).unwrap();
    assert_deny(
        &vol_create(
            &s,
            json!({"Name": "i3cm-d0000000001-data", "Labels": wrong}),
        ),
        "block.mismatch",
    );
    // Certificates only in a backend; the result volume only by the proxy itself.
    assert_deny(
        &vol_create(&s, json!({"Name": "i3cm_certs", "Labels": l})),
        "volume.not_available",
    );
    assert_deny(
        &vol_create(&s, json!({"Name": "i3cm-basis-out", "Labels": l})),
        "volume.proxy_only",
    );
    let mut out = solo_dev();
    out.features.cli_out = true;
    assert_deny(
        &vol_create(&out, json!({"Name": "i3cm-basis-out", "Labels": l})),
        "volume.proxy_only",
    );
    assert_deny(
        &call(&out, &view(&out), "DELETE", "/v1.44/volumes/i3cm-basis-out"),
        "volume.proxy_only",
    );
    let mut open = solo_dev();
    open.backup_open = Some("i3cm-backup-20261205T180000Z".into());
    assert_deny(
        &vol_create(
            &open,
            json!({"Name": "i3cm-backup-20261206T010203Z", "Labels": l}),
        ),
        "backup.open",
    );
}

#[test]
fn delete_volumes() {
    let mut s = solo_dev();
    let mut v = view(&s);
    v.volumes.extend(view(&named_state("t2")).volumes);
    let del = |s: &policy::ProxyState, v: &policy::RuntimeView, n: &str| {
        call(s, v, "DELETE", &format!("/v1.44/volumes/{n}"))
    };
    assert_allow(&del(&s, &v, "i3cm-d0000000001-data"));
    assert_allow(&del(&s, &v, "i3cm-basis-secret"));
    for protected in [
        "i3cm_pgdata",
        "i3cm_modules",
        "i3cm_data",
        "i3cm_pkg",
        "i3cm_certs",
    ] {
        assert_deny(&del(&s, &v, protected), "volume.protected");
    }
    // Backups are never deleted ...
    assert_deny(
        &del(&s, &v, "i3cm-backup-20261205T180000Z"),
        "volume.protected",
    );
    // ... except the open one ...
    s.backup_open = Some("i3cm-backup-20261205T180000Z".into());
    assert_allow(&del(&s, &v, "i3cm-backup-20261205T180000Z"));
    assert_deny(
        &del(&s, &v, "i3cm-backup-20261204T180000Z"),
        "volume.protected",
    );
    assert_deny(&del(&s, &v, "i3cm-t2-d0000000001-data"), "volume.foreign");
    assert_deny(
        &call(
            &s,
            &v,
            "DELETE",
            "/v1.44/volumes/i3cm-d0000000001-data?force=1",
        ),
        "query.not_allowed",
    );
}

// --- own operations

#[test]
fn self_connect() {
    let s = solo_dev();
    assert_allow(&call(&s, &view(&s), "POST", "/i3cm/self-connect"));
    let mut v = view(&s);
    v.networks.retain(|n| n.name != "i3cm-ctl");
    assert_deny(
        &call(&s, &v, "POST", "/i3cm/self-connect"),
        "self_connect.no_network",
    );
    assert_deny(
        &call(&s, &view(&s), "POST", "/i3cm/self-connect?network=i3cm-db"),
        "endpoint.not_allowed",
    );
}

#[test]
fn take_file() {
    let mut s = solo_dev();
    let mut v = view(&s);
    v.out_file_ready = true;
    assert_deny(
        &call(&s, &v, "POST", "/i3cm/take-file"),
        "take_file.unavailable",
    );
    s.features.cli_out = true;
    assert_allow(&call(&s, &v, "POST", "/i3cm/take-file"));
    v.out_file_ready = false;
    assert_deny(&call(&s, &v, "POST", "/i3cm/take-file"), "take_file.empty");
}

/// The set of `POST` paths the policy admits at all is pinned: a new changing endpoint that
/// answers as a stream (`attach`, `exec`, `wait`, …) needs a decision about the gate of a
/// reset before it may be added here.
#[test]
fn the_set_of_admitted_post_paths_is_pinned() {
    let s = solo_dev();
    let v = view(&s);
    let candidates = [
        "/v1.44/containers/create",
        "/v1.44/containers/abc/start",
        "/v1.44/containers/abc/stop",
        "/v1.44/containers/abc/restart",
        "/v1.44/containers/abc/kill",
        "/v1.44/containers/abc/wait",
        "/v1.44/containers/abc/attach",
        "/v1.44/containers/abc/exec",
        "/v1.44/containers/abc/resize",
        "/v1.44/containers/abc/update",
        "/v1.44/containers/abc/rename",
        "/v1.44/containers/abc/pause",
        "/v1.44/containers/abc/unpause",
        "/v1.44/containers/prune",
        "/v1.44/exec/abc/start",
        "/v1.44/exec/abc/resize",
        "/v1.44/images/create",
        "/v1.44/images/load",
        "/v1.44/images/abc/push",
        "/v1.44/images/abc/tag",
        "/v1.44/images/prune",
        "/v1.44/build",
        "/v1.44/commit",
        "/v1.44/networks/create",
        "/v1.44/networks/abc/connect",
        "/v1.44/networks/abc/disconnect",
        "/v1.44/networks/prune",
        "/v1.44/volumes/create",
        "/v1.44/volumes/prune",
        "/v1.44/session",
        "/v1.44/swarm/init",
        "/v1.44/plugins/pull",
        "/v1.44/auth",
    ];
    let admitted: Vec<&str> = candidates
        .iter()
        .copied()
        .filter(|t| match call(&s, &v, "POST", t) {
            policy::Verdict::Allow => true,
            policy::Verdict::Deny(d) => {
                !matches!(d.code, "endpoint.not_allowed" | "network.connect")
            }
        })
        .collect();
    assert_eq!(
        admitted,
        [
            "/v1.44/containers/create",
            "/v1.44/containers/abc/start",
            "/v1.44/containers/abc/stop",
            "/v1.44/images/create",
            "/v1.44/networks/create",
            "/v1.44/volumes/create",
        ]
    );
}

/// The same for `PUT` and `DELETE`: the changing calls with other methods the policy admits.
#[test]
fn the_set_of_admitted_put_and_delete_paths_is_pinned() {
    let s = solo_dev();
    let v = view(&s);
    let candidates = [
        ("PUT", "/v1.44/containers/abc/archive"),
        ("PUT", "/v1.44/containers/abc"),
        ("PUT", "/v1.44/volumes/abc"),
        ("PUT", "/v1.44/images/abc"),
        ("PUT", "/v1.44/networks/abc"),
        ("PUT", "/v1.44/exec/abc"),
        ("DELETE", "/v1.44/containers/abc"),
        ("DELETE", "/v1.44/containers/abc/archive"),
        ("DELETE", "/v1.44/images/abc"),
        ("DELETE", "/v1.44/networks/abc"),
        ("DELETE", "/v1.44/volumes/abc"),
        ("DELETE", "/v1.44/exec/abc"),
        ("DELETE", "/v1.44/plugins/abc"),
        ("DELETE", "/v1.44/secrets/abc"),
        ("DELETE", "/v1.44/configs/abc"),
        ("DELETE", "/v1.44/swarm/leave"),
    ];
    let admitted: Vec<(&str, &str)> = candidates
        .iter()
        .copied()
        .filter(|(m, t)| match call(&s, &v, m, t) {
            policy::Verdict::Allow => true,
            policy::Verdict::Deny(d) => d.code != "endpoint.not_allowed",
        })
        .collect();
    assert_eq!(
        admitted,
        [
            ("PUT", "/v1.44/containers/abc/archive"),
            ("DELETE", "/v1.44/containers/abc"),
            ("DELETE", "/v1.44/images/abc"),
            ("DELETE", "/v1.44/networks/abc"),
            ("DELETE", "/v1.44/volumes/abc"),
        ]
    );
}

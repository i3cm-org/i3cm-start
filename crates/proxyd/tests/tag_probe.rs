//! The probe at a tag: the version the built proxy names in `GET /i3cm/self` (a constant built
//! in, one version for the whole workspace) equals the tag given in `I3CM_PROBE_TAG`
//! (`v<version>`). Without that variable it checks only that the proxy names the workspace
//! version. It proves that the tag fits the source and that the proxy names this version; not
//! that the file in a published image was built from this source, and nothing about the
//! release in the signed list (its start range is checked where the list is published).

mod common;
use common::*;
use serde_json::{json, Value};
use std::sync::Arc;

#[test]
fn the_own_version_matches_the_tag() {
    let image = format!("sha256:{}", "1".repeat(64));
    let digest = format!("sha256:{}", "2".repeat(64));
    let handler: Handler = Arc::new(move |r: &Recorded| {
        let j = |v: Value| serde_json::to_vec(&v).unwrap();
        if r.path() == format!("/v1.44/containers/{OWN_ID}/json") {
            return Some((
                200,
                j(json!({"Id": OWN_ID, "Image": image,
                    "Mounts": [{"Type": "bind", "Destination": SOCKET_MOUNT}]})),
            ));
        }
        (r.path() == format!("/v1.44/images/{image}/json")).then(|| {
            (
                200,
                j(json!({"Id": image,
                         "RepoDigests": [format!("ghcr.io/i3cm-org/i3cm-start@{digest}")]})),
            )
        })
    });
    let e = env_with("tag-probe", Some(handler));
    let r = e.start();
    let (status, me) = send(&r.controller_socket, "GET", "/i3cm/self", b"");
    assert_eq!(status, 200, "{me}");
    let version = me["version"].as_str().expect("the proxy names its version");
    assert_eq!(version, env!("CARGO_PKG_VERSION"));
    let Ok(tag) = std::env::var("I3CM_PROBE_TAG") else {
        return;
    };
    assert_eq!(
        tag.strip_prefix('v'),
        Some(version),
        "the tag {tag} and the version {version} differ"
    );
}

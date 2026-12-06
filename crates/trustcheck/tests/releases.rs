//! Releases against the target files of the same state: the keys of `images`, the references
//! to image, module and worker targets, and the uniqueness of `serial`.

use serde_json::{json, Value};
use std::collections::BTreeMap;
use trustcheck::files::{check_release, check_serials, parse_target_file, TargetFile};
use trustcheck::testing::{image_file, package_file};

const D: &str = "1111111111111111111111111111111111111111111111111111111111111111";

fn state() -> BTreeMap<String, Vec<u8>> {
    let mut f = BTreeMap::new();
    for (name, roles) in [
        ("docker.io/library/postgres", &["db", "db-cli"][..]),
        (
            "ghcr.io/i3cm-org/i3cm-base",
            &["kernel", "kernel-cli", "pkg"][..],
        ),
        ("ghcr.io/i3cm-org/i3cm-ui", &["ui"][..]),
        ("ghcr.io/i3cm-org/i3cm-proxy", &["proxy"][..]),
        (
            "ghcr.io/i3cm-org/i3cm-drone",
            &["drone", "egress", "relay", "secret"][..],
        ),
        ("ghcr.io/i3cm-org/i3cm-runner", &["runner"][..]),
    ] {
        f.insert(
            format!("images/{name}/1.0.0.json"),
            image_file(name, "1.0.0", D, roles, "own"),
        );
    }
    f.insert(
        "modules/base-mail/1.4.0.json".into(),
        package_file("module", "base-mail", "1.4.0", b"p", b"s"),
    );
    f
}

fn release(features: &[&str]) -> Value {
    let r = |n: &str| json!({"name": format!("ghcr.io/i3cm-org/{n}"), "version": "1.0.0"});
    let mut images = json!({
        "db": {"name": "docker.io/library/postgres", "version": "1.0.0"},
        "kernel": r("i3cm-base"), "proxy": r("i3cm-proxy"),
        "drone": r("i3cm-drone"), "runner": r("i3cm-runner"),
    });
    if !features.contains(&"ui-in-kernel") {
        images["ui"] = r("i3cm-ui");
    }
    json!({
        "format": 2, "kind": "release", "set": "2026.12", "serial": 3,
        "start": {"min": "0.1.0", "max": "0.9.0"}, "images": images,
        "kernel": {"features": features, "upgradesFrom": []},
        "modules": {"base-mail": "1.4.0"}, "withdrawn": false
    })
}

fn check(files: &BTreeMap<String, Vec<u8>>, r: &Value) -> Result<(), String> {
    let parsed: BTreeMap<String, TargetFile> = files
        .iter()
        .map(|(p, b)| (p.clone(), parse_target_file(p, b).unwrap()))
        .collect();
    let path = "releases/2026.12.json";
    let TargetFile::Release(rel) =
        parse_target_file(path, &serde_json::to_vec(r).unwrap()).unwrap()
    else {
        panic!("release")
    };
    check_release(path, &rel, &parsed).map_err(|e| {
        assert_eq!(e.code, "trust.target_invalid");
        e.detail
    })
}

#[test]
fn a_complete_release_holds() {
    check(&state(), &release(&[])).unwrap();
    check(&state(), &release(&["ui-in-kernel"])).unwrap();
    // egress is optional.
    let mut r = release(&[]);
    r["images"]["egress"] = json!({"name": "ghcr.io/i3cm-org/i3cm-drone", "version": "1.0.0"});
    check(&state(), &r).unwrap();
}

#[test]
fn keys_of_images_are_checked() {
    for role in ["db", "kernel", "proxy", "drone", "runner"] {
        let mut r = release(&[]);
        r["images"].as_object_mut().unwrap().remove(role);
        let e = check(&state(), &r).unwrap_err();
        assert!(e.contains(role), "{e}");
    }
    // ui only by feature.
    let mut r = release(&[]);
    r["images"].as_object_mut().unwrap().remove("ui");
    assert!(check(&state(), &r).is_err());
    let mut r = release(&["ui-in-kernel"]);
    r["images"]["ui"] = json!({"name": "ghcr.io/i3cm-org/i3cm-ui", "version": "1.0.0"});
    assert!(check(&state(), &r).is_err());
    // No other key.
    let mut r = release(&[]);
    r["images"]["assets"] = json!({"name": "ghcr.io/i3cm-org/i3cm-ui", "version": "1.0.0"});
    assert!(check(&state(), &r).unwrap_err().contains("assets"));
}

#[test]
fn references_point_to_targets_of_the_same_state() {
    // Missing image target.
    let mut r = release(&[]);
    r["images"]["kernel"]["version"] = json!("9.9.9");
    assert!(check(&state(), &r)
        .unwrap_err()
        .contains("not an image target"));
    // An image without the role.
    let mut r = release(&[]);
    r["images"]["proxy"] = json!({"name": "ghcr.io/i3cm-org/i3cm-ui", "version": "1.0.0"});
    assert!(check(&state(), &r)
        .unwrap_err()
        .contains("does not carry the role"));
    // A withdrawn image.
    let mut files = state();
    let mut v: Value =
        serde_json::from_slice(&files["images/ghcr.io/i3cm-org/i3cm-runner/1.0.0.json"]).unwrap();
    v["withdrawn"] = json!(true);
    files.insert(
        "images/ghcr.io/i3cm-org/i3cm-runner/1.0.0.json".into(),
        serde_json::to_vec(&v).unwrap(),
    );
    assert!(check(&files, &release(&[]))
        .unwrap_err()
        .contains("withdrawn"));
    // A withdrawn release may name it (the publisher withdraws both together).
    let mut r = release(&[]);
    r["withdrawn"] = json!(true);
    check(&files, &r).unwrap();
    // A withdrawn module: only a withdrawn release may name it.
    let mut files = state();
    let mut v: Value = serde_json::from_slice(&files["modules/base-mail/1.4.0.json"]).unwrap();
    v["withdrawn"] = json!(true);
    files.insert(
        "modules/base-mail/1.4.0.json".into(),
        serde_json::to_vec(&v).unwrap(),
    );
    assert!(check(&files, &release(&[]))
        .unwrap_err()
        .contains("withdrawn"));
    check(&files, &r).unwrap();
    // A module that is not a target.
    let mut r = release(&[]);
    r["modules"]["base-chat"] = json!("1.0.0");
    assert!(check(&state(), &r)
        .unwrap_err()
        .contains("modules/base-chat"));
    // A worker named as a module target does not count.
    let mut r = release(&[]);
    r["workers"] = json!({"base-mail": "1.4.0"});
    assert!(check(&state(), &r).is_err());
}

#[test]
fn serials_are_unique_in_a_state() {
    check_serials([("releases/a.json", 1), ("releases/b.json", 2)]).unwrap();
    let e = check_serials([("releases/a.json", 2), ("releases/b.json", 2)]).unwrap_err();
    assert_eq!(e.code, "trust.target_invalid");
    assert!(e.detail.contains("releases/a.json"), "{}", e.detail);
}

#[test]
fn the_range_of_i3cm_start_must_be_readable() {
    for (k, v) in [
        ("min", "0.1"),
        ("max", "latest"),
        ("min", "01.0.0"),
        ("max", "1.0.0-"),
        ("min", ""),
    ] {
        let mut r = release(&[]);
        r["start"][k] = json!(v);
        let e = check(&state(), &r).unwrap_err();
        assert!(e.contains(&format!("start.{k}")), "{v}: {e}");
    }
    let mut r = release(&[]);
    r["start"] = json!({"min": "0.1.0-rc.1", "max": "1.0.0+build.5"});
    check(&state(), &r).unwrap();
}

#[test]
fn a_range_whose_lower_bound_lies_above_the_upper_one_is_refused() {
    let mut r = release(&[]);
    r["start"] = json!({"min": "0.9.0", "max": "0.1.0"});
    let e = check(&state(), &r).unwrap_err();
    assert!(
        e.contains("start.min 0.9.0 lies above start.max 0.1.0"),
        "{e}"
    );
    // Pre-releases order before their release; equal bounds hold.
    r["start"] = json!({"min": "0.1.0", "max": "0.1.0-rc.1"});
    assert!(check(&state(), &r).is_err());
    r["start"] = json!({"min": "0.1.0-rc.1", "max": "0.1.0-rc.1"});
    check(&state(), &r).unwrap();
}

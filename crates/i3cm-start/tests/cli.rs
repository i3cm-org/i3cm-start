//! Exit codes and `--json` answers of the program itself.

use std::process::{Command, Stdio};

fn run(args: &[&str]) -> (i32, serde_json::Value, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_i3cm-start"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let v = serde_json::from_str(stdout.trim()).unwrap_or(serde_json::Value::Null);
    (out.status.code().unwrap(), v, stdout)
}

#[test]
fn exit_codes_and_json() {
    let (c, v, _) = run(&["version", "--json"]);
    assert_eq!((c, v["ok"].as_bool()), (0, Some(true)));
    let (c, v, _) = run(&["help", "--json"]);
    assert_eq!(c, 0);
    assert!(v["data"]["help"].as_str().unwrap().contains("add-cert"));
    let (c, _, text) = run(&["help"]);
    assert_eq!(c, 0);
    assert!(text.contains("status"));

    // Wrong call: 2, with the error text in `detail` and a next step in `next`.
    let (c, v, _) = run(&["frobnicate", "--json"]);
    assert_eq!(c, 2);
    assert_eq!(v["error"]["id"], "call.invalid");
    assert!(v["error"]["detail"]
        .as_str()
        .unwrap()
        .contains("frobnicate"));
    assert!(v["error"]["next"].as_str().unwrap().contains("help"));

    // Missing --confirm: 8, before anything else.
    for args in [
        &["restore", "P-backup-1", "--json"][..],
        &["mode", "single", "--json"],
        &["upgrade", "2026.12", "--json"],
        &["reset-state", "--json"],
    ] {
        let (c, v, _) = run(args);
        assert_eq!(c, 8, "{args:?}");
        assert_eq!(v["error"]["id"], "confirm.missing");
    }

    // A command that needs a terminal, without one: 2.
    for args in [
        &["invite", "--print"][..],
        &["confirm-cert", "--name", "acme"],
    ] {
        assert_eq!(run(args).0, 2, "{args:?}");
    }

    // Not built yet: 1.
    let (c, v, _) = run(&["adopt", "--json"]);
    assert_eq!(c, 1);
    assert_eq!(v["error"]["id"], "command.not_implemented");
    // Served by the controller, which does not run here: 1.
    let (c, v, _) = run(&["status", "--json"]);
    assert_eq!(c, 1);
    assert_eq!(v["error"]["id"], "ctl.unavailable");
    assert_eq!(run(&["restore", "P-backup-1", "--confirm"]).0, 1);

    // The start and the roles outside PID 1: wrong call, nothing started.
    assert_eq!(run(&["solo", "--development"]).0, 2);
    assert_eq!(run(&["proxyd", "/run/i3cm/proxyd.json"]).0, 4);
    assert_eq!(run(&["controld"]).0, 4);
}

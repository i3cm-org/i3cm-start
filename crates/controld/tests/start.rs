//! The start stages against the fakes.

mod common;

use common::*;
use controld::run::Ctl;
use controld::state::{Issued, StageLog};

fn run(f: &Fakes) -> Result<String, controld::stop::Stop> {
    Ctl::new(f.config()).run()
}

#[test]
fn first_start_reaches_ready_and_a_rerun_changes_nothing() {
    let f = Fakes::new("e2e");
    let addr = run(&f).unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert_eq!(addr, "http://localhost:8090");
    let lines = f.lines();
    assert!(
        lines.contains(&"i3cm-start: ready http://localhost:8090".to_string()),
        "{lines:#?}"
    );
    assert!(lines.iter().all(|l| l.starts_with("i3cm-start: ")));
    for n in [0, 1, 2, 3, 4, 5, 6, 7, 9, 10] {
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with(&format!("i3cm-start: stage {n}/10"))),
            "{n}"
        );
    }
    assert!(!lines
        .iter()
        .any(|l| l.contains("i3cm_start_token") || l.contains("#invite=")));
    let log = StageLog::read(&f.ctl("stage.json")).unwrap();
    assert!(log.ready);
    for s in ["S0", "S1", "S2", "S3", "S4", "S5", "S6", "S7", "S9", "S10"] {
        assert!(log.done(s), "{s}: {log:?}");
    }
    assert!(!log.done("S8"));
    assert_eq!(log.packages.len(), 1, "{log:?}");
    assert!(log.packages[0].starts_with("base-mail-1.4.0.tar.gz@sha256:"));
    assert_eq!(log.packages_for.as_deref(), Some("2026.12 3"));
    {
        let w = f.w();
        assert!(w.state.ready);
        assert_eq!(w.release.as_deref(), Some("2026.12"));
        assert_eq!(w.installed, ["base-mail-1.4.0.tar.gz"]);
        // The kernel knows the network sign-ins through the UI come from.
        let kernel = w
            .view
            .containers
            .iter()
            .find(|c| c.name == "i3cm-basis-kernel")
            .unwrap();
        let env = w.boxes[&kernel.id].spec.env.clone().unwrap();
        let net = w
            .view
            .networks
            .iter()
            .find(|n| n.name == "i3cm-basis")
            .and_then(|n| n.subnet.clone())
            .unwrap();
        assert!(env.contains(&format!("I3CM_SOLO_PEERS={net}")), "{env:?}");
        // The start token revoked itself; the newer token of another account in the tenant
        // was left alone.
        assert!(
            w.tokens
                .iter()
                .all(|t| t.revoked == (t.account == common::admin_account("dev"))),
            "{:?}",
            w.tokens
        );
        let names: Vec<_> = w.view.containers.iter().map(|c| c.name.clone()).collect();
        assert_eq!(
            names,
            ["i3cm-basis-db", "i3cm-basis-kernel", "i3cm-basis-ui"]
        );
        assert_eq!(w.status("i3cm-basis-kernel").as_deref(), Some("running"));
        assert_eq!(w.view.networks.len(), 4);
        assert_eq!(w.view.volumes.len(), 5);
        let pw = &w.files[&("i3cm-basis-secret".to_string(), "db-password".to_string())];
        assert_eq!((pw.0, pw.1, pw.2.len()), (0o400, 999, 32));
        assert!(w
            .files
            .contains_key(&("i3cm_pkg".to_string(), "trusted-keys".to_string())));
        let firsts: Vec<_> = w.kernel_cli.iter().map(|c| c[0].as_str()).collect();
        assert_eq!(firsts, ["module", "init-tenant", "invite"]);
        assert!(w.kernel_cli[1].contains(&"--development".to_string()));
    }
    let issued = Issued::read(&f.ctl("secrets/issued.json")).unwrap();
    assert!(issued.tokens.is_empty());
    assert!(!f.ctl("secrets/bootstrap-dev.token").exists());
    let link = std::fs::read_to_string(f.ctl("secrets/invite-dev-admin.txt")).unwrap();
    assert!(link.contains("#invite="));
    let yaml = std::fs::read_to_string(f.ctl("start.yaml")).unwrap();
    assert!(
        yaml.contains("mode: \"single\"") && yaml.contains("release: \"2026.12\""),
        "{yaml}"
    );

    // A second run: nothing is created, written into a volume or installed, except
    // trusted-keys, which the proxy writes afresh at every process start (pkg helper).
    let before = f.w().changes().len();
    let stage_before = StageLog::read(&f.ctl("stage.json")).unwrap();
    f.out.clear();
    let addr = run(&f).unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert_eq!(addr, "http://localhost:8090");
    let w = f.w();
    let new: Vec<_> = w.changes()[before..]
        .iter()
        .filter(|(_, t)| !t.contains("basis-pkg-") && !t.contains("path=%2Fi3cm%2Fpkg"))
        .filter(|(m, t)| !(m == "DELETE" && t.starts_with("/v1.44/containers/")))
        .cloned()
        .collect();
    assert!(new.is_empty(), "{new:#?}");
    assert_eq!(w.invites, 1);
    assert_eq!(w.installed.len(), 1);
    drop(w);
    let stage_after = StageLog::read(&f.ctl("stage.json")).unwrap();
    assert_eq!(stage_after.stages, stage_before.stages);
    assert_eq!(stage_after.run, stage_before.run + 1);
    assert!(f
        .lines()
        .contains(&"i3cm-start: ready http://localhost:8090".to_string()));
}

#[test]
fn a_release_with_a_broken_reference_is_not_chosen() {
    let mut files = org_files();
    // The highest serial names a runner image the state does not carry.
    let mut v: serde_json::Value =
        serde_json::from_slice(&release_file("2027.01", 9, &[], false)).unwrap();
    v["images"]["runner"]["version"] = serde_json::json!("9.9.9");
    files.insert(
        "releases/2027.01.json".into(),
        serde_json::to_vec(&v).unwrap(),
    );
    let f = Fakes::with_files("broken-release", files);
    run(&f).unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let y = controld::state::StartYaml::read(&f.ctl("start.yaml"))
        .unwrap()
        .unwrap();
    assert_eq!(y.release.as_deref(), Some("2026.12"));
}

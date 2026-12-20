//! `SIGTERM` in the controller: start tokens revoke themselves, and no new one is issued once
//! the end is asked for. Its own test binary: the request is process-wide.

mod common;

use common::*;
use controld::run::Ctl;
use controld::state::{Issued, IssuedToken};
use std::time::{Duration, Instant};

fn mark(tenant: &str, file: &str) -> IssuedToken {
    IssuedToken {
        tenant: tenant.into(),
        login: "admin".into(),
        token_id: String::new(),
        file: file.into(),
        issued: "2026-12-06T00:00:00Z".into(),
    }
}

#[test]
fn the_end_revokes_start_tokens_and_issues_none() {
    let f = Fakes::new("term");
    Ctl::new(f.config())
        .run()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    // A start token in its file, and a mark whose file is not written yet.
    let t = f.w().issue("dev", &admin_account("dev"));
    std::fs::write(f.ctl("secrets/bootstrap-dev.token"), &t.token).unwrap();
    let issued_path = f.ctl("secrets/issued.json");
    Issued {
        format: 1,
        tokens: vec![
            mark("dev", "bootstrap-dev.token"),
            mark("dev2", "bootstrap-dev2.token"),
        ],
    }
    .write(&issued_path)
    .unwrap();
    let mut c = Ctl::new(f.config());
    c.load_for_term().unwrap();
    c.revoke_on_term(Instant::now() + Duration::from_secs(5));
    assert!(f.w().tokens.iter().any(|x| x.token == t.token && x.revoked));
    assert!(!f.ctl("secrets/bootstrap-dev.token").exists());
    let left = Issued::read(&issued_path).unwrap();
    assert_eq!(left.tokens, vec![mark("dev2", "bootstrap-dev2.token")]);
    // The containers of the instance stay as they are: a new run takes them up and creates
    // no container.
    let creates = |f: &Fakes| {
        f.w()
            .requests
            .iter()
            .filter(|(m, t)| m == "POST" && t.contains("/containers/create"))
            .filter(|(_, t)| {
                let name = t.split("name=").nth(1).unwrap_or("");
                !controld::basis::is_one_shot("i3cm", name)
            })
            .count()
    };
    let before = creates(&f);
    Ctl::new(f.config())
        .run()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    assert_eq!(creates(&f), before, "the next run creates no container");

    // Once the end is asked for, a new start does not issue a start token.
    let g = Fakes::new("term-s7");
    controld::term::request();
    let e = Ctl::new(g.config()).run().unwrap_err();
    assert_eq!(e.code(), "start.terminated", "{e}");
    assert!(Issued::read(&g.ctl("secrets/issued.json"))
        .unwrap()
        .tokens
        .is_empty());
}

/// The child side of `the_signal_path_revokes_and_ends_with_0`: does nothing in a normal run.
#[test]
fn signal_child() {
    let Ok(dir) = std::env::var("I3CM_TERM_CHILD") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let done = dir.join("revoked");
    // A ready instance with a start token, as the controller holds it when the signal comes.
    let f = Fakes::new("term-signal-child");
    Ctl::new(f.config())
        .run()
        .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
    let t = f.w().issue("dev", &admin_account("dev"));
    std::fs::write(f.ctl("secrets/bootstrap-dev.token"), &t.token).unwrap();
    Issued {
        format: 1,
        tokens: vec![mark("dev", "bootstrap-dev.token")],
    }
    .write(&f.ctl("secrets/issued.json"))
    .unwrap();
    let world = f.world.clone();
    let cfg = f.config();
    let from = world.lock().unwrap().requests.len();
    let seen_path = dir.join("requests");
    controld::term::install(move |until| {
        assert!(until > Instant::now());
        // What the controller does on the signal: the same function `controld::main` installs.
        controld::on_term(&cfg, until);
        let w = world.lock().unwrap();
        let seen: Vec<String> = w.requests[from..]
            .iter()
            .map(|(m, t)| format!("{m} {t}"))
            .collect();
        let revoked = w.tokens.iter().any(|x| x.token == t.token && x.revoked);
        drop(w);
        std::fs::write(&seen_path, seen.join("\n")).unwrap();
        if revoked {
            std::fs::write(&done, b"x").unwrap();
        }
    });
    std::fs::write(dir.join("ready"), b"x").unwrap();
    std::thread::sleep(Duration::from_secs(20));
    std::process::exit(3);
}

#[test]
fn the_signal_path_revokes_and_ends_with_0() {
    let dir = temp_dir("term-signal");
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "signal_child",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env("I3CM_TERM_CHILD", &dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let until = Instant::now() + Duration::from_secs(60);
    while !dir.join("ready").exists() {
        assert!(Instant::now() < until, "the child did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    // SAFETY: kill on the pid of our own child.
    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }, 0);
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(0));
    assert!(dir.join("revoked").exists());
    // From the signal to the end the runtime saw no stop or kill of a container and no
    // DELETE of any kind (containers, volumes, networks).
    let seen = std::fs::read_to_string(dir.join("requests")).unwrap();
    for line in seen.lines() {
        let (m, t) = line.split_once(' ').unwrap();
        assert!(
            !(m == "DELETE"
                || (t.contains("/containers/") && (t.contains("/stop") || t.contains("/kill")))),
            "{line}"
        );
    }
}

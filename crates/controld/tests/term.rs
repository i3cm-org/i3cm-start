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

/// The child side of the cases below: the real program of the controller
/// (`controld::main`, as PID 1 runs it) in a state chosen by `I3CM_CTL_CASE`. `armed` is
/// written once the state is reached. Does nothing in a normal run.
#[test]
fn controller_child() {
    let (Ok(case), Ok(dir)) = (
        std::env::var("I3CM_CTL_CASE"),
        std::env::var("I3CM_CTL_DIR"),
    ) else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let f = match case.as_str() {
        "b" => {
            let mut files = org_files();
            files.insert(
                "releases/2026.12.json".into(),
                release_file("2026.12", 3, &[], true),
            );
            Fakes::with_files("termb", files)
        }
        "f" => Fakes::with_real_proxy("termf"),
        _ => Fakes::new(&format!("term{case}")),
    };
    let mut cfg = f.config();
    cfg.out = controld::out::Out::stdout();
    cfg.times.retry = Duration::from_secs(60);
    cfg.times.reconcile = Duration::from_secs(3600);
    let issued_path = f.ctl("secrets/issued.json");
    std::fs::write(dir.join("issued"), issued_path.to_string_lossy().as_bytes()).unwrap();
    std::fs::write(dir.join("fakes"), f.dir.to_string_lossy().as_bytes()).unwrap();
    match case.as_str() {
        // While it waits for the proxy socket.
        "a" => {
            let run = f.dir.join("run-without-proxy");
            std::fs::create_dir_all(&run).unwrap();
            cfg.paths.run = run;
        }
        // Before the first start token: the proxy takes the connection and does not answer,
        // the run waits in S0 and start.yaml is not written.
        "c" => {
            use std::os::unix::fs::DirBuilderExt;
            let run = f.dir.join("run-silent");
            std::fs::create_dir_all(&run).unwrap();
            cfg.paths.run = run;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(cfg.paths.ctl_socket_dir())
                .unwrap();
            let l = std::os::unix::net::UnixListener::bind(cfg.paths.proxy_socket()).unwrap();
            std::thread::spawn(move || {
                let mut held = Vec::new();
                for s in l.incoming() {
                    held.push(s);
                }
            });
        }
        // Ready with a start token; the next run hangs in stage 0 at a runtime that does not
        // answer its lists, holding the lock of the run.
        "f" => {
            Ctl::new(f.config())
                .run()
                .unwrap_or_else(|e| panic!("{e}\n{:#?}", f.lines()));
            let t = f.w().issue("dev", &admin_account("dev"));
            std::fs::write(f.ctl("secrets/bootstrap-dev.token"), &t.token).unwrap();
            Issued {
                format: 1,
                tokens: vec![mark("dev", "bootstrap-dev.token")],
            }
            .write(&issued_path)
            .unwrap();
            std::fs::write(dir.join("token"), t.token.as_bytes()).unwrap();
            std::fs::copy(f.ctl("stage.json"), dir.join("stage-before")).unwrap();
            std::fs::write(
                dir.join("stage"),
                f.ctl("stage.json").to_string_lossy().as_bytes(),
            )
            .unwrap();
            std::fs::write(dir.join("lock"), f.ctl("lock").to_string_lossy().as_bytes()).unwrap();
            f.w().lists_hang = Some(Duration::from_secs(3600));
        }
        _ => {}
    }
    f.w().kernel_log = Some(dir.join("kernel"));
    let out = cfg.out.clone();
    let world = f.world.clone();
    let start_yaml = f.ctl("start.yaml");
    let token_path = f.ctl("secrets/bootstrap-dev.token");
    let armed = dir.join("armed");
    let case2 = case.clone();
    std::thread::spawn(move || {
        let seen = |p: &str| out.lines().iter().any(|l| l.starts_with(p));
        let until = Instant::now() + Duration::from_secs(60);
        loop {
            let reached = match case2.as_str() {
                "b" => seen("i3cm-start: waiting start.no_release"),
                "d" | "e" => seen("i3cm-start: ready"),
                "f" => seen("i3cm-start: stage 0/10"),
                _ => true,
            };
            if reached || Instant::now() > until {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        std::thread::sleep(Duration::from_millis(300));
        match case2.as_str() {
            "c" => assert!(!start_yaml.exists(), "start.yaml was written"),
            // A mark whose token file is not written yet.
            "d" => Issued {
                format: 1,
                tokens: vec![mark("dev2", "bootstrap-dev2.token")],
            }
            .write(&issued_path)
            .unwrap(),
            // Ready, with a start token and a kernel that does not answer any more.
            "e" => {
                let mut w = world.lock().unwrap();
                let t = w.issue("dev", &admin_account("dev"));
                std::fs::write(&token_path, &t.token).unwrap();
                Issued {
                    format: 1,
                    tokens: vec![mark("dev", "bootstrap-dev.token")],
                }
                .write(&issued_path)
                .unwrap();
                w.kernel_silent = true;
            }
            _ => {}
        }
        std::fs::write(&armed, b"x").unwrap();
    });
    std::process::exit(controld::main(cfg));
}

/// Runs the controller in a child process in `case`, sends `SIGTERM` once the state is
/// reached and returns the time to its end and the kernel requests after the signal.
fn end_in(case: &str, within: Duration) -> (Duration, Vec<String>, std::path::PathBuf) {
    let dir = temp_dir(&format!("term-ctl-{case}"));
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "controller_child",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env("I3CM_CTL_CASE", case)
        .env("I3CM_CTL_DIR", &dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let until = Instant::now() + Duration::from_secs(90);
    while !dir.join("armed").exists() {
        if Instant::now() > until || child.try_wait().unwrap().is_some() {
            let _ = child.kill();
            panic!("case {case}: the controller did not reach its state");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    if let Ok(lock) = std::fs::read_to_string(dir.join("lock")) {
        // The run holds its lock while the signal comes.
        use std::os::unix::io::AsRawFd;
        let f = std::fs::File::open(&lock).unwrap();
        // SAFETY: flock on a file descriptor this function owns.
        let r = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_ne!(r, 0, "case {case}: the lock of the run is not held");
    }
    {
        use std::io::Write as _;
        let mut k = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(dir.join("kernel"))
            .unwrap();
        writeln!(k, "SIGTERM").unwrap();
    }
    let sent = Instant::now();
    // SAFETY: kill on the pid of our own child.
    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }, 0);
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if sent.elapsed() > within + Duration::from_secs(10) {
            let _ = child.kill();
            panic!("case {case}: the controller did not end on SIGTERM");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let took = sent.elapsed();
    assert_eq!(status.code(), Some(0), "case {case}");
    assert!(took < within, "case {case}: {took:?}");
    let log = std::fs::read_to_string(dir.join("kernel")).unwrap_or_default();
    let after: Vec<String> = log
        .lines()
        .skip_while(|l| *l != "SIGTERM")
        .skip(1)
        .map(str::to_string)
        .collect();
    (took, after, dir)
}

fn clean(dir: &std::path::Path) {
    if let Ok(f) = std::fs::read_to_string(dir.join("fakes")) {
        let _ = std::fs::remove_dir_all(f);
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// Without a start token to revoke the controller ends on `SIGTERM` within 2 s in every
/// state, also while it waits, with exit 0 and without a call to the kernel.
#[test]
fn without_a_start_token_the_controller_ends_within_2_s() {
    for case in ["a", "b", "c", "d"] {
        let (_, calls, dir) = end_in(case, Duration::from_secs(2));
        assert!(calls.is_empty(), "case {case}: {calls:?}");
        if case == "d" {
            // The mark without its file stays for the next start.
            let p = std::fs::read_to_string(dir.join("issued")).unwrap();
            let left = Issued::read(std::path::Path::new(&p)).unwrap();
            assert_eq!(left.tokens, vec![mark("dev2", "bootstrap-dev2.token")]);
        }
        clean(&dir);
    }
}

/// With a start token and a kernel that does not answer the controller still ends with 0
/// within the budget of the revocation (`TERM_BUDGET`, 15 s) and 1 s for the end.
#[test]
fn with_a_start_token_and_a_silent_kernel_the_controller_ends_within_16_s() {
    let (_, calls, dir) = end_in("e", controld::term::TERM_BUDGET + Duration::from_secs(1));
    assert!(!calls.is_empty(), "the revocation was tried");
    clean(&dir);
}

/// With a start token, while a stage runs and holds the lock of the run, and with a kernel
/// that answers: the token is revoked, the controller ends with 0 within the budget, and the
/// interrupted stage is not written to `stage.json`.
#[test]
fn a_running_stage_does_not_keep_the_controller_from_revoking_and_ending() {
    let (_, calls, dir) = end_in("f", controld::term::TERM_BUDGET + Duration::from_secs(1));
    let token = std::fs::read_to_string(dir.join("token")).unwrap();
    assert!(
        calls.iter().any(|c| c.starts_with("DELETE /v1/tokens/")),
        "the token was revoked: {calls:?}"
    );
    let issued = std::fs::read_to_string(dir.join("issued")).unwrap();
    assert!(Issued::read(std::path::Path::new(&issued))
        .unwrap()
        .tokens
        .is_empty());
    assert!(!token.is_empty());
    let stage = std::fs::read_to_string(dir.join("stage")).unwrap();
    assert_eq!(
        std::fs::read(&stage).unwrap(),
        std::fs::read(dir.join("stage-before")).unwrap(),
        "stage.json is as before the interrupted run"
    );
    clean(&dir);
}

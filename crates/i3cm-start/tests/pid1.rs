//! Reaper, restart and signal handling of PID 1, without root. One test function: the
//! reaper waits for any child, so nothing else in this binary may start processes.

use i3cm_start::supervisor::{ChildSpec, Supervisor};
use i3cm_start::sys::{self, Exit};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn spawn(cmd: &'static str) -> i3cm_start::supervisor::Spawn {
    Box::new(move || {
        Command::new("sh")
            .arg("-c")
            .arg(cmd)
            .spawn()
            .map(|c| c.id())
            .map_err(Into::into)
    })
}

fn reap_until(pid: u32, within: Duration) -> Option<Exit> {
    let until = Instant::now() + within;
    while Instant::now() < until {
        if let Some((_, e)) = sys::reap().into_iter().find(|(p, _)| *p == pid as i32) {
            return Some(e);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    None
}

#[test]
fn pid1_behaviour() {
    // As PID 1 would be: the reaper of orphans.
    sys::become_subreaper().unwrap();

    // A child that ended is reaped with its exit code.
    // The reaper below collects it, as PID 1 would.
    #[allow(clippy::zombie_processes)]
    let c = Command::new("sh").args(["-c", "exit 3"]).spawn().unwrap();
    assert_eq!(
        reap_until(c.id(), Duration::from_secs(5)),
        Some(Exit::Code(3))
    );

    // An orphan (the grandchild of a shell that already ended) is reaped too.
    let out = Command::new("sh")
        .args(["-c", "sleep 0.2 & echo $!"])
        .output()
        .unwrap();
    let orphan: u32 = String::from_utf8(out.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(
        reap_until(orphan, Duration::from_secs(5)),
        Some(Exit::Code(0))
    );

    // Signals PID 1 takes are waited for, not delivered.
    sys::block(&[libc::SIGUSR1]).unwrap();
    // SAFETY: raise sends to this thread, where the signal is blocked.
    unsafe { libc::raise(libc::SIGUSR1) };
    assert_eq!(
        sys::wait_signal(&[libc::SIGUSR1], Duration::from_secs(1)),
        Some(libc::SIGUSR1)
    );
    assert_eq!(
        sys::wait_signal(&[libc::SIGUSR1], Duration::from_millis(20)),
        None
    );

    let log = Arc::new(Mutex::new(Vec::<String>::new()));
    let l2 = log.clone();
    let mut sup = Supervisor::new(
        vec![
            ChildSpec {
                name: "controld",
                spawn: spawn("trap 'exit 7' HUP; trap 'exit 0' TERM; while :; do sleep 0.05; done"),
                intended_exit: None,
                identity: None,
            },
            ChildSpec {
                name: "proxyd",
                spawn: spawn("trap '' TERM; while :; do sleep 0.05; done"),
                intended_exit: None,
                identity: None,
            },
        ],
        Box::new(move |line| l2.lock().unwrap().push(line)),
    );
    sup.start_due(Instant::now());
    let first = sup.pid_of("controld").unwrap();
    assert!(sup.pid_of("proxyd").is_some());
    std::thread::sleep(Duration::from_millis(100));

    // A signal is passed on: the controller ends on SIGHUP with code 7 and is restarted
    // after the pause.
    sup.forward(libc::SIGHUP);
    let until = Instant::now() + Duration::from_secs(5);
    while sup.pid_of("controld").is_some() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
        sup.reap(Instant::now());
    }
    assert!(sup.pid_of("controld").is_none());
    assert!(log.lock().unwrap().iter().any(|l| l.contains("exit 7")));
    sup.start_due(Instant::now());
    assert!(
        sup.pid_of("controld").is_none(),
        "restarted before its pause"
    );
    sup.start_due(Instant::now() + Duration::from_secs(2));
    let second = sup.pid_of("controld").unwrap();
    assert_ne!(first, second);
    std::thread::sleep(Duration::from_millis(100));

    // Shutdown: the controller ends on SIGTERM; the proxy ignores it and is killed after
    // its grace.
    let t = Instant::now();
    sup.shutdown(&[
        ("controld", Duration::from_secs(5)),
        ("proxyd", Duration::from_millis(300)),
    ]);
    assert!(sup.pid_of("controld").is_none() && sup.pid_of("proxyd").is_none());
    assert!(t.elapsed() < Duration::from_secs(4));
    assert!(log
        .lock()
        .unwrap()
        .iter()
        .any(|l| l.contains("proxyd did not end")));
    assert!(!log
        .lock()
        .unwrap()
        .iter()
        .any(|l| l.contains("controld did not end")));

    // A child reporting a case (exit 4) is not restarted; one that ends right after its
    // start three times in a row is reported as `child.crash_loop` and tried again only
    // every minute.
    let log = Arc::new(Mutex::new(Vec::<String>::new()));
    let l2 = log.clone();
    let mut sup = Supervisor::new(
        vec![
            ChildSpec {
                name: "case",
                spawn: spawn("exit 4"),
                intended_exit: None,
                identity: None,
            },
            ChildSpec {
                name: "loop",
                spawn: spawn("exit 1"),
                intended_exit: None,
                identity: None,
            },
        ],
        Box::new(move |line| l2.lock().unwrap().push(line)),
    );
    let mut t = Instant::now();
    let round = |sup: &mut Supervisor, t: Instant| {
        sup.start_due(t);
        let until = Instant::now() + Duration::from_secs(5);
        while (sup.pid_of("case").is_some() || sup.pid_of("loop").is_some())
            && Instant::now() < until
        {
            std::thread::sleep(Duration::from_millis(10));
            sup.reap(t + Duration::from_millis(100));
        }
    };
    for _ in 0..3 {
        round(&mut sup, t);
        t += Duration::from_secs(10);
    }
    assert!(sup.is_stopped("case") && !sup.is_stopped("loop"));
    assert!(log
        .lock()
        .unwrap()
        .iter()
        .any(|l| l.contains("child.crash_loop") && l.contains("last: exit 1")));
    // Within the minute nothing starts; after it, the next try.
    sup.start_due(t);
    assert!(sup.pid_of("loop").is_none());
    round(&mut sup, t + Duration::from_secs(61));
    let log = log.lock().unwrap();
    assert_eq!(
        log.iter()
            .filter(|l| l.starts_with("notice child.started case "))
            .count(),
        1
    );
    assert_eq!(
        log.iter()
            .filter(|l| l.starts_with("notice child.started loop "))
            .count(),
        4
    );
    drop(log);

    // A clean end (exit 0, as after reset-state) starts again at once; a named case before
    // the start (the state directory cannot be created) stops the child.
    let log = Arc::new(Mutex::new(Vec::<String>::new()));
    let l2 = log.clone();
    let mut sup = Supervisor::new(
        vec![
            ChildSpec {
                name: "clean",
                spawn: spawn("sleep 1.2; exit 0"),
                intended_exit: Some(Duration::from_secs(2)),
                identity: None,
            },
            ChildSpec {
                name: "nodir",
                spawn: Box::new(|| {
                    Err(i3cm_start::supervisor::SpawnError::Halt(
                        "state.bad_permissions cannot create ctl".into(),
                    ))
                }),
                intended_exit: None,
                identity: None,
            },
        ],
        Box::new(move |line| l2.lock().unwrap().push(line)),
    );
    let t = Instant::now();
    sup.start_due(t);
    assert!(sup.is_stopped("nodir"));
    let pid = sup.pid_of("clean").unwrap();
    let e = reap_until(pid as u32, Duration::from_secs(5)).unwrap();
    let later = t + Duration::from_secs(2);
    sup.ended(pid, e, later);
    sup.start_due(later);
    assert!(
        sup.pid_of("clean").is_some(),
        "started again without a pause"
    );
    // Every clean end after more than a second starts it again at once, however many come
    // in a row (no second limit for clean ends).
    let mut now = later;
    for n in 2..=4 {
        let pid = sup.pid_of("clean").unwrap();
        let e = reap_until(pid as u32, Duration::from_secs(5)).unwrap();
        now += Duration::from_secs(2);
        sup.ended(pid, e, now);
        sup.start_due(now);
        assert!(sup.pid_of("clean").is_some(), "clean end {n}");
    }
    let log = log.lock().unwrap();
    assert!(log
        .iter()
        .any(|l| l.starts_with("halted state.bad_permissions")));
    assert!(log
        .iter()
        .any(|l| l.contains("clean (exit 0); started again at once")));
    drop(log);
    sup.shutdown(&[("clean", Duration::from_secs(2))]);
}

/// The two counters, with process ids that are only numbers (no process runs).
#[test]
fn supervisor_pauses_after_crashes_and_ends_with_zero() {
    let s = Duration::from_secs;
    let fake = |pid: u32| -> i3cm_start::supervisor::Spawn { Box::new(move || Ok(pid)) };
    let log = Arc::new(Mutex::new(Vec::<String>::new()));
    let l2 = log.clone();
    let mut sup = Supervisor::new(
        vec![
            ChildSpec {
                name: "child",
                spawn: fake(900_001),
                intended_exit: None,
                identity: None,
            },
            ChildSpec {
                name: "controld",
                spawn: fake(900_002),
                intended_exit: Some(s(2)),
                identity: None,
            },
            ChildSpec {
                name: "proxyd",
                spawn: fake(900_003),
                intended_exit: None,
                identity: None,
            },
        ],
        Box::new(move |line| l2.lock().unwrap().push(line)),
    );
    // A child ends ten times after 2 s with code 1: pauses 1, 2, 4 … and child.crash_loop
    // once the pause reaches 60 s.
    let mut now = Instant::now();
    sup.start_due(now);
    let mut pauses = vec![];
    for _ in 0..10 {
        now += s(2);
        assert!(sup.ended(900_001, Exit::Code(1), now));
        // The earliest moment it starts again.
        let mut t = now;
        while {
            sup.start_due(t);
            sup.pid_of("child").is_none()
        } {
            t += Duration::from_millis(500);
        }
        pauses.push(t.duration_since(now).as_secs());
        now = t;
    }
    assert_eq!(pauses, [1, 2, 4, 8, 16, 32, 60, 60, 60, 60]);
    let crash_loops = log
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.starts_with("notice child.crash_loop child "))
        .count();
    assert_eq!(crash_loops, 4);
    // The controller ends after 2 s with 0: started again at once.
    let start = now;
    sup.start_due(start);
    now = start + s(2);
    sup.ended(900_002, Exit::Code(0), now);
    sup.start_due(now);
    assert!(sup.pid_of("controld").is_some());
    // After 1.5 s with 0: like a crash, with a growing pause.
    let mut waits = vec![];
    for _ in 0..2 {
        now += Duration::from_millis(1500);
        sup.ended(900_002, Exit::Code(0), now);
        sup.start_due(now);
        assert!(sup.pid_of("controld").is_none());
        let mut t = now;
        while {
            sup.start_due(t);
            sup.pid_of("controld").is_none()
        } {
            t += Duration::from_millis(500);
        }
        waits.push(t.duration_since(now).as_secs());
        now = t;
    }
    assert_eq!(waits, [1, 2]);
    // The proxy ends after 2 s with 0: a pause as after a crash.
    now += s(2);
    sup.ended(900_003, Exit::Code(0), now);
    sup.start_due(now);
    assert!(sup.pid_of("proxyd").is_none());
    sup.start_due(now + s(1));
    assert!(sup.pid_of("proxyd").is_some());
    // A run of 60 s lets the pause start over.
    now += s(1) + s(61);
    sup.ended(900_003, Exit::Code(1), now);
    sup.start_due(now + s(1));
    assert!(sup.pid_of("proxyd").is_some());
}

/// Ends with 0 are bounded: they do not reset the pause, and more than twelve within 60 s
/// are `child.crash_loop`.
#[test]
fn ends_with_zero_keep_the_pause_and_are_bounded() {
    let s = Duration::from_secs;
    let ms = Duration::from_millis;
    let controller = |log: Arc<Mutex<Vec<String>>>| {
        Supervisor::new(
            vec![ChildSpec {
                name: "controld",
                spawn: Box::new(|| Ok(900_010)),
                intended_exit: Some(s(2)),
                identity: None,
            }],
            Box::new(move |line| log.lock().unwrap().push(line)),
        )
    };
    // The earliest moment the child runs again after `now`, in steps of 0.5 s.
    let next = |sup: &mut Supervisor, now: Instant| -> Instant {
        let mut t = now;
        while {
            sup.start_due(t);
            sup.pid_of("controld").is_none()
        } {
            t += ms(500);
        }
        t
    };
    let pauses = |ends: &[(u64, i32)]| -> Vec<u64> {
        let log = Arc::new(Mutex::new(vec![]));
        let mut sup = controller(log);
        let mut now = Instant::now();
        sup.start_due(now);
        let mut out = vec![];
        for (run_ms, code) in ends {
            now += ms(*run_ms);
            sup.ended(900_010, Exit::Code(*code), now);
            let t = next(&mut sup, now);
            out.push(t.duration_since(now).as_secs());
            now = t;
        }
        out
    };
    // Five times code 1 after 5 s, then 0 after 2 s, then code 1 again.
    assert_eq!(
        pauses(&[
            (5000, 1),
            (5000, 1),
            (5000, 1),
            (5000, 1),
            (5000, 1),
            (2000, 0),
            (5000, 1)
        ]),
        [1, 2, 4, 8, 16, 0, 32]
    );
    // Twice code 1 after 0.5 s, then 0 after 2 s, then code 1 again.
    assert_eq!(
        pauses(&[(500, 1), (500, 1), (2000, 0), (500, 1)]),
        [1, 2, 0, 4]
    );
    // Always 0 after 2 s: the thirteenth end within 60 s is child.crash_loop.
    let log = Arc::new(Mutex::new(vec![]));
    let mut sup = controller(log.clone());
    let mut now = Instant::now();
    sup.start_due(now);
    let mut waits = vec![];
    for _ in 0..13 {
        now += s(2);
        sup.ended(900_010, Exit::Code(0), now);
        let t = next(&mut sup, now);
        waits.push(t.duration_since(now).as_secs());
        now = t;
    }
    assert_eq!(waits[..12], [0; 12]);
    assert_eq!(waits[12], 60);
    let lines = log.lock().unwrap();
    let loops: Vec<_> = lines
        .iter()
        .filter(|l| l.starts_with("notice child.crash_loop controld"))
        .collect();
    assert_eq!(loops.len(), 1, "{lines:#?}");
    assert!(loops[0].contains("exit 0 13 times"), "{}", loops[0]);
}

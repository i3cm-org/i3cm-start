//! A signal PID 1 cannot deliver when it ends its children. Its own test binary: the
//! reaper waits for any child, so nothing else may start processes beside it.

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

/// A `SIGTERM` that cannot be delivered is not waited for: `SIGKILL` follows at once. When
/// `SIGKILL` cannot be delivered either, `child.left` names it after `KILL_WAIT`.
#[test]
fn an_undelivered_sigterm_is_followed_by_sigkill_at_once() {
    use i3cm_start::supervisor::KILL_WAIT;
    sys::become_subreaper().unwrap();
    let run = |fail: &'static [i32]| {
        let log = Arc::new(Mutex::new(Vec::<String>::new()));
        let l2 = log.clone();
        let mut sup = Supervisor::new(
            vec![ChildSpec {
                name: "controld",
                spawn: spawn("trap 'exit 0' TERM; while :; do sleep 0.05; done"),
                intended_exit: None,
                identity: None,
            }],
            Box::new(move |line| l2.lock().unwrap().push(line)),
        );
        sup.set_send(Box::new(move |_, pid, signal| {
            if fail.contains(&signal) {
                Err(std::io::Error::from_raw_os_error(libc::EPERM))
            } else {
                sys::send(pid, signal)
            }
        }));
        sup.start_due(Instant::now());
        let pid = sup.pid_of("controld").unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let t = Instant::now();
        sup.shutdown(&[("controld", Duration::from_secs(20))]);
        let took = t.elapsed();
        let lines = log.lock().unwrap().clone();
        (pid, took, lines)
    };

    // (a) Only SIGTERM fails: killed without the grace of 20 s.
    let (_, took, lines) = run(&[libc::SIGTERM]);
    assert!(took < Duration::from_secs(2), "{took:?}");
    assert!(
        lines.iter().any(|l| l.starts_with(
            "notice child.killed controld did not end at once (SIGTERM not delivered: "
        )),
        "{lines:?}"
    );
    assert!(!lines.iter().any(|l| l.contains("child.left")), "{lines:?}");

    // (b) Both fail: `child.killed` at once, then `child.left` after KILL_WAIT.
    let (pid, took, lines) = run(&[libc::SIGTERM, libc::SIGKILL]);
    assert!(took < Duration::from_secs(2) + KILL_WAIT, "{took:?}");
    assert!(
        lines
            .iter()
            .any(|l| l.contains("child.killed controld did not end at once")),
        "{lines:?}"
    );
    assert!(
        lines.iter().any(|l| l.starts_with(
            "notice child.left controld did not end after SIGKILL (SIGKILL not delivered: "
        )),
        "{lines:?}"
    );
    // The child the test kept from its signals.
    sys::send(pid, libc::SIGKILL).unwrap();
    assert!(reap_until(pid as u32, Duration::from_secs(5)).is_some());
}

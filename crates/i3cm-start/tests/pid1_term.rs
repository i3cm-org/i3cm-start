//! `SIGTERM` at a process with the loop of PID 1 and two children: it ends with 0, the
//! controller ends before the proxy, and the last lines are `notice start.ending` and
//! `notice start.unsupervised`. Without a test harness: the process re-runs itself as the
//! process under test, with the signals of PID 1 blocked before any thread starts.

use i3cm_start::pid1::{self, Action};
use i3cm_start::supervisor::{ChildSpec, Supervisor};
use i3cm_start::sys;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const CHILD: &str = "I3CM_PID1_TERM_CHILD";

/// A child that notes its name in `order` when it gets `SIGTERM`, then ends.
fn spawn(name: &'static str, dir: &Path) -> i3cm_start::supervisor::Spawn {
    let order = dir.join("order");
    let script = format!(
        "trap 'echo {name} >> {}; exit 0' TERM; echo x > {}; while :; do sleep 0.05; done",
        order.display(),
        dir.join(format!("{name}.up")).display()
    );
    Box::new(move || {
        let mut c = Command::new("sh");
        c.arg("-c").arg(&script).stdin(Stdio::null());
        // SAFETY: only async-signal-safe calls between fork and exec.
        unsafe {
            c.pre_exec(sys::unblock_all);
        }
        c.spawn().map(|c| c.id()).map_err(Into::into)
    })
}

fn say(line: &str) {
    use std::io::Write;
    let mut o = std::io::stdout().lock();
    let _ = writeln!(o, "i3cm-start: {line}");
    let _ = o.flush();
}

/// The process under test: the loop of PID 1 (wait for a signal, act, reap).
fn child(dir: PathBuf) -> ! {
    sys::block(pid1::SIGNALS).unwrap();
    let _ = sys::become_subreaper();
    let mut sup = Supervisor::new(
        vec![
            ChildSpec {
                name: "proxyd",
                spawn: spawn("proxyd", &dir),
                intended_exit: None,
                identity: None,
            },
            ChildSpec {
                name: "controld",
                spawn: spawn("controld", &dir),
                intended_exit: None,
                identity: None,
            },
        ],
        Box::new(|line| say(&line)),
    );
    sup.start_due(Instant::now());
    std::fs::write(dir.join("ready"), b"x").unwrap();
    let until = Instant::now() + Duration::from_secs(30);
    while Instant::now() < until {
        match sys::wait_signal(pid1::SIGNALS, Duration::from_millis(200)).map(pid1::action) {
            Some(Action::Shutdown) => {
                pid1::shut_down(Some(&mut sup), None, &mut |l| say(&l));
                std::process::exit(0);
            }
            Some(Action::Forward(sig)) => sup.forward(sig),
            Some(Action::Reap) | None => {}
        }
        sup.reap(Instant::now());
    }
    // Never left alone on a failure of the parent: the shell loops end with this process.
    sup.shutdown(&[]);
    std::process::exit(3);
}

/// Ends the process under test when the parent fails before or after the signal (a panic
/// unwinds through this): `SIGTERM`, so that it ends its children, then `SIGKILL`.
struct Reaper {
    pid: i32,
    done: bool,
}

impl Drop for Reaper {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        // SAFETY: signals to the pid of our own child.
        unsafe { libc::kill(self.pid, libc::SIGTERM) };
        let until = Instant::now() + Duration::from_secs(10);
        while Instant::now() < until {
            let mut status = 0;
            // SAFETY: status is a valid out pointer.
            if unsafe { libc::waitpid(self.pid, &mut status, libc::WNOHANG) } == self.pid {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        // SAFETY: as above.
        unsafe { libc::kill(self.pid, libc::SIGKILL) };
    }
}

fn main() {
    if let Ok(dir) = std::env::var(CHILD) {
        child(PathBuf::from(dir));
    }
    let dir = PathBuf::from(format!("/tmp/i3cm-pid1-term-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut proc = Command::new(std::env::current_exe().unwrap())
        .env(CHILD, &dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut reaper = Reaper {
        pid: proc.id() as i32,
        done: false,
    };
    let until = Instant::now() + Duration::from_secs(10);
    while !(dir.join("ready").exists()
        && dir.join("proxyd.up").exists()
        && dir.join("controld.up").exists())
    {
        assert!(
            Instant::now() < until,
            "the process under test did not start"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    // SAFETY: kill on the pid of our own child.
    assert_eq!(unsafe { libc::kill(proc.id() as i32, libc::SIGTERM) }, 0);
    let t = Instant::now();
    let out = {
        use std::io::Read;
        let mut s = String::new();
        proc.stdout.take().unwrap().read_to_string(&mut s).unwrap();
        s
    };
    let status = proc.wait().unwrap();
    reaper.done = true;
    assert_eq!(status.code(), Some(0), "{out}");
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    let order = std::fs::read_to_string(dir.join("order")).unwrap();
    assert_eq!(
        order.lines().collect::<Vec<_>>(),
        ["controld", "proxyd"],
        "the controller ends before the proxy"
    );
    let lines: Vec<&str> = out.lines().collect();
    let n = lines.len();
    assert!(n >= 2, "{out}");
    assert_eq!(lines[n - 2], "i3cm-start: notice start.ending", "{out}");
    assert!(
        lines[n - 1].starts_with("i3cm-start: notice start.unsupervised "),
        "{out}"
    );
    let _ = std::fs::remove_dir_all(&dir);
    println!("pid1_term: ok");
}

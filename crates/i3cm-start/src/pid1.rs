//! PID 1: prepares directories, hands the settings to the proxy, starts the proxy and the
//! controller, restarts them after a crash, reaps every orphan and passes signals on. It
//! reads no input but its arguments and never talks to the runtime. It never ends on its
//! own: what keeps it from going on is logged with a code and the next step, and checked
//! again every minute.

use crate::cli::StartArgs;
use crate::layout::{self, Halt, Layout, CONTROLLER_GID, CONTROLLER_UID};
use crate::supervisor::{ChildSpec, Supervisor};
use crate::sys;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Signals PID 1 takes itself; all others keep their default.
pub const SIGNALS: &[i32] = &[
    libc::SIGTERM,
    libc::SIGINT,
    libc::SIGQUIT,
    libc::SIGHUP,
    libc::SIGUSR1,
    libc::SIGUSR2,
    libc::SIGCHLD,
];

/// How long the controller may take to end (it revokes start tokens and writes its stage).
pub const CONTROLLER_GRACE: Duration = Duration::from_secs(20);
/// How long the proxy may take to end, after the controller.
// ASSUMPTION: 5 s, so that both fit into the documented `--stop-timeout 30`.
pub const PROXY_GRACE: Duration = Duration::from_secs(5);
/// Pause before PID 1 checks its prerequisites again.
pub const RECHECK: Duration = Duration::from_secs(60);

/// What PID 1 does with a signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// End the children in order and end.
    Shutdown,
    /// Reap.
    Reap,
    /// Pass it on to the children.
    Forward(i32),
}

/// The action for a signal.
pub fn action(signal: i32) -> Action {
    match signal {
        libc::SIGTERM | libc::SIGINT | libc::SIGQUIT => Action::Shutdown,
        libc::SIGCHLD => Action::Reap,
        s => Action::Forward(s),
    }
}

fn say(line: &str) {
    println!("i3cm-start: {line}");
}

fn report(h: &Halt) {
    eprintln!(
        "i3cm-start: stopped: {}: {}; next: {}",
        h.code, h.detail, h.next
    );
}

/// The program in the image; children are started from this fixed path (no `/proc`).
pub const PROGRAM: &str = "/usr/bin/i3cm-start";

fn command(role: &str) -> Command {
    let mut c = Command::new(PROGRAM);
    c.arg0("i3cm-start")
        .arg(role)
        .env_clear()
        .stdin(Stdio::null());
    c
}

/// The proxy: user 0, member of the controller's group (so that it can give `proxy.sock`
/// that group), no capabilities, `no_new_privs`.
pub fn proxyd_command(settings: &std::path::Path) -> Command {
    let mut c = command("proxyd");
    c.arg(settings);
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        c.pre_exec(|| {
            sys::unblock_all()?;
            sys::set_identity(0, 0, &[CONTROLLER_GID])?;
            sys::drop_capabilities()?;
            sys::set_no_new_privs()
        });
    }
    c
}

/// The controller: user and group 10001, no supplementary groups, no capabilities,
/// `no_new_privs`.
pub fn controld_command() -> Command {
    let mut c = command("controld");
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        c.pre_exec(|| {
            sys::unblock_all()?;
            sys::set_identity(CONTROLLER_UID, CONTROLLER_GID, &[])?;
            sys::drop_capabilities()?;
            sys::set_no_new_privs()
        });
    }
    c
}

fn spawn(mut c: Command) -> std::io::Result<u32> {
    c.spawn().map(|child| child.id())
}

/// PID 1 keeps only `SETUID` and `SETGID`; a wider bounding set means the container was
/// not started with the documented command, and the children would inherit it.
// ASSUMPTION: the code `runtime.caps_too_wide` is new.
pub fn check_own_capabilities(status: &str) -> Result<(), Halt> {
    let bnd = status
        .lines()
        .find_map(|l| l.strip_prefix("CapBnd:"))
        .and_then(sys::parse_caps);
    match bnd {
        Some(b) if b & !sys::SETID_CAPS == 0 => Ok(()),
        _ => Err(Halt {
            code: "runtime.caps_too_wide",
            detail: format!(
                "the container holds more capabilities than SETUID and SETGID (CapBnd {})",
                bnd.map(|b| format!("{b:016x}"))
                    .unwrap_or_else(|| "unknown".into())
            ),
            next: "start the container with --cap-drop ALL --cap-add SETUID --cap-add SETGID \
                   --security-opt no-new-privileges",
        }),
    }
}

/// Everything before the children start; returns notes for the log.
pub fn prepare(start: &StartArgs, l: &Layout) -> Result<Vec<String>, Halt> {
    check_own_capabilities(&std::fs::read_to_string("/proc/self/status").unwrap_or_default())?;
    let notes = layout::prepare_dirs(l, 0, (CONTROLLER_UID, CONTROLLER_GID))?;
    let socket = layout::find_runtime_socket(&l.runtime_sockets)?;
    crate::handover::write_settings(start, l, &socket, CONTROLLER_GID)?;
    crate::handover::write_start_args(start, l, CONTROLLER_GID)?;
    Ok(notes)
}

/// Limits PID 1 itself: `no_new_privs`, membership in the controller's group (to hand it
/// `start-args.json`), and only `SETUID` and `SETGID` left.
fn limit_self() {
    if let Err(e) = sys::set_no_new_privs() {
        eprintln!("i3cm-start: cannot set no_new_privs: {e}");
    }
    if let Err(e) = sys::set_identity(0, 0, &[CONTROLLER_GID]) {
        eprintln!("i3cm-start: cannot join the controller's group: {e}");
    }
    if let Err(e) = sys::restrict_capabilities(sys::SETID_CAPS) {
        eprintln!("i3cm-start: cannot restrict capabilities: {e}");
    }
}

/// Stays as PID 1 without starting anything, repeating `h` every minute, until `SIGTERM`.
/// Used for a wrong start command: ending would make `--restart always` loop.
pub fn halt_forever(h: Halt) -> ! {
    let _ = sys::block(SIGNALS);
    loop {
        report(&h);
        let until = Instant::now() + RECHECK;
        while Instant::now() < until {
            if let Some(Action::Shutdown) =
                sys::wait_signal(SIGNALS, Duration::from_secs(1)).map(action)
            {
                say("ending");
                std::process::exit(0);
            }
            sys::reap();
        }
    }
}

/// Runs PID 1.
pub fn run(start: StartArgs) -> ! {
    sys::set_umask(0o022);
    if let Err(e) = sys::block(SIGNALS) {
        eprintln!("i3cm-start: cannot block signals: {e}");
    }
    limit_self();
    say(&format!("{} as PID 1", crate::output::VERSION));
    let l = Layout::container();
    let mut sup: Option<Supervisor> = None;
    let mut last_halt: Option<Halt> = None;
    let mut next_check = Instant::now();
    loop {
        let now = Instant::now();
        if sup.is_none() && now >= next_check {
            match prepare(&start, &l) {
                Ok(notes) => {
                    for n in notes {
                        say(&n);
                    }
                    if last_halt.take().is_some() {
                        say("prerequisites in order again");
                    }
                    let settings = l.settings.clone();
                    sup = Some(Supervisor::new(
                        vec![
                            ChildSpec {
                                name: "proxyd",
                                spawn: Box::new(move || spawn(proxyd_command(&settings))),
                            },
                            ChildSpec {
                                name: "controld",
                                spawn: Box::new(|| spawn(controld_command())),
                            },
                        ],
                        Box::new(|line| say(&line)),
                    ));
                }
                Err(h) => {
                    if last_halt.as_ref() != Some(&h) {
                        report(&h);
                    }
                    last_halt = Some(h);
                    next_check = now + RECHECK;
                }
            }
        }
        if let Some(s) = sup.as_mut() {
            s.start_due(now);
        }
        let signal = sys::wait_signal(SIGNALS, Duration::from_secs(1));
        match signal.map(action) {
            Some(Action::Shutdown) => {
                match &last_halt {
                    Some(h) => say(&format!("ending while stopped ({})", h.code)),
                    None => say("ending"),
                }
                if let Some(s) = sup.as_mut() {
                    s.shutdown(&[("controld", CONTROLLER_GRACE), ("proxyd", PROXY_GRACE)]);
                }
                std::process::exit(0);
            }
            Some(Action::Forward(sig)) => {
                if let Some(s) = sup.as_ref() {
                    s.forward(sig);
                }
            }
            Some(Action::Reap) | None => {}
        }
        match sup.as_mut() {
            Some(s) => s.reap(Instant::now()),
            None => {
                sys::reap();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_capabilities() {
        check_own_capabilities("CapBnd:\t00000000000000c0\n").unwrap();
        check_own_capabilities("CapBnd:\t0000000000000000\n").unwrap();
        let h = check_own_capabilities("CapBnd:\t00000000a80425fb\n").unwrap_err();
        assert_eq!(h.code, "runtime.caps_too_wide");
        assert!(check_own_capabilities("").is_err());
    }

    #[test]
    fn signals_and_actions() {
        assert_eq!(action(libc::SIGTERM), Action::Shutdown);
        assert_eq!(action(libc::SIGINT), Action::Shutdown);
        assert_eq!(action(libc::SIGCHLD), Action::Reap);
        assert_eq!(action(libc::SIGHUP), Action::Forward(libc::SIGHUP));
        assert_eq!(action(libc::SIGUSR1), Action::Forward(libc::SIGUSR1));
        assert!(CONTROLLER_GRACE + PROXY_GRACE < Duration::from_secs(30));
    }
}

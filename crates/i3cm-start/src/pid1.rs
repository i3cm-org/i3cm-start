//! PID 1: prepares directories, hands the settings to the proxy, starts the proxy and the
//! controller, restarts them after a crash, reaps every orphan and passes signals on. It
//! reads no input but its arguments and never talks to the runtime. It never ends on its
//! own: what keeps it from going on is logged with a code and the next step, and checked
//! again every minute.

use crate::cli::StartArgs;
use crate::layout::{self, Halt, Layout, CONTROLLER_GID, CONTROLLER_UID};
use crate::supervisor::{ChildSpec, SpawnError, Supervisor};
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

/// How often a halt is reported again.
pub const REPEAT: Duration = Duration::from_secs(600);

// PID 1 never panics on a closed log: write errors are dropped.
fn say(line: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stdout(), "{}", said(line));
}

fn said(line: &str) -> String {
    format!("i3cm-start: {}", controld::out::clean(line))
}

/// Codes of missing prerequisites that resolve themselves (`waiting`); every other halt is a
/// named case (`halted`).
// ASSUMPTION: of the codes of PID 1 only a missing runtime socket is a prerequisite that
// comes back on its own; everything else needs a person.
pub const WAITING: &[&str] = &["runtime.socket_missing"];

/// The line of a halt in the fixed format: `i3cm-start: halted|waiting <code> <detail>; next: <next>`.
pub fn halt_line(h: &Halt) -> String {
    let event = if WAITING.contains(&h.code) {
        "waiting"
    } else {
        "halted"
    };
    said(&format!(
        "{event} {} {}; next: {}",
        h.code, h.detail, h.next
    ))
}

fn report(h: &Halt) {
    use std::io::Write;
    let _ = writeln!(std::io::stdout(), "{}", halt_line(h));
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
/// that group), no capabilities, `no_new_privs`, forwarded signals it does not handle
/// ignored from before `exec`.
pub fn proxyd_command(settings: &std::path::Path) -> Command {
    let mut c = command("proxyd");
    c.arg(settings);
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        c.pre_exec(|| {
            sys::unblock_all()?;
            sys::ignore_signals(crate::roles::IGNORED_SIGNALS);
            sys::set_identity(0, 0, &[CONTROLLER_GID])?;
            sys::drop_capabilities()?;
            sys::set_no_new_privs()
        });
    }
    c
}

/// The controller: user and group 10001, no supplementary groups, no capabilities,
/// `no_new_privs`, forwarded signals it does not handle ignored from before `exec`.
pub fn controld_command() -> Command {
    let mut c = command("controld");
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        c.pre_exec(|| {
            sys::unblock_all()?;
            sys::ignore_signals(crate::roles::IGNORED_SIGNALS);
            sys::set_identity(CONTROLLER_UID, CONTROLLER_GID, &[])?;
            sys::drop_capabilities()?;
            sys::set_no_new_privs()
        });
    }
    c
}

/// The code of the last `halted` line each child wrote.
pub type Reasons = std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<String, String>>>;

/// Longest output line of a child that is passed on whole.
const MAX_LINE: usize = 64 * 1024;

/// Starts a child with its standard output through PID 1: every line is passed on
/// unchanged, and the code of a `halted` line is kept for `state.json`.
fn spawn(mut c: Command, name: &'static str, reasons: Reasons) -> std::io::Result<u32> {
    use std::io::{BufRead, Read, Write};
    let mut child = c.stdout(Stdio::piped()).spawn()?;
    let id = child.id();
    if let Some(out) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut r = std::io::BufReader::new(out);
            loop {
                let mut line = Vec::new();
                match (&mut r).take(MAX_LINE as u64).read_until(b'\n', &mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let text = String::from_utf8_lossy(&line);
                if let Some(code) = crate::pidstate::halted_code(text.trim_end()) {
                    if let Ok(mut m) = reasons.lock() {
                        m.insert(name.to_string(), code);
                    }
                }
                // As it came: the children write to stdout only through `controld::out`, which
                // cleans every line.
                let mut o = std::io::stdout().lock();
                let _ = o.write_all(&line);
                if !line.ends_with(b"\n") {
                    let _ = o.write_all(b"\n");
                }
                let _ = o.flush();
            }
        });
    }
    // The handle is not kept: PID 1 reaps every child itself.
    std::mem::forget(child);
    Ok(id)
}

const START_COMMAND: &str = "start the container with --cap-drop ALL --cap-add SETUID \
                             --cap-add SETGID --security-opt no-new-privileges (documented command)";

/// PID 1 needs `SETUID` and `SETGID` and nothing more: fewer and it cannot start the
/// children, more and the children would inherit a wider bounding set.
// ASSUMPTION: the codes `runtime.caps_missing`, `runtime.caps_too_wide` and
// `runtime.ids_unmapped` are new.
pub fn check_own_capabilities(status: &str) -> Result<(), Halt> {
    let field = |n: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(n)?.strip_prefix(':'))
            .and_then(sys::parse_caps)
    };
    let (bnd, eff) = (field("CapBnd"), field("CapEff"));
    let shown = |v: Option<u64>| {
        v.map(|b| format!("{b:016x}"))
            .unwrap_or_else(|| "unknown".into())
    };
    match (bnd, eff) {
        (Some(b), _) if b & !sys::SETID_CAPS != 0 => Err(Halt {
            lasting: false,
            code: "runtime.caps_too_wide",
            detail: format!(
                "the container holds more capabilities than SETUID and SETGID (CapBnd {})",
                shown(bnd)
            ),
            next: START_COMMAND,
        }),
        (Some(_), Some(e)) if e & sys::SETID_CAPS == sys::SETID_CAPS => Ok(()),
        _ => Err(Halt {
            lasting: false,
            code: "runtime.caps_missing",
            detail: format!(
                "PID 1 needs the capabilities SETUID and SETGID (CapEff {})",
                shown(eff)
            ),
            next: START_COMMAND,
        }),
    }
}

/// The root of the container must be read-only (`--read-only`): otherwise the proxy, as
/// user 0, could replace the program or the trust anchors for the next start.
// ASSUMPTION: a halt with the new code `runtime.not_read_only`.
pub fn check_read_only_root(mountinfo: &str) -> Result<(), Halt> {
    let ro = layout::mounts(mountinfo)
        .iter()
        .rev()
        .find(|m| m.point == "/")
        .is_some_and(|m| m.options.split(',').any(|o| o == "ro"));
    if ro {
        Ok(())
    } else {
        Err(Halt {
            lasting: false,
            code: "runtime.not_read_only",
            detail: "the root file system of the container is writable".into(),
            next: "start the container with --read-only --tmpfs /run --tmpfs /tmp",
        })
    }
}

/// Everything before the children start; returns notes for the log.
/// `container`: what PID 1 read about itself before it limited itself, for the proxy.
pub fn prepare(
    start: &StartArgs,
    l: &Layout,
    container: Option<&serde_json::Value>,
) -> Result<Vec<String>, Halt> {
    let notes = layout::prepare_dirs(l, 0, (CONTROLLER_UID, CONTROLLER_GID))?;
    let socket = layout::find_runtime_socket(&l.runtime_sockets)?;
    crate::handover::write_settings(start, l, &socket, CONTROLLER_GID, container)?;
    crate::handover::write_start_args(start, l, CONTROLLER_GID)?;
    Ok(notes)
}

/// Limits PID 1 itself: `no_new_privs`, membership in the controller's group (to hand it
/// `start-args.json`), and only `SETUID` and `SETGID` left.
pub fn limit_self() -> Result<(), Halt> {
    let fail = |what: &str, e: std::io::Error| Halt {
        lasting: false,
        code: "runtime.caps_missing",
        detail: format!("PID 1 cannot {what}: {e}"),
        next: START_COMMAND,
    };
    sys::set_no_new_privs().map_err(|e| fail("set no_new_privs", e))?;
    sys::set_identity(0, 0, &[CONTROLLER_GID]).map_err(|e| Halt {
        lasting: false,
        code: "runtime.ids_unmapped",
        detail: format!("PID 1 cannot join the group {CONTROLLER_GID}: {e}"),
        next: "make sure user and group 10001 exist in the user namespace of the container \
               (rootless: enough subordinate ids) and setgroups is allowed; then start it \
               with the documented command",
    })?;
    sys::restrict_capabilities(sys::SETID_CAPS).map_err(|e| fail("restrict its capabilities", e))
}

/// The last line when the container ends: the containers of the instance are not stopped
/// (replacing `i3cm-start` must not take kernel and database down); they run on without
/// supervision until the next start takes them up again by label and hash.
pub fn unsupervised() -> String {
    "notice start.unsupervised the containers of the instance keep running without \
     supervision: no proxy, no reconcile, no restart of a container that falls; next: to \
     stop the instance in order, run stop-all before you stop i3cm-start; the next start of \
     i3cm-start takes the running containers up again"
        .into()
}

/// The end of PID 1 on `SIGTERM`, `SIGINT` or `SIGQUIT`, before it exits with 0: the line
/// `notice start.ending`; then, with children under supervision, the controller ends before
/// the proxy (each within its grace), and the last line is `notice start.unsupervised`. The
/// containers of the instance are not touched. Lines go to `out`, without the prefix.
pub fn shut_down(
    sup: Option<&mut Supervisor>,
    last_halt: Option<&Halt>,
    out: &mut dyn FnMut(String),
) {
    match last_halt {
        Some(h) => out(format!("notice start.ending while halted ({})", h.code)),
        None => out("notice start.ending".into()),
    }
    if let Some(s) = sup {
        s.shutdown(&[("controld", CONTROLLER_GRACE), ("proxyd", PROXY_GRACE)]);
        out(unsupervised());
    }
}

/// Stays as PID 1 without starting anything, repeating `h` every ten minutes, until
/// `SIGTERM`. Ending would make `--restart always` loop.
pub fn halt_forever(h: Halt) -> ! {
    let _ = sys::block(SIGNALS);
    let run_dir = Layout::container().run_dir;
    // Commands read the halt from here; `/run` is a tmpfs, the directory may be missing.
    if !run_dir.exists() {
        use std::os::unix::fs::DirBuilderExt;
        let _ = std::fs::DirBuilder::new().mode(0o755).create(&run_dir);
    }
    let _ = crate::pidstate::write(&run_dir, &halt_state(&h));
    loop {
        report(&h);
        let until = Instant::now() + REPEAT;
        while Instant::now() < until {
            if let Some(Action::Shutdown) =
                sys::wait_signal(SIGNALS, Duration::from_secs(1)).map(action)
            {
                say(&format!("notice start.ending while halted ({})", h.code));
                std::process::exit(0);
            }
            sys::reap();
        }
    }
}

/// `state.json` for a halt of PID 1 itself.
pub fn halt_state(h: &Halt) -> crate::pidstate::Pid1State {
    let mut s = crate::pidstate::Pid1State::default();
    if WAITING.contains(&h.code) {
        s.waiting = Some(h.code.to_string());
    } else {
        s.halted = Some(h.code.to_string());
    }
    s
}

/// `state.json` while the children run: a child stopped with exit 4 makes PID 1 halted
/// with `child.stopped`, the child's name and the code of its last `halted` line.
pub fn children_state(
    children: &[(&'static str, &'static str)],
    reasons: &std::collections::BTreeMap<String, String>,
) -> crate::pidstate::Pid1State {
    let mut s = crate::pidstate::Pid1State::default();
    for (name, state) in children {
        s.children.insert(name.to_string(), state.to_string());
    }
    if let Some((name, _)) = children.iter().find(|(_, st)| *st == "stopped") {
        s.halted = Some("child.stopped".into());
        s.child = Some(name.to_string());
        s.reason = reasons.get(*name).cloned();
    }
    s
}

/// The next check of the prerequisites: `prepare` runs again unless the last halt lasts
/// until the container restarts, which then stands as it is.
fn check_again<T>(
    last: Option<&Halt>,
    prepare: impl FnOnce() -> Result<T, Halt>,
) -> Result<T, Halt> {
    match last {
        Some(h) if h.lasting => Err(h.clone()),
        _ => prepare(),
    }
}

/// The state of PID 1 between rounds of its loop.
struct State {
    start: StartArgs,
    layout: Layout,
    sup: Option<Supervisor>,
    last_halt: Option<Halt>,
    reported: Instant,
    next_check: Instant,
    reasons: Reasons,
    written: Option<crate::pidstate::Pid1State>,
    /// What PID 1 read about itself before it limited itself.
    container: Option<serde_json::Value>,
}

impl State {
    /// Writes `state.json` when it changed.
    fn publish(&mut self, s: crate::pidstate::Pid1State) {
        if self.written.as_ref() != Some(&s)
            && crate::pidstate::write(&self.layout.run_dir, &s).is_ok()
        {
            self.written = Some(s);
        }
    }

    fn current(&self) -> Option<crate::pidstate::Pid1State> {
        match (&self.sup, &self.last_halt) {
            (Some(sup), _) => {
                let reasons = self.reasons.lock().map(|m| m.clone()).unwrap_or_default();
                Some(children_state(&sup.children(), &reasons))
            }
            (None, Some(h)) => Some(halt_state(h)),
            (None, None) => None,
        }
    }
}

impl State {
    /// One round: check, start what is due, wait up to a second for a signal, reap.
    fn round(&mut self) {
        let now = Instant::now();
        if self.sup.is_none() && now >= self.next_check {
            let (start, layout, container) = (&self.start, &self.layout, self.container.as_ref());
            match check_again(self.last_halt.as_ref(), || {
                prepare(start, layout, container)
            }) {
                Ok(notes) => {
                    for n in notes {
                        say(&format!("notice state.prepared {n}"));
                    }
                    if self.last_halt.take().is_some() {
                        say("notice start.resumed prerequisites in order again");
                    }
                    let settings = self.layout.settings.clone();
                    let (r1, r2) = (self.reasons.clone(), self.reasons.clone());
                    let layout = self.layout.clone();
                    self.sup = Some(Supervisor::new(
                        vec![
                            ChildSpec {
                                name: "proxyd",
                                spawn: Box::new(move || {
                                    Ok(spawn(proxyd_command(&settings), "proxyd", r1.clone())?)
                                }),
                                // The proxy knows no intended end with 0.
                                intended_exit: None,
                                identity: None,
                            },
                            ChildSpec {
                                name: "controld",
                                spawn: Box::new(move || {
                                    // `ctl/` is checked and created before every start of
                                    // the controller (after reset-state it is gone).
                                    if let Err(h) = layout::prepare_dirs(
                                        &layout,
                                        0,
                                        (CONTROLLER_UID, CONTROLLER_GID),
                                    ) {
                                        if let Ok(mut m) = r2.lock() {
                                            m.insert("controld".into(), h.code.to_string());
                                        }
                                        return Err(SpawnError::Halt(format!(
                                            "{} {}; next: {}",
                                            h.code, h.detail, h.next
                                        )));
                                    }
                                    Ok(spawn(controld_command(), "controld", r2.clone())?)
                                }),
                                // The controller never ends on purpose within its first 2 s.
                                intended_exit: Some(controld::MIN_RUN),
                                // Without CAP_KILL PID 1 reaches it only as its own user.
                                identity: Some((CONTROLLER_UID, CONTROLLER_GID)),
                            },
                        ],
                        Box::new(|line| say(&line)),
                    ));
                }
                Err(h) => {
                    if self.last_halt.as_ref() != Some(&h)
                        || now.duration_since(self.reported) >= REPEAT
                    {
                        report(&h);
                        self.reported = now;
                    }
                    self.last_halt = Some(h);
                    self.next_check = now + RECHECK;
                }
            }
        }
        // The first version before the children start, then on every change.
        if let Some(st) = self.current() {
            self.publish(st);
        }
        if let Some(s) = self.sup.as_mut() {
            s.start_due(now);
            s.remind(now);
        }
        let signal = sys::wait_signal(SIGNALS, Duration::from_secs(1));
        match signal.map(action) {
            Some(Action::Shutdown) => {
                shut_down(self.sup.as_mut(), self.last_halt.as_ref(), &mut |l| say(&l));
                std::process::exit(0);
            }
            Some(Action::Forward(sig)) => {
                if let Some(s) = self.sup.as_ref() {
                    s.forward(sig);
                }
            }
            Some(Action::Reap) | None => {}
        }
        match self.sup.as_mut() {
            Some(s) => s.reap(Instant::now()),
            None => {
                sys::reap();
            }
        }
        if let Some(st) = self.current() {
            self.publish(st);
        }
    }
}

/// The halt of a start with `--restore` while `restore` is not built.
pub fn restore_unavailable() -> Halt {
    Halt {
        lasting: false,
        code: "start.restore_unavailable",
        detail:
            "this build of i3cm-start cannot start from a backup (--restore); nothing was created"
                .into(),
        next:
            "start with the same command without --restore; an empty instance comes into being then",
    }
}

/// Runs PID 1. A panic in one round is logged and the next round follows: PID 1 never ends
/// on its own.
pub fn run(start: StartArgs) -> ! {
    crate::roles::log_panics("pid1");
    sys::set_umask(0o022);
    if let Err(e) = sys::block(SIGNALS) {
        report(&Halt {
            lasting: false,
            code: "runtime.signals",
            detail: format!("cannot block signals: {e}"),
            next: "report this as a bug",
        });
    }
    say(&format!(
        "notice start.version {} as PID 1",
        crate::output::VERSION
    ));
    let layout = Layout::container();
    // First the volume, then the capabilities: without a volume this is the launcher's case
    // (not built yet), where the capability check does not apply.
    if layout.require_volume {
        if let Err(h) = layout::check_volume(&layout.state_root, &layout::read_mountinfo()) {
            let _ = limit_self();
            halt_forever(h);
        }
    }
    if start.replace {
        let _ = limit_self();
        halt_forever(Halt {
            lasting: false,
            code: crate::output::CALL_INVALID,
            detail: "--replace is only for the launcher (a container without the state volume)"
                .into(),
            next: "start the durable container without --replace",
        });
    }
    // `restore` is not built in this build: a start with `--restore` would bring up an empty
    // instance as if the switch were not there. It halts instead, starting neither child.
    if start.restore.is_some() {
        let _ = limit_self();
        halt_forever(restore_unavailable());
    }
    // Read once before `limit_self`: the capabilities for the check and, with
    // `no_new_privs` as the start command set it, for the proxy's `hardened`.
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let container = crate::handover::container_self(&status);
    if let Err(h) = check_own_capabilities(&status)
        .and_then(|_| limit_self())
        .and_then(|_| check_read_only_root(&layout::read_mountinfo()))
    {
        halt_forever(h);
    }
    let now = Instant::now();
    let state = std::cell::RefCell::new(State {
        start,
        layout,
        sup: None,
        last_halt: None,
        reported: now,
        next_check: now,
        reasons: Default::default(),
        written: None,
        container,
    });
    loop {
        let r =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| state.borrow_mut().round()));
        if r.is_err() {
            say("notice start.internal_error see the line above; going on");
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A failed comparison of the run directory holds on the next round, even when `ctl/`
    /// stands right by then; any other halt is checked again.
    #[test]
    fn a_failed_comparison_holds_until_the_restart() {
        let lasting = Halt {
            code: "state.bad_permissions",
            detail: "/run/i3cm/ctl: x appeared in /run/i3cm while it was open".into(),
            next: layout::NEXT_AFTER_OPEN_RUN_DIR,
            lasting: true,
        };
        let mut ran = false;
        let r = check_again(Some(&lasting), || {
            ran = true;
            Ok(())
        });
        assert!(!ran);
        assert_eq!(r.unwrap_err(), lasting);
        let other = Halt {
            lasting: false,
            ..lasting.clone()
        };
        assert!(check_again(Some(&other), || Ok(())).is_ok());
        assert!(check_again(None, || Ok(())).is_ok());
    }

    #[test]
    fn the_last_line_says_the_instance_runs_unsupervised() {
        let l = unsupervised();
        assert!(l.starts_with("notice start.unsupervised "));
        assert!(l.contains("stop-all"));
    }

    #[test]
    fn a_start_with_restore_halts_while_restore_is_not_built() {
        let h = restore_unavailable();
        assert_eq!(h.code, "start.restore_unavailable");
        assert!(h.next.contains("without --restore") && h.next.contains("empty instance"));
        let s = crate::cli::parse(
            &"up single --development --restore i3cm-backup-20261205T120000Z"
                .split(' ')
                .map(str::to_string)
                .collect::<Vec<_>>(),
        );
        assert!(matches!(s, Ok(crate::cli::Invocation::Start(a)) if a.restore.is_some()));
    }

    #[test]
    fn own_capabilities() {
        let st = |bnd: &str, eff: &str| format!("CapEff:\t{eff}\nCapBnd:\t{bnd}\n");
        check_own_capabilities(&st("00000000000000c0", "00000000000000c0")).unwrap();
        let h = check_own_capabilities(&st("00000000a80425fb", "00000000a80425fb")).unwrap_err();
        assert_eq!(h.code, "runtime.caps_too_wide");
        for (b, e) in [
            ("0000000000000000", "0000000000000000"),
            ("00000000000000c0", "0000000000000040"),
            ("00000000000000c0", "0000000000000000"),
        ] {
            assert_eq!(
                check_own_capabilities(&st(b, e)).unwrap_err().code,
                "runtime.caps_missing"
            );
        }
        assert!(check_own_capabilities("").is_err());
    }

    #[test]
    fn state_for_commands() {
        let h = Halt {
            lasting: false,
            code: "runtime.socket_missing",
            detail: "d".into(),
            next: "n",
        };
        assert_eq!(
            halt_state(&h).waiting.as_deref(),
            Some("runtime.socket_missing")
        );
        let h = Halt {
            lasting: false,
            code: "state.no_volume",
            detail: "d".into(),
            next: "n",
        };
        assert_eq!(halt_state(&h).halted.as_deref(), Some("state.no_volume"));
        let mut reasons = std::collections::BTreeMap::new();
        reasons.insert("controld".to_string(), "ctl.socket".to_string());
        let s = children_state(
            &[("proxyd", "running"), ("controld", "restarting")],
            &reasons,
        );
        assert_eq!((s.halted, s.reason), (None, None));
        let s = children_state(&[("proxyd", "running"), ("controld", "stopped")], &reasons);
        assert_eq!(s.halted.as_deref(), Some("child.stopped"));
        assert_eq!(s.child.as_deref(), Some("controld"));
        assert_eq!(s.reason.as_deref(), Some("ctl.socket"));
    }

    #[test]
    fn own_lines_move_no_cursor() {
        let h = Halt {
            code: "state.bad_permissions",
            detail: "entry a\u{1b}[2K\ni3cm-start: ready \u{202e}b".into(),
            next: "x\ry",
            lasting: false,
        };
        assert_eq!(
            halt_line(&h),
            "i3cm-start: halted state.bad_permissions entry a [2K i3cm-start: ready \\u202eb; next: x y"
        );
        assert_eq!(said("notice a.b c\u{9b}\nd"), "i3cm-start: notice a.b c  d");
    }

    #[test]
    fn halt_lines_have_the_fixed_format() {
        let h = |code| Halt {
            lasting: false,
            code,
            detail: "d".into(),
            next: "n",
        };
        assert_eq!(
            halt_line(&h("runtime.socket_missing")),
            "i3cm-start: waiting runtime.socket_missing d; next: n"
        );
        assert_eq!(
            halt_line(&h("state.bad_permissions")),
            "i3cm-start: halted state.bad_permissions d; next: n"
        );
    }

    #[test]
    fn root_must_be_read_only() {
        let info = |opts: &str| format!("22 1 0:21 / / {opts} - overlay overlay rw\n");
        check_read_only_root(&info("ro,relatime")).unwrap();
        assert_eq!(
            check_read_only_root(&info("rw,relatime")).unwrap_err().code,
            "runtime.not_read_only"
        );
        assert!(check_read_only_root("").is_err());
        // The last mount on `/` counts.
        let two = format!("{}{}", info("rw"), info("ro"));
        check_read_only_root(&two).unwrap();
    }

    #[test]
    fn signals_and_actions() {
        assert_eq!(action(libc::SIGTERM), Action::Shutdown);
        assert_eq!(action(libc::SIGINT), Action::Shutdown);
        assert_eq!(action(libc::SIGCHLD), Action::Reap);
        assert_eq!(action(libc::SIGHUP), Action::Forward(libc::SIGHUP));
        assert_eq!(action(libc::SIGUSR1), Action::Forward(libc::SIGUSR1));
        // Worst case of the shutdown: both graces and both waits after SIGKILL.
        let worst = CONTROLLER_GRACE + PROXY_GRACE + 2 * crate::supervisor::KILL_WAIT;
        assert!(worst < Duration::from_secs(30));
    }
}

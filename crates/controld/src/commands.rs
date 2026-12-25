//! The commands the controller serves on the command socket.
//!
//! The order of the checks for every command: a named case (the controller rests after a
//! halt) answers exit 4 with its code, except `status --json` (0, the case is in the
//! data); without an answer of the proxy every command answers 3 (`proxy.unavailable`);
//! while the start waits with a code, `status` (with its full output) and every other
//! command answer 3 with that code; while the start runs and does not wait, `status`
//! answers 10 with its full output and every other command 5 (`start.in_stage`); `check`
//! runs in both cases and lists the code of the wait as missing; while a multi-step operation runs, `status` answers 10,
//! the same command continues it and other changing commands answer 5. Reading commands
//! (`status`, `check`, `catalog`, `list-certs`) read the state files and ask the proxy.
//! Changing commands (`stop-all`, `start-all`, `invite`, `repair`) take the operation lock
//! of the controller and write one line to `ctl/log/host-actions.jsonl`.

use crate::basis::Member;
use crate::config::Config;
use crate::ctlsock::{Answer, CommandRequest};
use crate::files;
use crate::run::Ctl;
use crate::runtime::Proxy;
use crate::state::{Operation, StageLog, StartYaml};
use crate::stop::Stop;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// The commands this build serves; every other command answers `command.not_implemented`.
pub const SERVED: [&str; 15] = [
    "status",
    "check",
    "invite",
    "stop-all",
    "start-all",
    "catalog",
    "list-certs",
    "repair",
    "add-cert",
    "confirm-cert",
    "remove-cert",
    "dev-install",
    "backup",
    "reset-state",
    "trust-reset",
];

/// The commands that change something.
pub const CHANGING: [&str; 9] = [
    "stop-all",
    "start-all",
    "invite",
    "repair",
    "add-cert",
    "confirm-cert",
    "remove-cert",
    "dev-install",
    "backup",
];

/// The commands that talk to the admin socket of the proxy (the `exec` side as user 0); the
/// controller does its part when the `exec` side calls it. `invite` needs it only for an
/// account the proxy does not know.
pub const ADMIN: [&str; 8] = [
    "add-cert",
    "confirm-cert",
    "remove-cert",
    "dev-install",
    "invite",
    "reset-state",
    "trust-reset",
    "list-certs",
];

/// Set when the controller must begin again (after `reset-state`); `main` then ends the
/// process with 0 and PID 1 starts it anew.
pub static RESTART_ASKED: AtomicBool = AtomicBool::new(false);

/// Exit code of a busy controller (also while the start runs and does not wait).
pub const EXIT_BUSY: i32 = 5;
/// Exit code while the start is still running.
pub const EXIT_IN_STAGE: i32 = 10;
/// Exit code of a missing confirmation.
pub const EXIT_CONFIRMATION: i32 = 8;
/// Exit code of a missing prerequisite.
pub const EXIT_PREREQUISITE: i32 = 3;
/// Grace period for stopping members of the base set.
pub const STOP_GRACE: u64 = 30;
/// Longest validity of an invitation (hours).
pub const MAX_INVITE_HOURS: u32 = 72;

/// What the command handler shares with the controller.
#[derive(Clone)]
pub struct Shared {
    /// Configuration.
    pub cfg: Config,
    /// The controller; its lock is the operation lock.
    pub ctl: Arc<Mutex<Ctl>>,
    /// The start reached "ready" in this process.
    pub ready: Arc<AtomicBool>,
    /// The named case the controller rests in, if any.
    pub halted: Arc<Mutex<Option<Stop>>>,
    /// `ctl/log/host-actions.jsonl`.
    pub actions: Arc<Mutex<crate::actions::ActionLog>>,
    /// The id a `reset-state` rests under (R1), since when, and how many calls took it.
    pub reset_pending: Arc<Mutex<Option<(String, i64, u32)>>>,
    /// The named case before `state.reset_pending` took its place (back after a rollback).
    pub reset_before: Arc<Mutex<Option<Stop>>>,
    /// A random id of this process, so that the `exec` side sees a new controller.
    pub run_id: String,
    /// The situation of a reset when the controller began to rest, halt or wait for it: the
    /// proxy's id and whether a directory set aside under it exists.
    pub reset_watch: Arc<Mutex<Option<ResetSituation>>>,
    /// The proxy gave no answer with `ready` at the begin of the last run.
    pub proxy_down: Arc<AtomicBool>,
    /// What the start waits with; the controller sets it (`Ctl::wait_state`).
    pub wait_state: crate::run::WaitState,
}

/// The proxy's reset id and whether a directory set aside under it exists.
pub type ResetSituation = (Option<String>, bool);

/// The named cases in which the controller rests, halts or waits because of a reset.
pub const RESET_CASES: [&str; 3] = [
    "state.reset_pending",
    "state.reset_incomplete",
    "reset.finishing",
];

/// The keys of `handover` each command may receive; any other is refused.
fn handover_keys(command: &str) -> &'static [&'static str] {
    match command {
        "add-cert" => &["rootFile"],
        "confirm-cert" => &["shown", "exit", "error"],
        "dev-install" => &["packageFile", "sha256"],
        "reset-state" => &["id", "abort", "fresh", "renew"],
        "trust-reset" => &["previous", "exit", "error"],
        _ => &[],
    }
}

fn data_err(e: Stop) -> Answer {
    Answer::from_stop(&e)
}

impl Shared {
    /// What the handler shares with a controller that has not reached "ready" yet.
    pub fn new(cfg: Config, ctl: Arc<Mutex<Ctl>>, ready: Arc<AtomicBool>) -> Shared {
        let wait_state = ctl
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .wait_state
            .clone();
        Shared {
            cfg,
            wait_state,
            ctl,
            ready,
            halted: Arc::new(Mutex::new(None)),
            actions: Default::default(),
            reset_pending: Arc::new(Mutex::new(None)),
            reset_before: Arc::new(Mutex::new(None)),
            reset_watch: Arc::new(Mutex::new(None)),
            proxy_down: Arc::new(AtomicBool::new(false)),
            run_id: crate::files::random_hex(32).unwrap_or_else(|_| {
                format!("{}-{}", std::process::id(), crate::config::system_now())
            }),
        }
    }

    /// The named case the controller rests in.
    pub fn halt(&self) -> Option<Stop> {
        self.halted
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// What the start waits with, read once.
    fn wait(&self) -> Option<Stop> {
        self.wait_state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|(_, e)| e.clone())
    }

    /// The start waits no longer.
    pub fn clear_wait(&self) {
        *self.wait_state.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }

    /// After a run that did not reach "ready", before its line is written: a wait outside a
    /// stage is noted here (a stage notes its own), a failure ends the wait.
    pub fn note_end_of_run(&self, e: &Stop) {
        if matches!(e, Stop::Failed { .. }) {
            self.clear_wait();
        } else if crate::run::is_wait(e) {
            let mut w = self.wait_state.lock().unwrap_or_else(|p| p.into_inner());
            if w.as_ref().map(|(_, noted)| noted) != Some(e) {
                *w = Some((None, e.clone()));
            }
        }
    }

    /// Handles one command. Every answer to an internal step names this process (`run`).
    pub fn handle(&self, req: CommandRequest) -> Answer {
        let step = req.step.is_some();
        let mut a = self.handle_inner(req);
        if step {
            if a.data.is_null() {
                a.data = json!({});
            }
            if let Some(o) = a.data.as_object_mut() {
                o.insert("run".into(), json!(self.run_id));
            }
        }
        a
    }

    /// The id a `reset-state` rests under, since when, and how many calls took it.
    pub fn pending(&self) -> Option<(String, i64, u32)> {
        self.reset_pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Resting is the named case `state.reset_pending` in memory; ending it brings back the
    /// case it replaced.
    pub fn set_pending(&self, v: Option<(String, i64, u32)>) {
        let mut halted = self.halted.lock().unwrap_or_else(|p| p.into_inner());
        let mut before = self.reset_before.lock().unwrap_or_else(|p| p.into_inner());
        match &v {
            Some((id, _, _)) => {
                if halted
                    .as_ref()
                    .is_some_and(|h| h.code() != "state.reset_pending")
                {
                    *before = halted.clone();
                }
                *halted = Some(Stop::halt(
                    "state.reset_pending",
                    format!("reset-state {id} is under way"),
                    "let the command end, or wait ten minutes",
                ));
            }
            None => {
                if halted
                    .as_ref()
                    .is_some_and(|h| h.code() == "state.reset_pending")
                {
                    *halted = before.take();
                    // The rest replaced no named case (the start waited): the passes ended
                    // with it, so the controller begins again.
                    if halted.is_none() {
                        RESTART_ASKED.store(true, Ordering::SeqCst);
                    }
                }
            }
        }
        drop((halted, before));
        *self.reset_pending.lock().unwrap_or_else(|p| p.into_inner()) = v;
    }

    /// Before the proxy recorded it (R2), the rest ends after ten minutes; judged at each
    /// step of a reset-state and at each `status`.
    pub fn expire_pending(&self, now: i64, proxy_reset: Option<&str>) {
        if let Some((id, since, _)) = self.pending() {
            if now - since >= crate::reset::PENDING_SECONDS && proxy_reset != Some(id.as_str()) {
                self.set_pending(None);
            }
        }
    }

    /// The check every 5 s while the controller rests, halts or waits because of a reset:
    /// it ends the process with 0 (PID 1 starts it at once) as soon as the situation is no
    /// longer the one it began in: the proxy no longer names the id, or the directory set
    /// aside under it appeared or went. Before the proxy recorded a resting reset nothing is
    /// watched. `true` when the end was asked for.
    pub fn reset_watch_tick(&self) -> bool {
        let case = self.halt().map(|h| h.code().to_string());
        let Some(case) = case.filter(|c| RESET_CASES.contains(&c.as_str())) else {
            *self.reset_watch.lock().unwrap_or_else(|p| p.into_inner()) = None;
            return false;
        };
        let Ok(c) = self.ctl.try_lock() else {
            return false;
        };
        let Ok((_, proxy_reset)) = c.proxy.reset_of_proxy() else {
            return false;
        };
        let ctl_dir = c.cfg.paths.ctl();
        drop(c);
        let mut watch = self.reset_watch.lock().unwrap_or_else(|p| p.into_inner());
        let end = || {
            RESTART_ASKED.store(true, Ordering::SeqCst);
            true
        };
        // The id the situation is about: the one the controller rests under, or the one the
        // proxy named when the watch began, or the proxy's now.
        let id = if case == "state.reset_pending" {
            self.pending().map(|p| p.0)
        } else {
            watch
                .as_ref()
                .and_then(|(i, _)| i.clone())
                .or_else(|| proxy_reset.clone())
        };
        let Some(id) = id else {
            // Halted or waiting because of a reset the proxy no longer names.
            return case != "state.reset_pending" && end();
        };
        if proxy_reset.as_deref() != Some(id.as_str()) {
            // Resting before the proxy recorded the reset is no situation to leave yet.
            if case == "state.reset_pending" && watch.is_none() {
                return false;
            }
            return end();
        }
        let now = (proxy_reset, crate::reset::aside_of(&ctl_dir, &id).is_some());
        match watch.as_ref() {
            None => {
                *watch = Some(now);
                false
            }
            Some(began) if *began == now => false,
            Some(_) => end(),
        }
    }

    fn handle_inner(&self, req: CommandRequest) -> Answer {
        let name = req.command.as_str();
        // `version` always answers: in a halt, during the start, during an operation.
        if name == "version" {
            return self.version();
        }
        // Internal steps travel in `step`, never as switches.
        if let Some(sw) = crate::ctlsock::INTERNAL_SWITCHES
            .iter()
            .find(|s| req.has(s))
        {
            return Answer::fail(
                2,
                "call.invalid",
                format!("{sw} is not an option of {name}"),
                "i3cm-start help",
            );
        }
        if let Some(st) = &req.step {
            if !["prepare", "commit", "rollback", "log"].contains(&st.as_str()) {
                return Answer::fail(2, "call.invalid", format!("unknown step {st}"), "");
            }
        }
        let keys = handover_keys(name);
        if let Some(k) = req.handover.keys().find(|k| !keys.contains(&k.as_str())) {
            return Answer::fail(
                2,
                "call.invalid",
                format!("{k} is not handed over to {name}"),
                "",
            );
        }
        if !SERVED.contains(&name) {
            return Answer::fail(
                1,
                "command.not_implemented",
                format!("{name}: not implemented yet"),
                "use a later release of i3cm-start",
            );
        }
        // `trust-reset` changes only the proxy; the controller writes the lines of the log the
        // exec side asks for, also in a named case (it is the way out of `trust.stale`).
        if name == "trust-reset" {
            if !req.is_step("log") {
                return Answer::fail(
                    2,
                    "call.invalid",
                    "trust-reset runs through the exec side as user 0",
                    "i3cm-start trust-reset --list <k> --confirm",
                );
            }
            let exit = req.handed("exit").and_then(|e| e.parse::<i32>().ok());
            let detail = json!({
                "list": req.value("--list"),
                "previousVersion": req.handed("previous").and_then(|v| v.parse::<u64>().ok()),
            });
            self.actions
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .log_step(
                    &self.cfg,
                    &req,
                    detail,
                    exit,
                    req.handed("error").map(str::to_string),
                );
            return Answer::ok("", Value::Null);
        }
        if name == "confirm-cert" {
            if req.is_step("log") {
                return self.log_unfinished(&req);
            }
            if req.handed("exit").is_some() || req.handed("error").is_some() {
                return Answer::fail(2, "call.invalid", "exit and error belong to the log", "");
            }
        }
        // `reset-state` is the way out of a named case and of a start that cannot go on.
        if name == "reset-state" {
            // A controller that does not rest under the id (a new one after the state was set
            // aside) answers "done" at once: no lock, no line in the new log.
            if req.is_step("commit") {
                let resting = self
                    .reset_pending
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .as_ref()
                    .is_some_and(|(id, _, _)| req.handed("id") == Some(id.as_str()));
                if !resting {
                    // Only for a reset the proxy recorded and whose state was set aside;
                    // otherwise a commit without the steps before it.
                    let id = req.handed("id").unwrap_or_default();
                    let recorded = self
                        .proxy()
                        .reset_of_proxy()
                        .is_ok_and(|(_, r)| r.as_deref() == Some(id));
                    if !recorded || crate::reset::aside_of(&self.cfg.paths.ctl(), id).is_none() {
                        return Answer::fail(
                            EXIT_PREREQUISITE,
                            "admin.not_approved",
                            "the proxy has not recorded this reset",
                            "run the whole command: i3cm-start reset-state --confirm",
                        );
                    }
                    return Answer::ok(
                        "the reset is done; this controller began afresh\n",
                        json!({"id": id, "done": true}),
                    );
                }
            }
            let r = self.changing(&req, |c, r| reset_state(c, r, self));
            return r.unwrap_or_else(data_err);
        }
        let status = name == "status";
        // A rest before the proxy recorded the reset ends after ten minutes, also at status.
        if status && self.pending().is_some() {
            if let Ok((_, r)) = self.proxy().reset_of_proxy() {
                self.expire_pending(self.cfg.now(), r.as_deref());
            }
        }
        // The order of the checks; the first one, a controller that does not answer, is
        // decided on the exec side. 2. A named case.
        if let Some(h) = self.halt() {
            if status {
                let mut a = self.status(&req).unwrap_or_else(data_err);
                a.data["halted"] =
                    json!({"code": h.code(), "detail": h.detail(), "next": h.next()});
                a.text.push_str(&format!(
                    "{:<12} {}: {}; next: {}\n",
                    "halted",
                    h.code(),
                    h.detail(),
                    h.next()
                ));
                if !req.has("--json") {
                    a.code = crate::stop::EXIT_STOPPED;
                    a.id = Some(h.code().into());
                    a.detail = h.detail().into();
                    a.next = h.next().into();
                }
                return a;
            }
            return self.refused(&req, Answer::from_stop(&h));
        }
        // 3. Without an answer of the proxy the state is unknown: exit 3 with its code.
        if self.proxy_down.load(Ordering::SeqCst) {
            return self.refused(
                &req,
                Answer::fail(
                    EXIT_PREREQUISITE,
                    "proxy.unavailable",
                    "the proxy of i3cm-start gives no answer; the state of the instance is unknown",
                    "wait, then try again; i3cm-start logs shows the lines of the start",
                ),
            );
        }
        if !self.ready.load(Ordering::SeqCst) {
            let wait = self.wait();
            // `check` only reads and takes no lock: it runs before "ready", too.
            if name == "check" {
                return self.check(wait.as_ref()).unwrap_or_else(data_err);
            }
            // 4. The start waits with a code.
            if let Some(w) = wait {
                if status {
                    let mut a = self.status(&req).unwrap_or_else(data_err);
                    a.data["waiting"] =
                        json!({"code": w.code(), "detail": w.detail(), "next": w.next()});
                    a.text.push_str(&format!(
                        "{:<12} {}: {}; next: {}\n",
                        "waiting",
                        w.code(),
                        w.detail(),
                        w.next()
                    ));
                    if a.code == 0 {
                        a.code = EXIT_PREREQUISITE;
                        a.id = Some(w.code().into());
                        a.detail = w.detail().into();
                        a.next = w.next().into();
                    }
                    return a;
                }
                return self.refused(
                    &req,
                    Answer::fail(EXIT_PREREQUISITE, w.code(), w.detail(), w.next()),
                );
            }
            // 5. The start still runs.
            let (detail, next) = (
                "the start of the instance is still running",
                "wait for `i3cm-start: ready` in the log, then try again",
            );
            if status {
                let mut a = self.status(&req).unwrap_or_else(data_err);
                if a.code == 0 {
                    a.code = EXIT_IN_STAGE;
                    a.id = Some("start.in_stage".into());
                    a.detail = detail.into();
                    a.next = next.into();
                }
                return a;
            }
            return self.refused(
                &req,
                Answer::fail(EXIT_BUSY, "start.in_stage", detail, next),
            );
        }
        // 6. A multi-step operation.
        let op = Operation::read(&self.cfg.paths.ctl_file("op.json"));
        let op = match op {
            Ok(op) => op,
            Err(e) => return data_err(e),
        };
        if let Some(op) = &op {
            if status {
                let mut a = self.status(&req).unwrap_or_else(data_err);
                if a.code == 0 {
                    a.code = EXIT_IN_STAGE;
                    a.id = Some("operation.running".into());
                    a.detail = format!("the operation {} is open at {}", op.op, op.step);
                    a.next = format!("run the same command again to continue {}", op.op);
                }
                return a;
            }
            // A restart of the kernel left open by dev-install is finished by dev-install.
            // An open restart of the kernel is continued only by commands that restart the
            // kernel themselves or bring up a running one.
            let continues = op.op == "kernel-restart"
                && (name == "dev-install"
                    || name == "start-all"
                    || (name == "repair" && req.has("--confirm")));
            let same = op.op == name || continues;
            if CHANGING.contains(&name) && !same {
                return self.refused(
                    &req,
                    Answer::fail(
                        EXIT_BUSY,
                        "ctl.busy",
                        format!("the operation {} is open", op.op),
                        format!("finish it with i3cm-start {}", op.op),
                    ),
                );
            }
        }
        let r = match name {
            "status" => self.status(&req),
            "check" => self.check(None),
            "catalog" => self.catalog(),
            "list-certs" => self.list_certs(),
            "stop-all" => self.changing(&req, |c, _| stop_all(c)),
            "start-all" => self.changing(&req, |c, _| start_all(c)),
            "invite" => self.changing(&req, invite),
            "repair" => self.changing(&req, repair),
            "add-cert" => self.changing(&req, add_cert),
            "confirm-cert" => self.changing(&req, confirm_cert),
            "remove-cert" => self.changing(&req, remove_cert),
            "dev-install" => self.changing(&req, dev_install),
            "backup" => self.changing(&req, backup),
            _ => unreachable!("served"),
        };
        r.unwrap_or_else(data_err)
    }

    /// A changing command that was refused before it ran: logged, then answered.
    fn refused(&self, req: &CommandRequest, a: Answer) -> Answer {
        if CHANGING.contains(&req.command.as_str()) {
            self.log(req, &a, true);
        }
        a
    }

    fn log(&self, req: &CommandRequest, a: &Answer, refused: bool) {
        self.actions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .log(&self.cfg, req, a, refused);
    }

    /// The line the `exec` side of `confirm-cert` asks for when the controller did not finish
    /// although the proxy may trust the list: the exit the person saw, and what the proxy says
    /// now. Never counted, also in a named case and while another operation runs.
    fn log_unfinished(&self, req: &CommandRequest) -> Answer {
        let name = match name_option(req) {
            Ok(n) => n,
            Err(a) => return *a,
        };
        let exit = req
            .handed("exit")
            .and_then(|e| e.parse::<i32>().ok())
            .filter(|e| (1..=255).contains(e));
        let error = req.handed("error").filter(|e| {
            !e.is_empty()
                && e.len() <= 64
                && e.bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_'))
        });
        let (Some(exit), Some(error), None) = (exit, error, req.handed("shown")) else {
            return Answer::fail(
                2,
                "call.invalid",
                "the log takes the exit and the error of the command",
                "",
            );
        };
        let trusts = if self.proxy_down.load(Ordering::SeqCst) {
            None
        } else {
            let pt = self.proxy().trust().ok();
            pt.map(|pt| pt.root_version(&name).is_ok())
        };
        // Only the name: the caller's other options do not belong in the line.
        let line = CommandRequest {
            command: req.command.clone(),
            options: [("--name".to_string(), vec![name.clone()])].into(),
            ..Default::default()
        };
        self.actions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .log_step(
                &self.cfg,
                &line,
                json!({"name": name, "proxyTrusts": trusts}),
                Some(exit),
                Some(error.to_string()),
            );
        Answer::ok("", Value::Null)
    }

    /// Appends the counts of refusals whose hour has ended.
    pub fn flush_actions(&self) {
        self.actions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .flush(&self.cfg);
    }

    fn changing(
        &self,
        req: &CommandRequest,
        f: impl FnOnce(&mut Ctl, &CommandRequest) -> Result<Answer, Stop>,
    ) -> Result<Answer, Stop> {
        let mut guard = match self.ctl.try_lock() {
            Ok(g) => g,
            // A panic in an earlier holder leaves the state as files; the lock is taken.
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                return Ok(self.refused(
                    req,
                    Answer::fail(
                        EXIT_BUSY,
                        "ctl.busy",
                        "another operation runs",
                        "try again in a moment",
                    ),
                ))
            }
        };
        let a = f(&mut guard, req).unwrap_or_else(|e| Answer::from_stop(&e));
        self.log(req, &a, false);
        Ok(a)
    }

    fn proxy(&self) -> Proxy {
        let mut p = Proxy::new(&self.cfg.paths.proxy_socket());
        p.timeout = std::time::Duration::from_secs(30);
        p
    }

    fn status(&self, req: &CommandRequest) -> Result<Answer, Stop> {
        let paths = &self.cfg.paths;
        let yaml = StartYaml::read(&paths.ctl_file("start.yaml"))?;
        let log = StageLog::read(&paths.ctl_file("stage.json"))?;
        let op = Operation::read(&paths.ctl_file("op.json"))?;
        let proxy = self.proxy();
        let probe = proxy.probe().ok();
        let containers = proxy.containers().unwrap_or_default();
        let prefix = yaml
            .as_ref()
            .and_then(|y| policy::names::InstanceName::new(&y.instance).ok())
            .map(|n| n.prefix())
            .unwrap_or_else(|| "i3cm".into());
        let basis: Vec<Value> = [Member::Db, Member::Kernel, Member::Ui]
            .iter()
            .filter_map(|m| {
                let name = m.name(&prefix);
                containers
                    .iter()
                    .find(|c| c.name == name)
                    .map(|c| json!({"role": m.role().as_str(), "name": c.name, "state": c.state}))
            })
            .collect();
        let secrets: Vec<String> = std::fs::read_dir(paths.secrets())
            .map(|d| {
                let mut v: Vec<String> = d
                    .filter_map(|e| e.ok())
                    // Hidden files (partly written ones) by their own name, not by the path.
                    .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
                    .map(|e| e.path().display().to_string())
                    .collect();
                v.sort();
                v
            })
            .unwrap_or_default();
        let lists = org_list(&self.cfg);
        // State directories set aside by reset-state and moved out of the way by --abort,
        // beside ctl/.
        let (discarded, unused) = crate::reset::set_aside_names(&paths.ctl());
        let running = yaml.as_ref().and_then(|y| y.release.clone());
        // The choice and the previous choice as the proxy holds them.
        let trust = proxy.trust().ok();
        let brief = |r: &Option<tuf::proxy::ChosenRelease>| {
            r.as_ref()
                .map(|r| json!({"set": r.set, "serial": r.serial}))
                .unwrap_or(Value::Null)
        };
        let chosen = trust
            .as_ref()
            .map(|t| brief(&t.release))
            .unwrap_or(Value::Null);
        let chosen_previous = trust
            .as_ref()
            .map(|t| brief(&t.previous_release))
            .unwrap_or(Value::Null);
        let newer = self
            .ctl
            .try_lock()
            .ok()
            .and_then(|c| c.release_newer.clone());
        let mut data = json!({
            "instance": yaml.as_ref().map(|y| y.instance.clone()),
            "mode": yaml.as_ref().map(|y| y.mode.clone()),
            "development": yaml.as_ref().map(|y| y.development),
            "address": yaml.as_ref().map(|y| y.address()),
            "stage": log.last_done(),
            "ready": log.ready,
            "recovered": log.recovered,
            "stopped": yaml.as_ref().map(|y| y.stopped),
            "release": running,
            "releaseChosen": chosen,
            "previousRelease": yaml.as_ref().and_then(|y| y.previous_release.as_ref().map(|p| p.set.clone())),
            "previousReleaseChosen": chosen_previous,
            "releaseNewer": newer,
            "discarded": discarded,
            "unused": unused,
            "runtime": probe.as_ref().map(|p| json!({
                "kind": if p.podman { "podman" } else { "docker" },
                "version": p.version, "apiVersion": p.api_version})),
            "lists": [lists],
            "basis": basis,
            "deployments": [],
            "operation": op.as_ref().map(|o| json!({"op": o.op, "step": o.step, "state": o.state,
                                                     "incomplete": o.params.get("incomplete")})),
            "secrets": secrets,
            "kernel": Member::Kernel.name(&prefix),
        });
        if req.has("--resources") {
            let networks: Vec<String> = proxy
                .networks()
                .unwrap_or_default()
                .into_iter()
                .map(|n| n.name)
                .collect();
            let volumes: Vec<String> = proxy
                .volumes()
                .unwrap_or_default()
                .into_iter()
                .map(|n| n.name)
                .collect();
            let names: Vec<String> = containers.iter().map(|c| c.name.clone()).collect();
            data["resources"] =
                json!({"containers": names, "networks": networks, "volumes": volumes});
        }
        let mut text = String::new();
        let line = |t: &mut String, k: &str, v: &Value| {
            let v = match v {
                Value::Null => "-".to_string(),
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            t.push_str(&format!("{k:<12} {v}\n"));
        };
        for k in [
            "instance",
            "mode",
            "development",
            "address",
            "stage",
            "ready",
            "recovered",
            "stopped",
            "release",
            "releaseChosen",
            "releaseNewer",
            "kernel",
        ] {
            line(&mut text, k, &data[k]);
        }
        for d in &discarded {
            text.push_str(&format!("{:<12} {d}\n", "set aside"));
        }
        for d in &unused {
            text.push_str(&format!("{:<12} {d}\n", "unused"));
        }
        for b in &basis {
            text.push_str(&format!(
                "{:<12} {} {}\n",
                b["role"].as_str().unwrap_or(""),
                b["name"].as_str().unwrap_or(""),
                b["state"].as_str().unwrap_or("")
            ));
        }
        line(&mut text, "list org", &data["lists"][0]["state"]);
        if let Some(o) = &op {
            text.push_str(&format!(
                "{:<12} {} {} {}\n",
                "operation", o.op, o.step, o.state
            ));
            if let Some(r) = o.params.get("incomplete").and_then(|v| v.as_str()) {
                text.push_str(&format!("{:<12} repair.incomplete {r}\n", "waiting"));
            }
        }
        for s in &secrets {
            text.push_str(&format!("{:<12} {s}\n", "secret file"));
        }
        if let Some(r) = data.get("resources") {
            line(&mut text, "resources", r);
        }
        Ok(Answer::ok(text, data))
    }

    /// The prerequisites; `wait` is what the start waits with, if it is not ready.
    fn check(&self, wait: Option<&Stop>) -> Result<Answer, Stop> {
        let proxy = self.proxy();
        let mut items = Vec::new();
        let mut missing = false;
        match proxy.probe() {
            Ok(p) => {
                items.push(json!({"id": "runtime.reachable", "state": "ok", "next": ""}));
                match p.check() {
                    Ok(()) => {
                        items.push(json!({"id": "runtime.version", "state": "ok", "next": ""}))
                    }
                    Err(e) => {
                        missing = true;
                        items.push(json!({"id": e.code(), "state": "missing", "next": e.next()}));
                    }
                }
                // Containers without root, or root only in a VM: the same function as S0.
                use policy::host::{self, RuntimeClass, Vm};
                match proxy.runtime_class(p.podman) {
                    Ok(RuntimeClass::Rootless) if p.podman => {
                        items.push(json!({"id": "runtime.rootless", "state": "ok", "next": ""}));
                        // The same numbers as S0.
                        items.push(match proxy.subordinate_ids() {
                            Ok(Some(i)) if i.enough() => {
                                json!({"id": host::SUBORDINATE_IDS, "state": "ok", "next": ""})
                            }
                            Ok(Some(i)) => {
                                missing = true;
                                json!({"id": host::SUBORDINATE_IDS, "state": "missing",
                                    "detail": i.detail(), "next": host::subordinate_ids_next()})
                            }
                            Err(e) => {
                                missing = true;
                                json!({"id": host::SUBORDINATE_IDS, "state": "open",
                                    "next": format!("the runtime's answer could not be read ({})",
                                        e.detail())})
                            }
                            Ok(None) => {
                                json!({"id": host::SUBORDINATE_IDS, "state": "notice",
                                    "next": format!("the runtime does not name them; the base set \
                                        needs {} UIDs and GIDs", host::IDS_NEEDED)})
                            }
                        });
                    }
                    Ok(RuntimeClass::Rootless) => items.push(json!({
                        "id": "runtime.rootless", "state": "notice",
                        "code": host::NO_SIGNATURE_CHECK,
                        "next": host::no_signature_check_text()})),
                    Ok(RuntimeClass::RootInVm(vm)) => {
                        items.push(json!({
                            "id": "runtime.rootless", "state": "notice",
                            "code": host::ROOT_IN_VM,
                            "next": host::root_in_vm_text(vm)}));
                        if vm == Vm::DockerDesktop {
                            items.push(json!({
                                "id": host::NO_SIGNATURE_CHECK, "state": "notice",
                                "code": host::NO_SIGNATURE_CHECK,
                                "next": host::no_signature_check_text()}));
                        }
                    }
                    Ok(RuntimeClass::Root(why)) => {
                        missing = true;
                        items.push(json!({"id": host::ROOT_SOCKET, "state": "missing",
                            "detail": host::root_socket_detail(&why),
                            "next": host::root_socket_next_in_container(&why)}));
                    }
                    Err(e) => {
                        missing = true;
                        items.push(json!({"id": "runtime.rootless", "state": "open",
                            "next": format!("the runtime's answer could not be read ({})", e.detail())}));
                    }
                }
            }
            Err(e) => {
                missing = true;
                items.push(json!({"id": "runtime.unreachable", "state": "missing",
                    "next": format!("check the container runtime and its socket ({})", e.detail())}));
            }
        }
        // The restart rule and the hardening of the own container, as the proxy reads them:
        // a notice, never a missing prerequisite.
        let me = proxy.own_image().ok();
        for (id, field, notice, next) in [
            (
                "start.durable",
                "durable",
                "start.not_durable",
                "run the container with --restart always or from a unit",
            ),
            (
                "start.hardened",
                "hardened",
                "start.not_hardened",
                "run the container with the documented hardening (read-only, --cap-drop ALL, no-new-privileges)",
            ),
        ] {
            let item = match me.as_ref().map(|v| &v[field]) {
                Some(Value::Bool(true)) => json!({"id": id, "state": "ok", "next": ""}),
                Some(Value::Bool(false)) => {
                    json!({"id": id, "state": "notice", "code": notice, "next": next})
                }
                _ => json!({"id": id, "state": "open", "next": "the proxy does not identify the own container"}),
            };
            items.push(item);
        }
        // A volume an unfinished backup left behind.
        items.push(match Ctl::backup_leftover(&self.cfg.paths) {
            Some(l) => {
                json!({"id": "backup.leftover", "state": "notice", "code": "backup.leftover",
                "volume": l["volume"], "since": l["since"],
                "next": format!("{} could not be deleted ({}); the next backup tries again",
                    l["volume"].as_str().unwrap_or(""), l["detail"].as_str().unwrap_or(""))})
            }
            None => json!({"id": "backup.leftover", "state": "ok", "next": ""}),
        });
        // ASSUMPTION: autostart, the separation of UID blocks, cgroup limits and the port at
        // 127.0.0.1 cannot be read through the proxy in this build; `check` lists them open.
        for id in [
            "host.autostart",
            "host.isolation",
            "host.limits",
            "start.port",
            // The free space of the host is not visible through the proxy.
            "host.free_space",
        ] {
            items.push(json!({"id": id, "state": "open", "next": "not checked by this build"}));
        }
        // What the start waits with, unless an item above names it as missing already.
        if let Some(w) = wait {
            missing = true;
            if !items
                .iter()
                .any(|i| i["id"] == w.code() && i["state"] == "missing")
            {
                items.push(json!({"id": w.code(), "state": "missing",
                    "detail": w.detail(), "next": w.next()}));
            }
        }
        let text: String = items
            .iter()
            .map(|i| {
                format!(
                    "{:<20} {:<8} {}\n",
                    i["id"].as_str().unwrap_or(""),
                    i["state"].as_str().unwrap_or(""),
                    [&i["detail"], &i["next"]]
                        .iter()
                        .filter_map(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                        .join("; ")
                )
            })
            .collect();
        let mut a = Answer::ok(text, json!({ "items": items }));
        if missing {
            a.code = EXIT_PREREQUISITE;
            a.id = Some("check.missing".into());
            a.detail = "a prerequisite is missing".into();
            a.next = "follow the next step of each missing item".into();
        }
        Ok(a)
    }

    fn catalog(&self) -> Result<Answer, Stop> {
        let dir = self.cfg.paths.trust_org();
        let cache = tuf::Cache::load(&dir).map_err(|e| files::unknown_format(&dir, e))?;
        let yaml = StartYaml::read(&self.cfg.paths.ctl_file("start.yaml"))?;
        let release = yaml.and_then(|y| y.release).and_then(|set| {
            let path = format!("releases/{set}.json");
            match trustcheck::files::parse_target_file(&path, cache.files.get(&path)?) {
                Ok(trustcheck::files::TargetFile::Release(r)) => Some(r),
                _ => None,
            }
        });
        let mut entries = Vec::new();
        for (path, b) in &cache.files {
            use trustcheck::files::TargetFile;
            let Ok(t) = trustcheck::files::parse_target_file(path, b) else {
                continue;
            };
            let e = match t {
                TargetFile::Package(_, p) => {
                    let in_release = release.as_ref().is_some_and(|r| {
                        let map = if p.kind == "worker" {
                            &r.workers
                        } else {
                            &r.modules
                        };
                        map.get(&p.name) == Some(&p.version)
                    });
                    json!({"kind": p.kind, "name": p.name, "version": p.version, "source": "org",
                           "summary": p.summary, "withdrawn": p.withdrawn, "inRelease": in_release})
                }
                TargetFile::Image(i) => {
                    let in_release = release.as_ref().is_some_and(|r| {
                        r.images
                            .values()
                            .any(|x| x.name == i.name && x.version == i.version)
                    });
                    json!({"kind": "image", "name": i.name, "version": i.version, "source": "org",
                           "imageBytes": i.image_bytes, "withdrawn": i.withdrawn, "inRelease": in_release})
                }
                _ => continue,
            };
            entries.push(e);
        }
        let text: String = entries
            .iter()
            .map(|e| {
                let purpose = e["summary"]["purpose"].as_str().unwrap_or("");
                format!(
                    "{:<7} {:<40} {:<12} {}{}\n",
                    e["kind"].as_str().unwrap_or(""),
                    e["name"].as_str().unwrap_or(""),
                    e["version"].as_str().unwrap_or(""),
                    if e["inRelease"] == true {
                        "in release "
                    } else {
                        ""
                    },
                    purpose
                )
            })
            .collect();
        Ok(Answer::ok(text, json!({ "entries": entries })))
    }

    fn list_certs(&self) -> Result<Answer, Stop> {
        let org = org_list(&self.cfg);
        let mut lists = vec![org];
        let own = self.cfg.paths.trust_lists();
        if let Ok(d) = std::fs::read_dir(&own) {
            // Only directories (not links) with the name of a list.
            let mut dirs: Vec<_> = d
                .filter_map(|e| e.ok())
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                .filter(|e| {
                    e.file_name()
                        .to_str()
                        .is_some_and(crate::names::is_short_name)
                })
                .map(|e| e.path())
                .collect();
            dirs.sort();
            for p in dirs {
                if let Ok((l, _)) = tuf::lists::load_list(&p) {
                    let mut v = list_state_at(&p.join("cache"), self.cfg.now());
                    let o = v.as_object_mut().expect("object");
                    for (k, x) in [
                        ("name", json!(l.name)),
                        ("url", json!(l.url)),
                        ("pending", json!(l.pending)),
                        ("registries", json!(l.registries)),
                        ("modulePrefix", json!(l.module_prefix)),
                        ("moduleKeys", json!(l.module_keys)),
                        ("rootSha256", json!(l.root_sha256)),
                    ] {
                        o.insert(k.into(), x);
                    }
                    lists.push(v);
                }
            }
        }
        let text: String = lists
            .iter()
            .map(|l| {
                format!(
                    "{:<10} {:<8} targets {} until {}\n",
                    l["name"].as_str().unwrap_or(""),
                    if l["pending"] == true {
                        "pending"
                    } else {
                        l["state"].as_str().unwrap_or("trusted")
                    },
                    l["version"],
                    l["expires"].as_str().unwrap_or("-")
                )
            })
            .collect();
        Ok(Answer::ok(text, json!({ "lists": lists })))
    }
}

/// The state of the list of i3cm-org from the controller's cache.
pub fn org_list(cfg: &Config) -> Value {
    let mut v = list_state_at(&cfg.paths.trust_org(), cfg.now());
    let o = v.as_object_mut().expect("object");
    o.insert("name".into(), json!("org"));
    o.insert("url".into(), json!(tuf::ORG_BASE_URL));
    o.insert("pending".into(), json!(false));
    v
}

/// The state of a list from its cache: version and expiry of `targets`, root version, last
/// success, and fresh, expiring, expired or none.
fn list_state_at(dir: &std::path::Path, now: i64) -> Value {
    let Ok(cache) = tuf::Cache::load(dir) else {
        return json!({"state": "unreadable"});
    };
    let signed = |b: &Option<Vec<u8>>| -> Value {
        b.as_ref()
            .and_then(|b| serde_json::from_slice::<Value>(b).ok())
            .map(|v| v["signed"].clone())
            .unwrap_or(Value::Null)
    };
    let t = signed(&cache.targets);
    let expires = t["expires"].as_str().map(str::to_string);
    let state = match expires.as_deref().and_then(trustcheck::time::parse) {
        None => "none",
        Some(e) if e <= now => "expired",
        Some(e) if e - now < 7 * 86_400 => "expiring",
        Some(_) => "fresh",
    };
    json!({
        "version": t["version"], "expires": expires,
        "rootVersion": cache.roots.keys().max(),
        "lastSuccess": cache.last_success.map(files::format_time),
        "state": state,
    })
}

fn set_stopped(c: &mut Ctl, stopped: bool) -> Result<bool, Stop> {
    let path = c.cfg.paths.ctl_file("start.yaml");
    let Some(mut y) = StartYaml::read(&path)? else {
        return Err(Stop::failed("state.missing", "start.yaml is missing"));
    };
    let changed = y.stopped != stopped;
    if changed {
        y.stopped = stopped;
        y.write(&path)?;
    }
    c.yaml = Some(y);
    Ok(changed)
}

/// `stop-all`: `stopped: true` first (so the reconcile starts nothing), then every
/// container of the base set in order: ui, kernel, database.
pub fn stop_all(c: &mut Ctl) -> Result<Answer, Stop> {
    set_stopped(c, true)?;
    let prefix = c.prefix();
    let containers = c.proxy.containers()?;
    let mut lines = Vec::new();
    for m in [Member::Ui, Member::Kernel, Member::Db] {
        let name = m.name(&prefix);
        if let Some(k) = containers.iter().find(|k| k.name == name) {
            if k.state == "running" {
                c.proxy.stop(&name, STOP_GRACE)?;
            }
            lines.push(json!({"name": name, "state": "stopped"}));
        }
    }
    let text: String = lines
        .iter()
        .map(|l| format!("{} stopped\n", l["name"].as_str().unwrap_or("")))
        .collect();
    Ok(Answer::ok(text, json!({ "containers": lines })))
}

/// `start-all`: `stopped` is lifted and the base set is started in order: database,
/// kernel, ui (missing members come with the next reconcile).
pub fn start_all(c: &mut Ctl) -> Result<Answer, Stop> {
    set_stopped(c, false)?;
    // The base set runs again first; an open restart of the kernel is finished with it.
    let continued = start_members(c)?;
    if c.continue_kernel_restart()? {
        c.cfg.out.notice(
            "kernel_restart.continued",
            "finished the open restart of the kernel",
        );
    }
    Ok(continued)
}

fn start_members(c: &mut Ctl) -> Result<Answer, Stop> {
    let prefix = c.prefix();
    let containers = c.proxy.containers()?;
    let mut lines = Vec::new();
    for m in [Member::Db, Member::Kernel, Member::Ui] {
        let name = m.name(&prefix);
        if let Some(k) = containers.iter().find(|k| k.name == name) {
            if k.state != "running" {
                c.proxy.start(&name)?;
            }
            lines.push(json!({"name": name, "state": "running"}));
        }
    }
    // The UI kept running while the kernel stood.
    c.renew_ui();
    let text: String = lines
        .iter()
        .map(|l| format!("{} running\n", l["name"].as_str().unwrap_or("")))
        .collect();
    Ok(Answer::ok(text, json!({ "containers": lines })))
}

/// `invite [<login>] [--tenant <m>] [--operator] [--ttl <h>] [--print]`.
pub fn invite(c: &mut Ctl, req: &CommandRequest) -> Result<Answer, Stop> {
    let (start_tenant, start_login) = c.start_person()?;
    if req.has("--operator") {
        // ASSUMPTION: this build stage has no operator tenant (kernel 0.11.3).
        return Ok(Answer::fail(
            EXIT_PREREQUISITE,
            "invite.no_operator_tenant",
            "this instance has no operator tenant",
            format!("invite into the working tenant: i3cm-start invite --tenant {start_tenant}"),
        ));
    }
    if req.has("--print") && req.has("--json") {
        return Ok(Answer::fail(
            2,
            "call.invalid",
            "--print gives the link as text only, not with --json",
            "i3cm-start invite --print",
        ));
    }
    let tenant = req.value("--tenant").unwrap_or(&start_tenant).to_string();
    let login = req
        .positional
        .first()
        .cloned()
        .unwrap_or(start_login.clone());
    let other = tenant != start_tenant || login != start_login;
    // Another account is always named with its tenant, even in the tenant of the start.
    if other && req.value("--tenant").is_none() {
        return Ok(Answer::fail(
            2,
            "call.invalid",
            "another account than the person of the start needs --tenant",
            "i3cm-start invite <login> --tenant <m>",
        ));
    }
    if other && !(policy::names::is_simple_name(&tenant) && policy::names::is_simple_name(&login)) {
        return Ok(Answer::fail(
            2,
            "call.invalid",
            "tenant and login are simple names (a-z, 0-9, -)",
            "i3cm-start invite <login> --tenant <m>",
        ));
    }
    let path = match c.invite_path(&tenant, &login) {
        Ok(p) => p,
        Err(e) => return Ok(Answer::from_stop(&e)),
    };
    let ttl = match req.value("--ttl") {
        None => None,
        Some(h) => match h.parse::<u32>() {
            Ok(n)
                if (1..=MAX_INVITE_HOURS).contains(&n) && h.bytes().all(|b| b.is_ascii_digit()) =>
            {
                Some(n)
            }
            _ => {
                return Ok(Answer::fail(
                    2,
                    "call.invalid",
                    format!("--ttl must be 1 to {MAX_INVITE_HOURS} hours"),
                    "i3cm-start invite --ttl 24",
                ))
            }
        },
    };
    // A stopped base set has no kernel to invite with.
    if c.yaml().stopped {
        return Ok(Answer::fail(
            EXIT_PREREQUISITE,
            "instance.stopped",
            "the base set is stopped",
            "i3cm-start start-all",
        ));
    }
    // Every check above runs before an approval is asked for, so no approval is left behind
    // by a call that fails anyway.
    // Another account than the person of the start needs the one-time approval at the admin
    // socket of the proxy; the `exec` side gives it and calls again at the step `commit` (the
    // proxy checks the approval itself when the kernel-cli container is created).
    if other && !req.is_step("commit") {
        let mut a = Answer::fail(
            EXIT_PREREQUISITE,
            "invite.not_allowed",
            format!("{login} in {tenant} is not an account the proxy knows"),
            "run the command with exec as the user of the container (0): it approves the account once",
        );
        a.data = json!({"tenant": tenant, "login": login, "approvable": true});
        return Ok(a);
    }
    // An older invitation can only exist if its file was there; its latest expiry is the
    // time of that file plus the longest validity.
    // ASSUMPTION: the validity of the older invitation is not recorded; the longest one
    // (72 h) gives its latest expiry.
    let older = std::fs::metadata(&path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64 + i64::from(MAX_INVITE_HOURS) * 3600)
        .filter(|until| *until > c.cfg.now());
    // Without the approval at the admin socket the proxy refuses the kernel-cli container.
    let link = match c.invite(&tenant, &login, ttl) {
        Err(e) if other && e.detail().contains("cli.foreign_person") => {
            return Ok(Answer::fail(
                EXIT_PREREQUISITE,
                "admin.not_approved",
                format!("the proxy holds no approval for {login} in {tenant}"),
                "run the command with exec as the user of the container (0)",
            ))
        }
        r => r?,
    };
    files::write_state(&path, link.as_bytes(), 0o600)?;
    let hours = ttl.unwrap_or(MAX_INVITE_HOURS);
    let mut text = format!(
        "invitation for {login} in {tenant}: {} (valid {hours} h, once)\n",
        path.display()
    );
    if let Some(until) = older {
        text.push_str(&format!(
            "an earlier invitation of this account stays valid until it is used, at the latest until {}\n",
            files::format_time(until)
        ));
    }
    let mut a = Answer::ok(
        text,
        json!({"tenant": tenant, "login": login, "file": path.display().to_string(),
               "hours": hours, "previousRevoked": false,
               "previousValidUntil": older.map(files::format_time)}),
    );
    if req.has("--print") {
        a.secret = Some(link);
    }
    Ok(a)
}

impl Shared {
    /// `version` with the controller's data: the chosen release and what it names, from the
    /// verified list (only when the controller is not busy with a stage; otherwise the release
    /// from `start.yaml`), and the images this instance pulled.
    pub fn version(&self) -> Answer {
        let mut data = json!({"version": self.cfg.version});
        let held = self
            .ctl
            .try_lock()
            .ok()
            .and_then(|c| c.choice.clone().map(|ch| (ch, c.release.clone())));
        match held {
            Some((r, list)) => {
                data["release"] = json!({
                    "set": r.set, "serial": r.serial, "verified": true,
                    "images": r.images, "features": r.features,
                    "modules": list.as_ref().map(|l| l.modules.clone()),
                    "workers": list.as_ref().map(|l| l.workers.clone()),
                });
            }
            None => {
                let set = crate::state::StartYaml::read(&self.cfg.paths.ctl_file("start.yaml"))
                    .ok()
                    .flatten()
                    .and_then(|y| y.release);
                data["release"] = json!({"set": set, "verified": false});
            }
        }
        let pulled: Vec<String> = files::read_optional(&self.cfg.paths.ctl_file("images.json"))
            .ok()
            .flatten()
            .and_then(|b| tuf::images::ImagesFile::parse(&b).ok())
            .map(|f| f.images.into_iter().map(|i| i.reference).collect())
            .unwrap_or_default();
        data["images"] = json!(pulled);
        let set = data["release"]["set"]
            .as_str()
            .unwrap_or("none")
            .to_string();
        Answer::ok(
            format!("i3cm-start {}\nrelease {set}\n", self.cfg.version),
            data,
        )
    }
}

// ------------------------------------------------------------ lists of one's own

fn name_option(req: &CommandRequest) -> Result<String, Box<Answer>> {
    match req.value("--name") {
        Some(n) => crate::names::ShortName::new(n)
            .map(|n| n.as_str().to_string())
            .map_err(|e| Box::new(Answer::from_stop(&e))),
        None => Err(Box::new(Answer::fail(
            2,
            "call.invalid",
            "--name is required",
            "i3cm-start help",
        ))),
    }
}

/// `add-cert` on the controller's side. At `prepare` with `rootFile` (the root the `exec` side wrote
/// to `ctl/incoming/`): checks, fetches and verifies the list and notes it as pending; the
/// answer carries the body for the admin call. At `rollback`: takes a pending list back
/// after the proxy refused it.
fn add_cert(c: &mut Ctl, req: &CommandRequest) -> Result<Answer, Stop> {
    let name = match name_option(req) {
        Ok(n) => n,
        Err(a) => return Ok(*a),
    };
    if req.is_step("rollback") {
        if let Some(f) = req.handed("rootFile") {
            crate::certs::discard_incoming(&c.cfg.paths, f);
        }
        c.cert_rollback(&name)?;
        return Ok(Answer::ok("", json!({"name": name, "rolledBack": true})));
    }
    let Some(file) = req.handed("rootFile") else {
        return Ok(Answer::fail(
            2,
            "call.invalid",
            "the root comes on stdin",
            "i3cm-start add-cert … < root.json",
        ));
    };
    let root = crate::certs::take_incoming(&c.cfg.paths, file, crate::certs::MAX_ROOT)?;
    let all = |o: &str| req.options.get(o).cloned().unwrap_or_default();
    let args = crate::certs::CertArgs {
        name: name.clone(),
        url: req.value("--url").unwrap_or_default().to_string(),
        registries: all("--registry"),
        module_prefix: req.value("--module-prefix").map(str::to_string),
        module_keys: all("--module-key"),
        expect_sha256: req.value("--expect-sha256").unwrap_or_default().to_string(),
    };
    let added = c.cert_add(&args, &root)?;
    let l = &added.list;
    let mut text = format!(
        "list {} {}\n  address        {}\n  registries     {}\n  module prefix  {}\n  root sha256    {}\n  root expires   {}\n  module keys    {}\n",
        l.name,
        if added.unchanged { "already noted" } else { "noted (pending)" },
        l.url,
        l.registries.join(", "),
        l.module_prefix,
        l.root_sha256,
        added.root_expires,
        if l.module_keys.is_empty() { "none".to_string() } else { l.module_keys.join(", ") },
    );
    for k in &added.unconfirmed_keys {
        text.push_str(&format!(
            "  not counted    {k} (the list names it, --module-key did not)\n"
        ));
    }
    text.push_str(&format!(
        "nothing of it is in force; a person confirms it with: i3cm-start confirm-cert --name {}\n",
        l.name
    ));
    Ok(Answer::ok(
        text,
        json!({
            "name": l.name, "url": l.url, "registries": l.registries,
            "modulePrefix": l.module_prefix, "moduleKeys": l.module_keys,
            "rootSha256": l.root_sha256, "rootExpires": added.root_expires,
            "pending": true, "unchanged": added.unchanged,
            "unconfirmedKeys": added.unconfirmed_keys,
            "admin": added.admin_body,
        }),
    ))
}

/// `confirm-cert` on the controller's side. At `prepare`, before the proxy changes anything:
/// only whether the controller holds the list with the values shown. Otherwise, after the proxy
/// trusts the list: the same comparison, then the list is fetched and handed to the proxy, and
/// `trusted-keys` is written anew.
fn confirm_cert(c: &mut Ctl, req: &CommandRequest) -> Result<Answer, Stop> {
    let name = match name_option(req) {
        Ok(n) => n,
        Err(a) => return Ok(*a),
    };
    let other_values = || {
        Answer::fail(
            EXIT_CONFIRMATION,
            "confirm.mismatch",
            format!(
                "the controller holds other values for the list {name} than the proxy shows; \
                 the controller changed nothing"
            ),
            format!(
                "i3cm-start remove-cert --name {name} --confirm; then add-cert and confirm-cert \
                 again"
            ),
        )
    };
    if req.is_step("prepare") {
        let (list, _) = c.own_list(&name)?;
        if !crate::certs::Shown::parse(req.handed("shown"))?.is(&list) {
            return Ok(other_values());
        }
        return Ok(Answer::ok(
            "",
            json!({"name": name, "confirmed": false, "step": "prepare"}),
        ));
    }
    let Some(notes) = c.cert_confirmed(&name, req.handed("shown"))? else {
        return Ok(other_values());
    };
    let mut text = format!(
        "list {name} is trusted\nthe kernel takes its package keys with its next restart \
         (i3cm-start repair --confirm, or the next restart of the instance)\n"
    );
    for n in &notes {
        text.push_str(&format!("  {n}\n"));
    }
    Ok(Answer::ok(
        text,
        json!({"name": name, "confirmed": true, "notices": notes, "kernelRestart": "next"}),
    ))
}

/// `remove-cert` on the controller's side. At `prepare`: what still depends on the
/// list (without `--confirm` then exit 8). At `commit` (after the proxy removed it): the
/// files go, `trusted-keys` is written anew.
fn remove_cert(c: &mut Ctl, req: &CommandRequest) -> Result<Answer, Stop> {
    let name = match name_option(req) {
        Ok(n) => n,
        Err(a) => return Ok(*a),
    };
    if req.is_step("commit") {
        c.cert_removed(&name)?;
        return Ok(Answer::ok(
            format!("list {name} removed\n"),
            json!({"name": name, "removed": true}),
        ));
    }
    let deps = c.cert_dependants(&name)?;
    if !deps.is_empty() && !req.has("--confirm") {
        let mut a = Answer::fail(
            EXIT_CONFIRMATION,
            "confirm.missing",
            format!(
                "{} entries depend on the list {name}: {}",
                deps.len(),
                deps.join(", ")
            ),
            format!("i3cm-start remove-cert --name {name} --confirm"),
        );
        a.data = json!({"name": name, "dependants": deps});
        return Ok(a);
    }
    Ok(Answer::ok("", json!({"name": name, "dependants": deps})))
}

/// `dev-install <file>` on the controller's side; `packageFile` names the content the
/// `exec` side handed over in `ctl/incoming/`, `sha256` its checksum. At `prepare`:
/// whether exactly this package is installed already (then the handed-over file is removed
/// and the answer says `unchanged`). At `rollback`: the handed-over file is removed (the
/// proxy refused the approval). At `commit`: the package is installed.
fn dev_install(c: &mut Ctl, req: &CommandRequest) -> Result<Answer, Stop> {
    let Some(file) = req.positional.first().cloned() else {
        return Ok(Answer::fail(
            2,
            "call.invalid",
            "the package file name is required",
            "i3cm-start dev-install <name>-<version>.tar.gz < file",
        ));
    };
    let Some((name, version)) = policy::names::split_package_file(&file) else {
        return Ok(Answer::fail(
            2,
            "call.invalid",
            format!("{file} is not of the form <name>-<version>.tar.gz"),
            "i3cm-start dev-install <name>-<version>.tar.gz < file",
        ));
    };
    let (name, version) = (name.to_string(), version.to_string());
    let sha = req.handed("sha256").unwrap_or_default().to_string();
    let incoming = req.handed("packageFile").unwrap_or_default().to_string();
    let drop_incoming = |c: &Ctl| {
        crate::certs::discard_incoming(&c.cfg.paths, &incoming);
    };
    if req.is_step("rollback") {
        drop_incoming(c);
        return Ok(Answer::ok("", json!({"file": file, "discarded": true})));
    }
    if !c.yaml().development {
        drop_incoming(c);
        return Ok(Answer::fail(
            EXIT_PREREQUISITE,
            "dev.not_development",
            "dev-install works only on a development instance",
            "sign the package and publish it in a list of one's own (add-cert, confirm-cert)",
        ));
    }
    // ASSUMPTION: a development package is installed only while the base set runs (after
    // stop-all the kernel is not restarted by this command).
    if c.yaml().stopped {
        drop_incoming(c);
        return Ok(Answer::fail(
            EXIT_PREREQUISITE,
            "instance.stopped",
            "the base set is stopped",
            "i3cm-start start-all, then dev-install again",
        ));
    }
    let path = c.cfg.paths.ctl_file("dev-installed.json");
    let installed = crate::certs::DevInstalled::read(&path)?;
    let data = |size: Value, unchanged: bool| {
        json!({"file": file, "name": name, "version": version, "sha256": sha,
               "size": size, "unchanged": unchanged})
    };
    if installed.has(&file, &sha) {
        drop_incoming(c);
        let entry = installed.packages.iter().find(|p| p.file == file);
        let size = entry.map(|p| json!(p.size)).unwrap_or(Value::Null);
        // Installed, but the restart that makes it take effect did not end: finish it.
        if entry.is_some_and(|p| !p.kernel_restarted) {
            if req.is_step("prepare") {
                let mut d = data(size, false);
                d["restartPending"] = json!(true);
                return Ok(Answer::ok("", d));
            }
            c.finish_dev_install(&file)?;
            return Ok(Answer::ok(
                format!(
                    "{name} {version} (sha256 {sha}) was installed; the restart of the kernel \
                     is now done\n"
                ),
                json!({"file": file, "name": name, "version": version, "sha256": sha,
                       "size": size, "unchanged": false, "restartFinished": true}),
            ));
        }
        return Ok(Answer::ok(
            format!("{name} {version} (sha256 {sha}) is installed already; nothing changed\n"),
            data(size, true),
        ));
    }
    if req.is_step("prepare") {
        return Ok(Answer::ok("", data(Value::Null, false)));
    }
    if !req.is_step("commit") {
        drop_incoming(c);
        return Ok(Answer::fail(
            2,
            "call.invalid",
            "dev-install runs through the exec side as user 0",
            "i3cm-start dev-install <file> < file",
        ));
    }
    let content =
        crate::certs::take_incoming(&c.cfg.paths, &incoming, policy::archive::MAX_PACKAGE_FILE)?;
    // The same name with another content: the new one replaces it; the line of the log
    // names both checksums.
    let previous = installed
        .packages
        .iter()
        .find(|p| p.file == file)
        .map(|p| p.sha256.clone());
    let p = c.dev_install(&file, &sha, &content)?;
    let mut d = data(json!(p.size), false);
    let mut text = format!(
        "{name} {version} installed (sha256 {sha}, {} bytes); the kernel restarted\n",
        p.size
    );
    if let Some(old) = &previous {
        d["previousSha256"] = json!(old);
        text.push_str(&format!("it replaces the content with sha256 {old}\n"));
    }
    text.push_str(&format!(
        "next: an admin of the tenant activates it (POST /v1/modules/{name}/activate)\n"
    ));
    Ok(Answer::ok(text, d))
}

/// The volumes that hold the data of an instance.
const DATA_VOLUMES: [&str; 3] = ["_pgdata", "_modules", "_data"];

/// `reset-state`, the controller's steps around the admin socket (see [`crate::reset`]).
/// `prepare` (R1): only in the named cases it is the way out of; the controller rests under
/// the id (`state: resting`), or reports that it waits for the end of the reset
/// (`state: finishing`). `commit` (R4): ends the process with 0, writing nothing, when the
/// proxy names the id and the controller rests under it; a controller that does not rest
/// under the id answers "done". `rollback`: the rest ends before the proxy recorded the
/// reset, once every call that took the id rolled back; with `abort` the controller ends
/// only if the proxy holds no reset and it rests, halts or waits because of one (`lifted`).
fn reset_state(c: &mut Ctl, req: &CommandRequest, shared: &Shared) -> Result<Answer, Stop> {
    let paths = c.cfg.paths.clone();
    let now = c.cfg.now();
    let (ready, proxy_reset) = c.proxy.reset_of_proxy()?;
    shared.expire_pending(now, proxy_reset.as_deref());
    let handed = req.handed("id").map(str::to_string);
    if handed
        .as_deref()
        .is_some_and(|i| !crate::reset::valid_id(i))
    {
        return Ok(Answer::fail(
            2,
            "call.invalid",
            "the id of the reset is invalid",
            "",
        ));
    }
    let case = shared.halt().map(|h| h.code().to_string());
    // A third case: before "ready" the start waits because the chosen release is gone from
    // the list or withdrawn, or a container of the base set carries an image the choice does
    // not name; the person removed containers and data volumes (the proxy checks both
    // itself).
    let release_case = !ready
        && case.is_none()
        && matches!(
            c.waiting,
            Some("release.gone" | "release.withdrawn" | "basis.drift")
        );
    match req.step.as_deref() {
        Some("prepare") => {
            if !release_case
                && !matches!(
                    case.as_deref(),
                    Some("state.state_without_data")
                        | Some("state.ready_without_data")
                        | Some("state.ready_mismatch")
                        | Some("state.reset_incomplete")
                        | Some("state.reset_pending")
                        | Some("reset.finishing")
                )
            {
                return Ok(Answer::fail(
                    EXIT_PREREQUISITE,
                    "reset.not_applicable",
                    "reset-state is the way out of state.state_without_data, \
                     state.ready_without_data, state.ready_mismatch and \
                     state.reset_incomplete, and before ready of release.gone, \
                     release.withdrawn and basis.drift only",
                    "i3cm-start status",
                ));
            }
            // The new controller after R5 waits for R6: only the proxy's id holds.
            if case.as_deref() == Some("reset.finishing") {
                let Some(id) = proxy_reset.or(handed) else {
                    return Ok(Answer::fail(
                        EXIT_PREREQUISITE,
                        "reset.not_applicable",
                        "the proxy holds no begun reset-state",
                        "i3cm-start status",
                    ));
                };
                return Ok(Answer::ok(
                    String::new(),
                    json!({ "id": id, "state": "finishing" }),
                ));
            }
            let args = crate::state::StartArgs::read(&paths.start_args())?;
            let prefix = policy::names::InstanceName::new(&args.instance)
                .map(|n| n.prefix())
                .map_err(|_| files::unknown_format(&paths.start_args(), "invalid instance name"))?;
            let volumes = c.proxy.volumes()?;
            let present: Vec<String> = DATA_VOLUMES
                .iter()
                .map(|s| format!("{prefix}{s}"))
                .filter(|n| volumes.iter().any(|v| &v.name == n))
                .collect();
            if !present.is_empty() {
                return Ok(Answer::fail(
                    EXIT_PREREQUISITE,
                    "reset.data_present",
                    format!("data volumes exist: {}", present.join(", ")),
                    "the state belongs to these data; use restore, or end a begun reset with \
                     reset-state --abort",
                ));
            }
            // Every container with the label of the instance must be gone as well (the
            // proxy checks it again in R2).
            let containers: Vec<String> =
                c.proxy.containers()?.into_iter().map(|c| c.name).collect();
            if !containers.is_empty() && proxy_reset.is_none() {
                return Ok(Answer::fail(
                    EXIT_PREREQUISITE,
                    "reset.containers_present",
                    format!(
                        "containers of the instance exist: {}; nothing was changed",
                        containers.join(", ")
                    ),
                    "remove these containers with the runtime, then run reset-state --confirm again",
                ));
            }
            // The handed id (the proxy's) holds; then the id this controller rests under (a
            // call that died after R1 left it); otherwise a new one.
            let resting = shared.pending();
            if let (Some(h), Some((r, _, _))) = (&handed, &resting) {
                if h != r {
                    return Ok(Answer::fail(
                        EXIT_BUSY,
                        "reset.in_progress",
                        "the controller rests under another reset-state",
                        "wait ten minutes, or end the other call",
                    ));
                }
            }
            let id = match handed.or_else(|| resting.as_ref().map(|(i, _, _)| i.clone())) {
                Some(id) => id,
                None => crate::reset::new_id()?,
            };
            // The holder of the lock hands over `fresh`: any other count comes from a call
            // that died.
            // `renew`: the same call waits at the gate; the ten minutes begin anew, and the
            // count of calls stays.
            let (since, takers) = match &resting {
                Some((i, _, n)) if *i == id && req.handed("renew").is_some() => (now, *n),
                Some((i, since, n)) if *i == id && req.handed("fresh").is_none() => (*since, n + 1),
                Some((i, since, _)) if *i == id => (*since, 1),
                _ => (now, 1),
            };
            shared.set_pending(Some((id.clone(), since, takers)));
            // The controller rests in its named case already: no stage and no reconcile runs.
            Ok(Answer::ok(
                String::new(),
                json!({ "id": id, "state": "resting" }),
            ))
        }
        Some("commit") => {
            let Some(id) = handed else {
                return Ok(Answer::fail(
                    2,
                    "call.invalid",
                    "commit needs the id of the reset",
                    "",
                ));
            };
            let resting = shared.pending().is_some_and(|(p, _, _)| p == id);
            if !resting {
                // Not the controller that rested under this id (a new one after R5).
                return Ok(Answer::ok(
                    "the reset is done; this controller began afresh\n",
                    json!({"id": id, "done": true}),
                ));
            }
            if ready || proxy_reset.as_deref() != Some(&id) {
                return Ok(Answer::fail(
                    EXIT_PREREQUISITE,
                    "admin.not_approved",
                    "the proxy has not recorded this reset",
                    "run the whole command again: i3cm-start reset-state --confirm",
                ));
            }
            // R4: end with 0 and write nothing; PID 1 starts the controller anew.
            *shared.halted.lock().unwrap_or_else(|p| p.into_inner()) = Some(Stop::halt(
                "state.reset",
                "the state was set aside; the controller begins again",
                "wait for the next start of the controller",
            ));
            RESTART_ASKED.store(true, Ordering::SeqCst);
            Ok(Answer::ok(
                String::new(),
                json!({"id": id, "done": false, "ending": true}),
            ))
        }
        Some("rollback") => {
            if req.handed("abort").is_some() {
                // The controller ends (PID 1 starts it at once, S0 judges anew) only if the
                // proxy holds no reset and it rests, halts or waits because of one; on a
                // healthy instance, in another halt or in an operation nothing changes.
                let lifted = proxy_reset.is_none()
                    && case.as_deref().is_some_and(|c| RESET_CASES.contains(&c));
                if lifted {
                    shared.set_pending(None);
                    RESTART_ASKED.store(true, Ordering::SeqCst);
                }
                return Ok(Answer::ok(String::new(), json!({ "lifted": lifted })));
            }
            // Before R2 the rest ends, once every call that took the id rolled back; after R2
            // it stays (the proxy holds the reset).
            if let Some((id, since, takers)) = shared.pending() {
                let mine = handed.as_deref().is_none_or(|h| h == id);
                if mine && proxy_reset.as_deref() != Some(&id) {
                    if takers > 1 {
                        shared.set_pending(Some((id, since, takers - 1)));
                    } else {
                        shared.set_pending(None);
                    }
                }
            }
            Ok(Answer::ok(String::new(), json!({"rolledBack": true})))
        }
        _ => Ok(Answer::fail(
            2,
            "call.invalid",
            "reset-state is run through the exec side",
            "i3cm-start reset-state --confirm",
        )),
    }
}

/// `backup [--json]`: a new backup volume, checked by reading back.
fn backup(c: &mut Ctl, _req: &CommandRequest) -> Result<Answer, Stop> {
    let b = c.backup()?;
    let files: Vec<Value> = b.manifest["files"].as_array().cloned().unwrap_or_default();
    let mut text = format!("backup {} complete\n", b.volume);
    for f in &files {
        text.push_str(&format!(
            "  {:<12} sha256 {}\n",
            f["name"].as_str().unwrap_or(""),
            f["sha256"].as_str().unwrap_or("")
        ));
    }
    Ok(Answer::ok(
        text,
        json!({"volume": b.volume, "manifest": b.manifest}),
    ))
}

/// The members of the base set whose hash differs from the container.
pub fn drifting(c: &Ctl) -> Result<Vec<(Member, String, String)>, Stop> {
    let prefix = c.prefix();
    let containers = c.proxy.containers()?;
    let members = c.with_base(|b| b.members())?;
    let mut out = Vec::new();
    for m in members {
        let (_, hash) = c.render_member(m)?;
        let name = m.name(&prefix);
        if let Some(k) = containers.iter().find(|k| k.name == name) {
            let have = k.label(policy::names::LABEL_SPEC).unwrap_or("").to_string();
            if have != hash {
                out.push((m, have, hash));
            }
        }
    }
    Ok(out)
}

/// `repair [--confirm]`: shows the drift of the base set; with `--confirm` the drifting
/// members are created anew from their template (stopped, removed, created, started),
/// under the operation `repair` in `op.json`. An open `repair` (a step failed, or the
/// controller ended in it) is continued by the same command, also when no drift is left.
pub fn repair(c: &mut Ctl, req: &CommandRequest) -> Result<Answer, Stop> {
    // Before S1 and S2 of this process nothing is rendered: exit 3 with the waiting code.
    c.images_ready()?;
    // With --confirm an open restart of the kernel is finished before anything else.
    if req.has("--confirm") && c.continue_kernel_restart()? {
        c.cfg.out.notice(
            "kernel_restart.continued",
            "finished the open restart of the kernel",
        );
    }
    let open = Operation::read(&c.cfg.paths.ctl_file("op.json"))?.filter(|o| o.op == "repair");
    let drift = drifting(c)?;
    let prefix = c.prefix();
    // One row per container, in text and data: name, image, and whether it would be
    // replaced (an image neither choice names is never replaced).
    let rows: Vec<Value> = drift
        .iter()
        .map(|(m, have, want)| {
            let name = m.name(&prefix);
            let image = c.container_image(&name).unwrap_or_default();
            let mut row = json!({"name": name, "image": image, "have": have, "want": want,
                                 "replaceable": true});
            if !image.is_empty() && !c.in_choices(&image) {
                row["replaceable"] = json!(false);
                row["code"] = json!("image.not_in_release");
            }
            row
        })
        .collect();
    let mut text: String = rows
        .iter()
        .map(|r| {
            let mut line = format!(
                "{}: image {}, spec {} differs from the template {}",
                r["name"].as_str().unwrap_or(""),
                r["image"]
                    .as_str()
                    .filter(|i| !i.is_empty())
                    .unwrap_or("(none)"),
                short(r["have"].as_str().unwrap_or("")),
                short(r["want"].as_str().unwrap_or(""))
            );
            if r["replaceable"] == false {
                line.push_str("; replaceable: false (image.not_in_release)");
            }
            line.push('\n');
            line
        })
        .collect();
    let mut names: Vec<String> = open
        .as_ref()
        .map(crate::run::repair_names)
        .unwrap_or_default();
    // An open repair keeps its names: a second call continues it and does not widen it.
    let continuing = !names.is_empty();
    if continuing {
        text.push_str(&format!("open repair of {}\n", names.join(", ")));
    }
    for (m, _, _) in drift.iter().filter(|_| !continuing) {
        let n = m.name(&prefix);
        if !names.contains(&n) {
            names.push(n);
        }
    }
    if names.is_empty() {
        return Ok(Answer::ok("no drift\n", json!({ "drift": [] })));
    }
    // Showing asks for nothing: exit 0; only --confirm replaces.
    if !req.has("--confirm") {
        text.push_str("repair --confirm recreates what is replaceable\n");
        return Ok(Answer::ok(
            text,
            json!({ "drift": rows, "containers": names }),
        ));
    }
    c.repair_members(&names)?;
    Ok(Answer::ok(
        format!("{text}recreated\n"),
        json!({ "drift": rows, "containers": names, "recreated": true }),
    ))
}

fn short(h: &str) -> &str {
    h.get(..12).unwrap_or(h)
}

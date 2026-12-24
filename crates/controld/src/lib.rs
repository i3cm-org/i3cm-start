//! The controller of i3cm-start (`controld`): it runs as user 10001, talks to the container
//! runtime only through the proxy socket and to the kernel over plain HTTP in the internal
//! network, and owns the state below `ctl/`.

pub mod actions;
pub mod backup;
pub mod basis;
pub mod certs;
pub mod commands;
pub mod files;
pub mod hostcmd;
pub mod http;
pub mod names;
pub mod out;
pub mod reset;
pub mod runtime;
pub mod state;
pub mod stop;
pub mod term;
pub mod token;

#[cfg(test)]
pub(crate) mod testutil;

pub mod config;
pub mod ctlsock;
pub mod kernel;
pub mod operator;
pub mod reconcile;
pub mod run;

use config::Config;
use out::Event;
use stop::Stop;

/// Reports why a run did not go on, on the fixed output lines; returns whether the
/// controller must end (a named case).
pub fn report(out: &out::Out, e: &Stop) -> bool {
    match e {
        Stop::Halt { code, detail, next } => {
            eprintln!("controller: {code}: {detail}");
            out.emit(Event::Halted, code, next);
            true
        }
        Stop::Waiting { code, detail, next } => {
            eprintln!("controller: {code}: {detail}");
            out.emit(Event::Waiting, code, next);
            false
        }
        // ASSUMPTION: a failure without a named case is a notice; the run is repeated after
        // the same minute as a missing prerequisite and continues where it stood.
        Stop::Failed { code, detail, .. } => {
            out.emit(Event::Notice, code, detail);
            false
        }
    }
}

/// The shortest life of the controller before it ends on purpose with 0.
pub const MIN_RUN: std::time::Duration = std::time::Duration::from_secs(2);

/// What the controller does on `SIGTERM` before it ends: the start tokens are revoked with
/// a controller of its own (the running one may hold its lock for a whole stage), within
/// `until`. Nothing else: no container is stopped, killed or removed. Without `issued.json`
/// or without `start.yaml` there is nothing to revoke: it returns at once, without a call to
/// the kernel. It takes no lock of the run.
pub fn on_term(cfg: &Config, until: std::time::Instant) {
    if !cfg.paths.secret("issued.json").exists() || !cfg.paths.ctl_file("start.yaml").exists() {
        return;
    }
    let mut c = run::Ctl::new(cfg.clone());
    if c.load_for_term().is_ok() {
        c.revoke_on_term(until);
    }
}

/// Waits until `path` is a socket, checking every `every`; `waiting` is called once if it
/// is not there at first.
pub fn wait_for_socket(
    path: &std::path::Path,
    every: std::time::Duration,
    mut waiting: impl FnMut(),
) {
    use std::os::unix::fs::FileTypeExt;
    let mut told = false;
    loop {
        if std::fs::metadata(path).is_ok_and(|m| m.file_type().is_socket()) {
            return;
        }
        if !told {
            waiting();
            told = true;
        }
        std::thread::sleep(every);
    }
}

/// The controller process: serves the command socket, runs the start until "ready"
/// (retrying missing prerequisites and failed stages every minute), then reconciles the base
/// set every five minutes. A named case makes it rest while it keeps serving the command
/// socket; only a command socket that cannot be bound ends it, with exit 4.
pub fn main(cfg: Config) -> i32 {
    // On SIGTERM the start tokens are revoked with a controller of its own (the running one
    // may hold its lock for a whole stage); S7 issues no new token once the end is asked for.
    // The handler stands before the controller waits for anything, also for the proxy.
    let term_cfg = cfg.clone();
    term::install(move |until| on_term(&term_cfg, until));
    let sock = cfg.paths.proxy_socket();
    wait_for_socket(&sock, std::time::Duration::from_secs(1), || {
        println!("controller: waiting for {}", sock.display());
    });
    // After `reset-state` the process ends with 0 (once the answer is out); PID 1 starts the
    // controller anew. It never ends on purpose within its first 2 s, so an intended end
    // never counts toward `child.crash_loop` (PID 1 counts ends within the first second).
    let born = std::time::Instant::now();
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_millis(500));
        if commands::RESTART_ASKED.load(std::sync::atomic::Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_secs(1));
            if let Some(rest) = MIN_RUN.checked_sub(born.elapsed()) {
                std::thread::sleep(rest);
            }
            std::process::exit(0);
        }
    });
    match drive(&cfg) {
        Ok(_) => loop {
            // After a named case the controller does not end: it rests (no stage, no
            // reconcile) until the container is restarted.
            std::thread::park();
        },
        Err(code) => code,
    }
}

/// Serves the command socket and runs the controller until a named case: then the case is
/// stored where the command handler finds it and the handler is returned (the socket keeps
/// being served). `Err(4)` if the command socket cannot be bound.
pub fn drive(cfg: &Config) -> Result<commands::Shared, i32> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    let out = cfg.out.clone();
    let times = cfg.times.clone();
    let ctl = Arc::new(Mutex::new(run::Ctl::new(cfg.clone())));
    let ready = Arc::new(AtomicBool::new(false));
    let shared = commands::Shared::new(cfg.clone(), ctl.clone(), ready.clone());
    let served = shared.clone();
    // SAFETY: getuid has no preconditions.
    let me = unsafe { libc::getuid() };
    // Only the controller's own user: the `exec` side takes it before it connects.
    if let Err(e) = ctlsock::serve(&cfg.paths.ctl_socket(), vec![me], move |r| served.handle(r)) {
        // Without the command socket no person could reach the controller: the one named
        // case in which it ends (PID 1 records it).
        let stop = Stop::halt(
            "ctl.socket",
            format!(
                "cannot bind the command socket {}: {e}",
                cfg.paths.ctl_socket().display()
            ),
            "restore owner 10001 and mode 0700 of the directory of the command socket",
        );
        report(&out, &stop);
        return Err(stop::EXIT_STOPPED);
    }
    // While the controller rests, halts or waits because of a reset, it checks every 5 s
    // whether the situation changed, and then ends with 0.
    let watched = shared.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(5));
        watched.reset_watch_tick();
    });
    let rest = |e: Stop| {
        *shared.halted.lock().unwrap_or_else(|p| p.into_inner()) = Some(e);
        Ok(shared.clone())
    };
    // Without an answer of the proxy with `ready` the state is unknown: no stage runs, and
    // the question is repeated after 1 s, doubling up to 30 s. In the first 10 s of the
    // process (the proxy starts beside the controller) this is quiet: no line, no code in
    // the state; commands end with exit 3 all the same.
    let mut proxy_wait = times.proxy_retry;
    let mut proxy_reported = false;
    loop {
        // A named case set meanwhile (by a command) ends the passes.
        if shared.halt().is_some() {
            return Ok(shared.clone());
        }
        let r = lock(&ctl).run();
        let unavailable = matches!(&r, Err(e) if e.code() == "proxy.unavailable");
        shared.proxy_down.store(unavailable, Ordering::SeqCst);
        if !unavailable {
            proxy_wait = times.proxy_retry;
            proxy_reported = false;
        }
        match r {
            Ok(_) => break,
            Err(e) if unavailable => {
                let quiet = {
                    let c = lock(&ctl);
                    !c.proxy_answered && c.born.elapsed() < times.proxy_quiet
                };
                if quiet {
                    std::thread::sleep(times.proxy_retry);
                    continue;
                }
                lock(&ctl).waiting = Some("proxy.unavailable");
                if !proxy_reported {
                    report(&out, &e);
                    proxy_reported = true;
                }
                std::thread::sleep(proxy_wait);
                proxy_wait = (proxy_wait * 2).min(times.proxy_retry_max);
            }
            Err(e) => {
                // What the commands say stands before the line is written.
                shared.note_end_of_run(&e);
                // The new controller after a set-aside state waits for the end of the reset
                // without passes; the check every 5 s ends it.
                if report(&out, &e) || e.code() == "reset.finishing" {
                    return rest(e);
                }
                std::thread::sleep(times.retry);
            }
        }
    }
    // First ready, then no wait: the commands look at `ready` first.
    ready.store(true, Ordering::SeqCst);
    shared.clear_wait();
    loop {
        std::thread::sleep(times.reconcile);
        shared.flush_actions();
        if shared.halt().is_some() {
            return Ok(shared.clone());
        }
        let r = lock(&ctl).reconcile();
        if let Err(e) = r {
            if report(&out, &e) || e.code() == "reset.finishing" {
                return rest(e);
            }
        }
    }
}

fn lock(m: &std::sync::Mutex<run::Ctl>) -> std::sync::MutexGuard<'_, run::Ctl> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

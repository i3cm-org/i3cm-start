//! The controller of i3cm-start (`controld`): it runs as user 10001, talks to the container
//! runtime only through the proxy socket and to the kernel over plain HTTP in the internal
//! network, and owns the state below `ctl/`.

pub mod basis;
pub mod commands;
pub mod files;
pub mod http;
pub mod out;
pub mod runtime;
pub mod state;
pub mod stop;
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

/// The controller process: serves the command socket, runs the start until "ready"
/// (retrying missing prerequisites and failed stages every minute), then reconciles the base
/// set every five minutes. A named case ends it with exit 4. Returns the exit code.
pub fn main(cfg: Config) -> i32 {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    let out = cfg.out.clone();
    let times = cfg.times.clone();
    let ctl = Arc::new(Mutex::new(run::Ctl::new(cfg.clone())));
    let ready = Arc::new(AtomicBool::new(false));
    let shared = commands::Shared {
        cfg: cfg.clone(),
        ctl: ctl.clone(),
        ready: ready.clone(),
    };
    // SAFETY: getuid has no preconditions.
    let me = unsafe { libc::getuid() };
    // Only the controller's own user: the `exec` side takes it before it connects.
    if let Err(e) = ctlsock::serve(&cfg.paths.ctl_socket(), vec![me], move |r| shared.handle(r)) {
        // Without the command socket no person could reach the controller: the directory
        // PID 1 prepares for it does not have the documented owner or mode.
        let stop = Stop::halt(
            "state.bad_permissions",
            format!(
                "cannot bind the command socket {}: {e}",
                cfg.paths.ctl_socket().display()
            ),
            "restore owner 10001 and mode 0700 of the directory of the command socket",
        );
        report(&out, &stop);
        return stop::EXIT_STOPPED;
    }
    loop {
        let r = lock(&ctl).run();
        match r {
            Ok(_) => break,
            Err(e) => {
                if report(&out, &e) {
                    lock(&ctl).release_lock();
                    return stop::EXIT_STOPPED;
                }
                std::thread::sleep(times.retry);
            }
        }
    }
    ready.store(true, Ordering::SeqCst);
    loop {
        std::thread::sleep(times.reconcile);
        let r = lock(&ctl).reconcile();
        if let Err(e) = r {
            if report(&out, &e) {
                lock(&ctl).release_lock();
                return stop::EXIT_STOPPED;
            }
        }
    }
}

fn lock(m: &std::sync::Mutex<run::Ctl>) -> std::sync::MutexGuard<'_, run::Ctl> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

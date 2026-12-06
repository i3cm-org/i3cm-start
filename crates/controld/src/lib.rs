//! The controller of i3cm-start (`controld`): it runs as user 10001, talks to the container
//! runtime only through the proxy socket and to the kernel over plain HTTP in the internal
//! network, and owns the state below `ctl/`.

pub mod basis;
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
        Stop::Failed { code, detail, .. } => {
            out.emit(Event::Notice, code, detail);
            false
        }
    }
}

/// The controller process: runs the start until "ready", retrying missing prerequisites
/// and failed stages every minute; a named case ends it with exit 4. Returns the exit code.
pub fn main(cfg: Config) -> i32 {
    let out = cfg.out.clone();
    let retry = cfg.times.retry;
    let mut ctl = run::Ctl::new(cfg);
    loop {
        match ctl.run() {
            Ok(_) => break,
            Err(e) => {
                if report(&out, &e) {
                    return stop::EXIT_STOPPED;
                }
                std::thread::sleep(retry);
            }
        }
    }
    loop {
        std::thread::sleep(ctl.cfg.times.reconcile);
        if let Err(e) = ctl.reconcile() {
            if report(&out, &e) {
                return stop::EXIT_STOPPED;
            }
        }
    }
}

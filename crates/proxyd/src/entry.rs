//! The proxy process: started by PID 1 as user 0 with all capabilities dropped.
//!
//! PID 1 writes the settings file (owner 0, mode 0600) before it starts its children; if
//! `latch.json` exists, it wins, and only the avoided subnets and the paths are taken from
//! the file.

use crate::settings::{list_file, Settings, BUILTIN_MODULE_KEYS, BUILTIN_REGISTRIES, BUILTIN_ROOT};
use crate::{start, Config, CONTROLLER_UID, MAX_ADMIN_CONNECTIONS, MAX_CTL_CONNECTIONS};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Exit code of a case a person has to decide: PID 1 does not restart the proxy then.
pub const EXIT_STOPPED: i32 = 4;

/// Codes after which a restart cannot help: the state on the volume needs a person.
// ASSUMPTION: besides the named cases `state.unknown_format` and `state.bad_permissions`,
// an unreadable state file (`state.invalid`) also waits for a person; nothing is overwritten.
pub const STOPPING_CODES: &[&str] = &[
    "state.unknown_format",
    "state.bad_permissions",
    "state.invalid",
];

/// The exit code for a failure message of the form `<code>: <detail>`.
pub fn exit_code_for(msg: &str) -> i32 {
    let code = msg.split(':').next().unwrap_or("");
    if STOPPING_CODES.contains(&code) {
        EXIT_STOPPED
    } else {
        1
    }
}

fn fail(msg: &str) -> ! {
    eprintln!(
        "proxy: {}",
        policy::text::visible_line(
            &serde_json::json!({"event": "stopped", "detail": msg}).to_string()
        )
    );
    std::process::exit(exit_code_for(msg))
}

fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| fail(&format!("{path}: {e}")))
}

/// Runs the proxy with the settings file at `path` and never returns: when one of its
/// long-lived threads ends, the process ends with exit code 1, so that PID 1 restarts it.
pub fn run(path: &str) -> ! {
    let s = Settings::read(std::path::Path::new(&path), 0)
        .unwrap_or_else(|e| fail(&format!("{}: {}", e.code, e.detail)));
    let avoid = s
        .subnets()
        .unwrap_or_else(|e| fail(&format!("{}: {}", e.code, e.detail)));
    let own = std::fs::read_to_string("/etc/hostname")
        .map(|h| h.trim().to_string())
        .unwrap_or_else(|e| fail(&format!("/etc/hostname: {e}")));
    let text = |p: &str| String::from_utf8_lossy(&read(p)).into_owned();
    let anchor = |name: &str| s.trust_dir.join(name).to_string_lossy().into_owned();
    let cfg = Config {
        state_dir: s.state_dir.clone(),
        run_dir: s.run_dir.clone(),
        runtime_socket: s.runtime_socket.clone(),
        controller_gid: Some(s.controller_gid),
        controller_uid: CONTROLLER_UID,
        admin_uid: 0,
        owner_uid: 0,
        builtin_org_root: read(&anchor(BUILTIN_ROOT)),
        builtin_registries: list_file(&text(&anchor(BUILTIN_REGISTRIES))),
        builtin_module_keys: list_file(&text(&anchor(BUILTIN_MODULE_KEYS))),
        first_start: s.first_start(),
        container: s.container.clone(),
        avoid_subnets: avoid,
        own_container: own,
        socket_mount: s.runtime_socket.to_string_lossy().into_owned(),
        block_limit: None,
        boot_clock: Arc::new(crate::boot_seconds),
        gate_wait: crate::GATE_WAIT,
        gate_runtime_deadline: crate::GATE_RUNTIME_DEADLINE,
        gate_refuse_max: crate::GATE_REFUSE_MAX,
        answer_timeout: crate::ANSWER_TIMEOUT,
        clock: Arc::new(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0)
        }),
        highest_time_interval: Duration::from_secs(3600),
        probe_ttl: crate::PROBE_TTL,
        request_deadline: crate::REQUEST_DEADLINE,
        max_ctl_connections: MAX_CTL_CONNECTIONS,
        max_admin_connections: MAX_ADMIN_CONNECTIONS,
        log: Arc::new(Mutex::new(Box::new(std::io::stderr()))),
    };
    let running = start(cfg).unwrap_or_else(|e| fail(&e));
    let ended = running.wait();
    fail(&format!("thread {ended} ended"));
}

#[cfg(test)]
mod tests {
    use super::exit_code_for;

    #[test]
    fn named_cases_end_with_4() {
        assert_eq!(
            exit_code_for("state.unknown_format: latch.json: unknown format"),
            4
        );
        assert_eq!(exit_code_for("state.bad_permissions: proxy: mode"), 4);
        assert_eq!(exit_code_for("state.invalid: latch.json: broken"), 4);
        assert_eq!(exit_code_for("proxy.sock: address in use"), 1);
        assert_eq!(exit_code_for("/etc/hostname: missing"), 1);
        assert_eq!(exit_code_for("state.write: disk full"), 1);
    }
}

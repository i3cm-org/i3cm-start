//! `proxyd`: started by PID 1 as user 0 with all capabilities dropped.
//!
//! Usage: `proxyd /run/i3cm/proxyd.json`. PID 1 writes the settings file (owner 0, mode
//! 0600) before it starts its children; if `latch.json` exists, it wins, and only the
//! avoided subnets and the paths are taken from the file. The process ends when one of its
//! long-lived threads ends, so that PID 1 restarts it.

use proxyd::settings::{
    list_file, Settings, BUILTIN_MODULE_KEYS, BUILTIN_REGISTRIES, BUILTIN_ROOT,
};
use proxyd::{start, Config, CONTROLLER_UID, MAX_ADMIN_CONNECTIONS, MAX_CTL_CONNECTIONS};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn fail(msg: &str) -> ! {
    eprintln!(
        "proxy: {}",
        serde_json::json!({"event": "stopped", "detail": msg})
    );
    std::process::exit(1)
}

fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| fail(&format!("{path}: {e}")))
}

fn main() {
    let mut args = std::env::args().skip(1);
    let (Some(path), None) = (args.next(), args.next()) else {
        fail("usage: proxyd <settings.json>");
    };
    let s = Settings::read(std::path::Path::new(&path), 0)
        .unwrap_or_else(|e| fail(&format!("{}: {}", e.code, e.detail)));
    let avoid = s
        .subnets()
        .unwrap_or_else(|e| fail(&format!("{}: {}", e.code, e.detail)));
    let own = std::fs::read_to_string("/etc/hostname")
        .map(|h| h.trim().to_string())
        .unwrap_or_else(|e| fail(&format!("/etc/hostname: {e}")));
    let text = |p: &str| String::from_utf8_lossy(&read(p)).into_owned();
    let cfg = Config {
        state_dir: s.state_dir.clone(),
        run_dir: s.run_dir.clone(),
        runtime_socket: s.runtime_socket.clone(),
        controller_gid: Some(s.controller_gid),
        controller_uid: CONTROLLER_UID,
        admin_uid: 0,
        owner_uid: 0,
        builtin_org_root: read(BUILTIN_ROOT),
        builtin_registries: list_file(&text(BUILTIN_REGISTRIES)),
        builtin_module_keys: list_file(&text(BUILTIN_MODULE_KEYS)),
        first_start: s.first_start(),
        avoid_subnets: avoid,
        own_container: own,
        socket_mount: s.runtime_socket.to_string_lossy().into_owned(),
        // ASSUMPTION: the features of the kernel release are not handed over yet; all are
        // off, which closes `take_file`, the asset role and a kernel serving the UI.
        features: policy::state::Features::default(),
        block_limit: None,
        host_id: None,
        clock: Arc::new(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0)
        }),
        highest_time_interval: Duration::from_secs(3600),
        request_deadline: proxyd::REQUEST_DEADLINE,
        max_ctl_connections: MAX_CTL_CONNECTIONS,
        max_admin_connections: MAX_ADMIN_CONNECTIONS,
        log: Arc::new(Mutex::new(Box::new(std::io::stderr()))),
    };
    let running = start(cfg).unwrap_or_else(|e| fail(&e));
    let ended = running.wait();
    fail(&format!("thread {ended} ended"));
}

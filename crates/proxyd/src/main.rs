//! `proxyd`: started by PID 1 as user 0 with all capabilities dropped.
//!
//! Usage: `proxyd <settings.json>`. The settings file is written by PID 1; it names the
//! directories, the runtime socket, the built-in trust anchors and the settings of the
//! first start. Later starts take their settings from `latch.json`.

// ASSUMPTION: how PID 1 hands its settings to the proxy is not specified; a strict JSON file
// named on the command line is used. Host routes are not read here (the container sees only
// its own network namespace); the subnets of all runtime networks are checked instead.

use proxyd::{start, Config, FirstStart};
use serde::Deserialize;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Settings {
    state_dir: PathBuf,
    run_dir: PathBuf,
    runtime_socket: PathBuf,
    socket_mount: String,
    controller_gid: u32,
    builtin_org_root: PathBuf,
    builtin_registries: Vec<String>,
    builtin_module_keys: Vec<String>,
    block_limit: u32,
    #[serde(default)]
    host_id: Option<String>,
    #[serde(default)]
    kernel_serves_ui: bool,
    #[serde(default)]
    cli_out: bool,
    instance: String,
    mode: Vec<String>,
    development: bool,
    port: u16,
    http_port: u16,
    https_port: u16,
    #[serde(default)]
    public_name: Option<String>,
    #[serde(default)]
    behind_proxy: bool,
}

fn fail(msg: &str) -> ! {
    eprintln!(
        "{{\"verdict\":\"error\",\"detail\":{}}}",
        serde_json::json!(msg)
    );
    std::process::exit(1)
}

fn main() {
    let Some(path) = std::env::args().nth(1) else {
        fail("usage: proxyd <settings.json>");
    };
    let bytes = std::fs::read(&path).unwrap_or_else(|e| fail(&format!("settings: {e}")));
    let s: Settings =
        trustcheck::strict::from_slice(&bytes).unwrap_or_else(|e| fail(&format!("settings: {e}")));
    let root =
        std::fs::read(&s.builtin_org_root).unwrap_or_else(|e| fail(&format!("built-in root: {e}")));
    let own = std::fs::read_to_string("/etc/hostname")
        .map(|h| h.trim().to_string())
        .unwrap_or_else(|e| fail(&format!("/etc/hostname: {e}")));
    let cfg = Config {
        state_dir: s.state_dir,
        run_dir: s.run_dir,
        runtime_socket: s.runtime_socket,
        controller_gid: Some(s.controller_gid),
        owner_uid: 0,
        builtin_org_root: root,
        builtin_registries: s.builtin_registries,
        builtin_module_keys: s.builtin_module_keys,
        first_start: FirstStart {
            instance: s.instance,
            mode: s.mode,
            development: s.development,
            port: s.port,
            http_port: s.http_port,
            https_port: s.https_port,
            public_name: s.public_name,
            behind_proxy: s.behind_proxy,
        },
        own_container: own,
        socket_mount: s.socket_mount,
        features: policy::state::Features {
            kernel_serves_ui: s.kernel_serves_ui,
            cli_out: s.cli_out,
            assets: false,
        },
        block_limit: s.block_limit,
        host_routes: Vec::new(),
        host_id: s.host_id,
        clock: Arc::new(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0)
        }),
        highest_time_interval: Duration::from_secs(3600),
        log: Arc::new(Mutex::new(Box::new(std::io::stderr()))),
    };
    if let Err(e) = start(cfg) {
        fail(&e);
    }
    loop {
        std::thread::park();
    }
}

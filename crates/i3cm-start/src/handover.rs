//! What PID 1 hands to the proxy: `/run/i3cm/proxyd.json`, written before the children
//! start (owner 0, mode 0600). Neither the host id nor the features of the kernel are in it;
//! both come later from the controller over the proxy socket.

use crate::cli::StartArgs;
use crate::layout::{write_private, Halt, Layout};
use serde_json::{json, Value};
use std::path::Path;

/// The contents of the settings file.
pub fn settings(
    start: &StartArgs,
    l: &Layout,
    runtime_socket: &Path,
    controller_gid: u32,
) -> Value {
    json!({
        "format": 1,
        "instance": start.instance,
        "mode": start.mode.map(|m| vec![m.as_str()]).unwrap_or_default(),
        "development": start.development,
        "port": start.port,
        "httpPort": start.http_port,
        "httpsPort": start.https_port,
        "publicName": start.public_name,
        "behindProxy": start.behind_proxy,
        "avoidSubnets": start.avoid_subnets,
        "controllerGid": controller_gid,
        "stateDir": l.proxy,
        "runDir": l.run_dir,
        "runtimeSocket": runtime_socket,
        "trustDir": l.trust_dir,
    })
}

/// Writes the settings file. A start without a mode is valid only when the proxy already
/// has its state (`latch.json`), which then wins over the file.
// ASSUMPTION: PID 1 cannot read `ctl/start.yaml` (the controller's directory, and PID 1
// has no `CAP_DAC_OVERRIDE`), so it decides by the proxy's state; the code `start.no_mode`
// is new.
pub fn write_settings(
    start: &StartArgs,
    l: &Layout,
    runtime_socket: &Path,
    controller_gid: u32,
) -> Result<(), Halt> {
    if start.mode.is_none() && !l.proxy.join("latch.json").exists() {
        return Err(Halt {
            code: "start.no_mode",
            detail: "no mode given and no saved state".into(),
            next: "start the container with solo … or backend … (see the documented command)",
        });
    }
    let v = settings(start, l, runtime_socket, controller_gid);
    write_private(&l.settings, v.to_string().as_bytes()).map_err(|e| Halt {
        code: "state.bad_permissions",
        detail: format!("{}: {e}", l.settings.display()),
        next: "mount a tmpfs at /run",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{parse_start, StartArgs};
    use crate::layout::temp_dir;

    fn start(s: &str) -> StartArgs {
        let a: Vec<String> = s.split_whitespace().map(str::to_string).collect();
        parse_start(&a).unwrap()
    }

    #[test]
    fn the_proxy_reads_what_pid1_writes() {
        let base = temp_dir("handover");
        let l = Layout::below(&base);
        std::fs::create_dir_all(&l.run_dir).unwrap();
        std::fs::create_dir_all(&l.proxy).unwrap();
        let s =
            start("backend --name i3cm.example.org --operator ops --avoid-subnet 192.168.178.0/24");
        write_settings(&s, &l, &l.runtime_sockets[0], 10001).unwrap();
        let read = proxyd::settings::Settings::read(&l.settings, crate::sys::euid()).unwrap();
        assert_eq!(read.mode, ["backend"]);
        assert_eq!(read.public_name.as_deref(), Some("i3cm.example.org"));
        assert_eq!(read.avoid_subnets, ["192.168.178.0/24"]);
        assert_eq!(read.controller_gid, 10001);
        assert_eq!(read.trust_dir, l.trust_dir);
        // No mode: only with a saved state of the proxy.
        let none = start("");
        let h = write_settings(&none, &l, &l.runtime_sockets[0], 10001).unwrap_err();
        assert_eq!(h.code, "start.no_mode");
        std::fs::write(l.proxy.join("latch.json"), b"{}").unwrap();
        write_settings(&none, &l, &l.runtime_sockets[0], 10001).unwrap();
        let read = proxyd::settings::Settings::read(&l.settings, crate::sys::euid()).unwrap();
        assert!(read.mode.is_empty());
        std::fs::remove_dir_all(&base).unwrap();
    }
}

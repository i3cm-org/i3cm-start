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
    container: Option<&Value>,
) -> Value {
    let mut v = json!({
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
    });
    if let Some(c) = container {
        v["container"] = c.clone();
    }
    v
}

/// What PID 1 read about itself before it limited itself, for the proxy's `hardened`:
/// `noNewPrivs` and `capBnd` (hex, as in the status file) from the text of
/// `/proc/self/status`. A value that cannot be read is left out; `None` when neither can.
pub fn container_self(status: &str) -> Option<Value> {
    let field = |n: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(n)?.strip_prefix(':'))
            .map(str::trim)
    };
    let mut c = serde_json::Map::new();
    match field("NoNewPrivs") {
        Some("1") => {
            c.insert("noNewPrivs".into(), Value::Bool(true));
        }
        Some("0") => {
            c.insert("noNewPrivs".into(), Value::Bool(false));
        }
        _ => {}
    }
    if let Some(b) = field("CapBnd").filter(|b| crate::sys::parse_caps(b).is_some()) {
        c.insert("capBnd".into(), Value::String(b.to_string()));
    }
    (!c.is_empty()).then_some(Value::Object(c))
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
    container: Option<&Value>,
) -> Result<(), Halt> {
    let latch = l.proxy.join("latch.json");
    let saved = latch.try_exists().map_err(|e| Halt {
        lasting: false,
        code: "state.bad_permissions",
        detail: format!("{}: {e}", latch.display()),
        next: "restore owner and mode as documented",
    })?;
    if start.mode.is_none() && !saved {
        return Err(Halt {
            lasting: false,
            code: "start.no_mode",
            detail: "no mode given and no saved state".into(),
            next:
                "start the container with up single … or up backend … (see the documented command)",
        });
    }
    let v = settings(start, l, runtime_socket, controller_gid, container);
    write_private(&l.settings, v.to_string().as_bytes()).map_err(|e| Halt {
        lasting: false,
        code: "state.bad_permissions",
        detail: format!("{}: {e}", l.settings.display()),
        next: "mount a tmpfs at /run",
    })
}

/// File name of the start arguments for the controller, in the run directory.
pub const START_ARGS: &str = "start-args.json";

/// The start arguments for the controller. None of them is secret (the start command takes
/// no secret); the controller compares them with `start.yaml`, or writes that file on the
/// first start.
pub fn start_args(start: &StartArgs) -> Value {
    json!({
        "format": 1,
        "mode": start.mode.map(|m| m.as_str()),
        "development": start.development,
        "tenant": start.tenant,
        "login": start.login,
        "port": start.port,
        "publicName": start.public_name,
        "operator": start.operator,
        "behindProxy": start.behind_proxy,
        "httpPort": start.http_port,
        "httpsPort": start.https_port,
        "tlsCert": start.tls_cert,
        "instance": start.instance,
        "avoidSubnets": start.avoid_subnets,
        "restore": start.restore,
    })
}

/// Writes the start arguments to `<run dir>/start-args.json`: owner 0, group of the
/// controller, mode 0640. PID 1 cannot write into `ctl/` (no `CAP_DAC_OVERRIDE`), so the
/// controller reads them here.
// ASSUMPTION: the specification has PID 1 write `start.yaml`, which its rights do not
// allow; this hand-over keeps the arguments from being lost until that is settled.
pub fn write_start_args(start: &StartArgs, l: &Layout, controller_gid: u32) -> Result<(), Halt> {
    use std::os::unix::fs::PermissionsExt;
    let path = l.run_dir.join(START_ARGS);
    let bad = |e: std::io::Error| Halt {
        lasting: false,
        code: "state.bad_permissions",
        detail: format!("{}: {e}", path.display()),
        next: "mount a tmpfs at /run",
    };
    write_private(&path, start_args(start).to_string().as_bytes()).map_err(bad)?;
    std::os::unix::fs::chown(&path, None, Some(controller_gid)).map_err(bad)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).map_err(bad)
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
    fn what_pid1_read_about_itself_goes_into_the_hand_over() {
        let st = |nnp: &str| format!("Name:\tx\n{nnp}CapBnd:\t00000000000000c0\n");
        assert_eq!(
            container_self(&st("NoNewPrivs:\t1\n")),
            Some(json!({"noNewPrivs": true, "capBnd": "00000000000000c0"}))
        );
        assert_eq!(
            container_self(&st("NoNewPrivs:\t0\n")),
            Some(json!({"noNewPrivs": false, "capBnd": "00000000000000c0"}))
        );
        assert_eq!(
            container_self(&st("")),
            Some(json!({"capBnd": "00000000000000c0"}))
        );
        assert_eq!(container_self("Name:\tx\n"), None);
        let base = temp_dir("handover-self");
        let l = Layout::below(&base);
        std::fs::create_dir_all(&l.run_dir).unwrap();
        std::fs::create_dir_all(&l.proxy).unwrap();
        let c = container_self(&st("NoNewPrivs:\t1\n"));
        write_settings(
            &start("up single --development"),
            &l,
            &l.runtime_sockets[0],
            10001,
            c.as_ref(),
        )
        .unwrap();
        let read = proxyd::settings::Settings::read(&l.settings, crate::sys::euid()).unwrap();
        let c = read.container.unwrap();
        assert_eq!(c.no_new_privs, Some(true));
        assert_eq!(c.cap_bnd.as_deref(), Some("00000000000000c0"));
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn the_proxy_reads_what_pid1_writes() {
        let base = temp_dir("handover");
        let l = Layout::below(&base);
        std::fs::create_dir_all(&l.run_dir).unwrap();
        std::fs::create_dir_all(&l.proxy).unwrap();
        let s = start(
            "up backend --name i3cm.example.org --operator ops --avoid-subnet 192.168.178.0/24",
        );
        write_settings(&s, &l, &l.runtime_sockets[0], 10001, None).unwrap();
        let read = proxyd::settings::Settings::read(&l.settings, crate::sys::euid()).unwrap();
        assert_eq!(read.mode, ["backend"]);
        assert_eq!(read.public_name.as_deref(), Some("i3cm.example.org"));
        assert_eq!(read.avoid_subnets, ["192.168.178.0/24"]);
        assert_eq!(read.controller_gid, 10001);
        assert_eq!(read.trust_dir, l.trust_dir);
        // No mode: only with a saved state of the proxy.
        let none = start("");
        let h = write_settings(&none, &l, &l.runtime_sockets[0], 10001, None).unwrap_err();
        assert_eq!(h.code, "start.no_mode");
        std::fs::write(l.proxy.join("latch.json"), b"{}").unwrap();
        write_settings(&none, &l, &l.runtime_sockets[0], 10001, None).unwrap();
        let read = proxyd::settings::Settings::read(&l.settings, crate::sys::euid()).unwrap();
        assert!(read.mode.is_empty());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn the_controller_gets_all_start_arguments() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let base = temp_dir("args");
        let l = Layout::below(&base);
        std::fs::create_dir_all(&l.run_dir).unwrap();
        let s = start(
            "up single --development --tenant acme --login eve --port 8091 --restore P-backup-1",
        );
        let gid = unsafe { libc::getegid() };
        write_start_args(&s, &l, gid).unwrap();
        let p = l.run_dir.join(START_ARGS);
        let m = std::fs::metadata(&p).unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o640);
        assert_eq!(m.gid(), gid);
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        assert_eq!(v["mode"], "single");
        assert_eq!(v["tenant"], "acme");
        assert_eq!(v["login"], "eve");
        assert_eq!(v["port"], 8091);
        assert_eq!(v["restore"], "P-backup-1");
        std::fs::remove_dir_all(&base).unwrap();
    }
}

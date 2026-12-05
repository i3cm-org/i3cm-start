//! The two processes PID 1 starts. Both check that they hold no capability and that
//! `no_new_privs` is set before they do anything else.

use crate::sys;
use std::path::Path;
use std::time::Duration;

/// Refuses a role not started by PID 1.
// ASSUMPTION: the roles run only as children of PID 1; called through `exec` they would
// start a second proxy or controller beside the first.
pub fn started_by_pid1() -> Result<(), String> {
    match sys::parent_pid() {
        1 => Ok(()),
        p => Err(format!(
            "this role is started by PID 1 only (parent is {p})"
        )),
    }
}

/// Drops what is left and checks it.
pub fn drop_privileges() -> Result<(), String> {
    sys::drop_capabilities().map_err(|e| format!("cannot drop capabilities: {e}"))?;
    sys::set_no_new_privs().map_err(|e| format!("cannot set no_new_privs: {e}"))?;
    if !sys::privileges_dropped() {
        return Err("capabilities are still held".into());
    }
    Ok(())
}

/// Waits until `path` is a socket, checking every `every`.
pub fn wait_for_socket(path: &Path, every: Duration, mut waiting: impl FnMut()) {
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

/// The controller of this build: it waits for the proxy socket and then stays, whether or
/// not the instance is ready. Stages, the kernel API and the commands come later.
pub fn controld() -> ! {
    let fail = |m: String| -> ! {
        eprintln!("controller: stopped: {m}");
        std::process::exit(1)
    };
    if let Err(e) = started_by_pid1().and_then(|_| drop_privileges()) {
        fail(e);
    }
    if sys::euid() == 0 {
        fail("the controller never runs as user 0".into());
    }
    let sock = Path::new("/run/i3cm").join(proxyd::PROXY_SOCKET);
    wait_for_socket(&sock, Duration::from_secs(1), || {
        println!("controller: waiting for {}", sock.display());
    });
    println!(
        "controller: proxy socket is there; the controller is not implemented yet in this build"
    );
    loop {
        std::thread::park();
    }
}

/// The proxy.
pub fn proxyd(settings: &str) -> ! {
    if let Err(e) = started_by_pid1().and_then(|_| drop_privileges()) {
        eprintln!(
            "proxy: {}",
            serde_json::json!({"event": "stopped", "detail": e})
        );
        std::process::exit(1);
    }
    proxyd::entry::run(settings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn roles_refuse_to_run_outside_pid1() {
        assert!(started_by_pid1().is_err());
    }

    #[test]
    fn the_controller_waits_for_the_socket() {
        let base = crate::layout::temp_dir("wait");
        let sock = base.join("proxy.sock");
        let s2 = sock.clone();
        let t = std::thread::spawn(move || {
            let mut told = 0;
            wait_for_socket(&s2, Duration::from_millis(10), || told += 1);
            told
        });
        std::thread::sleep(Duration::from_millis(50));
        std::fs::write(base.join("other"), b"").unwrap();
        let _l = UnixListener::bind(&sock).unwrap();
        assert_eq!(t.join().unwrap(), 1);
        std::fs::remove_dir_all(&base).unwrap();
    }
}

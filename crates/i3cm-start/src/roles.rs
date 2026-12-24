//! The two processes PID 1 starts. Both check that they hold no capability and that
//! `no_new_privs` is set before they do anything else.

use crate::sys;

/// Refuses a role not started by PID 1.
// ASSUMPTION: the roles run only as children of PID 1; called through `exec` they would
// start a second proxy or controller beside the first.
pub fn started_by_pid1() -> Result<(), String> {
    match sys::parent_pid() {
        1 => Ok(()),
        p => Err(format!(
            "role.not_pid1: this role is started by PID 1 only (parent is {p})"
        )),
    }
}

/// The identity a role must have after PID 1 started it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// Real, effective and saved user.
    pub uid: u32,
    /// Real, effective and saved group.
    pub gid: u32,
    /// Supplementary groups.
    pub groups: Vec<u32>,
}

impl Identity {
    /// The proxy: user 0, member of the controller's group.
    pub fn proxy() -> Identity {
        Identity {
            uid: 0,
            gid: 0,
            groups: vec![crate::layout::CONTROLLER_GID],
        }
    }

    /// The controller: user and group 10001, no other group.
    pub fn controller() -> Identity {
        Identity {
            uid: crate::layout::CONTROLLER_UID,
            gid: crate::layout::CONTROLLER_GID,
            groups: vec![],
        }
    }
}

/// Compares what the process has with what it must have.
pub fn check_identity(
    want: &Identity,
    uids: (u32, u32, u32),
    gids: (u32, u32, u32),
    groups: &[u32],
) -> Result<(), String> {
    if uids != (want.uid, want.uid, want.uid) {
        return Err(format!("users {uids:?}, expected {}", want.uid));
    }
    if gids != (want.gid, want.gid, want.gid) {
        return Err(format!("groups {gids:?}, expected {}", want.gid));
    }
    let mut g = groups.to_vec();
    g.sort_unstable();
    g.dedup();
    if g != want.groups {
        return Err(format!(
            "supplementary groups {g:?}, expected {:?}",
            want.groups
        ));
    }
    Ok(())
}

/// Signals PID 1 passes on that the roles do not handle yet: ignored, so that they do not
/// end a role.
pub const IGNORED_SIGNALS: &[i32] = &[libc::SIGHUP, libc::SIGUSR1, libc::SIGUSR2];

/// Drops what is left and checks capabilities, `no_new_privs` and identity.
pub fn drop_privileges(want: &Identity) -> Result<(), String> {
    let id = "runtime.privileges_not_dropped";
    sys::drop_capabilities().map_err(|e| format!("{id}: cannot drop capabilities: {e}"))?;
    sys::set_no_new_privs().map_err(|e| format!("{id}: cannot set no_new_privs: {e}"))?;
    sys::privileges_dropped(sys::SETID_CAPS).map_err(|e| format!("{id}: {e}"))?;
    let groups = sys::groups().map_err(|e| format!("{id}: groups: {e}"))?;
    check_identity(want, sys::res_uid(), sys::res_gid(), &groups).map_err(|e| format!("{id}: {e}"))
}

pub use controld::wait_for_socket;

/// A panic writes one line to stderr like every other line of the container's log. A closed
/// log is no second panic.
pub fn log_panics(who: &'static str) {
    std::panic::set_hook(Box::new(move |info| {
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), "{}", panic_line(who, &info.to_string()));
    }));
}

fn panic_line(who: &str, info: &str) -> String {
    policy::text::visible_line(&format!("{who}: {}", info.replacen(":\n", ": ", 1)))
}

/// The controller: it waits for the proxy socket, then runs the start and stays; after a
/// named case it rests and keeps serving its command socket. Only a command socket it
/// cannot bind ends it with exit 4 (PID 1 then stops it until a person decides).
pub fn controld() -> ! {
    log_panics("controller");
    sys::set_umask(0o077);
    sys::ignore_signals(IGNORED_SIGNALS);
    if let Err(e) = started_by_pid1().and_then(|_| drop_privileges(&Identity::controller())) {
        controld::out::log(&format!("stopped: {e}"));
        std::process::exit(crate::exit::STOPPED)
    }
    // The controller installs its handler for SIGTERM first, then waits for the proxy socket.
    let cfg = controld::config::Config::container(crate::output::VERSION);
    std::process::exit(controld::main(cfg))
}

/// The proxy.
pub fn proxyd(settings: &str) -> ! {
    log_panics("proxy");
    sys::ignore_signals(IGNORED_SIGNALS);
    if let Err(e) = started_by_pid1().and_then(|_| drop_privileges(&Identity::proxy())) {
        eprintln!(
            "proxy: {}",
            policy::text::visible_line(
                &serde_json::json!({"event": "stopped", "detail": e}).to_string()
            )
        );
        std::process::exit(crate::exit::STOPPED);
    }
    proxyd::entry::run(settings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::time::Duration;

    #[test]
    fn a_panic_is_one_line() {
        assert_eq!(
            panic_line("proxy", "panicked at a.rs:1:2:\nx\u{1b}[2K\nproxy: y"),
            "proxy: panicked at a.rs:1:2: x\\u001b[2K\\u000aproxy: y"
        );
    }

    #[test]
    fn identities() {
        let c = Identity::controller();
        check_identity(&c, (10001, 10001, 10001), (10001, 10001, 10001), &[]).unwrap();
        // A saved user 0 would allow going back.
        assert!(check_identity(&c, (10001, 10001, 0), (10001, 10001, 10001), &[]).is_err());
        assert!(check_identity(&c, (10001, 10001, 10001), (10001, 0, 10001), &[]).is_err());
        assert!(check_identity(&c, (10001, 10001, 10001), (10001, 10001, 10001), &[0]).is_err());
        let p = Identity::proxy();
        check_identity(&p, (0, 0, 0), (0, 0, 0), &[10001, 10001]).unwrap();
        assert!(check_identity(&p, (0, 0, 0), (0, 0, 0), &[]).is_err());
        assert!(check_identity(&p, (0, 0, 0), (0, 0, 0), &[10001, 0]).is_err());
    }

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

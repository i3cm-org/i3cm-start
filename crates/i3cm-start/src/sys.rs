//! The few system calls PID 1 and its children need: signals, reaping, identity,
//! capabilities and `no_new_privs`. Functions marked "async-signal-safe" may run between
//! `fork` and `exec` (they neither allocate nor lock).

use std::io;
use std::time::Duration;

/// How a child ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// Exit code.
    Code(i32),
    /// Killed by a signal.
    Signal(i32),
}

fn check(r: libc::c_int) -> io::Result<()> {
    if r == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn set_of(signals: &[i32]) -> libc::sigset_t {
    // SAFETY: sigemptyset/sigaddset only write into the set given.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for s in signals {
            libc::sigaddset(&mut set, *s);
        }
        set
    }
}

/// Blocks `signals` for the calling thread, so that [`wait_signal`] takes them.
pub fn block(signals: &[i32]) -> io::Result<()> {
    let set = set_of(signals);
    // SAFETY: valid set, no old set wanted.
    let r = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r));
    }
    Ok(())
}

/// Unblocks every signal. Async-signal-safe.
pub fn unblock_all() -> io::Result<()> {
    // SAFETY: an empty set on the stack; sigprocmask is async-signal-safe.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        check(libc::sigprocmask(
            libc::SIG_SETMASK,
            &set,
            std::ptr::null_mut(),
        ))
    }
}

/// Waits up to `timeout` for one of the blocked `signals`; `None` on timeout or interruption.
pub fn wait_signal(signals: &[i32], timeout: Duration) -> Option<i32> {
    let set = set_of(signals);
    // SAFETY: timespec is plain data; zero is a valid value.
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    ts.tv_sec = timeout.as_secs() as _;
    ts.tv_nsec = timeout.subsec_nanos() as _;
    // SAFETY: valid set and timespec; no siginfo wanted.
    let r = unsafe { libc::sigtimedwait(&set, std::ptr::null_mut(), &ts) };
    (r > 0).then_some(r)
}

/// Collects every child that has ended, without waiting. It takes every child of the process,
/// so only the main thread of PID 1 may call it: a second caller, or a thread that waits for a
/// child of its own, would lose exits to the other.
pub fn reap() -> Vec<(i32, Exit)> {
    let mut out = Vec::new();
    loop {
        let mut status = 0;
        // SAFETY: status is a valid out pointer.
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if pid <= 0 {
            return out;
        }
        let exit = if libc::WIFSIGNALED(status) {
            Exit::Signal(libc::WTERMSIG(status))
        } else {
            Exit::Code(libc::WEXITSTATUS(status))
        };
        out.push((pid, exit));
    }
}

/// Sends `signal` to `pid`.
pub fn send(pid: i32, signal: i32) -> io::Result<()> {
    if pid <= 0 {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    // SAFETY: plain system call.
    check(unsafe { libc::kill(pid, signal) })
}

/// Exit code of the helper of [`send_as`] when it could not take the identity.
const HELPER_NO_IDENTITY: i32 = 125;

/// Sends `signal` to `pid` from a helper process that takes the real, effective and saved
/// user and group `uid`, `gid` first: without `CAP_KILL` a process may signal only one of
/// the same real or saved user. The helper is waited for by its own process id, and its
/// result is the result: `Ok` when the signal was delivered, otherwise the error of `kill`
/// (or of taking the identity). The helper runs for a moment as `uid`: a process of that
/// user (the controller) can end it, and the signal then counts as not delivered, but it
/// cannot trace it (after the change of user the helper is not dumpable).
pub fn send_as(pid: i32, signal: i32, uid: u32, gid: u32) -> io::Result<()> {
    if pid <= 0 {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    // SAFETY: the child runs only async-signal-safe calls, then `_exit`.
    let child = unsafe { libc::fork() };
    if child == 0 {
        unsafe {
            // Supplementary groups play no part in `kill`; real, effective and saved user
            // and group do.
            if libc::setresgid(gid, gid, gid) != 0 || libc::setresuid(uid, uid, uid) != 0 {
                libc::_exit(HELPER_NO_IDENTITY);
            }
            if libc::kill(pid, signal) != 0 {
                let e = *libc::__errno_location();
                libc::_exit(if (1..HELPER_NO_IDENTITY).contains(&e) {
                    e
                } else {
                    124
                });
            }
            libc::_exit(0);
        }
    }
    if child < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut status = 0;
    loop {
        // SAFETY: waits for exactly this child.
        let r = unsafe { libc::waitpid(child, &mut status, 0) };
        if r == child {
            break;
        }
        let e = io::Error::last_os_error();
        if r == -1 && e.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(io::Error::other(format!("the signal helper was lost: {e}")));
    }
    if !libc::WIFEXITED(status) {
        return Err(io::Error::other("the signal helper did not end normally"));
    }
    match libc::WEXITSTATUS(status) {
        0 => Ok(()),
        HELPER_NO_IDENTITY => Err(io::Error::other(format!(
            "the signal helper could not take user {uid}"
        ))),
        124 => Err(io::Error::other("kill failed")),
        e => Err(io::Error::from_raw_os_error(e)),
    }
}

/// Makes this process the reaper of orphaned descendants (what PID 1 is anyway).
pub fn become_subreaper() -> io::Result<()> {
    // SAFETY: plain prctl.
    check(unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) })
}

/// Sets `no_new_privs`: no exec can raise privileges again. Async-signal-safe.
pub fn set_no_new_privs() -> io::Result<()> {
    // SAFETY: plain prctl.
    check(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) })
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

const CAPABILITY_VERSION_3: u32 = 0x2008_0522;

/// Drops every capability: the bounding set as far as allowed (that needs `CAP_SETPCAP`,
/// which the container does not have; its bounding set is already small), the ambient set,
/// and effective, permitted and inheritable. Async-signal-safe.
pub fn drop_capabilities() -> io::Result<()> {
    for cap in 0..64 {
        // SAFETY: plain prctl; EPERM and EINVAL are expected and ignored.
        unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) };
    }
    // SAFETY: plain prctl; EINVAL on kernels without ambient capabilities is ignored.
    unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        )
    };
    let header = CapHeader {
        version: CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // SAFETY: header and two data elements as the version-3 interface wants.
    let r = unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) };
    if r == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Sets supplementary groups, group and user, in that order. Async-signal-safe.
pub fn set_identity(uid: u32, gid: u32, groups: &[u32]) -> io::Result<()> {
    // SAFETY: the slice is valid for its length; plain system calls.
    unsafe {
        check(libc::setgroups(groups.len(), groups.as_ptr()))?;
        check(libc::setgid(gid))?;
        check(libc::setuid(uid))
    }
}

/// A field of `/proc/self/status`.
pub fn status_field(name: &str) -> Option<String> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    text.lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))
        .map(|v| v.trim().to_string())
}

/// `CAP_SETGID` and `CAP_SETUID`: the only capabilities the container keeps.
pub const SETID_CAPS: u64 = policy::SETID_CAPS;

/// A capability set field of `/proc/<pid>/status` (hex).
pub fn parse_caps(v: &str) -> Option<u64> {
    u64::from_str_radix(v.trim(), 16).ok()
}

fn field<'a>(status: &'a str, name: &str) -> Option<&'a str> {
    status
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))
        .map(str::trim)
}

/// Checks a `/proc/<pid>/status` text: no permitted, effective, inheritable or ambient
/// capability, a bounding set within `bounding`, and `no_new_privs`.
pub fn check_dropped(status: &str, bounding: u64) -> Result<(), String> {
    let caps = |n: &str| {
        field(status, n)
            .and_then(parse_caps)
            .ok_or_else(|| format!("{n} missing"))
    };
    for n in ["CapPrm", "CapEff", "CapInh"] {
        if caps(n)? != 0 {
            return Err(format!("{n} is not empty"));
        }
    }
    if field(status, "CapAmb").and_then(parse_caps).unwrap_or(0) != 0 {
        return Err("CapAmb is not empty".into());
    }
    let bnd = caps("CapBnd")?;
    if bnd & !bounding != 0 {
        return Err(format!("CapBnd {bnd:016x} is wider than {bounding:016x}"));
    }
    if field(status, "NoNewPrivs") != Some("1") {
        return Err("NoNewPrivs is not set".into());
    }
    Ok(())
}

/// [`check_dropped`] for this process.
pub fn privileges_dropped(bounding: u64) -> Result<(), String> {
    let text = std::fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
    check_dropped(&text, bounding)
}

/// Keeps only `keep` of the permitted and effective capabilities (and no inheritable ones).
pub fn restrict_capabilities(keep: u64) -> io::Result<()> {
    let have = status_field("CapPrm")
        .as_deref()
        .and_then(parse_caps)
        .ok_or_else(|| io::Error::other("CapPrm is not readable"))?;
    let m = have & keep;
    let header = CapHeader {
        version: CAPABILITY_VERSION_3,
        pid: 0,
    };
    let lo = m as u32;
    let hi = (m >> 32) as u32;
    let data = [
        CapData {
            effective: lo,
            permitted: lo,
            inheritable: 0,
        },
        CapData {
            effective: hi,
            permitted: hi,
            inheritable: 0,
        },
    ];
    // SAFETY: header and two data elements as the version-3 interface wants.
    let r = unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) };
    if r == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Real, effective and saved user.
pub fn res_uid() -> (u32, u32, u32) {
    let (mut r, mut e, mut s) = (0, 0, 0);
    // SAFETY: three valid out pointers.
    unsafe { libc::getresuid(&mut r, &mut e, &mut s) };
    (r, e, s)
}

/// Real, effective and saved group.
pub fn res_gid() -> (u32, u32, u32) {
    let (mut r, mut e, mut s) = (0, 0, 0);
    // SAFETY: three valid out pointers.
    unsafe { libc::getresgid(&mut r, &mut e, &mut s) };
    (r, e, s)
}

/// Supplementary groups.
pub fn groups() -> io::Result<Vec<u32>> {
    let mut g = vec![0 as libc::gid_t; 256];
    // SAFETY: the buffer holds 256 entries.
    let n = unsafe { libc::getgroups(256, g.as_mut_ptr()) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    g.truncate(n as usize);
    Ok(g)
}

/// Sets `signals` to "ignore" (for roles that do not handle them yet). An ignored signal
/// stays ignored across `exec`. Async-signal-safe.
pub fn ignore_signals(signals: &[i32]) {
    for s in signals {
        // SAFETY: SIG_IGN is a valid disposition.
        unsafe { libc::signal(*s, libc::SIG_IGN) };
    }
}

/// The effective user of this process.
pub fn euid() -> u32 {
    // SAFETY: plain system call.
    unsafe { libc::geteuid() }
}

/// The parent of this process.
pub fn parent_pid() -> i32 {
    // SAFETY: plain system call.
    unsafe { libc::getppid() }
}

/// The id of this process.
pub fn pid() -> i32 {
    std::process::id() as i32
}

/// Sets the file mode creation mask.
pub fn set_umask(mask: u32) {
    // SAFETY: plain system call.
    unsafe { libc::umask(mask as libc::mode_t) };
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The helper takes the identity, sends, and its result comes back: delivered to a
    /// child of the same user, `ESRCH` for a process that is gone.
    #[test]
    fn a_signal_through_the_helper_is_delivered_or_its_error_named() {
        // SAFETY: plain system calls.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        send_as(pid, libc::SIGTERM, uid, gid).unwrap();
        let status = child.wait().unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(libc::SIGTERM));
        let e = send_as(pid, libc::SIGTERM, uid, gid).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ESRCH), "{e}");
        assert!(send_as(0, libc::SIGTERM, uid, gid).is_err());
    }

    /// Runs `cat /proc/self/status` as user 0 of a new user namespace, where the process
    /// holds every capability, after `prepare` ran between fork and exec.
    fn status_in_userns(drop: bool) -> Option<String> {
        use std::os::unix::process::CommandExt;
        let uid = euid();
        let gid = unsafe { libc::getegid() };
        let uid_map = format!("0 {uid} 1\0");
        let gid_map = format!("0 {gid} 1\0");
        let mut c = std::process::Command::new("cat");
        c.arg("/proc/self/status");
        let write = |path: &'static [u8], text: &[u8]| -> io::Result<()> {
            // SAFETY: async-signal-safe calls on prepared buffers.
            unsafe {
                let fd = libc::open(path.as_ptr().cast(), libc::O_WRONLY);
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                let n = libc::write(fd, text.as_ptr().cast(), text.len() - 1);
                libc::close(fd);
                if n < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        };
        // SAFETY: only async-signal-safe calls between fork and exec.
        unsafe {
            c.pre_exec(move || {
                if libc::unshare(libc::CLONE_NEWUSER) == -1 {
                    return Err(io::Error::last_os_error());
                }
                write(b"/proc/self/setgroups\0", b"deny\0")?;
                write(b"/proc/self/uid_map\0", uid_map.as_bytes())?;
                write(b"/proc/self/gid_map\0", gid_map.as_bytes())?;
                if drop {
                    drop_capabilities()?;
                }
                set_no_new_privs()
            });
        }
        let out = c.output().ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }

    #[test]
    fn dropping_capabilities_takes_effect() {
        // Control: without the drop, user 0 of the namespace keeps its capabilities across
        // exec, even with no_new_privs. Where unprivileged user namespaces are disabled the
        // control fails, and nothing can be shown here (the container test covers it).
        let Some(control) = status_in_userns(false) else {
            eprintln!("skipped: no unprivileged user namespaces on this host");
            assert!(
                std::env::var_os("I3CM_REQUIRE_USERNS").is_none(),
                "user namespaces required"
            );
            return;
        };
        let eff = |t: &str| field(t, "CapEff").and_then(parse_caps).unwrap();
        assert_ne!(eff(&control), 0, "control holds no capabilities");
        assert!(check_dropped(&control, u64::MAX).is_err());
        let dropped = status_in_userns(true).unwrap();
        assert_eq!(eff(&dropped), 0);
        check_dropped(&dropped, u64::MAX).unwrap();
    }

    #[test]
    fn checking_a_status_text() {
        let ok = "Name:\tx\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\n\
                  CapEff:\t0000000000000000\nCapBnd:\t00000000000000c0\n\
                  CapAmb:\t0000000000000000\nNoNewPrivs:\t1\n";
        check_dropped(ok, SETID_CAPS).unwrap();
        for (from, to) in [
            ("CapPrm:\t0000000000000000", "CapPrm:\t0000000000000080"),
            ("CapEff:\t0000000000000000", "CapEff:\t0000000000000040"),
            ("CapInh:\t0000000000000000", "CapInh:\t0000000000000001"),
            ("CapAmb:\t0000000000000000", "CapAmb:\t0000000000000080"),
            ("CapBnd:\t00000000000000c0", "CapBnd:\t00000000000000c1"),
            ("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
            ("CapEff:\t0000000000000000\n", ""),
        ] {
            let bad = ok.replace(from, to);
            assert!(check_dropped(&bad, SETID_CAPS).is_err(), "{to}");
        }
        assert_eq!(parse_caps("00000000000000c0"), Some(SETID_CAPS));
    }

    #[test]
    fn status_fields() {
        assert!(status_field("CapEff").is_some());
        assert!(status_field("NoSuchField").is_none());
    }
}

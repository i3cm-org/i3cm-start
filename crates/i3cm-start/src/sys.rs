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

/// Collects every child that has ended, without waiting.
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

/// Whether this process holds no capability (permitted, effective, ambient) and has
/// `no_new_privs` set.
pub fn privileges_dropped() -> bool {
    let zero = |f: &str| status_field(f).is_some_and(|v| v.bytes().all(|c| c == b'0'));
    zero("CapPrm")
        && zero("CapEff")
        && status_field("CapAmb").is_none_or(|v| v.bytes().all(|c| c == b'0'))
        && status_field("NoNewPrivs").as_deref() == Some("1")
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

    #[test]
    fn dropping_capabilities_works_without_privileges() {
        use std::os::unix::process::CommandExt;
        let mut c = std::process::Command::new("cat");
        c.arg("/proc/self/status");
        // SAFETY: only async-signal-safe calls between fork and exec.
        unsafe {
            c.pre_exec(|| {
                unblock_all()?;
                drop_capabilities()?;
                set_no_new_privs()
            });
        }
        let out = String::from_utf8(c.output().unwrap().stdout).unwrap();
        let field = |n: &str| {
            out.lines()
                .find_map(|l| l.strip_prefix(n)?.strip_prefix(':'))
                .map(|v| v.trim().to_string())
                .unwrap()
        };
        assert_eq!(field("CapEff"), "0000000000000000");
        assert_eq!(field("CapPrm"), "0000000000000000");
        assert_eq!(field("NoNewPrivs"), "1");
    }

    #[test]
    fn status_fields() {
        assert!(status_field("CapEff").is_some());
        assert!(status_field("NoSuchField").is_none());
    }
}

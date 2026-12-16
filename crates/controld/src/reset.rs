//! `reset-state`: the pieces the controller and the `exec` side share. The steps carry an id
//! (32 lowercase hex digits) that binds them; the id the proxy holds decides. The name of the
//! set-aside directory carries the id: `ctl.discarded-<time>-<id>/` in the root of the state
//! volume, which only user 0 writes.
//!
//! - R1, the `exec` side takes the lock, then the controller (`step: prepare`): it checks
//!   the named case and rests under the id (or reports that it waits to be finished).
//! - R2, the `exec` side: `POST /admin/reset-state {id}`; the proxy checks the data volumes,
//!   records a snapshot and freezes the controller socket.
//! - R3, the `exec` side as user 0: renames `ctl/` to `ctl.discarded-<time>-<id>/`, unless a
//!   directory with this id exists.
//! - R4, the controller (`step: commit`): ends with 0, writing nothing; the `exec` side waits
//!   for an answer of another process.
//! - R5, PID 1: creates `ctl/` and starts the controller again at once; it waits with
//!   `reset.finishing`.
//! - R6, the `exec` side: `POST /admin/reset-done {id}`.
//!
//! `--abort` (A1 to A4) puts a set-aside `ctl/` back and moves a newer one aside as
//! `ctl.unused-<time>-<id>[-n]/`; the proxy restores its snapshot.

use crate::stop::Stop;
use std::fs::File;
use std::path::{Path, PathBuf};

/// How long a reset rests before the proxy recorded it (R2), in seconds.
pub const PENDING_SECONDS: i64 = 600;

/// The prefix of a set-aside state directory.
pub const DISCARDED: &str = "ctl.discarded-";
/// The prefix of a state directory moved out of the way by `--abort`.
pub const UNUSED: &str = "ctl.unused-";

/// The form of an id: exactly 32 lowercase hex digits (the proxy checks the same).
pub fn valid_id(id: &str) -> bool {
    policy::names::is_lower_hex(id, 32)
}

/// A new id: 32 hex digits.
pub fn new_id() -> Result<String, Stop> {
    crate::files::random_hex(32).map_err(|e| Stop::failed("reset.id", format!("no random id: {e}")))
}

/// The root of the state volume: the parent of `ctl/`.
fn root_of(ctl: &Path) -> &Path {
    ctl.parent().unwrap_or_else(|| Path::new("/"))
}

/// Whether `name` is `<prefix><UTC time>-<id>` (with `-<n>` when `counted`).
fn named_for(name: &str, prefix: &str, id: &str, counted: bool) -> bool {
    let Some(rest) = name.strip_prefix(prefix) else {
        return false;
    };
    let Some((stamp, tail)) = rest.split_at_checked(16) else {
        return false;
    };
    if !policy::names::is_backup_stamp(stamp) {
        return false;
    }
    let Some(tail) = tail.strip_prefix('-') else {
        return false;
    };
    if tail == id {
        return true;
    }
    counted
        && tail
            .strip_prefix(id)
            .and_then(|n| n.strip_prefix('-'))
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// The set-aside directory of the reset with this id, beside `ctl/`.
pub fn aside_of(ctl: &Path, id: &str) -> Option<String> {
    let mut found: Vec<String> = std::fs::read_dir(root_of(ctl))
        .ok()?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .filter(|n| named_for(n, DISCARDED, id, false))
        .collect();
    found.sort();
    found.pop()
}

/// The names of the directories `ctl.discarded-…` and `ctl.unused-…` beside `ctl/`.
pub fn set_aside_names(ctl: &Path) -> (Vec<String>, Vec<String>) {
    let mut names: Vec<String> = std::fs::read_dir(root_of(ctl))
        .map(|d| {
            d.filter_map(|e| e.ok())
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                .filter_map(|e| e.file_name().to_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    let pick = |p: &str| names.iter().filter(|n| n.starts_with(p)).cloned().collect();
    (pick(DISCARDED), pick(UNUSED))
}

/// Renames without replacing anything that exists at the target (also no empty directory).
pub fn rename_noreplace(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c = |p: &Path| {
        std::ffi::CString::new(p.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))
    };
    let (a, b) = (c(from)?, c(to)?);
    // The system call itself: musl has no wrapper for renameat2.
    // SAFETY: both arguments are valid NUL-terminated paths; AT_FDCWD resolves them
    // relative to the working directory like rename(2).
    let r = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            a.as_ptr(),
            libc::AT_FDCWD,
            b.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// R3: when a directory set aside under this id exists, nothing is to do; otherwise `ctl/` is
/// renamed to `ctl.discarded-<time>-<id>/`, replacing nothing. Returns the set-aside
/// directory; an error when neither happened.
pub fn set_aside(ctl: &Path, id: &str, now: i64) -> std::io::Result<PathBuf> {
    let root = root_of(ctl);
    if let Some(name) = aside_of(ctl, id) {
        return Ok(root.join(name));
    }
    if !valid_id(id) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the id is not 32 lowercase hex digits",
        ));
    }
    let to = root.join(format!("{DISCARDED}{}-{id}", crate::backup::stamp(now)));
    rename_noreplace(ctl, &to)?;
    Ok(to)
}

/// What A2 of `--abort` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutBack {
    /// The directory that is `ctl/` again.
    pub restored: String,
    /// Where a newer `ctl/` went, if there was one.
    pub unused: Option<String>,
}

/// A2 of `--abort`: only if a directory set aside under this id exists. A present `ctl/`
/// goes to `ctl.unused-<time>-<id>[-n]/`, then the set-aside directory becomes `ctl/` again,
/// replacing nothing. `Ok(None)` when nothing was set aside under the id.
pub fn put_back(ctl: &Path, id: &str, now: i64) -> std::io::Result<Option<PutBack>> {
    let root = root_of(ctl);
    let Some(aside) = aside_of(ctl, id) else {
        return Ok(None);
    };
    let mut unused = None;
    if std::fs::symlink_metadata(ctl).is_ok() {
        let base = format!("{UNUSED}{}-{id}", crate::backup::stamp(now));
        let mut to = root.join(&base);
        let mut n = 2;
        while std::fs::symlink_metadata(&to).is_ok() {
            to = root.join(format!("{base}-{n}"));
            n += 1;
        }
        rename_noreplace(ctl, &to)?;
        unused = to.file_name().and_then(|n| n.to_str()).map(str::to_string);
    }
    rename_noreplace(&root.join(&aside), ctl)?;
    Ok(Some(PutBack {
        restored: aside,
        unused,
    }))
}

/// The lock of the `exec` side for the whole of `reset-state` (`flock` on a file of user 0,
/// mode 0600; it falls with the process). `Ok(None)` when another call holds it.
pub fn take_lock(path: &Path) -> std::io::Result<Option<File>> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    // SAFETY: flock on a descriptor this function owns.
    let r = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if r == 0 {
        return Ok(Some(f));
    }
    let e = std::io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
        Ok(None)
    } else {
        Err(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "abcdef12abcdef12abcdef12abcdef12";

    fn dir(tag: &str) -> PathBuf {
        let d =
            std::path::Path::new("/tmp").join(format!("i3cm-reset-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("ctl")).unwrap();
        d
    }

    #[test]
    fn ctl_is_set_aside_under_a_name_with_the_id() {
        let d = dir("aside");
        let ctl = d.join("ctl");
        std::fs::write(ctl.join("start.yaml"), "x").unwrap();
        assert!(set_aside(&ctl, "short", 0).is_err());
        let to = set_aside(&ctl, ID, 0).unwrap();
        assert!(to.ends_with(format!("ctl.discarded-19700101T000000Z-{ID}")));
        assert!(!ctl.exists() && to.join("start.yaml").exists());
        assert_eq!(
            aside_of(&ctl, ID).as_deref(),
            Some(format!("ctl.discarded-19700101T000000Z-{ID}").as_str())
        );
        // Another call of the same reset: the directory with the id counts, also beside a
        // new ctl/.
        std::fs::create_dir_all(&ctl).unwrap();
        assert_eq!(set_aside(&ctl, ID, 5).unwrap(), to);
        assert!(ctl.exists());
        // Another id: ctl/ goes under its own name.
        let other = "0123012301230123012301230123ffff";
        let to2 = set_aside(&ctl, other, 5).unwrap();
        assert!(to2.ends_with(format!("ctl.discarded-19700101T000005Z-{other}")));
        let (discarded, unused) = set_aside_names(&ctl);
        assert_eq!(discarded.len(), 2);
        assert!(unused.is_empty());
        assert!(valid_id(&new_id().unwrap()));
        assert!(!valid_id("UPPER123") && !valid_id("short"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn abort_puts_the_set_aside_directory_back_and_a_newer_one_aside() {
        let d = dir("back");
        let ctl = d.join("ctl");
        std::fs::write(ctl.join("start.yaml"), "old").unwrap();
        assert_eq!(put_back(&ctl, ID, 0).unwrap(), None);
        set_aside(&ctl, ID, 0).unwrap();
        // PID 1 made a new ctl/.
        std::fs::create_dir_all(&ctl).unwrap();
        std::fs::write(ctl.join("new"), "x").unwrap();
        let p = put_back(&ctl, ID, 10).unwrap().unwrap();
        assert_eq!(
            p.unused.as_deref(),
            Some(format!("ctl.unused-19700101T000010Z-{ID}").as_str())
        );
        assert_eq!(
            std::fs::read_to_string(ctl.join("start.yaml")).unwrap(),
            "old"
        );
        assert!(d.join(p.unused.unwrap()).join("new").exists());
        assert!(aside_of(&ctl, ID).is_none());
        // Done: a repetition finds nothing set aside under the id.
        assert_eq!(put_back(&ctl, ID, 10).unwrap(), None);
        // A second unused name in the same second gets a counter.
        set_aside(&ctl, ID, 0).unwrap();
        std::fs::create_dir_all(&ctl).unwrap();
        let p = put_back(&ctl, ID, 10).unwrap().unwrap();
        assert_eq!(
            p.unused.as_deref(),
            Some(format!("ctl.unused-19700101T000010Z-{ID}-2").as_str())
        );
        // The second step never replaces a ctl/ made in between.
        set_aside(&ctl, ID, 0).unwrap();
        let aside = d.join(aside_of(&ctl, ID).unwrap());
        std::fs::create_dir_all(&ctl).unwrap();
        assert!(rename_noreplace(&aside, &ctl).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_lock_is_taken_once() {
        let d = dir("lock");
        let p = d.join("reset.lock");
        let a = take_lock(&p).unwrap();
        assert!(a.is_some());
        assert!(take_lock(&p).unwrap().is_none());
        drop(a);
        assert!(take_lock(&p).unwrap().is_some());
        let _ = std::fs::remove_dir_all(&d);
    }
}

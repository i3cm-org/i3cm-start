//! `reset-state`: the pieces the controller and the `exec` side share. The steps carry an id
//! that binds the checked `ctl/` (through `ctl/reset.id`) to the entry `reset` at the proxy.
//!
//! - R1, the controller (`step: prepare`): checks the named case, writes `ctl/reset.id` and
//!   rests under the id.
//! - R2, the `exec` side: `POST /admin/reset-state {id}`; the proxy checks the data volumes
//!   and records the reset with a snapshot.
//! - R3, the `exec` side as user 0: renames `ctl/` to `ctl.discarded-<time>[-n]`, only if
//!   `ctl/reset.id` carries the id.
//! - R4, the controller (`step: commit`): ends with 0, writing nothing, if the proxy says not
//!   ready and it rests under the id; a controller that does not know the id answers "done".
//! - R5, PID 1: creates `ctl/` and starts the controller again at once.
//! - R6, the `exec` side: `POST /admin/reset-done {id}`.

use crate::stop::Stop;
use std::path::{Path, PathBuf};

/// The file in `ctl/` that names the id of a begun reset.
pub const ID_FILE: &str = "reset.id";

/// How long a reset rests before the proxy recorded it (R2), in seconds.
pub const PENDING_SECONDS: i64 = 600;

/// The form of an id: exactly 32 lowercase hex digits (the proxy checks the same).
pub fn valid_id(id: &str) -> bool {
    policy::names::is_lower_hex(id, 32)
}

/// A new id: 32 hex digits.
pub fn new_id() -> Result<String, Stop> {
    crate::files::random_hex(32).map_err(|e| Stop::failed("reset.id", format!("no random id: {e}")))
}

/// The id `ctl/reset.id` carries, if any.
pub fn read_id(ctl: &Path) -> Option<String> {
    std::fs::read_to_string(ctl.join(ID_FILE))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| valid_id(s))
}

/// The name of the set-aside directory: `ctl.discarded-<UTC time>`, with `-2`, `-3` … when
/// the name exists.
pub fn aside_path(state: &Path, now: i64) -> PathBuf {
    let base = format!("ctl.discarded-{}", crate::backup::stamp(now));
    let mut p = state.join(&base);
    let mut n = 2;
    while std::fs::symlink_metadata(&p).is_ok() {
        p = state.join(format!("{base}-{n}"));
        n += 1;
    }
    p
}

/// R3: renames `ctl/` beside itself if it carries the id of this reset, and returns the
/// set-aside directory. When `ctl/` does not carry the id, a directory set aside under this id
/// by another call of the same reset counts; otherwise nothing was set aside, and that is an
/// error (`ctl/` is not the checked directory).
pub fn set_aside(ctl: &Path, id: &str, now: i64) -> std::io::Result<PathBuf> {
    let state = ctl.parent().unwrap_or_else(|| Path::new("/"));
    if read_id(ctl).as_deref() == Some(id) {
        let to = aside_path(state, now);
        std::fs::rename(ctl, &to)?;
        return Ok(to);
    }
    match aside_of(ctl, id) {
        Some(name) => Ok(state.join(name)),
        None => Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!(
                "{} does not carry the id {id}, and no directory is set aside under it",
                ctl.display()
            ),
        )),
    }
}

/// The set-aside directory of the reset with this id, beside `ctl/` (the newest one).
pub fn aside_of(ctl: &Path, id: &str) -> Option<String> {
    let state = ctl.parent()?;
    let mut found: Vec<String> = std::fs::read_dir(state)
        .ok()?
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .filter(|n| n.starts_with("ctl.discarded-"))
        .filter(|n| read_id(&state.join(n)).as_deref() == Some(id))
        .collect();
    found.sort();
    found.pop()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctl_is_set_aside_only_with_its_id() {
        let dir = std::env::temp_dir().join(format!("i3cm-reset-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ctl = dir.join("ctl");
        std::fs::create_dir_all(&ctl).unwrap();
        assert!(set_aside(&ctl, "abcdef12abcdef12abcdef12abcdef12", 0).is_err());
        std::fs::write(ctl.join(ID_FILE), "0123012301230123012301230123ffff").unwrap();
        assert!(set_aside(&ctl, "abcdef12abcdef12abcdef12abcdef12", 0).is_err());
        std::fs::write(ctl.join(ID_FILE), "abcdef12abcdef12abcdef12abcdef12\n").unwrap();
        let to = set_aside(&ctl, "abcdef12abcdef12abcdef12abcdef12", 0).unwrap();
        assert!(to.ends_with("ctl.discarded-19700101T000000Z"));
        assert!(!ctl.exists());
        assert_eq!(
            aside_of(&ctl, "abcdef12abcdef12abcdef12abcdef12").as_deref(),
            Some("ctl.discarded-19700101T000000Z")
        );
        // Another call of the same reset: the directory set aside counts.
        assert_eq!(
            set_aside(&ctl, "abcdef12abcdef12abcdef12abcdef12", 5).unwrap(),
            to
        );
        // The same second again: a counter.
        std::fs::create_dir_all(&ctl).unwrap();
        std::fs::write(ctl.join(ID_FILE), "abcdef12abcdef12abcdef12abcdef12").unwrap();
        let to = set_aside(&ctl, "abcdef12abcdef12abcdef12abcdef12", 0).unwrap();
        assert!(to.ends_with("ctl.discarded-19700101T000000Z-2"), "{to:?}");
        assert!(valid_id(&new_id().unwrap()));
        assert!(!valid_id("UPPER123") && !valid_id("short"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

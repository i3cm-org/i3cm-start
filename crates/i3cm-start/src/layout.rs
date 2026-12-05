//! Paths, owners and modes inside the container, and how PID 1 prepares them.
//!
//! PID 1 creates what is missing and checks what is there; it never changes owner or mode
//! of something it finds (`state.bad_permissions`).

use std::fs;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// User of the controller.
pub const CONTROLLER_UID: u32 = proxyd::CONTROLLER_UID;
/// Group of the controller: the group of `proxy.sock`.
// ASSUMPTION: the controller's group has the same number as its user.
pub const CONTROLLER_GID: u32 = 10001;
/// Where the runtime socket is mounted.
pub const RUNTIME_SOCKET: &str = "/run/i3cm/runtime.sock";

/// The places PID 1 and its children use.
#[derive(Debug, Clone)]
pub struct Layout {
    /// Root of the state volume.
    pub state_root: PathBuf,
    /// The controller's state.
    pub ctl: PathBuf,
    /// The proxy's state.
    pub proxy: PathBuf,
    /// Sockets and the settings file of the proxy (tmpfs).
    pub run_dir: PathBuf,
    /// The settings file of the proxy.
    pub settings: PathBuf,
    /// Trust anchors built into the image.
    pub trust_dir: PathBuf,
    /// Where the runtime socket is looked for, in this order.
    pub runtime_sockets: Vec<PathBuf>,
    /// Whether the state root must be a mount of its own (a volume).
    pub require_volume: bool,
}

impl Layout {
    /// The layout in the container.
    pub fn container() -> Layout {
        Layout {
            state_root: "/var/lib/i3cm-start".into(),
            ctl: "/var/lib/i3cm-start/ctl".into(),
            proxy: "/var/lib/i3cm-start/proxy".into(),
            run_dir: "/run/i3cm".into(),
            settings: proxyd::settings::SETTINGS_PATH.into(),
            trust_dir: "/i3cm/trust".into(),
            runtime_sockets: vec![RUNTIME_SOCKET.into()],
            require_volume: true,
        }
    }

    /// The same layout below `base` (for tests).
    pub fn below(base: &Path) -> Layout {
        let root = base.join("state");
        let run = base.join("run");
        Layout {
            ctl: root.join("ctl"),
            proxy: root.join("proxy"),
            state_root: root,
            settings: run.join("proxyd.json"),
            run_dir: run.clone(),
            trust_dir: base.join("trust"),
            runtime_sockets: vec![run.join("runtime.sock")],
            require_volume: false,
        }
    }
}

/// Why PID 1 cannot go on; it waits and checks again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Halt {
    /// Code.
    pub code: &'static str,
    /// What was found.
    pub detail: String,
    /// The next step for a person.
    pub next: &'static str,
}

fn halt<T>(code: &'static str, detail: String, next: &'static str) -> Result<T, Halt> {
    Err(Halt { code, detail, next })
}

/// Owner and mode a directory must have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirRule {
    /// Path.
    pub path: PathBuf,
    /// Owner.
    pub uid: u32,
    /// Group the directory gets when PID 1 creates it.
    pub gid: u32,
    /// Mode.
    pub mode: u32,
}

/// The directories in the order PID 1 prepares them; `root_uid` is the user of PID 1 (0 in
/// the container).
pub fn dir_rules(l: &Layout, root_uid: u32, controller: (u32, u32)) -> Vec<DirRule> {
    let r = |path: &Path, uid, gid, mode| DirRule {
        path: path.to_path_buf(),
        uid,
        gid,
        mode,
    };
    vec![
        r(&l.state_root, root_uid, root_uid, 0o755),
        r(&l.ctl, controller.0, controller.1, 0o700),
        r(&l.proxy, root_uid, root_uid, 0o700),
        r(&l.run_dir, root_uid, root_uid, 0o755),
    ]
}

fn bad_permissions<T>(path: &Path, what: String) -> Result<T, Halt> {
    halt(
        "state.bad_permissions",
        format!("{}: {what}", path.display()),
        "restore owner and mode as documented; i3cm-start does not change them",
    )
}

/// Checks owner and mode of an existing directory; `Ok(false)` if it is missing.
pub fn check_dir(rule: &DirRule) -> Result<bool, Halt> {
    let m = match fs::symlink_metadata(&rule.path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return bad_permissions(&rule.path, e.to_string()),
    };
    if !m.file_type().is_dir() {
        return bad_permissions(&rule.path, "not a directory".into());
    }
    let mode = m.mode() & 0o7777;
    if m.uid() != rule.uid || mode != rule.mode {
        return bad_permissions(
            &rule.path,
            format!(
                "owner {} mode {mode:o}, expected owner {} mode {:o}",
                m.uid(),
                rule.uid,
                rule.mode
            ),
        );
    }
    Ok(true)
}

fn create_dir(rule: &DirRule, euid: u32) -> std::io::Result<()> {
    if rule.uid == euid {
        fs::DirBuilder::new().mode(rule.mode).create(&rule.path)?;
        // The umask may have taken bits away.
        return fs::set_permissions(&rule.path, fs::Permissions::from_mode(rule.mode));
    }
    create_dir_as(rule)
}

/// Creates a directory owned by another user without `CAP_CHOWN` (the container has only
/// `SETUID` and `SETGID`): the parent is opened for a moment (mode 1733), a child process
/// takes the user and creates the directory, then the parent gets its mode back. Nothing
/// else runs in the container at this point.
fn create_dir_as(rule: &DirRule) -> std::io::Result<()> {
    use std::os::unix::process::CommandExt;
    let parent = rule
        .path
        .parent()
        .ok_or_else(|| std::io::Error::other("no parent"))?;
    let before = fs::metadata(parent)?.mode() & 0o7777;
    fs::set_permissions(parent, fs::Permissions::from_mode(0o1733))?;
    let (uid, gid, mode) = (rule.uid, rule.gid, rule.mode);
    let path = std::ffi::CString::new(rule.path.as_os_str().as_encoded_bytes())
        .map_err(std::io::Error::other)?;
    let mut c = std::process::Command::new("/proc/self/exe");
    c.arg0("i3cm-start").arg("version");
    // SAFETY: only async-signal-safe calls between fork and exec; the path was prepared
    // before the fork.
    unsafe {
        c.pre_exec(move || {
            crate::sys::set_identity(uid, gid, &[])?;
            if libc::mkdir(path.as_ptr(), mode as libc::mode_t) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::chmod(path.as_ptr(), mode as libc::mode_t) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            // Nothing left to do: end here instead of running the program.
            libc::_exit(0)
        });
    }
    let r = c.stdout(std::process::Stdio::null()).status();
    let restore = fs::set_permissions(parent, fs::Permissions::from_mode(before));
    let status = r?;
    restore?;
    if !status.success() {
        return Err(std::io::Error::other(format!(
            "creating as user {uid} failed ({status})"
        )));
    }
    Ok(())
}

/// Creates missing directories and checks all of them.
pub fn prepare_dirs(l: &Layout, root_uid: u32, controller: (u32, u32)) -> Result<(), Halt> {
    if l.require_volume {
        check_volume(&l.state_root)?;
    }
    for rule in dir_rules(l, root_uid, controller) {
        if !check_dir(&rule)? {
            if let Err(e) = create_dir(&rule, crate::sys::euid()) {
                return halt(
                    "state.bad_permissions",
                    format!("cannot create {}: {e}", rule.path.display()),
                    "mount a writable volume at /var/lib/i3cm-start and a tmpfs at /run",
                );
            }
            check_dir(&rule)?;
        }
    }
    Ok(())
}

/// The state root must be a mount of its own: without a volume the state would live in the
/// container and be lost with it.
// ASSUMPTION: checked by comparing the device with that of the parent directory; the code
// `state.no_volume` is new.
pub fn check_volume(root: &Path) -> Result<(), Halt> {
    let next = "start the container with -v i3cm-start-state:/var/lib/i3cm-start";
    let dev = |p: &Path| fs::metadata(p).map(|m| m.dev());
    let parent = root.parent().unwrap_or(Path::new("/"));
    match (dev(root), dev(parent)) {
        (Ok(a), Ok(b)) if a != b => Ok(()),
        (Ok(_), Ok(_)) => halt(
            "state.no_volume",
            format!("{} is not a volume", root.display()),
            next,
        ),
        (Err(e), _) | (_, Err(e)) => {
            halt("state.no_volume", format!("{}: {e}", root.display()), next)
        }
    }
}

/// Finds the runtime socket: the first candidate that is a socket.
// ASSUMPTION: the code `runtime.socket_missing` is new.
pub fn find_runtime_socket(candidates: &[PathBuf]) -> Result<PathBuf, Halt> {
    let mut found = Vec::new();
    for c in candidates {
        match fs::metadata(c) {
            Ok(m) if m.file_type().is_socket() => return Ok(c.clone()),
            Ok(m) if m.is_dir() => found.push(format!(
                "{} is a directory (the host path given to -v did not exist)",
                c.display()
            )),
            Ok(_) => found.push(format!("{} is not a socket", c.display())),
            Err(_) => found.push(format!("{} is missing", c.display())),
        }
    }
    halt(
        "runtime.socket_missing",
        found.join("; "),
        "mount the socket of the runtime with -v <socket>:/run/i3cm/runtime.sock",
    )
}

/// Writes `bytes` to `path` under a temporary name with mode 0600, `fsync`, and renames it.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    fs::rename(&tmp, path)
}

#[cfg(test)]
pub(crate) fn temp_dir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "i3cm-start-test-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = fs::remove_dir_all(&d);
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&d)
        .unwrap();
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn me() -> (u32, u32) {
        let u = crate::sys::euid();
        (u, u)
    }

    #[test]
    fn missing_directories_are_created_and_existing_ones_checked() {
        let base = temp_dir("dirs");
        let l = Layout::below(&base);
        fs::DirBuilder::new()
            .mode(0o755)
            .create(&l.state_root)
            .unwrap();
        prepare_dirs(&l, me().0, me()).unwrap();
        for r in dir_rules(&l, me().0, me()) {
            assert!(check_dir(&r).unwrap(), "{}", r.path.display());
        }
        // A second run finds everything in order.
        prepare_dirs(&l, me().0, me()).unwrap();
        // A deviation stops and is not repaired.
        fs::set_permissions(&l.proxy, fs::Permissions::from_mode(0o755)).unwrap();
        let h = prepare_dirs(&l, me().0, me()).unwrap_err();
        assert_eq!(h.code, "state.bad_permissions");
        assert_eq!(fs::metadata(&l.proxy).unwrap().mode() & 0o777, 0o755);
        // A file where a directory belongs.
        fs::remove_dir(&l.proxy).unwrap();
        fs::write(&l.proxy, b"x").unwrap();
        assert_eq!(
            prepare_dirs(&l, me().0, me()).unwrap_err().code,
            "state.bad_permissions"
        );
        // Wrong owner.
        let r = DirRule {
            path: l.ctl.clone(),
            uid: me().0 + 1,
            gid: 0,
            mode: 0o700,
        };
        assert_eq!(check_dir(&r).unwrap_err().code, "state.bad_permissions");
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_state_root_without_volume_stops() {
        let base = temp_dir("vol");
        assert_eq!(check_volume(&base).unwrap_err().code, "state.no_volume");
        assert_eq!(
            check_volume(&base.join("missing")).unwrap_err().code,
            "state.no_volume"
        );
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn the_runtime_socket_is_found_only_as_a_socket() {
        let base = temp_dir("sock");
        let missing = base.join("missing.sock");
        let dir = base.join("dir.sock");
        let file = base.join("file.sock");
        let sock = base.join("runtime.sock");
        fs::create_dir(&dir).unwrap();
        fs::write(&file, b"").unwrap();
        let h = find_runtime_socket(&[missing.clone(), dir.clone(), file.clone()]).unwrap_err();
        assert_eq!(h.code, "runtime.socket_missing");
        assert!(h.detail.contains("is a directory") && h.detail.contains("is missing"));
        let _l = UnixListener::bind(&sock).unwrap();
        assert_eq!(
            find_runtime_socket(&[missing, dir, file, sock.clone()]).unwrap(),
            sock
        );
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn private_files_have_mode_0600() {
        let base = temp_dir("write");
        let p = base.join("proxyd.json");
        write_private(&p, b"{}").unwrap();
        write_private(&p, b"{\"a\":1}").unwrap();
        assert_eq!(fs::metadata(&p).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::read(&p).unwrap(), b"{\"a\":1}");
        assert!(!p.with_extension("tmp").exists());
        fs::remove_dir_all(&base).unwrap();
    }
}

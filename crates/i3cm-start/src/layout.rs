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
    /// The controller's directory for its command socket (below `run_dir`).
    pub run_ctl: PathBuf,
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
            run_ctl: controld::config::Paths::container().ctl_socket_dir(),
            settings: proxyd::settings::SETTINGS_PATH.into(),
            trust_dir: "/i3cm/trust".into(),
            runtime_sockets: RUNTIME_SOCKETS.iter().map(PathBuf::from).collect(),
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
            run_ctl: run.join(controld::config::CTL_SOCKET_DIR),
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
        r(&l.run_ctl, controller.0, controller.1, 0o700),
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

/// Mode of the state root while a directory is created there for another user.
pub const OPEN_MODE: u32 = 0o1733;

fn create_dir(rule: &DirRule, euid: u32, parent_mode: u32, exclusive: bool) -> std::io::Result<()> {
    if rule.uid == euid {
        fs::DirBuilder::new().mode(rule.mode).create(&rule.path)?;
        // The umask may have taken bits away.
        return fs::set_permissions(&rule.path, fs::Permissions::from_mode(rule.mode));
    }
    create_dir_as(rule, parent_mode, exclusive)
}

/// What a parent left open for a moment must hold before it gets its fixed mode back: the
/// new directory (no link) with its owner and mode, and with `exclusive` nothing else.
pub fn check_created(rule: &DirRule, exclusive: bool) -> std::io::Result<()> {
    let m = fs::symlink_metadata(&rule.path)?;
    if !m.file_type().is_dir() || m.uid() != rule.uid || m.mode() & 0o7777 != rule.mode {
        return Err(std::io::Error::other(format!(
            "{} is not a directory of user {} with mode {:o}",
            rule.path.display(),
            rule.uid,
            rule.mode
        )));
    }
    if exclusive {
        let parent = rule.path.parent().unwrap_or(Path::new("/"));
        for e in fs::read_dir(parent)? {
            let e = e?;
            if Some(e.file_name().as_os_str()) != rule.path.file_name() {
                return Err(std::io::Error::other(format!(
                    "{} appeared in {} while it was open",
                    e.file_name().to_string_lossy(),
                    parent.display()
                )));
            }
        }
    }
    Ok(())
}

/// Creates a directory owned by another user without `CAP_CHOWN` (the container has only
/// `SETUID` and `SETGID`). Needed only when the image's directories did not reach the
/// volume (a bind mount instead of a named volume): the parent is opened for a moment
/// (mode 1733), a child process takes the user and creates the directory, then the parent
/// gets its fixed mode `parent_mode` back. Nothing else runs in the container at this point;
/// a parent left at 1733 by a crash is recognised and repaired by the next start.
fn create_dir_as(rule: &DirRule, parent_mode: u32, exclusive: bool) -> std::io::Result<()> {
    let parent = rule
        .path
        .parent()
        .ok_or_else(|| std::io::Error::other("no parent"))?;
    let path = std::ffi::CString::new(rule.path.as_os_str().as_encoded_bytes())
        .map_err(std::io::Error::other)?;
    let (uid, gid, mode) = (rule.uid, rule.gid, rule.mode as libc::mode_t);
    fs::set_permissions(parent, fs::Permissions::from_mode(OPEN_MODE))?;
    // SAFETY: the child runs only async-signal-safe calls on data prepared before the fork,
    // then `_exit`.
    let child = unsafe { libc::fork() };
    if child == 0 {
        unsafe {
            let ok = crate::sys::set_identity(uid, gid, &[]).is_ok()
                && libc::mkdir(path.as_ptr(), mode) == 0
                && libc::chmod(path.as_ptr(), mode) == 0;
            libc::_exit(if ok { 0 } else { 1 });
        }
    }
    let mut status = 0;
    let waited = if child > 0 {
        // SAFETY: waits for this one child.
        unsafe { libc::waitpid(child, &mut status, 0) }
    } else {
        -1
    };
    let helper_ok =
        child > 0 && waited == child && libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
    // Checked before the parent is closed again.
    let checked = if helper_ok {
        check_created(rule, exclusive)
    } else {
        Ok(())
    };
    let restore = fs::set_permissions(parent, fs::Permissions::from_mode(parent_mode));
    if child < 0 || waited != child {
        return Err(std::io::Error::other("cannot start the helper process"));
    }
    restore?;
    if !helper_ok {
        return Err(std::io::Error::other(format!(
            "creating it as user {uid} failed"
        )));
    }
    checked
}

/// Creates missing directories and checks all of them. Returns notes for the log.
pub fn prepare_dirs(
    l: &Layout,
    root_uid: u32,
    controller: (u32, u32),
) -> Result<Vec<String>, Halt> {
    let mut notes = Vec::new();
    if l.require_volume {
        check_volume(&l.state_root, &read_mountinfo())?;
    }
    let rules = dir_rules(l, root_uid, controller);
    let root_mode = rules[0].mode;
    // A crash while a directory was created for another user leaves the root of the volume
    // at 1733: our own state, so it is put back. (`/run` is a tmpfs and empty after every
    // start; the rule is for the volume only.)
    if let Ok(m) = fs::symlink_metadata(&l.state_root) {
        if m.is_dir() && m.uid() == root_uid && m.mode() & 0o7777 == OPEN_MODE {
            fs::set_permissions(&l.state_root, fs::Permissions::from_mode(root_mode)).map_err(
                |e| Halt {
                    code: "state.bad_permissions",
                    detail: format!("{}: {e}", l.state_root.display()),
                    next: "restore owner and mode as documented",
                },
            )?;
            notes.push(format!(
                "{} was left at mode 1733 by an interrupted start; set back to {root_mode:o}",
                l.state_root.display()
            ));
        }
    }
    for rule in &rules {
        // The parent gets its fixed mode back after a directory was created for another
        // user in it.
        let parent_mode = rules
            .iter()
            .find(|p| Some(p.path.as_path()) == rule.path.parent())
            .map_or(0o755, |p| p.mode);
        // The image carries `ctl/` for its copy into a fresh named volume. Should a runtime
        // copy it without its owner, an empty directory owned by PID 1 is left there: that
        // one is taken away and created again for its owner.
        // ASSUMPTION: only an empty directory with the right mode and PID 1 as owner.
        if rule.uid != root_uid && empty_dir_of(&rule.path, root_uid, rule.mode) {
            let _ = fs::remove_dir(&rule.path);
            notes.push(format!(
                "{} came without its owner; created again",
                rule.path.display()
            ));
        }
        if !check_dir(rule)? {
            // Below the run directory nothing but the new directory may stand when its parent
            // was open: every hand-over of PID 1 is written there afterwards.
            let exclusive = rule.path.parent() == Some(l.run_dir.as_path());
            if let Err(e) = create_dir(rule, crate::sys::euid(), parent_mode, exclusive) {
                return halt(
                    "state.bad_permissions",
                    format!("cannot create {}: {e}", rule.path.display()),
                    "mount a writable volume at /var/lib/i3cm-start and a tmpfs at /run",
                );
            }
            check_dir(rule)?;
        }
    }
    Ok(notes)
}

fn empty_dir_of(path: &Path, uid: u32, mode: u32) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|m| m.file_type().is_dir() && m.uid() == uid && m.mode() & 0o7777 == mode)
        && fs::read_dir(path).is_ok_and(|mut d| d.next().is_none())
}

/// `/proc/self/mountinfo`, or empty.
pub fn read_mountinfo() -> String {
    fs::read_to_string("/proc/self/mountinfo").unwrap_or_default()
}

fn unescape_mount(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            out.push(((b[i + 1] - b'0') << 6) | ((b[i + 2] - b'0') << 3) | (b[i + 3] - b'0'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// One line of `mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    /// Mount point.
    pub point: String,
    /// Mount options (`ro`, `rw`, …).
    pub options: String,
    /// File system type.
    pub fstype: String,
}

/// The mounts listed in a `mountinfo` text, in order.
pub fn mounts(mountinfo: &str) -> Vec<Mount> {
    mountinfo
        .lines()
        .filter_map(|l| {
            let (head, tail) = l.split_once(" - ")?;
            let f: Vec<&str> = head.split(' ').collect();
            Some(Mount {
                point: unescape_mount(f.get(4)?),
                options: f.get(5)?.to_string(),
                fstype: tail.split(' ').next()?.to_string(),
            })
        })
        .collect()
}

/// The state root must be a mount of its own: without a volume the state would live in the
/// container and be lost with it.
// ASSUMPTION: checked against the mount points in `/proc/self/mountinfo`; the code
// `state.no_volume` is new.
pub fn check_volume(root: &Path, mountinfo: &str) -> Result<(), Halt> {
    let want = root.to_string_lossy();
    let next = "create the volume with volume create --label i3cm.start=<instance> i3cm-start-state and mount it with -v i3cm-start-state:/var/lib/i3cm-start";
    match mounts(mountinfo)
        .into_iter()
        .rev()
        .find(|m| m.point == want)
    {
        // A tmpfs would lose the state when the container stops.
        Some(m) if m.fstype == "tmpfs" || m.fstype == "ramfs" => halt(
            "state.no_volume",
            format!("{} is a {}, not a volume", root.display(), m.fstype),
            next,
        ),
        Some(_) => Ok(()),
        None => halt(
            "state.no_volume",
            format!("{} is not a volume", root.display()),
            next,
        ),
    }
}

/// The paths where the runtime socket may be mounted, in the order they are searched.
pub const RUNTIME_SOCKETS: [&str; 3] = [RUNTIME_SOCKET, "/run/podman.sock", "/run/docker.sock"];

/// Finds the runtime socket: exactly one of the candidates must be a socket.
pub fn find_runtime_socket(candidates: &[PathBuf]) -> Result<PathBuf, Halt> {
    let mut sockets = Vec::new();
    let mut notes = Vec::new();
    for c in candidates {
        match fs::metadata(c) {
            Ok(m) if m.file_type().is_socket() => sockets.push(c.clone()),
            Ok(m) if m.is_dir() => notes.push(format!(
                "{} is a directory (the host path given to -v did not exist)",
                c.display()
            )),
            Ok(_) => notes.push(format!("{} is not a socket", c.display())),
            Err(_) => {}
        }
    }
    match sockets.len() {
        1 => Ok(sockets.remove(0)),
        0 => {
            let searched: Vec<String> =
                candidates.iter().map(|c| c.display().to_string()).collect();
            let mut detail = format!("no runtime socket at {}", searched.join(", "));
            if !notes.is_empty() {
                detail = format!("{detail}; {}", notes.join("; "));
            }
            halt(
                "runtime.socket_missing",
                detail,
                "mount the socket of the runtime with -v <socket>:/run/i3cm/runtime.sock",
            )
        }
        _ => {
            let found: Vec<String> = sockets.iter().map(|c| c.display().to_string()).collect();
            halt(
                "start.socket_ambiguous",
                format!("more than one runtime socket: {}", found.join(", ")),
                "mount exactly one runtime socket",
            )
        }
    }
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
    let d = std::path::Path::new("/tmp").join(format!(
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
    fn the_controller_can_bind_its_command_socket() {
        // The rules in the container: the directory the controller binds its socket in is
        // its own, and every directory above it lets it pass.
        let l = Layout::container();
        let paths = controld::config::Paths::container();
        assert_eq!(paths.run, l.run_dir);
        let sock = paths.ctl_socket();
        let rules = dir_rules(&l, 0, (CONTROLLER_UID, CONTROLLER_GID));
        let dir = rules
            .iter()
            .find(|r| Some(r.path.as_path()) == sock.parent())
            .expect("a rule for the directory of the command socket");
        assert_eq!((dir.uid, dir.gid), (CONTROLLER_UID, CONTROLLER_GID));
        assert_eq!(dir.mode & 0o300, 0o300, "the owner can write and pass");
        assert_eq!(dir.mode & 0o077, 0, "nobody else gets in");
        let mut up = dir.path.parent();
        while let Some(p) = up {
            if let Some(r) = rules.iter().find(|r| r.path == p) {
                assert!(
                    r.uid == CONTROLLER_UID || r.mode & 0o001 != 0,
                    "{} must let the controller pass",
                    p.display()
                );
                // `/run/i3cm` itself stays closed for writing by anyone but PID 1.
                assert_eq!(r.mode & 0o022, 0, "{}", p.display());
            }
            up = p.parent();
        }
        assert_eq!(
            crate::commands::ctl_socket(),
            sock,
            "the exec side calls the same path"
        );
        // And in a directory tree prepared by the same rules, a bind works.
        let base = temp_dir("ctlsock");
        let l = Layout::below(&base);
        fs::DirBuilder::new()
            .mode(0o755)
            .create(&l.state_root)
            .unwrap();
        fs::DirBuilder::new()
            .mode(0o755)
            .create(&l.run_dir)
            .unwrap();
        prepare_dirs(&l, me().0, me()).unwrap();
        let paths = controld::config::Paths {
            run: l.run_dir.clone(),
            state: l.state_root.clone(),
            trust: l.trust_dir.clone(),
        };
        assert_eq!(paths.ctl_socket_dir(), l.run_ctl);
        let _s = UnixListener::bind(paths.ctl_socket()).unwrap();
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_created_directory_is_checked_before_its_parent_closes() {
        let base = temp_dir("created");
        let dir = base.join("ctl");
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let rule = DirRule {
            path: dir.clone(),
            uid: me().0,
            gid: me().1,
            mode: 0o700,
        };
        check_created(&rule, true).unwrap();
        // Something else appeared beside it.
        fs::write(base.join("start-args.json"), b"{}").unwrap();
        assert!(check_created(&rule, true).is_err());
        check_created(&rule, false).unwrap();
        fs::remove_file(base.join("start-args.json")).unwrap();
        // A link in its place.
        fs::remove_dir(&dir).unwrap();
        std::os::unix::fs::symlink(&base, &dir).unwrap();
        assert!(check_created(&rule, true).is_err());
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn the_state_root_must_be_a_mount_point() {
        let info = "22 1 0:21 / / rw,relatime - overlay overlay rw\n\
                    40 22 0:45 / /var/lib/i3cm-start rw,nosuid - ext4 /dev/vda1 rw\n\
                    41 22 0:46 / /run rw - tmpfs tmpfs rw\n\
                    42 22 0:47 / /srv/with\\040space rw - ext4 /dev/vda2 rw\n";
        check_volume(Path::new("/var/lib/i3cm-start"), info).unwrap();
        check_volume(Path::new("/srv/with space"), info).unwrap();
        for p in ["/var/lib", "/var/lib/i3cm-start/ctl", "/var/lib/i3cm"] {
            assert_eq!(
                check_volume(Path::new(p), info).unwrap_err().code,
                "state.no_volume",
                "{p}"
            );
        }
        assert!(check_volume(Path::new("/var/lib/i3cm-start"), "").is_err());
        let tmp = "40 22 0:45 / /var/lib/i3cm-start rw - tmpfs tmpfs rw\n";
        assert_eq!(
            check_volume(Path::new("/var/lib/i3cm-start"), tmp)
                .unwrap_err()
                .code,
            "state.no_volume"
        );
        // This process: `/` is always a mount point, a fresh directory never.
        check_volume(Path::new("/"), &read_mountinfo()).unwrap();
        let base = temp_dir("vol");
        assert!(check_volume(&base, &read_mountinfo()).is_err());
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_root_left_open_by_a_crash_is_repaired() {
        let base = temp_dir("open");
        let l = Layout::below(&base);
        fs::DirBuilder::new()
            .mode(0o755)
            .create(&l.state_root)
            .unwrap();
        fs::set_permissions(&l.state_root, fs::Permissions::from_mode(OPEN_MODE)).unwrap();
        let notes = prepare_dirs(&l, me().0, me()).unwrap();
        assert_eq!(notes.len(), 1);
        assert_eq!(fs::metadata(&l.state_root).unwrap().mode() & 0o7777, 0o755);
        // Any other wrong mode is not ours to repair.
        fs::set_permissions(&l.state_root, fs::Permissions::from_mode(0o775)).unwrap();
        assert_eq!(
            prepare_dirs(&l, me().0, me()).unwrap_err().code,
            "state.bad_permissions"
        );
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn an_empty_controller_directory_without_its_owner_is_made_again() {
        if crate::sys::euid() == 0 {
            return;
        }
        let base = temp_dir("copyup");
        let l = Layout::below(&base);
        fs::DirBuilder::new()
            .mode(0o755)
            .create(&l.state_root)
            .unwrap();
        fs::DirBuilder::new().mode(0o700).create(&l.ctl).unwrap();
        // The controller here is another user, which a test cannot become: the empty
        // directory is taken away, creating it again fails, and the root is put back.
        let h = prepare_dirs(&l, me().0, (me().0 + 1, me().1 + 1)).unwrap_err();
        assert_eq!(h.code, "state.bad_permissions");
        assert!(!l.ctl.exists());
        assert_eq!(fs::metadata(&l.state_root).unwrap().mode() & 0o7777, 0o755);
        // A directory with content is never taken away.
        fs::DirBuilder::new().mode(0o700).create(&l.ctl).unwrap();
        fs::write(l.ctl.join("start.yaml"), b"x").unwrap();
        assert_eq!(
            prepare_dirs(&l, me().0, (me().0 + 1, me().1 + 1))
                .unwrap_err()
                .code,
            "state.bad_permissions"
        );
        assert!(l.ctl.join("start.yaml").exists());
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_failed_helper_puts_the_root_back() {
        // A user that cannot be taken without privileges: the helper fails, the root is
        // set back to its fixed mode.
        if crate::sys::euid() == 0 {
            return;
        }
        let base = temp_dir("helper");
        let l = Layout::below(&base);
        fs::DirBuilder::new()
            .mode(0o755)
            .create(&l.state_root)
            .unwrap();
        let rule = DirRule {
            path: l.ctl.clone(),
            uid: 10001,
            gid: 10001,
            mode: 0o700,
        };
        assert!(create_dir(&rule, crate::sys::euid(), 0o755, false).is_err());
        assert_eq!(fs::metadata(&l.state_root).unwrap().mode() & 0o7777, 0o755);
        assert!(!l.ctl.exists());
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
        assert!(h.detail.contains("is a directory") && h.detail.contains("no runtime socket"));
        let _l = UnixListener::bind(&sock).unwrap();
        assert_eq!(
            find_runtime_socket(&[missing, dir, file, sock.clone()]).unwrap(),
            sock
        );
        // Two sockets: ambiguous.
        let other = base.join("podman.sock");
        let _m = UnixListener::bind(&other).unwrap();
        assert_eq!(
            find_runtime_socket(&[sock, other]).unwrap_err().code,
            "start.socket_ambiguous"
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

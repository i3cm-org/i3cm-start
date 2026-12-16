//! Writing and reading the controller's state files: every file is written under a
//! temporary name, synced and renamed; reading is strict (unknown fields and an unknown
//! `format` stop the run with `state.unknown_format`, nothing is overwritten).

use crate::stop::Stop;
use serde::de::DeserializeOwned;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// Writes `bytes` to `path` with `mode`: temporary name in the same directory, `fsync`,
/// rename, `fsync` of the directory.
pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)?;
    let res = (|| {
        f.write_all(bytes)?;
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

/// A stop for a file that cannot be written.
pub fn write_failed(path: &Path, e: std::io::Error) -> Stop {
    Stop::halt(
        "state.bad_permissions",
        format!("cannot write {}: {e}", path.display()),
        "restore owner and mode of the state volume as documented",
    )
}

/// Writes a state file or stops.
pub fn write_state(path: &Path, bytes: &[u8], mode: u32) -> Result<(), Stop> {
    write_atomic(path, bytes, mode).map_err(|e| write_failed(path, e))
}

/// Reads a file; `None` when it does not exist. Any other error stops the run.
pub fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, Stop> {
    match std::fs::read(path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Stop::halt(
            "state.bad_permissions",
            format!("cannot read {}: {e}", path.display()),
            "restore owner and mode of the state volume as documented",
        )),
    }
}

/// The stop for an unreadable state file.
pub fn unknown_format(path: &Path, detail: impl std::fmt::Display) -> Stop {
    Stop::halt(
        "state.unknown_format",
        format!("{}: {detail}", path.display()),
        "use the image of i3cm-start that wrote this file",
    )
}

/// Reads a JSON state file strictly: `format` must be 1 and the structure (with
/// `deny_unknown_fields`) must match.
pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, Stop> {
    let Some(bytes) = read_optional(path)? else {
        return Ok(None);
    };
    parse_json(path, &bytes).map(Some)
}

/// Parses a JSON state file strictly.
pub fn parse_json<T: DeserializeOwned>(path: &Path, bytes: &[u8]) -> Result<T, Stop> {
    let v: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|e| unknown_format(path, e))?;
    match v.get("format").and_then(|f| f.as_u64()) {
        Some(1) => {}
        other => {
            return Err(unknown_format(
                path,
                format!("unknown format {:?}", other.map(|n| n.to_string())),
            ))
        }
    }
    trustcheck::strict::from_slice(bytes).map_err(|e| unknown_format(path, e))
}

/// Serializes a state file.
pub fn to_json<T: serde::Serialize>(v: &T) -> Vec<u8> {
    let mut b = serde_json::to_vec_pretty(v).expect("JSON");
    b.push(b'\n');
    b
}

/// Current time as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn format_time(t: i64) -> String {
    tuf::format_time(t)
}

/// 32 characters `[A-Za-z0-9]` from the kernel's random source.
pub fn random_alnum(n: usize) -> std::io::Result<String> {
    const SET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::with_capacity(n);
    let mut f = std::fs::File::open("/dev/urandom")?;
    let mut buf = [0u8; 64];
    while out.len() < n {
        std::io::Read::read_exact(&mut f, &mut buf)?;
        for b in buf {
            // Rejection sampling: 248 = 4 × 62, so every character is equally likely.
            if b < 248 && out.len() < n {
                out.push(SET[(b % 62) as usize] as char);
            }
        }
    }
    Ok(out)
}

/// `n` random lowercase hex digits.
pub fn random_hex(n: usize) -> std::io::Result<String> {
    let mut f = std::fs::File::open("/dev/urandom")?;
    let mut buf = vec![0u8; n.div_ceil(2)];
    std::io::Read::read_exact(&mut f, &mut buf)?;
    let mut s: String = buf.iter().map(|b| format!("{b:02x}")).collect();
    s.truncate(n);
    Ok(s)
}

/// SHA-256 as lowercase hex.
pub fn sha256_hex(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// Reads a file of `ctl/incoming/`, at most `max` bytes: only a regular file, never a link,
/// a FIFO or a device, and without hanging in `open` (checked before with `lstat`, opened
/// without following a link and without blocking, confirmed after with `fstat`).
pub fn read_regular(path: &std::path::Path, max: u64) -> std::io::Result<Vec<u8>> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let before = std::fs::symlink_metadata(path)?;
    if !before.file_type().is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let md = f.metadata()?;
    if !md.is_file() || md.ino() != before.ino() || md.dev() != before.dev() {
        return Err(std::io::Error::other(
            "not the regular file that was checked",
        ));
    }
    if md.len() > max {
        return Err(std::io::Error::other(format!("larger than {max} bytes")));
    }
    let mut out = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(f, max + 1), &mut out)?;
    if out.len() as u64 > max {
        return Err(std::io::Error::other(format!("larger than {max} bytes")));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[test]
    fn only_regular_files_are_read_and_never_a_fifo() {
        let dir =
            std::path::Path::new("/tmp").join(format!("controld-regular-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a"), b"abc").unwrap();
        assert_eq!(read_regular(&dir.join("a"), 3).unwrap(), b"abc");
        assert!(read_regular(&dir.join("a"), 2).is_err());
        std::os::unix::fs::symlink(dir.join("a"), dir.join("l")).unwrap();
        assert!(read_regular(&dir.join("l"), 10).is_err());
        let c = std::ffi::CString::new(dir.join("f").as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: mkfifo with a valid, NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let p = dir.join("f");
        std::thread::spawn(move || {
            let _ = tx.send(read_regular(&p, 10).is_err());
        });
        assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(5)), Ok(true));
        assert!(read_regular(&dir, 10).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[derive(Deserialize, Debug)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct F {
        format: u32,
        a: u32,
    }

    #[test]
    fn atomic_and_strict() {
        let d = crate::testutil::temp_dir("files");
        let p = d.join("x.json");
        write_atomic(&p, br#"{"format":1,"a":2}"#, 0o600).unwrap();
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let f: F = read_json(&p).unwrap().unwrap();
        assert_eq!(f.a, 2);
        write_atomic(&p, br#"{"format":2,"a":2}"#, 0o600).unwrap();
        assert_eq!(
            read_json::<F>(&p).unwrap_err().code(),
            "state.unknown_format"
        );
        write_atomic(&p, br#"{"format":1,"a":2,"b":3}"#, 0o600).unwrap();
        assert_eq!(
            read_json::<F>(&p).unwrap_err().code(),
            "state.unknown_format"
        );
        assert!(read_json::<F>(&d.join("none")).unwrap().is_none());
        // No temporary file is left behind.
        let left: Vec<_> = std::fs::read_dir(&d).unwrap().collect();
        assert_eq!(left.len(), 1);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn random_values() {
        let a = random_alnum(32).unwrap();
        assert_eq!(a.len(), 32);
        assert!(a.bytes().all(|c| c.is_ascii_alphanumeric()));
        assert_ne!(a, random_alnum(32).unwrap());
        let h = random_hex(8).unwrap();
        assert!(policy::names::is_lower_hex(&h, 8));
    }
}

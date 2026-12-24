//! The `exec` side of the commands that go to the admin socket of the proxy first
//! (`add-cert`, `confirm-cert`, `remove-cert`). The admin socket accepts only user 0, the
//! command socket only the controller's user; the command keeps user 0 and does every step
//! that belongs to the controller in a child that has taken the controller's user for good.
//! The child hands its answer back over a pipe.

use crate::cli::Command;
use crate::{exit, sys};
use controld::ctlsock::{Answer, CommandRequest};
use controld::hostcmd::Host;
use controld::http::{self, Endpoint, Request};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;
use std::time::Duration;

/// Whether `name` goes to the admin socket first.
pub fn is_admin(name: &str) -> bool {
    controld::commands::ADMIN.contains(&name)
}

/// The host of a real `exec` inside the container.
pub struct ExecHost {
    paths: controld::config::Paths,
}

impl ExecHost {
    /// The paths in the container.
    pub fn container() -> ExecHost {
        ExecHost {
            paths: controld::config::Paths::container(),
        }
    }

    /// Runs `f` in a child as the controller's user and returns what it wrote, as JSON.
    fn as_controller(&self, f: impl FnOnce() -> Value) -> Result<Value, String> {
        self.as_controller_fed(|_| f(), |_| Ok(())).map(|(v, _)| v)
    }

    /// Like [`ExecHost::as_controller`], with a pipe from this process to the child: `feed`
    /// writes into it here (as user 0), `f` reads from it in the child.
    fn as_controller_fed<T>(
        &self,
        f: impl FnOnce(&mut std::fs::File) -> Value,
        feed: impl FnOnce(&mut std::fs::File) -> Result<T, InputError>,
    ) -> Result<(Value, Result<T, InputError>), String> {
        let mut input = [0i32; 2];
        // SAFETY: pipe writes two descriptors into the array.
        if unsafe { libc::pipe(input.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let mut fds = [0i32; 2];
        // SAFETY: pipe writes two descriptors into the array.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        // SAFETY: the `exec` side runs a single thread; the child runs plain Rust and ends
        // with `_exit`.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        if pid == 0 {
            // SAFETY: the read end of the answer and the write end of the input are not used
            // in the child.
            unsafe {
                libc::close(fds[0]);
                libc::close(input[1]);
            }
            // SAFETY: the read end of the input belongs to the child from here on.
            let mut fed = unsafe { std::fs::File::from_raw_fd(input[0]) };
            let v = if sys::set_no_new_privs().is_ok()
                && sys::set_identity(
                    crate::layout::CONTROLLER_UID,
                    crate::layout::CONTROLLER_GID,
                    &[],
                )
                .is_ok()
            {
                f(&mut fed)
            } else {
                serde_json::to_value(Answer::fail(
                    exit::ERROR,
                    "ctl.unavailable",
                    "could not take the controller's user",
                    "run the command with exec as user 0",
                ))
                .expect("JSON")
            };
            // SAFETY: the write end belongs to the child from here on.
            let mut w = unsafe { std::fs::File::from_raw_fd(fds[1]) };
            let _ = w.write_all(&serde_json::to_vec(&v).unwrap_or_default());
            drop(w);
            // SAFETY: ends the child without running the parent's exit handlers.
            unsafe { libc::_exit(0) };
        }
        // SAFETY: the write end of the answer and the read end of the input are not used in
        // the parent.
        unsafe {
            libc::close(fds[1]);
            libc::close(input[0]);
        }
        // SAFETY: the write end of the input belongs to the parent from here on; it is
        // closed before the answer is read.
        let mut w = unsafe { std::fs::File::from_raw_fd(input[1]) };
        let fed = feed(&mut w);
        drop(w);
        // SAFETY: the read end belongs to the parent from here on.
        let mut r = unsafe { std::fs::File::from_raw_fd(fds[0]) };
        let mut buf = Vec::new();
        let read = r.read_to_end(&mut buf);
        let mut status = 0;
        // SAFETY: waits for the own child.
        unsafe { libc::waitpid(pid, &mut status, 0) };
        read.map_err(|e| e.to_string())?;
        let v =
            serde_json::from_slice(&buf).map_err(|e| format!("broken answer of the child: {e}"))?;
        Ok((v, fed))
    }
}

fn answer_of(v: Result<Value, String>) -> Answer {
    v.and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
        .unwrap_or_else(|e| {
            Answer::fail(
                exit::ERROR,
                "ctl.unavailable",
                format!("the controller does not answer: {e}"),
                "read the log of the container i3cm-start",
            )
        })
}

/// Copies `input` (at most `max` bytes) into `dir/name`, mode 0600, hashing it.
pub fn copy_limited(
    input: &mut dyn Read,
    dir: &std::path::Path,
    name: &str,
    max: u64,
) -> Result<String, String> {
    let name = controld::names::FileName::new(name).map_err(|e| e.detail().to_string())?;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let path = dir.join(name.as_str());
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let mut hash = Sha256::new();
    let mut total = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    let result = loop {
        let n = match input.read(&mut buf) {
            Ok(0) => break Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => break Err(format!("stdin: {e}")),
        };
        total += n as u64;
        if total > max {
            break Err(format!("stdin holds more than {max} bytes"));
        }
        hash.update(&buf[..n]);
        if let Err(e) = f.write_all(&buf[..n]) {
            break Err(format!("{}: {e}", path.display()));
        }
    };
    let result = result.and_then(|_| {
        if total == 0 {
            Err("stdin is empty".into())
        } else {
            f.sync_all().map_err(|e| format!("{}: {e}", path.display()))
        }
    });
    if let Err(e) = result {
        let _ = std::fs::remove_file(&path);
        return Err(e);
    }
    Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Why the input was not taken: the id for the person and the text.
#[derive(Debug, PartialEq, Eq)]
pub struct InputError {
    /// `input.too_large`, `input.empty` or `call.invalid`.
    pub id: &'static str,
    /// What went wrong.
    pub text: String,
}

/// Reads `input` (at most `max` bytes, not empty) into `out`, hashing it; the SHA-256. With
/// `keep` the bytes read stay with the caller.
pub fn feed_limited(
    input: &mut dyn Read,
    out: &mut dyn Write,
    max: u64,
    mut keep: Option<&mut Vec<u8>>,
) -> Result<String, InputError> {
    let bad = |id, text: String| Err(InputError { id, text });
    let mut hash = Sha256::new();
    let mut total = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match input.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return bad("call.invalid", format!("stdin: {e}")),
        };
        total += n as u64;
        if total > max {
            return bad(
                "input.too_large",
                format!("stdin holds more than {max} bytes"),
            );
        }
        hash.update(&buf[..n]);
        if let Some(k) = keep.as_deref_mut() {
            k.extend_from_slice(&buf[..n]);
        }
        if let Err(e) = out.write_all(&buf[..n]) {
            return bad("call.invalid", format!("the copy ended early: {e}"));
        }
    }
    if total == 0 {
        return bad("input.empty", "stdin is empty".into());
    }
    Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// A file name in `ctl/incoming/` for a hint like `root.json`.
pub fn incoming_name(hint: &str) -> String {
    let (stem, ext) = hint.rsplit_once('.').unwrap_or((hint, "bin"));
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    format!("{stem}-{}-{nanos}.{ext}", sys::pid())
}

impl Host for ExecHost {
    fn admin(&self, method: &str, path: &str, body: &[u8]) -> Result<(u16, Value), String> {
        let r = http::send(
            &Endpoint::Unix(self.paths.admin_socket()),
            &Request::new(method, path)
                .body(body)
                .timeout(Duration::from_secs(60)),
        )
        .map_err(|e| e.to_string())?;
        Ok((r.status, r.json().unwrap_or(Value::Null)))
    }

    fn controller(&self, req: &CommandRequest) -> Answer {
        let sock = self.paths.ctl_socket();
        let req = req.clone();
        // A line for the log only: the person waits for the answer of the command (the
        // controller may ask the proxy for it, at most 30 seconds).
        let limit = if req.is_step("log") { 40 } else { 900 };
        answer_of(self.as_controller(move || {
            let a = controld::ctlsock::call(&sock, &req, Duration::from_secs(limit))
                .unwrap_or_else(|e| {
                    Answer::fail(
                        exit::ERROR,
                        "ctl.unavailable",
                        format!("the controller does not answer: {e}"),
                        "read the log of the container i3cm-start",
                    )
                });
            serde_json::to_value(a).expect("JSON")
        }))
    }

    fn stdin_to_incoming(
        &self,
        hint: &str,
        max: u64,
        keep: Option<&mut Vec<u8>>,
    ) -> Result<(String, String), Box<Answer>> {
        let dir: PathBuf = self.paths.incoming();
        let name = incoming_name(hint);
        let n = name.clone();
        // This process (user 0) reads stdin and computes the checksum; the child writes the
        // file as the controller's user from what it is fed.
        let r = self.as_controller_fed(
            move |fed| match copy_limited(fed, &dir, &n, max) {
                Ok(sha) => serde_json::json!({ "sha256": sha }),
                Err(e) => serde_json::json!({ "error": e }),
            },
            |w| feed_limited(&mut std::io::stdin().lock(), w, max, keep),
        );
        let fail = |id: &str, e: &str| {
            // Whatever the child wrote is of no use.
            self.drop_incoming(&name);
            Box::new(Answer::fail(
                exit::USAGE,
                id,
                e,
                "hand the file over on stdin: exec -i … < file",
            ))
        };
        match r {
            // What stdin itself was comes first, then the child's own failure (it ends the
            // copy early).
            Ok((_, Err(e))) if e.id != "call.invalid" => Err(fail(e.id, &e.text)),
            Ok((v, _)) if v["error"].is_string() => Err(fail(
                "call.invalid",
                v["error"].as_str().unwrap_or_default(),
            )),
            Ok((_, Err(e))) => Err(fail(e.id, &e.text)),
            Ok((v, Ok(sha))) if v["sha256"].as_str() == Some(sha.as_str()) => Ok((name, sha)),
            Ok((v, Ok(_))) if v["sha256"].is_string() => Err(fail(
                "call.invalid",
                "the copy differs from what was read from stdin",
            )),
            Ok(_) => Err(fail("call.invalid", "stdin could not be read")),
            Err(e) => {
                self.drop_incoming(&name);
                Err(Box::new(answer_of(Err(e))))
            }
        }
    }

    fn drop_incoming(&self, name: &str) {
        let _ = self.as_controller(|| {
            controld::certs::discard_incoming(&self.paths, name);
            Value::Null
        });
    }

    fn set_aside_ctl(&self, id: &str) -> Result<String, String> {
        controld::reset::set_aside(&self.paths.ctl(), id, controld::config::system_now())
            .map(|p| p.display().to_string())
            .map_err(|e| e.to_string())
    }

    fn lock_reset(&self) -> Result<Option<Box<dyn std::any::Any>>, String> {
        controld::reset::take_lock(&self.paths.run.join("reset.lock"))
            .map(|l| l.map(|f| Box::new(f) as Box<dyn std::any::Any>))
            .map_err(|e| e.to_string())
    }

    fn put_back_ctl(&self, id: &str) -> Result<Option<controld::reset::PutBack>, String> {
        controld::reset::put_back(&self.paths.ctl(), id, controld::config::system_now())
            .map_err(|e| e.to_string())
    }

    fn progress(&self, line: &str) {
        eprintln!("i3cm-start: {}", policy::text::visible_line(line));
    }

    fn ask(&self, text: &str) -> Option<String> {
        print!("{}", crate::output::visible(text));
        std::io::stdout().flush().ok()?;
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).ok()?;
        Some(line)
    }
}

/// Runs an admin command. Only user 0 reaches the admin socket.
pub fn run(c: &Command, terminal: bool) -> i32 {
    // `invite` for the person of the start needs no admin socket.
    if c.name == "invite" && sys::euid() != 0 {
        return crate::commands::run(c, terminal);
    }
    let a = if sys::euid() != 0 {
        // ASSUMPTION: an admin command run as another user is refused before anything is
        // done; the admin socket would refuse it anyway.
        Answer::fail(
            exit::PREREQUISITE,
            "admin.not_root",
            format!("{} needs exec as the user of the container (0)", c.name),
            "run it with exec without --user",
        )
    } else {
        controld::hostcmd::run(&ExecHost::container(), &crate::commands::request(c))
    };
    crate::commands::print(c, &a, terminal)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdin_is_copied_with_a_limit() {
        let dir = std::path::Path::new("/tmp").join(format!("i3cm-admin-{}", sys::pid()));
        let _ = std::fs::remove_dir_all(&dir);
        let sha = copy_limited(&mut &b"abc"[..], &dir, "a.json", 10).unwrap();
        assert_eq!(
            sha,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(std::fs::read(dir.join("a.json")).unwrap(), b"abc");
        assert!(copy_limited(&mut &b"abcdef"[..], &dir, "b.json", 3).is_err());
        assert!(!dir.join("b.json").exists());
        assert!(copy_limited(&mut &b""[..], &dir, "c.json", 3).is_err());
        assert!(!dir.join("c.json").exists());
        for bad in ["../x", "/etc/x", "a/b", "", "..", "a\0b"] {
            assert!(
                copy_limited(&mut &b"abc"[..], &dir, bad, 10).is_err(),
                "{bad:?}"
            );
        }
        assert!(copy_limited(&mut &b"abc"[..], &dir, &"a".repeat(129), 10).is_err());
        let n = incoming_name("root.json");
        assert!(n.starts_with("root-") && n.ends_with(".json"), "{n}");
        // The reading side hashes what it hands on, with the same limit.
        let mut out = Vec::new();
        let mut kept = Vec::new();
        assert_eq!(
            feed_limited(&mut &b"abc"[..], &mut out, 10, Some(&mut kept)).unwrap(),
            sha
        );
        assert_eq!(kept, b"abc");
        assert_eq!(out, b"abc");
        let id = |b: &[u8]| {
            feed_limited(&mut &b[..], &mut Vec::new(), 3, None)
                .unwrap_err()
                .id
        };
        assert_eq!(id(b"abcdef"), "input.too_large");
        assert_eq!(id(b""), "input.empty");
        // Files are read without following a link and with a limit.
        assert_eq!(
            controld::files::read_regular(&dir.join("a.json"), 3).unwrap(),
            b"abc"
        );
        assert!(controld::files::read_regular(&dir.join("a.json"), 2).is_err());
        std::os::unix::fs::symlink(dir.join("a.json"), dir.join("link.json")).unwrap();
        assert!(controld::files::read_regular(&dir.join("link.json"), 10).is_err());
        assert!(controld::files::read_regular(&dir, 10).is_err());
        // A FIFO under the name is refused at once, without waiting for a writer.
        let fifo = dir.join("fifo.json");
        let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: mkfifo with a valid, NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let p = fifo.clone();
        std::thread::spawn(move || {
            let _ = tx.send(controld::files::read_regular(&p, 10).is_err());
        });
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(5)),
            Ok(true),
            "a FIFO must be refused without hanging"
        );
        // A link to a FIFO as well.
        std::os::unix::fs::symlink(&fifo, dir.join("fifo-link.json")).unwrap();
        assert!(controld::files::read_regular(&dir.join("fifo-link.json"), 10).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

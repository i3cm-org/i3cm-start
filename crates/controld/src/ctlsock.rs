//! The command socket `/run/i3cm/ctl/ctl.sock` (owner 10001, mode 0600): the `exec` side of
//! `i3cm-start <command>` sends one request per connection, the controller answers.
//!
//! Request: `POST /command` with `{"command", "positional", "options"}`. Answer: 200 with
//! [`Answer`]. Only the controller's own user may connect (checked by the peer credentials,
//! besides the mode of the socket).

use crate::http::{self, Endpoint, Request};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

/// Largest request accepted.
pub const MAX_REQUEST: usize = 64 * 1024;

/// One command as the command line parsed it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandRequest {
    /// Name.
    pub command: String,
    /// Positional arguments.
    pub positional: Vec<String>,
    /// Options; a switch has an empty value.
    pub options: BTreeMap<String, Vec<String>>,
    /// An internal step of a command with the admin socket (`prepare`, `commit`,
    /// `rollback`, `log`); never from the command line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
    /// What the `exec` side hands over to a step: the name of a file in `ctl/incoming/`
    /// (`rootFile`, `packageFile`), its SHA-256 (`sha256`), the id of an operation (`id`).
    // ASSUMPTION: these values travel in a field of their own beside `step`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub handover: BTreeMap<String, String>,
}

/// Switches that once carried internal steps; refused on the command line and at the command
/// socket.
pub const INTERNAL_SWITCHES: [&str; 8] = [
    "--check",
    "--commit",
    "--rollback",
    "--approved",
    "--root-file",
    "--package-file",
    "--sha256",
    "--discard",
];

impl CommandRequest {
    /// Whether a switch or option is given.
    pub fn has(&self, o: &str) -> bool {
        self.options.contains_key(o)
    }

    /// Whether this is the given internal step.
    pub fn is_step(&self, s: &str) -> bool {
        self.step.as_deref() == Some(s)
    }

    /// A handed-over value.
    pub fn handed(&self, k: &str) -> Option<&str> {
        self.handover.get(k).map(String::as_str)
    }

    /// The same request at another step, with handed-over values.
    pub fn at_step(&self, step: &str, handover: &[(&str, &str)]) -> CommandRequest {
        let mut r = self.clone();
        r.step = Some(step.to_string());
        for (k, v) in handover {
            r.handover.insert(k.to_string(), v.to_string());
        }
        r
    }

    /// The value of an option.
    pub fn value(&self, o: &str) -> Option<&str> {
        self.options
            .get(o)
            .and_then(|v| v.first())
            .map(String::as_str)
    }
}

/// The answer to a command.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    /// Exit code.
    pub code: i32,
    /// Error id (with a code other than 0).
    pub id: Option<String>,
    /// Error detail.
    pub detail: String,
    /// Next step.
    pub next: String,
    /// Data for `--json`.
    pub data: Value,
    /// Text for people.
    pub text: String,
    /// The one secret a command may print: the link of `invite --print`.
    pub secret: Option<String>,
}

impl Answer {
    /// A success.
    pub fn ok(text: impl Into<String>, data: Value) -> Answer {
        Answer {
            code: 0,
            id: None,
            detail: String::new(),
            next: String::new(),
            data,
            text: text.into(),
            secret: None,
        }
    }

    /// A failure.
    pub fn fail(code: i32, id: &str, detail: impl Into<String>, next: impl Into<String>) -> Answer {
        Answer {
            code,
            id: Some(id.to_string()),
            detail: detail.into(),
            next: next.into(),
            data: Value::Null,
            text: String::new(),
            secret: None,
        }
    }

    /// The answer for a stop.
    pub fn from_stop(e: &crate::stop::Stop) -> Answer {
        Answer::fail(e.exit_code(), e.code(), e.detail(), e.next())
    }
}

/// The user id of the peer of a Unix socket.
pub fn peer_uid(s: &UnixStream) -> Option<u32> {
    use std::os::unix::io::AsRawFd;
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: getsockopt with a buffer of the size it is told.
    let r = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    (r == 0).then_some(cred.uid)
}

fn respond(s: &mut UnixStream, status: u16, body: &[u8]) {
    let _ = write!(
        s,
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = s.write_all(body);
    let _ = s.flush();
}

fn read_request(s: &UnixStream) -> Result<(String, String, Vec<u8>), String> {
    s.set_read_timeout(Some(Duration::from_secs(10))).ok();
    let mut r = BufReader::new(s.try_clone().map_err(|e| e.to_string())?);
    let mut line = String::new();
    r.by_ref()
        .take(4096)
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    let mut it = line.split_whitespace();
    let method = it.next().unwrap_or("").to_string();
    let target = it.next().unwrap_or("").to_string();
    let mut len = 0usize;
    let mut head = 0usize;
    loop {
        let mut h = String::new();
        let n = r
            .by_ref()
            .take(8192)
            .read_line(&mut h)
            .map_err(|e| e.to_string())?;
        head += n;
        if n == 0 || head > 64 * 1024 {
            return Err("broken request head".into());
        }
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            if k == "transfer-encoding" {
                return Err("chunked requests are not accepted".into());
            }
            if k == "content-length" {
                len = v.trim().parse().map_err(|_| "invalid Content-Length")?;
            }
        }
    }
    if len > MAX_REQUEST {
        return Err("request too large".into());
    }
    let mut body = vec![0; len];
    r.read_exact(&mut body).map_err(|e| e.to_string())?;
    Ok((method, target, body))
}

/// Connections served at the same time; further ones wait.
pub const MAX_CONNECTIONS: usize = 16;

/// A taken connection slot, given back when the connection ends.
struct Slot(std::sync::Arc<(std::sync::Mutex<usize>, std::sync::Condvar)>);

impl Drop for Slot {
    fn drop(&mut self) {
        let (m, cv) = &*self.0;
        let mut n = m.lock().unwrap_or_else(|p| p.into_inner());
        *n = n.saturating_sub(1);
        cv.notify_one();
    }
}

/// Serves the socket at `path` until the process ends; each request is handed to `handle`.
/// `allowed` are the user ids that may connect.
pub fn serve<F>(path: &Path, allowed: Vec<u32>, handle: F) -> std::io::Result<()>
where
    F: Fn(CommandRequest) -> Answer + Send + Sync + 'static,
{
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::remove_file(path);
    // The socket lies in a directory of mode 0700 of the controller, so the moment between
    // bind and chmod gives nobody else access. The umask is not changed: it belongs to the
    // whole process, and other threads create files and directories at the same time.
    let l = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    let handle = std::sync::Arc::new(handle);
    let slots = std::sync::Arc::new((std::sync::Mutex::new(0usize), std::sync::Condvar::new()));
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            // At most MAX_CONNECTIONS at a time; further ones wait here.
            {
                let (m, cv) = &*slots;
                let mut n = m.lock().unwrap_or_else(|p| p.into_inner());
                while *n >= MAX_CONNECTIONS {
                    n = cv.wait(n).unwrap_or_else(|p| p.into_inner());
                }
                *n += 1;
            }
            let handle = handle.clone();
            let allowed = allowed.clone();
            let slots = slots.clone();
            std::thread::spawn(move || {
                let _slot = Slot(slots);
                if !peer_uid(&s).is_some_and(|u| allowed.contains(&u)) {
                    respond(
                        &mut s,
                        403,
                        br#"{"code":"ctl.peer","message":"not allowed"}"#,
                    );
                    return;
                }
                let (method, target, body) = match read_request(&s) {
                    Ok(r) => r,
                    Err(e) => {
                        let b = serde_json::json!({"code": "ctl.request", "message": e});
                        respond(&mut s, 400, b.to_string().as_bytes());
                        return;
                    }
                };
                if method != "POST" || target != "/command" {
                    respond(
                        &mut s,
                        404,
                        br#"{"code":"ctl.endpoint","message":"POST /command only"}"#,
                    );
                    return;
                }
                let req: CommandRequest = match trustcheck::strict::from_slice(&body) {
                    Ok(r) => r,
                    Err(e) => {
                        let b = serde_json::json!({"code": "ctl.request", "message": e});
                        respond(&mut s, 400, b.to_string().as_bytes());
                        return;
                    }
                };
                let a = handle(req);
                respond(&mut s, 200, &serde_json::to_vec(&a).expect("JSON"));
            });
        }
    });
    Ok(())
}

/// Sends a command to the controller (the `exec` side).
pub fn call(path: &Path, req: &CommandRequest, timeout: Duration) -> Result<Answer, String> {
    let body = serde_json::to_vec(req).expect("JSON");
    let r = http::send(
        &Endpoint::Unix(path.to_path_buf()),
        &Request::new("POST", "/command")
            .body(&body)
            .timeout(timeout),
    )
    .map_err(|e| e.to_string())?;
    if r.status != 200 {
        return Err(format!(
            "the controller answered {}: {}",
            r.status,
            String::from_utf8_lossy(&r.body)
                .chars()
                .take(200)
                .collect::<String>()
        ));
    }
    serde_json::from_slice(&r.body).map_err(|e| format!("broken answer of the controller: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_peer_check() {
        let d = crate::testutil::temp_dir("ctlsock");
        let p = d.join("ctl.sock");
        // SAFETY: getuid has no preconditions.
        let me = unsafe { libc::getuid() };
        serve(&p, vec![me], |r| {
            Answer::ok(format!("did {}", r.command), Value::Null)
        })
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let req = CommandRequest {
            command: "status".into(),
            positional: vec![],
            options: BTreeMap::new(),
            ..Default::default()
        };
        let a = call(&p, &req, Duration::from_secs(5)).unwrap();
        assert_eq!(a.text, "did status");
        let q = d.join("other.sock");
        serve(&q, vec![me + 1], |_| Answer::ok("", Value::Null)).unwrap();
        assert!(call(&q, &req, Duration::from_secs(5))
            .unwrap_err()
            .contains("403"));
        std::fs::remove_dir_all(&d).unwrap();
    }
}

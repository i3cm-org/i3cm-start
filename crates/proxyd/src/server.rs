//! The two sockets: binding, accepting, the caller check and one request per connection.

use crate::http::{error_body, read_head, write_response, Deadline};
use crate::store::StoreError;
use crate::{Answer, Config, Proxy, ADMIN_SOCKET, ANSWER_TIMEOUT, CLIENT_TIMEOUT, PROXY_SOCKET};
use std::io::{BufReader, Read};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A running proxy: the two socket paths, and a channel that reports when one of the
/// long-lived threads ended (then the process must end, so PID 1 restarts it).
pub struct Running {
    /// The proxy.
    pub proxy: Arc<Proxy>,
    /// `proxy.sock`.
    pub controller_socket: PathBuf,
    /// `proxy-admin.sock`.
    pub admin_socket: PathBuf,
    died: Mutex<Receiver<String>>,
}

impl Running {
    /// Blocks until a long-lived thread (accept loops, timer) ended; returns its name.
    pub fn wait(&self) -> String {
        self.died
            .lock()
            .map_err(|_| ())
            .and_then(|r| r.recv().map_err(|_| ()))
            .unwrap_or_else(|_| "all threads ended".into())
    }
}

/// Sends the thread's name when it ends, also by a panic.
struct Alive(Sender<String>, &'static str);

impl Drop for Alive {
    fn drop(&mut self) {
        let _ = self.0.send(self.1.to_string());
    }
}

/// Releases a connection slot when the worker ends, also by a panic.
struct Slot<'a>(&'a AtomicUsize);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The UID of the process at the other end of a Unix socket.
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "x86"
    )
))]
pub fn peer_uid(stream: &UnixStream) -> Option<u32> {
    use std::os::fd::AsRawFd;
    #[repr(C)]
    struct UCred {
        pid: i32,
        uid: u32,
        gid: u32,
    }
    extern "C" {
        fn getsockopt(
            fd: i32,
            level: i32,
            name: i32,
            value: *mut std::ffi::c_void,
            len: *mut u32,
        ) -> i32;
    }
    const SOL_SOCKET: i32 = 1;
    const SO_PEERCRED: i32 = 17;
    let mut cred = UCred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<UCred>() as u32;
    // SAFETY: the buffer is a properly sized and aligned `ucred`, `len` names its size, and
    // the descriptor stays open for the duration of the call.
    let r = unsafe {
        getsockopt(
            stream.as_raw_fd(),
            SOL_SOCKET,
            SO_PEERCRED,
            (&mut cred as *mut UCred).cast(),
            &mut len,
        )
    };
    (r == 0 && len as usize == std::mem::size_of::<UCred>()).then_some(cred.uid)
}

/// Without `SO_PEERCRED` no caller is accepted.
#[cfg(not(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "x86"
    )
)))]
pub fn peer_uid(_stream: &UnixStream) -> Option<u32> {
    None
}

/// Binds a socket so that it is never reachable with a wider mode: it is bound inside a
/// fresh directory with mode 0700, given its group and mode, and then moved into place.
fn bind(path: &Path, mode: u32, gid: Option<u32>) -> std::io::Result<UnixListener> {
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if m.file_type().is_socket() {
            std::fs::remove_file(path)?;
        } else {
            return Err(std::io::Error::other(
                "socket path exists and is not a socket",
            ));
        }
    }
    let parent = path.parent().unwrap_or(Path::new("/"));
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let staging = parent.join(format!(".{name}.bind-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::DirBuilder::new().mode(0o700).create(&staging)?;
    let inner = staging.join("s");
    let result = (|| {
        let l = UnixListener::bind(&inner)?;
        if let Some(g) = gid {
            std::os::unix::fs::chown(&inner, None, Some(g))?;
        }
        std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(mode))?;
        std::fs::rename(&inner, path)?;
        Ok(l)
    })();
    let _ = std::fs::remove_dir_all(&staging);
    result
}

impl Proxy {
    fn serve_connection(&self, stream: &UnixStream, admin: bool) {
        let socket = if admin { "admin" } else { "ctl" };
        stream.set_write_timeout(Some(ANSWER_TIMEOUT)).ok();
        let expected = if admin {
            self.cfg.admin_uid
        } else {
            self.cfg.controller_uid
        };
        let (method, path, answer) = if peer_uid(stream) != Some(expected) {
            (
                String::new(),
                String::new(),
                Answer::deny(
                    403,
                    "peer.not_allowed",
                    "this caller may not use this socket",
                ),
            )
        } else if self.is_halted() {
            (
                String::new(),
                String::new(),
                Answer::deny(503, "state.halted", "the proxy has halted"),
            )
        } else {
            let mut reader = BufReader::new(Deadline {
                stream,
                until: Instant::now() + self.cfg.request_deadline,
                per_read: CLIENT_TIMEOUT.min(self.cfg.request_deadline),
            });
            match read_head(&mut reader) {
                Err(e) => (String::new(), String::new(), Answer::from_http(&e)),
                Ok(head) => {
                    let answer = if admin {
                        self.handle_admin(&head, &mut reader)
                    } else {
                        self.handle_ctl(&head, &mut reader)
                    };
                    (head.method.clone(), head.path().to_string(), answer)
                }
            }
        };
        self.log(
            socket,
            &method,
            &path,
            answer.verdict,
            &answer.code,
            answer.status,
        );
        let mut w = stream;
        match answer.stream {
            Some(mut st) => {
                let done = crate::http::write_stream(
                    &mut w,
                    answer.status,
                    &answer.content_type,
                    st.length,
                    &mut st.body,
                    crate::runtime::MAX_STREAMED,
                );
                if !matches!(done, Ok(true)) {
                    self.log_event(
                        "runtime.stream_cut",
                        "the streamed answer ended early or exceeded the limit",
                    );
                }
            }
            None => {
                let _ = write_response(&mut w, answer.status, &answer.content_type, &answer.body);
            }
        }
    }
}

fn refuse_busy(stream: &UnixStream) {
    // Read what is there at once, so the answer is not lost to a reset.
    stream
        .set_read_timeout(Some(Duration::from_millis(50)))
        .ok();
    let mut buf = [0u8; 4096];
    let mut s = stream;
    let _ = s.read(&mut buf);
    let _ = write_response(
        &mut s,
        503,
        "application/json",
        &error_body("busy", "too many connections"),
    );
}

fn accept_loop(proxy: Arc<Proxy>, listener: UnixListener, admin: bool) {
    let (counter, limit) = if admin {
        (&proxy.admin_connections, proxy.cfg.max_admin_connections)
    } else {
        (&proxy.ctl_connections, proxy.cfg.max_ctl_connections)
    };
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(s) => s,
            Err(_) => {
                // Out of descriptors and the like: do not spin.
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        if counter.fetch_add(1, Ordering::SeqCst) >= limit {
            counter.fetch_sub(1, Ordering::SeqCst);
            refuse_busy(&stream);
            continue;
        }
        let p = proxy.clone();
        let spawned = std::thread::Builder::new()
            .name("proxyd-conn".into())
            .spawn(move || {
                let counter = if admin {
                    &p.admin_connections
                } else {
                    &p.ctl_connections
                };
                let _slot = Slot(counter);
                p.serve_connection(&stream, admin);
            });
        if spawned.is_err() {
            counter.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

fn spawn_named(
    name: &'static str,
    died: &Sender<String>,
    f: impl FnOnce() + Send + 'static,
) -> Result<(), String> {
    let alive = Alive(died.clone(), name);
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            let _alive = alive;
            f();
        })
        .map(|_| ())
        .map_err(|e| format!("{name}: {e}"))
}

/// Opens the proxy, binds both sockets and serves them in background threads; also starts
/// the hourly refresh of `highestTime` and renews the result volume when nobody carries it.
pub fn start(cfg: Config) -> Result<Running, String> {
    let proxy = Proxy::open(cfg).map_err(|e: StoreError| format!("{}: {}", e.code, e.detail))?;
    let controller_socket = proxy.cfg.run_dir.join(PROXY_SOCKET);
    let admin_socket = proxy.cfg.run_dir.join(ADMIN_SOCKET);
    let ctl = bind(&controller_socket, 0o660, proxy.cfg.controller_gid)
        .map_err(|e| format!("{PROXY_SOCKET}: {e}"))?;
    let adm = bind(&admin_socket, 0o600, None).map_err(|e| format!("{ADMIN_SOCKET}: {e}"))?;
    proxy.renew_out_volume_at_start();
    let (tx, died) = channel();
    let (p1, p2, p3) = (proxy.clone(), proxy.clone(), proxy.clone());
    spawn_named("proxyd-ctl", &tx, move || accept_loop(p1, ctl, false))?;
    spawn_named("proxyd-admin", &tx, move || accept_loop(p2, adm, true))?;
    spawn_named("proxyd-timer", &tx, move || loop {
        std::thread::sleep(p3.cfg.highest_time_interval);
        if let Err(e) = p3.refresh_highest_time() {
            p3.log_event(e.code, &e.detail);
        }
    })?;
    Ok(Running {
        proxy,
        controller_socket,
        admin_socket,
        died: Mutex::new(died),
    })
}

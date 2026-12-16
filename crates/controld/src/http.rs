//! A small HTTP/1.1 client, standard library only: one request per connection
//! (`Connection: close`), over a Unix socket (the proxy) or plain TCP (the kernel in the
//! internal network). Answers framed by `Content-Length`, chunked, or by the end of the
//! connection are read, up to a limit.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Largest answer body read into memory.
// ASSUMPTION: 64 MiB, the running limit the proxy applies to streamed answers.
pub const MAX_BODY: usize = 64 * 1024 * 1024;
/// Largest head of an answer.
const MAX_HEAD: usize = 64 * 1024;

/// Where a request goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// A Unix socket.
    Unix(PathBuf),
    /// `host:port` over plain TCP.
    Tcp(String),
}

/// A transport error: no connection, a broken answer, or a timeout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpError(pub String);

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// An answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Status code.
    pub status: u16,
    /// Header names (lower case) and values.
    pub headers: Vec<(String, String)>,
    /// The decoded body.
    pub body: Vec<u8>,
}

impl Response {
    /// A header by lower-case name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// The body as JSON, if it is JSON.
    pub fn json(&self) -> Option<serde_json::Value> {
        serde_json::from_slice(&self.body).ok()
    }

    /// The `code` field of an error answer, if any.
    pub fn code(&self) -> Option<String> {
        let v = self.json()?;
        v.get("code")
            .or_else(|| v.get("error_id"))
            .or_else(|| v.get("error").and_then(|e| e.get("id")))
            .and_then(|c| c.as_str())
            .map(str::to_string)
    }

    /// Whether the status is 2xx.
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// One request.
#[derive(Debug, Clone)]
pub struct Request<'a> {
    /// Method.
    pub method: &'a str,
    /// Path and query.
    pub target: &'a str,
    /// Extra headers.
    pub headers: Vec<(&'a str, String)>,
    /// Body; sent with `Content-Length` (also 0 for POST and PUT).
    pub body: &'a [u8],
    /// Content type of the body.
    pub content_type: &'a str,
    /// Time for connecting, sending and reading the whole answer: one deadline for the call,
    /// not a timeout per read (an answer trickling in byte by byte ends at the deadline).
    pub timeout: Duration,
    /// Largest body accepted.
    pub limit: usize,
}

impl<'a> Request<'a> {
    /// A request without body.
    pub fn new(method: &'a str, target: &'a str) -> Request<'a> {
        Request {
            method,
            target,
            headers: Vec::new(),
            body: &[],
            content_type: "application/json",
            timeout: Duration::from_secs(60),
            limit: MAX_BODY,
        }
    }

    /// With a JSON body.
    pub fn body(mut self, body: &'a [u8]) -> Request<'a> {
        self.body = body;
        self
    }

    /// With another content type.
    pub fn content_type(mut self, ct: &'a str) -> Request<'a> {
        self.content_type = ct;
        self
    }

    /// With a header.
    pub fn header(mut self, name: &'a str, value: impl Into<String>) -> Request<'a> {
        self.headers.push((name, value.into()));
        self
    }

    /// With another timeout.
    pub fn timeout(mut self, t: Duration) -> Request<'a> {
        self.timeout = t;
        self
    }

    /// With another limit.
    pub fn limit(mut self, n: usize) -> Request<'a> {
        self.limit = n;
        self
    }
}

/// A socket whose timeouts can be set.
trait Socket: Read + Write {
    fn timeouts(&self, d: Duration) -> std::io::Result<()>;
}

impl Socket for UnixStream {
    fn timeouts(&self, d: Duration) -> std::io::Result<()> {
        self.set_read_timeout(Some(d))?;
        self.set_write_timeout(Some(d))
    }
}

impl Socket for TcpStream {
    fn timeouts(&self, d: Duration) -> std::io::Result<()> {
        self.set_read_timeout(Some(d))?;
        self.set_write_timeout(Some(d))
    }
}

/// A socket with one deadline: before every read and write the time left becomes its
/// timeout; when none is left, the call ends.
struct Deadline {
    s: Box<dyn Socket>,
    until: Instant,
}

impl Deadline {
    fn arm(&self) -> std::io::Result<()> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the deadline of the call passed",
            ));
        }
        self.s.timeouts(left)
    }
}

impl Read for Deadline {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.arm()?;
        self.s.read(buf)
    }
}

impl Write for Deadline {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.arm()?;
        self.s.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.s.flush()
    }
}

fn connect(ep: &Endpoint, until: Instant) -> Result<Deadline, HttpError> {
    let left = || until.saturating_duration_since(Instant::now());
    let s: Box<dyn Socket> = match ep {
        Endpoint::Unix(p) => Box::new(
            UnixStream::connect(p)
                .map_err(|e| HttpError(format!("connect {}: {e}", p.display())))?,
        ),
        Endpoint::Tcp(addr) => {
            let addrs: Vec<_> = addr
                .to_socket_addrs()
                .map_err(|e| HttpError(format!("resolve {addr}: {e}")))?
                .collect();
            let mut last = HttpError(format!("{addr} has no address"));
            let mut found = None;
            for a in addrs {
                let t = left().min(Duration::from_secs(10));
                if t.is_zero() {
                    break;
                }
                match TcpStream::connect_timeout(&a, t) {
                    Ok(s) => {
                        found = Some(s);
                        break;
                    }
                    Err(e) => last = HttpError(format!("connect {addr}: {e}")),
                }
            }
            Box::new(found.ok_or(last)?)
        }
    };
    Ok(Deadline { s, until })
}

/// Sends one request and reads the whole answer.
pub fn send(ep: &Endpoint, req: &Request<'_>) -> Result<Response, HttpError> {
    let mut s = connect(ep, Instant::now() + req.timeout)?;
    let host = match ep {
        Endpoint::Unix(_) => "localhost".to_string(),
        Endpoint::Tcp(a) => a.clone(),
    };
    let mut head = format!(
        "{} {} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: i3cm-start-controld\r\nConnection: close\r\n",
        req.method, req.target
    );
    for (k, v) in &req.headers {
        if v.contains('\r') || v.contains('\n') {
            return Err(HttpError(format!("header {k} contains a line break")));
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if !req.body.is_empty() || matches!(req.method, "POST" | "PUT" | "PATCH") {
        if !req.body.is_empty() {
            head.push_str(&format!("Content-Type: {}\r\n", req.content_type));
        }
        head.push_str(&format!("Content-Length: {}\r\n", req.body.len()));
    }
    head.push_str("\r\n");
    s.write_all(head.as_bytes())
        .and_then(|_| s.write_all(req.body))
        .and_then(|_| s.flush())
        .map_err(|e| HttpError(format!("send: {e}")))?;
    let mut r = BufReader::new(s);
    read_response(&mut r, req.method == "HEAD", req.limit)
}

fn read_line(r: &mut impl BufRead, budget: &mut usize) -> Result<String, HttpError> {
    let mut buf = Vec::new();
    let n = r
        .by_ref()
        .take(*budget as u64 + 1)
        .read_until(b'\n', &mut buf)
        .map_err(|e| HttpError(format!("read: {e}")))?;
    if n == 0 {
        return Err(HttpError("connection closed before the answer".into()));
    }
    if n > *budget {
        return Err(HttpError("answer head too large".into()));
    }
    *budget -= n;
    while buf.last().is_some_and(|c| *c == b'\n' || *c == b'\r') {
        buf.pop();
    }
    String::from_utf8(buf).map_err(|_| HttpError("answer head is not text".into()))
}

/// Reads an answer from a stream.
pub fn read_response(
    r: &mut impl BufRead,
    head_only: bool,
    limit: usize,
) -> Result<Response, HttpError> {
    let mut budget = MAX_HEAD;
    let status = loop {
        let line = read_line(r, &mut budget)?;
        let mut parts = line.splitn(3, ' ');
        let version = parts.next().unwrap_or("");
        if !version.starts_with("HTTP/1.") {
            return Err(HttpError(format!("not an HTTP answer: {line:?}")));
        }
        let status: u16 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| HttpError("invalid status line".into()))?;
        if (100..200).contains(&status) {
            while !read_line(r, &mut budget)?.is_empty() {}
            continue;
        }
        break status;
    };
    let mut headers = Vec::new();
    loop {
        let line = read_line(r, &mut budget)?;
        if line.is_empty() {
            break;
        }
        let (k, v) = line
            .split_once(':')
            .ok_or_else(|| HttpError("invalid header line".into()))?;
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }
    let get = |n: &str| headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
    let mut body = Vec::new();
    if !(head_only || status == 204 || status == 304) {
        let chunked = get("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked"));
        if chunked {
            loop {
                let mut b = 4096;
                let size_line = read_line(r, &mut b)?;
                let size =
                    usize::from_str_radix(size_line.split(';').next().unwrap_or("").trim(), 16)
                        .map_err(|_| HttpError("invalid chunk size".into()))?;
                if size == 0 {
                    let mut b = MAX_HEAD;
                    while !read_line(r, &mut b)?.is_empty() {}
                    break;
                }
                if body.len().checked_add(size).is_none_or(|n| n > limit) {
                    return Err(HttpError("answer exceeds the limit".into()));
                }
                read_exactly(r, size, &mut body)?;
                let mut b = 2;
                let _ = read_line(r, &mut b);
            }
        } else if let Some(len) = get("content-length") {
            let n: usize = len
                .parse()
                .map_err(|_| HttpError("invalid Content-Length".into()))?;
            if n > limit {
                return Err(HttpError("answer exceeds the limit".into()));
            }
            read_exactly(r, n, &mut body)?;
        } else {
            r.take(limit as u64 + 1)
                .read_to_end(&mut body)
                .map_err(|e| HttpError(format!("read: {e}")))?;
            if body.len() > limit {
                return Err(HttpError("answer exceeds the limit".into()));
            }
        }
    }
    Ok(Response {
        status,
        headers,
        body,
    })
}

/// Appends exactly `n` bytes, growing the buffer only with what arrives (a declared length
/// is not allocated in advance).
fn read_exactly(r: &mut impl BufRead, n: usize, body: &mut Vec<u8>) -> Result<(), HttpError> {
    let got = r
        .by_ref()
        .take(n as u64)
        .read_to_end(body)
        .map_err(|e| HttpError(format!("read: {e}")))?;
    if got != n {
        return Err(HttpError("connection closed in the answer body".into()));
    }
    Ok(())
}

/// Whether `path` is a socket.
pub fn socket_present(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata(path).is_ok_and(|m| m.file_type().is_socket())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &[u8]) -> Result<Response, HttpError> {
        read_response(&mut &raw[..], false, 1024)
    }

    #[test]
    fn framings() {
        let r = parse(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-A: b\r\n\r\n{}").unwrap();
        assert_eq!((r.status, r.body.as_slice()), (200, &b"{}"[..]));
        assert_eq!(r.header("x-a"), Some("b"));
        let r = parse(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n")
            .unwrap();
        assert_eq!(r.body, b"abcde");
        let r = parse(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 403 Forbidden\r\n\r\nrest").unwrap();
        assert_eq!((r.status, r.body.as_slice()), (403, &b"rest"[..]));
        assert!(parse(b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n").is_err());
        assert!(parse(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab").is_err());
        // A chunk size near the end of the numbers does not overflow.
        assert!(parse(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\nffffffffffffffff\r\n"
        )
        .is_err());
        assert!(parse(b"garbage\r\n\r\n").is_err());
        assert!(parse(b"").is_err());
        let r = parse(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 30\r\n\r\n{\"code\":\"x.y\",\"message\":\"m\"}  ")
            .unwrap();
        assert_eq!(r.code().as_deref(), Some("x.y"));
    }

    #[test]
    fn an_answer_that_trickles_ends_at_the_deadline() {
        let dir =
            std::path::Path::new("/tmp").join(format!("controld-slow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("s");
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = c.read(&mut buf);
            let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n");
            // One byte every 50 ms: each read is quick, the whole answer is not.
            for _ in 0..100 {
                if c.write_all(b"x").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let t = Instant::now();
        let e = send(
            &Endpoint::Unix(sock.clone()),
            &Request::new("GET", "/x").timeout(Duration::from_millis(300)),
        )
        .unwrap_err();
        assert!(t.elapsed() < Duration::from_secs(2), "{e}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn round_trip_over_a_unix_socket() {
        let dir =
            std::path::Path::new("/tmp").join(format!("controld-http-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("s");
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let t = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            // Head and body may come in separate writes: read the whole request.
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            while !got.ends_with(b"\r\n\r\n{}") {
                let n = c.read(&mut buf).unwrap();
                assert!(n > 0, "request ended early");
                got.extend_from_slice(&buf[..n]);
            }
            let req = String::from_utf8_lossy(&got).to_string();
            c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong")
                .unwrap();
            req
        });
        assert!(socket_present(&sock));
        let r = send(
            &Endpoint::Unix(sock.clone()),
            &Request::new("POST", "/x").body(b"{}"),
        )
        .unwrap();
        assert_eq!(r.body, b"pong");
        let req = t.join().unwrap();
        assert!(req.starts_with("POST /x HTTP/1.1\r\n"), "{req}");
        assert!(req.contains("Content-Length: 2\r\n"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

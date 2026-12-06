//! Client for the runtime socket: one request per connection. Answers the proxy must check
//! or filter are read completely (at most 8 MiB); all others are handed on as a stream.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

/// Largest answer the proxy holds in memory (lists, `inspect`, `info`, `top`, and its own
/// reads).
pub const MAX_BUFFERED: usize = 8 * 1024 * 1024;

/// Running limit of an answer handed on as a stream (logs, pull progress, stats); past it the
/// proxy closes the connection.
pub const MAX_STREAMED: u64 = 64 * 1024 * 1024;

/// Time limit for one read from the runtime.
// 10 minutes (build rules of the specification), enough for pulling a large image.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(600);

/// A response of the runtime, read completely.
#[derive(Debug, Clone)]
pub struct Response {
    /// HTTP status.
    pub status: u16,
    /// Content type, if any.
    pub content_type: Option<String>,
    /// Body.
    pub body: Vec<u8>,
}

/// A response of the runtime whose body is still to be read.
pub struct Streamed {
    /// HTTP status.
    pub status: u16,
    /// Content type, if any.
    pub content_type: Option<String>,
    /// Length, if the runtime gave one.
    pub length: Option<u64>,
    /// The decoded body.
    pub body: Box<dyn Read + Send>,
}

/// An error talking to the runtime.
#[derive(Debug, Clone)]
pub struct RuntimeError(pub String);

fn err<T>(s: impl Into<String>) -> Result<T, RuntimeError> {
    Err(RuntimeError(s.into()))
}

fn send(
    socket: &Path,
    method: &str,
    target: &str,
    body: &[u8],
    content_type: &str,
) -> Result<BufReader<UnixStream>, RuntimeError> {
    send_within(socket, method, target, body, content_type, CALL_TIMEOUT)
}

fn send_within(
    socket: &Path,
    method: &str,
    target: &str,
    body: &[u8],
    content_type: &str,
    timeout: Duration,
) -> Result<BufReader<UnixStream>, RuntimeError> {
    let clean = |x: &str| !x.is_empty() && x.bytes().all(|c| c.is_ascii_graphic());
    if !clean(method) || !clean(target) || !clean(content_type) {
        return err("invalid request line for the runtime");
    }
    let mut s = UnixStream::connect(socket).map_err(|e| RuntimeError(format!("connect: {e}")))?;
    s.set_read_timeout(Some(timeout)).ok();
    s.set_write_timeout(Some(timeout)).ok();
    let mut head = format!(
        "{method} {target} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: i3cm-start-proxyd\r\nConnection: close\r\n"
    );
    if !body.is_empty() || method == "POST" || method == "PUT" {
        head.push_str(&format!(
            "Content-Type: {content_type}\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    head.push_str("\r\n");
    s.write_all(head.as_bytes())
        .and_then(|_| s.write_all(body))
        .and_then(|_| s.flush())
        .map_err(|e| RuntimeError(format!("write: {e}")))?;
    Ok(BufReader::new(s))
}

/// Sends one request and reads the whole answer (at most [`MAX_BUFFERED`]).
pub fn call(
    socket: &Path,
    method: &str,
    target: &str,
    body: &[u8],
    content_type: &str,
) -> Result<Response, RuntimeError> {
    let mut r = send(socket, method, target, body, content_type)?;
    read_response(&mut r, method == "HEAD")
}

/// A reading call with a deadline of its own for every read and write.
pub fn get_within(
    socket: &Path,
    target: &str,
    timeout: Duration,
) -> Result<Response, RuntimeError> {
    let mut r = send_within(socket, "GET", target, b"", "application/json", timeout)?;
    read_response(&mut r, false)
}

/// A reading call that is done within `deadline` as a whole, the connect included; a
/// runtime that does not answer in time is an error (its call is left to end by itself).
pub fn get_by(socket: &Path, target: &str, deadline: Duration) -> Result<Response, RuntimeError> {
    let (tx, rx) = std::sync::mpsc::channel();
    let (socket, target2) = (socket.to_path_buf(), target.to_string());
    std::thread::spawn(move || {
        let _ = tx.send(get_within(&socket, &target2, deadline));
    });
    rx.recv_timeout(deadline).unwrap_or_else(|_| {
        err(format!(
            "{target}: no answer within {} ms",
            deadline.as_millis()
        ))
    })
}

/// Sends one request and returns the answer with its body as a stream.
pub fn call_stream(
    socket: &Path,
    method: &str,
    target: &str,
    body: &[u8],
    content_type: &str,
) -> Result<Streamed, RuntimeError> {
    let mut r = send(socket, method, target, body, content_type)?;
    let head = read_head(&mut r, method == "HEAD")?;
    let length = match head.framing {
        Framing::None => Some(0),
        Framing::Length(n) => Some(n),
        _ => None,
    };
    Ok(Streamed {
        status: head.status,
        content_type: head.content_type,
        length,
        body: Box::new(BodyReader::new(r, head.framing)),
    })
}

fn line(r: &mut impl BufRead) -> std::io::Result<String> {
    let mut l = Vec::new();
    r.by_ref().take(16 * 1024).read_until(b'\n', &mut l)?;
    if !l.ends_with(b"\n") {
        return Err(std::io::Error::other("truncated line in the response"));
    }
    let s = String::from_utf8_lossy(&l);
    Ok(s.trim_end_matches(['\r', '\n']).to_string())
}

fn rline(r: &mut impl BufRead) -> Result<String, RuntimeError> {
    line(r).map_err(|e| RuntimeError(format!("read: {e}")))
}

/// How the body of an answer is framed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    None,
    Length(u64),
    Chunked,
    UntilClose,
}

struct Head {
    status: u16,
    content_type: Option<String>,
    framing: Framing,
}

fn read_head(r: &mut impl BufRead, head_only: bool) -> Result<Head, RuntimeError> {
    // Interim answers (100 Continue and the like) are skipped; 101 (protocol switch) is
    // never accepted.
    let mut interim = 0;
    let status = loop {
        let status_line = rline(r)?;
        let mut parts = status_line.splitn(3, ' ');
        let _version = parts.next();
        let Some(status) = parts.next().and_then(|s| s.parse::<u16>().ok()) else {
            return err("invalid status line");
        };
        if status == 101 {
            return err("the runtime switched protocols");
        }
        if (100..200).contains(&status) {
            interim += 1;
            if interim > 4 {
                return err("too many interim answers");
            }
            while !rline(r)?.is_empty() {}
            continue;
        }
        break status;
    };
    let mut length: Option<u64> = None;
    let mut chunked = false;
    let mut encoding_seen = false;
    let mut content_type = None;
    let mut count = 0;
    loop {
        let l = rline(r)?;
        if l.is_empty() {
            break;
        }
        count += 1;
        if count > 200 {
            return err("too many response headers");
        }
        let Some((k, v)) = l.split_once(':') else {
            return err("invalid response header");
        };
        let v = v.trim();
        if k.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return err("Content-Length given twice");
            }
            length = Some(
                v.parse()
                    .map_err(|_| RuntimeError("invalid length".into()))?,
            );
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            if encoding_seen {
                return err("Transfer-Encoding given twice");
            }
            encoding_seen = true;
            if !v.eq_ignore_ascii_case("chunked") {
                return err("unsupported Transfer-Encoding");
            }
            chunked = true;
        } else if k.eq_ignore_ascii_case("content-type") {
            content_type = Some(v.to_string());
        }
    }
    if chunked && length.is_some() {
        return err("both Content-Length and Transfer-Encoding");
    }
    let framing = if head_only || status == 204 || status == 304 {
        Framing::None
    } else if chunked {
        Framing::Chunked
    } else if let Some(n) = length {
        Framing::Length(n)
    } else {
        Framing::UntilClose
    };
    Ok(Head {
        status,
        content_type,
        framing,
    })
}

/// The decoded body of an answer.
struct BodyReader<R> {
    r: R,
    framing: Framing,
    /// Bytes left in the current chunk or of the whole length.
    left: u64,
    done: bool,
}

impl<R: BufRead> BodyReader<R> {
    fn new(r: R, framing: Framing) -> BodyReader<R> {
        let (left, done) = match framing {
            Framing::None => (0, true),
            Framing::Length(n) => (n, n == 0),
            _ => (0, false),
        };
        BodyReader {
            r,
            framing,
            left,
            done,
        }
    }
}

impl<R: BufRead> Read for BodyReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        match self.framing {
            Framing::None => Ok(0),
            Framing::UntilClose => self.r.read(buf),
            Framing::Length(_) => {
                let want = buf.len().min(self.left as usize);
                let n = self.r.read(&mut buf[..want])?;
                if n == 0 {
                    return Err(std::io::Error::other("answer shorter than its length"));
                }
                self.left -= n as u64;
                self.done = self.left == 0;
                Ok(n)
            }
            Framing::Chunked => {
                if self.left == 0 {
                    let size_line = line(&mut self.r)?;
                    let size_hex = size_line.split(';').next().unwrap_or("").trim();
                    let size = u64::from_str_radix(size_hex, 16)
                        .map_err(|_| std::io::Error::other("invalid chunk size"))?;
                    if size == 0 {
                        // Trailers until the empty line.
                        while !line(&mut self.r)?.is_empty() {}
                        self.done = true;
                        return Ok(0);
                    }
                    self.left = size;
                }
                let want = buf.len().min(self.left.min(usize::MAX as u64) as usize);
                let n = self.r.read(&mut buf[..want])?;
                if n == 0 {
                    return Err(std::io::Error::other("truncated chunk"));
                }
                self.left -= n as u64;
                if self.left == 0 && !line(&mut self.r)?.is_empty() {
                    return Err(std::io::Error::other("chunk not followed by CRLF"));
                }
                Ok(n)
            }
        }
    }
}

/// Reads a whole response: `Content-Length`, chunked, or until the connection closes; at
/// most [`MAX_BUFFERED`] bytes of body.
pub fn read_response(r: &mut impl BufRead, head_only: bool) -> Result<Response, RuntimeError> {
    let head = read_head(r, head_only)?;
    if let Framing::Length(n) = head.framing {
        if n > MAX_BUFFERED as u64 {
            return err("response exceeds the limit");
        }
    }
    let mut body = Vec::new();
    BodyReader::new(r, head.framing)
        .take(MAX_BUFFERED as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|e| RuntimeError(format!("read: {e}")))?;
    if body.len() > MAX_BUFFERED {
        return err("response exceeds the limit");
    }
    Ok(Response {
        status: head.status,
        content_type: head.content_type,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunked_and_length() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        let r = read_response(&mut &raw[..], false).unwrap();
        assert_eq!(r.body, b"abcde");
        let raw = b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{}";
        let r = read_response(&mut &raw[..], false).unwrap();
        assert_eq!((r.status, r.body.as_slice()), (201, &b"{}"[..]));
        let raw = b"HTTP/1.1 204 No Content\r\n\r\n";
        assert!(read_response(&mut &raw[..], false).unwrap().body.is_empty());
        let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx";
        assert_eq!(read_response(&mut &raw[..], false).unwrap().body, b"x");
    }

    #[test]
    fn streamed_bodies_are_decoded() {
        let raw = b"3\r\nabc\r\n2\r\nde\r\n0\r\nX-T: 1\r\n\r\n";
        let mut out = String::new();
        BodyReader::new(&raw[..], Framing::Chunked)
            .read_to_string(&mut out)
            .unwrap();
        assert_eq!(out, "abcde");
        let mut out = Vec::new();
        assert!(BodyReader::new(&b"3\r\nabcX"[..], Framing::Chunked)
            .read_to_end(&mut out)
            .is_err());
        let mut out = Vec::new();
        BodyReader::new(&b"hello world"[..], Framing::Length(5))
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(out, b"hello");
    }

    #[test]
    fn broken_answers_are_refused() {
        for raw in [
            &b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: tcp\r\n\r\n"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nxx",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nx",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nx",
            b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\nx",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab",
        ] {
            assert!(read_response(&mut &raw[..], false).is_err());
        }
    }
}

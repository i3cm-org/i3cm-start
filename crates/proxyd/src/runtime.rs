//! Client for the runtime socket: one request per connection, response read completely
//! within a limit.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

/// Largest response the proxy reads from the runtime.
// 64 MiB (build rules of the specification). Logs are limited by `tail`, stats by `stream=false`; pulls answer with
// progress lines that fit easily. A larger answer is refused, not truncated.
pub const MAX_RESPONSE: usize = 64 * 1024 * 1024;

/// Time limit for one call to the runtime.
// 10 minutes (build rules of the specification), enough for pulling a large image.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(600);

/// A response of the runtime.
#[derive(Debug, Clone)]
pub struct Response {
    /// HTTP status.
    pub status: u16,
    /// Content type, if any.
    pub content_type: Option<String>,
    /// Body.
    pub body: Vec<u8>,
}

/// An error talking to the runtime.
#[derive(Debug, Clone)]
pub struct RuntimeError(pub String);

fn err<T>(s: impl Into<String>) -> Result<T, RuntimeError> {
    Err(RuntimeError(s.into()))
}

/// Sends one request to the runtime.
pub fn call(
    socket: &Path,
    method: &str,
    target: &str,
    body: &[u8],
    content_type: &str,
) -> Result<Response, RuntimeError> {
    let clean = |x: &str| !x.is_empty() && x.bytes().all(|c| c.is_ascii_graphic());
    if !clean(method) || !clean(target) || !clean(content_type) {
        return err("invalid request line for the runtime");
    }
    let mut s = UnixStream::connect(socket).map_err(|e| RuntimeError(format!("connect: {e}")))?;
    s.set_read_timeout(Some(CALL_TIMEOUT)).ok();
    s.set_write_timeout(Some(CALL_TIMEOUT)).ok();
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
    read_response(&mut BufReader::new(s), method == "HEAD")
}

fn line(r: &mut impl BufRead) -> Result<String, RuntimeError> {
    let mut l = Vec::new();
    r.by_ref()
        .take(16 * 1024)
        .read_until(b'\n', &mut l)
        .map_err(|e| RuntimeError(format!("read: {e}")))?;
    if !l.ends_with(b"\n") {
        return err("truncated line in the response");
    }
    let s = String::from_utf8_lossy(&l);
    Ok(s.trim_end_matches(['\r', '\n']).to_string())
}

/// Reads a response: `Content-Length`, chunked, or until the connection closes.
pub fn read_response(r: &mut impl BufRead, head_only: bool) -> Result<Response, RuntimeError> {
    // Interim answers (100 Continue and the like) are skipped; 101 (protocol switch) is
    // never accepted.
    let mut interim = 0;
    let status = loop {
        let status_line = line(r)?;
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
            while !line(r)?.is_empty() {}
            continue;
        }
        break status;
    };
    let mut length: Option<usize> = None;
    let mut chunked = false;
    let mut encoding_seen = false;
    let mut content_type = None;
    let mut count = 0;
    loop {
        let l = line(r)?;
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
    let mut body = Vec::new();
    if head_only || status == 204 || status == 304 {
        // no body
    } else if chunked {
        loop {
            let size_line = line(r)?;
            let size_hex = size_line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_hex, 16)
                .map_err(|_| RuntimeError("invalid chunk size".into()))?;
            if size == 0 {
                // Trailers until the empty line.
                while !line(r)?.is_empty() {}
                break;
            }
            if body
                .len()
                .checked_add(size)
                .is_none_or(|n| n > MAX_RESPONSE)
            {
                return err("response exceeds the limit");
            }
            let start = body.len();
            body.resize(start + size, 0);
            r.read_exact(&mut body[start..])
                .map_err(|e| RuntimeError(format!("read: {e}")))?;
            if !line(r)?.is_empty() {
                return err("chunk not followed by CRLF");
            }
        }
    } else if let Some(n) = length {
        if n > MAX_RESPONSE {
            return err("response exceeds the limit");
        }
        body.resize(n, 0);
        r.read_exact(&mut body)
            .map_err(|e| RuntimeError(format!("read: {e}")))?;
    } else {
        r.take(MAX_RESPONSE as u64 + 1)
            .read_to_end(&mut body)
            .map_err(|e| RuntimeError(format!("read: {e}")))?;
        if body.len() > MAX_RESPONSE {
            return err("response exceeds the limit");
        }
    }
    Ok(Response {
        status,
        content_type,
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
    fn broken_answers_are_refused() {
        for raw in [
            &b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: tcp\r\n\r\n"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nxx",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nx",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nx",
        ] {
            assert!(read_response(&mut &raw[..], false).is_err());
        }
    }
}

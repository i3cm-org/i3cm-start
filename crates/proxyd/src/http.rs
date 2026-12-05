//! A minimal HTTP/1.1 reader and writer for Unix sockets.
//!
//! One request per connection. The head is limited; a body needs `Content-Length`, and the
//! limit for the body is decided from the request line before a single body byte is read.
//! `Transfer-Encoding` (chunked bodies) is refused, as are folded or malformed header lines.

use std::io::{BufRead, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

/// A reader with one deadline for the whole request (head and body) and a limit per read.
pub struct Deadline<'a> {
    /// The client connection.
    pub stream: &'a UnixStream,
    /// When the request must be complete.
    pub until: Instant,
    /// Longest wait for one read.
    pub per_read: Duration,
}

impl Read for Deadline<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let now = Instant::now();
        if now >= self.until {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        let wait = (self.until - now).min(self.per_read);
        self.stream.set_read_timeout(Some(wait))?;
        let mut s = self.stream;
        s.read(buf)
    }
}

fn io_error(e: &std::io::Error, what: &str) -> HttpError {
    match e.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => HttpError {
            status: 408,
            code: "http.timeout",
            detail: format!("the request was not complete in time ({what})"),
        },
        _ => HttpError::bad("http.read", &format!("cannot read the {what}")),
    }
}

/// Largest request head (request line and headers).
pub const MAX_HEAD: usize = 16 * 1024;
/// Largest number of header lines.
pub const MAX_HEADERS: usize = 64;

/// A request head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// Method as sent.
    pub method: String,
    /// Request target as sent.
    pub target: String,
    /// Header names and values, in order.
    pub headers: Vec<(String, String)>,
}

impl Head {
    /// The value of a header (case-insensitive name); `Err` if it is present twice.
    pub fn header(&self, name: &str) -> Result<Option<&str>, HttpError> {
        let mut found = None;
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case(name) {
                if found.is_some() {
                    return Err(HttpError::bad(
                        "http.duplicate_header",
                        "header given twice",
                    ));
                }
                found = Some(v.as_str());
            }
        }
        Ok(found)
    }

    /// The path part of the target.
    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or("")
    }
}

/// A transport-level refusal: HTTP status, stable code and detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpError {
    /// HTTP status.
    pub status: u16,
    /// Stable code for the log.
    pub code: &'static str,
    /// Detail.
    pub detail: String,
}

impl HttpError {
    /// 400 with the given code.
    pub fn bad(code: &'static str, detail: &str) -> HttpError {
        HttpError {
            status: 400,
            code,
            detail: detail.to_string(),
        }
    }
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
}

/// Reads the request head.
pub fn read_head(r: &mut impl BufRead) -> Result<Head, HttpError> {
    let mut total = 0usize;
    let mut lines: Vec<String> = Vec::new();
    loop {
        let mut line = Vec::new();
        let n = r
            .by_ref()
            .take((MAX_HEAD - total + 1) as u64)
            .read_until(b'\n', &mut line)
            .map_err(|e| io_error(&e, "request head"))?;
        total += n;
        if total > MAX_HEAD {
            return Err(HttpError {
                status: 431,
                code: "http.head_too_large",
                detail: "request head too large".into(),
            });
        }
        if n == 0 || !line.ends_with(b"\r\n") {
            return Err(HttpError::bad("http.malformed", "incomplete request head"));
        }
        line.truncate(line.len() - 2);
        if line.is_empty() {
            break;
        }
        let text = String::from_utf8(line)
            .map_err(|_| HttpError::bad("http.malformed", "request head is not UTF-8"))?;
        if text.bytes().any(|c| c.is_ascii_control() && c != b'\t') {
            return Err(HttpError::bad(
                "http.malformed",
                "control character in head",
            ));
        }
        lines.push(text);
        if lines.len() > MAX_HEADERS + 1 {
            return Err(HttpError {
                status: 431,
                code: "http.head_too_large",
                detail: "too many header lines".into(),
            });
        }
    }
    let Some(first) = lines.first() else {
        return Err(HttpError::bad("http.malformed", "empty request"));
    };
    let parts: Vec<&str> = first.split(' ').collect();
    if parts.len() != 3 || !is_token(parts[0]) || parts[1].is_empty() || first.contains('\t') {
        return Err(HttpError::bad("http.malformed", "invalid request line"));
    }
    if parts[2] != "HTTP/1.1" && parts[2] != "HTTP/1.0" {
        return Err(HttpError::bad("http.version", "only HTTP/1.1 and HTTP/1.0"));
    }
    let mut headers = Vec::new();
    for l in &lines[1..] {
        if l.starts_with(' ') || l.starts_with('\t') {
            return Err(HttpError::bad(
                "http.malformed",
                "folded header lines are refused",
            ));
        }
        let Some((k, v)) = l.split_once(':') else {
            return Err(HttpError::bad(
                "http.malformed",
                "header line without colon",
            ));
        };
        if !is_token(k) {
            return Err(HttpError::bad("http.malformed", "invalid header name"));
        }
        headers.push((k.to_string(), v.trim_matches([' ', '\t']).to_string()));
    }
    let head = Head {
        method: parts[0].to_string(),
        target: parts[1].to_string(),
        headers,
    };
    if head.header("transfer-encoding")?.is_some() {
        return Err(HttpError {
            status: 411,
            code: "http.chunked",
            detail: "Transfer-Encoding is refused; send Content-Length".into(),
        });
    }
    Ok(head)
}

/// The declared body length, checked against `limit` before anything is read.
pub fn content_length(head: &Head, limit: u64, required: bool) -> Result<u64, HttpError> {
    let Some(v) = head.header("content-length")? else {
        if required {
            return Err(HttpError {
                status: 411,
                code: "http.length_required",
                detail: "Content-Length is required".into(),
            });
        }
        return Ok(0);
    };
    if v.is_empty() || v.len() > 19 || !v.bytes().all(|c| c.is_ascii_digit()) {
        return Err(HttpError::bad("http.length", "invalid Content-Length"));
    }
    let n: u64 = v
        .parse()
        .map_err(|_| HttpError::bad("http.length", "invalid Content-Length"))?;
    if n > limit {
        return Err(HttpError {
            status: 413,
            code: "http.too_large",
            detail: format!("body of {n} bytes exceeds the limit of {limit}"),
        });
    }
    Ok(n)
}

/// Reads exactly `n` body bytes.
pub fn read_body(r: &mut impl Read, n: u64) -> Result<Vec<u8>, HttpError> {
    let mut body = Vec::with_capacity(n.min(1 << 20) as usize);
    r.take(n)
        .read_to_end(&mut body)
        .map_err(|e| io_error(&e, "body"))?;
    if body.len() as u64 != n {
        return Err(HttpError::bad(
            "http.length",
            "body shorter than Content-Length",
        ));
    }
    Ok(body)
}

/// Reason phrase of a status.
pub fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        304 => "Not Modified",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        411 => "Length Required",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

/// Writes a complete response and closes the exchange.
pub fn write_response(
    w: &mut impl Write,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    // Only a plain media type from the runtime is passed on.
    let content_type = if !content_type.is_empty()
        && content_type
            .bytes()
            .all(|c| c.is_ascii_graphic() || c == b' ')
    {
        content_type
    } else {
        "application/octet-stream"
    };
    let mut head = format!("HTTP/1.1 {status} {}\r\n", reason(status));
    if status != 204 && status != 304 {
        head.push_str(&format!(
            "Content-Type: {content_type}\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    head.push_str("Connection: close\r\n\r\n");
    w.write_all(head.as_bytes())?;
    if status != 204 && status != 304 {
        w.write_all(body)?;
    }
    w.flush()
}

/// Writes an answer whose body comes from the runtime as a stream: with its length if the
/// runtime gave one, chunked otherwise. Past `cap` bytes the connection is closed without a
/// final chunk, so the caller sees a truncated answer, never a silently shortened one.
/// Returns whether the whole body was written.
pub fn write_stream(
    w: &mut impl Write,
    status: u16,
    content_type: &str,
    length: Option<u64>,
    body: &mut dyn Read,
    cap: u64,
) -> std::io::Result<bool> {
    let content_type = if !content_type.is_empty()
        && content_type
            .bytes()
            .all(|c| c.is_ascii_graphic() || c == b' ')
    {
        content_type
    } else {
        "application/octet-stream"
    };
    let no_body = status == 204 || status == 304;
    let mut head = format!("HTTP/1.1 {status} {}\r\n", reason(status));
    if !no_body {
        head.push_str(&format!("Content-Type: {content_type}\r\n"));
        match length {
            Some(n) => head.push_str(&format!("Content-Length: {n}\r\n")),
            None => head.push_str("Transfer-Encoding: chunked\r\n"),
        }
    }
    head.push_str("Connection: close\r\n\r\n");
    w.write_all(head.as_bytes())?;
    if no_body {
        w.flush()?;
        return Ok(true);
    }
    let mut buf = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = body.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > cap {
            w.flush()?;
            return Ok(false);
        }
        if length.is_some() {
            w.write_all(&buf[..n])?;
        } else {
            w.write_all(format!("{n:x}\r\n").as_bytes())?;
            w.write_all(&buf[..n])?;
            w.write_all(b"\r\n")?;
        }
    }
    if let Some(n) = length {
        if total != n {
            w.flush()?;
            return Ok(false);
        }
    } else {
        w.write_all(b"0\r\n\r\n")?;
    }
    w.flush()?;
    Ok(true)
}

/// A JSON error body in the form the compatible API uses (`message`), with our code.
pub fn error_body(code: &str, detail: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"message": format!("{code}: {detail}"), "code": code}))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #[test]
    fn streams_are_capped() {
        let body = vec![b'x'; 300];
        let mut out = Vec::new();
        let done = write_stream(&mut out, 200, "text/plain", None, &mut &body[..], 1000).unwrap();
        assert!(done);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Transfer-Encoding: chunked") && text.ends_with("0\r\n\r\n"));
        let mut out = Vec::new();
        let done = write_stream(&mut out, 200, "text/plain", None, &mut &body[..], 100).unwrap();
        assert!(!done);
        assert!(!String::from_utf8(out).unwrap().ends_with("0\r\n\r\n"));
        let mut out = Vec::new();
        let done =
            write_stream(&mut out, 200, "text/plain", Some(300), &mut &body[..], 1000).unwrap();
        assert!(
            done && String::from_utf8(out)
                .unwrap()
                .contains("Content-Length: 300")
        );
        // Shorter than announced: reported as cut.
        let mut out = Vec::new();
        let done =
            write_stream(&mut out, 200, "text/plain", Some(400), &mut &body[..], 1000).unwrap();
        assert!(!done);
    }

    use super::*;

    fn parse(raw: &str) -> Result<Head, HttpError> {
        read_head(&mut raw.as_bytes())
    }

    #[test]
    fn heads() {
        let h = parse("GET /v1.44/_ping HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        assert_eq!(h.method, "GET");
        assert_eq!(h.header("host").unwrap(), Some("x"));
        assert_eq!(
            parse("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n")
                .unwrap_err()
                .code,
            "http.chunked"
        );
        assert_eq!(
            parse("GET / HTTP/1.1\r\nA: b\r\n c\r\n\r\n")
                .unwrap_err()
                .code,
            "http.malformed"
        );
        assert_eq!(
            parse("GET / HTTP/2\r\n\r\n").unwrap_err().code,
            "http.version"
        );
        assert_eq!(parse("GET /\r\n\r\n").unwrap_err().code, "http.malformed");
        assert_eq!(
            parse("GET /a\tb HTTP/1.1\r\n\r\n").unwrap_err().code,
            "http.malformed"
        );
        assert_eq!(
            parse("GET / HTTP/1.1\nA: b\n\n").unwrap_err().code,
            "http.malformed"
        );
        let big = format!("GET / HTTP/1.1\r\nA: {}\r\n\r\n", "x".repeat(MAX_HEAD));
        assert_eq!(parse(&big).unwrap_err().status, 431);
    }

    #[test]
    fn lengths() {
        let h = parse("POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\n").unwrap();
        assert_eq!(content_length(&h, 10, false).unwrap(), 10);
        assert_eq!(content_length(&h, 9, false).unwrap_err().status, 413);
        let two =
            parse("POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n").unwrap();
        assert!(content_length(&two, 10, false).is_err());
        let neg = parse("POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n").unwrap();
        assert!(content_length(&neg, 10, false).is_err());
        let none = parse("POST / HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(content_length(&none, 10, true).unwrap_err().status, 411);
        assert_eq!(content_length(&none, 10, false).unwrap(), 0);
    }
}

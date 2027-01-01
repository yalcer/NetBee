// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Minimal HTTP/1.1 server & client over root-only (`0600`) Unix Domain Sockets.
//!
//! Provides a root-only Unix Domain Socket control API transport with zero TCP
//! management ports. `netbeed` talks directly to `/run/netbee-dhcpd.sock` and
//! `/run/netbee-dnsd.sock` with standard `net/http` over `unix` transport.

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::atomic_io::chmod_path;
use crate::json::JsonValue;

/// Maximum request body size accepted over control sockets (4 MiB for large
/// AdBlock rule / access lists, matching `netbeed`'s `controlBodyLimit`).
pub const MAX_CONTROL_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_CONCURRENT_CONTROL_CONNS: usize = 32;

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn query_param(&self, key: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    pub fn query_params(&self, key: &str) -> Vec<&str> {
        self.query
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn body_str(&self) -> Result<&str, &'static str> {
        std::str::from_utf8(&self.body).map_err(|_| "request body is not valid UTF-8")
    }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
    pub extra_headers: Vec<(String, String)>,
}

impl HttpResponse {
    pub fn json(status: u16, value: &JsonValue) -> Self {
        Self {
            status,
            content_type: "application/json".to_string(),
            body: value.to_compact_string().into_bytes(),
            extra_headers: Vec::new(),
        }
    }

    pub fn ok_empty() -> Self {
        Self {
            status: 200,
            content_type: "text/plain; charset=utf-8".to_string(),
            body: Vec::new(),
            extra_headers: Vec::new(),
        }
    }

    pub fn text(status: u16, msg: impl Into<String>) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8".to_string(),
            body: msg.into().into_bytes(),
            extra_headers: Vec::new(),
        }
    }

    pub fn error(status: u16, msg: impl Into<String>) -> Self {
        let mut obj = JsonValue::object();
        obj.insert("error", msg.into().into());
        Self::json(status, &obj)
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_headers.push((name.into(), value.into()));
        self
    }
}

/// Binds a Unix Domain Socket with `0600` permissions (removing any stale socket
/// file first) and sets non-blocking mode so accept loops can observe shutdown flags.
pub fn bind_control_socket(path: &Path) -> io::Result<UnixListener> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let _ = fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    chmod_path(path, 0o600)?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

struct ConnPermit(Arc<AtomicUsize>);

impl Drop for ConnPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Runs a blocking HTTP/1.1 accept loop over `listener`, spawning a bounded
/// short-lived worker thread per connection.
pub fn serve_unix_http<F>(listener: UnixListener, running: Arc<AtomicBool>, handler: Arc<F>)
where
    F: Fn(&HttpRequest) -> HttpResponse + Send + Sync + 'static,
{
    let active_conns = Arc::new(AtomicUsize::new(0));
    let listener_fd = listener.as_raw_fd();
    while running.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                if prev >= MAX_CONCURRENT_CONTROL_CONNS {
                    active_conns.fetch_sub(1, Ordering::AcqRel);
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    let busy = HttpResponse::error(503, "control socket busy");
                    let _ = write_http_response(&mut stream, &busy, true);
                    continue;
                }
                let permit = ConnPermit(Arc::clone(&active_conns));
                let h = Arc::clone(&handler);
                let run_conn = Arc::clone(&running);
                std::thread::spawn(move || {
                    let _permit = permit;
                    let _ = handle_connection(stream, &run_conn, &*h);
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let _ = crate::netutil::poll_readable(listener_fd, 500);
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn handle_connection<F>(
    stream: UnixStream,
    running: &AtomicBool,
    handler: &F,
) -> io::Result<()>
where
    F: Fn(&HttpRequest) -> HttpResponse,
{
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut writer = stream;

    // Serve keep-alive requests so Go's http.Transport connection pool reuses sockets cleanly.
    while running.load(Ordering::Relaxed) {
        let req = match read_http_request(&mut reader) {
            Ok(Some(r)) => r,
            Ok(None) => return Ok(()),
            Err(status_msg) => {
                let resp = HttpResponse::error(status_msg.0, status_msg.1);
                let _ = write_http_response(&mut writer, &resp, true);
                return Ok(());
            }
        };

        let close_after = !running.load(Ordering::Relaxed)
            || req
                .header("connection")
                .is_some_and(|v| v.eq_ignore_ascii_case("close"));
        let resp = handler(&req);
        write_http_response(&mut writer, &resp, close_after)?;
        if close_after {
            return Ok(());
        }
    }
    Ok(())
}

/// Reads a single LF-terminated line capped at `max_bytes` so an unterminated
/// header line on a control socket can never cause unbounded heap growth.
fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<Option<String>> {
    let mut out = Vec::with_capacity(128);
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            if out.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len().saturating_add(take) > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP header line exceeds limit",
                ));
            }
            out.extend_from_slice(&buf[..take]);
            reader.consume(take);
            break;
        }
        let n = buf.len();
        if out.len().saturating_add(n) > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP header line exceeds limit",
            ));
        }
        out.extend_from_slice(buf);
        reader.consume(n);
    }
    String::from_utf8(out)
        .map(Some)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in HTTP header"))
}

fn read_http_request<R: BufRead>(reader: &mut R) -> Result<Option<HttpRequest>, (u16, String)> {
    const MAX_HEADER_LINE_BYTES: usize = 8192;
    let req_line = match read_bounded_line(reader, MAX_HEADER_LINE_BYTES) {
        Ok(Some(line)) => line,
        Ok(None) => return Ok(None),
        Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
            return Ok(None);
        }
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            return Err((431, "HTTP request line too large".to_string()));
        }
        Err(_) => return Ok(None),
    };

    let trimmed = req_line.trim_end_matches(&['\r', '\n'][..]);
    if trimmed.is_empty() {
        return Ok(None);
    }
    let mut parts = trimmed.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| (400, "missing HTTP method".to_string()))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| (400, "missing HTTP request target".to_string()))?;

    let (raw_path, raw_query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    let path = percent_decode(raw_path);
    let query = raw_query.map(parse_query_string).unwrap_or_default();

    let mut headers = Vec::new();
    let mut header_bytes = req_line.len();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    loop {
        let line = match read_bounded_line(reader, MAX_HEADER_LINE_BYTES) {
            Ok(Some(l)) => l,
            Ok(None) => return Err((400, "unexpected EOF in HTTP headers".to_string())),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                return Err((431, "HTTP header line too large".to_string()));
            }
            Err(_) => return Err((400, "failed reading HTTP headers".to_string())),
        };
        let n = line.len();
        header_bytes += n;
        if header_bytes > MAX_HEADER_BYTES {
            return Err((431, "request header fields too large".to_string()));
        }
        let line_trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if line_trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = line_trimmed.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                let parsed_len = val
                    .parse::<usize>()
                    .map_err(|_| (400, "invalid Content-Length header".to_string()))?;
                if parsed_len > MAX_CONTROL_BODY_BYTES {
                    return Err((413, "request body exceeds 4 MiB limit".to_string()));
                }
                if let Some(prev) = content_length {
                    if prev != parsed_len {
                        return Err((400, "conflicting Content-Length headers".to_string()));
                    }
                }
                content_length = Some(parsed_len);
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            headers.push((key, val));
        }
    }

    if is_chunked && content_length.is_some() {
        return Err((
            400,
            "ambiguous Content-Length with chunked Transfer-Encoding".to_string(),
        ));
    }

    let body = if is_chunked {
        read_chunked_body(reader)?
    } else if let Some(len) = content_length.filter(|&l| l > 0) {
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|_| (400, "truncated HTTP request body".to_string()))?;
        buf
    } else {
        Vec::new()
    };

    Ok(Some(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    }))
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, (u16, String)> {
    let mut body = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader
            .read_line(&mut size_line)
            .map_err(|_| (400, "truncated chunked body".to_string()))?;
        if n == 0 {
            return Err((400, "unexpected EOF in chunked body".to_string()));
        }
        let hex_part = size_line
            .trim()
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| (400, "invalid chunk size".to_string()))?;
        if chunk_len == 0 {
            // Consume bounded trailing CRLF/trailers until empty line
            let mut trailer_bytes = 0usize;
            loop {
                let mut trailer = String::new();
                let tn = reader
                    .read_line(&mut trailer)
                    .map_err(|_| (400, "malformed chunked trailer".to_string()))?;
                if tn == 0 {
                    break;
                }
                trailer_bytes = trailer_bytes.saturating_add(tn);
                if trailer_bytes > MAX_HEADER_BYTES {
                    return Err((431, "chunked trailer fields too large".to_string()));
                }
                if trailer.trim_end_matches(&['\r', '\n'][..]).is_empty() {
                    break;
                }
            }
            break;
        }
        if body.len().saturating_add(chunk_len) > MAX_CONTROL_BODY_BYTES {
            return Err((413, "chunked request body exceeds 4 MiB limit".to_string()));
        }
        let start = body.len();
        body.resize(start + chunk_len, 0);
        reader
            .read_exact(&mut body[start..])
            .map_err(|_| (400, "truncated chunk payload".to_string()))?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|_| (400, "missing CRLF after chunk".to_string()))?;
        if crlf != *b"\r\n" {
            return Err((400, "invalid chunk terminator".to_string()));
        }
    }
    Ok(body)
}

fn sanitize_header_field(s: &str) -> String {
    s.chars().filter(|&c| c != '\r' && c != '\n').collect()
}

fn write_http_response<W: Write>(
    writer: &mut W,
    resp: &HttpResponse,
    close: bool,
) -> io::Result<()> {
    let reason = status_reason(resp.status);
    let conn = if close { "close" } else { "keep-alive" };
    let ct = sanitize_header_field(&resp.content_type);
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: {}\r\n",
        resp.status,
        reason,
        ct,
        resp.body.len(),
        conn
    );
    for (k, v) in &resp.extra_headers {
        let sk = sanitize_header_field(k);
        let sv = sanitize_header_field(v);
        if !sk.is_empty() {
            head.push_str(&sk);
            head.push_str(": ");
            head.push_str(&sv);
            head.push_str("\r\n");
        }
    }
    head.push_str("\r\n");
    writer.write_all(head.as_bytes())?;
    if !resp.body.is_empty() {
        writer.write_all(&resp.body)?;
    }
    writer.flush()
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

/// Sends a single HTTP/1.1 request over a Unix Domain Socket (used in tests and
/// daemon-to-daemon control calls).
pub fn unix_http_request(
    sock_path: &Path,
    method: &str,
    target: &str,
    body: Option<&[u8]>,
    timeout: Duration,
) -> io::Result<(u16, Vec<u8>)> {
    let mut stream = UnixStream::connect(sock_path)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let payload = body.unwrap_or(&[]);
    let req = format!(
        "{method} {target} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(req.as_bytes())?;
    if !payload.is_empty() {
        stream.write_all(payload)?;
    }
    stream.flush()?;

    let max_resp = (MAX_CONTROL_BODY_BYTES + MAX_HEADER_BYTES + 1024) as u64;
    let mut raw = Vec::new();
    stream.take(max_resp).read_to_end(&mut raw)?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP response"))?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 status line"))?;
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status code"))?;
    Ok((status, raw[split + 4..].to_vec()))
}

pub fn parse_query_string(raw: &str) -> Vec<(String, String)> {
    raw.split('&')
        .filter(|s| !s.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(pair), String::new()),
        })
        .collect()
}

pub fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
            out.push(b'%');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_http_round_trip() {
        let sock = std::env::temp_dir().join(format!("netbee_http_{}.sock", std::process::id()));
        let listener = bind_control_socket(&sock).unwrap();
        let running = Arc::new(AtomicBool::new(true));
        let run_srv = Arc::clone(&running);

        let handle = std::thread::spawn(move || {
            serve_unix_http(
                listener,
                run_srv,
                Arc::new(|req: &HttpRequest| {
                    let mut obj = JsonValue::object();
                    obj.insert("method", req.method.clone().into());
                    obj.insert("path", req.path.clone().into());
                    obj.insert("q", req.query_param("name").unwrap_or("").into());
                    HttpResponse::json(200, &obj)
                }),
            );
        });

        let (status, body) = unix_http_request(
            &sock,
            "GET",
            "/control/test?name=netbee%20os",
            None,
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(status, 200);
        let parsed = crate::json::parse(std::str::from_utf8(&body).unwrap()).unwrap();
        assert_eq!(parsed.get_str("method"), Some("GET"));
        assert_eq!(parsed.get_str("path"), Some("/control/test"));
        assert_eq!(parsed.get_str("q"), Some("netbee os"));

        running.store(false, Ordering::Relaxed);
        let _ = handle.join();
        let _ = fs::remove_file(&sock);
    }

    #[test]
    fn rejects_smuggling_headers_and_strips_crlf() {
        let ambiguous = b"POST /x HTTP/1.1\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        let mut cursor = io::Cursor::new(&ambiguous[..]);
        assert!(read_http_request(&mut cursor).is_err());

        let resp = HttpResponse::ok_empty().with_header("X-Test", "ok\r\nInjected: bad");
        let mut buf = Vec::new();
        write_http_response(&mut buf, &resp, true).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(!text.contains("\r\nInjected:"));
        assert!(text.contains("X-Test: okInjected: bad\r\n"));
    }
}

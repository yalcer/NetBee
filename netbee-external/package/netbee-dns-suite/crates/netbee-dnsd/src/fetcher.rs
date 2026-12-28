// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Zero-crate HTTPS/HTTP filter subscription fetcher using hardened OpenSSL 3
//! and bootstrap DNS resolution (avoiding circular `/etc/resolv.conf` loops).
//!
//! Also downloads optional open-source local threat/NSFW feeds for privacy-
//! preserving SafeBrowsing and Parental Control without any proprietary cloud API.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use netbee_ipc::atomic_io::write_atomic;
use netbee_ipc::SUITE_VERSION;

use crate::tls::TlsClientStream;
use crate::upstream::{decode_http_chunked, ForwardConfig, UpstreamPool, UpstreamSpec};

/// Maximum size of a single downloaded filter list (32 MiB).
const MAX_FILTER_BYTES: usize = 32 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

/// Open community threat feed for local SafeBrowsing (zero cloud lookups).
pub const DEFAULT_SAFEBROWSING_FEED_URL: &str =
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/tif.mini.txt";
/// Open community adult-content feed for local Parental Control (zero cloud lookups).
pub const DEFAULT_PARENTAL_FEED_URL: &str =
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/nsfw.txt";

/// Minimal built-in baseline domains so SafeBrowsing/Parental toggles are
/// testable immediately even before the first internet sync completes.
pub const BUILTIN_SAFEBROWSING_BASELINE: &str = "\
malware.test.netbee
phishing.test.netbee
eicar.test.netbee
";

pub const BUILTIN_PARENTAL_BASELINE: &str = "\
adult.test.netbee
pornhub.com
xvideos.com
xnxx.com
xhamster.com
redtube.com
youporn.com
chaturbate.com
onlyfans.com
";

/// Downloads an `https://`, `http://`, or local file path filter list.
pub fn fetch_filter_list(
    url: &str,
    upstreams: &UpstreamPool,
    bootstrap_dns: &[String],
    timeout: Duration,
) -> Result<String, String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err("empty filter URL".to_string());
    }

    // Local filesystem rule files are restricted strictly to `/etc/netbee/` or `/var/lib/netbee-dns/`
    // with no `..` parent traversal so arbitrary system files can never be ingested as filters.
    if trimmed.starts_with('/') {
        let p = Path::new(trimmed);
        if p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
            || (!p.starts_with("/etc/netbee") && !p.starts_with("/var/lib/netbee-dns"))
        {
            return Err("local filter path must reside under /etc/netbee or /var/lib/netbee-dns".to_string());
        }
        return fs::read_to_string(p).map_err(|e| format!("failed reading local filter '{trimmed}': {e}"));
    }

    let mut current_url = trimmed.to_string();
    for hop in 0..=MAX_REDIRECTS {
        let (is_https, host, port, path) = parse_http_url(&current_url)?;
        if host.contains(['\r', '\n', ' ']) || path.contains(['\r', '\n', ' ']) {
            return Err("filter URL contains forbidden control characters".to_string());
        }
        let spec_host = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let spec = UpstreamSpec::parse(&format!(
            "{}://{}:{}",
            if is_https { "https" } else { "tcp" },
            spec_host,
            port
        ))
        .ok()
        .flatten()
        .ok_or_else(|| format!("invalid filter host '{host}'"))?;

        let ip = resolve_host_ip(&spec, upstreams, bootstrap_dns, timeout)?;
        // Block HTTP redirects onto loopback or link-local endpoints (SSRF protection).
        if hop > 0 && is_disallowed_redirect_ip(ip) {
            return Err(format!("refusing redirect to local address {ip}"));
        }
        let addr = SocketAddr::new(ip, port);

        let raw = if is_https {
            http_get_https(addr, &host, &path, timeout)
        } else {
            http_get_plain(addr, &host, &path, timeout)
        }
        .map_err(|e| format!("download failed for '{current_url}': {e}"))?;

        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| "malformed HTTP response".to_string())?;
        let head = std::str::from_utf8(&raw[..split])
            .map_err(|_| "invalid UTF-8 HTTP headers".to_string())?;
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let loc = head
                .lines()
                .skip(1)
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("location") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                })
                .ok_or_else(|| format!("HTTP {status} redirect without Location header"))?;
            current_url = if loc.starts_with("http://") || loc.starts_with("https://") {
                loc
            } else if loc.starts_with('/') {
                format!(
                    "{}://{}:{}{}",
                    if is_https { "https" } else { "http" },
                    host,
                    port,
                    loc
                )
            } else {
                return Err(format!("unsupported redirect target '{loc}'"));
            };
            continue;
        }

        if status != 200 {
            return Err(format!("filter server returned HTTP {status}"));
        }

        let body_bytes = &raw[split + 4..];
        let payload = if head
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            decode_http_chunked(body_bytes).map_err(|e| format!("chunk decode error: {e}"))?
        } else {
            body_bytes.to_vec()
        };
        let text = String::from_utf8_lossy(&payload).into_owned();
        let lead = text.trim_start();
        if lead.len() >= 5
            && (lead[..lead.len().min(32)]
                .to_ascii_lowercase()
                .starts_with("<!doctype html")
                || lead[..lead.len().min(16)]
                    .to_ascii_lowercase()
                    .starts_with("<html"))
        {
            return Err("filter endpoint returned an HTML page instead of a filter list".to_string());
        }
        return Ok(text);
    }

    Err("too many HTTP redirects".to_string())
}

pub fn filter_cache_path(data_dir: &Path, filter_id: u64, whitelist: bool) -> PathBuf {
    let prefix = if whitelist { "wl" } else { "bl" };
    data_dir
        .join("filters")
        .join(format!("{prefix}_{filter_id}.txt"))
}

pub fn save_cached_filter(path: &Path, content: &str) -> io::Result<()> {
    write_atomic(path, content.as_bytes(), 0o600)
}

fn parse_http_url(url: &str) -> Result<(bool, String, u16, String), String> {
    let (is_https, rest, default_port) = if let Some(r) = url.strip_prefix("https://") {
        (true, r, 443u16)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r, 80u16)
    } else {
        return Err(format!("URL must start with https:// or http:// (got '{url}')"));
    };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return Err("missing host in URL".to_string());
    }
    let (host, port) = if let Some(rest_v6) = authority.strip_prefix('[') {
        let Some((ip6, tail)) = rest_v6.split_once(']') else {
            return Err("unclosed IPv6 bracket in URL".to_string());
        };
        let port = if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| format!("invalid port '{p_str}'"))?
        } else if tail.is_empty() {
            default_port
        } else {
            return Err("invalid authority after IPv6 literal".to_string());
        };
        (ip6.to_string(), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        if let Ok(p) = p_str.parse::<u16>() {
            (h.to_string(), p)
        } else {
            (authority.to_string(), default_port)
        }
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty() || port == 0 {
        return Err("invalid host or port in URL".to_string());
    }
    Ok((is_https, host, port, path))
}

fn is_disallowed_redirect_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local() || v4.is_unspecified(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn resolve_host_ip(
    spec: &UpstreamSpec,
    upstreams: &UpstreamPool,
    bootstrap_dns: &[String],
    timeout: Duration,
) -> Result<IpAddr, String> {
    if let Ok(ip) = spec.host.parse::<IpAddr>() {
        return Ok(ip);
    }
    // Use our bootstrap DNS forwarder so downloads never deadlock if local :53 isn't ready yet.
    let q = crate::dns_wire::build_query_packet(0x55aa, &spec.host, crate::dns_wire::TYPE_A, false, None);
    let boot_list = if bootstrap_dns.is_empty() {
        vec!["1.1.1.1".to_string(), "9.9.9.9".to_string()]
    } else {
        bootstrap_dns.to_vec()
    };
    if let Ok((resp, _)) = upstreams.forward(
        &spec.host,
        &q,
        &ForwardConfig {
            upstreams: &boot_list,
            fallbacks: &[],
            bootstrap: &boot_list,
            mode: "load_balance",
            timeout: timeout.min(Duration::from_secs(5)),
        },
    ) {
        let (_, _, answers) = crate::dns_wire::inspect_response(&resp);
        for ans in answers {
            if let Ok(ip) = ans.value.parse::<IpAddr>() {
                return Ok(ip);
            }
        }
    }
    // Fallback to OS resolver (useful in host unit tests with local mock hosts)
    use std::net::ToSocketAddrs;
    (spec.host.as_str(), spec.port)
        .to_socket_addrs()
        .ok()
        .and_then(|mut it| it.next().map(|sa| sa.ip()))
        .ok_or_else(|| format!("unable to resolve filter host '{}'", spec.host))
}

fn http_get_https(addr: SocketAddr, host: &str, path: &str, timeout: Duration) -> io::Result<Vec<u8>> {
    let mut tls = TlsClientStream::connect(addr, host, Some(b"http/1.1"), timeout)?;
    let host_hdr = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: NetBee-DNS/{SUITE_VERSION}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    tls.write_all_tls(req.as_bytes())?;
    read_bounded(&mut tls)
}

fn http_get_plain(addr: SocketAddr, host: &str, path: &str, timeout: Duration) -> io::Result<Vec<u8>> {
    let mut tcp = TcpStream::connect_timeout(&addr, timeout)?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    let host_hdr = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: NetBee-DNS/{SUITE_VERSION}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    tcp.write_all(req.as_bytes())?;
    tcp.flush()?;
    read_bounded(&mut tcp)
}

fn read_bounded<R: Read>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64 * 1024);
    let mut chunk = [0u8; 16 * 1024];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if out.len().saturating_add(n) > MAX_FILTER_BYTES {
                    return Err(io::Error::other("filter list exceeds 32 MiB cap"));
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(e) if !out.is_empty() && matches!(e.kind(), io::ErrorKind::UnexpectedEof) => break,
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

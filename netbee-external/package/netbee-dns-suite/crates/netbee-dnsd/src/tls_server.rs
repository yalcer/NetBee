// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Inbound DNS-over-TLS (`:853`) and DNS-over-HTTPS (`https://*/dns-query`)
//! server listeners powered by OpenSSL 3, plus PEM/base64 helpers and Apple
//! `.mobileconfig` XML plist generation.
//!
//! DoQ (DNS-over-QUIC) is intentionally excluded per NetBee OS architecture.

use std::fs;
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use netbee_ipc::atomic_io::write_atomic;
use netbee_ipc::json::JsonValue;
use netbee_ipc::unix_http::percent_decode;

use crate::config::{str_array, TlsConfig};
use crate::dns_wire::MAX_TCP_DNS_LEN;
use crate::server::{ConnLimiter, DnsRuntime};
use crate::tls::{validate_pem_pair, CertValidationInfo, TlsServerCtx, TlsServerStream};

const MAX_TLS_CONNS: usize = 64;
const MAX_TLS_CONNS_PER_IP: usize = 8;
const TLS_WORKER_STACK_BYTES: usize = 512 * 1024;
const DOT_CONN_MAX_LIFETIME: Duration = Duration::from_secs(30);
const DOT_FRAME_TIMEOUT: Duration = Duration::from_secs(5);
const DOH_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Decodes PEM input that may be either raw PEM text (`-----BEGIN ...`) or
/// base64-encoded PEM (as submitted by Hive's `window.btoa()`).
pub fn decode_maybe_base64_pem(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains("-----BEGIN") {
        return trimmed.to_string();
    }
    if let Ok(bytes) = base64_decode(trimmed) {
        if let Ok(s) = String::from_utf8(bytes) {
            if s.contains("-----BEGIN") {
                return s;
            }
        }
    }
    trimmed.to_string()
}

pub fn encode_base64_pem(pem: &str) -> String {
    if pem.is_empty() {
        String::new()
    } else {
        base64_encode(pem.as_bytes())
    }
}

/// Resolves effective cert & key PEM contents from inline config or filesystem paths.
pub fn resolve_pem_material(tls: &TlsConfig, fallback_saved_key: &str) -> (String, String) {
    let cert_pem = if !tls.certificate_chain.trim().is_empty() {
        decode_maybe_base64_pem(&tls.certificate_chain)
    } else if !tls.certificate_path.trim().is_empty() {
        fs::read_to_string(tls.certificate_path.trim()).unwrap_or_default()
    } else {
        String::new()
    };

    let key_pem = if !tls.private_key.trim().is_empty() {
        decode_maybe_base64_pem(&tls.private_key)
    } else if !tls.private_key_path.trim().is_empty() {
        fs::read_to_string(tls.private_key_path.trim()).unwrap_or_default()
    } else {
        fallback_saved_key.to_string()
    };

    (cert_pem, key_pem)
}

/// Builds the `/control/tls/status` and `/control/tls/validate` JSON response
/// (never echoing `private_key` back to callers!).
pub fn tls_status_json(tls: &TlsConfig, info: &CertValidationInfo) -> JsonValue {
    let mut o = JsonValue::object();
    o.insert("enabled", tls.enabled.into());
    o.insert("server_name", tls.server_name.clone().into());
    o.insert("force_https", tls.force_https.into());
    o.insert("port_https", (tls.port_https as u32).into());
    o.insert("port_dns_over_tls", (tls.port_dns_over_tls as u32).into());
    // DoQ is permanently disabled in NetBee OS.
    o.insert("port_dns_over_quic", 0i64.into());
    o.insert("serve_plain_dns", true.into());
    o.insert("certificate_path", tls.certificate_path.clone().into());
    o.insert("private_key_path", tls.private_key_path.clone().into());
    o.insert(
        "certificate_chain",
        encode_base64_pem(&decode_maybe_base64_pem(&tls.certificate_chain)).into(),
    );
    o.insert(
        "private_key_saved",
        (!tls.private_key.trim().is_empty() || !tls.private_key_path.trim().is_empty()).into(),
    );
    o.insert("valid_cert", info.valid_cert.into());
    o.insert("valid_chain", info.valid_chain.into());
    o.insert("valid_key", info.valid_key.into());
    o.insert("valid_pair", info.valid_pair.into());
    o.insert("key_type", info.key_type.clone().into());
    o.insert("subject", info.subject.clone().into());
    o.insert("issuer", info.issuer.clone().into());
    o.insert("not_before", info.not_before.clone().into());
    o.insert("not_after", info.not_after.clone().into());
    o.insert("dns_names", str_array(&info.dns_names));
    o.insert("warning_validation", info.warning_validation.clone().into());
    o
}

/// Generates an Apple iOS / macOS `.mobileconfig` XML profile for DoH or DoT.
pub fn build_apple_mobileconfig(
    protocol: &str,
    host: &str,
    client_id: &str,
    port_https: u16,
    port_dot: u16,
) -> String {
    let clean_host = xml_escape(host.trim());
    let clean_cid = xml_escape(client_id.trim());
    let suffix = if clean_cid.is_empty() {
        String::new()
    } else {
        format!("/{clean_cid}")
    };

    let (proto_label, settings_xml) = if protocol == "dot" {
        let server = if clean_cid.is_empty() {
            clean_host.clone()
        } else {
            format!("{clean_cid}.{clean_host}")
        };
        let port_line = if port_dot != 0 && port_dot != 853 {
            format!("        <key>ServerPort</key>\n        <integer>{port_dot}</integer>\n")
        } else {
            String::new()
        };
        (
            "DNS-over-TLS",
            format!(
                "        <key>DNSProtocol</key>\n        <string>TLS</string>\n        <key>ServerName</key>\n        <string>{server}</string>\n{port_line}"
            ),
        )
    } else {
        let authority = if port_https != 0 && port_https != 443 {
            format!("{clean_host}:{port_https}")
        } else {
            clean_host.clone()
        };
        (
            "DNS-over-HTTPS",
            format!(
                "        <key>DNSProtocol</key>\n        <string>HTTPS</string>\n        <key>ServerURL</key>\n        <string>https://{authority}/dns-query{suffix}</string>\n"
            ),
        )
    };

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>DNSSettings</key>
      <dict>
{settings_xml}      </dict>
      <key>PayloadDescription</key>
      <string>Configures NetBee OS {proto_label} encrypted DNS</string>
      <key>PayloadDisplayName</key>
      <string>NetBee {proto_label} ({clean_host})</string>
      <key>PayloadIdentifier</key>
      <string>org.netbee.dns.{protocol}.settings</string>
      <key>PayloadType</key>
      <string>com.apple.dnsSettings.managed</string>
      <key>PayloadUUID</key>
      <string>7d4e2f10-8a5c-4b3e-9f11-4e6574420001</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>Adds NetBee OS {proto_label} encrypted DNS to this device</string>
  <key>PayloadDisplayName</key>
  <string>NetBee OS {proto_label}</string>
  <key>PayloadIdentifier</key>
  <string>org.netbee.dns.{protocol}.profile</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>7d4e2f10-8a5c-4b3e-9f11-4e6574420002</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
"#
    )
}

/// Supervises optional inbound DoT (`:853`) and DoH (`port_https`) TLS
/// listeners, hot-reloading automatically whenever `tls_gen` increments.
pub fn run_tls_listeners(runtime: Arc<DnsRuntime>, running: Arc<AtomicBool>) {
    let mut current_gen = 0u64;
    let mut stop_child: Option<Arc<AtomicBool>> = None;
    let mut handles: Vec<std::thread::JoinHandle<()>> = Vec::new();

    while running.load(Ordering::Relaxed) {
        let target_gen = runtime.tls_gen.load(Ordering::Acquire);
        if target_gen != current_gen {
            if let Some(flag) = stop_child.take() {
                flag.store(false, Ordering::Relaxed);
                for h in handles.drain(..) {
                    let _ = h.join();
                }
            }

            let (tls_cfg, bind_hosts) = {
                let cfg = runtime
                    .config
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                (cfg.tls.clone(), cfg.bind_hosts.clone())
            };

            if tls_cfg.enabled && (tls_cfg.port_dns_over_tls > 0 || tls_cfg.port_https > 0) {
                if let Some(ctx) = build_server_ctx(&tls_cfg, &runtime.data_dir) {
                    let ctx = Arc::new(ctx);
                    let gen_running = Arc::new(AtomicBool::new(true));

                    for host in &bind_hosts {
                        let Ok(ip) = host.trim().parse::<IpAddr>() else {
                            continue;
                        };
                        if tls_cfg.port_dns_over_tls > 0 {
                            let addr = SocketAddr::new(ip, tls_cfg.port_dns_over_tls);
                            if let Ok(listener) = TcpListener::bind(addr) {
                                let _ = listener.set_nonblocking(true);
                                let rt_c = Arc::clone(&runtime);
                                let ctx_c = Arc::clone(&ctx);
                                let run_c = Arc::clone(&gen_running);
                                let glob_c = Arc::clone(&running);
                                handles.push(std::thread::spawn(move || {
                                    serve_tls_accept(listener, ctx_c, rt_c, run_c, glob_c, false);
                                }));
                            }
                        }
                        if tls_cfg.port_https > 0 {
                            let addr = SocketAddr::new(ip, tls_cfg.port_https);
                            if let Ok(listener) = TcpListener::bind(addr) {
                                let _ = listener.set_nonblocking(true);
                                let rt_c = Arc::clone(&runtime);
                                let ctx_c = Arc::clone(&ctx);
                                let run_c = Arc::clone(&gen_running);
                                let glob_c = Arc::clone(&running);
                                handles.push(std::thread::spawn(move || {
                                    serve_tls_accept(listener, ctx_c, rt_c, run_c, glob_c, true);
                                }));
                            }
                        }
                    }
                    stop_child = Some(gen_running);
                }
            }
            current_gen = target_gen;
        }
        std::thread::sleep(Duration::from_millis(500));
    }

    if let Some(flag) = stop_child.take() {
        flag.store(false, Ordering::Relaxed);
        for h in handles.drain(..) {
            let _ = h.join();
        }
    }
}

fn build_server_ctx(tls: &TlsConfig, data_dir: &Path) -> Option<TlsServerCtx> {
    let (cert_pem, key_pem) = resolve_pem_material(tls, "");
    let info = validate_pem_pair(&cert_pem, &key_pem);
    if !info.valid_pair {
        eprintln!(
            "netbee-dnsd: TLS listener skipped ({})",
            info.warning_validation
        );
        return None;
    }

    // Materialize inline PEM to root-only 0600 files for OpenSSL SSL_CTX_use_certificate_chain_file.
    let cert_file = data_dir.join("runtime_tls_cert.pem");
    let key_file = data_dir.join("runtime_tls_key.pem");
    write_atomic(&cert_file, cert_pem.as_bytes(), 0o600).ok()?;
    write_atomic(&key_file, key_pem.as_bytes(), 0o600).ok()?;
    TlsServerCtx::from_pem_files(cert_file.to_str()?, key_file.to_str()?).ok()
}

fn serve_tls_accept(
    listener: TcpListener,
    ctx: Arc<TlsServerCtx>,
    runtime: Arc<DnsRuntime>,
    gen_running: Arc<AtomicBool>,
    global_running: Arc<AtomicBool>,
    is_doh: bool,
) {
    use std::os::fd::AsRawFd;
    let limiter = ConnLimiter::new(MAX_TLS_CONNS, MAX_TLS_CONNS_PER_IP);
    let listener_fd = listener.as_raw_fd();
    while gen_running.load(Ordering::Relaxed) && global_running.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((tcp, peer)) => {
                let Some(permit) = limiter.try_acquire(peer.ip()) else {
                    drop(tcp);
                    continue;
                };
                let ctx_c = Arc::clone(&ctx);
                let rt_c = Arc::clone(&runtime);
                let builder = std::thread::Builder::new().stack_size(TLS_WORKER_STACK_BYTES);
                let _ = builder.spawn(move || {
                    let _permit = permit;
                    let _ = tcp.set_nonblocking(false);
                    if let Ok(mut tls_stream) = ctx_c.accept(tcp, Duration::from_secs(5)) {
                        if is_doh {
                            let _ = handle_doh_conn(&mut tls_stream, peer.ip(), &rt_c);
                        } else {
                            let _ = handle_dot_conn(&mut tls_stream, peer.ip(), &rt_c);
                        }
                    }
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let _ = netbee_ipc::netutil::poll_readable(listener_fd, 500);
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn handle_dot_conn(
    stream: &mut TlsServerStream,
    client_ip: IpAddr,
    runtime: &Arc<DnsRuntime>,
) -> io::Result<()> {
    let conn_deadline = Instant::now() + DOT_CONN_MAX_LIFETIME;
    for _ in 0..64 {
        let now = Instant::now();
        if now >= conn_deadline {
            return Ok(());
        }
        let frame_deadline = (now + DOT_FRAME_TIMEOUT).min(conn_deadline);
        let mut len_buf = [0u8; 2];
        if read_exact_server_tls(stream, &mut len_buf, frame_deadline).is_err() {
            return Ok(());
        }
        let msg_len = u16::from_be_bytes(len_buf) as usize;
        if !(12..=MAX_TCP_DNS_LEN).contains(&msg_len) {
            return Ok(());
        }
        let mut msg = vec![0u8; msg_len];
        read_exact_server_tls(stream, &mut msg, frame_deadline)?;
        let res = runtime.resolve_query(&msg, client_ip);
        let mut frame = Vec::with_capacity(2 + res.wire.len());
        frame.extend_from_slice(&(res.wire.len() as u16).to_be_bytes());
        frame.extend_from_slice(&res.wire);
        stream.write_all_tls(&frame)?;
    }
    Ok(())
}

/// RFC 8484 DNS-over-HTTPS (`/dns-query`) handler supporting both POST
/// `application/dns-message` and GET `?dns=<base64url>`.
fn handle_doh_conn(
    stream: &mut TlsServerStream,
    client_ip: IpAddr,
    runtime: &Arc<DnsRuntime>,
) -> io::Result<()> {
    let deadline = Instant::now() + DOH_REQUEST_TIMEOUT;
    let mut raw = Vec::with_capacity(2048);
    let mut buf = [0u8; 2048];
    let header_end = loop {
        let rem = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "DoH header timeout"))?;
        stream.set_read_timeout(rem)?;
        let n = stream.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() > 16_384 {
            return Ok(());
        }
    };

    let head = std::str::from_utf8(&raw[..header_end]).unwrap_or("");
    let first_line = head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    let dns_query = if method == "POST" && target.starts_with("/dns-query") {
        let content_len = head
            .lines()
            .skip(1)
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("content-length") {
                    v.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0)
            .min(MAX_TCP_DNS_LEN);
        let mut body = raw[header_end + 4..].to_vec();
        while body.len() < content_len {
            let rem = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "DoH body timeout"))?;
            stream.set_read_timeout(rem)?;
            let n = stream.read(&mut buf)?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&buf[..n]);
        }
        body.truncate(content_len);
        body
    } else if method == "GET" && target.starts_with("/dns-query") {
        let dns_b64 = target
            .split_once('?')
            .and_then(|(_, qs)| qs.split('&').find_map(|kv| kv.strip_prefix("dns=")))
            .map(percent_decode)
            .unwrap_or_default();
        base64_decode(&dns_b64).unwrap_or_default()
    } else {
        let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all_tls(resp.as_bytes());
        return Ok(());
    };

    if dns_query.len() < 12 {
        let resp = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all_tls(resp.as_bytes());
        return Ok(());
    }

    let resolved = runtime.resolve_query(&dns_query, client_ip);
    let resp_head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nCache-Control: max-age=0\r\nConnection: close\r\n\r\n",
        resolved.wire.len()
    );
    stream.write_all_tls(resp_head.as_bytes())?;
    stream.write_all_tls(&resolved.wire)?;
    Ok(())
}

fn read_exact_server_tls(
    stream: &mut TlsServerStream,
    mut buf: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !buf.is_empty() {
        let rem = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "DoT read deadline exceeded"))?;
        stream.set_read_timeout(rem)?;
        let n = stream.read(buf)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF"));
        }
        buf = &mut buf[n..];
    }
    Ok(())
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

const B64_ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHA[((n >> 18) & 63) as usize] as char);
        out.push(B64_ALPHA[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64_ALPHA[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64_ALPHA[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Decodes standard Base64 or URL-safe Base64 (RFC 4648 §4 & §5, with or without `=`).
pub fn base64_decode(input: &str) -> Result<Vec<u8>, &'static str> {
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if matches!(b, b' ' | b'\r' | b'\n' | b'\t' | b'=') {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err("invalid base64 byte"),
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut i = 0;
    while i + 1 < vals.len() {
        let a = vals[i] as u32;
        let b = vals[i + 1] as u32;
        out.push(((a << 2) | (b >> 4)) as u8);
        if i + 2 < vals.len() {
            let c = vals[i + 2] as u32;
            out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
            if i + 3 < vals.len() {
                let d = vals[i + 3] as u32;
                out.push((((c & 0x03) << 6) | d) as u8);
            }
        }
        i += 4;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_and_mobileconfig_generation() {
        let pem = "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----";
        let b64 = base64_encode(pem.as_bytes());
        assert_eq!(decode_maybe_base64_pem(&b64), pem);
        assert_eq!(decode_maybe_base64_pem(pem), pem);

        let doh = build_apple_mobileconfig("doh", "dns.netbee.lan", "iphone", 8443, 853);
        assert!(doh.contains("https://dns.netbee.lan:8443/dns-query/iphone"));
        let dot = build_apple_mobileconfig("dot", "dns.netbee.lan", "", 0, 853);
        assert!(dot.contains("<string>TLS</string>"));
        assert!(dot.contains("<string>dns.netbee.lan</string>"));
    }
}

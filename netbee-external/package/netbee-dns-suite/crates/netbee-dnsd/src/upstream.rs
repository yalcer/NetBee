// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Multi-protocol DNS upstream forwarder supporting Plain UDP, TCP, DoT
//! (`tls://`), and DoH (`https://`) via hardened system OpenSSL 3.
//!
//! Deliberately excludes DoQ (`quic://`/`h3://`) per NetBee OS architecture.
//! Supports `parallel`, `fastest_addr`, and `load_balance` selection modes,
//! domain-specific routing (`[/domain/]upstream`), bootstrap DNS resolution,
//! and `/control/test_upstream_dns`.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::dns_wire::{
    build_query_packet, inspect_response, parse_header, RCODE_SERVFAIL, TYPE_A, TYPE_AAAA,
};
use crate::tls::TlsClientStream;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamProto {
    Udp,
    Tcp,
    Dot,
    Doh { path: String },
}

#[derive(Debug, Clone)]
pub struct UpstreamSpec {
    pub raw: String,
    pub domains: Vec<String>, // empty = default global upstream
    pub proto: UpstreamProto,
    pub host: String,
    pub port: u16,
}

impl UpstreamSpec {
    /// Parses one upstream resolver specification line.
    /// Returns `Ok(None)` for blank lines or `#` comments.
    pub fn parse(line: &str) -> Result<Option<Self>, String> {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return Ok(None);
        }

        // Optional domain-specific prefix: `[/example.corp/local/]10.0.0.1`
        let (domains, addr_part) = if let Some(rest) = trimmed.strip_prefix("[/") {
            let Some((dom_list, after)) = rest.split_once("/]") else {
                return Err(format!("malformed domain upstream prefix in '{trimmed}'"));
            };
            let domains: Vec<String> = dom_list
                .split('/')
                .map(|d| d.trim().trim_matches('.').to_ascii_lowercase())
                .filter(|d| !d.is_empty())
                .collect();
            (domains, after.trim())
        } else {
            (Vec::new(), trimmed)
        };

        let lower = addr_part.to_ascii_lowercase();
        if lower.starts_with("quic://") || lower.starts_with("h3://") {
            return Err(
                "DoQ/QUIC upstreams are disabled in NetBee OS; use https://, tls://, or plain DNS"
                    .to_string(),
            );
        }

        let (proto, host, port) = if let Some(rest) = addr_part.strip_prefix("https://") {
            let (authority, path) = match rest.split_once('/') {
                Some((a, p)) => (a, format!("/{p}")),
                None => (rest, "/dns-query".to_string()),
            };
            let (h, p) = split_host_port(authority, 443)?;
            (UpstreamProto::Doh { path }, h, p)
        } else if let Some(rest) = addr_part.strip_prefix("tls://") {
            let authority = rest.split('/').next().unwrap_or(rest);
            let (h, p) = split_host_port(authority, 853)?;
            (UpstreamProto::Dot, h, p)
        } else if let Some(rest) = addr_part.strip_prefix("tcp://") {
            let (h, p) = split_host_port(rest, 53)?;
            (UpstreamProto::Tcp, h, p)
        } else if let Some(rest) = addr_part.strip_prefix("udp://") {
            let (h, p) = split_host_port(rest, 53)?;
            (UpstreamProto::Udp, h, p)
        } else {
            let (h, p) = split_host_port(addr_part, 53)?;
            (UpstreamProto::Udp, h, p)
        };

        if host.is_empty()
            || port == 0
            || host.contains(['\r', '\n', ' '])
            || matches!(proto, UpstreamProto::Doh { ref path } if path.contains(['\r', '\n', ' ']))
        {
            return Err(format!("invalid upstream address '{trimmed}'"));
        }

        Ok(Some(Self {
            raw: trimmed.to_string(),
            domains,
            proto,
            host,
            port,
        }))
    }

    pub fn matches_domain(&self, qname_lower: &str) -> bool {
        self.domains.iter().any(|d| {
            qname_lower == d
                || (qname_lower.len() > d.len()
                    && qname_lower.ends_with(d)
                    && qname_lower.as_bytes()[qname_lower.len() - d.len() - 1] == b'.')
        })
    }
}

/// Returns true if any configured `[/domain/]upstream` rule explicitly routes `qname_lower`.
pub fn has_domain_specific_upstream(qname_lower: &str, upstreams_raw: &[String]) -> bool {
    upstreams_raw.iter().any(|line| {
        UpstreamSpec::parse(line)
            .ok()
            .flatten()
            .is_some_and(|spec| !spec.domains.is_empty() && spec.matches_domain(qname_lower))
    })
}

fn split_host_port(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    let auth = authority.trim();
    if auth.is_empty() {
        return Err("empty upstream host".to_string());
    }
    if let Some(rest) = auth.strip_prefix('[') {
        let Some((ip6, tail)) = rest.split_once(']') else {
            return Err(format!("unclosed IPv6 bracket in '{auth}'"));
        };
        let port = if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| format!("invalid port '{p_str}'"))?
        } else {
            default_port
        };
        return Ok((ip6.to_string(), port));
    }
    if auth.parse::<IpAddr>().is_ok() {
        return Ok((auth.to_string(), default_port));
    }
    if let Some((h, p_str)) = auth.rsplit_once(':') {
        if let Ok(p) = p_str.parse::<u16>() {
            return Ok((h.to_string(), p));
        }
    }
    Ok((auth.to_string(), default_port))
}

struct BootstrapEntry {
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

const MAX_IDLE_TLS_PER_UPSTREAM: usize = 4;
const TLS_POOL_IDLE_TTL: Duration = Duration::from_secs(45);
/// Global cap on concurrent detached upstream worker threads spawned by
/// `execute_parallel` so single-upstream blackholing or LAN cache-miss bursts
/// can never trigger `EAGAIN` / `panic = "abort"`.
const MAX_PARALLEL_WORKERS: usize = 128;
const PARALLEL_WORKER_STACK_BYTES: usize = 256 * 1024;

/// Manages upstream forwarding, bootstrap IP resolution, and latency tracking.
pub struct UpstreamPool {
    bootstrap_cache: RwLock<HashMap<String, BootstrapEntry>>,
    rr_cursor: AtomicUsize,
    /// Exponential moving average RTT in microseconds per upstream raw spec.
    ema_rtt_us: Mutex<HashMap<String, u64>>,
    /// Warm TLS 1.2/1.3 keep-alive connection pool shared across DoH and DoT queries.
    tls_pool: TlsConnPool,
    /// Tracks active detached parallel upstream threads across all queries.
    active_parallel_workers: Arc<AtomicUsize>,
}

struct ParallelWorkerPermit {
    counter: Arc<AtomicUsize>,
}

impl ParallelWorkerPermit {
    fn try_acquire(counter: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        let mut cur = counter.load(Ordering::Relaxed);
        while cur < limit {
            match counter.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Some(Self {
                        counter: Arc::clone(counter),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
        None
    }
}

impl Drop for ParallelWorkerPermit {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

struct PooledSlot<T> {
    item: T,
    last_used: Instant,
}

type TlsConnPool = Arc<Mutex<HashMap<String, Vec<PooledSlot<TlsClientStream>>>>>;

/// Evicts expired idle connections across all upstream keys and returns them
/// so the caller can drop (and run blocking `SSL_shutdown`) OUTSIDE the pool mutex.
fn prune_expired_pool_entries<T>(
    map: &mut HashMap<String, Vec<PooledSlot<T>>>,
    now: Instant,
    ttl: Duration,
) -> Vec<T> {
    let mut expired = Vec::new();
    map.retain(|_, list| {
        let mut keep = Vec::with_capacity(list.len());
        for slot in list.drain(..) {
            if now.saturating_duration_since(slot.last_used) <= ttl {
                keep.push(slot);
            } else {
                expired.push(slot.item);
            }
        }
        *list = keep;
        !list.is_empty()
    });
    expired
}

fn checkout_tls(pool: &TlsConnPool, key: &str, timeout: Duration) -> Option<TlsClientStream> {
    let (found, expired) = {
        let mut map = pool.lock().ok()?;
        let now = Instant::now();
        let mut found = None;
        let mut expired = Vec::new();
        if let Some(list) = map.get_mut(key) {
            while let Some(entry) = list.pop() {
                if now.saturating_duration_since(entry.last_used) <= TLS_POOL_IDLE_TTL {
                    entry.item.set_timeouts(timeout);
                    found = Some(entry.item);
                    break;
                }
                expired.push(entry.item);
            }
        }
        expired.extend(prune_expired_pool_entries(&mut map, now, TLS_POOL_IDLE_TTL));
        (found, expired)
    };
    // Drop expired TLS streams outside tls_pool mutex so SSL_shutdown never stalls peers.
    drop(expired);
    found
}

fn checkin_tls(pool: &TlsConnPool, key: String, stream: TlsClientStream) {
    let (expired, rejected) = match pool.lock() {
        Ok(mut map) => {
            let now = Instant::now();
            let expired = prune_expired_pool_entries(&mut map, now, TLS_POOL_IDLE_TTL);
            let list = map.entry(key).or_default();
            let rejected = if list.len() < MAX_IDLE_TLS_PER_UPSTREAM {
                list.push(PooledSlot {
                    item: stream,
                    last_used: now,
                });
                None
            } else {
                Some(stream)
            };
            (expired, rejected)
        }
        Err(_) => (Vec::new(), Some(stream)),
    };
    drop(expired);
    drop(rejected);
}

pub struct ForwardConfig<'a> {
    pub upstreams: &'a [String],
    pub fallbacks: &'a [String],
    pub bootstrap: &'a [String],
    pub mode: &'a str,
    pub timeout: Duration,
}

impl UpstreamPool {
    pub fn new() -> Self {
        Self {
            bootstrap_cache: RwLock::new(HashMap::new()),
            rr_cursor: AtomicUsize::new(0),
            ema_rtt_us: Mutex::new(HashMap::new()),
            tls_pool: Arc::new(Mutex::new(HashMap::new())),
            active_parallel_workers: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Forwards `query_wire` for `qname_lower` across configured upstreams
    /// (with domain-specific matching and fallback_dns resilience).
    /// Returns `(response_wire, upstream_label)` on success.
    pub fn forward(
        &self,
        qname_lower: &str,
        query_wire: &[u8],
        fcfg: &ForwardConfig<'_>,
    ) -> Result<(Vec<u8>, String), String> {
        let upstreams_raw = fcfg.upstreams;
        let fallback_raw = fcfg.fallbacks;
        let bootstrap_raw = fcfg.bootstrap;
        let upstream_mode = fcfg.mode;
        let timeout = fcfg.timeout;
        let parsed: Vec<UpstreamSpec> = upstreams_raw
            .iter()
            .filter_map(|s| UpstreamSpec::parse(s).ok().flatten())
            .collect();

        // Check domain-specific rules first (longest matching domain wins).
        let mut specific: Vec<UpstreamSpec> = parsed
            .iter()
            .filter(|u| !u.domains.is_empty() && u.matches_domain(qname_lower))
            .cloned()
            .collect();
        if !specific.is_empty() {
            specific.sort_by(|a, b| {
                let la = a.domains.iter().map(String::len).max().unwrap_or(0);
                let lb = b.domains.iter().map(String::len).max().unwrap_or(0);
                lb.cmp(&la)
            });
            if let Ok(res) = self.execute_set(&specific, query_wire, bootstrap_raw, upstream_mode, timeout) {
                return Ok(res);
            }
        }

        let globals: Vec<UpstreamSpec> = parsed
            .into_iter()
            .filter(|u| u.domains.is_empty())
            .collect();
        if !globals.is_empty() {
            if let Ok(res) = self.execute_set(&globals, query_wire, bootstrap_raw, upstream_mode, timeout) {
                return Ok(res);
            }
        }

        // Fallback upstreams when primary servers fail or time out.
        let fallbacks: Vec<UpstreamSpec> = fallback_raw
            .iter()
            .filter_map(|s| UpstreamSpec::parse(s).ok().flatten())
            .collect();
        if !fallbacks.is_empty() {
            return self.execute_set(&fallbacks, query_wire, bootstrap_raw, "load_balance", timeout);
        }

        Err("all DNS upstreams failed".to_string())
    }

    fn execute_set(
        &self,
        specs: &[UpstreamSpec],
        query_wire: &[u8],
        bootstrap_raw: &[String],
        mode: &str,
        timeout: Duration,
    ) -> Result<(Vec<u8>, String), String> {
        if specs.is_empty() {
            return Err("no upstreams configured".to_string());
        }
        if specs.len() == 1 {
            let wire = self.exchange_one(&specs[0], query_wire, bootstrap_raw, timeout)?;
            return Ok((wire, specs[0].raw.clone()));
        }

        match mode {
            "parallel" => self.execute_parallel(specs, query_wire, bootstrap_raw, timeout),
            "fastest_addr" => {
                // Sort by lowest observed EMA latency, trying fastest first with failover.
                let mut ordered = specs.to_vec();
                if let Ok(map) = self.ema_rtt_us.lock() {
                    ordered.sort_by_key(|u| map.get(&u.raw).copied().unwrap_or(50_000));
                }
                let mut last_err = String::new();
                for spec in &ordered {
                    match self.exchange_one(spec, query_wire, bootstrap_raw, timeout) {
                        Ok(wire) => return Ok((wire, spec.raw.clone())),
                        Err(e) => last_err = e,
                    }
                }
                Err(last_err)
            }
            // "load_balance" or default: round-robin with immediate failover
            _ => {
                let start = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % specs.len();
                let mut last_err = String::new();
                for offset in 0..specs.len() {
                    let spec = &specs[(start + offset) % specs.len()];
                    match self.exchange_one(spec, query_wire, bootstrap_raw, timeout) {
                        Ok(wire) => return Ok((wire, spec.raw.clone())),
                        Err(e) => last_err = e,
                    }
                }
                Err(last_err)
            }
        }
    }

    fn execute_parallel(
        &self,
        specs: &[UpstreamSpec],
        query_wire: &[u8],
        bootstrap_raw: &[String],
        timeout: Duration,
    ) -> Result<(Vec<u8>, String), String> {
        let (tx, rx) = std::sync::mpsc::channel::<Result<(Vec<u8>, String), String>>();
        let count = specs.len().min(6);
        let qbuf = Arc::new(query_wire.to_vec());
        let boot = Arc::new(bootstrap_raw.to_vec());
        let deadline = Instant::now() + timeout;

        // Resolve candidate IPs upfront within the shared query deadline.
        let mut jobs = Vec::with_capacity(count);
        for spec in &specs[..count] {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            let resolved = self.resolve_upstream_ips(spec, &boot, rem);
            jobs.push((spec.clone(), resolved));
        }

        let first_fallback = jobs.first().cloned();
        let mut spawned = 0usize;
        for (spec, resolved) in jobs {
            let Some(permit) =
                ParallelWorkerPermit::try_acquire(&self.active_parallel_workers, MAX_PARALLEL_WORKERS)
            else {
                continue;
            };
            let tx_c = tx.clone();
            let q_c = Arc::clone(&qbuf);
            let pool_c = Arc::clone(&self.tls_pool);
            let builder = std::thread::Builder::new().stack_size(PARALLEL_WORKER_STACK_BYTES);
            if builder
                .spawn(move || {
                    let _permit = permit;
                    let res = match resolved {
                        Ok(ips) => exchange_with_ips(&spec, &ips, &q_c, deadline, &pool_c)
                            .map(|wire| (wire, spec.raw.clone())),
                        Err(e) => Err(e),
                    };
                    let _ = tx_c.send(res);
                })
                .is_ok()
            {
                spawned += 1;
            }
        }
        drop(tx);

        // If every parallel slot was busy (or OS thread creation failed), fall back to
        // executing one candidate inline on the current bounded UDP/TCP worker thread.
        if spawned == 0 {
            if let Some((spec, resolved)) = first_fallback {
                let ips = resolved?;
                let wire = exchange_with_ips(&spec, &ips, &qbuf, deadline, &self.tls_pool)?;
                return Ok((wire, spec.raw));
            }
            return Err("upstream parallel concurrency limit reached".to_string());
        }

        let mut fallback_servfail: Option<(Vec<u8>, String)> = None;
        let mut last_err = "parallel upstreams failed".to_string();

        for _ in 0..spawned {
            let remain = deadline.saturating_duration_since(Instant::now());
            if remain.is_zero() {
                break;
            }
            match rx.recv_timeout(remain) {
                Ok(Ok((wire, label))) => {
                    let rcode = parse_header(&wire)
                        .map(|h| h.rcode())
                        .unwrap_or(RCODE_SERVFAIL);
                    if rcode != RCODE_SERVFAIL {
                        return Ok((wire, label));
                    }
                    fallback_servfail = Some((wire, label));
                }
                Ok(Err(e)) => last_err = e,
                Err(_) => break,
            }
        }

        if let Some(sf) = fallback_servfail {
            return Ok(sf);
        }
        Err(last_err)
    }

    pub fn exchange_one(
        &self,
        spec: &UpstreamSpec,
        query_wire: &[u8],
        bootstrap_raw: &[String],
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        let deadline = Instant::now() + timeout;
        let ips = self.resolve_upstream_ips(spec, bootstrap_raw, timeout)?;
        let started = Instant::now();
        let res = exchange_with_ips(spec, &ips, query_wire, deadline, &self.tls_pool);
        let sample_us = if res.is_ok() {
            started.elapsed().as_micros() as u64
        } else {
            // Penalize failing/unreachable upstreams so fastest_addr immediately
            // demotes dead resolvers instead of sticking to a stale fast EMA.
            (timeout.as_micros() as u64).max(2_000_000)
        };
        if let Ok(mut map) = self.ema_rtt_us.lock() {
            if !map.contains_key(&spec.raw) && map.len() >= 256 {
                map.clear();
            }
            let entry = map.entry(spec.raw.clone()).or_insert(sample_us);
            *entry = if res.is_ok() {
                (*entry * 3 + sample_us) / 4
            } else {
                (*entry + sample_us * 3) / 4
            };
        }
        res
    }

    /// Probes every upstream in `/control/test_upstream_dns`, returning a map
    /// of `upstream_spec -> "OK" | "<error message>"`.
    pub fn test_upstreams(
        &self,
        upstreams: &[String],
        bootstrap: &[String],
    ) -> Vec<(String, String)> {
        let test_query = build_query_packet(0x4e42, "example.com", TYPE_A, false, None);
        let timeout = Duration::from_secs(5);
        let mut results = Vec::new();
        for raw in upstreams {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            match UpstreamSpec::parse(trimmed) {
                Ok(Some(spec)) => match self.exchange_one(&spec, &test_query, bootstrap, timeout) {
                    Ok(_) => results.push((trimmed.to_string(), "OK".to_string())),
                    Err(e) => results.push((trimmed.to_string(), e)),
                },
                Ok(None) => {}
                Err(e) => results.push((trimmed.to_string(), e)),
            }
        }
        results
    }

    fn resolve_upstream_ips(
        &self,
        spec: &UpstreamSpec,
        bootstrap_raw: &[String],
        timeout: Duration,
    ) -> Result<Vec<IpAddr>, String> {
        if let Ok(ip) = spec.host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }

        // Check in-memory bootstrap IP cache first.
        {
            let guard = self
                .bootstrap_cache
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(entry) = guard.get(&spec.host) {
                if Instant::now() < entry.expires_at && !entry.ips.is_empty() {
                    return Ok(entry.ips.clone());
                }
            }
        }

        // Query bootstrap DNS servers directly over UDP :53 (never relying on /etc/resolv.conf -> 127.0.0.1!).
        let boot_servers: Vec<SocketAddr> = bootstrap_raw
            .iter()
            .filter_map(|s| {
                let t = s.trim();
                if let Ok(sa) = t.parse::<SocketAddr>() {
                    Some(sa)
                } else if let Ok(ip) = t.parse::<IpAddr>() {
                    Some(SocketAddr::new(ip, 53))
                } else {
                    None
                }
            })
            .collect();
        let servers = if boot_servers.is_empty() {
            vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 53),
            ]
        } else {
            boot_servers
        };

        let mut ips = Vec::new();
        let mut min_ttl = 300u32;
        let qpkt = build_query_packet(crate::dns_wire::random_txid(), &spec.host, TYPE_A, false, None);
        for srv in &servers {
            if let Ok(resp) = exchange_udp(*srv, &qpkt, timeout.min(Duration::from_secs(3))) {
                let (_, ttl, answers) = inspect_response(&resp);
                for ans in answers {
                    if ans.rtype == TYPE_A || ans.rtype == TYPE_AAAA {
                        if let Ok(ip) = ans.value.parse::<IpAddr>() {
                            ips.push(ip);
                        }
                    }
                }
                if !ips.is_empty() {
                    min_ttl = ttl.clamp(60, 3600);
                    break;
                }
            }
        }

        if ips.is_empty() {
            return Err(format!("bootstrap DNS could not resolve '{}'", spec.host));
        }

        let mut guard = self
            .bootstrap_cache
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Instant::now();
        if !guard.contains_key(&spec.host) && guard.len() >= 256 {
            guard.retain(|_, v| now < v.expires_at);
            if guard.len() >= 256 {
                guard.clear();
            }
        }
        guard.insert(
            spec.host.clone(),
            BootstrapEntry {
                ips: ips.clone(),
                expires_at: now + Duration::from_secs(min_ttl as u64),
            },
        );
        Ok(ips)
    }
}

fn exchange_with_ips(
    spec: &UpstreamSpec,
    ips: &[IpAddr],
    query_wire: &[u8],
    deadline: Instant,
    tls_pool: &TlsConnPool,
) -> Result<Vec<u8>, String> {
    let mut last_err = String::from("no upstream IP reachable");
    for &ip in ips.iter().take(2) {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            last_err = "upstream deadline exceeded".to_string();
            break;
        }
        let addr = SocketAddr::new(ip, spec.port);
        let res = match &spec.proto {
            UpstreamProto::Udp => match exchange_udp(addr, query_wire, rem) {
                Ok(resp) => {
                    // RFC 1035: retry over TCP automatically if upstream set TC (truncated) bit.
                    if parse_header(&resp).is_ok_and(|h| h.tc()) {
                        let tcp_rem = deadline.saturating_duration_since(Instant::now());
                        if tcp_rem.is_zero() {
                            Ok(resp)
                        } else {
                            exchange_tcp(addr, query_wire, tcp_rem).or(Ok(resp))
                        }
                    } else {
                        Ok(resp)
                    }
                }
                Err(e) => Err(e),
            },
            UpstreamProto::Tcp => exchange_tcp(addr, query_wire, rem),
            UpstreamProto::Dot => exchange_dot(addr, &spec.host, query_wire, rem, tls_pool),
            UpstreamProto::Doh { path } => {
                exchange_doh(addr, &spec.host, path, query_wire, rem, tls_pool)
            }
        };
        match res {
            Ok(resp) => return Ok(resp),
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(last_err)
}

fn validate_upstream_dns_reply(query: &[u8], resp: &[u8], check_txid: bool) -> io::Result<()> {
    if resp.len() < 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated DNS reply",
        ));
    }
    if (resp[2] & 0x80) == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "upstream DNS packet missing QR response bit",
        ));
    }
    if check_txid && query.len() >= 2 && resp[0..2] != query[0..2] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "upstream DNS transaction ID mismatch",
        ));
    }
    // Verify Question section matches the outbound query when QDCOUNT >= 1
    // to defend against off-path spoofing or keep-alive stream desynchronization.
    let resp_qd = u16::from_be_bytes([resp[4], resp[5]]);
    if resp_qd >= 1 {
        if let Ok(q) = crate::dns_wire::parse_query(query) {
            let (rname, next) = crate::dns_wire::read_name(resp, 12).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("bad reply qname: {e}"))
            })?;
            if next + 4 > resp.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated DNS reply question",
                ));
            }
            let rqtype = u16::from_be_bytes([resp[next], resp[next + 1]]);
            let rqclass = u16::from_be_bytes([resp[next + 2], resp[next + 3]]);
            if !rname.eq_ignore_ascii_case(&q.question.name)
                || rqtype != q.question.qtype
                || rqclass != q.question.qclass
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "upstream DNS question mismatch",
                ));
            }
        }
    }
    Ok(())
}

fn exchange_udp(addr: SocketAddr, query: &[u8], timeout: Duration) -> io::Result<Vec<u8>> {
    let bind_addr = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind_addr)?;
    sock.set_read_timeout(Some(timeout))?;
    sock.set_write_timeout(Some(timeout))?;
    sock.connect(addr)?;
    sock.send(query)?;
    let mut buf = vec![0u8; 4096];
    let n = sock.recv(&mut buf)?;
    buf.truncate(n);
    validate_upstream_dns_reply(query, &buf, true)?;
    Ok(buf)
}

fn exchange_tcp(addr: SocketAddr, query: &[u8], timeout: Duration) -> io::Result<Vec<u8>> {
    let mut tcp = TcpStream::connect_timeout(&addr, timeout)?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    let _ = tcp.set_nodelay(true);
    let len_be = (query.len() as u16).to_be_bytes();
    tcp.write_all(&len_be)?;
    tcp.write_all(query)?;
    tcp.flush()?;

    let mut hdr = [0u8; 2];
    tcp.read_exact(&mut hdr)?;
    let resp_len = u16::from_be_bytes(hdr) as usize;
    if resp_len < 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated TCP DNS reply",
        ));
    }
    let mut resp = vec![0u8; resp_len];
    tcp.read_exact(&mut resp)?;
    validate_upstream_dns_reply(query, &resp, true)?;
    Ok(resp)
}

fn exchange_dot_once(tls: &mut TlsClientStream, query: &[u8]) -> io::Result<Vec<u8>> {
    let mut frame = Vec::with_capacity(2 + query.len());
    frame.extend_from_slice(&(query.len() as u16).to_be_bytes());
    frame.extend_from_slice(query);
    tls.write_all_tls(&frame)?;

    let mut hdr = [0u8; 2];
    tls.read_exact_tls(&mut hdr)?;
    let resp_len = u16::from_be_bytes(hdr) as usize;
    if resp_len < 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated DoT DNS reply",
        ));
    }
    let mut resp = vec![0u8; resp_len];
    tls.read_exact_tls(&mut resp)?;
    validate_upstream_dns_reply(query, &resp, true)?;
    Ok(resp)
}

fn exchange_dot(
    addr: SocketAddr,
    host: &str,
    query: &[u8],
    timeout: Duration,
    tls_pool: &TlsConnPool,
) -> io::Result<Vec<u8>> {
    let pool_key = format!("dot|{addr}|{host}");
    if let Some(mut tls) = checkout_tls(tls_pool, &pool_key, timeout) {
        if let Ok(resp) = exchange_dot_once(&mut tls, query) {
            checkin_tls(tls_pool, pool_key, tls);
            return Ok(resp);
        }
    }
    let mut tls = TlsClientStream::connect(addr, host, Some(b"dot"), timeout)?;
    let resp = exchange_dot_once(&mut tls, query)?;
    checkin_tls(tls_pool, pool_key, tls);
    Ok(resp)
}

fn build_doh_http_request(host: &str, path: &str, query: &[u8]) -> Vec<u8> {
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        query.len()
    );
    let mut req = Vec::with_capacity(head.len() + query.len());
    req.extend_from_slice(head.as_bytes());
    req.extend_from_slice(query);
    req
}

fn exchange_doh_once(
    tls: &mut TlsClientStream,
    host: &str,
    path: &str,
    query: &[u8],
) -> io::Result<(Vec<u8>, bool)> {
    // Coalesce HTTP/1.1 headers and DNS wire body into one TLS record.
    let req = build_doh_http_request(host, path, query);
    tls.write_all_tls(&req)?;

    // Read HTTP response headers incrementally without waiting for peer EOF.
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let split = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 16_384 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DoH response headers too large",
            ));
        }
        let n = tls.read(&mut chunk)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF while reading DoH headers",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head_str = std::str::from_utf8(&buf[..split])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid DoH HTTP headers"))?;
    let status = head_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status != 200 {
        return Err(io::Error::other(format!("DoH upstream returned HTTP {status}")));
    }

    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;
    let mut conn_close = false;
    for line in head_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim().to_ascii_lowercase();
            if kl == "content-length" {
                content_len = vl.parse::<usize>().ok();
            } else if kl == "transfer-encoding" && vl.contains("chunked") {
                is_chunked = true;
            } else if kl == "connection" && vl.contains("close") {
                conn_close = true;
            }
        }
    }

    let mut body = buf[split + 4..].to_vec();
    let (payload, keep_alive) = if let Some(clen) = content_len {
        if clen > 131_072 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DoH response exceeds 128 KiB limit",
            ));
        }
        let exact_frame = if body.len() < clen {
            let need = clen - body.len();
            let start = body.len();
            body.resize(clen, 0);
            tls.read_exact_tls(&mut body[start..start + need])?;
            true
        } else {
            let exact = body.len() == clen;
            body.truncate(clen);
            exact
        };
        (body, !conn_close && exact_frame)
    } else if is_chunked {
        let mut hit_eof = false;
        let decoded = loop {
            if let Some(done) = try_decode_http_chunked(&body)? {
                break done;
            }
            if body.len() >= 131_072 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "chunked DoH response exceeds 128 KiB limit",
                ));
            }
            let n = tls.read(&mut chunk)?;
            if n == 0 {
                hit_eof = true;
                break decode_http_chunked(&body)?;
            }
            body.extend_from_slice(&chunk[..n]);
        };
        // Only keep chunked DoH stream alive if framing ended cleanly without EOF or trailing junk.
        (decoded, !conn_close && !hit_eof && body.ends_with(b"0\r\n\r\n"))
    } else {
        loop {
            match tls.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    body.extend_from_slice(&chunk[..n]);
                    if body.len() > 131_072 {
                        break;
                    }
                }
                Err(e) if !body.is_empty() => {
                    let _ = e;
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        (body, false)
    };

    validate_upstream_dns_reply(query, &payload, false)?;
    Ok((payload, keep_alive))
}

fn exchange_doh(
    addr: SocketAddr,
    host: &str,
    path: &str,
    query: &[u8],
    timeout: Duration,
    tls_pool: &TlsConnPool,
) -> io::Result<Vec<u8>> {
    let pool_key = format!("doh|{addr}|{host}");
    if let Some(mut tls) = checkout_tls(tls_pool, &pool_key, timeout) {
        if let Ok((payload, keep_alive)) = exchange_doh_once(&mut tls, host, path, query) {
            if keep_alive {
                checkin_tls(tls_pool, pool_key, tls);
            }
            return Ok(payload);
        }
    }
    let mut tls = TlsClientStream::connect(addr, host, Some(b"http/1.1"), timeout)?;
    let (payload, keep_alive) = exchange_doh_once(&mut tls, host, path, query)?;
    if keep_alive {
        checkin_tls(tls_pool, pool_key, tls);
    }
    Ok(payload)
}

fn try_decode_http_chunked(mut data: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = data.windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let size_str = std::str::from_utf8(&data[..crlf])
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let len = usize::from_str_radix(size_str, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
        data = &data[crlf + 2..];
        if len == 0 {
            // Require trailing CRLF (or end of trailers) before considering chunked stream complete.
            if data.starts_with(b"\r\n") || data.windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(Some(out));
            }
            return Ok(None);
        }
        if data.len() < len + 2 {
            return Ok(None);
        }
        out.extend_from_slice(&data[..len]);
        data = &data[len..];
        if !data.starts_with(b"\r\n") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing CRLF after HTTP chunk",
            ));
        }
        data = &data[2..];
    }
}

pub fn decode_http_chunked(mut data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(crlf) = data.windows(2).position(|w| w == b"\r\n") {
        let size_str = std::str::from_utf8(&data[..crlf])
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let len = usize::from_str_radix(size_str, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
        data = &data[crlf + 2..];
        if len == 0 {
            return Ok(out);
        }
        if data.len() < len + 2 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated HTTP chunk",
            ));
        }
        out.extend_from_slice(&data[..len]);
        data = &data[len..];
        if !data.starts_with(b"\r\n") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing CRLF after HTTP chunk",
            ));
        }
        data = &data[2..];
    }
    Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "unterminated HTTP chunked body",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_upstream_protocols_and_rejects_doq() {
        let doh = UpstreamSpec::parse("https://dns.cloudflare.com/dns-query")
            .unwrap()
            .unwrap();
        assert_eq!(doh.host, "dns.cloudflare.com");
        assert_eq!(doh.port, 443);
        assert!(matches!(doh.proto, UpstreamProto::Doh { ref path } if path == "/dns-query"));

        let dot = UpstreamSpec::parse("tls://dns.quad9.net").unwrap().unwrap();
        assert_eq!(dot.port, 853);
        assert_eq!(dot.proto, UpstreamProto::Dot);

        let dom = UpstreamSpec::parse("[/corp.internal/]10.0.0.53:5353")
            .unwrap()
            .unwrap();
        assert_eq!(dom.port, 5353);
        assert!(dom.matches_domain("git.corp.internal"));
        assert!(!dom.matches_domain("notcorp.internal"));

        assert!(UpstreamSpec::parse("quic://dns.example.net").is_err());
        assert!(UpstreamSpec::parse("h3://dns.google/dns-query").is_err());
    }

    #[test]
    fn doh_request_uses_strict_crlf_and_chunked_decoder_handles_partials() {
        let req = build_doh_http_request("dns.cloudflare.com", "/dns-query", b"\x12\x34dns");
        let head_end = req.windows(4).position(|w| w == b"\r\n\r\n").expect("CRLF header split");
        let head = std::str::from_utf8(&req[..head_end]).unwrap();
        assert!(head.contains("POST /dns-query HTTP/1.1\r\n"));
        assert!(head.contains("Content-Length: 5\r\n"));
        assert!(head.contains("Connection: keep-alive"));
        assert_eq!(&req[head_end + 4..], b"\x12\x34dns");

        assert!(try_decode_http_chunked(b"4\r\nab").unwrap().is_none());
        assert!(try_decode_http_chunked(b"4\r\nabcd\r\n0\r\n").unwrap().is_none());
        assert_eq!(
            try_decode_http_chunked(b"4\r\nabcd\r\n2\r\nef\r\n0\r\n\r\n").unwrap(),
            Some(b"abcdef".to_vec())
        );
    }

    #[test]
    fn tls_pool_prunes_expired_entries_across_all_keys() {
        let now = Instant::now();
        let stale_ts = now - Duration::from_secs(60);
        let fresh_ts = now - Duration::from_secs(5);
        let mut map: HashMap<String, Vec<PooledSlot<u32>>> = HashMap::new();
        map.insert(
            "doh|1.0.0.2:443|security.cloudflare-dns.com".to_string(),
            vec![
                PooledSlot { item: 1, last_used: stale_ts },
                PooledSlot { item: 2, last_used: stale_ts },
            ],
        );
        map.insert(
            "doh|1.1.1.2:443|security.cloudflare-dns.com".to_string(),
            vec![
                PooledSlot { item: 3, last_used: stale_ts },
                PooledSlot { item: 4, last_used: fresh_ts },
            ],
        );

        prune_expired_pool_entries(&mut map, now, TLS_POOL_IDLE_TTL);
        assert!(!map.contains_key("doh|1.0.0.2:443|security.cloudflare-dns.com"));
        let active = map
            .get("doh|1.1.1.2:443|security.cloudflare-dns.com")
            .expect("fresh key must remain");
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].item, 4);
    }

    #[test]
    fn parallel_worker_permit_enforces_cap_and_releases_on_drop() {
        let counter = Arc::new(AtomicUsize::new(0));
        let p1 = ParallelWorkerPermit::try_acquire(&counter, 2).expect("permit 1");
        let p2 = ParallelWorkerPermit::try_acquire(&counter, 2).expect("permit 2");
        assert!(ParallelWorkerPermit::try_acquire(&counter, 2).is_none());
        assert_eq!(counter.load(Ordering::Acquire), 2);
        drop(p1);
        assert_eq!(counter.load(Ordering::Acquire), 1);
        let p3 = ParallelWorkerPermit::try_acquire(&counter, 2).expect("permit 3");
        drop(p2);
        drop(p3);
        assert_eq!(counter.load(Ordering::Acquire), 0);
    }
}

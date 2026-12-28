// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Core DNS resolution pipeline and hot-rebindable multi-threaded UDP/TCP `:53`
//! listeners for `netbee-dnsd`.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::cache::{CacheKey, CacheLookup, DnsCache};
use crate::config::DnsConfig;
use crate::dhcp_sync::LeaseDirectory;
use crate::dns_wire::{
    build_a_response, build_aaaa_response, build_cname_response, build_empty_response,
    build_ptr_response, inspect_response, is_private_ipv4, parse_in_addr_arpa, parse_query,
    prepare_upstream_query, DnsQuery, MAX_TCP_DNS_LEN, MAX_UDP_DNS_LEN, RCODE_FORMERR,
    RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL, TYPE_A, TYPE_AAAA, TYPE_CNAME,
    TYPE_PTR,
};
use crate::ratelimit::RateLimiter;
use crate::upstream::UpstreamPool;

/// Maximum simultaneous background optimistic-cache refresh tasks.
const MAX_OPTIMISTIC_INFLIGHT: usize = 32;
/// Maximum simultaneous TCP client worker threads.
const MAX_TCP_CONNS: usize = 64;

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ResolvedDns {
    pub wire: Vec<u8>,
    pub reason: &'static str,
    pub upstream: String,
    pub cached: bool,
    pub elapsed_ms: f64,
}

pub struct DnsRuntime {
    pub config: RwLock<DnsConfig>,
    pub config_path: PathBuf,
    #[allow(dead_code)]
    pub data_dir: PathBuf,
    pub cache: Arc<DnsCache>,
    pub upstreams: Arc<UpstreamPool>,
    pub ratelimiter: Arc<RateLimiter>,
    pub leases: Arc<LeaseDirectory>,
    /// Optional deadline when a temporary protection pause automatically expires.
    pub protection_resume_at: Mutex<Option<Instant>>,
    /// Incremented whenever `bind_hosts` or `port` changes to trigger listener hot-rebind.
    pub listener_gen: AtomicU64,
    optimistic_inflight: AtomicUsize,
}

impl DnsRuntime {
    pub fn new(
        config_path: PathBuf,
        data_dir: PathBuf,
        leases: Arc<LeaseDirectory>,
        port_override: Option<u16>,
    ) -> Self {
        let mut cfg = DnsConfig::load_or_default(&config_path);
        if let Some(p) = port_override {
            cfg.port = p;
        }
        Self {
            config: RwLock::new(cfg),
            config_path,
            data_dir,
            cache: Arc::new(DnsCache::new()),
            upstreams: Arc::new(UpstreamPool::new()),
            ratelimiter: Arc::new(RateLimiter::new()),
            leases,
            protection_resume_at: Mutex::new(None),
            listener_gen: AtomicU64::new(1),
            optimistic_inflight: AtomicUsize::new(0),
        }
    }

    /// Returns whether global protection is currently active, auto-resuming if a
    /// timed pause (`POST /control/protection { enabled: false, duration: ms }`) expired.
    pub fn is_protection_enabled(&self) -> (bool, u64) {
        let mut resume_guard = self.protection_resume_at.lock().unwrap();
        if let Some(deadline) = *resume_guard {
            let now = Instant::now();
            if now >= deadline {
                *resume_guard = None;
                let mut cfg = self.config.write().unwrap();
                cfg.protection_enabled = true;
                let _ = cfg.save(&self.config_path);
                return (true, 0);
            }
            let remaining_ms = deadline.saturating_duration_since(now).as_millis() as u64;
            return (false, remaining_ms);
        }
        let enabled = self.config.read().unwrap().protection_enabled;
        (enabled, 0)
    }

    /// Core DNS query resolution pipeline invoked by UDP, TCP, DoT, and DoH listeners.
    pub fn resolve_query(self: &Arc<Self>, raw_query: &[u8], client_ip: IpAddr) -> ResolvedDns {
        let started = Instant::now();
        let query = match parse_query(raw_query) {
            Ok(q) => q,
            Err(_) => {
                // Best-effort FORMERR preserving TXID if at least 2 bytes arrived.
                let mut wire = vec![0u8; 12];
                if raw_query.len() >= 2 {
                    wire[0] = raw_query[0];
                    wire[1] = raw_query[1];
                }
                wire[2] = 0x80;
                wire[3] = RCODE_FORMERR;
                return ResolvedDns {
                    wire,
                    reason: "NotFilteredNotFound",
                    upstream: String::new(),
                    cached: false,
                    elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                };
            }
        };

        let (_protection_on, _) = self.is_protection_enabled();
        let cfg = self.config.read().unwrap().clone();

        // 1. Per-subnet rate limit check
        if !self.ratelimiter.allow(
            client_ip,
            cfg.ratelimit,
            cfg.ratelimit_subnet_len_ipv4,
            cfg.ratelimit_subnet_len_ipv6,
            &cfg.ratelimit_whitelist,
        ) {
            return ResolvedDns {
                wire: build_empty_response(&query, RCODE_REFUSED),
                reason: "NotFilteredError",
                upstream: String::new(),
                cached: false,
                elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
            };
        }

        // 2. Global IPv6 AAAA suppression (when user enables `disable_ipv6`)
        if cfg.disable_ipv6 && query.question.qtype == TYPE_AAAA {
            return ResolvedDns {
                wire: build_empty_response(&query, RCODE_NOERROR),
                reason: "NotFilteredNotFound",
                upstream: String::new(),
                cached: false,
                elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
            };
        }

        // 3. Local DNS Rewrites (exact + wildcard `*.lan`)
        if cfg.rewrites_enabled {
            if let Some(wire) = try_resolve_rewrite(&query, &cfg) {
                return ResolvedDns {
                    wire,
                    reason: "Rewrite",
                    upstream: String::new(),
                    cached: false,
                    elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                };
            }
        }

        // 4. Local DHCP `*.lan` A & PTR records from live `netbee-dhcpd` IPC
        if let Some(wire) = try_resolve_dhcp_local(&query, &self.leases) {
            return ResolvedDns {
                wire,
                reason: "NotFilteredNotFound",
                upstream: "dhcp".to_string(),
                cached: false,
                elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
            };
        }

        // 5. Private IPv4 PTR queries (RFC 1918) — never leak private reverse lookups upstream
        if query.question.qtype == TYPE_PTR {
            if let Some(ptr_ip) = parse_in_addr_arpa(&query.question.name) {
                if is_private_ipv4(ptr_ip) {
                    if cfg.use_private_ptr_resolvers && !cfg.local_ptr_upstreams.is_empty() {
                        let out_q = prepare_upstream_query(raw_query, &query, false, None);
                        if let Ok((wire, up)) = self.upstreams.forward(
                            &query.question.name,
                            &out_q,
                            &cfg.local_ptr_upstreams,
                            &[],
                            &cfg.bootstrap_dns,
                            "load_balance",
                            Duration::from_secs(cfg.upstream_timeout_secs.min(5)),
                        ) {
                            return ResolvedDns {
                                wire,
                                reason: "NotFilteredNotFound",
                                upstream: up,
                                cached: false,
                                elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                            };
                        }
                    }
                    return ResolvedDns {
                        wire: build_empty_response(&query, RCODE_NXDOMAIN),
                        reason: "NotFilteredNotFound",
                        upstream: String::new(),
                        cached: false,
                        elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                    };
                }
            }
        }

        // 6. Optimistic sharded LRU cache lookup
        let cache_key = CacheKey {
            qname: query.question.name.clone(),
            qtype: query.question.qtype,
            qclass: query.question.qclass,
            dnssec_ok: cfg.dnssec_enabled || query.dnssec_ok,
        };
        match self.cache.get(
            &cache_key,
            query.header.id,
            cfg.cache_enabled,
            cfg.cache_size,
            cfg.cache_optimistic,
        ) {
            CacheLookup::Fresh { wire, upstream } => {
                return ResolvedDns {
                    wire,
                    reason: "NotFilteredNotFound",
                    upstream,
                    cached: true,
                    elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                };
            }
            CacheLookup::StaleOptimistic { wire, upstream } => {
                // Return stale record instantaneously and refresh asynchronously in background.
                self.spawn_optimistic_refresh(raw_query.to_vec(), query, cache_key, cfg, client_ip);
                return ResolvedDns {
                    wire,
                    reason: "NotFilteredNotFound",
                    upstream,
                    cached: true,
                    elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                };
            }
            CacheLookup::Miss => {}
        }

        // 7. Forward to configured upstreams (DoH / DoT / Plain UDP / TCP)
        let ecs_ip = compute_ecs_ip(&cfg, client_ip);
        let outbound = prepare_upstream_query(raw_query, &query, cfg.dnssec_enabled, ecs_ip);
        let timeout = Duration::from_secs(cfg.upstream_timeout_secs.clamp(1, 30));

        match self.upstreams.forward(
            &query.question.name,
            &outbound,
            &cfg.upstream_dns,
            &cfg.fallback_dns,
            &cfg.bootstrap_dns,
            &cfg.upstream_mode,
            timeout,
        ) {
            Ok((mut resp_wire, up_label)) => {
                // Guarantee client transaction ID matches the incoming query.
                if resp_wire.len() >= 2 {
                    resp_wire[0..2].copy_from_slice(&query.header.id.to_be_bytes());
                }
                let (rcode, ttl, _) = inspect_response(&resp_wire);
                if rcode == RCODE_NOERROR || rcode == RCODE_NXDOMAIN {
                    self.cache.insert(
                        cache_key,
                        resp_wire.clone(),
                        up_label.clone(),
                        ttl,
                        cfg.cache_enabled,
                        cfg.cache_size,
                        cfg.cache_ttl_min,
                        cfg.cache_ttl_max,
                    );
                }
                ResolvedDns {
                    wire: resp_wire,
                    reason: "NotFilteredNotFound",
                    upstream: up_label,
                    cached: false,
                    elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                }
            }
            Err(_) => ResolvedDns {
                wire: build_empty_response(&query, RCODE_SERVFAIL),
                reason: "NotFilteredError",
                upstream: String::new(),
                cached: false,
                elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
            },
        }
    }

    fn spawn_optimistic_refresh(
        self: &Arc<Self>,
        raw_query: Vec<u8>,
        query: DnsQuery,
        cache_key: CacheKey,
        cfg: DnsConfig,
        client_ip: IpAddr,
    ) {
        if self.optimistic_inflight.fetch_add(1, Ordering::AcqRel) >= MAX_OPTIMISTIC_INFLIGHT {
            self.optimistic_inflight.fetch_sub(1, Ordering::AcqRel);
            return;
        }
        let rt = Arc::clone(self);
        std::thread::spawn(move || {
            let ecs_ip = compute_ecs_ip(&cfg, client_ip);
            let outbound = prepare_upstream_query(&raw_query, &query, cfg.dnssec_enabled, ecs_ip);
            let timeout = Duration::from_secs(cfg.upstream_timeout_secs.clamp(1, 10));
            if let Ok((resp_wire, up_label)) = rt.upstreams.forward(
                &query.question.name,
                &outbound,
                &cfg.upstream_dns,
                &cfg.fallback_dns,
                &cfg.bootstrap_dns,
                &cfg.upstream_mode,
                timeout,
            ) {
                let (rcode, ttl, _) = inspect_response(&resp_wire);
                if rcode == RCODE_NOERROR || rcode == RCODE_NXDOMAIN {
                    rt.cache.insert(
                        cache_key,
                        resp_wire,
                        up_label,
                        ttl,
                        cfg.cache_enabled,
                        cfg.cache_size,
                        cfg.cache_ttl_min,
                        cfg.cache_ttl_max,
                    );
                }
            }
            rt.optimistic_inflight.fetch_sub(1, Ordering::AcqRel);
        });
    }
}

fn compute_ecs_ip(cfg: &DnsConfig, client_ip: IpAddr) -> Option<IpAddr> {
    if !cfg.edns_cs_enabled {
        return None;
    }
    if cfg.edns_cs_use_custom {
        return cfg.parsed_ecs_custom_ip();
    }
    // Never leak RFC 1918 LAN IPs via ECS unless explicitly overridden by custom IP.
    match client_ip {
        IpAddr::V4(v4) if !is_private_ipv4(v4) => Some(client_ip),
        IpAddr::V6(v6) if !v6.is_loopback() && (v6.segments()[0] & 0xfe00) != 0xfc00 => {
            Some(client_ip)
        }
        _ => None,
    }
}

fn try_resolve_rewrite(query: &DnsQuery, cfg: &DnsConfig) -> Option<Vec<u8>> {
    // Exact matches take priority over wildcard matches.
    let qname = query.question.name.as_str();
    let matched = cfg
        .rewrites
        .iter()
        .find(|r| r.enabled && !r.domain.starts_with("*.") && r.matches(qname))
        .or_else(|| cfg.rewrites.iter().find(|r| r.matches(qname)))?;

    let ans = matched.answer.trim();
    if ans.eq_ignore_ascii_case("A") || ans.eq_ignore_ascii_case("AAAA") {
        return Some(build_empty_response(query, RCODE_NOERROR));
    }
    if let Ok(v4) = ans.parse::<Ipv4Addr>() {
        return match query.question.qtype {
            TYPE_A => Some(build_a_response(query, v4, 60)),
            TYPE_AAAA => Some(build_empty_response(query, RCODE_NOERROR)),
            _ => Some(build_empty_response(query, RCODE_NOERROR)),
        };
    }
    if let Ok(v6) = ans.parse::<Ipv6Addr>() {
        return match query.question.qtype {
            TYPE_AAAA => Some(build_aaaa_response(query, v6, 60)),
            TYPE_A => Some(build_empty_response(query, RCODE_NOERROR)),
            _ => Some(build_empty_response(query, RCODE_NOERROR)),
        };
    }
    // Domain target -> CNAME synthesis
    match query.question.qtype {
        TYPE_A | TYPE_AAAA | TYPE_CNAME => Some(build_cname_response(query, ans, 60)),
        _ => Some(build_empty_response(query, RCODE_NOERROR)),
    }
}

fn try_resolve_dhcp_local(query: &DnsQuery, leases: &LeaseDirectory) -> Option<Vec<u8>> {
    match query.question.qtype {
        TYPE_A => {
            let ip = leases.lookup_host(&query.question.name)?;
            Some(build_a_response(query, ip, 60))
        }
        TYPE_AAAA => {
            // If hostname exists as an IPv4 DHCP lease, return clean NODATA instead of leaking *.lan upstream.
            let _ = leases.lookup_host(&query.question.name)?;
            Some(build_empty_response(query, RCODE_NOERROR))
        }
        TYPE_PTR => {
            let ip = parse_in_addr_arpa(&query.question.name)?;
            let fqdn = leases.lookup_ptr(ip)?;
            Some(build_ptr_response(query, &fqdn, 60))
        }
        _ => None,
    }
}

/// Supervises bound UDP & TCP `:53` listeners across all configured `bind_hosts`,
/// restarting listeners seamlessly whenever `listener_gen` increments (e.g. when
/// LAN IP changes, WireGuard `wg0` starts, or IPv6 opt-in toggles).
pub fn run_dns_listeners(runtime: Arc<DnsRuntime>, running: Arc<AtomicBool>) {
    let mut current_gen = 0u64;
    let mut stop_child: Option<Arc<AtomicBool>> = None;
    let mut child_handles: Vec<std::thread::JoinHandle<()>> = Vec::new();

    while running.load(Ordering::Relaxed) {
        let target_gen = runtime.listener_gen.load(Ordering::Acquire);
        if target_gen != current_gen {
            // Stop previous generation's listener threads cleanly before rebinding.
            if let Some(flag) = stop_child.take() {
                flag.store(false, Ordering::Relaxed);
                for h in child_handles.drain(..) {
                    let _ = h.join();
                }
            }

            let (hosts, port) = {
                let cfg = runtime.config.read().unwrap();
                (cfg.bind_hosts.clone(), cfg.port)
            };

            let gen_running = Arc::new(AtomicBool::new(true));
            for host in hosts {
                let Ok(ip) = host.trim().parse::<IpAddr>() else {
                    continue;
                };
                let addr = SocketAddr::new(ip, port);

                // Spawn UDP listener thread for this bind address
                if let Ok(udp) = UdpSocket::bind(addr) {
                    let _ = udp.set_read_timeout(Some(Duration::from_millis(250)));
                    let rt_c = Arc::clone(&runtime);
                    let run_c = Arc::clone(&gen_running);
                    let global_c = Arc::clone(&running);
                    child_handles.push(std::thread::spawn(move || {
                        serve_udp_socket(udp, rt_c, run_c, global_c);
                    }));
                } else {
                    eprintln!("netbee-dnsd: warning: failed binding UDP {addr}");
                }

                // Spawn TCP listener thread for this bind address
                if let Ok(tcp) = TcpListener::bind(addr) {
                    let _ = tcp.set_nonblocking(true);
                    let rt_c = Arc::clone(&runtime);
                    let run_c = Arc::clone(&gen_running);
                    let global_c = Arc::clone(&running);
                    child_handles.push(std::thread::spawn(move || {
                        serve_tcp_listener(tcp, rt_c, run_c, global_c);
                    }));
                } else {
                    eprintln!("netbee-dnsd: warning: failed binding TCP {addr}");
                }
            }

            stop_child = Some(gen_running);
            current_gen = target_gen;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    if let Some(flag) = stop_child.take() {
        flag.store(false, Ordering::Relaxed);
        for h in child_handles.drain(..) {
            let _ = h.join();
        }
    }
}

fn serve_udp_socket(
    sock: UdpSocket,
    runtime: Arc<DnsRuntime>,
    gen_running: Arc<AtomicBool>,
    global_running: Arc<AtomicBool>,
) {
    let sock = Arc::new(sock);
    let mut buf = [0u8; MAX_UDP_DNS_LEN];
    let inflight = Arc::new(AtomicUsize::new(0));

    while gen_running.load(Ordering::Relaxed) && global_running.load(Ordering::Relaxed) {
        let (len, peer) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                continue;
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };

        let packet = buf[..len].to_vec();
        // Fast-path inline handling if burst concurrency is saturated; otherwise spawn
        // worker so slow upstream I/O never stalls cached/local queries.
        if inflight.fetch_add(1, Ordering::AcqRel) < 128 {
            let rt_c = Arc::clone(&runtime);
            let sock_c = Arc::clone(&sock);
            let inf_c = Arc::clone(&inflight);
            std::thread::spawn(move || {
                let res = rt_c.resolve_query(&packet, peer.ip());
                let _ = sock_c.send_to(&res.wire, peer);
                inf_c.fetch_sub(1, Ordering::AcqRel);
            });
        } else {
            inflight.fetch_sub(1, Ordering::AcqRel);
            let res = runtime.resolve_query(&packet, peer.ip());
            let _ = sock.send_to(&res.wire, peer);
        }
    }
}

fn serve_tcp_listener(
    listener: TcpListener,
    runtime: Arc<DnsRuntime>,
    gen_running: Arc<AtomicBool>,
    global_running: Arc<AtomicBool>,
) {
    let active = Arc::new(AtomicUsize::new(0));
    while gen_running.load(Ordering::Relaxed) && global_running.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, peer)) => {
                if active.fetch_add(1, Ordering::AcqRel) >= MAX_TCP_CONNS {
                    active.fetch_sub(1, Ordering::AcqRel);
                    drop(stream);
                    continue;
                }
                let rt_c = Arc::clone(&runtime);
                let act_c = Arc::clone(&active);
                std::thread::spawn(move || {
                    let _ = handle_tcp_dns_conn(stream, peer.ip(), &rt_c);
                    act_c.fetch_sub(1, Ordering::AcqRel);
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn handle_tcp_dns_conn(
    mut stream: TcpStream,
    client_ip: IpAddr,
    runtime: &Arc<DnsRuntime>,
) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let _ = stream.set_nodelay(true);

    // Support RFC 7766 TCP pipelining/reuse up to 64 queries per connection.
    for _ in 0..64 {
        let mut len_buf = [0u8; 2];
        if stream.read_exact(&mut len_buf).is_err() {
            return Ok(());
        }
        let msg_len = u16::from_be_bytes(len_buf) as usize;
        if msg_len < 12 || msg_len > MAX_TCP_DNS_LEN {
            return Ok(());
        }
        let mut msg = vec![0u8; msg_len];
        stream.read_exact(&mut msg)?;
        let res = runtime.resolve_query(&msg, client_ip);
        let resp_len = (res.wire.len() as u16).to_be_bytes();
        stream.write_all(&resp_len)?;
        stream.write_all(&res.wire)?;
        stream.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_wire::{build_query_packet, TYPE_A, TYPE_PTR};
    use netbee_ipc::lease_ipc::{DynamicLease, LeaseEvent};

    #[test]
    fn resolves_rewrite_dhcp_lan_ptr_and_mock_upstream_with_cache() {
        // Start a local mock upstream DNS server on an ephemeral loopback port.
        let mock_up = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mock_port = mock_up.local_addr().unwrap().port();
        let mock_hits = Arc::new(AtomicUsize::new(0));
        let mock_hits_srv = Arc::clone(&mock_hits);
        let mock_run = Arc::new(AtomicBool::new(true));
        let mock_run_srv = Arc::clone(&mock_run);
        mock_up
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mock_handle = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while mock_run_srv.load(Ordering::Relaxed) {
                if let Ok((n, peer)) = mock_up.recv_from(&mut buf) {
                    if let Ok(q) = parse_query(&buf[..n]) {
                        mock_hits_srv.fetch_add(1, Ordering::Relaxed);
                        let resp = build_a_response(&q, Ipv4Addr::new(93, 184, 216, 34), 300);
                        let _ = mock_up.send_to(&resp, peer);
                    }
                }
            }
        });

        let dir = std::env::temp_dir().join(format!("netbee_dns_srv_{}", std::process::id()));
        let leases = Arc::new(LeaseDirectory::new());
        leases.apply_event(LeaseEvent::Snapshot {
            local_domain: "lan".to_string(),
            leases: vec![DynamicLease {
                mac: "02:aa:bb:cc:dd:ee".to_string(),
                ip: "192.168.10.123".to_string(),
                hostname: "xbox".to_string(),
                expires_unix: 9_999_999_999,
            }],
            static_leases: Vec::new(),
        });

        let rt = Arc::new(DnsRuntime::new(
            dir.join("dns.json"),
            dir.join("data"),
            leases,
            Some(0),
        ));
        {
            let mut cfg = rt.config.write().unwrap();
            cfg.upstream_dns = vec![format!("127.0.0.1:{mock_port}")];
            cfg.fallback_dns = Vec::new();
        }

        let client = IpAddr::V4(Ipv4Addr::new(192, 168, 10, 108));

        // 1. Built-in rewrite: netbee.lan -> 192.168.10.1
        let q1 = build_query_packet(1, "netbee.lan", TYPE_A, false, None);
        let r1 = rt.resolve_query(&q1, client);
        assert_eq!(r1.reason, "Rewrite");
        let (_, _, a1) = inspect_response(&r1.wire);
        assert_eq!(a1[0].value, "192.168.10.1");

        // 2. Live DHCP *.lan A lookup: xbox.lan -> 192.168.10.123
        let q2 = build_query_packet(2, "xbox.lan", TYPE_A, false, None);
        let r2 = rt.resolve_query(&q2, client);
        let (_, _, a2) = inspect_response(&r2.wire);
        assert_eq!(a2[0].value, "192.168.10.123");

        // 3. Live DHCP PTR lookup: 123.10.168.192.in-addr.arpa -> xbox.lan
        let q3 = build_query_packet(3, "123.10.168.192.in-addr.arpa", TYPE_PTR, false, None);
        let r3 = rt.resolve_query(&q3, client);
        let (_, _, a3) = inspect_response(&r3.wire);
        assert_eq!(a3[0].value, "xbox.lan");

        // 4. Upstream resolution + second query hits LRU cache (mock_hits stays 1)
        let q4 = build_query_packet(4, "example.com", TYPE_A, false, None);
        let r4 = rt.resolve_query(&q4, client);
        assert!(!r4.cached);
        let (_, _, a4) = inspect_response(&r4.wire);
        assert_eq!(a4[0].value, "93.184.216.34");
        assert_eq!(mock_hits.load(Ordering::Relaxed), 1);

        let q5 = build_query_packet(5, "example.com", TYPE_A, false, None);
        let r5 = rt.resolve_query(&q5, client);
        assert!(r5.cached);
        assert_eq!(mock_hits.load(Ordering::Relaxed), 1);

        mock_run.store(false, Ordering::Relaxed);
        let _ = mock_handle.join();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Core DNS resolution pipeline, filtering policy evaluator, and hot-rebindable
//! multi-threaded UDP/TCP `:53` listeners for `netbee-dnsd`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use netbee_filter::engine::{
    client_matches_token, CompiledAccessControl, FilterBuilder, FilterDecision, FilterSnapshot,
    USER_RULES_FILTER_ID,
};
use netbee_filter::safesearch::{match_safesearch, SafeSearchFlags};
use netbee_filter::services::{PauseWindow, ServiceCatalog, WeeklyPauseSchedule};
use netbee_ipc::netutil::{format_rfc3339_utc, now_unix_secs};

use crate::cache::{clamp_ttl, CacheKey, CacheLookup, CacheStorePolicy, DnsCache};
use crate::config::{
    ClientProfile, DaySchedule, DnsConfig, ServiceSchedule, DEFAULT_SERVICES_CATALOG,
};
use crate::dhcp_sync::LeaseDirectory;
use crate::dns_wire::{
    build_a_response, build_aaaa_response, build_blocked_response, build_cname_chain_response,
    build_cname_response, build_empty_response, build_ptr_response, build_query_packet,
    inspect_response, is_local_only_domain, is_localhost_domain, is_private_ipv4,
    is_private_reverse_domain, parse_header, parse_in_addr_arpa, parse_query,
    prepare_upstream_query, qtype_name, rewrite_cached_response, sanitize_response_for_client,
    truncate_udp_response, DnsQuery, MAX_TCP_DNS_LEN, MAX_UDP_DNS_LEN, RCODE_FORMERR,
    RCODE_NOTIMP,
    RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL, TYPE_A, TYPE_AAAA, TYPE_CNAME,
    TYPE_PTR,
};
use crate::fetcher::{
    fetch_filter_list, filter_cache_path, save_cached_filter, BUILTIN_PARENTAL_BASELINE,
    BUILTIN_SAFEBROWSING_BASELINE, DEFAULT_PARENTAL_FEED_URL, DEFAULT_SAFEBROWSING_FEED_URL,
};
use crate::querylog::{QueryLog, QueryLogRecord};
use crate::ratelimit::RateLimiter;
use crate::stats::{DnsStats, StatsRecord};
use crate::upstream::{has_domain_specific_upstream, ForwardConfig, UpstreamPool};

/// Maximum simultaneous background optimistic-cache refresh tasks.
const MAX_OPTIMISTIC_INFLIGHT: usize = 32;
/// Maximum simultaneous TCP client worker threads.
const MAX_TCP_CONNS: usize = 64;

#[derive(Debug, Clone)]
pub struct ResolvedDns {
    pub wire: Vec<u8>,
    pub reason: &'static str,
    pub filter_id: Option<u64>,
    pub rule: String,
    pub service_name: String,
    pub upstream: String,
    pub cached: bool,
    pub elapsed_ms: f64,
    pub client_name: String,
    pub ignore_querylog: bool,
    pub ignore_statistics: bool,
}

/// Evaluation verdict shared identically between live DNS queries and
/// `GET /control/filtering/check_host`.
#[derive(Debug, Clone)]
pub struct PolicyCheckOutcome {
    pub reason: &'static str,
    pub filter_id: Option<u64>,
    pub rule: String,
    pub service_name: String,
    pub cname: String,
    pub ip_addrs: Vec<String>,
    pub rewrite_rcode: Option<u8>,
}

impl Default for PolicyCheckOutcome {
    fn default() -> Self {
        Self {
            reason: "NotFilteredNotFound",
            filter_id: None,
            rule: String::new(),
            service_name: String::new(),
            cname: String::new(),
            ip_addrs: Vec::new(),
            rewrite_rcode: None,
        }
    }
}

/// Precompiled hot-path index derived from `DnsConfig` so DNS queries never
/// recompile `blocked_hosts` globs/regexes or allocate `blocked_services` sets per packet.
pub struct HotPolicyIndex {
    pub access: CompiledAccessControl,
    pub global_blocked_services: HashSet<String>,
    pub client_blocked_services: HashMap<String, HashSet<String>>,
}

impl HotPolicyIndex {
    fn build(cfg: &DnsConfig) -> Self {
        let access = CompiledAccessControl::compile(
            &cfg.allowed_clients,
            &cfg.disallowed_clients,
            &cfg.blocked_hosts,
        );
        let global_blocked_services: HashSet<String> =
            cfg.blocked_services.iter().cloned().collect();
        let mut client_blocked_services = HashMap::with_capacity(cfg.clients.len());
        for c in &cfg.clients {
            if !c.use_global_blocked_services && !c.blocked_services.is_empty() {
                client_blocked_services.insert(
                    c.name.clone(),
                    c.blocked_services.iter().cloned().collect(),
                );
            }
        }
        Self {
            access,
            global_blocked_services,
            client_blocked_services,
        }
    }
}

/// Copy-on-write guard for mutating `DnsRuntime::config`. Rebuilds `HotPolicyIndex`
/// automatically when dropped so readers stay O(1) `Arc::clone` with zero hot-path cloning.
pub struct ConfigWriteGuard<'a> {
    guard: std::sync::RwLockWriteGuard<'a, Arc<DnsConfig>>,
    hot_policy: &'a RwLock<Arc<HotPolicyIndex>>,
    dirty: bool,
}

impl Deref for ConfigWriteGuard<'_> {
    type Target = DnsConfig;
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl DerefMut for ConfigWriteGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.dirty = true;
        Arc::make_mut(&mut self.guard)
    }
}

impl Drop for ConfigWriteGuard<'_> {
    fn drop(&mut self) {
        if self.dirty {
            let next_hot = Arc::new(HotPolicyIndex::build(&self.guard));
            *self
                .hot_policy
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = next_hot;
        }
    }
}

pub struct DnsRuntime {
    pub config: RwLock<Arc<DnsConfig>>,
    pub hot_policy: RwLock<Arc<HotPolicyIndex>>,
    pub config_path: PathBuf,
    pub data_dir: PathBuf,
    pub cache: Arc<DnsCache>,
    pub upstreams: Arc<UpstreamPool>,
    pub ratelimiter: Arc<RateLimiter>,
    pub leases: Arc<LeaseDirectory>,
    pub filter_snapshot: RwLock<Arc<FilterSnapshot>>,
    pub services: Arc<ServiceCatalog>,
    pub querylog: Arc<QueryLog>,
    pub stats: Arc<DnsStats>,
    /// Optional deadline when a temporary protection pause automatically expires.
    pub protection_resume_at: Mutex<Option<Instant>>,
    /// Incremented whenever `bind_hosts` or `port` changes to trigger listener hot-rebind.
    pub listener_gen: AtomicU64,
    /// Incremented whenever TLS encryption settings change to hot-reload DoT/DoH listeners.
    pub tls_gen: AtomicU64,
    optimistic_inflight: AtomicUsize,
    /// Deduplicates concurrent optimistic cache refreshes for the same `CacheKey`.
    optimistic_keys: Mutex<HashSet<CacheKey>>,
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
        let hot = Arc::new(HotPolicyIndex::build(&cfg));
        let services = Arc::new(ServiceCatalog::load(Path::new(DEFAULT_SERVICES_CATALOG)));
        let stats_path = data_dir.join("stats.json");
        let rt = Self {
            config: RwLock::new(Arc::new(cfg)),
            hot_policy: RwLock::new(hot),
            config_path,
            data_dir,
            cache: Arc::new(DnsCache::new()),
            upstreams: Arc::new(UpstreamPool::new()),
            ratelimiter: Arc::new(RateLimiter::new()),
            leases,
            filter_snapshot: RwLock::new(Arc::new(FilterSnapshot::default())),
            services,
            querylog: Arc::new(QueryLog::new()),
            stats: Arc::new(DnsStats::load(stats_path)),
            protection_resume_at: Mutex::new(None),
            listener_gen: AtomicU64::new(1),
            tls_gen: AtomicU64::new(1),
            optimistic_inflight: AtomicUsize::new(0),
            optimistic_keys: Mutex::new(HashSet::new()),
        };
        rt.rebuild_filter_snapshot();
        rt
    }

    /// Returns an O(1) copy-on-write snapshot handle to the active `DnsConfig`
    /// without cloning user rules, clients, or TLS key material.
    pub fn read_cfg(&self) -> Arc<DnsConfig> {
        Arc::clone(
            &self
                .config
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }

    pub fn read_hot_policy(&self) -> Arc<HotPolicyIndex> {
        Arc::clone(
            &self
                .hot_policy
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }

    pub fn write_cfg(&self) -> ConfigWriteGuard<'_> {
        ConfigWriteGuard {
            guard: self
                .config
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
            hot_policy: &self.hot_policy,
            dirty: false,
        }
    }

    pub fn read_snap(&self) -> Arc<FilterSnapshot> {
        Arc::clone(
            &self
                .filter_snapshot
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }

    pub fn lock_resume(&self) -> std::sync::MutexGuard<'_, Option<Instant>> {
        self.protection_resume_at
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Recompiles all enabled filter subscriptions (from disk cache), user rules,
    /// and local SafeBrowsing/Parental lists into a fresh immutable `FilterSnapshot`
    /// and swaps it in atomically without blocking active DNS lookups.
    pub fn rebuild_filter_snapshot(&self) {
        let cfg = self.read_cfg().clone();
        let mut builder = FilterBuilder::new();
        let mut updated_counts: Vec<(u64, bool, u64)> = Vec::new();

        for sub in &cfg.filters {
            if !sub.enabled {
                continue;
            }
            let path = filter_cache_path(&self.data_dir, sub.id, false);
            if let Ok(text) = fs::read_to_string(&path) {
                let count = builder.add_text(sub.id, false, &text);
                updated_counts.push((sub.id, false, count));
            }
        }
        for sub in &cfg.whitelist_filters {
            if !sub.enabled {
                continue;
            }
            let path = filter_cache_path(&self.data_dir, sub.id, true);
            if let Ok(text) = fs::read_to_string(&path) {
                let count = builder.add_text(sub.id, true, &text);
                updated_counts.push((sub.id, true, count));
            }
        }
        for line in &cfg.user_rules {
            builder.add_line(USER_RULES_FILTER_ID, false, line);
        }

        // Local SafeBrowsing & Parental Control sets (zero cloud calls)
        builder.add_safebrowsing_text(BUILTIN_SAFEBROWSING_BASELINE);
        if let Ok(sb_text) = fs::read_to_string(self.data_dir.join("safebrowsing.txt")) {
            builder.add_safebrowsing_text(&sb_text);
        }
        builder.add_parental_text(BUILTIN_PARENTAL_BASELINE);
        if let Ok(par_text) = fs::read_to_string(self.data_dir.join("parental.txt")) {
            builder.add_parental_text(&par_text);
        }

        let new_snap = Arc::new(builder.build());
        let old_snap = {
            let mut guard = self
                .filter_snapshot
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            std::mem::replace(&mut *guard, new_snap)
        };
        drop(old_snap);
        netbee_ipc::netutil::trim_process_heap();

        if !updated_counts.is_empty() {
            let mut wcfg = self.write_cfg();
            for (id, wl, count) in updated_counts {
                let list = if wl {
                    &mut wcfg.whitelist_filters
                } else {
                    &mut wcfg.filters
                };
                if let Some(sub) = list.iter_mut().find(|s| s.id == id) {
                    sub.rules_count = count;
                }
            }
        }
    }

    /// Downloads enabled filter subscriptions (or whitelist subscriptions when
    /// `whitelist_only` is true), caches them atomically on disk, updates
    /// timestamps/rule counts, and swaps the active `FilterSnapshot`.
    pub fn refresh_filters(&self, whitelist_only: bool) -> (usize, Vec<String>) {
        let (subs, bootstrap, sb_on, par_on) = {
            let cfg = self.read_cfg();
            let list = if whitelist_only {
                cfg.whitelist_filters.clone()
            } else {
                cfg.filters.clone()
            };
            (
                list,
                cfg.bootstrap_dns.clone(),
                cfg.safebrowsing_enabled
                    || cfg.clients.iter().any(|c| !c.use_global_settings && c.safebrowsing_enabled),
                cfg.parental_enabled
                    || cfg.clients.iter().any(|c| !c.use_global_settings && c.parental_enabled),
            )
        };

        let mut updated = 0usize;
        let mut errors = Vec::new();
        let now_str = format_rfc3339_utc(now_unix_secs());
        let timeout = Duration::from_secs(20);

        for sub in subs {
            if !sub.enabled {
                continue;
            }
            match fetch_filter_list(&sub.url, &self.upstreams, &bootstrap, timeout) {
                Ok(text) => {
                    let cache_p = filter_cache_path(&self.data_dir, sub.id, whitelist_only);
                    if let Err(e) = save_cached_filter(&cache_p, &text) {
                        errors.push(format!("{}: {e}", sub.name));
                        continue;
                    }
                    let mut tmp = FilterBuilder::new();
                    let rules_count = tmp.add_text(sub.id, whitelist_only, &text);
                    {
                        let mut cfg = self.write_cfg();
                        let list = if whitelist_only {
                            &mut cfg.whitelist_filters
                        } else {
                            &mut cfg.filters
                        };
                        if let Some(entry) = list.iter_mut().find(|x| x.id == sub.id) {
                            entry.rules_count = rules_count;
                            entry.last_updated = now_str.clone();
                        }
                    }
                    updated += 1;
                }
                Err(e) => errors.push(format!("{}: {e}", sub.name)),
            }
        }

        // Refresh open local SafeBrowsing / Parental feeds when enabled by global or client policy.
        if !whitelist_only {
            if sb_on {
                if let Ok(text) =
                    fetch_filter_list(DEFAULT_SAFEBROWSING_FEED_URL, &self.upstreams, &bootstrap, timeout)
                {
                    let _ = save_cached_filter(&self.data_dir.join("safebrowsing.txt"), &text);
                }
            }
            if par_on {
                if let Ok(text) =
                    fetch_filter_list(DEFAULT_PARENTAL_FEED_URL, &self.upstreams, &bootstrap, timeout)
                {
                    let _ = save_cached_filter(&self.data_dir.join("parental.txt"), &text);
                }
            }
        }

        {
            let cfg = self.read_cfg();
            let _ = cfg.save(&self.config_path);
        }
        self.rebuild_filter_snapshot();
        self.cache.clear();
        (updated, errors)
    }

    /// Returns whether global protection is currently active, auto-resuming if a
    /// timed pause (`POST /control/protection { enabled: false, duration: ms }`) expired.
    pub fn is_protection_enabled(&self) -> (bool, u64) {
        let mut resume_guard = self.lock_resume();
        if let Some(deadline) = *resume_guard {
            let now = Instant::now();
            if now >= deadline {
                *resume_guard = None;
                let mut cfg = self.write_cfg();
                cfg.protection_enabled = true;
                let _ = cfg.save(&self.config_path);
                return (true, 0);
            }
            let remaining_ms = deadline.saturating_duration_since(now).as_millis() as u64;
            return (false, remaining_ms);
        }
        let enabled = self.read_cfg().protection_enabled;
        (enabled, 0)
    }

    /// Resolves effective per-client identity keys (`[ip, mac, hostname]`) and
    /// matching persistent `ClientProfile` (if any).
    pub fn resolve_client_profile<'a>(
        &self,
        client_hint: Option<&str>,
        client_ip: Option<IpAddr>,
        cfg: &'a DnsConfig,
    ) -> (Vec<String>, Option<&'a ClientProfile>, String) {
        let mut keys = Vec::new();
        let mut display_name = String::new();

        if let Some(ip) = client_ip {
            keys.push(ip.to_string());
            let ident = self.leases.resolve_client_identity(ip);
            if !ident.mac.is_empty() {
                keys.push(ident.mac);
            }
            if !ident.hostname.is_empty() {
                display_name = ident.hostname.clone();
                keys.push(ident.hostname.to_ascii_lowercase());
            }
        }
        if let Some(hint) = client_hint.map(str::trim).filter(|s| !s.is_empty()) {
            let low = hint.to_ascii_lowercase();
            if !keys.iter().any(|k| k == &low) {
                keys.push(low);
            }
            if let Ok(ip) = hint.parse::<IpAddr>() {
                let ident = self.leases.resolve_client_identity(ip);
                if !ident.mac.is_empty() && !keys.contains(&ident.mac) {
                    keys.push(ident.mac);
                }
                if display_name.is_empty() {
                    display_name = ident.hostname;
                }
            }
        }

        let matched = cfg.clients.iter().find(|prof| {
            prof.ids.iter().any(|id| client_matches_token(&keys, id))
                || (!display_name.is_empty() && prof.name.eq_ignore_ascii_case(&display_name))
        });
        if let Some(prof) = matched {
            display_name = prof.name.clone();
            for tag in &prof.tags {
                let clean = tag.trim().to_ascii_lowercase();
                if !clean.is_empty() {
                    let ctag = format!("ctag:{clean}");
                    if !keys.contains(&ctag) {
                        keys.push(ctag);
                    }
                }
            }
        }
        (keys, matched, display_name)
    }

    /// Evaluates the full filtering policy for `(qname_lower, qtype_upper, client)`
    /// — shared by both live DNS resolution and `GET /control/filtering/check_host`.
    pub fn evaluate_policy(
        &self,
        qname_lower: &str,
        qtype_upper: &str,
        client_keys: &[String],
        profile: Option<&ClientProfile>,
        cfg: &DnsConfig,
        protection_on: bool,
    ) -> PolicyCheckOutcome {
        // 1. Local Rewrites apply whenever `rewrites_enabled` is true
        if cfg.rewrites_enabled {
            if let Some(rw) = find_matching_rewrite(qname_lower, cfg) {
                let ans = rw.answer.trim();
                let mut out = PolicyCheckOutcome {
                    reason: "Rewrite",
                    rule: format!("{} -> {}", rw.domain, ans),
                    ..Default::default()
                };
                if ans.parse::<IpAddr>().is_ok() {
                    out.ip_addrs.push(ans.to_string());
                } else {
                    out.cname = ans.to_string();
                }
                return out;
            }
        }

        if !protection_on {
            return PolicyCheckOutcome::default();
        }

        let (filtering_on, safebrowsing_on, parental_on, ss_cfg) =
            match profile.filter(|p| !p.use_global_settings) {
                Some(p) => (
                    p.filtering_enabled,
                    p.safebrowsing_enabled,
                    p.parental_enabled,
                    &p.safe_search,
                ),
                None => (
                    cfg.filtering_enabled,
                    cfg.safebrowsing_enabled,
                    cfg.parental_enabled,
                    &cfg.safe_search,
                ),
            };

        // 2. Blocked Services (respecting per-client override and weekly pause schedule)
        let hot = self.read_hot_policy();
        let (svc_set, svc_sched) = match profile.filter(|p| !p.use_global_blocked_services) {
            Some(p) => (
                hot.client_blocked_services.get(&p.name),
                &p.blocked_services_schedule,
            ),
            None => (
                if hot.global_blocked_services.is_empty() {
                    None
                } else {
                    Some(&hot.global_blocked_services)
                },
                &cfg.blocked_services_schedule,
            ),
        };
        if let Some(active_set) = svc_set {
            if !active_set.is_empty() && !to_weekly_schedule(svc_sched).is_paused_now() {
                if let Some((svc_id, matched_rule)) =
                    self.services.match_domain(qname_lower, active_set)
                {
                    return PolicyCheckOutcome {
                        reason: "FilteredBlockedService",
                        rule: matched_rule,
                        service_name: svc_id,
                        ..Default::default()
                    };
                }
            }
        }

        // 3. SafeSearch (100% local CNAME enforcement)
        if let Some((cname, rule_label)) = match_safesearch(
            qname_lower,
            SafeSearchFlags {
                enabled: ss_cfg.enabled,
                bing: ss_cfg.bing,
                duckduckgo: ss_cfg.duckduckgo,
                ecosia: ss_cfg.ecosia,
                google: ss_cfg.google,
                pixabay: ss_cfg.pixabay,
                yandex: ss_cfg.yandex,
                youtube: ss_cfg.youtube,
            },
        ) {
            return PolicyCheckOutcome {
                reason: "FilteredSafeSearch",
                rule: rule_label.to_string(),
                cname: cname.to_string(),
                ..Default::default()
            };
        }

        let snap = self.read_snap();

        // 4. Local SafeBrowsing threat list
        if safebrowsing_on {
            if let Some(rule) = snap.matches_safebrowsing(qname_lower) {
                return PolicyCheckOutcome {
                    reason: "FilteredSafeBrowsing",
                    rule,
                    ..Default::default()
                };
            }
        }

        // 5. Local Parental Control NSFW list
        if parental_on {
            if let Some(rule) = snap.matches_parental(qname_lower) {
                return PolicyCheckOutcome {
                    reason: "FilteredParental",
                    rule,
                    ..Default::default()
                };
            }
        }

        // 6. AdBlock / Hosts / Wildcard / Regex filter snapshot
        if filtering_on {
            match snap.evaluate(qname_lower, qtype_upper, client_keys) {
                FilterDecision::Whitelist(hit) => {
                    return PolicyCheckOutcome {
                        reason: "NotFilteredWhiteList",
                        filter_id: Some(hit.filter_id),
                        rule: hit.rule,
                        ..Default::default()
                    };
                }
                FilterDecision::Block(hit) => {
                    return PolicyCheckOutcome {
                        reason: "FilteredBlackList",
                        filter_id: Some(hit.filter_id),
                        rule: hit.rule,
                        ..Default::default()
                    };
                }
                FilterDecision::DnsRewrite {
                    rcode,
                    rtype,
                    value,
                    hit,
                } => {
                    let mut out = PolicyCheckOutcome {
                        reason: "RewriteRule",
                        filter_id: Some(hit.filter_id),
                        rule: hit.rule,
                        ..Default::default()
                    };
                    if let Some(rc) = rcode.as_deref() {
                        out.rewrite_rcode = match rc {
                            "NXDOMAIN" => Some(RCODE_NXDOMAIN),
                            "REFUSED" => Some(RCODE_REFUSED),
                            "NOERROR" => Some(RCODE_NOERROR),
                            _ => None,
                        };
                    }
                    if let Some(val) = value {
                        let is_cname = rtype.as_deref().is_some_and(|t| t == "CNAME");
                        if !is_cname && val.parse::<IpAddr>().is_ok() {
                            out.ip_addrs.push(val);
                        } else {
                            out.cname = val;
                        }
                    }
                    return out;
                }
                FilterDecision::Allow => {}
            }
        }

        PolicyCheckOutcome::default()
    }

    /// Core DNS query resolution pipeline invoked by UDP, TCP, DoT, and DoH listeners.
    /// Records every completed query into the RAM QueryLog and hourly Statistics buckets.
    pub fn resolve_query(self: &Arc<Self>, raw_query: &[u8], client_ip: IpAddr) -> ResolvedDns {
        let parsed_q = parse_query(raw_query).ok();
        let res = self.resolve_query_inner(raw_query, client_ip);
        if let Some(q) = parsed_q {
            let cfg = self.read_cfg();
            let (rcode, _, answers) = inspect_response(&res.wire);
            if !res.ignore_querylog {
                self.querylog.record(QueryLogRecord {
                    enabled: cfg.querylog_enabled,
                    max_entries: cfg.querylog_size_memory,
                    anonymize: cfg.querylog_anonymize_client_ip,
                    ignored_domains: &cfg.querylog_ignored,
                    client_ip,
                    client_name: &res.client_name,
                    qname: &q.question.name,
                    qtype: q.question.qtype,
                    rcode,
                    answers,
                    reason: res.reason,
                    filter_id: res.filter_id,
                    rule: &res.rule,
                    service_name: &res.service_name,
                    upstream: &res.upstream,
                    cached: res.cached,
                    elapsed_ms: res.elapsed_ms,
                });
            }
            if !res.ignore_statistics {
                let client_stat_key = client_ip.to_string();
                self.stats.record(StatsRecord {
                    enabled: cfg.stats_enabled,
                    ignored_domains: &cfg.stats_ignored,
                    client_key: &client_stat_key,
                    qname: &q.question.name,
                    reason: res.reason,
                    upstream: &res.upstream,
                    elapsed_ms: res.elapsed_ms,
                });
            }
        }
        res
    }

    fn resolve_query_inner(self: &Arc<Self>, raw_query: &[u8], client_ip: IpAddr) -> ResolvedDns {
        let started = Instant::now();
        // Return NOTIMP for non-standard DNS opcodes (UPDATE/NOTIFY/IQUERY) per RFC 1035.
        if let Ok(hdr) = parse_header(raw_query) {
            if !hdr.qr() && hdr.opcode() != 0 {
                let mut wire = vec![0u8; 12];
                wire[0..2].copy_from_slice(&hdr.id.to_be_bytes());
                wire[2] = 0x80 | ((hdr.opcode() & 0x0f) << 3);
                wire[3] = RCODE_NOTIMP;
                return ResolvedDns {
                    wire,
                    reason: "NotFilteredNotFound",
                    filter_id: None,
                    rule: String::new(),
                    service_name: String::new(),
                    upstream: String::new(),
                    cached: false,
                    elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                    client_name: String::new(),
                    ignore_querylog: false,
                    ignore_statistics: false,
                };
            }
        }
        let query = match parse_query(raw_query) {
            Ok(q) => q,
            Err(_) => {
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
                    filter_id: None,
                    rule: String::new(),
                    service_name: String::new(),
                    upstream: String::new(),
                    cached: false,
                    elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                    client_name: String::new(),
                    ignore_querylog: false,
                    ignore_statistics: false,
                };
            }
        };

        let (protection_on, _) = self.is_protection_enabled();
        let cfg = self.read_cfg();
        let (client_keys, profile, client_name) =
            self.resolve_client_profile(None, Some(client_ip), &cfg);
        let ignore_ql = profile.is_some_and(|p| p.ignore_querylog);
        let ignore_st = profile.is_some_and(|p| p.ignore_statistics);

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
                filter_id: None,
                rule: "ratelimit".to_string(),
                service_name: String::new(),
                upstream: String::new(),
                cached: false,
                elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                client_name,
                ignore_querylog: ignore_ql,
                ignore_statistics: ignore_st,
            };
        }

        // 2. Access control lists (`allowed_clients`, `disallowed_clients`, `blocked_hosts`)
        if self
            .read_hot_policy()
            .access
            .is_denied(&client_keys, &query.question.name)
        {
            return ResolvedDns {
                wire: build_empty_response(&query, RCODE_REFUSED),
                reason: "FilteredInvalid",
                filter_id: None,
                rule: "access_control".to_string(),
                service_name: String::new(),
                upstream: String::new(),
                cached: false,
                elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                client_name,
                ignore_querylog: ignore_ql,
                ignore_statistics: ignore_st,
            };
        }

        // 3. Global IPv6 AAAA suppression (when `disable_ipv6` is enabled)
        if cfg.disable_ipv6 && query.question.qtype == TYPE_AAAA {
            return ResolvedDns {
                wire: build_empty_response(&query, RCODE_NOERROR),
                reason: "NotFilteredNotFound",
                filter_id: None,
                rule: String::new(),
                service_name: String::new(),
                upstream: String::new(),
                cached: false,
                elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                client_name,
                ignore_querylog: ignore_ql,
                ignore_statistics: ignore_st,
            };
        }

        // 4. Unified Policy Evaluation (Rewrites, Blocked Services, SafeSearch, SafeBrowsing, Parental, AdBlock)
        let qtype_str = qtype_name(query.question.qtype);
        let verdict = self.evaluate_policy(
            &query.question.name,
            &qtype_str,
            &client_keys,
            profile,
            &cfg,
            protection_on,
        );

        match verdict.reason {
            "Rewrite" | "RewriteRule" => {
                let wire = if verdict.ip_addrs.is_empty()
                    && !verdict.cname.is_empty()
                    && !verdict.cname.eq_ignore_ascii_case("A")
                    && !verdict.cname.eq_ignore_ascii_case("AAAA")
                    && matches!(query.question.qtype, TYPE_A | TYPE_AAAA)
                {
                    self.resolve_cname_response(&query, &verdict.cname, &cfg, client_ip)
                } else {
                    synthesize_rewrite_wire(&query, &verdict)
                };
                return ResolvedDns {
                    wire,
                    reason: verdict.reason,
                    filter_id: verdict.filter_id,
                    rule: verdict.rule,
                    service_name: String::new(),
                    upstream: String::new(),
                    cached: false,
                    elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                    client_name,
                    ignore_querylog: ignore_ql,
                    ignore_statistics: ignore_st,
                };
            }
            "FilteredSafeSearch" => {
                let wire = match query.question.qtype {
                    TYPE_A | TYPE_AAAA => {
                        self.resolve_cname_response(&query, &verdict.cname, &cfg, client_ip)
                    }
                    TYPE_CNAME => build_cname_response(&query, &verdict.cname, 60),
                    _ => build_empty_response(&query, RCODE_NOERROR),
                };
                return ResolvedDns {
                    wire,
                    reason: "FilteredSafeSearch",
                    filter_id: None,
                    rule: verdict.rule,
                    service_name: String::new(),
                    upstream: String::new(),
                    cached: false,
                    elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                    client_name,
                    ignore_querylog: ignore_ql,
                    ignore_statistics: ignore_st,
                };
            }
            "FilteredBlackList"
            | "FilteredBlockedService"
            | "FilteredSafeBrowsing"
            | "FilteredParental" => {
                let wire = build_blocked_response(
                    &query,
                    &cfg.blocking_mode,
                    cfg.parsed_blocking_ipv4(),
                    cfg.parsed_blocking_ipv6(),
                    cfg.blocked_response_ttl.max(1),
                );
                return ResolvedDns {
                    wire,
                    reason: verdict.reason,
                    filter_id: verdict.filter_id,
                    rule: verdict.rule,
                    service_name: verdict.service_name,
                    upstream: String::new(),
                    cached: false,
                    elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                    client_name,
                    ignore_querylog: ignore_ql,
                    ignore_statistics: ignore_st,
                };
            }
            _ => {}
        }

        let pass_reason = verdict.reason; // Either "NotFilteredNotFound" or "NotFilteredWhiteList"
        let pass_filter_id = verdict.filter_id;
        let pass_rule = verdict.rule;

        // 5. Local DHCP `*.lan` A & PTR records from live `netbee-dhcpd` IPC
        if let Some(wire) = try_resolve_dhcp_local(&query, &self.leases) {
            return ResolvedDns {
                wire,
                reason: pass_reason,
                filter_id: pass_filter_id,
                rule: pass_rule,
                service_name: String::new(),
                upstream: "dhcp".to_string(),
                cached: false,
                elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                client_name,
                ignore_querylog: ignore_ql,
                ignore_statistics: ignore_st,
            };
        }

        // 5b. Local reverse PTR for enabled exact IPv4 rewrites (e.g., 192.168.10.1 -> netbee.lan)
        if let Some(wire) = try_resolve_rewrite_ptr(&query, &cfg) {
            return ResolvedDns {
                wire,
                reason: pass_reason,
                filter_id: pass_filter_id,
                rule: pass_rule,
                service_name: String::new(),
                upstream: "rewrite".to_string(),
                cached: false,
                elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                client_name,
                ignore_querylog: ignore_ql,
                ignore_statistics: ignore_st,
            };
        }

        // Check if this client overrides upstreams (skip global cache if client has custom upstreams)
        let custom_upstreams = profile
            .filter(|p| !p.upstreams.is_empty())
            .map(|p| p.upstreams.clone());
        let active_upstreams = custom_upstreams.as_deref().unwrap_or(&cfg.upstream_dns);

        // 6. Private IPv4 & IPv6 reverse DNS queries (RFC 1918 / RFC 4193 / fe80:: / RFC 6303)
        // Never leak LAN reverse PTRs or EUI-64 link-local IPv6 IDs to public upstream resolvers.
        if is_private_reverse_domain(&query.question.name)
            && !has_domain_specific_upstream(&query.question.name, active_upstreams)
        {
            if query.question.qtype == TYPE_PTR
                && cfg.use_private_ptr_resolvers
                && !cfg.local_ptr_upstreams.is_empty()
            {
                let out_q = prepare_upstream_query(raw_query, &query, false, None);
                if let Ok((wire, up)) = self.upstreams.forward(
                    &query.question.name,
                    &out_q,
                    &ForwardConfig {
                        upstreams: &cfg.local_ptr_upstreams,
                        fallbacks: &[],
                        bootstrap: &cfg.bootstrap_dns,
                        mode: "load_balance",
                        timeout: Duration::from_secs(cfg.upstream_timeout_secs.min(5)),
                    },
                ) {
                    return ResolvedDns {
                        wire,
                        reason: pass_reason,
                        filter_id: pass_filter_id,
                        rule: pass_rule,
                        service_name: String::new(),
                        upstream: up,
                        cached: false,
                        elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                        client_name,
                        ignore_querylog: ignore_ql,
                        ignore_statistics: ignore_st,
                    };
                }
            }
            return ResolvedDns {
                wire: build_empty_response(&query, RCODE_NXDOMAIN),
                reason: pass_reason,
                filter_id: pass_filter_id,
                rule: pass_rule,
                service_name: String::new(),
                upstream: "local".to_string(),
                cached: false,
                elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                client_name,
                ignore_querylog: ignore_ql,
                ignore_statistics: ignore_st,
            };
        }

        // 6b. Local-only / special-use LAN names (.lan, .local, .home.arpa, .internal,
        // .localhost, .localdomain, .invalid, single-label hostnames like `wpad`):
        // answer locally so internal LAN hostnames never leak to public DoH/DoT providers,
        // unless explicitly routed by a user `[/domain/]upstream` rule.
        if is_local_only_domain(&query.question.name, query.question.qtype)
            && !has_domain_specific_upstream(&query.question.name, active_upstreams)
        {
            let wire = if is_localhost_domain(&query.question.name) {
                match query.question.qtype {
                    TYPE_A => build_a_response(&query, Ipv4Addr::LOCALHOST, 300),
                    TYPE_AAAA if !cfg.disable_ipv6 => {
                        build_aaaa_response(&query, Ipv6Addr::LOCALHOST, 300)
                    }
                    _ => build_empty_response(&query, RCODE_NOERROR),
                }
            } else {
                build_empty_response(&query, RCODE_NXDOMAIN)
            };
            return ResolvedDns {
                wire,
                reason: pass_reason,
                filter_id: pass_filter_id,
                rule: pass_rule,
                service_name: String::new(),
                upstream: "local".to_string(),
                cached: false,
                elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                client_name,
                ignore_querylog: ignore_ql,
                ignore_statistics: ignore_st,
            };
        }

        // 7. Optimistic sharded LRU cache lookup (when using global upstreams)
        let cache_key = CacheKey {
            qname: query.question.name.clone(),
            qtype: query.question.qtype,
            qclass: query.question.qclass,
            dnssec_ok: cfg.dnssec_enabled || query.dnssec_ok,
            checking_disabled: query.checking_disabled,
        };
        if custom_upstreams.is_none() {
            match self.cache.get(
                &cache_key,
                query.header.id,
                cfg.cache_enabled,
                cfg.cache_size,
                cfg.cache_optimistic,
            ) {
                CacheLookup::Fresh { wire, upstream } => {
                    return ResolvedDns {
                        wire: sanitize_response_for_client(
                            &wire,
                            query.has_edns,
                            query.dnssec_ok,
                            query.question.qtype,
                        ),
                        reason: pass_reason,
                        filter_id: pass_filter_id,
                        rule: pass_rule,
                        service_name: String::new(),
                        upstream,
                        cached: true,
                        elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                        client_name,
                        ignore_querylog: ignore_ql,
                        ignore_statistics: ignore_st,
                    };
                }
                CacheLookup::StaleOptimistic { wire, upstream } => {
                    let client_wire = sanitize_response_for_client(
                        &wire,
                        query.has_edns,
                        query.dnssec_ok,
                        query.question.qtype,
                    );
                    self.spawn_optimistic_refresh(
                        raw_query.to_vec(),
                        query,
                        cache_key,
                        cfg,
                        client_ip,
                    );
                    return ResolvedDns {
                        wire: client_wire,
                        reason: pass_reason,
                        filter_id: pass_filter_id,
                        rule: pass_rule,
                        service_name: String::new(),
                        upstream,
                        cached: true,
                        elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                        client_name,
                        ignore_querylog: ignore_ql,
                        ignore_statistics: ignore_st,
                    };
                }
                CacheLookup::Miss => {}
            }
        }

        // 8. Upstream forwarding
        let ecs_ip = compute_ecs_ip(&cfg, client_ip);
        let outbound = prepare_upstream_query(raw_query, &query, cfg.dnssec_enabled, ecs_ip);
        let timeout = Duration::from_secs(cfg.upstream_timeout_secs.clamp(1, 30));
        let target_upstreams = custom_upstreams
            .as_deref()
            .unwrap_or(&cfg.upstream_dns);

        match self.upstreams.forward(
            &query.question.name,
            &outbound,
            &ForwardConfig {
                upstreams: target_upstreams,
                fallbacks: &cfg.fallback_dns,
                bootstrap: &cfg.bootstrap_dns,
                mode: &cfg.upstream_mode,
                timeout,
            },
        ) {
            Ok((mut resp_wire, up_label)) => {
                if resp_wire.len() >= 2 {
                    resp_wire[0..2].copy_from_slice(&query.header.id.to_be_bytes());
                }
                let (rcode, ttl, _) = inspect_response(&resp_wire);
                if rcode == RCODE_NOERROR || rcode == RCODE_NXDOMAIN {
                    let clamped_ttl = clamp_ttl(ttl, cfg.cache_ttl_min, cfg.cache_ttl_max);
                    if (cfg.cache_ttl_min > 0 || cfg.cache_ttl_max > 0)
                        && clamped_ttl > 0
                        && clamped_ttl != ttl
                    {
                        resp_wire =
                            rewrite_cached_response(&resp_wire, query.header.id, 0, Some(clamped_ttl));
                    }
                    if custom_upstreams.is_none() {
                        self.cache.insert(
                            cache_key,
                            resp_wire.clone(),
                            up_label.clone(),
                            clamped_ttl,
                            CacheStorePolicy {
                                enabled: cfg.cache_enabled,
                                max_bytes: cfg.cache_size,
                                ttl_min: cfg.cache_ttl_min,
                                ttl_max: cfg.cache_ttl_max,
                            },
                        );
                    }
                }
                ResolvedDns {
                    wire: sanitize_response_for_client(
                        &resp_wire,
                        query.has_edns,
                        query.dnssec_ok,
                        query.question.qtype,
                    ),
                    reason: pass_reason,
                    filter_id: pass_filter_id,
                    rule: pass_rule,
                    service_name: String::new(),
                    upstream: up_label,
                    cached: false,
                    elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                    client_name,
                    ignore_querylog: ignore_ql,
                    ignore_statistics: ignore_st,
                }
            }
            Err(_) => ResolvedDns {
                wire: build_empty_response(&query, RCODE_SERVFAIL),
                reason: "NotFilteredError",
                filter_id: None,
                rule: String::new(),
                service_name: String::new(),
                upstream: String::new(),
                cached: false,
                elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                client_name,
                ignore_querylog: ignore_ql,
                ignore_statistics: ignore_st,
            },
        }
    }

    /// Resolves the target of a synthetic SafeSearch or Rewrite CNAME into final
    /// `A`/`AAAA` records (RFC 1034 §3.6.2, max 3 hops with cycle protection) using
    /// local DHCP/rewrites, RAM cache, and configured upstreams so stub resolvers
    /// receive a complete answer in a single round-trip.
    fn resolve_cname_response(
        &self,
        query: &DnsQuery,
        first_target: &str,
        cfg: &DnsConfig,
        client_ip: IpAddr,
    ) -> Vec<u8> {
        let qtype = query.question.qtype;
        let mut cnames: Vec<(String, String)> = Vec::with_capacity(3);
        let mut seen: HashSet<String> = HashSet::with_capacity(4);
        seen.insert(query.question.name.trim_end_matches('.').to_ascii_lowercase());

        let mut owner = query.question.name.clone();
        let mut target = first_target.trim().trim_end_matches('.').to_ascii_lowercase();
        if target.is_empty() {
            return build_empty_response(query, RCODE_NOERROR);
        }

        let mut a_recs: Vec<Ipv4Addr> = Vec::new();
        let mut aaaa_recs: Vec<Ipv6Addr> = Vec::new();
        let mut eff_ttl: u32 = 60;

        for _depth in 0..3 {
            if !seen.insert(target.clone()) {
                break;
            }
            cnames.push((owner.clone(), target.clone()));

            // 1. Check local DHCP leases for `.lan` / local targets
            if qtype == TYPE_A {
                if let Some(ip) = self.leases.lookup_host(&target) {
                    a_recs.push(ip);
                    break;
                }
            }

            // 2. Check local DNS rewrites for chained IP or CNAME targets
            if cfg.rewrites_enabled {
                if let Some(rw) = find_matching_rewrite(&target, cfg) {
                    let ans = rw.answer.trim();
                    if let Ok(v4) = ans.parse::<Ipv4Addr>() {
                        if qtype == TYPE_A {
                            a_recs.push(v4);
                        }
                        break;
                    } else if let Ok(v6) = ans.parse::<Ipv6Addr>() {
                        if qtype == TYPE_AAAA {
                            aaaa_recs.push(v6);
                        }
                        break;
                    } else if !ans.is_empty() {
                        owner = target;
                        target = ans.trim_end_matches('.').to_ascii_lowercase();
                        continue;
                    }
                }
            }

            // 3. Resolve via sharded LRU cache or upstream forwarders
            let cache_key = CacheKey {
                qname: target.clone(),
                qtype,
                qclass: query.question.qclass,
                dnssec_ok: false,
                checking_disabled: false,
            };
            let target_wire = match self.cache.get(
                &cache_key,
                query.header.id,
                cfg.cache_enabled,
                cfg.cache_size,
                cfg.cache_optimistic,
            ) {
                CacheLookup::Fresh { wire, .. } | CacheLookup::StaleOptimistic { wire, .. } => {
                    Some(wire)
                }
                CacheLookup::Miss => {
                    let ecs_ip = compute_ecs_ip(cfg, client_ip);
                    let sub_q = build_query_packet(query.header.id, &target, qtype, false, ecs_ip);
                    let timeout = Duration::from_secs(cfg.upstream_timeout_secs.clamp(1, 5));
                    match self.upstreams.forward(
                        &target,
                        &sub_q,
                        &ForwardConfig {
                            upstreams: &cfg.upstream_dns,
                            fallbacks: &cfg.fallback_dns,
                            bootstrap: &cfg.bootstrap_dns,
                            mode: &cfg.upstream_mode,
                            timeout,
                        },
                    ) {
                        Ok((resp_wire, up_label)) => {
                            let (rc, ttl, _) = inspect_response(&resp_wire);
                            if rc == RCODE_NOERROR || rc == RCODE_NXDOMAIN {
                                let clamped = clamp_ttl(ttl, cfg.cache_ttl_min, cfg.cache_ttl_max);
                                self.cache.insert(
                                    cache_key,
                                    resp_wire.clone(),
                                    up_label,
                                    clamped,
                                    CacheStorePolicy {
                                        enabled: cfg.cache_enabled,
                                        max_bytes: cfg.cache_size,
                                        ttl_min: cfg.cache_ttl_min,
                                        ttl_max: cfg.cache_ttl_max,
                                    },
                                );
                            }
                            Some(resp_wire)
                        }
                        Err(_) => None,
                    }
                }
            };

            if let Some(wire) = target_wire {
                let (_, ttl, answers) = inspect_response(&wire);
                if ttl > 0 {
                    eff_ttl = eff_ttl.min(ttl);
                }
                for ans in answers {
                    match ans.rtype {
                        TYPE_A if qtype == TYPE_A => {
                            if let Ok(v4) = ans.value.parse::<Ipv4Addr>() {
                                a_recs.push(v4);
                            }
                        }
                        TYPE_AAAA if qtype == TYPE_AAAA => {
                            if let Ok(v6) = ans.value.parse::<Ipv6Addr>() {
                                aaaa_recs.push(v6);
                            }
                        }
                        _ => {}
                    }
                }
            }
            break;
        }

        if a_recs.is_empty() && aaaa_recs.is_empty() {
            return build_cname_response(query, first_target, eff_ttl);
        }
        build_cname_chain_response(query, &cnames, &a_recs, &aaaa_recs, eff_ttl)
    }

    fn spawn_optimistic_refresh(
        self: &Arc<Self>,
        raw_query: Vec<u8>,
        query: DnsQuery,
        cache_key: CacheKey,
        cfg: Arc<DnsConfig>,
        client_ip: IpAddr,
    ) {
        {
            let mut keys = self
                .optimistic_keys
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if keys.contains(&cache_key) {
                return;
            }
            if self.optimistic_inflight.fetch_add(1, Ordering::AcqRel) >= MAX_OPTIMISTIC_INFLIGHT {
                self.optimistic_inflight.fetch_sub(1, Ordering::AcqRel);
                return;
            }
            keys.insert(cache_key.clone());
        }
        let rt = Arc::clone(self);
        let thread_key = cache_key.clone();
        let builder = std::thread::Builder::new().stack_size(256 * 1024);
        if builder
            .spawn(move || {
                struct OptGuard {
                    rt: Arc<DnsRuntime>,
                    key: CacheKey,
                }
                impl Drop for OptGuard {
                    fn drop(&mut self) {
                        self.rt
                            .optimistic_keys
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&self.key);
                        self.rt.optimistic_inflight.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                let _guard = OptGuard {
                    rt: Arc::clone(&rt),
                    key: thread_key.clone(),
                };
                let ecs_ip = compute_ecs_ip(&cfg, client_ip);
                let outbound =
                    prepare_upstream_query(&raw_query, &query, cfg.dnssec_enabled, ecs_ip);
                let timeout = Duration::from_secs(cfg.upstream_timeout_secs.clamp(1, 10));
                if let Ok((resp_wire, up_label)) = rt.upstreams.forward(
                    &query.question.name,
                    &outbound,
                    &ForwardConfig {
                        upstreams: &cfg.upstream_dns,
                        fallbacks: &cfg.fallback_dns,
                        bootstrap: &cfg.bootstrap_dns,
                        mode: &cfg.upstream_mode,
                        timeout,
                    },
                ) {
                    let (rcode, ttl, _) = inspect_response(&resp_wire);
                    if rcode == RCODE_NOERROR || rcode == RCODE_NXDOMAIN {
                        rt.cache.insert(
                            thread_key,
                            resp_wire,
                            up_label,
                            ttl,
                            CacheStorePolicy {
                                enabled: cfg.cache_enabled,
                                max_bytes: cfg.cache_size,
                                ttl_min: cfg.cache_ttl_min,
                                ttl_max: cfg.cache_ttl_max,
                            },
                        );
                    }
                }
            })
            .is_err()
        {
            self.optimistic_keys
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&cache_key);
            self.optimistic_inflight.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// Spawns a low-overhead periodic filter refresh thread respecting `filters_update_interval`.
pub fn spawn_filter_refresh_thread(
    runtime: Arc<DnsRuntime>,
    running: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        // Wait briefly after boot so WAN link comes up before initial sync of empty lists.
        for _ in 0..100 {
            if !running.load(Ordering::Relaxed) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }

        // If any enabled filter has no cached file yet, perform an initial background fetch.
        let need_initial = {
            let cfg = runtime.read_cfg();
            cfg.filters.iter().any(|f| {
                f.enabled && !filter_cache_path(&runtime.data_dir, f.id, false).exists()
            })
        };
        if need_initial && running.load(Ordering::Relaxed) {
            let _ = runtime.refresh_filters(false);
        }

        let mut last_refresh = Instant::now();
        while running.load(Ordering::Relaxed) {
            for _ in 0..30 {
                if !running.load(Ordering::Relaxed) {
                    return;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
            let interval_hours = runtime.read_cfg().filters_update_interval;
            if interval_hours == 0 {
                continue;
            }
            if last_refresh.elapsed() >= Duration::from_secs(interval_hours as u64 * 3600) {
                last_refresh = Instant::now();
                let _ = runtime.refresh_filters(false);
                let _ = runtime.refresh_filters(true);
            }
        }
    })
}

fn to_weekly_schedule(s: &ServiceSchedule) -> WeeklyPauseSchedule {
    let map = |d: &Option<DaySchedule>| {
        d.as_ref().map(|x| PauseWindow {
            start_ms: x.start,
            end_ms: x.end,
        })
    };
    WeeklyPauseSchedule {
        days: [
            map(&s.sun),
            map(&s.mon),
            map(&s.tue),
            map(&s.wed),
            map(&s.thu),
            map(&s.fri),
            map(&s.sat),
        ],
    }
}

fn find_matching_rewrite<'a>(
    qname_lower: &str,
    cfg: &'a DnsConfig,
) -> Option<&'a crate::config::RewriteRule> {
    cfg.rewrites
        .iter()
        .find(|r| r.enabled && !r.domain.starts_with("*.") && r.matches(qname_lower))
        .or_else(|| cfg.rewrites.iter().find(|r| r.matches(qname_lower)))
}

fn synthesize_rewrite_wire(query: &DnsQuery, verdict: &PolicyCheckOutcome) -> Vec<u8> {
    if let Some(rc) = verdict.rewrite_rcode {
        if verdict.ip_addrs.is_empty() && verdict.cname.is_empty() {
            return build_empty_response(query, rc);
        }
    }
    if let Some(first_ip) = verdict.ip_addrs.first() {
        if let Ok(v4) = first_ip.parse::<Ipv4Addr>() {
            return match query.question.qtype {
                TYPE_A => build_a_response(query, v4, 60),
                _ => build_empty_response(query, RCODE_NOERROR),
            };
        }
        if let Ok(v6) = first_ip.parse::<Ipv6Addr>() {
            return match query.question.qtype {
                TYPE_AAAA => build_aaaa_response(query, v6, 60),
                _ => build_empty_response(query, RCODE_NOERROR),
            };
        }
    }
    if !verdict.cname.is_empty() {
        if verdict.cname.eq_ignore_ascii_case("A") || verdict.cname.eq_ignore_ascii_case("AAAA") {
            return build_empty_response(query, RCODE_NOERROR);
        }
        return match query.question.qtype {
            TYPE_A | TYPE_AAAA | TYPE_CNAME => build_cname_response(query, &verdict.cname, 60),
            _ => build_empty_response(query, RCODE_NOERROR),
        };
    }
    build_empty_response(query, RCODE_NOERROR)
}

fn compute_ecs_ip(cfg: &DnsConfig, client_ip: IpAddr) -> Option<IpAddr> {
    if !cfg.edns_cs_enabled {
        return None;
    }
    if cfg.edns_cs_use_custom {
        return cfg.parsed_ecs_custom_ip();
    }
    match client_ip {
        IpAddr::V4(v4) if !is_private_ipv4(v4) => Some(client_ip),
        IpAddr::V6(v6) if !v6.is_loopback() && (v6.segments()[0] & 0xfe00) != 0xfc00 => {
            Some(client_ip)
        }
        _ => None,
    }
}

fn try_resolve_dhcp_local(query: &DnsQuery, leases: &LeaseDirectory) -> Option<Vec<u8>> {
    match query.question.qtype {
        TYPE_A => {
            let ip = leases.lookup_host(&query.question.name)?;
            Some(build_a_response(query, ip, 60))
        }
        TYPE_AAAA => {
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

fn try_resolve_rewrite_ptr(query: &DnsQuery, cfg: &DnsConfig) -> Option<Vec<u8>> {
    if query.question.qtype != TYPE_PTR || !cfg.rewrites_enabled {
        return None;
    }
    let ptr_ip = parse_in_addr_arpa(&query.question.name)?;
    let mut fallback_bare: Option<String> = None;
    for rw in &cfg.rewrites {
        if !rw.enabled {
            continue;
        }
        let dom = rw.domain.trim().trim_end_matches('.');
        if dom.is_empty() || dom.contains('*') {
            continue;
        }
        if rw.answer.trim().parse::<Ipv4Addr>().ok() == Some(ptr_ip) {
            if dom.contains('.') {
                return Some(build_ptr_response(query, dom, 60));
            }
            if fallback_bare.is_none() {
                fallback_bare = Some(dom.to_string());
            }
        }
    }
    fallback_bare.map(|dom| build_ptr_response(query, &dom, 60))
}

/// Supervises bound UDP & TCP `:53` listeners across all configured `bind_hosts`,
/// restarting listeners seamlessly whenever `listener_gen` increments.
pub fn run_dns_listeners(runtime: Arc<DnsRuntime>, running: Arc<AtomicBool>) {
    let mut current_gen = 0u64;
    let mut stop_child: Option<Arc<AtomicBool>> = None;
    let mut child_handles: Vec<std::thread::JoinHandle<()>> = Vec::new();

    while running.load(Ordering::Relaxed) {
        let target_gen = runtime.listener_gen.load(Ordering::Acquire);
        if target_gen != current_gen {
            if let Some(flag) = stop_child.take() {
                flag.store(false, Ordering::Relaxed);
                for h in child_handles.drain(..) {
                    let _ = h.join();
                }
            }

            let (hosts, port) = {
                let cfg = runtime.read_cfg();
                (cfg.bind_hosts.clone(), cfg.port)
            };

            let gen_running = Arc::new(AtomicBool::new(true));
            for host in hosts {
                let Ok(ip) = host.trim().parse::<IpAddr>() else {
                    continue;
                };
                let addr = SocketAddr::new(ip, port);

                if let Ok(udp) = UdpSocket::bind(addr) {
                    let _ = udp.set_read_timeout(Some(Duration::from_secs(1)));
                    let rt_c = Arc::clone(&runtime);
                    let run_c = Arc::clone(&gen_running);
                    let global_c = Arc::clone(&running);
                    child_handles.push(std::thread::spawn(move || {
                        serve_udp_socket(udp, rt_c, run_c, global_c);
                    }));
                } else {
                    eprintln!("netbee-dnsd: warning: failed binding UDP {addr}");
                }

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
        std::thread::sleep(Duration::from_millis(500));
    }

    if let Some(flag) = stop_child.take() {
        flag.store(false, Ordering::Relaxed);
        for h in child_handles.drain(..) {
            let _ = h.join();
        }
    }
}

const MAX_UDP_INFLIGHT: usize = 128;
const DNS_WORKER_STACK_BYTES: usize = 512 * 1024;

struct InflightGuard(Arc<AtomicUsize>);

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn send_overload_servfail(sock: &UdpSocket, packet: &[u8], peer: SocketAddr) {
    if let Ok(q) = parse_query(packet) {
        let wire = build_empty_response(&q, RCODE_SERVFAIL);
        let _ = sock.send_to(&wire, peer);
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
        if inflight.fetch_add(1, Ordering::AcqRel) < MAX_UDP_INFLIGHT {
            let rt_c = Arc::clone(&runtime);
            let sock_c = Arc::clone(&sock);
            let guard = InflightGuard(Arc::clone(&inflight));
            let builder = std::thread::Builder::new().stack_size(DNS_WORKER_STACK_BYTES);
            if builder
                .spawn(move || {
                    let _guard = guard;
                    let max_udp = parse_query(&packet)
                        .map(|q| q.edns_udp_size as usize)
                        .unwrap_or(512);
                    let res = rt_c.resolve_query(&packet, peer.ip());
                    let wire = truncate_udp_response(&res.wire, max_udp);
                    let _ = sock_c.send_to(&wire, peer);
                })
                .is_err()
            {
                // Never panic under panic="abort" or block the receive loop on thread exhaustion.
                send_overload_servfail(&sock, &buf[..len], peer);
            }
        } else {
            inflight.fetch_sub(1, Ordering::AcqRel);
            // Shed load immediately with a lightweight SERVFAIL instead of stalling the
            // single UDP receive thread on synchronous upstream I/O.
            send_overload_servfail(&sock, &packet, peer);
        }
    }
}

const MAX_CONNS_PER_IP: usize = 8;
const TCP_CONN_MAX_LIFETIME: Duration = Duration::from_secs(30);
const TCP_FRAME_TIMEOUT: Duration = Duration::from_secs(5);

struct ConnLimiterState {
    global: usize,
    per_ip: HashMap<IpAddr, usize>,
}

/// Enforces both global and per-client-IP concurrent connection caps so a single
/// LAN host cannot exhaust all 64 TCP/DoT/DoH worker slots (Slowloris defense).
pub(crate) struct ConnLimiter {
    max_global: usize,
    max_per_ip: usize,
    state: Mutex<ConnLimiterState>,
}

pub(crate) struct ConnPermit {
    limiter: Arc<ConnLimiter>,
    ip: IpAddr,
}

impl ConnLimiter {
    pub(crate) fn new(max_global: usize, max_per_ip: usize) -> Arc<Self> {
        Arc::new(Self {
            max_global,
            max_per_ip,
            state: Mutex::new(ConnLimiterState {
                global: 0,
                per_ip: HashMap::new(),
            }),
        })
    }

    pub(crate) fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConnPermit> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let ip_cnt = st.per_ip.get(&ip).copied().unwrap_or(0);
        if st.global >= self.max_global || ip_cnt >= self.max_per_ip {
            return None;
        }
        st.global += 1;
        st.per_ip.insert(ip, ip_cnt + 1);
        Some(ConnPermit {
            limiter: Arc::clone(self),
            ip,
        })
    }
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        let mut st = self.limiter.state.lock().unwrap_or_else(|e| e.into_inner());
        st.global = st.global.saturating_sub(1);
        if let Some(cnt) = st.per_ip.get_mut(&self.ip) {
            if *cnt <= 1 {
                st.per_ip.remove(&self.ip);
            } else {
                *cnt -= 1;
            }
        }
    }
}

fn read_exact_tcp_deadline(
    stream: &mut TcpStream,
    mut buf: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !buf.is_empty() {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "TCP DNS deadline exceeded"));
        };
        if rem.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "TCP DNS deadline exceeded"));
        }
        stream.set_read_timeout(Some(rem))?;
        let n = stream.read(buf)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF"));
        }
        buf = &mut buf[n..];
    }
    Ok(())
}

fn serve_tcp_listener(
    listener: TcpListener,
    runtime: Arc<DnsRuntime>,
    gen_running: Arc<AtomicBool>,
    global_running: Arc<AtomicBool>,
) {
    use std::os::fd::AsRawFd;
    let limiter = ConnLimiter::new(MAX_TCP_CONNS, MAX_CONNS_PER_IP);
    let listener_fd = listener.as_raw_fd();
    while gen_running.load(Ordering::Relaxed) && global_running.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, peer)) => {
                let Some(permit) = limiter.try_acquire(peer.ip()) else {
                    drop(stream);
                    continue;
                };
                let rt_c = Arc::clone(&runtime);
                let builder = std::thread::Builder::new().stack_size(DNS_WORKER_STACK_BYTES);
                let _ = builder.spawn(move || {
                    let _permit = permit;
                    let _ = handle_tcp_dns_conn(stream, peer.ip(), &rt_c);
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

fn handle_tcp_dns_conn(
    mut stream: TcpStream,
    client_ip: IpAddr,
    runtime: &Arc<DnsRuntime>,
) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_write_timeout(Some(TCP_FRAME_TIMEOUT))?;
    let _ = stream.set_nodelay(true);
    let conn_deadline = Instant::now() + TCP_CONN_MAX_LIFETIME;

    for _ in 0..64 {
        let now = Instant::now();
        if now >= conn_deadline {
            return Ok(());
        }
        let frame_deadline = (now + TCP_FRAME_TIMEOUT).min(conn_deadline);
        let mut len_buf = [0u8; 2];
        if read_exact_tcp_deadline(&mut stream, &mut len_buf, frame_deadline).is_err() {
            return Ok(());
        }
        let msg_len = u16::from_be_bytes(len_buf) as usize;
        if !(12..=MAX_TCP_DNS_LEN).contains(&msg_len) {
            return Ok(());
        }
        let mut msg = vec![0u8; msg_len];
        read_exact_tcp_deadline(&mut stream, &mut msg, frame_deadline)?;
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
    use crate::config::{SafeSearchConfig, ServiceSchedule};
    use crate::dns_wire::{build_query_packet, TYPE_A, TYPE_PTR};
    use netbee_ipc::lease_ipc::{DynamicLease, LeaseEvent};

    #[test]
    fn resolves_rewrite_dhcp_filtering_services_safesearch_and_per_client_mac_policy() {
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

        let dir = std::env::temp_dir().join(format!("netbee_dns_p3_{}", std::process::id()));
        let leases = Arc::new(LeaseDirectory::new());
        leases.apply_event(LeaseEvent::Snapshot {
            local_domain: "lan".to_string(),
            leases: vec![
                DynamicLease {
                    mac: "02:aa:bb:cc:dd:01".to_string(),
                    ip: "192.168.10.101".to_string(),
                    hostname: "kids-ipad".to_string(),
                    expires_unix: 9_999_999_999,
                    vendor_class: String::new(),
                    device_hint: String::new(),
                },
                DynamicLease {
                    mac: "02:aa:bb:cc:dd:02".to_string(),
                    ip: "192.168.10.102".to_string(),
                    hostname: "parent-pc".to_string(),
                    expires_unix: 9_999_999_999,
                    vendor_class: String::new(),
                    device_hint: String::new(),
                },
            ],
            static_leases: Vec::new(),
        });

        let rt = Arc::new(DnsRuntime::new(
            dir.join("dns.json"),
            dir.join("data"),
            leases,
            Some(0),
        ));
        // Catalog must cover all 142 Hive service IDs.
        assert_eq!(rt.services.services.len(), 142);

        {
            let mut cfg = rt.write_cfg();
            cfg.upstream_dns = vec![format!("127.0.0.1:{mock_port}")];
            cfg.fallback_dns = Vec::new();
            cfg.user_rules = vec![
                "||redlib.*^".to_string(),
                "||ads.example.com^".to_string(),
            ];
            // Assign MAC-based per-client policy for kids-ipad: Parental + SafeSearch + TikTok blocked!
            cfg.clients.push(ClientProfile {
                name: "Kids iPad".to_string(),
                ids: vec!["02:aa:bb:cc:dd:01".to_string()],
                use_global_settings: false,
                filtering_enabled: true,
                parental_enabled: true,
                safebrowsing_enabled: true,
                safe_search: SafeSearchConfig {
                    enabled: true,
                    ..SafeSearchConfig::default()
                },
                use_global_blocked_services: false,
                blocked_services: vec!["tiktok".to_string()],
                blocked_services_schedule: ServiceSchedule::default(),
                upstreams: Vec::new(),
                tags: vec!["device_tablet".to_string()],
                ignore_querylog: false,
                ignore_statistics: false,
                upstreams_cache_enabled: false,
                upstreams_cache_size: 0,
            });
        }
        rt.rebuild_filter_snapshot();

        let kid_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 10, 101));
        let parent_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 10, 102));

        // 1. Custom wildcard rule `||redlib.*^` blocks globally -> 0.0.0.0
        let r_redlib = rt.resolve_query(
            &build_query_packet(1, "redlib.catsarch.com", TYPE_A, false, None),
            parent_ip,
        );
        assert_eq!(r_redlib.reason, "FilteredBlackList");
        assert_eq!(inspect_response(&r_redlib.wire).2[0].value, "0.0.0.0");

        // 2. MAC-matched per-client TikTok block blocks kids-ipad, allows parent-pc
        let r_kid_tt = rt.resolve_query(
            &build_query_packet(2, "api.tiktok.com", TYPE_A, false, None),
            kid_ip,
        );
        assert_eq!(r_kid_tt.reason, "FilteredBlockedService");
        assert_eq!(r_kid_tt.service_name, "tiktok");

        let r_parent_tt = rt.resolve_query(
            &build_query_packet(3, "api.tiktok.com", TYPE_A, false, None),
            parent_ip,
        );
        assert_eq!(r_parent_tt.reason, "NotFilteredNotFound");
        assert_eq!(inspect_response(&r_parent_tt.wire).2[0].value, "93.184.216.34");

        // 3. Per-client SafeSearch enforces forcesafesearch.google.com AND follows target A record (RFC 1034 §3.6.2)
        let r_kid_ss = rt.resolve_query(
            &build_query_packet(4, "www.google.com", TYPE_A, false, None),
            kid_ip,
        );
        assert_eq!(r_kid_ss.reason, "FilteredSafeSearch");
        let (_, _, ss_answers) = inspect_response(&r_kid_ss.wire);
        assert_eq!(ss_answers.len(), 2, "expected CNAME + resolved A answer, got {ss_answers:?}");
        assert_eq!(ss_answers[0].rtype, TYPE_CNAME);
        assert_eq!(ss_answers[0].value, "forcesafesearch.google.com");
        assert_eq!(ss_answers[1].rtype, TYPE_A);
        assert_eq!(ss_answers[1].value, "93.184.216.34");

        // 4. Per-client local Parental Control blocks adult domain without cloud API
        let r_kid_par = rt.resolve_query(
            &build_query_packet(5, "adult.test.netbee", TYPE_A, false, None),
            kid_ip,
        );
        assert_eq!(r_kid_par.reason, "FilteredParental");

        // 5. DHCP PTR still resolves instantaneously
        let r_ptr = rt.resolve_query(
            &build_query_packet(6, "101.10.168.192.in-addr.arpa", TYPE_PTR, false, None),
            parent_ip,
        );
        assert_eq!(inspect_response(&r_ptr.wire).2[0].value, "kids-ipad.lan");

        // 6. Router LAN IP PTR resolves from enabled exact rewrite (netbee.lan)
        let r_gw_ptr = rt.resolve_query(
            &build_query_packet(7, "1.10.168.192.in-addr.arpa", TYPE_PTR, false, None),
            parent_ip,
        );
        assert_eq!(r_gw_ptr.upstream, "rewrite");
        assert_eq!(inspect_response(&r_gw_ptr.wire).2[0].value, "netbee.lan");

        // 7. Unknown RFC 1918 PTR, private IPv6 PTR (fe80::/10, ULA, ::1), and local-only
        // domains (.lan, .local, .home.arpa, bare wpad, localhost) NEVER leak to public upstream!
        for (idx, (dom, qt, want_rc)) in [
            ("250.10.168.192.in-addr.arpa", TYPE_PTR, RCODE_NXDOMAIN),
            (
                "1.2.4.f.0.f.e.f.f.f.7.6.f.c.e.2.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa",
                TYPE_PTR,
                RCODE_NXDOMAIN,
            ),
            (
                "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa",
                TYPE_PTR,
                RCODE_NXDOMAIN,
            ),
            ("unknown-device.lan", TYPE_A, RCODE_NXDOMAIN),
            ("my-phone.local", TYPE_A, RCODE_NXDOMAIN),
            ("printer.home.arpa", TYPE_A, RCODE_NXDOMAIN),
            ("wpad", TYPE_A, RCODE_NXDOMAIN),
            ("secret-box.internal", TYPE_A, RCODE_NXDOMAIN),
            ("localhost", TYPE_A, RCODE_NOERROR),
        ]
        .iter()
        .enumerate()
        {
            let r_loc = rt.resolve_query(
                &build_query_packet(10 + idx as u16, dom, *qt, false, None),
                parent_ip,
            );
            assert_eq!(r_loc.upstream, "local", "domain {dom} leaked to upstream {}", r_loc.upstream);
            assert_eq!(inspect_response(&r_loc.wire).0, *want_rc, "unexpected rcode for {dom}");
            if *dom == "localhost" {
                assert_eq!(inspect_response(&r_loc.wire).2[0].value, "127.0.0.1");
            }
        }

        // 8. Explicit domain-specific upstream `[/corp.internal/]` is still honored
        {
            let mut cfg = rt.write_cfg();
            cfg.upstream_dns.push(format!("[/corp.internal/]127.0.0.1:{mock_port}"));
            cfg.user_rules.push("||ctag-only.example.org^$ctag=device_tablet".to_string());
        }
        rt.rebuild_filter_snapshot();
        let r_corp = rt.resolve_query(
            &build_query_packet(30, "git.corp.internal", TYPE_A, false, None),
            parent_ip,
        );
        assert!(r_corp.upstream.contains("corp.internal"), "domain-specific upstream bypassed: {}", r_corp.upstream);
        assert_eq!(inspect_response(&r_corp.wire).2[0].value, "93.184.216.34");

        // 9. `$ctag=device_tablet` blocks kids-ipad (tagged) and allows parent-pc (untagged)
        let r_tag_kid = rt.resolve_query(
            &build_query_packet(31, "ctag-only.example.org", TYPE_A, false, None),
            kid_ip,
        );
        assert_eq!(r_tag_kid.reason, "FilteredBlackList");
        let r_tag_parent = rt.resolve_query(
            &build_query_packet(32, "ctag-only.example.org", TYPE_A, false, None),
            parent_ip,
        );
        assert_eq!(r_tag_parent.reason, "NotFilteredNotFound");

        // 10. Control API security guards: reject local file filter URLs and u64::MAX protection duration overflow
        let bad_filter_req = netbee_ipc::unix_http::HttpRequest {
            method: "POST".to_string(),
            path: "/control/filtering/add_url".to_string(),
            query: Vec::new(),
            headers: Vec::new(),
            body: br#"{"name":"bad","url":"/etc/passwd"}"#.to_vec(),
        };
        assert_eq!(crate::control::handle_control_request(&bad_filter_req, &rt).status, 400);

        let max_pause_req = netbee_ipc::unix_http::HttpRequest {
            method: "POST".to_string(),
            path: "/control/protection".to_string(),
            query: Vec::new(),
            headers: Vec::new(),
            body: br#"{"enabled":false,"duration":18446744073709551615}"#.to_vec(),
        };
        assert_eq!(crate::control::handle_control_request(&max_pause_req, &rt).status, 200);

        mock_run.store(false, Ordering::Relaxed);
        let _ = mock_handle.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn conn_limiter_enforces_per_ip_and_global_caps() {
        let limiter = ConnLimiter::new(5, 2);
        let ip1: IpAddr = "192.168.10.10".parse().unwrap();
        let ip2: IpAddr = "192.168.10.20".parse().unwrap();
        let ip3: IpAddr = "192.168.10.30".parse().unwrap();

        let p1 = limiter.try_acquire(ip1).expect("ip1 slot 1");
        let p2 = limiter.try_acquire(ip1).expect("ip1 slot 2");
        assert!(limiter.try_acquire(ip1).is_none(), "ip1 must cap at 2");

        // Other LAN clients still acquire slots cleanly
        let p3 = limiter.try_acquire(ip2).expect("ip2 slot 1");
        let p4 = limiter.try_acquire(ip2).expect("ip2 slot 2");
        let p5 = limiter.try_acquire(ip3).expect("ip3 slot 1 (global=5)");
        assert!(limiter.try_acquire(ip3).is_none(), "global cap must block at 5");

        // Dropping permits frees both per-IP and global capacity
        drop(p1);
        assert!(limiter.try_acquire(ip1).is_some(), "freed ip1 slot should re-acquire");
        drop((p2, p3, p4, p5));
    }
}

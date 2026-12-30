// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Persistent configuration model for `netbee-dnsd` (`/etc/netbee/dns.json`).
//!
//! Covers DNS resolver, cache, DNSSEC, EDNS0, rate limiting, rewrites, AdBlock
//! filter lists, blocked services, SafeSearch, SafeBrowsing, Parental Control,
//! per-client profiles (all 16 Hive fields), access lists, querylog/stats
//! policies, and DoT/DoH TLS encryption (DoQ intentionally excluded).

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use netbee_ipc::atomic_io::write_atomic;
use netbee_ipc::json::{self, JsonValue};

pub const DEFAULT_DNS_CONFIG_PATH: &str = "/etc/netbee/dns.json";
pub const DEFAULT_DATA_DIR: &str = "/var/lib/netbee-dns";
pub const DEFAULT_DNS_SOCK: &str = "/run/netbee-dnsd.sock";
pub const DEFAULT_DHCP_EVENTS_SOCK: &str = "/run/netbee-dhcp-events.sock";
pub const DEFAULT_SERVICES_CATALOG: &str = "/usr/share/netbee/blocked-services.json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewriteRule {
    pub domain: String,
    pub answer: String,
    pub enabled: bool,
}

impl RewriteRule {
    pub fn to_json(&self) -> JsonValue {
        let mut o = JsonValue::object();
        o.insert("domain", self.domain.clone().into());
        o.insert("answer", self.answer.clone().into());
        o.insert("enabled", self.enabled.into());
        o
    }

    pub fn from_json(v: &JsonValue) -> Option<Self> {
        let domain = v.get_str("domain")?.trim().to_ascii_lowercase();
        let answer = v.get_str("answer")?.trim().to_string();
        if domain.is_empty() || answer.is_empty() {
            return None;
        }
        let enabled = v.get_bool("enabled").unwrap_or(true);
        Some(Self {
            domain,
            answer,
            enabled,
        })
    }

    /// Matches exact domains (`netbee.lan`) as well as single/multi-level
    /// wildcard rules (`*.lan` matching `printer.lan` or `a.b.lan`).
    pub fn matches(&self, qname_lower: &str) -> bool {
        if !self.enabled {
            return false;
        }
        let qname_lower = qname_lower.trim_end_matches('.');
        let pat = self.domain.trim_end_matches('.');
        if let Some(suffix) = pat.strip_prefix("*.") {
            qname_lower.len() > suffix.len()
                && qname_lower.ends_with(suffix)
                && qname_lower.as_bytes()[qname_lower.len() - suffix.len() - 1] == b'.'
        } else {
            qname_lower == pat
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterSubscription {
    pub id: u64,
    pub enabled: bool,
    pub url: String,
    pub name: String,
    pub rules_count: u64,
    pub last_updated: String,
    pub whitelist: bool,
}

impl FilterSubscription {
    pub fn to_json(&self) -> JsonValue {
        let mut o = JsonValue::object();
        o.insert("id", self.id.into());
        o.insert("enabled", self.enabled.into());
        o.insert("url", self.url.clone().into());
        o.insert("name", self.name.clone().into());
        o.insert("rules_count", self.rules_count.into());
        o.insert("last_updated", self.last_updated.clone().into());
        o
    }

    pub fn from_json(v: &JsonValue, whitelist: bool) -> Option<Self> {
        let url = v.get_str("url")?.trim().to_string();
        if url.is_empty() {
            return None;
        }
        Some(Self {
            id: v.get_u64("id").unwrap_or(1),
            enabled: v.get_bool("enabled").unwrap_or(true),
            url,
            name: v.get_str("name").unwrap_or("Filter").to_string(),
            rules_count: v.get_u64("rules_count").unwrap_or(0),
            last_updated: v.get_str("last_updated").unwrap_or("").to_string(),
            whitelist,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeSearchConfig {
    pub enabled: bool,
    pub bing: bool,
    pub duckduckgo: bool,
    pub ecosia: bool,
    pub google: bool,
    pub pixabay: bool,
    pub yandex: bool,
    pub youtube: bool,
}

impl Default for SafeSearchConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bing: true,
            duckduckgo: true,
            ecosia: true,
            google: true,
            pixabay: true,
            yandex: true,
            youtube: true,
        }
    }
}

impl SafeSearchConfig {
    pub fn to_json(&self) -> JsonValue {
        let mut o = JsonValue::object();
        o.insert("enabled", self.enabled.into());
        o.insert("bing", self.bing.into());
        o.insert("duckduckgo", self.duckduckgo.into());
        o.insert("ecosia", self.ecosia.into());
        o.insert("google", self.google.into());
        o.insert("pixabay", self.pixabay.into());
        o.insert("yandex", self.yandex.into());
        o.insert("youtube", self.youtube.into());
        o
    }

    pub fn from_json(v: &JsonValue, base: &Self) -> Self {
        Self {
            enabled: v.get_bool("enabled").unwrap_or(base.enabled),
            bing: v.get_bool("bing").unwrap_or(base.bing),
            duckduckgo: v.get_bool("duckduckgo").unwrap_or(base.duckduckgo),
            ecosia: v.get_bool("ecosia").unwrap_or(base.ecosia),
            google: v.get_bool("google").unwrap_or(base.google),
            pixabay: v.get_bool("pixabay").unwrap_or(base.pixabay),
            yandex: v.get_bool("yandex").unwrap_or(base.yandex),
            youtube: v.get_bool("youtube").unwrap_or(base.youtube),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DaySchedule {
    pub start: u64, // milliseconds since midnight
    pub end: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSchedule {
    pub time_zone: String,
    pub sun: Option<DaySchedule>,
    pub mon: Option<DaySchedule>,
    pub tue: Option<DaySchedule>,
    pub wed: Option<DaySchedule>,
    pub thu: Option<DaySchedule>,
    pub fri: Option<DaySchedule>,
    pub sat: Option<DaySchedule>,
}

impl Default for ServiceSchedule {
    fn default() -> Self {
        Self {
            time_zone: "UTC".to_string(),
            sun: None,
            mon: None,
            tue: None,
            wed: None,
            thu: None,
            fri: None,
            sat: None,
        }
    }
}

impl ServiceSchedule {
    pub fn to_json(&self) -> JsonValue {
        let mut o = JsonValue::object();
        o.insert("time_zone", self.time_zone.clone().into());
        for (name, day) in [
            ("sun", &self.sun),
            ("mon", &self.mon),
            ("tue", &self.tue),
            ("wed", &self.wed),
            ("thu", &self.thu),
            ("fri", &self.fri),
            ("sat", &self.sat),
        ] {
            if let Some(d) = day {
                let mut do_obj = JsonValue::object();
                do_obj.insert("start", d.start.into());
                do_obj.insert("end", d.end.into());
                o.insert(name, do_obj);
            }
        }
        o
    }

    pub fn from_json(v: &JsonValue) -> Self {
        let read_day = |k: &str| -> Option<DaySchedule> {
            let d = v.get(k)?;
            let start = d.get_u64("start")?;
            let end = d.get_u64("end")?;
            Some(DaySchedule { start, end })
        };
        Self {
            time_zone: v.get_str("time_zone").unwrap_or("UTC").to_string(),
            sun: read_day("sun"),
            mon: read_day("mon"),
            tue: read_day("tue"),
            wed: read_day("wed"),
            thu: read_day("thu"),
            fri: read_day("fri"),
            sat: read_day("sat"),
        }
    }
}

/// Persistent per-client profile preserving all 16 Hive client fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientProfile {
    pub name: String,
    pub ids: Vec<String>,
    pub use_global_settings: bool,
    pub filtering_enabled: bool,
    pub parental_enabled: bool,
    pub safebrowsing_enabled: bool,
    pub safe_search: SafeSearchConfig,
    pub use_global_blocked_services: bool,
    pub blocked_services: Vec<String>,
    pub blocked_services_schedule: ServiceSchedule,
    pub upstreams: Vec<String>,
    pub tags: Vec<String>,
    pub ignore_querylog: bool,
    pub ignore_statistics: bool,
    pub upstreams_cache_enabled: bool,
    pub upstreams_cache_size: u64,
}

impl ClientProfile {
    pub fn to_json(&self) -> JsonValue {
        let mut o = JsonValue::object();
        o.insert("name", self.name.clone().into());
        o.insert("ids", str_array(&self.ids));
        o.insert("use_global_settings", self.use_global_settings.into());
        o.insert("filtering_enabled", self.filtering_enabled.into());
        o.insert("parental_enabled", self.parental_enabled.into());
        o.insert("safebrowsing_enabled", self.safebrowsing_enabled.into());
        o.insert("safe_search", self.safe_search.to_json());
        o.insert(
            "use_global_blocked_services",
            self.use_global_blocked_services.into(),
        );
        o.insert("blocked_services", str_array(&self.blocked_services));
        o.insert(
            "blocked_services_schedule",
            self.blocked_services_schedule.to_json(),
        );
        o.insert("upstreams", str_array(&self.upstreams));
        o.insert("tags", str_array(&self.tags));
        o.insert("ignore_querylog", self.ignore_querylog.into());
        o.insert("ignore_statistics", self.ignore_statistics.into());
        o.insert("upstreams_cache_enabled", self.upstreams_cache_enabled.into());
        o.insert("upstreams_cache_size", self.upstreams_cache_size.into());
        o
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let name = v.get_str("name").unwrap_or("").trim().to_string();
        if name.is_empty() {
            return Err("client 'name' is required".to_string());
        }
        let ids: Vec<String> = v
            .get_string_vec("ids")
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if ids.is_empty() {
            return Err("client requires at least one identifier in 'ids'".to_string());
        }
        let safe_search = v
            .get("safe_search")
            .map(|ss| SafeSearchConfig::from_json(ss, &SafeSearchConfig::default()))
            .unwrap_or_default();
        let blocked_services_schedule = v
            .get("blocked_services_schedule")
            .map(ServiceSchedule::from_json)
            .unwrap_or_default();
        Ok(Self {
            name,
            ids,
            use_global_settings: v.get_bool("use_global_settings").unwrap_or(true),
            filtering_enabled: v.get_bool("filtering_enabled").unwrap_or(false),
            parental_enabled: v.get_bool("parental_enabled").unwrap_or(false),
            safebrowsing_enabled: v.get_bool("safebrowsing_enabled").unwrap_or(false),
            safe_search,
            use_global_blocked_services: v.get_bool("use_global_blocked_services").unwrap_or(true),
            blocked_services: v.get_string_vec("blocked_services").unwrap_or_default(),
            blocked_services_schedule,
            upstreams: v.get_string_vec("upstreams").unwrap_or_default(),
            tags: v.get_string_vec("tags").unwrap_or_default(),
            ignore_querylog: v.get_bool("ignore_querylog").unwrap_or(false),
            ignore_statistics: v.get_bool("ignore_statistics").unwrap_or(false),
            upstreams_cache_enabled: v.get_bool("upstreams_cache_enabled").unwrap_or(false),
            upstreams_cache_size: v.get_u64("upstreams_cache_size").unwrap_or(0),
        })
    }
}

/// DoT / DoH TLS server encryption settings (DoQ is permanently disabled).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsConfig {
    pub enabled: bool,
    pub server_name: String,
    pub force_https: bool,
    pub port_https: u16,
    pub port_dns_over_tls: u16,
    pub certificate_chain: String,
    pub private_key: String,
    pub certificate_path: String,
    pub private_key_path: String,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server_name: String::new(),
            force_https: false,
            port_https: 0,
            port_dns_over_tls: 853,
            certificate_chain: String::new(),
            private_key: String::new(),
            certificate_path: String::new(),
            private_key_path: String::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DnsConfig {
    // Listener & core DNS
    pub bind_hosts: Vec<String>,
    pub port: u16,
    pub protection_enabled: bool,
    pub filtering_enabled: bool,
    pub filters_update_interval: u32, // hours
    pub upstream_dns: Vec<String>,
    pub fallback_dns: Vec<String>,
    pub bootstrap_dns: Vec<String>,
    pub upstream_mode: String,
    pub fastest_timeout_ms: u64,
    pub upstream_timeout_secs: u64,

    // Cache
    pub cache_enabled: bool,
    pub cache_size: usize,
    pub cache_ttl_min: u32,
    pub cache_ttl_max: u32,
    pub cache_optimistic: bool,

    // Blocking & DNS options
    pub blocking_mode: String,
    pub blocking_ipv4: String,
    pub blocking_ipv6: String,
    pub blocked_response_ttl: u32,
    pub dnssec_enabled: bool,
    pub disable_ipv6: bool,
    pub edns_cs_enabled: bool,
    pub edns_cs_use_custom: bool,
    pub edns_cs_custom_ip: String,
    pub ratelimit: u32,
    pub ratelimit_subnet_len_ipv4: u8,
    pub ratelimit_subnet_len_ipv6: u8,
    pub ratelimit_whitelist: Vec<String>,
    pub use_private_ptr_resolvers: bool,
    pub local_ptr_upstreams: Vec<String>,
    pub resolve_clients: bool,

    // Rewrites, Filters, Services, Protection
    pub rewrites_enabled: bool,
    pub rewrites: Vec<RewriteRule>,
    pub filters: Vec<FilterSubscription>,
    pub whitelist_filters: Vec<FilterSubscription>,
    pub user_rules: Vec<String>,
    pub blocked_services: Vec<String>,
    pub blocked_services_schedule: ServiceSchedule,
    pub safe_search: SafeSearchConfig,
    pub safebrowsing_enabled: bool,
    pub parental_enabled: bool,

    // Clients & Access Control
    pub clients: Vec<ClientProfile>,
    pub allowed_clients: Vec<String>,
    pub disallowed_clients: Vec<String>,
    pub blocked_hosts: Vec<String>,

    // Query Log & Statistics
    pub querylog_enabled: bool,
    pub querylog_anonymize_client_ip: bool,
    pub querylog_interval_ms: u64,
    pub querylog_size_memory: usize,
    pub querylog_ignored: Vec<String>,
    pub stats_enabled: bool,
    pub stats_interval_ms: u64,
    pub stats_ignored: Vec<String>,

    // Encryption (DoT / DoH only — no DoQ)
    pub tls: TlsConfig,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            bind_hosts: vec!["127.0.0.1".to_string(), "192.168.10.1".to_string()],
            port: 53,
            protection_enabled: true,
            filtering_enabled: true,
            filters_update_interval: 24,
            upstream_dns: vec![
                "https://dns.cloudflare.com/dns-query".to_string(),
                "https://dns.quad9.net/dns-query".to_string(),
            ],
            fallback_dns: vec![
                "tls://one.one.one.one".to_string(),
                "https://dns10.quad9.net/dns-query".to_string(),
            ],
            bootstrap_dns: vec!["1.1.1.1".to_string(), "9.9.9.9".to_string()],
            upstream_mode: "parallel".to_string(),
            fastest_timeout_ms: 1000,
            upstream_timeout_secs: 10,

            cache_enabled: true,
            cache_size: 33_554_432, // 32 MiB bounded cap
            cache_ttl_min: 0,
            cache_ttl_max: 0,
            cache_optimistic: true,

            blocking_mode: "default".to_string(),
            blocking_ipv4: String::new(),
            blocking_ipv6: String::new(),
            blocked_response_ttl: 10,
            dnssec_enabled: true,
            disable_ipv6: false,
            edns_cs_enabled: false,
            edns_cs_use_custom: false,
            edns_cs_custom_ip: String::new(),
            ratelimit: 200,
            ratelimit_subnet_len_ipv4: 24,
            ratelimit_subnet_len_ipv6: 56,
            ratelimit_whitelist: Vec::new(),
            use_private_ptr_resolvers: true,
            local_ptr_upstreams: Vec::new(),
            resolve_clients: true,

            rewrites_enabled: true,
            rewrites: vec![
                RewriteRule {
                    domain: "netbee.lan".to_string(),
                    answer: "192.168.10.1".to_string(),
                    enabled: true,
                },
                RewriteRule {
                    domain: "netbee".to_string(),
                    answer: "192.168.10.1".to_string(),
                    enabled: true,
                },
                RewriteRule {
                    domain: "hive.lan".to_string(),
                    answer: "192.168.10.1".to_string(),
                    enabled: true,
                },
            ],
            filters: vec![FilterSubscription {
                id: 1,
                enabled: true,
                url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/light.txt"
                    .to_string(),
                name: "HaGeZi Multi Light".to_string(),
                rules_count: 0,
                last_updated: String::new(),
                whitelist: false,
            }],
            whitelist_filters: Vec::new(),
            user_rules: Vec::new(),
            blocked_services: Vec::new(),
            blocked_services_schedule: ServiceSchedule::default(),
            safe_search: SafeSearchConfig::default(),
            safebrowsing_enabled: false,
            parental_enabled: false,

            clients: Vec::new(),
            allowed_clients: Vec::new(),
            disallowed_clients: Vec::new(),
            blocked_hosts: vec![
                "version.bind".to_string(),
                "id.server".to_string(),
                "hostname.bind".to_string(),
            ],

            querylog_enabled: true,
            querylog_anonymize_client_ip: false,
            querylog_interval_ms: 86_400_000,
            querylog_size_memory: 5000,
            querylog_ignored: Vec::new(),
            stats_enabled: true,
            stats_interval_ms: 86_400_000,
            stats_ignored: Vec::new(),

            tls: TlsConfig::default(),
        }
    }
}

impl DnsConfig {
    pub fn load_or_default(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        match json::parse(&raw).ok().and_then(|v| Self::from_json(&v).ok()) {
            Some(c) => c,
            None => {
                eprintln!(
                    "netbee-dnsd: warning: failed parsing {}, using defaults",
                    path.display()
                );
                Self::default()
            }
        }
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let content = self.to_json().to_pretty_string();
        write_atomic(path, content.as_bytes(), 0o600)
    }

    pub fn parsed_blocking_ipv4(&self) -> Option<Ipv4Addr> {
        self.blocking_ipv4.trim().parse().ok()
    }

    pub fn parsed_blocking_ipv6(&self) -> Option<Ipv6Addr> {
        self.blocking_ipv6.trim().parse().ok()
    }

    pub fn parsed_ecs_custom_ip(&self) -> Option<IpAddr> {
        if self.edns_cs_enabled && self.edns_cs_use_custom {
            self.edns_cs_custom_ip.trim().parse().ok()
        } else {
            None
        }
    }

    /// Formats the `/control/dns_info` JSON view expected by Hive.
    pub fn to_dns_info_json(&self) -> JsonValue {
        let mut o = JsonValue::object();
        o.insert("upstream_dns", str_array(&self.upstream_dns));
        o.insert("upstream_dns_file", "".into());
        o.insert("bootstrap_dns", str_array(&self.bootstrap_dns));
        o.insert("fallback_dns", str_array(&self.fallback_dns));
        o.insert("upstream_mode", self.upstream_mode.clone().into());
        o.insert(
            "fastest_timeout",
            format!("{}ms", self.fastest_timeout_ms).into(),
        );
        o.insert("upstream_timeout", self.upstream_timeout_secs.into());
        o.insert("protection_enabled", self.protection_enabled.into());
        o.insert("ratelimit", self.ratelimit.into());
        o.insert(
            "ratelimit_subnet_len_ipv4",
            (self.ratelimit_subnet_len_ipv4 as u32).into(),
        );
        o.insert(
            "ratelimit_subnet_len_ipv6",
            (self.ratelimit_subnet_len_ipv6 as u32).into(),
        );
        o.insert("ratelimit_whitelist", str_array(&self.ratelimit_whitelist));
        o.insert("blocking_mode", self.blocking_mode.clone().into());
        o.insert("blocking_ipv4", self.blocking_ipv4.clone().into());
        o.insert("blocking_ipv6", self.blocking_ipv6.clone().into());
        o.insert("blocked_response_ttl", self.blocked_response_ttl.into());
        o.insert("edns_cs_enabled", self.edns_cs_enabled.into());
        o.insert("edns_cs_use_custom", self.edns_cs_use_custom.into());
        o.insert("edns_cs_custom_ip", self.edns_cs_custom_ip.clone().into());
        o.insert("disable_ipv6", self.disable_ipv6.into());
        o.insert("dnssec_enabled", self.dnssec_enabled.into());
        o.insert("cache_enabled", self.cache_enabled.into());
        o.insert("cache_size", self.cache_size.into());
        o.insert("cache_ttl_min", self.cache_ttl_min.into());
        o.insert("cache_ttl_max", self.cache_ttl_max.into());
        o.insert("cache_optimistic", self.cache_optimistic.into());
        o.insert(
            "use_private_ptr_resolvers",
            self.use_private_ptr_resolvers.into(),
        );
        o.insert("local_ptr_upstreams", str_array(&self.local_ptr_upstreams));
        o.insert("resolve_clients", self.resolve_clients.into());
        o.insert(
            "default_local_ptr_upstreams",
            JsonValue::Array(Vec::new()),
        );
        o
    }

    /// Applies partial updates from `POST /control/dns_config`.
    pub fn apply_dns_config_patch(&mut self, v: &JsonValue) -> Result<(), String> {
        if let Some(list) = v.get_string_vec("upstream_dns") {
            for u in &list {
                let t = u.trim().to_ascii_lowercase();
                if t.starts_with("quic://") || t.starts_with("h3://") {
                    return Err(
                        "DoQ/QUIC upstreams are not supported in NetBee OS; use https:// (DoH), tls:// (DoT), or plain DNS"
                            .to_string(),
                    );
                }
            }
            self.upstream_dns = list;
        }
        if let Some(list) = v.get_string_vec("fallback_dns") {
            self.fallback_dns = list;
        }
        if let Some(list) = v.get_string_vec("bootstrap_dns") {
            self.bootstrap_dns = list;
        }
        if let Some(mode) = v.get_str("upstream_mode") {
            let norm = match mode.trim() {
                "" | "load_balance" => "load_balance",
                "parallel" => "parallel",
                "fastest_addr" => "fastest_addr",
                other => return Err(format!("invalid upstream_mode '{other}'")),
            };
            self.upstream_mode = norm.to_string();
        }
        if let Some(ft) = v.get_str("fastest_timeout") {
            if let Some(ms) = parse_timeout_ms(ft) {
                self.fastest_timeout_ms = ms.clamp(100, 10_000);
            }
        }
        if let Some(t) = v.get_u64("upstream_timeout") {
            self.upstream_timeout_secs = t.clamp(1, 60);
        }
        if let Some(b) = v.get_bool("cache_enabled") {
            self.cache_enabled = b;
        }
        if let Some(sz) = v.get_u64("cache_size") {
            self.cache_size = (sz as usize).min(256 * 1024 * 1024);
        }
        if let Some(n) = v.get_u64("cache_ttl_min") {
            self.cache_ttl_min = n.min(86_400) as u32;
        }
        if let Some(n) = v.get_u64("cache_ttl_max") {
            self.cache_ttl_max = n.min(604_800) as u32;
        }
        if let Some(b) = v.get_bool("cache_optimistic") {
            self.cache_optimistic = b;
        }
        if let Some(m) = v.get_str("blocking_mode") {
            match m {
                "default" | "null_ip" | "nxdomain" | "custom_ip" | "refused" => {
                    self.blocking_mode = m.to_string();
                }
                other => return Err(format!("invalid blocking_mode '{other}'")),
            }
        }
        if let Some(s) = v.get_str("blocking_ipv4") {
            let trimmed = s.trim();
            if !trimmed.is_empty() && trimmed.parse::<Ipv4Addr>().is_err() {
                return Err(format!("invalid blocking_ipv4 '{trimmed}'"));
            }
            self.blocking_ipv4 = trimmed.to_string();
        }
        if let Some(s) = v.get_str("blocking_ipv6") {
            let trimmed = s.trim();
            if !trimmed.is_empty() && trimmed.parse::<Ipv6Addr>().is_err() {
                return Err(format!("invalid blocking_ipv6 '{trimmed}'"));
            }
            self.blocking_ipv6 = trimmed.to_string();
        }
        if let Some(n) = v.get_u64("blocked_response_ttl") {
            self.blocked_response_ttl = n.min(86_400) as u32;
        }
        if let Some(b) = v.get_bool("dnssec_enabled") {
            self.dnssec_enabled = b;
        }
        if let Some(b) = v.get_bool("disable_ipv6") {
            self.disable_ipv6 = b;
        }
        if let Some(b) = v.get_bool("edns_cs_enabled") {
            self.edns_cs_enabled = b;
        }
        if let Some(b) = v.get_bool("edns_cs_use_custom") {
            self.edns_cs_use_custom = b;
        }
        if let Some(s) = v.get_str("edns_cs_custom_ip") {
            let t = s.trim();
            if !t.is_empty() && t.parse::<IpAddr>().is_err() {
                return Err(format!("invalid edns_cs_custom_ip '{t}'"));
            }
            self.edns_cs_custom_ip = t.to_string();
        }
        if let Some(n) = v.get_u64("ratelimit") {
            self.ratelimit = n.min(100_000) as u32;
        }
        if let Some(n) = v.get_u64("ratelimit_subnet_len_ipv4") {
            self.ratelimit_subnet_len_ipv4 = n.min(32) as u8;
        }
        if let Some(n) = v.get_u64("ratelimit_subnet_len_ipv6") {
            self.ratelimit_subnet_len_ipv6 = n.min(128) as u8;
        }
        if let Some(wl) = v.get_string_vec("ratelimit_whitelist") {
            self.ratelimit_whitelist = wl;
        }
        if let Some(b) = v.get_bool("use_private_ptr_resolvers") {
            self.use_private_ptr_resolvers = b;
        }
        if let Some(list) = v.get_string_vec("local_ptr_upstreams") {
            self.local_ptr_upstreams = list;
        }
        if let Some(b) = v.get_bool("resolve_clients") {
            self.resolve_clients = b;
        }
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        let mut o = self.to_dns_info_json();
        o.insert("bind_hosts", str_array(&self.bind_hosts));
        o.insert("port", (self.port as u32).into());
        o.insert("filtering_enabled", self.filtering_enabled.into());
        o.insert("filters_update_interval", self.filters_update_interval.into());
        o.insert("rewrites_enabled", self.rewrites_enabled.into());
        o.insert(
            "rewrites",
            JsonValue::Array(self.rewrites.iter().map(RewriteRule::to_json).collect()),
        );
        o.insert(
            "filters",
            JsonValue::Array(self.filters.iter().map(FilterSubscription::to_json).collect()),
        );
        o.insert(
            "whitelist_filters",
            JsonValue::Array(
                self.whitelist_filters
                    .iter()
                    .map(FilterSubscription::to_json)
                    .collect(),
            ),
        );
        o.insert("user_rules", str_array(&self.user_rules));
        o.insert("blocked_services", str_array(&self.blocked_services));
        o.insert(
            "blocked_services_schedule",
            self.blocked_services_schedule.to_json(),
        );
        o.insert("safe_search", self.safe_search.to_json());
        o.insert("safebrowsing_enabled", self.safebrowsing_enabled.into());
        o.insert("parental_enabled", self.parental_enabled.into());
        o.insert(
            "clients",
            JsonValue::Array(self.clients.iter().map(ClientProfile::to_json).collect()),
        );
        o.insert("allowed_clients", str_array(&self.allowed_clients));
        o.insert("disallowed_clients", str_array(&self.disallowed_clients));
        o.insert("blocked_hosts", str_array(&self.blocked_hosts));
        o.insert("querylog_enabled", self.querylog_enabled.into());
        o.insert(
            "querylog_anonymize_client_ip",
            self.querylog_anonymize_client_ip.into(),
        );
        o.insert("querylog_interval_ms", self.querylog_interval_ms.into());
        o.insert("querylog_size_memory", self.querylog_size_memory.into());
        o.insert("querylog_ignored", str_array(&self.querylog_ignored));
        o.insert("stats_enabled", self.stats_enabled.into());
        o.insert("stats_interval_ms", self.stats_interval_ms.into());
        o.insert("stats_ignored", str_array(&self.stats_ignored));

        let mut tls = JsonValue::object();
        tls.insert("enabled", self.tls.enabled.into());
        tls.insert("server_name", self.tls.server_name.clone().into());
        tls.insert("force_https", self.tls.force_https.into());
        tls.insert("port_https", (self.tls.port_https as u32).into());
        tls.insert(
            "port_dns_over_tls",
            (self.tls.port_dns_over_tls as u32).into(),
        );
        tls.insert("certificate_chain", self.tls.certificate_chain.clone().into());
        tls.insert("private_key", self.tls.private_key.clone().into());
        tls.insert("certificate_path", self.tls.certificate_path.clone().into());
        tls.insert("private_key_path", self.tls.private_key_path.clone().into());
        o.insert("tls", tls);
        o
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let mut cfg = Self::default();
        cfg.apply_dns_config_patch(v)?;
        if let Some(hosts) = v.get_string_vec("bind_hosts") {
            if !hosts.is_empty() {
                cfg.bind_hosts = hosts;
            }
        }
        if let Some(p) = v.get_u64("port") {
            cfg.port = (p.min(65535)) as u16;
        }
        if let Some(b) = v.get_bool("protection_enabled") {
            cfg.protection_enabled = b;
        }
        if let Some(b) = v.get_bool("filtering_enabled") {
            cfg.filtering_enabled = b;
        }
        if let Some(n) = v.get_u64("filters_update_interval") {
            cfg.filters_update_interval = n as u32;
        }
        if let Some(b) = v.get_bool("rewrites_enabled") {
            cfg.rewrites_enabled = b;
        }
        if let Some(arr) = v.get_array("rewrites") {
            cfg.rewrites = arr.iter().filter_map(RewriteRule::from_json).collect();
        }
        if let Some(arr) = v.get_array("filters") {
            cfg.filters = arr
                .iter()
                .filter_map(|x| FilterSubscription::from_json(x, false))
                .collect();
        }
        if let Some(arr) = v.get_array("whitelist_filters") {
            cfg.whitelist_filters = arr
                .iter()
                .filter_map(|x| FilterSubscription::from_json(x, true))
                .collect();
        }
        if let Some(r) = v.get_string_vec("user_rules") {
            cfg.user_rules = r;
        }
        if let Some(s) = v.get_string_vec("blocked_services") {
            cfg.blocked_services = s;
        }
        if let Some(sc) = v.get("blocked_services_schedule") {
            cfg.blocked_services_schedule = ServiceSchedule::from_json(sc);
        }
        if let Some(ss) = v.get("safe_search") {
            cfg.safe_search = SafeSearchConfig::from_json(ss, &cfg.safe_search);
        }
        if let Some(b) = v.get_bool("safebrowsing_enabled") {
            cfg.safebrowsing_enabled = b;
        }
        if let Some(b) = v.get_bool("parental_enabled") {
            cfg.parental_enabled = b;
        }
        if let Some(arr) = v.get_array("clients") {
            cfg.clients = arr
                .iter()
                .filter_map(|x| ClientProfile::from_json(x).ok())
                .collect();
        }
        if let Some(s) = v.get_string_vec("allowed_clients") {
            cfg.allowed_clients = s;
        }
        if let Some(s) = v.get_string_vec("disallowed_clients") {
            cfg.disallowed_clients = s;
        }
        if let Some(s) = v.get_string_vec("blocked_hosts") {
            cfg.blocked_hosts = s;
        }
        if let Some(b) = v.get_bool("querylog_enabled") {
            cfg.querylog_enabled = b;
        }
        if let Some(b) = v.get_bool("querylog_anonymize_client_ip") {
            cfg.querylog_anonymize_client_ip = b;
        }
        if let Some(n) = v.get_u64("querylog_interval_ms") {
            cfg.querylog_interval_ms = n;
        }
        if let Some(n) = v.get_u64("querylog_size_memory") {
            cfg.querylog_size_memory = (n as usize).clamp(100, 50_000);
        }
        if let Some(s) = v.get_string_vec("querylog_ignored") {
            cfg.querylog_ignored = s;
        }
        if let Some(b) = v.get_bool("stats_enabled") {
            cfg.stats_enabled = b;
        }
        if let Some(n) = v.get_u64("stats_interval_ms") {
            cfg.stats_interval_ms = n;
        }
        if let Some(s) = v.get_string_vec("stats_ignored") {
            cfg.stats_ignored = s;
        }
        if let Some(t) = v.get("tls") {
            cfg.tls.enabled = t.get_bool("enabled").unwrap_or(false);
            cfg.tls.server_name = t.get_str("server_name").unwrap_or("").to_string();
            cfg.tls.force_https = t.get_bool("force_https").unwrap_or(false);
            cfg.tls.port_https = t.get_u64("port_https").unwrap_or(0).min(65535) as u16;
            cfg.tls.port_dns_over_tls =
                t.get_u64("port_dns_over_tls").unwrap_or(853).min(65535) as u16;
            cfg.tls.certificate_chain = t.get_str("certificate_chain").unwrap_or("").to_string();
            cfg.tls.private_key = t.get_str("private_key").unwrap_or("").to_string();
            cfg.tls.certificate_path = t.get_str("certificate_path").unwrap_or("").to_string();
            cfg.tls.private_key_path = t.get_str("private_key_path").unwrap_or("").to_string();
        }
        Ok(cfg)
    }
}

pub fn str_array(items: &[String]) -> JsonValue {
    JsonValue::Array(items.iter().map(|s| JsonValue::Str(s.clone())).collect())
}

fn parse_timeout_ms(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if let Some(ms) = s.strip_suffix("ms") {
        return ms.trim().parse::<u64>().ok();
    }
    if let Some(sec) = s.strip_suffix('s') {
        return sec.trim().parse::<u64>().ok()?.checked_mul(1000);
    }
    s.parse::<u64>().ok()
}

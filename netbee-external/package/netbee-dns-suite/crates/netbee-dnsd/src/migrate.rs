// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Idempotent one-time migrator converting a legacy NetBee OS
//! `/etc/adguardhome/AdGuardHome.yaml` and `/var/lib/adguardhome/data/leases.json`
//! into `/etc/netbee/dns.json`, `/etc/netbee/dhcp.json`, and
//! `/var/lib/netbee-dhcp/leases.json`.
//!
//! Invoked automatically by `S00netbee-data` on first boot after an OTA upgrade
//! or `.nbak` backup restore from pre-0.4.0 releases so user blocklists, custom
//! rules, rewrites, blocked services, DHCP ranges, custom options, and static
//! leases survive untouched.

use std::fs;
use std::path::Path;

use netbee_ipc::atomic_io::write_atomic;
use netbee_ipc::json::{self, JsonValue};

use crate::config::{str_array, DnsConfig, FilterSubscription, RewriteRule};

/// Migrates legacy AdGuardHome files if `yaml_path` exists and `marker_path`
/// has not yet been written (unless `force` is true).
pub fn migrate_adguard_files(
    yaml_path: &Path,
    legacy_leases_path: &Path,
    dns_out_path: &Path,
    dhcp_out_path: &Path,
    leases_out_path: &Path,
    marker_path: &Path,
    force: bool,
) -> Result<bool, String> {
    if !force && marker_path.exists() {
        return Ok(false);
    }
    let raw_yaml = match fs::read_to_string(yaml_path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("failed reading {}: {e}", yaml_path.display())),
    };

    let (dns_cfg, dhcp_json) = parse_adguard_yaml(&raw_yaml);

    dns_cfg
        .save(dns_out_path)
        .map_err(|e| format!("failed writing {}: {e}", dns_out_path.display()))?;
    write_atomic(dhcp_out_path, dhcp_json.to_pretty_string().as_bytes(), 0o600)
        .map_err(|e| format!("failed writing {}: {e}", dhcp_out_path.display()))?;

    // Copy/normalize legacy leases.json if present (netbee-dhcpd reads both legacy and split schemas).
    if let Ok(raw_leases) = fs::read_to_string(legacy_leases_path) {
        if json::parse(&raw_leases).is_ok() {
            write_atomic(leases_out_path, raw_leases.as_bytes(), 0o600)
                .map_err(|e| format!("failed writing {}: {e}", leases_out_path.display()))?;
        }
    }

    let _ = write_atomic(marker_path, b"migrated\n", 0o600);
    Ok(true)
}

/// Parses the subset of AdGuardHome YAML fields used by NetBee OS into a
/// native `DnsConfig` and `/etc/netbee/dhcp.json` document.
pub fn parse_adguard_yaml(raw: &str) -> (DnsConfig, JsonValue) {
    let mut dns = DnsConfig::default();
    let mut dhcp_enabled = true;
    let mut dhcp_iface = "eth0".to_string();
    let mut dhcp_domain = "lan".to_string();
    let mut gw = "192.168.10.1".to_string();
    let mut mask = "255.255.255.0".to_string();
    let mut r_start = "192.168.10.100".to_string();
    let mut r_end = "192.168.10.200".to_string();
    let mut lease_dur: u64 = 43_200;
    let mut dhcp_opts: Vec<String> = Vec::new();
    let mut v6_start = String::new();
    let mut v6_dur: u64 = 86_400;

    let mut bind_hosts: Vec<String> = Vec::new();
    let mut upstreams: Vec<String> = Vec::new();
    let mut fallbacks: Vec<String> = Vec::new();
    let mut bootstraps: Vec<String> = Vec::new();
    let mut rewrites: Vec<RewriteRule> = Vec::new();
    let mut filters: Vec<FilterSubscription> = Vec::new();
    let mut wl_filters: Vec<FilterSubscription> = Vec::new();
    let mut user_rules: Vec<String> = Vec::new();
    let mut blocked_services: Vec<String> = Vec::new();

    let mut section = String::new();
    let mut sub_key = String::new();
    let mut sub_sub = String::new();

    // Active object builders for YAML list-of-maps items
    let mut cur_rw: Option<(String, String, bool)> = None;
    let mut cur_flt: Option<FilterSubscription> = None;

    let flush_rw = |cur: &mut Option<(String, String, bool)>, dst: &mut Vec<RewriteRule>| {
        if let Some((d, a, en)) = cur.take() {
            if !d.is_empty() && !a.is_empty() {
                dst.push(RewriteRule {
                    domain: d.to_ascii_lowercase(),
                    answer: a,
                    enabled: en,
                });
            }
        }
    };
    let flush_flt = |cur: &mut Option<FilterSubscription>,
                     dst_bl: &mut Vec<FilterSubscription>,
                     dst_wl: &mut Vec<FilterSubscription>| {
        if let Some(f) = cur.take() {
            if !f.url.is_empty() {
                if f.whitelist {
                    dst_wl.push(f);
                } else {
                    dst_bl.push(f);
                }
            }
        }
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start_matches([' ', '\t']).len();

        if indent == 0 {
            flush_rw(&mut cur_rw, &mut rewrites);
            flush_flt(&mut cur_flt, &mut filters, &mut wl_filters);
            section = trimmed.trim_end_matches(':').to_string();
            sub_key.clear();
            sub_sub.clear();
            continue;
        }

        // Top-level list sections (`filters:`, `whitelist_filters:`, `user_rules:`)
        if section == "filters" || section == "whitelist_filters" {
            let is_wl = section == "whitelist_filters";
            if let Some(after_dash) = trimmed.strip_prefix('-') {
                flush_flt(&mut cur_flt, &mut filters, &mut wl_filters);
                let mut f = FilterSubscription {
                    id: (filters.len() + wl_filters.len() + 1) as u64,
                    enabled: true,
                    url: String::new(),
                    name: "Filter".to_string(),
                    rules_count: 0,
                    last_updated: String::new(),
                    whitelist: is_wl,
                };
                apply_filter_kv(&mut f, after_dash.trim());
                cur_flt = Some(f);
            } else if let Some(ref mut f) = cur_flt {
                apply_filter_kv(f, trimmed);
            }
            continue;
        }

        if section == "user_rules" {
            if let Some(item) = trimmed.strip_prefix('-') {
                let val = unquote_yaml(item.trim());
                if !val.is_empty() {
                    user_rules.push(val);
                }
            }
            continue;
        }

        if indent == 2 && !trimmed.starts_with('-') {
            flush_rw(&mut cur_rw, &mut rewrites);
            if let Some((k, v)) = trimmed.split_once(':') {
                let key = k.trim();
                let val = unquote_yaml(v.trim());
                sub_key = key.to_string();
                sub_sub.clear();

                match (section.as_str(), key) {
                    ("dns", "port") => {
                        if let Ok(p) = val.parse::<u16>() {
                            dns.port = p;
                        }
                    }
                    ("dns", "upstream_mode") if !val.is_empty() => dns.upstream_mode = val,
                    ("dns", "cache_size") => {
                        if let Ok(sz) = val.parse::<usize>() {
                            dns.cache_size = sz.min(256 * 1024 * 1024);
                        }
                    }
                    ("dns", "cache_optimistic") => dns.cache_optimistic = val == "true",
                    ("dns", "enable_dnssec") => dns.dnssec_enabled = val == "true",
                    ("dns", "ratelimit") => {
                        if let Ok(n) = val.parse::<u32>() {
                            dns.ratelimit = n;
                        }
                    }
                    ("dns", "disable_ipv6") | ("dns", "aaaa_disabled") => dns.disable_ipv6 = val == "true",
                    ("dns", "use_private_ptr_resolvers") => {
                        dns.use_private_ptr_resolvers = val == "true"
                    }
                    ("dns", "edns_client_subnet") => {}
                    ("filtering", "protection_enabled") => dns.protection_enabled = val == "true",
                    ("filtering", "filtering_enabled") => dns.filtering_enabled = val == "true",
                    ("filtering", "blocking_mode") if !val.is_empty() => dns.blocking_mode = val,
                    ("filtering", "blocking_ipv4") => dns.blocking_ipv4 = val,
                    ("filtering", "blocking_ipv6") => dns.blocking_ipv6 = val,
                    ("filtering", "blocked_response_ttl") => {
                        if let Ok(n) = val.parse::<u32>() {
                            dns.blocked_response_ttl = n;
                        }
                    }
                    ("filtering", "filters_update_interval") => {
                        if let Ok(n) = val.parse::<u32>() {
                            dns.filters_update_interval = n;
                        }
                    }
                    ("filtering", "rewrites_enabled") => dns.rewrites_enabled = val == "true",
                    ("filtering", "safebrowsing_enabled") => {
                        dns.safebrowsing_enabled = val == "true"
                    }
                    ("filtering", "parental_enabled") => dns.parental_enabled = val == "true",
                    ("dhcp", "enabled") => dhcp_enabled = val == "true",
                    ("dhcp", "interface_name") if !val.is_empty() => dhcp_iface = val,
                    ("dhcp", "local_domain_name") if !val.is_empty() => dhcp_domain = val,
                    _ => {}
                }
            }
            continue;
        }

        // Nested entries inside `dns`, `filtering`, and `dhcp`
        match (section.as_str(), sub_key.as_str()) {
            ("dns", "bind_hosts") => {
                if let Some(item) = trimmed.strip_prefix('-') {
                    let v = unquote_yaml(item.trim());
                    if !v.is_empty() {
                        bind_hosts.push(v);
                    }
                }
            }
            ("dns", "upstream_dns") => {
                if let Some(item) = trimmed.strip_prefix('-') {
                    let v = unquote_yaml(item.trim());
                    // Skip legacy DoQ/QUIC upstreams cleanly (DoQ is disabled in NetBee OS).
                    let low = v.to_ascii_lowercase();
                    if !v.is_empty() && !low.starts_with("quic://") && !low.starts_with("h3://") {
                        upstreams.push(v);
                    }
                }
            }
            ("dns", "fallback_dns") => {
                if let Some(item) = trimmed.strip_prefix('-') {
                    let v = unquote_yaml(item.trim());
                    if !v.is_empty() {
                        fallbacks.push(v);
                    }
                }
            }
            ("dns", "bootstrap_dns") => {
                if let Some(item) = trimmed.strip_prefix('-') {
                    let v = unquote_yaml(item.trim());
                    if !v.is_empty() {
                        bootstraps.push(v);
                    }
                }
            }
            ("filtering", "rewrites") => {
                if let Some(after_dash) = trimmed.strip_prefix('-') {
                    flush_rw(&mut cur_rw, &mut rewrites);
                    let mut tup = (String::new(), String::new(), true);
                    apply_rewrite_kv(&mut tup, after_dash.trim());
                    cur_rw = Some(tup);
                } else if let Some(ref mut tup) = cur_rw {
                    apply_rewrite_kv(tup, trimmed);
                }
            }
            ("filtering", "blocked_services") => {
                if let Some(item) = trimmed.strip_prefix('-') {
                    let v = unquote_yaml(item.trim());
                    if !v.is_empty() {
                        blocked_services.push(v);
                    }
                } else if let Some((k, v)) = trimmed.split_once(':') {
                    if k.trim() == "time_zone" {
                        let tz = unquote_yaml(v.trim());
                        if !tz.is_empty() {
                            dns.blocked_services_schedule.time_zone = tz;
                        }
                    }
                }
            }
            ("filtering", "safe_search") => {
                if let Some((k, v)) = trimmed.split_once(':') {
                    let b = unquote_yaml(v.trim()) == "true";
                    match k.trim() {
                        "enabled" => dns.safe_search.enabled = b,
                        "bing" => dns.safe_search.bing = b,
                        "duckduckgo" => dns.safe_search.duckduckgo = b,
                        "ecosia" => dns.safe_search.ecosia = b,
                        "google" => dns.safe_search.google = b,
                        "pixabay" => dns.safe_search.pixabay = b,
                        "yandex" => dns.safe_search.yandex = b,
                        "youtube" => dns.safe_search.youtube = b,
                        _ => {}
                    }
                }
            }
            ("dhcp", "dhcpv4") => {
                if indent == 4 && !trimmed.starts_with('-') {
                    if let Some((k, v)) = trimmed.split_once(':') {
                        let key = k.trim();
                        let val = unquote_yaml(v.trim());
                        sub_sub = key.to_string();
                        match key {
                            "gateway_ip" if !val.is_empty() => gw = val,
                            "subnet_mask" if !val.is_empty() => mask = val,
                            "range_start" if !val.is_empty() => r_start = val,
                            "range_end" if !val.is_empty() => r_end = val,
                            "lease_duration" => {
                                if let Ok(d) = val.parse::<u64>() {
                                    lease_dur = d;
                                }
                            }
                            _ => {}
                        }
                    }
                } else if sub_sub == "options" {
                    if let Some(item) = trimmed.strip_prefix('-') {
                        let v = unquote_yaml(item.trim());
                        if !v.is_empty() {
                            dhcp_opts.push(v);
                        }
                    }
                }
            }
            ("dhcp", "dhcpv6") => {
                if let Some((k, v)) = trimmed.split_once(':') {
                    let val = unquote_yaml(v.trim());
                    match k.trim() {
                        "range_start" => v6_start = val,
                        "lease_duration" => {
                            if let Ok(d) = val.parse::<u64>() {
                                v6_dur = d;
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    flush_rw(&mut cur_rw, &mut rewrites);
    flush_flt(&mut cur_flt, &mut filters, &mut wl_filters);

    if !bind_hosts.is_empty() {
        dns.bind_hosts = bind_hosts;
    }
    if !upstreams.is_empty() {
        dns.upstream_dns = upstreams;
    }
    if !fallbacks.is_empty() {
        dns.fallback_dns = fallbacks;
    }
    if !bootstraps.is_empty() {
        dns.bootstrap_dns = bootstraps;
    }
    if !rewrites.is_empty() {
        dns.rewrites = rewrites;
    }
    if !filters.is_empty() {
        dns.filters = filters;
    }
    if !wl_filters.is_empty() {
        dns.whitelist_filters = wl_filters;
    }
    if !user_rules.is_empty() {
        dns.user_rules = user_rules;
    }
    if !blocked_services.is_empty() {
        dns.blocked_services = blocked_services;
    }

    let mut v4_obj = JsonValue::object();
    v4_obj.insert("gateway_ip", gw.into());
    v4_obj.insert("subnet_mask", mask.into());
    v4_obj.insert("range_start", r_start.into());
    v4_obj.insert("range_end", r_end.into());
    v4_obj.insert("lease_duration", lease_dur.into());
    v4_obj.insert("options", str_array(&dhcp_opts));

    let mut v6_obj = JsonValue::object();
    v6_obj.insert("range_start", v6_start.into());
    v6_obj.insert("lease_duration", v6_dur.into());

    let mut dhcp_obj = JsonValue::object();
    dhcp_obj.insert("enabled", dhcp_enabled.into());
    dhcp_obj.insert("interface_name", dhcp_iface.into());
    dhcp_obj.insert("local_domain_name", dhcp_domain.into());
    dhcp_obj.insert("v4", v4_obj);
    dhcp_obj.insert("v6", v6_obj);

    (dns, dhcp_obj)
}

fn apply_rewrite_kv(tup: &mut (String, String, bool), kv: &str) {
    if let Some((k, v)) = kv.split_once(':') {
        let val = unquote_yaml(v.trim());
        match k.trim() {
            "domain" => tup.0 = val,
            "answer" => tup.1 = val,
            "enabled" => tup.2 = val != "false",
            _ => {}
        }
    }
}

fn apply_filter_kv(f: &mut FilterSubscription, kv: &str) {
    if let Some((k, v)) = kv.split_once(':') {
        let val = unquote_yaml(v.trim());
        match k.trim() {
            "enabled" => f.enabled = val != "false",
            "url" => f.url = val,
            "name" => f.name = val,
            "id" => {
                if let Ok(id) = val.parse::<u64>() {
                    f.id = id;
                }
            }
            _ => {}
        }
    }
}

fn unquote_yaml(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('\'') && t.ends_with('\''))
            || (t.starts_with('"') && t.ends_with('"')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrates_netbee_adguardhome_yaml_cleanly() {
        let yaml = r#"
dns:
  bind_hosts:
    - 127.0.0.1
    - 192.168.50.1
  upstream_dns:
    - https://dns.cloudflare.com/dns-query
    - quic://dns.adguard-dns.com
  cache_optimistic: true
  enable_dnssec: true
  use_private_ptr_resolvers: false
filtering:
  protection_enabled: true
  rewrites:
    - domain: netbee.lan
      answer: 192.168.50.1
      enabled: true
  blocked_services:
    schedule:
      time_zone: Local
    ids:
      - tiktok
filters:
  - enabled: true
    url: https://example.org/list.txt
    name: Custom List
    id: 7
user_rules:
  - '||redlib.*^'
dhcp:
  enabled: true
  interface_name: eth0
  local_domain_name: lan
  dhcpv4:
    gateway_ip: 192.168.50.1
    subnet_mask: 255.255.255.0
    range_start: 192.168.50.100
    range_end: 192.168.50.200
    lease_duration: 43200
    options:
      - '42 ip 192.168.50.1'
"#;
        let (dns, dhcp) = parse_adguard_yaml(yaml);
        assert_eq!(dns.bind_hosts, vec!["127.0.0.1", "192.168.50.1"]);
        // Legacy quic:// upstream is automatically stripped
        assert_eq!(dns.upstream_dns, vec!["https://dns.cloudflare.com/dns-query"]);
        assert_eq!(dns.user_rules, vec!["||redlib.*^"]);
        assert_eq!(dns.blocked_services, vec!["tiktok"]);
        assert_eq!(dns.blocked_services_schedule.time_zone, "Local");
        assert!(!dns.use_private_ptr_resolvers);
        assert_eq!(dns.filters[0].id, 7);
        assert_eq!(
            dhcp.get("v4").unwrap().get_str("gateway_ip"),
            Some("192.168.50.1")
        );
        assert_eq!(
            dhcp.get("v4").unwrap().get_string_vec("options").unwrap(),
            vec!["42 ip 192.168.50.1"]
        );
    }
}

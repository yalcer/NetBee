// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Root-only (`0600`) Unix Domain Socket HTTP/1.1 control plane for `netbee-dnsd`
//! (`/run/netbee-dnsd.sock`).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use netbee_filter::engine::FilterBuilder;
use netbee_ipc::json::{self, JsonValue};
use netbee_ipc::netutil::{format_rfc3339_utc, now_unix_secs};
use netbee_ipc::unix_http::{HttpRequest, HttpResponse};
use netbee_ipc::SUITE_VERSION;

use crate::config::{
    str_array, ClientProfile, FilterSubscription, RewriteRule, SafeSearchConfig, ServiceSchedule,
};
use crate::dns_wire::{parse_qtype_name, qtype_name};
use crate::fetcher::{fetch_filter_list, filter_cache_path, save_cached_filter};
use crate::querylog::QueryLogParams;
use crate::server::DnsRuntime;
use crate::tls::validate_pem_pair;
use crate::tls_server::{
    build_apple_mobileconfig, decode_maybe_base64_pem, resolve_pem_material, tls_status_json,
};

const SUPPORTED_CLIENT_TAGS: &[&str] = &[
    "device_audio",
    "device_camera",
    "device_gameconsole",
    "device_laptop",
    "device_nas",
    "device_other",
    "device_pc",
    "device_phone",
    "device_printer",
    "device_securityalarm",
    "device_tablet",
    "device_tv",
    "os_android",
    "os_ios",
    "os_linux",
    "os_macos",
    "os_other",
    "os_windows",
    "user_admin",
    "user_child",
    "user_regular",
];

pub fn handle_control_request(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/health") => handle_health(rt),
        ("GET", "/control/status") => handle_status(rt),
        ("POST", "/control/protection") => handle_protection(req, rt),
        ("GET", "/control/dns_info") => {
            let cfg = rt.read_cfg();
            HttpResponse::json(200, &cfg.to_dns_info_json())
        }
        ("POST" | "PUT", "/control/dns_config") => handle_dns_config(req, rt),
        ("POST", "/control/cache_clear") => {
            rt.cache.clear();
            HttpResponse::ok_empty()
        }
        ("POST", "/control/test_upstream_dns") => handle_test_upstreams(req, rt),

        // Rewrites
        ("GET", "/control/rewrite/list") => handle_rewrite_list(rt),
        ("POST", "/control/rewrite/add") => handle_rewrite_add(req, rt),
        ("PUT" | "POST", "/control/rewrite/update") => handle_rewrite_update(req, rt),
        ("POST" | "DELETE", "/control/rewrite/delete") => handle_rewrite_delete(req, rt),
        ("GET", "/control/rewrite/settings") => {
            let mut o = JsonValue::object();
            o.insert("enabled", rt.read_cfg().rewrites_enabled.into());
            HttpResponse::json(200, &o)
        }
        ("PUT" | "POST", "/control/rewrite/settings/update") => {
            handle_rewrite_settings_update(req, rt)
        }

        // Filtering & Custom Rules
        ("GET", "/control/filtering/status") => handle_filtering_status(rt),
        ("POST" | "PUT", "/control/filtering/config") => handle_filtering_config(req, rt),
        ("POST", "/control/filtering/add_url") => handle_filtering_add_url(req, rt),
        ("POST" | "PUT", "/control/filtering/set_url") => handle_filtering_set_url(req, rt),
        ("POST" | "DELETE", "/control/filtering/remove_url") => {
            handle_filtering_remove_url(req, rt)
        }
        ("POST", "/control/filtering/refresh") => handle_filtering_refresh(req, rt),
        ("POST" | "PUT", "/control/filtering/set_rules") => handle_filtering_set_rules(req, rt),
        ("GET", "/control/filtering/check_host") => handle_filtering_check_host(req, rt),

        // Blocked Services (142 clean-room services + weekly pause schedule)
        ("GET", "/control/blocked_services/all") => {
            HttpResponse::json(200, &rt.services.to_api_json())
        }
        ("GET", "/control/blocked_services/get") => handle_blocked_services_get(rt),
        ("PUT" | "POST", "/control/blocked_services/update") => {
            handle_blocked_services_update(req, rt)
        }

        // SafeSearch, SafeBrowsing, Parental Control (100% local, zero cloud APIs)
        ("GET", "/control/safesearch/status") => {
            let cfg = rt.read_cfg();
            HttpResponse::json(200, &cfg.safe_search.to_json())
        }
        ("PUT" | "POST", "/control/safesearch/settings") => handle_safesearch_settings(req, rt),
        ("GET", "/control/safebrowsing/status") => {
            let mut o = JsonValue::object();
            o.insert("enabled", rt.read_cfg().safebrowsing_enabled.into());
            HttpResponse::json(200, &o)
        }
        ("POST", "/control/safebrowsing/enable") => handle_toggle_safebrowsing(rt, true),
        ("POST", "/control/safebrowsing/disable") => handle_toggle_safebrowsing(rt, false),
        ("GET", "/control/parental/status") => {
            let mut o = JsonValue::object();
            o.insert("enabled", rt.read_cfg().parental_enabled.into());
            HttpResponse::json(200, &o)
        }
        ("POST", "/control/parental/enable") => handle_toggle_parental(rt, true),
        ("POST", "/control/parental/disable") => handle_toggle_parental(rt, false),

        // Per-Client Profiles (all 16 Hive fields)
        ("GET", "/control/clients") => handle_clients_list(rt),
        ("POST", "/control/clients/add") => handle_clients_add(req, rt),
        ("POST" | "PUT", "/control/clients/update") => handle_clients_update(req, rt),
        ("POST" | "DELETE", "/control/clients/delete") => handle_clients_delete(req, rt),
        ("POST", "/control/clients/search") => handle_clients_search(req, rt),

        // Access Control
        ("GET", "/control/access/list") => handle_access_list(rt),
        ("POST" | "PUT", "/control/access/set") => handle_access_set(req, rt),

        // Query Log (RAM ring buffer — zero SD-card wear)
        ("GET", "/control/querylog") => handle_querylog(req, rt),
        ("POST", "/control/querylog_clear") => {
            rt.querylog.clear();
            HttpResponse::ok_empty()
        }
        ("GET", "/control/querylog/config") => handle_querylog_config_get(rt),
        ("PUT" | "POST", "/control/querylog/config/update") => handle_querylog_config_update(req, rt),

        // Statistics (hourly/daily buckets)
        ("GET", "/control/stats") => handle_stats(req, rt),
        ("POST", "/control/stats_reset") => {
            rt.stats.reset();
            HttpResponse::ok_empty()
        }
        ("GET", "/control/stats/config") => handle_stats_config_get(rt),
        ("PUT" | "POST", "/control/stats/config/update") => handle_stats_config_update(req, rt),

        // TLS Encryption (DoT / DoH only — DoQ permanently disabled) & Apple profiles
        ("GET", "/control/tls/status") => handle_tls_status(rt),
        ("POST" | "PUT", "/control/tls/configure") => handle_tls_configure(req, rt),
        ("POST", "/control/tls/validate") => handle_tls_validate(req, rt),
        ("GET", "/control/apple/doh.mobileconfig" | "/apple/doh.mobileconfig") => {
            handle_mobileconfig(req, rt, "doh")
        }
        ("GET", "/control/apple/dot.mobileconfig" | "/apple/dot.mobileconfig") => {
            handle_mobileconfig(req, rt, "dot")
        }

        // NetBee OS internal runtime RPC replacing fragile YAML bind_hosts rewriting
        ("PUT" | "POST", "/control/runtime/bind_hosts") => handle_bind_hosts(req, rt),
        _ => HttpResponse::error(404, format!("unknown DNS control endpoint: {}", req.path)),
    }
}

fn handle_health(rt: &Arc<DnsRuntime>) -> HttpResponse {
    let (prot, _) = rt.is_protection_enabled();
    let cfg = rt.read_cfg();
    let rules_total = rt.read_snap().total_rules;
    let mut o = JsonValue::object();
    o.insert("ok", true.into());
    o.insert("version", SUITE_VERSION.into());
    o.insert("running", true.into());
    o.insert("protection_enabled", prot.into());
    o.insert("dns_port", (cfg.port as u32).into());
    o.insert("bind_hosts", str_array(&cfg.bind_hosts));
    o.insert("compiled_rules", rules_total.into());
    HttpResponse::json(200, &o)
}

fn handle_status(rt: &Arc<DnsRuntime>) -> HttpResponse {
    let (prot, disabled_dur) = rt.is_protection_enabled();
    let cfg = rt.read_cfg();
    let mut o = JsonValue::object();
    o.insert("version", format!("NetBee-DNS {SUITE_VERSION}").into());
    o.insert("language", "en".into());
    o.insert("dns_addresses", str_array(&cfg.bind_hosts));
    o.insert("dns_port", (cfg.port as u32).into());
    o.insert("http_port", 0i64.into());
    o.insert("protection_enabled", prot.into());
    o.insert("protection_disabled_duration", disabled_dur.into());
    o.insert("dhcp_available", true.into());
    o.insert("running", true.into());
    HttpResponse::json(200, &o)
}

fn handle_protection(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(enabled) = body.get_bool("enabled") else {
        return HttpResponse::error(400, "missing boolean 'enabled'");
    };
    // Clamp temporary pause duration to 365 days so `Instant::checked_add` never overflows.
    let duration_ms = body.get_u64("duration").unwrap_or(0).min(365 * 86_400_000);

    {
        let mut resume_guard = rt.lock_resume();
        if !enabled && duration_ms > 0 {
            *resume_guard = Instant::now().checked_add(Duration::from_millis(duration_ms));
        } else {
            *resume_guard = None;
        }
    }
    {
        let mut cfg = rt.write_cfg();
        cfg.protection_enabled = enabled;
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving DNS config: {e}"));
        }
    }
    rt.cache.clear();
    HttpResponse::ok_empty()
}

fn handle_dns_config(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    {
        let mut cfg = rt.write_cfg();
        if let Err(msg) = cfg.apply_dns_config_patch(&body) {
            return HttpResponse::error(400, msg);
        }
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving DNS config: {e}"));
        }
    }
    rt.cache.clear();
    HttpResponse::ok_empty()
}

fn handle_test_upstreams(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let mut to_test = Vec::new();
    for key in ["upstream_dns", "fallback_dns", "private_upstream"] {
        if let Some(list) = body.get_string_vec(key) {
            to_test.extend(list);
        }
    }
    let bootstrap = body
        .get_string_vec("bootstrap_dns")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| rt.read_cfg().bootstrap_dns.clone());

    let results = rt.upstreams.test_upstreams(&to_test, &bootstrap);
    let mut out = JsonValue::object();
    for (spec, status) in results {
        out.insert(spec, status.into());
    }
    HttpResponse::json(200, &out)
}

// ---------------------------------------------------------------------------
// Rewrites
// ---------------------------------------------------------------------------

fn handle_rewrite_list(rt: &Arc<DnsRuntime>) -> HttpResponse {
    let cfg = rt.read_cfg();
    let arr = JsonValue::Array(cfg.rewrites.iter().map(RewriteRule::to_json).collect());
    HttpResponse::json(200, &arr)
}

fn handle_rewrite_add(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(rule) = RewriteRule::from_json(&body) else {
        return HttpResponse::error(400, "rewrite requires non-empty 'domain' and 'answer'");
    };
    {
        let mut cfg = rt.write_cfg();
        cfg.rewrites.push(rule);
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving rewrites: {e}"));
        }
    }
    rt.cache.clear();
    HttpResponse::ok_empty()
}

fn handle_rewrite_update(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(target) = body.get("target").and_then(RewriteRule::from_json) else {
        return HttpResponse::error(400, "missing valid 'target' rewrite object");
    };
    let Some(update) = body.get("update").and_then(RewriteRule::from_json) else {
        return HttpResponse::error(400, "missing valid 'update' rewrite object");
    };
    {
        let mut cfg = rt.write_cfg();
        let Some(entry) = cfg
            .rewrites
            .iter_mut()
            .find(|r| r.domain == target.domain && r.answer == target.answer)
        else {
            return HttpResponse::error(404, "target rewrite rule not found");
        };
        *entry = update;
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving rewrites: {e}"));
        }
    }
    rt.cache.clear();
    HttpResponse::ok_empty()
}

fn handle_rewrite_delete(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(target) = RewriteRule::from_json(&body) else {
        return HttpResponse::error(400, "missing 'domain' and 'answer' to delete");
    };
    {
        let mut cfg = rt.write_cfg();
        let before = cfg.rewrites.len();
        cfg.rewrites
            .retain(|r| !(r.domain == target.domain && r.answer == target.answer));
        if cfg.rewrites.len() == before {
            return HttpResponse::error(404, "rewrite rule not found");
        }
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving rewrites: {e}"));
        }
    }
    rt.cache.clear();
    HttpResponse::ok_empty()
}

fn handle_rewrite_settings_update(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(enabled) = body.get_bool("enabled") else {
        return HttpResponse::error(400, "missing boolean 'enabled'");
    };
    {
        let mut cfg = rt.write_cfg();
        cfg.rewrites_enabled = enabled;
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving rewrite settings: {e}"));
        }
    }
    rt.cache.clear();
    HttpResponse::ok_empty()
}

// ---------------------------------------------------------------------------
// Filtering & Custom Rules
// ---------------------------------------------------------------------------

fn handle_filtering_status(rt: &Arc<DnsRuntime>) -> HttpResponse {
    let cfg = rt.read_cfg();
    let mut o = JsonValue::object();
    o.insert("enabled", cfg.filtering_enabled.into());
    o.insert("interval", cfg.filters_update_interval.into());
    o.insert(
        "filters",
        JsonValue::Array(cfg.filters.iter().map(FilterSubscription::to_json).collect()),
    );
    o.insert(
        "whitelist_filters",
        JsonValue::Array(
            cfg.whitelist_filters
                .iter()
                .map(FilterSubscription::to_json)
                .collect(),
        ),
    );
    o.insert("user_rules", str_array(&cfg.user_rules));
    HttpResponse::json(200, &o)
}

fn handle_filtering_config(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    {
        let mut cfg = rt.write_cfg();
        if let Some(en) = body.get_bool("enabled") {
            cfg.filtering_enabled = en;
        }
        if let Some(iv) = body.get_u64("interval") {
            cfg.filters_update_interval = iv.min(720) as u32;
        }
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving filtering config: {e}"));
        }
    }
    rt.cache.clear();
    HttpResponse::ok_empty()
}

fn is_valid_remote_filter_url(url: &str) -> bool {
    (url.starts_with("https://") || url.starts_with("http://"))
        && !url.contains(['\r', '\n', ' ', '\0'])
}

fn handle_filtering_add_url(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let name = body.get_str("name").unwrap_or("Filter").trim().to_string();
    let url = body.get_str("url").unwrap_or("").trim().to_string();
    let whitelist = body.get_bool("whitelist").unwrap_or(false);
    if !is_valid_remote_filter_url(&url) {
        return HttpResponse::error(400, "filter 'url' must be a valid http:// or https:// URL");
    }

    let (next_id, bootstrap) = {
        let cfg = rt.read_cfg();
        let list = if whitelist {
            &cfg.whitelist_filters
        } else {
            &cfg.filters
        };
        if list.iter().any(|f| f.url == url) {
            return HttpResponse::error(400, "filter URL already exists");
        }
        let max_id = cfg
            .filters
            .iter()
            .chain(cfg.whitelist_filters.iter())
            .map(|f| f.id)
            .max()
            .unwrap_or(0);
        // Allocate a collision-free filter ID across concurrent add_url requests.
        static FILTER_ID_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = loop {
            let cur = FILTER_ID_SEQ.load(std::sync::atomic::Ordering::Acquire);
            let next = cur.max(max_id).saturating_add(1);
            if FILTER_ID_SEQ
                .compare_exchange(
                    cur,
                    next,
                    std::sync::atomic::Ordering::AcqRel,
                    std::sync::atomic::Ordering::Relaxed,
                )
                .is_ok()
            {
                break next;
            }
        };
        (id, cfg.bootstrap_dns.clone())
    };

    // Fetch and validate the subscription before committing it to config.
    let text = match fetch_filter_list(&url, &rt.upstreams, &bootstrap, Duration::from_secs(30)) {
        Ok(t) => t,
        Err(e) => return HttpResponse::error(400, format!("failed fetching filter URL: {e}")),
    };
    let cache_p = filter_cache_path(&rt.data_dir, next_id, whitelist);
    if let Err(e) = save_cached_filter(&cache_p, &text) {
        return HttpResponse::error(500, format!("failed caching filter list: {e}"));
    }
    let mut tmp = FilterBuilder::new();
    let rules_count = tmp.add_text(next_id, whitelist, &text);
    let now_str = format_rfc3339_utc(now_unix_secs());

    {
        let mut cfg = rt.write_cfg();
        let sub = FilterSubscription {
            id: next_id,
            enabled: true,
            url,
            name,
            rules_count,
            last_updated: now_str,
            whitelist,
        };
        if whitelist {
            cfg.whitelist_filters.push(sub);
        } else {
            cfg.filters.push(sub);
        }
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving filter list: {e}"));
        }
    }
    rt.rebuild_filter_snapshot();
    rt.cache.clear();
    HttpResponse::text(200, format!("OK {rules_count} rules"))
}

fn handle_filtering_set_url(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let old_url = body.get_str("url").unwrap_or("").trim().to_string();
    let whitelist = body.get_bool("whitelist").unwrap_or(false);
    let Some(data) = body.get("data") else {
        return HttpResponse::error(400, "missing 'data' object");
    };
    let new_name = data.get_str("name").map(|s| s.trim().to_string());
    let new_url = data.get_str("url").map(|s| s.trim().to_string());
    let new_enabled = data.get_bool("enabled");
    if let Some(ref u) = new_url {
        if !u.is_empty() && !is_valid_remote_filter_url(u) {
            return HttpResponse::error(400, "filter 'url' must be a valid http:// or https:// URL");
        }
    }

    let mut need_fetch: Option<(u64, String, Vec<String>)> = None;
    {
        let mut cfg = rt.write_cfg();
        let boot = cfg.bootstrap_dns.clone();
        let list = if whitelist {
            &mut cfg.whitelist_filters
        } else {
            &mut cfg.filters
        };
        let Some(sub) = list.iter_mut().find(|f| f.url == old_url) else {
            return HttpResponse::error(404, "filter URL not found");
        };
        if let Some(n) = new_name {
            if !n.is_empty() {
                sub.name = n;
            }
        }
        if let Some(en) = new_enabled {
            sub.enabled = en;
        }
        if let Some(u) = new_url {
            if !u.is_empty() && u != sub.url {
                sub.url = u.clone();
                need_fetch = Some((sub.id, u, boot));
            }
        }
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving filter config: {e}"));
        }
    }

    if let Some((id, url, boot)) = need_fetch {
        if let Ok(text) = fetch_filter_list(&url, &rt.upstreams, &boot, Duration::from_secs(30)) {
            let cache_p = filter_cache_path(&rt.data_dir, id, whitelist);
            let _ = save_cached_filter(&cache_p, &text);
        }
    }
    rt.rebuild_filter_snapshot();
    rt.cache.clear();
    HttpResponse::ok_empty()
}

fn handle_filtering_remove_url(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let url = body.get_str("url").unwrap_or("").trim().to_string();
    let whitelist = body.get_bool("whitelist").unwrap_or(false);
    let removed_id;
    {
        let mut cfg = rt.write_cfg();
        let list = if whitelist {
            &mut cfg.whitelist_filters
        } else {
            &mut cfg.filters
        };
        if let Some(pos) = list.iter().position(|f| f.url == url) {
            removed_id = Some(list.remove(pos).id);
        } else {
            return HttpResponse::error(404, "filter URL not found");
        }
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving filter removal: {e}"));
        }
    }
    if let Some(id) = removed_id {
        let _ = std::fs::remove_file(filter_cache_path(&rt.data_dir, id, whitelist));
    }
    rt.rebuild_filter_snapshot();
    rt.cache.clear();
    HttpResponse::ok_empty()
}

fn handle_filtering_refresh(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let whitelist = if req.body.is_empty() {
        false
    } else {
        req.body_str()
            .ok()
            .and_then(|s| json::parse(s).ok())
            .and_then(|v| v.get_bool("whitelist"))
            .unwrap_or(false)
    };
    let (updated, errors) = rt.refresh_filters(whitelist);
    let mut o = JsonValue::object();
    o.insert("updated", updated.into());
    if !errors.is_empty() {
        o.insert("errors", str_array(&errors));
    }
    HttpResponse::json(200, &o)
}

fn handle_filtering_set_rules(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let rules = match body.get_string_vec("rules") {
        Some(r) => r,
        None => return HttpResponse::error(400, "missing 'rules' string array"),
    };
    {
        let mut cfg = rt.write_cfg();
        cfg.user_rules = rules;
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving user rules: {e}"));
        }
    }
    // Rebuild synchronously so an immediate check_host sees the new rules with zero delay.
    rt.rebuild_filter_snapshot();
    rt.cache.clear();
    HttpResponse::ok_empty()
}

fn handle_filtering_check_host(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let name = req
        .query_param("name")
        .unwrap_or("")
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if name.is_empty() {
        return HttpResponse::error(400, "missing 'name' query parameter");
    }
    let client_param = req.query_param("client");
    let qtype_u16 = req
        .query_param("qtype")
        .map(parse_qtype_name)
        .unwrap_or(1);
    let qtype_upper = qtype_name(qtype_u16);

    let (prot_on, _) = rt.is_protection_enabled();
    let cfg = rt.read_cfg().clone();
    let parsed_ip = client_param.and_then(|s| s.trim().parse::<IpAddr>().ok());
    let (client_keys, profile, _) = rt.resolve_client_profile(client_param, parsed_ip, &cfg);

    let outcome = rt.evaluate_policy(&name, &qtype_upper, &client_keys, profile, &cfg, prot_on);
    let mut o = JsonValue::object();
    o.insert("reason", outcome.reason.into());
    if let Some(fid) = outcome.filter_id {
        o.insert("filter_id", fid.into());
    }
    if !outcome.rule.is_empty() {
        o.insert("rule", outcome.rule.clone().into());
        let mut r_obj = JsonValue::object();
        r_obj.insert("filter_list_id", outcome.filter_id.unwrap_or(0).into());
        r_obj.insert("text", outcome.rule.into());
        o.insert("rules", JsonValue::Array(vec![r_obj]));
    } else {
        o.insert("rules", JsonValue::Array(Vec::new()));
    }
    if !outcome.service_name.is_empty() {
        o.insert("service_name", outcome.service_name.into());
    }
    if !outcome.cname.is_empty() {
        o.insert("cname", outcome.cname.into());
    }
    if !outcome.ip_addrs.is_empty() {
        o.insert("ip_addrs", str_array(&outcome.ip_addrs));
    }
    HttpResponse::json(200, &o)
}

// ---------------------------------------------------------------------------
// Blocked Services & SafeSearch / SafeBrowsing / Parental
// ---------------------------------------------------------------------------

fn handle_blocked_services_get(rt: &Arc<DnsRuntime>) -> HttpResponse {
    let cfg = rt.read_cfg();
    let mut o = JsonValue::object();
    o.insert("ids", str_array(&cfg.blocked_services));
    o.insert("schedule", cfg.blocked_services_schedule.to_json());
    HttpResponse::json(200, &o)
}

fn handle_blocked_services_update(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let ids = body.get_string_vec("ids").unwrap_or_default();
    let schedule = body
        .get("schedule")
        .map(ServiceSchedule::from_json)
        .unwrap_or_default();
    {
        let mut cfg = rt.write_cfg();
        cfg.blocked_services = ids;
        cfg.blocked_services_schedule = schedule;
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving blocked services: {e}"));
        }
    }
    rt.cache.clear();
    HttpResponse::ok_empty()
}

fn handle_safesearch_settings(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    {
        let mut cfg = rt.write_cfg();
        cfg.safe_search = SafeSearchConfig::from_json(&body, &cfg.safe_search);
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving safesearch settings: {e}"));
        }
    }
    rt.cache.clear();
    HttpResponse::ok_empty()
}

fn handle_toggle_safebrowsing(rt: &Arc<DnsRuntime>, enabled: bool) -> HttpResponse {
    {
        let mut cfg = rt.write_cfg();
        cfg.safebrowsing_enabled = enabled;
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving safebrowsing state: {e}"));
        }
    }
    rt.cache.clear();
    HttpResponse::ok_empty()
}

fn handle_toggle_parental(rt: &Arc<DnsRuntime>, enabled: bool) -> HttpResponse {
    {
        let mut cfg = rt.write_cfg();
        cfg.parental_enabled = enabled;
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving parental state: {e}"));
        }
    }
    rt.cache.clear();
    HttpResponse::ok_empty()
}

// ---------------------------------------------------------------------------
// Per-Client Profiles & Access Control
// ---------------------------------------------------------------------------

fn handle_clients_list(rt: &Arc<DnsRuntime>) -> HttpResponse {
    let cfg = rt.read_cfg();
    let clients = JsonValue::Array(cfg.clients.iter().map(ClientProfile::to_json).collect());
    let auto_clients = JsonValue::Array(
        rt.leases
            .auto_clients()
            .into_iter()
            .map(|(ip, name, _mac)| {
                let mut o = JsonValue::object();
                o.insert("ip", ip.into());
                o.insert("name", name.into());
                o.insert("source", "DHCP".into());
                o
            })
            .collect(),
    );
    let supported_tags = JsonValue::Array(
        SUPPORTED_CLIENT_TAGS
            .iter()
            .map(|&t| JsonValue::Str(t.to_string()))
            .collect(),
    );

    let mut root = JsonValue::object();
    root.insert("clients", clients);
    root.insert("auto_clients", auto_clients);
    root.insert("supported_tags", supported_tags);
    HttpResponse::json(200, &root)
}

fn handle_clients_add(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let prof = match ClientProfile::from_json(&body) {
        Ok(p) => p,
        Err(msg) => return HttpResponse::error(400, msg),
    };
    {
        let mut cfg = rt.write_cfg();
        if cfg
            .clients
            .iter()
            .any(|c| c.name.eq_ignore_ascii_case(&prof.name))
        {
            return HttpResponse::error(400, format!("client '{}' already exists", prof.name));
        }
        cfg.clients.push(prof);
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving clients: {e}"));
        }
    }
    rt.cache.clear();
    HttpResponse::ok_empty()
}

fn handle_clients_update(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let old_name = body.get_str("name").unwrap_or("").trim().to_string();
    let Some(data) = body.get("data") else {
        return HttpResponse::error(400, "missing 'data' client object");
    };
    let next = match ClientProfile::from_json(data) {
        Ok(p) => p,
        Err(msg) => return HttpResponse::error(400, msg),
    };
    {
        let mut cfg = rt.write_cfg();
        if !next.name.eq_ignore_ascii_case(&old_name)
            && cfg
                .clients
                .iter()
                .any(|c| c.name.eq_ignore_ascii_case(&next.name))
        {
            return HttpResponse::error(400, format!("client '{}' already exists", next.name));
        }
        let Some(existing) = cfg
            .clients
            .iter_mut()
            .find(|c| c.name.eq_ignore_ascii_case(&old_name))
        else {
            return HttpResponse::error(404, format!("client '{old_name}' not found"));
        };
        *existing = next;
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving clients: {e}"));
        }
    }
    rt.cache.clear();
    HttpResponse::ok_empty()
}

fn handle_clients_delete(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let name = body.get_str("name").unwrap_or("").trim().to_string();
    if name.is_empty() {
        return HttpResponse::error(400, "missing client 'name'");
    }
    {
        let mut cfg = rt.write_cfg();
        let before = cfg.clients.len();
        cfg.clients.retain(|c| !c.name.eq_ignore_ascii_case(&name));
        if cfg.clients.len() == before {
            return HttpResponse::error(404, format!("client '{name}' not found"));
        }
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving clients: {e}"));
        }
    }
    rt.cache.clear();
    HttpResponse::ok_empty()
}

fn handle_clients_search(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let queries: Vec<String> = body
        .get_array("clients")
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.get_str("id").map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let cfg = rt.read_cfg().clone();
    let mut results = Vec::new();
    for q in queries {
        let ip = q.parse::<IpAddr>().ok();
        let (_, prof, display) = rt.resolve_client_profile(Some(&q), ip, &cfg);
        if let Some(p) = prof {
            let mut entry = JsonValue::object();
            entry.insert(q, p.to_json());
            results.push(entry);
        } else if !display.is_empty() {
            let mut info = JsonValue::object();
            info.insert("name", display.into());
            info.insert("ids", str_array(std::slice::from_ref(&q)));
            info.insert("whois_info", JsonValue::object());
            let mut entry = JsonValue::object();
            entry.insert(q, info);
            results.push(entry);
        }
    }
    HttpResponse::json(200, &JsonValue::Array(results))
}

fn handle_access_list(rt: &Arc<DnsRuntime>) -> HttpResponse {
    let cfg = rt.read_cfg();
    let mut o = JsonValue::object();
    o.insert("allowed_clients", str_array(&cfg.allowed_clients));
    o.insert("disallowed_clients", str_array(&cfg.disallowed_clients));
    o.insert("blocked_hosts", str_array(&cfg.blocked_hosts));
    HttpResponse::json(200, &o)
}

fn handle_access_set(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    {
        let mut cfg = rt.write_cfg();
        if let Some(v) = body.get_string_vec("allowed_clients") {
            cfg.allowed_clients = v;
        }
        if let Some(v) = body.get_string_vec("disallowed_clients") {
            cfg.disallowed_clients = v;
        }
        if let Some(v) = body.get_string_vec("blocked_hosts") {
            cfg.blocked_hosts = v;
        }
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving access control list: {e}"));
        }
    }
    rt.cache.clear();
    HttpResponse::ok_empty()
}

// ---------------------------------------------------------------------------
// Query Log, Statistics & DoT/DoH TLS Encryption
// ---------------------------------------------------------------------------

fn handle_querylog(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let limit = req
        .query_param("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(20);
    let offset = req
        .query_param("offset")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let search = req.query_param("search").unwrap_or("");
    let response_status = req.query_param("response_status").unwrap_or("all");
    let reasons = req.query_params("reason");
    let older_than = req.query_param("older_than").filter(|s| !s.trim().is_empty());

    let payload = rt.querylog.query_json(&QueryLogParams {
        limit,
        offset,
        search,
        response_status,
        reasons: &reasons,
        older_than,
    });
    HttpResponse::json(200, &payload)
}

fn handle_querylog_config_get(rt: &Arc<DnsRuntime>) -> HttpResponse {
    let cfg = rt.read_cfg();
    let mut o = JsonValue::object();
    o.insert("enabled", cfg.querylog_enabled.into());
    o.insert(
        "anonymize_client_ip",
        cfg.querylog_anonymize_client_ip.into(),
    );
    o.insert("interval", cfg.querylog_interval_ms.into());
    o.insert("size_memory", cfg.querylog_size_memory.into());
    o.insert("ignored", str_array(&cfg.querylog_ignored));
    HttpResponse::json(200, &o)
}

fn handle_querylog_config_update(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    {
        let mut cfg = rt.write_cfg();
        if let Some(b) = body.get_bool("enabled") {
            cfg.querylog_enabled = b;
        }
        if let Some(b) = body.get_bool("anonymize_client_ip") {
            cfg.querylog_anonymize_client_ip = b;
        }
        if let Some(iv) = body.get_u64("interval") {
            cfg.querylog_interval_ms = iv;
        }
        if let Some(sz) = body.get_u64("size_memory") {
            cfg.querylog_size_memory = (sz as usize).clamp(100, 50_000);
        }
        if let Some(ign) = body.get_string_vec("ignored") {
            cfg.querylog_ignored = ign;
        }
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving querylog config: {e}"));
        }
    }
    handle_querylog_config_get(rt)
}

fn handle_stats(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let recent_ms = req
        .query_param("recent")
        .and_then(|s| s.parse::<u64>().ok());
    let interval_ms = rt.read_cfg().stats_interval_ms;
    let payload = rt.stats.to_api_json(interval_ms, recent_ms);
    HttpResponse::json(200, &payload)
}

fn handle_stats_config_get(rt: &Arc<DnsRuntime>) -> HttpResponse {
    let cfg = rt.read_cfg();
    let mut o = JsonValue::object();
    o.insert("enabled", cfg.stats_enabled.into());
    o.insert("interval", cfg.stats_interval_ms.into());
    o.insert("ignored", str_array(&cfg.stats_ignored));
    HttpResponse::json(200, &o)
}

fn handle_stats_config_update(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    {
        let mut cfg = rt.write_cfg();
        if let Some(b) = body.get_bool("enabled") {
            cfg.stats_enabled = b;
        }
        if let Some(iv) = body.get_u64("interval") {
            cfg.stats_interval_ms = iv.max(3_600_000);
        }
        if let Some(ign) = body.get_string_vec("ignored") {
            cfg.stats_ignored = ign;
        }
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving stats config: {e}"));
        }
    }
    handle_stats_config_get(rt)
}

fn handle_tls_status(rt: &Arc<DnsRuntime>) -> HttpResponse {
    let tls = rt.read_cfg().tls.clone();
    let (cert_pem, key_pem) = resolve_pem_material(&tls, "");
    let info = if cert_pem.is_empty() && key_pem.is_empty() {
        Default::default()
    } else {
        validate_pem_pair(&cert_pem, &key_pem)
    };
    HttpResponse::json(200, &tls_status_json(&tls, &info))
}

fn validate_tls_file_path(path: &str) -> Result<(), &'static str> {
    if path.is_empty() {
        return Ok(());
    }
    let p = std::path::Path::new(path);
    if !p.is_absolute()
        || p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("TLS file paths must be absolute without '..' traversal");
    }
    Ok(())
}

fn parse_tls_patch(
    body: &JsonValue,
    base: &crate::config::TlsConfig,
) -> Result<crate::config::TlsConfig, &'static str> {
    let mut next = base.clone();
    if let Some(b) = body.get_bool("enabled") {
        next.enabled = b;
    }
    if let Some(s) = body.get_str("server_name") {
        next.server_name = s.trim().to_string();
    }
    if let Some(b) = body.get_bool("force_https") {
        next.force_https = b;
    }
    if let Some(p) = body.get_u64("port_https") {
        next.port_https = p.min(65535) as u16;
    }
    if let Some(p) = body.get_u64("port_dns_over_tls") {
        next.port_dns_over_tls = p.min(65535) as u16;
    }
    if let Some(s) = body.get_str("certificate_path") {
        let trimmed = s.trim();
        validate_tls_file_path(trimmed)?;
        next.certificate_path = trimmed.to_string();
    }
    if let Some(s) = body.get_str("private_key_path") {
        let trimmed = s.trim();
        validate_tls_file_path(trimmed)?;
        next.private_key_path = trimmed.to_string();
    }
    if let Some(s) = body.get_str("certificate_chain") {
        let dec = decode_maybe_base64_pem(s);
        if !dec.is_empty() {
            next.certificate_chain = dec;
        }
    }
    if let Some(s) = body.get_str("private_key") {
        let dec = decode_maybe_base64_pem(s);
        if !dec.is_empty() {
            next.private_key = dec;
        }
    }
    Ok(next)
}

fn handle_tls_validate(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let base = rt.read_cfg().tls.clone();
    let cand = match parse_tls_patch(&body, &base) {
        Ok(c) => c,
        Err(msg) => return HttpResponse::error(400, msg),
    };
    let (cert_pem, key_pem) = resolve_pem_material(&cand, &base.private_key);
    let info = validate_pem_pair(&cert_pem, &key_pem);
    HttpResponse::json(200, &tls_status_json(&cand, &info))
}

fn handle_tls_configure(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let saved_tls = {
        let mut cfg = rt.write_cfg();
        let next = match parse_tls_patch(&body, &cfg.tls) {
            Ok(c) => c,
            Err(msg) => return HttpResponse::error(400, msg),
        };
        if next.enabled {
            let (cert_pem, key_pem) = resolve_pem_material(&next, &cfg.tls.private_key);
            let info = validate_pem_pair(&cert_pem, &key_pem);
            if !info.valid_pair {
                return HttpResponse::error(
                    400,
                    if info.warning_validation.is_empty() {
                        "invalid TLS certificate / private key pair".to_string()
                    } else {
                        info.warning_validation
                    },
                );
            }
        }
        cfg.tls = next.clone();
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving TLS config: {e}"));
        }
        next
    };
    rt.tls_gen
        .fetch_add(1, std::sync::atomic::Ordering::Release);
    let (cert_pem, key_pem) = resolve_pem_material(&saved_tls, "");
    let info = if cert_pem.is_empty() && key_pem.is_empty() {
        Default::default()
    } else {
        validate_pem_pair(&cert_pem, &key_pem)
    };
    HttpResponse::json(200, &tls_status_json(&saved_tls, &info))
}

fn handle_mobileconfig(req: &HttpRequest, rt: &Arc<DnsRuntime>, protocol: &str) -> HttpResponse {
    let cfg = rt.read_cfg();
    let host = req
        .query_param("host")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if cfg.tls.server_name.is_empty() {
                "netbee.lan"
            } else {
                cfg.tls.server_name.as_str()
            }
        });
    let client_id = req.query_param("client_id").unwrap_or("");
    let xml = build_apple_mobileconfig(
        protocol,
        host,
        client_id,
        cfg.tls.port_https,
        cfg.tls.port_dns_over_tls,
    );
    let filename = format!("netbee-{protocol}.mobileconfig");
    HttpResponse {
        status: 200,
        content_type: "application/x-apple-aspen-config".to_string(),
        body: xml.into_bytes(),
        extra_headers: vec![(
            "Content-Disposition".to_string(),
            format!("attachment; filename=\"{filename}\""),
        )],
    }
}

/// Live-updates `bind_hosts` (and optional `netbee.lan`/`netbee`/`hive.lan` LAN
/// IP rewrites) without restarting the daemon.
fn handle_bind_hosts(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(hosts) = body.get_string_vec("bind_hosts") else {
        return HttpResponse::error(400, "missing 'bind_hosts' string array");
    };
    let mut cleaned = Vec::new();
    for h in hosts {
        let t = h.trim();
        if t.parse::<IpAddr>().is_err() {
            return HttpResponse::error(400, format!("invalid IP address in bind_hosts: '{t}'"));
        }
        if !cleaned.iter().any(|x| x == t) {
            cleaned.push(t.to_string());
        }
    }
    if cleaned.is_empty() {
        return HttpResponse::error(400, "bind_hosts cannot be empty");
    }

    let lan_ip_update = body
        .get_str("lan_ip")
        .map(str::trim)
        .filter(|s| s.parse::<std::net::Ipv4Addr>().is_ok())
        .map(String::from);

    {
        let mut cfg = rt.write_cfg();
        cfg.bind_hosts = cleaned.clone();
        if let Some(new_lan_ip) = lan_ip_update {
            for r in &mut cfg.rewrites {
                if matches!(r.domain.as_str(), "netbee.lan" | "netbee" | "hive.lan") {
                    r.answer = new_lan_ip.clone();
                }
            }
        }
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving bind_hosts: {e}"));
        }
    }
    rt.listener_gen
        .fetch_add(1, std::sync::atomic::Ordering::Release);
    rt.tls_gen
        .fetch_add(1, std::sync::atomic::Ordering::Release);

    let mut out = JsonValue::object();
    out.insert("ok", true.into());
    out.insert("bind_hosts", str_array(&cleaned));
    HttpResponse::json(200, &out)
}

fn parse_json_body(req: &HttpRequest) -> Result<JsonValue, HttpResponse> {
    let raw = req
        .body_str()
        .map_err(|msg| HttpResponse::error(400, msg))?;
    json::parse(raw).map_err(|e| HttpResponse::error(400, format!("invalid JSON body: {e}")))
}

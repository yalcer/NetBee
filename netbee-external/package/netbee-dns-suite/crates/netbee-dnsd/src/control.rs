// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Root-only (`0600`) Unix Domain Socket HTTP/1.1 control plane for `netbee-dnsd`
//! (`/run/netbee-dnsd.sock`).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use netbee_ipc::json::{self, JsonValue};
use netbee_ipc::unix_http::{HttpRequest, HttpResponse};
use netbee_ipc::SUITE_VERSION;

use crate::config::{str_array, RewriteRule};
use crate::server::DnsRuntime;

pub fn handle_control_request(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/health") => handle_health(rt),
        ("GET", "/control/status") => handle_status(rt),
        ("POST", "/control/protection") => handle_protection(req, rt),
        ("GET", "/control/dns_info") => {
            let cfg = rt.config.read().unwrap();
            HttpResponse::json(200, &cfg.to_dns_info_json())
        }
        ("POST" | "PUT", "/control/dns_config") => handle_dns_config(req, rt),
        ("POST", "/control/cache_clear") => {
            rt.cache.clear();
            HttpResponse::ok_empty()
        }
        ("POST", "/control/test_upstream_dns") => handle_test_upstreams(req, rt),
        ("GET", "/control/rewrite/list") => handle_rewrite_list(rt),
        ("POST", "/control/rewrite/add") => handle_rewrite_add(req, rt),
        ("PUT" | "POST", "/control/rewrite/update") => handle_rewrite_update(req, rt),
        ("POST" | "DELETE", "/control/rewrite/delete") => handle_rewrite_delete(req, rt),
        ("GET", "/control/rewrite/settings") => {
            let mut o = JsonValue::object();
            o.insert("enabled", rt.config.read().unwrap().rewrites_enabled.into());
            HttpResponse::json(200, &o)
        }
        ("PUT" | "POST", "/control/rewrite/settings/update") => {
            handle_rewrite_settings_update(req, rt)
        }
        // NetBee OS internal runtime RPC replacing fragile YAML bind_hosts rewriting
        ("PUT" | "POST", "/control/runtime/bind_hosts") => handle_bind_hosts(req, rt),
        _ => HttpResponse::error(404, format!("unknown DNS control endpoint: {}", req.path)),
    }
}

fn handle_health(rt: &Arc<DnsRuntime>) -> HttpResponse {
    let (prot, _) = rt.is_protection_enabled();
    let cfg = rt.config.read().unwrap();
    let mut o = JsonValue::object();
    o.insert("ok", true.into());
    o.insert("version", SUITE_VERSION.into());
    o.insert("running", true.into());
    o.insert("protection_enabled", prot.into());
    o.insert("dns_port", (cfg.port as u32).into());
    o.insert("bind_hosts", str_array(&cfg.bind_hosts));
    HttpResponse::json(200, &o)
}

fn handle_status(rt: &Arc<DnsRuntime>) -> HttpResponse {
    let (prot, disabled_dur) = rt.is_protection_enabled();
    let cfg = rt.config.read().unwrap();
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
    let duration_ms = body.get_u64("duration").unwrap_or(0);

    {
        let mut resume_guard = rt.protection_resume_at.lock().unwrap();
        if !enabled && duration_ms > 0 {
            *resume_guard = Some(Instant::now() + Duration::from_millis(duration_ms));
        } else {
            *resume_guard = None;
        }
    }
    {
        let mut cfg = rt.config.write().unwrap();
        cfg.protection_enabled = enabled;
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving DNS config: {e}"));
        }
    }
    HttpResponse::ok_empty()
}

fn handle_dns_config(req: &HttpRequest, rt: &Arc<DnsRuntime>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    {
        let mut cfg = rt.config.write().unwrap();
        if let Err(msg) = cfg.apply_dns_config_patch(&body) {
            return HttpResponse::error(400, msg);
        }
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving DNS config: {e}"));
        }
    }
    // Clear cache when upstream/DNSSEC/blocking settings change so new policy takes effect immediately.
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
        .unwrap_or_else(|| rt.config.read().unwrap().bootstrap_dns.clone());

    let results = rt.upstreams.test_upstreams(&to_test, &bootstrap);
    let mut out = JsonValue::object();
    for (spec, status) in results {
        out.insert(spec, status.into());
    }
    HttpResponse::json(200, &out)
}

fn handle_rewrite_list(rt: &Arc<DnsRuntime>) -> HttpResponse {
    let cfg = rt.config.read().unwrap();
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
        let mut cfg = rt.config.write().unwrap();
        cfg.rewrites.push(rule);
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving rewrites: {e}"));
        }
    }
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
        let mut cfg = rt.config.write().unwrap();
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
        let mut cfg = rt.config.write().unwrap();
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
        let mut cfg = rt.config.write().unwrap();
        cfg.rewrites_enabled = enabled;
        if let Err(e) = cfg.save(&rt.config_path) {
            return HttpResponse::error(500, format!("failed saving rewrite settings: {e}"));
        }
    }
    HttpResponse::ok_empty()
}

/// Live-updates `bind_hosts` (and optional `netbee.lan`/`netbee`/`hive.lan` LAN
/// IP rewrites) without restarting the daemon, replacing legacy YAML patching.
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
        let mut cfg = rt.config.write().unwrap();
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
    rt.listener_gen.fetch_add(1, std::sync::atomic::Ordering::Release);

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

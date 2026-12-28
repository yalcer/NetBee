// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Root-only (`0600`) Unix Domain Socket HTTP/1.1 control API for `netbee-dhcpd`.
//!
//! Exposes 100% Hive/`netbeed`-compatible DHCP endpoints without any TCP port
//! or authentication password management.

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use netbee_ipc::json::{self, JsonValue};
use netbee_ipc::lease_ipc::{DynamicLease, StaticLease};
use netbee_ipc::unix_http::{HttpRequest, HttpResponse};
use netbee_ipc::SUITE_VERSION;

use crate::config::{validate_option_list, DhcpConfig};
use crate::leases::{lock_runtime, DhcpRuntime, EventHub};
use crate::probe::{find_active_dhcp, interfaces_json};

pub fn handle_control_request(
    req: &HttpRequest,
    state: &Arc<Mutex<DhcpRuntime>>,
    hub: &Arc<EventHub>,
) -> HttpResponse {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/health") => handle_health(state),
        ("GET", "/control/dhcp/status") => handle_status(state),
        ("GET", "/control/dhcp/interfaces") => HttpResponse::json(200, &interfaces_json()),
        ("POST" | "PUT", "/control/dhcp/set_config") => handle_set_config(req, state, hub),
        ("GET", "/control/dhcp/options") => handle_options_get(state),
        ("PUT" | "POST", "/control/dhcp/options") => handle_options_set(req, state),
        ("POST", "/control/dhcp/add_static_lease") => handle_add_static(req, state, hub),
        ("POST" | "PUT", "/control/dhcp/update_static_lease") => {
            handle_update_static(req, state, hub)
        }
        ("POST" | "DELETE", "/control/dhcp/remove_static_lease") => {
            handle_remove_static(req, state, hub)
        }
        ("POST", "/control/dhcp/reset_leases") => handle_reset_leases(state, hub),
        ("POST", "/control/dhcp/reset") => handle_reset_config(req, state, hub),
        ("POST", "/control/dhcp/find_active_dhcp") => handle_find_active(req, state),
        ("GET", "/internal/leases") => handle_internal_leases(state),
        _ => HttpResponse::error(404, format!("unknown DHCP control endpoint: {}", req.path)),
    }
}

fn handle_health(state: &Arc<Mutex<DhcpRuntime>>) -> HttpResponse {
    let guard = lock_runtime(state);
    let mut obj = JsonValue::object();
    obj.insert("ok", true.into());
    obj.insert("version", SUITE_VERSION.into());
    obj.insert("running", true.into());
    obj.insert("enabled", guard.config.enabled.into());
    obj.insert("interface_name", guard.config.interface_name.clone().into());
    obj.insert("active_leases", guard.active_dynamic_leases().len().into());
    obj.insert("static_leases", guard.sorted_static_leases().len().into());
    HttpResponse::json(200, &obj)
}

fn handle_status(state: &Arc<Mutex<DhcpRuntime>>) -> HttpResponse {
    let guard = lock_runtime(state);
    let mut root = guard.config.to_json();
    root.insert(
        "leases",
        JsonValue::Array(
            guard
                .active_dynamic_leases()
                .iter()
                .map(DynamicLease::to_json)
                .collect(),
        ),
    );
    root.insert(
        "static_leases",
        JsonValue::Array(
            guard
                .sorted_static_leases()
                .iter()
                .map(StaticLease::to_json)
                .collect(),
        ),
    );
    HttpResponse::json(200, &root)
}

fn handle_internal_leases(state: &Arc<Mutex<DhcpRuntime>>) -> HttpResponse {
    let guard = lock_runtime(state);
    let mut root = JsonValue::object();
    root.insert("local_domain", guard.config.local_domain_name.clone().into());
    root.insert(
        "leases",
        JsonValue::Array(
            guard
                .active_dynamic_leases()
                .iter()
                .map(DynamicLease::to_json)
                .collect(),
        ),
    );
    root.insert(
        "static_leases",
        JsonValue::Array(
            guard
                .sorted_static_leases()
                .iter()
                .map(StaticLease::to_json)
                .collect(),
        ),
    );
    HttpResponse::json(200, &root)
}

fn handle_set_config(
    req: &HttpRequest,
    state: &Arc<Mutex<DhcpRuntime>>,
    hub: &Arc<EventHub>,
) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let snapshot = {
        let mut guard = lock_runtime(state);
        let next_cfg = match DhcpConfig::from_json_with_base(&body, &guard.config) {
            Ok(c) => c,
            Err(msg) => return HttpResponse::error(400, msg),
        };
        if let Err(e) = next_cfg.save(&guard.config_path) {
            return HttpResponse::error(500, format!("failed saving DHCP config: {e}"));
        }
        guard.config = next_cfg;
        if guard.prune_out_of_subnet_dynamic() {
            let _ = guard.save_leases();
        }
        guard.reload_gen = guard.reload_gen.wrapping_add(1);
        guard.snapshot_event()
    };

    hub.broadcast(&snapshot);
    HttpResponse::ok_empty()
}

fn handle_options_get(state: &Arc<Mutex<DhcpRuntime>>) -> HttpResponse {
    let guard = lock_runtime(state);
    let mut obj = JsonValue::object();
    obj.insert(
        "options",
        JsonValue::Array(
            guard
                .config
                .v4
                .options
                .iter()
                .map(|s| JsonValue::Str(s.clone()))
                .collect(),
        ),
    );
    HttpResponse::json(200, &obj)
}

fn handle_options_set(req: &HttpRequest, state: &Arc<Mutex<DhcpRuntime>>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let raw_opts = match body.get_string_vec("options") {
        Some(v) => v,
        None => return HttpResponse::error(400, "missing or invalid 'options' string array"),
    };
    let cleaned = match validate_option_list(&raw_opts) {
        Ok(v) => v,
        Err(msg) => return HttpResponse::error(400, msg),
    };

    {
        let mut guard = lock_runtime(state);
        let prev = guard.config.v4.options.clone();
        guard.config.v4.options = cleaned.clone();
        if let Err(e) = guard.config.save(&guard.config_path) {
            guard.config.v4.options = prev;
            return HttpResponse::error(500, format!("failed saving DHCP options: {e}"));
        }
    }

    let mut obj = JsonValue::object();
    obj.insert("ok", true.into());
    obj.insert(
        "options",
        JsonValue::Array(cleaned.into_iter().map(JsonValue::Str).collect()),
    );
    HttpResponse::json(200, &obj)
}

fn handle_add_static(
    req: &HttpRequest,
    state: &Arc<Mutex<DhcpRuntime>>,
    hub: &Arc<EventHub>,
) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let mac = body.get_str("mac").unwrap_or("");
    let ip = body.get_str("ip").unwrap_or("");
    let hostname = body.get_str("hostname").unwrap_or("");

    let event = {
        let mut guard = lock_runtime(state);
        let ev = match guard.add_static_lease(mac, ip, hostname) {
            Ok(ev) => ev,
            Err(msg) => return HttpResponse::error(400, msg),
        };
        if let Err(e) = guard.save_leases() {
            return HttpResponse::error(500, format!("failed saving static leases: {e}"));
        }
        ev
    };

    hub.broadcast(&event);
    HttpResponse::ok_empty()
}

fn handle_update_static(
    req: &HttpRequest,
    state: &Arc<Mutex<DhcpRuntime>>,
    hub: &Arc<EventHub>,
) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let mac = body.get_str("mac").unwrap_or("");
    let ip = body.get_str("ip").unwrap_or("");
    let hostname = body.get_str("hostname").unwrap_or("");

    let event = {
        let mut guard = lock_runtime(state);
        let ev = match guard.update_static_lease(mac, ip, hostname) {
            Ok(ev) => ev,
            Err(msg) => return HttpResponse::error(400, msg),
        };
        if let Err(e) = guard.save_leases() {
            return HttpResponse::error(500, format!("failed saving static leases: {e}"));
        }
        ev
    };

    hub.broadcast(&event);
    HttpResponse::ok_empty()
}

fn handle_remove_static(
    req: &HttpRequest,
    state: &Arc<Mutex<DhcpRuntime>>,
    hub: &Arc<EventHub>,
) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let mac = body.get_str("mac").unwrap_or("");
    let ip = body.get_str("ip").unwrap_or("");

    let event = {
        let mut guard = lock_runtime(state);
        let ev = match guard.remove_static_lease(mac, ip) {
            Ok(ev) => ev,
            Err(msg) => return HttpResponse::error(400, msg),
        };
        if let Err(e) = guard.save_leases() {
            return HttpResponse::error(500, format!("failed saving static leases: {e}"));
        }
        ev
    };

    hub.broadcast(&event);
    HttpResponse::ok_empty()
}

fn handle_reset_leases(state: &Arc<Mutex<DhcpRuntime>>, hub: &Arc<EventHub>) -> HttpResponse {
    let snapshot = {
        let mut guard = lock_runtime(state);
        let snap = guard.reset_dynamic_leases();
        if let Err(e) = guard.save_leases() {
            return HttpResponse::error(500, format!("failed persisting lease reset: {e}"));
        }
        snap
    };
    hub.broadcast(&snapshot);
    HttpResponse::ok_empty()
}

fn handle_reset_config(
    req: &HttpRequest,
    state: &Arc<Mutex<DhcpRuntime>>,
    hub: &Arc<EventHub>,
) -> HttpResponse {
    let opt_body = if req.body.is_empty() {
        None
    } else {
        req.body_str().ok().and_then(|s| json::parse(s).ok())
    };

    let (cfg, snapshot) = {
        let mut guard = lock_runtime(state);
        let iface = opt_body
            .as_ref()
            .and_then(|v| v.get_str("interface_name"))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&guard.config.interface_name)
            .to_string();
        let gw = opt_body
            .as_ref()
            .and_then(|v| v.get_str("gateway_ip"))
            .and_then(|s| s.trim().parse::<Ipv4Addr>().ok())
            .unwrap_or(guard.config.v4.gateway_ip);
        let mask = opt_body
            .as_ref()
            .and_then(|v| v.get_str("subnet_mask"))
            .and_then(|s| s.trim().parse::<Ipv4Addr>().ok())
            .unwrap_or(guard.config.v4.subnet_mask);

        let next = DhcpConfig::factory_defaults(&iface, gw, mask);
        if let Err(msg) = next.validate() {
            return HttpResponse::error(400, msg);
        }
        if let Err(e) = next.save(&guard.config_path) {
            return HttpResponse::error(500, format!("failed saving factory DHCP config: {e}"));
        }
        guard.config = next.clone();
        if guard.prune_out_of_subnet_dynamic() {
            let _ = guard.save_leases();
        }
        guard.reload_gen = guard.reload_gen.wrapping_add(1);
        (next, guard.snapshot_event())
    };

    hub.broadcast(&snapshot);

    let mut resp = JsonValue::object();
    resp.insert("ok", true.into());
    resp.insert("interface_name", cfg.interface_name.into());
    resp.insert("gateway_ip", cfg.v4.gateway_ip.to_string().into());
    resp.insert("subnet_mask", cfg.v4.subnet_mask.to_string().into());
    resp.insert("range_start", cfg.v4.range_start.to_string().into());
    resp.insert("range_end", cfg.v4.range_end.to_string().into());
    resp.insert("lease_duration", cfg.v4.lease_duration.into());
    HttpResponse::json(200, &resp)
}

fn handle_find_active(req: &HttpRequest, state: &Arc<Mutex<DhcpRuntime>>) -> HttpResponse {
    let body = match parse_json_body(req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let iface = body.get_str("interface").unwrap_or("").trim().to_string();
    if iface.is_empty() {
        return HttpResponse::error(400, "missing 'interface' field");
    }
    let own_ip = {
        let guard = lock_runtime(state);
        guard.config.v4.gateway_ip
    };
    let result = find_active_dhcp(&iface, own_ip);
    HttpResponse::json(200, &result)
}

fn parse_json_body(req: &HttpRequest) -> Result<JsonValue, HttpResponse> {
    let raw = req
        .body_str()
        .map_err(|msg| HttpResponse::error(400, msg))?;
    json::parse(raw).map_err(|e| HttpResponse::error(400, format!("invalid JSON body: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use netbee_ipc::lease_ipc::LeaseEvent;
    use netbee_ipc::unix_http::{bind_control_socket, serve_unix_http, unix_http_request};

    use crate::leases::spawn_events_listener;

    #[test]
    fn control_api_and_live_event_stream_end_to_end() {
        let dir = std::env::temp_dir().join(format!("netbee_dhcp_ctl_{}", std::process::id()));
        let ctl_sock = dir.join("dhcpd.sock");
        let ev_sock = dir.join("events.sock");

        let state = Arc::new(Mutex::new(DhcpRuntime::load(
            dir.join("dhcp.json"),
            dir.join("leases.json"),
        )));
        let hub = Arc::new(EventHub::new());
        let running = Arc::new(AtomicBool::new(true));

        let ctl_listener = bind_control_socket(&ctl_sock).unwrap();
        let ev_listener = bind_control_socket(&ev_sock).unwrap();

        let ev_handle = spawn_events_listener(
            ev_listener,
            Arc::clone(&running),
            Arc::clone(&state),
            Arc::clone(&hub),
        );

        let ctl_state = Arc::clone(&state);
        let ctl_hub = Arc::clone(&hub);
        let ctl_running = Arc::clone(&running);
        let ctl_handle = std::thread::spawn(move || {
            serve_unix_http(
                ctl_listener,
                ctl_running,
                Arc::new(move |req: &HttpRequest| handle_control_request(req, &ctl_state, &ctl_hub)),
            );
        });

        // Connect subscriber (simulating netbee-dnsd) and read initial Snapshot frame.
        let ev_stream = UnixStream::connect(&ev_sock).unwrap();
        ev_stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut reader = BufReader::new(ev_stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(matches!(
            LeaseEvent::from_json_line(&line),
            Some(LeaseEvent::Snapshot { .. })
        ));

        // Add static lease over Unix socket HTTP control API.
        let (st, _) = unix_http_request(
            &ctl_sock,
            "POST",
            "/control/dhcp/add_static_lease",
            Some(br#"{"mac":"aa:bb:cc:dd:ee:10","ip":"192.168.10.55","hostname":"server-1"}"#),
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(st, 200);

        // Subscriber must receive live Upsert event immediately.
        line.clear();
        reader.read_line(&mut line).unwrap();
        match LeaseEvent::from_json_line(&line) {
            Some(LeaseEvent::Upsert {
                mac,
                ip,
                hostname,
                is_static,
                ..
            }) => {
                assert_eq!(mac, "aa:bb:cc:dd:ee:10");
                assert_eq!(ip, "192.168.10.55");
                assert_eq!(hostname, "server-1");
                assert!(is_static);
            }
            other => panic!("expected Upsert event, got {other:?}"),
        }

        // Set custom RFC 2132 DHCPv4 options live without restart.
        let (st_opt, body_opt) = unix_http_request(
            &ctl_sock,
            "PUT",
            "/control/dhcp/options",
            Some(br#"{"options":["42 ip 192.168.10.1","15 text home.lan"]}"#),
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(st_opt, 200);
        let parsed_opt = json::parse(std::str::from_utf8(&body_opt).unwrap()).unwrap();
        assert_eq!(parsed_opt.get_bool("ok"), Some(true));

        // GET /control/dhcp/status reflects both static lease and custom options.
        let (st_status, body_status) = unix_http_request(
            &ctl_sock,
            "GET",
            "/control/dhcp/status",
            None,
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(st_status, 200);
        let parsed_status = json::parse(std::str::from_utf8(&body_status).unwrap()).unwrap();
        assert_eq!(parsed_status.get_array("static_leases").unwrap().len(), 1);
        assert_eq!(
            parsed_status
                .get("v4")
                .unwrap()
                .get_string_vec("options")
                .unwrap(),
            vec!["42 ip 192.168.10.1", "15 text home.lan"]
        );

        running.store(false, Ordering::Relaxed);
        let _ = ev_handle.join();
        let _ = ctl_handle.join();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

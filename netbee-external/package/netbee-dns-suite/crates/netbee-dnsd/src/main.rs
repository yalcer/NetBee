// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! `netbee-dnsd` — Headless zero-crate Rust DNS resolver, AdBlock filtering
//! engine, and DoT/DoH server for NetBee OS.

mod cache;
mod config;
mod control;
mod dhcp_sync;
mod dns_wire;
mod fetcher;
mod migrate;
mod querylog;
mod ratelimit;
mod server;
mod stats;
mod tls;
mod tls_server;
mod upstream;

use std::ffi::c_int;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use netbee_ipc::unix_http::{bind_control_socket, serve_unix_http, HttpRequest};
use netbee_ipc::SUITE_VERSION;

use crate::config::{
    DEFAULT_DATA_DIR, DEFAULT_DHCP_EVENTS_SOCK, DEFAULT_DNS_CONFIG_PATH, DEFAULT_DNS_SOCK,
};
use crate::control::handle_control_request;
use crate::dhcp_sync::{spawn_dhcp_sync_thread, LeaseDirectory};
use crate::server::{run_dns_listeners, spawn_filter_refresh_thread, DnsRuntime};
use crate::tls_server::run_tls_listeners;

const SIGINT: c_int = 2;
const SIGTERM: c_int = 15;
const SIGPIPE: c_int = 13;
const SIG_IGN: usize = 1;

static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

extern "C" {
    fn signal(sig: c_int, handler: usize) -> usize;
}

extern "C" fn on_shutdown_signal(_sig: c_int) {
    SIGNAL_STOP.store(true, Ordering::Relaxed);
}

fn main() {
    let mut config_path = PathBuf::from(DEFAULT_DNS_CONFIG_PATH);
    let mut data_dir = PathBuf::from(DEFAULT_DATA_DIR);
    let mut control_sock = PathBuf::from(DEFAULT_DNS_SOCK);
    let mut dhcp_events_sock = PathBuf::from(DEFAULT_DHCP_EVENTS_SOCK);
    let mut port_override: Option<u16> = None;

    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--config" if i + 1 < args.len() => {
                config_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--data-dir" if i + 1 < args.len() => {
                data_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--socket" if i + 1 < args.len() => {
                control_sock = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--dhcp-events-socket" if i + 1 < args.len() => {
                dhcp_events_sock = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--port" if i + 1 < args.len() => {
                port_override = args[i + 1].parse::<u16>().ok();
                i += 2;
            }
            "--migrate-adguard" => {
                let yaml_p = args
                    .get(i + 1)
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("/etc/adguardhome/AdGuardHome.yaml"));
                let legacy_leases = args
                    .get(i + 2)
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("/var/lib/adguardhome/data/leases.json"));
                let force = args.iter().any(|a| a == "--force");
                let out_dns = PathBuf::from(
                    std::env::var("NETBEE_DNS_CONFIG")
                        .unwrap_or_else(|_| DEFAULT_DNS_CONFIG_PATH.to_string()),
                );
                let out_dhcp = PathBuf::from(
                    std::env::var("NETBEE_DHCP_CONFIG")
                        .unwrap_or_else(|_| "/etc/netbee/dhcp.json".to_string()),
                );
                let out_leases = PathBuf::from(
                    std::env::var("NETBEE_DHCP_LEASES")
                        .unwrap_or_else(|_| "/var/lib/netbee-dhcp/leases.json".to_string()),
                );
                let marker = PathBuf::from(
                    std::env::var("NETBEE_MIGRATE_MARKER")
                        .unwrap_or_else(|_| "/etc/netbee/.aghome-migrated".to_string()),
                );
                match migrate::migrate_adguard_files(
                    &yaml_p,
                    &legacy_leases,
                    out_dns.as_path(),
                    out_dhcp.as_path(),
                    out_leases.as_path(),
                    marker.as_path(),
                    force,
                ) {
                    Ok(true) => println!("netbee-dnsd: migrated legacy AdGuardHome configuration"),
                    Ok(false) => println!("netbee-dnsd: already migrated (skipped)"),
                    Err(e) => {
                        eprintln!("netbee-dnsd: migration error: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            "--version" => {
                println!("netbee-dnsd {SUITE_VERSION}");
                return;
            }
            "--help" | "-h" => {
                println!(
                    "Usage: netbee-dnsd [--config PATH] [--data-dir PATH] [--socket PATH] [--dhcp-events-socket PATH] [--port N]"
                );
                return;
            }
            other => {
                eprintln!("netbee-dnsd: unknown argument '{other}'");
                std::process::exit(2);
            }
        }
    }

    unsafe {
        signal(SIGPIPE, SIG_IGN);
        signal(SIGINT, on_shutdown_signal as *const () as usize);
        signal(SIGTERM, on_shutdown_signal as *const () as usize);
    }

    let _ = fs::create_dir_all(&data_dir);
    let leases = Arc::new(LeaseDirectory::new());
    let runtime = Arc::new(DnsRuntime::new(
        config_path,
        data_dir,
        Arc::clone(&leases),
        port_override,
    ));

    if !runtime.config_path.exists() {
        let cfg = runtime.config.read().unwrap();
        if let Err(e) = cfg.save(&runtime.config_path) {
            eprintln!("netbee-dnsd: warning: failed initializing config file: {e}");
        }
    }

    let running = Arc::new(AtomicBool::new(true));
    let ctl_listener = match bind_control_socket(&control_sock) {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "netbee-dnsd: fatal: cannot bind control socket {}: {e}",
                control_sock.display()
            );
            std::process::exit(1);
        }
    };

    let watcher_running = Arc::clone(&running);
    std::thread::spawn(move || {
        while watcher_running.load(Ordering::Relaxed) {
            if SIGNAL_STOP.load(Ordering::Relaxed) {
                watcher_running.store(false, Ordering::Relaxed);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    });

    let dhcp_handle = spawn_dhcp_sync_thread(dhcp_events_sock, Arc::clone(&running), leases);
    let refresh_handle = spawn_filter_refresh_thread(Arc::clone(&runtime), Arc::clone(&running));
    let tls_handle = {
        let rt_c = Arc::clone(&runtime);
        let run_c = Arc::clone(&running);
        std::thread::spawn(move || run_tls_listeners(rt_c, run_c))
    };

    // Periodic 15-minute atomic stats flush (minimizing SD-card flash wear)
    let stats_flush_handle = {
        let rt_c = Arc::clone(&runtime);
        let run_c = Arc::clone(&running);
        std::thread::spawn(move || {
            let mut ticks = 0u32;
            while run_c.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_secs(1));
                ticks += 1;
                if ticks >= 900 {
                    ticks = 0;
                    rt_c.stats.flush_if_dirty();
                }
            }
        })
    };

    let ctl_rt = Arc::clone(&runtime);
    let ctl_run = Arc::clone(&running);
    let ctl_handle = std::thread::spawn(move || {
        serve_unix_http(
            ctl_listener,
            ctl_run,
            Arc::new(move |req: &HttpRequest| handle_control_request(req, &ctl_rt)),
        );
    });

    run_dns_listeners(Arc::clone(&runtime), Arc::clone(&running));

    running.store(false, Ordering::Relaxed);
    let _ = dhcp_handle.join();
    let _ = refresh_handle.join();
    let _ = tls_handle.join();
    let _ = stats_flush_handle.join();
    let _ = ctl_handle.join();
    // Guaranteed final flush on SIGTERM (e.g. before OTA reboot).
    runtime.stats.flush_if_dirty();
    let _ = fs::remove_file(&control_sock);
}

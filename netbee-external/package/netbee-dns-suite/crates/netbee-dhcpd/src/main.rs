// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! `netbee-dhcpd` — Independent, headless LAN DHCPv4 server daemon for NetBee OS.
//!
//! Architecture:
//! - Serves RFC 2131/2132 DHCPv4 on UDP `:67` isolated to the configured LAN
//!   interface via `SO_BINDTODEVICE`.
//! - Exposes root-only (`0600`) HTTP-over-Unix-Socket control API on
//!   `/run/netbee-dhcpd.sock` (zero TCP control ports).
//! - Streams live NDJSON lease events to `netbee-dnsd` over
//!   `/run/netbee-dhcp-events.sock` (`0600`) so `*.lan` A/PTR records and
//!   IP -> MAC per-client filtering stay synchronized in real time.

mod config;
mod control;
mod leases;
mod probe;
mod server;
mod wire;

use std::ffi::c_int;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use netbee_ipc::unix_http::{bind_control_socket, serve_unix_http};
use netbee_ipc::SUITE_VERSION;

use crate::config::{
    DEFAULT_CONFIG_PATH, DEFAULT_CONTROL_SOCK, DEFAULT_EVENTS_SOCK, DEFAULT_LEASES_PATH,
};
use crate::control::handle_control_request;
use crate::leases::{spawn_events_listener, DhcpRuntime, EventHub};
use crate::server::{run_dhcp_server, ServerPorts};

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
    let mut config_path = PathBuf::from(DEFAULT_CONFIG_PATH);
    let mut leases_path = PathBuf::from(DEFAULT_LEASES_PATH);
    let mut control_sock = PathBuf::from(DEFAULT_CONTROL_SOCK);
    let mut events_sock = PathBuf::from(DEFAULT_EVENTS_SOCK);
    let mut ports = ServerPorts::default();

    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--config" if i + 1 < args.len() => {
                config_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--leases" if i + 1 < args.len() => {
                leases_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--socket" if i + 1 < args.len() => {
                control_sock = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--events-socket" if i + 1 < args.len() => {
                events_sock = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--port" if i + 1 < args.len() => {
                if let Ok(p) = args[i + 1].parse::<u16>() {
                    ports.server_port = p;
                }
                i += 2;
            }
            "--version" => {
                println!("netbee-dhcpd {SUITE_VERSION}");
                return;
            }
            "--help" | "-h" => {
                println!(
                    "Usage: netbee-dhcpd [--config PATH] [--leases PATH] [--socket PATH] [--events-socket PATH] [--port N]"
                );
                return;
            }
            other => {
                eprintln!("netbee-dhcpd: unknown argument '{other}'");
                std::process::exit(2);
            }
        }
    }

    unsafe {
        // Ignore SIGPIPE so a disconnecting IPC subscriber never kills the DHCP server.
        signal(SIGPIPE, SIG_IGN);
        signal(SIGINT, on_shutdown_signal as *const () as usize);
        signal(SIGTERM, on_shutdown_signal as *const () as usize);
    }

    let runtime = DhcpRuntime::load(config_path, leases_path);
    // Ensure config file exists on disk at first boot with strict 0600 permissions.
    if !runtime.config_path.exists() {
        if let Err(e) = runtime.config.save(&runtime.config_path) {
            eprintln!("netbee-dhcpd: warning: could not initialize config file: {e}");
        }
    }

    let state = Arc::new(Mutex::new(runtime));
    let hub = Arc::new(EventHub::new());
    let running = Arc::new(AtomicBool::new(true));

    let ctl_listener = match bind_control_socket(&control_sock) {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "netbee-dhcpd: fatal: cannot bind control socket {}: {e}",
                control_sock.display()
            );
            std::process::exit(1);
        }
    };
    let ev_listener = match bind_control_socket(&events_sock) {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "netbee-dhcpd: fatal: cannot bind events socket {}: {e}",
                events_sock.display()
            );
            std::process::exit(1);
        }
    };

    // Bridge static signal flag into the Arc<AtomicBool> shared across worker threads.
    let watcher_running = Arc::clone(&running);
    std::thread::spawn(move || {
        while watcher_running.load(Ordering::Relaxed) {
            if SIGNAL_STOP.load(Ordering::Relaxed) {
                watcher_running.store(false, Ordering::Relaxed);
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    });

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
            Arc::new(move |req: &netbee_ipc::unix_http::HttpRequest| {
                handle_control_request(req, &ctl_state, &ctl_hub)
            }),
        );
    });

    run_dhcp_server(Arc::clone(&running), Arc::clone(&state), hub, ports);

    running.store(false, Ordering::Relaxed);
    let _ = ev_handle.join();
    let _ = ctl_handle.join();
    let _ = fs::remove_file(&control_sock);
    let _ = fs::remove_file(&events_sock);
}

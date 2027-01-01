// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)
//
// netbee-flowd — Zero-Crate Rust eBPF Smart QoS & Per-Device Flow Daemon
//
// Listens on /run/netbee-flowd.sock (0600, NDJSON) for commands from netbeed:
//   {"op":"snapshot"}
//   {"op":"set_config","dscp_enabled":true,"bulk_threshold_mb":250,"game_max_avg_pkt":420,"game_min_pps":12}
//   {"op":"set_device_policy","mac":"aa:bb:cc:dd:ee:ff","policy":"gaming"}
//   {"op":"clear_policies"}

#![cfg_attr(test, allow(dead_code, unused_imports))]

mod aggregator;
mod libbpf;
mod types;

use aggregator::{json_escape, monotonic_now_ns, serialize_snapshot, FullSnapshot, RateAggregator};
use libbpf::BpfEngine;
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use types::{parse_mac, profile_from_str, DeviceKey, DevicePolicy, EngineConfig, POLICY_AUTO};

const MAX_IPC_LINE_BYTES: u64 = 4096;
const FLOW_STATE_MAX_SCAN: usize = 16384;
/// Keep 1-second background eBPF map sampling warm while Hive is actively polling;
/// pause map scans when idle so netbee-flowd burns ~0% CPU with zero QoS impact.
const ACTIVE_VIEWER_WINDOW_NS: u64 = 15_000_000_000;
const STALE_SNAPSHOT_NS: u64 = 2_000_000_000;

static RUNNING: AtomicBool = AtomicBool::new(true);

extern "C" fn handle_signal(_sig: i32) {
    RUNNING.store(false, Ordering::SeqCst);
}

#[cfg(not(test))]
#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[cfg(not(test))]
const POLLIN: i16 = 0x0001;

#[cfg(not(test))]
extern "C" {
    fn signal(signum: i32, handler: extern "C" fn(i32)) -> usize;
    fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
}

#[cfg(not(test))]
fn poll_readable(fd: i32, timeout_ms: i32) -> bool {
    let mut pfd = PollFd {
        fd,
        events: POLLIN,
        revents: 0,
    };
    let rc = unsafe { poll(&mut pfd as *mut PollFd, 1, timeout_ms) };
    rc > 0 && (pfd.revents & POLLIN) != 0
}

const SIGINT: i32 = 2;
const SIGTERM: i32 = 15;

struct SharedState {
    config: EngineConfig,
    policies: HashMap<DeviceKey, DevicePolicy>,
    latest: FullSnapshot,
}

/// Minimal, allocation-light flat JSON field extractors (zero external crate dependency).
fn extract_json_string(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let idx = line.find(&needle)?;
    let rest = &line[idx + needle.len()..];
    let colon = rest.find(':')?;
    let val = rest[colon + 1..].trim_start();
    if !val.starts_with('"') {
        return None;
    }
    let mut out = String::new();
    let mut esc = false;
    for ch in val[1..].chars() {
        if esc {
            out.push(ch);
            esc = false;
            continue;
        }
        if ch == '\\' {
            esc = true;
            continue;
        }
        if ch == '"' {
            return Some(out);
        }
        out.push(ch);
    }
    None
}

fn extract_json_bool(line: &str, key: &str) -> Option<bool> {
    let needle = format!("\"{}\"", key);
    let idx = line.find(&needle)?;
    let rest = &line[idx + needle.len()..];
    let colon = rest.find(':')?;
    let val = rest[colon + 1..].trim_start();
    if val.starts_with("true") {
        Some(true)
    } else if val.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn extract_json_u64(line: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{}\"", key);
    let idx = line.find(&needle)?;
    let rest = &line[idx + needle.len()..];
    let colon = rest.find(':')?;
    let val = rest[colon + 1..].trim_start();
    let digits: String = val.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u64>().ok()
}

#[cfg(not(test))]
struct SamplerCtx {
    iface: String,
    engine: Arc<BpfEngine>,
    state: Arc<Mutex<SharedState>>,
    agg: Mutex<RateAggregator>,
    last_viewer_ns: AtomicU64,
    last_sample_ns: AtomicU64,
}

#[cfg(not(test))]
impl SamplerCtx {
    fn sample_now(&self) {
        let Ok(mut agg) = self.agg.lock() else {
            return;
        };
        let raw_devs = self.engine.read_device_stats();
        let raw_flows = self.engine.read_flows(FLOW_STATE_MAX_SCAN);
        let (cfg_snap, pol_snap) = match self.state.lock() {
            Ok(st) => (st.config, st.policies.clone()),
            Err(_) => return,
        };
        let mono_ns = monotonic_now_ns();
        let snap = agg.build_snapshot(
            &self.iface,
            self.engine.is_attached(),
            &cfg_snap,
            &pol_snap,
            &raw_devs,
            &raw_flows,
            Instant::now(),
            mono_ns,
        );
        if let Ok(mut st) = self.state.lock() {
            st.latest = snap;
        }
        self.last_sample_ns.store(mono_ns, Ordering::Release);
    }

    fn viewer_active(&self, now_ns: u64) -> bool {
        let last = self.last_viewer_ns.load(Ordering::Acquire);
        last != 0 && now_ns.saturating_sub(last) <= ACTIVE_VIEWER_WINDOW_NS
    }
}

#[cfg(not(test))]
fn handle_client(stream: UnixStream, ctx: &Arc<SamplerCtx>) {
    let engine = &ctx.engine;
    let state = &ctx.state;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let mut writer = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(stream.take(MAX_IPC_LINE_BYTES));
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    let trimmed = line.trim();
    let op = extract_json_string(trimmed, "op").unwrap_or_default();

    let resp = match op.as_str() {
        "snapshot" | "status" => {
            let now_ns = monotonic_now_ns();
            ctx.last_viewer_ns.store(now_ns, Ordering::Release);
            let last_s = ctx.last_sample_ns.load(Ordering::Acquire);
            if last_s == 0 || now_ns.saturating_sub(last_s) > STALE_SNAPSHOT_NS {
                ctx.sample_now();
            }
            match state.lock() {
                Ok(st) => serialize_snapshot(&st.latest),
                Err(_) => "{\"ok\":false,\"error\":\"state lock poisoned\"}".to_string(),
            }
        }
        "set_config" => match state.lock() {
            Ok(mut st) => {
                if let Some(en) = extract_json_bool(trimmed, "dscp_enabled") {
                    st.config.dscp_enabled = if en { 1 } else { 0 };
                }
                if let Some(mb) = extract_json_u64(trimmed, "bulk_threshold_mb") {
                    let clamped = mb.clamp(10, 10240);
                    st.config.bulk_threshold_bytes = clamped * 1024 * 1024;
                }
                if let Some(pkt) = extract_json_u64(trimmed, "game_max_avg_pkt") {
                    st.config.game_max_avg_pkt = pkt.clamp(128, 900) as u32;
                }
                if let Some(pps) = extract_json_u64(trimmed, "game_min_pps") {
                    st.config.game_min_pps = pps.clamp(4, 200) as u32;
                }
                let cfg = st.config;
                match engine.set_config(&cfg) {
                    Ok(()) => {
                        st.latest.dscp_enabled = cfg.dscp_enabled != 0;
                        st.latest.bulk_threshold_mb = cfg.bulk_threshold_bytes / (1024 * 1024);
                        st.latest.game_max_avg_pkt = cfg.game_max_avg_pkt;
                        st.latest.game_min_pps = cfg.game_min_pps;
                        "{\"ok\":true}".to_string()
                    }
                    Err(e) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                }
            }
            Err(_) => "{\"ok\":false,\"error\":\"state lock poisoned\"}".to_string(),
        },
        "set_device_policy" => {
            let mac_str = extract_json_string(trimmed, "mac").unwrap_or_default();
            let pol_str = extract_json_string(trimmed, "policy").unwrap_or_else(|| "auto".to_string());
            match (parse_mac(&mac_str), profile_from_str(&pol_str)) {
                (Some(mac), Some(profile)) => match state.lock() {
                    Ok(mut st) => {
                        let dk = DeviceKey::from_mac(mac);
                        let res = if profile == POLICY_AUTO {
                            engine.set_device_policy(&dk, None).map(|()| {
                                st.policies.remove(&dk);
                            })
                        } else {
                            let pol = DevicePolicy {
                                profile,
                                dscp_override: 0xFF,
                                pad: [0; 6],
                            };
                            engine.set_device_policy(&dk, Some(&pol)).map(|()| {
                                st.policies.insert(dk, pol);
                            })
                        };
                        match res {
                            Ok(()) => "{\"ok\":true}".to_string(),
                            Err(e) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                        }
                    }
                    Err(_) => "{\"ok\":false,\"error\":\"state lock poisoned\"}".to_string(),
                },
                _ => "{\"ok\":false,\"error\":\"invalid mac or policy\"}".to_string(),
            }
        }
        "clear_policies" => match state.lock() {
            Ok(mut st) => {
                let keys: Vec<DeviceKey> = st.policies.keys().copied().collect();
                for k in keys {
                    let _ = engine.set_device_policy(&k, None);
                }
                st.policies.clear();
                "{\"ok\":true}".to_string()
            }
            Err(_) => "{\"ok\":false,\"error\":\"state lock poisoned\"}".to_string(),
        },
        _ => "{\"ok\":false,\"error\":\"unknown op\"}".to_string(),
    };

    let _ = writer.write_all(resp.as_bytes());
    let _ = writer.write_all(b"\n");
    let _ = writer.flush();
}

#[cfg(not(test))]
fn main() -> ExitCode {
    let mut iface = "eth0".to_string();
    let mut bpf_path = "/usr/lib/netbee/flowd_tc.bpf.o".to_string();
    let mut sock_path = "/run/netbee-flowd.sock".to_string();

    let args: Vec<String> = env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--iface" if i + 1 < args.len() => {
                iface = args[i + 1].clone();
                i += 2;
            }
            "--bpf" if i + 1 < args.len() => {
                bpf_path = args[i + 1].clone();
                i += 2;
            }
            "--socket" if i + 1 < args.len() => {
                sock_path = args[i + 1].clone();
                i += 2;
            }
            _ => i += 1,
        }
    }

    unsafe {
        signal(SIGINT, handle_signal);
        signal(SIGTERM, handle_signal);
    }

    let engine = match BpfEngine::load_and_attach(&iface, &bpf_path) {
        Ok(e) => Arc::new(e),
        Err(err) => {
            eprintln!("netbee-flowd: failed to initialize eBPF on {}: {}", iface, err);
            return ExitCode::FAILURE;
        }
    };

    let _ = fs::remove_file(&sock_path);
    let listener = match UnixListener::bind(&sock_path) {
        Ok(l) => l,
        Err(err) => {
            eprintln!("netbee-flowd: failed to bind {}: {}", sock_path, err);
            // Returning ExitCode instead of process::exit(1) runs BpfEngine::drop() cleanly.
            return ExitCode::FAILURE;
        }
    };
    let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
    let _ = listener.set_nonblocking(true);

    let cfg = EngineConfig::default();
    let mut agg = RateAggregator::new();
    let init_snap = agg.build_snapshot(
        &iface,
        engine.is_attached(),
        &cfg,
        &HashMap::new(),
        &[],
        &[],
        Instant::now(),
        monotonic_now_ns(),
    );

    let shared = Arc::new(Mutex::new(SharedState {
        config: cfg,
        policies: HashMap::new(),
        latest: init_snap,
    }));

    let sampler_ctx = Arc::new(SamplerCtx {
        iface: iface.clone(),
        engine: Arc::clone(&engine),
        state: Arc::clone(&shared),
        agg: Mutex::new(agg),
        last_viewer_ns: AtomicU64::new(0),
        last_sample_ns: AtomicU64::new(0),
    });

    // On-demand 1-second eBPF map sampler: stays completely idle (0 BPF syscalls)
    // when no UI client has requested a snapshot in the last 15 seconds, while
    // keeping sub-millisecond cached reads whenever Hive is actively viewing flows.
    let poll_ctx = Arc::clone(&sampler_ctx);
    let sampler = thread::spawn(move || {
        while RUNNING.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_secs(1));
            if !RUNNING.load(Ordering::SeqCst) {
                break;
            }
            if poll_ctx.viewer_active(monotonic_now_ns()) {
                poll_ctx.sample_now();
            }
        }
    });

    let listener_fd = listener.as_raw_fd();
    while RUNNING.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                handle_client(stream, &sampler_ctx);
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                let _ = poll_readable(listener_fd, 500);
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    let _ = sampler.join();
    let _ = fs::remove_file(&sock_path);
    ExitCode::SUCCESS
}

#[cfg(test)]
fn main() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_command_parser_extracts_fields() {
        let cmd = r#"{"op":"set_config","dscp_enabled":true,"bulk_threshold_mb":250,"game_max_avg_pkt":420}"#;
        assert_eq!(extract_json_string(cmd, "op").as_deref(), Some("set_config"));
        assert_eq!(extract_json_bool(cmd, "dscp_enabled"), Some(true));
        assert_eq!(extract_json_u64(cmd, "bulk_threshold_mb"), Some(250));
        assert_eq!(extract_json_u64(cmd, "game_max_avg_pkt"), Some(420));

        let pol = r#"{"op":"set_device_policy","mac":"aa:bb:cc:11:22:33","policy":"gaming"}"#;
        assert_eq!(extract_json_string(pol, "mac").as_deref(), Some("aa:bb:cc:11:22:33"));
        assert_eq!(extract_json_string(pol, "policy").as_deref(), Some("gaming"));
    }
}

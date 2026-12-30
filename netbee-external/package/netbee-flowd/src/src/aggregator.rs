// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)
//
// 1-second rate aggregator, top-flow ranker, and zero-dependency JSON formatter
// for /run/netbee-flowd.sock snapshots.

use crate::types::{
    dscp_to_name, dscp_to_tin, profile_to_str, proto_to_str, reason_to_str, DeviceCounters,
    DeviceKey, DevicePolicy, EngineConfig, FlowKey, FlowMeta,
};
use std::collections::HashMap;
use std::time::Instant;

#[derive(Clone, Debug)]
pub struct DeviceSnapshot {
    pub mac: String,
    pub ip: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub active_flows: u32,
    /// Seconds since last LAN-originated ingress packet (`-1` if never observed on ingress).
    pub last_seen_sec: i64,
    pub policy: String,
    pub dominant_tin: String,
    pub tin_voice_bytes: u64,
    pub tin_video_bytes: u64,
    pub tin_be_bytes: u64,
    pub tin_bulk_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct FlowSnapshot {
    pub lan_ip: String,
    pub rem_ip: String,
    pub lan_port: u16,
    pub rem_port: u16,
    pub proto: String,
    pub lan_mac: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub pps: u32,
    pub avg_pkt_len: u16,
    pub dscp: u8,
    pub dscp_name: String,
    pub tin: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default)]
pub struct TinTotals {
    pub voice_bytes: u64,
    pub video_bytes: u64,
    pub best_effort_bytes: u64,
    pub bulk_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct FullSnapshot {
    pub iface: String,
    pub ebpf_attached: bool,
    pub dscp_enabled: bool,
    pub bulk_threshold_mb: u64,
    pub game_max_avg_pkt: u32,
    pub game_min_pps: u32,
    pub tins: TinTotals,
    pub devices: Vec<DeviceSnapshot>,
    pub flows: Vec<FlowSnapshot>,
}

struct PrevRate {
    rx_bytes: u64,
    tx_bytes: u64,
    at: Instant,
}

pub struct RateAggregator {
    prev_devices: HashMap<DeviceKey, PrevRate>,
    prev_flows: HashMap<FlowKey, PrevRate>,
}

/// Flows idle for more than 30 seconds are excluded from live snapshots and counts.
const FLOW_STALE_NS: u64 = 30_000_000_000;

#[cfg(unix)]
#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[cfg(unix)]
extern "C" {
    fn clock_gettime(clk_id: i32, tp: *mut Timespec) -> i32;
}

/// Returns `CLOCK_MONOTONIC` nanoseconds matching `bpf_ktime_get_ns()`.
pub fn monotonic_now_ns() -> u64 {
    #[cfg(unix)]
    unsafe {
        const CLOCK_MONOTONIC: i32 = 1;
        let mut ts = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if clock_gettime(CLOCK_MONOTONIC, &mut ts) == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0 {
            return (ts.tv_sec as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add(ts.tv_nsec as u64);
        }
    }
    0
}

impl RateAggregator {
    pub fn new() -> Self {
        Self {
            prev_devices: HashMap::new(),
            prev_flows: HashMap::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_snapshot(
        &mut self,
        iface: &str,
        ebpf_attached: bool,
        cfg: &EngineConfig,
        policies: &HashMap<DeviceKey, DevicePolicy>,
        raw_devices: &[(DeviceKey, DeviceCounters)],
        raw_flows: &[(FlowKey, FlowMeta)],
        now: Instant,
        now_mono_ns: u64,
    ) -> FullSnapshot {
        // Filter stale LRU entries (>30s idle), compute live rates without allocating
        // strings, rank top-100 flows by live throughput then total bytes, and allocate
        // FlowSnapshot strings only for the final top 100.
        let mut flows_per_mac: HashMap<[u8; 6], u32> = HashMap::new();
        let mut ranked: Vec<(usize, u64, u64, u64)> = Vec::with_capacity(raw_flows.len().min(512));
        let mut next_prev_flows: HashMap<FlowKey, PrevRate> = HashMap::with_capacity(raw_flows.len().min(2048));

        for (idx, (fk, fm)) in raw_flows.iter().enumerate() {
            if now_mono_ns > 0
                && fm.last_seen_ns > 0
                && now_mono_ns.saturating_sub(fm.last_seen_ns) > FLOW_STALE_NS
            {
                continue;
            }
            *flows_per_mac.entry(fm.lan_mac).or_insert(0) += 1;
            let (rx_bps, tx_bps) = compute_rate(self.prev_flows.get(fk), fm.rx_bytes, fm.tx_bytes, now);
            next_prev_flows.insert(
                *fk,
                PrevRate {
                    rx_bytes: fm.rx_bytes,
                    tx_bytes: fm.tx_bytes,
                    at: now,
                },
            );
            let total_bytes = fm.rx_bytes.saturating_add(fm.tx_bytes);
            ranked.push((idx, rx_bps, tx_bps, total_bytes));
        }
        self.prev_flows = next_prev_flows;

        // Sort raw tuples by live throughput desc, then total bytes desc, and keep top 100
        if ranked.len() > 100 {
            ranked.select_nth_unstable_by(99, |a, b| {
                let rate_b = b.1.saturating_add(b.2);
                let rate_a = a.1.saturating_add(a.2);
                rate_b.cmp(&rate_a).then_with(|| b.3.cmp(&a.3))
            });
            ranked.truncate(100);
        }
        ranked.sort_by(|a, b| {
            let rate_b = b.1.saturating_add(b.2);
            let rate_a = a.1.saturating_add(a.2);
            rate_b.cmp(&rate_a).then_with(|| b.3.cmp(&a.3))
        });

        let mut flow_snaps: Vec<FlowSnapshot> = Vec::with_capacity(ranked.len());
        for (idx, rx_bps, tx_bps, _) in ranked {
            let (fk, fm) = &raw_flows[idx];
            flow_snaps.push(FlowSnapshot {
                lan_ip: fk.lan_ip_string(),
                rem_ip: fk.rem_ip_string(),
                lan_port: fk.lan_port,
                rem_port: fk.rem_port,
                proto: proto_to_str(fk.proto).to_string(),
                lan_mac: DeviceKey::from_mac(fm.lan_mac).format_mac(),
                rx_bytes: fm.rx_bytes,
                tx_bytes: fm.tx_bytes,
                rx_bps,
                tx_bps,
                pps: fm.pps_est as u32,
                avg_pkt_len: fm.avg_pkt_len,
                dscp: fm.dscp,
                dscp_name: dscp_to_name(fm.dscp).to_string(),
                tin: dscp_to_tin(fm.dscp).to_string(),
                reason: reason_to_str(fm.reason).to_string(),
            });
        }

        let mut tins = TinTotals::default();
        let mut dev_snaps: Vec<DeviceSnapshot> = Vec::with_capacity(raw_devices.len());
        let mut next_prev_devs: HashMap<DeviceKey, PrevRate> = HashMap::with_capacity(raw_devices.len());

        for (dk, dc) in raw_devices {
            let (rx_bps, tx_bps) = compute_rate(self.prev_devices.get(dk), dc.rx_bytes, dc.tx_bytes, now);
            next_prev_devs.insert(
                *dk,
                PrevRate {
                    rx_bytes: dc.rx_bytes,
                    tx_bytes: dc.tx_bytes,
                    at: now,
                },
            );

            tins.voice_bytes = tins.voice_bytes.saturating_add(dc.tin_voice_bytes);
            tins.video_bytes = tins.video_bytes.saturating_add(dc.tin_video_bytes);
            tins.best_effort_bytes = tins.best_effort_bytes.saturating_add(dc.tin_be_bytes);
            tins.bulk_bytes = tins.bulk_bytes.saturating_add(dc.tin_bulk_bytes);

            let pol_str = policies
                .get(dk)
                .map(|p| profile_to_str(p.profile))
                .unwrap_or("auto");

            let last_seen_sec = if now_mono_ns > 0 && dc.last_seen_ns > 0 {
                (now_mono_ns.saturating_sub(dc.last_seen_ns) / 1_000_000_000) as i64
            } else {
                -1
            };

            dev_snaps.push(DeviceSnapshot {
                mac: dk.format_mac(),
                ip: dc.ipv4_string(),
                rx_bytes: dc.rx_bytes,
                tx_bytes: dc.tx_bytes,
                rx_packets: dc.rx_packets,
                tx_packets: dc.tx_packets,
                rx_bps,
                tx_bps,
                active_flows: *flows_per_mac.get(&dk.mac).unwrap_or(&0),
                last_seen_sec,
                policy: pol_str.to_string(),
                dominant_tin: dc.dominant_tin().to_string(),
                tin_voice_bytes: dc.tin_voice_bytes,
                tin_video_bytes: dc.tin_video_bytes,
                tin_be_bytes: dc.tin_be_bytes,
                tin_bulk_bytes: dc.tin_bulk_bytes,
            });
        }
        self.prev_devices = next_prev_devs;

        dev_snaps.sort_by(|a, b| {
            let rate_b = b.rx_bps.saturating_add(b.tx_bps);
            let rate_a = a.rx_bps.saturating_add(a.tx_bps);
            rate_b
                .cmp(&rate_a)
                .then_with(|| (b.rx_bytes + b.tx_bytes).cmp(&(a.rx_bytes + a.tx_bytes)))
        });

        FullSnapshot {
            iface: iface.to_string(),
            ebpf_attached,
            dscp_enabled: cfg.dscp_enabled != 0,
            bulk_threshold_mb: cfg.bulk_threshold_bytes / (1024 * 1024),
            game_max_avg_pkt: cfg.game_max_avg_pkt,
            game_min_pps: cfg.game_min_pps,
            tins,
            devices: dev_snaps,
            flows: flow_snaps,
        }
    }
}

fn compute_rate(prev: Option<&PrevRate>, rx_bytes: u64, tx_bytes: u64, now: Instant) -> (u64, u64) {
    let Some(p) = prev else {
        return (0, 0);
    };
    let dt_ms = now.saturating_duration_since(p.at).as_millis() as u64;
    if dt_ms < 50 {
        return (0, 0);
    }
    let drx = rx_bytes.saturating_sub(p.rx_bytes);
    let dtx = tx_bytes.saturating_sub(p.tx_bytes);
    let rx_bps = ((drx as u128) * 8000 / (dt_ms as u128)) as u64;
    let tx_bps = ((dtx as u128) * 8000 / (dt_ms as u128)) as u64;
    (rx_bps, tx_bps)
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

pub fn serialize_snapshot(s: &FullSnapshot) -> String {
    let mut out = String::with_capacity(2048);
    out.push_str("{\"ok\":true,\"iface\":\"");
    out.push_str(&json_escape(&s.iface));
    out.push_str("\",\"ebpf_attached\":");
    out.push_str(if s.ebpf_attached { "true" } else { "false" });
    out.push_str(",\"dscp_enabled\":");
    out.push_str(if s.dscp_enabled { "true" } else { "false" });
    out.push_str(&format!(
        ",\"bulk_threshold_mb\":{},\"game_max_avg_pkt\":{},\"game_min_pps\":{}",
        s.bulk_threshold_mb, s.game_max_avg_pkt, s.game_min_pps
    ));
    out.push_str(&format!(
        ",\"tins\":{{\"voice_bytes\":{},\"video_bytes\":{},\"best_effort_bytes\":{},\"bulk_bytes\":{}}}",
        s.tins.voice_bytes, s.tins.video_bytes, s.tins.best_effort_bytes, s.tins.bulk_bytes
    ));

    out.push_str(",\"devices\":[");
    for (i, d) in s.devices.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"mac\":\"{}\",\"ip\":\"{}\",\"rx_bytes\":{},\"tx_bytes\":{},\"rx_packets\":{},\"tx_packets\":{},\"rx_bps\":{},\"tx_bps\":{},\"active_flows\":{},\"last_seen_sec\":{},\"policy\":\"{}\",\"dominant_tin\":\"{}\",\"tin_voice_bytes\":{},\"tin_video_bytes\":{},\"tin_be_bytes\":{},\"tin_bulk_bytes\":{}}}",
            json_escape(&d.mac),
            json_escape(&d.ip),
            d.rx_bytes,
            d.tx_bytes,
            d.rx_packets,
            d.tx_packets,
            d.rx_bps,
            d.tx_bps,
            d.active_flows,
            d.last_seen_sec,
            json_escape(&d.policy),
            json_escape(&d.dominant_tin),
            d.tin_voice_bytes,
            d.tin_video_bytes,
            d.tin_be_bytes,
            d.tin_bulk_bytes
        ));
    }
    out.push_str("],\"flows\":[");
    for (i, f) in s.flows.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"lan_ip\":\"{}\",\"rem_ip\":\"{}\",\"lan_port\":{},\"rem_port\":{},\"proto\":\"{}\",\"lan_mac\":\"{}\",\"rx_bytes\":{},\"tx_bytes\":{},\"rx_bps\":{},\"tx_bps\":{},\"pps\":{},\"avg_pkt_len\":{},\"dscp\":{},\"dscp_name\":\"{}\",\"tin\":\"{}\",\"reason\":\"{}\"}}",
            json_escape(&f.lan_ip),
            json_escape(&f.rem_ip),
            f.lan_port,
            f.rem_port,
            json_escape(&f.proto),
            json_escape(&f.lan_mac),
            f.rx_bytes,
            f.tx_bytes,
            f.rx_bps,
            f.tx_bps,
            f.pps,
            f.avg_pkt_len,
            f.dscp,
            json_escape(&f.dscp_name),
            json_escape(&f.tin),
            json_escape(&f.reason)
        ));
    }
    out.push_str("]}");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::POLICY_GAMING;
    use std::time::Duration;

    #[test]
    fn computes_bps_and_serializes_clean_json() {
        let mut agg = RateAggregator::new();
        let dk = DeviceKey::from_mac([0x02, 0x00, 0x5e, 0x10, 0x00, 0x01]);
        let mut dc = DeviceCounters {
            rx_bytes: 1_000_000,
            tx_bytes: 500_000,
            tin_voice_bytes: 250_000,
            tin_be_bytes: 1_250_000,
            ipv4: u32::from_ne_bytes([192, 168, 10, 100]),
            ..DeviceCounters::default()
        };

        let mut policies = HashMap::new();
        policies.insert(
            dk,
            DevicePolicy {
                profile: POLICY_GAMING,
                dscp_override: 0xFF,
                pad: [0; 6],
            },
        );
        let cfg = EngineConfig {
            dscp_enabled: 1,
            ..EngineConfig::default()
        };

        let t0 = Instant::now();
        let s0 = agg.build_snapshot("eth0", true, &cfg, &policies, &[(dk, dc)], &[], t0, 0);
        assert_eq!(s0.devices[0].rx_bps, 0);

        // +1 MB download in 1 second = 8,000,000 bps (8 Mbps)
        dc.rx_bytes += 1_000_000;
        dc.tx_bytes += 250_000;
        dc.last_seen_ns = 90_000_000_000;
        let t1 = t0 + Duration::from_secs(1);
        let s1 = agg.build_snapshot("eth0", true, &cfg, &policies, &[(dk, dc)], &[], t1, 100_000_000_000);
        assert_eq!(s1.devices[0].rx_bps, 8_000_000);
        assert_eq!(s1.devices[0].tx_bps, 2_000_000);
        assert_eq!(s1.devices[0].last_seen_sec, 10);
        assert_eq!(s1.devices[0].policy, "gaming");
        assert_eq!(s1.devices[0].ip, "192.168.10.100");

        let json = serialize_snapshot(&s1);
        assert!(json.contains("\"ok\":true"));
        assert!(json.contains("\"rx_bps\":8000000"));
        assert!(json.contains("\"last_seen_sec\":10"));
        assert!(json.contains("\"policy\":\"gaming\""));
    }

    #[test]
    fn filters_stale_flows_and_ranks_top_100() {
        let mut agg = RateAggregator::new();
        let cfg = EngineConfig::default();
        let policies = HashMap::new();
        let now_ns: u64 = 100_000_000_000; // 100s monotonic

        let mut flows = Vec::new();
        // 1 stale flow (last seen 60s ago -> must be excluded)
        let stale_fk = FlowKey {
            family: 4,
            proto: 6,
            rem_port: 9999,
            ..FlowKey::default()
        };
        let stale_fm = FlowMeta {
            last_seen_ns: now_ns - 60_000_000_000,
            rx_bytes: 999_999_999,
            ..FlowMeta::default()
        };
        flows.push((stale_fk, stale_fm));

        // 120 active flows -> only top 100 by bytes returned
        for i in 1u16..=120 {
            let fk = FlowKey {
                family: 4,
                proto: 6,
                rem_port: 1000 + i,
                ..FlowKey::default()
            };
            let fm = FlowMeta {
                last_seen_ns: now_ns - 1_000_000_000,
                rx_bytes: (i as u64) * 1000,
                ..FlowMeta::default()
            };
            flows.push((fk, fm));
        }

        let snap = agg.build_snapshot("eth0", true, &cfg, &policies, &[], &flows, Instant::now(), now_ns);
        assert_eq!(snap.flows.len(), 100);
        assert_eq!(snap.flows[0].rem_port, 1120);
        assert!(snap.flows.iter().all(|f| f.rem_port != 9999), "stale flow leaked into snapshot");
    }
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)
//
// Shared #[repr(C)] ABI structures matching bpf/flowd_tc.bpf.c byte-for-byte.

use std::net::{Ipv4Addr, Ipv6Addr};

pub const POLICY_AUTO: u8 = 0;
pub const POLICY_GAMING: u8 = 1;
pub const POLICY_STREAMING: u8 = 2;
pub const POLICY_NORMAL: u8 = 3;
pub const POLICY_BULK: u8 = 4;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct DeviceKey {
    pub mac: [u8; 6],
    pub pad: [u8; 2],
}

impl DeviceKey {
    pub fn from_mac(mac: [u8; 6]) -> Self {
        Self { mac, pad: [0; 2] }
    }

    pub fn format_mac(&self) -> String {
        format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.mac[0], self.mac[1], self.mac[2], self.mac[3], self.mac[4], self.mac[5]
        )
    }
}

pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.trim().split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 {
            return None;
        }
        mac[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(mac)
}

pub fn profile_from_str(s: &str) -> Option<u8> {
    match s.trim().to_ascii_lowercase().as_str() {
        "auto" => Some(POLICY_AUTO),
        "gaming" => Some(POLICY_GAMING),
        "streaming" | "video" => Some(POLICY_STREAMING),
        "normal" | "besteffort" => Some(POLICY_NORMAL),
        "bulk" | "background" => Some(POLICY_BULK),
        _ => None,
    }
}

pub fn profile_to_str(p: u8) -> &'static str {
    match p {
        POLICY_GAMING => "gaming",
        POLICY_STREAMING => "streaming",
        POLICY_NORMAL => "normal",
        POLICY_BULK => "bulk",
        _ => "auto",
    }
}

pub fn dscp_to_name(dscp: u8) -> &'static str {
    match dscp {
        46 => "EF",
        40 => "CS5",
        34 => "AF41",
        8 => "CS1",
        0 => "CS0",
        _ => "DSCP",
    }
}

pub fn dscp_to_tin(dscp: u8) -> &'static str {
    if dscp == 46 || dscp == 40 || dscp >= 44 {
        "voice"
    } else if dscp == 34 || (24..44).contains(&dscp) {
        "video"
    } else if dscp == 8 {
        "bulk"
    } else {
        "best_effort"
    }
}

pub fn reason_to_str(reason: u8) -> &'static str {
    match reason {
        1 => "dns",
        2 => "ntp",
        3 => "interactive",
        4 => "gaming",
        5 => "video",
        6 => "bulk",
        7 => "policy",
        _ => "default",
    }
}

pub fn proto_to_str(proto: u8) -> &'static str {
    match proto {
        6 => "TCP",
        17 => "UDP",
        1 => "ICMP",
        58 => "ICMPv6",
        _ => "OTHER",
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DeviceCounters {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub tin_voice_bytes: u64,
    pub tin_video_bytes: u64,
    pub tin_be_bytes: u64,
    pub tin_bulk_bytes: u64,
    pub last_seen_ns: u64,
    pub ipv4: u32,
    pub active_dscp: u8,
    pub pad: [u8; 3],
}

impl DeviceCounters {
    pub fn accumulate(&mut self, other: &DeviceCounters) {
        self.rx_bytes = self.rx_bytes.saturating_add(other.rx_bytes);
        self.tx_bytes = self.tx_bytes.saturating_add(other.tx_bytes);
        self.rx_packets = self.rx_packets.saturating_add(other.rx_packets);
        self.tx_packets = self.tx_packets.saturating_add(other.tx_packets);
        self.tin_voice_bytes = self.tin_voice_bytes.saturating_add(other.tin_voice_bytes);
        self.tin_video_bytes = self.tin_video_bytes.saturating_add(other.tin_video_bytes);
        self.tin_be_bytes = self.tin_be_bytes.saturating_add(other.tin_be_bytes);
        self.tin_bulk_bytes = self.tin_bulk_bytes.saturating_add(other.tin_bulk_bytes);
        if other.last_seen_ns >= self.last_seen_ns {
            self.last_seen_ns = other.last_seen_ns;
            if other.ipv4 != 0 {
                self.ipv4 = other.ipv4;
            }
            if other.active_dscp != 0 || self.active_dscp == 0 {
                self.active_dscp = other.active_dscp;
            }
        }
    }

    pub fn ipv4_string(&self) -> String {
        if self.ipv4 == 0 {
            return String::new();
        }
        let b = self.ipv4.to_ne_bytes();
        Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string()
    }

    pub fn dominant_tin(&self) -> &'static str {
        let pairs = [
            ("voice", self.tin_voice_bytes),
            ("video", self.tin_video_bytes),
            ("bulk", self.tin_bulk_bytes),
            ("best_effort", self.tin_be_bytes),
        ];
        let mut best = ("best_effort", 0u64);
        for (name, v) in pairs {
            if v > best.1 {
                best = (name, v);
            }
        }
        best.0
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct FlowKey {
    pub lan_ip: [u8; 16],
    pub rem_ip: [u8; 16],
    pub lan_port: u16,
    pub rem_port: u16,
    pub proto: u8,
    pub family: u8,
    pub pad: [u8; 2],
}

impl FlowKey {
    pub fn lan_ip_string(&self) -> String {
        format_ip(self.family, &self.lan_ip)
    }

    pub fn rem_ip_string(&self) -> String {
        format_ip(self.family, &self.rem_ip)
    }
}

fn format_ip(family: u8, raw: &[u8; 16]) -> String {
    if family == 4 {
        Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]).to_string()
    } else if family == 6 {
        Ipv6Addr::from(*raw).to_string()
    } else {
        String::new()
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FlowMeta {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub last_seen_ns: u64,
    pub win_start_ns: u64,
    pub win_packets: u32,
    pub pps_est: u32,
    pub avg_pkt_len: u16,
    pub dscp: u8,
    pub reason: u8,
    pub lan_mac: [u8; 6],
    pub pad: [u8; 6],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DevicePolicy {
    pub profile: u8,
    pub dscp_override: u8,
    pub pad: [u8; 6],
}

impl Default for DevicePolicy {
    fn default() -> Self {
        Self {
            profile: POLICY_AUTO,
            dscp_override: 0xFF,
            pad: [0; 6],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EngineConfig {
    pub bulk_threshold_bytes: u64,
    pub dscp_enabled: u32,
    pub game_max_avg_pkt: u32,
    pub game_min_pps: u32,
    pub game_max_pps: u32,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            bulk_threshold_bytes: 250 * 1024 * 1024,
            dscp_enabled: 0,
            game_max_avg_pkt: 560,
            game_min_pps: 12,
            game_max_pps: 300,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    #[test]
    fn abi_struct_sizes_match_bpf_c() {
        assert_eq!(size_of::<DeviceKey>(), 8);
        assert_eq!(size_of::<DeviceCounters>(), 80);
        assert_eq!(size_of::<FlowKey>(), 40);
        assert_eq!(size_of::<FlowMeta>(), 72);
        assert_eq!(size_of::<DevicePolicy>(), 8);
        assert_eq!(size_of::<EngineConfig>(), 24);
    }

    #[test]
    fn mac_and_profile_parsing() {
        let mac = parse_mac("AA:BB:cc:11:22:33").expect("valid mac");
        assert_eq!(mac, [0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33]);
        assert_eq!(DeviceKey::from_mac(mac).format_mac(), "aa:bb:cc:11:22:33");
        assert!(parse_mac("not-a-mac").is_none());
        assert_eq!(profile_from_str("Gaming"), Some(POLICY_GAMING));
        assert_eq!(profile_from_str("bulk"), Some(POLICY_BULK));
        assert_eq!(profile_to_str(POLICY_STREAMING), "streaming");
    }
}

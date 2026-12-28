// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Configuration model, validation, persistence, and RFC 2132 custom option
//! parsing/encoding for `netbee-dhcpd` (`/etc/netbee/dhcp.json`).

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use netbee_ipc::atomic_io::write_atomic;
use netbee_ipc::json::{self, JsonValue};
use netbee_ipc::netutil::{
    derive_default_dhcp_range, ip_in_subnet, is_contiguous_netmask, is_valid_safe_string,
    parse_go_duration_secs, subnet_broadcast, subnet_network,
};

pub const DEFAULT_CONFIG_PATH: &str = "/etc/netbee/dhcp.json";
pub const DEFAULT_LEASES_PATH: &str = "/var/lib/netbee-dhcp/leases.json";
pub const DEFAULT_CONTROL_SOCK: &str = "/run/netbee-dhcpd.sock";
pub const DEFAULT_EVENTS_SOCK: &str = "/run/netbee-dhcp-events.sock";
pub const MAX_CUSTOM_OPTIONS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpV4Config {
    pub gateway_ip: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub range_start: Ipv4Addr,
    pub range_end: Ipv4Addr,
    pub lease_duration: u32,
    pub options: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpV6Config {
    pub range_start: String,
    pub lease_duration: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpConfig {
    pub enabled: bool,
    pub interface_name: String,
    pub local_domain_name: String,
    pub v4: DhcpV4Config,
    pub v6: DhcpV6Config,
}

impl Default for DhcpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interface_name: "eth0".to_string(),
            local_domain_name: "lan".to_string(),
            v4: DhcpV4Config {
                gateway_ip: Ipv4Addr::new(192, 168, 10, 1),
                subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
                range_start: Ipv4Addr::new(192, 168, 10, 100),
                range_end: Ipv4Addr::new(192, 168, 10, 200),
                lease_duration: 43_200,
                options: Vec::new(),
            },
            v6: DhcpV6Config {
                range_start: String::new(),
                lease_duration: 86_400,
            },
        }
    }
}

/// Parsed and wire-ready representation of a single custom DHCPv4 option line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompiledDhcpOption {
    /// Overrides or adds option `code` with raw RFC 2132 payload bytes.
    Set { code: u8, payload: Vec<u8> },
    /// Explicitly omits a server-default option (`<code 1-254> del`).
    Delete { code: u8 },
}

impl DhcpConfig {
    /// Builds a factory-default configuration for the given LAN interface and subnet.
    pub fn factory_defaults(
        interface_name: &str,
        gateway_ip: Ipv4Addr,
        subnet_mask: Ipv4Addr,
    ) -> Self {
        let (range_start, range_end) = derive_default_dhcp_range(gateway_ip, subnet_mask);
        Self {
            enabled: true,
            interface_name: if interface_name.trim().is_empty() {
                "eth0".to_string()
            } else {
                interface_name.trim().to_string()
            },
            local_domain_name: "lan".to_string(),
            v4: DhcpV4Config {
                gateway_ip,
                subnet_mask,
                range_start,
                range_end,
                lease_duration: 43_200,
                options: Vec::new(),
            },
            v6: DhcpV6Config {
                range_start: String::new(),
                lease_duration: 86_400,
            },
        }
    }

    pub fn load_or_default(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        match json::parse(&raw).ok().and_then(|v| Self::from_json(&v).ok()) {
            Some(cfg) => cfg,
            None => {
                eprintln!(
                    "netbee-dhcpd: warning: failed to parse {}, falling back to defaults",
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

    pub fn to_json(&self) -> JsonValue {
        let mut v4 = JsonValue::object();
        v4.insert("gateway_ip", self.v4.gateway_ip.to_string().into());
        v4.insert("subnet_mask", self.v4.subnet_mask.to_string().into());
        v4.insert("range_start", self.v4.range_start.to_string().into());
        v4.insert("range_end", self.v4.range_end.to_string().into());
        v4.insert("lease_duration", self.v4.lease_duration.into());
        v4.insert(
            "options",
            JsonValue::Array(
                self.v4
                    .options
                    .iter()
                    .map(|s| JsonValue::Str(s.clone()))
                    .collect(),
            ),
        );

        let mut v6 = JsonValue::object();
        v6.insert("range_start", self.v6.range_start.clone().into());
        v6.insert("lease_duration", self.v6.lease_duration.into());

        let mut root = JsonValue::object();
        root.insert("enabled", self.enabled.into());
        root.insert("interface_name", self.interface_name.clone().into());
        root.insert("local_domain_name", self.local_domain_name.clone().into());
        root.insert("v4", v4);
        root.insert("v6", v6);
        root
    }

    /// Parses a full or partial JSON config (compatible with Hive's `PUT /dhcp/config`
    /// payload where `local_domain_name` and `v4.options` may be omitted).
    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        Self::from_json_with_base(v, &Self::default())
    }

    pub fn from_json_with_base(v: &JsonValue, base: &Self) -> Result<Self, String> {
        let enabled = v.get_bool("enabled").unwrap_or(base.enabled);
        let interface_name = v
            .get_str("interface_name")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&base.interface_name)
            .to_string();
        let local_domain_name = v
            .get_str("local_domain_name")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&base.local_domain_name)
            .to_string();

        let mut v4 = base.v4.clone();
        if let Some(j4) = v.get("v4") {
            if let Some(s) = j4.get_str("gateway_ip").filter(|s| !s.trim().is_empty()) {
                v4.gateway_ip = s
                    .trim()
                    .parse::<Ipv4Addr>()
                    .map_err(|_| format!("invalid v4.gateway_ip '{s}'"))?;
            }
            if let Some(s) = j4.get_str("subnet_mask").filter(|s| !s.trim().is_empty()) {
                v4.subnet_mask = s
                    .trim()
                    .parse::<Ipv4Addr>()
                    .map_err(|_| format!("invalid v4.subnet_mask '{s}'"))?;
            }
            if let Some(s) = j4.get_str("range_start").filter(|s| !s.trim().is_empty()) {
                v4.range_start = s
                    .trim()
                    .parse::<Ipv4Addr>()
                    .map_err(|_| format!("invalid v4.range_start '{s}'"))?;
            }
            if let Some(s) = j4.get_str("range_end").filter(|s| !s.trim().is_empty()) {
                v4.range_end = s
                    .trim()
                    .parse::<Ipv4Addr>()
                    .map_err(|_| format!("invalid v4.range_end '{s}'"))?;
            }
            if let Some(d) = j4.get_u64("lease_duration") {
                v4.lease_duration = u32::try_from(d).unwrap_or(u32::MAX);
            }
            if let Some(opts) = j4.get_string_vec("options") {
                v4.options = validate_option_list(&opts)?;
            }
        }

        let mut v6 = base.v6.clone();
        if let Some(j6) = v.get("v6") {
            if let Some(s) = j6.get_str("range_start") {
                v6.range_start = s.trim().to_string();
            }
            if let Some(d) = j6.get_u64("lease_duration") {
                v6.lease_duration = u32::try_from(d).unwrap_or(86_400);
            }
        }

        let cfg = Self {
            enabled,
            interface_name,
            local_domain_name,
            v4,
            v6,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.interface_name.is_empty()
            || self.interface_name.len() > 15
            || !self
                .interface_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(format!("invalid interface_name '{}'", self.interface_name));
        }

        if self.local_domain_name.is_empty()
            || self.local_domain_name.len() > 63
            || !self
                .local_domain_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        {
            return Err(format!(
                "invalid local_domain_name '{}'",
                self.local_domain_name
            ));
        }

        if !is_contiguous_netmask(self.v4.subnet_mask) {
            return Err(format!(
                "v4.subnet_mask '{}' is not a valid contiguous IPv4 netmask",
                self.v4.subnet_mask
            ));
        }
        if self.v4.gateway_ip.is_unspecified() || self.v4.gateway_ip.is_broadcast() {
            return Err(format!("invalid v4.gateway_ip '{}'", self.v4.gateway_ip));
        }

        let net = subnet_network(self.v4.gateway_ip, self.v4.subnet_mask);
        let bcast = subnet_broadcast(self.v4.gateway_ip, self.v4.subnet_mask);
        if self.v4.gateway_ip == net || self.v4.gateway_ip == bcast {
            return Err("v4.gateway_ip cannot be network or broadcast address".to_string());
        }

        if !ip_in_subnet(self.v4.range_start, self.v4.gateway_ip, self.v4.subnet_mask) {
            return Err(format!(
                "v4.range_start '{}' is outside LAN subnet",
                self.v4.range_start
            ));
        }
        if !ip_in_subnet(self.v4.range_end, self.v4.gateway_ip, self.v4.subnet_mask) {
            return Err(format!(
                "v4.range_end '{}' is outside LAN subnet",
                self.v4.range_end
            ));
        }
        if u32::from(self.v4.range_start) > u32::from(self.v4.range_end) {
            return Err("v4.range_start must be <= v4.range_end".to_string());
        }
        if self.v4.range_start == net || self.v4.range_end == bcast {
            return Err("DHCP pool cannot include network or broadcast address".to_string());
        }
        if self.v4.range_start == self.v4.gateway_ip && self.v4.range_end == self.v4.gateway_ip {
            return Err("DHCP pool contains no usable host IP (overlaps gateway_ip)".to_string());
        }
        if self.v4.lease_duration < 60 {
            return Err("v4.lease_duration must be at least 60 seconds".to_string());
        }
        if !self.v6.range_start.is_empty() && self.v6.range_start.parse::<Ipv6Addr>().is_err() {
            return Err(format!("invalid v6.range_start '{}'", self.v6.range_start));
        }
        let _ = validate_option_list(&self.v4.options)?;
        Ok(())
    }

    pub fn compiled_options(&self) -> Vec<CompiledDhcpOption> {
        self.v4
            .options
            .iter()
            .filter_map(|line| compile_option_line(line).ok().map(|(_, compiled)| compiled))
            .collect()
    }
}

/// Validates and normalizes a list of up to 32 custom DHCPv4 option lines.
pub fn validate_option_list(raw_list: &[String]) -> Result<Vec<String>, String> {
    if raw_list.len() > MAX_CUSTOM_OPTIONS {
        return Err(format!(
            "at most {MAX_CUSTOM_OPTIONS} custom DHCPv4 options are supported"
        ));
    }
    let mut out = Vec::with_capacity(raw_list.len());
    for raw in raw_list {
        if raw.trim().is_empty() {
            continue;
        }
        let (norm, _) = compile_option_line(raw)?;
        out.push(norm);
    }
    Ok(out)
}

/// Validates, normalizes, and compiles one RFC 2132 DHCPv4 option line into
/// wire-ready bytes, maintaining strict parity with `netbeed`'s
/// `ValidateDHCPOptionLine` (`<code 1-254> <ip|ips|text|hex|bool|dur|u8|u16|del> [val]`).
pub fn compile_option_line(raw: &str) -> Result<(String, CompiledDhcpOption), String> {
    let line = raw.trim();
    if line.is_empty() || line.len() > 256 || !is_valid_safe_string(line) {
        return Err(format!(
            "invalid DHCP option '{raw}' (expected '<code 1-254> <type> <value>')"
        ));
    }
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 2 {
        return Err(format!(
            "invalid DHCP option '{raw}' (expected '<code 1-254> <type> <value>')"
        ));
    }
    let code_u16: u16 = fields[0]
        .parse()
        .map_err(|_| format!("DHCP option code must be between 1 and 254 (got '{}')", fields[0]))?;
    if !(1..=254).contains(&code_u16) {
        return Err(format!(
            "DHCP option code must be between 1 and 254 (got '{}')",
            fields[0]
        ));
    }
    let code = code_u16 as u8;
    let typ = fields[1].to_ascii_lowercase();

    if typ == "del" {
        if fields.len() != 2 {
            return Err(format!("DHCP option {code} del does not take a value"));
        }
        return Ok((format!("{code} del"), CompiledDhcpOption::Delete { code }));
    }

    if fields.len() < 3 {
        return Err(format!(
            "invalid DHCP option '{raw}' (missing value for {typ})"
        ));
    }

    // Preserve single spaces inside `text` option values while trimming outer whitespace.
    let val_joined = fields[2..].join(" ");
    let val = val_joined.trim();
    if val.is_empty() || !is_valid_safe_string(val) {
        return Err(format!("invalid DHCP option value for code {code}"));
    }

    match typ.as_str() {
        "ip" => {
            let ip: Ipv4Addr = val
                .parse()
                .map_err(|_| format!("DHCP option {code} ip value must be a valid IPv4 address"))?;
            Ok((
                format!("{code} ip {ip}"),
                CompiledDhcpOption::Set {
                    code,
                    payload: ip.octets().to_vec(),
                },
            ))
        }
        "ips" => {
            let parts: Vec<&str> = val.split(',').collect();
            if parts.is_empty() || parts.len() > 8 {
                return Err(format!(
                    "DHCP option {code} ips list must contain 1..8 IPv4 addresses"
                ));
            }
            let mut norm_ips = Vec::with_capacity(parts.len());
            let mut payload = Vec::with_capacity(parts.len() * 4);
            for item in parts {
                let t = item.trim();
                let ip: Ipv4Addr = t.parse().map_err(|_| {
                    format!("DHCP option {code} ips contains invalid IPv4 '{t}'")
                })?;
                norm_ips.push(ip.to_string());
                payload.extend_from_slice(&ip.octets());
            }
            Ok((
                format!("{code} ips {}", norm_ips.join(",")),
                CompiledDhcpOption::Set { code, payload },
            ))
        }
        "hex" => {
            let clean: String = val
                .chars()
                .filter(|c| !matches!(c, ':' | ' '))
                .collect::<String>()
                .to_ascii_lowercase();
            if clean.is_empty() || !clean.len().is_multiple_of(2) || clean.len() > 510 {
                return Err(format!(
                    "DHCP option {code} hex payload must have an even number of hex digits"
                ));
            }
            let mut payload = Vec::with_capacity(clean.len() / 2);
            for pair in clean.as_bytes().as_chunks::<2>().0 {
                let s = std::str::from_utf8(pair).unwrap_or("");
                let b = u8::from_str_radix(s, 16)
                    .map_err(|_| format!("DHCP option {code} hex payload is invalid"))?;
                payload.push(b);
            }
            Ok((
                format!("{code} hex {clean}"),
                CompiledDhcpOption::Set { code, payload },
            ))
        }
        "text" => {
            if val.len() > 128 || val.contains(['\n', '\r', '\0', '"']) {
                return Err(format!("DHCP option {code} text value is invalid"));
            }
            Ok((
                format!("{code} text {val}"),
                CompiledDhcpOption::Set {
                    code,
                    payload: val.as_bytes().to_vec(),
                },
            ))
        }
        "bool" => {
            let lv = val.to_ascii_lowercase();
            let bit = match lv.as_str() {
                "true" | "1" => 1u8,
                "false" | "0" => 0u8,
                _ => {
                    return Err(format!(
                        "DHCP option {code} bool value must be true or false"
                    ))
                }
            };
            Ok((
                format!("{code} bool {lv}"),
                CompiledDhcpOption::Set {
                    code,
                    payload: vec![bit],
                },
            ))
        }
        "dur" => {
            let secs = parse_go_duration_secs(val).ok_or_else(|| {
                format!("DHCP option {code} dur value must be a valid duration (e.g. 12h)")
            })?;
            Ok((
                format!("{code} dur {val}"),
                CompiledDhcpOption::Set {
                    code,
                    payload: secs.to_be_bytes().to_vec(),
                },
            ))
        }
        "u8" => {
            let n: u8 = val
                .parse()
                .map_err(|_| format!("DHCP option {code} u8 value must be 0..255"))?;
            Ok((
                format!("{code} u8 {n}"),
                CompiledDhcpOption::Set {
                    code,
                    payload: vec![n],
                },
            ))
        }
        "u16" => {
            let n: u16 = val
                .parse()
                .map_err(|_| format!("DHCP option {code} u16 value must be 0..65535"))?;
            Ok((
                format!("{code} u16 {n}"),
                CompiledDhcpOption::Set {
                    code,
                    payload: n.to_be_bytes().to_vec(),
                },
            ))
        }
        _ => Err(format!(
            "DHCP option {code} type must be ip, ips, text, hex, bool, dur, u8, u16, or del"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_all_nine_dhcp_option_types() {
        let cases = [
            ("6 ip 192.168.10.1", "6 ip 192.168.10.1", Some(vec![192, 168, 10, 1])),
            (
                "42 ips 1.1.1.1, 9.9.9.9",
                "42 ips 1.1.1.1,9.9.9.9",
                Some(vec![1, 1, 1, 1, 9, 9, 9, 9]),
            ),
            ("15 text home.lan", "15 text home.lan", Some(b"home.lan".to_vec())),
            ("43 hex 01:04:c0:a8", "43 hex 0104c0a8", Some(vec![1, 4, 0xc0, 0xa8])),
            ("19 bool true", "19 bool true", Some(vec![1])),
            ("51 dur 12h", "51 dur 12h", Some(43_200u32.to_be_bytes().to_vec())),
            ("23 u8 64", "23 u8 64", Some(vec![64])),
            ("26 u16 1500", "26 u16 1500", Some(1500u16.to_be_bytes().to_vec())),
            ("15 del", "15 del", None),
        ];

        for (raw, expected_norm, expected_bytes) in cases {
            let (norm, compiled) = compile_option_line(raw).unwrap();
            assert_eq!(norm, expected_norm);
            match (compiled, expected_bytes) {
                (CompiledDhcpOption::Set { payload, .. }, Some(exp)) => assert_eq!(payload, exp),
                (CompiledDhcpOption::Delete { code }, None) => assert_eq!(code, 15),
                other => panic!("unexpected result for {raw}: {other:?}"),
            }
        }
    }

    #[test]
    fn rejects_invalid_config_ranges_and_options() {
        assert!(compile_option_line("0 ip 1.1.1.1").is_err());
        assert!(compile_option_line("255 ip 1.1.1.1").is_err());
        assert!(compile_option_line("6 ip not-an-ip").is_err());
        assert!(compile_option_line("15 del extra").is_err());

        let mut cfg = DhcpConfig::default();
        cfg.v4.range_start = Ipv4Addr::new(10, 0, 0, 100);
        assert!(cfg.validate().is_err());
    }
}

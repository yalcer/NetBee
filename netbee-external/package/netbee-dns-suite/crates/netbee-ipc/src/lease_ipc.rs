// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Shared DHCP <-> DNS lease synchronization schema and NDJSON IPC wire codec.
//!
//! `netbee-dhcpd` streams these events over `/run/netbee-dhcp-events.sock`
//! (`root:root 0600`) so `netbee-dnsd` maintains real-time `*.lan` A/PTR records
//! and dynamic IP -> MAC identity mappings for per-client filtering policies.

use crate::json::{self, JsonValue};
use crate::netutil::{format_rfc3339_utc, parse_rfc3339_utc};

/// Dynamic DHCP lease entry (compatible with Hive `/api/v1/dhcp/status`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicLease {
    pub mac: String,
    pub ip: String,
    pub hostname: String,
    /// Expiration timestamp in UNIX seconds (UTC).
    pub expires_unix: u64,
    /// Optional DHCP Option 60 Vendor Class Identifier (e.g. `android-dhcp-14`, `MSFT 5.0`).
    pub vendor_class: String,
    /// Optional OS/device category hint inferred from DHCP Options 60/55/12 & MAC (`smartphone`, `tablet`, `laptop`, `tv`, `printer`, `server`, `iot`, or `""`).
    pub device_hint: String,
}

impl DynamicLease {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        obj.insert("mac", self.mac.clone().into());
        obj.insert("ip", self.ip.clone().into());
        obj.insert("hostname", self.hostname.clone().into());
        obj.insert("expires", format_rfc3339_utc(self.expires_unix).into());
        if !self.vendor_class.is_empty() {
            obj.insert("vendor_class", self.vendor_class.clone().into());
        }
        if !self.device_hint.is_empty() {
            obj.insert("device_hint", self.device_hint.clone().into());
        }
        obj
    }

    pub fn from_json(v: &JsonValue) -> Option<Self> {
        let mac = crate::netutil::normalize_mac(v.get_str("mac")?)?;
        let ip = v.get_str("ip")?.trim().to_string();
        if ip.is_empty() {
            return None;
        }
        let hostname = v.get_str("hostname").unwrap_or("").to_string();
        let expires_unix = if let Some(u) = v.get_u64("expires_unix") {
            u
        } else if let Some(s) = v.get_str("expires") {
            parse_rfc3339_utc(s).unwrap_or(0)
        } else {
            0
        };
        let vendor_class = v.get_str("vendor_class").unwrap_or("").to_string();
        let device_hint = v.get_str("device_hint").unwrap_or("").to_string();
        Some(Self {
            mac,
            ip,
            hostname,
            expires_unix,
            vendor_class,
            device_hint,
        })
    }
}

/// Static DHCP reservation entry (compatible with Hive `/api/v1/dhcp/status`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticLease {
    pub mac: String,
    pub ip: String,
    pub hostname: String,
}

impl StaticLease {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        obj.insert("mac", self.mac.clone().into());
        obj.insert("ip", self.ip.clone().into());
        obj.insert("hostname", self.hostname.clone().into());
        obj
    }

    pub fn from_json(v: &JsonValue) -> Option<Self> {
        let mac = crate::netutil::normalize_mac(v.get_str("mac")?)?;
        let ip = v.get_str("ip")?.trim().to_string();
        if ip.is_empty() {
            return None;
        }
        let hostname = v.get_str("hostname").unwrap_or("").to_string();
        Some(Self { mac, ip, hostname })
    }
}

/// NDJSON event frames published from `netbee-dhcpd` to `netbee-dnsd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseEvent {
    /// Complete state snapshot sent immediately on subscriber connect or reset.
    Snapshot {
        local_domain: String,
        leases: Vec<DynamicLease>,
        static_leases: Vec<StaticLease>,
    },
    /// Incremental lease creation or renewal (dynamic or static).
    Upsert {
        mac: String,
        ip: String,
        hostname: String,
        is_static: bool,
        expires_unix: u64,
    },
    /// Incremental lease release, expiry, or static lease deletion.
    Remove {
        mac: String,
        ip: String,
        is_static: bool,
    },
}

impl LeaseEvent {
    /// Encodes this event as a single NDJSON line (without trailing newline).
    pub fn to_json_line(&self) -> String {
        let mut obj = JsonValue::object();
        match self {
            LeaseEvent::Snapshot {
                local_domain,
                leases,
                static_leases,
            } => {
                obj.insert("type", "snapshot".into());
                obj.insert("local_domain", local_domain.clone().into());
                obj.insert(
                    "leases",
                    JsonValue::Array(leases.iter().map(DynamicLease::to_json).collect()),
                );
                obj.insert(
                    "static_leases",
                    JsonValue::Array(static_leases.iter().map(StaticLease::to_json).collect()),
                );
            }
            LeaseEvent::Upsert {
                mac,
                ip,
                hostname,
                is_static,
                expires_unix,
            } => {
                obj.insert("type", "upsert".into());
                obj.insert("mac", mac.clone().into());
                obj.insert("ip", ip.clone().into());
                obj.insert("hostname", hostname.clone().into());
                obj.insert("is_static", (*is_static).into());
                obj.insert("expires_unix", (*expires_unix).into());
            }
            LeaseEvent::Remove { mac, ip, is_static } => {
                obj.insert("type", "remove".into());
                obj.insert("mac", mac.clone().into());
                obj.insert("ip", ip.clone().into());
                obj.insert("is_static", (*is_static).into());
            }
        }
        obj.to_compact_string()
    }

    /// Decodes a single NDJSON line emitted by `netbee-dhcpd`.
    pub fn from_json_line(line: &str) -> Option<Self> {
        let v = json::parse(line.trim()).ok()?;
        match v.get_str("type")? {
            "snapshot" => {
                let local_domain = v.get_str("local_domain").unwrap_or("lan").to_string();
                let leases = v
                    .get_array("leases")
                    .map(|arr| arr.iter().filter_map(DynamicLease::from_json).collect())
                    .unwrap_or_default();
                let static_leases = v
                    .get_array("static_leases")
                    .map(|arr| arr.iter().filter_map(StaticLease::from_json).collect())
                    .unwrap_or_default();
                Some(LeaseEvent::Snapshot {
                    local_domain,
                    leases,
                    static_leases,
                })
            }
            "upsert" => {
                let mac = crate::netutil::normalize_mac(v.get_str("mac")?)?;
                let ip = v.get_str("ip")?.trim().to_string();
                if ip.is_empty() {
                    return None;
                }
                Some(LeaseEvent::Upsert {
                    mac,
                    ip,
                    hostname: v.get_str("hostname").unwrap_or("").to_string(),
                    is_static: v.get_bool("is_static").unwrap_or(false),
                    expires_unix: v.get_u64("expires_unix").unwrap_or(0),
                })
            }
            "remove" => Some(LeaseEvent::Remove {
                mac: crate::netutil::normalize_mac(v.get_str("mac")?)?,
                ip: v.get_str("ip").unwrap_or("").trim().to_string(),
                is_static: v.get_bool("is_static").unwrap_or(false),
            }),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_event_round_trip() {
        let ev = LeaseEvent::Snapshot {
            local_domain: "lan".to_string(),
            leases: vec![DynamicLease {
                mac: "aa:bb:cc:dd:ee:01".to_string(),
                ip: "192.168.10.105".to_string(),
                hostname: "workstation".to_string(),
                expires_unix: 1_798_500_000,
                vendor_class: String::new(),
                device_hint: String::new(),
            }],
            static_leases: vec![StaticLease {
                mac: "aa:bb:cc:dd:ee:02".to_string(),
                ip: "192.168.10.50".to_string(),
                hostname: "nas".to_string(),
            }],
        };
        let line = ev.to_json_line();
        let parsed = LeaseEvent::from_json_line(&line).unwrap();
        assert_eq!(ev, parsed);
    }
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Live lease synchronization client subscribing to `netbee-dhcpd`'s
//! `/run/netbee-dhcp-events.sock` NDJSON stream, with `/proc/net/arp` MAC
//! fallback.
//!
//! Enables instant `*.lan` forward/reverse DNS lookups and dynamic IP -> MAC
//! resolution for per-client AdBlock/Parental rules without sharing a process
//! with the DHCP server.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

const ARP_CACHE_TTL: Duration = Duration::from_secs(5);

use netbee_ipc::lease_ipc::{DynamicLease, LeaseEvent, StaticLease};
use netbee_ipc::netutil::normalize_mac;

#[derive(Debug, Clone)]
pub struct ClientIdentity {
    pub mac: String,
    pub hostname: String,
}

#[derive(Default)]
struct LeaseTable {
    local_domain: String,
    /// Lowercase hostname (both bare `nas` and FQDN `nas.lan`) -> IPv4.
    host_to_ip: HashMap<String, Ipv4Addr>,
    /// IPv4 -> `(bare_hostname, fqdn)`.
    ip_to_host: HashMap<Ipv4Addr, (String, String)>,
    /// IP -> canonical lowercase MAC (`aa:bb:cc:dd:ee:ff`).
    ip_to_mac: HashMap<IpAddr, String>,
    /// Stored dynamic leases by MAC for clean incremental updates.
    dynamic_by_mac: HashMap<String, DynamicLease>,
    /// Stored static leases by MAC (take precedence over dynamic leases).
    static_by_mac: HashMap<String, StaticLease>,
}

impl LeaseTable {
    fn rebuild_indexes(&mut self) {
        self.host_to_ip.clear();
        self.ip_to_host.clear();
        self.ip_to_mac.clear();
        let domain = if self.local_domain.is_empty() {
            "lan"
        } else {
            self.local_domain.as_str()
        };

        // Insert dynamic leases first, then static leases so reservations win on conflicts.
        for l in self.dynamic_by_mac.values() {
            if let Ok(ip) = l.ip.parse::<Ipv4Addr>() {
                self.ip_to_mac.insert(IpAddr::V4(ip), l.mac.clone());
                if !l.hostname.is_empty() {
                    let bare = l.hostname.to_ascii_lowercase();
                    let fqdn = format!("{bare}.{domain}");
                    self.host_to_ip.insert(bare.clone(), ip);
                    self.host_to_ip.insert(fqdn.clone(), ip);
                    self.ip_to_host.insert(ip, (l.hostname.clone(), fqdn));
                }
            }
        }
        for s in self.static_by_mac.values() {
            if let Ok(ip) = s.ip.parse::<Ipv4Addr>() {
                self.ip_to_mac.insert(IpAddr::V4(ip), s.mac.clone());
                if !s.hostname.is_empty() {
                    let bare = s.hostname.to_ascii_lowercase();
                    let fqdn = format!("{bare}.{domain}");
                    self.host_to_ip.insert(bare.clone(), ip);
                    self.host_to_ip.insert(fqdn.clone(), ip);
                    self.ip_to_host.insert(ip, (s.hostname.clone(), fqdn));
                }
            }
        }
    }
}

struct ArpCache {
    fetched_at: Option<Instant>,
    entries: HashMap<Ipv4Addr, String>,
}

pub struct LeaseDirectory {
    inner: RwLock<LeaseTable>,
    arp_cache: Mutex<ArpCache>,
}

impl LeaseDirectory {
    pub fn new() -> Self {
        let t = LeaseTable {
            local_domain: "lan".to_string(),
            ..LeaseTable::default()
        };
        Self {
            inner: RwLock::new(t),
            arp_cache: Mutex::new(ArpCache {
                fetched_at: None,
                entries: HashMap::new(),
            }),
        }
    }

    pub fn apply_event(&self, ev: LeaseEvent) {
        let mut table = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match ev {
            LeaseEvent::Snapshot {
                local_domain,
                leases,
                static_leases,
            } => {
                table.local_domain = if local_domain.is_empty() {
                    "lan".to_string()
                } else {
                    local_domain.to_ascii_lowercase()
                };
                table.dynamic_by_mac.clear();
                table.static_by_mac.clear();
                for l in leases {
                    table.dynamic_by_mac.insert(l.mac.clone(), l);
                }
                for s in static_leases {
                    table.static_by_mac.insert(s.mac.clone(), s);
                }
                table.rebuild_indexes();
            }
            LeaseEvent::Upsert {
                mac,
                ip,
                hostname,
                is_static,
                expires_unix,
            } => {
                if is_static {
                    table
                        .static_by_mac
                        .insert(mac.clone(), StaticLease { mac, ip, hostname });
                } else {
                    table.dynamic_by_mac.insert(
                        mac.clone(),
                        DynamicLease {
                            mac,
                            ip,
                            hostname,
                            expires_unix,
                            vendor_class: String::new(),
                            device_hint: String::new(),
                        },
                    );
                }
                table.rebuild_indexes();
            }
            LeaseEvent::Remove { mac, is_static, .. } => {
                if is_static {
                    table.static_by_mac.remove(&mac);
                } else {
                    table.dynamic_by_mac.remove(&mac);
                }
                table.rebuild_indexes();
            }
        }
    }

    /// Resolves a local LAN hostname (`laptop.lan` or bare `laptop`) from live DHCP leases.
    pub fn lookup_host(&self, qname_lower: &str) -> Option<Ipv4Addr> {
        let table = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        table.host_to_ip.get(qname_lower.trim_end_matches('.')).copied()
    }

    /// Resolves an IPv4 address back to its local FQDN (`laptop.lan`) for PTR queries.
    pub fn lookup_ptr(&self, ip: Ipv4Addr) -> Option<String> {
        let table = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        table.ip_to_host.get(&ip).map(|(_, fqdn)| fqdn.clone())
    }

    /// Resolves a client IP to its known MAC address and hostname (checking
    /// live DHCP leases first, then falling back to Linux `/proc/net/arp`).
    pub fn resolve_client_identity(&self, ip: IpAddr) -> ClientIdentity {
        let (mac, hostname) = {
            let table = self
                .inner
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mac = table.ip_to_mac.get(&ip).cloned().unwrap_or_default();
            let hostname = match ip {
                IpAddr::V4(v4) => table
                    .ip_to_host
                    .get(&v4)
                    .map(|(bare, _)| bare.clone())
                    .unwrap_or_default(),
                IpAddr::V6(_) => String::new(),
            };
            (mac, hostname)
        };

        let final_mac = if mac.is_empty() && !ip.is_loopback() {
            match ip {
                IpAddr::V4(v4) => self.lookup_arp_mac_cached(v4).unwrap_or_default(),
                IpAddr::V6(_) => String::new(),
            }
        } else {
            mac
        };

        ClientIdentity {
            mac: final_mac,
            hostname,
        }
    }

    /// Returns all known DHCP-discovered clients (including MAC-only devices
    /// that omitted DHCP Option 12 hostname) for `/control/clients` `auto_clients[]`.
    pub fn auto_clients(&self) -> Vec<(String, String, String)> {
        let table = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut out = Vec::with_capacity(table.ip_to_mac.len());
        for (ip, mac) in &table.ip_to_mac {
            let bare = match ip {
                IpAddr::V4(v4) => table
                    .ip_to_host
                    .get(v4)
                    .map(|(b, _)| b.clone())
                    .unwrap_or_default(),
                IpAddr::V6(_) => String::new(),
            };
            out.push((ip.to_string(), bare, mac.clone()));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    fn lookup_arp_mac_cached(&self, ip: Ipv4Addr) -> Option<String> {
        let mut cache = self
            .arp_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let expired = cache
            .fetched_at
            .is_none_or(|t| t.elapsed() >= ARP_CACHE_TTL);
        if expired {
            cache.entries.clear();
            if let Ok(content) = fs::read_to_string("/proc/net/arp") {
                for line in content.lines().skip(1) {
                    let cols: Vec<&str> = line.split_whitespace().collect();
                    if cols.len() >= 4 && cols[3] != "00:00:00:00:00:00" {
                        if let (Ok(v4), Some(mac)) =
                            (cols[0].parse::<Ipv4Addr>(), normalize_mac(cols[3]))
                        {
                            cache.entries.insert(v4, mac);
                        }
                    }
                }
            }
            cache.fetched_at = Some(Instant::now());
        }
        cache.entries.get(&ip).cloned()
    }
}

/// Spawns a fault-tolerant background thread that keeps `dir` synchronized with
/// `netbee-dhcpd`. If `netbee-dhcpd` restarts, the last-known table stays intact
/// until reconnection succeeds and delivers a fresh `Snapshot`.
pub fn spawn_dhcp_sync_thread(
    events_sock: PathBuf,
    running: Arc<AtomicBool>,
    dir: Arc<LeaseDirectory>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        while running.load(Ordering::Relaxed) {
            match UnixStream::connect(&events_sock) {
                Ok(stream) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    while running.load(Ordering::Relaxed) {
                        line.clear();
                        match reader.read_line(&mut line) {
                            Ok(0) => break, // EOF: netbee-dhcpd restarted
                            Ok(_) => {
                                if let Some(ev) = LeaseEvent::from_json_line(&line) {
                                    dir.apply_event(ev);
                                }
                            }
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                                ) =>
                            {
                                continue;
                            }
                            Err(_) => break,
                        }
                    }
                }
                Err(_) => {
                    // Wait 1s before retry; wake early on shutdown.
                    for _ in 0..10 {
                        if !running.load(Ordering::Relaxed) {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syncs_local_lan_a_ptr_and_mac_identity() {
        let dir = LeaseDirectory::new();
        dir.apply_event(LeaseEvent::Snapshot {
            local_domain: "lan".to_string(),
            leases: vec![DynamicLease {
                mac: "aa:bb:cc:dd:ee:01".to_string(),
                ip: "192.168.10.105".to_string(),
                hostname: "Gaming-PC".to_string(),
                expires_unix: 9_999_999_999,
                vendor_class: String::new(),
                device_hint: String::new(),
            }],
            static_leases: vec![StaticLease {
                mac: "aa:bb:cc:dd:ee:02".to_string(),
                ip: "192.168.10.50".to_string(),
                hostname: "nas".to_string(),
            }],
        });

        assert_eq!(
            dir.lookup_host("gaming-pc.lan"),
            Some(Ipv4Addr::new(192, 168, 10, 105))
        );
        assert_eq!(dir.lookup_host("nas"), Some(Ipv4Addr::new(192, 168, 10, 50)));
        assert_eq!(
            dir.lookup_ptr(Ipv4Addr::new(192, 168, 10, 50)).as_deref(),
            Some("nas.lan")
        );
        let id = dir.resolve_client_identity(IpAddr::V4(Ipv4Addr::new(192, 168, 10, 105)));
        assert_eq!(id.mac, "aa:bb:cc:dd:ee:01");
        assert_eq!(id.hostname, "Gaming-PC");
    }
}

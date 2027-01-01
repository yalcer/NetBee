// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Thread-safe DHCP lease table, deterministic pool allocator, static
//! reservations, atomic disk persistence, and live NDJSON event hub for
//! `netbee-dnsd`.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use netbee_ipc::atomic_io::write_atomic;
use netbee_ipc::json::{self, JsonValue};
use netbee_ipc::lease_ipc::{DynamicLease, LeaseEvent, StaticLease};
use netbee_ipc::netutil::{
    format_mac, ip_in_subnet, is_valid_client_mac, normalize_mac, now_unix_secs, parse_mac,
    sanitize_hostname, subnet_broadcast, subnet_network,
};

use crate::config::DhcpConfig;

/// Quarantines a `DHCPDECLINE`d IPv4 address for 10 minutes to avoid conflict loops.
const DECLINE_QUARANTINE_SECS: u64 = 600;
/// Validity window during which a `DHCPOFFER` recipient may follow up with `DHCPDECLINE`.
const PENDING_OFFER_TTL_SECS: u64 = 60;
/// Upper bounds on transient offer/quarantine tracking tables to prevent memory churn.
const MAX_PENDING_OFFERS: usize = 256;
const MAX_DECLINED_IPS: usize = 256;
/// Upper bound on remembered per-MAC DHCP client identities (hostname + OS fingerprint)
/// so clients that omit Option 12/60/55 on renewals keep their names and device types.
const MAX_KNOWN_CLIENTS: usize = 512;
/// Threshold separating battery-less RPi 5 cold-boot epoch (`1970`) from valid NTP wall time.
const MIN_SANE_UNIX_SECS: u64 = 1_700_000_000;

#[derive(Debug, Clone, Default)]
struct ClientIdentity {
    hostname: String,
    vendor_class: String,
    device_hint: String,
}

/// Acquires the runtime mutex without panicking even if a previous holder poisoned it.
pub fn lock_runtime(state: &Mutex<DhcpRuntime>) -> std::sync::MutexGuard<'_, DhcpRuntime> {
    state.lock().unwrap_or_else(|e| e.into_inner())
}

enum HubCommand {
    AddSubscriber(UnixStream, String),
    Broadcast(String),
}

/// Broadcasts live NDJSON `LeaseEvent` lines to connected subscribers (`netbee-dnsd`)
/// over a bounded non-blocking channel so slow/stalled readers never block UDP `:67`.
pub struct EventHub {
    tx: mpsc::SyncSender<HubCommand>,
}

impl Default for EventHub {
    fn default() -> Self {
        Self::new()
    }
}

impl EventHub {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::sync_channel::<HubCommand>(128);
        let _ = std::thread::Builder::new()
            .name("dhcp-events-hub".to_string())
            .stack_size(256 * 1024)
            .spawn(move || {
                let mut subs: Vec<UnixStream> = Vec::new();
                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        HubCommand::AddSubscriber(mut stream, snapshot_line) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                            if stream.write_all(snapshot_line.as_bytes()).is_ok()
                                && stream.flush().is_ok()
                                && subs.len() < 16
                            {
                                subs.push(stream);
                            }
                        }
                        HubCommand::Broadcast(payload) => {
                            if subs.is_empty() {
                                continue;
                            }
                            let bytes = payload.as_bytes();
                            subs.retain_mut(|stream| {
                                stream.write_all(bytes).is_ok() && stream.flush().is_ok()
                            });
                        }
                    }
                }
            });
        Self { tx }
    }

    pub fn add_subscriber(&self, stream: UnixStream, initial_snapshot: &LeaseEvent) {
        let line = format!("{}\n", initial_snapshot.to_json_line());
        let _ = self.tx.try_send(HubCommand::AddSubscriber(stream, line));
    }

    pub fn broadcast(&self, event: &LeaseEvent) {
        let payload = format!("{}\n", event.to_json_line());
        let _ = self.tx.try_send(HubCommand::Broadcast(payload));
    }
}

/// Spawns the `/run/netbee-dhcp-events.sock` accept thread that atomically
/// snapshots the lease table and queues subscriber registration under the same
/// lock so no lease mutation can slip between snapshot creation and subscription.
pub fn spawn_events_listener(
    listener: UnixListener,
    running: Arc<AtomicBool>,
    state: Arc<Mutex<DhcpRuntime>>,
    hub: Arc<EventHub>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        use std::os::fd::AsRawFd;
        let listener_fd = listener.as_raw_fd();
        while running.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let guard = lock_runtime(&state);
                    let snapshot = guard.snapshot_event();
                    hub.add_subscriber(stream, &snapshot);
                    drop(guard);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    let _ = netbee_ipc::netutil::poll_readable(listener_fd, 500);
                }
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    })
}

/// Complete mutable runtime state of `netbee-dhcpd`, guarded by a single mutex.
pub struct DhcpRuntime {
    pub config: DhcpConfig,
    pub config_path: PathBuf,
    pub leases_path: PathBuf,
    /// Dynamic leases keyed by canonical lowercase MAC (`aa:bb:cc:dd:ee:ff`).
    dynamic: HashMap<String, DynamicLease>,
    /// Static reservations keyed by canonical lowercase MAC.
    statics: HashMap<String, StaticLease>,
    /// Recently `DHCPDECLINE`d IPs keyed by IPv4 -> quarantine expiry unix timestamp.
    declined: HashMap<Ipv4Addr, u64>,
    /// Recently offered IPs keyed by IPv4 -> (recipient MAC, expiry unix timestamp)
    /// used to verify `DHCPDECLINE` ownership per RFC 2131 §4.3.3.
    pending_offers: HashMap<Ipv4Addr, (String, u64)>,
    /// Last non-empty hostname/vendor/hint observed per MAC so renewals omitting
    /// Option 12/81/60/55 never revert a device to unnamed ("LAN Device").
    known_clients: HashMap<String, ClientIdentity>,
    /// Last observed `now_unix_secs()` used to rebase 1970-epoch cold-boot leases when NTP steps.
    last_clock_secs: u64,
    /// True whenever in-memory leases differ from on-disk `leases.json`.
    pub dirty: bool,
    /// Incremented whenever interface/subnet/enabled changes so the UDP server rebinds live.
    pub reload_gen: u64,
}

impl DhcpRuntime {
    pub fn load(config_path: PathBuf, leases_path: PathBuf) -> Self {
        let config = DhcpConfig::load_or_default(&config_path);
        let mut rt = Self {
            config,
            config_path,
            leases_path: leases_path.clone(),
            dynamic: HashMap::new(),
            statics: HashMap::new(),
            declined: HashMap::new(),
            pending_offers: HashMap::new(),
            known_clients: HashMap::new(),
            last_clock_secs: now_unix_secs(),
            dirty: false,
            reload_gen: 1,
        };
        rt.load_leases_file(&leases_path);
        rt
    }

    /// Rebases in-memory pre-NTP (`1970`-epoch) lease expirations forward when `chronyd`
    /// steps the Raspberry Pi 5 system clock to real wall-clock time, preventing sudden
    /// mass lease expiration and duplicate IP assignment after cold boot.
    pub fn sync_clock(&mut self, now: u64) {
        if self.last_clock_secs < MIN_SANE_UNIX_SECS && now >= MIN_SANE_UNIX_SECS {
            let delta = now - self.last_clock_secs;
            for lease in self.dynamic.values_mut() {
                if lease.expires_unix < MIN_SANE_UNIX_SECS {
                    lease.expires_unix = lease.expires_unix.saturating_add(delta);
                    self.dirty = true;
                }
            }
            for exp in self.declined.values_mut() {
                if *exp < MIN_SANE_UNIX_SECS {
                    *exp = exp.saturating_add(delta);
                }
            }
            for (_, exp) in self.pending_offers.values_mut() {
                if *exp < MIN_SANE_UNIX_SECS {
                    *exp = exp.saturating_add(delta);
                }
            }
        }
        self.last_clock_secs = now;
    }

    fn remember_identity(
        &mut self,
        mac: &str,
        hostname: &str,
        vendor_class: &str,
        device_hint: &str,
    ) -> ClientIdentity {
        let clean_host = sanitize_hostname(hostname);
        let clean_vc = vendor_class.trim().to_string();
        let clean_hint = device_hint.trim().to_string();
        if !self.known_clients.contains_key(mac) && self.known_clients.len() >= MAX_KNOWN_CLIENTS {
            // Evict entries that no longer have an active or static lease first.
            let active_macs: std::collections::HashSet<String> = self
                .dynamic
                .keys()
                .chain(self.statics.keys())
                .cloned()
                .collect();
            self.known_clients.retain(|k, _| active_macs.contains(k));
        }
        let entry = self.known_clients.entry(mac.to_string()).or_default();
        if !clean_host.is_empty() {
            entry.hostname = clean_host;
        }
        if !clean_vc.is_empty() {
            entry.vendor_class = clean_vc;
        }
        if !clean_hint.is_empty() {
            entry.device_hint = clean_hint;
        }
        entry.clone()
    }

    fn record_pending_offer(&mut self, ip: Ipv4Addr, mac: String, now: u64) {
        if self.pending_offers.len() >= MAX_PENDING_OFFERS {
            self.pending_offers.retain(|_, (_, exp)| *exp > now);
        }
        if self.pending_offers.len() < MAX_PENDING_OFFERS {
            self.pending_offers
                .insert(ip, (mac, now.saturating_add(PENDING_OFFER_TTL_SECS)));
        }
    }

    /// Drops dynamic leases that no longer belong to the active LAN subnet (e.g. after LAN IP change).
    pub fn prune_out_of_subnet_dynamic(&mut self) -> bool {
        let gw = self.config.v4.gateway_ip;
        let mask = self.config.v4.subnet_mask;
        let net = subnet_network(gw, mask);
        let bcast = subnet_broadcast(gw, mask);
        let before = self.dynamic.len();
        self.dynamic.retain(|_, l| {
            l.ip.parse::<Ipv4Addr>()
                .is_ok_and(|ip| ip_in_subnet(ip, gw, mask) && ip != gw && ip != net && ip != bcast)
        });
        let changed = self.dynamic.len() != before;
        if changed {
            self.dirty = true;
        }
        changed
    }

    fn load_leases_file(&mut self, path: &Path) {
        let Ok(raw) = fs::read_to_string(path) else {
            return;
        };
        let Ok(root) = json::parse(&raw) else {
            return;
        };
        let now = now_unix_secs();
        let mut pruned_expired = false;

        // Load dynamic leases from `leases` (also tolerating inline `"static": true` entries)
        // and reserved bindings from `static_leases`.
        if let Some(arr) = root.get_array("leases") {
            for item in arr {
                let is_legacy_static = item.get_bool("static").unwrap_or(false)
                    || item.get_str("expires").is_some_and(|e| e.starts_with("1970-01-01"));
                if is_legacy_static {
                    if let Some(sl) = StaticLease::from_json(item) {
                        if let Some(mac) = normalize_mac(&sl.mac) {
                            self.statics.insert(
                                mac.clone(),
                                StaticLease {
                                    mac,
                                    ip: sl.ip,
                                    hostname: sanitize_hostname(&sl.hostname),
                                },
                            );
                        }
                    }
                } else if let Some(dl) = DynamicLease::from_json(item) {
                    if dl.expires_unix > now {
                        if let Some(mac) = normalize_mac(&dl.mac) {
                            let host = sanitize_hostname(&dl.hostname);
                            self.remember_identity(&mac, &host, &dl.vendor_class, &dl.device_hint);
                            self.dynamic.insert(
                                mac.clone(),
                                DynamicLease {
                                    mac,
                                    ip: dl.ip,
                                    hostname: host,
                                    expires_unix: dl.expires_unix,
                                    vendor_class: dl.vendor_class,
                                    device_hint: dl.device_hint,
                                },
                            );
                        }
                    } else {
                        pruned_expired = true;
                    }
                }
            }
        }

        if let Some(arr) = root.get_array("static_leases") {
            for item in arr {
                if let Some(sl) = StaticLease::from_json(item) {
                    if let Some(mac) = normalize_mac(&sl.mac) {
                        self.statics.insert(
                            mac.clone(),
                            StaticLease {
                                mac,
                                ip: sl.ip,
                                hostname: sanitize_hostname(&sl.hostname),
                            },
                        );
                    }
                }
            }
        }

        if pruned_expired {
            self.dirty = true;
            let _ = self.save_leases();
        }
    }

    pub fn save_leases(&mut self) -> std::io::Result<()> {
        let mut root = JsonValue::object();
        root.insert("version", 1i64.into());
        root.insert(
            "leases",
            JsonValue::Array(self.active_dynamic_leases().iter().map(DynamicLease::to_json).collect()),
        );
        root.insert(
            "static_leases",
            JsonValue::Array(self.sorted_static_leases().iter().map(StaticLease::to_json).collect()),
        );
        let payload = root.to_pretty_string();
        write_atomic(&self.leases_path, payload.as_bytes(), 0o600)?;
        self.dirty = false;
        Ok(())
    }

    pub fn active_dynamic_leases(&self) -> Vec<DynamicLease> {
        let now = now_unix_secs();
        let clock_jumped = self.last_clock_secs < MIN_SANE_UNIX_SECS && now >= MIN_SANE_UNIX_SECS;
        let jump_delta = if clock_jumped {
            now - self.last_clock_secs
        } else {
            0
        };
        let mut list: Vec<DynamicLease> = self
            .dynamic
            .values()
            .filter_map(|l| {
                let mut copy = l.clone();
                if clock_jumped && copy.expires_unix < MIN_SANE_UNIX_SECS {
                    copy.expires_unix = copy.expires_unix.saturating_add(jump_delta);
                }
                (copy.expires_unix > now).then_some(copy)
            })
            .collect();
        list.sort_by(|a, b| a.ip.cmp(&b.ip).then_with(|| a.mac.cmp(&b.mac)));
        list
    }

    pub fn sorted_static_leases(&self) -> Vec<StaticLease> {
        let mut list: Vec<StaticLease> = self.statics.values().cloned().collect();
        list.sort_by(|a, b| a.ip.cmp(&b.ip).then_with(|| a.mac.cmp(&b.mac)));
        list
    }

    pub fn snapshot_event(&self) -> LeaseEvent {
        LeaseEvent::Snapshot {
            local_domain: self.config.local_domain_name.clone(),
            leases: self.active_dynamic_leases(),
            static_leases: self.sorted_static_leases(),
        }
    }

    /// Expires stale dynamic leases and expired decline quarantines; returns
    /// removal events to broadcast to `netbee-dnsd`.
    pub fn sweep_expired(&mut self) -> Vec<LeaseEvent> {
        let now = now_unix_secs();
        self.sync_clock(now);
        self.declined.retain(|_, exp| *exp > now);

        let expired_keys: Vec<String> = self
            .dynamic
            .iter()
            .filter(|(_, l)| l.expires_unix <= now)
            .map(|(k, _)| k.clone())
            .collect();
        self.pending_offers.retain(|_, (_, exp)| *exp > now);

        let mut events = Vec::with_capacity(expired_keys.len());
        for key in expired_keys {
            if let Some(removed) = self.dynamic.remove(&key) {
                self.dirty = true;
                events.push(LeaseEvent::Remove {
                    mac: removed.mac,
                    ip: removed.ip,
                    is_static: false,
                });
            }
        }
        events
    }

    /// Selects an IPv4 address to offer in response to `DHCPDISCOVER`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn select_offer(
        &mut self,
        mac_bytes: &[u8; 6],
        requested_ip: Option<Ipv4Addr>,
        client_hostname: &str,
    ) -> Option<(Ipv4Addr, String, u32)> {
        self.select_offer_with_meta(mac_bytes, requested_ip, client_hostname, "", "")
    }

    /// Selects an IPv4 address to offer in response to `DHCPDISCOVER`, remembering
    /// any non-empty client hostname and OS fingerprint for the subsequent `DHCPREQUEST`.
    pub fn select_offer_with_meta(
        &mut self,
        mac_bytes: &[u8; 6],
        requested_ip: Option<Ipv4Addr>,
        client_hostname: &str,
        vendor_class: &str,
        device_hint: &str,
    ) -> Option<(Ipv4Addr, String, u32)> {
        if !is_valid_client_mac(mac_bytes) {
            return None;
        }
        let mac = format_mac(mac_bytes);
        let now = now_unix_secs();
        self.sync_clock(now);
        let lease_secs = self.config.v4.lease_duration;
        let remembered = self.remember_identity(&mac, client_hostname, vendor_class, device_hint);

        // 1. Static reservation always takes precedence.
        if let Some(sl) = self.statics.get(&mac).cloned() {
            if let Ok(ip) = sl.ip.parse::<Ipv4Addr>() {
                if self.is_usable_subnet_ip(ip) {
                    let host = if !sl.hostname.is_empty() {
                        sl.hostname
                    } else {
                        remembered.hostname
                    };
                    self.record_pending_offer(ip, mac, now);
                    return Some((ip, host, lease_secs));
                }
            }
        }

        // 2. Keep sticky existing dynamic lease if still inside the active pool.
        if let Some(existing) = self.dynamic.get(&mac).cloned() {
            if existing.expires_unix > now {
                if let Ok(ip) = existing.ip.parse::<Ipv4Addr>() {
                    if self.is_in_dynamic_pool(ip) && !self.is_ip_taken_by_other(ip, &mac, now) {
                        let host = if !remembered.hostname.is_empty() {
                            remembered.hostname
                        } else {
                            existing.hostname
                        };
                        self.record_pending_offer(ip, mac, now);
                        return Some((ip, host, lease_secs));
                    }
                }
            }
        }

        // 3. Honor client's requested IP if free and inside dynamic pool.
        if let Some(req_ip) = requested_ip {
            if self.is_in_dynamic_pool(req_ip) && !self.is_ip_taken_by_other(req_ip, &mac, now) {
                self.record_pending_offer(req_ip, mac, now);
                return Some((req_ip, remembered.hostname, lease_secs));
            }
        }

        // 4. Deterministic hash-seeded scan across dynamic pool for sticky allocation.
        let ip = self.find_free_pool_ip(mac_bytes, &mac, now)?;
        self.record_pending_offer(ip, mac, now);
        Some((ip, remembered.hostname, lease_secs))
    }

    /// Commits a lease on `DHCPREQUEST`; returns `Ok((ip, hostname, lease_secs, event))`
    /// for `DHCPACK`, or `Err(reason)` when `DHCPNAK` must be sent.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn commit_request(
        &mut self,
        mac_bytes: &[u8; 6],
        requested_ip: Option<Ipv4Addr>,
        ciaddr: Ipv4Addr,
        client_hostname: &str,
    ) -> Result<(Ipv4Addr, String, u32, LeaseEvent), &'static str> {
        self.commit_request_with_meta(mac_bytes, requested_ip, ciaddr, client_hostname, "", "")
    }

    /// Commits a lease on `DHCPREQUEST`, preserving previously learned hostname,
    /// Option 60 vendor class, and inferred device hint when renewals omit them.
    pub fn commit_request_with_meta(
        &mut self,
        mac_bytes: &[u8; 6],
        requested_ip: Option<Ipv4Addr>,
        ciaddr: Ipv4Addr,
        client_hostname: &str,
        vendor_class: &str,
        device_hint: &str,
    ) -> Result<(Ipv4Addr, String, u32, LeaseEvent), &'static str> {
        if !is_valid_client_mac(mac_bytes) {
            return Err("invalid client MAC");
        }
        let mac = format_mac(mac_bytes);
        let now = now_unix_secs();
        self.sync_clock(now);
        let lease_secs = self.config.v4.lease_duration;

        let target_ip = match requested_ip {
            Some(ip) if !ip.is_unspecified() => ip,
            _ if !ciaddr.is_unspecified() => ciaddr,
            _ => return Err("missing requested IP"),
        };

        if !self.is_usable_subnet_ip(target_ip) {
            return Err("requested IP is outside configured LAN subnet");
        }

        let remembered = self.remember_identity(&mac, client_hostname, vendor_class, device_hint);

        // If client has a static reservation, enforce that exact IP (NAK any mismatch).
        if let Some(sl) = self.statics.get(&mac).cloned() {
            let Ok(reserved_ip) = sl.ip.parse::<Ipv4Addr>() else {
                return Err("malformed static lease IP");
            };
            if target_ip != reserved_ip {
                return Err("client has a different static IP reservation");
            }
            let host = if !sl.hostname.is_empty() {
                sl.hostname.clone()
            } else {
                remembered.hostname
            };
            let ev = LeaseEvent::Upsert {
                mac,
                ip: reserved_ip.to_string(),
                hostname: host.clone(),
                is_static: true,
                expires_unix: 0,
            };
            return Ok((reserved_ip, host, lease_secs, ev));
        }

        // Dynamic client: target must lie inside dynamic pool and not be reserved/held by another MAC.
        if !self.is_in_dynamic_pool(target_ip) {
            return Err("requested IP is outside DHCP dynamic range");
        }
        if self.is_ip_taken_by_other(target_ip, &mac, now) {
            return Err("requested IP is already allocated to another host");
        }

        let existing = self.dynamic.get(&mac).cloned();
        let clean_host = if !remembered.hostname.is_empty() {
            remembered.hostname
        } else {
            existing
                .as_ref()
                .map(|e| e.hostname.clone())
                .unwrap_or_default()
        };
        let eff_vc = if !remembered.vendor_class.is_empty() {
            remembered.vendor_class
        } else {
            existing
                .as_ref()
                .map(|e| e.vendor_class.clone())
                .unwrap_or_default()
        };
        let eff_hint = if !remembered.device_hint.is_empty() {
            remembered.device_hint
        } else {
            existing
                .as_ref()
                .map(|e| e.device_hint.clone())
                .unwrap_or_default()
        };

        let expires_unix = now.saturating_add(lease_secs as u64);
        let lease = DynamicLease {
            mac: mac.clone(),
            ip: target_ip.to_string(),
            hostname: clean_host.clone(),
            expires_unix,
            vendor_class: eff_vc,
            device_hint: eff_hint,
        };
        self.dynamic.insert(mac.clone(), lease);
        self.pending_offers.remove(&target_ip);
        self.dirty = true;

        let ev = LeaseEvent::Upsert {
            mac,
            ip: target_ip.to_string(),
            hostname: clean_host.clone(),
            is_static: false,
            expires_unix,
        };
        Ok((target_ip, clean_host, lease_secs, ev))
    }

    /// Backfills hostname and OS fingerprint metadata learned from a `DHCPINFORM`
    /// packet onto an active dynamic lease when the lease was previously unnamed.
    pub fn record_inform(
        &mut self,
        mac_bytes: &[u8; 6],
        client_hostname: &str,
        vendor_class: &str,
        device_hint: &str,
    ) -> Option<LeaseEvent> {
        if !is_valid_client_mac(mac_bytes) {
            return None;
        }
        let mac = format_mac(mac_bytes);
        let remembered = self.remember_identity(&mac, client_hostname, vendor_class, device_hint);
        let lease = self.dynamic.get_mut(&mac)?;
        let mut hostname_changed = false;
        if lease.hostname.is_empty() && !remembered.hostname.is_empty() {
            lease.hostname = remembered.hostname;
            hostname_changed = true;
            self.dirty = true;
        }
        if lease.vendor_class.is_empty() && !remembered.vendor_class.is_empty() {
            lease.vendor_class = remembered.vendor_class;
            self.dirty = true;
        }
        if lease.device_hint.is_empty() && !remembered.device_hint.is_empty() {
            lease.device_hint = remembered.device_hint;
            self.dirty = true;
        }
        if hostname_changed {
            Some(LeaseEvent::Upsert {
                mac: lease.mac.clone(),
                ip: lease.ip.clone(),
                hostname: lease.hostname.clone(),
                is_static: false,
                expires_unix: lease.expires_unix,
            })
        } else {
            None
        }
    }

    /// Handles `DHCPRELEASE` for a dynamic lease owned by `mac_bytes`.
    pub fn handle_release(&mut self, mac_bytes: &[u8; 6], ciaddr: Ipv4Addr) -> Option<LeaseEvent> {
        let mac = format_mac(mac_bytes);
        let existing = self.dynamic.get(&mac)?;
        if !ciaddr.is_unspecified() && existing.ip != ciaddr.to_string() {
            return None;
        }
        let removed = self.dynamic.remove(&mac)?;
        self.dirty = true;
        Some(LeaseEvent::Remove {
            mac: removed.mac,
            ip: removed.ip,
            is_static: false,
        })
    }

    /// Handles `DHCPDECLINE` by verifying that the sender actually holds an active
    /// dynamic lease or a recent `DHCPOFFER` for `declined_ip` before quarantining it.
    pub fn handle_decline(
        &mut self,
        mac_bytes: &[u8; 6],
        declined_ip: Option<Ipv4Addr>,
    ) -> Option<LeaseEvent> {
        let ip = declined_ip?;
        if !self.is_usable_subnet_ip(ip) {
            return None;
        }
        let now = now_unix_secs();
        self.sync_clock(now);
        let mac = format_mac(mac_bytes);
        let ip_str = ip.to_string();

        let owns_active = self
            .dynamic
            .get(&mac)
            .is_some_and(|d| d.ip == ip_str && d.expires_unix > now);
        let owns_offer = self
            .pending_offers
            .get(&ip)
            .is_some_and(|(m, exp)| m == &mac && *exp > now);
        if !owns_active && !owns_offer {
            return None;
        }

        self.pending_offers.remove(&ip);
        if self.declined.len() >= MAX_DECLINED_IPS {
            self.declined.retain(|_, exp| *exp > now);
        }
        if self.declined.len() < MAX_DECLINED_IPS {
            self.declined
                .insert(ip, now.saturating_add(DECLINE_QUARANTINE_SECS));
        }

        if owns_active {
            let removed = self.dynamic.remove(&mac)?;
            self.dirty = true;
            return Some(LeaseEvent::Remove {
                mac: removed.mac,
                ip: removed.ip,
                is_static: false,
            });
        }
        None
    }

    /// Adds a new static lease reservation (rejecting duplicate MAC or IP conflicts).
    pub fn add_static_lease(
        &mut self,
        mac_raw: &str,
        ip_raw: &str,
        hostname_raw: &str,
    ) -> Result<LeaseEvent, String> {
        let (mac, ip, hostname) = self.validate_static_fields(mac_raw, ip_raw, hostname_raw)?;
        if self.statics.contains_key(&mac) {
            return Err(format!("static lease already exists for MAC {mac}"));
        }
        let ip_str = ip.to_string();
        if self.statics.values().any(|s| s.ip == ip_str) {
            return Err(format!("static lease already exists for IP {ip_str}"));
        }
        // Evict any conflicting dynamic lease holding the same MAC or IP.
        self.dynamic
            .retain(|k, v| k != &mac && v.ip != ip_str);

        self.statics.insert(
            mac.clone(),
            StaticLease {
                mac: mac.clone(),
                ip: ip_str.clone(),
                hostname: hostname.clone(),
            },
        );
        self.dirty = true;
        Ok(LeaseEvent::Upsert {
            mac,
            ip: ip_str,
            hostname,
            is_static: true,
            expires_unix: 0,
        })
    }

    /// Updates an existing static lease reservation identified by MAC address.
    pub fn update_static_lease(
        &mut self,
        mac_raw: &str,
        ip_raw: &str,
        hostname_raw: &str,
    ) -> Result<LeaseEvent, String> {
        let (mac, ip, hostname) = self.validate_static_fields(mac_raw, ip_raw, hostname_raw)?;
        if !self.statics.contains_key(&mac) {
            return Err(format!("static lease not found for MAC {mac}"));
        }
        let ip_str = ip.to_string();
        if self.statics.values().any(|s| s.mac != mac && s.ip == ip_str) {
            return Err(format!("static lease already exists for IP {ip_str}"));
        }
        self.dynamic
            .retain(|k, v| k != &mac && v.ip != ip_str);
        self.statics.insert(
            mac.clone(),
            StaticLease {
                mac: mac.clone(),
                ip: ip_str.clone(),
                hostname: hostname.clone(),
            },
        );
        self.dirty = true;
        Ok(LeaseEvent::Upsert {
            mac,
            ip: ip_str,
            hostname,
            is_static: true,
            expires_unix: 0,
        })
    }

    /// Removes a static lease reservation identified by MAC address (or IP fallback).
    pub fn remove_static_lease(
        &mut self,
        mac_raw: &str,
        ip_raw: &str,
    ) -> Result<LeaseEvent, String> {
        let key = if let Some(mac) = normalize_mac(mac_raw) {
            mac
        } else if !ip_raw.trim().is_empty() {
            self.statics
                .values()
                .find(|s| s.ip == ip_raw.trim())
                .map(|s| s.mac.clone())
                .ok_or_else(|| "static lease not found".to_string())?
        } else {
            return Err("invalid MAC address".to_string());
        };

        let removed = self
            .statics
            .remove(&key)
            .ok_or_else(|| format!("static lease not found for MAC {key}"))?;
        self.dirty = true;
        Ok(LeaseEvent::Remove {
            mac: removed.mac,
            ip: removed.ip,
            is_static: true,
        })
    }

    /// Clears all dynamic leases while preserving static reservations.
    pub fn reset_dynamic_leases(&mut self) -> LeaseEvent {
        self.dynamic.clear();
        self.declined.clear();
        self.pending_offers.clear();
        self.dirty = true;
        self.snapshot_event()
    }

    fn validate_static_fields(
        &self,
        mac_raw: &str,
        ip_raw: &str,
        hostname_raw: &str,
    ) -> Result<(String, Ipv4Addr, String), String> {
        let mac_bytes = parse_mac(mac_raw).ok_or_else(|| format!("invalid MAC '{mac_raw}'"))?;
        if !is_valid_client_mac(&mac_bytes) {
            return Err("MAC address cannot be zero or broadcast".to_string());
        }
        let mac = format_mac(&mac_bytes);
        let ip: Ipv4Addr = ip_raw
            .trim()
            .parse()
            .map_err(|_| format!("invalid IPv4 address '{ip_raw}'"))?;
        if !self.is_usable_subnet_ip(ip) {
            return Err(format!(
                "IP {ip} is outside LAN subnet or conflicts with router gateway/network/broadcast"
            ));
        }
        let hostname = sanitize_hostname(hostname_raw);
        Ok((mac, ip, hostname))
    }

    fn is_usable_subnet_ip(&self, ip: Ipv4Addr) -> bool {
        if !ip_in_subnet(ip, self.config.v4.gateway_ip, self.config.v4.subnet_mask) {
            return false;
        }
        let net = subnet_network(self.config.v4.gateway_ip, self.config.v4.subnet_mask);
        let bcast = subnet_broadcast(self.config.v4.gateway_ip, self.config.v4.subnet_mask);
        ip != self.config.v4.gateway_ip && ip != net && ip != bcast
    }

    fn is_in_dynamic_pool(&self, ip: Ipv4Addr) -> bool {
        if !self.is_usable_subnet_ip(ip) {
            return false;
        }
        let v = u32::from(ip);
        v >= u32::from(self.config.v4.range_start) && v <= u32::from(self.config.v4.range_end)
    }

    fn is_ip_taken_by_other(&self, ip: Ipv4Addr, requester_mac: &str, now: u64) -> bool {
        if self.declined.get(&ip).is_some_and(|exp| *exp > now) {
            return true;
        }
        let ip_str = ip.to_string();
        if self
            .statics
            .values()
            .any(|s| s.ip == ip_str && s.mac != requester_mac)
        {
            return true;
        }
        if self
            .dynamic
            .values()
            .any(|d| d.ip == ip_str && d.mac != requester_mac && d.expires_unix > now)
        {
            return true;
        }
        false
    }

    fn find_free_pool_ip(
        &self,
        mac_bytes: &[u8; 6],
        requester_mac: &str,
        now: u64,
    ) -> Option<Ipv4Addr> {
        let start = u32::from(self.config.v4.range_start);
        let end = u32::from(self.config.v4.range_end);
        if start > end {
            return None;
        }
        let pool_size = end - start + 1;
        // FNV-1a hash of client MAC gives stable, well-distributed sticky IPs.
        let mut hash: u32 = 0x811c_9dc5;
        for &b in mac_bytes {
            hash ^= b as u32;
            hash = hash.wrapping_mul(0x0100_0193);
        }
        let offset = hash % pool_size;
        for step in 0..pool_size {
            let candidate = Ipv4Addr::from(start + ((offset + step) % pool_size));
            if self.is_usable_subnet_ip(candidate)
                && !self.is_ip_taken_by_other(candidate, requester_mac, now)
            {
                return Some(candidate);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_runtime() -> (DhcpRuntime, PathBuf) {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "netbee_dhcp_test_{}_{}_{}",
            std::process::id(),
            now_unix_secs(),
            seq
        ));
        let rt = DhcpRuntime::load(dir.join("dhcp.json"), dir.join("leases.json"));
        (rt, dir)
    }

    #[test]
    fn dora_allocation_static_precedence_and_conflict_nak() {
        let (mut rt, dir) = temp_runtime();
        let mac1 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let mac2 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];

        // Static reservation outside dynamic range (.50) is honored.
        rt.add_static_lease("02:00:00:00:00:01", "192.168.10.50", "nas")
            .unwrap();
        let (offer_ip, host, _) = rt.select_offer(&mac1, None, "ignored").unwrap();
        assert_eq!(offer_ip, Ipv4Addr::new(192, 168, 10, 50));
        assert_eq!(host, "nas");

        // Static client requesting wrong IP receives NAK error.
        assert!(rt
            .commit_request(&mac1, Some(Ipv4Addr::new(192, 168, 10, 120)), Ipv4Addr::UNSPECIFIED, "nas")
            .is_err());
        assert!(rt
            .commit_request(&mac1, Some(Ipv4Addr::new(192, 168, 10, 50)), Ipv4Addr::UNSPECIFIED, "nas")
            .is_ok());

        // Dynamic client receives valid IP in .100-.200 and keeps sticky IP on re-discover.
        let (dyn_ip, _, _) = rt.select_offer(&mac2, None, "laptop").unwrap();
        assert!(u32::from(dyn_ip) >= u32::from(Ipv4Addr::new(192, 168, 10, 100)));
        assert!(u32::from(dyn_ip) <= u32::from(Ipv4Addr::new(192, 168, 10, 200)));
        rt.commit_request(&mac2, Some(dyn_ip), Ipv4Addr::UNSPECIFIED, "laptop")
            .unwrap();
        let (sticky_ip, _, _) = rt.select_offer(&mac2, None, "laptop").unwrap();
        assert_eq!(sticky_ip, dyn_ip);

        // Save and reload from leases.json
        rt.save_leases().unwrap();
        let reloaded = DhcpRuntime::load(dir.join("dhcp.json"), dir.join("leases.json"));
        assert_eq!(reloaded.sorted_static_leases().len(), 1);
        assert_eq!(reloaded.active_dynamic_leases().len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prunes_expired_dynamic_leases_from_disk_on_load() {
        let dir = std::env::temp_dir().join(format!(
            "netbee_dhcp_prune_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        fs::create_dir_all(&dir).unwrap();
        let leases_path = dir.join("leases.json");
        let future_exp = netbee_ipc::netutil::format_rfc3339_utc(now_unix_secs() + 3600);
        let stale_exp = netbee_ipc::netutil::format_rfc3339_utc(now_unix_secs().saturating_sub(86400));
        let seed = format!(
            r#"{{"version":1,"leases":[{{"mac":"02:aa:bb:cc:dd:01","ip":"192.168.10.105","hostname":"stale-dev","expires":"{stale_exp}"}},{{"mac":"02:aa:bb:cc:dd:02","ip":"192.168.10.106","hostname":"fresh-dev","expires":"{future_exp}"}}],"static_leases":[{{"mac":"02:aa:bb:cc:dd:03","ip":"192.168.10.50","hostname":"nas"}}]}}"#
        );
        fs::write(&leases_path, seed).unwrap();

        let rt = DhcpRuntime::load(dir.join("dhcp.json"), leases_path.clone());
        assert_eq!(rt.active_dynamic_leases().len(), 1);
        assert_eq!(rt.active_dynamic_leases()[0].hostname, "fresh-dev");
        assert_eq!(rt.sorted_static_leases().len(), 1);

        let disk_after = fs::read_to_string(&leases_path).unwrap();
        assert!(!disk_after.contains("stale-dev"), "expired lease remained on disk: {disk_after}");
        assert!(disk_after.contains("fresh-dev"));
        assert!(disk_after.contains("nas"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rebases_cold_boot_leases_across_ntp_clock_step() {
        let (mut rt, dir) = temp_runtime();
        // Simulate RPi 5 cold boot at 1970-01-01 + 10s
        rt.last_clock_secs = 10;
        rt.dynamic.insert(
            "02:11:22:33:44:55".to_string(),
            DynamicLease {
                mac: "02:11:22:33:44:55".to_string(),
                ip: "192.168.10.120".to_string(),
                hostname: "coldboot-pc".to_string(),
                expires_unix: 10 + 43_200,
                vendor_class: String::new(),
                device_hint: String::new(),
            },
        );
        // Simulate chronyd stepping system clock to 2026
        let ntp_now = 1_798_500_000u64;
        rt.sync_clock(ntp_now);
        let rebased = rt.dynamic.get("02:11:22:33:44:55").unwrap();
        assert_eq!(rebased.expires_unix, ntp_now + 43_200);
        assert!(rt.dirty);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_unauthenticated_dhcpdecline_and_allows_legitimate_owner() {
        let (mut rt, dir) = temp_runtime();
        let victim = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
        let attacker = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x99];

        let (victim_ip, _, _) = rt.select_offer(&victim, None, "victim").unwrap();
        rt.commit_request(&victim, Some(victim_ip), Ipv4Addr::UNSPECIFIED, "victim")
            .unwrap();

        // Spoofed DHCPDECLINE from unrelated MAC must NOT quarantine victim's IP or unoffered pool IPs
        assert!(rt.handle_decline(&attacker, Some(victim_ip)).is_none());
        assert!(rt.handle_decline(&attacker, Some(Ipv4Addr::new(192, 168, 10, 150))).is_none());
        assert!(rt.declined.is_empty());
        // Victim's T1 renewal still succeeds (no DHCPNAK)
        assert!(rt
            .commit_request(&victim, Some(victim_ip), victim_ip, "victim")
            .is_ok());

        // Legitimate owner declining its own active lease quarantines the IP and removes the lease
        assert!(rt.handle_decline(&victim, Some(victim_ip)).is_some());
        assert!(rt.declined.contains_key(&victim_ip));
        assert!(rt
            .commit_request(&victim, Some(victim_ip), Ipv4Addr::UNSPECIFIED, "victim")
            .is_err());

        // Legitimate client declining a pending DHCPOFFER also quarantines the offered IP
        let (offered_ip, _, _) = rt.select_offer(&victim, None, "victim").unwrap();
        assert_ne!(offered_ip, victim_ip);
        assert!(rt.handle_decline(&victim, Some(offered_ip)).is_none());
        assert!(rt.declined.contains_key(&offered_ip));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn preserves_hostname_and_fingerprint_across_empty_renewals() {
        let (mut rt, dir) = temp_runtime();
        let phone = [0x02, 0x55, 0x66, 0x77, 0x88, 0x99];

        // DISCOVER sends Turkish hostname + Android vendor class; REQUEST omits them
        let (ip, offer_host, _) = rt
            .select_offer_with_meta(&phone, None, "Ömer'in Telefonu", "android-dhcp-15", "smartphone")
            .unwrap();
        assert_eq!(offer_host, "Omerin-Telefonu");

        let (_, ack_host, _, _) = rt
            .commit_request_with_meta(&phone, Some(ip), Ipv4Addr::UNSPECIFIED, "", "", "")
            .unwrap();
        assert_eq!(ack_host, "Omerin-Telefonu");

        // T1 unicast renewal also omits Option 12/60 -> hostname & device_hint MUST remain intact
        let (_, renew_host, _, _) = rt
            .commit_request_with_meta(&phone, None, ip, "", "", "")
            .unwrap();
        assert_eq!(renew_host, "Omerin-Telefonu");
        let saved = rt.dynamic.get("02:55:66:77:88:99").unwrap();
        assert_eq!(saved.hostname, "Omerin-Telefonu");
        assert_eq!(saved.vendor_class, "android-dhcp-15");
        assert_eq!(saved.device_hint, "smartphone");

        let _ = fs::remove_dir_all(&dir);
    }
}

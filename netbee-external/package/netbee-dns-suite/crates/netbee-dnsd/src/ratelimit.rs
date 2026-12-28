// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Per-subnet token-bucket DNS query rate limiter supporting IPv4/IPv6 prefix
//! grouping and CIDR whitelists (`ratelimit`, `ratelimit_subnet_len_ipv4`,
//! `ratelimit_subnet_len_ipv6`, `ratelimit_whitelist`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::Instant;

struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

pub struct RateLimiter {
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
}

const MAX_RATE_BUCKETS: usize = 8192;

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `true` if `client_ip` is allowed to proceed under the active
    /// queries-per-second rate limit (`limit == 0` disables rate limiting).
    pub fn allow(
        &self,
        client_ip: IpAddr,
        limit_qps: u32,
        v4_prefix: u8,
        v6_prefix: u8,
        whitelist: &[String],
    ) -> bool {
        if limit_qps == 0 || client_ip.is_loopback() {
            return true;
        }
        if is_ip_whitelisted(client_ip, whitelist) {
            return true;
        }

        let key = mask_ip(client_ip, v4_prefix, v6_prefix);
        let now = Instant::now();
        let cap = (limit_qps as f64).max(1.0);

        let mut guard = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Bound bucket table size strictly even under high-rate spoofed-source floods.
        if !guard.contains_key(&key) && guard.len() >= MAX_RATE_BUCKETS {
            guard.retain(|_, b| now.saturating_duration_since(b.last_refill).as_secs() < 60);
            if guard.len() >= MAX_RATE_BUCKETS {
                guard.retain(|_, b| now.saturating_duration_since(b.last_refill).as_secs() < 2);
            }
            if guard.len() >= MAX_RATE_BUCKETS {
                // Hard cap reached under active spoof flood: shed new unseen source buckets.
                return false;
            }
        }

        let bucket = guard.entry(key).or_insert(Bucket {
            tokens: cap,
            last_refill: now,
        });
        let elapsed = now.saturating_duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * cap).min(cap);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

fn mask_ip(ip: IpAddr, v4_prefix: u8, v6_prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let p = v4_prefix.min(32);
            let mask = if p == 0 { 0 } else { !0u32 << (32 - p) };
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            let p = v6_prefix.min(128);
            let mask = if p == 0 { 0 } else { !0u128 << (128 - p) };
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
        }
    }
}

pub fn ip_matches_cidr_or_ip(ip: IpAddr, entry: &str) -> bool {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some((addr_s, prefix_s)) = trimmed.split_once('/') {
        let Ok(prefix) = prefix_s.parse::<u8>() else {
            return false;
        };
        match (ip, addr_s.parse::<IpAddr>()) {
            (IpAddr::V4(a), Ok(IpAddr::V4(b))) if prefix <= 32 => {
                let mask = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
                (u32::from(a) & mask) == (u32::from(b) & mask)
            }
            (IpAddr::V6(a), Ok(IpAddr::V6(b))) if prefix <= 128 => {
                let mask = if prefix == 0 { 0 } else { !0u128 << (128 - prefix) };
                (u128::from(a) & mask) == (u128::from(b) & mask)
            }
            _ => false,
        }
    } else {
        trimmed.parse::<IpAddr>().is_ok_and(|other| other == ip)
    }
}

fn is_ip_whitelisted(ip: IpAddr, whitelist: &[String]) -> bool {
    whitelist.iter().any(|entry| ip_matches_cidr_or_ip(ip, entry))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_qps_limit_and_honors_whitelist() {
        let rl = RateLimiter::new();
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 10, 50));
        assert!(rl.allow(ip, 2, 32, 64, &[]));
        assert!(rl.allow(ip, 2, 32, 64, &[]));
        assert!(!rl.allow(ip, 2, 32, 64, &[]));

        let wl = vec!["192.168.10.0/24".to_string()];
        assert!(rl.allow(ip, 2, 32, 64, &wl));
    }
}

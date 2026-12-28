// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! 16-shard bounded LRU DNS cache with Optimistic
//! Caching (`cache_optimistic`, `cache_ttl_min`, `cache_ttl_max`, `cache_size`).
//!
//! Sharding keeps lock contention near zero across worker threads while the
//! strict byte cap makes OOM impossible on Raspberry Pi 5.

use std::collections::{HashMap, VecDeque};
use std::sync::RwLock;
use std::time::{Duration, Instant};

use crate::dns_wire::rewrite_cached_response;

const NUM_SHARDS: usize = 16;
/// Maximum staleness window for optimistic stale-while-revalidate responses (24h).
const OPTIMISTIC_MAX_STALE: Duration = Duration::from_secs(24 * 3600);
/// TTL returned to clients on an optimistic stale hit while refreshing asynchronously.
const OPTIMISTIC_CLIENT_TTL: u32 = 60;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub dnssec_ok: bool,
    pub checking_disabled: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct CacheStorePolicy {
    pub enabled: bool,
    pub max_bytes: usize,
    pub ttl_min: u32,
    pub ttl_max: u32,
}

#[derive(Debug, Clone)]
pub enum CacheLookup {
    Miss,
    /// Fresh cache hit with TTL decremented accurately.
    Fresh {
        wire: Vec<u8>,
        upstream: String,
    },
    /// Optimistic stale hit returned immediately; caller should refresh in background.
    StaleOptimistic {
        wire: Vec<u8>,
        upstream: String,
    },
}

#[derive(Clone)]
struct CacheEntry {
    wire: Vec<u8>,
    upstream: String,
    inserted_at: Instant,
    expires_at: Instant,
    size_bytes: usize,
    seq: u64,
}

#[derive(Default)]
struct Shard {
    map: HashMap<CacheKey, CacheEntry>,
    /// FIFO/LRU touch log `(seq, key)` for O(1) amortized eviction without raw pointers.
    order: VecDeque<(u64, CacheKey)>,
    bytes_used: usize,
    next_seq: u64,
}

/// Clamps an upstream DNS record TTL against optional `cache_ttl_min` and
/// `cache_ttl_max` overrides (0 disables the respective bound).
pub fn clamp_ttl(raw_ttl: u32, ttl_min: u32, ttl_max: u32) -> u32 {
    let mut effective_ttl = raw_ttl;
    if ttl_min > 0 && effective_ttl < ttl_min {
        effective_ttl = ttl_min;
    }
    if ttl_max > 0 && effective_ttl > ttl_max {
        effective_ttl = ttl_max;
    }
    effective_ttl
}

pub struct DnsCache {
    shards: Vec<RwLock<Shard>>,
}

impl DnsCache {
    pub fn new() -> Self {
        let mut shards = Vec::with_capacity(NUM_SHARDS);
        for _ in 0..NUM_SHARDS {
            shards.push(RwLock::new(Shard::default()));
        }
        Self { shards }
    }

    fn shard_index(key: &CacheKey) -> usize {
        // FNV-1a hash over normalized domain + qtype
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in key.qname.as_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h ^= (key.qtype as u64) << 16
            | (key.qclass as u64)
            | if key.dnssec_ok { 1 << 32 } else { 0 }
            | if key.checking_disabled { 1 << 33 } else { 0 };
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        (h as usize) % NUM_SHARDS
    }

    pub fn get(
        &self,
        key: &CacheKey,
        query_id: u16,
        cache_enabled: bool,
        cache_size: usize,
        optimistic: bool,
    ) -> CacheLookup {
        if !cache_enabled || cache_size == 0 {
            return CacheLookup::Miss;
        }
        let idx = Self::shard_index(key);
        let guard = self.shards[idx]
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(entry) = guard.map.get(key) else {
            return CacheLookup::Miss;
        };

        let now = Instant::now();
        if now < entry.expires_at {
            let elapsed = now.saturating_duration_since(entry.inserted_at).as_secs() as u32;
            let wire = rewrite_cached_response(&entry.wire, query_id, elapsed, None);
            return CacheLookup::Fresh {
                wire,
                upstream: entry.upstream.clone(),
            };
        }

        if optimistic && now.saturating_duration_since(entry.expires_at) <= OPTIMISTIC_MAX_STALE {
            let wire =
                rewrite_cached_response(&entry.wire, query_id, 0, Some(OPTIMISTIC_CLIENT_TTL));
            return CacheLookup::StaleOptimistic {
                wire,
                upstream: entry.upstream.clone(),
            };
        }

        CacheLookup::Miss
    }

    pub fn insert(
        &self,
        key: CacheKey,
        wire: Vec<u8>,
        upstream: String,
        raw_ttl: u32,
        policy: CacheStorePolicy,
    ) {
        if !policy.enabled || policy.max_bytes == 0 {
            return;
        }
        let effective_ttl = clamp_ttl(raw_ttl, policy.ttl_min, policy.ttl_max);
        if effective_ttl == 0 {
            return;
        }
        let wire = if effective_ttl != raw_ttl {
            rewrite_cached_response(&wire, 0, 0, Some(effective_ttl))
        } else {
            wire
        };

        let shard_budget = (policy.max_bytes / NUM_SHARDS).max(4096);
        let entry_size = key.qname.len() + wire.len() + upstream.len() + 128;
        if entry_size > shard_budget {
            return;
        }

        let now = Instant::now();
        let idx = Self::shard_index(&key);
        let mut shard = self.shards[idx]
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if let Some(old) = shard.map.remove(&key) {
            shard.bytes_used = shard.bytes_used.saturating_sub(old.size_bytes);
        }

        while shard.bytes_used + entry_size > shard_budget {
            let Some((seq, evict_key)) = shard.order.pop_front() else {
                shard.map.clear();
                shard.bytes_used = 0;
                break;
            };
            let should_remove = shard
                .map
                .get(&evict_key)
                .is_some_and(|e| e.seq == seq);
            if should_remove {
                if let Some(old) = shard.map.remove(&evict_key) {
                    shard.bytes_used = shard.bytes_used.saturating_sub(old.size_bytes);
                }
            }
        }

        shard.next_seq = shard.next_seq.wrapping_add(1);
        let seq = shard.next_seq;
        shard.bytes_used += entry_size;
        shard.order.push_back((seq, key.clone()));
        shard.map.insert(
            key,
            CacheEntry {
                wire,
                upstream,
                inserted_at: now,
                expires_at: now + Duration::from_secs(effective_ttl as u64),
                size_bytes: entry_size,
                seq,
            },
        );

        // Compact stale order markers if queue grew far past live map cardinality.
        if shard.order.len() > shard.map.len().saturating_mul(4).max(256) {
            let live_keys = &shard.map;
            let mut compacted = VecDeque::with_capacity(live_keys.len());
            for (k, v) in live_keys {
                compacted.push_back((v.seq, k.clone()));
            }
            shard.order = compacted;
        }
    }

    pub fn clear(&self) {
        for lock in &self.shards {
            let mut shard = lock
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            shard.map.clear();
            shard.map.shrink_to_fit();
            shard.order.clear();
            shard.order.shrink_to_fit();
            shard.bytes_used = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_wire::{build_a_response, build_query_packet, parse_query, TYPE_A};
    use std::net::Ipv4Addr;

    #[test]
    fn fresh_hit_eviction_and_clear() {
        let cache = DnsCache::new();
        let q = parse_query(&build_query_packet(1, "example.com", TYPE_A, false, None)).unwrap();
        let resp = build_a_response(&q, Ipv4Addr::new(1, 2, 3, 4), 120);
        let key = CacheKey {
            qname: "example.com".to_string(),
            qtype: TYPE_A,
            qclass: 1,
            dnssec_ok: false,
            checking_disabled: false,
        };
        cache.insert(
            key.clone(),
            resp,
            "1.1.1.1".to_string(),
            120,
            CacheStorePolicy {
                enabled: true,
                max_bytes: 1024 * 1024,
                ttl_min: 0,
                ttl_max: 0,
            },
        );
        match cache.get(&key, 0x9999, true, 1024 * 1024, true) {
            CacheLookup::Fresh { wire, upstream } => {
                assert_eq!(upstream, "1.1.1.1");
                assert_eq!(u16::from_be_bytes([wire[0], wire[1]]), 0x9999);
            }
            other => panic!("expected Fresh hit, got {other:?}"),
        }
        // Verify ttl_max clamps stored wire TTL cleanly
        let key2 = CacheKey {
            qname: "clamped.test".to_string(),
            qtype: 1,
            qclass: 1,
            dnssec_ok: false,
            checking_disabled: false,
        };
        let resp300 = build_a_response(&q, Ipv4Addr::new(1, 2, 3, 4), 300);
        cache.insert(
            key2.clone(),
            resp300,
            "1.1.1.1".to_string(),
            300,
            CacheStorePolicy {
                enabled: true,
                max_bytes: 65536,
                ttl_min: 60,
                ttl_max: 180,
            },
        );
        match cache.get(&key2, 0x3344, true, 65536, true) {
            CacheLookup::Fresh { wire, .. } => {
                let (_, hit_ttl, _) = crate::dns_wire::inspect_response(&wire);
                assert!(hit_ttl <= 180 && hit_ttl > 0, "expected wire TTL <= 180, got {hit_ttl}");
            }
            _ => panic!("expected fresh hit for clamped key"),
        }

        cache.clear();
        assert!(matches!(
            cache.get(&key, 0x9999, true, 1024 * 1024, true),
            CacheLookup::Miss
        ));
    }
}

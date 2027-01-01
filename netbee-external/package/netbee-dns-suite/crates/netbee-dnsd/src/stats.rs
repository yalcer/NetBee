// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Fixed-memory hourly/daily DNS statistics engine with debounced atomic
//! persistence (`/var/lib/netbee-dns/stats.json`).
//!
//! Guarantees 100% numeric consistency across Hive's Overview, AdBlock, and
//! Statistics views, supports `?recent=<ms>`, and returns `avg_processing_time`
//! in seconds (float) for the `/control/stats` control API contract.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use netbee_ipc::atomic_io::write_atomic;
use netbee_ipc::json::{self, JsonValue};
use netbee_ipc::netutil::now_unix_secs;

use crate::querylog::domain_is_ignored;

/// Retain up to 30 days (720 hours) of hourly statistics in RAM.
const MAX_HOURS: usize = 720;
const TOP_LIMIT: usize = 100;
const MAX_MAP_KEYS_PER_HOUR: usize = 512;
/// Finalized past hourly buckets keep only their top-N queried/blocked domains
/// (preserving exact total counters), shrinking RAM and `stats.json` by ~80-85%.
const PAST_HOUR_DOMAIN_LIMIT: usize = 64;
/// Separates 1970 cold-boot hours from NTP-synced wall-clock hours (`2023-11-14`).
const MIN_SANE_HOUR_ID: u64 = 1_700_000_000 / 3600;

pub struct StatsRecord<'a> {
    pub enabled: bool,
    pub ignored_domains: &'a [String],
    pub client_key: &'a str,
    pub qname: &'a str,
    pub reason: &'a str,
    pub upstream: &'a str,
    pub elapsed_ms: f64,
}

#[derive(Default, Clone)]
struct HourBucket {
    hour_id: u64, // unix_secs / 3600
    dns_queries: u64,
    blocked_filtering: u64,
    replaced_safebrowsing: u64,
    replaced_safesearch: u64,
    replaced_parental: u64,
    total_elapsed_us: u64,
    queried_domains: HashMap<String, u64>,
    blocked_domains: HashMap<String, u64>,
    clients: HashMap<String, u64>,
    upstream_count: HashMap<String, u64>,
    upstream_us: HashMap<String, u64>,
}

impl HourBucket {
    fn new(hour_id: u64) -> Self {
        Self {
            hour_id,
            ..Self::default()
        }
    }

    fn bump_bounded(map: &mut HashMap<String, u64>, key: &str, delta: u64) {
        if let Some(v) = map.get_mut(key) {
            *v = v.saturating_add(delta);
        } else if map.len() < MAX_MAP_KEYS_PER_HOUR {
            map.insert(key.to_string(), delta);
        }
    }

    /// Trims per-domain maps in finalized historical buckets to the top `limit`
    /// entries without altering any aggregate query/blocked/client counters.
    fn compact_domains(&mut self, limit: usize) {
        trim_map_top_n(&mut self.queried_domains, limit);
        trim_map_top_n(&mut self.blocked_domains, limit);
    }

    fn to_json(&self) -> JsonValue {
        let mut o = JsonValue::object();
        o.insert("hour_id", self.hour_id.into());
        o.insert("dns_queries", self.dns_queries.into());
        o.insert("blocked_filtering", self.blocked_filtering.into());
        o.insert("replaced_safebrowsing", self.replaced_safebrowsing.into());
        o.insert("replaced_safesearch", self.replaced_safesearch.into());
        o.insert("replaced_parental", self.replaced_parental.into());
        o.insert("total_elapsed_us", self.total_elapsed_us.into());
        o.insert("queried_domains", map_to_json(&self.queried_domains));
        o.insert("blocked_domains", map_to_json(&self.blocked_domains));
        o.insert("clients", map_to_json(&self.clients));
        o.insert("upstream_count", map_to_json(&self.upstream_count));
        o.insert("upstream_us", map_to_json(&self.upstream_us));
        o
    }

    fn from_json(v: &JsonValue) -> Option<Self> {
        Some(Self {
            hour_id: v.get_u64("hour_id")?,
            dns_queries: v.get_u64("dns_queries").unwrap_or(0),
            blocked_filtering: v.get_u64("blocked_filtering").unwrap_or(0),
            replaced_safebrowsing: v.get_u64("replaced_safebrowsing").unwrap_or(0),
            replaced_safesearch: v.get_u64("replaced_safesearch").unwrap_or(0),
            replaced_parental: v.get_u64("replaced_parental").unwrap_or(0),
            total_elapsed_us: v.get_u64("total_elapsed_us").unwrap_or(0),
            queried_domains: json_to_map(v.get("queried_domains")),
            blocked_domains: json_to_map(v.get("blocked_domains")),
            clients: json_to_map(v.get("clients")),
            upstream_count: json_to_map(v.get("upstream_count")),
            upstream_us: json_to_map(v.get("upstream_us")),
        })
    }
}

struct StatsInner {
    buckets: Vec<HourBucket>,
    dirty: bool,
}

pub struct DnsStats {
    inner: Mutex<StatsInner>,
    persist_path: PathBuf,
}

impl DnsStats {
    pub fn load(persist_path: PathBuf) -> Self {
        let mut buckets = Vec::new();
        if let Ok(raw) = fs::read_to_string(&persist_path) {
            if let Ok(root) = json::parse(&raw) {
                if let Some(arr) = root.get_array("buckets") {
                    for item in arr {
                        if let Some(b) = HourBucket::from_json(item) {
                            buckets.push(b);
                        }
                    }
                }
            }
        }
        buckets.sort_by_key(|b| b.hour_id);
        if buckets.len() > MAX_HOURS {
            let drop_n = buckets.len() - MAX_HOURS;
            buckets.drain(0..drop_n);
        }
        let cur_hour = now_unix_secs() / 3600;
        for b in &mut buckets {
            if b.hour_id < cur_hour {
                b.compact_domains(PAST_HOUR_DOMAIN_LIMIT);
            }
        }
        Self {
            inner: Mutex::new(StatsInner {
                buckets,
                dirty: false,
            }),
            persist_path,
        }
    }

    pub fn record(&self, rec: StatsRecord<'_>) {
        if !rec.enabled || domain_is_ignored(rec.qname, rec.ignored_domains) {
            return;
        }
        let cur_hour = now_unix_secs() / 3600;
        let elapsed_us = (rec.elapsed_ms * 1000.0).max(0.0) as u64;

        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        // When chronyd steps the RPi 5 clock from 1970 to valid wall time, fold any
        // cold-boot pre-NTP buckets into `cur_hour` so boot queries are preserved.
        if cur_hour >= MIN_SANE_HOUR_ID
            && guard.buckets.iter().any(|b| b.hour_id < MIN_SANE_HOUR_ID)
        {
            let mut target = HourBucket::new(cur_hour);
            let mut kept = Vec::with_capacity(guard.buckets.len());
            for b in guard.buckets.drain(..) {
                if b.hour_id < MIN_SANE_HOUR_ID || b.hour_id == cur_hour {
                    target.dns_queries = target.dns_queries.saturating_add(b.dns_queries);
                    target.blocked_filtering =
                        target.blocked_filtering.saturating_add(b.blocked_filtering);
                    target.replaced_safebrowsing = target
                        .replaced_safebrowsing
                        .saturating_add(b.replaced_safebrowsing);
                    target.replaced_safesearch = target
                        .replaced_safesearch
                        .saturating_add(b.replaced_safesearch);
                    target.replaced_parental =
                        target.replaced_parental.saturating_add(b.replaced_parental);
                    target.total_elapsed_us =
                        target.total_elapsed_us.saturating_add(b.total_elapsed_us);
                    merge_counts(&mut target.queried_domains, &b.queried_domains);
                    merge_counts(&mut target.blocked_domains, &b.blocked_domains);
                    merge_counts(&mut target.clients, &b.clients);
                    merge_counts(&mut target.upstream_count, &b.upstream_count);
                    merge_counts(&mut target.upstream_us, &b.upstream_us);
                } else {
                    kept.push(b);
                }
            }
            kept.push(target);
            kept.sort_by_key(|b| b.hour_id);
            guard.buckets = kept;
        }

        let pos = match guard.buckets.iter().position(|b| b.hour_id == cur_hour) {
            Some(idx) => idx,
            None => {
                // Compact newly finalized past hours before opening the new hour bucket
                for b in &mut guard.buckets {
                    if b.hour_id < cur_hour {
                        b.compact_domains(PAST_HOUR_DOMAIN_LIMIT);
                    }
                }
                guard.buckets.push(HourBucket::new(cur_hour));
                if cur_hour >= MIN_SANE_HOUR_ID {
                    let min_hour = cur_hour.saturating_sub(MAX_HOURS as u64 - 1);
                    guard.buckets.retain(|b| b.hour_id >= min_hour);
                } else if guard.buckets.len() > MAX_HOURS {
                    let drop_n = guard.buckets.len() - MAX_HOURS;
                    guard.buckets.drain(0..drop_n);
                }
                guard
                    .buckets
                    .iter()
                    .position(|b| b.hour_id == cur_hour)
                    .unwrap_or(0)
            }
        };

        let Some(bucket) = guard.buckets.get_mut(pos) else {
            return;
        };
        bucket.dns_queries = bucket.dns_queries.saturating_add(1);
        bucket.total_elapsed_us = bucket.total_elapsed_us.saturating_add(elapsed_us);
        HourBucket::bump_bounded(&mut bucket.queried_domains, rec.qname, 1);
        if !rec.client_key.is_empty() {
            HourBucket::bump_bounded(&mut bucket.clients, rec.client_key, 1);
        }

        match rec.reason {
            "FilteredBlackList" | "FilteredBlockedService" | "FilteredInvalid" => {
                bucket.blocked_filtering = bucket.blocked_filtering.saturating_add(1);
                HourBucket::bump_bounded(&mut bucket.blocked_domains, rec.qname, 1);
            }
            "FilteredSafeBrowsing" => {
                bucket.replaced_safebrowsing = bucket.replaced_safebrowsing.saturating_add(1);
                bucket.blocked_filtering = bucket.blocked_filtering.saturating_add(1);
                HourBucket::bump_bounded(&mut bucket.blocked_domains, rec.qname, 1);
            }
            "FilteredParental" => {
                bucket.replaced_parental = bucket.replaced_parental.saturating_add(1);
                bucket.blocked_filtering = bucket.blocked_filtering.saturating_add(1);
                HourBucket::bump_bounded(&mut bucket.blocked_domains, rec.qname, 1);
            }
            "FilteredSafeSearch" => {
                bucket.replaced_safesearch = bucket.replaced_safesearch.saturating_add(1);
            }
            _ => {}
        }

        if !rec.upstream.is_empty() {
            HourBucket::bump_bounded(&mut bucket.upstream_count, rec.upstream, 1);
            HourBucket::bump_bounded(&mut bucket.upstream_us, rec.upstream, elapsed_us);
        }

        guard.dirty = true;
    }

    pub fn reset(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.buckets.clear();
        guard.dirty = false;
        let _ = fs::remove_file(&self.persist_path);
    }

    pub fn flush_if_dirty(&self) {
        let cur_hour = now_unix_secs() / 3600;
        let snapshot = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !guard.dirty {
                return;
            }
            for b in &mut guard.buckets {
                if b.hour_id < cur_hour {
                    b.compact_domains(PAST_HOUR_DOMAIN_LIMIT);
                }
            }
            guard.dirty = false;
            guard.buckets.clone()
        };
        let mut root = JsonValue::object();
        root.insert(
            "buckets",
            JsonValue::Array(snapshot.iter().map(HourBucket::to_json).collect()),
        );
        let _ = write_atomic(&self.persist_path, root.to_compact_string().as_bytes(), 0o600);
    }

    /// Computes the `/control/stats` JSON snapshot over
    /// `window_ms` (defaulting to `configured_interval_ms`, overridable via `?recent=`).
    pub fn to_api_json(&self, configured_interval_ms: u64, recent_ms: Option<u64>) -> JsonValue {
        let window_ms = recent_ms
            .filter(|&r| r > 0)
            .unwrap_or(configured_interval_ms.max(3_600_000));
        let hours = ((window_ms / 3_600_000) as usize).clamp(1, MAX_HOURS);
        let use_days = hours > 48;
        let num_points = if use_days { hours.div_ceil(24) } else { hours };

        let cur_hour = now_unix_secs() / 3600;
        let start_hour = cur_hour.saturating_sub(hours as u64 - 1);

        let guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut series_q = vec![0u64; num_points];
        let mut series_blk = vec![0u64; num_points];
        let mut series_sb = vec![0u64; num_points];
        let mut series_par = vec![0u64; num_points];

        let mut total_q = 0u64;
        let mut total_blk = 0u64;
        let mut total_sb = 0u64;
        let mut total_ss = 0u64;
        let mut total_par = 0u64;
        let mut total_us = 0u64;

        let mut agg_queried: HashMap<String, u64> = HashMap::new();
        let mut agg_blocked: HashMap<String, u64> = HashMap::new();
        let mut agg_clients: HashMap<String, u64> = HashMap::new();
        let mut agg_up_cnt: HashMap<String, u64> = HashMap::new();
        let mut agg_up_us: HashMap<String, u64> = HashMap::new();

        for b in &guard.buckets {
            if b.hour_id < start_hour || b.hour_id > cur_hour {
                continue;
            }
            let offset_h = (b.hour_id - start_hour) as usize;
            let idx = if use_days {
                (offset_h / 24).min(num_points - 1)
            } else {
                offset_h.min(num_points - 1)
            };
            series_q[idx] += b.dns_queries;
            series_blk[idx] += b.blocked_filtering;
            series_sb[idx] += b.replaced_safebrowsing;
            series_par[idx] += b.replaced_parental;

            total_q += b.dns_queries;
            total_blk += b.blocked_filtering;
            total_sb += b.replaced_safebrowsing;
            total_ss += b.replaced_safesearch;
            total_par += b.replaced_parental;
            total_us += b.total_elapsed_us;

            merge_counts(&mut agg_queried, &b.queried_domains);
            merge_counts(&mut agg_blocked, &b.blocked_domains);
            merge_counts(&mut agg_clients, &b.clients);
            merge_counts(&mut agg_up_cnt, &b.upstream_count);
            merge_counts(&mut agg_up_us, &b.upstream_us);
        }

        let avg_processing_sec = if total_q > 0 {
            (total_us as f64 / total_q as f64) / 1_000_000.0
        } else {
            0.0
        };

        let mut up_avg_entries: Vec<(String, f64)> = agg_up_cnt
            .iter()
            .map(|(up, &cnt)| {
                let sum_us = agg_up_us.get(up).copied().unwrap_or(0);
                let avg_s = if cnt > 0 {
                    (sum_us as f64 / cnt as f64) / 1_000_000.0
                } else {
                    0.0
                };
                (up.clone(), avg_s)
            })
            .collect();
        up_avg_entries.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));

        let mut root = JsonValue::object();
        root.insert("time_units", if use_days { "days" } else { "hours" }.into());
        root.insert("num_dns_queries", total_q.into());
        root.insert("num_blocked_filtering", total_blk.into());
        root.insert("num_replaced_safebrowsing", total_sb.into());
        root.insert("num_replaced_safesearch", total_ss.into());
        root.insert("num_replaced_parental", total_par.into());
        root.insert("avg_processing_time", avg_processing_sec.into());
        root.insert("top_queried_domains", top_n_json(agg_queried, TOP_LIMIT));
        root.insert("top_blocked_domains", top_n_json(agg_blocked, TOP_LIMIT));
        root.insert("top_clients", top_n_json(agg_clients, TOP_LIMIT));
        root.insert(
            "top_upstreams_responses",
            top_n_json(agg_up_cnt, TOP_LIMIT),
        );
        root.insert(
            "top_upstreams_avg_time",
            JsonValue::Array(
                up_avg_entries
                    .into_iter()
                    .take(TOP_LIMIT)
                    .map(|(k, v)| {
                        let mut item = JsonValue::object();
                        item.insert(k, v.into());
                        item
                    })
                    .collect(),
            ),
        );
        root.insert("dns_queries", u64_vec_json(&series_q));
        root.insert("blocked_filtering", u64_vec_json(&series_blk));
        root.insert("replaced_safebrowsing", u64_vec_json(&series_sb));
        root.insert("replaced_parental", u64_vec_json(&series_par));
        root
    }
}

fn trim_map_top_n(map: &mut HashMap<String, u64>, limit: usize) {
    if map.len() <= limit {
        return;
    }
    let mut pairs: Vec<(String, u64)> = map.drain().collect();
    pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    pairs.truncate(limit);
    map.extend(pairs);
    map.shrink_to_fit();
}

fn merge_counts(dst: &mut HashMap<String, u64>, src: &HashMap<String, u64>) {
    for (k, &v) in src {
        *dst.entry(k.clone()).or_insert(0) += v;
    }
}

fn top_n_json(map: HashMap<String, u64>, limit: usize) -> JsonValue {
    let mut pairs: Vec<(String, u64)> = map.into_iter().collect();
    pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    JsonValue::Array(
        pairs
            .into_iter()
            .take(limit)
            .map(|(k, v)| {
                let mut o = JsonValue::object();
                o.insert(k, v.into());
                o
            })
            .collect(),
    )
}

fn u64_vec_json(list: &[u64]) -> JsonValue {
    JsonValue::Array(list.iter().map(|&v| JsonValue::from(v)).collect())
}

fn map_to_json(map: &HashMap<String, u64>) -> JsonValue {
    let mut o = JsonValue::object();
    for (k, &v) in map {
        o.insert(k.clone(), v.into());
    }
    o
}

fn json_to_map(v: Option<&JsonValue>) -> HashMap<String, u64> {
    let mut out = HashMap::new();
    if let Some(entries) = v.and_then(JsonValue::as_object) {
        for (k, val) in entries {
            if let Some(n) = val.as_u64() {
                out.insert(k.clone(), n);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregates_and_persists_hourly_stats() {
        let path = std::env::temp_dir().join(format!("netbee_stats_{}.json", std::process::id()));
        let stats = DnsStats::load(path.clone());
        stats.record(StatsRecord {
            enabled: true,
            ignored_domains: &[],
            client_key: "192.168.10.50",
            qname: "example.com",
            reason: "NotFilteredNotFound",
            upstream: "1.1.1.1",
            elapsed_ms: 12.0,
        });
        stats.record(StatsRecord {
            enabled: true,
            ignored_domains: &[],
            client_key: "192.168.10.50",
            qname: "ads.example.com",
            reason: "FilteredBlackList",
            upstream: "",
            elapsed_ms: 0.4,
        });
        stats.flush_if_dirty();

        let reloaded = DnsStats::load(path.clone());
        let api = reloaded.to_api_json(86_400_000, None);
        assert_eq!(api.get_u64("num_dns_queries"), Some(2));
        assert_eq!(api.get_u64("num_blocked_filtering"), Some(1));
        assert_eq!(api.get_str("time_units"), Some("hours"));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn compacts_past_hour_domains_while_preserving_totals() {
        let mut bucket = HourBucket::new(100);
        for i in 0..200u64 {
            bucket.dns_queries += i + 1;
            bucket
                .queried_domains
                .insert(format!("d{i}.example.com"), i + 1);
            bucket
                .blocked_domains
                .insert(format!("ad{i}.example.com"), i + 1);
        }
        let orig_total = bucket.dns_queries;
        bucket.compact_domains(PAST_HOUR_DOMAIN_LIMIT);
        assert_eq!(bucket.dns_queries, orig_total);
        assert_eq!(bucket.queried_domains.len(), PAST_HOUR_DOMAIN_LIMIT);
        assert_eq!(bucket.blocked_domains.len(), PAST_HOUR_DOMAIN_LIMIT);
        assert_eq!(bucket.queried_domains.get("d199.example.com"), Some(&200));
        assert!(bucket.queried_domains.get("d0.example.com").is_none());
    }
}

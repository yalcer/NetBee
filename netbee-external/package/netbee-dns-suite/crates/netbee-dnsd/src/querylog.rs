// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Fixed-capacity RAM ring-buffer DNS Query Log (zero SD-card writes).
//!
//! Implements NetBee DNS `/control/querylog` JSON schema and filtering
//! semantics (`limit`, `offset`, `search`, `response_status`, repeated
//! `reason`, `older_than`, `anonymize_client_ip`, `ignored`).

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

use netbee_ipc::json::JsonValue;
use netbee_ipc::netutil::{format_rfc3339_utc, now_unix_secs, parse_rfc3339_utc};

use crate::dns_wire::{qtype_name, rcode_name, ParsedAnswer};

#[derive(Debug, Clone)]
pub struct QueryLogEntry {
    pub time_unix: u64,
    pub time_iso: String,
    pub elapsed_ms: f64,
    pub client: String,
    pub client_name: String,
    pub qname: String,
    pub qtype: String,
    pub answers: Vec<ParsedAnswer>,
    pub reason: String,
    pub filter_id: Option<u64>,
    pub rule: String,
    pub service_name: String,
    pub status: String,
    pub upstream: String,
    pub cached: bool,
}

impl QueryLogEntry {
    pub fn to_json(&self) -> JsonValue {
        let mut q = JsonValue::object();
        q.insert("name", self.qname.clone().into());
        q.insert("type", self.qtype.clone().into());
        q.insert("class", "IN".into());

        let ans_arr = JsonValue::Array(
            self.answers
                .iter()
                .map(|a| {
                    let mut ao = JsonValue::object();
                    ao.insert("type", qtype_name(a.rtype).into());
                    ao.insert("value", a.value.clone().into());
                    ao.insert("ttl", a.ttl.into());
                    ao
                })
                .collect(),
        );

        let mut cinfo = JsonValue::object();
        cinfo.insert("name", self.client_name.clone().into());
        cinfo.insert("whois", JsonValue::object());

        let rules = if !self.rule.is_empty() {
            let mut ro = JsonValue::object();
            ro.insert("filter_list_id", self.filter_id.unwrap_or(0).into());
            ro.insert("text", self.rule.clone().into());
            JsonValue::Array(vec![ro])
        } else {
            JsonValue::Array(Vec::new())
        };

        let mut o = JsonValue::object();
        o.insert("time", self.time_iso.clone().into());
        o.insert("elapsedMs", format!("{:.2}", self.elapsed_ms).into());
        o.insert("client", self.client.clone().into());
        o.insert("client_info", cinfo);
        o.insert("question", q);
        o.insert("answer", ans_arr);
        o.insert("reason", self.reason.clone().into());
        o.insert("rules", rules);
        if let Some(fid) = self.filter_id {
            o.insert("filterId", fid.into());
        }
        if !self.rule.is_empty() {
            o.insert("rule", self.rule.clone().into());
        }
        if !self.service_name.is_empty() {
            o.insert("service_name", self.service_name.clone().into());
        }
        o.insert("status", self.status.clone().into());
        o.insert("upstream", self.upstream.clone().into());
        o.insert("cached", self.cached.into());
        o
    }
}

pub struct QueryLogParams<'a> {
    pub limit: usize,
    pub offset: usize,
    pub search: &'a str,
    pub response_status: &'a str,
    pub reasons: &'a [&'a str],
    pub older_than: Option<&'a str>,
}

pub struct QueryLogRecord<'a> {
    pub enabled: bool,
    pub max_entries: usize,
    pub anonymize: bool,
    pub ignored_domains: &'a [String],
    pub client_ip: IpAddr,
    pub client_name: &'a str,
    pub qname: &'a str,
    pub qtype: u16,
    pub rcode: u8,
    pub answers: Vec<ParsedAnswer>,
    pub reason: &'a str,
    pub filter_id: Option<u64>,
    pub rule: &'a str,
    pub service_name: &'a str,
    pub upstream: &'a str,
    pub cached: bool,
    pub elapsed_ms: f64,
}

pub struct QueryLog {
    entries: Mutex<VecDeque<QueryLogEntry>>,
}

impl QueryLog {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(VecDeque::with_capacity(512)),
        }
    }

    pub fn record(&self, rec: QueryLogRecord<'_>) {
        if !rec.enabled || rec.max_entries == 0 {
            return;
        }
        if domain_is_ignored(rec.qname, rec.ignored_domains) {
            return;
        }

        let now = now_unix_secs();
        let client_str = if rec.anonymize {
            anonymize_ip(rec.client_ip)
        } else {
            rec.client_ip.to_string()
        };

        let entry = QueryLogEntry {
            time_unix: now,
            time_iso: format_rfc3339_utc(now),
            elapsed_ms: rec.elapsed_ms,
            client: client_str,
            client_name: rec.client_name.to_string(),
            qname: rec.qname.to_string(),
            qtype: qtype_name(rec.qtype),
            answers: rec.answers,
            reason: rec.reason.to_string(),
            filter_id: rec.filter_id,
            rule: rec.rule.to_string(),
            service_name: rec.service_name.to_string(),
            status: rcode_name(rec.rcode).to_string(),
            upstream: rec.upstream.to_string(),
            cached: rec.cached,
        };

        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.push_front(entry);
        let cap = rec.max_entries.clamp(100, 50_000);
        while guard.len() > cap {
            guard.pop_back();
        }
        if guard.capacity() > cap.saturating_mul(2).max(1024) {
            guard.shrink_to(cap);
        }
    }

    pub fn clear(&self) {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.clear();
        guard.shrink_to(512);
    }

    pub fn query_json(&self, params: &QueryLogParams<'_>) -> JsonValue {
        let guard = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let search_low = params.search.trim().to_ascii_lowercase();
        let older_ts = params.older_than.and_then(parse_rfc3339_utc);
        let limit = params.limit.clamp(1, 1000);

        let mut matched: Vec<JsonValue> = Vec::with_capacity(limit.min(guard.len()));
        let mut skipped = 0usize;
        let mut oldest_str = String::new();

        for entry in guard.iter() {
            if let Some(ot) = older_ts {
                if entry.time_unix >= ot {
                    continue;
                }
            }
            if !matches_response_status(&entry.reason, params.response_status) {
                continue;
            }
            if !params.reasons.is_empty()
                && !params
                    .reasons
                    .iter()
                    .any(|r| entry.reason.eq_ignore_ascii_case(r))
            {
                continue;
            }
            if !search_low.is_empty()
                && !entry.qname.contains(&search_low)
                && !entry.client.to_ascii_lowercase().contains(&search_low)
                && !entry.client_name.to_ascii_lowercase().contains(&search_low)
            {
                continue;
            }
            if skipped < params.offset {
                skipped += 1;
                continue;
            }
            oldest_str = entry.time_iso.clone();
            matched.push(entry.to_json());
            if matched.len() >= limit {
                break;
            }
        }

        let mut root = JsonValue::object();
        root.insert("data", JsonValue::Array(matched));
        root.insert("oldest", oldest_str.into());
        root
    }
}

fn matches_response_status(reason: &str, status_filter: &str) -> bool {
    match status_filter.trim() {
        "" | "all" => true,
        "filtered" => reason.starts_with("Filtered") || reason.starts_with("Rewrite"),
        "blocked" => reason.starts_with("Filtered"),
        "blocked_safebrowsing" => reason == "FilteredSafeBrowsing",
        "blocked_parental" => reason == "FilteredParental",
        "safe_search" => reason == "FilteredSafeSearch",
        "whitelisted" => reason == "NotFilteredWhiteList",
        "rewritten" => reason.starts_with("Rewrite"),
        "processed" => !reason.starts_with("Filtered"),
        _ => true,
    }
}

fn anonymize_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            Ipv4Addr::new(o[0], o[1], o[2], 0).to_string()
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            Ipv6Addr::new(s[0], s[1], s[2], s[3] & 0xff00, 0, 0, 0, 0).to_string()
        }
    }
}

pub fn domain_is_ignored(qname_lower: &str, ignored: &[String]) -> bool {
    ignored.iter().any(|pat| {
        let p = pat.trim().trim_matches('.').to_ascii_lowercase();
        if p.is_empty() {
            return false;
        }
        let p = p
            .strip_prefix("||")
            .unwrap_or(&p)
            .trim_end_matches('^');
        qname_lower == p
            || (qname_lower.len() > p.len()
                && qname_lower.ends_with(p)
                && qname_lower.as_bytes()[qname_lower.len() - p.len() - 1] == b'.')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_filters_and_anonymizes() {
        let ql = QueryLog::new();
        ql.record(QueryLogRecord {
            enabled: true,
            max_entries: 100,
            anonymize: true,
            ignored_domains: &[],
            client_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 10, 55)),
            client_name: "phone",
            qname: "ads.example.com",
            qtype: 1,
            rcode: 0,
            answers: Vec::new(),
            reason: "FilteredBlackList",
            filter_id: Some(1),
            rule: "||ads.example.com^",
            service_name: "",
            upstream: "",
            cached: false,
            elapsed_ms: 0.25,
        });
        ql.record(QueryLogRecord {
            enabled: true,
            max_entries: 100,
            anonymize: false,
            ignored_domains: &[],
            client_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 10, 55)),
            client_name: "phone",
            qname: "github.com",
            qtype: 1,
            rcode: 0,
            answers: Vec::new(),
            reason: "NotFilteredNotFound",
            filter_id: None,
            rule: "",
            service_name: "",
            upstream: "1.1.1.1",
            cached: true,
            elapsed_ms: 0.10,
        });

        let res = ql.query_json(&QueryLogParams {
            limit: 20,
            offset: 0,
            search: "",
            response_status: "blocked",
            reasons: &[],
            older_than: None,
        });
        let data = res.get_array("data").unwrap();
        assert_eq!(data.len(), 1);
        assert_eq!(data[0].get_str("client"), Some("192.168.10.0"));
        assert_eq!(
            data[0].get("question").unwrap().get_str("name"),
            Some("ads.example.com")
        );
    }
}

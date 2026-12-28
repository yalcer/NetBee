// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Clean-room Blocked Services catalog loader (`/usr/share/netbee/blocked-services.json`)
//! and per-day pause-schedule evaluator.
//!
//! Matches all 142 Hive service icon IDs so the Services Grid in Hive renders
//! every tile seamlessly while keeping service rule definitions 100% clean-room
//! AGPL-3.0-only NetBee OS data.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use netbee_ipc::json::{self, JsonValue};
use netbee_ipc::netutil::now_unix_secs;

#[derive(Debug, Clone)]
pub struct ServiceEntry {
    pub id: String,
    pub name: String,
    pub group_id: String,
    pub rules: Vec<String>,
    /// Extracted normalized domain suffixes for O(labels) lookup.
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ServiceCatalog {
    pub services: Vec<ServiceEntry>,
    pub groups: Vec<String>,
    /// Maps lowercase domain suffix -> list of service IDs that block it.
    domain_to_services: HashMap<String, Vec<String>>,
}

/// Pause window for one weekday (`start`..`end` in milliseconds since midnight).
#[derive(Debug, Clone, Copy, Default)]
pub struct PauseWindow {
    pub start_ms: u64,
    pub end_ms: u64,
}

#[derive(Debug, Clone, Default)]
pub struct WeeklyPauseSchedule {
    /// 0 = Sunday .. 6 = Saturday.
    pub days: [Option<PauseWindow>; 7],
}

impl WeeklyPauseSchedule {
    /// Returns true if blocking is currently paused according to the configured
    /// weekly schedule (AdGuardHome schedule semantics: schedule defines when
    /// service blocking is *paused*).
    pub fn is_paused_now(&self) -> bool {
        let now = now_unix_secs();
        // 1970-01-01 was a Thursday (weekday index 4 where Sunday = 0).
        let day_num = now / 86_400;
        let weekday = ((day_num + 4) % 7) as usize;
        let Some(win) = self.days[weekday] else {
            return false;
        };
        if win.start_ms == 0 && win.end_ms == 0 {
            return false;
        }
        let ms_of_day = (now % 86_400) * 1000;
        if win.start_ms <= win.end_ms {
            ms_of_day >= win.start_ms && ms_of_day < win.end_ms
        } else {
            // Wrap-around window (e.g. 22:00..06:00)
            ms_of_day >= win.start_ms || ms_of_day < win.end_ms
        }
    }
}

impl ServiceCatalog {
    /// Loads the clean-room catalog JSON from `path` (falling back to the
    /// embedded catalog compiled into the binary if the file is absent in tests).
    pub fn load(path: &Path) -> Self {
        let raw = fs::read_to_string(path)
            .unwrap_or_else(|_| include_str!("../../../catalog/blocked-services.json").to_string());
        Self::parse_json(&raw)
    }

    pub fn parse_json(raw: &str) -> Self {
        let Ok(root) = json::parse(raw) else {
            return Self::default();
        };
        let mut services = Vec::new();
        let mut group_set = HashSet::new();
        let mut groups = Vec::new();
        let mut domain_to_services: HashMap<String, Vec<String>> = HashMap::new();

        if let Some(arr) = root.get_array("blocked_services") {
            for item in arr {
                let Some(id) = item.get_str("id") else {
                    continue;
                };
                let name = item.get_str("name").unwrap_or(id).to_string();
                let group_id = item.get_str("group_id").unwrap_or("other").to_string();
                let rules = item.get_string_vec("rules").unwrap_or_default();
                let mut domains = Vec::with_capacity(rules.len());
                for r in &rules {
                    if let Some(dom) = extract_plain_domain(r) {
                        domain_to_services
                            .entry(dom.clone())
                            .or_default()
                            .push(id.to_string());
                        domains.push(dom);
                    }
                }
                if group_set.insert(group_id.clone()) {
                    groups.push(group_id.clone());
                }
                services.push(ServiceEntry {
                    id: id.to_string(),
                    name,
                    group_id,
                    rules,
                    domains,
                });
            }
        }
        groups.sort();
        Self {
            services,
            groups,
            domain_to_services,
        }
    }

    /// Checks whether `qname_lower` belongs to any service ID in `active_ids`.
    /// Returns `(service_id, matched_rule)` on match.
    pub fn match_domain(
        &self,
        qname_lower: &str,
        active_ids: &HashSet<String>,
    ) -> Option<(String, String)> {
        if active_ids.is_empty() {
            return None;
        }
        let mut candidate = qname_lower;
        loop {
            if let Some(svc_list) = self.domain_to_services.get(candidate) {
                for sid in svc_list {
                    if active_ids.contains(sid) {
                        return Some((sid.clone(), format!("||{candidate}^")));
                    }
                }
            }
            match candidate.find('.') {
                Some(dot) => candidate = &candidate[dot + 1..],
                None => break,
            }
        }
        None
    }

    /// Builds the `/control/blocked_services/all` JSON payload expected by Hive.
    pub fn to_api_json(&self) -> JsonValue {
        let mut root = JsonValue::object();
        let svcs = self
            .services
            .iter()
            .map(|s| {
                let mut o = JsonValue::object();
                o.insert("id", s.id.clone().into());
                o.insert("name", s.name.clone().into());
                o.insert("group_id", s.group_id.clone().into());
                o.insert(
                    "rules",
                    JsonValue::Array(s.rules.iter().map(|r| JsonValue::Str(r.clone())).collect()),
                );
                o
            })
            .collect();
        let grps = self
            .groups
            .iter()
            .map(|g| {
                let mut o = JsonValue::object();
                o.insert("id", g.clone().into());
                o
            })
            .collect();
        root.insert("blocked_services", JsonValue::Array(svcs));
        root.insert("groups", JsonValue::Array(grps));
        root
    }
}

fn extract_plain_domain(rule: &str) -> Option<String> {
    let trimmed = rule.trim().to_ascii_lowercase();
    let body = trimmed
        .strip_prefix("||")
        .unwrap_or(&trimmed)
        .trim_end_matches('^')
        .trim_matches('.');
    if body.is_empty() || body.contains(['*', '/', '$', ' ']) {
        return None;
    }
    Some(body.to_string())
}

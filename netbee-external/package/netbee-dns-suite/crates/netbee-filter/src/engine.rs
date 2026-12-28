// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! High-speed, memory-compact DNS AdBlock/Hosts/Wildcard/Regex filtering engine
//! with `$important`, `$dnstype`, `$client`, `$denyallow`, `$dnsrewrite`, and
//! `$badfilter` modifier support.
//!
//! Designed for O(labels) hot-path lookups (< 5 us) and lock-free snapshot
//! swaps when filter lists refresh in the background.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use crate::regex_nfa::NfaRegex;

/// Synthetic filter ID used for user custom rules (`user_rules[]`), matching AdGuardHome (`0`).
pub const USER_RULES_FILTER_ID: u64 = 0;

#[derive(Debug, Clone)]
pub struct FilterRuleHit {
    pub filter_id: u64,
    pub rule: String,
}

#[derive(Debug, Clone)]
pub enum FilterDecision {
    Allow,
    Whitelist(FilterRuleHit),
    Block(FilterRuleHit),
    DnsRewrite {
        rcode: Option<String>,
        rtype: Option<String>,
        value: Option<String>,
        hit: FilterRuleHit,
    },
}

#[derive(Debug, Clone)]
struct SimpleRuleEntry {
    filter_id: u64,
    exact_only: bool,
}

#[derive(Debug, Clone)]
enum PatternMatcher {
    DomainSuffix(Box<str>),
    ExactDomain(Box<str>),
    Regex(NfaRegex),
}

impl PatternMatcher {
    fn matches(&self, qname_lower: &str) -> bool {
        match self {
            PatternMatcher::ExactDomain(d) => qname_lower == d.as_ref(),
            PatternMatcher::DomainSuffix(d) => {
                let s = d.as_ref();
                qname_lower == s
                    || (qname_lower.len() > s.len()
                        && qname_lower.ends_with(s)
                        && qname_lower.as_bytes()[qname_lower.len() - s.len() - 1] == b'.')
            }
            PatternMatcher::Regex(rx) => rx.is_match(qname_lower),
        }
    }
}

#[derive(Debug, Clone)]
struct ComplexRule {
    filter_id: u64,
    raw: String,
    is_exception: bool,
    important: bool,
    matcher: PatternMatcher,
    dnstype_include: Vec<String>,
    dnstype_exclude: Vec<String>,
    client_include: Vec<String>,
    client_exclude: Vec<String>,
    denyallow: Vec<String>,
    dnsrewrite: Option<(Option<String>, Option<String>, Option<String>)>,
}

impl ComplexRule {
    fn matches(&self, qname_lower: &str, qtype_upper: &str, client_keys: &[String]) -> bool {
        if !self.matcher.matches(qname_lower) {
            return false;
        }
        if !self.dnstype_include.is_empty()
            && !self.dnstype_include.iter().any(|t| t == qtype_upper)
        {
            return false;
        }
        if self.dnstype_exclude.iter().any(|t| t == qtype_upper) {
            return false;
        }
        if !self.client_include.is_empty()
            && !self
                .client_include
                .iter()
                .any(|c| client_matches_token(client_keys, c))
        {
            return false;
        }
        if self
            .client_exclude
            .iter()
            .any(|c| client_matches_token(client_keys, c))
        {
            return false;
        }
        if self.denyallow.iter().any(|dom| {
            qname_lower == dom
                || (qname_lower.len() > dom.len()
                    && qname_lower.ends_with(dom)
                    && qname_lower.as_bytes()[qname_lower.len() - dom.len() - 1] == b'.')
        }) {
            return false;
        }
        true
    }
}

/// Immutable compiled filter snapshot swapped atomically via `Arc` on reload.
#[derive(Default)]
pub struct FilterSnapshot {
    domain_block: HashMap<Box<str>, SimpleRuleEntry>,
    domain_allow: HashMap<Box<str>, SimpleRuleEntry>,
    domain_important_block: HashMap<Box<str>, SimpleRuleEntry>,
    domain_important_allow: HashMap<Box<str>, SimpleRuleEntry>,
    complex_important_allow: Vec<ComplexRule>,
    complex_important_block: Vec<ComplexRule>,
    complex_allow: Vec<ComplexRule>,
    complex_block: Vec<ComplexRule>,
    complex_rewrite: Vec<ComplexRule>,
    /// Local threat-list domain sets for SafeBrowsing & Parental Control (zero cloud APIs).
    safebrowsing_domains: HashSet<Box<str>>,
    parental_domains: HashSet<Box<str>>,
    pub total_rules: usize,
}

pub struct FilterBuilder {
    snap: FilterSnapshot,
    badfilters: HashSet<String>,
}

impl FilterBuilder {
    pub fn new() -> Self {
        Self {
            snap: FilterSnapshot::default(),
            badfilters: HashSet::new(),
        }
    }

    /// Parses all lines from a filter subscription or user rules list,
    /// returning the count of valid active rules ingested.
    pub fn add_text(&mut self, filter_id: u64, whitelist_list: bool, text: &str) -> u64 {
        let mut count = 0u64;
        for line in text.lines() {
            if self.add_line(filter_id, whitelist_list, line) {
                count += 1;
            }
        }
        count
    }

    /// Loads plain domains or adblock/hosts lines into the local SafeBrowsing set.
    pub fn add_safebrowsing_text(&mut self, text: &str) {
        for line in text.lines() {
            if let Some(dom) = extract_threat_domain(line) {
                self.snap.safebrowsing_domains.insert(dom.into_boxed_str());
            }
        }
    }

    /// Loads plain domains or adblock/hosts lines into the local Parental Control set.
    pub fn add_parental_text(&mut self, text: &str) {
        for line in text.lines() {
            if let Some(dom) = extract_threat_domain(line) {
                self.snap.parental_domains.insert(dom.into_boxed_str());
            }
        }
    }

    pub fn add_line(&mut self, filter_id: u64, whitelist_list: bool, raw_line: &str) -> bool {
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('!')
            || trimmed.starts_with('#')
            || trimmed.starts_with('[')
        {
            return false;
        }
        // Cosmetic element-hiding rules (`##`, `#@#`, `#?#`) do not apply to DNS.
        if trimmed.contains("##") || trimmed.contains("#@#") || trimmed.contains("#?#") {
            return false;
        }

        // Handle `/etc/hosts` format: `0.0.0.0 tracker.example.com # comment`
        if let Some(hosts_domains) = try_parse_hosts_line(trimmed) {
            let mut added = false;
            for dom in hosts_domains {
                if whitelist_list {
                    self.snap.domain_allow.entry(dom.into_boxed_str()).or_insert(SimpleRuleEntry {
                        filter_id,
                        exact_only: false,
                    });
                } else {
                    self.snap.domain_block.entry(dom.into_boxed_str()).or_insert(SimpleRuleEntry {
                        filter_id,
                        exact_only: false,
                    });
                }
                self.snap.total_rules += 1;
                added = true;
            }
            return added;
        }

        // Split optional `$modifiers` suffix (ignoring `$` inside `/regex/`).
        let (pattern_part, modifiers_part) = split_adblock_modifiers(trimmed);
        let mut is_exception = whitelist_list;
        let pat_body = if let Some(rest) = pattern_part.strip_prefix("@@") {
            is_exception = true;
            rest
        } else {
            pattern_part
        };

        // Parse modifiers
        let mut important = false;
        let mut is_badfilter = false;
        let mut dnstype_include = Vec::new();
        let mut dnstype_exclude = Vec::new();
        let mut client_include = Vec::new();
        let mut client_exclude = Vec::new();
        let mut denyallow = Vec::new();
        let mut dnsrewrite: Option<(Option<String>, Option<String>, Option<String>)> = None;

        if let Some(mods) = modifiers_part {
            for m in mods.split(',') {
                let m = m.trim();
                if m.is_empty() {
                    continue;
                }
                if m.eq_ignore_ascii_case("important") {
                    important = true;
                } else if m.eq_ignore_ascii_case("badfilter") {
                    is_badfilter = true;
                } else if let Some(val) = strip_prefix_ci(m, "dnstype=") {
                    for tok in val.split('|') {
                        let t = tok.trim();
                        if let Some(neg) = t.strip_prefix('~') {
                            dnstype_exclude.push(neg.to_ascii_uppercase());
                        } else if !t.is_empty() {
                            dnstype_include.push(t.to_ascii_uppercase());
                        }
                    }
                } else if let Some(val) = strip_prefix_ci(m, "client=") {
                    let unquoted = val.trim_matches('\'').trim_matches('"');
                    for tok in unquoted.split('|') {
                        let t = tok.trim().trim_matches('\'').trim_matches('"');
                        if let Some(neg) = t.strip_prefix('~') {
                            client_exclude.push(neg.to_ascii_lowercase());
                        } else if !t.is_empty() {
                            client_include.push(t.to_ascii_lowercase());
                        }
                    }
                } else if let Some(val) = strip_prefix_ci(m, "denyallow=") {
                    for tok in val.split('|') {
                        let t = tok.trim().trim_matches('.').to_ascii_lowercase();
                        if !t.is_empty() {
                            denyallow.push(t);
                        }
                    }
                } else if let Some(val) = strip_prefix_ci(m, "dnsrewrite=") {
                    dnsrewrite = Some(parse_dnsrewrite_spec(val));
                }
            }
        }

        if is_badfilter {
            self.badfilters.insert(pattern_part.to_ascii_lowercase());
            return true;
        }

        let has_complex_modifiers = !dnstype_include.is_empty()
            || !dnstype_exclude.is_empty()
            || !client_include.is_empty()
            || !client_exclude.is_empty()
            || !denyallow.is_empty()
            || dnsrewrite.is_some();

        // Fast-path: pure domain rule (`||example.com^`, `||example.com^$important`, or plain `example.com`)
        if !has_complex_modifiers {
            if let Some((dom, exact_only)) = try_parse_simple_domain_pattern(pat_body) {
                let target = match (is_exception, important) {
                    (true, true) => &mut self.snap.domain_important_allow,
                    (false, true) => &mut self.snap.domain_important_block,
                    (true, false) => &mut self.snap.domain_allow,
                    (false, false) => &mut self.snap.domain_block,
                };
                target.entry(dom.into_boxed_str()).or_insert(SimpleRuleEntry {
                    filter_id,
                    exact_only,
                });
                self.snap.total_rules += 1;
                return true;
            }
        }

        // Complex rule path: `/regex/`, wildcard `||redlib.*^`, or modifier-bearing rule
        let matcher = if pat_body.starts_with('/') && pat_body.ends_with('/') && pat_body.len() > 2
        {
            let rx_body = &pat_body[1..pat_body.len() - 1];
            match NfaRegex::compile(rx_body) {
                Ok(rx) => PatternMatcher::Regex(rx),
                Err(_) => return false,
            }
        } else if let Some((dom, exact_only)) = try_parse_simple_domain_pattern(pat_body) {
            if exact_only {
                PatternMatcher::ExactDomain(dom.into_boxed_str())
            } else {
                PatternMatcher::DomainSuffix(dom.into_boxed_str())
            }
        } else {
            match NfaRegex::compile_adblock_wildcard(pat_body) {
                Ok(rx) => PatternMatcher::Regex(rx),
                Err(_) => return false,
            }
        };

        let rule = ComplexRule {
            filter_id,
            raw: trimmed.to_string(),
            is_exception,
            important,
            matcher,
            dnstype_include,
            dnstype_exclude,
            client_include,
            client_exclude,
            denyallow,
            dnsrewrite,
        };

        if rule.dnsrewrite.is_some() && !rule.is_exception {
            self.snap.complex_rewrite.push(rule);
        } else {
            match (rule.is_exception, rule.important) {
                (true, true) => self.snap.complex_important_allow.push(rule),
                (false, true) => self.snap.complex_important_block.push(rule),
                (true, false) => self.snap.complex_allow.push(rule),
                (false, false) => self.snap.complex_block.push(rule),
            }
        }
        self.snap.total_rules += 1;
        true
    }

    pub fn build(mut self) -> FilterSnapshot {
        // Apply `$badfilter` removals across simple domain tables and complex rules.
        for bf in &self.badfilters {
            let clean = bf.strip_prefix("@@").unwrap_or(bf);
            if let Some((dom, _)) = try_parse_simple_domain_pattern(clean) {
                self.snap.domain_block.remove(dom.as_str());
                self.snap.domain_allow.remove(dom.as_str());
                self.snap.domain_important_block.remove(dom.as_str());
                self.snap.domain_important_allow.remove(dom.as_str());
            }
            for bucket in [
                &mut self.snap.complex_block,
                &mut self.snap.complex_allow,
                &mut self.snap.complex_important_block,
                &mut self.snap.complex_important_allow,
            ] {
                bucket.retain(|r| !r.raw.to_ascii_lowercase().starts_with(bf.as_str()));
            }
        }
        self.snap.domain_block.shrink_to_fit();
        self.snap.domain_allow.shrink_to_fit();
        self.snap
    }
}

impl FilterSnapshot {
    /// Evaluates AdBlock/Hosts/Wildcard/Regex rules for `(qname_lower, qtype_upper, client_keys)`
    /// following exact AdGuardHome precedence.
    pub fn evaluate(
        &self,
        qname_lower: &str,
        qtype_upper: &str,
        client_keys: &[String],
    ) -> FilterDecision {
        // 1. `$important` allowlist beats everything.
        if let Some(hit) = lookup_domain_map(&self.domain_important_allow, qname_lower, true) {
            return FilterDecision::Whitelist(hit);
        }
        if let Some(r) = self
            .complex_important_allow
            .iter()
            .find(|r| r.matches(qname_lower, qtype_upper, client_keys))
        {
            return FilterDecision::Whitelist(FilterRuleHit {
                filter_id: r.filter_id,
                rule: r.raw.clone(),
            });
        }

        // 2. `$important` blocklist beats normal allowlist.
        if let Some(hit) = lookup_domain_map(&self.domain_important_block, qname_lower, false) {
            return FilterDecision::Block(hit);
        }
        if let Some(r) = self
            .complex_important_block
            .iter()
            .find(|r| r.matches(qname_lower, qtype_upper, client_keys))
        {
            return FilterDecision::Block(FilterRuleHit {
                filter_id: r.filter_id,
                rule: r.raw.clone(),
            });
        }

        // 3. Normal allowlist (`@@||...^` and whitelist subscriptions) beats normal blocklist.
        if let Some(hit) = lookup_domain_map(&self.domain_allow, qname_lower, true) {
            return FilterDecision::Whitelist(hit);
        }
        if let Some(r) = self
            .complex_allow
            .iter()
            .find(|r| r.matches(qname_lower, qtype_upper, client_keys))
        {
            return FilterDecision::Whitelist(FilterRuleHit {
                filter_id: r.filter_id,
                rule: r.raw.clone(),
            });
        }

        // 4. `$dnsrewrite` custom rules
        if let Some(r) = self
            .complex_rewrite
            .iter()
            .find(|r| r.matches(qname_lower, qtype_upper, client_keys))
        {
            if let Some((ref rcode, ref rtype, ref val)) = r.dnsrewrite {
                return FilterDecision::DnsRewrite {
                    rcode: rcode.clone(),
                    rtype: rtype.clone(),
                    value: val.clone(),
                    hit: FilterRuleHit {
                        filter_id: r.filter_id,
                        rule: r.raw.clone(),
                    },
                };
            }
        }

        // 5. Normal blocklist (domain suffix map first in O(labels), then complex wildcard/regex)
        if let Some(hit) = lookup_domain_map(&self.domain_block, qname_lower, false) {
            return FilterDecision::Block(hit);
        }
        if let Some(r) = self
            .complex_block
            .iter()
            .find(|r| r.matches(qname_lower, qtype_upper, client_keys))
        {
            return FilterDecision::Block(FilterRuleHit {
                filter_id: r.filter_id,
                rule: r.raw.clone(),
            });
        }

        FilterDecision::Allow
    }

    pub fn matches_safebrowsing(&self, qname_lower: &str) -> Option<String> {
        lookup_domain_set(&self.safebrowsing_domains, qname_lower)
    }

    pub fn matches_parental(&self, qname_lower: &str) -> Option<String> {
        lookup_domain_set(&self.parental_domains, qname_lower)
    }
}

fn lookup_domain_map(
    map: &HashMap<Box<str>, SimpleRuleEntry>,
    qname_lower: &str,
    is_allow: bool,
) -> Option<FilterRuleHit> {
    if map.is_empty() {
        return None;
    }
    let mut candidate = qname_lower;
    let mut is_exact = true;
    loop {
        if let Some(entry) = map.get(candidate) {
            if !entry.exact_only || is_exact {
                let rule = if is_allow {
                    format!("@@||{candidate}^")
                } else {
                    format!("||{candidate}^")
                };
                return Some(FilterRuleHit {
                    filter_id: entry.filter_id,
                    rule,
                });
            }
        }
        match candidate.find('.') {
            Some(dot) => {
                candidate = &candidate[dot + 1..];
                is_exact = false;
            }
            None => break,
        }
    }
    None
}

fn lookup_domain_set(set: &HashSet<Box<str>>, qname_lower: &str) -> Option<String> {
    if set.is_empty() {
        return None;
    }
    let mut candidate = qname_lower;
    loop {
        if set.contains(candidate) {
            return Some(format!("||{candidate}^"));
        }
        match candidate.find('.') {
            Some(dot) => candidate = &candidate[dot + 1..],
            None => break,
        }
    }
    None
}

/// Checks access control lists (`allowed_clients`, `disallowed_clients`, `blocked_hosts`).
/// Returns `true` if the query must be REFUSED.
pub fn is_access_denied(
    client_keys: &[String],
    qname_lower: &str,
    allowed_clients: &[String],
    disallowed_clients: &[String],
    blocked_hosts: &[String],
) -> bool {
    let allowed: Vec<&str> = allowed_clients
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .collect();
    if !allowed.is_empty()
        && !allowed
            .iter()
            .any(|tok| client_matches_token(client_keys, tok))
    {
        return true;
    }

    if disallowed_clients
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .any(|tok| client_matches_token(client_keys, tok))
    {
        return true;
    }

    for pat in blocked_hosts {
        let p = pat.trim().to_ascii_lowercase();
        if p.is_empty() || p.starts_with('#') {
            continue;
        }
        if let Some((dom, exact)) = try_parse_simple_domain_pattern(&p) {
            if exact {
                if qname_lower == dom {
                    return true;
                }
            } else if qname_lower == dom
                || (qname_lower.len() > dom.len()
                    && qname_lower.ends_with(&dom)
                    && qname_lower.as_bytes()[qname_lower.len() - dom.len() - 1] == b'.')
            {
                return true;
            }
        } else if let Ok(rx) = NfaRegex::compile_adblock_wildcard(&p) {
            if rx.is_match(qname_lower) {
                return true;
            }
        }
    }
    false
}

pub fn client_matches_token(client_keys: &[String], token: &str) -> bool {
    let tok = token.trim().to_ascii_lowercase();
    if tok.is_empty() {
        return false;
    }
    if tok.contains('/') {
        for key in client_keys {
            if let Ok(ip) = key.parse::<IpAddr>() {
                if ip_matches_cidr(ip, &tok) {
                    return true;
                }
            }
        }
        return false;
    }
    client_keys.iter().any(|k| k.eq_ignore_ascii_case(&tok))
}

fn ip_matches_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((addr_s, pref_s)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(pref) = pref_s.parse::<u8>() else {
        return false;
    };
    match (ip, addr_s.parse::<IpAddr>()) {
        (IpAddr::V4(a), Ok(IpAddr::V4(b))) if pref <= 32 => {
            let mask = if pref == 0 { 0 } else { !0u32 << (32 - pref) };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), Ok(IpAddr::V6(b))) if pref <= 128 => {
            let mask = if pref == 0 { 0 } else { !0u128 << (128 - pref) };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

fn split_adblock_modifiers(line: &str) -> (&str, Option<&str>) {
    // Do not split `$` inside `/regex/` patterns unless `$` follows the closing `/`.
    let search_from = if let Some(rest) = line.strip_prefix("@@/") {
        rest.rfind('/').map(|i| i + 4).unwrap_or(0)
    } else if let Some(rest) = line.strip_prefix('/') {
        rest.rfind('/').map(|i| i + 2).unwrap_or(0)
    } else {
        0
    };
    if let Some(rel) = line[search_from..].rfind('$') {
        let idx = search_from + rel;
        (&line[..idx], Some(&line[idx + 1..]))
    } else {
        (line, None)
    }
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn parse_dnsrewrite_spec(val: &str) -> (Option<String>, Option<String>, Option<String>) {
    let parts: Vec<&str> = val.split(';').collect();
    match parts.len() {
        1 => {
            let p = parts[0].trim();
            if p.eq_ignore_ascii_case("NXDOMAIN")
                || p.eq_ignore_ascii_case("REFUSED")
                || p.eq_ignore_ascii_case("NOERROR")
            {
                (Some(p.to_ascii_uppercase()), None, None)
            } else {
                (None, None, Some(p.to_string()))
            }
        }
        2 => (
            Some(parts[0].trim().to_ascii_uppercase()),
            Some(parts[1].trim().to_ascii_uppercase()),
            None,
        ),
        _ => (
            Some(parts[0].trim().to_ascii_uppercase()),
            Some(parts[1].trim().to_ascii_uppercase()),
            Some(parts[2].trim().to_string()),
        ),
    }
}

fn try_parse_hosts_line(line: &str) -> Option<Vec<String>> {
    let no_comment = line.split('#').next().unwrap_or("").trim();
    let mut parts = no_comment.split_whitespace();
    let first = parts.next()?;
    if first.parse::<IpAddr>().is_err() {
        return None;
    }
    let mut domains = Vec::new();
    for host in parts {
        let h = host.trim_matches('.').to_ascii_lowercase();
        if !h.is_empty()
            && h != "localhost"
            && h != "localhost.localdomain"
            && h != "broadcasthost"
            && h.contains('.')
            && is_clean_domain(&h)
        {
            domains.push(h);
        }
    }
    if domains.is_empty() {
        None
    } else {
        Some(domains)
    }
}

fn try_parse_simple_domain_pattern(pat: &str) -> Option<(String, bool)> {
    let lower = pat.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.contains(['*', '/', '?', '=', ':', ' ']) {
        return None;
    }
    if let Some(rest) = lower.strip_prefix("||") {
        let dom = rest.strip_suffix('^').unwrap_or(rest).trim_matches('.');
        if is_clean_domain(dom) {
            return Some((dom.to_string(), false));
        }
        return None;
    }
    if let Some(rest) = lower.strip_prefix('|') {
        let dom = rest
            .strip_suffix('|')
            .or_else(|| rest.strip_suffix('^'))
            .unwrap_or(rest)
            .trim_matches('.');
        if is_clean_domain(dom) {
            return Some((dom.to_string(), true));
        }
        return None;
    }
    let dom = lower.strip_suffix('^').unwrap_or(&lower).trim_matches('.');
    if is_clean_domain(dom) {
        return Some((dom.to_string(), false));
    }
    None
}

fn extract_threat_domain(line: &str) -> Option<String> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') || t.starts_with('!') {
        return None;
    }
    if let Some(hosts) = try_parse_hosts_line(t) {
        return hosts.into_iter().next();
    }
    try_parse_simple_domain_pattern(t).map(|(d, _)| d)
}

fn is_clean_domain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_precedence_wildcards_regex_and_modifiers() {
        let mut b = FilterBuilder::new();
        b.add_text(
            1,
            false,
            "\
! Comment line
0.0.0.0 tracker.example.com
||ads.example.org^
||redlib.*^
/^metric[0-9]+\\.telemetry\\.io$/
||override.me^$important
||only-aaaa.example.com^$dnstype=AAAA
||kid-only.example.com^$client='192.168.10.50'
||rw.example.com^$dnsrewrite=NOERROR;A;10.10.10.10
||bad-cancelled.com^
",
        );
        b.add_text(
            0,
            false,
            "\
@@||allowed.ads.example.org^
@@||override.me^
||bad-cancelled.com^$badfilter
",
        );
        let snap = b.build();

        let client_other = vec!["192.168.10.10".to_string()];
        let client_kid = vec!["192.168.10.50".to_string()];

        assert!(matches!(
            snap.evaluate("tracker.example.com", "A", &client_other),
            FilterDecision::Block(_)
        ));
        assert!(matches!(
            snap.evaluate("sub.ads.example.org", "A", &client_other),
            FilterDecision::Block(_)
        ));
        assert!(matches!(
            snap.evaluate("allowed.ads.example.org", "A", &client_other),
            FilterDecision::Whitelist(_)
        ));
        // `$important` block beats regular `@@` allowlist
        assert!(matches!(
            snap.evaluate("override.me", "A", &client_other),
            FilterDecision::Block(_)
        ));
        // User wildcard rule `||redlib.*^`
        assert!(matches!(
            snap.evaluate("redlib.catsarch.com", "A", &client_other),
            FilterDecision::Block(_)
        ));
        // Regex rule
        assert!(matches!(
            snap.evaluate("metric7.telemetry.io", "A", &client_other),
            FilterDecision::Block(_)
        ));
        // `$dnstype=AAAA`
        assert!(matches!(
            snap.evaluate("only-aaaa.example.com", "A", &client_other),
            FilterDecision::Allow
        ));
        assert!(matches!(
            snap.evaluate("only-aaaa.example.com", "AAAA", &client_other),
            FilterDecision::Block(_)
        ));
        // `$client`
        assert!(matches!(
            snap.evaluate("kid-only.example.com", "A", &client_other),
            FilterDecision::Allow
        ));
        assert!(matches!(
            snap.evaluate("kid-only.example.com", "A", &client_kid),
            FilterDecision::Block(_)
        ));
        // `$dnsrewrite`
        assert!(matches!(
            snap.evaluate("rw.example.com", "A", &client_other),
            FilterDecision::DnsRewrite { value: Some(ref v), .. } if v == "10.10.10.10"
        ));
        // `$badfilter` disabled the rule
        assert!(matches!(
            snap.evaluate("bad-cancelled.com", "A", &client_other),
            FilterDecision::Allow
        ));
    }
}

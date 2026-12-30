// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! High-speed, memory-compact DNS AdBlock/Hosts/Wildcard/Regex filtering engine
//! with `$important`, `$dnstype`, `$client`, `$denyallow`, `$dnsrewrite`, and
//! `$badfilter` modifier support.
//!
//! Designed for O(labels) hot-path lookups (< 5 us) and lock-free snapshot
//! swaps when filter lists refresh in the background.

use std::collections::HashSet;
use std::net::IpAddr;

use crate::regex_nfa::NfaRegex;

/// Synthetic filter ID used for user custom rules (`user_rules[]`, ID `0`).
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

const SLOT_FILTER_MASK: u16 = 0x3fff;
const SLOT_EXACT_ONLY: u16 = 0x4000;
const SLOT_SUBDOMAINS_ONLY: u16 = 0x8000;

#[derive(Debug, Clone, Copy)]
struct DomainSlot {
    offset: u32,
    len: u16,
    /// bits 0..13 = index into `filter_ids`, bit 14 = exact_only, bit 15 = subdomains_only
    meta: u16,
}

/// Memory-compact contiguous arena + sorted 8-byte slot index for plain domain
/// rules (`||domain^`, `|domain^`, `||*.domain^`). Eliminates hundreds of
/// thousands of individual heap allocations and returns memory cleanly to the OS
/// via `munmap` on filter reload (~17 MiB for 612k domains vs ~105 MiB HashMap).
#[derive(Default)]
struct DomainTable {
    arena: Vec<u8>,
    slots: Vec<DomainSlot>,
    filter_ids: Vec<u64>,
}

impl DomainTable {
    fn intern_filter(&mut self, filter_id: u64) -> u16 {
        if let Some(pos) = self.filter_ids.iter().position(|&id| id == filter_id) {
            return (pos as u16) & SLOT_FILTER_MASK;
        }
        let idx = self.filter_ids.len().min(SLOT_FILTER_MASK as usize);
        if self.filter_ids.len() <= SLOT_FILTER_MASK as usize {
            self.filter_ids.push(filter_id);
        }
        idx as u16
    }

    fn push(&mut self, domain: &str, filter_id: u64, exact_only: bool, subdomains_only: bool) {
        let bytes = domain.as_bytes();
        if bytes.is_empty() || bytes.len() > u16::MAX as usize {
            return;
        }
        let Ok(offset) = u32::try_from(self.arena.len()) else {
            return;
        };
        let fidx = self.intern_filter(filter_id);
        let mut meta = fidx;
        if exact_only {
            meta |= SLOT_EXACT_ONLY;
        }
        if subdomains_only {
            meta |= SLOT_SUBDOMAINS_ONLY;
        }
        self.arena.extend_from_slice(bytes);
        self.slots.push(DomainSlot {
            offset,
            len: bytes.len() as u16,
            meta,
        });
    }

    #[inline]
    fn slice_of(arena: &[u8], s: DomainSlot) -> &[u8] {
        let start = s.offset as usize;
        &arena[start..start + s.len as usize]
    }

    fn finalize(&mut self, bad_domains: &HashSet<String>) {
        if self.slots.is_empty() {
            self.arena.clear();
            self.arena.shrink_to_fit();
            self.slots.shrink_to_fit();
            return;
        }
        if !bad_domains.is_empty() {
            let arena = &self.arena;
            self.slots.retain(|s| {
                std::str::from_utf8(Self::slice_of(arena, *s))
                    .map(|dom| !bad_domains.contains(dom))
                    .unwrap_or(true)
            });
        }
        let arena = &self.arena;
        self.slots.sort_unstable_by(|a, b| {
            Self::slice_of(arena, *a)
                .cmp(Self::slice_of(arena, *b))
                .then_with(|| (a.meta & !SLOT_FILTER_MASK).cmp(&(b.meta & !SLOT_FILTER_MASK)))
                .then_with(|| (a.meta & SLOT_FILTER_MASK).cmp(&(b.meta & SLOT_FILTER_MASK)))
        });

        // Deduplicate identical domains while compacting the arena so duplicate
        // rules from overlapping subscriptions do not waste RAM.
        let mut new_arena = Vec::with_capacity(self.arena.len());
        let mut new_slots = Vec::with_capacity(self.slots.len());
        let mut prev_dom: Option<&[u8]> = None;
        let mut prev_flags: u16 = 0;

        for slot in &self.slots {
            let bytes = Self::slice_of(&self.arena, *slot);
            let flags = slot.meta & !SLOT_FILTER_MASK;
            if let Some(pd) = prev_dom {
                if pd == bytes {
                    // Broader unrestricted rule (flags == 0) already covers restricted variants.
                    if prev_flags == 0 || prev_flags == flags {
                        continue;
                    }
                }
            }
            let Ok(off) = u32::try_from(new_arena.len()) else {
                break;
            };
            new_arena.extend_from_slice(bytes);
            new_slots.push(DomainSlot {
                offset: off,
                len: slot.len,
                meta: slot.meta,
            });
            prev_dom = Some(bytes);
            prev_flags = flags;
        }
        new_arena.shrink_to_fit();
        new_slots.shrink_to_fit();
        self.arena = new_arena;
        self.slots = new_slots;
    }

    fn lookup(&self, qname_lower: &str, is_allow: bool) -> Option<FilterRuleHit> {
        if self.slots.is_empty() {
            return None;
        }
        let mut candidate = qname_lower;
        let mut is_exact = true;
        loop {
            let needle = candidate.as_bytes();
            let pos = self
                .slots
                .partition_point(|s| Self::slice_of(&self.arena, *s) < needle);
            let mut i = pos;
            while i < self.slots.len() {
                let slot = self.slots[i];
                if Self::slice_of(&self.arena, slot) != needle {
                    break;
                }
                let exact_only = (slot.meta & SLOT_EXACT_ONLY) != 0;
                let subdomains_only = (slot.meta & SLOT_SUBDOMAINS_ONLY) != 0;
                if (!exact_only || is_exact) && (!subdomains_only || !is_exact) {
                    let fidx = (slot.meta & SLOT_FILTER_MASK) as usize;
                    let filter_id = self.filter_ids.get(fidx).copied().unwrap_or(0);
                    let rule = match (is_allow, exact_only, subdomains_only) {
                        (true, true, _) => format!("@@|{candidate}^"),
                        (true, false, true) => format!("@@||*.{candidate}^"),
                        (true, false, false) => format!("@@||{candidate}^"),
                        (false, true, _) => format!("|{candidate}^"),
                        (false, false, true) => format!("||*.{candidate}^"),
                        (false, false, false) => format!("||{candidate}^"),
                    };
                    return Some(FilterRuleHit { filter_id, rule });
                }
                i += 1;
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

    fn contains_suffix(&self, qname_lower: &str) -> Option<String> {
        self.lookup(qname_lower, false).map(|h| h.rule)
    }
}

/// Zero-allocation fast glob matcher for AdBlock wildcard rules like `||redlib.*^`,
/// `||ads-*.example.com^`, or `*tracker*` (~200x faster than Thompson NFA simulation).
#[derive(Debug, Clone)]
struct AdblockGlob {
    anchor_start: bool,
    anchor_domain: bool,
    anchor_end: bool,
    parts: Box<[Box<str>]>,
}

impl AdblockGlob {
    fn compile(pat: &str) -> Option<Self> {
        let mut s = pat.trim().to_ascii_lowercase();
        if s.is_empty() {
            return None;
        }
        let mut anchor_domain = false;
        let mut anchor_start = false;
        let mut anchor_end = false;

        if let Some(rest) = s.strip_prefix("||") {
            anchor_domain = true;
            s = rest.to_string();
        } else if let Some(rest) = s.strip_prefix('|') {
            anchor_start = true;
            s = rest.to_string();
        }
        if let Some(rest) = s.strip_suffix('^').or_else(|| s.strip_suffix('|')) {
            anchor_end = true;
            s = rest.to_string();
        }
        // Internal `^` separator or empty body falls back to NfaRegex for full fidelity.
        if s.is_empty() || s.contains('^') || s.contains('|') {
            return None;
        }
        let parts: Vec<Box<str>> = s.split('*').map(|p| p.to_string().into_boxed_str()).collect();
        Some(Self {
            anchor_start,
            anchor_domain,
            anchor_end,
            parts: parts.into_boxed_slice(),
        })
    }

    fn matches_slice(&self, hay: &str, anchored_left: bool) -> bool {
        let parts = &self.parts;
        if parts.len() == 1 {
            let p = parts[0].as_ref();
            return match (anchored_left, self.anchor_end) {
                (true, true) => hay == p,
                (true, false) => hay.starts_with(p),
                (false, true) => hay.ends_with(p),
                (false, false) => hay.contains(p),
            };
        }

        let first = parts[0].as_ref();
        let last = parts[parts.len() - 1].as_ref();
        let mut cursor: usize = 0;

        if !first.is_empty() {
            if anchored_left {
                if !hay.starts_with(first) {
                    return false;
                }
                cursor = first.len();
            } else if let Some(pos) = hay.find(first) {
                cursor = pos + first.len();
            } else {
                return false;
            }
        }

        let end_limit = if !last.is_empty() && self.anchor_end {
            if hay.len() < cursor + last.len() || !hay.ends_with(last) {
                return false;
            }
            hay.len() - last.len()
        } else {
            hay.len()
        };

        let mid_end = if !last.is_empty() && self.anchor_end {
            parts.len() - 1
        } else {
            parts.len()
        };

        for seg in &parts[1..mid_end] {
            let s = seg.as_ref();
            if s.is_empty() {
                continue;
            }
            let Some(rel) = hay[cursor..end_limit].find(s) else {
                return false;
            };
            cursor += rel + s.len();
        }
        true
    }

    fn matches(&self, qname_lower: &str) -> bool {
        if self.anchor_domain {
            if self.matches_slice(qname_lower, true) {
                return true;
            }
            for (idx, b) in qname_lower.bytes().enumerate() {
                if b == b'.'
                    && idx + 1 < qname_lower.len()
                    && self.matches_slice(&qname_lower[idx + 1..], true)
                {
                    return true;
                }
            }
            return false;
        }
        self.matches_slice(qname_lower, self.anchor_start)
    }
}

#[derive(Debug, Clone)]
enum PatternMatcher {
    DomainSuffix(Box<str>),
    SubdomainSuffix(Box<str>),
    ExactDomain(Box<str>),
    Glob(AdblockGlob),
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
            PatternMatcher::SubdomainSuffix(d) => {
                let s = d.as_ref();
                qname_lower.len() > s.len()
                    && qname_lower.ends_with(s)
                    && qname_lower.as_bytes()[qname_lower.len() - s.len() - 1] == b'.'
            }
            PatternMatcher::Glob(g) => g.matches(qname_lower),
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
    ctag_include: Vec<String>,
    ctag_exclude: Vec<String>,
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
        if !self.ctag_include.is_empty()
            && !self
                .ctag_include
                .iter()
                .any(|tag| client_matches_ctag(client_keys, tag))
        {
            return false;
        }
        if self
            .ctag_exclude
            .iter()
            .any(|tag| client_matches_ctag(client_keys, tag))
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
    domain_block: DomainTable,
    domain_allow: DomainTable,
    domain_important_block: DomainTable,
    domain_important_allow: DomainTable,
    complex_important_allow: Vec<ComplexRule>,
    complex_important_block: Vec<ComplexRule>,
    complex_allow: Vec<ComplexRule>,
    complex_block: Vec<ComplexRule>,
    complex_rewrite: Vec<ComplexRule>,
    /// Local threat-list domain sets for SafeBrowsing & Parental Control (zero cloud APIs).
    safebrowsing_domains: DomainTable,
    parental_domains: DomainTable,
    pub total_rules: usize,
}

pub struct FilterBuilder {
    snap: FilterSnapshot,
    bad_block_patterns: HashSet<String>,
    bad_allow_patterns: HashSet<String>,
    bad_canon_rules: HashSet<String>,
}

impl Default for FilterBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl FilterBuilder {
    pub fn new() -> Self {
        Self {
            snap: FilterSnapshot::default(),
            bad_block_patterns: HashSet::new(),
            bad_allow_patterns: HashSet::new(),
            bad_canon_rules: HashSet::new(),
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
                self.snap.safebrowsing_domains.push(&dom, 0, false, false);
            }
        }
    }

    /// Loads plain domains or adblock/hosts lines into the local Parental Control set.
    pub fn add_parental_text(&mut self, text: &str) {
        for line in text.lines() {
            if let Some(dom) = extract_threat_domain(line) {
                self.snap.parental_domains.push(&dom, 0, false, false);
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
                    self.snap.domain_allow.push(&dom, filter_id, false, false);
                } else {
                    self.snap.domain_block.push(&dom, filter_id, false, false);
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

        // Parse modifiers (strictly rejecting browser-only content modifiers like `$script`, `$third-party`, `$csp`)
        let mut important = false;
        let mut is_badfilter = false;
        let mut dnstype_include = Vec::new();
        let mut dnstype_exclude = Vec::new();
        let mut client_include = Vec::new();
        let mut client_exclude = Vec::new();
        let mut ctag_include = Vec::new();
        let mut ctag_exclude = Vec::new();
        let mut denyallow = Vec::new();
        let mut dnsrewrite: Option<(Option<String>, Option<String>, Option<String>)> = None;

        if let Some(mods) = modifiers_part {
            for m in mods.split(',') {
                let m = m.trim();
                if m.is_empty() || m.eq_ignore_ascii_case("all") {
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
                } else if let Some(val) = strip_prefix_ci(m, "ctag=") {
                    let unquoted = val.trim_matches('\'').trim_matches('"');
                    for tok in unquoted.split('|') {
                        let t = tok.trim().trim_matches('\'').trim_matches('"');
                        if let Some(neg) = t.strip_prefix('~') {
                            if !neg.is_empty() {
                                ctag_exclude.push(neg.to_ascii_lowercase());
                            }
                        } else if !t.is_empty() {
                            ctag_include.push(t.to_ascii_lowercase());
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
                    // Only local user custom rules may synthesize arbitrary DNS answers;
                    // untrusted remote filter subscriptions cannot hijack LAN domains via $dnsrewrite.
                    if filter_id != USER_RULES_FILTER_ID {
                        return false;
                    }
                    dnsrewrite = Some(parse_dnsrewrite_spec(val));
                } else {
                    // Unsupported/browser-only modifier: skip rule so we never over-block entire domains
                    return false;
                }
            }
        }

        let has_complex_modifiers = !dnstype_include.is_empty()
            || !dnstype_exclude.is_empty()
            || !client_include.is_empty()
            || !client_exclude.is_empty()
            || !ctag_include.is_empty()
            || !ctag_exclude.is_empty()
            || !denyallow.is_empty()
            || dnsrewrite.is_some();

        if is_badfilter {
            self.bad_canon_rules
                .insert(canonical_rule_without_badfilter(trimmed));
            if !has_complex_modifiers {
                if is_exception {
                    self.bad_allow_patterns.insert(pat_body.to_ascii_lowercase());
                } else {
                    self.bad_block_patterns.insert(pat_body.to_ascii_lowercase());
                }
            }
            return true;
        }

        // Fast-path: pure domain or `||*.domain^` subdomain rule -> compact O(labels) arena table
        if !has_complex_modifiers {
            if let Some((dom, exact_only, subdomains_only)) = try_parse_simple_domain_pattern(pat_body)
            {
                let target = match (is_exception, important) {
                    (true, true) => &mut self.snap.domain_important_allow,
                    (false, true) => &mut self.snap.domain_important_block,
                    (true, false) => &mut self.snap.domain_allow,
                    (false, false) => &mut self.snap.domain_block,
                };
                target.push(&dom, filter_id, exact_only, subdomains_only);
                self.snap.total_rules += 1;
                return true;
            }
        }

        // Complex rule path: `/regex/`, fast wildcard glob `||redlib.*^`, or modifier-bearing rule
        let matcher = if pat_body.starts_with('/') && pat_body.ends_with('/') && pat_body.len() > 2
        {
            let rx_body = &pat_body[1..pat_body.len() - 1];
            match NfaRegex::compile(rx_body) {
                Ok(rx) => PatternMatcher::Regex(rx),
                Err(_) => return false,
            }
        } else if let Some((dom, exact_only, subdomains_only)) =
            try_parse_simple_domain_pattern(pat_body)
        {
            if exact_only {
                PatternMatcher::ExactDomain(dom.into_boxed_str())
            } else if subdomains_only {
                PatternMatcher::SubdomainSuffix(dom.into_boxed_str())
            } else {
                PatternMatcher::DomainSuffix(dom.into_boxed_str())
            }
        } else if let Some(glob) = AdblockGlob::compile(pat_body) {
            PatternMatcher::Glob(glob)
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
            ctag_include,
            ctag_exclude,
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
        let mut bad_block_domains: HashSet<String> = HashSet::new();
        for bf in &self.bad_block_patterns {
            if let Some((dom, _, _)) = try_parse_simple_domain_pattern(bf) {
                bad_block_domains.insert(dom);
            }
        }
        let mut bad_allow_domains: HashSet<String> = HashSet::new();
        for bf in &self.bad_allow_patterns {
            if let Some((dom, _, _)) = try_parse_simple_domain_pattern(bf) {
                bad_allow_domains.insert(dom);
            }
        }

        if !self.bad_canon_rules.is_empty() {
            let bad_canon = &self.bad_canon_rules;
            for bucket in [
                &mut self.snap.complex_block,
                &mut self.snap.complex_allow,
                &mut self.snap.complex_important_block,
                &mut self.snap.complex_important_allow,
                &mut self.snap.complex_rewrite,
            ] {
                bucket.retain(|r| !bad_canon.contains(&canonical_rule_without_badfilter(&r.raw)));
            }
        }

        self.snap.domain_block.finalize(&bad_block_domains);
        self.snap.domain_important_block.finalize(&bad_block_domains);
        self.snap.domain_allow.finalize(&bad_allow_domains);
        self.snap.domain_important_allow.finalize(&bad_allow_domains);
        let empty_bad = HashSet::new();
        self.snap.safebrowsing_domains.finalize(&empty_bad);
        self.snap.parental_domains.finalize(&empty_bad);
        self.snap
    }
}

impl FilterSnapshot {
    /// Evaluates AdBlock/Hosts/Wildcard/Regex rules for `(qname_lower, qtype_upper, client_keys)`
    /// following strict rule precedence.
    pub fn evaluate(
        &self,
        qname_lower: &str,
        qtype_upper: &str,
        client_keys: &[String],
    ) -> FilterDecision {
        let qname_lower = qname_lower.trim_end_matches('.');
        if qname_lower.is_empty() {
            return FilterDecision::Allow;
        }
        // 1. `$important` allowlist beats everything.
        if let Some(hit) = self.domain_important_allow.lookup(qname_lower, true) {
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
        if let Some(hit) = self.domain_important_block.lookup(qname_lower, false) {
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
        if let Some(hit) = self.domain_allow.lookup(qname_lower, true) {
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

        // 5. Normal blocklist (compact domain arena first in O(labels * log N), then fast glob/regex)
        if let Some(hit) = self.domain_block.lookup(qname_lower, false) {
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
        self.safebrowsing_domains
            .contains_suffix(qname_lower.trim_end_matches('.'))
    }

    pub fn matches_parental(&self, qname_lower: &str) -> Option<String> {
        self.parental_domains
            .contains_suffix(qname_lower.trim_end_matches('.'))
    }
}

/// Precompiled access-control index built once on config mutation so the DNS
/// query hot path performs zero glob/regex compilation per packet.
#[derive(Default)]
pub struct CompiledAccessControl {
    allowed_clients: Vec<String>,
    disallowed_clients: Vec<String>,
    exact_hosts: HashSet<String>,
    suffix_hosts: Vec<String>,
    subdomains_only_hosts: Vec<String>,
    glob_hosts: Vec<AdblockGlob>,
    regex_hosts: Vec<NfaRegex>,
}

impl CompiledAccessControl {
    pub fn compile(
        allowed_clients: &[String],
        disallowed_clients: &[String],
        blocked_hosts: &[String],
    ) -> Self {
        let mut out = Self {
            allowed_clients: allowed_clients
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && !s.starts_with('#'))
                .collect(),
            disallowed_clients: disallowed_clients
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && !s.starts_with('#'))
                .collect(),
            ..Self::default()
        };
        for pat in blocked_hosts {
            let p = pat.trim().to_ascii_lowercase();
            if p.is_empty() || p.starts_with('#') {
                continue;
            }
            if let Some((dom, exact, subdomains_only)) = try_parse_simple_domain_pattern(&p) {
                if exact {
                    out.exact_hosts.insert(dom);
                } else if subdomains_only {
                    out.subdomains_only_hosts.push(dom);
                } else {
                    out.suffix_hosts.push(dom);
                }
            } else if let Some(glob) = AdblockGlob::compile(&p) {
                out.glob_hosts.push(glob);
            } else if let Ok(rx) = NfaRegex::compile_adblock_wildcard(&p) {
                out.regex_hosts.push(rx);
            }
        }
        out
    }

    pub fn is_denied(&self, client_keys: &[String], qname_lower: &str) -> bool {
        let qname_lower = qname_lower.trim_end_matches('.');
        if !self.allowed_clients.is_empty()
            && !self
                .allowed_clients
                .iter()
                .any(|tok| client_matches_token(client_keys, tok))
        {
            return true;
        }
        if self
            .disallowed_clients
            .iter()
            .any(|tok| client_matches_token(client_keys, tok))
        {
            return true;
        }
        if self.exact_hosts.contains(qname_lower) {
            return true;
        }
        for dom in &self.subdomains_only_hosts {
            if qname_lower.len() > dom.len()
                && qname_lower.ends_with(dom.as_str())
                && qname_lower.as_bytes()[qname_lower.len() - dom.len() - 1] == b'.'
            {
                return true;
            }
        }
        for dom in &self.suffix_hosts {
            if qname_lower == dom
                || (qname_lower.len() > dom.len()
                    && qname_lower.ends_with(dom.as_str())
                    && qname_lower.as_bytes()[qname_lower.len() - dom.len() - 1] == b'.')
            {
                return true;
            }
        }
        if self.glob_hosts.iter().any(|g| g.matches(qname_lower)) {
            return true;
        }
        if self.regex_hosts.iter().any(|rx| rx.is_match(qname_lower)) {
            return true;
        }
        false
    }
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
    CompiledAccessControl::compile(allowed_clients, disallowed_clients, blocked_hosts)
        .is_denied(client_keys, qname_lower)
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

fn client_matches_ctag(client_keys: &[String], tag: &str) -> bool {
    client_keys.iter().any(|k| {
        strip_prefix_ci(k, "ctag:")
            .is_some_and(|val| val.eq_ignore_ascii_case(tag))
    })
}

fn canonical_rule_without_badfilter(raw: &str) -> String {
    let (pat, mods_opt) = split_adblock_modifiers(raw.trim());
    let pat_low = pat.trim().to_ascii_lowercase();
    let Some(mods) = mods_opt else {
        return pat_low;
    };
    let mut kept: Vec<String> = mods
        .split(',')
        .map(str::trim)
        .filter(|m| !m.is_empty() && !m.eq_ignore_ascii_case("badfilter"))
        .map(str::to_ascii_lowercase)
        .collect();
    kept.sort();
    if kept.is_empty() {
        pat_low
    } else {
        format!("{pat_low}${}", kept.join(","))
    }
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        s.get(prefix.len()..)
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

/// Parses plain domain rules (`||example.com^`, `|example.com^`, `example.com`)
/// and proper-subdomain wildcard rules (`||*.example.com^`) into `(domain, exact_only, subdomains_only)`.
fn try_parse_simple_domain_pattern(pat: &str) -> Option<(String, bool, bool)> {
    let lower = pat.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.contains(['/', '?', '=', ':', ' ']) {
        return None;
    }
    if let Some(rest) = lower.strip_prefix("||*.") {
        if rest.contains('*') {
            return None;
        }
        let dom = rest.strip_suffix('^').unwrap_or(rest).trim_matches('.');
        if is_clean_domain(dom) {
            return Some((dom.to_string(), false, true));
        }
        return None;
    }
    if let Some(rest) = lower.strip_prefix("*.") {
        if rest.contains('*') {
            return None;
        }
        let dom = rest.strip_suffix('^').unwrap_or(rest).trim_matches('.');
        if is_clean_domain(dom) {
            return Some((dom.to_string(), false, true));
        }
        return None;
    }
    if lower.contains('*') {
        return None;
    }
    if let Some(rest) = lower.strip_prefix("||") {
        let dom = rest.strip_suffix('^').unwrap_or(rest).trim_matches('.');
        if is_clean_domain(dom) {
            return Some((dom.to_string(), false, false));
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
            return Some((dom.to_string(), true, false));
        }
        return None;
    }
    let dom = lower.strip_suffix('^').unwrap_or(&lower).trim_matches('.');
    if is_clean_domain(dom) {
        return Some((dom.to_string(), false, false));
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
    try_parse_simple_domain_pattern(t).map(|(d, _, _)| d)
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
||*.taobao.com^
/^metric[0-9]+\\.telemetry\\.io$/
||override.me^$important
||only-aaaa.example.com^$dnstype=AAAA
||kid-only.example.com^$client='192.168.10.50'
||hijack.example.com^$dnsrewrite=NOERROR;A;203.0.113.99
||bad-cancelled.com^
",
        );
        b.add_text(
            0,
            false,
            "\
@@||allowed.ads.example.org^
@@||override.me^
||rw.example.com^$dnsrewrite=NOERROR;A;10.10.10.10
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
        // User wildcard rule `||redlib.*^` (fast AdblockGlob)
        assert!(matches!(
            snap.evaluate("redlib.catsarch.com", "A", &client_other),
            FilterDecision::Block(_)
        ));
        // Subdomain-only rule `||*.taobao.com^` (blocks subdomains, allows bare apex)
        assert!(matches!(
            snap.evaluate("www.taobao.com", "A", &client_other),
            FilterDecision::Block(_)
        ));
        assert!(matches!(
            snap.evaluate("taobao.com", "A", &client_other),
            FilterDecision::Allow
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
        // `$dnsrewrite` works in user rules (filter_id=0) and is ignored in remote subscriptions (filter_id!=0)
        assert!(matches!(
            snap.evaluate("rw.example.com", "A", &client_other),
            FilterDecision::DnsRewrite { value: Some(ref v), .. } if v == "10.10.10.10"
        ));
        assert!(matches!(
            snap.evaluate("hijack.example.com", "A", &client_other),
            FilterDecision::Allow
        ));
        // `$badfilter` disabled the rule
        assert!(matches!(
            snap.evaluate("bad-cancelled.com", "A", &client_other),
            FilterDecision::Allow
        ));
    }

    #[test]
    fn non_ascii_modifiers_browser_rules_and_directional_badfilter() {
        let mut b = FilterBuilder::new();
        // Non-ASCII UTF-8 inside modifier must never panic and must be skipped safely
        assert!(!b.add_line(1, false, "||utf8.example.com^$ğüzel=1"));
        // Browser-only modifiers must NOT become global DNS domain blocks
        assert!(!b.add_line(1, false, "||cdn.jsdelivr.net^$script,third-party"));
        assert!(!b.add_line(1, false, "||cloudflare.com^$csp=default-src 'self'"));

        // Directional `$badfilter` must not wipe user `@@` exceptions or unrelated prefix domains
        b.add_text(
            1,
            false,
            "\
||ads.prefix.org^$dnstype=AAAA
||ad^$badfilter
||keep-allow.org^
@@||keep-allow.org^
||keep-allow.org^$badfilter
||tagged.example.com^$ctag=device_tv
",
        );
        let snap = b.build();
        let plain = vec!["192.168.10.10".to_string()];
        let tv = vec!["192.168.10.20".to_string(), "ctag:device_tv".to_string()];

        assert!(matches!(
            snap.evaluate("cdn.jsdelivr.net", "A", &plain),
            FilterDecision::Allow
        ));
        assert!(matches!(
            snap.evaluate("ads.prefix.org", "AAAA", &plain),
            FilterDecision::Block(_)
        ));
        assert!(matches!(
            snap.evaluate("keep-allow.org", "A", &plain),
            FilterDecision::Whitelist(_)
        ));
        assert!(matches!(
            snap.evaluate("tagged.example.com", "A", &plain),
            FilterDecision::Allow
        ));
        assert!(matches!(
            snap.evaluate("tagged.example.com", "A", &tv),
            FilterDecision::Block(_)
        ));
    }
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Linear-time $O(n \cdot m)$ Thompson NFA regular expression matcher.
//!
//! Guarantees worst-case linear execution against adversarial regex patterns
//! (immune to catastrophic backtracking / ReDoS) while supporting the standard
//! syntax used in DNS Adblock `/regex/` rules and wildcard domain patterns:
//! `^`, `$`, `.`, `*`, `+`, `?`, `(a|b)`, `[a-z0-9_-]`, `[^...]`, `\d`, `\w`,
//! `\s`, escaped literals (`\.`, `\-`, `\/`), and bounded `{m,n}` quantifiers.

const MAX_STATES: usize = 512;
const MAX_REGEX_DEPTH: usize = 32;

#[derive(Debug, Clone)]
enum CharMatcher {
    Any,
    Literal(u8),
    Class { ranges: Vec<(u8, u8)>, negated: bool },
}

impl CharMatcher {
    fn matches(&self, b: u8) -> bool {
        match self {
            CharMatcher::Any => true,
            CharMatcher::Literal(c) => b == *c,
            CharMatcher::Class { ranges, negated } => {
                let hit = ranges.iter().any(|&(lo, hi)| b >= lo && b <= hi);
                if *negated { !hit } else { hit }
            }
        }
    }
}

#[derive(Debug, Clone)]
enum State {
    Match,
    Step { matcher: CharMatcher, next: usize },
    Split(usize, usize),
    AnchorStart(usize),
    AnchorEnd(usize),
}

#[derive(Debug, Clone)]
pub struct NfaRegex {
    states: Vec<State>,
    start: usize,
    anchored_start: bool,
}

#[derive(Debug, Clone)]
enum Ast {
    Empty,
    Atom(CharMatcher),
    AnchorStart,
    AnchorEnd,
    Concat(Vec<Ast>),
    Alt(Vec<Ast>),
    Repeat {
        inner: Box<Ast>,
        min: usize,
        max: Option<usize>,
    },
}

impl NfaRegex {
    /// Compiles a case-insensitive ASCII DNS regex pattern into a Thompson NFA.
    pub fn compile(pattern: &str) -> Result<Self, &'static str> {
        let mut p = RegexParser {
            bytes: pattern.as_bytes(),
            pos: 0,
        };
        let ast = p.parse_alt(0)?;
        if p.pos != p.bytes.len() {
            return Err("unexpected trailing regex token");
        }

        let mut compiler = Compiler { states: Vec::new() };
        let (start, exits) = compiler.emit(&ast)?;
        let match_id = compiler.push(State::Match)?;
        compiler.patch(&exits, match_id);

        let anchored_start = matches!(compiler.states.get(start), Some(State::AnchorStart(_)));
        Ok(Self {
            states: compiler.states,
            start,
            anchored_start,
        })
    }

    /// Compiles an Adblock wildcard domain pattern (such as `||redlib.*^` or
    /// `||ads.*.example.com^`) into a fast anchored NFA.
    pub fn compile_adblock_wildcard(raw_pattern: &str) -> Result<Self, &'static str> {
        let mut pat = raw_pattern.trim().to_ascii_lowercase();
        let left_domain_anchor = if let Some(rest) = pat.strip_prefix("||") {
            pat = rest.to_string();
            true
        } else {
            false
        };
        let right_sep_anchor = if let Some(rest) = pat.strip_suffix('^') {
            pat = rest.to_string();
            true
        } else {
            false
        };
        let left_exact = if !left_domain_anchor {
            if let Some(rest) = pat.strip_prefix('|') {
                pat = rest.to_string();
                true
            } else {
                false
            }
        } else {
            false
        };
        let right_exact = if !right_sep_anchor {
            if let Some(rest) = pat.strip_suffix('|') {
                pat = rest.to_string();
                true
            } else {
                false
            }
        } else {
            false
        };

        let mut rx = String::with_capacity(pat.len() * 2 + 16);
        if left_domain_anchor {
            rx.push_str("(^|\\.)");
        } else if left_exact {
            rx.push('^');
        }
        for ch in pat.chars() {
            match ch {
                '*' => rx.push_str(".*"),
                '^' => rx.push_str("(\\.|$)"),
                '.' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '\\' | '|' | '$' => {
                    rx.push('\\');
                    rx.push(ch);
                }
                c => rx.push(c),
            }
        }
        if right_sep_anchor || right_exact {
            rx.push('$');
        }
        Self::compile(&rx)
    }

    /// Evaluates whether `haystack` (assumed lowercase domain) matches the NFA
    /// in a single linear O(n * m) Thompson pass with one reusable scratch allocation.
    pub fn is_match(&self, haystack: &str) -> bool {
        let bytes = haystack.as_bytes();
        let n = self.states.len();
        let mut cur = Vec::with_capacity(16);
        let mut next = Vec::with_capacity(16);
        let mut scratch = StepScratch {
            seen: vec![0u32; n],
            stack: Vec::with_capacity(16),
            gen: 1,
        };

        self.add_state(self.start, bytes, 0, &mut cur, &mut scratch);

        for pos in 0..=bytes.len() {
            if cur.iter().any(|&s| matches!(self.states[s], State::Match)) {
                return true;
            }
            if pos == bytes.len() {
                break;
            }
            let b = bytes[pos].to_ascii_lowercase();
            scratch.gen = scratch.gen.wrapping_add(1);
            next.clear();
            for &s in &cur {
                if let State::Step {
                    ref matcher,
                    next: target,
                } = self.states[s]
                {
                    if matcher.matches(b) {
                        self.add_state(target, bytes, pos + 1, &mut next, &mut scratch);
                    }
                }
            }
            if !self.anchored_start {
                self.add_state(self.start, bytes, pos + 1, &mut next, &mut scratch);
            } else if next.is_empty() {
                break;
            }
            std::mem::swap(&mut cur, &mut next);
        }
        false
    }

    fn add_state(
        &self,
        sid: usize,
        bytes: &[u8],
        pos: usize,
        out: &mut Vec<usize>,
        scratch: &mut StepScratch,
    ) {
        scratch.stack.clear();
        scratch.stack.push(sid);
        while let Some(s) = scratch.stack.pop() {
            if s >= self.states.len() || scratch.seen[s] == scratch.gen {
                continue;
            }
            scratch.seen[s] = scratch.gen;
            match self.states[s] {
                State::Split(a, b) => {
                    scratch.stack.push(b);
                    scratch.stack.push(a);
                }
                State::AnchorStart(next) => {
                    if pos == 0 {
                        scratch.stack.push(next);
                    }
                }
                State::AnchorEnd(next) => {
                    if pos == bytes.len() {
                        scratch.stack.push(next);
                    }
                }
                State::Match | State::Step { .. } => {
                    out.push(s);
                }
            }
        }
    }
}

struct StepScratch {
    seen: Vec<u32>,
    stack: Vec<usize>,
    gen: u32,
}

struct RegexParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> RegexParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_alt(&mut self, depth: usize) -> Result<Ast, &'static str> {
        if depth > MAX_REGEX_DEPTH {
            return Err("regex nesting depth exceeded");
        }
        let mut branches = vec![self.parse_concat(depth)?];
        while self.peek() == Some(b'|') {
            self.pos += 1;
            branches.push(self.parse_concat(depth)?);
        }
        if branches.len() == 1 {
            branches.pop().ok_or("empty alternation")
        } else {
            Ok(Ast::Alt(branches))
        }
    }

    fn parse_concat(&mut self, depth: usize) -> Result<Ast, &'static str> {
        let mut items = Vec::new();
        while let Some(b) = self.peek() {
            if b == b')' || b == b'|' {
                break;
            }
            items.push(self.parse_quantified(depth)?);
        }
        match items.len() {
            0 => Ok(Ast::Empty),
            1 => items.pop().ok_or("empty concatenation"),
            _ => Ok(Ast::Concat(items)),
        }
    }

    fn parse_quantified(&mut self, depth: usize) -> Result<Ast, &'static str> {
        let mut atom = self.parse_atom(depth)?;
        while let Some(b) = self.peek() {
            match b {
                b'*' => {
                    self.pos += 1;
                    if self.peek() == Some(b'?') {
                        self.pos += 1; // non-greedy marker behaves identically for boolean match
                    }
                    atom = Ast::Repeat {
                        inner: Box::new(atom),
                        min: 0,
                        max: None,
                    };
                }
                b'+' => {
                    self.pos += 1;
                    if self.peek() == Some(b'?') {
                        self.pos += 1;
                    }
                    atom = Ast::Repeat {
                        inner: Box::new(atom),
                        min: 1,
                        max: None,
                    };
                }
                b'?' => {
                    self.pos += 1;
                    if self.peek() == Some(b'?') {
                        self.pos += 1;
                    }
                    atom = Ast::Repeat {
                        inner: Box::new(atom),
                        min: 0,
                        max: Some(1),
                    };
                }
                b'{' => {
                    let saved = self.pos;
                    if let Ok((min, max)) = self.parse_brace_bounds() {
                        if self.peek() == Some(b'?') {
                            self.pos += 1;
                        }
                        atom = Ast::Repeat {
                            inner: Box::new(atom),
                            min,
                            max,
                        };
                    } else {
                        self.pos = saved;
                        break;
                    }
                }
                _ => break,
            }
        }
        Ok(atom)
    }

    fn parse_brace_bounds(&mut self) -> Result<(usize, Option<usize>), &'static str> {
        self.pos += 1; // '{'
        let min = self.read_usize()?;
        if min > 16 {
            return Err("regex repetition bound too large");
        }
        match self.peek() {
            Some(b'}') => {
                self.pos += 1;
                Ok((min, Some(min)))
            }
            Some(b',') => {
                self.pos += 1;
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    Ok((min, None))
                } else {
                    let max = self.read_usize()?;
                    if max < min || max > 16 {
                        return Err("invalid regex {m,n} bounds");
                    }
                    if self.peek() != Some(b'}') {
                        return Err("expected '}'");
                    }
                    self.pos += 1;
                    Ok((min, Some(max)))
                }
            }
            _ => Err("invalid {m,n} quantifier"),
        }
    }

    fn read_usize(&mut self) -> Result<usize, &'static str> {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.pos == start {
            return Err("expected digits");
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .ok_or("invalid integer")
    }

    fn parse_atom(&mut self, depth: usize) -> Result<Ast, &'static str> {
        let b = self.peek().ok_or("unexpected end of regex")?;
        match b {
            b'*' | b'+' | b'?' => Err("quantifier without preceding atom"),
            b')' => Err("unmatched ')' in regex"),
            b'^' => {
                self.pos += 1;
                Ok(Ast::AnchorStart)
            }
            b'$' => {
                self.pos += 1;
                Ok(Ast::AnchorEnd)
            }
            b'.' => {
                self.pos += 1;
                Ok(Ast::Atom(CharMatcher::Any))
            }
            b'(' => {
                self.pos += 1;
                // Skip optional non-capturing `(?:...)` header
                if self.bytes[self.pos..].starts_with(b"?:") {
                    self.pos += 2;
                }
                let inner = self.parse_alt(depth + 1)?;
                if self.peek() != Some(b')') {
                    return Err("unclosed '(' in regex");
                }
                self.pos += 1;
                Ok(inner)
            }
            b'[' => self.parse_class(),
            b'\\' => {
                self.pos += 1;
                let esc = self.peek().ok_or("trailing backslash in regex")?;
                self.pos += 1;
                Ok(Ast::Atom(escape_to_matcher(esc)))
            }
            c => {
                self.pos += 1;
                Ok(Ast::Atom(CharMatcher::Literal(c.to_ascii_lowercase())))
            }
        }
    }

    fn parse_class(&mut self) -> Result<Ast, &'static str> {
        self.pos += 1; // '['
        let negated = if self.peek() == Some(b'^') {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut ranges = Vec::new();
        while let Some(b) = self.peek() {
            if b == b']' && !ranges.is_empty() {
                self.pos += 1;
                return Ok(Ast::Atom(CharMatcher::Class { ranges, negated }));
            }
            let first = if b == b'\\' {
                self.pos += 1;
                let e = self.peek().ok_or("unterminated escape in class")?;
                self.pos += 1;
                if let Some(shorthand) = shorthand_ranges(e) {
                    ranges.extend_from_slice(shorthand);
                    continue;
                }
                e.to_ascii_lowercase()
            } else {
                self.pos += 1;
                b.to_ascii_lowercase()
            };
            if self.peek() == Some(b'-') && self.bytes.get(self.pos + 1).is_some_and(|&n| n != b']')
            {
                self.pos += 1; // '-'
                let end = if self.peek() == Some(b'\\') {
                    self.pos += 1;
                    let e = self.peek().ok_or("unterminated escape in class range")?;
                    self.pos += 1;
                    e.to_ascii_lowercase()
                } else {
                    let e = self.peek().ok_or("unterminated range")?;
                    self.pos += 1;
                    e.to_ascii_lowercase()
                };
                ranges.push((first.min(end), first.max(end)));
            } else {
                ranges.push((first, first));
            }
        }
        Err("unclosed '[' character class")
    }
}

fn shorthand_ranges(esc: u8) -> Option<&'static [(u8, u8)]> {
    match esc {
        b'd' => Some(&[(b'0', b'9')]),
        b'D' => Some(&[(0, b'0' - 1), (b'9' + 1, u8::MAX)]),
        b'w' => Some(&[(b'a', b'z'), (b'0', b'9'), (b'_', b'_')]),
        b'W' => Some(&[
            (0, b'0' - 1),
            (b'9' + 1, b'_' - 1),
            (b'_' + 1, b'a' - 1),
            (b'z' + 1, u8::MAX),
        ]),
        b's' => Some(&[(b' ', b' '), (b'\t', b'\t')]),
        b'S' => Some(&[(0, b'\t' - 1), (b'\t' + 1, b' ' - 1), (b' ' + 1, u8::MAX)]),
        _ => None,
    }
}

fn escape_to_matcher(esc: u8) -> CharMatcher {
    match esc {
        b'd' => CharMatcher::Class {
            ranges: vec![(b'0', b'9')],
            negated: false,
        },
        b'D' => CharMatcher::Class {
            ranges: vec![(b'0', b'9')],
            negated: true,
        },
        b'w' => CharMatcher::Class {
            ranges: vec![(b'a', b'z'), (b'0', b'9'), (b'_', b'_')],
            negated: false,
        },
        b'W' => CharMatcher::Class {
            ranges: vec![(b'a', b'z'), (b'0', b'9'), (b'_', b'_')],
            negated: true,
        },
        b's' => CharMatcher::Class {
            ranges: vec![(b' ', b' '), (b'\t', b'\t')],
            negated: false,
        },
        b'S' => CharMatcher::Class {
            ranges: vec![(b' ', b' '), (b'\t', b'\t')],
            negated: true,
        },
        c => CharMatcher::Literal(c.to_ascii_lowercase()),
    }
}

type PatchList = Vec<(usize, bool)>;
type EmitResult = Result<(usize, PatchList), &'static str>;

struct Compiler {
    states: Vec<State>,
}

impl Compiler {
    fn push(&mut self, st: State) -> Result<usize, &'static str> {
        if self.states.len() >= MAX_STATES {
            return Err("regex exceeds maximum NFA state limit");
        }
        let id = self.states.len();
        self.states.push(st);
        Ok(id)
    }

    fn patch(&mut self, exits: &[(usize, bool)], target: usize) {
        for &(sid, second_slot) in exits {
            match &mut self.states[sid] {
                State::Step { next, .. }
                | State::AnchorStart(next)
                | State::AnchorEnd(next) => *next = target,
                State::Split(a, b) => {
                    if second_slot {
                        *b = target;
                    } else {
                        *a = target;
                    }
                }
                State::Match => {}
            }
        }
    }

    fn emit(&mut self, ast: &Ast) -> EmitResult {
        match ast {
            Ast::Empty => {
                let s = self.push(State::Split(usize::MAX, usize::MAX))?;
                Ok((s, vec![(s, false), (s, true)]))
            }
            Ast::Atom(m) => {
                let s = self.push(State::Step {
                    matcher: m.clone(),
                    next: usize::MAX,
                })?;
                Ok((s, vec![(s, false)]))
            }
            Ast::AnchorStart => {
                let s = self.push(State::AnchorStart(usize::MAX))?;
                Ok((s, vec![(s, false)]))
            }
            Ast::AnchorEnd => {
                let s = self.push(State::AnchorEnd(usize::MAX))?;
                Ok((s, vec![(s, false)]))
            }
            Ast::Concat(parts) => {
                if parts.is_empty() {
                    return self.emit(&Ast::Empty);
                }
                let (first_start, mut cur_exits) = self.emit(&parts[0])?;
                for part in &parts[1..] {
                    let (s, next_exits) = self.emit(part)?;
                    self.patch(&cur_exits, s);
                    cur_exits = next_exits;
                }
                Ok((first_start, cur_exits))
            }
            Ast::Alt(branches) => {
                if branches.is_empty() {
                    return self.emit(&Ast::Empty);
                }
                let (mut cur_start, mut all_exits) = self.emit(&branches[0])?;
                for br in &branches[1..] {
                    let (s2, e2) = self.emit(br)?;
                    let sp = self.push(State::Split(cur_start, s2))?;
                    cur_start = sp;
                    all_exits.extend(e2);
                }
                Ok((cur_start, all_exits))
            }
            Ast::Repeat { inner, min, max } => {
                let mut seq = Vec::new();
                for _ in 0..*min {
                    seq.push((**inner).clone());
                }
                match max {
                    None => {
                        // Append `inner*`
                        let (loop_start, loop_exits) = self.emit(inner)?;
                        let sp = self.push(State::Split(loop_start, usize::MAX))?;
                        self.patch(&loop_exits, sp);
                        if seq.is_empty() {
                            return Ok((sp, vec![(sp, true)]));
                        }
                        let (pre_s, pre_e) = self.emit(&Ast::Concat(seq))?;
                        self.patch(&pre_e, sp);
                        Ok((pre_s, vec![(sp, true)]))
                    }
                    Some(hi) => {
                        let extra = hi.saturating_sub(*min);
                        if seq.is_empty() && extra == 0 {
                            return self.emit(&Ast::Empty);
                        }
                        let (start, mut exits, remaining) = if seq.is_empty() {
                            let (is, ie) = self.emit(inner)?;
                            let sp = self.push(State::Split(is, usize::MAX))?;
                            let mut ex = ie;
                            ex.push((sp, true));
                            (sp, ex, extra.saturating_sub(1))
                        } else {
                            let (s, e) = self.emit(&Ast::Concat(seq))?;
                            (s, e, extra)
                        };
                        for _ in 0..remaining {
                            let (is, ie) = self.emit(inner)?;
                            let sp = self.push(State::Split(is, usize::MAX))?;
                            self.patch(&exits, sp);
                            let mut next_exits = ie;
                            next_exits.push((sp, true));
                            exits = next_exits;
                        }
                        Ok((start, exits))
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_regex_and_adblock_wildcards() {
        let rx = NfaRegex::compile(r"^ad[0-9]+\.example\.(com|net)$").unwrap();
        assert!(rx.is_match("ad42.example.com"));
        assert!(rx.is_match("ad0.example.net"));
        assert!(!rx.is_match("adx.example.com"));
        assert!(!rx.is_match("sub.ad42.example.com"));

        // User's own Hive wildcard rule: `||redlib.*^`
        let wc = NfaRegex::compile_adblock_wildcard("||redlib.*^").unwrap();
        assert!(wc.is_match("redlib.catsarch.com"));
        assert!(wc.is_match("sub.redlib.org"));
        assert!(!wc.is_match("notredlib.com"));

        // `{0,n}` repeat compilation and linear unanchored matching
        let r03 = NfaRegex::compile("^a{0,3}b$").unwrap();
        assert!(r03.is_match("b"));
        assert!(r03.is_match("ab"));
        assert!(r03.is_match("aab"));
        assert!(r03.is_match("aaab"));
        assert!(!r03.is_match("aaaab"));
        assert!(NfaRegex::compile(r"track[0-9]{0,2}\.io").unwrap().is_match("cdn.track42.io"));
    }

    #[test]
    fn linear_time_on_redos_pattern() {
        let rx = NfaRegex::compile("(a+)+b").unwrap();
        let evil = "a".repeat(60);
        assert!(!rx.is_match(&evil));
    }

    #[test]
    fn preserves_uppercase_negated_escapes_and_rejects_malformed() {
        let rx = NfaRegex::compile(r"^ad\D+\d+\Wexample\.com$").unwrap();
        assert!(rx.is_match("adXYZ42.example.com"));
        assert!(!rx.is_match("ad12342.example.com"));
        assert!(!rx.is_match("adXYZ42_example.com"));

        assert!(NfaRegex::compile("*invalid").is_err());
        assert!(NfaRegex::compile("abc)").is_err());
        assert!(NfaRegex::compile("[unclosed").is_err());
        let deep = "(".repeat(64) + "a" + &")".repeat(64);
        assert!(NfaRegex::compile(&deep).is_err());
    }
}

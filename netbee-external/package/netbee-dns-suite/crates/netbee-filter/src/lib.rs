// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Zero-dependency DNS content filtering engine for NetBee OS (`netbee-dnsd`).
//!
//! Implements Adblock-style domain/exception/wildcard/regex rules with
//! modifiers (`$important`, `$dnstype`, `$client`, `$denyallow`, `$dnsrewrite`,
//! `$badfilter`), `/etc/hosts` lists, clean-room 142-service blocking with
//! schedules, 100% local SafeSearch CNAME enforcement, and privacy-preserving
//! local SafeBrowsing/Parental threat lists.

pub mod engine;
pub mod regex_nfa;
pub mod safesearch;
pub mod services;

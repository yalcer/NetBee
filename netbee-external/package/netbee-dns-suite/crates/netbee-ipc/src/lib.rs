// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Shared zero-dependency runtime primitives for `netbee-dhcpd` and `netbee-dnsd`.
//!
//! Deliberately uses only the Rust standard library and direct Linux libc FFI
//! so Buildroot local offline cross-compilation (`aarch64-unknown-linux-gnu`)
//! stays deterministic, fast, and free of third-party crate vendoring.

pub mod atomic_io;
pub mod json;
pub mod lease_ipc;
pub mod netutil;
pub mod unix_http;

/// Canonical NetBee OS suite version compiled into both daemons.
pub const SUITE_VERSION: &str = env!("CARGO_PKG_VERSION");

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Pure-Rust networking, MAC/IPv4/IPv6, RFC 3339 time, and Linux interface helpers.

use std::ffi::{c_char, CStr};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};

/// Parses a MAC address in colon or hyphen form into 6 raw bytes.
pub fn parse_mac(raw: &str) -> Option<[u8; 6]> {
    let trimmed = raw.trim();
    let sep = if trimmed.contains(':') {
        ':'
    } else if trimmed.contains('-') {
        '-'
    } else {
        return None;
    };
    let mut out = [0u8; 6];
    let mut parts = trimmed.split(sep);
    for slot in &mut out {
        let part = parts.next()?;
        if part.len() != 2 {
            return None;
        }
        *slot = u8::from_str_radix(part, 16).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

/// Formats a 6-byte MAC address in canonical lowercase colon-separated form.
pub fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Validates and normalizes a MAC address string to lowercase `aa:bb:cc:dd:ee:ff`.
pub fn normalize_mac(raw: &str) -> Option<String> {
    parse_mac(raw).map(|b| format_mac(&b))
}

/// Rejects zero, broadcast, or multicast (IEEE 802.3 I/G bit) MACs that must not be leased.
pub fn is_valid_client_mac(mac: &[u8; 6]) -> bool {
    *mac != [0, 0, 0, 0, 0, 0] && (mac[0] & 0x01) == 0
}

/// Returns true if `mask` is a contiguous IPv4 subnet mask (e.g. `255.255.255.0`).
pub fn is_contiguous_netmask(mask: Ipv4Addr) -> bool {
    let m = u32::from(mask);
    if m == 0 || m == u32::MAX {
        return false;
    }
    let inv = !m;
    (inv & (inv.wrapping_add(1))) == 0
}

/// Checks whether `ip` falls inside the subnet defined by `(gateway, mask)`.
pub fn ip_in_subnet(ip: Ipv4Addr, gateway: Ipv4Addr, mask: Ipv4Addr) -> bool {
    let m = u32::from(mask);
    (u32::from(ip) & m) == (u32::from(gateway) & m)
}

/// Computes the IPv4 broadcast address for `(ip, mask)`.
pub fn subnet_broadcast(ip: Ipv4Addr, mask: Ipv4Addr) -> Ipv4Addr {
    let m = u32::from(mask);
    Ipv4Addr::from((u32::from(ip) & m) | !m)
}

/// Computes the IPv4 network base address for `(ip, mask)`.
pub fn subnet_network(ip: Ipv4Addr, mask: Ipv4Addr) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(ip) & u32::from(mask))
}

/// Derives the NetBee default DHCP range (`.100`–`.200` on `/24` or larger,
/// or proportional usable host bounds on smaller subnets).
pub fn derive_default_dhcp_range(gateway: Ipv4Addr, mask: Ipv4Addr) -> (Ipv4Addr, Ipv4Addr) {
    let m = u32::from(mask);
    let net = u32::from(gateway) & m;
    let bcast = net | !m;
    let first_host = net.saturating_add(1);
    let last_host = bcast.saturating_sub(1);
    let gw = u32::from(gateway);

    // Classic NetBee /24 or larger subnet default: .100 - .200
    let cand_start = net.saturating_add(100);
    let cand_end = net.saturating_add(200);
    if cand_start >= first_host && cand_end <= last_host && cand_start <= cand_end {
        let mut s = cand_start;
        let mut e = cand_end;
        if s == gw && s < e {
            s += 1;
        }
        if e == gw && e > s {
            e -= 1;
        }
        return (Ipv4Addr::from(s), Ipv4Addr::from(e));
    }

    // Compact subnet fallback (e.g. /25..=/29)
    let mut s = first_host;
    if s == gw && s < last_host {
        s += 1;
    }
    let mut e = last_host;
    if e == gw && e > s {
        e -= 1;
    }
    (Ipv4Addr::from(s), Ipv4Addr::from(e))
}

/// Sanitizes an untrusted DHCP client hostname into a safe single DNS label,
/// transliterating common Latin/Turkish diacritics and collapsing spaces so
/// non-ASCII phone names (e.g. `"Ömer'in iPhone'u"`, `"Galaxy S24"`) remain
/// recognizable instead of collapsing to empty strings.
pub fn sanitize_hostname(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // Strip trailing domain suffix if client sent FQDN in Option 12/81.
    let label = trimmed.split('.').next().unwrap_or("");
    let mut out = String::with_capacity(label.len().min(63));
    let mut prev_dash = false;
    for ch in label.chars() {
        if out.len() >= 63 {
            break;
        }
        let mapped = match ch {
            'a'..='z' | 'A'..='Z' | '0'..='9' => Some(ch),
            '-' | '_' | ' ' => Some('-'),
            'ç' => Some('c'),
            'Ç' => Some('C'),
            'ğ' => Some('g'),
            'Ğ' => Some('G'),
            'ı' => Some('i'),
            'İ' => Some('I'),
            'ö' | 'ô' | 'ò' | 'ó' | 'õ' => Some('o'),
            'Ö' | 'Ô' | 'Ò' | 'Ó' | 'Õ' => Some('O'),
            'ş' => Some('s'),
            'Ş' => Some('S'),
            'ü' | 'û' | 'ù' | 'ú' => Some('u'),
            'Ü' | 'Û' | 'Ù' | 'Ú' => Some('U'),
            'ä' | 'â' | 'à' | 'á' | 'ã' => Some('a'),
            'Ä' | 'Â' | 'À' | 'Á' | 'Ã' => Some('A'),
            'ë' | 'ê' | 'è' | 'é' => Some('e'),
            'Ë' | 'Ê' | 'È' | 'É' => Some('E'),
            'ï' | 'î' | 'ì' | 'í' => Some('i'),
            'Ï' | 'Î' | 'Ì' | 'Í' => Some('I'),
            'ñ' => Some('n'),
            'Ñ' => Some('N'),
            _ => None,
        };
        if let Some(c) = mapped {
            if c == '-' {
                if !out.is_empty() && !prev_dash {
                    out.push('-');
                    prev_dash = true;
                }
            } else {
                out.push(c);
                prev_dash = false;
            }
        }
    }
    out.trim_matches('-').to_string()
}

/// Validates safe printable ASCII strings (matching `netbeed`'s `sys.ValidSafeString`).
pub fn is_valid_safe_string(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && !matches!(b, b'`' | b'$' | b';' | b'|' | b'&'))
}

/// Returns current UNIX epoch time in seconds.
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Formats a UNIX epoch timestamp (seconds) as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
/// Uses Howard Hinnant's civil-from-days algorithm for exact proleptic Gregorian dates.
pub fn format_rfc3339_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u64) -> u64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Parses an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.fff]Z` or `±HH:MM`) to UNIX seconds.
pub fn parse_rfc3339_utc(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.len() < 20 || !s.is_ascii() {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' || !matches!(bytes[10], b'T' | b't' | b' ') {
        return None;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u64 = s[5..7].parse().ok()?;
    let day: u64 = s[8..10].parse().ok()?;
    let hour: u64 = s[11..13].parse().ok()?;
    let min: u64 = s[14..16].parse().ok()?;
    let sec: u64 = s[17..19].parse().ok()?;
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || min > 59
        || sec > 60
    {
        return None;
    }

    // Optional fractional seconds before timezone designator
    let mut tz_idx = 19;
    if bytes.get(tz_idx) == Some(&b'.') {
        tz_idx += 1;
        let frac_start = tz_idx;
        while bytes.get(tz_idx).is_some_and(u8::is_ascii_digit) {
            tz_idx += 1;
        }
        if tz_idx == frac_start {
            return None;
        }
    }
    let tz_str = &s[tz_idx..];
    let tz_offset_secs: i64 = if tz_str == "Z" || tz_str == "z" {
        0
    } else if tz_str.len() == 6
        && matches!(tz_str.as_bytes()[0], b'+' | b'-')
        && tz_str.as_bytes()[3] == b':'
    {
        let sign = if tz_str.as_bytes()[0] == b'+' { 1 } else { -1 };
        let th: i64 = tz_str[1..3].parse().ok()?;
        let tm: i64 = tz_str[4..6].parse().ok()?;
        if !(0..=23).contains(&th) || !(0..=59).contains(&tm) {
            return None;
        }
        sign * (th * 3600 + tm * 60)
    } else {
        return None;
    };

    // Days since 1970-01-01 (Howard Hinnant's days-from-civil)
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era.checked_mul(146_097)?.checked_add(doe as i64)?.checked_sub(719_468)?;
    let total = days
        .checked_mul(86_400)?
        .checked_add((hour * 3600 + min * 60 + sec) as i64)?
        .checked_sub(tz_offset_secs)?;
    u64::try_from(total).ok()
}

/// Parses a Go-style duration string (e.g. `12h`, `30m`, `1h30m15s`, `43200s`) into whole seconds.
pub fn parse_go_duration_secs(raw: &str) -> Option<u32> {
    let s = raw.trim();
    if s.is_empty() || !s.is_ascii() || s.starts_with('-') {
        return None;
    }
    if s == "0" {
        return Some(0);
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut total_ms: u64 = 0;
    let mut matched_any = false;
    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == num_start {
            return None;
        }
        let val: u64 = s[num_start..i].parse().ok()?;
        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() {
            i += 1;
        }
        let unit = &s[unit_start..i];
        let mult_ms: u64 = match unit {
            "ms" => 1,
            "s" => 1_000,
            "m" => 60_000,
            "h" => 3_600_000,
            "d" => 86_400_000,
            _ => return None,
        };
        total_ms = total_ms.checked_add(val.checked_mul(mult_ms)?)?;
        matched_any = true;
    }
    if !matched_any {
        return None;
    }
    u32::try_from(total_ms / 1_000).ok()
}

/// Linux network interface metadata returned by `/control/dhcp/interfaces`.
#[derive(Debug, Clone)]
pub struct NetInterfaceInfo {
    pub name: String,
    pub flags: String,
    pub hardware_address: String,
    pub ipv4_addresses: Vec<Ipv4Addr>,
    pub ipv6_addresses: Vec<Ipv6Addr>,
    pub gateway_ip: String,
    pub mtu: u32,
    pub up: bool,
}

// Direct Linux libc bindings for interface inspection and index lookup.
#[repr(C)]
struct IfAddrs {
    ifa_next: *mut IfAddrs,
    ifa_name: *mut c_char,
    ifa_flags: u32,
    ifa_addr: *mut SockAddr,
    ifa_netmask: *mut SockAddr,
    ifa_ifu: *mut SockAddr,
    ifa_data: *mut std::ffi::c_void,
}

#[repr(C)]
struct SockAddr {
    sa_family: u16,
    sa_data: [u8; 14],
}

#[repr(C)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

#[repr(C)]
struct SockAddrIn6 {
    sin6_family: u16,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const IFF_UP: u32 = 0x1;
const IFF_BROADCAST: u32 = 0x2;
const IFF_LOOPBACK: u32 = 0x8;
const IFF_POINTOPOINT: u32 = 0x10;
const IFF_RUNNING: u32 = 0x40;
const IFF_MULTICAST: u32 = 0x1000;

#[repr(C)]
struct LibcTm {
    tm_sec: i32,
    tm_min: i32,
    tm_hour: i32,
    tm_mday: i32,
    tm_mon: i32,
    tm_year: i32,
    tm_wday: i32,
    tm_yday: i32,
    tm_isdst: i32,
    tm_gmtoff: isize,
    tm_zone: *const c_char,
}

extern "C" {
    fn getifaddrs(ifap: *mut *mut IfAddrs) -> i32;
    fn freeifaddrs(ifa: *mut IfAddrs);
    fn if_nametoindex(ifname: *const c_char) -> u32;
    fn localtime_r(timep: *const i64, result: *mut LibcTm) -> *mut LibcTm;
}

/// Converts `unix_secs` into `(weekday_0_sun, ms_since_midnight)` in the
/// appliance's configured local timezone (`/etc/localtime`), falling back to UTC.
pub fn local_weekday_and_ms(unix_secs: u64) -> (usize, u64) {
    if let Ok(ts) = i64::try_from(unix_secs) {
        let mut tm = LibcTm {
            tm_sec: 0,
            tm_min: 0,
            tm_hour: 0,
            tm_mday: 0,
            tm_mon: 0,
            tm_year: 0,
            tm_wday: 0,
            tm_yday: 0,
            tm_isdst: 0,
            tm_gmtoff: 0,
            tm_zone: std::ptr::null(),
        };
        let ptr = unsafe { localtime_r(&ts, &mut tm) };
        if !ptr.is_null()
            && (0..=6).contains(&tm.tm_wday)
            && (0..=23).contains(&tm.tm_hour)
            && (0..=59).contains(&tm.tm_min)
            && (0..=60).contains(&tm.tm_sec)
        {
            let ms = ((tm.tm_hour as u64) * 3600
                + (tm.tm_min as u64) * 60
                + (tm.tm_sec as u64).min(59))
                * 1000;
            return (tm.tm_wday as usize, ms);
        }
    }
    let day_num = unix_secs / 86_400;
    let weekday = ((day_num + 4) % 7) as usize;
    let ms_of_day = (unix_secs % 86_400) * 1000;
    (weekday, ms_of_day)
}

/// Resolves a Linux network interface name to its kernel `ifindex`.
pub fn interface_index(name: &str) -> Option<u32> {
    let cname = std::ffi::CString::new(name).ok()?;
    let idx = unsafe { if_nametoindex(cname.as_ptr()) };
    if idx == 0 {
        None
    } else {
        Some(idx)
    }
}

struct IfAddrsGuard(*mut IfAddrs);

impl Drop for IfAddrsGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { freeifaddrs(self.0) };
        }
    }
}

/// Enumerates non-loopback network interfaces via `getifaddrs` + sysfs metadata.
pub fn list_network_interfaces() -> Vec<NetInterfaceInfo> {
    let mut head: *mut IfAddrs = std::ptr::null_mut();
    if unsafe { getifaddrs(&mut head) } != 0 || head.is_null() {
        return Vec::new();
    }
    let _guard = IfAddrsGuard(head);

    let gateways = read_default_gateways();
    let mut map: Vec<NetInterfaceInfo> = Vec::new();
    let mut cur = head;

    while !cur.is_null() {
        let entry = unsafe { &*cur };
        cur = entry.ifa_next;
        if entry.ifa_name.is_null() {
            continue;
        }
        let name = unsafe { CStr::from_ptr(entry.ifa_name) }
            .to_string_lossy()
            .into_owned();
        if (entry.ifa_flags & IFF_LOOPBACK) != 0 || name == "lo" {
            continue;
        }

        let idx = if let Some(pos) = map.iter().position(|x| x.name == name) {
            pos
        } else {
            let mac = fs::read_to_string(format!("/sys/class/net/{name}/address"))
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            let mtu = fs::read_to_string(format!("/sys/class/net/{name}/mtu"))
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(1500);
            let gw = gateways
                .iter()
                .find(|(ifn, _)| ifn == &name)
                .map(|(_, g)| g.to_string())
                .unwrap_or_default();
            map.push(NetInterfaceInfo {
                name: name.clone(),
                flags: format_if_flags(entry.ifa_flags),
                hardware_address: mac,
                ipv4_addresses: Vec::new(),
                ipv6_addresses: Vec::new(),
                gateway_ip: gw,
                mtu,
                up: (entry.ifa_flags & IFF_UP) != 0,
            });
            map.len() - 1
        };

        if !entry.ifa_addr.is_null() {
            // Use `read_unaligned` because `sockaddr` only guarantees 2-byte alignment,
            // whereas `sockaddr_in` / `sockaddr_in6` require 4-byte alignment on ARM64.
            let family = unsafe { std::ptr::addr_of!((*entry.ifa_addr).sa_family).read_unaligned() };
            if family == AF_INET {
                let sa = unsafe { entry.ifa_addr.cast::<SockAddrIn>().read_unaligned() };
                let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr));
                if !map[idx].ipv4_addresses.contains(&ip) {
                    map[idx].ipv4_addresses.push(ip);
                }
            } else if family == AF_INET6 {
                let sa6 = unsafe { entry.ifa_addr.cast::<SockAddrIn6>().read_unaligned() };
                let ip6 = Ipv6Addr::from(sa6.sin6_addr);
                if !map[idx].ipv6_addresses.contains(&ip6) {
                    map[idx].ipv6_addresses.push(ip6);
                }
            }
        }
    }

    map.sort_by(|a, b| a.name.cmp(&b.name));
    map
}

fn format_if_flags(flags: u32) -> String {
    let mut parts = Vec::new();
    if (flags & IFF_UP) != 0 {
        parts.push("up");
    }
    if (flags & IFF_BROADCAST) != 0 {
        parts.push("broadcast");
    }
    if (flags & IFF_POINTOPOINT) != 0 {
        parts.push("pointtopoint");
    }
    if (flags & IFF_RUNNING) != 0 {
        parts.push("running");
    }
    if (flags & IFF_MULTICAST) != 0 {
        parts.push("multicast");
    }
    parts.join("|")
}

/// Parses `/proc/net/route` to discover per-interface default IPv4 gateways.
fn read_default_gateways() -> Vec<(String, Ipv4Addr)> {
    let Ok(content) = fs::read_to_string("/proc/net/route") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        if cols[1] == "00000000" {
            if let Ok(raw) = u32::from_str_radix(cols[2], 16) {
                let ip = Ipv4Addr::from(raw.to_ne_bytes());
                if !ip.is_unspecified() {
                    out.push((cols[0].to_string(), ip));
                }
            }
        }
    }
    out
}

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

const POLLIN: i16 = 0x0001;

extern "C" {
    fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
    #[cfg(target_env = "gnu")]
    fn malloc_trim(pad: usize) -> i32;
}

/// Blocks inside the kernel until `fd` becomes readable or `timeout_ms` elapses.
/// Eliminates high-frequency `WouldBlock` sleep-polling loops while waking in
/// microseconds on incoming connections.
pub fn poll_readable(fd: i32, timeout_ms: i32) -> bool {
    let mut pfd = PollFd {
        fd,
        events: POLLIN,
        revents: 0,
    };
    let rc = unsafe { poll(&mut pfd as *mut PollFd, 1, timeout_ms) };
    rc > 0 && (pfd.revents & POLLIN) != 0
}

/// Hints the C allocator (glibc) to release unused top-of-heap pages back to the
/// Linux kernel after large temporary allocations such as filter-list parsing.
pub fn trim_process_heap() {
    #[cfg(target_env = "gnu")]
    unsafe {
        let _ = malloc_trim(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_and_subnet_helpers() {
        assert_eq!(
            normalize_mac("AA-BB-CC-01-02-FF").as_deref(),
            Some("aa:bb:cc:01:02:ff")
        );
        assert!(parse_mac("not-a-mac").is_none());
        assert!(is_contiguous_netmask(Ipv4Addr::new(255, 255, 255, 0)));
        assert!(!is_contiguous_netmask(Ipv4Addr::new(255, 0, 255, 0)));
        assert_eq!(
            derive_default_dhcp_range(
                Ipv4Addr::new(192, 168, 10, 1),
                Ipv4Addr::new(255, 255, 255, 0)
            ),
            (
                Ipv4Addr::new(192, 168, 10, 100),
                Ipv4Addr::new(192, 168, 10, 200)
            )
        );
        assert_eq!(
            subnet_broadcast(
                Ipv4Addr::new(192, 168, 10, 1),
                Ipv4Addr::new(255, 255, 255, 0)
            ),
            Ipv4Addr::new(192, 168, 10, 255)
        );
    }

    #[test]
    fn rfc3339_round_trip() {
        let ts = 1_798_445_695u64; // 2026-12-28T08:14:55Z
        let s = format_rfc3339_utc(ts);
        assert_eq!(s, "2026-12-28T08:14:55Z");
        assert_eq!(parse_rfc3339_utc(&s), Some(ts));
        assert_eq!(parse_rfc3339_utc("2026-12-28T11:14:55+03:00"), Some(ts));
        // Non-ASCII multi-byte UTF-8 and invalid calendar dates must never panic or succeed
        assert_eq!(parse_rfc3339_utc("éééé-12-28T08:14:55Z"), None);
        assert_eq!(parse_rfc3339_utc("2026-12-28T08:14:55🔥"), None);
        assert_eq!(parse_rfc3339_utc("2026-02-29T00:00:00Z"), None);
        assert!(parse_rfc3339_utc("2024-02-29T00:00:00Z").is_some());
        assert_eq!(parse_rfc3339_utc("2026-12-28T08:14:55+99:99"), None);
        assert_eq!(parse_go_duration_secs("10🔥m"), None);
    }

    #[test]
    fn duration_and_hostname_sanitization() {
        assert_eq!(parse_go_duration_secs("12h"), Some(43_200));
        assert_eq!(parse_go_duration_secs("1h30m15s"), Some(5_415));
        assert_eq!(parse_go_duration_secs("bad"), None);
        assert_eq!(sanitize_hostname("My_Laptop.lan"), "My-Laptop");
        assert_eq!(sanitize_hostname("  bad;rm -rf / "), "badrm-rf");
    }
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! RFC 1035 / 6891 (EDNS0) / 4035 (DNSSEC DO/AD/CD) / 7871 (ECS) DNS wire
//! packet parser, mutator, and response synthesizer.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const DNS_HEADER_LEN: usize = 12;
pub const MAX_UDP_DNS_LEN: usize = 4096;
pub const MAX_TCP_DNS_LEN: usize = 65535;
const MAX_COMPRESSION_JUMPS: usize = 16;

// DNS RCODEs
pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_NOTIMP: u8 = 4;
pub const RCODE_REFUSED: u8 = 5;

/// Generates a random 16-bit DNS transaction ID using `/dev/urandom` with a
/// monotonic-clock + atomic fallback (never a predictable constant TXID).
pub fn random_txid() -> u16 {
    use std::io::Read;
    use std::sync::atomic::{AtomicU64, Ordering};
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let mut b = [0u8; 2];
        if f.read_exact(&mut b).is_ok() {
            let id = u16::from_be_bytes(b);
            if id != 0 {
                return id;
            }
        }
    }
    static FALLBACK_SEQ: AtomicU64 = AtomicU64::new(0x9e37_79b9);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    let mix = FALLBACK_SEQ.fetch_add(0x517c_c1b7, Ordering::Relaxed) ^ nanos;
    ((mix ^ (mix >> 16)) as u16).max(1)
}

// Common DNS QTYPE / RRTYPE constants
pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_MX: u16 = 15;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SRV: u16 = 33;
pub const TYPE_OPT: u16 = 41;
pub const TYPE_DS: u16 = 43;
pub const TYPE_RRSIG: u16 = 46;
pub const TYPE_NSEC: u16 = 47;
pub const TYPE_DNSKEY: u16 = 48;
pub const TYPE_SVCB: u16 = 64;
pub const TYPE_HTTPS: u16 = 65;
pub const TYPE_ANY: u16 = 255;

pub const CLASS_IN: u16 = 1;

// EDNS0 option codes
const EDNS_OPT_ECS: u16 = 8;

#[derive(Debug, Clone)]
pub struct DnsHeader {
    pub id: u16,
    pub flags: u16,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

impl DnsHeader {
    pub fn qr(&self) -> bool {
        (self.flags & 0x8000) != 0
    }
    pub fn opcode(&self) -> u8 {
        ((self.flags >> 11) & 0x0f) as u8
    }
    pub fn rcode(&self) -> u8 {
        (self.flags & 0x000f) as u8
    }
    pub fn rd(&self) -> bool {
        (self.flags & 0x0100) != 0
    }
    pub fn tc(&self) -> bool {
        (self.flags & 0x0200) != 0
    }
    pub fn cd(&self) -> bool {
        (self.flags & 0x0010) != 0
    }
}

#[derive(Debug, Clone)]
pub struct DnsQuestion {
    /// Lowercased domain name without trailing dot (empty string for root `.`).
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone)]
pub struct ParsedAnswer {
    pub rtype: u16,
    pub ttl: u32,
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct DnsQuery {
    pub header: DnsHeader,
    pub question: DnsQuestion,
    pub edns_udp_size: u16,
    pub dnssec_ok: bool,
    pub checking_disabled: bool,
    pub has_edns: bool,
    /// Offset in the wire buffer immediately after the Question section.
    pub question_end: usize,
}

pub fn qtype_name(qtype: u16) -> String {
    match qtype {
        TYPE_A => "A".to_string(),
        TYPE_NS => "NS".to_string(),
        TYPE_CNAME => "CNAME".to_string(),
        TYPE_SOA => "SOA".to_string(),
        TYPE_PTR => "PTR".to_string(),
        TYPE_MX => "MX".to_string(),
        TYPE_TXT => "TXT".to_string(),
        TYPE_AAAA => "AAAA".to_string(),
        TYPE_SRV => "SRV".to_string(),
        TYPE_DS => "DS".to_string(),
        TYPE_RRSIG => "RRSIG".to_string(),
        TYPE_NSEC => "NSEC".to_string(),
        TYPE_DNSKEY => "DNSKEY".to_string(),
        TYPE_SVCB => "SVCB".to_string(),
        TYPE_HTTPS => "HTTPS".to_string(),
        TYPE_ANY => "ANY".to_string(),
        other => format!("TYPE{other}"),
    }
}

pub fn parse_qtype_name(name: &str) -> u16 {
    match name.trim().to_ascii_uppercase().as_str() {
        "A" => TYPE_A,
        "NS" => TYPE_NS,
        "CNAME" => TYPE_CNAME,
        "SOA" => TYPE_SOA,
        "PTR" => TYPE_PTR,
        "MX" => TYPE_MX,
        "TXT" => TYPE_TXT,
        "AAAA" => TYPE_AAAA,
        "SRV" => TYPE_SRV,
        "SVCB" => TYPE_SVCB,
        "HTTPS" => TYPE_HTTPS,
        "ANY" => TYPE_ANY,
        other => other
            .strip_prefix("TYPE")
            .and_then(|n| n.parse::<u16>().ok())
            .unwrap_or(TYPE_A),
    }
}

pub fn rcode_name(rcode: u8) -> &'static str {
    match rcode {
        RCODE_NOERROR => "NOERROR",
        RCODE_FORMERR => "FORMERR",
        RCODE_SERVFAIL => "SERVFAIL",
        RCODE_NXDOMAIN => "NXDOMAIN",
        4 => "NOTIMP",
        RCODE_REFUSED => "REFUSED",
        _ => "OTHER",
    }
}

pub fn parse_header(buf: &[u8]) -> Result<DnsHeader, &'static str> {
    if buf.len() < DNS_HEADER_LEN {
        return Err("DNS packet shorter than 12-byte header");
    }
    Ok(DnsHeader {
        id: u16::from_be_bytes([buf[0], buf[1]]),
        flags: u16::from_be_bytes([buf[2], buf[3]]),
        qdcount: u16::from_be_bytes([buf[4], buf[5]]),
        ancount: u16::from_be_bytes([buf[6], buf[7]]),
        nscount: u16::from_be_bytes([buf[8], buf[9]]),
        arcount: u16::from_be_bytes([buf[10], buf[11]]),
    })
}

/// Parses an incoming DNS query packet (header, first question, and EDNS0 OPT flags).
pub fn parse_query(buf: &[u8]) -> Result<DnsQuery, &'static str> {
    let header = parse_header(buf)?;
    if header.qr() {
        return Err("DNS packet is a response (QR=1), not a query");
    }
    if header.qdcount != 1 {
        return Err("DNS query must contain exactly one question");
    }

    let (name, mut offset) = read_name(buf, DNS_HEADER_LEN)?;
    if offset + 4 > buf.len() {
        return Err("truncated DNS question section");
    }
    let qtype = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
    let qclass = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]);
    offset += 4;
    let question_end = offset;

    // Skip any additional questions and answer/authority RRs to inspect EDNS0 OPT in additional section.
    for _ in 1..header.qdcount {
        let (_, next) = read_name(buf, offset)?;
        if next + 4 > buf.len() {
            return Err("truncated extra question");
        }
        offset = next + 4;
    }
    for _ in 0..(header.ancount as usize + header.nscount as usize) {
        offset = skip_rr(buf, offset)?;
    }

    let mut has_edns = false;
    let mut edns_udp_size: u16 = 512;
    let mut dnssec_ok = false;

    for _ in 0..header.arcount {
        let (_, after_name) = read_name(buf, offset)?;
        if after_name + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[after_name], buf[after_name + 1]]);
        let rclass = u16::from_be_bytes([buf[after_name + 2], buf[after_name + 3]]);
        let ttl = u32::from_be_bytes([
            buf[after_name + 4],
            buf[after_name + 5],
            buf[after_name + 6],
            buf[after_name + 7],
        ]);
        let rdlen = u16::from_be_bytes([buf[after_name + 8], buf[after_name + 9]]) as usize;
        offset = after_name + 10 + rdlen;
        if offset > buf.len() {
            break;
        }
        if rtype == TYPE_OPT {
            has_edns = true;
            edns_udp_size = rclass.clamp(512, 4096);
            dnssec_ok = (ttl & 0x0000_8000) != 0;
        }
    }

    let checking_disabled = header.cd();
    Ok(DnsQuery {
        header,
        question: DnsQuestion {
            name: name.to_ascii_lowercase(),
            qtype,
            qclass,
        },
        edns_udp_size,
        dnssec_ok,
        checking_disabled,
        has_edns,
        question_end,
    })
}

/// Decodes a DNS wire domain name with compression pointer loop protection.
pub fn read_name(buf: &[u8], start: usize) -> Result<(String, usize), &'static str> {
    let mut labels = Vec::new();
    let mut total_chars = 0usize;
    let mut pos = start;
    let mut end_pos = start;
    let mut jumped = false;
    let mut jumps = 0usize;

    loop {
        if pos >= buf.len() {
            return Err("unexpected EOF in DNS name");
        }
        let len = buf[pos];
        if len == 0 {
            if !jumped {
                end_pos = pos + 1;
            }
            break;
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= buf.len() {
                return Err("truncated DNS compression pointer");
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (buf[pos + 1] as usize);
            if ptr >= buf.len() {
                return Err("out-of-bounds DNS compression pointer");
            }
            if !jumped {
                end_pos = pos + 2;
                jumped = true;
            }
            jumps += 1;
            if jumps > MAX_COMPRESSION_JUMPS {
                return Err("DNS name compression loop detected");
            }
            pos = ptr;
            continue;
        }
        if (len & 0xc0) != 0 {
            return Err("invalid DNS label type bits");
        }
        let label_len = len as usize;
        pos += 1;
        if pos + label_len > buf.len() {
            return Err("truncated DNS label");
        }
        let label = String::from_utf8_lossy(&buf[pos..pos + label_len]).into_owned();
        total_chars += label.len() + usize::from(!labels.is_empty());
        if total_chars > 253 {
            return Err("DNS name exceeds RFC 1035 253-character maximum");
        }
        labels.push(label);
        pos += label_len;
        if labels.len() > 128 {
            return Err("DNS name exceeds maximum label count");
        }
    }

    Ok((labels.join("."), end_pos))
}

fn skip_rr(buf: &[u8], offset: usize) -> Result<usize, &'static str> {
    let (_, after_name) = read_name(buf, offset)?;
    if after_name + 10 > buf.len() {
        return Err("truncated RR header");
    }
    let rdlen = u16::from_be_bytes([buf[after_name + 8], buf[after_name + 9]]) as usize;
    let next = after_name + 10 + rdlen;
    if next > buf.len() {
        return Err("truncated RR rdata");
    }
    Ok(next)
}

/// Encodes a domain name into wire-format labels terminated by a zero byte.
pub fn write_name(out: &mut Vec<u8>, name: &str) {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        out.push(0);
        return;
    }
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        let len = bytes.len().min(63);
        if len == 0 {
            continue;
        }
        out.push(len as u8);
        out.extend_from_slice(&bytes[..len]);
    }
    out.push(0);
}

/// Builds a fresh standard DNS query wire packet (used for bootstrap lookups,
/// upstream health checks, and internal forwarding).
pub fn build_query_packet(
    id: u16,
    qname: &str,
    qtype: u16,
    dnssec_ok: bool,
    ecs_ip: Option<IpAddr>,
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    let add_edns = dnssec_ok || ecs_ip.is_some();
    pkt.extend_from_slice(&id.to_be_bytes());
    // Standard query with RD=1
    pkt.extend_from_slice(&0x0100u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&(if add_edns { 1u16 } else { 0u16 }).to_be_bytes()); // ARCOUNT

    write_name(&mut pkt, qname);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&CLASS_IN.to_be_bytes());

    if add_edns {
        append_edns_opt(&mut pkt, 1232, dnssec_ok, ecs_ip);
    }
    pkt
}

/// Prepares an outbound upstream query packet based on a client query, applying
/// `dnssec_enabled` (DO bit) and optional EDNS0 Client Subnet (`ecs_ip`).
pub fn prepare_upstream_query(
    raw_query: &[u8],
    parsed: &DnsQuery,
    enable_dnssec: bool,
    ecs_ip: Option<IpAddr>,
) -> Vec<u8> {
    let want_do = enable_dnssec || parsed.dnssec_ok;
    let mut pkt = Vec::with_capacity(parsed.question_end + 32);
    pkt.extend_from_slice(&raw_query[..parsed.question_end.min(raw_query.len())]);
    if pkt.len() < DNS_HEADER_LEN {
        return raw_query.to_vec();
    }
    // Keep client RD & CD bits, clear answer/authority/additional counts (rebuild clean OPT)
    let flags = 0x0100u16 | (parsed.header.flags & 0x0010);
    pkt[2..4].copy_from_slice(&flags.to_be_bytes());
    pkt[4..6].copy_from_slice(&1u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&0u16.to_be_bytes());
    pkt[8..10].copy_from_slice(&0u16.to_be_bytes());
    let include_opt = parsed.has_edns || want_do || ecs_ip.is_some();
    pkt[10..12].copy_from_slice(&(if include_opt { 1u16 } else { 0u16 }).to_be_bytes());
    if include_opt {
        let udp_size = parsed.edns_udp_size.clamp(1232, 4096);
        append_edns_opt(&mut pkt, udp_size, want_do, ecs_ip);
    }
    pkt
}

fn append_edns_opt(out: &mut Vec<u8>, udp_size: u16, dnssec_ok: bool, ecs_ip: Option<IpAddr>) {
    out.push(0); // Root owner name
    out.extend_from_slice(&TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&udp_size.to_be_bytes());
    let ext_flags: u32 = if dnssec_ok { 0x0000_8000 } else { 0 };
    out.extend_from_slice(&ext_flags.to_be_bytes());

    if let Some(ip) = ecs_ip {
        let mut opt_data = Vec::with_capacity(16);
        match ip {
            IpAddr::V4(v4) => {
                let oct = v4.octets();
                // RFC 7871: family=1 (IPv4), source prefix /24, scope=0, 3 address bytes
                opt_data.extend_from_slice(&EDNS_OPT_ECS.to_be_bytes());
                opt_data.extend_from_slice(&7u16.to_be_bytes());
                opt_data.extend_from_slice(&1u16.to_be_bytes());
                opt_data.push(24);
                opt_data.push(0);
                opt_data.extend_from_slice(&oct[..3]);
            }
            IpAddr::V6(v6) => {
                let oct = v6.octets();
                // family=2 (IPv6), source prefix /56, scope=0, 7 address bytes
                opt_data.extend_from_slice(&EDNS_OPT_ECS.to_be_bytes());
                opt_data.extend_from_slice(&11u16.to_be_bytes());
                opt_data.extend_from_slice(&2u16.to_be_bytes());
                opt_data.push(56);
                opt_data.push(0);
                opt_data.extend_from_slice(&oct[..7]);
            }
        }
        out.extend_from_slice(&(opt_data.len() as u16).to_be_bytes());
        out.extend_from_slice(&opt_data);
    } else {
        out.extend_from_slice(&0u16.to_be_bytes());
    }
}

/// Builds a simple response carrying `rcode` and zero answer records (NXDOMAIN,
/// NODATA, REFUSED, SERVFAIL, FORMERR).
pub fn build_empty_response(query: &DnsQuery, rcode: u8) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&query.header.id.to_be_bytes());
    // QR=1, AA=0, TC=0, RD=client.RD, RA=1, RCODE=rcode
    let flags: u16 = 0x8080 | (if query.header.rd() { 0x0100 } else { 0 }) | (rcode as u16 & 0x0f);
    pkt.extend_from_slice(&flags.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&(if query.has_edns { 1u16 } else { 0u16 }).to_be_bytes());

    write_name(&mut pkt, &query.question.name);
    pkt.extend_from_slice(&query.question.qtype.to_be_bytes());
    pkt.extend_from_slice(&query.question.qclass.to_be_bytes());

    if query.has_edns {
        append_edns_opt(&mut pkt, 1232, query.dnssec_ok, None);
    }
    pkt
}

/// Synthesizes an authoritative local DNS response with a single A, AAAA, CNAME,
/// or PTR answer record (used by Rewrites, DHCP `*.lan`, SafeSearch, and AdBlock).
pub fn build_single_answer_response(
    query: &DnsQuery,
    rtype: u16,
    ttl: u32,
    rdata: &[u8],
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(96 + rdata.len());
    pkt.extend_from_slice(&query.header.id.to_be_bytes());
    // QR=1, AA=1, RD=client.RD, RA=1, NOERROR
    let flags: u16 = 0x8480 | (if query.header.rd() { 0x0100 } else { 0 });
    pkt.extend_from_slice(&flags.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&(if query.has_edns { 1u16 } else { 0u16 }).to_be_bytes());

    write_name(&mut pkt, &query.question.name);
    pkt.extend_from_slice(&query.question.qtype.to_be_bytes());
    pkt.extend_from_slice(&query.question.qclass.to_be_bytes());

    // Answer RR using compression pointer `0xc00c` pointing to Question name at offset 12
    pkt.extend_from_slice(&[0xc0, 0x0c]);
    pkt.extend_from_slice(&rtype.to_be_bytes());
    pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
    pkt.extend_from_slice(&ttl.to_be_bytes());
    pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    pkt.extend_from_slice(rdata);

    if query.has_edns {
        append_edns_opt(&mut pkt, 1232, query.dnssec_ok, None);
    }
    pkt
}

/// Strips EDNS0 `OPT` records when the requesting client did not send EDNS0
/// (RFC 6891 §6.1.1) and strips unsolicited DNSSEC RRs (`RRSIG`, `NSEC`, `NSEC3`)
/// plus the `AD` bit when the client did not set `DO=1` (RFC 4035 §3.2.1).
pub fn sanitize_response_for_client(
    wire: &[u8],
    client_has_edns: bool,
    client_dnssec_ok: bool,
    client_qtype: u16,
) -> Vec<u8> {
    if client_has_edns && client_dnssec_ok {
        return wire.to_vec();
    }
    let Ok(hdr) = parse_header(wire) else {
        return wire.to_vec();
    };
    const TYPE_NSEC3: u16 = 50;
    let is_unsolicited_dnssec = |rtype: u16| -> bool {
        !client_dnssec_ok
            && rtype != client_qtype
            && matches!(rtype, TYPE_RRSIG | TYPE_NSEC | TYPE_NSEC3)
    };

    // Quick scan: if nothing needs stripping and AD bit doesn't need clearing, return as-is.
    let mut off = DNS_HEADER_LEN;
    for _ in 0..hdr.qdcount {
        let Ok((_, next)) = read_name(wire, off) else {
            return wire.to_vec();
        };
        if next + 4 > wire.len() {
            return wire.to_vec();
        }
        off = next + 4;
    }
    let q_end = off;

    let mut need_rebuild = !client_dnssec_ok && (hdr.flags & 0x0020) != 0;
    let mut scan_off = q_end;
    let total_rrs = hdr.ancount as usize + hdr.nscount as usize + hdr.arcount as usize;
    for idx in 0..total_rrs {
        let Ok((_, after_name)) = read_name(wire, scan_off) else {
            return wire.to_vec();
        };
        if after_name + 10 > wire.len() {
            return wire.to_vec();
        }
        let rtype = u16::from_be_bytes([wire[after_name], wire[after_name + 1]]);
        let rdlen = u16::from_be_bytes([wire[after_name + 8], wire[after_name + 9]]) as usize;
        let next = after_name + 10 + rdlen;
        if next > wire.len() {
            return wire.to_vec();
        }
        let is_additional = idx >= (hdr.ancount as usize + hdr.nscount as usize);
        if (is_additional && rtype == TYPE_OPT && !client_has_edns) || is_unsolicited_dnssec(rtype)
        {
            need_rebuild = true;
            break;
        }
        scan_off = next;
    }
    if !need_rebuild {
        return wire.to_vec();
    }

    // Rebuild packet decompressing owner names & domain-bearing RDATA cleanly so
    // stripping OPT / RRSIG / NSEC records never invalidates compression pointers.
    let mut out = Vec::with_capacity(wire.len());
    out.extend_from_slice(&wire[..q_end]);
    let mut flags = hdr.flags;
    if !client_dnssec_ok {
        flags &= !0x0020; // Clear AD bit when client did not request DNSSEC
    }
    out[2..4].copy_from_slice(&flags.to_be_bytes());

    let mut cur = q_end;
    let mut new_counts = [0u16; 3];
    let sec_counts = [hdr.ancount, hdr.nscount, hdr.arcount];

    for (sec_idx, &cnt) in sec_counts.iter().enumerate() {
        for _ in 0..cnt {
            let Ok((owner, after_name)) = read_name(wire, cur) else {
                return wire.to_vec();
            };
            if after_name + 10 > wire.len() {
                return wire.to_vec();
            }
            let rtype = u16::from_be_bytes([wire[after_name], wire[after_name + 1]]);
            let rclass = u16::from_be_bytes([wire[after_name + 2], wire[after_name + 3]]);
            let ttl = &wire[after_name + 4..after_name + 8];
            let rdlen = u16::from_be_bytes([wire[after_name + 8], wire[after_name + 9]]) as usize;
            let rdata_start = after_name + 10;
            let next = rdata_start + rdlen;
            if next > wire.len() {
                return wire.to_vec();
            }
            cur = next;

            if (sec_idx == 2 && rtype == TYPE_OPT && !client_has_edns)
                || is_unsolicited_dnssec(rtype)
            {
                continue;
            }

            let expanded_rdata: Option<Vec<u8>> = match rtype {
                TYPE_CNAME | TYPE_NS | TYPE_PTR => read_name(wire, rdata_start).ok().map(|(n, _)| {
                    let mut v = Vec::new();
                    write_name(&mut v, &n);
                    v
                }),
                TYPE_MX if rdlen >= 2 => read_name(wire, rdata_start + 2).ok().map(|(n, _)| {
                    let mut v = Vec::new();
                    v.extend_from_slice(&wire[rdata_start..rdata_start + 2]);
                    write_name(&mut v, &n);
                    v
                }),
                TYPE_SOA => (|| {
                    let (mname, p1) = read_name(wire, rdata_start).ok()?;
                    let (rname, p2) = read_name(wire, p1).ok()?;
                    if p2 + 20 > next {
                        return None;
                    }
                    let mut v = Vec::new();
                    write_name(&mut v, &mname);
                    write_name(&mut v, &rname);
                    v.extend_from_slice(&wire[p2..p2 + 20]);
                    Some(v)
                })(),
                _ => None,
            };

            write_name(&mut out, &owner);
            out.extend_from_slice(&rtype.to_be_bytes());
            out.extend_from_slice(&rclass.to_be_bytes());
            out.extend_from_slice(ttl);
            if let Some(rd) = expanded_rdata {
                out.extend_from_slice(&(rd.len() as u16).to_be_bytes());
                out.extend_from_slice(&rd);
            } else {
                out.extend_from_slice(&(rdlen as u16).to_be_bytes());
                out.extend_from_slice(&wire[rdata_start..next]);
            }
            new_counts[sec_idx] = new_counts[sec_idx].saturating_add(1);
        }
    }

    out[6..8].copy_from_slice(&new_counts[0].to_be_bytes());
    out[8..10].copy_from_slice(&new_counts[1].to_be_bytes());
    out[10..12].copy_from_slice(&new_counts[2].to_be_bytes());
    out
}

pub fn build_a_response(query: &DnsQuery, ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
    build_single_answer_response(query, TYPE_A, ttl, &ip.octets())
}

pub fn build_aaaa_response(query: &DnsQuery, ip: Ipv6Addr, ttl: u32) -> Vec<u8> {
    build_single_answer_response(query, TYPE_AAAA, ttl, &ip.octets())
}

pub fn build_cname_response(query: &DnsQuery, target: &str, ttl: u32) -> Vec<u8> {
    let mut rdata = Vec::new();
    write_name(&mut rdata, target);
    build_single_answer_response(query, TYPE_CNAME, ttl, &rdata)
}

/// Synthesizes an RFC 1034 §3.6.2 recursive answer containing one or more CNAME
/// hops followed by the resolved target `A`/`AAAA` records so stub resolvers
/// (glibc/musl/Android/iOS/Windows) immediately resolve SafeSearch and CNAME rewrites.
pub fn build_cname_chain_response(
    query: &DnsQuery,
    cnames: &[(String, String)],
    a_records: &[Ipv4Addr],
    aaaa_records: &[Ipv6Addr],
    ttl: u32,
) -> Vec<u8> {
    let ancount = (cnames.len() + a_records.len() + aaaa_records.len()).min(u16::MAX as usize) as u16;
    let mut pkt = Vec::with_capacity(128 + ancount as usize * 32);
    pkt.extend_from_slice(&query.header.id.to_be_bytes());
    let flags: u16 = 0x8480 | (if query.header.rd() { 0x0100 } else { 0 });
    pkt.extend_from_slice(&flags.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&ancount.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&(if query.has_edns { 1u16 } else { 0u16 }).to_be_bytes());

    write_name(&mut pkt, &query.question.name);
    pkt.extend_from_slice(&query.question.qtype.to_be_bytes());
    pkt.extend_from_slice(&query.question.qclass.to_be_bytes());

    let mut written = 0u16;
    for (owner, target) in cnames {
        if written >= ancount {
            break;
        }
        write_name(&mut pkt, owner);
        pkt.extend_from_slice(&TYPE_CNAME.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&ttl.to_be_bytes());
        let mut rdata = Vec::new();
        write_name(&mut rdata, target);
        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rdata);
        written += 1;
    }

    let final_owner = cnames
        .last()
        .map(|(_, t)| t.as_str())
        .unwrap_or(query.question.name.as_str());

    for ip in a_records {
        if written >= ancount {
            break;
        }
        write_name(&mut pkt, final_owner);
        pkt.extend_from_slice(&TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&ttl.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&ip.octets());
        written += 1;
    }
    for ip in aaaa_records {
        if written >= ancount {
            break;
        }
        write_name(&mut pkt, final_owner);
        pkt.extend_from_slice(&TYPE_AAAA.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&ttl.to_be_bytes());
        pkt.extend_from_slice(&16u16.to_be_bytes());
        pkt.extend_from_slice(&ip.octets());
        written += 1;
    }

    if query.has_edns {
        append_edns_opt(&mut pkt, 1232, query.dnssec_ok, None);
    }
    pkt
}

pub fn build_ptr_response(query: &DnsQuery, target: &str, ttl: u32) -> Vec<u8> {
    let mut rdata = Vec::new();
    write_name(&mut rdata, target);
    build_single_answer_response(query, TYPE_PTR, ttl, &rdata)
}

/// Builds a blocking response honoring the configured `blocking_mode` setting
/// (`default`, `null_ip`, `nxdomain`, `custom_ip`, `refused`).
pub fn build_blocked_response(
    query: &DnsQuery,
    blocking_mode: &str,
    blocking_ipv4: Option<Ipv4Addr>,
    blocking_ipv6: Option<Ipv6Addr>,
    ttl: u32,
) -> Vec<u8> {
    match blocking_mode {
        "nxdomain" => build_empty_response(query, RCODE_NXDOMAIN),
        "refused" => build_empty_response(query, RCODE_REFUSED),
        "custom_ip" => match query.question.qtype {
            TYPE_A => {
                if let Some(ip) = blocking_ipv4 {
                    build_a_response(query, ip, ttl)
                } else {
                    build_a_response(query, Ipv4Addr::UNSPECIFIED, ttl)
                }
            }
            TYPE_AAAA => {
                if let Some(ip) = blocking_ipv6 {
                    build_aaaa_response(query, ip, ttl)
                } else {
                    build_aaaa_response(query, Ipv6Addr::UNSPECIFIED, ttl)
                }
            }
            _ => build_empty_response(query, RCODE_NOERROR),
        },
        // "default" and "null_ip": return 0.0.0.0 for A, :: for AAAA, NODATA for HTTPS/SVCB/others
        _ => match query.question.qtype {
            TYPE_A => build_a_response(query, Ipv4Addr::UNSPECIFIED, ttl),
            TYPE_AAAA => build_aaaa_response(query, Ipv6Addr::UNSPECIFIED, ttl),
            _ => build_empty_response(query, RCODE_NOERROR),
        },
    }
}

/// Extracts minimum TTL (in seconds) across Answer & Authority sections, plus
/// human-readable answer summaries for Query Log and bootstrap IP extraction.
pub fn inspect_response(buf: &[u8]) -> (u8, u32, Vec<ParsedAnswer>) {
    let Ok(hdr) = parse_header(buf) else {
        return (RCODE_SERVFAIL, 0, Vec::new());
    };
    let mut offset = DNS_HEADER_LEN;
    for _ in 0..hdr.qdcount {
        let Ok((_, next)) = read_name(buf, offset) else {
            return (hdr.rcode(), 0, Vec::new());
        };
        if next + 4 > buf.len() {
            return (hdr.rcode(), 0, Vec::new());
        }
        offset = next + 4;
    }

    let mut min_ttl: Option<u32> = None;
    let mut answers = Vec::new();

    for section_idx in 0..2 {
        let count = if section_idx == 0 {
            hdr.ancount
        } else {
            hdr.nscount
        };
        for _ in 0..count {
            let Ok((_, after_name)) = read_name(buf, offset) else {
                break;
            };
            if after_name + 10 > buf.len() {
                break;
            }
            let rtype = u16::from_be_bytes([buf[after_name], buf[after_name + 1]]);
            let ttl = u32::from_be_bytes([
                buf[after_name + 4],
                buf[after_name + 5],
                buf[after_name + 6],
                buf[after_name + 7],
            ]);
            let rdlen = u16::from_be_bytes([buf[after_name + 8], buf[after_name + 9]]) as usize;
            let rdata_start = after_name + 10;
            let rdata_end = rdata_start + rdlen;
            if rdata_end > buf.len() {
                break;
            }
            if rtype != TYPE_OPT {
                min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
            }
            if section_idx == 0 {
                let value = format_rdata(buf, rtype, rdata_start, rdlen);
                answers.push(ParsedAnswer { rtype, ttl, value });
            }
            offset = rdata_end;
        }
    }

    // Default negative cache TTL when NXDOMAIN/NODATA carries no SOA record.
    let ttl_out = min_ttl.unwrap_or_else(|| if hdr.rcode() == RCODE_NOERROR { 60 } else { 30 });
    (hdr.rcode(), ttl_out, answers)
}

fn format_rdata(buf: &[u8], rtype: u16, start: usize, len: usize) -> String {
    let data = &buf[start..start + len];
    match rtype {
        TYPE_A if len == 4 => Ipv4Addr::new(data[0], data[1], data[2], data[3]).to_string(),
        TYPE_AAAA if len == 16 => {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(data);
            Ipv6Addr::from(oct).to_string()
        }
        TYPE_CNAME | TYPE_NS | TYPE_PTR => read_name(buf, start)
            .map(|(n, _)| n)
            .unwrap_or_else(|_| "<name>".to_string()),
        TYPE_MX if len > 2 => {
            let pref = u16::from_be_bytes([data[0], data[1]]);
            let host = read_name(buf, start + 2)
                .map(|(n, _)| n)
                .unwrap_or_default();
            format!("{pref} {host}")
        }
        TYPE_TXT => {
            let mut out = String::new();
            let mut i = 0;
            while i < data.len() {
                let slen = data[i] as usize;
                i += 1;
                if i + slen > data.len() {
                    break;
                }
                if !out.is_empty() {
                    out.push(' ');
                }
                out.push_str(&String::from_utf8_lossy(&data[i..i + slen]));
                i += slen;
            }
            out
        }
        TYPE_SRV if len > 6 => {
            let prio = u16::from_be_bytes([data[0], data[1]]);
            let weight = u16::from_be_bytes([data[2], data[3]]);
            let port = u16::from_be_bytes([data[4], data[5]]);
            let target = read_name(buf, start + 6)
                .map(|(n, _)| n)
                .unwrap_or_default();
            format!("{prio} {weight} {port} {target}")
        }
        _ => format!("({len} bytes)"),
    }
}

/// Clones a cached wire response, updating TXID and decrementing every non-OPT
/// RR TTL by `elapsed_secs` (or clamping to `force_ttl` on optimistic cache hits).
pub fn rewrite_cached_response(
    cached: &[u8],
    new_id: u16,
    elapsed_secs: u32,
    force_ttl: Option<u32>,
) -> Vec<u8> {
    let mut out = cached.to_vec();
    if out.len() < DNS_HEADER_LEN {
        return out;
    }
    out[0..2].copy_from_slice(&new_id.to_be_bytes());

    let Ok(hdr) = parse_header(&out) else {
        return out;
    };
    let mut offset = DNS_HEADER_LEN;
    for _ in 0..hdr.qdcount {
        let Ok((_, next)) = read_name(&out, offset) else {
            return out;
        };
        if next + 4 > out.len() {
            return out;
        }
        offset = next + 4;
    }

    let total_rrs = hdr.ancount as usize + hdr.nscount as usize + hdr.arcount as usize;
    for _ in 0..total_rrs {
        let Ok((_, after_name)) = read_name(&out, offset) else {
            break;
        };
        if after_name + 10 > out.len() {
            break;
        }
        let rtype = u16::from_be_bytes([out[after_name], out[after_name + 1]]);
        let rdlen = u16::from_be_bytes([out[after_name + 8], out[after_name + 9]]) as usize;
        if after_name + 10 + rdlen > out.len() {
            break;
        }
        if rtype != TYPE_OPT {
            let orig_ttl = u32::from_be_bytes([
                out[after_name + 4],
                out[after_name + 5],
                out[after_name + 6],
                out[after_name + 7],
            ]);
            let next_ttl = match force_ttl {
                Some(t) => t,
                None => orig_ttl.saturating_sub(elapsed_secs).max(1),
            };
            out[after_name + 4..after_name + 8].copy_from_slice(&next_ttl.to_be_bytes());
        }
        offset = after_name + 10 + rdlen;
    }
    out
}

/// Parses an IPv4 reverse lookup domain (`d.c.b.a.in-addr.arpa`) into an `Ipv4Addr`.
pub fn parse_in_addr_arpa(qname: &str) -> Option<Ipv4Addr> {
    let stem = qname.strip_suffix(".in-addr.arpa")?;
    let parts: Vec<&str> = stem.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let d: u8 = parts[0].parse().ok()?;
    let c: u8 = parts[1].parse().ok()?;
    let b: u8 = parts[2].parse().ok()?;
    let a: u8 = parts[3].parse().ok()?;
    Some(Ipv4Addr::new(a, b, c, d))
}

/// Returns true if an IPv4 address is RFC 1918 / link-local / CGNAT private.
pub fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_private()
        || ip.is_link_local()
        || ip.is_loopback()
        || ip.is_unspecified()
        || (ip.octets()[0] == 100 && (ip.octets()[1] & 0xc0) == 64)
}

/// Parses a full 32-nibble IPv6 reverse lookup domain (`...ip6.arpa`) into an `Ipv6Addr`.
pub fn parse_ip6_arpa(qname: &str) -> Option<Ipv6Addr> {
    let stem = qname.strip_suffix(".ip6.arpa")?;
    let mut nibbles = [0u8; 32];
    let mut count = 0usize;
    for part in stem.split('.') {
        if count >= 32 || part.len() != 1 {
            return None;
        }
        let b = part.as_bytes()[0];
        let val = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        nibbles[count] = val;
        count += 1;
    }
    if count != 32 {
        return None;
    }
    let mut octets = [0u8; 16];
    for i in 0..16 {
        let hi = nibbles[31 - (i * 2)];
        let lo = nibbles[30 - (i * 2)];
        octets[i] = (hi << 4) | lo;
    }
    Some(Ipv6Addr::from(octets))
}

/// Returns true if an IPv6 address is loopback, unspecified, link-local (`fe80::/10`),
/// ULA (`fc00::/7`), multicast, documentation (`2001:db8::/32`), or a private IPv4-mapped address.
pub fn is_private_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    let segs = ip.segments();
    if (segs[0] & 0xffc0) == 0xfe80 || (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return true;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_private_ipv4(v4);
    }
    false
}

/// Returns true if `qname` (lowercase, no trailing dot) is a private IPv4 or IPv6
/// reverse DNS name or RFC 6303 private reverse zone stem that must never leak upstream.
pub fn is_private_reverse_domain(qname: &str) -> bool {
    if let Some(v4) = parse_in_addr_arpa(qname) {
        return is_private_ipv4(v4);
    }
    if let Some(v6) = parse_ip6_arpa(qname) {
        return is_private_ipv6(v6);
    }
    if let Some(stem) = qname.strip_suffix(".in-addr.arpa") {
        let parts: Vec<&str> = stem.split('.').collect();
        if let Some(&last) = parts.last() {
            if matches!(last, "10" | "127" | "0") {
                return true;
            }
            if parts.len() >= 2 {
                let prev = parts[parts.len() - 2];
                if (last == "192" && prev == "168") || (last == "169" && prev == "254") {
                    return true;
                }
                if last == "172" {
                    if let Ok(o2) = prev.parse::<u8>() {
                        if (16..=31).contains(&o2) {
                            return true;
                        }
                    }
                }
                if last == "100" {
                    if let Ok(o2) = prev.parse::<u8>() {
                        if (64..=127).contains(&o2) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    if let Some(stem) = qname.strip_suffix(".ip6.arpa") {
        // Match ULA (c.f / d.f) and link-local (8.e.f .. b.e.f) partial reverse stems too.
        if stem == "c.f"
            || stem == "d.f"
            || stem.ends_with(".c.f")
            || stem.ends_with(".d.f")
            || stem == "8.e.f"
            || stem == "9.e.f"
            || stem == "a.e.f"
            || stem == "b.e.f"
            || stem.ends_with(".8.e.f")
            || stem.ends_with(".9.e.f")
            || stem.ends_with(".a.e.f")
            || stem.ends_with(".b.e.f")
        {
            return true;
        }
    }
    false
}

/// Returns true if `qname` is `localhost` or a subdomain of `.localhost` (RFC 6761 §6.3).
pub fn is_localhost_domain(qname: &str) -> bool {
    qname == "localhost" || qname.ends_with(".localhost")
}

/// Returns true if `qname` (lowercase, no trailing dot) is a local-only or RFC 6761/6762/8375
/// special-use LAN name that must never be leaked to public upstream resolvers.
pub fn is_local_only_domain(qname: &str, qtype: u16) -> bool {
    if qname.is_empty() || qname == "." {
        return false;
    }
    if is_localhost_domain(qname) {
        return true;
    }
    for suffix in ["lan", "local", "home.arpa", "localdomain", "internal", "invalid"] {
        if qname == suffix
            || (qname.len() > suffix.len()
                && qname.ends_with(suffix)
                && qname.as_bytes()[qname.len() - suffix.len() - 1] == b'.')
        {
            return true;
        }
    }
    // Single-label unqualified hostnames (e.g. `wpad`, `printer`, `my-nas`) must not leak to
    // public DNS servers; keep NS/SOA/DS/DNSKEY queries for TLD diagnostics unaffected.
    !qname.contains('.') && !matches!(qtype, 2 | 6 | 43 | 48)
}

/// Enforces RFC 1035/6891 client UDP payload size (`512` for non-EDNS0 clients,
/// or the client's advertised EDNS0 UDP buffer size). When `resp` exceeds
/// `max_udp_len`, returns a cleanly truncated packet containing Header (with
/// `TC=1` bit set and zeroed answer/authority/additional counts) + Question so
/// strict UDP stub resolvers retry seamlessly over TCP.
pub fn truncate_udp_response(resp: &[u8], max_udp_len: usize) -> Vec<u8> {
    let limit = max_udp_len.max(512);
    if resp.len() <= limit || resp.len() < DNS_HEADER_LEN {
        return resp.to_vec();
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let mut off = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        match read_name(resp, off) {
            Ok((_, next)) if next + 4 <= resp.len() => off = next + 4,
            _ => {
                off = DNS_HEADER_LEN;
                break;
            }
        }
    }
    let cut = off.min(limit);
    let mut out = resp[..cut].to_vec();
    let flags = u16::from_be_bytes([out[2], out[3]]) | 0x0200; // Set TC (Truncated) bit
    out[2..4].copy_from_slice(&flags.to_be_bytes());
    out[6..8].copy_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    out[8..10].copy_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out[10..12].copy_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_query_answer_and_ttl_rewrite() {
        let qpkt = build_query_packet(0xabcd, "Example.COM", TYPE_A, true, None);
        let parsed = parse_query(&qpkt).unwrap();
        assert_eq!(parsed.header.id, 0xabcd);
        assert_eq!(parsed.question.name, "example.com");
        assert_eq!(parsed.question.qtype, TYPE_A);
        assert!(parsed.dnssec_ok);

        let resp = build_a_response(&parsed, Ipv4Addr::new(93, 184, 216, 34), 300);
        let (rcode, ttl, answers) = inspect_response(&resp);
        assert_eq!(rcode, RCODE_NOERROR);
        assert_eq!(ttl, 300);
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].value, "93.184.216.34");

        let cached = rewrite_cached_response(&resp, 0x1234, 120, None);
        assert_eq!(parse_header(&cached).unwrap().id, 0x1234);
        let (_, new_ttl, _) = inspect_response(&cached);
        assert_eq!(new_ttl, 180);
    }

    #[test]
    fn rejects_compression_pointer_cycle() {
        // Craft header + self-referential pointer at byte 12 -> 0xc00c
        let mut bad = vec![0u8; 18];
        bad[5] = 1; // QDCOUNT=1
        bad[12] = 0xc0;
        bad[13] = 0x0c;
        assert!(parse_query(&bad).is_err());

        // QR=1 response sent to query parser must be rejected to prevent UDP reflection loops
        let q = build_query_packet(0x1111, "example.com", TYPE_A, false, None);
        let parsed = parse_query(&q).unwrap();
        let resp = build_a_response(&parsed, Ipv4Addr::new(1, 1, 1, 1), 60);
        assert!(parse_query(&resp).is_err());
    }

    #[test]
    fn truncates_oversized_udp_response_for_non_edns_client() {
        let q = build_query_packet(0x4242, "big.example.org", TYPE_A, false, None);
        let parsed = parse_query(&q).unwrap();
        assert_eq!(parsed.edns_udp_size, 512);
        let mut big = build_a_response(&parsed, Ipv4Addr::new(1, 2, 3, 4), 60);
        big.resize(700, 0xab);
        let trunc = truncate_udp_response(&big, 512);
        assert!(trunc.len() <= 512);
        let hdr = parse_header(&trunc).unwrap();
        assert!(hdr.tc(), "TC bit must be set when truncated");
        assert_eq!(hdr.ancount, 0);
        assert_eq!(hdr.qdcount, 1);
        // EDNS0 1232 client receives full 700-byte packet untouched
        let full = truncate_udp_response(&big, 1232);
        assert_eq!(full.len(), 700);
        assert!(!parse_header(&full).unwrap().tc());
    }

    #[test]
    fn parses_in_addr_arpa_ptr() {
        assert_eq!(
            parse_in_addr_arpa("105.10.168.192.in-addr.arpa"),
            Some(Ipv4Addr::new(192, 168, 10, 105))
        );
        assert_eq!(parse_in_addr_arpa("example.com"), None);

        let ll6 = parse_ip6_arpa(
            "1.2.4.f.0.f.e.f.f.f.7.6.f.c.e.2.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa",
        )
        .unwrap();
        assert!(is_private_ipv6(ll6));
        assert!(is_private_reverse_domain(
            "1.2.4.f.0.f.e.f.f.f.7.6.f.c.e.2.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa"
        ));
        assert!(is_private_reverse_domain(
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa"
        ));
        assert!(is_private_reverse_domain("1.0.16.172.in-addr.arpa"));
        assert!(!is_private_reverse_domain("1.1.1.1.in-addr.arpa"));
        assert!(!is_private_reverse_domain(
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.0.6.2.ip6.arpa"
        ));

        assert!(is_local_only_domain("unknown.lan", TYPE_A));
        assert!(is_local_only_domain("macbook.local", TYPE_A));
        assert!(is_local_only_domain("printer.home.arpa", TYPE_A));
        assert!(is_local_only_domain("wpad", TYPE_A));
        assert!(is_local_only_domain("localhost", TYPE_A));
        assert!(!is_local_only_domain("com", 2)); // NS TLD lookup allowed
        assert!(!is_local_only_domain("example.com", TYPE_A));
    }
}

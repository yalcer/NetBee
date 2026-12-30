// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Pure-Rust RFC 2131 / RFC 2132 DHCPv4 wire packet parser and builder.

use std::net::Ipv4Addr;

use netbee_ipc::netutil::{sanitize_hostname, subnet_broadcast};

use crate::config::{CompiledDhcpOption, DhcpConfig};

pub const DHCP_SERVER_PORT: u16 = 67;
pub const DHCP_CLIENT_PORT: u16 = 68;
pub const BOOTP_REQUEST: u8 = 1;
pub const BOOTP_REPLY: u8 = 2;
pub const HTYPE_ETHERNET: u8 = 1;
pub const HLEN_ETHERNET: u8 = 6;
pub const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
pub const BROADCAST_FLAG: u16 = 0x8000;

/// Standard BOOTP fixed header size before the 4-byte DHCP magic cookie.
const BOOTP_HEADER_LEN: usize = 236;
/// Minimum BOOTP/DHCP frame size for legacy switch/client compatibility (RFC 1542).
const MIN_DHCP_PACKET_LEN: usize = 300;

// Standard RFC 2132 option codes
pub const OPT_SUBNET_MASK: u8 = 1;
pub const OPT_ROUTER: u8 = 3;
pub const OPT_DNS_SERVER: u8 = 6;
pub const OPT_HOSTNAME: u8 = 12;
pub const OPT_DOMAIN_NAME: u8 = 15;
pub const OPT_BROADCAST: u8 = 28;
pub const OPT_REQUESTED_IP: u8 = 50;
pub const OPT_LEASE_TIME: u8 = 51;
pub const OPT_OVERLOAD: u8 = 52;
pub const OPT_MESSAGE_TYPE: u8 = 53;
pub const OPT_SERVER_ID: u8 = 54;
pub const OPT_PARAM_REQ_LIST: u8 = 55;
pub const OPT_MESSAGE: u8 = 56;
pub const OPT_RENEWAL_TIME: u8 = 58;
pub const OPT_REBINDING_TIME: u8 = 59;
pub const OPT_VENDOR_CLASS: u8 = 60;
pub const OPT_CLIENT_FQDN: u8 = 81;
pub const OPT_END: u8 = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DhcpMessageType {
    Discover = 1,
    Offer = 2,
    Request = 3,
    Decline = 4,
    Ack = 5,
    Nak = 6,
    Release = 7,
    Inform = 8,
}

impl DhcpMessageType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Discover),
            2 => Some(Self::Offer),
            3 => Some(Self::Request),
            4 => Some(Self::Decline),
            5 => Some(Self::Ack),
            6 => Some(Self::Nak),
            7 => Some(Self::Release),
            8 => Some(Self::Inform),
            _ => None,
        }
    }
}

const OPT_CLIENT_ID: u8 = 61;

#[derive(Debug, Clone)]
pub struct DhcpPacket {
    pub op: u8,
    pub xid: u32,
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    #[cfg_attr(not(test), allow(dead_code))]
    pub yiaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    pub chaddr: [u8; 6],
    pub msg_type: DhcpMessageType,
    pub requested_ip: Option<Ipv4Addr>,
    pub server_id: Option<Ipv4Addr>,
    pub client_id: Option<Vec<u8>>,
    pub hostname: String,
    pub vendor_class: String,
    pub param_req_list: Vec<u8>,
}

fn sanitize_vendor_class(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    let mut out = String::with_capacity(s.len().min(64));
    for ch in s.trim().chars() {
        if out.len() >= 64 {
            break;
        }
        if ch.is_ascii() && !ch.is_ascii_control() {
            out.push(ch);
        }
    }
    out.trim().to_string()
}

/// Decodes RFC 4702 Option 81 client FQDN payload (both canonical DNS wire-format
/// labels when flag bit `E` (`0x04`) is set, and legacy ASCII when `E` is clear).
fn decode_option81_hostname(data: &[u8]) -> String {
    if data.len() <= 3 {
        return String::new();
    }
    let flags = data[0];
    let payload = &data[3..];
    if (flags & 0x04) != 0 {
        // RFC 4702 §2.1: canonical DNS wire-format label sequence ([len][label]...[0])
        let Some(&first_len) = payload.first() else {
            return String::new();
        };
        let llen = first_len as usize;
        if llen == 0 || llen > 63 || 1 + llen > payload.len() {
            return String::new();
        }
        String::from_utf8_lossy(&payload[1..1 + llen]).into_owned()
    } else {
        String::from_utf8_lossy(payload).into_owned()
    }
}

/// Infers a coarse device category (`smartphone`, `tablet`, `laptop`, `tv`,
/// `printer`, `server`, `iot`, or `""`) from DHCP Option 60 Vendor Class,
/// Option 55 Parameter Request List, hostname, and IEEE 802.3 randomized MAC bit.
pub fn infer_device_hint(
    hostname: &str,
    vendor_class: &str,
    prl: &[u8],
    mac: &[u8; 6],
) -> &'static str {
    let host = hostname.to_ascii_lowercase();
    let vc = vendor_class.to_ascii_lowercase();

    // 1. Explicit hostname cues take priority over generic OS fingerprints
    // (e.g., an iPad or MacBook shares Apple's Option 55 with iPhone; Xbox shares MSFT).
    if host.contains("ipad")
        || host.contains("tablet")
        || host.contains("galaxy-tab")
        || host.contains("mi-pad")
        || host.contains("matepad")
        || host.starts_with("sm-t")
        || host.starts_with("sm-x")
        || host.starts_with("sm-p")
    {
        return "tablet";
    }
    if host.contains("macbook")
        || host.contains("imac")
        || host.contains("macmini")
        || host.contains("mac-mini")
        || host.contains("macpro")
        || host.contains("mac-studio")
        || host.contains("desktop")
        || host.contains("laptop")
        || host.contains("thinkpad")
        || host.contains("workstation")
    {
        return "laptop";
    }
    if host.contains("appletv")
        || host.contains("apple-tv")
        || host.contains("xbox")
        || host.contains("playstation")
        || host.contains("ps5")
        || host.contains("ps4")
        || host.contains("nintendo")
        || host.contains("chromecast")
        || host.contains("firetv")
        || host.contains("firestick")
        || host.contains("roku")
        || host.contains("mibox")
        || host.contains("mi-box")
    {
        return "tv";
    }
    if host.contains("printer")
        || host.contains("epson")
        || host.contains("brother")
        || host.contains("canon")
        || host.starts_with("hp-")
        || host.starts_with("npi")
    {
        return "printer";
    }
    if host.contains("iphone")
        || host.contains("android")
        || host.contains("pixel")
        || host.contains("galaxy")
        || host.contains("redmi")
        || host.contains("xiaomi")
        || host.contains("poco")
        || host.contains("oneplus")
        || host.contains("oppo")
        || host.contains("realme")
        || host.contains("vivo")
        || host.contains("honor")
        || host.contains("huawei")
        || host.starts_with("sm-s")
        || host.starts_with("sm-a")
        || host.starts_with("sm-g")
        || host.starts_with("sm-f")
        || host.starts_with("sm-n")
        || host.starts_with("cph")
        || host.starts_with("rmx")
    {
        return "smartphone";
    }

    // 2. DHCP Option 60 Vendor Class Identifier (most reliable OS signal)
    if vc.contains("android") || vc.contains("huawei") || vc.contains("oppo") || vc.contains("xiaomi") {
        return "smartphone";
    }
    if vc.contains("xbox") || vc.contains("playstation") || vc.contains("nintendo") {
        return "tv";
    }
    if vc.starts_with("msft") {
        return "laptop";
    }
    if vc.contains("espressif") || vc.contains("lwip") || vc.contains("tuya") || vc.contains("shelly") {
        return "iot";
    }
    if vc.contains("hp ") || vc.contains("epson") || vc.contains("brother") || vc.contains("canon") {
        return "printer";
    }

    // 3. DHCP Option 55 Parameter Request List OS fingerprints
    if !prl.is_empty() {
        let has = |opt: u8| prl.contains(&opt);
        // Apple iOS/iPadOS/macOS signature: requests 1, 121, 3, 6, 15, (108/114), 119, 252
        let is_apple_prl = has(1) && has(121) && has(3) && has(6) && has(15) && has(119) && has(252);
        if is_apple_prl {
            // macOS typically sends a MacBook/iMac hostname (matched above) and uses hardware OUI;
            // unnamed or locally-administered MAC Apple clients on Wi-Fi are overwhelmingly iPhones.
            let is_randomized_mac = (mac[0] & 0x02) != 0;
            if is_randomized_mac || host.is_empty() || has(108) || has(114) {
                return "smartphone";
            }
            return "laptop";
        }
        // Android dhcpcd/NetworkStack signature: 1, 3, 6, 15, 26, 28, 51, 58, 59, (43/108/114)
        let is_android_prl =
            has(1) && has(3) && has(6) && has(26) && has(28) && has(51) && has(58) && has(59)
                && (has(43) || has(108) || has(114));
        if is_android_prl {
            return "smartphone";
        }
        // Windows signature without Option 60: requests NetBIOS/MSFT options 44, 46, 47, 249
        if has(44) && has(46) && has(47) && has(249) {
            return "laptop";
        }
    }

    // 4. Locally-administered (randomized) Wi-Fi MAC without a desktop OS fingerprint
    if (mac[0] & 0x02) != 0 && vc.is_empty() {
        return "smartphone";
    }

    ""
}

impl DhcpPacket {
    /// Parses a raw UDP payload into a validated DHCPv4 packet.
    pub fn parse(buf: &[u8]) -> Result<Self, &'static str> {
        if buf.len() < BOOTP_HEADER_LEN + 4 {
            return Err("packet shorter than BOOTP header + magic cookie");
        }
        let op = buf[0];
        let htype = buf[1];
        let hlen = buf[2];
        if htype != HTYPE_ETHERNET || hlen != HLEN_ETHERNET {
            return Err("unsupported hardware address type/length");
        }
        if buf[BOOTP_HEADER_LEN..BOOTP_HEADER_LEN + 4] != MAGIC_COOKIE {
            return Err("missing DHCP magic cookie");
        }

        let xid = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let flags = u16::from_be_bytes([buf[10], buf[11]]);
        let ciaddr = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
        let yiaddr = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
        let giaddr = Ipv4Addr::new(buf[24], buf[25], buf[26], buf[27]);
        let mut chaddr = [0u8; 6];
        chaddr.copy_from_slice(&buf[28..34]);

        let mut msg_type: Option<DhcpMessageType> = None;
        let mut requested_ip: Option<Ipv4Addr> = None;
        let mut server_id: Option<Ipv4Addr> = None;
        let mut client_id: Option<Vec<u8>> = None;
        let mut raw_hostname = String::new();
        let mut fqdn_hostname = String::new();
        let mut vendor_class = String::new();
        let mut param_req_list: Vec<u8> = Vec::new();

        let mut parse_opts =
            |slice: &[u8], allow_overload: bool| -> Result<u8, &'static str> {
                let mut local_overload = 0u8;
                let mut i = 0;
                while i < slice.len() {
                    let code = slice[i];
                    i += 1;
                    if code == 0 {
                        continue;
                    }
                    if code == OPT_END {
                        break;
                    }
                    if i >= slice.len() {
                        return Err("truncated DHCP option header");
                    }
                    let len = slice[i] as usize;
                    i += 1;
                    if i + len > slice.len() {
                        return Err("truncated DHCP option payload");
                    }
                    let data = &slice[i..i + len];
                    i += len;

                    match code {
                        OPT_OVERLOAD if allow_overload && len == 1 => {
                            local_overload = data[0] & 0x03;
                        }
                        OPT_MESSAGE_TYPE if len == 1 => {
                            msg_type = DhcpMessageType::from_u8(data[0]);
                        }
                        OPT_CLIENT_ID if (2..=64).contains(&len) => {
                            client_id = Some(data.to_vec());
                        }
                        OPT_REQUESTED_IP if len == 4 => {
                            requested_ip = Some(Ipv4Addr::new(data[0], data[1], data[2], data[3]));
                        }
                        OPT_SERVER_ID if len == 4 => {
                            server_id = Some(Ipv4Addr::new(data[0], data[1], data[2], data[3]));
                        }
                        OPT_HOSTNAME if len > 0 => {
                            raw_hostname = String::from_utf8_lossy(data).into_owned();
                        }
                        OPT_PARAM_REQ_LIST if len > 0 => {
                            param_req_list = data[..len.min(64)].to_vec();
                        }
                        OPT_VENDOR_CLASS if len > 0 => {
                            vendor_class = sanitize_vendor_class(data);
                        }
                        OPT_CLIENT_FQDN if len > 3 => {
                            fqdn_hostname = decode_option81_hostname(data);
                        }
                        _ => {}
                    }
                }
                Ok(local_overload)
            };

        let overload = parse_opts(&buf[BOOTP_HEADER_LEN + 4..], true)?;
        // RFC 2132 §9.3 Option Overload: bit 0 = `file` (108..236), bit 1 = `sname` (44..108)
        if (overload & 0x01) != 0 {
            let _ = parse_opts(&buf[108..236], false)?;
        }
        if (overload & 0x02) != 0 {
            let _ = parse_opts(&buf[44..108], false)?;
        }

        let msg_type = msg_type.ok_or("missing DHCP message type option (53)")?;
        let chosen_host = if !raw_hostname.trim().is_empty() {
            sanitize_hostname(&raw_hostname)
        } else {
            sanitize_hostname(&fqdn_hostname)
        };

        Ok(Self {
            op,
            xid,
            flags,
            ciaddr,
            yiaddr,
            giaddr,
            chaddr,
            msg_type,
            requested_ip,
            server_id,
            client_id,
            hostname: chosen_host,
            vendor_class,
            param_req_list,
        })
    }

    pub fn wants_broadcast(&self) -> bool {
        (self.flags & BROADCAST_FLAG) != 0
    }
}

/// Builds a DHCPv4 `OFFER` or `ACK` packet for `req`, merging server defaults
/// with any user-configured RFC 2132 custom options and `del` suppressions.
pub fn build_reply(
    req: &DhcpPacket,
    reply_type: DhcpMessageType,
    yiaddr: Ipv4Addr,
    lease_secs: u32,
    assigned_hostname: &str,
    cfg: &DhcpConfig,
    is_inform: bool,
) -> Vec<u8> {
    let mut pkt = vec![0u8; BOOTP_HEADER_LEN + 4];
    pkt[0] = BOOTP_REPLY;
    pkt[1] = HTYPE_ETHERNET;
    pkt[2] = HLEN_ETHERNET;
    pkt[3] = 0; // hops
    pkt[4..8].copy_from_slice(&req.xid.to_be_bytes());
    pkt[10..12].copy_from_slice(&req.flags.to_be_bytes());
    if is_inform {
        pkt[12..16].copy_from_slice(&req.ciaddr.octets());
    } else {
        pkt[16..20].copy_from_slice(&yiaddr.octets());
    }
    pkt[24..28].copy_from_slice(&req.giaddr.octets());
    pkt[28..34].copy_from_slice(&req.chaddr);
    pkt[BOOTP_HEADER_LEN..BOOTP_HEADER_LEN + 4].copy_from_slice(&MAGIC_COOKIE);

    // Mandatory protocol options
    push_opt(&mut pkt, OPT_MESSAGE_TYPE, &[reply_type as u8]);
    push_opt(&mut pkt, OPT_SERVER_ID, &cfg.v4.gateway_ip.octets());

    let custom = cfg.compiled_options();
    let is_suppressed_or_overridden = |code: u8| -> bool {
        custom.iter().any(|c| match c {
            CompiledDhcpOption::Set { code: c_code, .. }
            | CompiledDhcpOption::Delete { code: c_code } => *c_code == code,
        })
    };

    if !is_inform {
        let eff_lease = lease_secs.max(4);
        let t1 = (eff_lease / 2).max(1);
        let t2 = (((eff_lease as u64 * 7) / 8) as u32)
            .max(t1.saturating_add(1))
            .min(eff_lease.saturating_sub(1));
        if !is_suppressed_or_overridden(OPT_LEASE_TIME) {
            push_opt(&mut pkt, OPT_LEASE_TIME, &lease_secs.to_be_bytes());
        }
        if !is_suppressed_or_overridden(OPT_RENEWAL_TIME) {
            push_opt(&mut pkt, OPT_RENEWAL_TIME, &t1.to_be_bytes());
        }
        if !is_suppressed_or_overridden(OPT_REBINDING_TIME) {
            push_opt(&mut pkt, OPT_REBINDING_TIME, &t2.to_be_bytes());
        }
    }

    if !is_suppressed_or_overridden(OPT_SUBNET_MASK) {
        push_opt(&mut pkt, OPT_SUBNET_MASK, &cfg.v4.subnet_mask.octets());
    }
    if !is_suppressed_or_overridden(OPT_ROUTER) {
        push_opt(&mut pkt, OPT_ROUTER, &cfg.v4.gateway_ip.octets());
    }
    if !is_suppressed_or_overridden(OPT_DNS_SERVER) {
        push_opt(&mut pkt, OPT_DNS_SERVER, &cfg.v4.gateway_ip.octets());
    }
    if !is_suppressed_or_overridden(OPT_DOMAIN_NAME) && !cfg.local_domain_name.is_empty() {
        push_opt(&mut pkt, OPT_DOMAIN_NAME, cfg.local_domain_name.as_bytes());
    }
    if !is_suppressed_or_overridden(OPT_BROADCAST) {
        let bcast = subnet_broadcast(cfg.v4.gateway_ip, cfg.v4.subnet_mask);
        push_opt(&mut pkt, OPT_BROADCAST, &bcast.octets());
    }
    if !is_suppressed_or_overridden(OPT_HOSTNAME) && !assigned_hostname.is_empty() {
        push_opt(&mut pkt, OPT_HOSTNAME, assigned_hostname.as_bytes());
    }

    // Apply all user-defined custom RFC 2132 options (skipping reserved message/server ID codes,
    // and skipping lease-time options 51/58/59 in DHCPINFORM replies per RFC 2131 §4.3.5).
    for opt in &custom {
        if let CompiledDhcpOption::Set { code, payload } = opt {
            if *code == OPT_MESSAGE_TYPE
                || *code == OPT_SERVER_ID
                || *code == OPT_CLIENT_ID
                || payload.len() > 255
                || (is_inform
                    && matches!(
                        *code,
                        OPT_LEASE_TIME | OPT_RENEWAL_TIME | OPT_REBINDING_TIME
                    ))
            {
                continue;
            }
            push_opt(&mut pkt, *code, payload);
        }
    }

    // RFC 6842: echo Client Identifier (Option 61) when supplied by the client.
    if let Some(ref cid) = req.client_id {
        if cid.len() <= 255 {
            push_opt(&mut pkt, OPT_CLIENT_ID, cid);
        }
    }

    pkt.push(OPT_END);
    if pkt.len() < MIN_DHCP_PACKET_LEN {
        pkt.resize(MIN_DHCP_PACKET_LEN, 0);
    }
    pkt
}

/// Builds an RFC 2131 `DHCPNAK` reply instructing a client to restart discovery.
pub fn build_nak(req: &DhcpPacket, server_ip: Ipv4Addr, reason: &str) -> Vec<u8> {
    let mut pkt = vec![0u8; BOOTP_HEADER_LEN + 4];
    pkt[0] = BOOTP_REPLY;
    pkt[1] = HTYPE_ETHERNET;
    pkt[2] = HLEN_ETHERNET;
    pkt[4..8].copy_from_slice(&req.xid.to_be_bytes());
    // RFC 2131 §4.1: set broadcast flag on NAK when giaddr == 0
    let flags = if req.giaddr.is_unspecified() {
        req.flags | BROADCAST_FLAG
    } else {
        req.flags
    };
    pkt[10..12].copy_from_slice(&flags.to_be_bytes());
    pkt[24..28].copy_from_slice(&req.giaddr.octets());
    pkt[28..34].copy_from_slice(&req.chaddr);
    pkt[BOOTP_HEADER_LEN..BOOTP_HEADER_LEN + 4].copy_from_slice(&MAGIC_COOKIE);

    push_opt(&mut pkt, OPT_MESSAGE_TYPE, &[DhcpMessageType::Nak as u8]);
    push_opt(&mut pkt, OPT_SERVER_ID, &server_ip.octets());
    if !reason.is_empty() {
        let mut end = reason.len().min(128);
        while end > 0 && !reason.is_char_boundary(end) {
            end -= 1;
        }
        if end > 0 {
            push_opt(&mut pkt, OPT_MESSAGE, &reason.as_bytes()[..end]);
        }
    }
    pkt.push(OPT_END);
    if pkt.len() < MIN_DHCP_PACKET_LEN {
        pkt.resize(MIN_DHCP_PACKET_LEN, 0);
    }
    pkt
}

/// Builds a lightweight `DHCPDISCOVER` probe frame used by `find_active_dhcp`.
pub fn build_discover_probe(xid: u32, mac: [u8; 6]) -> Vec<u8> {
    let mut pkt = vec![0u8; BOOTP_HEADER_LEN + 4];
    pkt[0] = BOOTP_REQUEST;
    pkt[1] = HTYPE_ETHERNET;
    pkt[2] = HLEN_ETHERNET;
    pkt[4..8].copy_from_slice(&xid.to_be_bytes());
    pkt[10..12].copy_from_slice(&BROADCAST_FLAG.to_be_bytes());
    pkt[28..34].copy_from_slice(&mac);
    pkt[BOOTP_HEADER_LEN..BOOTP_HEADER_LEN + 4].copy_from_slice(&MAGIC_COOKIE);

    push_opt(&mut pkt, OPT_MESSAGE_TYPE, &[DhcpMessageType::Discover as u8]);
    push_opt(
        &mut pkt,
        OPT_PARAM_REQ_LIST,
        &[OPT_SUBNET_MASK, OPT_ROUTER, OPT_DNS_SERVER],
    );
    pkt.push(OPT_END);
    if pkt.len() < MIN_DHCP_PACKET_LEN {
        pkt.resize(MIN_DHCP_PACKET_LEN, 0);
    }
    pkt
}

fn push_opt(pkt: &mut Vec<u8>, code: u8, payload: &[u8]) {
    if payload.len() > 255 {
        return;
    }
    pkt.push(code);
    pkt.push(payload.len() as u8);
    pkt.extend_from_slice(payload);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_discover_offer_and_custom_options() {
        let mac = [0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33];
        let raw = build_discover_probe(0x1234_5678, mac);
        let req = DhcpPacket::parse(&raw).unwrap();
        assert_eq!(req.msg_type, DhcpMessageType::Discover);
        assert_eq!(req.xid, 0x1234_5678);
        assert_eq!(req.chaddr, mac);
        assert!(req.wants_broadcast());

        let mut cfg = DhcpConfig::default();
        cfg.v4.options = vec![
            "6 ips 192.168.10.1,1.1.1.1".to_string(),
            "15 del".to_string(),
            "42 ip 192.168.10.1".to_string(),
        ];
        let reply = build_reply(
            &req,
            DhcpMessageType::Offer,
            Ipv4Addr::new(192, 168, 10, 120),
            43_200,
            "gaming-pc",
            &cfg,
            false,
        );
        let parsed = DhcpPacket::parse(&reply).unwrap();
        assert_eq!(parsed.op, BOOTP_REPLY);
        assert_eq!(parsed.msg_type, DhcpMessageType::Offer);
        assert_eq!(parsed.yiaddr, Ipv4Addr::new(192, 168, 10, 120));
        assert_eq!(parsed.server_id, Some(Ipv4Addr::new(192, 168, 10, 1)));
        assert_eq!(parsed.hostname, "gaming-pc");

        // Verify Option 15 was suppressed by `15 del` and Option 42 was included
        let opts = &reply[BOOTP_HEADER_LEN + 4..];
        let mut saw_15 = false;
        let mut saw_42 = false;
        let mut idx = 0;
        while idx < opts.len() && opts[idx] != OPT_END {
            let code = opts[idx];
            if code == 0 {
                idx += 1;
                continue;
            }
            let len = opts[idx + 1] as usize;
            if code == OPT_DOMAIN_NAME {
                saw_15 = true;
            }
            if code == 42 && len == 4 {
                saw_42 = opts[idx + 2..idx + 6] == [192, 168, 10, 1];
            }
            idx += 2 + len;
        }
        assert!(!saw_15, "Option 15 should be suppressed by '15 del'");
        assert!(saw_42, "Option 42 NTP server should be encoded");
    }

    #[test]
    fn parses_rfc4702_wire_option81_and_fingerprints_mobile_clients() {
        // Build a DHCPREQUEST carrying Option 81 (E-bit 0x04 wire labels) + Option 60 + Option 55
        let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55]; // randomized LAA MAC
        let mut pkt = vec![0u8; BOOTP_HEADER_LEN + 4];
        pkt[0] = BOOTP_REQUEST;
        pkt[1] = HTYPE_ETHERNET;
        pkt[2] = HLEN_ETHERNET;
        pkt[28..34].copy_from_slice(&mac);
        pkt[BOOTP_HEADER_LEN..BOOTP_HEADER_LEN + 4].copy_from_slice(&MAGIC_COOKIE);
        push_opt(&mut pkt, OPT_MESSAGE_TYPE, &[DhcpMessageType::Request as u8]);
        // Option 81 with E-bit (0x04) set: flags=0x05, rcode1=0, rcode2=0, \x07S24Plus\x03lan\x00
        push_opt(&mut pkt, OPT_CLIENT_FQDN, b"\x05\x00\x00\x07S24Plus\x03lan\x00");
        push_opt(&mut pkt, OPT_VENDOR_CLASS, b"android-dhcp-15");
        push_opt(&mut pkt, OPT_PARAM_REQ_LIST, &[1, 3, 6, 15, 26, 28, 51, 58, 59, 43]);
        pkt.push(OPT_END);

        let parsed = DhcpPacket::parse(&pkt).unwrap();
        assert_eq!(parsed.hostname, "S24Plus");
        assert_eq!(parsed.vendor_class, "android-dhcp-15");
        assert_eq!(
            infer_device_hint(&parsed.hostname, &parsed.vendor_class, &parsed.param_req_list, &mac),
            "smartphone"
        );

        // Unnamed Apple iOS Private Wi-Fi client (Option 55 only, no Option 12 or 60)
        assert_eq!(
            infer_device_hint("", "", &[1, 121, 3, 6, 15, 108, 114, 119, 252], &mac),
            "smartphone"
        );
        // Windows PC with MSFT 5.0 stays laptop even with generic hostname
        assert_eq!(
            infer_device_hint("DESKTOP-ABC", "MSFT 5.0", &[1, 3, 6, 15, 44, 46, 47, 249], &[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            "laptop"
        );
    }
}

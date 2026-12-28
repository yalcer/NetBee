// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Active rogue DHCPv4/v6 server scanner (`find_active_dhcp`) and Linux
//! network interface enumeration (`/control/dhcp/interfaces`).

use std::ffi::{c_int, c_void};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6, UdpSocket};
use std::time::{Duration, Instant};

use netbee_ipc::json::JsonValue;
use netbee_ipc::netutil::{interface_index, list_network_interfaces, now_unix_secs, parse_mac};

use crate::wire::{
    build_discover_probe, DhcpMessageType, DhcpPacket, BOOTP_REPLY, DHCP_CLIENT_PORT,
    DHCP_SERVER_PORT,
};

const AF_PACKET: c_int = 17;
const SOCK_RAW: c_int = 3;
const ETH_P_IP: u16 = 0x0800;
const SOL_SOCKET: c_int = 1;
const SO_RCVTIMEO: c_int = 20;

#[repr(C)]
struct SockAddrLl {
    sll_family: u16,
    sll_protocol: u16,
    sll_ifindex: c_int,
    sll_hatype: u16,
    sll_pkttype: u8,
    sll_halen: u8,
    sll_addr: [u8; 8],
}

#[repr(C)]
struct TimeVal {
    tv_sec: i64,
    tv_usec: i64,
}

struct OwnedRawFd(c_int);

impl Drop for OwnedRawFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                close(self.0);
            }
        }
    }
}

extern "C" {
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn setsockopt(
        socket: c_int,
        level: c_int,
        name: c_int,
        value: *const c_void,
        option_len: u32,
    ) -> c_int;
    fn sendto(
        fd: c_int,
        buf: *const c_void,
        len: usize,
        flags: c_int,
        dest_addr: *const c_void,
        addrlen: u32,
    ) -> isize;
    fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    fn close(fd: c_int) -> c_int;
}

/// Builds the `/control/dhcp/interfaces` JSON map compatible with Hive's
/// `getDhcpInterfaces()` parser.
pub fn interfaces_json() -> JsonValue {
    let mut root = JsonValue::object();
    for iface in list_network_interfaces() {
        let mut obj = JsonValue::object();
        obj.insert("name", iface.name.clone().into());
        obj.insert("flags", iface.flags.into());
        obj.insert("hardware_address", iface.hardware_address.into());
        obj.insert("gateway_ip", iface.gateway_ip.into());
        obj.insert("mtu", iface.mtu.into());
        obj.insert("up", iface.up.into());
        obj.insert(
            "ipv4_addresses",
            JsonValue::Array(
                iface
                    .ipv4_addresses
                    .into_iter()
                    .map(|ip| JsonValue::Str(ip.to_string()))
                    .collect(),
            ),
        );
        obj.insert(
            "ipv6_addresses",
            JsonValue::Array(
                iface
                    .ipv6_addresses
                    .into_iter()
                    .map(|ip| JsonValue::Str(ip.to_string()))
                    .collect(),
            ),
        );
        root.insert(iface.name, obj);
    }
    root
}

/// Probes `iface_name` for conflicting DHCPv4/DHCPv6 servers and reports
/// static IPv4 status in the exact schema expected by Hive's `renderDhcpFindResult`.
pub fn find_active_dhcp(iface_name: &str, own_server_ip: Ipv4Addr) -> JsonValue {
    let interfaces = list_network_interfaces();
    let iface = interfaces.iter().find(|i| i.name == iface_name);

    let (static_status, static_ip, static_err) = check_static_ipv4(iface_name, iface);
    let (v4_found, v4_err) = probe_dhcpv4(iface_name, iface, own_server_ip);
    let (v6_found, v6_err) = probe_dhcpv6(iface_name, iface);

    let mut v4_other = JsonValue::object();
    v4_other.insert("found", v4_found.into());
    if let Some(err) = v4_err {
        v4_other.insert("error", err.into());
    }

    let mut v4_static = JsonValue::object();
    v4_static.insert("static", static_status.into());
    v4_static.insert("ip", static_ip.into());
    if let Some(err) = static_err {
        v4_static.insert("error", err.into());
    }

    let mut v4 = JsonValue::object();
    v4.insert("other_server", v4_other);
    v4.insert("static_ip", v4_static);

    let mut v6_other = JsonValue::object();
    v6_other.insert("found", v6_found.into());
    if let Some(err) = v6_err {
        v6_other.insert("error", err.into());
    }

    let mut v6 = JsonValue::object();
    v6.insert("other_server", v6_other);

    let mut root = JsonValue::object();
    root.insert("v4", v4);
    root.insert("v6", v6);
    root
}

fn check_static_ipv4(
    iface_name: &str,
    iface: Option<&netbee_ipc::netutil::NetInterfaceInfo>,
) -> (&'static str, String, Option<String>) {
    let Some(info) = iface else {
        return (
            "error",
            String::new(),
            Some(format!("interface '{iface_name}' not found")),
        );
    };
    let Some(ip) = info.ipv4_addresses.first() else {
        return ("no", String::new(), None);
    };

    // Check `/etc/network/interfaces` for `iface <name> inet static` on NetBee OS.
    if let Ok(text) = fs::read_to_string("/etc/network/interfaces") {
        for line in text.lines() {
            let mut toks = line.split_whitespace();
            if toks.next() == Some("iface")
                && toks.next() == Some(iface_name)
                && toks.next() == Some("inet")
            {
                match toks.next() {
                    Some("static") => return ("yes", ip.to_string(), None),
                    Some("dhcp") => return ("no", ip.to_string(), None),
                    _ => {}
                }
            }
        }
    }

    // Fallback: check whether dhcpcd holds an active lease file for this interface.
    let lease_dir = fs::read_dir("/var/lib/dhcpcd").ok();
    let has_dhcpcd_lease = lease_dir.is_some_and(|entries| {
        entries.flatten().any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(&format!("{iface_name}.lease"))
        })
    });
    if has_dhcpcd_lease {
        ("no", ip.to_string(), None)
    } else {
        ("yes", ip.to_string(), None)
    }
}

fn ipv4_header_checksum(hdr: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < hdr.len() {
        sum += u16::from_be_bytes([hdr[i], hdr[i + 1]]) as u32;
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_discover_eth_frame(probe_mac: [u8; 6], dhcp_payload: &[u8]) -> Vec<u8> {
    let udp_len = (8 + dhcp_payload.len()) as u16;
    let ip_len = (20 + udp_len as usize) as u16;
    let mut frame = Vec::with_capacity(14 + ip_len as usize);

    // Ethernet header: broadcast dst, probe_mac src, EtherType IPv4 (0x0800)
    frame.extend_from_slice(&[0xff; 6]);
    frame.extend_from_slice(&probe_mac);
    frame.extend_from_slice(&ETH_P_IP.to_be_bytes());

    // IPv4 header: 0.0.0.0 -> 255.255.255.255, UDP (17), TTL 64
    let mut ip_hdr = [0u8; 20];
    ip_hdr[0] = 0x45;
    ip_hdr[2..4].copy_from_slice(&ip_len.to_be_bytes());
    ip_hdr[8] = 64;
    ip_hdr[9] = 17; // UDP
    ip_hdr[16..20].copy_from_slice(&[255, 255, 255, 255]);
    let csum = ipv4_header_checksum(&ip_hdr);
    ip_hdr[10..12].copy_from_slice(&csum.to_be_bytes());
    frame.extend_from_slice(&ip_hdr);

    // UDP header: sport=68 (DHCP client), dport=67 (DHCP server), checksum=0 (RFC 768 optional for IPv4)
    frame.extend_from_slice(&DHCP_CLIENT_PORT.to_be_bytes());
    frame.extend_from_slice(&DHCP_SERVER_PORT.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(dhcp_payload);
    frame
}

fn parse_offer_eth_frame(frame: &[u8], expected_xid: u32) -> Option<Ipv4Addr> {
    if frame.len() < 14 + 20 + 8 + 240 {
        return None;
    }
    let mut eth_type = u16::from_be_bytes([frame[12], frame[13]]);
    let mut l3_off = 14usize;
    if matches!(eth_type, 0x8100 | 0x88a8) {
        if frame.len() < 18 + 20 + 8 + 240 {
            return None;
        }
        eth_type = u16::from_be_bytes([frame[16], frame[17]]);
        l3_off = 18;
    }
    if eth_type != ETH_P_IP {
        return None;
    }
    let ip = &frame[l3_off..];
    if (ip[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    let ip_tot_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    if ihl < 20 || ip_tot_len < ihl + 8 || ip.len() < ip_tot_len || ip[9] != 17 {
        return None;
    }
    let src_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
    let udp = &ip[ihl..ip_tot_len];
    let sport = u16::from_be_bytes([udp[0], udp[1]]);
    let dport = u16::from_be_bytes([udp[2], udp[3]]);
    let ulen = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if sport != DHCP_SERVER_PORT || dport != DHCP_CLIENT_PORT || ulen < 8 || udp.len() < ulen {
        return None;
    }
    let pkt = DhcpPacket::parse(&udp[8..ulen]).ok()?;
    if pkt.op == BOOTP_REPLY && pkt.xid == expected_xid && pkt.msg_type == DhcpMessageType::Offer {
        return pkt.server_id.or(Some(src_ip));
    }
    None
}

/// Probes `iface_name` for competing DHCPv4 servers using a raw `AF_PACKET`
/// socket bound strictly to the interface index. Using L2 raw sockets avoids
/// UDP port 68 `EADDRINUSE` conflicts when `dhcpcd` is active on WAN.
fn probe_dhcpv4(
    iface_name: &str,
    iface: Option<&netbee_ipc::netutil::NetInterfaceInfo>,
    own_server_ip: Ipv4Addr,
) -> (&'static str, Option<String>) {
    let Some(info) = iface else {
        return ("error", Some(format!("interface '{iface_name}' not found")));
    };
    let Some(ifidx) = interface_index(iface_name) else {
        return ("error", Some(format!("interface '{iface_name}' index not found")));
    };

    let mut probe_mac = parse_mac(&info.hardware_address).unwrap_or([0x02, 0x4e, 0x42, 0, 0, 1]);
    // Set locally-administered bit so probing never mutates our own MAC lease.
    probe_mac[0] |= 0x02;
    probe_mac[5] ^= 0x5a;

    let raw_fd = unsafe { socket(AF_PACKET, SOCK_RAW, (ETH_P_IP.to_be()) as c_int) };
    if raw_fd < 0 {
        return (
            "error",
            Some(format!(
                "unable to open AF_PACKET probe socket: {}",
                std::io::Error::last_os_error()
            )),
        );
    }
    let fd = OwnedRawFd(raw_fd);

    let sll = SockAddrLl {
        sll_family: AF_PACKET as u16,
        sll_protocol: ETH_P_IP.to_be(),
        sll_ifindex: ifidx as c_int,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 6,
        sll_addr: [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0],
    };
    let rc_bind = unsafe {
        bind(
            fd.0,
            (&sll as *const SockAddrLl).cast(),
            std::mem::size_of::<SockAddrLl>() as u32,
        )
    };
    if rc_bind < 0 {
        return (
            "error",
            Some(format!(
                "AF_PACKET bind({iface_name}) failed: {}",
                std::io::Error::last_os_error()
            )),
        );
    }

    let tv = TimeVal {
        tv_sec: 0,
        tv_usec: 300_000,
    };
    unsafe {
        let _ = setsockopt(
            fd.0,
            SOL_SOCKET,
            SO_RCVTIMEO,
            (&tv as *const TimeVal).cast(),
            std::mem::size_of::<TimeVal>() as u32,
        );
    }

    let xid = ((now_unix_secs() as u32) ^ (std::process::id().wrapping_mul(2654435761))) | 1;
    let discover = build_discover_probe(xid, probe_mac);
    let frame = build_discover_eth_frame(probe_mac, &discover);
    let sent = unsafe {
        sendto(
            fd.0,
            frame.as_ptr().cast(),
            frame.len(),
            0,
            (&sll as *const SockAddrLl).cast(),
            std::mem::size_of::<SockAddrLl>() as u32,
        )
    };
    if sent < 0 {
        return (
            "error",
            Some(format!(
                "failed sending L2 DHCPDISCOVER: {}",
                std::io::Error::last_os_error()
            )),
        );
    }

    let deadline = Instant::now() + Duration::from_millis(2000);
    let mut buf = [0u8; 2048];
    while Instant::now() < deadline {
        let n = unsafe { recv(fd.0, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n <= 0 {
            continue;
        }
        if let Some(responder_ip) = parse_offer_eth_frame(&buf[..n as usize], xid) {
            let is_self = responder_ip == own_server_ip || info.ipv4_addresses.contains(&responder_ip);
            if !is_self {
                return ("yes", None);
            }
        }
    }
    ("no", None)
}

fn probe_dhcpv6(
    iface_name: &str,
    iface: Option<&netbee_ipc::netutil::NetInterfaceInfo>,
) -> (&'static str, Option<String>) {
    let Some(info) = iface else {
        return ("no", None);
    };
    let Some(ll_ip) = info
        .ipv6_addresses
        .iter()
        .copied()
        .find(|ip| (ip.segments()[0] & 0xffc0) == 0xfe80)
    else {
        // IPv6 disabled or no link-local address on this interface (default NetBee state).
        return ("no", None);
    };
    let Some(ifidx) = interface_index(iface_name) else {
        return ("no", None);
    };

    let sock = match UdpSocket::bind(SocketAddrV6::new(ll_ip, 546, 0, ifidx))
        .or_else(|_| UdpSocket::bind(SocketAddrV6::new(ll_ip, 0, 0, ifidx)))
    {
        Ok(s) => s,
        Err(_) => return ("no", None),
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(300)));

    // Minimal RFC 8415 DHCPv6 SOLICIT (msg-type=1, 3-byte txid, Client Identifier DUID-LL option 1)
    let mac = parse_mac(&info.hardware_address).unwrap_or([0x02, 0x4e, 0x42, 0, 0, 2]);
    let tx = (now_unix_secs() as u32).to_be_bytes();
    let mut solicit = Vec::with_capacity(24);
    solicit.push(1); // SOLICIT
    solicit.extend_from_slice(&tx[1..4]);
    // Option 1: Client ID (len 10: DUID-LL type=3, hwtype=1, 6-byte MAC)
    solicit.extend_from_slice(&1u16.to_be_bytes());
    solicit.extend_from_slice(&10u16.to_be_bytes());
    solicit.extend_from_slice(&3u16.to_be_bytes());
    solicit.extend_from_slice(&1u16.to_be_bytes());
    solicit.extend_from_slice(&mac);

    let all_dhcp_relays = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0x0001, 0x0002);
    if sock
        .send_to(&solicit, SocketAddrV6::new(all_dhcp_relays, 547, 0, ifidx))
        .is_err()
    {
        return ("no", None);
    }

    let deadline = Instant::now() + Duration::from_millis(1200);
    let mut buf = [0u8; 1500];
    while Instant::now() < deadline {
        match sock.recv_from(&mut buf) {
            Ok((n, _)) if n >= 4 && buf[0] == 2 && buf[1..4] == tx[1..4] => {
                // Msg-type 2 = DHCPv6 ADVERTISE matching our transaction ID
                return ("yes", None);
            }
            _ => continue,
        }
    }
    ("no", None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_l2_discover_and_parses_rogue_offer_frame() {
        let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        let disc = build_discover_probe(0x1122_3344, mac);
        let frame = build_discover_eth_frame(mac, &disc);
        assert_eq!(&frame[0..6], &[0xff; 6]);
        assert_eq!(&frame[6..12], &mac);
        assert_eq!(u16::from_be_bytes([frame[12], frame[13]]), ETH_P_IP);
        assert_eq!(ipv4_header_checksum(&frame[14..34]), 0);
        assert_eq!(u16::from_be_bytes([frame[34], frame[35]]), 68);
        assert_eq!(u16::from_be_bytes([frame[36], frame[37]]), 67);

        let mut offer_dhcp = vec![0u8; 260];
        offer_dhcp[0] = BOOTP_REPLY;
        offer_dhcp[1] = 1;
        offer_dhcp[2] = 6;
        offer_dhcp[4..8].copy_from_slice(&0x1122_3344u32.to_be_bytes());
        offer_dhcp[236..240].copy_from_slice(&[99, 130, 83, 99]);
        offer_dhcp[240..243].copy_from_slice(&[53, 1, 2]);
        offer_dhcp[243..249].copy_from_slice(&[54, 4, 192, 168, 55, 254]);
        offer_dhcp[249] = 255;

        let ulen = (8 + offer_dhcp.len()) as u16;
        let ip_len = 20 + ulen;
        let mut offer_frame = Vec::new();
        offer_frame.extend_from_slice(&[0xff; 6]);
        offer_frame.extend_from_slice(&[0x02, 1, 2, 3, 4, 5]);
        offer_frame.extend_from_slice(&ETH_P_IP.to_be_bytes());
        let mut ip_hdr = [0u8; 20];
        ip_hdr[0] = 0x45;
        ip_hdr[2..4].copy_from_slice(&ip_len.to_be_bytes());
        ip_hdr[8] = 64;
        ip_hdr[9] = 17;
        ip_hdr[12..16].copy_from_slice(&[192, 168, 55, 254]);
        ip_hdr[16..20].copy_from_slice(&[255, 255, 255, 255]);
        offer_frame.extend_from_slice(&ip_hdr);
        offer_frame.extend_from_slice(&67u16.to_be_bytes());
        offer_frame.extend_from_slice(&68u16.to_be_bytes());
        offer_frame.extend_from_slice(&ulen.to_be_bytes());
        offer_frame.extend_from_slice(&0u16.to_be_bytes());
        offer_frame.extend_from_slice(&offer_dhcp);

        assert_eq!(
            parse_offer_eth_frame(&offer_frame, 0x1122_3344),
            Some(Ipv4Addr::new(192, 168, 55, 254))
        );
        assert_eq!(parse_offer_eth_frame(&offer_frame, 0x9999_9999), None);
    }
}

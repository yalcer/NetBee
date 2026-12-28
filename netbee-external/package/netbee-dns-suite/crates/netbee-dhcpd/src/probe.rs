// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! Active rogue DHCPv4/v6 server scanner (`find_active_dhcp`) and Linux
//! network interface enumeration (`/control/dhcp/interfaces`).

use std::ffi::{c_int, c_void, CString};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use netbee_ipc::json::JsonValue;
use netbee_ipc::netutil::{interface_index, list_network_interfaces, now_unix_secs, parse_mac};

use crate::wire::{
    build_discover_probe, DhcpMessageType, DhcpPacket, BOOTP_REPLY, DHCP_CLIENT_PORT,
    DHCP_SERVER_PORT,
};

const SOL_SOCKET: c_int = 1;
const SO_REUSEADDR: c_int = 2;
const SO_BROADCAST: c_int = 6;
const SO_BINDTODEVICE: c_int = 25;

extern "C" {
    fn setsockopt(
        socket: c_int,
        level: c_int,
        name: c_int,
        value: *const c_void,
        option_len: u32,
    ) -> c_int;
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
        let needle_static = format!("iface {iface_name} inet static");
        let needle_dhcp = format!("iface {iface_name} inet dhcp");
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with(&needle_static) {
                return ("yes", ip.to_string(), None);
            }
            if trimmed.starts_with(&needle_dhcp) {
                return ("no", ip.to_string(), None);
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

fn probe_dhcpv4(
    iface_name: &str,
    iface: Option<&netbee_ipc::netutil::NetInterfaceInfo>,
    own_server_ip: Ipv4Addr,
) -> (&'static str, Option<String>) {
    let Some(info) = iface else {
        return ("error", Some(format!("interface '{iface_name}' not found")));
    };
    let mut probe_mac = parse_mac(&info.hardware_address).unwrap_or([0x02, 0x4e, 0x42, 0, 0, 1]);
    // Set locally-administered bit so probing never mutates our own MAC lease.
    probe_mac[0] |= 0x02;
    probe_mac[5] ^= 0x5a;

    let sock = match UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, DHCP_CLIENT_PORT))
        .or_else(|_| UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))
    {
        Ok(s) => s,
        Err(e) => return ("error", Some(format!("unable to open probe socket: {e}"))),
    };

    let fd = sock.as_raw_fd();
    let one: c_int = 1;
    unsafe {
        let _ = setsockopt(
            fd,
            SOL_SOCKET,
            SO_REUSEADDR,
            (&one as *const c_int).cast(),
            std::mem::size_of::<c_int>() as u32,
        );
        let _ = setsockopt(
            fd,
            SOL_SOCKET,
            SO_BROADCAST,
            (&one as *const c_int).cast(),
            std::mem::size_of::<c_int>() as u32,
        );
    }
    if let Ok(c_iface) = CString::new(iface_name) {
        let rc = unsafe {
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_BINDTODEVICE,
                c_iface.as_ptr().cast(),
                c_iface.as_bytes_with_nul().len() as u32,
            )
        };
        if rc != 0 {
            return (
                "error",
                Some(format!(
                    "SO_BINDTODEVICE({iface_name}) failed: {}",
                    std::io::Error::last_os_error()
                )),
            );
        }
    }

    let _ = sock.set_broadcast(true);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(300)));

    let xid = ((now_unix_secs() as u32) ^ (std::process::id().wrapping_mul(2654435761))) | 1;
    let discover = build_discover_probe(xid, probe_mac);
    if let Err(e) = sock.send_to(
        &discover,
        SocketAddrV4::new(Ipv4Addr::BROADCAST, DHCP_SERVER_PORT),
    ) {
        return ("error", Some(format!("failed sending DHCPDISCOVER: {e}")));
    }

    let deadline = Instant::now() + Duration::from_millis(2000);
    let mut buf = [0u8; 1500];
    while Instant::now() < deadline {
        match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                if let Ok(pkt) = DhcpPacket::parse(&buf[..n]) {
                    if pkt.op == BOOTP_REPLY
                        && pkt.xid == xid
                        && pkt.msg_type == DhcpMessageType::Offer
                    {
                        let responder = pkt.server_id.or_else(|| match src.ip() {
                            std::net::IpAddr::V4(ip) => Some(ip),
                            _ => None,
                        });
                        if responder.is_some_and(|ip| ip != own_server_ip) {
                            return ("yes", None);
                        }
                    }
                }
            }
            Err(_) => continue,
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

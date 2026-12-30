// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

//! RFC 2131 UDP DHCPv4 server loop with Linux `SO_BINDTODEVICE` LAN isolation,
//! `IP_PKTINFO` source-address pinning, live config hot-reload, and debounced
//! lease persistence.

use std::ffi::{c_int, c_void, CString};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use netbee_ipc::netutil::interface_index;

use crate::leases::{lock_runtime, DhcpRuntime, EventHub};
use crate::wire::{
    build_nak, build_reply, infer_device_hint, DhcpMessageType, DhcpPacket, BOOTP_REQUEST,
    DHCP_CLIENT_PORT, DHCP_SERVER_PORT,
};

const SOL_SOCKET: c_int = 1;
const SO_REUSEADDR: c_int = 2;
const SO_BROADCAST: c_int = 6;
const SO_BINDTODEVICE: c_int = 25;
const IPPROTO_IP: c_int = 0;
const IP_PKTINFO: c_int = 8;

#[repr(C)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

#[repr(C)]
struct IoVec {
    iov_base: *mut c_void,
    iov_len: usize,
}

#[repr(C)]
struct MsgHdr {
    msg_name: *mut c_void,
    msg_namelen: u32,
    msg_iov: *mut IoVec,
    msg_iovlen: usize,
    msg_control: *mut c_void,
    msg_controllen: usize,
    msg_flags: c_int,
}

#[repr(C)]
struct CMsgHdr {
    cmsg_len: usize,
    cmsg_level: c_int,
    cmsg_type: c_int,
}

#[repr(C)]
struct InPktInfo {
    ipi_ifindex: c_int,
    ipi_spec_dst: u32,
    ipi_addr: u32,
}

extern "C" {
    fn setsockopt(
        socket: c_int,
        level: c_int,
        name: c_int,
        value: *const c_void,
        option_len: u32,
    ) -> c_int;
    fn sendmsg(socket: c_int, msg: *const MsgHdr, flags: c_int) -> isize;
}

/// Optional test-mode overrides allowing unprivileged UDP tests on loopback.
#[derive(Debug, Clone)]
pub struct ServerPorts {
    pub server_port: u16,
    pub client_port: u16,
    pub bind_addr: Option<Ipv4Addr>,
    pub skip_bind_device: bool,
}

impl Default for ServerPorts {
    fn default() -> Self {
        Self {
            server_port: DHCP_SERVER_PORT,
            client_port: DHCP_CLIENT_PORT,
            bind_addr: None,
            skip_bind_device: false,
        }
    }
}

/// Simple token-bucket rate limiter throttling LAN DHCP starvation floods
/// while allowing legitimate household bursts (up to 80 packets immediately, 40 pkt/s sustained).
struct DhcpRateLimiter {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

impl DhcpRateLimiter {
    fn new(refill_per_sec: f64, capacity: f64) -> Self {
        Self {
            tokens: capacity,
            capacity,
            refill_per_sec,
            last_refill: Instant::now(),
        }
    }

    fn allow(&mut self) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Runs the DHCPv4 packet loop until `running` turns false, automatically
/// rebinding when `reload_gen` increments or when the LAN interface appears.
pub fn run_dhcp_server(
    running: Arc<AtomicBool>,
    state: Arc<Mutex<DhcpRuntime>>,
    hub: Arc<EventHub>,
    ports: ServerPorts,
) {
    let mut active_sock: Option<(UdpSocket, u64, String, u32)> = None;
    let mut last_sweep = Instant::now();
    let mut last_flush = Instant::now();
    let mut limiter = DhcpRateLimiter::new(40.0, 80.0);
    let mut buf = [0u8; 2048];

    while running.load(Ordering::Relaxed) {
        let (enabled, iface, reload_gen) = {
            let guard = lock_runtime(&state);
            (
                guard.config.enabled,
                guard.config.interface_name.clone(),
                guard.reload_gen,
            )
        };

        // Periodic lease expiration & debounced flash-friendly disk flush (every 5s).
        if last_sweep.elapsed() >= Duration::from_secs(5) {
            last_sweep = Instant::now();
            let expired_events = {
                let mut guard = lock_runtime(&state);
                guard.sweep_expired()
            };
            for ev in expired_events {
                hub.broadcast(&ev);
            }
        }
        if last_flush.elapsed() >= Duration::from_secs(5) {
            last_flush = Instant::now();
            let mut guard = lock_runtime(&state);
            if guard.dirty {
                if let Err(e) = guard.save_leases() {
                    eprintln!("netbee-dhcpd: failed persisting leases: {e}");
                }
            }
        }

        if !enabled {
            if active_sock.is_some() {
                active_sock = None;
            }
            std::thread::sleep(Duration::from_millis(200));
            continue;
        }

        // Open or rebind the UDP :67 socket if config changed.
        let need_bind = match &active_sock {
            None => true,
            Some((_, gen, bound_if, _)) => *gen != reload_gen || *bound_if != iface,
        };
        if need_bind {
            active_sock = None;
            match bind_dhcp_socket(&iface, &ports) {
                Ok((sock, ifidx)) => {
                    active_sock = Some((sock, reload_gen, iface, ifidx));
                }
                Err(e) => {
                    eprintln!("netbee-dhcpd: bind on {iface}:{} failed: {e}", ports.server_port);
                    std::thread::sleep(Duration::from_secs(1));
                    continue;
                }
            }
        }

        let Some((sock, _, _, ifidx)) = active_sock.as_ref() else {
            continue;
        };

        let (len, src) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                continue;
            }
            Err(_) => {
                // Interface may have gone down/recreated; drop socket so next loop rebinds.
                active_sock = None;
                std::thread::sleep(Duration::from_millis(250));
                continue;
            }
        };

        let Ok(pkt) = DhcpPacket::parse(&buf[..len]) else {
            continue;
        };
        if pkt.op != BOOTP_REQUEST {
            continue;
        }
        if matches!(
            pkt.msg_type,
            DhcpMessageType::Discover | DhcpMessageType::Request | DhcpMessageType::Decline
        ) && !limiter.allow()
        {
            continue;
        }

        let response = handle_dhcp_packet(&pkt, &state, &hub);
        if let Some((reply_bytes, gateway_ip, force_broadcast)) = response {
            let dest = choose_reply_destination(&pkt, src, ports.client_port, force_broadcast);
            let _ = send_dhcp_reply(
                sock,
                &reply_bytes,
                dest,
                gateway_ip,
                if ports.skip_bind_device { 0 } else { *ifidx },
            );
        }
    }

    // Final guaranteed atomic flush on graceful SIGTERM shutdown.
    let mut guard = lock_runtime(&state);
    if guard.dirty {
        let _ = guard.save_leases();
    }
}

/// Processes one parsed `BOOTREQUEST` packet and returns `(wire_reply, server_ip, force_broadcast)`.
pub fn handle_dhcp_packet(
    pkt: &DhcpPacket,
    state: &Arc<Mutex<DhcpRuntime>>,
    hub: &Arc<EventHub>,
) -> Option<(Vec<u8>, Ipv4Addr, bool)> {
    let mut pending_event = None;
    let reply = {
        let mut guard = lock_runtime(state);
        let cfg = guard.config.clone();
        let gw = cfg.v4.gateway_ip;

        // RFC 2131: ignore REQUEST/DECLINE/RELEASE explicitly addressed to another server.
        if let Some(sid) = pkt.server_id {
            if sid != gw
                && matches!(
                    pkt.msg_type,
                    DhcpMessageType::Request
                        | DhcpMessageType::Decline
                        | DhcpMessageType::Release
                )
            {
                return None;
            }
        }

        let hint = infer_device_hint(
            &pkt.hostname,
            &pkt.vendor_class,
            &pkt.param_req_list,
            &pkt.chaddr,
        );

        match pkt.msg_type {
            DhcpMessageType::Discover => {
                let (ip, host, lease_secs) = guard.select_offer_with_meta(
                    &pkt.chaddr,
                    pkt.requested_ip,
                    &pkt.hostname,
                    &pkt.vendor_class,
                    hint,
                )?;
                let wire = build_reply(
                    pkt,
                    DhcpMessageType::Offer,
                    ip,
                    lease_secs,
                    &host,
                    &cfg,
                    false,
                );
                Some((wire, gw, pkt.ciaddr.is_unspecified()))
            }
            DhcpMessageType::Request => match guard.commit_request_with_meta(
                &pkt.chaddr,
                pkt.requested_ip,
                pkt.ciaddr,
                &pkt.hostname,
                &pkt.vendor_class,
                hint,
            ) {
                Ok((ip, host, lease_secs, ev)) => {
                    pending_event = Some(ev);
                    let wire = build_reply(
                        pkt,
                        DhcpMessageType::Ack,
                        ip,
                        lease_secs,
                        &host,
                        &cfg,
                        false,
                    );
                    Some((wire, gw, pkt.ciaddr.is_unspecified()))
                }
                Err(reason) => {
                    let wire = build_nak(pkt, gw, reason);
                    Some((wire, gw, true))
                }
            },
            DhcpMessageType::Inform => {
                pending_event = guard.record_inform(
                    &pkt.chaddr,
                    &pkt.hostname,
                    &pkt.vendor_class,
                    hint,
                );
                let wire = build_reply(
                    pkt,
                    DhcpMessageType::Ack,
                    Ipv4Addr::UNSPECIFIED,
                    0,
                    &pkt.hostname,
                    &cfg,
                    true,
                );
                Some((wire, gw, pkt.ciaddr.is_unspecified()))
            }
            DhcpMessageType::Release => {
                pending_event = guard.handle_release(&pkt.chaddr, pkt.ciaddr);
                None
            }
            DhcpMessageType::Decline => {
                pending_event = guard.handle_decline(&pkt.chaddr, pkt.requested_ip);
                None
            }
            _ => None,
        }
    };

    if let Some(ev) = pending_event {
        hub.broadcast(&ev);
    }
    reply
}

fn choose_reply_destination(
    pkt: &DhcpPacket,
    src: std::net::SocketAddr,
    client_port: u16,
    force_broadcast: bool,
) -> SocketAddrV4 {
    if !pkt.giaddr.is_unspecified() {
        return SocketAddrV4::new(pkt.giaddr, DHCP_SERVER_PORT);
    }
    // Loopback integration test path: reply directly to the test client socket.
    if let std::net::SocketAddr::V4(v4) = src {
        if v4.ip().is_loopback() {
            return v4;
        }
    }
    if !force_broadcast && !pkt.wants_broadcast() && !pkt.ciaddr.is_unspecified() {
        return SocketAddrV4::new(pkt.ciaddr, client_port);
    }
    SocketAddrV4::new(Ipv4Addr::BROADCAST, client_port)
}

fn bind_dhcp_socket(iface: &str, ports: &ServerPorts) -> io::Result<(UdpSocket, u32)> {
    let bind_ip = ports.bind_addr.unwrap_or(Ipv4Addr::UNSPECIFIED);
    let sock = UdpSocket::bind(SocketAddrV4::new(bind_ip, ports.server_port))?;
    sock.set_broadcast(true)?;
    sock.set_read_timeout(Some(Duration::from_millis(250)))?;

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

    if ports.skip_bind_device {
        return Ok((sock, 0));
    }

    let c_iface = CString::new(iface)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid interface name"))?;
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
        return Err(io::Error::last_os_error());
    }
    let ifidx = interface_index(iface).unwrap_or(0);
    Ok((sock, ifidx))
}

/// Sends a DHCP reply, pinning the outgoing IPv4 source address via `IP_PKTINFO`
/// when `ifindex > 0` so multi-homed hosts always reply from the LAN gateway IP.
fn send_dhcp_reply(
    sock: &UdpSocket,
    payload: &[u8],
    dest: SocketAddrV4,
    src_ip: Ipv4Addr,
    ifindex: u32,
) -> io::Result<usize> {
    if ifindex == 0 {
        return sock.send_to(payload, dest);
    }

    let mut dst_sa = SockAddrIn {
        sin_family: 2, // AF_INET
        sin_port: dest.port().to_be(),
        sin_addr: u32::from_ne_bytes(dest.ip().octets()),
        sin_zero: [0; 8],
    };
    let mut iov = IoVec {
        iov_base: payload.as_ptr() as *mut c_void,
        iov_len: payload.len(),
    };

    // Align ancillary control buffer to 8 bytes for 64-bit Linux CMSG_SPACE.
    #[repr(C, align(8))]
    struct CmsgBuf([u8; 64]);
    let mut cbuf = CmsgBuf([0u8; 64]);
    let hdr_size = std::mem::size_of::<CMsgHdr>();
    let data_size = std::mem::size_of::<InPktInfo>();
    let cmsg_len = hdr_size + data_size;
    let cmsg_space = (cmsg_len + 7) & !7;

    unsafe {
        let cmsg = cbuf.0.as_mut_ptr() as *mut CMsgHdr;
        (*cmsg).cmsg_len = cmsg_len;
        (*cmsg).cmsg_level = IPPROTO_IP;
        (*cmsg).cmsg_type = IP_PKTINFO;

        let pktinfo = cbuf.0.as_mut_ptr().add(hdr_size) as *mut InPktInfo;
        (*pktinfo).ipi_ifindex = ifindex as c_int;
        (*pktinfo).ipi_spec_dst = u32::from_ne_bytes(src_ip.octets());
        (*pktinfo).ipi_addr = 0;
    }

    let msg = MsgHdr {
        msg_name: (&mut dst_sa as *mut SockAddrIn).cast(),
        msg_namelen: std::mem::size_of::<SockAddrIn>() as u32,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: cbuf.0.as_mut_ptr().cast(),
        msg_controllen: cmsg_space,
        msg_flags: 0,
    };

    let sent = unsafe { sendmsg(sock.as_raw_fd(), &msg, 0) };
    if sent < 0 {
        // Fallback to plain send_to if kernel rejects IP_PKTINFO on a virtual link.
        sock.send_to(payload, dest)
    } else {
        Ok(sent as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{build_discover_probe, OPT_END, OPT_MESSAGE_TYPE, OPT_REQUESTED_IP, OPT_SERVER_ID};

    fn build_request_pkt(xid: u32, mac: [u8; 6], req_ip: Ipv4Addr, server_ip: Ipv4Addr) -> Vec<u8> {
        let mut pkt = build_discover_probe(xid, mac);
        // Replace option 53 payload (offset 242) with REQUEST and append Option 50 + 54.
        let mut out = pkt[..240].to_vec();
        out.extend_from_slice(&[OPT_MESSAGE_TYPE, 1, DhcpMessageType::Request as u8]);
        out.extend_from_slice(&[OPT_REQUESTED_IP, 4]);
        out.extend_from_slice(&req_ip.octets());
        out.extend_from_slice(&[OPT_SERVER_ID, 4]);
        out.extend_from_slice(&server_ip.octets());
        out.push(OPT_END);
        out.resize(300, 0);
        let _ = &mut pkt;
        out
    }

    #[test]
    fn full_udp_dora_handshake_over_loopback() {
        let dir = std::env::temp_dir().join(format!("netbee_dora_{}", std::process::id()));
        let rt = DhcpRuntime::load(dir.join("dhcp.json"), dir.join("leases.json"));
        let state = Arc::new(Mutex::new(rt));
        let hub = Arc::new(EventHub::new());
        let running = Arc::new(AtomicBool::new(true));

        // Pick an ephemeral port by binding then closing a probe socket.
        let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let srv_running = Arc::clone(&running);
        let srv_state = Arc::clone(&state);
        let srv_hub = Arc::clone(&hub);
        let handle = std::thread::spawn(move || {
            run_dhcp_server(
                srv_running,
                srv_state,
                srv_hub,
                ServerPorts {
                    server_port: port,
                    client_port: 0,
                    bind_addr: Some(Ipv4Addr::LOCALHOST),
                    skip_bind_device: true,
                },
            );
        });

        std::thread::sleep(Duration::from_millis(80));
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

        let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let xid = 0xdead_beef;
        let discover = build_discover_probe(xid, mac);
        client.send_to(&discover, SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)).unwrap();

        let mut buf = [0u8; 1024];
        let (n, _) = client.recv_from(&mut buf).unwrap();
        let offer = DhcpPacket::parse(&buf[..n]).unwrap();
        assert_eq!(offer.msg_type, DhcpMessageType::Offer);
        assert_eq!(offer.xid, xid);
        let offered_ip = offer.yiaddr;
        assert_eq!(offer.server_id, Some(Ipv4Addr::new(192, 168, 10, 1)));

        let request = build_request_pkt(xid, mac, offered_ip, Ipv4Addr::new(192, 168, 10, 1));
        client.send_to(&request, SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)).unwrap();

        let (n2, _) = client.recv_from(&mut buf).unwrap();
        let ack = DhcpPacket::parse(&buf[..n2]).unwrap();
        assert_eq!(ack.msg_type, DhcpMessageType::Ack);
        assert_eq!(ack.yiaddr, offered_ip);

        // Lease must now exist in runtime table.
        {
            let guard = state.lock().unwrap();
            let leases = guard.active_dynamic_leases();
            assert_eq!(leases.len(), 1);
            assert_eq!(leases[0].ip, offered_ip.to_string());
        }

        running.store(false, Ordering::Relaxed);
        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

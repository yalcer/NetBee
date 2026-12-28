<div align="center">

<img src="hive/assets/img/favicon.svg" alt="NetBee OS & Hive Logo" width="108" height="108" />

# NetBee OS

**Minimal, Hardened Gigabit Firewall & Router OS for Raspberry Pi 5**  
*Powered by the `netbeed` Go Control Plane & the 100% Offline **Hive** Web Interface*

[![Target Hardware](https://img.shields.io/badge/Hardware-Raspberry%20Pi%205%20(BCM2712)-EAAF24?style=flat-square&logo=raspberrypi&logoColor=white)](#stage-1--hardware--physical-topology)
[![Build System](https://img.shields.io/badge/Buildroot-2026.11%20(BR2__EXTERNAL)-32383E?style=flat-square&logo=linux&logoColor=F5D36B)](#repository-architecture)
[![Control Plane](https://img.shields.io/badge/Control%20Plane-netbeed%20(Go%20HTTPS%20%2B%20SSE)-EAAF24?style=flat-square&logo=go&logoColor=111315)](netbee-external/package/netbeed/API.md)
[![Web UI](https://img.shields.io/badge/Web%20UI-Hive%20SPA%20(Offline)-22262A?style=flat-square&logoColor=EAAF24)](#meet-hive--the-integrated-web-control-plane)
[![Data Plane](https://img.shields.io/badge/Data%20Plane-nftables%20%2B%20Flowtable%20%2B%20CAKE-22C55E?style=flat-square)](#system-architecture)
[![DNS & DHCP](https://img.shields.io/badge/DNS%20%26%20DHCP-netbee--dnsd%20%2B%20netbee--dhcpd%20(Rust)-3B82F6?style=flat-square)](#core-capabilities)
[![License: AGPL-3.0-only](https://img.shields.io/badge/License-AGPL--3.0--only-EAAF24?style=flat-square)](LICENSE)

[**Overview**](#overview) · [**Architecture**](#system-architecture) · [**Hive Web UI**](#meet-hive--the-integrated-web-control-plane) · [**Step-by-Step Guide**](#step-by-step-guide-from-source-to-live-router) · [**QEMU Lab**](#virtual-router-lab-testing-in-qemu-arm64) · [**CLI & API**](#cli-utilities--restsse-api) · [**Repository**](#repository-architecture) · [**License**](#license--trademarks)

</div>

---

## Overview

**NetBee OS** is a purpose-built, headless Linux router and stateful firewall distribution engineered specifically for the **Raspberry Pi 5**. Built cleanly on an untouched upstream **Buildroot 2026.11** tree (`BR2_EXTERNAL`), it pairs a lean Linux kernel data plane (`nftables`, software flowtable offloading, multi-core RPS/XPS steering, CAKE SQM, and kernel WireGuard) with **`netbeed`** — a zero-dependency Go management daemon — and **Hive**, a cohesive *Honey & Obsidian* single-page web interface served entirely offline from the appliance.

<p align="center">
  <img src="assets/screenshots/hive-overview-split.png" alt="NetBee Hive Web UI — Dark Honey & Light Honey Themes" width="100%" />
  <br />
  <em><strong>Hive</strong> Control Plane — 100% offline responsive web interface with seamless <strong>Dark Honey</strong> &amp; <strong>Light Honey</strong> themes, live 2-second SSE telemetry, and dual-stack monitoring.</em>
</p>

### Core Design Pillars

- **Plug-and-Play Gigabit & 2.5GbE Throughput**: Ships with bundled Realtek USB/PCIe NIC microcode (`RTL8152`/`8153`/`8156`/`8168`/`8125`), automatic multi-core **RPS/RFS/XPS packet steering** across all four Cortex-A76 cores (`arm_boost=1`), built-in TCP **BBR**, bidirectional TCP MSS clamping, and `nftables` `fastpath` software flow offloading on Ethernet/DHCP/Static links (automatically bypassed on PPPoE/VLAN and while CAKE SQM is active).
- **Dynamic Home-Router Flexibility**: Reassign physical Ethernet ports, perform atomic **LAN ↔ WAN swaps**, stack **802.1Q Fiber ONT VLAN tags** (e.g., `VLAN 35`) orthogonally over `DHCP`, `Static IPv4`, or `PPPoE`, pin MAC addresses via `udev`, and tune `ethtool` offloads or Jumbo/Baby-Jumbo MTUs directly from **Hive**.
- **60-Second Anti-Lockout Safety**: Every potentially disruptive change to LAN addressing, WAN topology, NIC link speed, or firewall rulesets is guarded by an automatic **60-second rollback timer** — if browser connectivity is lost and not confirmed, `netbeed` atomically restores the last working state.
- **100% Offline, Self-Contained Control Plane**: Zero cloud dependencies, zero external CDN/font requests, and zero bloated scripting runtimes on target. **Hive** (HTML/CSS/JS + local fonts & icons) is embedded into `/usr/share/netbee/web` and served over HTTPS (`:443`) with CSRF protection, 2-second Server-Sent Events (SSE) telemetry, and a dedicated mobile bottom-navigation drawer layout.
- **Appliance Hardening, Display & Flash Longevity**: Default-drop IPv4/IPv6 `input`/`forward` firewall policy (with opt-in IPv6 lockdown when disabled), server-only `dropbear` SSH disabled by default on fresh boot (opt-in from Hive, bound strictly to the LAN IP), root-only (`0600`) Unix Domain Socket IPC for `netbee-dnsd` & `netbee-dhcpd` with zero TCP admin ports, compile-time removal of weak/legacy OpenSSL ciphers, 55 °C Active Cooler PWM fan profile, live read-only micro-HDMI `dmesg` console, hardware watchdog (`/dev/watchdog`), `noatime` ext4 rootfs, and RAM-backed `/var/log` (`tmpfs`, including live DNS query log & stats).

---

## System Architecture

```mermaid
flowchart TB
    subgraph WAN_EDGE["ISP & WAN Edge"]
        ONT["Fiber ONT / Bridged Modem"]
    end

    subgraph RPI5["Raspberry Pi 5 — NetBee OS"]
        direction TB

        subgraph DATAPLANE["Linux Kernel Data Plane (Cortex-A76 x4 + RPS/XPS)"]
            WAN_IF["WAN Port (eth1 / eth1.35 / ppp0)"]
            NFT["nftables Stateful Firewall + NAT + Fastpath Flowtable"]
            SQM["CAKE SQM Shaper (diffserv4 + adaptive GSO + DSCP wash)"]
            WG["Kernel WireGuard VPN (wg0)"]
            LAN_IF["LAN Port (eth0 — 192.168.10.1/24)"]
        end

        subgraph SERVICES["System Daemons & Network Services"]
            WAN_DAEMONS["dhcpcd (DHCPv4 + IPv6-PD) / pppd (PPPoE) / radvd (SLAAC)"]
            DNSDHCP["netbee-dnsd (:53 DoH/DoT + AdBlock) & netbee-dhcpd (:67 LAN DHCP) — Rust"]
            NETBEED["netbeed Go Control Plane (:443 HTTPS REST + SSE + 60s Rollback)"]
            OPS["netbee-flowd (eBPF) · dropbear (:22) · chronyd (:123) · vnstatd · watchdog · crond"]
        end

        subgraph WEBUI["Embedded Web Interface"]
            HIVE["Hive SPA (/usr/share/netbee/web — Dark & Light Honey)"]
        end
    end

    subgraph LAN_CLIENTS["Home LAN & Remote Peers"]
        AP["Switch / Wi-Fi Access Point & LAN Devices"]
        REMOTE["Remote WireGuard Devices"]
    end

    ONT <-->|"DHCP / Static / VLAN / PPPoE"| WAN_IF
    WAN_IF <--> SQM
    SQM <--> NFT
    WG <--> NFT
    NFT <--> LAN_IF
    LAN_IF <-->|"192.168.10.0/24 + SLAAC"| AP
    REMOTE -.->|"Encrypted UDP Tunnel"| WG

    WAN_DAEMONS --> WAN_IF
    WAN_DAEMONS --> LAN_IF
    DNSDHCP <-->|"DNS :53 & DHCP :67"| LAN_IF
    HIVE <-->|"HTTPS + CSRF + 2s SSE"| NETBEED
    NETBEED -->|"Config, Reload & Telemetry"| NFT
    NETBEED -->|"Unix Socket IPC (0600)"| DNSDHCP
    NETBEED -->|"Lifecycle & State"| WAN_DAEMONS
    NETBEED -->|"wg / tc / sysctl / ethtool"| DATAPLANE
    NETBEED -->|"Service & Access Control"| OPS
```

---

## Meet Hive — The Integrated Web Control Plane

<div align="center">
  <img src="hive/assets/img/favicon.svg" alt="Hive Control Plane Mark" width="56" height="56" />
  <p><strong>Hive</strong> is NetBee's bespoke web management console — crafted with a high-contrast <em>Dark Honey</em> &amp; <em>Light Honey</em> token system, desktop &amp; mobile-first navigation (<code>Ctrl+K</code> Command Palette, <code>Alt+T</code> theme switch, <code>[</code> sidebar collapse, compact mobile drawer), live 2-second SSE charts, and real-time staged rollback indicators.</p>
</div>

| Navigation Group | Module | Route | Capabilities |
| :--- | :--- | :--- | :--- |
| **Overview** | **System Overview** | `#/overview/system` | Live RPi 5 CPU load/MHz/governor, SoC thermal & Active Cooler PWM fan RPM, PSU undervoltage alarm, RAM/partition usage, WAN/LAN live throughput charts, and gateway health. |
| **Overview** | **Connected Devices** | `#/overview/devices` | Unified home device center: live online status, traffic activity, 1-click internet pause & bedtime scheduling, static IP pinning, parental controls, and Wake-on-LAN. |
| **Overview** | **Active Connections** | `#/overview/flows` | Real-time `nf_conntrack` active NAT/session table with rDNS resolution, protocol distribution, state filtering, single-connection termination, and full table flush. |
| **Overview** | **Statistics** | `#/overview/statistics` | Multi-chart `vnStat` bandwidth accounting (24h / 7-day / 30-day / 12-month), all-time & session peak download/upload speed gauges, DNS analytics, and live hardware counters. |
| **Network** | **Interfaces** | `#/network/interfaces` | Card & table views, dynamic LAN/WAN port selection, atomic **Swap LAN ↔ WAN**, orthogonal **802.1Q VLAN** + `DHCP` / `Static IPv4` / `PPPoE`, opt-in IPv6 PD/SLAAC controls, custom WAN DNS (`peerdns`), MAC cloning & `udev` pinning, LAN Jumbo MTU (`9000`) / Baby Jumbo (`1508`), per-port `UP`/`DOWN`, custom labels, and `ethtool` speed/WoL/offloads. |
| **Network** | **Routing & Gateways** | `#/network/routing` | Active IPv4/IPv6 kernel routing tables, persisted static routes, Longest-Prefix-Match (LPM) route lookup tester, and live ARP / IPv6 NDP neighbor cache. |
| **Network** | **DHCP & DNS** | `#/network/services` | `netbee-dhcpd` LAN DHCP pool & lease time, active leases, static `MAC → IP` reservations, `netbee-dnsd` upstream DoH/DoT resolvers (`parallel` / load-balance / fastest), and local DNS rewrites. |
| **Network** | **Smart Queue (QoS)** | `#/network/sqm` | **CAKE** anti-bufferbloat queue management (`netbee-sqm`), automatic `ethX` / `ethX.<vid>` / `ppp0` resolution, `split-gso`, ingress DSCP `wash`, and Fiber/PPPoE/Ethernet overhead presets. |
| **Network** | **Diagnostics** | `#/network/diagnostics` | Live `ping`, JSON `mtr` traceroute, `nslookup` DNS probe, bounded `tcpdump` packet capture, `iperf3` client tests, and a temporary TTL-guarded local `iperf3 -s` server. |
| **Security** | **Firewall Rules** | `#/security/firewall` | Stateful `nftables` `input`/`forward`/`output`/`outbound` rules with **live packet/byte hit counters**, Stealth WAN ping drop, opt-in IPv6 shield, software `flowtable` offload toggle, transparent LAN DNS `:53` redirect, dry-run validated (`nft -c`) raw `.nft` snippet editor, and live JSON ruleset viewer. |
| **Security** | **NAT & Port Forward** | `#/security/nat` | Inbound WAN port & `1:1` port-range forwarding (`DNAT`) with TCP/UDP/Both matching, optional source CIDR allowlists, NAT loopback, and WAN masquerade status. |
| **Security** | **WireGuard VPN** | `#/security/vpn` | Kernel `wg0` remote-access VPN server (Curve25519/PSK + instant mobile QR code) AND outbound **WireGuard VPN Client (`wg1`)** with `.conf` import (Mullvad/ProtonVPN/Surfshark), per-device **Split Tunneling**, and **Kill Switch**. |
| **Security** | **Ad/Tracker Block** | `#/security/adblock` | `netbee-dnsd` blocklist subscriptions, 2-way synced custom allow/block rules, one-click blocking across 142 services (YouTube, TikTok, Discord, etc.), DNSSEC toggle, optimistic cache control, and live RAM query log. |
| **System** | **General & Services** | `#/system/settings` | Appliance hostname, global timezones (`tzdata`), `chronyd` NTP client & LAN time server, lifecycle control for all system daemons, visual `crond` task scheduler with **custom shell scripts**, connectivity watchdog, native **Dynamic DNS (DuckDNS / Cloudflare / No-IP / Custom)**, `sysctl` kernel tuning, reboot & clean shutdown. |
| **System** | **Users & Access** | `#/system/access` | Web (`admin`) and OS (`root`) SHA-512/bcrypt password rotation, Dropbear SSH policy (`password_auth`, `allow_root_login`, idle timeout), `authorized_keys`, and local CA / custom X.509 PEM TLS certificate management. |
| **System** | **System & Backup** | `#/system/firmware` | NetBee OS build & kernel metadata, **RAUC A/B OTA firmware updates** (automatic fallback on failed boot), plaintext `.tar.gz` or **AES-256-GCM encrypted `.nbak`** configuration backup & restore, and factory reset. |
| **System** | **System Logs** | `#/system/logs` | Unified RAM syslog (`/var/log/messages`) and Linux `dmesg` kernel ring buffer inspector with sortable columns, pagination, terminal view, immediate `logrotate`, and CSV export. |

---

## Core Capabilities

| Subsystem | Implementation Highlights |
| :--- | :--- |
| **Firewall & Fastpath (`nftables`)** | Default-drop `input` & `forward` chains, invalid-state drop, **Stealth WAN** (optional WAN ping drop), SSH brute-force rate limiting, bidirectional TCP MSS clamping (`oifname` & `iifname`), WireGuard (`wg0`) zone, and dual-stack `fastpath` software `flowtable` evaluated after custom rules. |
| **Multi-Core Packet Steering** | `S18packet-steering` (`netbee-packet-steering`) distributes NIC RX/TX queues across Cortex-A76 cores (`RPS` mask `0xe` + `RFS` `32768` entries + `XPS`), automatically re-applied on hotplug, physical carrier recovery, and PPPoE `ip-up`. |
| **DNS & DHCP (`netbee-dnsd` + `netbee-dhcpd`)** | Pure zero-crate Rust daemons handling encrypted upstream DNS (`parallel`/pooled DoH & DoT + optimistic cache + `DNSSEC` + private-domain leak prevention + bootstrap IP fallback for cold boots), automatic WireGuard `wg0` DNS binding, and LAN DHCPv4 (`192.168.10.100–200`); `dnsmasq` is intentionally omitted. |
| **WAN Resilience & Opt-in IPv6** | Fast-LCP PPPoE (`lcp-echo-interval 5`, `lcp-echo-failure 3`, `lcp-echo-adaptive`), orthogonal 802.1Q VLAN subinterfaces, opt-in `dhcpcd` DHCPv6 Prefix Delegation (`IPv6-PD`) + `radvd` SLAAC (locked down at kernel/nftables level while disabled), native **Dynamic DNS (DDNS)**, and `netbeed` physical link-carrier (`0 → 1`) auto-recovery. |
| **Hardware, OTA & Hardening** | Headless `config_5.txt` (`arm_boost=1`, `pciex1`, `usb_max_current_enable=1`, live micro-HDMI `dmesg` console with audio/Wi-Fi/BT stripped, 55 °C Active Cooler PWM fan curve), **RAUC A/B dual-slot OTA** with persistent `/data` partition and local boot/OTA telemetry (`netbee-telemetry`), `udev` rule pinning RP1 `macb` to `eth0`, `bcm2835_wdt` hardware watchdog, server-only `dropbear`, `lanOnlyGuard` HTTP defense-in-depth, and lean single-admin `root` rootfs (plus locked `iperf` UID `110`). |

---

## Default Network & Credentials

| Interface / Service | Default Value | Notes |
| :--- | :--- | :--- |
| **LAN Interface (`eth0`)** | `192.168.10.1/24` | Built-in Raspberry Pi 5 RP1 Gigabit Ethernet (`udev`-pinned) |
| **WAN Interface (`eth1`)** | `DHCP` (`dhcpcd`) | USB 3.0 or PCIe Ethernet NIC (`Static`, `PPPoE`, `802.1Q VLAN`, and opt-in `IPv6-PD` ready) |
| **LAN DHCP Pool** | `192.168.10.100` – `192.168.10.200` | Served by `netbee-dhcpd` (`denyinterfaces eth0` enforced in `dhcpcd`) |
| **Hive Web UI & `netbeed` API** | `https://192.168.10.1` | Unified LAN-only control plane (DNS, DHCP, AdBlock, Firewall, VPN, QoS, DDNS, OTA); login: **`admin`** / **`netbee`** |
| **DNS & DHCP Control IPC** | `/run/netbee-{dnsd,dhcpd}.sock` | Root-only (`0600`) Unix Domain Sockets with zero TCP admin ports; managed exclusively via **Hive** |
| **Dropbear SSH** | `ssh root@192.168.10.1` | **Disabled by default** on fresh boot (enable in **System → Users & Access**); bound strictly to `192.168.10.1:22` |

> [!IMPORTANT]
> On your very first login to **Hive**, the **First-Boot Setup Wizard** prompts you to change the default `admin` and `root` SSH password, pick your local timezone, and verify your physical WAN adapter link. You can also rotate passwords over SSH via `netbee-passwd`.

> [!NOTE]
> **About the Browser HTTPS Certificate Warning**: NetBee OS generates a unique per-device Local Root CA and ECDSA P-256 leaf certificate on your Raspberry Pi 5 during first boot because public CAs cannot issue certificates for private LAN IPs (`192.168.10.1`). Click *Advanced → Proceed* on your first visit, then download and trust the Local Root CA once under **System → Users & Access → HTTPS / TLS** (guides included for iOS, Android, Windows, macOS, Firefox, and Linux).

---

## Quick Start (Prebuilt Release Image — Recommended for Home Users)

If you want to run NetBee OS on your Raspberry Pi 5 without compiling Linux from source:

1. Download the latest `netbee-os-<version>-rpi5.img.xz` and `SHA256SUMS` from [**GitHub Releases**](https://github.com/yalcer/NetBee/releases).
2. Verify the archive checksum: `sha256sum -c SHA256SUMS`.
3. Flash the image to a 16 GB+ high-endurance microSD card using **Raspberry Pi Imager** (*Choose OS → Use custom*, **skip** OS customisation) or `xzcat netbee-os-*.img.xz | sudo dd of=/dev/sdX bs=4M status=progress conv=fsync`.
4. Connect your ISP modem / Fiber ONT to your USB 3.0 or PCIe WAN adapter (`eth1`) and your LAN switch / Wi-Fi Access Point to the built-in Raspberry Pi 5 Ethernet port (`eth0`).
5. Power on, open **`https://192.168.10.1`**, sign in with **`admin` / `netbee`**, and complete the 4-step **First-Boot Setup Wizard**.

> [!IMPORTANT]
> **Boot Storage & Wi-Fi AP Scope (`v0.4.x`)**:
> - **microSD Boot Only**: Current A/B GPT partition layouts target `/dev/mmcblk0` (microSD). NVMe HAT and USB SSD boot are not yet supported.
> - **Dedicated Wired Router (No Onboard Wi-Fi AP)**: Raspberry Pi 5 onboard Wi-Fi & Bluetooth are intentionally disabled (`dtoverlay=disable-wifi`). To provide home Wi-Fi, connect any dedicated Access Point or switch your existing consumer Wi-Fi router / mesh system to **Access Point (AP) / Bridge Mode** (disabling its built-in DHCP server) and plug it into `eth0`.

### Hardware & Feature Compatibility Matrix

| Category | Status | Notes |
| :--- | :--- | :--- |
| **Boards** | Supported | Raspberry Pi 5 (2 GB / 4 GB / 8 GB / 16 GB) with **Official 27W 5V/5A USB-C PSU** (underpowered PSUs can cause USB 2.5GbE brownouts) |
| **USB 3.0 & PCIe WAN NICs** | Supported | Realtek `RTL8156B` / `RTL8153` / `RTL8125` / `RTL8168`, Intel `I225`/`I226`/`I210`/`e1000e`, ASIX `AX88179`, Aquantia `AQC111`/`AQtion`, `ixgbe`, USB CDC/NCM |
| **ISP WAN Modes** | Supported | `DHCPv4`, `Static IPv4`, `PPPoE`, orthogonal `802.1Q VLAN` (e.g. VLAN 7 / 35 / 101 / 201), opt-in `IPv6-PD` + `SLAAC` |
| **Core Home Features** | Supported | Native Rust `netbee-dnsd`/`netbee-dhcpd` DNS/DHCP/AdBlock, `CAKE` SQM QoS + eBPF flow classifier (`netbee-flowd`), `WireGuard` VPN Server (`wg0`) + Client (`wg1`) with Split Tunnel & Kill Switch, `DDNS`, `RAUC` A/B OTA, AES-256-GCM `.nbak` Backups |
| **Not Currently Included** | Out of Scope | `UPnP / NAT-PMP` (use manual Port Forwarding for gaming consoles), `IGMP` IPTV multicast proxy, `DS-Lite / MAP-E`, Multi-WAN failover, Multi-LAN / IoT VLAN bridge |

---

## Step-by-Step Guide: Building from Source

### Stage 1 — Hardware & Physical Topology

#### Recommended Hardware
1. **Board**: Raspberry Pi 5 (2 GB, 4 GB, or 8 GB RAM)
2. **Cooling & Power**: Official Raspberry Pi 5 Active Cooler (monitored live via PWM fan telemetry) + Official 27W USB-C Power Supply
3. **Storage**: High-endurance microSD card (16 GB or larger)
4. **Second NIC (`eth1`)**:
   - **USB 3.0 2.5GbE / 1GbE Adapter** (plugged into a blue USB 3.0 port — Realtek `RTL8156B` / `RTL8153` microcode is pre-installed for plug-and-play operation), *or*
   - **PCIe M.2 / HAT Ethernet NIC** (`RTL8125` 2.5GbE, `RTL8168` 1GbE, etc. — PCIe Gen 2 lane is enabled by default in `config_5.txt`)

#### Physical Cabling
```text
[ Fiber ONT / Bridged ISP Modem ]
               │
               ▼  (Ethernet cable → WAN)
     ┌───────────────────┐
     │  eth1 (USB/PCIe)  │
     │                   │
     │  Raspberry Pi 5   │  NetBee OS + Hive (https://192.168.10.1)
     │                   │
     │  eth0 (Built-in)  │
     └─────────┬─────────┘
               │  (Ethernet cable → LAN 192.168.10.1/24)
               ▼
[ Unmanaged Switch / Wi-Fi Router in Access Point (AP) Mode ]
```

---

### Stage 2 — Host Prerequisites & Buildroot Setup

On an x86_64 or ARM64 Linux build machine (Ubuntu/Debian/Fedora/Arch), install standard Buildroot prerequisites (`git`, `make`, `gcc`, `g++`, `bc`, `bison`, `flex`, `libssl-dev`, `unzip`, `rsync`, `wget`, `cpio`, `file`, `python3`), then clone **NetBee** and unpack upstream **Buildroot 2026.11** right inside the repository root:

```bash
git clone https://github.com/yalcer/NetBee.git
cd NetBee

wget https://buildroot.org/downloads/buildroot-2026.11.tar.gz
tar -xf buildroot-2026.11.tar.gz
```

> [!NOTE]
> Upstream `buildroot-2026.11/` is never modified; all NetBee packages, kernel fragments, overlays, and board scripts live cleanly inside `netbee-external/` (`BR2_EXTERNAL`).

---

### Stage 3 — Configure & Compile the OS Image

Load the Raspberry Pi 5 router configuration, optionally generate your own RAUC OTA signing keypair (required if you want to install your own `.raucb` OTA updates later), and execute a full-core parallel build (`BR2_PER_PACKAGE_DIRECTORIES=y` with `-j$(nproc)`):

```bash
make defconfig
make ota-keys   # Generates gitignored rauc-keys/ca.key.pem + embeds public keyring.pem
make build
make bundle     # Optional: package signed output/images/netbee-*.raucb OTA update
```

When compilation finishes, Buildroot generates the bootable artifacts in `output/images/`:
- `output/images/sdcard.img` — Complete partitioned Raspberry Pi 5 microSD image (FAT32 boot firmware + ext4 rootfs)
- `output/images/Image` & `output/images/rootfs.ext4` — ARM64 Linux kernel and root filesystem (also directly bootable in QEMU)

---

### Stage 4 — Flash `sdcard.img` to microSD

Write the image using **Raspberry Pi Imager** (*Choose OS → Use custom → select `output/images/sdcard.img`*, *skip OS customisation*), or flash directly from the Linux terminal:

```bash
# Replace /dev/sdX (or /dev/mmcblkX) with your microSD block device!
sudo dd if=output/images/sdcard.img of=/dev/sdX bs=4M status=progress conv=fsync
sync
```

---

### Stage 5 — First Boot & Automatic Provisioning

Insert the microSD card into the Raspberry Pi 5, connect **LAN (`eth0`)** and **WAN (`eth1`)**, and apply power. On first boot, NetBee OS automatically performs:

1. **Full Storage Expansion (`S00netbee-data`)**: Expands the persistent `/data` partition (`mmcblk0p6`) offline before mounting so logs, backups, WireGuard keys, and config state safely utilize 100% of your microSD card while keeping A/B root slots clean for RAUC OTA updates.
2. **Hardware Watchdog & Multi-Core Steering (`S15watchdog`, `S18packet-steering`)**: Arms `/dev/watchdog` and spreads network interrupt/packet processing across CPU cores.
3. **Deterministic NIC Naming (`udev`)**: Pins the built-in RP1 Ethernet controller (`macb`) to `eth0` (`192.168.10.1/24`) so USB/PCIe adapters never steal the LAN role across reboots.
4. **Cold-Boot Resilient DNS & DHCP (`S84netbee-dhcpd`, `S85netbee-dnsd`)**: Assigns `192.168.10.100–200` to LAN devices and resolves encrypted DNS immediately (using IP bootstrap fallbacks until `chronyd` completes NTP clock sync).
5. **TLS Provisioning (`S90netbeed`)**: Generates a unique ECDSA P-256 self-signed HTTPS certificate in `/etc/netbee/tls/` and brings up **Hive** on `https://192.168.10.1`.

---

### Stage 6 — Sign In to Hive & Lock Down Access

1. From any device connected to `eth0` (or your LAN Wi-Fi AP), open **`https://192.168.10.1`** in your browser and proceed past the initial local self-signed certificate notice.
2. Sign in with **`admin`** / **`netbee`**.
3. Complete the dedicated 4-step **First-Boot Setup Wizard** (`#/setup`) — set a strong `admin` + synchronized `root` SSH password, configure router hostname and local timezone, verify your WAN adapter (DHCP or PPPoE/VLAN), and optionally enable Stealth WAN.
4. *(Recommended)* Open **System → Users & Access** (`#/system/access`) to add your workstation's `ssh-ed25519` public key for `root`, test `ssh root@192.168.10.1`, and disable SSH password authentication. You can also upload a custom X.509 PEM TLS certificate there.

---

### Stage 7 — Configure Your ISP WAN Mode

Navigate to **Network → Interfaces** (`#/network/interfaces`) to match your ISP topology:

- **Scenario A — Cable / Bridged Router (`DHCP`, Default)**:
  - Works out of the box with zero configuration! Plug your modem into `eth1` to obtain an IPv4 lease automatically, and optionally enable **IPv6 Prefix Delegation (`IPv6-PD`)** + LAN SLAAC (`radvd`) if your ISP provides native IPv6.
- **Scenario B — Direct Fiber ONT (`PPPoE` + `802.1Q VLAN`, e.g., VLAN 35)**:
  1. In the **WAN Configuration** card, choose protocol **`PPPoE`**.
  2. Toggle **Enable 802.1Q VLAN Tagging** on and enter your ISP's VLAN ID (e.g., `35`).
  3. Enter your ISP **PPPoE Username** and **Password** (MTU defaults to `1492`, or up to `1500` with `1508` Baby Jumbo if supported by your ONT).
  4. Click **Save & Apply WAN**, then click **Confirm Changes** in the top rollback banner within 60 seconds.
- **Scenario C — Static IPv4 or Port Reassignment (`Swap LAN ↔ WAN`)**:
  - Select **`Static IP`** to specify a fixed WAN IPv4 address, netmask, gateway, and custom DNS resolvers (`peerdns` off).
  - Want to use a 2.5GbE USB/PCIe adapter as your internal LAN port and the built-in 1GbE port for WAN? Click **Swap LAN ↔ WAN** for an atomic, rollback-protected role exchange.

---

### Stage 8 — Enable SQM/CAKE, Ad Blocking, WireGuard & Backups

1. **Eliminate Bufferbloat (`Network → Smart Queue (QoS)`)**:
   - Enable **CAKE** when you want ultra-low latency under heavy load (set Download/Upload to ~90–95% of measured line speed; choose overhead `44` for Fiber PPPoE+VLAN or `18`/`22` for Ethernet). Leave SQM disabled on symmetric multi-gigabit links if you prefer maximum zero-CPU `nftables` `flowtable` fastpath throughput.
2. **Network-Wide Ad & Tracker Blocking (`Security → Ad/Tracker Block`)**:
   - Enable curated DNS blocklists, toggle one-click service blocks, or add custom domain rules. Optionally enable **Transparent DNS Redirect** in **Security → Firewall Rules** so hardcoded client DNS queries (`8.8.8.8`) are intercepted on LAN `:53`.
3. **Remote Access VPN & Dynamic DNS (`Security → WireGuard VPN` & `System → General & Services → Dynamic DNS`)**:
   - Configure **Dynamic DNS** (`DuckDNS`, `Cloudflare`, `No-IP`, or a custom HTTPS webhook) so your dynamic ISP IP stays mapped to a stable hostname.
   - Enable `wg0` (default `10.66.66.1/24` on UDP `:51820` — `netbee-dnsd` automatically binds DNS to the WireGuard gateway IP), click **Add Peer** to generate a PresharedKey-protected client config, and scan the **QR code** directly in the mobile WireGuard app or download `.conf`.
4. **Encrypted Backup & RAUC A/B OTA Updates (`System → System & Backup`)**:
   - Click **Download Backup** (optionally protected with an **AES-256-GCM** passphrase as `.nbak`) to archive `/etc/netbee/` (including `dns.json`, `dhcp.json`, `dhcp-leases.json`), firewall rules, WireGuard keys, timezone, custom `udev` rules, and SSH keys.
   - Upload signed `.raucb` firmware bundles directly in **Hive** to flash the inactive A/B root slot with automatic rollback if a boot fails.

---

## Virtual Router Lab: Testing in QEMU (ARM64)

You can boot and test the full NetBee OS stack — including **Hive**, **`netbeed`**, **`netbee-dnsd`**, **`netbee-dhcpd`**, **`nftables`**, and **Dropbear SSH** — on your PC without Raspberry Pi hardware (`qemu-system-aarch64` and `qemu-img` required):

```bash
make qemu
```

`scripts/run-qemu.sh` wraps `output/images/rootfs.ext4` in a temporary `/tmp/*.qcow2` copy-on-write overlay (leaving your build image untouched) and launches a 4-core Cortex-A76 VM (`1024 MB` RAM) with dual VirtIO NICs:

| Virtual Endpoint | Host Access | Inside QEMU VM | Credentials / Notes |
| :--- | :--- | :--- | :--- |
| **Hive Web UI & `netbeed` API** | `https://127.0.0.1:8443` | `192.168.10.1:443` (`eth0`) | `admin` / `netbee` (manages Firewall, DNS, DHCP, AdBlock, VPN & QoS) |
| **Dropbear SSH** | `ssh -p 2222 root@127.0.0.1` | `192.168.10.1:22` (`eth0`) | Password: `netbee` |
| **Serial Console (`ttyAMA0`)** | Attached to current terminal | PL011 UART `115200` | Press `Ctrl+A`, then `X` to exit QEMU |
| **Simulated ISP WAN (`eth1`)** | QEMU user-mode NAT | `10.0.2.15/24` via `dhcpcd` | Full outbound internet & DNS reachability |

---

## CLI Utilities & REST/SSE API

### Built-in Router Administration Tools (`/usr/sbin/`)

| Command | Purpose |
| :--- | :--- |
| `netbee-cli` | Interactive console dashboard & menu for WAN, LAN, firewall, SQM, passwords, and backups |
| `netbee-status` | One-shot system health summary (board temp/fan, uptime, interface IPs, gateways, active daemons) |
| `netbee-passwd` | Synchronized password updater for OS (`root`) and web administrator accounts |
| `netbee-user` | Manage SSH `authorized_keys` and inspect local appliance user accounts |
| `netbee-sqm` | Apply, stop, or inspect CAKE ingress (`ifb0`) & egress traffic shaping (`start` / `stop` / `status`) |
| `netbee-telemetry` | Inspect or export local boot, slot-switch, and OTA health diagnostic logs (`/data/netbee/telemetry`) |
| `netbee-packet-steering` | Configure multi-core RPS, RFS, and XPS queue masks across active network interfaces |
| `netbee-backup` | Create or restore verified `.tar.gz` configuration archives from the command line |
| `netbee-factory-reset` | Wipe mutable configurations and return the appliance cleanly to factory defaults *(or drop an empty `FACTORY_RESET` file onto the microSD card's FAT32 boot partition for headless physical recovery)* |

### `netbeed` HTTPS REST & SSE API

Every action in **Hive** is backed by a clean JSON API under `/api/v1/*` (authenticated via `netbee_session` + `X-CSRF-Token` or `Authorization: Bearer <token>`):

```bash
# Public health probe
curl -sk https://192.168.10.1/api/v1/health

# Authenticate and capture Bearer token
TOKEN=$(curl -sk -X POST https://192.168.10.1/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"YOUR_PASSWORD"}' | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')

# Query live Raspberry Pi 5 hardware, thermal, storage & service overview
curl -sk https://192.168.10.1/api/v1/system/overview -H "Authorization: Bearer $TOKEN"
```

See the complete endpoint specification in **[`netbee-external/package/netbeed/API.md`](netbee-external/package/netbeed/API.md)**.

---

## Boot Sequence & Service Lifecycle

NetBee OS uses deterministic SysV init scripts (`/etc/init.d/S*`) for sub-10-second headless boot times:

| Order | Init Script / Service | Role on Boot |
| :---: | :--- | :--- |
| `S00` | `S00netbee-data` | Expands persistent `/data` partition offline on first boot, processes optional headless SD-card `FACTORY_RESET` trigger file, and bind-mounts mutable config/state |
| `S15` | `S15watchdog` | Starts hardware watchdog daemon on `/dev/watchdog` |
| `S18` | `S18packet-steering` | Enables multi-core RPS/RFS/XPS packet steering across Cortex-A76 cores |
| `S35` / `S42` | `S35nftables` + `S42nft-offload` | Loads `/etc/nftables.conf` default-drop ruleset and enables `fastpath` flowtable |
| `S40` / `S41` | `S40network` + `S41dhcpcd` | Brings up LAN/WAN/VLAN links and starts WAN DHCPv4 / DHCPv6-PD |
| `S45` | `S45sqm` | Applies CAKE ingress/egress queue disciplines if enabled in `/etc/netbee/sqm.conf` |
| `S49` | `S49chronyd` | Synchronizes system clock via NTP and serves time to LAN clients |
| `S50` | `K50dropbear` + `S50radvd` | LAN-bound SSH server (`:22`, disabled by default — opt-in via Hive) and IPv6 Router Advertisements |
| `S84` / `S85` | `S84netbee-dhcpd` + `S85netbee-dnsd` | Starts pure-Rust LAN DHCPv4 server (`:67`) and encrypted DNS resolver / ad-blocking engine (`:53`) over root-only Unix sockets |
| `S86` | `S86vnstatd` | Records persistent low-overhead bandwidth history in SQLite |
| `S90` | `S90netbeed` | Restores persisted runtime state (WireGuard, static routes, `ethtool`, custom `udev` rules), starts physical carrier monitor, and serves **Hive** + `/api/v1/*` on `:443` |

---

## Repository Architecture

```text
NetBee/
├── Makefile                              # Top-level Buildroot, OTA bundle & QEMU workflow wrapper
├── README.md                             # Project documentation & step-by-step guide
├── assets/
│   └── screenshots/                      # Curated offline Hive Web UI screenshots for README
├── scripts/
│   ├── build-rauc-bundle.sh              # Signed RAUC A/B OTA bundle (.raucb) packager
│   └── run-qemu.sh                       # Non-destructive ARM64 QEMU virtual router launcher
├── hive/                                 # Offline-bundled Hive Web UI SPA
│   ├── index.html                        # Login gate + main responsive control plane shell
│   └── assets/
│       ├── css/                          # Design tokens, Dark/Light Honey themes & layout CSS
│       ├── img/                          # Vector honeycomb logo marks & favicon (SVG)
│       ├── js/core/                      # Router, reactive store, SSE/REST client, charts & validators
│       ├── js/data/                      # Domain service adapters mapped to netbeed /api/v1/*
│       ├── js/modules/                   # 17 live management views (Overview, Statistics, Firewall, VPN...)
│       └── vendor/                       # Offline-bundled Fomantic-UI, Lucide icons & WOFF2 fonts
└── netbee-external/                      # Out-of-tree Buildroot customization (BR2_EXTERNAL)
    ├── external.desc & external.mk       # NETBEE external tree metadata
    ├── Config.in                         # External package menu definitions
    ├── configs/
    │   └── netbee_rpi5_defconfig         # Hardened Raspberry Pi 5 router Buildroot defconfig
    ├── package/
    │   ├── netbee-dns-suite/             # Zero-crate Rust workspace (netbee-dnsd, netbee-dhcpd, netbee-filter, netbee-ipc)
    │   ├── netbee-dnsd/ & netbee-dhcpd/  # Buildroot recipes, default configs & S84/S85 init scripts
    │   ├── netbee-flowd/                 # eBPF Smart QoS flow classifier & S44 init script
    │   └── netbeed/                      # Go HTTPS/SSE backend daemon, unit tests & API.md reference
    └── board/netbee/rpi5/
        ├── config_5.txt                  # Headless RPi 5 boot firmware config (arm_boost=1, pciex1)
        ├── linux-netbee.fragment         # Kernel config (nftables, flowtable, CAKE, WireGuard, NICs, VirtIO)
        ├── busybox-netbee.fragment       # Hardened BusyBox applets (SHA-512 chpasswd, tar-gz, stat)
        ├── users.table                   # Pre-provisioned locked service account ('iperf' UID 110)
        ├── device_table.txt              # Fakeroot strict 0700/0600 ownership & secret permissions
        ├── post-build.sh                 # Build stamp (/etc/os-release) & executable script verification
        └── rootfs-overlay/               # /etc & /usr/sbin configs, nftables, PPPoE, SQM & CLI utilities
```

---

## Recovery & Unbricking

1. **Automatic 60-Second Config Rollback**: Any disruptive LAN, WAN, firewall, or NIC change reverts automatically after 60 seconds if you lose access and do not click **Confirm Changes**.
2. **Automatic 45-Second RAUC A/B Boot Fallback**: If a newly flashed `.raucb` OTA slot fails to boot or bring up `netbeed`, the Raspberry Pi 5 native `tryboot` watchdog automatically falls back to your last working slot and saves `/data/rauc-last-fail.log` (visible under **System Logs → Boot & OTA Events**).
3. **Headless Physical Factory Reset (Forgotten Password / Lockout)**: Power off the Raspberry Pi 5, insert the microSD card into any computer, create an empty file named `FACTORY_RESET` on the first FAT32 partition (`AUTOBOOT`, partition 1), reinsert, and boot. `S00netbee-data` automatically wipes custom configs and restores defaults.
4. **Local Debug Console**: Connect a 3-pin Raspberry Pi Debug Probe (`ttyAMA10`, `115200 8N1`) for root shell access (`netbee-passwd`). Note that the micro-HDMI display (`tty1`) is intentionally a **read-only live `dmesg` console** without a keyboard login prompt.

---

## Make Targets & Customization

| Command | Description |
| :--- | :--- |
| `make help` | List all available NetBee build and QEMU commands |
| `make defconfig` | Load `netbee_rpi5_defconfig` into `output/` |
| `make ota-keys` | Generate local ECDSA P-384 RAUC signing keypair + public verification keyring |
| `make build` | Compile full parallel OS image (`output/images/sdcard.img`) |
| `make bundle` | Package & sign an A/B RAUC OTA firmware update (`output/images/netbee-*.raucb`) |
| `make legal-info` | Export Buildroot license manifest & source compliance archive (`output/legal-info/`) |
| `make qemu` | Boot compiled kernel & rootfs in QEMU ARM64 (`https://127.0.0.1:8443`) |
| `make menuconfig` | Interactively customize Buildroot packages |
| `make linux-menuconfig` | Interactively customize Linux kernel options |
| `make savedefconfig` | Persist Buildroot package changes back to `netbee_rpi5_defconfig` |
| `make clean` | Clean Buildroot build output |
| `make distclean` | Delete `output/` completely (recommended after removing any package from `defconfig`) |

---

## License & Trademarks

- **NetBee OS**, **`netbeed`**, **Hive**, and all custom recipes/scripts in this repository are licensed under the **GNU Affero General Public License v3.0 only (`AGPL-3.0-only`)** — see [`LICENSE`](LICENSE) for the full text.
- **Network Copyleft (AGPL-3.0 Section 13)**: Any modified version of NetBee OS, `netbeed`, or Hive exposed to users over a network (including pre-flashed router appliances) must prominently provide access to its complete Corresponding Source under `AGPL-3.0-only`.
- **Third-Party Components**: Upstream OS packages and vendored libraries (such as Linux Kernel `GPL-2.0-only`, Buildroot `GPL-2.0-or-later`, RAUC `LGPL-2.1-only`, Fomantic-UI / jQuery `MIT`, Lucide `ISC`) remain under their respective licenses — see [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md). Run `make legal-info` when publishing prebuilt `.img` or `.raucb` binary releases.
- **Trademarks**: Pursuant to AGPL-3.0 Section 7(e), the license does not grant trademark rights to the **"NetBee"**, **"NetBee OS"**, or **"Hive"** names or logos — see [`NOTICE`](NOTICE).

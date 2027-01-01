<div align="center">

<img src="hive/assets/img/favicon.svg" alt="NetBee OS Logo" width="88" height="88" />

# NetBee OS

**Hardened Gigabit & 2.5GbE Firewall / Router OS for Raspberry Pi 5**  
*Linux `nftables` + eBPF + CAKE · Pure-Rust DNS/DHCP · Go `netbeed` Control Plane · 100% Offline **Hive** UI*

[![Release](https://img.shields.io/badge/Version-0.5.0-EAAF24?style=flat-square)](CHANGELOG.md)
[![Hardware](https://img.shields.io/badge/Target-Raspberry%20Pi%205-C51A4A?style=flat-square&logo=raspberrypi&logoColor=white)](#hardware--isp-compatibility)
[![Stack](https://img.shields.io/badge/Stack-Go%20%C2%B7%20Rust%20%C2%B7%20eBPF%20%C2%B7%20Buildroot-22262A?style=flat-square&logo=linux&logoColor=F5D36B)](#system-architecture)
[![Languages](https://img.shields.io/badge/Hive%20UI-8%20Languages%20(LTR)-3B82F6?style=flat-square)](i18n/manifest.json)
[![License: AGPL-3.0-only](https://img.shields.io/badge/License-AGPL--3.0--only-22C55E?style=flat-square)](LICENSE)

[**Highlights**](#highlights) · [**Quick Start**](#quick-start) · [**User Guide (Wiki)**](https://github.com/yalcer/NetBee/wiki) · [**Architecture**](#system-architecture) · [**Compatibility**](#hardware--isp-compatibility) · [**Build & QEMU**](#build-from-source--qemu-lab) · [**Recovery**](#safety--recovery) · [**License**](#license--trademarks)

</div>

<p align="center">
  <img src="assets/screenshots/hive-overview-split.png" alt="NetBee OS 0.5.0 — Hive Web UI (Dark Honey & Light Honey Themes, 1920x1080)" width="100%" />
  <sub><strong>Hive</strong> — 100% offline responsive web console with <strong>Dark Honey</strong> &amp; <strong>Light Honey</strong> themes, 2-second SSE live telemetry, instant disconnect detection, and on-demand multi-language packs.</sub>
</p>

---

## Highlights

**NetBee OS** turns a Raspberry Pi 5 into a dedicated, zero-cloud home router and stateful firewall built cleanly on an untouched upstream **Buildroot 2026.11** tree (`BR2_EXTERNAL`).

| Area | What's Built In |
| :--- | :--- |
| **Gigabit & 2.5GbE Data Plane** | `nftables` default-drop IPv4/IPv6 firewall, software `flowtable` fastpath offload, multi-core **RPS/RFS/XPS** packet steering across Cortex-A76 cores, TCP BBR, bidirectional MSS clamping, and bundled USB/PCIe NIC firmware (`RTL8156B`/`8153`/`8125`, Intel `I225`/`I226`, ASIX). |
| **Smart eBPF QoS & CAKE** | Zero-touch **eBPF TC flow classifier** (`netbee-flowd`) automatically prioritizes gaming, voice/video calls, and streaming into **CAKE `diffserv4`** anti-bufferbloat tins with per-device live activity and QoS overrides. |
| **Pure-Rust DNS, DHCP & AdBlock** | Custom zero-crate Rust daemons — **`netbee-dnsd`** (`:53` encrypted DoH/DoT, optimistic cache, DNSSEC, blocklists, 142 one-click service blocks, RAM query log) and **`netbee-dhcpd`** (`:67` LAN DHCPv4 & static reservations) — communicating over root-only (`0600`) Unix Domain Sockets with zero exposed admin ports. |
| **Flexible ISP WAN & VPN** | `DHCP`, `Static IPv4`, `PPPoE`, orthogonal **802.1Q Fiber ONT VLAN** tagging, opt-in `IPv6-PD` + `SLAAC`, atomic **Swap LAN ↔ WAN**, kernel **WireGuard Server (`wg0`)** with QR provisioning, **WireGuard Client (`wg1`)** with Split Tunneling & Kill Switch, and native **DDNS** (`DuckDNS`, `Cloudflare`, `No-IP`, Custom). |
| **Offline Multi-Language Hive UI** | Embedded SPA served over HTTPS (`:443`) with CSRF + 2s SSE telemetry, live WAN recovery without page reload, instant LAN disconnect alerts, **60-second anti-lockout rollback**, `Ctrl+K` Command Palette, and **8 verified LTR languages** (English built-in + on-demand GitHub packs for `tr`, `de`, `ja`, `ko`, `pl`, `ru`, `zh-CN`). |
| **Hardened Appliance & A/B OTA** | **RAUC A/B dual-slot OTA** with automatic 45s `tryboot` fallback, AES-256-GCM encrypted `.nbak` backups, hardware `/dev/watchdog`, SSH disabled by default (opt-in LAN-only `dropbear`), live read-only micro-HDMI `dmesg` console, and RAM-backed `/var/log` (`tmpfs`) for microSD longevity. |

---

## Quick Start

Flash a prebuilt image to get a running router in minutes — no Linux compilation required.

1. Download `netbee-os-<version>-rpi5.img.xz` and `SHA256SUMS` from [**GitHub Releases**](https://github.com/yalcer/NetBee/releases) and verify with `sha256sum -c SHA256SUMS`.
2. Flash to a **16 GB+** high-endurance microSD card using **Raspberry Pi Imager** (*Choose OS → Use custom*, skip OS customisation) or:
   ```bash
   xzcat netbee-os-*.img.xz | sudo dd of=/dev/sdX bs=4M status=progress conv=fsync
   ```
3. Wire your **ISP modem / Fiber ONT** to the USB 3.0 or PCIe WAN adapter (`eth1`) and your **switch / Wi-Fi Access Point** to the built-in Raspberry Pi 5 port (`eth0`).
4. Power on, open **`https://192.168.10.1`**, sign in with **`admin` / `netbee`**, and complete the 4-step **First-Boot Setup Wizard**.

| Endpoint / Default | Value | Notes |
| :--- | :--- | :--- |
| **LAN (`eth0`)** | `192.168.10.1/24` | Built-in RP1 Gigabit NIC (`udev`-pinned); DHCP pool `.100–.200` |
| **WAN (`eth1`)** | `DHCP` (default) | Supports `Static`, `PPPoE`, `802.1Q VLAN`, and opt-in `IPv6-PD` |
| **Hive Web UI** | `https://192.168.10.1` | Default login **`admin` / `netbee`** (changed during first-boot wizard) |
| **Dropbear SSH** | `ssh root@192.168.10.1` | **Disabled by default**; opt-in under **Users & Access** (LAN-only `:22`) |

> [!IMPORTANT]
> - **Storage & Wi-Fi Scope**: Current A/B GPT partitions boot from **microSD** (`/dev/mmcblk0`). Onboard Wi-Fi & Bluetooth are intentionally disabled (`dtoverlay=disable-wifi`) — plug in a dedicated Wi-Fi Access Point or an existing router in **AP / Bridge Mode** on `eth0`.
> - **Local HTTPS Certificate**: Each appliance generates a unique Local Root CA & ECDSA P-256 certificate on first boot. Accept the initial browser notice, then optionally trust the Local Root CA once under **System → Users & Access → HTTPS / TLS**.

---

## System Architecture

```mermaid
flowchart LR
    ONT["ISP Modem / Fiber ONT"] <-->|"DHCP · Static · VLAN · PPPoE"| WAN["WAN (eth1 / ppp0)"]

    subgraph RPI5["Raspberry Pi 5 — NetBee OS"]
        direction TB
        subgraph KERNEL["Linux Kernel Data Plane (Cortex-A76 x4 · RPS/XPS)"]
            WAN <--> FLOW["eBPF Flow Classifier + CAKE SQM"]
            FLOW <--> NFT["nftables Firewall · NAT · Fastpath"]
            WG["WireGuard VPN (wg0 / wg1)"] <--> NFT
            NFT <--> LAN["LAN (eth0 · 192.168.10.1/24)"]
        end
        subgraph CTRL["Control Plane & Core Services"]
            NETBEED["netbeed (Go :443 HTTPS + 2s SSE)"]
            RUST["netbee-dnsd (:53) & netbee-dhcpd (:67) — Rust"]
            SYS["netbee-flowd · dhcpcd · pppd · chronyd · vnstatd · dropbear"]
            HIVE["Hive SPA (Offline UI · 8 Languages)"]
        end
    end

    LAN <-->|"192.168.10.0/24 + SLAAC"| HOME["LAN Switch / Wi-Fi AP & Devices"]
    REMOTE["Remote WireGuard Peers"] -.->|"UDP :51820"| WG

    HIVE <-->|"HTTPS + CSRF + SSE"| NETBEED
    NETBEED -->|"Unix Socket (0600)"| RUST
    NETBEED -->|"nft · tc · wg · sysctl"| KERNEL
    NETBEED -->|"Lifecycle & State"| SYS
    RUST <-->|"DNS :53 · DHCP :67"| LAN
```

---

## Hardware & ISP Compatibility

| Category | Status | Details |
| :--- | :---: | :--- |
| **Boards & Power** | Supported | Raspberry Pi 5 (2 / 4 / 8 / 16 GB) with **Official 27W 5V/5A USB-C PSU** and Active Cooler |
| **USB 3.0 & PCIe NICs** | Supported | Realtek `RTL8156B` / `8153` / `8125` / `8168`, Intel `I225` / `I226` / `I210` / `e1000e`, ASIX `AX88179`, Aquantia, `ixgbe`, USB CDC/NCM |
| **ISP WAN Modes** | Supported | `DHCPv4`, `Static IPv4`, `PPPoE`, orthogonal `802.1Q VLAN`, opt-in `IPv6-PD` + `SLAAC` |
| **Not Included** | Out of Scope | `UPnP / NAT-PMP` (use manual Port Forwarding), `IGMP` IPTV multicast proxy, `DS-Lite / MAP-E`, Multi-WAN failover, Multi-LAN VLAN bridge |

---

## Build from Source & QEMU Lab

Upstream `buildroot-2026.11/` is never modified — all customizations live cleanly in [`netbee-external/`](netbee-external/).

```bash
# 1. Clone NetBee & unpack Buildroot 2026.11 (Linux host with standard Buildroot deps)
git clone https://github.com/yalcer/NetBee.git && cd NetBee
wget https://buildroot.org/downloads/buildroot-2026.11.tar.gz
tar -xf buildroot-2026.11.tar.gz

# 2. Configure, generate local RAUC OTA keys, and compile (parallel full-core)
make defconfig
make ota-keys          # Creates gitignored rauc-keys/ + embeds public keyring
make build             # Produces output/images/sdcard.img, Image & rootfs.ext4
make bundle            # Optional: signed output/images/netbee-*.raucb OTA update
```

### Virtual Router Lab (QEMU ARM64)

Test the entire NetBee OS stack — **Hive**, `netbeed`, `netbee-dnsd`, `netbee-dhcpd`, `nftables`, and SSH — on any PC with `qemu-system-aarch64` (`output/images/rootfs.ext4` stays untouched via a temporary copy-on-write overlay):

```bash
make qemu
```

| Virtual Endpoint | Host Access | VM Interface / Notes |
| :--- | :--- | :--- |
| **Hive Web UI & API** | `https://127.0.0.1:8443` | `192.168.10.1:443` (`eth0`) — login `admin` / `netbee` |
| **Dropbear SSH** | `ssh -p 2222 root@127.0.0.1` | `192.168.10.1:22` (`eth0`) — password `netbee` |
| **Serial Console** | Current terminal (`ttyAMA0`) | Press `Ctrl+A`, then `X` to exit QEMU |
| **Simulated WAN** | QEMU user-mode NAT (`eth1`) | `10.0.2.15/24` via `dhcpcd` with outbound internet access |

---

## Reference Documentation

<details>
<summary><strong>Hive Web Console — 17 Modules, Shortcuts &amp; Multi-Language Support</strong></summary>

Keyboard shortcuts: `Ctrl+K` Command Palette · `Alt+T` Dark/Light Honey toggle · `[` collapse sidebar · `Ctrl+S` review staged changes.  
Language packs: English (`en`) is built in offline; verified LTR packs (`tr`, `de`, `ja`, `ko`, `pl`, `ru`, `zh-CN`) can be downloaded on demand under **System → General & Services** and persist on `/data` across firmware updates.

| Group | Modules & Key Capabilities |
| :--- | :--- |
| **Overview** | **System Overview** (live CPU/temp/fan/power/throughput/gateways) · **Connected Devices** (live activity, 1-click pause, bedtime schedule, static IP, parental controls, WoL, per-device QoS) · **Active Connections** (`nf_conntrack` + rDNS + kill/flush) · **Statistics** (`vnStat` 24h/7d/30d/12m + peak gauges + DNS analytics) |
| **Network** | **Interfaces** (LAN/WAN roles, atomic Swap, 802.1Q VLAN, DHCP/Static/PPPoE, IPv6-PD, MAC clone/pin, MTU, `ethtool`) · **Routing & Gateways** (kernel tables, static routes, LPM tester, ARP/NDP) · **DHCP & DNS** (`netbee-dhcpd` pool/leases/reservations, `netbee-dnsd` DoH/DoT upstreams & rewrites) · **Smart Queue (QoS)** (CAKE + eBPF flow classifier) · **Diagnostics** (`ping`, `mtr`, `nslookup`, `tcpdump`, `iperf3`) |
| **Security** | **Firewall Rules** (`nftables` chains + live hit counters + Stealth WAN + flow offload + transparent DNS + raw `.nft`) · **NAT & Port Forward** (DNAT + source CIDR + loopback) · **WireGuard VPN** (Server `wg0` QR + Client `wg1` Split Tunnel & Kill Switch) · **Ad/Tracker Block** (filter lists, custom rules, 142 services, DNSSEC, live query log) |
| **System** | **General & Services** (hostname, timezone, `chronyd`, language packs, daemons, `crond` scheduler, watchdog, DDNS, `sysctl`, reboot/poweroff) · **Users & Access** (`admin`/`root` passwords, Dropbear SSH & keys, HTTPS/TLS & Local CA) · **Firmware & Backup** (RAUC A/B OTA, `.tar.gz` / AES-256-GCM `.nbak` backup & restore, factory reset) · **System Logs** (RAM syslog, `dmesg`, boot/OTA telemetry, CSV export) |

</details>

<details>
<summary><strong>CLI Utilities, REST/SSE API &amp; Make Targets</strong></summary>

#### Built-in CLI Tools (`/usr/sbin/`)
- `netbee-cli` — Interactive console menu for WAN, LAN, firewall, SQM, passwords, and backups
- `netbee-status` — One-shot hardware, interface, gateway, and daemon health summary
- `netbee-passwd` / `netbee-user` — Synchronized `root`/`admin` password & SSH key management
- `netbee-sqm` / `netbee-packet-steering` — Manage CAKE shaping and multi-core RPS/RFS/XPS masks
- `netbee-backup` / `netbee-telemetry` / `netbee-factory-reset` — Config archives, boot/OTA diagnostics, and factory reset

#### `netbeed` HTTPS REST & SSE API
All Hive actions run over `/api/v1/*` (`netbee_session` + `X-CSRF-Token` or `Authorization: Bearer <token>`). Full reference: **[`netbee-external/package/netbeed/API.md`](netbee-external/package/netbeed/API.md)**.

```bash
curl -sk https://192.168.10.1/api/v1/health
```

#### Make Targets
| Target | Action |
| :--- | :--- |
| `make defconfig` / `make savedefconfig` | Load or save `netbee_rpi5_defconfig` |
| `make ota-keys` / `make build` / `make bundle` | Generate RAUC keys, compile full OS image, or sign `.raucb` OTA bundle |
| `make qemu` / `make legal-info` | Boot in ARM64 QEMU or export Buildroot license compliance manifest |
| `make menuconfig` / `make linux-menuconfig` | Customize Buildroot packages or Linux kernel options |
| `make clean` / `make distclean` | Clean build artifacts (use `distclean` after removing a package) |

</details>

<details>
<summary><strong>Repository Layout &amp; Boot Sequence</strong></summary>

```text
NetBee/
├── Makefile                    # Buildroot, RAUC OTA & QEMU workflow wrapper
├── assets/screenshots/         # README Hive UI hero screenshots
├── hive/                       # Offline-bundled Hive SPA (HTML/CSS/JS/vendor)
├── i18n/                       # Verified LTR language packs & SHA-256 manifest
├── scripts/                    # RAUC packager, QEMU launcher & i18n CI validator
└── netbee-external/            # BR2_EXTERNAL Buildroot tree
    ├── configs/                # netbee_rpi5_defconfig
    ├── package/
    │   ├── netbee-dns-suite/   # Pure-Rust workspace (dnsd, dhcpd, filter, ipc)
    │   ├── netbee-flowd/       # eBPF Smart QoS flow classifier
    │   └── netbeed/            # Go HTTPS/SSE control plane & API.md
    └── board/netbee/rpi5/      # config_5.txt, kernel/busybox fragments, rootfs-overlay
```

**Deterministic SysV Boot Order**: `S00netbee-data` (`/data` expand & bind-mounts) → `S15watchdog` → `S18packet-steering` → `S35nftables` / `S42nft-offload` → `S40network` / `S41dhcpcd` → `S44netbee-flowd` / `S45sqm` → `S49chronyd` → `K50dropbear` (opt-in) / `S50radvd` → `S84netbee-dhcpd` / `S85netbee-dnsd` → `S86vnstatd` → `S90netbeed`.

</details>

---

## Safety & Recovery

- **60-Second Config Rollback**: Disruptive LAN, WAN, NIC, or firewall changes automatically revert after 60 seconds if not confirmed in Hive.
- **45-Second RAUC A/B Fallback**: If an OTA update fails to boot or start `netbeed`, Raspberry Pi 5 `tryboot` automatically falls back to the last healthy slot and logs the cause under **System Logs → Boot & OTA Events**.
- **Headless Factory Reset**: Power off, create an empty file named `FACTORY_RESET` on the microSD card's first FAT32 partition (`AUTOBOOT`), and boot to restore defaults cleanly.
- **Debug Console**: Connect a 3-pin Raspberry Pi Debug Probe (`ttyAMA10`, `115200 8N1`) for root shell access (`netbee-passwd`). Micro-HDMI (`tty1`) is intentionally a read-only live `dmesg` console.

---

## License & Trademarks

- **License**: **NetBee OS**, **`netbeed`**, **`netbee-dns-suite`**, **`netbee-flowd`**, and **Hive** are licensed under **`AGPL-3.0-only`** — see [`LICENSE`](LICENSE). Under AGPL-3.0 Section 13, modified versions exposed over a network (including pre-flashed devices) must provide Corresponding Source.
- **Third-Party Software**: Upstream OS and vendored components remain under their respective licenses — see [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md). Run `make legal-info` when distributing prebuilt binaries.
- **Trademarks**: Pursuant to AGPL-3.0 Section 7(e), the license does not grant trademark rights to **"NetBee"**, **"NetBee OS"**, or **"Hive"** — see [`NOTICE`](NOTICE). For security disclosures, see [`SECURITY.md`](SECURITY.md).

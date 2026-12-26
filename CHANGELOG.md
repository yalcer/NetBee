# Changelog

All notable changes to **NetBee OS** and **Hive** are documented in this file.

## [0.3.2] - 2026-12-26

### Security & Privacy
- Disabled Dropbear SSH by default on fresh boots and factory resets (opt-in from **System → Users & Access**).
- Enforced server-side `MustChangePassword` mutation gate in `netbeed` `requireAuth` until initial password setup completes.
- Added pure-Go OpenBSD bcrypt (`$2b$10$`) rotation to replace the factory `AdGuardHome` loopback password with a unique per-device random secret on first boot.
- Moved `AdGuardHome` 24-hour statistics BoltDB to RAM (`/var/log/adguardhome`) to reduce microSD flash wear.
- Fixed Local Root CA TLS leaf certificate hostname SAN regeneration on hostname change, backed by live mtime certificate hot-reloading.
- Removed hardcoded default credentials from `/etc/issue` and sanitized all test/placeholder IPs and MACs to RFC 5737 / RFC 7042 values.

### Added
- Sanitized **Support Bundle** export (`GET /api/v1/system/support-bundle`) with automatic credential/key redaction, accessible from **System Logs** and **System & Backup**.
- **Boot & OTA Events** tab in **System Logs** surfacing local boot/thermal/undervoltage telemetry and RAUC failure logs.
- Router-persisted Firewall Aliases (`PUT /api/v1/firewall/aliases` stored in `state.json` and included in backups).
- Expanded **Setup Wizard** with Static IPv4, DHCP + 802.1Q VLAN tagging, quick ISP presets, and Local Root CA setup tip; added **Forgot Password / Recovery** guide on the login screen.
- Step-by-step Local Root CA trust guides for iOS/iPadOS, Android, Windows, macOS, Firefox, and Linux.
- Additional USB 5GbE (`AQC111`) and PCIe 10GbE (`AQtion`, `ixgbe`) NIC kernel modules.
- GitHub Actions CI workflow, `SECURITY.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, and issue templates.

### Changed & Cleaned Up
- Globalized OS defaults from `Europe/Istanbul` / `tr.pool.ntp.org` to `Etc/UTC` and global NTP pools; neutralized default SQM parameters (`RTT_MS=100`, `OVERHEAD=22`) and raised bulk TCP DSCP `CS1` threshold to 250 MB while exempting SSH/RDP/VNC.
- Added unencrypted backup confirmation warning, plain `http://` OTA URL warning, pre-OTA backup nudge, and automatic reboot option after backup restore.
- Removed dormant notification dead code (~700 lines), legacy `S12firstboot-resize`, redundant upstream `board/raspberrypi5/post-build.sh`, and active dummy PPPoE overlay credentials.
- Synchronized `README.md` (HTTPS clone URL, Quick-Start prebuilt guide, Hardware/AP/Recovery docs) and `THIRD_PARTY_LICENSES.md` (`Buildroot 2026.11`, kernel `0ee8ea6879f3`).

## [0.3.1] - 2026-12-25

- Completed 4-phase Hive UI/UX audit: WCAG AA Dark/Light Honey contrast, error states, destructive confirmations, ARIA/accessibility polish, API request timeouts, chart lifecycle hardening, and backup passphrase UI fix.
- Optimized Fiber SQM CAKE (`no-split-gso memlimit 32Mb` at `>=200 Mbit/s`), built-in TCP BBR, DSCP `CS5` DNS prioritization, and NAPI budget tuning.

## [0.3.0] - 2026-12-24

- Switched CPU governor to low-latency tuned `schedutil` (`500 us`) while keeping NIC/PCIe/USB power saving disabled.
- Added module-level Lucide SVG rendering reliability, opt-in WireGuard WAN exposure, and default Telnet/WAN-SMB egress blocking.
- Major code audit, refactoring, and English technical documentation pass across `netbeed` and Hive.

## [0.2.x] - 2026-12-19 – 2026-12-23

- Upgraded Buildroot base to `2026.11` and Raspberry Pi 5 Linux kernel.
- Added opt-in dual-stack IPv6 (`IPv6-PD` + `radvd` SLAAC) with default-off firewall lockdown.
- Added **Statistics** (`vnStat` multi-chart view), **Connected Devices** hub, **Outbound WireGuard Client (`wg1`)** with Split Tunneling & Kill Switch, **Dynamic DNS (DDNS)**, custom cron scripts, and AES-256-GCM `.nbak` encrypted backups.
- Added full responsive mobile bottom-navigation drawer, 55 °C Active Cooler PWM fan curve, live micro-HDMI read-only `dmesg` console, and local boot/OTA telemetry.

## [0.1.0-init] - 2026-12-01

- Initial Raspberry Pi 5 Buildroot `BR2_EXTERNAL` router OS with `netbeed`, Hive SPA, `AdGuardHome`, `nftables`, CAKE SQM, WireGuard `wg0`, and RAUC A/B OTA updates.

# Third-Party Licenses & Open-Source Attributions

**NetBee OS** (including `netbeed`, **Hive**, `netbee-external/`, and `scripts/`) is licensed under the **GNU Affero General Public License v3.0 only (`AGPL-3.0-only`)** — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

NetBee OS also bundles vendored frontend assets and builds a complete embedded Linux OS image via Buildroot containing independent third-party open-source software and hardware firmware. Each component remains under its own upstream license listed below.

---

## 1. Vendored Assets in Hive (`hive/assets/`)

| Component | Version | Location | License | Upstream / Copyright |
| :--- | :--- | :--- | :--- | :--- |
| **AdGuardHome Blocked Services Icons** | v1.0.0 catalog | `hive/assets/js/data/adguard-icons.js` | **[GPL-3.0-only](LICENSES/GPL-3.0-only.txt)** *(compatible with AGPL-3.0-only per Section 13)* | AdGuard Software Ltd. — [AdguardTeam/AdGuardHome](https://github.com/AdguardTeam/AdGuardHome). Third-party service logos remain trademarks of their respective owners. |
| **jQuery** | 3.7.1 | `hive/assets/vendor/jquery.min.js` | **[MIT](LICENSES/MIT-Fomantic-jQuery.txt)** | OpenJS Foundation and other contributors — [jquery.org](https://jquery.org/license/) |
| **Fomantic-UI** | 2.9.4 | `hive/assets/vendor/fomantic/` | **[MIT](LICENSES/MIT-Fomantic-jQuery.txt)** *(bundled [FontAwesome Free](LICENSES/FontAwesome-Free.txt) icon font: **[SIL OFL 1.1](LICENSES/OFL-1.1.txt)** / CC BY 4.0 / MIT)* | Fomantic-UI Contributors — [fomantic-ui.com](https://fomantic-ui.com/) |
| **Lucide Icons** | 0.460.0 | `hive/assets/vendor/lucide.min.js` | **[ISC](LICENSES/ISC-Lucide.txt)** *(portions from Feather Icons under MIT)* | Lucide Contributors — [lucide.dev](https://lucide.dev/) |
| **Inter Font** | WOFF2 | `hive/assets/vendor/fonts/inter-*.woff2` | **[SIL OFL 1.1](LICENSES/OFL-1.1.txt)** | Rasmus Andersson — [rsms.me/inter](https://rsms.me/inter/) |
| **JetBrains Mono Font** | WOFF2 | `hive/assets/vendor/fonts/jetbrains-mono-*.woff2` | **[SIL OFL 1.1](LICENSES/OFL-1.1.txt)** | JetBrains s.r.o. — [jetbrains.com/lp/mono](https://www.jetbrains.com/lp/mono/) |

Full verbatim license texts for all vendored assets above are bundled in [`LICENSES/`](LICENSES/) and installed on target devices under `/usr/share/licenses/netbee/LICENSES/`.

> **Go Backend (`netbeed`)**: Compiled strictly with the Go standard library (`BSD-3-Clause` runtime/stdlib, zero external Go modules in `go.mod`).

---

## 2. Core OS, Buildroot & Target Packages

When compiled into a Raspberry Pi 5 OS image (`sdcard.img`) or RAUC OTA bundle (`.raucb`), NetBee OS aggregates the following major upstream packages (full machine-generated manifest available via `make legal-info`):

| Component | License | Upstream Project / Corresponding Source |
| :--- | :--- | :--- |
| **Buildroot** (`2026.11`) | **GPL-2.0-or-later** | [buildroot.org](https://buildroot.org/) |
| **Linux Kernel** (Raspberry Pi `bcm2712`, commit `0ee8ea6879f3`) | **GPL-2.0-only** | [github.com/raspberrypi/linux](https://github.com/raspberrypi/linux/tree/0ee8ea6879f3fb11df93ec906ccc37a7ef93fc1f) |
| **AdGuardHome** (`v1.0.0`) | **GPL-3.0-only** | [github.com/AdguardTeam/AdGuardHome](https://github.com/AdguardTeam/AdGuardHome/tree/v1.0.0) *(binary release packaged in `adguardhome.mk`; full matching source available at the linked v1.0.0 tag)* |
| **RAUC** | **LGPL-2.1-only** | [rauc.io](https://rauc.io/) / [github.com/rauc/rauc](https://github.com/rauc/rauc) |
| **BusyBox** | **GPL-2.0-only** | [busybox.net](https://busybox.net/) |
| **glibc** (Bootlin AArch64 Toolchain) | **LGPL-2.1-or-later** | [gnu.org/software/libc](https://www.gnu.org/software/libc/) |
| **nftables** & **conntrack-tools** | **GPL-2.0-only** / **GPL-2.0-or-later** | [netfilter.org](https://www.netfilter.org/) |
| **iproute2**, **ethtool**, **wireguard-tools** | **GPL-2.0-only** / **GPL-2.0-or-later** | [kernel.org](https://www.kernel.org/) / [wireguard.com](https://www.wireguard.com/) |
| **chrony** | **GPL-2.0-only** | [chrony-project.org](https://chrony-project.org/) |
| **Dropbear SSH** | **MIT** | [matt.ucc.asn.au/dropbear](https://matt.ucc.asn.au/dropbear/dropbear.html) |
| **OpenSSL** | **Apache-2.0** | [openssl.org](https://www.openssl.org/) |
| **dhcpcd** | **BSD-2-Clause** | [github.com/NetworkConfiguration/dhcpcd](https://github.com/NetworkConfiguration/dhcpcd) |
| **radvd** | **BSD-4-Clause-like** *(radvd permissive)* | [radvd.litech.org](https://radvd.litech.org/) |
| **pppd** (with kernel `pppoe.so`) | **BSD-3-Clause** / **GPL-2.0-or-later** | [ppp.samba.org](https://ppp.samba.org/) |
| **e2fsprogs**, **dosfstools**, **util-linux**, **kmod**, **eudev**, **logrotate**, **vnStat**, **mtr**, **triggerhappy** | **GPL-2.0** / **GPL-2.0-or-later** / **GPL-3.0-or-later** / **LGPL-2.1** | Standard Linux userspace packages (collected by `make legal-info`) |
| **tcpdump** & **iperf3** | **BSD-3-Clause** | [tcpdump.org](https://www.tcpdump.org/) / [github.com/esnet/iperf](https://github.com/esnet/iperf) |
| **libseccomp** | **LGPL-2.1-only** | [github.com/seccomp/libseccomp](https://github.com/seccomp/libseccomp) |
| **Jansson** | **MIT** | [github.com/akheron/jansson](https://github.com/akheron/jansson) |
| **SQLite** | **Public Domain** *(blessing)* | [sqlite.org](https://www.sqlite.org/) |
| **XZ Utils** | **0BSD** / **GPL-2.0-or-later** | [tukaani.org/xz](https://tukaani.org/xz/) |
| **CA Certificates** | **MPL-2.0** / **GPL-2.0-or-later** | Mozilla NSS / Debian `ca-certificates` |
| **Raspberry Pi Firmware** (`rpi-firmware`) | **BSD-3-Clause** *(redistributable Broadcom firmware)* | [github.com/raspberrypi/firmware](https://github.com/raspberrypi/firmware) |
| **Linux Firmware** (Realtek `rtl815x` / `rtl8169` NIC microcode) | **Redistributable binary firmware** (`LICENCE.rtlwifi_firmware.txt` / Realtek) | [git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git](https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git) |

---

## 3. Binary Release Compliance (`make legal-info`)

Whenever distributing prebuilt binary artifacts (`output/images/sdcard.img`, `output/images/rootfs.ext4`, or signed `.raucb` OTA bundles), run:

```bash
make legal-info
```

Buildroot automatically generates `output/legal-info/` containing:
- `manifest.csv` — complete machine-readable list of every target & host package, version, and license.
- `licenses/` — verbatim upstream license texts for all included packages (including `netbeed` `AGPL-3.0-only` and `adguardhome` `GPL-3.0`).
- `sources/` — archived upstream source tarballs and applied patches required to satisfy GPL-2.0 / GPL-3.0 / LGPL-2.1 / AGPL-3.0 Corresponding Source obligations.

> **Note on AdGuardHome (`GPL-3.0-only` Section 6(d))**: Because `netbee-external/package/adguardhome/adguardhome.mk` packages the official upstream `AdGuardHome_linux_arm64.tar.gz` binary release, Buildroot's `output/legal-info/sources/` archives that binary tarball rather than AdGuardHome's Go/JS source tree. Whenever publishing prebuilt binary images (`sdcard.img.xz`) or OTA bundles (`.raucb`) on a public release page (e.g., GitHub Releases), **attach or self-host the matching upstream `AdGuardHome` `v1.0.0` Corresponding Source tarball** (archived from `https://github.com/AdguardTeam/AdGuardHome/archive/refs/tags/v1.0.0.tar.gz`) directly alongside `output/legal-info/` rather than relying solely on a third-party external URL.

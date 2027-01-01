#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Y.A.C. (yalcer)
# Project: NetBeeRF (https://github.com/yalcer/NetBee)

set -u
set -e

BOARD_DIR="$(cd "$(dirname "$0")" && pwd)"
NETBEE_VER="${NETBEE_VERSION:-0.5.0}"

# Stamp NetBeeRF identity into /usr/lib/os-release and /etc/netbee-release
cat > "${TARGET_DIR}/usr/lib/os-release" <<EOF
NAME="NetBeeRF"
ID=netbee
VERSION="${NETBEE_VER}"
VERSION_ID="${NETBEE_VER}"
PRETTY_NAME="NetBeeRF ${NETBEE_VER} (Raspberry Pi 5)"
HOME_URL="https://github.com/yalcer/NetBee"
BOARD="rpi5"
ARCH="aarch64"
BUILDROOT_VERSION="2026.11"
EOF

cat > "${TARGET_DIR}/etc/netbee-release" <<EOF
NetBeeRF ${NETBEE_VER} (ARM64 / Raspberry Pi 5 Hardened Firewall & Router)
EOF

# Record UTC build epoch so RTC-less first boot never starts at 1970 (protects DoH TLS, Local CA & WireGuard)
mkdir -p "${TARGET_DIR}/etc/netbee"
date -u +%s > "${TARGET_DIR}/etc/netbee/build-epoch"
chmod 0644 "${TARGET_DIR}/etc/netbee/build-epoch"

# Replace Buildroot skeleton /var/log -> ../tmp symlink with a dedicated mountpoint
# so /etc/fstab mounts /var/log (0755,32M) separately without overriding /tmp (1777)
if [ -L "${TARGET_DIR}/var/log" ]; then
	rm -f "${TARGET_DIR}/var/log"
fi
mkdir -p "${TARGET_DIR}/var/log"

# Replace Buildroot /etc/dropbear -> /var/run/dropbear symlink with a real directory
# so SSH host keys persist across reboots and bind-mount cleanly onto /data across A/B OTA.
# Disable Dropbear SSH on first boot by default (opt-in from Hive -> Users & Access).
if [ -L "${TARGET_DIR}/etc/dropbear" ]; then
	rm -f "${TARGET_DIR}/etc/dropbear"
fi
mkdir -p "${TARGET_DIR}/etc/dropbear"
chmod 0700 "${TARGET_DIR}/etc/dropbear"
if [ -f "${TARGET_DIR}/etc/init.d/S50dropbear" ]; then
	mv -f "${TARGET_DIR}/etc/init.d/S50dropbear" "${TARGET_DIR}/etc/init.d/K50dropbear"
fi

# Ensure /etc/inittab remounts / with microSD wear-leveling flags (noatime,commit=30),
# keep micro-HDMI (tty1) strictly as a live read-only dmesg display (no login getty),
# and run netbee-supervisor under PID 1 init respawn (replaces BusyBox crond).
if [ -f "${TARGET_DIR}/etc/inittab" ]; then
	sed -i 's|mount -o remount,rw /|mount -o remount,rw,noatime,commit=30 /|' "${TARGET_DIR}/etc/inittab"
	sed -i '/^tty1::/d' "${TARGET_DIR}/etc/inittab"
	if ! grep -q "netbee-supervisor --daemon" "${TARGET_DIR}/etc/inittab" 2>/dev/null; then
		printf '\n# Critical daemon crash supervisor & OOM guard (managed by PID 1 init)\n::respawn:/usr/sbin/netbee-supervisor --daemon\n' >> "${TARGET_DIR}/etc/inittab"
	fi
fi

# Retire BusyBox crond (fully replaced by native netbeed Waggle Actions + PID 1 netbee-supervisor)
rm -rf "${TARGET_DIR}/etc/init.d/S50crond" "${TARGET_DIR}/etc/init.d/K50crond" "${TARGET_DIR}/etc/cron"

# Mask eudev predictable interface renaming (enx<MAC>) so built-in RPi 5 RP1 Ethernet
# always stays eth0 (LAN) and external USB/PCIe NICs stay eth1+ (WAN).
mkdir -p "${TARGET_DIR}/etc/udev/rules.d"
ln -snf /dev/null "${TARGET_DIR}/etc/udev/rules.d/80-net-name-slot.rules"

# Provide top-level /usr/share/zoneinfo/UTC convenience alias when Etc/UTC is installed
if [ -f "${TARGET_DIR}/usr/share/zoneinfo/Etc/UTC" ] && [ ! -e "${TARGET_DIR}/usr/share/zoneinfo/UTC" ]; then
	ln -snf Etc/UTC "${TARGET_DIR}/usr/share/zoneinfo/UTC"
fi

# Ensure persistent state & SSH key directories exist prior to makedevs permission pass
for dir in \
	"${TARGET_DIR}/data" \
	"${TARGET_DIR}/etc/rauc" \
	"${TARGET_DIR}/root/.ssh" \
	"${TARGET_DIR}/etc/netbee/tls" \
	"${TARGET_DIR}/etc/nftables.d" \
	"${TARGET_DIR}/etc/wireguard" \
	"${TARGET_DIR}/usr/share/netbee" \
	"${TARGET_DIR}/var/lib/netbee" \
	"${TARGET_DIR}/var/lib/netbee-dhcp" \
	"${TARGET_DIR}/var/lib/netbee-dns"; do
	[ -e "$dir" ] || mkdir -p "$dir"
done
chmod 0700 "${TARGET_DIR}/root/.ssh" "${TARGET_DIR}/etc/netbee/tls" "${TARGET_DIR}/etc/wireguard"

# Lean Appliance RootFS Pruning: remove unused FHS leftovers, host-only/dev tools & non-router binaries
rm -rf \
	"${TARGET_DIR}/home" \
	"${TARGET_DIR}/media" \
	"${TARGET_DIR}/mnt" \
	"${TARGET_DIR}/opt" \
	"${TARGET_DIR}/linuxrc" \
	"${TARGET_DIR}/usr/share/dbus-1" \
	"${TARGET_DIR}/usr/share/gettext" \
	"${TARGET_DIR}/usr/share/locale" \
	"${TARGET_DIR}/usr/share/metainfo"

for bloat_bin in \
	/usr/bin/mksquashfs /usr/bin/sqfstar /usr/bin/sqfscat \
	/usr/bin/sqlite3 \
	/usr/bin/pcre2test /usr/bin/pcre2grep \
	/usr/bin/scmp_sys_resolver /usr/bin/wcurl \
	/usr/sbin/conntrackd /usr/sbin/nfct /usr/sbin/pppdump \
	/usr/bin/gdbus /usr/bin/gapplication /usr/bin/gio /usr/bin/gio-querymodules \
	/usr/bin/gresource /usr/bin/gsettings \
	/usr/bin/gi-compile-repository /usr/bin/gi-decompile-typelib /usr/bin/gi-inspect-typelib \
	/usr/bin/json-glib-format /usr/bin/json-glib-validate \
	/usr/bin/bits /usr/bin/choom /usr/bin/col /usr/bin/colcrt /usr/bin/colrm /usr/bin/column \
	/usr/bin/eject /usr/bin/enosys /usr/bin/exch /usr/bin/fadvise /usr/bin/fincore \
	/usr/bin/isosize /usr/bin/last /usr/bin/look \
	/usr/bin/lsclocks /usr/bin/lsipc /usr/bin/lsirq /usr/bin/lslocks /usr/bin/lsns /usr/bin/lsscsi \
	/usr/bin/mcookie /usr/bin/mesg /usr/bin/namei /usr/bin/prlimit \
	/usr/bin/rev /usr/bin/script /usr/bin/scriptlive /usr/bin/scriptreplay \
	/usr/bin/setarch /usr/bin/linux32 /usr/bin/linux64 /usr/bin/uname26 /usr/bin/uuidparse /usr/bin/whereis \
	/usr/sbin/fsfreeze /usr/sbin/ldattach /usr/sbin/readprofile /usr/sbin/rtcwake; do
	rm -f "${TARGET_DIR}${bloat_bin}"
done

# Embed RAUC OTA verification keyring (public certificate only; never embed private keys!)
KEYRING_SRC="${RAUC_KEYRING:-${BOARD_DIR}/rauc/keyring.pem}"
if [ -f "${KEYRING_SRC}" ]; then
	cp -f "${KEYRING_SRC}" "${TARGET_DIR}/etc/rauc/keyring.pem"
	chmod 0644 "${TARGET_DIR}/etc/rauc/keyring.pem"
elif [ "${NETBEE_REQUIRE_OTA_KEYRING:-0}" = "1" ]; then
	echo "ERROR: RAUC public verification keyring missing (${KEYRING_SRC}). Run 'make ota-keys' or set RAUC_KEYRING." >&2
	exit 1
else
	echo "WARNING: ${KEYRING_SRC} not found — building without /etc/rauc/keyring.pem (OTA updates disabled). Run 'make ota-keys' before 'make build' to enable signed OTA updates." >&2
fi

# Preserve pristine netbeed.json template for one-click factory reset
# (netbee-dhcpd.mk and netbee-dnsd.mk install /usr/share/netbee/{dhcp,dns}.default.json directly)
if [ -f "${TARGET_DIR}/etc/netbee/netbeed.json" ]; then
	cp -f "${TARGET_DIR}/etc/netbee/netbeed.json" "${TARGET_DIR}/usr/share/netbee/netbeed.default.json"
	chmod 0600 "${TARGET_DIR}/usr/share/netbee/netbeed.default.json"
fi

# Ensure executable permissions on all NetBee init, hook & CLI scripts
for script in \
	"${TARGET_DIR}/etc/rc.local" \
	"${TARGET_DIR}/etc/init.d/S00netbee-data" \
	"${TARGET_DIR}/etc/init.d/S15watchdog" \
	"${TARGET_DIR}/etc/init.d/S16zram" \
	"${TARGET_DIR}/etc/init.d/S17performance" \
	"${TARGET_DIR}/etc/init.d/S18packet-steering" \
	"${TARGET_DIR}/etc/init.d/S41eth-eee-off" \
	"${TARGET_DIR}/etc/init.d/S42nft-offload" \
	"${TARGET_DIR}/etc/init.d/S44netbee-flowd" \
	"${TARGET_DIR}/etc/init.d/S45sqm" \
	"${TARGET_DIR}/etc/init.d/S84netbee-dhcpd" \
	"${TARGET_DIR}/etc/init.d/S85netbee-dnsd" \
	"${TARGET_DIR}/etc/init.d/S86vnstatd" \
	"${TARGET_DIR}/etc/init.d/S95rauc-mark-good" \
	"${TARGET_DIR}/etc/init.d/S99local" \
	"${TARGET_DIR}/etc/ppp/ip-up" \
	"${TARGET_DIR}/etc/ppp/ip-down" \
	"${TARGET_DIR}/usr/lib/rauc/netbee-tryboot-backend" \
	"${TARGET_DIR}/usr/lib/rauc/netbee-slot-hook" \
	"${TARGET_DIR}/usr/sbin/netbee-status" \
	"${TARGET_DIR}/usr/sbin/netbee-supervisor" \
	"${TARGET_DIR}/usr/sbin/netbee-nic-tune" \
	"${TARGET_DIR}/usr/sbin/netbee-packet-steering" \
	"${TARGET_DIR}/usr/sbin/netbee-sqm" \
	"${TARGET_DIR}/usr/sbin/netbee-hotplug-wan" \
	"${TARGET_DIR}/usr/sbin/netbee-backup" \
	"${TARGET_DIR}/usr/sbin/netbee-passwd" \
	"${TARGET_DIR}/usr/sbin/netbee-user" \
	"${TARGET_DIR}/usr/sbin/netbee-factory-reset" \
	"${TARGET_DIR}/usr/sbin/netbee-telemetry" \
	"${TARGET_DIR}/usr/sbin/netbee-cli"; do
	[ -f "$script" ] && chmod 0755 "$script"
done

# Secure PPP secrets permissions
chmod 0600 "${TARGET_DIR}/etc/ppp/pap-secrets" 2>/dev/null || true
chmod 0600 "${TARGET_DIR}/etc/ppp/chap-secrets" 2>/dev/null || true

# Snapshot canonical factory defaults into /usr/share/netbee/defaults so
# netbee-factory-reset never drifts behind hardened sysctl/network configs.
mkdir -p "${TARGET_DIR}/usr/share/netbee/defaults"
for rel in \
	etc/sysctl.d/99-netbee-router.conf \
	etc/dhcpcd.conf \
	etc/network/interfaces \
	etc/nftables.vars \
	etc/nftables.d/05-ipv6-gate.nft \
	etc/default/dropbear \
	etc/ppp/peers/wan-pppoe; do
	if [ -f "${TARGET_DIR}/${rel}" ]; then
		cp -f "${TARGET_DIR}/${rel}" "${TARGET_DIR}/usr/share/netbee/defaults/$(basename "$rel")"
	fi
done

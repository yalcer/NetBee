#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Y.A.C. (yalcer)
# Project: NetBee OS (https://github.com/yalcer/NetBee)
#
# NetBee OS - Raspberry Pi 5 A/B GPT SD Card & RAUC Boot-Tar Post-Image Builder
set -euo pipefail

BOARD_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "${BOARD_DIR}/../../../.." && pwd)"
GENIMAGE_TEMPLATE="${BOARD_DIR}/genimage-rpi5-ab.cfg.in"
GENIMAGE_CFG="${BINARIES_DIR}/genimage-ab.cfg"
GENIMAGE_TMP="${BUILD_DIR}/genimage.tmp"

# 1. Generate Raspberry Pi 5 native tryboot A/B controller file (p1)
cat > "${BINARIES_DIR}/autoboot.txt" <<'EOF'
[all]
tryboot_a_b=1
boot_partition=2

[tryboot]
boot_partition=3
EOF

# 2. Generate slot-specific kernel command lines for Slot A (p4) and Slot B (p5)
# On Raspberry Pi 5 (BCM2712), the dedicated 3-pin UART debug header is ttyAMA10;
# tty1 drives micro-HDMI as a live read-only dmesg console (consoleblank=0 loglevel=7).
cat > "${BINARIES_DIR}/cmdline-a.txt" <<'EOF'
root=/dev/mmcblk0p4 rootwait console=tty1 console=ttyAMA10,115200 consoleblank=0 loglevel=7 net.ifnames=0 rauc.slot=A pcie_aspm=off usbcore.autosuspend=-1 cpufreq.default_governor=performance nf_conntrack.hashsize=32768
EOF

cat > "${BINARIES_DIR}/cmdline-b.txt" <<'EOF'
root=/dev/mmcblk0p5 rootwait console=tty1 console=ttyAMA10,115200 consoleblank=0 loglevel=7 net.ifnames=0 rauc.slot=B pcie_aspm=off usbcore.autosuspend=-1 cpufreq.default_governor=performance nf_conntrack.hashsize=32768
EOF

# 3. Collect all RPi 5 boot firmware, DTBs, overlays, config.txt & kernel Image (excluding cmdline.txt)
FILES=()
for i in "${BINARIES_DIR}"/*.dtb; do
	[ -e "$i" ] && FILES+=( "${i#${BINARIES_DIR}/}" )
done
for i in "${BINARIES_DIR}"/rpi-firmware/*; do
	[ -e "$i" ] || continue
	base="$(basename "$i")"
	[ "$base" = "cmdline.txt" ] && continue
	FILES+=( "${i#${BINARIES_DIR}/}" )
done

KERNEL="$(sed -n 's/^kernel=//p' "${BINARIES_DIR}/rpi-firmware/config.txt" | head -n 1)"
KERNEL="${KERNEL:-Image}"
FILES+=( "${KERNEL}" )

BOOT_FILES=""
for f in "${FILES[@]}"; do
	BOOT_FILES+="\t\t\t\"${f}\",\n"
done

awk -v boot_files="$(printf '%b' "$BOOT_FILES")" '
	/#BOOT_FILES#/ { printf "%s", boot_files; next }
	{ print }
' "${GENIMAGE_TEMPLATE}" > "${GENIMAGE_CFG}"

# 4. Build boot-files.tar for RAUC OTA bundles (kernel + DTBs + overlays + config.txt, no cmdline.txt)
BOOT_STAGE="$(mktemp -d)"
ROOTPATH_TMP="$(mktemp -d)"
trap 'rm -rf "${BOOT_STAGE}" "${ROOTPATH_TMP}"' EXIT

for i in "${BINARIES_DIR}"/*.dtb; do
	[ -e "$i" ] && cp -a "$i" "${BOOT_STAGE}/"
done
for i in "${BINARIES_DIR}"/rpi-firmware/*; do
	[ -e "$i" ] || continue
	base="$(basename "$i")"
	[ "$base" = "cmdline.txt" ] && continue
	cp -a "$i" "${BOOT_STAGE}/"
done
cp -a "${BINARIES_DIR}/${KERNEL}" "${BOOT_STAGE}/${KERNEL}"
tar -cf "${BINARIES_DIR}/boot-files.tar" -C "${BOOT_STAGE}" .

# 5. Assemble A/B GPT sdcard.img via genimage
rm -rf "${GENIMAGE_TMP}"
genimage \
	--rootpath "${ROOTPATH_TMP}" \
	--tmppath "${GENIMAGE_TMP}" \
	--inputpath "${BINARIES_DIR}" \
	--outputpath "${BINARIES_DIR}" \
	--config "${GENIMAGE_CFG}"

# 6. Auto-build signed RAUC .raucb OTA bundle when signing keys exist
SIGN_KEY="${RAUC_SIGN_KEY:-${ROOT_DIR}/rauc-keys/ca.key.pem}"
SIGN_CERT="${RAUC_SIGN_CERT:-${BOARD_DIR}/rauc/keyring.pem}"
if [ -f "${SIGN_KEY}" ] && [ -f "${SIGN_CERT}" ] && [ -x "${ROOT_DIR}/scripts/build-rauc-bundle.sh" ]; then
	RAUC_SIGN_KEY="${SIGN_KEY}" RAUC_SIGN_CERT="${SIGN_CERT}" \
		BINARIES_DIR="${BINARIES_DIR}" HOST_DIR="${HOST_DIR:-${ROOT_DIR}/output/host}" \
		bash "${ROOT_DIR}/scripts/build-rauc-bundle.sh"
fi

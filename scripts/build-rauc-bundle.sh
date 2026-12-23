#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Y.A.C. (yalcer)
# Project: NetBee OS (https://github.com/yalcer/NetBee)
#
# NetBee OS - Build Signed RAUC A/B OTA Bundle (.raucb)
# Packs rootfs.ext4 + boot-files.tar + netbee-slot-hook into a verity-protected
# RAUC bundle signed with ECDSA/RSA credentials.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BINARIES_DIR="${BINARIES_DIR:-${ROOT_DIR}/output/images}"
HOST_DIR="${HOST_DIR:-${ROOT_DIR}/output/host}"
BOARD_DIR="${ROOT_DIR}/netbee-external/board/netbee/rpi5"

RAUC_BIN="${RAUC_BIN:-${HOST_DIR}/bin/rauc}"
if [ ! -x "$RAUC_BIN" ]; then
	RAUC_BIN="$(command -v rauc || true)"
fi
if [ -z "$RAUC_BIN" ] || [ ! -x "$RAUC_BIN" ]; then
	echo "Error: host 'rauc' binary not found. Run 'make build' first (BR2_PACKAGE_HOST_RAUC=y)." >&2
	exit 1
fi

SIGN_KEY="${RAUC_SIGN_KEY:-${ROOT_DIR}/rauc-keys/ca.key.pem}"
SIGN_CERT="${RAUC_SIGN_CERT:-${BOARD_DIR}/rauc/keyring.pem}"
if [ ! -f "$SIGN_KEY" ] || [ ! -f "$SIGN_CERT" ]; then
	echo "Error: RAUC signing key or certificate missing:" >&2
	echo "  Key : ${SIGN_KEY}" >&2
	echo "  Cert: ${SIGN_CERT}" >&2
	echo "Run 'make ota-keys' first to generate local signing credentials." >&2
	exit 1
fi

ROOTFS_IMG="${BINARIES_DIR}/rootfs.ext4"
BOOT_TAR="${BINARIES_DIR}/boot-files.tar"
SLOT_HOOK="${BOARD_DIR}/rootfs-overlay/usr/lib/rauc/netbee-slot-hook"

if [ ! -f "$ROOTFS_IMG" ]; then
	echo "Error: ${ROOTFS_IMG} not found. Run 'make build' first." >&2
	exit 1
fi
if [ ! -f "$BOOT_TAR" ]; then
	echo "Error: ${BOOT_TAR} not found. Run 'make build' with A/B post-image.sh first." >&2
	exit 1
fi
if [ ! -f "$SLOT_HOOK" ]; then
	echo "Error: ${SLOT_HOOK} not found." >&2
	exit 1
fi

NETBEE_VER="${NETBEE_VERSION:-0.2.8}"
BUILD_STAMP="$(date -u +%Y%m%d%H%M%S)"
OUT_BUNDLE="${RAUC_OUT_BUNDLE:-${BINARIES_DIR}/netbee-os-${NETBEE_VER}-rpi5.raucb}"

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "${STAGE_DIR}"' EXIT

cp -L "${ROOTFS_IMG}" "${STAGE_DIR}/rootfs.ext4"
cp -L "${BOOT_TAR}" "${STAGE_DIR}/boot-files.tar"
install -m 0755 "${SLOT_HOOK}" "${STAGE_DIR}/hook.sh"

cat > "${STAGE_DIR}/manifest.raucm" <<EOF
[update]
compatible=netbee-rpi5
version=${NETBEE_VER}
description=NetBee OS ${NETBEE_VER} (Raspberry Pi 5 A/B OTA Update)
build=${BUILD_STAMP}

[bundle]
format=verity

[hooks]
filename=hook.sh

[image.rootfs]
filename=rootfs.ext4
hooks=post-install

[image.boot]
filename=boot-files.tar
hooks=post-install
EOF

# Prepend Buildroot host tools so RAUC invokes the matching mksquashfs/veritysetup,
# and write to a staging filename before renaming so partial bundles are never left behind.
TMP_BUNDLE="${OUT_BUNDLE}.tmp.$$"
trap 'rm -rf "${STAGE_DIR}" "${TMP_BUNDLE}"' EXIT
PATH="${HOST_DIR}/bin:${HOST_DIR}/sbin:${PATH}" \
	"${RAUC_BIN}" bundle \
	--cert="${SIGN_CERT}" \
	--key="${SIGN_KEY}" \
	"${STAGE_DIR}" \
	"${TMP_BUNDLE}"
mv -f "${TMP_BUNDLE}" "${OUT_BUNDLE}"

echo "Signed RAUC OTA bundle created: ${OUT_BUNDLE}"
ls -lh "${OUT_BUNDLE}"

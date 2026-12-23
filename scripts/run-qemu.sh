#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Y.A.C. (yalcer)
# Project: NetBee OS (https://github.com/yalcer/NetBee)

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
IMAGES_DIR="${ROOT_DIR}/output/images"
KERNEL="${IMAGES_DIR}/Image"
ROOTFS="${IMAGES_DIR}/rootfs.ext4"

if [ ! -f "$KERNEL" ] || [ ! -f "$ROOTFS" ]; then
    echo "Error: Build outputs not found in ${IMAGES_DIR}. Run 'make build' first." >&2
    exit 1
fi

STALE_FILE="$(find "${ROOT_DIR}/hive" "${ROOT_DIR}/netbee-external" -type f -newer "$ROOTFS" -print -quit 2>/dev/null || true)"
if [ -n "$STALE_FILE" ]; then
    echo "WARNING: '${ROOTFS}' is older than local source changes (e.g. ${STALE_FILE#"${ROOT_DIR}/"})." >&2
    echo "         QEMU is booting the previously built image. Run 'make build' to pack the latest Hive & netbeed changes." >&2
    echo "" >&2
fi

# Wrap rootfs.ext4 in an ephemeral copy-on-write qcow2 overlay so test sessions
# never mutate the compiled Buildroot image and leave no persistent VM artifacts.
OVERLAY="$(mktemp /tmp/netbee-rootfs-XXXXXX.qcow2)"
trap 'rm -f "$OVERLAY"' EXIT
qemu-img create -q -f qcow2 -F raw -b "$ROOTFS" "$OVERLAY"

echo "Starting NetBee OS in QEMU (ARM64 virt)..."
echo "  - Serial console : stdio (Ctrl-A then X to exit QEMU)"
echo "  - SSH            : ssh -p 2222 root@127.0.0.1  (password: netbee)"
echo "  - Hive Web UI    : https://127.0.0.1:8443        (admin / netbee)"
echo "  - LAN (eth0)     : 192.168.10.1/24"
echo "  - WAN (eth1)     : DHCP via QEMU virtual ISP (10.0.2.0/24)"
echo ""

qemu-system-aarch64 \
    -M virt \
    -cpu cortex-a76 \
    -smp 4 \
    -m 1024 \
    -nographic \
    -kernel "$KERNEL" \
    -append "root=/dev/vda rw console=ttyAMA0,115200 net.ifnames=0" \
    -drive "file=${OVERLAY},format=qcow2,if=none,id=hd0" \
    -device virtio-blk-pci,drive=hd0 \
    -netdev "user,id=lan,net=192.168.10.0/24,host=192.168.10.2,hostfwd=tcp:127.0.0.1:2222-192.168.10.1:22,hostfwd=tcp:127.0.0.1:8443-192.168.10.1:443" \
    -device virtio-net-pci,netdev=lan,mac=52:54:00:12:34:01 \
    -netdev "user,id=wan,net=10.0.2.0/24" \
    -device virtio-net-pci,netdev=wan,mac=52:54:00:12:34:02

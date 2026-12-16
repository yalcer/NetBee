#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Y.A.C. (yalcer)
# Project: NetBee OS (https://github.com/yalcer/NetBee)
#
# NetBee OS - Generate RAUC OTA Signing Keypair & Public Verification Keyring
# Private key is stored in gitignored rauc-keys/ca.key.pem (chmod 600).
# Public CA certificate is written to netbee-external/board/netbee/rpi5/rauc/keyring.pem
# so Buildroot embeds it into /etc/rauc/keyring.pem on the target appliance.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
KEY_DIR="${RAUC_KEY_DIR:-${ROOT_DIR}/rauc-keys}"
PRIV_KEY="${KEY_DIR}/ca.key.pem"
PUB_CERT="${ROOT_DIR}/netbee-external/board/netbee/rpi5/rauc/keyring.pem"

if [ -f "$PRIV_KEY" ] && [ -f "$PUB_CERT" ] && [ "${FORCE:-0}" != "1" ]; then
	echo "RAUC signing keys already exist:"
	echo "  Private key (keep secret, gitignored): ${PRIV_KEY}"
	echo "  Public keyring (embedded in image)   : ${PUB_CERT}"
	echo "Run 'FORCE=1 make ota-keys' to rotate keys."
	exit 0
fi

mkdir -p "$KEY_DIR" "$(dirname "$PUB_CERT")"
chmod 0700 "$KEY_DIR"

echo "Generating ECDSA P-384 RAUC OTA signing keypair..."
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 \
	-nodes \
	-keyout "$PRIV_KEY" \
	-out "$PUB_CERT" \
	-days 3650 \
	-subj "/O=NetBee OS/OU=OTA Release Engineering/CN=NetBee OS RAUC Release CA"

chmod 0600 "$PRIV_KEY"
chmod 0644 "$PUB_CERT"

echo ""
echo "RAUC OTA keys generated successfully:"
echo "  Private key (DO NOT COMMIT) : ${PRIV_KEY}"
echo "  Public keyring (target cert): ${PUB_CERT}"
echo ""
echo "Next steps:"
echo "  1. Run 'make build' so /etc/rauc/keyring.pem is embedded in sdcard.img"
echo "  2. Run 'make bundle' (or 'NETBEE_VERSION=0.2.0 make build') to sign .raucb OTA updates"

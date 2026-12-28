# Contributing to NetBee OS

Thank you for your interest in improving **NetBee OS** and **Hive**!

## Architecture Guardrails

1. **Never edit upstream `buildroot-2026.11/`**: All OS customizations, kernel fragments, packages, overlays, and scripts must live inside `netbee-external/` (`BR2_EXTERNAL`) or `scripts/`.
2. **Preserve the lean home-firewall design**:
   - Single-LAN (`eth0` `192.168.10.1/24`) + WAN (`eth1`).
   - Native Rust `netbee-dnsd` handles DNS (`:53`) and `netbee-dhcpd` handles LAN DHCP (`:67`) — do not re-introduce `dnsmasq`.
   - Keep `netbeed` and `netbee-dns-suite` zero-dependency (`go.mod` standard library only; Rust `Cargo.toml` zero external crates).
   - Keep **Hive** 100% offline with zero external CDN requests.
   - Keep QEMU ARM64 `virt` kernel drivers enabled in `linux-netbee.fragment` so `make qemu` stays functional.
3. **Never commit secrets or build artifacts**: Never commit `rauc-keys/`, `*.key.pem`, `keyring.pem`, `output/`, `buildroot-*/`, or disk images (`*.img`, `*.qcow2`, `*.raucb`). Use RFC 5737 (`198.51.100.x`, `203.0.113.x`) and RFC 7042 (`02:00:5E:...`) values in all tests and examples.

## Local Verification Before Opening a PR

```bash
# 1. Go backend unit tests & static analysis
(cd netbee-external/package/netbeed/src && go vet ./... && go test -race ./...)

# 2. Shell script syntax checks
sh -n netbee-external/board/netbee/rpi5/post-build.sh
bash -n netbee-external/board/netbee/rpi5/post-image.sh
bash -n scripts/build-rauc-bundle.sh scripts/rauc-gen-keys.sh scripts/run-qemu.sh

# 3. Hive JavaScript syntax checks
for f in hive/assets/js/core/*.js hive/assets/js/data/*.js hive/assets/js/layout/*.js hive/assets/js/modules/*.js; do
  node --check "$f" || exit 1
done
```

## Licensing

All contributions to NetBee OS, `netbeed`, Hive, and `netbee-external/` are licensed under **`AGPL-3.0-only`**. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE) for details.

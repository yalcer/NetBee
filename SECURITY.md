# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.4.x` | Yes (active maintenance) |
| `< 0.4.0` | No — please upgrade to the latest `0.4.x` release |

## Reporting a Vulnerability

Please **do not** open public GitHub Issues for undisclosed security vulnerabilities.

Instead, report security vulnerabilities privately via [**GitHub Security Advisories**](https://github.com/yalcer/NetBee/security/advisories/new) on this repository. Include:
- Affected component (`netbeed`, Hive Web UI, `nftables` ruleset, OS init script, or RAUC OTA).
- NetBee OS version and minimal reproduction steps.
- Potential impact and any suggested remediation.

We aim to acknowledge reports within 72 hours and coordinate a fix and advisory before public disclosure.

## Appliance Threat Model & Security Assumptions

NetBee OS is engineered as a dedicated, single-administrator home firewall/router appliance for Raspberry Pi 5:

1. **Network Perimeter**:
   - WAN `input` and `forward` chains enforce default-drop (`nftables`) for both IPv4 and IPv6.
   - IPv6 is disabled and locked down at both the kernel (`sysctl`) and firewall (`05-ipv6-gate.nft`) layers unless explicitly opted in.
   - `netbeed` (`:443` / `:80`) enforces an application-layer `lanOnlyGuard` in addition to `nftables` WAN drops, CSRF token + `Origin`/`Sec-Fetch-Site` verification, `Cache-Control: no-store`, and a server-side `MustChangePassword` mutation gate until initial setup completes.
2. **SSH & Internal Services**:
   - Dropbear SSH (`:22`) is **disabled by default** on fresh boots and factory resets; when enabled from Hive, it binds strictly to the LAN IPv4 address (never WAN) and runs server-only (`dropbear` client omitted).
   - `netbee-dnsd` and `netbee-dhcpd` expose their internal control APIs exclusively over root-only (`0600`) Unix Domain Sockets (`/run/netbee-dnsd.sock`, `/run/netbee-dhcpd.sock`) with zero TCP management ports.
3. **TLS Trust Model**:
   - Because public CAs cannot issue certificates for private LAN IPs (`192.168.10.1`), NetBee OS generates a unique per-device ECDSA P-256 Local Root CA on first boot (`ca.key` remains `0600` on the device; only the public `ca.crt` can be downloaded and trusted by LAN clients).
4. **Physical Access Assumption**:
   - Physical access to the Raspberry Pi 5 microSD card or 3-pin UART debug header (`ttyAMA10`) is treated as administrative physical access. Placing an empty `FACTORY_RESET` file on the FAT32 `AUTOBOOT` partition intentionally triggers a headless factory reset because the Raspberry Pi 5 lacks a dedicated physical reset pinhole.
5. **OTA Update Verification**:
   - RAUC A/B `.raucb` bundles are verified cryptographically against `/etc/rauc/keyring.pem` (public certificate only; signing private keys are never committed or shipped in images).

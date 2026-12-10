# `netbeed` REST & SSE API Reference

`netbeed` is the lightweight, single-binary Go management daemon for **NetBee OS**.
It listens on `:443` (HTTPS, with `:80` → HTTPS redirect) and serves any static frontend placed in `/usr/share/netbee/web/` (with SPA fallback to `index.html`).

In QEMU (`make qemu`), the API is forwarded to `https://127.0.0.1:8443`.
For local frontend dev servers (e.g. Vite on `http://localhost:5173`), add your explicit origin URL to `cors_origins` in `/etc/netbee/netbeed.json` (wildcard `*` is intentionally disallowed on credentialed endpoints).

---

## Authentication

All `/api/v1/*` endpoints (except `/api/v1/health` and `/api/v1/auth/login`) require either:
- Session cookie `netbee_session` (set automatically on login) **plus required** `X-CSRF-Token` header on all `POST`/`PUT`/`PATCH`/`DELETE` requests, **or**
- `Authorization: Bearer <token>` header.

Default credentials on first boot: **`admin` / `netbee`** (`must_change_password: true`).

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/health` | Public liveness check |
| `POST` | `/api/v1/auth/login` | `{"username":"admin","password":"..."}` → returns `token`, `csrf_token`, `must_change_password` |
| `POST` | `/api/v1/auth/logout` | Invalidate session & clear cookie |
| `GET` | `/api/v1/auth/me` | Current session info |
| `POST` | `/api/v1/auth/password` | `{"current_password":"...","new_password":"...","sync_root_ssh":true}` |

---

## System, OS Users, RPi 5 Hardware Telemetry, Sysctl, TLS, Rollback, Logs & Backup

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/system/overview` | OS release, board model, hostname, uptime, load, CPU cores/MHz/governor/temp, PWM fan RPM, cooling state, undervoltage alarm, RAM, conntrack count/max, `rootfs_expanded`, disks (`/`, `/var/log`, `/boot`), services, pending commit |
| `GET` | `/api/v1/system/stream` | **SSE stream** (2s interval): live `cpu_pct`, `cpu_freq_mhz`, RAM, temp, `fan_rpm`, `undervoltage`, `conntrack_count`, per-interface `rx_bps` / `tx_bps` |
| `GET` | `/api/v1/system/services` | Status, PID, boot autostart, description & supported `actions` of all 19 OS services (`netbeed`, `adguardhome`, `nftables`, `nft-offload`, `sqm`, `packet-steering`, `dropbear`, `chronyd`, `dhcpcd`, `pppd`, `radvd`, `vnstatd`, `watchdog`, `triggerhappy`, `crond`, `syslogd`, `klogd`, `udevd`, `local`) |
| `POST` | `/api/v1/system/services/{name}/{action}` | `action`: `start`, `stop`, `restart`, `reload`, `enable`, `disable` (`netbeed` `stop`/`disable` is blocked to prevent lockout) |
| `GET` / `PUT` | `/api/v1/system/rclocal` | Read or syntax-validated (`sh -n`) update of `/etc/rc.local` startup script (with optional `run_now`) |
| `GET` / `PUT` | `/api/v1/system/watchdog` | Read/configure background WAN connectivity watchdog (`targets`, `interval_sec`, `fail_threshold`, `action`) |
| `POST` | `/api/v1/system/watchdog/probe` | Trigger on-demand WAN reachability probe |
| `GET` | `/api/v1/system/users` | List pre-created OS accounts (`root` administrator + locked `iperf`/`chrony`/`dhcpcd` service users), groups & SSH key counts |
| `PUT` | `/api/v1/system/users/{username}/password` | Update OS console/SSH password (`{"password":"..."}`) for `root` |
| `PUT` | `/api/v1/system/hostname` | `{"hostname":"netbee"}` (updates `/etc/hostname`, kernel hostname & `/etc/hosts`) |
| `GET` | `/api/v1/system/timezones` | Installed tzdata zones on device + `current` timezone |
| `PUT` | `/api/v1/system/timezone` | `{"timezone":"Europe/Istanbul"}` |
| `GET` / `PUT` | `/api/v1/system/sysctl` | Read/update kernel router tuning (`conntrack_max`, `tcp_syncookies`, `rp_filter`, `icmp_echo_ignore_broadcasts`, `ipv4_forwarding`, `ipv6_forwarding`) |
| `GET` / `PUT` / `DELETE` | `/api/v1/system/tls` | Inspect HTTPS X.509 cert, upload custom PEM `{"cert_pem":"...","key_pem":"...","reload":true}`, or delete custom cert to revert to self-signed |
| `POST` | `/api/v1/system/reboot` | Reboot device |
| `POST` | `/api/v1/system/poweroff` | Clean shutdown |
| `GET` | `/api/v1/system/pending-commit` | Check active 60s rollback timer after WAN/LAN/Firewall edits |
| `POST` | `/api/v1/system/confirm` | Confirm risky changes and cancel auto-rollback |
| `POST` | `/api/v1/system/rollback` | Immediately revert pending changes |
| `GET` / `POST` | `/api/v1/system/backup` | Download plaintext `.tar.gz` or AES-256-GCM passphrase-encrypted `.nbak` archive of persistent configs |
| `GET` | `/api/v1/system/backup/files` | List whitelisted configuration files included in backups |
| `POST` | `/api/v1/system/restore` | Upload `.tar.gz` or `.nbak` archive (verified against symlinks/zip-bombs; pass `X-Backup-Passphrase` for `.nbak`) |
| `POST` | `/api/v1/system/factory-reset` | Restore router defaults (`{"confirm":"RESET","reboot":true}`) |
| `GET` | `/api/v1/system/ota/status` | RAUC A/B slot status, booted/primary/pending-tryboot slot, keyring presence & active install job |
| `GET` | `/api/v1/system/ota/progress` | Live RAUC bundle install state, percentage & log tail |
| `POST` | `/api/v1/system/ota/inspect` | Upload `.raucb` bundle to verify signature and inspect manifest metadata |
| `POST` | `/api/v1/system/ota/install` | Install `.raucb` OTA update into inactive A/B slot via raw upload or `{"url":"https://..."}` |
| `POST` | `/api/v1/system/ota/mark-good` | Confirm active A/B slot as good (commits `tryboot` permanently to `autoboot.txt`) |
| `POST` | `/api/v1/system/ota/rollback` | Stage standby A/B slot for `tryboot` rollback |
| `POST` | `/api/v1/system/ota/reboot` | Reboot into newly staged `tryboot` slot (or standard reboot if no update pending) |
| `GET` | `/api/v1/logs/system?lines=200&filter=` | Filtered `/var/log/messages` |
| `GET` | `/api/v1/logs/kernel?lines=200` | Kernel `dmesg` ring buffer |
| `POST` | `/api/v1/logs/rotate` | Trigger immediate `logrotate -f /etc/logrotate.conf` |
| `POST` | `/api/v1/logs/clear` | Truncate `/var/log/messages` safely in-place |

---

## Network (Interfaces, Ethtool, Persisted Static Routes, Neighbors, LAN & WAN)

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/network/interfaces` | `ip -j -s addr show` enriched with `driver`, `role`, `custom_label`, and `ethtool` speed/duplex/link |
| `POST` | `/api/v1/network/interfaces/{iface}/state` | Bring non-LAN interface `up` or `down` (`{"up":true\|false}`, active-LAN lockout protected) |
| `PUT` | `/api/v1/network/interfaces/{iface}/label` | Persist custom human-readable interface label (`{"label":"..."}`) |
| `GET` / `PUT` | `/api/v1/network/ethtool/{iface}` | Read/configure NIC link speed, duplex, autoneg, Wake-on-LAN (`wol`: `d`/`g`) & hardware offloads (`rx`, `tx`, `sg`, `tso`, `gso`, `gro`, `rxvlan`, `txvlan`) — persisted across reboots (60s rollback guard on manual LAN speed/duplex) |
| `GET` | `/api/v1/network/routes` | Live IPv4 & IPv6 routing tables (`ip -j route`) + persisted `static_routes` |
| `POST` | `/api/v1/network/routes` | Apply & persist static route: `{"destination":"10.20.0.0/24","gateway":"192.168.10.2","device":"eth0","metric":100}` |
| `DELETE` | `/api/v1/network/routes` (`/{id}`) | Delete static route by `{id}` or `{"destination":"10.20.0.0/24"}` |
| `GET` | `/api/v1/network/neighbors` | ARP / IPv6 NDP neighbor table (`ip -j neigh`) |
| `GET` | `/api/v1/network/wan` | Current WAN config & `pppd_running` status |
| `PUT` | `/api/v1/network/wan` | Dynamic physical NIC (`interface`), orthogonal `vlan_enabled` + `vlan_id`, `dhcp` / `static` (`static_ip`, `static_netmask`, `static_gateway`) / `pppoe` / `ont_vlan`, `peerdns` + `dns_servers`, `mac_clone`, `pin_mac`, `mtu` (`576..1508`), `ipv6_pd` + **60s rollback guard** |
| `POST` | `/api/v1/network/wan/reconnect` | Reconnect PPPoE, reload Static WAN, or renew DHCP |
| `GET` | `/api/v1/network/lan` | Current LAN interface/IP/netmask/MTU/MAC-pin |
| `PUT` | `/api/v1/network/lan` | Dynamic LAN `interface`, `ip`, `netmask`, `mtu` (`576..9000`), `pin_mac` — syncs `AdGuardHome.yaml`, Dropbear, `nftables.vars`, `hosts` & applies live with **60s rollback guard** |
| `POST` | `/api/v1/network/swap` | Atomically exchange or reassign LAN & WAN physical ports (`{}` or `{"lan":...,"wan":...}`) under **60s rollback guard** |
| `POST` | `/api/v1/network/devices/pause` | Instantly pause/resume internet access or apply bedtime schedule for a LAN device MAC |

---

## Firewall (`nftables`), Port Forwarding (DNAT), Raw `.nft`, Offload & Conntrack

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/firewall/ruleset` | Live `nft -j list ruleset` JSON |
| `GET` | `/api/v1/firewall/config` | Toggles (`transparent_dns`, `expose_wireguard`, `flow_offload`), custom rules & port forwards |
| `PUT` | `/api/v1/firewall/config` | Replace full firewall config (dry-run validated via `nft -c` + **60s rollback guard**) |
| `PATCH` | `/api/v1/firewall/toggles` | Partial toggle update (`transparent_dns`, `expose_wireguard`, `wireguard_port`, `flow_offload`) |
| `POST` | `/api/v1/firewall/rules` | Add custom filter rule (`input`/`forward`, `tcp`/`udp`/`icmp`/`icmpv6`/`any`, `accept`/`drop`/`reject`) |
| `PUT` | `/api/v1/firewall/rules/{id}` | Update/enable/disable existing custom rule |
| `DELETE` | `/api/v1/firewall/rules/{id}` | Delete custom rule |
| `POST` | `/api/v1/firewall/port-forwards` | Add DNAT port forward (`protocol`: `tcp`/`udp`/`both`, `ext_port`, `int_ip`, `int_port` — `0` for 1:1 range) |
| `PUT` | `/api/v1/firewall/port-forwards/{id}` | Update/enable/disable existing port forward |
| `DELETE` | `/api/v1/firewall/port-forwards/{id}` | Delete port forward |
| `GET` / `PUT` | `/api/v1/firewall/raw` | Read/edit `/etc/nftables.d/00-custom.nft` (validated via `nft -c` + **60s rollback guard**) |
| `PUT` | `/api/v1/firewall/offload` | `{"enabled":true}` toggle `nftables` software flow offload |
| `POST` | `/api/v1/firewall/reload` | Reload `/etc/nftables.conf` |
| `GET` | `/api/v1/firewall/conntrack` | Parsed active NAT/conntrack sessions + `kernel_count` / `conntrack_max` |
| `DELETE` | `/api/v1/firewall/conntrack` | Flush conntrack table |

---

## DNS & DHCP (`AdGuardHome` Integration)

The image is pinned to AdGuardHome v1.0.0 (SHA-256 checksum verified against the official release). AdGuardHome's native web UI is restricted strictly to `127.0.0.1:3000` (`skuid == 0` isolated) and managed exclusively through Hive.

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/dns/status` | AdGuardHome general status |
| `GET` / `PUT` | `/api/v1/dns/config` | Read/update upstream and fallback DNS, bootstrap resolvers, upstream mode/timeout/file, blocking response, cache enable/size/TTL, DNSSEC, IPv6 answers, EDNS Client Subnet, rate-limit subnet/whitelist, and private PTR/client-resolution settings |
| `POST` | `/api/v1/dns/upstreams/test` | Test proposed `upstream_dns`, `bootstrap_dns`, `fallback_dns`, and optional `private_upstream` (local PTR resolvers) |
| `GET` / `PUT` | `/api/v1/dns/encryption` | Read/configure DoH/DoT/DoQ/DNSCrypt ports, DNSCrypt config path, plain DNS/HTTP3/HTTPS behavior, certificate paths or base64 PEM chain/key; private keys are redacted from all TLS responses |
| `POST` | `/api/v1/dns/encryption/validate` | Validate proposed encryption settings without applying them |
| `GET` / `PUT` | `/api/v1/dns/access` | Read/update allowed clients, disallowed clients, and blocked hosts |
| `GET` | `/api/v1/dns/stats` | Query statistics & top clients/blocked domains; supports AGH `recent` interval in milliseconds |
| `GET` / `PUT` | `/api/v1/dns/stats/config` | Read/update statistics enabled, retention interval in milliseconds, `ignored` domains, and `ignored_enabled` |
| `POST` | `/api/v1/dns/stats/reset` | Reset AdGuardHome DNS statistics counters |
| `GET` | `/api/v1/dns/querylog` | Search/paginate query log using AGH `limit`, `offset`, `older_than`, `search`, and repeated `reason` query parameters (no removed `response_status` parameter) |
| `GET` / `PUT` | `/api/v1/dns/querylog/config` | Read/update query-log retention in milliseconds, ignored domains and enablement, anonymization, and query-log enabled state |
| `POST` | `/api/v1/dns/querylog/clear` | Clear in-memory AdGuardHome DNS query log |
| `GET` / `PUT` | `/api/v1/dns/safesearch` | Read/update global SafeSearch enforcement settings |
| `GET` / `POST` / `PUT` | `/api/v1/dns/safebrowsing` | Read/toggle SafeBrowsing malware/phishing protection |
| `GET` / `POST` / `PUT` | `/api/v1/dns/parental` | Read/toggle global Parental Control filtering |
| `GET` / `POST` / `PUT` / `DELETE` | `/api/v1/dns/filters` | List, add, enable/disable/rename, or remove blocklist/allowlist URLs |
| `POST` | `/api/v1/dns/filters/refresh` | Force refresh blocklists immediately |
| `POST` | `/api/v1/dns/filtering/config` | Toggle AdGuardHome filtering engine & refresh interval (`{"enabled":true,"interval":24}`) |
| `GET` | `/api/v1/dns/filtering/check-host?name=example.com` | Test a DNS name against filters; optional `client` and `qtype` parameters |
| `PUT` | `/api/v1/dns/rules` | Update custom user filtering rules (`{"rules":["||ads.example.com^"]}`) |
| `GET` / `PUT` | `/api/v1/dns/blocked-services` (`/all`) | View/update one-click blocked services (`{"ids":["youtube"],"schedule":{"time_zone":"Local"}}`) |
| `POST` | `/api/v1/dns/cache/clear` | Clear DNS cache |
| `POST` | `/api/v1/dns/protection` | Enable/disable DNS protection; `{"enabled":false,"duration":3600000}` pauses for one hour (`duration` is milliseconds) |
| `GET` / `POST` / `PUT` / `DELETE` | `/api/v1/dns/rewrites` | Local DNS rewrite rules |
| `GET` / `PUT` | `/api/v1/dns/rewrites/settings` | Read/update global rewrite settings |
| `GET` / `POST` / `PUT` / `DELETE` | `/api/v1/dns/clients` | Persistent profiles and discovered clients; editable v1.0.0 fields include SafeSearch, blocked-service schedules, ignored query-log/statistics, upstream caching, tags, and client upstreams |
| `GET` | `/api/v1/dns/mobileconfig/{doh\|dot}?host=&client_id=` | Download an Apple DoH or DoT configuration profile; requests remain protected by NetBee authentication and preserve AGH’s attachment filename |
| `POST` | `/api/v1/dns/clients/search` | Exact lookup by IP/CIDR, MAC, or ClientID (`{"clients":[{"id":"192.168.10.20"}]}`) |
| `GET` | `/api/v1/dhcp/status` | Active & static DHCP leases |
| `GET` | `/api/v1/dhcp/interfaces` | Eligible DHCP interfaces and assigned addresses |
| `POST` | `/api/v1/dhcp/find-active` | Find competing DHCP servers on an interface (`{"interface":"eth0"}`) |
| `PUT` | `/api/v1/dhcp/config` | Update the single-LAN DHCPv4 pool/gateway/lease/options and optional DHCPv6 range/lease duration |
| `GET` / `PUT` | `/api/v1/dhcp/options` | Read/update custom DHCPv4 options persisted into `AdGuardHome.yaml` |
| `POST` / `PUT` / `DELETE` | `/api/v1/dhcp/leases/static` | Add, update, or remove static MAC → IP reservation |
| `POST` | `/api/v1/dhcp/reset` | Reset AGH DHCP configuration (destructive; may disable DHCP) |
| `POST` | `/api/v1/dhcp/leases/reset` | Clear DHCP lease state |
| `ANY` | `/api/v1/adguard/{path...}` | Authenticated compatibility proxy for documented AGH feature APIs only. Install, login/profile, UI configuration, and self-update endpoints are intentionally not exposed. |

AGH’s first-run install/configuration endpoints are omitted because NetBee provisions AGH as an embedded service; AGH login/profile and web-UI binding remain owned by NetBee, whose native AGH UI is disabled. The AGH self-update endpoint is omitted because the appliance uses an immutable Buildroot image and package upgrades must ship through NetBee firmware builds. Mobile DoH/DoT profiles remain exposed as authenticated downloads.

Upstream AdGuardHome requests use per-endpoint timeouts: `20s` by default and `120s` for long-running operations (`filtering/refresh`, `filtering/add_url`, `filtering/set_url`, `test_upstream_dns`, `tls/configure`, `tls/validate`, `dhcp/find_active_dhcp`). Proxy failures map to `504` on timeout, `503` when `127.0.0.1:3000` refuses connections, and `502` for other transport errors.

---

## WireGuard VPN, SQM/CAKE QoS & vnStat Traffic

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/vpn/wireguard` | Server config, active state & live peer handshake/RX/TX (`wg show wg0 dump`) |
| `PUT` | `/api/v1/vpn/wireguard` | Enable/disable `wg0`, set `address`, `listen_port`, `endpoint`, `dns` (auto-generates server keys & syncs firewall port) |
| `POST` | `/api/v1/vpn/wireguard/peers` | Add peer (`name`, `allowed_ips`, optional `public_key`, `use_psk`); returns ready-to-import `client_config` |
| `PATCH` | `/api/v1/vpn/wireguard/peers/{id}` | Enable/disable, rename, or update `allowed_ips` of an existing peer |
| `DELETE` | `/api/v1/vpn/wireguard/peers/{id}` | Remove peer |
| `GET` / `PUT` | `/api/v1/vpn/wireguard-client` | Read/configure outbound WireGuard VPN Client (`wg1`), per-device Split Tunneling, and Kill Switch |
| `POST` | `/api/v1/vpn/wireguard-client/import` | Parse and validate an uploaded provider `.conf` file for `wg1` |
| `GET` / `PUT` | `/api/v1/qos/sqm` | Read/update `/etc/netbee/sqm.conf` (`enabled`, `wan_interface`, `download_kbit`, `upload_kbit`, `overhead`) & apply CAKE |
| `GET` | `/api/v1/traffic/vnstat?iface=` | Native `vnstat --json` historical traffic stats |
| `POST` | `/api/v1/traffic/vnstat/interface` | `{"interface":"eth1","action":"add\|remove"}` |
| `GET` | `/api/v1/traffic/live` | Instant `/sys/class/net/*/statistics` counters |

---

## NTP, IPv6, SSH, Scheduled Tasks (`crond`) & Diagnostics

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` / `PUT` | `/api/v1/services/ntp` | Chrony tracking/sources & IPv4/IPv6 server list + `serve_lan` toggle |
| `GET` / `PUT` | `/api/v1/services/ipv6` | Toggle `radvd` LAN SLAAC & `dhcpcd` IPv6-PD |
| `GET` / `PUT` | `/api/v1/services/ssh` | Dropbear `password_auth` (`-s`), `allow_root_login` (`-w`), `idle_timeout` (`-I`), and `root` `authorized_keys` |
| `POST` / `DELETE` | `/api/v1/services/ssh/keys` (`/{index}`) | Add/remove SSH public keys for `root` (`{"user":"root","public_key":"..."}`) |
| `GET` / `PUT` | `/api/v1/services/ddns` | Read/configure native Dynamic DNS (`duckdns`, `cloudflare`, `noip`, `custom`) |
| `POST` | `/api/v1/services/ddns/update` | Force an immediate Dynamic DNS IP sync |
| `GET` | `/api/v1/services/cron` | List scheduled jobs, `crond_running` status, built-in `system_jobs` & whitelisted `supported_actions` |
| `POST` | `/api/v1/services/cron` | Create scheduled task (`schedule`: 5-field cron, `action`: `reboot` \| `wan_reconnect` \| `firewall_reload` \| `sqm_start` \| `sqm_stop` \| `logs_rotate` \| `conntrack_flush` \| `service_restart`) |
| `PUT` / `DELETE` | `/api/v1/services/cron/{id}` | Update/enable/disable or remove scheduled task |
| `POST` | `/api/v1/diag/ping` | `{"host":"1.1.1.1","count":4}` |
| `POST` | `/api/v1/diag/mtr` | `{"host":"1.1.1.1","cycles":5}` → native `mtr -j` JSON |
| `POST` | `/api/v1/diag/iperf3` | Client benchmark: `{"host":"...","port":5201,"duration":5,"reverse":false}` → native `iperf3 -J` JSON |
| `GET` / `POST` / `DELETE` | `/api/v1/diag/iperf3/server` | Inspect, start (`{"port":5201,"duration_seconds":300}` — auto-opens LAN/WG firewall & auto-stops after TTL), or stop temporary local `iperf3 -s` benchmark server |
| `POST` | `/api/v1/diag/dns` | `{"host":"example.com","server":"127.0.0.1"}` |
| `POST` | `/api/v1/diag/capture` | Safe bounded `tcpdump`: `{"interface":"eth0","count":20,"proto":"tcp","port":443}` |
| `POST` | `/api/v1/diag/wol` | Send Wake-on-LAN magic packet (`{"mac":"AA:BB:CC:DD:EE:FF"}`) |
| `POST` | `/api/v1/diag/rdns` | Batch reverse-DNS PTR lookup for LAN/flow IP addresses |

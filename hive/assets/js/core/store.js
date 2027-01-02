/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2027 Y.A.C. (yalcer)
   Project: NetBeeRF (https://github.com/yalcer/NetBee)

   Hive — Live Router State Store & Structural Staged-Diff Engine
   Tracks committedState (live netbeed state) vs workingState (staged UI edits)
   and computes exact diffs for the Uncommitted Changes dock.
   ========================================================================== */
(function (window) {
  'use strict';

  var Hive = (window.Hive = window.Hive || {});
  // Firewall address/port aliases are UI-side authoring shortcuts stored per browser
  // and expanded into concrete IPs/ports before submitting rules to netbeed.
  var ALIAS_STORAGE_KEY = 'hive.aliases.v2';

  function tr(k, params, fb) {
    return Hive.i18n ? Hive.i18n.t(k, params, fb) : (typeof params === 'string' ? params : (fb || k));
  }

  function tn(k, count, params, fbOne, fbOther) {
    if (Hive.i18n) return Hive.i18n.tn(k, count, params, fbOne, fbOther);
    var tpl = Number(count || 0) === 1 ? (fbOne || fbOther || k) : (fbOther || fbOne || k);
    return String(tpl).replace(/\{count\}/g, String(Number(count || 0)));
  }

  function deepClone(obj) {
    if (obj === undefined || obj === null) return obj;
    return JSON.parse(JSON.stringify(obj));
  }

  function pick(obj, keys) {
    var out = {};
    for (var i = 0; i < keys.length; i++) {
      out[keys[i]] = obj ? obj[keys[i]] : undefined;
    }
    return out;
  }

  function equalKeys(a, b, keys) {
    return JSON.stringify(pick(a, keys)) === JSON.stringify(pick(b, keys));
  }

  function loadStoredAliases() {
    try {
      var raw = window.localStorage.getItem(ALIAS_STORAGE_KEY);
      if (raw) {
        var parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object') return parsed;
      }
    } catch (err) {
      // Ignore
    }
    return {
      RFC1918_PRIVATE: {
        type: 'network',
        description: 'Private IPv4 address spaces',
        members: ['192.168.10.0/24', '10.0.0.0/8', '172.16.0.0/12']
      },
      WEB_PORTS: {
        type: 'port',
        description: 'HTTP & HTTPS ports',
        members: ['80', '443']
      }
    };
  }

  function saveStoredAliases(aliases) {
    try {
      window.localStorage.setItem(ALIAS_STORAGE_KEY, JSON.stringify(aliases || {}));
    } catch (err) {
      // Ignore
    }
  }

  function computeDiffs(base, next, timestampCache) {
    var diffs = [];
    var now = Hive.format ? Hive.format.clockNow() : '';

    function push(key, module, action, summary, detail) {
      if (!timestampCache[key]) timestampCache[key] = now;
      diffs.push({
        id: key,
        module: module,
        action: action,
        summary: summary,
        detail: detail || '',
        timestamp: timestampCache[key]
      });
    }

    function diffCollection(opts) {
      var baseMap = {};
      var nextMap = {};
      (opts.baseList || []).forEach(function (item) { baseMap[item.id] = item; });
      (opts.nextList || []).forEach(function (item) { nextMap[item.id] = item; });

      (opts.nextList || []).forEach(function (item) {
        var prev = baseMap[item.id];
        if (!prev) {
          push(opts.prefix + ':add:' + item.id, opts.module, 'ADD', opts.onAddSummary(item), opts.onDetail(item));
        } else if (!equalKeys(prev, item, opts.keys)) {
          var nonEnableKeys = opts.keys.filter(function (k) { return k !== 'enabled'; });
          var onlyToggle = opts.keys.indexOf('enabled') !== -1 && prev.enabled !== item.enabled && equalKeys(prev, item, nonEnableKeys);
          var summary = onlyToggle && opts.onToggleSummary
            ? opts.onToggleSummary(item)
            : opts.onEditSummary(item, prev);
          push(opts.prefix + ':edit:' + item.id, opts.module, 'EDIT', summary, opts.onDetail(item));
        }
      });

      (opts.baseList || []).forEach(function (item) {
        if (!nextMap[item.id]) {
          push(opts.prefix + ':del:' + item.id, opts.module, 'DELETE', opts.onDelSummary(item), opts.onDetail(item));
        }
      });

      if (opts.checkOrder) {
        var baseShared = (opts.baseList || []).filter(function (x) { return Boolean(nextMap[x.id]); }).map(function (x) { return x.id; });
        var nextShared = (opts.nextList || []).filter(function (x) { return Boolean(baseMap[x.id]); }).map(function (x) { return x.id; });
        if (JSON.stringify(baseShared) !== JSON.stringify(nextShared)) {
          push(
            opts.prefix + ':reorder',
            opts.module,
            'REORDER',
            opts.orderSummary || tr('store.reordered_priority', 'Reordered evaluation priority'),
            opts.orderDetail || tr('store.reordered_detail', 'Rule order differs from committed state')
          );
        }
      }
    }

    // 1. LAN & WAN & IPv6 Configuration
    if (!equalKeys(base.lanConfig, next.lanConfig, ['interface', 'ip', 'netmask', 'mtu', 'pinMac'])) {
      push(
        'net:lan',
        tr('store.mod_interfaces', 'Interfaces'),
        'EDIT',
        tr('store.diff_lan_summary', { iface: next.lanConfig.interface }, 'Updated LAN ({iface}) settings'),
        tr('store.diff_lan_detail', { ip: next.lanConfig.ip, netmask: next.lanConfig.netmask, mtu: next.lanConfig.mtu || 1500 }, '{ip} / {netmask} · MTU {mtu}')
      );
    }

    if (!equalKeys(base.wanConfig, next.wanConfig, [
      'mode', 'interface', 'vlanEnabled', 'vlanId',
      'staticIp', 'staticNetmask', 'staticGateway',
      'pppoeUser', 'pppoePassword', 'peerDns', 'dnsServers',
      'macClone', 'pinMac', 'mtu'
    ])) {
      var wanVlanActive = Boolean(next.wanConfig.vlanEnabled || next.wanConfig.mode === 'ont_vlan');
      push(
        'net:wan',
        tr('store.mod_interfaces', 'Interfaces'),
        'EDIT',
        tr('store.diff_wan_summary', { iface: next.wanConfig.interface, mode: next.wanConfig.mode.toUpperCase() }, 'Updated WAN ({iface}) to {mode}'),
        wanVlanActive
          ? tr('store.diff_wan_detail_vlan', { mtu: next.wanConfig.mtu, vlan: next.wanConfig.vlanId }, 'MTU {mtu} · VLAN {vlan}')
          : tr('store.diff_wan_detail', { mtu: next.wanConfig.mtu }, 'MTU {mtu}')
      );
    }

    if (!equalKeys(base.ipv6Config, next.ipv6Config, ['radvdEnabled', 'ipv6Pd'])) {
      push(
        'net:ipv6',
        tr('store.mod_interfaces', 'Interfaces'),
        'EDIT',
        tr('store.diff_ipv6_summary', 'Updated IPv6 SLAAC / Prefix Delegation'),
        tr('store.diff_ipv6_detail', {
          slaac: next.ipv6Config.radvdEnabled ? tr('common.on', 'On') : tr('common.off', 'Off'),
          pd: next.ipv6Config.ipv6Pd ? tr('common.on', 'On') : tr('common.off', 'Off')
        }, 'SLAAC (radvd): {slaac} · DHCPv6-PD: {pd}')
      );
    }

    // 2. Firewall Global Toggles & Rules
    if (!equalKeys(base.firewallConfig, next.firewallConfig, ['transparentDns', 'exposeWireguard', 'wireguardPort', 'flowOffload', 'blockWanPing'])) {
      push(
        'fw:toggles',
        tr('store.mod_firewall', 'Firewall'),
        'EDIT',
        tr('store.diff_fw_toggles_summary', 'Updated global firewall offload & service toggles'),
        tr('store.diff_fw_toggles_detail', {
          offload: next.firewallConfig.flowOffload ? tr('common.on', 'On') : tr('common.off', 'Off'),
          dns: next.firewallConfig.transparentDns ? tr('common.on', 'On') : tr('common.off', 'Off'),
          stealth: next.firewallConfig.blockWanPing ? tr('common.on', 'On') : tr('common.off', 'Off'),
          wg: next.firewallConfig.exposeWireguard ? tr('store.state_open', 'Open') : tr('store.state_closed', 'Closed')
        }, 'Flow Offload: {offload} · Transparent DNS: {dns} · Stealth WAN: {stealth} · WG WAN: {wg}')
      );
    }

    diffCollection({
      prefix: 'fw',
      module: tr('store.mod_firewall', 'Firewall'),
      baseList: base.firewallRules,
      nextList: next.firewallRules,
      keys: [
        'chain', 'inIface', 'outIface', 'action', 'protocol',
        'srcMac', 'source', 'srcPort', 'destination', 'port',
        'icmpType', 'setDscp', 'weekdays', 'startTime', 'stopTime',
        'log', 'enabled', 'description', '_aliasRev'
      ],
      checkOrder: true,
      orderSummary: tr('store.diff_fw_reorder_summary', 'Reordered firewall rule priority'),
      orderDetail: tr('store.diff_fw_reorder_detail', 'Updated top-to-bottom nftables rule evaluation sequence'),
      onAddSummary: function (r) { return tr('store.diff_fw_add', { action: r.action.toUpperCase(), chain: (r.chain || 'input').toUpperCase() }, 'Added {action} rule on {chain}'); },
      onToggleSummary: function (r) {
        return r.enabled
          ? tr('store.diff_fw_enable', { id: r.id }, 'Enabled firewall rule {id}')
          : tr('store.diff_fw_disable', { id: r.id }, 'Disabled firewall rule {id}');
      },
      onEditSummary: function (r) { return tr('store.diff_fw_edit', { id: r.id }, 'Modified firewall rule {id}'); },
      onDelSummary: function (r) { return tr('store.diff_fw_del', { id: r.id }, 'Deleted firewall rule {id}'); },
      onDetail: function (r) { return r.protocol + ' ' + r.source + ' -> ' + r.destination + ':' + (r.port || tr('store.any', 'any')); }
    });

    // 3. Static Routes
    diffCollection({
      prefix: 'rt',
      module: tr('store.mod_routing', 'Routing'),
      baseList: base.staticRoutes,
      nextList: next.staticRoutes,
      keys: ['destination', 'gateway', 'iface', 'metric', 'enabled', 'description'],
      onAddSummary: function (r) { return tr('store.diff_rt_add', { dst: r.destination }, 'Added static route {dst}'); },
      onToggleSummary: function (r) {
        return r.enabled
          ? tr('store.diff_rt_enable', { dst: r.destination }, 'Enabled static route {dst}')
          : tr('store.diff_rt_disable', { dst: r.destination }, 'Disabled static route {dst}');
      },
      onEditSummary: function (r) { return tr('store.diff_rt_edit', { dst: r.destination }, 'Updated static route {dst}'); },
      onDelSummary: function (r) { return tr('store.diff_rt_del', { dst: r.destination }, 'Removed static route {dst}'); },
      onDetail: function (r) {
        return tr('store.diff_rt_detail', {
          gw: r.gateway || tr('store.direct', 'direct'),
          iface: r.iface || tr('store.auto_lower', 'auto'),
          metric: r.metric || 0
        }, 'via {gw} dev {iface} metric {metric}');
      }
    });

    // 4. DHCP Scope & Static Reservations
    diffCollection({
      prefix: 'dhcp-sc',
      module: tr('store.mod_dhcp', 'DHCP'),
      baseList: base.dhcp.scopes,
      nextList: next.dhcp.scopes,
      keys: ['rangeStart', 'rangeEnd', 'leaseHours', 'enabled'],
      onAddSummary: function (s) { return tr('store.diff_dhcp_sc_add', { iface: s.iface }, 'Added DHCP scope {iface}'); },
      onToggleSummary: function (s) {
        return s.enabled
          ? tr('store.diff_dhcp_sc_enable', { iface: s.iface }, 'Enabled DHCP server on {iface}')
          : tr('store.diff_dhcp_sc_disable', { iface: s.iface }, 'Disabled DHCP server on {iface}');
      },
      onEditSummary: function (s) { return tr('store.diff_dhcp_sc_edit', { iface: s.iface }, 'Updated DHCP pool on {iface}'); },
      onDelSummary: function (s) { return tr('store.diff_dhcp_sc_del', { iface: s.iface }, 'Removed DHCP scope {iface}'); },
      onDetail: function (s) { return tr('store.diff_dhcp_sc_detail', { start: s.rangeStart, end: s.rangeEnd, hours: s.leaseHours }, '{start} – {end} · {hours}h'); }
    });

    diffCollection({
      prefix: 'dhcp-res',
      module: tr('store.mod_dhcp', 'DHCP'),
      baseList: base.dhcp.reservations,
      nextList: next.dhcp.reservations,
      keys: ['hostname', 'ip', 'mac'],
      onAddSummary: function (r) { return tr('store.diff_dhcp_res_add', { host: r.hostname }, 'Added static DHCP lease {host}'); },
      onEditSummary: function (r) { return tr('store.diff_dhcp_res_edit', { host: r.hostname }, 'Updated static DHCP lease {host}'); },
      onDelSummary: function (r) { return tr('store.diff_dhcp_res_del', { host: r.hostname }, 'Deleted static DHCP lease {host}'); },
      onDetail: function (r) { return r.mac + ' -> ' + r.ip; }
    });

    if (JSON.stringify((base.dhcp && base.dhcp.v6) || {}) !== JSON.stringify((next.dhcp && next.dhcp.v6) || {})) {
      push(
        'dhcp:v6',
        tr('store.mod_dhcp', 'DHCP'),
        'EDIT',
        tr('store.diff_dhcp_v6_summary', 'Updated DHCPv6 range settings'),
        (next.dhcp.v6 && next.dhcp.v6.rangeStart) || tr('store.diff_dhcp_v6_disabled', 'DHCPv6 disabled')
      );
    }

    if (JSON.stringify((base.dhcp && base.dhcp.options) || []) !== JSON.stringify((next.dhcp && next.dhcp.options) || [])) {
      push(
        'dhcp:options',
        tr('store.mod_dhcp', 'DHCP'),
        'EDIT',
        tr('store.diff_dhcp_opts_summary', 'Updated custom DHCPv4 options'),
        tn('store.diff_dhcp_opts_detail', ((next.dhcp && next.dhcp.options) || []).length, null, '{count} custom option', '{count} custom options')
      );
    }

    // 5. DNS Resolver Settings & Rewrites
    if (!equalKeys(base.dns, next.dns, [
      'resolvers', 'fallbackDns', 'upstreamMode', 'bootstrapDns',
      'blockingMode', 'blockingIpv4', 'blockingIpv6', 'ratelimit',
      'ratelimitSubnetLenIpv4', 'ratelimitSubnetLenIpv6', 'ratelimitWhitelist', 'blockedResponseTtl',
      'cacheOptimistic', 'cacheEnabled', 'cacheTtlMin', 'cacheTtlMax',
      'ednsCsEnabled', 'ednsCsUseCustom', 'ednsCsCustomIp', 'disableIpv6',
      'dnssecEnabled', 'cacheSize', 'usePrivatePtrResolvers', 'resolveClients',
      'localPtrUpstreams', 'upstreamTimeout', 'upstreamDnsFile'
    ])) {
      push(
        'dns:settings',
        tr('store.mod_dns', 'DNS'),
        'EDIT',
        tr('store.diff_dns_settings_summary', 'Updated NetBee upstream DNS settings'),
        tr('store.diff_dns_settings_detail', {
          mode: next.dns.upstreamMode || 'load_balance',
          upstreams: next.dns.resolvers.join(', ')
        }, 'Mode: {mode} · Upstreams: {upstreams}')
      );
    }

    diffCollection({
      prefix: 'dns-ov',
      module: tr('store.mod_dns', 'DNS'),
      baseList: base.dns.overrides,
      nextList: next.dns.overrides,
      keys: ['hostname', 'value'],
      onAddSummary: function (o) { return tr('store.diff_dns_ov_add', { host: o.hostname }, 'Added DNS rewrite {host}'); },
      onEditSummary: function (o) { return tr('store.diff_dns_ov_edit', { host: o.hostname }, 'Updated DNS rewrite {host}'); },
      onDelSummary: function (o) { return tr('store.diff_dns_ov_del', { host: o.hostname }, 'Removed DNS rewrite {host}'); },
      onDetail: function (o) { return o.hostname + ' -> ' + o.value; }
    });

    // 6. NAT Port Forwards
    diffCollection({
      prefix: 'nat-pf',
      module: tr('store.mod_nat', 'NAT'),
      baseList: base.nat.portForwards,
      nextList: next.nat.portForwards,
      keys: ['protocol', 'extPort', 'targetIp', 'targetPort', 'sourceCidr', 'natLoopback', 'enabled', 'description'],
      onAddSummary: function (r) { return tr('store.diff_nat_pf_add', { proto: r.protocol, port: r.extPort }, 'Added Port Forward {proto}/{port}'); },
      onToggleSummary: function (r) {
        return r.enabled
          ? tr('store.diff_nat_pf_enable', { proto: r.protocol, port: r.extPort }, 'Enabled Port Forward {proto}/{port}')
          : tr('store.diff_nat_pf_disable', { proto: r.protocol, port: r.extPort }, 'Disabled Port Forward {proto}/{port}');
      },
      onEditSummary: function (r) { return tr('store.diff_nat_pf_edit', { proto: r.protocol, port: r.extPort }, 'Updated Port Forward {proto}/{port}'); },
      onDelSummary: function (r) { return tr('store.diff_nat_pf_del', { proto: r.protocol, port: r.extPort }, 'Deleted Port Forward {proto}/{port}'); },
      onDetail: function (r) {
        return 'WAN:' + r.extPort + ' -> ' + r.targetIp + ':' + (r.targetPort || r.extPort) +
          (r.natLoopback ? (' · ' + tr('store.diff_nat_loopback', 'Loopback')) : '') +
          (r.sourceCidr ? (' ' + tr('store.diff_nat_from', { cidr: r.sourceCidr }, '(from {cidr})')) : '');
      }
    });

    // 7. WireGuard Server & Peer Edits
    if (!equalKeys(base.vpn.wireguard, next.vpn.wireguard, ['enabled', 'tunnelSubnet', 'listenPort', 'endpointHost', 'dns'])) {
      push(
        'wg:server',
        tr('store.mod_vpn', 'VPN'),
        'EDIT',
        tr('store.diff_wg_server_summary', 'Updated WireGuard server (wg0) settings'),
        tr('store.diff_wg_server_detail', {
          state: next.vpn.wireguard.enabled ? tr('common.enabled', 'Enabled') : tr('common.disabled', 'Disabled'),
          subnet: next.vpn.wireguard.tunnelSubnet,
          port: next.vpn.wireguard.listenPort
        }, '{state} · {subnet} · UDP/{port}')
      );
    }

    diffCollection({
      prefix: 'wg-peer',
      module: tr('store.mod_vpn', 'VPN'),
      baseList: base.vpn.wireguard.peers,
      nextList: next.vpn.wireguard.peers,
      keys: ['name', 'allowedIps', 'enabled'],
      onAddSummary: function (p) { return tr('store.diff_wg_peer_add', { name: p.name }, 'Added WireGuard peer {name}'); },
      onToggleSummary: function (p) {
        return p.enabled
          ? tr('store.diff_wg_peer_enable', { name: p.name }, 'Enabled WireGuard peer {name}')
          : tr('store.diff_wg_peer_disable', { name: p.name }, 'Disabled WireGuard peer {name}');
      },
      onEditSummary: function (p) { return tr('store.diff_wg_peer_edit', { name: p.name }, 'Updated WireGuard peer {name}'); },
      onDelSummary: function (p) { return tr('store.diff_wg_peer_del', { name: p.name }, 'Removed WireGuard peer {name}'); },
      onDetail: function (p) { return tr('store.diff_wg_peer_detail', { ips: p.allowedIps }, 'AllowedIPs: {ips}'); }
    });

    // 8. SQM CAKE QoS
    if (base.sqm && next.sqm) {
      var sqmKeys = [
        'enabled', 'iface', 'downloadKbps', 'uploadKbps', 'overheadBytes',
        'diffserv', 'isolation', 'ackFilter', 'ingressEcn', 'washDscp', 'mpu', 'rttMs'
      ];
      if (!equalKeys(base.sqm, next.sqm, sqmKeys)) {
        var nonEnableSqm = sqmKeys.filter(function (k) { return k !== 'enabled'; });
        var onlySqmToggle = base.sqm.enabled !== next.sqm.enabled && equalKeys(base.sqm, next.sqm, nonEnableSqm);
        push(
          'sqm:config',
          tr('store.mod_sqm', 'SQM'),
          'EDIT',
          onlySqmToggle
            ? (next.sqm.enabled
              ? tr('store.diff_sqm_enable', { iface: next.sqm.iface }, 'Enabled SQM CAKE QoS on {iface}')
              : tr('store.diff_sqm_disable', { iface: next.sqm.iface }, 'Disabled SQM CAKE QoS on {iface}'))
            : tr('store.diff_sqm_edit', { iface: next.sqm.iface }, 'Updated SQM CAKE QoS on {iface}'),
          tr('store.diff_sqm_detail', {
            down: next.sqm.downloadKbps,
            up: next.sqm.uploadKbps,
            diffserv: next.sqm.diffserv || 'diffserv4',
            overhead: next.sqm.overheadBytes
          }, '↓{down} / ↑{up} kbit/s · {diffserv} · +{overhead}B')
        );
      }
    }

    // 9. Ad/Tracker Block
    if (base.adblock && next.adblock) {
      if (!equalKeys(base.adblock, next.adblock, ['enabled', 'protectionPauseDuration', 'blockedServices', 'safeBrowsing', 'parental', 'safeSearch'])) {
        push(
          'adblock:policy',
          tr('store.mod_adblock', 'AdBlock'),
          'EDIT',
          tr('store.diff_ab_policy_summary', 'Updated Ad/Tracker Block, Family Safety & app blocks'),
          tr('store.diff_ab_policy_detail', {
            protection: next.adblock.enabled ? tr('common.on', 'On') : tr('common.off', 'Off'),
            sb: next.adblock.safeBrowsing ? tr('common.on', 'On') : tr('common.off', 'Off'),
            parental: next.adblock.parental ? tr('common.on', 'On') : tr('common.off', 'Off'),
            ss: (next.adblock.safeSearch && next.adblock.safeSearch.enabled) ? tr('common.on', 'On') : tr('common.off', 'Off')
          }, 'Protection: {protection} · SafeBrowsing: {sb} · Parental: {parental} · SafeSearch: {ss}')
        );
      }
      if (base.adblock.filteringEnabled !== next.adblock.filteringEnabled || base.adblock.filteringInterval !== next.adblock.filteringInterval) {
        push(
          'adblock:filtering',
          tr('store.mod_adblock', 'AdBlock'),
          'EDIT',
          tr('store.diff_ab_filtering_summary', 'Updated global DNS filtering settings'),
          tr('store.diff_ab_filtering_detail', {
            filtering: next.adblock.filteringEnabled ? tr('common.on', 'On') : tr('common.off', 'Off'),
            hours: next.adblock.filteringInterval
          }, 'Filtering: {filtering} · Filter update interval: {hours}h')
        );
      }
      if (!sameJson(base.adblock.blockedServicesSchedule || {}, next.adblock.blockedServicesSchedule || {})) {
        push(
          'adblock:service-schedule',
          tr('store.mod_adblock', 'AdBlock'),
          'EDIT',
          tr('store.diff_ab_schedule_summary', 'Updated blocked-service schedule'),
          tr('store.diff_ab_schedule_detail', 'Updated service blocking time schedule')
        );
      }

      diffCollection({
        prefix: 'ab-cli',
        module: tr('store.mod_adblock', 'AdBlock'),
        baseList: base.adblock.clients || [],
        nextList: next.adblock.clients || [],
        keys: [
          'name', 'ids', 'useGlobalSettings', 'filteringEnabled',
          'safebrowsingEnabled', 'parentalEnabled', 'safesearchEnabled',
          'useGlobalBlockedServices', 'blockedServices', 'blockedServicesSchedule',
          'upstreams', 'tags', 'safeSearch', 'ignoreQueryLog', 'ignoreStatistics',
          'upstreamsCacheEnabled', 'upstreamsCacheSize'
        ],
        onAddSummary: function (c) { return tr('store.diff_ab_cli_add', { name: c.name }, 'Added DNS client policy {name}'); },
        onEditSummary: function (c) { return tr('store.diff_ab_cli_edit', { name: c.name }, 'Updated DNS client policy {name}'); },
        onDelSummary: function (c) { return tr('store.diff_ab_cli_del', { name: c.name }, 'Deleted DNS client policy {name}'); },
        onDetail: function (c) { return (c.ids || []).join(', '); }
      });

      diffCollection({
        prefix: 'ab-feed',
        module: tr('store.mod_adblock', 'AdBlock'),
        baseList: base.adblock.feeds,
        nextList: next.adblock.feeds,
        keys: ['name', 'url', 'enabled', 'whitelist'],
        onAddSummary: function (f) { return tr('store.diff_ab_feed_add', { name: f.name }, 'Added blocklist feed {name}'); },
        onToggleSummary: function (f) {
          return f.enabled
            ? tr('store.diff_ab_feed_enable', { name: f.name }, 'Enabled blocklist {name}')
            : tr('store.diff_ab_feed_disable', { name: f.name }, 'Disabled blocklist {name}');
        },
        onEditSummary: function (f) { return tr('store.diff_ab_feed_edit', { name: f.name }, 'Updated blocklist {name}'); },
        onDelSummary: function (f) { return tr('store.diff_ab_feed_del', { name: f.name }, 'Removed blocklist {name}'); },
        onDetail: function (f) { return f.url; }
      });

      diffCollection({
        prefix: 'ab-blk',
        module: tr('store.mod_adblock', 'AdBlock'),
        baseList: base.adblock.customBlocked,
        nextList: next.adblock.customBlocked,
        keys: ['domain', 'rawRule'],
        onAddSummary: function (r) { return tr('store.diff_ab_blk_add', { domain: r.domain }, 'Blocked domain {domain}'); },
        onEditSummary: function (r) { return tr('store.diff_ab_blk_edit', { domain: r.domain }, 'Updated blocked domain {domain}'); },
        onDelSummary: function (r) { return tr('store.diff_ab_blk_del', { domain: r.domain }, 'Removed custom block {domain}'); },
        onDetail: function () { return tr('store.diff_ab_blk_detail', 'Custom DNS rule'); }
      });

      if (!sameJson(base.adblock.passthroughRules || [], next.adblock.passthroughRules || [])) {
        push(
          'adblock:advanced-rules',
          tr('store.mod_adblock', 'AdBlock'),
          'EDIT',
          tr('store.diff_ab_adv_summary', 'Updated advanced DNS filtering rules'),
          tn('store.diff_ab_adv_detail', (next.adblock.passthroughRules || []).length, null, '{count} advanced rule', '{count} advanced rules')
        );
      }

      diffCollection({
        prefix: 'ab-alw',
        module: tr('store.mod_adblock', 'AdBlock'),
        baseList: base.adblock.allowlist,
        nextList: next.adblock.allowlist,
        keys: ['domain', 'rawRule'],
        onAddSummary: function (r) { return tr('store.diff_ab_alw_add', { domain: r.domain }, 'Allowlisted domain {domain}'); },
        onEditSummary: function (r) { return tr('store.diff_ab_alw_edit', { domain: r.domain }, 'Updated allowlist {domain}'); },
        onDelSummary: function (r) { return tr('store.diff_ab_alw_del', { domain: r.domain }, 'Removed allowlist entry {domain}'); },
        onDetail: function () { return tr('store.diff_ab_alw_detail', 'DNS exception rule'); }
      });
    }

    // 10. General Hostname, Timezone & Chrony NTP
    if (base.general && next.general) {
      var hostChanged = base.system && next.system && base.system.hostname !== next.system.hostname;
      var genChanged = !equalKeys(base.general, next.general, ['timezone', 'ntpServers', 'ntpServeLan']);
      if (hostChanged || genChanged) {
        push(
          'sys:general',
          tr('store.mod_settings', 'Settings'),
          'EDIT',
          tr('store.diff_general_summary', 'Updated hostname, timezone, or Chrony NTP settings'),
          tr('store.diff_general_detail', {
            host: next.system ? next.system.hostname : 'netbee',
            tz: next.general.timezone
          }, '{host} · TZ {tz}')
        );
      }
    }

    // 11. SSH Dropbear Policy
    if (base.access && next.access && base.access.ssh && next.access.ssh) {
      if (!equalKeys(base.access.ssh, next.access.ssh, ['passwordAuth', 'allowRootLogin', 'idleTimeout'])) {
        push(
          'access:ssh',
          tr('store.mod_access', 'Access'),
          'EDIT',
          tr('store.diff_ssh_summary', 'Updated Dropbear SSH security policy'),
          tr('store.diff_ssh_detail', {
            pwAuth: next.access.ssh.passwordAuth ? tr('common.on', 'On') : tr('common.off', 'Off'),
            rootLogin: next.access.ssh.allowRootLogin ? tr('store.state_allowed', 'Allowed') : tr('store.state_disabled_w', 'Disabled (-w)'),
            idle: next.access.ssh.idleTimeout
          }, 'Password Auth: {pwAuth} · Root Login: {rootLogin} · Idle: {idle}s')
        );
      }
    }

    var activeKeys = {};
    diffs.forEach(function (d) { activeKeys[d.id] = true; });
    Object.keys(timestampCache).forEach(function (k) {
      if (!activeKeys[k]) delete timestampCache[k];
    });

    return diffs;
  }

  function createInitialState() {
    return {
      schemaVersion: 2,
      system: {
        hostname: 'netbee',
        fqdn: 'netbee.lan',
        model: 'Raspberry Pi 5',
        firmware: 'NetBeeRF',
        kernel: 'Linux aarch64',
        arch: 'aarch64',
        board: 'rpi5',
        uptimeSeconds: 0,
        cpuPercent: 0,
        cpuCores: 4,
        cpuFreqMhz: null,
        cpuGovernor: '',
        cpuTempC: null,
        fanRpm: null,
        coolingState: null,
        undervoltage: false,
        powerWatts: null,
        ext5v: null,
        rootfsExpanded: true,
        memUsedGb: 0,
        memTotalGb: 4,
        memUsedMb: 0,
        memTotalMb: 4096,
        loadAvg: [0, 0, 0],
        statesActive: 0,
        statesMax: 131072,
        disks: [],
        gateways: [],
        throughput: {
          '15m': (function () {
            var pts = [];
            var nowMs = Date.now();
            for (var i = 29; i >= 0; i--) {
              var d = new Date(nowMs - i * 2000);
              pts.push({ label: d.toTimeString().slice(0, 8), rx: 0, tx: 0 });
            }
            return pts;
          })(),
          '1h': [{ label: 'Now', rx: 0, tx: 0 }],
          '24h': [{ label: 'Now', rx: 0, tx: 0 }]
        },
        events: []
      },
      lanConfig: {
        interface: 'eth0',
        ip: '192.168.10.1',
        netmask: '255.255.255.0',
        mtu: 1500,
        pinMac: ''
      },
      wanConfig: {
        mode: 'dhcp',
        interface: 'eth1',
        vlanEnabled: false,
        vlanId: 35,
        staticIp: '',
        staticNetmask: '255.255.255.0',
        staticGateway: '',
        pppoeUser: '',
        pppoePassword: '',
        peerDns: true,
        dnsServers: [],
        macClone: '',
        pinMac: '',
        mtu: 1500,
        ipv6Pd: false,
        pppdRunning: false
      },
      ipv6Config: {
        radvdEnabled: false,
        radvdRunning: false,
        ipv6Pd: false
      },
      interfaces: [
        {
          id: 'if-eth0',
          device: 'eth0',
          type: 'physical',
          role: 'lan',
          removable: false,
          label: 'LAN Interface',
          zone: 'lan',
          mode: 'Static',
          ipv4: '192.168.10.1/24',
          netmask: '255.255.255.0',
          ipv6: '—',
          gateway: '—',
          mac: '—',
          mtu: 1500,
          speed: '1000Mb/s',
          duplex: 'Full',
          linkDetected: true,
          adminUp: true,
          enabled: true,
          status: 'up',
          rxMbps: 0,
          txMbps: 0,
          rxTotalGb: 0,
          txTotalGb: 0
        },
        {
          id: 'if-eth1',
          device: 'eth1',
          type: 'physical',
          role: 'wan',
          removable: false,
          label: 'WAN Interface',
          zone: 'wan',
          mode: 'DHCP',
          ipv4: '—',
          ipv6: '—',
          gateway: '—',
          mac: '—',
          mtu: 1500,
          vlanId: 35,
          speed: '1000Mb/s',
          duplex: 'Full',
          linkDetected: false,
          adminUp: true,
          enabled: true,
          status: 'down',
          rxMbps: 0,
          txMbps: 0,
          rxTotalGb: 0,
          txTotalGb: 0
        }
      ],
      staticRoutes: [],
      connectedRoutes: [],
      neighbors: [],
      firewallConfig: {
        transparentDns: false,
        exposeWireguard: false,
        wireguardPort: 51820,
        flowOffload: true,
        blockWanPing: false,
        offloadActive: false
      },
      firewallRules: [],
      aliases: {},
      zonePolicies: {
        wan: 'drop',
        lan: 'allow',
        vpn: 'allow'
      },
      nat: {
        wanIface: 'eth1',
        portForwards: []
      },
      dhcp: {
        scopes: [
          {
            id: 'scope-lan',
            iface: 'eth0',
            zone: 'lan',
            subnet: '192.168.10.0/24',
            gatewayIp: '192.168.10.1',
            subnetMask: '255.255.255.0',
            rangeStart: '192.168.10.100',
            rangeEnd: '192.168.10.200',
            poolSize: 101,
            leaseHours: 24,
            dnsServer: '192.168.10.1',
            enabled: true
          }
        ],
        leases: [],
        reservations: [],
        options: [],
        v6: { rangeStart: '', leaseHours: 24 }
      },
      dns: {
        resolvers: ['1.1.1.1', '9.9.9.9'],
        fallbackDns: [],
        upstreamMode: 'load_balance',
        bootstrapDns: ['1.1.1.1', '9.9.9.9'],
        blockingMode: 'default',
        blockingIpv4: '',
        blockingIpv6: '',
        ratelimit: 0,
        ratelimitSubnetLenIpv4: 24,
        ratelimitSubnetLenIpv6: 56,
        ratelimitWhitelist: [],
        blockedResponseTtl: 0,
        cacheOptimistic: true,
        cacheEnabled: true,
        cacheTtlMin: 0,
        cacheTtlMax: 0,
        ednsCsEnabled: false,
        ednsCsUseCustom: false,
        ednsCsCustomIp: '',
        disableIpv6: false,
        dotEnabled: false,
        dnssecEnabled: false,
        cacheSize: 4194304,
        usePrivatePtrResolvers: false,
        resolveClients: true,
        localPtrUpstreams: [],
        upstreamTimeout: 10,
        upstreamDnsFile: '',
        defaultLocalPtrUpstreams: [],
        rewritesEnabled: true,
        encryption: {},
        access: { allowed_clients: [], disallowed_clients: [], blocked_hosts: [] },
        overrides: []
      },
      sqm: {
        enabled: false,
        iface: 'eth1',
        downloadKbps: 95000,
        uploadKbps: 19000,
        qdisc: 'cake',
        script: 'netbee-sqm (sch_cake + ifb0)',
        linkLayer: 'ethernet',
        overheadBytes: 44,
        diffserv: 'diffserv4',
        isolation: 'dual_host',
        ackFilter: false,
        ingressEcn: true,
        washDscp: true,
        mpu: 0,
        rttMs: 50,
        statusOutput: ''
      },
      vpn: {
        wireguard: {
          enabled: false,
          active: false,
          iface: 'wg0',
          listenPort: 51820,
          tunnelSubnet: '10.66.66.1/24',
          publicKey: '',
          endpointHost: '',
          dns: '192.168.10.1',
          peers: []
        }
      },
      adblock: {
        enabled: true,
        protectionPauseDuration: 0,
        filteringEnabled: true,
        filteringInterval: 24,
        running: true,
        queryLogConfig: { enabled: true, interval: 7776000000, anonymize_client_ip: false, ignored: [], ignored_enabled: false },
        statsConfig: { enabled: true, interval: 86400000, ignored: [], ignored_enabled: false },
        forceDns: false,
        queriesToday: 0,
        blockedToday: 0,
        blockedPercent: 0,
        statistics: {},
        avgLatencyMs: 0,
        feeds: [],
        customBlocked: [],
        allowlist: [],
        passthroughRules: [],
        blockedServices: [],
        blockedServicesSchedule: { time_zone: 'Local' },
        availableServices: [],
        safeBrowsing: false,
        parental: false,
        safeSearch: {
          enabled: false,
          google: true,
          youtube: true,
          bing: true,
          duckduckgo: true,
          yandex: true,
          pixabay: true,
          ecosia: true
        },
        clients: [],
        autoClients: [],
        queryLog: []
      },
      general: {
        domain: 'lan',
        timezone: 'UTC',
        availableTimezones: ['UTC', 'America/New_York', 'Europe/London', 'Europe/Berlin', 'Asia/Tokyo'],
        ntpServers: ['0.pool.ntp.org', '1.pool.ntp.org'],
        ntpServeLan: true,
        ntpTracking: '',
        ntpSources: ''
      },
      daemons: [],
      rcLocal: '#!/bin/sh\nexit 0\n',
      watchdog: {
        config: {
          enabled: false,
          targets: ['1.1.1.1', '8.8.8.8'],
          intervalSec: 30,
          failThreshold: 6,
          action: 'wan_reconnect',
          rebootAfterChecks: 20
        },
        status: {
          running: false,
          online: true,
          lastCheckAt: '',
          lastOkAt: '',
          lastTarget: '',
          lastRttMs: 0,
          consecutiveFailures: 0,
          recoveriesCount: 0,
          lastAction: ''
        }
      },
      cron: {
        crondRunning: true,
        systemJobs: [],
        jobs: [],
        supportedActions: []
      },
      sysctl: {
        conntrackMax: 131072,
        conntrackCount: 0,
        tcpSyncookies: true,
        rpFilter: 1,
        icmpEchoIgnoreBroadcasts: true,
        ipv4Forwarding: true,
        ipv6Forwarding: true,
        packetSteering: 'enabled'
      },
      access: {
        osUsers: [],
        ssh: {
          passwordAuth: true,
          allowRootLogin: true,
          idleTimeout: 600,
          usersKeys: { root: [], netbee: [] },
          sshKeys: []
        },
        tls: {
          present: true,
          subject: 'CN=netbee.lan,O=NetBeeRF',
          issuer: 'CN=netbee.lan,O=NetBeeRF',
          notBefore: '',
          notAfter: '',
          dnsNames: ['netbee', 'netbee.lan', 'localhost'],
          ipAddresses: ['192.168.10.1'],
          autoSelfSigned: true
        }
      },
      flows: [],
      auditLogs: [],
      kernelLogs: []
    };
  }

  var committedState = createInitialState();
  committedState.aliases = loadStoredAliases();
  var workingState = deepClone(committedState);
  var diffTimestamps = {};
  var stagedChanges = [];

  function recomputeDiffs() {
    stagedChanges = computeDiffs(committedState, workingState, diffTimestamps);
  }

  function emit(reason) {
    var event = new CustomEvent('hive:statechange', {
      detail: {
        reason: reason || 'update',
        pendingCount: stagedChanges.length
      }
    });
    window.dispatchEvent(event);
  }

  function getState() {
    return workingState;
  }

  function getCommittedState() {
    return committedState;
  }

  function getStagedChanges() {
    return deepClone(stagedChanges);
  }

  function getPendingCount() {
    return stagedChanges.length;
  }

  function stageMutation(meta, mutator, options) {
    var next = deepClone(workingState);
    mutator(next);
    workingState = next;
    if (meta && meta.persistAliases) {
      committedState.aliases = deepClone(workingState.aliases);
      saveStoredAliases(workingState.aliases);
    }
    recomputeDiffs();
    emit((options && options.reason) || 'stage');
    return workingState;
  }

  function sameJson(a, b) {
    return JSON.stringify(a) === JSON.stringify(b);
  }

  /**
   * Hydrate committedState from live netbeed API responses.
   * Performs per-slice dirty checks against the previous committedState so
   * untouched slices and runtime interface telemetry always sync cleanly without
   * fabricating phantom diffs or overwriting user-staged edits.
   */
  function hydrateFromBackend(updater, reason) {
    var wasClean = stagedChanges.length === 0;
    var prev = wasClean ? null : deepClone(committedState);
    updater(committedState);
    committedState.aliases = loadStoredAliases();

    if (wasClean) {
      workingState = deepClone(committedState);
      diffTimestamps = {};
      stagedChanges = [];
      emit(reason || 'hydrate');
      return;
    }

    var lanKeys = ['interface', 'ip', 'netmask', 'mtu', 'pinMac'];
    var wanKeys = [
      'mode', 'interface', 'vlanEnabled', 'vlanId',
      'staticIp', 'staticNetmask', 'staticGateway',
      'pppoeUser', 'pppoePassword', 'peerDns', 'dnsServers',
      'macClone', 'pinMac', 'mtu'
    ];
    var lanClean = equalKeys(prev.lanConfig, workingState.lanConfig, lanKeys);
    var wanClean = equalKeys(prev.wanConfig, workingState.wanConfig, wanKeys);

    if (lanClean) {
      workingState.lanConfig = deepClone(committedState.lanConfig);
    }
    if (wanClean) {
      workingState.wanConfig = deepClone(committedState.wanConfig);
    } else {
      workingState.wanConfig.pppdRunning = committedState.wanConfig.pppdRunning;
    }

    if (equalKeys(prev.ipv6Config, workingState.ipv6Config, ['radvdEnabled', 'ipv6Pd'])) {
      workingState.ipv6Config = deepClone(committedState.ipv6Config);
    } else {
      workingState.ipv6Config.radvdRunning = committedState.ipv6Config.radvdRunning;
    }
    workingState.wanConfig.ipv6Pd = Boolean(workingState.ipv6Config.ipv6Pd);

    // Always sync live interface telemetry & link states while preserving staged LAN/WAN previews
    workingState.interfaces = deepClone(committedState.interfaces);
    if (!lanClean) {
      workingState.interfaces.forEach(function (i) {
        if (i.zone === 'lan' && i.device !== workingState.lanConfig.interface) i.zone = 'unassigned';
      });
      var lanItem = workingState.interfaces.find(function (i) { return i.device === workingState.lanConfig.interface; });
      if (lanItem) {
        lanItem.zone = 'lan';
        lanItem.mtu = workingState.lanConfig.mtu || lanItem.mtu;
      }
    }
    if (!wanClean) {
      workingState.interfaces.forEach(function (i) {
        if (i.zone === 'wan' && i.device !== workingState.wanConfig.interface) i.zone = 'unassigned';
      });
      var wanItem = workingState.interfaces.find(function (i) { return i.device === workingState.wanConfig.interface; });
      if (wanItem) {
        wanItem.zone = 'wan';
        wanItem.mtu = workingState.wanConfig.mtu || wanItem.mtu;
      }
    }

    if (equalKeys(prev.firewallConfig, workingState.firewallConfig, ['transparentDns', 'exposeWireguard', 'wireguardPort', 'flowOffload', 'blockWanPing'])) {
      workingState.firewallConfig = deepClone(committedState.firewallConfig);
    } else {
      workingState.firewallConfig.offloadActive = committedState.firewallConfig.offloadActive;
    }
    if (sameJson(prev.firewallRules, workingState.firewallRules)) {
      workingState.firewallRules = deepClone(committedState.firewallRules);
    }
    if (sameJson(prev.staticRoutes, workingState.staticRoutes)) {
      workingState.staticRoutes = deepClone(committedState.staticRoutes);
    }
    if (sameJson(prev.dhcp.scopes, workingState.dhcp.scopes)) {
      workingState.dhcp.scopes = deepClone(committedState.dhcp.scopes);
    }
    if (sameJson(prev.dhcp.reservations, workingState.dhcp.reservations)) {
      workingState.dhcp.reservations = deepClone(committedState.dhcp.reservations);
    }
    if (sameJson(prev.dhcp.options || [], workingState.dhcp.options || [])) {
      workingState.dhcp.options = deepClone(committedState.dhcp.options || []);
    }
    if (sameJson(prev.dhcp.v6 || {}, workingState.dhcp.v6 || {})) {
      workingState.dhcp.v6 = deepClone(committedState.dhcp.v6 || { rangeStart: '', leaseHours: 24 });
    }
    var dnsCleanKeys = [
      'resolvers', 'fallbackDns', 'upstreamMode', 'bootstrapDns',
      'blockingMode', 'blockingIpv4', 'blockingIpv6', 'ratelimit',
      'ratelimitSubnetLenIpv4', 'ratelimitSubnetLenIpv6', 'ratelimitWhitelist', 'blockedResponseTtl',
      'cacheOptimistic', 'cacheEnabled', 'cacheTtlMin', 'cacheTtlMax',
      'ednsCsEnabled', 'ednsCsUseCustom', 'ednsCsCustomIp', 'disableIpv6',
      'dnssecEnabled', 'cacheSize', 'usePrivatePtrResolvers', 'resolveClients',
      'localPtrUpstreams', 'upstreamTimeout', 'upstreamDnsFile'
    ];
    if (equalKeys(prev.dns, workingState.dns, dnsCleanKeys)) {
      dnsCleanKeys.forEach(function (key) {
        workingState.dns[key] = deepClone(committedState.dns[key]);
      });
      workingState.dns.dotEnabled = committedState.dns.dotEnabled;
      workingState.dns.defaultLocalPtrUpstreams = deepClone(committedState.dns.defaultLocalPtrUpstreams || []);
    }
    workingState.dns.rewritesEnabled = committedState.dns.rewritesEnabled;
    workingState.dns.encryption = deepClone(committedState.dns.encryption || {});
    workingState.dns.access = deepClone(committedState.dns.access || { allowed_clients: [], disallowed_clients: [], blocked_hosts: [] });
    if (sameJson(prev.dns.overrides, workingState.dns.overrides)) {
      workingState.dns.overrides = deepClone(committedState.dns.overrides);
    }
    if (sameJson(prev.nat.portForwards, workingState.nat.portForwards)) {
      workingState.nat.portForwards = deepClone(committedState.nat.portForwards);
    }
    workingState.nat.wanIface = workingState.wanConfig.interface || committedState.nat.wanIface;

    var wgKeys = ['enabled', 'tunnelSubnet', 'listenPort', 'endpointHost', 'dns'];
    if (equalKeys(prev.vpn.wireguard, workingState.vpn.wireguard, wgKeys)) {
      wgKeys.forEach(function (k) { workingState.vpn.wireguard[k] = committedState.vpn.wireguard[k]; });
    }
    workingState.vpn.wireguard.active = committedState.vpn.wireguard.active;
    workingState.vpn.wireguard.publicKey = committedState.vpn.wireguard.publicKey;
    if (sameJson(prev.vpn.wireguard.peers, workingState.vpn.wireguard.peers)) {
      workingState.vpn.wireguard.peers = deepClone(committedState.vpn.wireguard.peers);
    } else {
      var prevPeerIds = {};
      (prev.vpn.wireguard.peers || []).forEach(function (p) { prevPeerIds[p.id] = true; });
      (committedState.vpn.wireguard.peers || []).forEach(function (cp) {
        var wp = workingState.vpn.wireguard.peers.find(function (x) { return x.id === cp.id; });
        if (wp) {
          wp.lastHandshake = cp.lastHandshake;
          wp.rxGb = cp.rxGb;
          wp.txGb = cp.txGb;
          wp.endpoint = cp.endpoint;
          if (wp.enabled) wp.status = cp.status;
        } else if (!prevPeerIds[cp.id]) {
          workingState.vpn.wireguard.peers.push(deepClone(cp));
        }
      });
    }

    if (equalKeys(prev.sqm, workingState.sqm, [
      'enabled', 'iface', 'downloadKbps', 'uploadKbps', 'overheadBytes',
      'diffserv', 'isolation', 'ackFilter', 'ingressEcn', 'washDscp', 'mpu', 'rttMs'
    ])) {
      workingState.sqm = deepClone(committedState.sqm);
    } else if (workingState.sqm && committedState.sqm) {
      workingState.sqm.statusOutput = committedState.sqm.statusOutput;
    }

    if (equalKeys(prev.adblock, workingState.adblock, ['enabled', 'protectionPauseDuration', 'blockedServices', 'safeBrowsing', 'parental', 'safeSearch'])) {
      workingState.adblock.enabled = committedState.adblock.enabled;
      workingState.adblock.protectionPauseDuration = committedState.adblock.protectionPauseDuration;
      workingState.adblock.blockedServices = deepClone(committedState.adblock.blockedServices);
      workingState.adblock.safeBrowsing = committedState.adblock.safeBrowsing;
      workingState.adblock.parental = committedState.adblock.parental;
      workingState.adblock.safeSearch = deepClone(committedState.adblock.safeSearch);
    }
    workingState.adblock.forceDns = Boolean(workingState.firewallConfig.transparentDns);
    if (sameJson(prev.adblock.clients || [], workingState.adblock.clients || [])) {
      workingState.adblock.clients = deepClone(committedState.adblock.clients || []);
    }
    workingState.adblock.autoClients = deepClone(committedState.adblock.autoClients || []);
    if (prev.adblock.filteringEnabled === workingState.adblock.filteringEnabled && prev.adblock.filteringInterval === workingState.adblock.filteringInterval) {
      workingState.adblock.filteringEnabled = committedState.adblock.filteringEnabled;
      workingState.adblock.filteringInterval = committedState.adblock.filteringInterval;
    }
    if (sameJson(prev.adblock.blockedServicesSchedule || {}, workingState.adblock.blockedServicesSchedule || {})) {
      workingState.adblock.blockedServicesSchedule = deepClone(committedState.adblock.blockedServicesSchedule || { time_zone: 'Local' });
    }
    workingState.adblock.queryLogConfig = deepClone(committedState.adblock.queryLogConfig || {});
    workingState.adblock.statsConfig = deepClone(committedState.adblock.statsConfig || {});
    if (sameJson(prev.adblock.feeds, workingState.adblock.feeds)) {
      workingState.adblock.feeds = deepClone(committedState.adblock.feeds);
    }
    if (
      sameJson(prev.adblock.customBlocked, workingState.adblock.customBlocked) &&
      sameJson(prev.adblock.allowlist, workingState.adblock.allowlist) &&
      sameJson(prev.adblock.passthroughRules || [], workingState.adblock.passthroughRules || [])
    ) {
      workingState.adblock.customBlocked = deepClone(committedState.adblock.customBlocked);
      workingState.adblock.allowlist = deepClone(committedState.adblock.allowlist);
      workingState.adblock.passthroughRules = deepClone(committedState.adblock.passthroughRules || []);
    }
    workingState.adblock.running = committedState.adblock.running;
    workingState.adblock.availableServices = deepClone(committedState.adblock.availableServices);
    workingState.adblock.queryLog = deepClone(committedState.adblock.queryLog);
    workingState.adblock.statistics = deepClone(committedState.adblock.statistics || {});
    workingState.adblock.queriesToday = committedState.adblock.queriesToday;
    workingState.adblock.blockedToday = committedState.adblock.blockedToday;
    workingState.adblock.blockedPercent = committedState.adblock.blockedPercent;
    workingState.adblock.avgLatencyMs = committedState.adblock.avgLatencyMs;

    var keepHostname = prev.system.hostname !== workingState.system.hostname ? workingState.system.hostname : committedState.system.hostname;
    workingState.system = Object.assign({}, deepClone(committedState.system), {
      hostname: keepHostname,
      fqdn: keepHostname + '.lan'
    });
    if (equalKeys(prev.general, workingState.general, ['timezone', 'ntpServers', 'ntpServeLan'])) {
      workingState.general = deepClone(committedState.general);
    } else {
      workingState.general.availableTimezones = deepClone(committedState.general.availableTimezones);
      workingState.general.ntpTracking = committedState.general.ntpTracking;
      workingState.general.ntpSources = committedState.general.ntpSources;
    }

    if (equalKeys(prev.access.ssh, workingState.access.ssh, ['passwordAuth', 'allowRootLogin', 'idleTimeout'])) {
      workingState.access.ssh.passwordAuth = committedState.access.ssh.passwordAuth;
      workingState.access.ssh.allowRootLogin = committedState.access.ssh.allowRootLogin;
      workingState.access.ssh.idleTimeout = committedState.access.ssh.idleTimeout;
    }
    workingState.daemons = deepClone(committedState.daemons);
    workingState.flows = deepClone(committedState.flows);
    workingState.neighbors = deepClone(committedState.neighbors);
    workingState.connectedRoutes = deepClone(committedState.connectedRoutes);
    workingState.cron = deepClone(committedState.cron);
    workingState.sysctl = deepClone(committedState.sysctl);
    workingState.rcLocal = committedState.rcLocal;
    workingState.watchdog = deepClone(committedState.watchdog);
    workingState.dhcp.leases = deepClone(committedState.dhcp.leases);
    workingState.access.osUsers = deepClone(committedState.access.osUsers);
    workingState.access.tls = deepClone(committedState.access.tls);
    workingState.access.ssh.sshKeys = deepClone(committedState.access.ssh.sshKeys);
    workingState.access.ssh.usersKeys = deepClone(committedState.access.ssh.usersKeys);
    workingState.aliases = deepClone(committedState.aliases);

    recomputeDiffs();
    emit(reason || 'hydrate');
  }

  function commitWorkingAsClean() {
    committedState = deepClone(workingState);
    diffTimestamps = {};
    stagedChanges = [];
    emit('apply');
  }

  function updateTelemetry(mutator) {
    var stagedHost = workingState.system.hostname !== committedState.system.hostname ? workingState.system.hostname : null;
    mutator(workingState.system, workingState);
    mutator(committedState.system, committedState);
    if (stagedHost !== null) {
      workingState.system.hostname = stagedHost;
      workingState.system.fqdn = stagedHost + '.lan';
    }
    emit('telemetry');
  }

  function updateRuntimeState(mutator, reason) {
    mutator(workingState);
    mutator(committedState);
    recomputeDiffs();
    emit(reason || 'runtime');
  }

  function recordAudit(entry) {
    var d = new Date();
    var ts = d.toISOString().replace('T', ' ').slice(0, 19);
    var rec = {
      id: 'evt-' + Date.now(),
      timestamp: ts,
      severity: entry.severity || 'info',
      actor: (Hive.auth && Hive.auth.getSession().username) || 'admin',
      sourceIp: window.location.hostname || '192.168.10.1',
      module: entry.module || 'System',
      summary: entry.summary || '',
      details: entry.details || {}
    };
    [workingState, committedState].forEach(function (st) {
      st.system.events.unshift({
        id: rec.id,
        severity: rec.severity === 'error' ? 'danger' : rec.severity,
        source: String(rec.module || 'system').toLowerCase(),
        message: rec.summary,
        time: Hive.format ? Hive.format.clockNow() : ''
      });
      if (st.system.events.length > 15) st.system.events.length = 15;
    });
    emit('audit');
    return rec;
  }

  function discardStaged() {
    var count = stagedChanges.length;
    workingState = deepClone(committedState);
    diffTimestamps = {};
    stagedChanges = [];
    emit('discard');
    return count;
  }

  // Reasons that only update live runtime/telemetry slices or complete lazy domain
  // hydration. Modules ignore these in state-change listeners so 2s SSE ticks and
  // background polls never trigger recursive re-fetches or clobber staged form edits.
  var RUNTIME_ONLY_REASONS = {
    telemetry: true,
    audit: true,
    runtime: true,
    'flows-tick': true,
    'flows-refresh': true,
    'routing-refresh': true,
    'sqm-status': true,
    'vpn-refresh': true,
    'querylog-refresh': true,
    'querylog-config': true,
    'stats-config': true,
    'stats-refresh': true,
    'dns-encryption': true,
    'dns-access': true,
    'dns-rewrite-settings': true,
    'dhcp-refresh': true,
    'access-refresh': true,
    'syslog-refresh': true,
    'dmesg-refresh': true,
    'kernel-log': true,
    'rdns-refresh': true,
    'watchdog-refresh': true,
    'vnstat-warm': true,
    'firewall-counters': true,
    'service-refresh': true,
    'adblock-pause': true,
    'cmd-adblock-toggle': true,
    'devices-sync': true,
    'devices-summary': true,
    'domain-interfaces': true,
    'domain-dhcp-dns': true,
    'domain-adblock': true,
    'domain-sqm': true,
    'domain-vpn': true,
    'domain-settings': true,
    'domain-access': true,
    'core-refresh': true
  };

  function isRuntimeOnlyReason(reason) {
    return Boolean(reason && RUNTIME_ONLY_REASONS[reason]);
  }

  Hive.store = {
    getState: getState,
    getCommittedState: getCommittedState,
    getStagedChanges: getStagedChanges,
    getPendingCount: getPendingCount,
    isRuntimeOnlyReason: isRuntimeOnlyReason,
    stageMutation: stageMutation,
    hydrateFromBackend: hydrateFromBackend,
    commitWorkingAsClean: commitWorkingAsClean,
    updateTelemetry: updateTelemetry,
    updateRuntimeState: updateRuntimeState,
    recordAudit: recordAudit,
    discardStaged: discardStaged
  };
})(window);

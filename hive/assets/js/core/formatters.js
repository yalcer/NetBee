/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2026 Y.A.C. (yalcer)
   Project: NetBee OS (https://github.com/yalcer/NetBee)

   Hive — Formatters, HTML Escaping & Domain Badge Helpers
   ========================================================================== */
(function (window) {
  'use strict';

  var Hive = (window.Hive = window.Hive || {});

  function escapeHtml(str) {
    return String(str === undefined || str === null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function tr(k, p, fb) {
    return Hive.i18n ? Hive.i18n.t(k, p, fb) : (typeof p === 'string' ? p : (fb || k));
  }

  function formatNumber(n) {
    if (Hive.i18n && typeof Hive.i18n.formatNumber === 'function') {
      return Hive.i18n.formatNumber(Number(n || 0));
    }
    return Number(n || 0).toLocaleString('en-US');
  }

  function formatMbps(mbps) {
    var val = Number(mbps || 0);
    if (val >= 1000) {
      return (val / 1000).toFixed(2) + ' Gbps';
    }
    if (val >= 10) {
      return val.toFixed(1) + ' Mbps';
    }
    if (val > 0 && val < 0.1) {
      var kbps = val * 1000;
      return (kbps >= 10 ? kbps.toFixed(0) : kbps.toFixed(1)) + ' Kbps';
    }
    return val.toFixed(2) + ' Mbps';
  }

  function formatBytes(gb) {
    var val = Number(gb || 0);
    if (val >= 1024) {
      return (val / 1024).toFixed(2) + ' TB';
    }
    return val.toFixed(1) + ' GB';
  }

  function formatUptime(totalSeconds) {
    var s = Math.max(0, Math.floor(Number(totalSeconds || 0)));
    var days = Math.floor(s / 86400);
    var hours = Math.floor((s % 86400) / 3600);
    var mins = Math.floor((s % 3600) / 60);
    return days + 'd ' + hours + 'h ' + mins + 'm';
  }

  function formatClockNow() {
    var d = new Date();
    return d.toTimeString().slice(0, 8);
  }

  function zoneBadgeClass(zone) {
    var map = {
      wan: 'q-net-wan',
      lan: 'q-net-lan',
      vlan: 'q-net-vlan',
      vlan20: 'q-net-vlan',
      vlan30: 'q-net-wireless',
      vpn: 'q-net-vpn',
      unassigned: 'q-net-vlan',
      dmz: 'q-net-firewall',
      wireless: 'q-net-wireless',
      firewall: 'q-net-firewall'
    };
    return map[String(zone || '').toLowerCase()] || 'q-net-lan';
  }

  function zoneLabel(zone) {
    var map = {
      wan: 'WAN',
      lan: 'LAN',
      vlan: 'VLAN',
      vlan20: 'VLAN 20',
      vlan30: 'VLAN 30',
      vpn: 'VPN',
      unassigned: 'SPARE',
      dmz: 'DMZ'
    };
    return map[String(zone || '').toLowerCase()] || String(zone || '').toUpperCase();
  }

  function actionBadgeClass(action) {
    var map = {
      pass: 'q-act-pass',
      block: 'q-act-block',
      reject: 'q-act-reject'
    };
    return map[String(action || '').toLowerCase()] || '';
  }

  function progressSeverityClass(pct) {
    var n = Number(pct || 0);
    if (n >= 90) return 'error';
    if (n >= 75) return 'warning';
    return 'success';
  }

  /**
   * Return a meaningful display label for an interface's IPv4 column when no L3 IPv4
   * address is assigned (e.g., eth1 carrying eth1.35 VLAN trunk, or eth1.35 carrying ppp0).
   */
  function interfaceAddrLabel(iface, allIfaces, wanCfg) {
    if (!iface) return { text: '—', isMeta: true, title: '' };
    var rawV4 = String(iface.ipv4 || '').trim();
    if (rawV4 && rawV4 !== '—' && rawV4 !== '-') {
      return { text: rawV4, isMeta: false, title: rawV4 };
    }
    var dev = String(iface.device || '');
    var list = Array.isArray(allIfaces) ? allIfaces : [];
    var wanMode = String((wanCfg && wanCfg.mode) || '').toLowerCase();
    var hasPpp = wanMode === 'pppoe' || wanMode === 'ont_vlan' || list.some(function (x) {
      return x && String(x.device || '').indexOf('ppp') === 0;
    });
    var pppDev = 'ppp0';
    for (var i = 0; i < list.length; i++) {
      if (list[i] && String(list[i].device || '').indexOf('ppp') === 0) {
        pppDev = list[i].device;
        break;
      }
    }

    // Physical NIC carrying an 802.1Q VLAN subinterface (e.g. eth1 -> eth1.35)
    var childPrefix = dev + '.';
    for (var j = 0; j < list.length; j++) {
      var cand = list[j] && String(list[j].device || '');
      if (cand && cand.indexOf(childPrefix) === 0) {
        var vid = cand.slice(childPrefix.length);
        return {
          text: tr('fmt.vlan_carrier', { vid: vid }, 'VLAN {vid} Carrier'),
          isMeta: true,
          title: tr('fmt.vlan_carrier_title', { dev: cand }, 'Layer-2 physical uplink carrying {dev}')
        };
      }
    }

    // VLAN subinterface or WAN NIC carrying PPPoE session (e.g. eth1.35 -> ppp0)
    var dotIdx = dev.indexOf('.');
    if (dotIdx > 0 && hasPpp) {
      return {
        text: tr('fmt.pppoe_carrier', { dev: pppDev }, 'PPPoE Carrier ({dev})'),
        isMeta: true,
        title: tr('fmt.pppoe_vlan_title', { vid: dev.slice(dotIdx + 1), dev: pppDev }, '802.1Q VLAN {vid} transport for {dev}')
      };
    }
    if (iface.zone === 'wan' && dev.indexOf('ppp') !== 0 && hasPpp) {
      return {
        text: tr('fmt.pppoe_carrier', { dev: pppDev }, 'PPPoE Carrier ({dev})'),
        isMeta: true,
        title: tr('fmt.pppoe_l2_title', { dev: pppDev }, 'Layer-2 WAN transport for {dev}')
      };
    }
    if (iface.status === 'down') {
      return { text: tr('fmt.link_down', 'Link Down'), isMeta: true, title: tr('fmt.no_carrier', 'No carrier signal') };
    }
    if (dotIdx > 0) {
      return { text: tr('fmt.vlan_l2_link', 'VLAN L2 Link'), isMeta: true, title: tr('fmt.no_ipv4_on', { dev: dev }, 'No IPv4 assigned on {dev}') };
    }
    return { text: tr('fmt.l2_only', 'Layer-2 Only'), isMeta: true, title: tr('fmt.no_ipv4', 'No IPv4 address assigned') };
  }

  Hive.format = {
    escapeHtml: escapeHtml,
    number: formatNumber,
    mbps: formatMbps,
    bytesGb: formatBytes,
    uptime: formatUptime,
    clockNow: formatClockNow,
    zoneBadgeClass: zoneBadgeClass,
    zoneLabel: zoneLabel,
    actionBadgeClass: actionBadgeClass,
    progressSeverityClass: progressSeverityClass,
    interfaceAddrLabel: interfaceAddrLabel
  };
})(window);


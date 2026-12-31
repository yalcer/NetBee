/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2026 Y.A.C. (yalcer)
   Project: NetBee OS (https://github.com/yalcer/NetBee)

   Hive — System Overview (#/overview/system)
   Live SSE telemetry, RPi 5 hardware health, vnStat + live WAN throughput.
   ========================================================================== */
(function (window, $) {
  'use strict';

  var Hive = (window.Hive = window.Hive || {});

  function tr(k, params, fb) {
    return Hive.i18n ? Hive.i18n.t(k, params, fb) : (typeof params === 'string' ? params : (fb || k));
  }

  var state = {
    $root: null,
    mountToken: 0,
    rendered: false,
    range: '15m',
    chartHovering: false,
    devicesSummary: null,
    adblockStats: null,
    stateListener: null
  };

  function isGlobalV6(addr) {
    var s = String(addr || '').trim().toLowerCase();
    return Boolean(s && s !== '—' && s.indexOf(':') !== -1 && s.indexOf('fe80:') !== 0 && s.indexOf('::1') !== 0);
  }

  function buildGatewaysHtml(gateways, wanEntry, wanCfg, v6Cfg) {
    var esc = Hive.format.escapeHtml;
    if (!gateways || !gateways.length) {
      return '<div class="q-gateway-item"><div class="q-text-muted" style="font-size:12px;">' + esc(tr('overview.no_wan_gw', 'No WAN gateway detected yet.')) + '</div></div>';
    }
    var primaryGws = gateways.filter(function (g) { return g && g.family !== 'ipv6'; });
    if (!primaryGws.length) primaryGws = gateways.slice(0, 1);
    var wanIp = wanEntry && wanEntry.ipv4 && wanEntry.ipv4 !== '—' ? String(wanEntry.ipv4).split('/')[0] : '—';
    var wanMtu = wanEntry && wanEntry.mtu ? ('MTU ' + wanEntry.mtu) : '';
    var modeLabel = formatWanModeLabel(wanCfg) + (wanMtu ? (' · ' + wanMtu) : '');
    var v6 = v6Cfg || {};
    var wanV6 = (v6.wanIpv6 || (wanEntry && isGlobalV6(wanEntry.ipv6) ? wanEntry.ipv6 : '') || '').split('/')[0];
    var v6Gw = v6.wanGatewayV6 || '';
    var lanV6Prefix = v6.lanPrefixV6 || '';
    var hasV6 = Boolean(v6.detected || wanV6 || v6Gw || lanV6Prefix);
    return primaryGws
      .map(function (gw) {
        var isOnline = gw.status === 'online' || hasV6;
        var badgeCls = isOnline ? 'q-status-success' : 'q-status-warning';
        var dotCls = isOnline ? 'is-success' : 'is-warning';
        var statusText = isOnline ? (hasV6 ? tr('overview.dual_stack', 'Dual-Stack') : tr('common.online', 'Online')) : tr('common.waiting', 'Waiting');
        var friendlyName = String(gw.name || tr('overview.wan_uplink', 'WAN Uplink'))
          .replace(/^WAN_UPLINK\s*\(ONT_VLAN\)$/i, tr('overview.fiber_ont_uplink', 'Fiber ONT Uplink'))
          .replace(/^WAN_UPLINK\s*\(PPPOE\)$/i, tr('overview.pppoe_uplink', 'PPPoE Uplink'))
          .replace(/^WAN_UPLINK\s*\(DHCP\)$/i, tr('overview.ethernet_wan_dhcp', 'Ethernet WAN (DHCP)'))
          .replace(/^WAN_UPLINK\s*\(STATIC\)$/i, tr('overview.static_ipv4_wan', 'Static IPv4 WAN'))
          .replace(/^WAN_UPLINK$/i, tr('overview.primary_wan_uplink', 'Primary WAN Uplink'));
        return (
          '<div class="q-gateway-item">' +
          '  <div>' +
          '    <div class="q-gateway-top">' +
          '      <span class="q-gateway-name"><span class="q-status-dot ' + dotCls + '"></span><span>' + esc(friendlyName) + '</span></span>' +
          '      <span class="ui label ' + badgeCls + '">' + esc(statusText) + '</span>' +
          '    </div>' +
          '    <div class="q-text-muted" style="font-size:12px;margin-top:6px;">' + esc(gw.role || tr('overview.primary_wan', 'Primary WAN')) + ' · ' + esc(tr('common.device_short', 'Dev')) + ' <span class="q-mono">' + esc(gw.iface) + '</span></div>' +
          '  </div>' +
          '  <div class="q-gateway-metrics">' +
          '    <div><span class="q-gateway-metric-label">WAN IPv4</span><span class="q-gateway-metric-val q-mono q-copy-inline">' + esc(wanIp) + (wanIp && wanIp !== '—' ? '<button type="button" class="q-copy-inline-btn" data-q-copy="' + esc(wanIp) + '" data-q-copy-label="WAN IPv4" aria-label="' + esc(tr('common.copy', 'Copy')) + ' WAN IPv4" title="' + esc(tr('common.copy', 'Copy')) + ' WAN IPv4"><i data-lucide="copy" class="q-icon q-icon-xs"></i></button>' : '') + '</span></div>' +
          '    <div><span class="q-gateway-metric-label">' + esc(tr('overview.next_hop', 'Next Hop')) + '</span><span class="q-gateway-metric-val q-mono">' + esc(gw.address || '—') + '</span></div>' +
          (hasV6 ? '    <div><span class="q-gateway-metric-label">WAN IPv6</span><span class="q-gateway-metric-val q-mono q-copy-inline" style="overflow-wrap:anywhere;">' + esc(wanV6 || 'Link-Local / PD') + (wanV6 ? '<button type="button" class="q-copy-inline-btn" data-q-copy="' + esc(wanV6) + '" data-q-copy-label="WAN IPv6" aria-label="' + esc(tr('common.copy', 'Copy')) + ' WAN IPv6" title="' + esc(tr('common.copy', 'Copy')) + ' WAN IPv6"><i data-lucide="copy" class="q-icon q-icon-xs"></i></button>' : '') + '</span></div>' : '') +
          (hasV6 && (lanV6Prefix || v6Gw) ? '    <div><span class="q-gateway-metric-label">' + esc(lanV6Prefix ? tr('overview.lan_v6_prefix', 'LAN IPv6 Prefix') : tr('overview.v6_gateway', 'IPv6 Gateway')) + '</span><span class="q-gateway-metric-val q-mono q-copy-inline" style="overflow-wrap:anywhere;">' + esc(lanV6Prefix || v6Gw) + '<button type="button" class="q-copy-inline-btn" data-q-copy="' + esc(lanV6Prefix || v6Gw) + '" data-q-copy-label="' + esc(lanV6Prefix ? tr('overview.lan_v6_prefix', 'LAN IPv6 Prefix') : tr('overview.v6_gateway', 'IPv6 Gateway')) + '" aria-label="' + esc(tr('common.copy', 'Copy')) + '" title="' + esc(tr('common.copy', 'Copy')) + '"><i data-lucide="copy" class="q-icon q-icon-xs"></i></button></span></div>' : '') +
          '    <div><span class="q-gateway-metric-label">' + esc(tr('common.interface', 'Interface')) + '</span><span class="q-gateway-metric-val q-mono">' + esc(gw.iface || 'eth1') + '</span></div>' +
          '    <div><span class="q-gateway-metric-label">' + esc(tr('overview.link_mode', 'Link Mode')) + '</span><span class="q-gateway-metric-val q-mono">' + esc(modeLabel) + '</span></div>' +
          '  </div>' +
          '</div>'
        );
      })
      .join('');
  }

  function buildHardwareHtml(sys) {
    var esc = Hive.format.escapeHtml;
    var fmt = Hive.format;
    var hasTemp = sys.cpuTempC !== null && sys.cpuTempC !== undefined;
    var tempStr = hasTemp ? Number(sys.cpuTempC).toFixed(1) + ' °C' : 'N/A';
    var tempCls = !hasTemp ? 'q-text-muted' : (sys.cpuTempC >= 80 ? 'q-text-danger' : sys.cpuTempC >= 68 ? 'q-text-warning' : 'q-text-success');
    var fanStr = sys.fanRpm !== null && sys.fanRpm !== undefined ? sys.fanRpm + ' RPM' : tr('overview.fan_passive', 'Passive / Idle');
    var freqStr = (sys.cpuFreqMhz ? sys.cpuFreqMhz + ' MHz' : tr('common.auto', 'Auto')) + (sys.cpuGovernor ? ' (' + sys.cpuGovernor + ')' : '');
    var loadStr = Array.isArray(sys.loadAvg) && sys.loadAvg.length
      ? sys.loadAvg.slice(0, 3).map(function (v) { return Number(v || 0).toFixed(2); }).join(' · ')
      : '0.00 · 0.00 · 0.00';
    var statesActive = Number(sys.statesActive || 0);
    var statesMax = Math.max(1, Number(sys.statesMax || 131072));
    var statesPct = Math.round((statesActive / statesMax) * 100);
    var hasWatts = sys.powerWatts !== null && sys.powerWatts !== undefined && Number.isFinite(Number(sys.powerWatts));
    var wattText = hasWatts ? Number(sys.powerWatts).toFixed(1) + ' W' : '';
    var ext5vText = sys.ext5v !== null && sys.ext5v !== undefined && Number.isFinite(Number(sys.ext5v))
      ? ' <span class="q-text-muted">(' + Number(sys.ext5v).toFixed(2) + ' V)</span>'
      : '';
    var powerHtml;
    if (sys.undervoltage) {
      powerHtml = (wattText ? '<span class="q-mono" style="margin-right:6px;">' + esc(wattText) + '</span>' : '') +
        '<span class="ui label q-status-danger">' + esc(tr('overview.undervoltage_badge', 'Undervoltage!')) + '</span>';
    } else if (hasWatts) {
      powerHtml = '<span class="q-mono">' + esc(wattText) + ext5vText + '</span>';
    } else {
      powerHtml = '<span class="q-mono q-text-muted">N/A</span>';
    }

    var disksHtml = (sys.disks || [])
      .map(function (d) {
        return (
          '<div class="q-kv-row">' +
          '  <span class="q-kv-label">' + esc(tr('overview.mount', 'Mount')) + ' <code class="q-mono">' + esc(d.mount) + '</code></span>' +
          '  <span class="q-kv-value q-mono">' + d.used_mb + ' / ' + d.total_mb + ' MB (' + d.used_pct + '%)</span>' +
          '</div>'
        );
      })
      .join('');

    return (
      '<div class="q-kv-list">' +
      '  <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('overview.hw_board', 'Board')) + '</span><span class="q-kv-value q-mono">' + esc(sys.model || 'Raspberry Pi 5') + '</span></div>' +
      '  <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('overview.hw_thermal', 'SoC Thermal')) + '</span><span class="q-kv-value q-mono ' + tempCls + '">' + esc(tempStr) + '</span></div>' +
      '  <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('overview.hw_cooler', 'Active Cooler')) + '</span><span class="q-kv-value q-mono">' + esc(fanStr) + '</span></div>' +
      '  <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('overview.hw_cpu_clock', 'CPU Clock')) + '</span><span class="q-kv-value q-mono">' + esc(freqStr) + '</span></div>' +
      '  <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('overview.hw_cpu_load', 'CPU Load (1/5/15m)')) + '</span><span class="q-kv-value q-mono">' + esc(loadStr) + '</span></div>' +
      '  <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('overview.hw_sessions', 'Tracked Sessions')) + '</span><span class="q-kv-value q-mono">' + esc(fmt.number(statesActive) + ' / ' + fmt.number(statesMax) + ' (' + statesPct + '%)') + '</span></div>' +
      '  <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('overview.hw_power_draw', 'Power Draw')) + '</span><span class="q-kv-value">' + powerHtml + '</span></div>' +
      disksHtml +
      '</div>'
    );
  }

  function buildIfacesMiniHtml(ifaces, wanCfg) {
    var fmt = Hive.format;
    var esc = fmt.escapeHtml;
    var list = ifaces || [];
    return list
      .slice(0, 6)
      .map(function (iface) {
        var dot = iface.status === 'up' ? 'is-success' : 'is-danger';
        var hasV6 = isGlobalV6(iface.ipv6);
        var addrInfo = iface.ipv4 !== '—'
          ? { text: iface.ipv4, isMeta: false, title: iface.ipv4 }
          : (hasV6 ? { text: iface.ipv6, isMeta: false, title: iface.ipv6 } : fmt.interfaceAddrLabel(iface, list, wanCfg));
        var ipCls = addrInfo.isMeta ? 'q-text-muted' : 'q-text-secondary';
        var ipTitle = (addrInfo.title || addrInfo.text) + (hasV6 && iface.ipv4 !== '—' ? (' · ' + iface.ipv6) : '');
        var v6Tag = hasV6 ? ' <span class="ui mini label q-status-info q-badge-square q-mono" style="margin-left:4px;" title="' + esc(iface.ipv6) + '">v6</span>' : '';
        return (
          '<div class="q-iface-mini-row">' +
          '  <span style="display:inline-flex;align-items:center;gap:8px;"><span class="q-status-dot ' + dot + '"></span><strong class="q-mono">' + esc(iface.device) + '</strong></span>' +
          '  <span><span class="ui label ' + fmt.zoneBadgeClass(iface.zone) + ' q-badge-square q-mono">' + esc(fmt.zoneLabel(iface.zone)) + '</span>' + v6Tag + '</span>' +
          '  <span class="q-mono ' + ipCls + '" style="font-size:12px;overflow:hidden;text-overflow:ellipsis;" title="' + esc(ipTitle) + '">' + esc(addrInfo.text) + '</span>' +
          '  <span class="q-mono q-text-muted" style="font-size:12px;white-space:nowrap;">↓ ' + fmt.mbps(iface.rxMbps) + ' · ↑ ' + fmt.mbps(iface.txMbps) + '</span>' +
          '</div>'
        );
      })
      .join('');
  }

  function buildServicesMiniHtml(daemons, fwCfg, wanCfg, watchdogCfg) {
    var esc = Hive.format.escapeHtml;
    var list = Array.isArray(daemons) ? daemons : [];
    var byName = {};
    list.forEach(function (d) {
      if (d && d.name) byName[String(d.name).toLowerCase()] = d;
    });

    var specs = [
      { keys: ['nftables'], label: tr('overview.svc_firewall', 'Firewall'), activeText: tr('common.active', 'Active'), offText: tr('common.stopped', 'Stopped'), optional: false, route: '#/security/firewall' },
      { keys: ['netbee-dnsd'], label: tr('overview.svc_dns', 'DNS Resolver'), activeText: tr('common.running', 'Running'), offText: tr('common.stopped', 'Stopped'), optional: false, route: '#/network/services' },
      { keys: ['netbee-dhcpd'], label: tr('overview.svc_dhcp', 'LAN DHCP'), activeText: tr('common.running', 'Running'), offText: tr('common.stopped', 'Stopped'), optional: false, route: '#/network/services' },
      { keys: ['chronyd', 'chrony'], label: tr('overview.svc_ntp', 'NTP Sync'), activeText: tr('common.running', 'Running'), offText: tr('common.stopped', 'Stopped'), optional: false, route: '#/system/settings?tab=general' },
      { keys: ['dropbear'], label: tr('overview.svc_ssh', 'SSH Server'), activeText: tr('common.enabled', 'Enabled'), offText: tr('common.disabled', 'Disabled'), optional: true, route: '#/system/access?tab=ssh' },
      { customUp: Boolean(watchdogCfg && watchdogCfg.config && watchdogCfg.config.enabled), label: tr('overview.svc_watchdog', 'Watchdog'), activeText: tr('common.armed', 'Armed'), offText: tr('common.disabled', 'Disabled'), optional: true, route: '#/system/settings?tab=watchdog' }
    ];

    var runningCount = 0;
    var requiredDown = 0;
    var itemsHtml = specs
      .map(function (sp) {
        var isUp = false;
        if (sp.staticMode) {
          isUp = true;
        } else if (sp.customUp !== undefined) {
          isUp = Boolean(sp.customUp);
        } else {
          var found = null;
          (sp.keys || []).forEach(function (k) {
            if (!found && byName[k]) found = byName[k];
          });
          isUp = Boolean(found && found.running);
        }
        if (isUp) {
          runningCount += 1;
        } else if (!sp.optional) {
          requiredDown += 1;
        }
        var dotCls = isUp ? 'is-success' : (sp.optional ? '' : 'is-danger');
        var stateCls = isUp ? 'q-text-success' : (sp.optional ? 'q-text-muted' : 'q-text-danger');
        var stateLabel = isUp ? sp.activeText : sp.offText;
        return (
          '<a href="' + esc(sp.route || '#/system/settings?tab=daemons') + '" class="q-svc-mini-item q-svc-mini-link" title="Open ' + esc(sp.label) + ' settings">' +
          '  <span class="q-svc-mini-name"><span class="q-status-dot ' + dotCls + '"></span><span>' + esc(sp.label) + '</span></span>' +
          '  <span class="q-svc-mini-right"><span class="q-mono ' + stateCls + '" style="font-size:11.5px;">' + esc(stateLabel) + '</span><span class="q-svc-mini-arrow" aria-hidden="true">›</span></span>' +
          '</a>'
        );
      })
      .join('');

    return {
      html: '<div class="q-svc-mini-grid">' + itemsHtml + '</div>',
      runningCount: runningCount,
      totalCount: specs.length,
      requiredDown: requiredDown,
      offloadActive: Boolean(fwCfg && fwCfg.offloadActive)
    };
  }

  function updateProgressBar($bar, pct) {
    var clamped = Math.max(0, Math.min(100, Number(pct || 0)));
    var sev = Hive.format.progressSeverityClass(clamped);
    $bar.removeClass('success warning error').addClass(sev);
    $bar.find('.bar').css('width', clamped + '%');
  }

  function formatWanModeLabel(wanCfg) {
    var mode = String((wanCfg && wanCfg.mode) || 'dhcp').toLowerCase();
    var hasVlan = Boolean(wanCfg && (wanCfg.vlanEnabled || mode === 'ont_vlan'));
    var vlanId = wanCfg && wanCfg.vlanId ? wanCfg.vlanId : 35;
    if (mode === 'pppoe' || mode === 'ont_vlan') {
      return hasVlan ? ('VLAN ' + vlanId + ' · PPPoE') : 'PPPoE';
    }
    if (mode === 'static') {
      return hasVlan ? ('VLAN ' + vlanId + ' · Static') : 'Static IP';
    }
    return hasVlan ? ('VLAN ' + vlanId + ' · DHCP') : 'DHCP';
  }

  function patchAuxiliaryKpis(snapshot) {
    if (!state.$root || !state.rendered) return;
    var fmt = Hive.format;
    var dev = state.devicesSummary;
    if (dev) {
      var online = Number(dev.online || 0);
      var total = Number(dev.total || 0);
      var paused = Number(dev.paused || 0);
      var vpnCount = Number(dev.vpn || 0);
      var esc = Hive.format.escapeHtml;
      state.$root.find('#q-ov-dev-val').html(
        online + ' <span style="font-size:13px;color:var(--q-text-muted);font-weight:500;">' + esc(tr('overview.online_lower', 'online')) + '</span>'
      );
      state.$root.find('#q-ov-dev-sub').text(tr('overview.known_count', { count: total }, '{count} known') + (vpnCount > 0 ? (' · ' + vpnCount + ' VPN') : ''));
      state.$root.find('#q-ov-dev-right').text(paused > 0 ? tr('overview.paused_count', { count: paused }, '{count} paused') : tr('overview.view_all', 'View all →'));
      var devPct = total > 0 ? Math.round((online / total) * 100) : 0;
      state.$root.find('#q-ov-dev-bar').removeClass('warning error').addClass('success').find('.bar').css('width', devPct + '%');
    } else {
      state.$root.find('#q-ov-dev-val').text('—');
      state.$root.find('#q-ov-dev-sub').text(tr('overview.scanning_devices', 'Scanning LAN & VPN...'));
      state.$root.find('#q-ov-dev-right').text(tr('overview.devices_link', 'Devices →'));
    }

    var storeAb = (Hive.store && Hive.store.getState().adblock) || null;
    var ab = state.adblockStats || (storeAb ? {
      queriesToday: Number(storeAb.queriesToday || 0),
      blockedToday: Number(storeAb.blockedToday || 0),
      protectionEnabled: storeAb.enabled !== false
    } : null);
    if (storeAb && state.adblockStats) {
      ab = {
        queriesToday: Number(storeAb.queriesToday || state.adblockStats.queriesToday || 0),
        blockedToday: Number(storeAb.blockedToday || state.adblockStats.blockedToday || 0),
        protectionEnabled: storeAb.enabled !== false
      };
    }
    var daemons = (snapshot && snapshot.daemons) || (Hive.store ? Hive.store.getState().daemons : []) || [];
    var dnsDaemon = daemons.find(function (d) { return String((d && d.name) || '').toLowerCase() === 'netbee-dnsd'; });
    var dnsUp = dnsDaemon ? Boolean(dnsDaemon.running) : true;
    var $abBar = state.$root.find('#q-ov-ab-bar');
    var escAb = Hive.format.escapeHtml;
    if (!dnsUp) {
      state.$root.find('#q-ov-ab-val').html('<span class="q-text-danger">' + escAb(tr('common.stopped', 'Stopped')) + '</span>');
      state.$root.find('#q-ov-ab-sub').text(tr('overview.dns_engine_offline', 'DNS filtering engine offline'));
      state.$root.find('#q-ov-ab-right').text(tr('overview.manage_link', 'Manage →'));
      $abBar.removeClass('success warning').addClass('error').find('.bar').css('width', '100%');
    } else if (ab && ab.protectionEnabled === false) {
      state.$root.find('#q-ov-ab-val').html('<span class="q-text-warning">' + escAb(tr('common.paused', 'Paused')) + '</span>');
      state.$root.find('#q-ov-ab-sub').text(tr('overview.adblock_paused_sub', 'Ad & tracker filtering paused'));
      state.$root.find('#q-ov-ab-right').text(tr('overview.resume_link', 'Resume →'));
      $abBar.removeClass('success error').addClass('warning').find('.bar').css('width', '100%');
    } else if (ab) {
      var totalQ = Number(ab.queriesToday || 0);
      var blkQ = Number(ab.blockedToday || 0);
      var pct = totalQ > 0 ? Number(((blkQ / totalQ) * 100).toFixed(1)) : 0;
      state.$root.find('#q-ov-ab-val').html(
        (totalQ > 0 ? (pct + '%') : escAb(tr('common.active', 'Active'))) +
        (totalQ > 0 ? (' <span style="font-size:13px;color:var(--q-text-muted);font-weight:500;">' + escAb(tr('overview.blocked_lower', 'blocked')) + '</span>') : '')
      );
      state.$root.find('#q-ov-ab-sub').text(tr('overview.blocked_count', { count: fmt.number(blkQ) }, '{count} blocked'));
      state.$root.find('#q-ov-ab-right').text(tr('overview.queries_count', { count: fmt.number(totalQ) }, '{count} queries'));
      $abBar.removeClass('warning error').addClass('success').find('.bar').css('width', (totalQ > 0 ? Math.max(4, Math.min(100, pct)) : 100) + '%');
    } else {
      state.$root.find('#q-ov-ab-val').text(tr('common.active', 'Active'));
      state.$root.find('#q-ov-ab-sub').text(tr('overview.loading_dns_stats', 'Loading DNS stats...'));
      state.$root.find('#q-ov-ab-right').text('AdBlock →');
      $abBar.removeClass('warning error').addClass('success').find('.bar').css('width', '100%');
    }
  }

  function renderInitial(snapshot) {
    if (!state.$root) return;
    var sys = snapshot.system;
    var esc = Hive.format.escapeHtml;

    var html =
      '<div class="q-page-header">' +
      '  <div>' +
      '    <h1 class="q-page-title">' + esc(tr('overview.page_title', 'System Overview')) + '</h1>' +
      '    <p class="q-page-subtitle">' + esc(tr('overview.page_subtitle_prefix', 'Internet connectivity, connected devices, ad protection, and live router health for')) + ' <span class="q-mono" id="q-ov-hostname">' + esc(sys.hostname) + '</span>.</p>' +
      '  </div>' +
      '</div>' +
      '<div id="q-ov-wan-alert" style="margin-bottom:var(--q-space-4);" hidden></div>' +
      '<div id="q-ov-sec-alert" style="margin-bottom:var(--q-space-4);" hidden></div>' +

      '<div class="q-kpi-grid">' +
      '  <a href="#/network/interfaces" class="q-kpi-card" style="text-decoration:none;color:inherit;">' +
      '    <div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('overview.kpi_internet', 'Internet (WAN)')) + '</span><span class="q-kpi-icon"><i data-lucide="globe" class="q-icon q-icon-sm"></i></span></div>' +
      '    <div class="q-kpi-value" id="q-ov-wan-val">' + esc(tr('common.checking', 'Checking...')) + '</div>' +
      '    <div class="q-kpi-sub"><span class="q-mono" id="q-ov-wan-ip">—</span><span class="q-mono" id="q-ov-wan-mode"></span></div>' +
      '    <div class="ui tiny progress" id="q-ov-wan-bar"><div class="bar"></div></div>' +
      '  </a>' +

      '  <a href="#/overview/devices" class="q-kpi-card" style="text-decoration:none;color:inherit;">' +
      '    <div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('overview.kpi_devices', 'Connected Devices')) + '</span><span class="q-kpi-icon"><i data-lucide="monitor-smartphone" class="q-icon q-icon-sm"></i></span></div>' +
      '    <div class="q-kpi-value" id="q-ov-dev-val">—</div>' +
      '    <div class="q-kpi-sub"><span id="q-ov-dev-sub">' + esc(tr('overview.scanning_devices', 'Scanning LAN & VPN...')) + '</span><span class="q-mono" id="q-ov-dev-right">' + esc(tr('overview.devices_link', 'Devices →')) + '</span></div>' +
      '    <div class="ui tiny success progress" id="q-ov-dev-bar"><div class="bar"></div></div>' +
      '  </a>' +

      '  <a href="#/security/adblock" class="q-kpi-card" style="text-decoration:none;color:inherit;">' +
      '    <div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('overview.kpi_shield', 'Ad & Tracker Shield')) + '</span><span class="q-kpi-icon"><i data-lucide="shield-check" class="q-icon q-icon-sm"></i></span></div>' +
      '    <div class="q-kpi-value" id="q-ov-ab-val">' + esc(tr('common.active', 'Active')) + '</div>' +
      '    <div class="q-kpi-sub"><span id="q-ov-ab-sub">' + esc(tr('overview.loading_dns_stats', 'Loading DNS stats...')) + '</span><span class="q-mono" id="q-ov-ab-right">AdBlock →</span></div>' +
      '    <div class="ui tiny success progress" id="q-ov-ab-bar"><div class="bar"></div></div>' +
      '  </a>' +

      '  <a href="#/overview/statistics" class="q-kpi-card q-kpi-card-link">' +
      '    <div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('overview.kpi_health', 'Router Health')) + '</span><span class="q-kpi-icon"><i data-lucide="cpu" class="q-icon q-icon-sm"></i></span></div>' +
      '    <div class="q-kpi-value" id="q-ov-health-val">0%</div>' +
      '    <div class="q-kpi-sub"><span class="q-mono" id="q-ov-health-mem"></span><span class="q-mono" id="q-ov-uptime"></span></div>' +
      '    <div class="ui tiny progress" id="q-ov-health-bar"><div class="bar"></div></div>' +
      '  </a>' +
      '</div>' +

      '<div class="q-overview-grid">' +
      '  <div class="q-span-8">' +
      '    <div class="q-card q-overview-throughput-card">' +
      '      <div class="q-card-header">' +
      '        <div>' +
      '          <h2 class="q-card-title"><i data-lucide="waves" class="q-icon q-text-accent"></i><span id="q-ov-wan-chart-title">' + esc(tr('overview.wan_throughput', 'WAN Throughput')) + '</span></h2>' +
      '          <p class="q-card-subtitle">' + esc(tr('overview.wan_throughput_sub', 'Live 60-second rolling stream (2s resolution) and historical bandwidth (1h / 24h).')) + '</p>' +
      '        </div>' +
      '        <div style="display:flex;align-items:center;gap:8px;flex-shrink:0;">' +
      '          <div class="ui small buttons" id="q-ov-range-group" role="group" aria-label="' + esc(tr('overview.timeframe_aria', 'Throughput timeframe')) + '">' +
      '            <button type="button" class="ui button' + (state.range === '15m' ? ' active' : '') + '" data-range="15m">' + esc(tr('common.live', 'Live')) + '</button>' +
      '            <button type="button" class="ui button' + (state.range === '1h' ? ' active' : '') + '" data-range="1h">1h</button>' +
      '            <button type="button" class="ui button' + (state.range === '24h' ? ' active' : '') + '" data-range="24h">24h</button>' +
      '          </div>' +
      '        </div>' +
      '      </div>' +
      '      <div id="q-ov-throughput-chart"></div>' +
      '      <div class="q-chart-legend" style="justify-content:space-between;width:100%;">' +
      '        <div style="display:flex;align-items:center;gap:16px;flex-wrap:wrap;">' +
      '          <span class="q-legend-item"><span class="q-legend-dot is-rx"></span> ' + esc(tr('overview.download_rx', 'Download (RX)')) + ': <strong class="q-mono" id="q-ov-rx-now"></strong> <span class="q-text-muted q-mono" id="q-ov-rx-peak"></span></span>' +
      '          <span class="q-legend-item"><span class="q-legend-dot is-tx"></span> ' + esc(tr('overview.upload_tx', 'Upload (TX)')) + ': <strong class="q-mono" id="q-ov-tx-now"></strong> <span class="q-text-muted q-mono" id="q-ov-tx-peak"></span></span>' +
      '        </div>' +
      '        <a href="#/overview/statistics" class="q-text-muted" style="font-size:12px;text-decoration:underline;white-space:nowrap;">' + esc(tr('overview.full_statistics', 'Full Statistics →')) + '</a>' +
      '      </div>' +
      '    </div>' +
      '  </div>' +

      '  <div class="q-span-4">' +
      '    <div class="q-card q-overview-uplink-card">' +
      '      <div class="q-card-header" style="margin-bottom:0;">' +
      '        <div>' +
      '          <h2 class="q-card-title"><i data-lucide="git-fork" class="q-icon q-text-accent"></i><span>' + esc(tr('overview.wan_uplink', 'WAN Uplink')) + '</span></h2>' +
      '          <p class="q-card-subtitle">' + esc(tr('overview.wan_uplink_sub', 'Active default route & OS runtime')) + '</p>' +
      '        </div>' +
      '      </div>' +
      '      <div class="q-gateway-list" id="q-ov-gateways"></div>' +
      '      <div class="q-kv-list q-overview-uplink-meta">' +
      '        <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('overview.os_release', 'OS Release')) + '</span><span class="q-kv-value q-mono" id="q-ov-fw-ver">' + esc(sys.firmware) + '</span></div>' +
      '        <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('overview.kernel', 'Kernel')) + '</span><span class="q-kv-value q-mono" id="q-ov-kern-ver">' + esc(sys.kernel) + '</span></div>' +
      '        <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('overview.hw_offload', 'Hardware Acceleration (Flow Offload)')) + '</span><span class="q-kv-value" id="q-ov-offload-badge"></span></div>' +
      '      </div>' +
      '    </div>' +
      '  </div>' +

      '  <div class="q-span-6 q-overview-stack">' +
      '    <div class="q-card">' +
      '      <div class="q-card-header">' +
      '        <div>' +
      '          <h2 class="q-card-title"><i data-lucide="network" class="q-icon q-text-accent"></i><span>' + esc(tr('overview.ifaces_snapshot', 'Interfaces Snapshot')) + '</span></h2>' +
      '          <p class="q-card-subtitle" id="q-ov-ifaces-sub">' + esc(tr('overview.ifaces_snapshot_sub', 'Live LAN, WAN, and WireGuard link snapshot')) + '</p>' +
      '        </div>' +
      '        <a href="#/network/interfaces" class="ui mini secondary button">' + esc(tr('overview.configure_link', 'Configure →')) + '</a>' +
      '      </div>' +
      '      <div class="q-iface-mini-list" id="q-ov-ifaces-mini"></div>' +
      '    </div>' +
      '    <div class="q-card q-overview-services-card">' +
      '      <div class="q-card-header" style="margin-bottom:var(--q-space-3);">' +
      '        <div>' +
      '          <h2 class="q-card-title"><i data-lucide="shield-check" class="q-icon q-text-accent"></i><span>' + esc(tr('overview.core_services', 'Core Services Status')) + '</span></h2>' +
      '          <p class="q-card-subtitle">' + esc(tr('overview.core_services_sub', 'Essential firewall, DNS/DHCP & system daemons')) + '</p>' +
      '        </div>' +
      '        <div style="display:flex;align-items:center;gap:8px;">' +
      '          <span class="ui mini label q-mono" id="q-ov-svc-summary"></span>' +
      '          <a href="#/system/settings?tab=daemons" class="ui mini secondary button">' + esc(tr('overview.manage_link', 'Manage →')) + '</a>' +
      '        </div>' +
      '      </div>' +
      '      <div id="q-ov-services-mini"></div>' +
      '    </div>' +
      '  </div>' +

      '  <div class="q-span-6">' +
      '    <div class="q-card q-overview-hw-card">' +
      '      <div class="q-card-header">' +
      '        <div>' +
      '          <h2 class="q-card-title"><i data-lucide="thermometer" class="q-icon q-text-accent"></i><span>' + esc(tr('overview.hw_health_title', 'Hardware & Storage Health')) + '</span></h2>' +
      '          <p class="q-card-subtitle">' + esc(tr('overview.hw_health_sub', 'Thermal sensors, PWM cooling, CPU load, sessions & partitions')) + '</p>' +
      '        </div>' +
      '        <span class="ui label q-mono" id="q-ov-sim-badge"><span class="q-status-dot is-success"></span>' + esc(tr('shell.live_telemetry', 'Live Telemetry')) + '</span>' +
      '      </div>' +
      '      <div id="q-ov-hw-health"></div>' +
      '    </div>' +
      '  </div>' +
      '</div>';

    state.$root.html(html);
    state.rendered = true;
    if (Hive.icons) Hive.icons.render();

    state.$root
      .find('#q-ov-throughput-chart')
      .on('mouseenter touchstart', function () { state.chartHovering = true; })
      .on('mouseleave touchend touchcancel', function () { state.chartHovering = false; });

    patchTelemetry(snapshot, true);
  }

  function patchTelemetry(snapshot, forceChart) {
    if (!state.$root || !state.rendered) return;
    var sys = snapshot.system;
    var ifaces = snapshot.interfaces || [];
    var fwCfg = snapshot.firewallConfig || {};
    var wanCfg = snapshot.wanConfig || {};
    var fmt = Hive.format;
    var esc = fmt.escapeHtml;

    var memTotal = Math.max(1, Number(sys.memTotalMb || 4096));
    var memUsed = Number(sys.memUsedMb || 0);
    var memPct = Math.round((memUsed / memTotal) * 100);
    var cpuPct = Math.max(0, Math.min(100, Number(sys.cpuPercent || 0)));

    // Card 1: Internet (WAN)
    var stFull = Hive.store ? Hive.store.getState() : { interfaces: ifaces, wanConfig: wanCfg, system: sys };
    var wanEntry = (Hive.shell && Hive.shell.pickActiveWanEntry)
      ? Hive.shell.pickActiveWanEntry(stFull)
      : (ifaces || []).find(function (i) { return i.zone === 'wan'; });
    var wanUp = (Hive.shell && Hive.shell.isWanOnline)
      ? Hive.shell.isWanOnline(stFull, wanEntry)
      : Boolean(wanEntry && wanEntry.status === 'up');
    var wanIp = wanEntry && wanEntry.ipv4 && wanEntry.ipv4 !== '—' ? String(wanEntry.ipv4).split('/')[0] : '';
    var v6Cfg = stFull.ipv6Config || {};
    var wanV6 = (v6Cfg.wanIpv6 || (wanEntry && isGlobalV6(wanEntry.ipv6) ? wanEntry.ipv6 : '') || '').split('/')[0];
    var ipv6Active = Boolean(v6Cfg.detected || wanV6);
    var $wanBar = state.$root.find('#q-ov-wan-bar');
    if (!wanEntry) {
      state.$root.find('#q-ov-wan-val').html('<span class="q-text-warning">' + esc(tr('shell.no_wan', 'No WAN')) + '</span>');
      state.$root.find('#q-ov-wan-ip').text(tr('overview.no_adapter', 'No adapter detected'));
      $wanBar.removeClass('success error').addClass('warning').find('.bar').css('width', '0%');
    } else if (wanUp) {
      state.$root.find('#q-ov-wan-val').html(
        '<span class="q-text-success">' + esc(tr('common.online', 'Online')) + '</span>' +
        (ipv6Active ? ' <span class="ui mini label q-status-info q-badge-square q-mono" style="vertical-align:middle;" title="' + esc(wanV6 ? ('WAN IPv6: ' + wanV6) : tr('overview.v6_dual_active', 'IPv6 Dual-Stack Active')) + '">IPv6</span>' : '')
      );
      state.$root.find('#q-ov-wan-ip').text(wanIp || wanV6 || wanEntry.device || tr('common.connected', 'Connected')).attr('title', wanV6 ? ('IPv4: ' + (wanIp || '—') + ' | IPv6: ' + wanV6) : (wanIp || ''));
      $wanBar.removeClass('warning error').addClass('success').find('.bar').css('width', '100%');
    } else {
      state.$root.find('#q-ov-wan-val').html('<span class="q-text-danger">' + esc(tr('common.offline', 'Offline')) + '</span>');
      state.$root.find('#q-ov-wan-ip').text((wanEntry.device || 'eth1') + ' ' + (wanEntry.status === 'up' ? tr('overview.awaiting_session', 'awaiting IP/session') : tr('overview.link_down_lower', 'link down')));
      $wanBar.removeClass('success warning').addClass('error').find('.bar').css('width', '100%');
    }
    state.$root.find('#q-ov-wan-mode').text(formatWanModeLabel(wanCfg) + (ipv6Active ? ' · v4/v6' : ''));

    // Cards 2 & 3: Connected Devices & Ad/Tracker Shield
    patchAuxiliaryKpis(snapshot);

    // Card 4: Router Health (CPU + Temp + RAM + Uptime)
    var hasTemp = sys.cpuTempC !== null && sys.cpuTempC !== undefined;
    var tempText = hasTemp ? (Number(sys.cpuTempC).toFixed(1) + '°C') : '';
    state.$root.find('#q-ov-health-val').html(
      Math.round(cpuPct) + '% <span style="font-size:13px;color:var(--q-text-muted);font-weight:500;">CPU' +
      (tempText ? (' · ' + esc(tempText)) : '') + '</span>'
    );
    state.$root.find('#q-ov-health-mem').text('RAM ' + memPct + '% (' + memUsed + '/' + memTotal + ' MB)');
    state.$root.find('#q-ov-uptime').text(tr('overview.uptime_prefix', 'Up') + ' ' + fmt.uptime(sys.uptimeSeconds));
    updateProgressBar(state.$root.find('#q-ov-health-bar'), Math.max(cpuPct, memPct));

    var wanDev = (sys.gateways && sys.gateways[0] && sys.gateways[0].iface) || (wanEntry && wanEntry.device) || 'eth1';
    var lanDev = (stFull.lanConfig && stFull.lanConfig.interface) || 'eth0';
    state.$root.find('#q-ov-hostname').text(sys.hostname || 'netbee');
    state.$root.find('#q-ov-ifaces-sub').text(tr('overview.ifaces_snapshot_sub', 'Live LAN, WAN, and WireGuard link snapshot') + ' · ' + lanDev + ' / ' + wanDev + ' / wg0');
    state.$root.find('#q-ov-wan-chart-title').text(tr('overview.wan_throughput', 'WAN Throughput') + ' (' + wanDev + ')');
    state.$root.find('#q-ov-fw-ver').text(sys.firmware || 'NetBee OS');
    state.$root.find('#q-ov-kern-ver').text(sys.kernel || 'Linux aarch64');
    state.$root.find('#q-ov-offload-badge').html(
      fwCfg.offloadActive
        ? '<span class="ui mini label q-status-success">' + esc(tr('common.active', 'Active')) + '</span>'
        : '<span class="ui mini label">' + esc(tr('common.off', 'Off')) + '</span>'
    );

    var series = (sys.throughput && sys.throughput[state.range]) || [{ label: 'Now', rx: 0, tx: 0 }];
    if (!series.length) series = [{ label: 'Now', rx: 0, tx: 0 }];
    if (forceChart || !state.chartHovering) {
      var latestPt = series[series.length - 1] || { rx: 0, tx: 0 };
      var peakRx = series.reduce(function (m, p) { return Math.max(m, Number(p.rx || 0)); }, 0);
      var peakTx = series.reduce(function (m, p) { return Math.max(m, Number(p.tx || 0)); }, 0);

      state.$root.find('#q-ov-rx-now').text(fmt.mbps(latestPt.rx));
      state.$root.find('#q-ov-rx-peak').text('(' + tr('overview.peak_label', 'peak') + ' ' + fmt.mbps(peakRx) + ')');
      state.$root.find('#q-ov-tx-now').text(fmt.mbps(latestPt.tx));
      state.$root.find('#q-ov-tx-peak').text('(' + tr('overview.peak_label', 'peak') + ' ' + fmt.mbps(peakTx) + ')');
      if (Hive.charts) Hive.charts.renderThroughput(state.$root.find('#q-ov-throughput-chart'), series);
    }

    var $wanAlert = state.$root.find('#q-ov-wan-alert');
    var prevAlertMode = $wanAlert.attr('data-alert-mode') || '';
    var nextAlertMode = !wanEntry
      ? 'missing'
      : (wanEntry.status !== 'up' ? ('down:' + wanEntry.device) : (!wanUp ? ('noip:' + wanEntry.device) : 'ok'));
    if (prevAlertMode !== nextAlertMode) {
      $wanAlert.attr('data-alert-mode', nextAlertMode);
      if (!wanEntry) {
        $wanAlert.html(
          '<div class="ui warning message" style="align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;">' +
          '  <div style="display:flex;align-items:flex-start;gap:10px;"><i data-lucide="unplug" class="q-icon q-message-icon"></i>' +
          '  <div class="q-message-body"><div class="header">' + esc(tr('overview.alert_no_wan_title', 'WAN Physical Adapter Not Detected')) + '</div><p>' + esc(tr('overview.alert_no_wan_desc', 'Plug your USB-Ethernet or PCIe WAN adapter into Raspberry Pi 5 and connect your ISP modem, or assign an available port in Interfaces.')) + '</p></div></div>' +
          '  <a href="#/network/interfaces" class="ui mini secondary button">' + esc(tr('overview.configure_ifaces', 'Configure Interfaces →')) + '</a>' +
          '</div>'
        ).removeAttr('hidden');
        if (Hive.icons) Hive.icons.render($wanAlert[0]);
      } else if (wanEntry.status !== 'up') {
        $wanAlert.html(
          '<div class="ui warning message" style="align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;">' +
          '  <div style="display:flex;align-items:flex-start;gap:10px;"><i data-lucide="unplug" class="q-icon q-message-icon"></i>' +
          '  <div class="q-message-body"><div class="header">' + esc(tr('overview.alert_wan_down_title', { dev: wanEntry.device }, 'WAN Link Down ({dev})')) + '</div><p>' + esc(tr('overview.alert_wan_down_desc', 'No Ethernet carrier detected on the WAN uplink port. Check the cable to your ISP modem/ONT or swap LAN/WAN roles if wired in reverse.')) + '</p></div></div>' +
          '  <a href="#/network/interfaces" class="ui mini secondary button">' + esc(tr('overview.inspect_wan', 'Inspect WAN Link →')) + '</a>' +
          '</div>'
        ).removeAttr('hidden');
        if (Hive.icons) Hive.icons.render($wanAlert[0]);
      } else if (!wanUp) {
        $wanAlert.html(
          '<div class="ui warning message" style="align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;">' +
          '  <div style="display:flex;align-items:flex-start;gap:10px;"><i data-lucide="wifi-off" class="q-icon q-message-icon"></i>' +
          '  <div class="q-message-body"><div class="header">' + esc(tr('overview.alert_wan_noip_title', { dev: wanEntry.device }, 'WAN Offline — No IP / Session ({dev})')) + '</div><p>' + esc(tr('overview.alert_wan_noip_desc', 'Ethernet link is detected, but DHCP or PPPoE has not acquired an active internet address yet. Verify ISP credentials or modem status.')) + '</p></div></div>' +
          '  <a href="#/network/interfaces" class="ui mini secondary button">' + esc(tr('overview.check_wan_settings', 'Check WAN Settings →')) + '</a>' +
          '</div>'
        ).removeAttr('hidden');
        if (Hive.icons) Hive.icons.render($wanAlert[0]);
      } else {
        $wanAlert.attr('hidden', true).empty();
      }
    }

    var $secAlert = state.$root.find('#q-ov-sec-alert');
    var rootPwDef = Boolean(Hive.auth && Hive.auth.getSession().rootPasswordDefault);
    var prevSecMode = $secAlert.attr('data-sec-mode') || '';
    var nextSecMode = rootPwDef ? 'root-default' : 'ok';
    if (prevSecMode !== nextSecMode) {
      $secAlert.attr('data-sec-mode', nextSecMode);
      if (rootPwDef) {
        $secAlert.html(
          '<div class="ui negative message" style="align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;">' +
          '  <div style="display:flex;align-items:flex-start;gap:10px;"><i data-lucide="shield-alert" class="q-icon q-message-icon"></i>' +
          '  <div class="q-message-body"><div class="header">' + esc(tr('overview.alert_root_pw_title', 'Default root SSH & Console Password Still Active')) + '</div><p>' + esc(tr('overview.alert_root_pw_desc', 'Your web password was updated, but Linux root still uses the factory default password (netbee). Set a strong password or disable SSH in Users & Access.')) + '</p></div></div>' +
          '  <a href="#/system/access" class="ui mini negative button">' + esc(tr('overview.secure_root', 'Secure Root Access →')) + '</a>' +
          '</div>'
        ).removeAttr('hidden');
        if (Hive.icons) Hive.icons.render($secAlert[0]);
      } else {
        $secAlert.attr('hidden', true).empty();
      }
    }

    setHtmlIfChanged(state.$root.find('#q-ov-gateways'), buildGatewaysHtml(sys.gateways, wanEntry, wanCfg, v6Cfg));
    setHtmlIfChanged(state.$root.find('#q-ov-ifaces-mini'), buildIfacesMiniHtml(ifaces, wanCfg));
    var svcView = buildServicesMiniHtml(snapshot.daemons, fwCfg, wanCfg, stFull.watchdog);
    setHtmlIfChanged(state.$root.find('#q-ov-services-mini'), svcView.html);
    state.$root
      .find('#q-ov-svc-summary')
      .removeClass('q-status-success q-status-warning')
      .addClass(svcView.requiredDown === 0 ? 'q-status-success' : 'q-status-warning')
      .text(svcView.requiredDown === 0 ? tr('overview.svc_active_ratio', { running: svcView.runningCount, total: svcView.totalCount }, '{running}/{total} active') : tr('overview.svc_core_down', { count: svcView.requiredDown }, '{count} core down'));
    setHtmlIfChanged(state.$root.find('#q-ov-hw-health'), buildHardwareHtml(sys));
  }

  function setHtmlIfChanged($el, html) {
    if (!$el || !$el.length) return;
    if ($el.data('qLastHtml') === html) return;
    if (typeof window.getSelection === 'function') {
      var sel = window.getSelection();
      if (sel && !sel.isCollapsed && sel.anchorNode && $el[0].contains(sel.anchorNode)) {
        return;
      }
    }
    $el.data('qLastHtml', html);
    $el.html(html);
    if (Hive.icons) Hive.icons.render($el[0]);
  }

  function snapshotFromStore() {
    var st = Hive.store.getState();
    return {
      system: st.system,
      interfaces: st.interfaces,
      daemons: st.daemons || [],
      wanConfig: st.wanConfig || {},
      firewallConfig: st.firewallConfig,
      firewallCount: (st.firewallRules || []).length,
      firewallEnabledCount: (st.firewallRules || []).filter(function (r) { return r.enabled; }).length
    };
  }

  function hydrateAuxiliaryKpis(token, force) {
    var nowMs = Date.now();
    if (!force && state.lastAuxFetchMs && (nowMs - state.lastAuxFetchMs) < 4000) {
      return;
    }
    state.lastAuxFetchMs = nowMs;

    var cachedAb = Hive.store ? Hive.store.getState().adblock : null;
    if (cachedAb && (cachedAb.queriesToday > 0 || cachedAb.blockedToday > 0)) {
      state.adblockStats = {
        queriesToday: Number(cachedAb.queriesToday || 0),
        blockedToday: Number(cachedAb.blockedToday || 0),
        protectionEnabled: cachedAb.enabled !== false
      };
    }
    var cachedDev = Hive.store ? Hive.store.getState().devicesSummary : null;
    if (cachedDev && !state.devicesSummary) {
      state.devicesSummary = cachedDev;
    }

    if (Hive.api && Hive.api.request) {
      var devPromise = (Hive.services && Hive.services.devices && Hive.services.devices.getSummary)
        ? Hive.services.devices.getSummary().catch(function () { return null; })
        : Promise.resolve(null);
      Promise.all([
        devPromise,
        Hive.api.request('/dns/stats', { method: 'GET' }).catch(function () { return null; }),
        Hive.api.request('/dns/status', { method: 'GET' }).catch(function () { return null; })
      ]).then(function (arr) {
        if (!state.$root || token !== state.mountToken) return;
        var devSummary = arr[0];
        var stats = arr[1];
        var dnsStatus = arr[2];

        if (devSummary) {
          state.devicesSummary = devSummary;
        }
        if (stats || dnsStatus) {
          if (Hive.services && Hive.services.adblock && Hive.services.adblock.syncMetrics) {
            Hive.services.adblock.syncMetrics(stats, dnsStatus);
          }
          state.adblockStats = {
            queriesToday: Number((stats && stats.num_dns_queries) || 0),
            blockedToday: Number((stats && stats.num_blocked_filtering) || 0),
            protectionEnabled: dnsStatus ? Boolean(dnsStatus.protection_enabled) : true
          };
        }
        patchAuxiliaryKpis(snapshotFromStore());
      }).catch(function () {});
    }
  }

  function mount($container) {
    state.mountToken += 1;
    var token = state.mountToken;
    state.$root = $container;
    state.rendered = false;
    state.chartHovering = false;

    $container.on('click.qOverview', '#q-ov-range-group .button', function () {
      var nextRange = $(this).attr('data-range');
      if (nextRange && nextRange !== state.range) {
        state.range = nextRange;
        $(this).addClass('active').siblings().removeClass('active');
        patchTelemetry(snapshotFromStore(), true);
      }
    });

    state.stateListener = function (e) {
      var reason = e && e.detail ? e.detail.reason : '';
      if (state.rendered) {
        if (reason === 'apply' || reason === 'bootstrap' || reason === 'service-refresh') {
          hydrateAuxiliaryKpis(token);
        }
        patchTelemetry(snapshotFromStore(), reason !== 'telemetry');
      }
    };
    window.addEventListener('hive:statechange', state.stateListener);

    var chartsReady = Hive.lazy && Hive.lazy.ensureCharts ? Hive.lazy.ensureCharts().catch(function () {}) : Promise.resolve();
    Promise.all([Hive.services.system.getSnapshot(), chartsReady]).then(function (arr) {
      var snap = arr[0];
      if (!state.$root || token !== state.mountToken) return;
      var fullSnap = Object.assign({ wanConfig: (Hive.store ? Hive.store.getState().wanConfig : {}) }, snap);
      if (!state.rendered) {
        renderInitial(fullSnap);
      } else {
        patchTelemetry(fullSnap, true);
      }
      hydrateAuxiliaryKpis(token);
    }).catch(function (err) {
      if (!state.$root || token !== state.mountToken) return;
      state.$root.html('<div class="ui negative message"><div class="header">' + Hive.format.escapeHtml(tr('overview.load_err_title', 'Unable to Load System Overview')) + '</div><p>' + Hive.format.escapeHtml((err && err.message) || tr('overview.load_err_msg', 'Failed to fetch router telemetry.')) + '</p></div>');
    });
  }

  function unmount() {
    state.mountToken += 1;
    if (state.stateListener) {
      window.removeEventListener('hive:statechange', state.stateListener);
      state.stateListener = null;
    }
    if (state.$root) {
      state.$root.off('.qOverview');
      state.$root = null;
    }
    state.rendered = false;
  }

  Hive.router.register('/overview/system', {
    title: 'System Overview',
    group: 'Overview',
    mount: mount,
    unmount: unmount
  });
})(window, window.jQuery);

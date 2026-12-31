/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2026 Y.A.C. (yalcer)
   Project: NetBee OS (https://github.com/yalcer/NetBee)

   Hive — Flow Summary (#/overview/flows)
   Live nf_conntrack table inspection, DHCP/rDNS hostnames & flow termination.
   ========================================================================== */
(function (window, $) {
  'use strict';

  var Hive = (window.Hive = window.Hive || {});

  function tr(k, params, fb) {
    return Hive.i18n ? Hive.i18n.t(k, params, fb) : (typeof params === 'string' ? params : (fb || k));
  }
  function tn(k, count, params, fbOne, fbOther) {
    return Hive.i18n ? Hive.i18n.tn(k, count, params, fbOne, fbOther) : (count === 1 ? fbOne : fbOther);
  }

  var state = {
    $root: null,
    mountToken: 0,
    flows: [],
    smartFlowMap: {},
    search: '',
    zone: 'all',
    proto: 'all',
    flowState: 'all',
    liveEnabled: true,
    rdnsEnabled: true,
    rdnsLoading: false,
    rdnsCache: {},
    timerId: null
  };

  function cleanupDetachedModals() {
    $('#q-flow-inspect-modal').modal('hide').remove();
  }

  function formatDuration(sec) {
    var s = Math.max(0, Math.floor(Number(sec || 0)));
    if (s < 60) return s + 's';
    var m = Math.floor(s / 60);
    if (m < 60) return m + 'm ' + (s % 60) + 's';
    var h = Math.floor(m / 60);
    return h + 'h ' + (m % 60) + 'm';
  }

  function formatTransferMb(mb) {
    var val = Number(mb || 0);
    if (val >= 1024) return (val / 1024).toFixed(2) + ' GB';
    if (val >= 10) return val.toFixed(1) + ' MB';
    return val.toFixed(2) + ' MB';
  }

  function indexSmartFlows(smart) {
    var map = {};
    if (smart && Array.isArray(smart.flows)) {
      smart.flows.forEach(function (sf) {
        if (!sf) return;
        var p = String(sf.proto || '').toUpperCase();
        var k1 = p + '|' + sf.lan_ip + '|' + sf.lan_port + '|' + sf.rem_ip + '|' + sf.rem_port;
        var k2 = p + '|' + sf.rem_ip + '|' + sf.rem_port + '|' + sf.lan_ip + '|' + sf.lan_port;
        map[k1] = sf;
        map[k2] = sf;
      });
    }
    state.smartFlowMap = map;
  }

  function findSmartFlow(f) {
    if (!f || !state.smartFlowMap) return null;
    var p = String(f.protocol || '').toUpperCase();
    var k = p + '|' + f.srcIp + '|' + f.srcPort + '|' + f.dstIp + '|' + f.dstPort;
    return state.smartFlowMap[k] || null;
  }

  function formatFlowRate(bps) {
    var n = Number(bps || 0);
    if (!Number.isFinite(n) || n < 1000) return '';
    if (n >= 1000000) return (n / 1000000).toFixed(1) + ' Mbps';
    return Math.round(n / 1000) + ' Kbps';
  }

  function renderDscpChip(sf, esc) {
    if (!sf) return '';
    var cls = sf.tin === 'voice' ? 'q-status-warning' : (sf.tin === 'video' ? 'q-status-info' : '');
    var label = (sf.dscp_name || 'CS0') + (sf.reason && sf.reason !== 'default' ? (' · ' + sf.reason) : '');
    var titleText = tr('flows.ebpf_dscp_title', { tin: sf.tin || 'best_effort', dscp: Number(sf.dscp || 0) }, 'eBPF Smart QoS: {tin} (DSCP {dscp})');
    return '<span class="ui mini label ' + cls + ' q-badge-square q-mono" title="' + esc(titleText) + '">' + esc(label) + '</span>';
  }

  function buildLocalHostMap() {
    var map = {};
    if (!Hive.store) return map;
    var st = Hive.store.getState();
    if (st.lanConfig && st.lanConfig.ip) {
      map[st.lanConfig.ip] = (st.system && st.system.fqdn) || 'netbee.lan';
    }
    ((st.dhcp && st.dhcp.reservations) || []).forEach(function (r) {
      if (r.ip && r.hostname) map[r.ip] = r.hostname + '.lan';
    });
    ((st.dhcp && st.dhcp.leases) || []).forEach(function (l) {
      if (l.ip && l.hostname && l.hostname !== 'unknown-host' && !map[l.ip]) {
        map[l.ip] = l.hostname + '.lan';
      }
    });
    ((st.vpn && st.vpn.wireguard && st.vpn.wireguard.peers) || []).forEach(function (p) {
      var ipPart = String(p.allowedIps || '').split(',')[0].split('/')[0].trim();
      if (ipPart && p.name && !map[ipPart]) map[ipPart] = p.name + '.vpn';
    });
    return map;
  }

  function resolveHostLabel(ip, localMap) {
    if (!ip) return '';
    if (localMap && localMap[ip]) return localMap[ip];
    if (state.rdnsEnabled && state.rdnsCache[ip] && state.rdnsCache[ip] !== '-') {
      return state.rdnsCache[ip];
    }
    return '';
  }

  function triggerRdnsLookupIfNeeded() {
    if (!state.rdnsEnabled || state.rdnsLoading || !state.flows.length) return;
    var localMap = buildLocalHostMap();
    var pending = [];
    var seen = {};
    for (var i = 0; i < state.flows.length && pending.length < 64; i++) {
      var f = state.flows[i];
      [f.srcIp, f.dstIp].forEach(function (ip) {
        if (!ip || ip === '0.0.0.0' || seen[ip] || localMap[ip] || state.rdnsCache[ip] !== undefined) return;
        if (Hive.validators && Hive.validators.isIP(ip)) {
          seen[ip] = true;
          pending.push(ip);
        }
      });
    }
    if (!pending.length) return;

    var token = state.mountToken;
    state.rdnsLoading = true;
    if (state.$root) state.$root.find('#q-fl-rdns-toggle').addClass('loading');
    Hive.services.diagnostics
      .resolveRdns(pending)
      .then(function (res) {
        if (!state.$root || token !== state.mountToken) return;
        var names = (res && res.names) || {};
        pending.forEach(function (ip) {
          state.rdnsCache[ip] = names[ip] || '-';
        });
        updateSummaryAndTable();
      })
      .catch(function () {})
      .finally(function () {
        state.rdnsLoading = false;
        if (state.$root) state.$root.find('#q-fl-rdns-toggle').removeClass('loading');
      });
  }

  function getFiltered(localMap) {
    var q = state.search.toLowerCase();
    return state.flows.filter(function (f) {
      if (state.zone !== 'all' && f.zone !== state.zone) return false;
      if (state.proto !== 'all') {
        if (state.proto === 'ICMP') {
          if (f.protocol !== 'ICMP' && f.protocol !== 'ICMPV6') return false;
        } else if (f.protocol !== state.proto) {
          return false;
        }
      }
      if (state.flowState !== 'all' && f.state.indexOf(state.flowState) === -1) return false;
      if (q) {
        var sHost = resolveHostLabel(f.srcIp, localMap);
        var dHost = resolveHostLabel(f.dstIp, localMap);
        var fam = f.family || ((f.srcIp.indexOf(':') !== -1 || f.dstIp.indexOf(':') !== -1) ? 'ipv6' : 'ipv4');
        var hay = (fam + ' ' + f.protocol + ' ' + f.srcIp + ':' + f.srcPort + ' ' + sHost + ' ' + f.dstIp + ':' + f.dstPort + ' ' + dHost + ' ' + f.state + ' ' + f.raw).toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });
  }

  function renderModalsHtml() {
    var esc = Hive.format.escapeHtml;
    return (
      '<div class="ui small modal" id="q-flow-inspect-modal" role="dialog" aria-labelledby="q-flow-insp-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-flow-insp-title"><i data-lucide="waves" class="q-icon q-text-accent"></i><span>' + esc(tr('flows.inspector_title', 'Conntrack State Inspector')) + '</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="' + esc(tr('common.close', 'Close')) + '"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content"><div class="q-kv-list" id="q-fi-details"></div></div>' +
      '  <div class="actions">' +
      '    <button type="button" class="ui basic negative button" id="q-fi-kill-btn"><i data-lucide="circle-x" class="q-icon q-icon-sm"></i><span id="q-fi-kill-label">' + esc(tr('flows.terminate_flow', 'Terminate Flow')) + '</span></button>' +
      '    <button type="button" class="ui negative button" id="q-fi-block-btn"><i data-lucide="shield-ban" class="q-icon q-icon-sm"></i><span>' + esc(tr('flows.block_in_firewall', 'Block in Firewall')) + '</span></button>' +
      '    <button type="button" class="ui primary cancel button">' + esc(tr('common.close', 'Close')) + '</button>' +
      '  </div>' +
      '</div>'
    );
  }

  function updateSummaryAndTable() {
    if (!state.$root) return;
    var fmt = Hive.format;
    var esc = fmt.escapeHtml;
    var sys = Hive.store.getState().system || {};
    var localMap = buildLocalHostMap();

    var established = state.flows.filter(function (f) { return f.state.indexOf('ESTABLISHED') !== -1 || f.state.indexOf('ASSURED') !== -1; });
    var totalMb = state.flows.reduce(function (acc, f) { return acc + Number(f.bytesMb || 0); }, 0);
    var totalPkts = state.flows.reduce(function (acc, f) { return acc + Number(f.packets || 0); }, 0);

    state.$root.find('#q-fl-kpi-active').text(fmt.number(sys.statesActive || state.flows.length));
    state.$root.find('#q-fl-kpi-total').text(tr('flows.kpi_max_states', { max: fmt.number(sys.statesMax || 131072) }, 'Max {max}'));
    state.$root.find('#q-fl-kpi-est').text(fmt.number(established.length));
    state.$root.find('#q-fl-kpi-vol').text(formatTransferMb(totalMb));
    state.$root.find('#q-fl-kpi-pkts').text(tn('flows.packets_count', totalPkts, { count: fmt.number(totalPkts) }, '{count} packet', '{count} packets'));

    var zoneTotals = {};
    state.flows.forEach(function (f) {
      zoneTotals[f.zone] = (zoneTotals[f.zone] || 0) + Math.max(0.01, Number(f.bytesMb || 0));
    });
    var topZone = null;
    var topVol = -1;
    Object.keys(zoneTotals).forEach(function (z) {
      if (zoneTotals[z] > topVol) {
        topVol = zoneTotals[z];
        topZone = z;
      }
    });
    var topZoneCount = topZone ? state.flows.filter(function (f) { return f.zone === topZone; }).length : 0;
    state.$root.find('#q-fl-kpi-top-zone').text(topZone ? fmt.zoneLabel(topZone) : '—');
    state.$root.find('#q-fl-kpi-top-vol').text(topZone ? tn('flows.sessions_count', topZoneCount, null, '{count} session', '{count} sessions') : tr('flows.no_active_flows', 'No active flows'));

    var buckets = { tcp: 0, udp: 0, icmp: 0, other: 0 };
    var vpnCount = 0;
    state.flows.forEach(function (f) {
      if (f.zone === 'vpn') vpnCount += 1;
      var p = String(f.protocol || '').toUpperCase();
      if (p === 'TCP') buckets.tcp += 1;
      else if (p === 'UDP') buckets.udp += 1;
      else if (p === 'ICMP' || p === 'ICMPV6') buckets.icmp += 1;
      else buckets.other += 1;
    });
    var sum = Math.max(1, buckets.tcp + buckets.udp + buckets.icmp + buckets.other);
    var pTcp = Math.round((buckets.tcp / sum) * 100);
    var pUdp = Math.round((buckets.udp / sum) * 100);
    var pIcmp = Math.round((buckets.icmp / sum) * 100);
    var pOther = Math.max(0, 100 - pTcp - pUdp - pIcmp);

    state.$root.find('#q-fl-seg-tcp').css('width', pTcp + '%');
    state.$root.find('#q-fl-seg-udp').css('width', pUdp + '%');
    state.$root.find('#q-fl-seg-icmp').css('width', pIcmp + '%');
    state.$root.find('#q-fl-seg-vpn').css('width', pOther + '%');
    state.$root.find('#q-fl-leg-tcp').text(pTcp + '%');
    state.$root.find('#q-fl-leg-udp').text(pUdp + '%');
    state.$root.find('#q-fl-leg-icmp').text(pIcmp + '%');
    state.$root.find('#q-fl-leg-vpn').text(pOther + '%' + (vpnCount ? (' · ' + vpnCount + ' VPN') : ''));

    state.$root.find('#q-fl-live-toggle').attr('aria-pressed', String(state.liveEnabled));
    state.$root.find('#q-fl-live-label').text(state.liveEnabled ? tr('flows.pause_refresh', 'Pause Refresh') : tr('flows.resume_refresh', 'Resume Refresh'));
    state.$root.find('#q-fl-live-icon').html('<i data-lucide="' + (state.liveEnabled ? 'pause' : 'play') + '" class="q-icon q-icon-sm"></i>');

    var $rdnsBtn = state.$root.find('#q-fl-rdns-toggle');
    $rdnsBtn
      .attr('aria-pressed', String(state.rdnsEnabled))
      .toggleClass('primary', state.rdnsEnabled)
      .toggleClass('basic', !state.rdnsEnabled);
    state.$root.find('#q-fl-rdns-label').text(state.rdnsEnabled ? tr('flows.rdns_active', 'rDNS Active') : tr('flows.resolve_hostnames', 'Resolve Hostnames'));

    var rows = getFiltered(localMap);
    var countText = tn('flows.connections_shown', state.flows.length, { shown: rows.length, total: state.flows.length }, '{shown} of {total} connection', '{shown} of {total} connections');
    state.$root.find('#q-fl-count').text(countText);

    var $tbody = state.$root.find('#q-fl-tbody');
    if (!rows.length) {
      if (Hive.lazy) Hive.lazy.disconnect($tbody);
      $tbody.html('<tr><td colspan="8" style="text-align:center;padding:28px;color:var(--q-text-muted);">' + esc(tr('flows.empty_filter', 'No active connections match the current filter.')) + '</td></tr>');
      if (Hive.icons) Hive.icons.render($tbody[0]);
      return;
    }

    var capped = rows;
    function renderFlowRow(f) {
      var isEst = f.state.indexOf('ESTABLISHED') !== -1 || f.state.indexOf('ASSURED') !== -1;
      var stCls = isEst ? 'q-status-success' : 'q-status-info';
      var dotCls = isEst ? 'is-success' : 'is-info';
      var isV6Flow = f.family === 'ipv6' || f.srcIp.indexOf(':') !== -1 || f.dstIp.indexOf(':') !== -1;
      var fmtEp = function (ip, port) {
        if (!port || port === '—') return ip;
        return ip.indexOf(':') !== -1 ? ('[' + ip + ']:' + port) : (ip + ':' + port);
      };
      var srcEndpoint = fmtEp(f.srcIp, f.srcPort);
      var dstEndpoint = fmtEp(f.dstIp, f.dstPort);
      var srcHost = resolveHostLabel(f.srcIp, localMap);
      var dstHost = resolveHostLabel(f.dstIp, localMap);

      var isStateless = f.rawProto === 'icmp' || f.rawProto === 'icmpv6' || f.rawProto === 'udp';
      var killTitle = isStateless
        ? tr('flows.kill_stateless_title', 'Reset conntrack state (ICMP/UDP are connectionless; open Inspector to block in Firewall)')
        : tr('flows.kill_tcp_title', 'Terminate TCP session (drop conntrack state)');

      var sf = findSmartFlow(f);
      var liveRate = sf ? formatFlowRate((sf.rx_bps || 0) + (sf.tx_bps || 0)) : '';
      var dscpHtml = sf ? ('<span class="q-rule-desc">' + renderDscpChip(sf, esc) + '</span>') : '';

      return (
        '<tr>' +
        '  <td><span class="ui label q-badge-square q-mono">' + esc(f.protocol) + '</span>' + (isV6Flow ? ' <span class="ui mini label q-status-info q-badge-square q-mono">v6</span>' : '') + '</td>' +
        '  <td class="q-mono">' + esc(srcEndpoint) + (srcHost ? '<span class="q-rule-desc">' + esc(srcHost) + '</span>' : '') + '</td>' +
        '  <td class="q-mono">' + esc(dstEndpoint) + (dstHost ? '<span class="q-rule-desc">' + esc(dstHost) + '</span>' : '') + '</td>' +
        '  <td><span class="ui label ' + fmt.zoneBadgeClass(f.zone) + ' q-badge-square q-mono">' + esc(fmt.zoneLabel(f.zone)) + '</span></td>' +
        '  <td><span class="ui label ' + stCls + '"><span class="q-status-dot ' + dotCls + '"></span>' + esc(f.state) + '</span>' + dscpHtml + '</td>' +
        '  <td class="q-mono"><strong>' + formatTransferMb(f.bytesMb) + '</strong><span class="q-rule-desc">' + esc(tr('flows.pkts_short', { count: fmt.number(f.packets) }, '{count} pkts')) + (liveRate ? (' · ' + esc(liveRate)) : '') + '</span></td>' +
        '  <td class="q-mono q-text-secondary" title="' + esc(tr('flows.ttl_title', 'Remaining connection tracking TTL')) + '">' + esc(tr('flows.expires_in', { duration: formatDuration(f.timeoutSec) }, 'Expires {duration}')) + '</td>' +
        '  <td><div class="q-row-actions">' +
        '    <button type="button" class="ui mini icon button q-btn-ghost q-fl-inspect-btn" data-id="' + esc(f.id) + '" title="' + esc(tr('flows.inspect_flow', 'Inspect flow')) + '" aria-label="' + esc(tr('flows.inspect_flow_aria', { src: srcEndpoint, dst: dstEndpoint }, 'Inspect flow {src} to {dst}')) + '"><i data-lucide="eye" class="q-icon q-icon-sm"></i></button>' +
        '    <button type="button" class="ui mini icon button q-btn-ghost q-fl-kill-btn" data-id="' + esc(f.id) + '" title="' + esc(killTitle) + '" aria-label="' + esc(tr('flows.terminate_flow_aria', { src: srcEndpoint, dst: dstEndpoint }, 'Terminate flow {src} to {dst}')) + '"><i data-lucide="trash-2" class="q-icon q-icon-sm q-text-danger"></i></button>' +
        '  </div></td>' +
        '</tr>'
      );
    }

    if (Hive.lazy && Hive.lazy.renderTableRows) {
      Hive.lazy.renderTableRows($tbody, capped, renderFlowRow, {
        batchSize: 50,
        colspan: 8,
        onBatchRendered: function (el) {
          if (Hive.icons) Hive.icons.render(el);
        }
      });
    } else {
      $tbody.html(capped.map(renderFlowRow).join(''));
      if (Hive.icons) Hive.icons.render($tbody[0]);
    }
  }

  function openInspectModal(id) {
    var f = state.flows.find(function (x) { return x.id === id; });
    if (!f) return;
    var esc = Hive.format.escapeHtml;
    var localMap = buildLocalHostMap();
    var srcHost = resolveHostLabel(f.srcIp, localMap);
    var dstHost = resolveHostLabel(f.dstIp, localMap);
    var isStateless = f.rawProto === 'icmp' || f.rawProto === 'icmpv6' || f.rawProto === 'udp';
    $('#q-fi-kill-btn').attr('data-id', f.id);
    $('#q-fi-block-btn').attr('data-id', f.id);
    $('#q-fi-kill-label').text(isStateless ? tr('flows.reset_state_only', 'Reset State Only') : tr('flows.terminate_tcp_session', 'Terminate TCP Session'));
    $('#q-fi-details').html(
      '<div class="q-kv-row"><span class="q-kv-label">' + esc(tr('flows.field_protocol', 'Protocol')) + '</span><span class="q-kv-value q-mono">' + esc(f.protocol) + (isStateless ? ' <span class="q-text-muted">(' + esc(tr('flows.connectionless', 'connectionless')) + ')</span>' : ' <span class="q-text-muted">(' + esc(tr('flows.stateful', 'stateful')) + ')</span>') + '</span></div>' +
      '<div class="q-kv-row"><span class="q-kv-label">' + esc(tr('flows.field_source', 'Source')) + '</span><span class="q-kv-value q-mono">' + esc(f.srcIp + (f.srcPort !== '—' ? ':' + f.srcPort : '')) + (srcHost ? ' <span class="q-text-muted">(' + esc(srcHost) + ')</span>' : '') + '</span></div>' +
      '<div class="q-kv-row"><span class="q-kv-label">' + esc(tr('flows.field_destination', 'Destination')) + '</span><span class="q-kv-value q-mono">' + esc(f.dstIp + (f.dstPort !== '—' ? ':' + f.dstPort : '')) + (dstHost ? ' <span class="q-text-muted">(' + esc(dstHost) + ')</span>' : '') + '</span></div>' +
      '<div class="q-kv-row"><span class="q-kv-label">' + esc(tr('flows.field_state_timeout', 'State / Timeout')) + '</span><span class="q-kv-value q-mono">' + esc(f.state) + ' · ' + formatDuration(f.timeoutSec) + '</span></div>' +
      '<div class="q-kv-row"><span class="q-kv-label">' + esc(tr('flows.field_counters', 'Counters')) + '</span><span class="q-kv-value q-mono">' + formatTransferMb(f.bytesMb) + ' · ' + esc(tr('flows.pkts_short', { count: Hive.format.number(f.packets) }, '{count} pkts')) + '</span></div>' +
      (function () {
        var sf = findSmartFlow(f);
        if (!sf) return '';
        return '<div class="q-kv-row"><span class="q-kv-label">' + esc(tr('flows.field_smart_qos', 'Smart QoS (eBPF)')) + '</span><span class="q-kv-value q-mono">' + esc(sf.dscp_name || 'CS0') + ' (DSCP ' + Number(sf.dscp || 0) + ') · ' + esc(sf.tin || 'best_effort') + ' · ' + esc(sf.reason || 'default') + ' · ' + esc(tr('flows.smart_qos_metrics', { pps: Number(sf.pps || 0), avg: Number(sf.avg_pkt_len || 0) }, '{pps} pps · avg {avg} B')) + '</span></div>';
      })() +
      (isStateless
        ? '<div class="ui info message" style="margin-top:10px;margin-bottom:0;font-size:12px;">' + esc(tr('flows.stateless_note', { proto: f.protocol, action: tr('flows.block_in_firewall', 'Block in Firewall') }, 'Resetting state clears the kernel conntrack/NAT entry. Because {proto} is connectionless, active senders (like a running ping) will recreate a flow unless blocked via "{action}".')) + '</div>'
        : '') +
      '<div style="margin-top:8px;"><span class="q-kv-label" style="display:block;margin-bottom:4px;">' + esc(tr('flows.field_kernel_entry', 'Kernel Entry')) + '</span><pre class="q-code-block" style="white-space:pre-wrap;word-break:break-all;font-size:11px;">' + esc(f.raw) + '</pre></div>'
    );
    Hive.ui.openModal('#q-flow-inspect-modal');
  }

  function startTicker() {
    stopTicker();
    if (!state.liveEnabled) return;
    var token = state.mountToken;
    state.timerId = window.setInterval(function () {
      if (document.hidden || !state.$root || token !== state.mountToken || $('#q-flow-inspect-modal').hasClass('active')) return;
      if (state.$root.find('#q-fl-tbody:hover').length) return;
      if (window.getSelection && String(window.getSelection() || '').trim()) return;
      Promise.all([
        Hive.services.flows.list(),
        (Hive.services.sqm && Hive.services.sqm.getSmart ? Hive.services.sqm.getSmart().catch(function () { return null; }) : Promise.resolve(null))
      ]).then(function (arr) {
        if (!state.$root || token !== state.mountToken) return;
        state.flows = arr[0] || [];
        indexSmartFlows(arr[1]);
        updateSummaryAndTable();
        triggerRdnsLookupIfNeeded();
      }).catch(function () {});
    }, 4000);
  }

  function stopTicker() {
    if (state.timerId) {
      window.clearInterval(state.timerId);
      state.timerId = null;
    }
  }

  function mount($container) {
    state.mountToken += 1;
    var token = state.mountToken;
    state.$root = $container;
    state.search = (Hive.router && Hive.router.getQueryParam) ? (Hive.router.getQueryParam('q') || '') : '';
    state.zone = 'all';
    state.proto = 'all';
    state.flowState = 'all';
    state.rdnsLoading = false;
    cleanupDetachedModals();

    Promise.all([
      Hive.services.flows.list(),
      (Hive.services.sqm && Hive.services.sqm.getSmart ? Hive.services.sqm.getSmart().catch(function () { return null; }) : Promise.resolve(null))
    ]).then(function (arr) {
      if (!state.$root || token !== state.mountToken) return;
      state.flows = arr[0] || [];
      indexSmartFlows(arr[1]);

      var esc = Hive.format.escapeHtml;
      var html =
        '<div class="q-page-header">' +
        '  <div>' +
        '    <h1 class="q-page-title">' + esc(tr('flows.title', 'Active Connections')) + '</h1>' +
        '    <p class="q-page-subtitle">' + esc(tr('flows.subtitle', 'Real-time network session monitor with reverse-DNS hostname lookup, protocol distribution, and selective connection termination.')) + '</p>' +
        '  </div>' +
        '</div>' +

        '<div class="q-kpi-grid">' +
        '  <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('flows.kpi_active_sessions', 'Active Sessions')) + '</span><span class="q-kpi-icon"><i data-lucide="waves" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-fl-kpi-active">0</div><div class="q-kpi-sub"><span id="q-fl-kpi-total"></span><span>' + esc(tr('flows.kpi_state_table', 'State Table')) + '</span></div></div>' +
        '  <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('flows.kpi_established', 'Established / Assured')) + '</span><span class="q-kpi-icon"><i data-lucide="check-circle-2" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-fl-kpi-est">0</div><div class="q-kpi-sub"><span>' + esc(tr('flows.kpi_verified_2way', 'Verified 2-way')) + '</span><span class="q-text-success">' + esc(tr('common.active', 'Active')) + '</span></div></div>' +
        '  <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('flows.kpi_tracked_volume', 'Tracked Volume')) + '</span><span class="q-kpi-icon"><i data-lucide="activity" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-fl-kpi-vol">0 MB</div><div class="q-kpi-sub"><span id="q-fl-kpi-pkts"></span><span>' + esc(tr('flows.kpi_accounted', 'Accounted')) + '</span></div></div>' +
        '  <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('flows.kpi_top_zone', 'Top Source Zone')) + '</span><span class="q-kpi-icon"><i data-lucide="network" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" style="font-size:18px;" id="q-fl-kpi-top-zone">—</div><div class="q-kpi-sub"><span id="q-fl-kpi-top-vol">—</span><span>' + esc(tr('flows.kpi_origin', 'Origin')) + '</span></div></div>' +
        '</div>' +

        '<div class="q-card" style="margin-bottom: var(--q-space-5);">' +
        '  <div class="q-card-header" style="margin-bottom:var(--q-space-3);padding-bottom:var(--q-space-2);">' +
        '    <div><h2 class="q-card-title" style="font-size:var(--q-text-base);">' + esc(tr('flows.proto_dist_title', 'Live Protocol Distribution (L4)')) + '</h2></div>' +
        '    <span class="ui label q-mono" id="q-fl-count"></span>' +
        '  </div>' +
        '  <div class="q-proto-bar" role="img" aria-label="' + esc(tr('flows.proto_dist_aria', 'Protocol distribution')) + '">' +
        '    <div class="q-proto-seg is-tcp" id="q-fl-seg-tcp"></div>' +
        '    <div class="q-proto-seg is-udp" id="q-fl-seg-udp"></div>' +
        '    <div class="q-proto-seg is-icmp" id="q-fl-seg-icmp"></div>' +
        '    <div class="q-proto-seg is-vpn" id="q-fl-seg-vpn"></div>' +
        '  </div>' +
        '  <div class="q-proto-legend">' +
        '    <span class="q-legend-item"><span class="q-legend-dot is-rx"></span> TCP <strong class="q-mono" id="q-fl-leg-tcp"></strong></span>' +
        '    <span class="q-legend-item"><span class="q-legend-dot is-tx"></span> UDP <strong class="q-mono" id="q-fl-leg-udp"></strong></span>' +
        '    <span class="q-legend-item"><span class="q-legend-dot is-icmp"></span> ICMP <strong class="q-mono" id="q-fl-leg-icmp"></strong></span>' +
        '    <span class="q-legend-item"><span class="q-legend-dot is-vpn"></span> ' + esc(tr('flows.proto_other', 'Other')) + ' <strong class="q-mono" id="q-fl-leg-vpn"></strong></span>' +
        '  </div>' +
        '</div>' +

        '<div class="q-toolbar">' +
        '  <div class="q-toolbar-left">' +
        '    <div class="ui input q-input-icon"><i data-lucide="search" class="q-icon"></i><input type="search" id="q-fl-search" aria-label="' + esc(tr('flows.search_aria', 'Search active connections')) + '" value="' + esc(state.search || '') + '" placeholder="' + esc(tr('flows.search_placeholder', 'Search IP, host, port, state...')) + '"></div>' +
        '    <div class="ui selection dropdown" id="q-fl-zone-dd" data-q-manual-init style="min-width:130px;"><input type="hidden" value="all"><i class="dropdown icon"></i><div class="text">' + esc(tr('flows.all_zones', 'All Zones')) + '</div><div class="menu"><div class="item" data-value="all">' + esc(tr('flows.all_zones', 'All Zones')) + '</div><div class="item" data-value="lan">LAN</div><div class="item" data-value="wan">WAN</div><div class="item" data-value="vpn">VPN</div></div></div>' +
        '    <div class="ui selection dropdown" id="q-fl-proto-dd" data-q-manual-init style="min-width:120px;"><input type="hidden" value="all"><i class="dropdown icon"></i><div class="text">' + esc(tr('flows.all_protos', 'All Protos')) + '</div><div class="menu"><div class="item" data-value="all">' + esc(tr('flows.all_protos', 'All Protos')) + '</div><div class="item" data-value="TCP">TCP</div><div class="item" data-value="UDP">UDP</div><div class="item" data-value="ICMP">ICMP / v6</div></div></div>' +
        '    <div class="ui selection dropdown" id="q-fl-state-dd" data-q-manual-init style="min-width:150px;"><input type="hidden" value="all"><i class="dropdown icon"></i><div class="text">' + esc(tr('flows.all_states', 'All States')) + '</div><div class="menu"><div class="item" data-value="all">' + esc(tr('flows.all_states', 'All States')) + '</div><div class="item" data-value="ESTABLISHED">ESTABLISHED</div><div class="item" data-value="TIME_WAIT">TIME_WAIT</div><div class="item" data-value="ASSURED">ASSURED</div></div></div>' +
        '  </div>' +
        '  <div class="q-toolbar-right">' +
        '    <button type="button" class="ui small primary button" id="q-fl-rdns-toggle" aria-pressed="true">' +
        '      <i data-lucide="globe" class="q-icon q-icon-sm"></i>' +
        '      <span id="q-fl-rdns-label">' + esc(tr('flows.rdns_active', 'rDNS Active')) + '</span>' +
        '    </button>' +
        '    <button type="button" class="ui small secondary button" id="q-fl-live-toggle" aria-pressed="true">' +
        '      <span id="q-fl-live-icon"><i data-lucide="pause" class="q-icon q-icon-sm"></i></span>' +
        '      <span id="q-fl-live-label">' + esc(tr('flows.pause_refresh', 'Pause Refresh')) + '</span>' +
        '    </button>' +
        '    <button type="button" class="ui small basic negative button" id="q-fl-flush-btn"><i data-lucide="trash-2" class="q-icon q-icon-sm"></i><span>' + esc(tr('flows.flush_all', 'Flush All Flows')) + '</span></button>' +
        '  </div>' +
        '</div>' +

        '<div class="q-table-wrap">' +
        '  <table class="ui selectable striped table">' +
        '    <thead><tr><th>' + esc(tr('flows.col_proto', 'Proto')) + '</th><th>' + esc(tr('flows.col_source', 'Source')) + '</th><th>' + esc(tr('flows.col_destination', 'Destination')) + '</th><th>' + esc(tr('flows.col_origin', 'Origin')) + '</th><th>' + esc(tr('common.state', 'State')) + '</th><th>' + esc(tr('flows.col_volume', 'Volume')) + '</th><th>' + esc(tr('flows.col_timeout', 'Timeout')) + '</th><th style="width:84px;">' + esc(tr('common.actions', 'Actions')) + '</th></tr></thead>' +
        '    <tbody id="q-fl-tbody"></tbody>' +
        '  </table>' +
        '</div>' +
        renderModalsHtml();

      $container.html(html);
      if (Hive.icons) Hive.icons.render();
      if (Hive.ui) Hive.ui.init($container);

      $('#q-fl-zone-dd').dropdown({ onChange: function (v) { state.zone = v || 'all'; updateSummaryAndTable(); } });
      $('#q-fl-proto-dd').dropdown({ onChange: function (v) { state.proto = v || 'all'; updateSummaryAndTable(); } });
      $('#q-fl-state-dd').dropdown({ onChange: function (v) { state.flowState = v || 'all'; updateSummaryAndTable(); } });

      updateSummaryAndTable();
      triggerRdnsLookupIfNeeded();
      startTicker();

      if (Hive.services && Hive.services.ensureDomain) {
        Promise.all([
          Hive.services.ensureDomain('dhcpDns').catch(function () { }),
          Hive.services.ensureDomain('vpn').catch(function () { })
        ]).then(function () {
          if (!state.$root || token !== state.mountToken) return;
          updateSummaryAndTable();
        });
      }
    }).catch(function (err) {
      if (!state.$root || token !== state.mountToken) return;
      var esc = Hive.format.escapeHtml;
      state.$root.html(
        '<div class="ui negative message"><div class="header">' + esc(tr('flows.load_error_title', 'Unable to Load Active Connections')) + '</div><p>' +
        esc((err && err.message) || tr('flows.load_error_msg', 'Failed to read kernel conntrack sessions.')) +
        '</p></div>'
      );
    });

    $container.on('input.qFlows', '#q-fl-search', function () {
      state.search = $.trim($(this).val());
      updateSummaryAndTable();
    });

    $container.on('click.qFlows', '#q-fl-rdns-toggle', function () {
      state.rdnsEnabled = !state.rdnsEnabled;
      updateSummaryAndTable();
      if (state.rdnsEnabled) {
        triggerRdnsLookupIfNeeded();
      }
    });

    $container.on('click.qFlows', '#q-fl-live-toggle', function () {
      state.liveEnabled = !state.liveEnabled;
      if (state.liveEnabled) startTicker();
      else stopTicker();
      updateSummaryAndTable();
    });

    $container.on('click.qFlows', '#q-fl-flush-btn', function () {
      Hive.ui.confirm({
        title: tr('flows.flush_confirm_title', 'Flush Conntrack State Table'),
        message: tr('flows.flush_confirm_msg', 'Flush the entire nf_conntrack table? Active LAN/WAN TCP and VPN sessions may briefly reset.'),
        confirmText: tr('flows.flush_all', 'Flush All Flows'),
        danger: true,
        onConfirm: function () {
          Hive.services.flows
            .flushAll()
            .then(function (res) {
              var list = Array.isArray(res) ? res : ((res && res.flows) || []);
              var prevCount = (res && res.meta && res.meta.flushed_before !== undefined) ? Number(res.meta.flushed_before) : 0;
              state.flows = list;
              updateSummaryAndTable();
              Hive.ui.notify({
                title: tr('flows.flush_done_title', 'Conntrack Table Flushed'),
                message: prevCount
                  ? tr('flows.flush_done_msg_count', { count: prevCount }, 'Cleared {count} kernel tracking entries. Ongoing connectionless or newly initiated traffic will create fresh flows.')
                  : tr('flows.flush_done_msg', 'Cleared active kernel tracking entries. Ongoing connectionless or newly initiated traffic will create fresh flows.'),
                type: 'warning',
                displayTime: 5000
              });
            })
            .catch(function (err) {
              Hive.ui.notify({ title: tr('flows.flush_fail_title', 'Flush Failed'), message: err.message, type: 'error' });
            });
        }
      });
    });

    $container.on('click.qFlows', '.q-fl-inspect-btn', function () {
      openInspectModal($(this).attr('data-id'));
    });

    function executeKillFlow(target, $btn) {
      if ($btn && $btn.length) $btn.addClass('loading disabled').prop('disabled', true);
      Hive.services.flows
        .terminate(target)
        .then(function (res) {
          $('#q-flow-inspect-modal').modal('hide');
          state.flows = Hive.store.getState().flows || [];
          updateSummaryAndTable();
          var deleted = res && res.deleted !== undefined ? Number(res.deleted) : 1;
          var stateless = Boolean(res && res.stateless);
          if (deleted === 0) {
            Hive.ui.notify({
              title: tr('flows.expired_title', 'Flow Already Expired'),
              message: tr('flows.expired_msg', { src: target.srcIp, dst: target.dstIp }, '{src} → {dst} had already expired from kernel conntrack.'),
              type: 'info'
            });
          } else if (stateless) {
            Hive.ui.notify({
              title: tr('flows.stateless_reset_title', { proto: target.protocol }, 'Conntrack State Reset ({proto})'),
              message: tn('flows.stateless_reset_msg', deleted, { proto: target.protocol }, 'Cleared {count} {proto} state entry. Because {proto} is connectionless, active senders will recreate a flow unless blocked in Firewall.', 'Cleared {count} {proto} state entries. Because {proto} is connectionless, active senders will recreate a flow unless blocked in Firewall.'),
              type: 'warning',
              displayTime: 6000
            });
          } else {
            Hive.ui.notify({
              title: tr('flows.tcp_terminated_title', 'TCP Session Terminated'),
              message: tn('flows.tcp_terminated_msg', deleted, { src: target.srcIp, dst: target.dstIp }, 'Dropped {src} → {dst} ({count} state removed; strict conntrack blocks mid-stream packets).', 'Dropped {src} → {dst} ({count} states removed; strict conntrack blocks mid-stream packets).'),
              type: 'warning',
              displayTime: 4500
            });
          }
        })
        .catch(function (err) {
          Hive.ui.notify({ title: tr('flows.terminate_fail_title', 'Terminate Failed'), message: (err && err.message) || tr('flows.terminate_fail_msg', 'Could not remove conntrack entry.'), type: 'error' });
        })
        .finally(function () {
          if ($btn && $btn.length) $btn.removeClass('loading disabled').prop('disabled', false);
        });
    }

    function blockFlowInFirewall(id, $btn) {
      var target = state.flows.find(function (x) { return x.id === id; });
      if (!target) return;
      var proto = target.rawProto === 'icmp' ? 'icmp' : (target.rawProto === 'icmpv6' ? 'icmpv6' : (target.rawProto === 'udp' ? 'udp' : 'tcp'));
      var hasPort = (proto === 'tcp' || proto === 'udp') && target.dstPort && target.dstPort !== '—';
      var stNow = Hive.store ? Hive.store.getState() : {};
      var routerIps = [];
      if (stNow.lanConfig && stNow.lanConfig.ip) routerIps.push(stNow.lanConfig.ip);
      (stNow.interfaces || []).forEach(function (i) {
        if (i && i.ipv4 && i.ipv4 !== '—') routerIps.push(String(i.ipv4).split('/')[0]);
      });
      var isRouterTarget = routerIps.indexOf(target.dstIp) !== -1;
      var chain = isRouterTarget ? 'input' : 'outbound';
      var flowDesc = target.protocol + ' ' + target.srcIp + ' → ' + target.dstIp + (hasPort ? ':' + target.dstPort : '');

      Hive.ui.confirm({
        title: tr('flows.block_confirm_title', 'Block Connection in Firewall?'),
        message: tr('flows.block_confirm_msg', { chain: chain.toUpperCase(), flow: flowDesc }, 'Create an active {chain} DROP firewall rule for {flow} and terminate its current session?'),
        confirmText: tr('flows.block_in_firewall', 'Block in Firewall'),
        danger: true,
        onConfirm: function () {
          var rulePayload = {
            name: 'Block ' + target.protocol + ' ' + target.srcIp + ' -> ' + target.dstIp + (hasPort ? ':' + target.dstPort : ''),
            chain: chain,
            action: 'drop',
            protocol: proto,
            src_addr: target.srcIp,
            dst_addr: target.dstIp,
            dst_port: hasPort ? String(target.dstPort) : '',
            enabled: true,
            log: false
          };
          if ($btn && $btn.length) $btn.addClass('loading disabled').prop('disabled', true);
          Hive.api
            .request('/firewall/rules', { method: 'POST', body: rulePayload })
            .then(function () {
              var syncFw = (Hive.services && Hive.services.firewall && Hive.services.firewall.getOverview)
                ? Hive.services.firewall.getOverview().catch(function () { return null; })
                : Promise.resolve(null);
              return Promise.all([Hive.services.flows.list(), syncFw]);
            })
            .then(function (arr) {
              $('#q-flow-inspect-modal').modal('hide');
              state.flows = (arr && arr[0]) || [];
              updateSummaryAndTable();
              Hive.ui.notify({
                title: tr('flows.block_done_title', 'Flow Blocked in Firewall'),
                message: tr('flows.block_done_msg', { chain: chain, flow: flowDesc }, 'Added {chain} DROP rule for {flow} and flushed active state.'),
                type: 'success',
                displayTime: 5500
              });
            })
            .catch(function (err) {
              Hive.ui.notify({ title: tr('flows.block_fail_title', 'Block Failed'), message: (err && err.message) || tr('flows.block_fail_msg', 'Could not create firewall block rule.'), type: 'error' });
            })
            .finally(function () {
              if ($btn && $btn.length) $btn.removeClass('loading disabled').prop('disabled', false);
            });
        }
      });
    }

    function killFlowById(id, $btn) {
      var target = state.flows.find(function (x) { return x.id === id; });
      if (!target) return;
      var lanIp = (Hive.store.getState().lanConfig && Hive.store.getState().lanConfig.ip) || '192.168.10.1';
      var isMgmt =
        (target.dstIp === lanIp || target.dstIp === window.location.hostname) &&
        (String(target.dstPort) === '443' || String(target.dstPort) === '22');
      if (isMgmt) {
        Hive.ui.confirm({
          title: tr('flows.mgmt_confirm_title', 'Terminate Management Session?'),
          message: tr('flows.mgmt_confirm_msg', { port: target.dstPort, ip: target.dstIp }, 'This flow targets router port :{port} ({ip}). Terminating it may disconnect your active Web UI or SSH session.'),
          confirmText: tr('flows.terminate_flow', 'Terminate Flow'),
          danger: true,
          onConfirm: function () {
            executeKillFlow(target, $btn);
          }
        });
        return;
      }
      executeKillFlow(target, $btn);
    }

    $container.on('click.qFlows', '.q-fl-kill-btn', function () {
      killFlowById($(this).attr('data-id'), $(this));
    });

    $(document).on('click.qFlowsModal', '#q-fi-kill-btn', function () {
      killFlowById($(this).attr('data-id'), $(this));
    });

    $(document).on('click.qFlowsModal', '#q-fi-block-btn', function () {
      blockFlowInFirewall($(this).attr('data-id'), $(this));
    });
  }

  function unmount() {
    state.mountToken += 1;
    stopTicker();
    $(document).off('.qFlowsModal');
    cleanupDetachedModals();
    if (Hive.lazy && state.$root) {
      Hive.lazy.disconnect(state.$root);
    }
    if (state.$root) {
      state.$root.off('.qFlows');
      state.$root = null;
    }
  }

  Hive.router.register('/overview/flows', {
    title: 'Active Connections',
    group: 'Overview',
    mount: mount,
    unmount: unmount
  });
})(window, window.jQuery);

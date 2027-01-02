/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2027 Y.A.C. (yalcer)
   Project: NetBeeRF (https://github.com/yalcer/NetBee)

   Hive — Waggle Actions Module (/system/waggle)
   Shortcuts-style router automation engine (replaces BusyBox crond):
   When (Schedule/Event/Metric/Manual) -> If (Conditions) -> Do (Actions).
   ========================================================================== */
(function (window, $) {
  'use strict';

  var Hive = window.Hive;

  function tr(k, params, fb) {
    return Hive.i18n ? Hive.i18n.t(k, params, fb) : (typeof params === 'string' ? params : (fb || k));
  }

  function tn(k, count, params, fbOne, fbOther) {
    return Hive.i18n ? Hive.i18n.tn(k, count, params, fbOne, fbOther) : (count === 1 ? fbOne : fbOther);
  }

  var POPULAR_SERVICES = ['youtube', 'tiktok', 'instagram', 'facebook', 'roblox', 'discord', 'netflix', 'twitch'];

  var WEEKDAY_KEYS = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'];

  var TRIGGER_GROUPS = [
    { id: 'all', cats: null },
    { id: 'schedule', cats: ['schedule'] },
    { id: 'network', cats: ['network'] },
    { id: 'devices', cats: ['devices'] },
    { id: 'vpn', cats: ['vpn'] },
    { id: 'traffic_sec', cats: ['traffic', 'security'] },
    { id: 'system', cats: ['system'] }
  ];

  var ACTION_GROUPS = [
    { id: 'all', cats: null },
    { id: 'devices', cats: ['devices'] },
    { id: 'vpn', cats: ['vpn'] },
    { id: 'dns', cats: ['dns'] },
    { id: 'net_qos', cats: ['network', 'qos'] },
    { id: 'sys_notify', cats: ['notify', 'system'] },
    { id: 'flow', cats: ['flow'] }
  ];

  function weekdayShortLabel(key) {
    switch (key) {
      case 'mon': return tr('common.day_mon', 'Mon');
      case 'tue': return tr('common.day_tue', 'Tue');
      case 'wed': return tr('common.day_wed', 'Wed');
      case 'thu': return tr('common.day_thu', 'Thu');
      case 'fri': return tr('common.day_fri', 'Fri');
      case 'sat': return tr('common.day_sat', 'Sat');
      case 'sun': return tr('common.day_sun', 'Sun');
      default: return key;
    }
  }

  function pickerGroupLabel(id) {
    switch (id) {
      case 'all': return tr('common.all', 'All');
      case 'schedule': return tr('waggle.cat_schedule', 'Schedule');
      case 'network': return tr('waggle.cat_network', 'Network');
      case 'devices': return tr('waggle.cat_devices', 'Devices');
      case 'vpn': return tr('waggle.cat_vpn', 'VPN');
      case 'traffic_sec': return tr('waggle.cat_traffic_sec', 'Traffic & DNS');
      case 'system': return tr('waggle.cat_system', 'System');
      case 'dns': return tr('waggle.cat_dns', 'DNS & AdBlock');
      case 'net_qos': return tr('waggle.cat_net_qos', 'Network & QoS');
      case 'sys_notify': return tr('waggle.cat_sys_notify', 'Notify & System');
      case 'flow': return tr('waggle.cat_flow', 'Flow');
      default: return id;
    }
  }

  var state = {
    $root: null,
    mountToken: 0,
    catalog: null,
    rules: [],
    stats: {},
    summary: {},
    runs: [],
    maxRules: 48,
    lanDevices: [],
    filter: 'all',
    runsRuleFilter: '',
    runsStatusFilter: '',
    expandedRunId: null,
    // Builder draft & picker state
    draft: null,
    editingId: null,
    trigPickerOpen: false,
    trigCat: 'all',
    trigSearch: '',
    actPickerTarget: null, // null = closed, 'add' = append, number = replace step index
    actCat: 'all',
    actSearch: '',
    lastPreviewRun: null
  };

  function pad2(n) {
    var num = Math.max(0, Math.floor(Number(n) || 0));
    return num < 10 ? ('0' + num) : String(num);
  }

  function categoryIcon(cat, type) {
    if (type === 'manual') return 'play';
    if (type === 'system.boot') return 'power';
    switch (cat) {
      case 'schedule': return 'calendar-clock';
      case 'network': return 'globe';
      case 'devices': return 'laptop';
      case 'traffic': return 'activity';
      case 'vpn': return 'lock-keyhole';
      case 'security':
      case 'dns': return 'shield';
      case 'qos': return 'gauge';
      case 'notify': return 'bell';
      case 'system': return 'cpu';
      case 'flow': return 'clock';
      default: return 'zap';
    }
  }

  function iconForTriggerType(type) {
    var item = findCatalogItem(state.catalog && state.catalog.triggers, type);
    return categoryIcon(item && item.category, type);
  }

  function cronDowName(d) {
    switch (String(d)) {
      case '0':
      case '7': return tr('common.day_sun', 'Sun');
      case '1': return tr('common.day_mon', 'Mon');
      case '2': return tr('common.day_tue', 'Tue');
      case '3': return tr('common.day_wed', 'Wed');
      case '4': return tr('common.day_thu', 'Thu');
      case '5': return tr('common.day_fri', 'Fri');
      case '6': return tr('common.day_sat', 'Sat');
      default: return String(d);
    }
  }

  function describeCronExpr(expr) {
    var parts = String(expr || '').trim().split(/\s+/);
    if (parts.length !== 5) return tr('waggle.cron_desc_custom', 'Custom cron schedule');
    var m = parts[0], h = parts[1], dom = parts[2], mon = parts[3], dow = parts[4];
    var mInt = /^\d{1,2}$/.test(m) ? Number(m) : -1;
    var hInt = /^\d{1,2}$/.test(h) ? Number(h) : -1;
    if (/^\*\/\d+$/.test(m) && h === '*' && dom === '*' && mon === '*' && dow === '*') {
      var stepM = Number(m.slice(2));
      return tn('waggle.cron_desc_every_min', stepM, null, 'Every minute', 'Every {count} minutes');
    }
    if (mInt >= 0 && h === '*' && dom === '*' && mon === '*' && dow === '*') {
      return tr('waggle.cron_desc_hourly', { min: pad2(mInt) }, 'Hourly at :{min}');
    }
    if (mInt >= 0 && /^\*\/\d+$/.test(h) && dom === '*' && mon === '*' && dow === '*') {
      var stepH = Number(h.slice(2));
      return tn('waggle.cron_desc_every_hours', stepH, { min: pad2(mInt) }, 'Every {count} hour at :{min}', 'Every {count} hours at :{min}');
    }
    if (mInt >= 0 && hInt >= 0 && dom === '*' && mon === '*' && dow === '*') {
      return tr('waggle.cron_desc_daily', { time: pad2(hInt) + ':' + pad2(mInt) }, 'Every day at {time}');
    }
    if (mInt >= 0 && hInt >= 0 && dom === '*' && mon === '*' && /^[0-7,-]+$/.test(dow)) {
      var label = dow === '1-5'
        ? tr('waggle.weekdays_mon_fri', 'Mon–Fri')
        : (dow === '0,6' || dow === '6,0'
          ? tr('waggle.weekdays_weekend', 'Sat–Sun')
          : dow.split(',').map(cronDowName).join(', '));
      return tr('waggle.cron_desc_weekly', { days: label, time: pad2(hInt) + ':' + pad2(mInt) }, 'Every {days} at {time}');
    }
    if (mInt >= 0 && hInt >= 0 && /^\d{1,2}$/.test(dom) && mon === '*' && dow === '*') {
      return tr('waggle.cron_desc_monthly', { day: Number(dom), time: pad2(hInt) + ':' + pad2(mInt) }, 'Monthly on day {day} at {time}');
    }
    return tr('waggle.cron_desc_custom', 'Custom cron schedule');
  }

  function findCatalogItem(list, type) {
    var arr = Array.isArray(list) ? list : [];
    for (var i = 0; i < arr.length; i++) {
      if (arr[i] && arr[i].type === type) return arr[i];
    }
    return null;
  }

  function triggerLabel(type) {
    var item = findCatalogItem(state.catalog && state.catalog.triggers, type);
    return (item && item.label) || type || '—';
  }

  function triggerDesc(type) {
    var item = findCatalogItem(state.catalog && state.catalog.triggers, type);
    return (item && item.desc) || '';
  }

  function conditionLabel(type) {
    var item = findCatalogItem(state.catalog && state.catalog.conditions, type);
    return (item && item.label) || type || '—';
  }

  function conditionDesc(type) {
    var item = findCatalogItem(state.catalog && state.catalog.conditions, type);
    return (item && item.desc) || '';
  }

  function actionLabel(type) {
    var item = findCatalogItem(state.catalog && state.catalog.actions, type);
    return (item && item.label) || type || '—';
  }

  function actionDesc(type) {
    var item = findCatalogItem(state.catalog && state.catalog.actions, type);
    return (item && item.desc) || '';
  }

  function triggerSummary(trig) {
    if (!trig) return '—';
    var p = trig.params || {};
    switch (trig.type) {
      case 'schedule.cron':
        return describeCronExpr(p.cron || '0 4 * * *');
      case 'schedule.interval':
        return tr('waggle.trig_sum_interval', { mins: p.every_minutes || 30 }, 'Every {mins}m');
      case 'system.boot':
        return tr('waggle.trig_sum_boot', { sec: p.delay_sec || 0 }, 'On Boot (+{sec}s)');
      case 'manual':
        return tr('waggle.trig_sum_manual', 'Manual Shortcut');
      case 'system.temp_high':
        return tr('waggle.trig_sum_temp', { c: p.threshold_c || 80 }, 'SoC Temp ≥ {c}°C');
      case 'system.resource_high':
        return String(p.metric || 'cpu').toUpperCase() + ' ≥ ' + (p.threshold_pct || 85) + '%';
      case 'wan.latency_high':
        return tr('waggle.trig_sum_latency', { ms: p.threshold_ms || 120 }, 'WAN Ping ≥ {ms} ms');
      case 'wan.throughput_high':
        return 'WAN ' + String(p.direction || 'rx').toUpperCase() + ' ≥ ' + (p.threshold_mbps || 100) + ' Mbps';
      case 'traffic.category_active':
        return tr('waggle.trig_sum_cat', { cat: p.category || 'game' }, 'eBPF {cat} active');
      case 'vpn.client_down':
      case 'vpn.client_up':
        return triggerLabel(trig.type) + ' (' + (p.iface || 'any') + ')';
      default:
        return triggerLabel(trig.type);
    }
  }

  function formatShortTime(iso) {
    if (!iso) return '—';
    var d = new Date(iso);
    if (isNaN(d.getTime())) return iso;
    var now = new Date();
    var sameDay = d.getFullYear() === now.getFullYear() && d.getMonth() === now.getMonth() && d.getDate() === now.getDate();
    if (sameDay) return pad2(d.getHours()) + ':' + pad2(d.getMinutes());
    return pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) + ' ' + pad2(d.getHours()) + ':' + pad2(d.getMinutes());
  }

  function ruleMatchesFilter(rule) {
    var f = state.filter || 'all';
    if (f === 'all') return true;
    if (f === 'disabled') return !rule.enabled;
    var tt = (rule.trigger && rule.trigger.type) || '';
    if (f === 'scheduled') return tt === 'schedule.cron' || tt === 'schedule.interval' || tt === 'system.boot';
    if (f === 'manual') return tt === 'manual';
    if (f === 'event') return tt !== 'schedule.cron' && tt !== 'schedule.interval' && tt !== 'system.boot' && tt !== 'manual';
    return true;
  }

  function cloneRule(r) {
    return JSON.parse(JSON.stringify(r));
  }

  function defaultRule() {
    return {
      id: '',
      name: '',
      description: '',
      icon: 'zap',
      color: 'amber',
      enabled: true,
      trigger: { type: 'schedule.cron', params: { cron: '0 4 * * *' } },
      condition_mode: 'all',
      conditions: [],
      actions: [{ type: 'log.record', params: { level: 'info', message: 'Rule {{rule.name}} executed at {{time}}' } }],
      cooldown_sec: 0
    };
  }

  function defaultParamsForTrigger(type) {
    switch (type) {
      case 'schedule.cron': return { cron: '0 4 * * *' };
      case 'schedule.interval': return { every_minutes: 30 };
      case 'system.boot': return { delay_sec: 15 };
      case 'wan.latency_high': return { threshold_ms: 120, for_sec: 30 };
      case 'wan.throughput_high': return { direction: 'rx', threshold_mbps: 150, for_sec: 30 };
      case 'device.connected':
      case 'device.disconnected': return { mac: '' };
      case 'device.traffic_high': return { ip_or_mac: '', threshold_mbps: 50, for_sec: 30 };
      case 'traffic.category_active': return { category: 'game', mac: '', for_sec: 15 };
      case 'vpn.client_down':
      case 'vpn.client_up': return { iface: 'any' };
      case 'vpn.peer_connected':
      case 'vpn.peer_disconnected': return { peer_id: 'any' };
      case 'dns.block_spike': return { threshold_per_min: 50 };
      case 'system.temp_high': return { threshold_c: 80, for_sec: 60 };
      case 'system.resource_high': return { metric: 'cpu', threshold_pct: 85, for_sec: 60 };
      case 'service.crashed': return { service: 'any' };
      default: return {};
    }
  }

  function defaultParamsForCondition(type) {
    switch (type) {
      case 'time.between': return { start: '22:00', end: '07:00', weekdays: ['mon', 'tue', 'wed', 'thu', 'fri'] };
      case 'wan.status': return { status: 'online' };
      case 'device.online': return { mac_or_ip: '' };
      case 'vpn.client_active': return { iface: 'wg1' };
      case 'adblock.enabled': return { enabled: true };
      case 'sqm.enabled': return { enabled: true };
      case 'traffic.category_busy': return { category: 'game' };
      case 'metric.compare': return { metric: 'temp_c', op: '>=', value: 75 };
      default: return {};
    }
  }

  function defaultParamsForAction(type) {
    switch (type) {
      case 'device.pause':
      case 'device.unpause': return { mac: '', ip: '', name: '' };
      case 'device.wol': return { mac: '' };
      case 'device.qos_tier': return { mac: '', tier: 'realtime' };
      case 'vpn.client_toggle': return { iface: 'wg1', enabled: true };
      case 'vpn.client_assign_device': return { ip: '', iface: 'wg1' };
      case 'vpn.server_toggle': return { enabled: true };
      case 'vpn.peer_toggle': return { peer_id: '', enabled: true };
      case 'adblock.toggle': return { enabled: true, pause_minutes: 0 };
      case 'adblock.service_set': return { services: ['tiktok', 'youtube'], block: true };
      case 'firewall.rule_toggle': return { rule_id: '', enabled: true };
      case 'firewall.port_forward_toggle': return { forward_id: '', enabled: true };
      case 'sqm.toggle': return { enabled: true };
      case 'sqm.set_bandwidth': return { download_kbit: 100000, upload_kbit: 50000 };
      case 'webhook.http': return { url: '', method: 'POST', content_type: 'application/json', body: '{"message":"NetBeeRF: {{rule.name}} triggered at {{time}}"}', allow_lan: false };
      case 'log.record': return { level: 'info', message: 'Rule {{rule.name}} ran at {{time}}' };
      case 'service.action': return { service: 'dropbear', action: 'restart' };
      case 'script.shell': return { script: '#!/bin/sh\necho "NetBeeRF Waggle Action ran at $(date)"\n' };
      case 'flow.delay': return { seconds: 5 };
      default: return {};
    }
  }

  function getStoreSnapshot() {
    return (Hive.store && Hive.store.getState && Hive.store.getState()) || {};
  }

  function renderDeviceSelectOptions(selectedVal, includeAny, useIp) {
    var esc = Hive.format.escapeHtml;
    var html = includeAny
      ? ('<option value="">' + esc(tr('waggle.any_device', 'Any LAN Device')) + '</option>')
      : ('<option value="">' + esc(tr('waggle.select_device_opt', 'Select connected LAN device…')) + '</option>');
    (state.lanDevices || []).forEach(function (d) {
      var val = useIp ? d.ip : (d.mac || d.ip);
      if (!val) return;
      var sel = String(selectedVal || '').toLowerCase() === String(val).toLowerCase() ? ' selected' : '';
      html += '<option value="' + esc(val) + '"' + sel + '>' + esc(d.displayName) + ' (' + esc(useIp ? d.ip : (d.ip + (d.mac ? ' · ' + d.mac : ''))) + ')</option>';
    });
    return html;
  }

  function renderTunnelSelectOptions(selectedVal, includeAny, includeDirect) {
    var esc = Hive.format.escapeHtml;
    var st = getStoreSnapshot();
    var clientMap = {};
    ((st.vpn && st.vpn.clients) || []).forEach(function (c) {
      var cfg = c && (c.config || c);
      if (cfg && cfg.interface && cfg.name) clientMap[cfg.interface] = cfg.name;
    });
    var list = [];
    if (includeAny) list.push('any');
    ['wg1', 'wg2', 'wg3', 'wg4', 'wg5', 'wg6'].forEach(function (w) { list.push(w); });
    if (includeDirect) list.push('direct');
    return list.map(function (w) {
      var lbl = w === 'any'
        ? tr('waggle.any_tunnel', 'Any Active Tunnel (wg1–wg6)')
        : (w === 'direct'
          ? tr('waggle.direct_wan', 'Direct ISP WAN (Remove from VPN)')
          : (clientMap[w] ? (w + ' — ' + clientMap[w]) : w));
      return '<option value="' + esc(w) + '"' + (String(selectedVal || '') === w ? ' selected' : '') + '>' + esc(lbl) + '</option>';
    }).join('');
  }

  function renderPeerSelectOptions(selectedVal, includeAny) {
    var esc = Hive.format.escapeHtml;
    var st = getStoreSnapshot();
    var peers = (st.vpn && st.vpn.wireguard && st.vpn.wireguard.peers) || [];
    var html = includeAny
      ? ('<option value="any"' + (!selectedVal || selectedVal === 'any' ? ' selected' : '') + '>' + esc(tr('waggle.any_peer', 'Any WireGuard Peer')) + '</option>')
      : ('<option value="">' + esc(tr('waggle.select_peer_opt', 'Select WireGuard peer…')) + '</option>');
    peers.forEach(function (p) {
      var val = p.id || p.name;
      if (!val) return;
      var sel = String(selectedVal || '') === String(val) ? ' selected' : '';
      html += '<option value="' + esc(val) + '"' + sel + '>' + esc(p.name || val) + (p.allowedIps ? ' (' + esc(p.allowedIps) + ')' : '') + '</option>';
    });
    return html;
  }

  function renderFwRuleOptions(selectedVal) {
    var esc = Hive.format.escapeHtml;
    var st = getStoreSnapshot();
    var rules = (st.firewall && st.firewall.rules) || [];
    var html = '<option value="">' + esc(tr('waggle.select_fw_rule_opt', 'Select firewall rule…')) + '</option>';
    rules.forEach(function (r) {
      var sel = String(selectedVal || '') === String(r.id) ? ' selected' : '';
      html += '<option value="' + esc(r.id) + '"' + sel + '>' + esc(r.description || r.id) + ' (' + esc(r.id) + ')</option>';
    });
    return html;
  }

  function renderPortForwardOptions(selectedVal) {
    var esc = Hive.format.escapeHtml;
    var st = getStoreSnapshot();
    var list = (st.nat && st.nat.forwards) || [];
    var html = '<option value="">' + esc(tr('waggle.select_pf_opt', 'Select port forward…')) + '</option>';
    list.forEach(function (pf) {
      var sel = String(selectedVal || '') === String(pf.id) ? ' selected' : '';
      html += '<option value="' + esc(pf.id) + '"' + sel + '>' + esc(pf.name || pf.id) + ' (' + esc(pf.extPort || '') + ' → ' + esc(pf.intIp || '') + ')</option>';
    });
    return html;
  }

  function triggerNeedsCooldown(type) {
    return type !== 'schedule.cron' && type !== 'manual' && type !== 'system.boot';
  }

  function renderTriggerParamsHtml(trig, cooldownSec) {
    var esc = Hive.format.escapeHtml;
    var p = (trig && trig.params) || {};
    var inner = '';
    switch (trig.type) {
      case 'schedule.cron': {
        var expr = String(p.cron || '0 4 * * *').trim();
        var presets = [
          { expr: '0 4 * * *', label: tr('waggle.preset_daily_04', 'Daily 04:00') },
          { expr: '0 22 * * 1-5', label: tr('waggle.preset_weeknights', 'Weeknights 22:00') },
          { expr: '0 4 * * 0', label: tr('waggle.preset_sun_04', 'Sun 04:00') },
          { expr: '*/30 * * * *', label: tr('waggle.preset_30m', 'Every 30m') },
          { expr: '0 */6 * * *', label: tr('waggle.preset_6h', 'Every 6h') }
        ];
        inner =
          '<div class="q-waggle-cron-presets">' +
          '  <span class="q-text-muted" style="font-size:12px;">' + esc(tr('waggle.quick_presets', 'Presets:')) + '</span>' +
          presets.map(function (pr) {
            return '<button type="button" class="ui mini ' + (expr === pr.expr ? 'primary' : 'basic') + ' button q-wg-cron-preset" data-expr="' + esc(pr.expr) + '">' + esc(pr.label) + '</button>';
          }).join('') +
          '</div>' +
          '<div class="two fields" style="margin-bottom:8px;">' +
          '  <div class="field"><label for="q-wg-cron-freq">' + esc(tr('waggle.cron_freq_label', 'Frequency')) + '</label>' +
          '    <select id="q-wg-cron-freq" class="q-native-select">' +
          '      <option value="daily">' + esc(tr('waggle.freq_daily', 'Daily')) + '</option>' +
          '      <option value="weekly">' + esc(tr('waggle.freq_weekly', 'Weekly (Weekdays)')) + '</option>' +
          '      <option value="every_minutes">' + esc(tr('waggle.freq_every_min', 'Every N Minutes')) + '</option>' +
          '      <option value="every_hours">' + esc(tr('waggle.freq_every_hr', 'Every N Hours')) + '</option>' +
          '      <option value="monthly">' + esc(tr('waggle.freq_monthly', 'Monthly')) + '</option>' +
          '      <option value="custom">' + esc(tr('waggle.freq_custom', 'Custom 5-Field Cron')) + '</option>' +
          '    </select>' +
          '  </div>' +
          '  <div class="field" id="q-wg-cron-time-wrap"><label for="q-wg-cron-time">' + esc(tr('waggle.cron_time_label', 'Run Time (24h)')) + '</label><input type="time" id="q-wg-cron-time" class="q-mono" value="04:00"></div>' +
          '  <div class="field" id="q-wg-cron-step-wrap" hidden><label id="q-wg-cron-step-lbl" for="q-wg-cron-step">' + esc(tr('waggle.cron_step_label', 'Interval')) + '</label><input type="number" id="q-wg-cron-step" class="q-mono" min="1" max="59" value="30"></div>' +
          '  <div class="field" id="q-wg-cron-dom-wrap" hidden><label for="q-wg-cron-dom">' + esc(tr('waggle.cron_dom_label', 'Day of Month (1–28)')) + '</label><input type="number" id="q-wg-cron-dom" class="q-mono" min="1" max="28" value="1"></div>' +
          '</div>' +
          '<div class="field q-collapse q-collapse-mb-sm" id="q-wg-cron-days-wrap" aria-hidden="true" inert><div class="q-collapse-inner">' +
          '  <div class="q-weekday-row" id="q-wg-cron-weekdays">' +
          '    <button type="button" class="q-weekday-chip" data-dow="1">' + esc(tr('common.day_mon', 'Mon')) + '</button>' +
          '    <button type="button" class="q-weekday-chip" data-dow="2">' + esc(tr('common.day_tue', 'Tue')) + '</button>' +
          '    <button type="button" class="q-weekday-chip" data-dow="3">' + esc(tr('common.day_wed', 'Wed')) + '</button>' +
          '    <button type="button" class="q-weekday-chip" data-dow="4">' + esc(tr('common.day_thu', 'Thu')) + '</button>' +
          '    <button type="button" class="q-weekday-chip" data-dow="5">' + esc(tr('common.day_fri', 'Fri')) + '</button>' +
          '    <button type="button" class="q-weekday-chip" data-dow="6">' + esc(tr('common.day_sat', 'Sat')) + '</button>' +
          '    <button type="button" class="q-weekday-chip" data-dow="0">' + esc(tr('common.day_sun', 'Sun')) + '</button>' +
          '  </div>' +
          '</div></div>' +
          '<div class="q-waggle-cron-preview">' +
          '  <span style="display:inline-flex;align-items:center;gap:6px;"><i data-lucide="calendar-clock" class="q-icon q-icon-xs q-text-accent"></i> <strong id="q-wg-cron-human">' + esc(describeCronExpr(expr)) + '</strong></span>' +
          '  <label class="q-wgb-cron-raw"><span>' + esc(tr('waggle.cron_expr_short', 'Cron:')) + '</span><input type="text" id="q-wg-cron-expr" class="q-mono" value="' + esc(expr) + '" placeholder="0 4 * * *"></label>' +
          '</div>';
        break;
      }
      case 'schedule.interval':
        inner = '<div class="two fields" style="margin-bottom:0;"><div class="field"><label>' + esc(tr('waggle.param_every_min', 'Repeat Every (Minutes, 1–10080)')) + '</label><input type="number" class="q-mono q-wg-trig-param" data-key="every_minutes" data-num="1" min="1" max="10080" value="' + esc(p.every_minutes || 30) + '"></div></div>';
        break;
      case 'system.boot':
        inner = '<div class="two fields" style="margin-bottom:0;"><div class="field"><label>' + esc(tr('waggle.param_boot_delay', 'Delay After Boot (0–300 sec)')) + '</label><input type="number" class="q-mono q-wg-trig-param" data-key="delay_sec" data-num="1" min="0" max="300" value="' + esc(p.delay_sec || 15) + '"></div></div>';
        break;
      case 'device.connected':
      case 'device.disconnected':
        inner =
          '<div class="two fields" style="margin-bottom:0;">' +
          '  <div class="field"><label>' + esc(tr('waggle.param_device_pick', 'LAN Device (Leave blank for Any)')) + '</label><select class="q-native-select q-wg-trig-devpick" data-target="mac">' + renderDeviceSelectOptions(p.mac || '', true, false) + '</select></div>' +
          '  <div class="field"><label>' + esc(tr('waggle.param_mac_or_ip', 'Target MAC or IPv4 (Optional)')) + '</label><input type="text" class="q-mono q-wg-trig-param" data-key="mac" value="' + esc(p.mac || '') + '" placeholder="aa:bb:cc:dd:ee:ff"></div>' +
          '</div>';
        break;
      case 'device.traffic_high':
        inner =
          '<div class="two fields">' +
          '  <div class="field"><label>' + esc(tr('waggle.param_device_pick', 'LAN Device (Leave blank for Any)')) + '</label><select class="q-native-select q-wg-trig-devpick" data-target="ip_or_mac">' + renderDeviceSelectOptions(p.ip_or_mac || '', true, false) + '</select></div>' +
          '  <div class="field"><label>' + esc(tr('waggle.param_mac_or_ip', 'Target MAC or IPv4 (Optional)')) + '</label><input type="text" class="q-mono q-wg-trig-param" data-key="ip_or_mac" value="' + esc(p.ip_or_mac || '') + '" placeholder="192.168.10.101"></div>' +
          '</div>' +
          '<div class="two fields" style="margin-bottom:0;">' +
          '  <div class="field"><label>' + esc(tr('waggle.param_mbps_thr', 'Bandwidth Threshold (Mbps)')) + '</label><input type="number" class="q-mono q-wg-trig-param" data-key="threshold_mbps" data-num="1" min="1" value="' + esc(p.threshold_mbps || 50) + '"></div>' +
          '  <div class="field"><label>' + esc(tr('waggle.param_for_sec', 'Sustained For (sec)')) + '</label><input type="number" class="q-mono q-wg-trig-param" data-key="for_sec" data-num="1" min="0" value="' + esc(p.for_sec || 30) + '"></div>' +
          '</div>';
        break;
      case 'traffic.category_active':
        inner =
          '<div class="three fields" style="margin-bottom:0;">' +
          '  <div class="field"><label>' + esc(tr('waggle.param_category', 'eBPF Traffic Category')) + '</label><select class="q-native-select q-wg-trig-param" data-key="category">' +
          '    <option value="game"' + (p.category === 'game' ? ' selected' : '') + '>' + esc(tr('waggle.cat_game', 'Voice / Gaming')) + '</option>' +
          '    <option value="video"' + (p.category === 'video' ? ' selected' : '') + '>' + esc(tr('waggle.cat_video', 'Video / Calls')) + '</option>' +
          '    <option value="bulk"' + (p.category === 'bulk' ? ' selected' : '') + '>' + esc(tr('waggle.cat_bulk', 'Bulk Downloads')) + '</option>' +
          '  </select></div>' +
          '  <div class="field"><label>' + esc(tr('waggle.param_device_pick', 'LAN Device (Leave blank for Any)')) + '</label><select class="q-native-select q-wg-trig-param" data-key="mac">' + renderDeviceSelectOptions(p.mac || '', true, false) + '</select></div>' +
          '  <div class="field"><label>' + esc(tr('waggle.param_for_sec', 'Sustained For (sec)')) + '</label><input type="number" class="q-mono q-wg-trig-param" data-key="for_sec" data-num="1" min="0" value="' + esc(p.for_sec || 15) + '"></div>' +
          '</div>';
        break;
      case 'vpn.client_down':
      case 'vpn.client_up':
        inner = '<div class="two fields" style="margin-bottom:0;"><div class="field"><label>' + esc(tr('waggle.param_vpn_iface', 'Outbound VPN Tunnel')) + '</label><select class="q-native-select q-wg-trig-param" data-key="iface">' + renderTunnelSelectOptions(p.iface || 'any', true, false) + '</select></div></div>';
        break;
      case 'vpn.peer_connected':
      case 'vpn.peer_disconnected':
        inner = '<div class="two fields" style="margin-bottom:0;"><div class="field"><label>' + esc(tr('waggle.param_peer_id', 'Peer ID or Name')) + '</label><select class="q-native-select q-wg-trig-param" data-key="peer_id">' + renderPeerSelectOptions(p.peer_id || 'any', true) + '</select></div></div>';
        break;
      case 'wan.latency_high':
        inner = '<div class="two fields" style="margin-bottom:0;"><div class="field"><label>' + esc(tr('waggle.param_latency_ms', 'Latency Threshold (ms)')) + '</label><input type="number" class="q-mono q-wg-trig-param" data-key="threshold_ms" data-num="1" min="10" value="' + esc(p.threshold_ms || 120) + '"></div><div class="field"><label>' + esc(tr('waggle.param_for_sec', 'Sustained For (sec)')) + '</label><input type="number" class="q-mono q-wg-trig-param" data-key="for_sec" data-num="1" min="0" value="' + esc(p.for_sec || 30) + '"></div></div>';
        break;
      case 'wan.throughput_high':
        inner = '<div class="three fields" style="margin-bottom:0;"><div class="field"><label>' + esc(tr('waggle.param_direction', 'Direction')) + '</label><select class="q-native-select q-wg-trig-param" data-key="direction"><option value="rx"' + (p.direction !== 'tx' ? ' selected' : '') + '>Download (RX)</option><option value="tx"' + (p.direction === 'tx' ? ' selected' : '') + '>Upload (TX)</option></select></div><div class="field"><label>' + esc(tr('waggle.param_mbps_thr', 'Threshold (Mbps)')) + '</label><input type="number" class="q-mono q-wg-trig-param" data-key="threshold_mbps" data-num="1" min="1" value="' + esc(p.threshold_mbps || 150) + '"></div><div class="field"><label>' + esc(tr('waggle.param_for_sec', 'Sustained For (sec)')) + '</label><input type="number" class="q-mono q-wg-trig-param" data-key="for_sec" data-num="1" min="0" value="' + esc(p.for_sec || 30) + '"></div></div>';
        break;
      case 'dns.block_spike':
        inner = '<div class="two fields" style="margin-bottom:0;"><div class="field"><label>' + esc(tr('waggle.param_dns_spike', 'Blocked Queries / Minute')) + '</label><input type="number" class="q-mono q-wg-trig-param" data-key="threshold_per_min" data-num="1" min="5" value="' + esc(p.threshold_per_min || 50) + '"></div></div>';
        break;
      case 'system.temp_high':
        inner = '<div class="two fields" style="margin-bottom:0;"><div class="field"><label>' + esc(tr('waggle.param_temp_c', 'SoC Temperature Threshold (°C)')) + '</label><input type="number" class="q-mono q-wg-trig-param" data-key="threshold_c" data-num="1" min="40" max="100" value="' + esc(p.threshold_c || 80) + '"></div><div class="field"><label>' + esc(tr('waggle.param_for_sec', 'Sustained For (sec)')) + '</label><input type="number" class="q-mono q-wg-trig-param" data-key="for_sec" data-num="1" min="0" value="' + esc(p.for_sec || 60) + '"></div></div>';
        break;
      case 'system.resource_high':
        inner = '<div class="three fields" style="margin-bottom:0;"><div class="field"><label>' + esc(tr('waggle.param_metric', 'Resource')) + '</label><select class="q-native-select q-wg-trig-param" data-key="metric"><option value="cpu"' + (p.metric !== 'ram' ? ' selected' : '') + '>CPU %</option><option value="ram"' + (p.metric === 'ram' ? ' selected' : '') + '>RAM %</option></select></div><div class="field"><label>' + esc(tr('waggle.param_pct_thr', 'Threshold (%)')) + '</label><input type="number" class="q-mono q-wg-trig-param" data-key="threshold_pct" data-num="1" min="10" max="99" value="' + esc(p.threshold_pct || 85) + '"></div><div class="field"><label>' + esc(tr('waggle.param_for_sec', 'Sustained For (sec)')) + '</label><input type="number" class="q-mono q-wg-trig-param" data-key="for_sec" data-num="1" min="0" value="' + esc(p.for_sec || 60) + '"></div></div>';
        break;
      case 'service.crashed': {
        var svcs = ['any'].concat((state.catalog && state.catalog.services) || ['netbee-dnsd', 'netbee-dhcpd', 'nftables']);
        inner = '<div class="two fields" style="margin-bottom:0;"><div class="field"><label>' + esc(tr('waggle.param_service', 'Monitored Service')) + '</label><select class="q-native-select q-wg-trig-param" data-key="service">' +
          svcs.map(function (s) { return '<option value="' + esc(s) + '"' + ((p.service || 'any') === s ? ' selected' : '') + '>' + (s === 'any' ? esc(tr('waggle.any_service', 'Any Critical Service')) : esc(s)) + '</option>'; }).join('') +
          '</select></div></div>';
        break;
      }
      default:
        inner = '';
    }

    var showCooldown = triggerNeedsCooldown(trig.type);
    if (!inner && !showCooldown) return '';

    var cooldownHtml = showCooldown
      ? (
        '<div class="q-wgb-cooldown-row"' + (inner ? '' : ' style="margin-top:0;padding-top:0;border-top:0;"') + '>' +
        '  <span>' + esc(tr('waggle.cooldown_hint', 'Minimum wait between repeated triggers to prevent rapid re-runs.')) + '</span>' +
        '  <label class="q-wgb-cooldown-input"><span>' + esc(tr('waggle.field_cooldown', 'Cooldown (sec):')) + '</span><input type="number" id="q-wg-cooldown" class="q-mono" min="0" max="86400" value="' + esc(cooldownSec || 0) + '"></label>' +
        '</div>'
      )
      : '';

    return '<div class="q-wgb-params-box">' + inner + cooldownHtml + '</div>';
  }

  function renderConditionParamsHtml(idx, cond) {
    var esc = Hive.format.escapeHtml;
    var p = (cond && cond.params) || {};
    switch (cond.type) {
      case 'time.between': {
        var activeDays = Array.isArray(p.weekdays) ? p.weekdays.map(function (d) { return String(d).toLowerCase().slice(0, 3); }) : [];
        var dayChips = WEEKDAY_KEYS.map(function (wd) {
          var on = activeDays.indexOf(wd) !== -1;
          return '<button type="button" class="q-weekday-chip q-wg-cond-day' + (on ? ' is-active' : '') + '" data-idx="' + idx + '" data-day="' + wd + '">' + esc(weekdayShortLabel(wd)) + '</button>';
        }).join('');
        return (
          '<div class="two fields" style="margin-bottom:8px;">' +
          '  <div class="field"><label>' + esc(tr('waggle.cond_start', 'Start (HH:MM)')) + '</label><input type="time" class="q-mono q-wg-cond-param" data-idx="' + idx + '" data-key="start" value="' + esc(p.start || '22:00') + '"></div>' +
          '  <div class="field"><label>' + esc(tr('waggle.cond_end', 'End (HH:MM)')) + '</label><input type="time" class="q-mono q-wg-cond-param" data-idx="' + idx + '" data-key="end" value="' + esc(p.end || '07:00') + '"></div>' +
          '</div>' +
          '<div class="field" style="margin-bottom:0;">' +
          '  <label style="font-size:11.5px;color:var(--q-text-muted);margin-bottom:4px;">' + esc(tr('waggle.cond_weekdays_label', 'Active Days (leave all unselected for every day)')) + '</label>' +
          '  <div class="q-weekday-row">' + dayChips + '</div>' +
          '</div>'
        );
      }
      case 'wan.status':
        return '<select class="q-native-select q-wg-cond-param" data-idx="' + idx + '" data-key="status"><option value="online"' + (p.status !== 'offline' ? ' selected' : '') + '>' + esc(tr('common.online', 'Online')) + '</option><option value="offline"' + (p.status === 'offline' ? ' selected' : '') + '>' + esc(tr('common.offline', 'Offline')) + '</option></select>';
      case 'device.online':
        return (
          '<div class="two fields" style="margin-bottom:0;">' +
          '  <div class="field"><label>' + esc(tr('waggle.pick_device', 'Quick Pick LAN Device')) + '</label><select class="q-native-select q-wg-cond-devpick" data-idx="' + idx + '">' + renderDeviceSelectOptions(p.mac_or_ip || '', false, false) + '</select></div>' +
          '  <div class="field"><label>' + esc(tr('waggle.param_mac_or_ip', 'Target MAC or IPv4 (Optional)')) + '</label><input type="text" class="q-mono q-wg-cond-param" data-idx="' + idx + '" data-key="mac_or_ip" value="' + esc(p.mac_or_ip || '') + '" placeholder="192.168.10.101 or aa:bb:cc:dd:ee:ff"></div>' +
          '</div>'
        );
      case 'vpn.client_active':
        return '<select class="q-native-select q-wg-cond-param" data-idx="' + idx + '" data-key="iface">' + renderTunnelSelectOptions(p.iface || 'wg1', true, false) + '</select>';
      case 'adblock.enabled':
      case 'sqm.enabled':
        return '<select class="q-native-select q-wg-cond-param" data-idx="' + idx + '" data-key="enabled" data-bool="1"><option value="true"' + (p.enabled !== false ? ' selected' : '') + '>' + esc(tr('common.enabled', 'Enabled')) + '</option><option value="false"' + (p.enabled === false ? ' selected' : '') + '>' + esc(tr('common.disabled', 'Disabled')) + '</option></select>';
      case 'traffic.category_busy':
        return '<select class="q-native-select q-wg-cond-param" data-idx="' + idx + '" data-key="category"><option value="game"' + (p.category === 'game' ? ' selected' : '') + '>' + esc(tr('waggle.cat_game', 'Voice / Gaming')) + '</option><option value="video"' + (p.category === 'video' ? ' selected' : '') + '>' + esc(tr('waggle.cat_video', 'Video / Calls')) + '</option><option value="bulk"' + (p.category === 'bulk' ? ' selected' : '') + '>' + esc(tr('waggle.cat_bulk', 'Bulk Downloads')) + '</option></select>';
      case 'metric.compare': {
        var metrics = [
          { val: 'temp_c', label: 'SoC Temp (°C)' },
          { val: 'cpu_pct', label: 'CPU Usage (%)' },
          { val: 'ram_pct', label: 'RAM Usage (%)' },
          { val: 'wan_rx_mbps', label: 'WAN Download (Mbps)' },
          { val: 'wan_tx_mbps', label: 'WAN Upload (Mbps)' },
          { val: 'wan_latency_ms', label: 'WAN Ping (ms)' }
        ];
        return (
          '<div class="three fields" style="margin-bottom:0;">' +
          '  <div class="field"><select class="q-native-select q-wg-cond-param" data-idx="' + idx + '" data-key="metric">' +
          metrics.map(function (m) {
            return '<option value="' + m.val + '"' + ((p.metric || 'temp_c') === m.val ? ' selected' : '') + '>' + esc(m.label) + '</option>';
          }).join('') +
          '  </select></div>' +
          '  <div class="field"><select class="q-native-select q-wg-cond-param" data-idx="' + idx + '" data-key="op">' +
          ['>=', '>', '<=', '<', '=='].map(function (op) { return '<option value="' + op + '"' + ((p.op || '>=') === op ? ' selected' : '') + '>' + op + '</option>'; }).join('') +
          '  </select></div>' +
          '  <div class="field"><input type="number" class="q-mono q-wg-cond-param" data-idx="' + idx + '" data-key="value" data-num="1" value="' + esc(p.value !== undefined ? p.value : 75) + '"></div>' +
          '</div>'
        );
      }
      default:
        return '';
    }
  }

  function renderActionParamsHtml(idx, act) {
    var esc = Hive.format.escapeHtml;
    var p = (act && act.params) || {};
    var servicesList = (state.catalog && state.catalog.services) || ['netbee-dnsd', 'netbee-dhcpd', 'dropbear', 'sqm', 'nftables'];
    var varsList = (state.catalog && state.catalog.variables) || ['{{rule.name}}', '{{device.name}}', '{{device.ip}}', '{{device.mac}}', '{{wan.ip}}', '{{system.temp_c}}', '{{time}}'];

    switch (act.type) {
      case 'device.pause':
      case 'device.unpause':
        return (
          '<div class="three fields" style="margin-bottom:0;">' +
          '  <div class="field"><label>' + esc(tr('waggle.pick_device', 'Quick Pick LAN Device')) + '</label><select class="q-native-select q-wg-act-devpick" data-idx="' + idx + '" data-mode="mac_ip">' + renderDeviceSelectOptions(p.mac || p.ip || '', false, false) + '</select></div>' +
          '  <div class="field"><label>' + esc(tr('waggle.param_mac', 'Device MAC')) + '</label><input type="text" class="q-mono q-wg-act-param" data-idx="' + idx + '" data-key="mac" value="' + esc(p.mac || '') + '" placeholder="aa:bb:cc:dd:ee:ff"></div>' +
          '  <div class="field"><label>' + esc(tr('waggle.param_ip', 'Device IPv4 (Optional)')) + '</label><input type="text" class="q-mono q-wg-act-param" data-idx="' + idx + '" data-key="ip" value="' + esc(p.ip || '') + '" placeholder="192.168.10.105"></div>' +
          '</div>'
        );
      case 'device.wol':
        return (
          '<div class="two fields" style="margin-bottom:0;">' +
          '  <div class="field"><label>' + esc(tr('waggle.pick_device', 'Quick Pick LAN Device')) + '</label><select class="q-native-select q-wg-act-devpick" data-idx="' + idx + '" data-mode="mac">' + renderDeviceSelectOptions(p.mac || '', false, false) + '</select></div>' +
          '  <div class="field"><label>' + esc(tr('waggle.param_mac', 'Target MAC Address')) + '</label><input type="text" class="q-mono q-wg-act-param" data-idx="' + idx + '" data-key="mac" value="' + esc(p.mac || '') + '" placeholder="aa:bb:cc:dd:ee:ff"></div>' +
          '</div>'
        );
      case 'device.qos_tier':
        return (
          '<div class="three fields" style="margin-bottom:0;">' +
          '  <div class="field"><label>' + esc(tr('waggle.pick_device', 'Quick Pick LAN Device')) + '</label><select class="q-native-select q-wg-act-devpick" data-idx="' + idx + '" data-mode="mac">' + renderDeviceSelectOptions(p.mac || '', false, false) + '</select></div>' +
          '  <div class="field"><label>' + esc(tr('waggle.param_mac', 'Device MAC')) + '</label><input type="text" class="q-mono q-wg-act-param" data-idx="' + idx + '" data-key="mac" value="' + esc(p.mac || '') + '" placeholder="aa:bb:cc:dd:ee:ff"></div>' +
          '  <div class="field"><label>' + esc(tr('waggle.param_qos_tier', 'Smart QoS Tier')) + '</label><select class="q-native-select q-wg-act-param" data-idx="' + idx + '" data-key="tier">' +
          ['realtime', 'normal', 'bulk', 'auto'].map(function (t) { return '<option value="' + t + '"' + ((p.tier || 'realtime') === t ? ' selected' : '') + '>' + t + '</option>'; }).join('') +
          '  </select></div>' +
          '</div>'
        );
      case 'vpn.client_toggle':
        return (
          '<div class="two fields" style="margin-bottom:0;">' +
          '  <div class="field"><label>' + esc(tr('waggle.param_vpn_iface', 'Outbound Tunnel')) + '</label><select class="q-native-select q-wg-act-param" data-idx="' + idx + '" data-key="iface">' + renderTunnelSelectOptions(p.iface || 'wg1', false, false) + '</select></div>' +
          '  <div class="field"><label>' + esc(tr('common.state', 'State')) + '</label><select class="q-native-select q-wg-act-param" data-idx="' + idx + '" data-key="enabled" data-bool="1"><option value="true"' + (p.enabled !== false ? ' selected' : '') + '>' + esc(tr('common.enable', 'Enable')) + '</option><option value="false"' + (p.enabled === false ? ' selected' : '') + '>' + esc(tr('common.disable', 'Disable')) + '</option></select></div>' +
          '</div>'
        );
      case 'vpn.client_assign_device':
        return (
          '<div class="three fields" style="margin-bottom:0;">' +
          '  <div class="field"><label>' + esc(tr('waggle.pick_device', 'Quick Pick LAN Device')) + '</label><select class="q-native-select q-wg-act-devpick" data-idx="' + idx + '" data-mode="ip">' + renderDeviceSelectOptions(p.ip || '', false, true) + '</select></div>' +
          '  <div class="field"><label>' + esc(tr('waggle.param_lan_ip', 'LAN Device IPv4')) + '</label><input type="text" class="q-mono q-wg-act-param" data-idx="' + idx + '" data-key="ip" value="' + esc(p.ip || '') + '" placeholder="192.168.10.101"></div>' +
          '  <div class="field"><label>' + esc(tr('waggle.param_route_via', 'Route Via')) + '</label><select class="q-native-select q-wg-act-param" data-idx="' + idx + '" data-key="iface">' + renderTunnelSelectOptions(p.iface || 'wg1', false, true) + '</select></div>' +
          '</div>'
        );
      case 'vpn.server_toggle':
      case 'sqm.toggle':
        return '<div class="two fields" style="margin-bottom:0;"><div class="field"><label>' + esc(tr('common.state', 'State')) + '</label><select class="q-native-select q-wg-act-param" data-idx="' + idx + '" data-key="enabled" data-bool="1"><option value="true"' + (p.enabled !== false ? ' selected' : '') + '>' + esc(tr('common.enable', 'Enable')) + '</option><option value="false"' + (p.enabled === false ? ' selected' : '') + '>' + esc(tr('common.disable', 'Disable')) + '</option></select></div></div>';
      case 'vpn.peer_toggle':
        return (
          '<div class="three fields" style="margin-bottom:0;">' +
          '  <div class="field"><label>' + esc(tr('waggle.pick_peer', 'Select Peer')) + '</label><select class="q-native-select q-wg-act-idpick" data-idx="' + idx + '" data-key="peer_id">' + renderPeerSelectOptions(p.peer_id || '', false) + '</select></div>' +
          '  <div class="field"><label>' + esc(tr('waggle.param_peer_id', 'Peer ID or Name')) + '</label><input type="text" class="q-mono q-wg-act-param" data-idx="' + idx + '" data-key="peer_id" value="' + esc(p.peer_id || '') + '" placeholder="peer-phone"></div>' +
          '  <div class="field"><label>' + esc(tr('common.state', 'State')) + '</label><select class="q-native-select q-wg-act-param" data-idx="' + idx + '" data-key="enabled" data-bool="1"><option value="true"' + (p.enabled !== false ? ' selected' : '') + '>' + esc(tr('common.enable', 'Enable')) + '</option><option value="false"' + (p.enabled === false ? ' selected' : '') + '>' + esc(tr('common.disable', 'Disable')) + '</option></select></div>' +
          '</div>'
        );
      case 'adblock.toggle':
        return '<div class="two fields" style="margin-bottom:0;"><div class="field"><label>' + esc(tr('common.state', 'Protection State')) + '</label><select class="q-native-select q-wg-act-param" data-idx="' + idx + '" data-key="enabled" data-bool="1"><option value="true"' + (p.enabled !== false ? ' selected' : '') + '>' + esc(tr('common.enable', 'Enable')) + '</option><option value="false"' + (p.enabled === false ? ' selected' : '') + '>' + esc(tr('common.disable', 'Disable / Pause')) + '</option></select></div><div class="field"><label>' + esc(tr('waggle.param_pause_min', 'Pause Duration (min, 0 = Indefinite)')) + '</label><input type="number" class="q-mono q-wg-act-param" data-idx="' + idx + '" data-key="pause_minutes" data-num="1" min="0" max="1440" value="' + esc(p.pause_minutes || 0) + '"></div></div>';
      case 'adblock.service_set': {
        var curSvcs = Array.isArray(p.services) ? p.services : String(p.services || '').split(',').map(function (s) { return s.trim(); }).filter(Boolean);
        var chips = POPULAR_SERVICES.map(function (svc) {
          var on = curSvcs.indexOf(svc) !== -1;
          return '<button type="button" class="q-dev-pill q-wg-svc-chip' + (on ? ' is-active' : '') + '" data-idx="' + idx + '" data-svc="' + esc(svc) + '">' + esc(svc) + '</button>';
        }).join('');
        return (
          '<div class="two fields" style="margin-bottom:8px;">' +
          '  <div class="field"><label>' + esc(tr('waggle.param_services_list', 'Blocked App IDs (Comma-Separated)')) + '</label><input type="text" class="q-mono q-wg-act-param" data-idx="' + idx + '" data-key="services" data-list="1" value="' + esc(curSvcs.join(', ')) + '" placeholder="tiktok, youtube, roblox"></div>' +
          '  <div class="field"><label>' + esc(tr('waggle.param_block_mode', 'Action')) + '</label><select class="q-native-select q-wg-act-param" data-idx="' + idx + '" data-key="block" data-bool="1"><option value="true"' + (p.block !== false ? ' selected' : '') + '>' + esc(tr('waggle.mode_block_apps', 'Block Selected Apps')) + '</option><option value="false"' + (p.block === false ? ' selected' : '') + '>' + esc(tr('waggle.mode_allow_apps', 'Unblock Selected Apps')) + '</option></select></div>' +
          '</div>' +
          '<div class="q-dev-filter-pills">' + chips + '</div>'
        );
      }
      case 'firewall.rule_toggle':
        return (
          '<div class="three fields" style="margin-bottom:0;">' +
          '  <div class="field"><label>' + esc(tr('waggle.pick_fw_rule', 'Select Rule')) + '</label><select class="q-native-select q-wg-act-idpick" data-idx="' + idx + '" data-key="rule_id">' + renderFwRuleOptions(p.rule_id || '') + '</select></div>' +
          '  <div class="field"><label>' + esc(tr('waggle.param_fw_rule_id', 'Firewall Rule ID')) + '</label><input type="text" class="q-mono q-wg-act-param" data-idx="' + idx + '" data-key="rule_id" value="' + esc(p.rule_id || '') + '" placeholder="rule-id"></div>' +
          '  <div class="field"><label>' + esc(tr('common.state', 'State')) + '</label><select class="q-native-select q-wg-act-param" data-idx="' + idx + '" data-key="enabled" data-bool="1"><option value="true"' + (p.enabled !== false ? ' selected' : '') + '>' + esc(tr('common.enable', 'Enable')) + '</option><option value="false"' + (p.enabled === false ? ' selected' : '') + '>' + esc(tr('common.disable', 'Disable')) + '</option></select></div>' +
          '</div>'
        );
      case 'firewall.port_forward_toggle':
        return (
          '<div class="three fields" style="margin-bottom:0;">' +
          '  <div class="field"><label>' + esc(tr('waggle.pick_pf', 'Select Port Forward')) + '</label><select class="q-native-select q-wg-act-idpick" data-idx="' + idx + '" data-key="forward_id">' + renderPortForwardOptions(p.forward_id || '') + '</select></div>' +
          '  <div class="field"><label>' + esc(tr('waggle.param_pf_id', 'Port Forward ID')) + '</label><input type="text" class="q-mono q-wg-act-param" data-idx="' + idx + '" data-key="forward_id" value="' + esc(p.forward_id || '') + '" placeholder="pf-id"></div>' +
          '  <div class="field"><label>' + esc(tr('common.state', 'State')) + '</label><select class="q-native-select q-wg-act-param" data-idx="' + idx + '" data-key="enabled" data-bool="1"><option value="true"' + (p.enabled !== false ? ' selected' : '') + '>' + esc(tr('common.enable', 'Enable')) + '</option><option value="false"' + (p.enabled === false ? ' selected' : '') + '>' + esc(tr('common.disable', 'Disable')) + '</option></select></div>' +
          '</div>'
        );
      case 'sqm.set_bandwidth': {
        var dl = Number(p.download_kbit || 100000);
        var ul = Number(p.upload_kbit || 50000);
        return (
          '<div class="two fields" style="margin-bottom:0;">' +
          '  <div class="field"><label>' + esc(tr('waggle.param_down_kbit', 'Download Limit (kbit/s)')) + ' <span class="q-text-muted q-mono" data-bw-mbps="down-' + idx + '">(' + (dl / 1000).toFixed(1) + ' Mbps)</span></label><input type="number" class="q-mono q-wg-act-param" data-idx="' + idx + '" data-key="download_kbit" data-num="1" min="1000" max="2500000" value="' + esc(dl) + '"></div>' +
          '  <div class="field"><label>' + esc(tr('waggle.param_up_kbit', 'Upload Limit (kbit/s)')) + ' <span class="q-text-muted q-mono" data-bw-mbps="up-' + idx + '">(' + (ul / 1000).toFixed(1) + ' Mbps)</span></label><input type="number" class="q-mono q-wg-act-param" data-idx="' + idx + '" data-key="upload_kbit" data-num="1" min="500" max="2500000" value="' + esc(ul) + '"></div>' +
          '</div>'
        );
      }
      case 'webhook.http': {
        var varChips = varsList.slice(0, 10).map(function (v) {
          return '<button type="button" class="q-dev-pill q-wg-var-chip q-mono" data-idx="' + idx + '" data-var="' + esc(v) + '">' + esc(v) + '</button>';
        }).join('');
        return (
          '<div class="two fields" style="margin-bottom:8px;">' +
          '  <div class="field"><label>' + esc(tr('waggle.param_webhook_url', 'Webhook URL (HTTPS / HTTP)')) + '</label><input type="url" class="q-mono q-wg-act-param" data-idx="' + idx + '" data-key="url" value="' + esc(p.url || '') + '" placeholder="https://ntfy.sh/my-netbee"></div>' +
          '  <div class="field"><label>' + esc(tr('waggle.param_http_method', 'HTTP Method')) + '</label><select class="q-native-select q-wg-act-param" data-idx="' + idx + '" data-key="method"><option value="POST"' + (p.method !== 'GET' && p.method !== 'PUT' ? ' selected' : '') + '>POST</option><option value="GET"' + (p.method === 'GET' ? ' selected' : '') + '>GET</option><option value="PUT"' + (p.method === 'PUT' ? ' selected' : '') + '>PUT</option></select></div>' +
          '</div>' +
          '<div class="field" style="margin-bottom:8px;">' +
          '  <label>' + esc(tr('waggle.param_webhook_body', 'Payload Body (Supports Template Variables)')) + '</label>' +
          '  <textarea rows="3" class="q-mono q-wg-act-param q-wg-webhook-body" data-idx="' + idx + '" data-key="body">' + esc(p.body || '') + '</textarea>' +
          '  <div class="q-dev-filter-pills" style="margin-top:6px;">' + varChips + '</div>' +
          '</div>' +
          '<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;">' +
          '  <label class="q-waggle-inline-check"><input type="checkbox" class="q-wg-act-param" data-idx="' + idx + '" data-key="allow_lan" data-bool="1"' + (p.allow_lan ? ' checked' : '') + '> <span>' + esc(tr('waggle.param_allow_lan', 'Allow Local LAN Target (e.g. Home Assistant)')) + '</span></label>' +
          '  <button type="button" class="ui mini secondary button q-wg-test-webhook-btn" data-idx="' + idx + '"><i data-lucide="send" class="q-icon q-icon-xs"></i><span>' + esc(tr('waggle.btn_test_webhook', 'Test Webhook')) + '</span></button>' +
          '</div>'
        );
      }
      case 'log.record':
        return (
          '<div class="two fields" style="margin-bottom:0;">' +
          '  <div class="field"><label>' + esc(tr('waggle.param_log_level', 'Severity')) + '</label><select class="q-native-select q-wg-act-param" data-idx="' + idx + '" data-key="level"><option value="info"' + (p.level !== 'warn' && p.level !== 'error' ? ' selected' : '') + '>Info</option><option value="warn"' + (p.level === 'warn' ? ' selected' : '') + '>Warning</option><option value="error"' + (p.level === 'error' ? ' selected' : '') + '>Error</option></select></div>' +
          '  <div class="field"><label>' + esc(tr('waggle.param_log_msg', 'Log Message')) + '</label><input type="text" class="q-wg-act-param" data-idx="' + idx + '" data-key="message" value="' + esc(p.message || '') + '" placeholder="Rule {{rule.name}} triggered"></div>' +
          '</div>'
        );
      case 'service.action':
        return (
          '<div class="two fields" style="margin-bottom:0;">' +
          '  <div class="field"><label>' + esc(tr('waggle.param_service', 'Target Service')) + '</label><select class="q-native-select q-wg-act-param" data-idx="' + idx + '" data-key="service">' +
          servicesList.map(function (svc) { return '<option value="' + esc(svc) + '"' + ((p.service || 'netbee-dnsd') === svc ? ' selected' : '') + '>' + esc(svc) + '</option>'; }).join('') +
          '  </select></div>' +
          '  <div class="field"><label>' + esc(tr('waggle.param_svc_op', 'Operation')) + '</label><select class="q-native-select q-wg-act-param" data-idx="' + idx + '" data-key="action"><option value="restart"' + (p.action !== 'start' && p.action !== 'stop' ? ' selected' : '') + '>Restart</option><option value="start"' + (p.action === 'start' ? ' selected' : '') + '>Start</option><option value="stop"' + (p.action === 'stop' ? ' selected' : '') + '>Stop</option></select></div>' +
          '</div>'
        );
      case 'script.shell':
        return (
          '<div class="field" style="margin-bottom:0;">' +
          '  <label>' + esc(tr('waggle.param_shell_script', 'Custom POSIX Shell Script (/bin/sh — sh -n validated, 30s timeout)')) + '</label>' +
          '  <textarea rows="5" class="q-mono q-wg-act-param" data-idx="' + idx + '" data-key="script" spellcheck="false">' + esc(p.script || '#!/bin/sh\n') + '</textarea>' +
          '</div>'
        );
      case 'flow.delay':
        return '<div class="two fields" style="margin-bottom:0;"><div class="field"><label>' + esc(tr('waggle.param_delay_sec', 'Wait Duration (1–300 seconds)')) + '</label><input type="number" class="q-mono q-wg-act-param" data-idx="' + idx + '" data-key="seconds" data-num="1" min="1" max="300" value="' + esc(p.seconds || 5) + '"></div></div>';
      default:
        return '';
    }
  }

  function syncCronBuilderFromExpr(expr) {
    var clean = String(expr || '0 4 * * *').trim().replace(/\s+/g, ' ');
    var parts = clean.split(' ');
    var mode = 'custom';
    if (parts.length === 5) {
      var m = parts[0], h = parts[1], dom = parts[2], mon = parts[3], dow = parts[4];
      var mInt = /^\d{1,2}$/.test(m) ? Number(m) : -1;
      var hInt = /^\d{1,2}$/.test(h) ? Number(h) : -1;
      if (/^\*\/\d+$/.test(m) && h === '*' && dom === '*' && mon === '*' && dow === '*') {
        mode = 'every_minutes';
        $('#q-wg-cron-step').val(Number(m.slice(2)) || 30);
      } else if (m === '0' && /^\*\/\d+$/.test(h) && dom === '*' && mon === '*' && dow === '*') {
        mode = 'every_hours';
        $('#q-wg-cron-step').val(Number(h.slice(2)) || 6);
      } else if (mInt >= 0 && hInt >= 0 && dom === '*' && mon === '*' && dow === '*') {
        mode = 'daily';
        $('#q-wg-cron-time').val(pad2(hInt) + ':' + pad2(mInt));
      } else if (mInt >= 0 && hInt >= 0 && dom === '*' && mon === '*' && /^[0-7,-]+$/.test(dow)) {
        mode = 'weekly';
        $('#q-wg-cron-time').val(pad2(hInt) + ':' + pad2(mInt));
        var set = {};
        if (dow === '1-5') { ['1', '2', '3', '4', '5'].forEach(function (d) { set[d] = true; }); }
        else { dow.split(',').forEach(function (d) { set[d === '7' ? '0' : d] = true; }); }
        $('#q-wg-cron-weekdays .q-weekday-chip').each(function () {
          $(this).toggleClass('is-active', Boolean(set[$(this).attr('data-dow')]));
        });
      } else if (mInt >= 0 && hInt >= 0 && /^\d{1,2}$/.test(dom) && mon === '*' && dow === '*') {
        mode = 'monthly';
        $('#q-wg-cron-time').val(pad2(hInt) + ':' + pad2(mInt));
        $('#q-wg-cron-dom').val(Number(dom));
      }
    }
    $('#q-wg-cron-freq').val(mode);
    $('#q-wg-cron-expr').val(clean);
    syncCronFieldsVisibility(mode, true);
    $('#q-wg-cron-human').text(describeCronExpr(clean));
    $('#q-waggle-modal .q-wg-cron-preset').each(function () {
      var match = $(this).attr('data-expr') === clean;
      $(this).toggleClass('primary', match).toggleClass('basic', !match);
    });
    updateLiveSummary();
  }

  function syncCronFieldsVisibility(mode, immediate) {
    $('#q-wg-cron-time-wrap').prop('hidden', !(mode === 'daily' || mode === 'weekly' || mode === 'monthly'));
    $('#q-wg-cron-step-wrap').prop('hidden', !(mode === 'every_minutes' || mode === 'every_hours'));
    $('#q-wg-cron-dom-wrap').prop('hidden', mode !== 'monthly');
    Hive.ui.setCollapse('#q-wg-cron-days-wrap', mode === 'weekly', immediate);
    if (mode === 'every_minutes') {
      $('#q-wg-cron-step-lbl').text(tr('waggle.cron_every_min_lbl', 'Every N Minutes (1–59)'));
      $('#q-wg-cron-step').attr('max', 59);
    } else if (mode === 'every_hours') {
      $('#q-wg-cron-step-lbl').text(tr('waggle.cron_every_hr_lbl', 'Every N Hours (1–23)'));
      $('#q-wg-cron-step').attr('max', 23);
    }
  }

  function computeCronFromUI() {
    var mode = $('#q-wg-cron-freq').val() || 'daily';
    syncCronFieldsVisibility(mode, false);
    var expr = $('#q-wg-cron-expr').val() || '0 4 * * *';
    if (mode === 'every_minutes') {
      var sm = Math.max(1, Math.min(59, Number($('#q-wg-cron-step').val()) || 30));
      expr = '*/' + sm + ' * * * *';
    } else if (mode === 'every_hours') {
      var sh = Math.max(1, Math.min(23, Number($('#q-wg-cron-step').val()) || 6));
      expr = '0 */' + sh + ' * * *';
    } else if (mode === 'daily' || mode === 'weekly' || mode === 'monthly') {
      var tp = String($('#q-wg-cron-time').val() || '04:00').split(':');
      var hh = Math.max(0, Math.min(23, Number(tp[0]) || 0));
      var mm = Math.max(0, Math.min(59, Number(tp[1]) || 0));
      if (mode === 'daily') expr = mm + ' ' + hh + ' * * *';
      else if (mode === 'monthly') {
        var dom = Math.max(1, Math.min(28, Number($('#q-wg-cron-dom').val()) || 1));
        expr = mm + ' ' + hh + ' ' + dom + ' * *';
      } else {
        var days = [];
        $('#q-wg-cron-weekdays .q-weekday-chip.is-active').each(function () { days.push($(this).attr('data-dow')); });
        if (!days.length) days = ['0'];
        expr = mm + ' ' + hh + ' * * ' + days.join(',');
      }
    }
    if (mode !== 'custom') $('#q-wg-cron-expr').val(expr);
    if (state.draft && state.draft.trigger) {
      state.draft.trigger.params.cron = expr;
    }
    $('#q-wg-cron-human').text(describeCronExpr(expr));
    $('#q-waggle-modal .q-wg-cron-preset').each(function () {
      var match = $(this).attr('data-expr') === expr;
      $(this).toggleClass('primary', match).toggleClass('basic', !match);
    });
    updateLiveSummary();
  }

  function renderSummaryHtml(d) {
    if (!d) return '';
    var esc = Hive.format.escapeHtml;
    var condCount = (d.conditions || []).length;
    var acts = d.actions || [];
    var actText = acts.length
      ? (acts.slice(0, 2).map(function (a) { return actionLabel(a.type); }).join(' → ') + (acts.length > 2 ? (' +' + (acts.length - 2)) : ''))
      : '—';
    return (
      '<span class="q-wgb-summary-chip is-when"><span class="q-wgb-tag">' + esc(tr('waggle.phase_when', 'WHEN')) + '</span><span>' + esc(triggerSummary(d.trigger)) + '</span></span>' +
      (condCount > 0
        ? '<span class="q-wgb-summary-arrow">→</span><span class="q-wgb-summary-chip is-if"><span class="q-wgb-tag">' + esc(tr('waggle.phase_if', 'IF')) + '</span><span>' + esc(tn('waggle.cond_count', condCount, null, '{count} guard', '{count} guards')) + (condCount > 1 ? (' (' + (d.condition_mode === 'any' ? 'OR' : 'AND') + ')') : '') + '</span></span>'
        : '') +
      '<span class="q-wgb-summary-arrow">→</span>' +
      '<span class="q-wgb-summary-chip is-do"><span class="q-wgb-tag">' + esc(tr('waggle.phase_do', 'DO')) + '</span><span>' + esc(actText) + '</span></span>'
    );
  }

  function updateLiveSummary() {
    if (!state.draft) return;
    var $el = $('#q-wgb-live-summary');
    if ($el.length) $el.html(renderSummaryHtml(state.draft));
  }

  function renderTriggerPickerGridHtml() {
    var esc = Hive.format.escapeHtml;
    var trigList = (state.catalog && state.catalog.triggers) || [];
    var grp = TRIGGER_GROUPS.find(function (g) { return g.id === state.trigCat; }) || TRIGGER_GROUPS[0];
    var q = String(state.trigSearch || '').toLowerCase().trim();
    var curType = state.draft && state.draft.trigger ? state.draft.trigger.type : '';

    var filtered = trigList.filter(function (t) {
      if (grp.cats && grp.cats.indexOf(t.category) === -1) return false;
      if (q) {
        var hay = (String(t.label || '') + ' ' + String(t.desc || '') + ' ' + String(t.type || '')).toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });

    if (!filtered.length) {
      return '<div class="q-text-muted" style="grid-column:1/-1;padding:16px;text-align:center;font-size:12.5px;">' + esc(tr('waggle.picker_no_match', 'No matching options found.')) + '</div>';
    }
    return filtered.map(function (t) {
      var active = t.type === curType;
      return (
        '<button type="button" class="q-wgb-pick-item q-wg-trig-pick' + (active ? ' is-active' : '') + '" data-type="' + esc(t.type) + '">' +
        '  <span class="q-wgb-pick-icon"><i data-lucide="' + esc(categoryIcon(t.category, t.type)) + '" class="q-icon q-icon-xs"></i></span>' +
        '  <span style="min-width:0;">' +
        '    <div class="q-wgb-pick-title">' + esc(t.label) + '</div>' +
        (t.desc ? '<div class="q-wgb-pick-desc">' + esc(t.desc) + '</div>' : '') +
        '  </span>' +
        '</button>'
      );
    }).join('');
  }

  function renderActionPickerGridHtml() {
    var esc = Hive.format.escapeHtml;
    var actList = (state.catalog && state.catalog.actions) || [];
    var grp = ACTION_GROUPS.find(function (g) { return g.id === state.actCat; }) || ACTION_GROUPS[0];
    var q = String(state.actSearch || '').toLowerCase().trim();
    var activeType = (typeof state.actPickerTarget === 'number' && state.draft && state.draft.actions[state.actPickerTarget])
      ? state.draft.actions[state.actPickerTarget].type
      : '';

    var filtered = actList.filter(function (a) {
      if (grp.cats && grp.cats.indexOf(a.category) === -1) return false;
      if (q) {
        var hay = (String(a.label || '') + ' ' + String(a.desc || '') + ' ' + String(a.type || '')).toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });

    if (!filtered.length) {
      return '<div class="q-text-muted" style="grid-column:1/-1;padding:16px;text-align:center;font-size:12.5px;">' + esc(tr('waggle.picker_no_match', 'No matching options found.')) + '</div>';
    }
    return filtered.map(function (a) {
      var active = activeType && a.type === activeType;
      return (
        '<button type="button" class="q-wgb-pick-item q-wg-act-pick' + (active ? ' is-active' : '') + '" data-type="' + esc(a.type) + '">' +
        '  <span class="q-wgb-pick-icon"><i data-lucide="' + esc(categoryIcon(a.category, a.type)) + '" class="q-icon q-icon-xs"></i></span>' +
        '  <span style="min-width:0;">' +
        '    <div class="q-wgb-pick-title">' + esc(a.label) + '</div>' +
        (a.desc ? '<div class="q-wgb-pick-desc">' + esc(a.desc) + '</div>' : '') +
        '  </span>' +
        '</button>'
      );
    }).join('');
  }

  function cleanupDetachedModals() {
    $('#q-waggle-modal').modal('hide').remove();
  }

  function renderModalHtml() {
    var esc = Hive.format.escapeHtml;
    return (
      '<div class="ui large modal" id="q-waggle-modal" role="dialog" aria-labelledby="q-wg-modal-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-wg-modal-title"><i data-lucide="zap" class="q-icon q-text-accent"></i><span id="q-wg-modal-heading">' + esc(tr('waggle.builder_new_title', 'Create New Waggle Automation')) + '</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="' + esc(tr('common.close', 'Close')) + '"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="scrolling content" id="q-waggle-modal-body"></div>' +
      '  <div class="actions q-waggle-modal-actions">' +
      '    <div class="q-waggle-modal-actions-left">' +
      '      <div class="ui toggle checkbox" id="q-wg-enabled-chk"><input type="checkbox" id="q-wg-enabled" checked><label for="q-wg-enabled"><strong>' + esc(tr('waggle.field_enabled', 'Automation Enabled')) + '</strong></label></div>' +
      '    </div>' +
      '    <div class="q-waggle-modal-actions-right">' +
      '      <button type="button" class="ui secondary cancel button" id="q-wg-cancel-btn">' + esc(tr('common.cancel', 'Cancel')) + '</button>' +
      '      <button type="button" class="ui basic button" id="q-wg-dryrun-btn" hidden><i data-lucide="flask-conical" class="q-icon q-icon-sm"></i><span>' + esc(tr('waggle.btn_dry_run', 'Dry Run')) + '</span></button>' +
      '      <button type="button" class="ui primary button" id="q-wg-save-btn"><i data-lucide="check" class="q-icon q-icon-sm"></i><span>' + esc(tr('waggle.btn_save', 'Save Automation')) + '</span></button>' +
      '    </div>' +
      '  </div>' +
      '</div>'
    );
  }

  function renderBuilder() {
    var $modal = $('#q-waggle-modal');
    var $body = $('#q-waggle-modal-body');
    if (!$modal.length || !$body.length || !state.draft) return;

    var prevScroll = $body[0] ? $body[0].scrollTop : 0;
    var d = state.draft;
    var esc = Hive.format.escapeHtml;
    var condList = (state.catalog && state.catalog.conditions) || [];
    var actList = (state.catalog && state.catalog.actions) || [];

    var trigCatPills = TRIGGER_GROUPS.map(function (g) {
      return '<button type="button" class="q-wgb-cat-pill q-wg-trig-cat' + (state.trigCat === g.id ? ' is-active' : '') + '" data-cat="' + esc(g.id) + '">' + esc(pickerGroupLabel(g.id)) + '</button>';
    }).join('');

    var actCatPills = ACTION_GROUPS.map(function (g) {
      return '<button type="button" class="q-wgb-cat-pill q-wg-act-cat' + (state.actCat === g.id ? ' is-active' : '') + '" data-cat="' + esc(g.id) + '">' + esc(pickerGroupLabel(g.id)) + '</button>';
    }).join('');

    var conds = d.conditions || [];
    var condHtml = conds.map(function (c, idx) {
      var cOpts = condList.map(function (ci) {
        return '<option value="' + esc(ci.type) + '"' + (c.type === ci.type ? ' selected' : '') + '>' + esc(ci.label) + '</option>';
      }).join('');
      var desc = conditionDesc(c.type);
      return (
        '<div class="q-wgb-step-card q-waggle-cond-row" data-idx="' + idx + '">' +
        '  <div class="q-wgb-step-head">' +
        '    <div class="q-wgb-step-head-left">' +
        '      <span class="q-wgb-step-index">' + (idx + 1) + '</span>' +
        '      <select class="q-native-select q-wg-cond-type" data-idx="' + idx + '" style="flex:1;min-width:170px;">' + cOpts + '</select>' +
        '    </div>' +
        '    <div class="q-wgb-step-controls">' +
        '      <button type="button" class="q-wgb-not-pill q-wg-cond-neg-btn' + (c.negate ? ' is-active' : '') + '" data-idx="' + idx + '" aria-pressed="' + (c.negate ? 'true' : 'false') + '" title="' + esc(tr('waggle.cond_not_tip', 'Invert this condition (NOT)')) + '">' + esc(c.negate ? tr('waggle.cond_not_on', 'NOT (Inverted)') : tr('waggle.cond_not', 'NOT')) + '</button>' +
        '      <button type="button" class="ui mini icon button q-btn-ghost q-wg-cond-del" data-idx="' + idx + '" aria-label="' + esc(tr('common.delete', 'Delete')) + '"><i data-lucide="x" class="q-icon q-icon-xs q-text-danger"></i></button>' +
        '    </div>' +
        '  </div>' +
        (desc ? '<div class="q-wgb-selected-desc" style="margin:-4px 0 8px;">' + esc(desc) + '</div>' : '') +
        '  <div class="q-waggle-step-body">' + renderConditionParamsHtml(idx, c) + '</div>' +
        '</div>'
      );
    }).join('');

    var acts = d.actions || [];
    var actHtml = acts.map(function (a, idx) {
      var meta = findCatalogItem(actList, a.type) || { label: a.type, desc: '', category: '' };
      var paramsHtml = renderActionParamsHtml(idx, a);
      var isChanging = state.actPickerTarget === idx;
      return (
        '<div class="q-wgb-step-card" data-idx="' + idx + '">' +
        '  <div class="q-wgb-step-head"' + (paramsHtml ? '' : ' style="margin-bottom:0;"') + '>' +
        '    <div class="q-wgb-step-head-left">' +
        '      <span class="q-wgb-step-index">' + (idx + 1) + '</span>' +
        '      <span class="q-wgb-pick-icon" style="margin-top:0;"><i data-lucide="' + esc(categoryIcon(meta.category, a.type)) + '" class="q-icon q-icon-xs"></i></span>' +
        '      <div style="min-width:0;">' +
        '        <div class="q-wgb-selected-label">' + esc(meta.label || a.type) + '</div>' +
        (meta.desc ? '<div class="q-wgb-selected-desc">' + esc(meta.desc) + '</div>' : '') +
        '      </div>' +
        '    </div>' +
        '    <div class="q-wgb-step-controls">' +
        '      <button type="button" class="ui mini ' + (isChanging ? 'primary' : 'basic') + ' button q-wg-act-change" data-idx="' + idx + '">' + esc(tr('waggle.btn_change', 'Change')) + '</button>' +
        '      <button type="button" class="ui mini icon button q-btn-ghost q-wg-act-up" data-idx="' + idx + '"' + (idx === 0 ? ' disabled' : '') + ' title="' + esc(tr('waggle.move_up', 'Move up')) + '"><i data-lucide="chevron-up" class="q-icon q-icon-xs"></i></button>' +
        '      <button type="button" class="ui mini icon button q-btn-ghost q-wg-act-down" data-idx="' + idx + '"' + (idx === acts.length - 1 ? ' disabled' : '') + ' title="' + esc(tr('waggle.move_down', 'Move down')) + '"><i data-lucide="chevron-down" class="q-icon q-icon-xs"></i></button>' +
        '      <button type="button" class="ui mini icon button q-btn-ghost q-wg-act-del" data-idx="' + idx + '"' + (acts.length <= 1 ? ' disabled' : '') + ' title="' + esc(tr('common.delete', 'Delete')) + '"><i data-lucide="trash-2" class="q-icon q-icon-xs q-text-danger"></i></button>' +
        '    </div>' +
        '  </div>' +
        (paramsHtml ? ('  <div class="q-waggle-step-body">' + paramsHtml + '</div>') : '') +
        '</div>'
      );
    }).join('');

    var titleText = state.editingId
      ? tr('waggle.builder_edit_title', { name: d.name || state.editingId }, 'Edit Automation ({name})')
      : tr('waggle.builder_new_title', 'Create New Waggle Automation');

    $('#q-wg-modal-heading').text(titleText);
    $('#q-wg-enabled-chk').checkbox(d.enabled ? 'set checked' : 'set unchecked');
    $('#q-wg-dryrun-btn').prop('hidden', !state.editingId);

    var trigParamsHtml = renderTriggerParamsHtml(d.trigger, d.cooldown_sec);
    var actPickerTitle = typeof state.actPickerTarget === 'number'
      ? tr('waggle.picker_replace_action', { step: state.actPickerTarget + 1 }, 'Choose replacement action for step #{step}')
      : tr('waggle.picker_add_action', 'Choose an action to add');

    $body.html(
      '<div class="q-wgb-summary" id="q-wgb-live-summary">' + renderSummaryHtml(d) + '</div>' +
      '<form class="ui form" id="q-waggle-form" novalidate>' +
      '  <div class="two fields">' +
      '    <div class="field required"><label for="q-wg-name">' + esc(tr('waggle.field_name', 'Automation Name')) + '</label><input id="q-wg-name" type="text" value="' + esc(d.name || '') + '" placeholder="' + esc(tr('waggle.field_name_ph', 'e.g. Bedtime Kids Control')) + '"></div>' +
      '    <div class="field"><label for="q-wg-desc">' + esc(tr('waggle.field_desc', 'Description (Optional)')) + '</label><input id="q-wg-desc" type="text" value="' + esc(d.description || '') + '" placeholder="' + esc(tr('waggle.field_desc_ph', 'What this automation does')) + '"></div>' +
      '  </div>' +

      '  <div class="q-wgb-pipeline">' +
      // Stage 1: WHEN
      '    <div class="q-wgb-stage is-when">' +
      '      <div class="q-wgb-stage-head">' +
      '        <div class="q-wgb-stage-title-wrap">' +
      '          <span class="q-wgb-stage-num">1</span>' +
      '          <div>' +
      '            <span class="q-wgb-stage-title">' + esc(tr('waggle.phase_when', 'WHEN')) + ' · ' + esc(tr('waggle.block_when_title', 'Trigger Event or Schedule')) + '</span>' +
      '          </div>' +
      '        </div>' +
      '        <button type="button" class="ui mini ' + (state.trigPickerOpen ? 'primary' : 'secondary') + ' button" id="q-wg-trig-picker-toggle" aria-expanded="' + (state.trigPickerOpen ? 'true' : 'false') + '">' +
      '          <i data-lucide="' + (state.trigPickerOpen ? 'chevron-up' : 'sliders-horizontal') + '" class="q-icon q-icon-xs"></i><span>' + esc(state.trigPickerOpen ? tr('common.done', 'Done') : tr('waggle.btn_change_trigger', 'Change Trigger')) + '</span>' +
      '        </button>' +
      '      </div>' +
      '      <div class="q-wgb-selected-card">' +
      '        <div class="q-wgb-selected-main">' +
      '          <span class="q-wgb-selected-icon"><i data-lucide="' + esc(iconForTriggerType(d.trigger.type)) + '" class="q-icon q-icon-sm"></i></span>' +
      '          <div style="min-width:0;">' +
      '            <div class="q-wgb-selected-label">' + esc(triggerLabel(d.trigger.type)) + '</div>' +
      '            <div class="q-wgb-selected-desc">' + esc(triggerDesc(d.trigger.type)) + '</div>' +
      '          </div>' +
      '        </div>' +
      '      </div>' +
      '      <div class="q-collapse q-collapse-mt-sm' + (state.trigPickerOpen ? ' is-open is-settled' : '') + '" id="q-wg-trig-picker-wrap" aria-hidden="' + (state.trigPickerOpen ? 'false' : 'true') + '"' + (state.trigPickerOpen ? '' : ' inert') + '><div class="q-collapse-inner">' +
      '        <div class="q-wgb-picker-panel">' +
      '          <div class="q-wgb-picker-toolbar">' +
      '            <div class="q-wgb-picker-cats">' + trigCatPills + '</div>' +
      '            <input type="search" id="q-wg-trig-search" class="q-wgb-picker-search" value="' + esc(state.trigSearch) + '" placeholder="' + esc(tr('waggle.search_triggers_ph', 'Search triggers…')) + '">' +
      '          </div>' +
      '          <div class="q-wgb-picker-grid" id="q-wg-trig-grid">' + renderTriggerPickerGridHtml() + '</div>' +
      '        </div>' +
      '      </div></div>' +
      '      <div id="q-wg-trig-params">' + trigParamsHtml + '</div>' +
      '    </div>' +

      '    <div class="q-wgb-connector" aria-hidden="true"><span class="q-wgb-connector-dot"><i data-lucide="arrow-down" class="q-icon q-icon-xs"></i></span></div>' +

      // Stage 2: IF (Optional Conditions)
      '    <div class="q-wgb-stage is-if">' +
      '      <div class="q-wgb-stage-head">' +
      '        <div class="q-wgb-stage-title-wrap">' +
      '          <span class="q-wgb-stage-num">2</span>' +
      '          <div>' +
      '            <span class="q-wgb-stage-title">' + esc(tr('waggle.phase_if', 'IF')) + ' · ' + esc(tr('waggle.block_if_title', 'Conditions (Optional Guards)')) + '</span>' +
      (conds.length === 0 ? '<div class="q-wgb-selected-desc">' + esc(tr('waggle.no_conditions', 'No conditions — runs every time the trigger fires.')) + '</div>' : '') +
      '          </div>' +
      '        </div>' +
      '        <div class="q-wgb-stage-controls">' +
      (conds.length >= 2
        ? (
          '<div class="q-wgb-seg" role="group">' +
          '  <button type="button" class="q-wgb-seg-btn q-wg-cond-mode-btn' + (d.condition_mode !== 'any' ? ' is-active' : '') + '" data-mode="all">' + esc(tr('waggle.cond_mode_all', 'Match ALL (AND)')) + '</button>' +
          '  <button type="button" class="q-wgb-seg-btn q-wg-cond-mode-btn' + (d.condition_mode === 'any' ? ' is-active' : '') + '" data-mode="any">' + esc(tr('waggle.cond_mode_any', 'Match ANY (OR)')) + '</button>' +
          '</div>'
        )
        : '') +
      '          <button type="button" class="ui mini secondary button" id="q-wg-add-cond-btn"' + (conds.length >= 8 ? ' disabled' : '') + '><i data-lucide="plus" class="q-icon q-icon-xs"></i><span>' + esc(tr('waggle.btn_add_cond', 'Add Condition')) + '</span></button>' +
      '        </div>' +
      '      </div>' +
      (conds.length > 0 ? ('<div class="q-wgb-step-list" id="q-wg-conds-list">' + condHtml + '</div>') : '') +
      '    </div>' +

      '    <div class="q-wgb-connector" aria-hidden="true"><span class="q-wgb-connector-dot"><i data-lucide="arrow-down" class="q-icon q-icon-xs"></i></span></div>' +

      // Stage 3: DO (Ordered Action Steps)
      '    <div class="q-wgb-stage is-do">' +
      '      <div class="q-wgb-stage-head">' +
      '        <div class="q-wgb-stage-title-wrap">' +
      '          <span class="q-wgb-stage-num">3</span>' +
      '          <div>' +
      '            <span class="q-wgb-stage-title">' + esc(tr('waggle.phase_do', 'DO')) + ' · ' + esc(tr('waggle.block_do_title', 'Ordered Action Steps')) + '</span>' +
      '          </div>' +
      '        </div>' +
      '        <button type="button" class="ui mini ' + (state.actPickerTarget === 'add' ? 'primary' : 'secondary') + ' button" id="q-wg-add-act-btn"' + (acts.length >= 10 ? ' disabled' : '') + '><i data-lucide="plus" class="q-icon q-icon-xs"></i><span>' + esc(tr('waggle.btn_add_act', 'Add Action')) + '</span></button>' +
      '      </div>' +
      '      <div class="q-wgb-step-list" id="q-wg-acts-list">' + actHtml + '</div>' +
      '      <div class="q-collapse q-collapse-mt-md' + (state.actPickerTarget !== null ? ' is-open is-settled' : '') + '" id="q-wg-act-picker-wrap" aria-hidden="' + (state.actPickerTarget !== null ? 'false' : 'true') + '"' + (state.actPickerTarget !== null ? '' : ' inert') + '><div class="q-collapse-inner">' +
      '        <div class="q-wgb-picker-panel">' +
      '          <div class="q-wgb-picker-toolbar">' +
      '            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-width:0;">' +
      '              <strong style="font-size:12px;color:var(--q-text);">' + esc(actPickerTitle) + '</strong>' +
      '            </div>' +
      '            <div style="display:flex;align-items:center;gap:6px;">' +
      '              <input type="search" id="q-wg-act-search" class="q-wgb-picker-search" value="' + esc(state.actSearch) + '" placeholder="' + esc(tr('waggle.search_actions_ph', 'Search actions…')) + '">' +
      '              <button type="button" class="ui mini icon button q-btn-ghost" id="q-wg-act-picker-close" aria-label="' + esc(tr('common.close', 'Close')) + '"><i data-lucide="x" class="q-icon q-icon-xs"></i></button>' +
      '            </div>' +
      '          </div>' +
      '          <div class="q-wgb-picker-cats" style="margin-bottom:10px;">' + actCatPills + '</div>' +
      '          <div class="q-wgb-picker-grid" id="q-wg-act-grid">' + renderActionPickerGridHtml() + '</div>' +
      '        </div>' +
      '      </div></div>' +
      '    </div>' +
      '  </div>' +
      '</form>'
    );

    if (d.trigger && d.trigger.type === 'schedule.cron') {
      syncCronBuilderFromExpr(d.trigger.params.cron || '0 4 * * *');
    }
    if (Hive.icons) Hive.icons.render($modal[0]);
    if ($body[0]) $body[0].scrollTop = prevScroll;
  }

  function renderRunPreviewBanner() {
    if (!state.$root) return;
    var $wrap = state.$root.find('#q-waggle-run-preview-wrap');
    var $el = state.$root.find('#q-waggle-run-preview');
    var run = state.lastPreviewRun;
    if (!run) {
      Hive.ui.setCollapse($wrap, false);
      return;
    }
    var esc = Hive.format.escapeHtml;
    var badgeCls = run.status === 'ok' ? 'q-status-success' : (run.status === 'dry_run' ? 'q-status-info' : (run.status === 'error' ? 'q-status-danger' : 'q-status-warning'));
    var stepsHtml = (run.steps || []).map(function (st) {
      var stCls = st.status === 'ok' ? 'q-text-success' : (st.status === 'dry_run' ? 'q-text-accent' : 'q-text-danger');
      return '<div class="q-waggle-trace-row"><span class="q-mono ' + stCls + '">#' + (st.index + 1) + ' ' + esc(st.type) + '</span><span>' + esc(st.error || st.output || st.status) + '</span><span class="q-mono q-text-muted">' + st.duration_ms + 'ms</span></div>';
    }).join('');
    $el.html(
      '<div class="q-waggle-preview-head">' +
      '  <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">' +
      '    <strong>' + esc(run.rule_name) + '</strong>' +
      '    <span class="ui mini label q-mono ' + badgeCls + '">' + esc(run.status) + '</span>' +
      '    <span class="q-text-muted q-mono" style="font-size:12px;">' + esc(run.trigger_reason) + ' · ' + run.duration_ms + ' ms</span>' +
      '  </div>' +
      '  <button type="button" class="ui mini icon button q-btn-ghost" id="q-wg-preview-close"><i data-lucide="x" class="q-icon q-icon-xs"></i></button>' +
      '</div>' +
      (run.error && !stepsHtml ? '<div class="q-text-warning" style="font-size:12.5px;margin-top:6px;">' + esc(run.error) + '</div>' : '') +
      (stepsHtml ? '<div class="q-waggle-trace-list">' + stepsHtml + '</div>' : '')
    );
    Hive.ui.setCollapse($wrap, true);
    if (Hive.icons) Hive.icons.render($el[0]);
  }

  function renderRulesTab() {
    if (!state.$root) return;
    var esc = Hive.format.escapeHtml;
    var rules = state.rules || [];
    var sum = state.summary || {};

    state.$root.find('#q-wg-kpi-active').html(
      (sum.enabled_rules || 0) > 0
        ? '<span class="q-text-success">' + esc(tr('waggle.kpi_active_fmt', { active: sum.enabled_rules || 0, total: sum.total_rules || rules.length }, '{active} / {total}')) + '</span>'
        : '<span class="q-text-muted">0 / ' + (sum.total_rules || rules.length) + '</span>'
    );
    state.$root.find('#q-wg-kpi-cap').text(tr('waggle.kpi_max_sub', { max: state.maxRules }, 'Up to {max} automations'));
    state.$root.find('#q-wg-kpi-runs').text(String(sum.runs_last_24h || 0));
    state.$root.find('#q-wg-kpi-next').text(sum.next_scheduled_at ? formatShortTime(sum.next_scheduled_at) : tr('waggle.none_scheduled', 'None'));
    state.$root.find('#q-wg-kpi-next-rule').text(sum.next_scheduled_rule || '—');
    state.$root.find('#q-wg-kpi-errs').html(
      (sum.errors_last_24h || 0) > 0
        ? '<span class="q-text-danger">' + sum.errors_last_24h + '</span>'
        : '<span class="q-text-success">0</span>'
    );
    state.$root.find('[data-wg-count="rules"]').text(rules.length);
    state.$root.find('[data-wg-count="runs"]').text((state.runs || []).length);

    state.$root.find('#q-wg-add-btn')
      .prop('hidden', rules.length === 0)
      .prop('disabled', rules.length >= state.maxRules);
    state.$root.find('.q-wg-filter-pill').each(function () {
      $(this).toggleClass('is-active', $(this).attr('data-filter') === state.filter);
    });

    var filtered = rules.filter(ruleMatchesFilter);
    var $tbody = state.$root.find('#q-waggle-rules-tbody');
    if (!filtered.length) {
      var showCta = rules.length === 0;
      $tbody.html(Hive.ui.renderEmptyRow({
        colspan: 6,
        icon: 'zap',
        title: rules.length ? tr('waggle.empty_filtered', 'No automations match this filter') : tr('waggle.empty_title', 'No Waggle Automations Yet'),
        message: tr('waggle.empty_desc', 'Build Shortcuts-style automations with schedules, live device/VPN/WAN triggers, conditions, and multi-step router actions.'),
        ctaLabel: showCta ? tr('waggle.btn_new', 'New Automation') : '',
        ctaTrigger: showCta ? '#q-wg-add-btn' : ''
      }));
    } else {
      var rowsHtml = filtered.map(function (r) {
        var st = (state.stats && state.stats[r.id]) || {};
        var ic = iconForTriggerType(r.trigger && r.trigger.type);
        var condCount = (r.conditions || []).length;
        var actNames = (r.actions || []).slice(0, 2).map(function (a) { return actionLabel(a.type); }).join(' → ');
        if ((r.actions || []).length > 2) actNames += ' +' + ((r.actions || []).length - 2);

        var hasErr = st.last_status === 'error' || st.last_status === 'partial';
        var dotCls = !r.enabled ? 'is-danger' : (hasErr ? 'is-warning' : 'is-success');
        var stCls = !r.enabled ? '' : (hasErr ? 'q-status-warning' : 'q-status-success');
        var stLabel = !r.enabled ? tr('common.disabled', 'Disabled') : (hasErr ? tr('waggle.last_err', 'Error') : tr('common.active', 'Active'));

        var schedMain = st.next_run_at
          ? tr('waggle.next_prefix', { time: formatShortTime(st.next_run_at) }, 'Next {time}')
          : (st.last_run_at ? formatShortTime(st.last_run_at) : '—');
        var schedSub = st.last_status === 'ok'
          ? tr('waggle.last_ok', 'Last OK')
          : (hasErr ? tr('waggle.last_err', 'Error') : (st.run_count ? (st.run_count + '×') : ''));

        return (
          '<tr class="q-waggle-rule-row' + (r.enabled ? '' : ' q-rule-disabled') + '" data-id="' + esc(r.id) + '">' +
          '  <td><div style="display:flex;align-items:center;gap:10px;min-width:0;"><span class="q-waggle-rule-icon"><i data-lucide="' + esc(ic) + '" class="q-icon q-icon-sm"></i></span><div style="min-width:0;"><strong>' + esc(r.name) + '</strong>' + (r.description ? '<span class="q-rule-desc">' + esc(r.description) + '</span>' : '') + '</div></div></td>' +
          '  <td><div class="q-waggle-flow-pills">' +
          '    <span class="q-waggle-pill is-when"><strong>WHEN</strong> ' + esc(triggerSummary(r.trigger)) + '</span>' +
          (condCount > 0 ? '    <span class="q-waggle-pill is-if"><strong>IF</strong> ' + esc(tn('waggle.cond_count', condCount, null, '{count} guard', '{count} guards')) + '</span>' : '') +
          '    <span class="q-waggle-pill is-do"><strong>DO</strong> ' + esc(actNames || '—') + '</span>' +
          '  </div></td>' +
          '  <td class="q-mono q-text-secondary">' + esc(schedMain) + (schedSub ? '<span class="q-rule-desc">' + esc(schedSub) + '</span>' : '') + '</td>' +
          '  <td><span class="ui label ' + stCls + '"><span class="q-status-dot ' + dotCls + '"></span>' + esc(stLabel) + '</span></td>' +
          '  <td><div class="ui fitted toggle checkbox q-wg-row-toggle" data-id="' + esc(r.id) + '"><input type="checkbox"' + (r.enabled ? ' checked' : '') + ' aria-label="' + esc(r.name) + '"><label></label></div></td>' +
          '  <td><div class="q-row-actions">' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-wg-run-btn" data-id="' + esc(r.id) + '" title="' + esc(tr('waggle.run_now_tip', 'Run now')) + '" aria-label="' + esc(tr('waggle.run_now_tip', 'Run now')) + '"><i data-lucide="play" class="q-icon q-icon-sm q-text-success"></i></button>' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-wg-edit-btn" data-id="' + esc(r.id) + '" title="' + esc(tr('common.edit', 'Edit')) + '" aria-label="' + esc(tr('common.edit', 'Edit')) + '"><i data-lucide="pencil" class="q-icon q-icon-sm"></i></button>' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-wg-dup-btn" data-id="' + esc(r.id) + '" title="' + esc(tr('waggle.duplicate_tip', 'Duplicate')) + '" aria-label="' + esc(tr('waggle.duplicate_tip', 'Duplicate')) + '"><i data-lucide="copy" class="q-icon q-icon-sm"></i></button>' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-wg-del-btn" data-id="' + esc(r.id) + '" title="' + esc(tr('common.delete', 'Delete')) + '" aria-label="' + esc(tr('common.delete', 'Delete')) + '"><i data-lucide="trash-2" class="q-icon q-icon-sm q-text-danger"></i></button>' +
          '  </div></td>' +
          '</tr>'
        );
      }).join('');
      $tbody.html(rowsHtml);
      $tbody.find('.q-wg-row-toggle').checkbox();
    }
    renderRunPreviewBanner();
    if (Hive.icons) Hive.icons.render(state.$root.find('[data-tab="rules"]')[0]);
  }

  function renderRunsTab() {
    if (!state.$root) return;
    var esc = Hive.format.escapeHtml;
    var runs = (state.runs || []).filter(function (r) {
      if (state.runsRuleFilter && r.rule_id !== state.runsRuleFilter) return false;
      if (state.runsStatusFilter && r.status !== state.runsStatusFilter) return false;
      return true;
    });
    var rows = runs.map(function (r) {
      var badgeCls = r.status === 'ok' ? 'q-status-success' : (r.status === 'dry_run' ? 'q-status-info' : (r.status === 'error' ? 'q-status-danger' : 'q-status-warning'));
      var expanded = state.expandedRunId === r.id;
      var stepsDetail = '';
      if (expanded) {
        var stepLines = (r.steps || []).map(function (st) {
          return '<div class="q-waggle-trace-row"><span class="q-mono">#' + (st.index + 1) + ' ' + esc(st.type) + '</span><span>' + esc(st.error || st.output || st.status) + '</span><span class="q-mono q-text-muted">' + st.duration_ms + 'ms</span></div>';
        }).join('');
        stepsDetail = '<tr class="q-waggle-expand-row"><td colspan="5">' + (r.error ? '<div class="q-text-warning" style="margin-bottom:6px;font-size:12px;">' + esc(r.error) + '</div>' : '') + (stepLines || '<span class="q-text-muted">—</span>') + '</td></tr>';
      }
      return (
        '<tr class="q-wg-run-row" data-run-id="' + esc(r.id) + '" style="cursor:pointer;">' +
        '  <td class="q-mono" style="white-space:nowrap;">' + esc(formatShortTime(r.started_at)) + '</td>' +
        '  <td><strong>' + esc(r.rule_name) + '</strong></td>' +
        '  <td class="q-text-secondary">' + esc(r.trigger_reason) + '</td>' +
        '  <td class="q-mono">' + r.duration_ms + ' ms</td>' +
        '  <td><span class="ui mini label q-mono ' + badgeCls + '">' + esc(r.status) + '</span></td>' +
        '</tr>' + stepsDetail
      );
    }).join('');
    state.$root.find('#q-waggle-runs-tbody').html(
      rows || '<tr><td colspan="5" style="text-align:center;padding:28px;color:var(--q-text-muted);">' + esc(tr('waggle.runs_empty', 'No execution records yet. Trigger a rule or click Run Now to inspect live step traces.')) + '</td></tr>'
    );
  }

  function loadAll() {
    var token = state.mountToken;
    var devReq = Hive.services.devices && Hive.services.devices.listLanHints
      ? Hive.services.devices.listLanHints().catch(function () { return []; })
      : Promise.resolve([]);
    return Promise.all([
      state.catalog ? Promise.resolve(state.catalog) : Hive.services.waggle.getCatalog(),
      Hive.services.waggle.getRules(),
      Hive.services.waggle.getRuns({ limit: 100 }).catch(function () { return { runs: [] }; }),
      devReq
    ]).then(function (arr) {
      if (!state.$root || token !== state.mountToken) return;
      state.catalog = arr[0] || {};
      var rulesRes = arr[1] || {};
      state.rules = Array.isArray(rulesRes.rules) ? rulesRes.rules : [];
      state.stats = rulesRes.stats || {};
      state.summary = rulesRes.summary || {};
      state.maxRules = Number(rulesRes.max_rules || 48);
      state.runs = (arr[2] && Array.isArray(arr[2].runs)) ? arr[2].runs : [];
      state.lanDevices = arr[3] || [];
      renderRulesTab();
      renderRunsTab();
    });
  }

  function openBuilder(rule, editingId) {
    state.draft = cloneRule(rule || defaultRule());
    state.editingId = editingId || null;
    state.trigPickerOpen = false;
    state.trigCat = 'all';
    state.trigSearch = '';
    state.actPickerTarget = null;
    state.actCat = 'all';
    state.actSearch = '';
    renderBuilder();
    renderRulesTab();
    Hive.ui.openModal('#q-waggle-modal', {
      onHidden: function () {
        state.draft = null;
        state.editingId = null;
        state.trigPickerOpen = false;
        state.actPickerTarget = null;
        if (state.$root) renderRulesTab();
      }
    });
  }

  function closeBuilder() {
    $('#q-waggle-modal').modal('hide');
  }

  function syncDraftCoreFields() {
    if (!state.draft) return;
    state.draft.name = $.trim($('#q-wg-name').val() || '');
    state.draft.description = $.trim($('#q-wg-desc').val() || '');
    state.draft.enabled = $('#q-wg-enabled').is(':checked');
    var $cd = $('#q-wg-cooldown');
    if ($cd.length) {
      state.draft.cooldown_sec = Math.max(0, Number($cd.val() || 0));
    } else if (!triggerNeedsCooldown(state.draft.trigger && state.draft.trigger.type)) {
      state.draft.cooldown_sec = 0;
    }
  }

  function mount($container) {
    state.mountToken += 1;
    state.$root = $container;
    state.draft = null;
    state.editingId = null;
    state.lastPreviewRun = null;
    $(document).off('.qWaggleModal');
    cleanupDetachedModals();

    var esc = Hive.format.escapeHtml;
    $container.html(
      '<div class="q-page-header">' +
      '  <div>' +
      '    <h1 class="q-page-title">' + esc(tr('waggle.title', 'Waggle Actions')) + '</h1>' +
      '    <p class="q-page-subtitle">' + esc(tr('waggle.subtitle', 'Shortcuts-style router automation engine: time schedules, live device/WAN/VPN/eBPF triggers, conditions, and multi-step actions.')) + '</p>' +
      '  </div>' +
      '</div>' +

      '<div id="q-waggle-tabs-ctx">' +
      '  <div class="q-zone-tabs-bar">' +
      '    <div class="ui secondary pointing menu" data-tab-context="#q-waggle-tabs-ctx">' +
      '      <a class="item active" data-tab="rules"><i data-lucide="zap" class="q-icon q-icon-sm" style="margin-right:6px;"></i>' + esc(tr('waggle.tab_rules', 'Automations')) + ' <span class="ui label q-mono" data-wg-count="rules">0</span></a>' +
      '      <a class="item" data-tab="runs"><i data-lucide="history" class="q-icon q-icon-sm" style="margin-right:6px;"></i>' + esc(tr('waggle.tab_runs', 'Execution History')) + ' <span class="ui label q-mono" data-wg-count="runs">0</span></a>' +
      '    </div>' +
      '  </div>' +

      // Tab 1: Automations
      '  <div class="ui tab active q-tab-plain" data-tab="rules">' +
      '    <div class="q-kpi-grid" style="margin-bottom:var(--q-space-4);">' +
      '      <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('waggle.kpi_active', 'Active Automations')) + '</span><span class="q-kpi-icon"><i data-lucide="zap" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-wg-kpi-active">—</div><div class="q-kpi-sub" id="q-wg-kpi-cap"></div></div>' +
      '      <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('waggle.kpi_runs', 'Runs (24h)')) + '</span><span class="q-kpi-icon"><i data-lucide="play" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value q-mono" id="q-wg-kpi-runs">0</div><div class="q-kpi-sub">' + esc(tr('waggle.kpi_runs_sub', 'In-RAM audit ring (zero SD wear)')) + '</div></div>' +
      '      <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('waggle.kpi_next', 'Next Scheduled')) + '</span><span class="q-kpi-icon"><i data-lucide="calendar-clock" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value q-mono" id="q-wg-kpi-next">—</div><div class="q-kpi-sub" id="q-wg-kpi-next-rule">—</div></div>' +
      '      <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('waggle.kpi_errors', 'Errors (24h)')) + '</span><span class="q-kpi-icon"><i data-lucide="alert-triangle" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value q-mono" id="q-wg-kpi-errs">0</div><div class="q-kpi-sub">' + esc(tr('waggle.kpi_errors_sub', 'Failed or partial step runs')) + '</div></div>' +
      '    </div>' +

      '    <div class="q-collapse q-collapse-mb-lg" id="q-waggle-run-preview-wrap" aria-hidden="true" inert><div class="q-collapse-inner"><div class="q-card" id="q-waggle-run-preview"></div></div></div>' +

      '    <div class="q-card" id="q-waggle-list-card">' +
      '      <div class="q-card-header">' +
      '        <div style="min-width:0;flex:1 1 auto;">' +
      '          <h2 class="q-card-title">' + esc(tr('waggle.list_title', 'Router Automations & Schedules')) + '</h2>' +
      '          <div class="q-dev-filter-pills" style="margin-top:8px;">' +
      '            <button type="button" class="q-dev-pill q-wg-filter-pill is-active" data-filter="all">' + esc(tr('common.all', 'All')) + '</button>' +
      '            <button type="button" class="q-dev-pill q-wg-filter-pill" data-filter="scheduled">' + esc(tr('waggle.filter_scheduled', 'Scheduled')) + '</button>' +
      '            <button type="button" class="q-dev-pill q-wg-filter-pill" data-filter="event">' + esc(tr('waggle.filter_event', 'Event-Driven')) + '</button>' +
      '            <button type="button" class="q-dev-pill q-wg-filter-pill" data-filter="manual">' + esc(tr('waggle.filter_manual', 'Manual')) + '</button>' +
      '            <button type="button" class="q-dev-pill q-wg-filter-pill" data-filter="disabled">' + esc(tr('common.disabled', 'Disabled')) + '</button>' +
      '          </div>' +
      '        </div>' +
      '        <div style="display:flex;gap:8px;flex-wrap:wrap;flex-shrink:0;align-items:center;">' +
      '          <button type="button" class="ui small basic button" id="q-wg-refresh-btn"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>' + esc(tr('common.refresh_status', 'Refresh')) + '</span></button>' +
      '          <button type="button" class="ui small primary button" id="q-wg-add-btn" hidden><i data-lucide="plus" class="q-icon q-icon-sm"></i><span>' + esc(tr('waggle.btn_new', 'New Automation')) + '</span></button>' +
      '        </div>' +
      '      </div>' +
      '      <div class="q-table-wrap" id="q-waggle-rules-list">' +
      '        <table class="ui selectable striped table">' +
      '          <thead><tr><th>' + esc(tr('waggle.col_rule', 'Automation')) + '</th><th>' + esc(tr('waggle.col_flow', 'When / If / Do Flow')) + '</th><th>' + esc(tr('waggle.col_schedule_last', 'Next / Last Run')) + '</th><th>' + esc(tr('common.status', 'Status')) + '</th><th>' + esc(tr('common.state', 'State')) + '</th><th style="width:146px;">' + esc(tr('common.actions', 'Actions')) + '</th></tr></thead>' +
      '          <tbody id="q-waggle-rules-tbody"></tbody>' +
      '        </table>' +
      '      </div>' +
      '    </div>' +
      '  </div>' +

      // Tab 2: Execution History
      '  <div class="ui tab q-tab-plain" data-tab="runs">' +
      '    <div class="q-card">' +
      '      <div class="q-card-header">' +
      '        <div>' +
      '          <h2 class="q-card-title">' + esc(tr('waggle.runs_title', 'Live Execution History')) + '</h2>' +
      '          <p class="q-card-subtitle">' + esc(tr('waggle.runs_sub', 'Click any run row to inspect step-by-step action traces, timing, and condition verdicts. Stored in RAM only.')) + '</p>' +
      '        </div>' +
      '        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">' +
      '          <select id="q-wg-runs-status" class="q-native-select" style="width:auto;min-width:130px;">' +
      '            <option value="">' + esc(tr('waggle.all_statuses', 'All Statuses')) + '</option>' +
      '            <option value="ok">OK</option><option value="dry_run">Dry Run</option><option value="error">Error</option><option value="skipped_condition">Skipped (IF)</option><option value="skipped_cooldown">Cooldown</option>' +
      '          </select>' +
      '          <button type="button" class="ui mini basic negative button" id="q-wg-runs-clear-btn"><i data-lucide="trash-2" class="q-icon q-icon-xs"></i><span>' + esc(tr('waggle.btn_clear_runs', 'Clear History')) + '</span></button>' +
      '        </div>' +
      '      </div>' +
      '      <div class="q-table-wrap">' +
      '        <table class="ui selectable striped table">' +
      '          <thead><tr><th style="width:128px;">' + esc(tr('common.time', 'Time')) + '</th><th>' + esc(tr('waggle.col_rule', 'Automation')) + '</th><th>' + esc(tr('waggle.col_trigger', 'Trigger')) + '</th><th style="width:94px;">' + esc(tr('waggle.col_duration', 'Duration')) + '</th><th style="width:140px;">' + esc(tr('common.status', 'Status')) + '</th></tr></thead>' +
      '          <tbody id="q-waggle-runs-tbody"></tbody>' +
      '        </table>' +
      '      </div>' +
      '    </div>' +
      '  </div>' +
      '</div>' +
      renderModalHtml()
    );

    if (Hive.icons) Hive.icons.render($container[0]);
    if (Hive.ui) Hive.ui.init($container);
    $('#q-wg-enabled-chk').checkbox();

    loadAll().catch(function (err) {
      if (!state.$root) return;
      Hive.ui.renderErrorState($container, {
        title: tr('waggle.load_err_title', 'Failed to Load Waggle Actions'),
        message: (err && err.message) || tr('waggle.load_err_msg', 'Could not fetch automation rules from router.'),
        onRetry: function () { mount($container); }
      });
    });

    // Event bindings — Automations list
    $container.on('click.qWaggle', '.q-wg-filter-pill', function () {
      state.filter = $(this).attr('data-filter') || 'all';
      renderRulesTab();
    });
    $container.on('click.qWaggle', '#q-wg-refresh-btn', function () {
      var $btn = $(this).addClass('loading disabled');
      loadAll().finally(function () { $btn.removeClass('loading disabled'); });
    });
    $container.on('click.qWaggle', '#q-wg-add-btn, #q-wg-empty-add-btn', function () {
      openBuilder(null, null);
    });
    $container.on('click.qWaggle', '#q-wg-preview-close', function () {
      state.lastPreviewRun = null;
      renderRunPreviewBanner();
    });
    $container.on('click.qWaggle', '.q-wg-edit-btn', function () {
      var id = $(this).attr('data-id');
      var r = (state.rules || []).find(function (x) { return x.id === id; });
      if (r) openBuilder(r, r.id);
    });
    $container.on('click.qWaggle', '.q-wg-dup-btn', function () {
      var id = $(this).attr('data-id');
      var r = (state.rules || []).find(function (x) { return x.id === id; });
      if (!r) return;
      var copy = cloneRule(r);
      copy.id = '';
      copy.name = (copy.name || 'Automation') + ' (Copy)';
      openBuilder(copy, null);
    });
    $container.on('change.qWaggle', '.q-wg-row-toggle input', function () {
      var $tog = $(this).closest('.q-wg-row-toggle');
      var id = $tog.attr('data-id');
      var enabled = this.checked;
      Hive.services.waggle.toggleRule(id, enabled).then(function () {
        loadAll();
      }).catch(function (err) {
        $tog.checkbox(enabled ? 'set unchecked' : 'set checked');
        Hive.ui.notify({ title: tr('common.action_failed', 'Action Failed'), message: (err && err.message) || '', type: 'error' });
      });
    });
    $container.on('click.qWaggle', '.q-wg-run-btn', function () {
      var $btn = $(this).addClass('loading disabled');
      var id = $btn.attr('data-id');
      Hive.services.waggle.runRule(id, false).then(function (res) {
        state.lastPreviewRun = res && res.run ? res.run : null;
        Hive.ui.notify({
          title: res && res.ok ? tr('waggle.run_ok_title', 'Automation Executed') : tr('waggle.run_warn_title', 'Automation Finished with Issues'),
          message: state.lastPreviewRun ? (state.lastPreviewRun.rule_name + ' — ' + state.lastPreviewRun.status + ' (' + state.lastPreviewRun.duration_ms + ' ms)') : '',
          type: res && res.ok ? 'success' : 'warning'
        });
        return loadAll();
      }).catch(function (err) {
        Hive.ui.notify({ title: tr('common.action_failed', 'Action Failed'), message: (err && err.message) || '', type: 'error' });
      }).finally(function () {
        $btn.removeClass('loading disabled');
      });
    });
    $container.on('click.qWaggle', '.q-wg-del-btn', function () {
      var id = $(this).attr('data-id');
      var r = (state.rules || []).find(function (x) { return x.id === id; });
      Hive.ui.confirm({
        title: tr('waggle.del_title', 'Delete Automation?'),
        message: tr('waggle.del_msg', { name: (r && r.name) || id }, 'Permanently remove "{name}"?'),
        confirmText: tr('common.delete', 'Delete'),
        danger: true,
        onConfirm: function () {
          Hive.services.waggle.deleteRule(id).then(function () {
            if (state.editingId === id) closeBuilder();
            Hive.ui.notify({ title: tr('waggle.deleted_title', 'Automation Deleted'), message: (r && r.name) || id, type: 'warning' });
            loadAll();
          });
        }
      });
    });

    function submitWaggleForm() {
      if (!state.draft) return;
      syncDraftCoreFields();
      if (!state.draft.name) {
        Hive.ui.notify({ title: tr('waggle.name_req_title', 'Name Required'), message: tr('waggle.name_req_msg', 'Give your automation a short descriptive name.'), type: 'error' });
        $('#q-wg-name').trigger('focus');
        return;
      }
      var $btn = $('#q-wg-save-btn').addClass('loading disabled');
      var req = state.editingId
        ? Hive.services.waggle.updateRule(state.editingId, state.draft)
        : Hive.services.waggle.createRule(state.draft);
      req.then(function () {
        closeBuilder();
        Hive.ui.notify({
          title: tr('waggle.saved_title', 'Automation Saved'),
          message: tr('waggle.saved_msg', 'Waggle Actions engine updated immediately.'),
          type: 'success'
        });
        loadAll();
      }).catch(function (err) {
        Hive.ui.notify({
          title: tr('waggle.save_err_title', 'Validation Error'),
          message: (err && err.message) || tr('waggle.save_err_msg', 'Could not save automation.'),
          type: 'error',
          displayTime: 5500
        });
      }).finally(function () {
        $btn.removeClass('loading disabled');
      });
    }

    // Builder modal interactions (bound on document because Fomantic detaches modals to body)
    $(document).on('click.qWaggleModal', '#q-wg-trig-picker-toggle', function () {
      if (!state.draft) return;
      state.trigPickerOpen = !state.trigPickerOpen;
      var $wrap = $('#q-wg-trig-picker-wrap');
      Hive.ui.setCollapse($wrap, state.trigPickerOpen);
      var $btn = $(this);
      $btn.toggleClass('primary', state.trigPickerOpen).toggleClass('secondary', !state.trigPickerOpen).attr('aria-expanded', String(state.trigPickerOpen));
      $btn.html('<i data-lucide="' + (state.trigPickerOpen ? 'chevron-up' : 'sliders-horizontal') + '" class="q-icon q-icon-xs"></i><span>' + Hive.format.escapeHtml(state.trigPickerOpen ? tr('common.done', 'Done') : tr('waggle.btn_change_trigger', 'Change Trigger')) + '</span>');
      if (Hive.icons) Hive.icons.render($btn[0]);
      if (state.trigPickerOpen) {
        window.setTimeout(function () { $('#q-wg-trig-search').trigger('focus'); }, 60);
      }
    });

    $(document).on('click.qWaggleModal', '#q-waggle-modal .q-wg-trig-cat', function () {
      state.trigCat = $(this).attr('data-cat') || 'all';
      $('#q-waggle-modal .q-wg-trig-cat').removeClass('is-active');
      $(this).addClass('is-active');
      var $grid = $('#q-wg-trig-grid').html(renderTriggerPickerGridHtml());
      if (Hive.icons) Hive.icons.render($grid[0]);
    });

    $(document).on('input.qWaggleModal', '#q-wg-trig-search', function () {
      state.trigSearch = $(this).val() || '';
      var $grid = $('#q-wg-trig-grid').html(renderTriggerPickerGridHtml());
      if (Hive.icons) Hive.icons.render($grid[0]);
    });

    $(document).on('click.qWaggleModal', '#q-waggle-modal .q-wg-trig-pick', function () {
      if (!state.draft) return;
      syncDraftCoreFields();
      var t = $(this).attr('data-type');
      if (!t) return;
      state.draft.trigger = { type: t, params: defaultParamsForTrigger(t) };
      if (!triggerNeedsCooldown(t)) state.draft.cooldown_sec = 0;
      else if (!state.draft.cooldown_sec) state.draft.cooldown_sec = 60;
      state.trigPickerOpen = false;
      renderBuilder();
    });

    $(document).on('click.qWaggleModal', '#q-waggle-modal .q-wg-cron-preset', function () {
      var expr = $(this).attr('data-expr');
      if (state.draft && state.draft.trigger) state.draft.trigger.params.cron = expr;
      syncCronBuilderFromExpr(expr);
    });
    $(document).on('change.qWaggleModal input.qWaggleModal', '#q-wg-cron-freq, #q-wg-cron-time, #q-wg-cron-step, #q-wg-cron-dom, #q-wg-cron-expr', function () {
      if (this.id === 'q-wg-cron-expr') {
        $('#q-wg-cron-freq').val('custom');
        syncCronFieldsVisibility('custom', false);
      }
      computeCronFromUI();
    });
    $(document).on('click.qWaggleModal', '#q-wg-cron-weekdays .q-weekday-chip', function () {
      $(this).toggleClass('is-active');
      computeCronFromUI();
    });
    $(document).on('change.qWaggleModal', '#q-waggle-modal .q-wg-trig-devpick', function () {
      var v = $(this).val() || '';
      var target = $(this).attr('data-target') || 'mac';
      $('#q-waggle-modal .q-wg-trig-param[data-key="' + target + '"]').val(v).trigger('input');
    });
    $(document).on('input.qWaggleModal change.qWaggleModal', '#q-waggle-modal .q-wg-trig-param', function () {
      if (!state.draft || !state.draft.trigger) return;
      var k = $(this).attr('data-key');
      var val = $(this).attr('data-num') ? Number($(this).val() || 0) : $.trim($(this).val() || '');
      state.draft.trigger.params[k] = val;
      updateLiveSummary();
    });

    // Conditions
    $(document).on('click.qWaggleModal', '#q-waggle-modal .q-wg-cond-mode-btn', function () {
      if (!state.draft) return;
      syncDraftCoreFields();
      state.draft.condition_mode = $(this).attr('data-mode') || 'all';
      $('#q-waggle-modal .q-wg-cond-mode-btn').removeClass('is-active');
      $(this).addClass('is-active');
      updateLiveSummary();
    });
    $(document).on('click.qWaggleModal', '#q-wg-add-cond-btn', function () {
      if (!state.draft) return;
      syncDraftCoreFields();
      if ((state.draft.conditions || []).length >= 8) return;
      state.draft.conditions.push({ type: 'time.between', negate: false, params: defaultParamsForCondition('time.between') });
      renderBuilder();
    });
    $(document).on('change.qWaggleModal', '#q-waggle-modal .q-wg-cond-type', function () {
      if (!state.draft) return;
      syncDraftCoreFields();
      var idx = Number($(this).attr('data-idx'));
      var t = $(this).val();
      state.draft.conditions[idx] = { type: t, negate: Boolean(state.draft.conditions[idx].negate), params: defaultParamsForCondition(t) };
      renderBuilder();
    });
    $(document).on('click.qWaggleModal', '#q-waggle-modal .q-wg-cond-neg-btn', function () {
      var idx = Number($(this).attr('data-idx'));
      if (!state.draft || !state.draft.conditions[idx]) return;
      var next = !state.draft.conditions[idx].negate;
      state.draft.conditions[idx].negate = next;
      $(this)
        .toggleClass('is-active', next)
        .attr('aria-pressed', String(next))
        .text(next ? tr('waggle.cond_not_on', 'NOT (Inverted)') : tr('waggle.cond_not', 'NOT'));
    });
    $(document).on('click.qWaggleModal', '#q-waggle-modal .q-wg-cond-day', function () {
      var idx = Number($(this).attr('data-idx'));
      var day = $(this).attr('data-day');
      if (!state.draft || !state.draft.conditions[idx]) return;
      var list = Array.isArray(state.draft.conditions[idx].params.weekdays)
        ? state.draft.conditions[idx].params.weekdays.slice()
        : [];
      var pos = list.indexOf(day);
      if (pos >= 0) list.splice(pos, 1);
      else list.push(day);
      state.draft.conditions[idx].params.weekdays = list;
      $(this).toggleClass('is-active', pos < 0);
    });
    $(document).on('change.qWaggleModal', '#q-waggle-modal .q-wg-cond-devpick', function () {
      var idx = Number($(this).attr('data-idx'));
      var v = $(this).val() || '';
      $('#q-waggle-modal .q-wg-cond-param[data-idx="' + idx + '"][data-key="mac_or_ip"]').val(v).trigger('input');
    });
    $(document).on('click.qWaggleModal', '#q-waggle-modal .q-wg-cond-del', function () {
      if (!state.draft) return;
      syncDraftCoreFields();
      state.draft.conditions.splice(Number($(this).attr('data-idx')), 1);
      renderBuilder();
    });
    $(document).on('input.qWaggleModal change.qWaggleModal', '#q-waggle-modal .q-wg-cond-param', function () {
      var idx = Number($(this).attr('data-idx'));
      var k = $(this).attr('data-key');
      if (!state.draft || !state.draft.conditions[idx]) return;
      var val = $(this).val();
      if ($(this).attr('data-num')) val = Number(val || 0);
      else if ($(this).attr('data-bool')) val = (val === 'true' || val === true);
      state.draft.conditions[idx].params[k] = val;
    });

    // Actions & Categorized Action Picker
    $(document).on('click.qWaggleModal', '#q-wg-add-act-btn', function () {
      if (!state.draft || (state.draft.actions || []).length >= 10) return;
      syncDraftCoreFields();
      state.actPickerTarget = state.actPickerTarget === 'add' ? null : 'add';
      state.actSearch = '';
      renderBuilder();
      if (state.actPickerTarget !== null) {
        window.setTimeout(function () { $('#q-wg-act-search').trigger('focus'); }, 60);
      }
    });
    $(document).on('click.qWaggleModal', '#q-waggle-modal .q-wg-act-change', function () {
      if (!state.draft) return;
      syncDraftCoreFields();
      var idx = Number($(this).attr('data-idx'));
      state.actPickerTarget = state.actPickerTarget === idx ? null : idx;
      state.actSearch = '';
      renderBuilder();
      if (state.actPickerTarget !== null) {
        window.setTimeout(function () { $('#q-wg-act-search').trigger('focus'); }, 60);
      }
    });
    $(document).on('click.qWaggleModal', '#q-wg-act-picker-close', function () {
      state.actPickerTarget = null;
      Hive.ui.setCollapse('#q-wg-act-picker-wrap', false);
      $('#q-wg-add-act-btn').removeClass('primary').addClass('secondary');
      $('#q-waggle-modal .q-wg-act-change').removeClass('primary').addClass('basic');
    });
    $(document).on('click.qWaggleModal', '#q-waggle-modal .q-wg-act-cat', function () {
      state.actCat = $(this).attr('data-cat') || 'all';
      $('#q-waggle-modal .q-wg-act-cat').removeClass('is-active');
      $(this).addClass('is-active');
      var $grid = $('#q-wg-act-grid').html(renderActionPickerGridHtml());
      if (Hive.icons) Hive.icons.render($grid[0]);
    });
    $(document).on('input.qWaggleModal', '#q-wg-act-search', function () {
      state.actSearch = $(this).val() || '';
      var $grid = $('#q-wg-act-grid').html(renderActionPickerGridHtml());
      if (Hive.icons) Hive.icons.render($grid[0]);
    });
    $(document).on('click.qWaggleModal', '#q-waggle-modal .q-wg-act-pick', function () {
      if (!state.draft) return;
      syncDraftCoreFields();
      var t = $(this).attr('data-type');
      if (!t) return;
      if (typeof state.actPickerTarget === 'number' && state.draft.actions[state.actPickerTarget]) {
        state.draft.actions[state.actPickerTarget] = { type: t, params: defaultParamsForAction(t) };
      } else if (state.draft.actions.length < 10) {
        state.draft.actions.push({ type: t, params: defaultParamsForAction(t) });
      }
      state.actPickerTarget = null;
      renderBuilder();
    });
    $(document).on('click.qWaggleModal', '#q-waggle-modal .q-wg-act-up', function () {
      if (!state.draft) return;
      syncDraftCoreFields();
      var idx = Number($(this).attr('data-idx'));
      if (idx <= 0) return;
      var tmp = state.draft.actions[idx - 1];
      state.draft.actions[idx - 1] = state.draft.actions[idx];
      state.draft.actions[idx] = tmp;
      renderBuilder();
    });
    $(document).on('click.qWaggleModal', '#q-waggle-modal .q-wg-act-down', function () {
      if (!state.draft) return;
      syncDraftCoreFields();
      var idx = Number($(this).attr('data-idx'));
      if (idx >= state.draft.actions.length - 1) return;
      var tmp = state.draft.actions[idx + 1];
      state.draft.actions[idx + 1] = state.draft.actions[idx];
      state.draft.actions[idx] = tmp;
      renderBuilder();
    });
    $(document).on('click.qWaggleModal', '#q-waggle-modal .q-wg-act-del', function () {
      if (!state.draft || state.draft.actions.length <= 1) return;
      syncDraftCoreFields();
      state.draft.actions.splice(Number($(this).attr('data-idx')), 1);
      if (typeof state.actPickerTarget === 'number') state.actPickerTarget = null;
      renderBuilder();
    });
    $(document).on('change.qWaggleModal', '#q-waggle-modal .q-wg-act-devpick', function () {
      var idx = Number($(this).attr('data-idx'));
      var mode = $(this).attr('data-mode') || 'mac_ip';
      var val = $(this).val() || '';
      if (!state.draft || !state.draft.actions[idx]) return;
      if (mode === 'ip') {
        state.draft.actions[idx].params.ip = val;
        $('#q-waggle-modal .q-wg-act-param[data-idx="' + idx + '"][data-key="ip"]').val(val);
        return;
      }
      var dev = (state.lanDevices || []).find(function (d) { return (d.mac || '').toLowerCase() === val.toLowerCase(); });
      state.draft.actions[idx].params.mac = val;
      if (mode === 'mac_ip') {
        if (dev && dev.ip) state.draft.actions[idx].params.ip = dev.ip;
        if (dev && dev.displayName) state.draft.actions[idx].params.name = dev.displayName;
      }
      renderBuilder();
    });
    $(document).on('change.qWaggleModal', '#q-waggle-modal .q-wg-act-idpick', function () {
      var idx = Number($(this).attr('data-idx'));
      var key = $(this).attr('data-key');
      var val = $(this).val() || '';
      if (!state.draft || !state.draft.actions[idx] || !key) return;
      state.draft.actions[idx].params[key] = val;
      $('#q-waggle-modal .q-wg-act-param[data-idx="' + idx + '"][data-key="' + key + '"]').val(val);
    });
    $(document).on('click.qWaggleModal', '#q-waggle-modal .q-wg-svc-chip', function () {
      var idx = Number($(this).attr('data-idx'));
      var svc = $(this).attr('data-svc');
      if (!state.draft || !state.draft.actions[idx]) return;
      var list = Array.isArray(state.draft.actions[idx].params.services) ? state.draft.actions[idx].params.services.slice() : [];
      var pos = list.indexOf(svc);
      if (pos >= 0) list.splice(pos, 1);
      else list.push(svc);
      state.draft.actions[idx].params.services = list;
      renderBuilder();
    });
    $(document).on('click.qWaggleModal', '#q-waggle-modal .q-wg-var-chip', function () {
      var idx = Number($(this).attr('data-idx'));
      var token = $(this).attr('data-var');
      var $ta = $('#q-waggle-modal .q-wg-webhook-body[data-idx="' + idx + '"]');
      if (!$ta.length) return;
      var cur = $ta.val() || '';
      $ta.val(cur + (cur && !/\s$/.test(cur) ? ' ' : '') + token).trigger('input');
    });
    $(document).on('input.qWaggleModal change.qWaggleModal', '#q-waggle-modal .q-wg-act-param', function () {
      var idx = Number($(this).attr('data-idx'));
      var k = $(this).attr('data-key');
      if (!state.draft || !state.draft.actions[idx]) return;
      var val;
      if (this.type === 'checkbox') val = this.checked;
      else if ($(this).attr('data-num')) val = Number($(this).val() || 0);
      else if ($(this).attr('data-bool')) val = ($(this).val() === 'true');
      else if ($(this).attr('data-list')) val = String($(this).val() || '').split(',').map(function (s) { return s.trim(); }).filter(Boolean);
      else val = $(this).val();
      state.draft.actions[idx].params[k] = val;
      if (k === 'download_kbit') {
        $('[data-bw-mbps="down-' + idx + '"]').text('(' + (Number(val || 0) / 1000).toFixed(1) + ' Mbps)');
      } else if (k === 'upload_kbit') {
        $('[data-bw-mbps="up-' + idx + '"]').text('(' + (Number(val || 0) / 1000).toFixed(1) + ' Mbps)');
      }
    });
    $(document).on('click.qWaggleModal', '#q-waggle-modal .q-wg-test-webhook-btn', function () {
      var idx = Number($(this).attr('data-idx'));
      var a = state.draft && state.draft.actions[idx];
      if (!a || !a.params || !a.params.url) {
        Hive.ui.notify({ title: tr('waggle.webhook_url_req', 'Webhook URL Required'), message: tr('waggle.webhook_url_req_msg', 'Enter an http:// or https:// URL first.'), type: 'warning' });
        return;
      }
      var $btn = $(this).addClass('loading disabled');
      Hive.services.waggle.testWebhook({
        url: a.params.url,
        method: a.params.method || 'POST',
        content_type: a.params.content_type || 'application/json',
        body: a.params.body || '',
        allow_lan: Boolean(a.params.allow_lan)
      }).then(function (res) {
        Hive.ui.notify({
          title: res && res.ok ? tr('waggle.webhook_ok_title', 'Webhook Test Succeeded') : tr('waggle.webhook_fail_title', 'Webhook Test Failed'),
          message: res && res.ok
            ? ('HTTP ' + res.http_status + ' · ' + res.latency_ms + ' ms')
            : ((res && res.error) || 'Request failed'),
          type: res && res.ok ? 'success' : 'error',
          displayTime: 4500
        });
      }).catch(function (err) {
        Hive.ui.notify({ title: tr('waggle.webhook_fail_title', 'Webhook Test Failed'), message: (err && err.message) || '', type: 'error' });
      }).finally(function () {
        $btn.removeClass('loading disabled');
      });
    });

    $(document).on('click.qWaggleModal', '#q-wg-dryrun-btn', function () {
      if (!state.editingId) return;
      var $btn = $(this).addClass('loading disabled');
      Hive.services.waggle.runRule(state.editingId, true).then(function (res) {
        state.lastPreviewRun = res && res.run ? res.run : null;
        renderRunPreviewBanner();
        closeBuilder();
        Hive.ui.notify({
          title: tr('waggle.dryrun_title', 'Dry Run Complete'),
          message: tr('waggle.dryrun_msg', 'Evaluated conditions and simulated all steps with zero router changes.'),
          type: 'info'
        });
      }).catch(function (err) {
        Hive.ui.notify({ title: tr('common.action_failed', 'Action Failed'), message: (err && err.message) || '', type: 'error' });
      }).finally(function () {
        $btn.removeClass('loading disabled');
      });
    });

    $(document).on('click.qWaggleModal', '#q-wg-save-btn', submitWaggleForm);
    $(document).on('submit.qWaggleModal', '#q-waggle-form', function (e) {
      e.preventDefault();
      submitWaggleForm();
    });

    // Runs tab
    $container.on('change.qWaggle', '#q-wg-runs-status', function () {
      state.runsStatusFilter = $(this).val() || '';
      renderRunsTab();
    });
    $container.on('click.qWaggle', '#q-wg-runs-clear-btn', function () {
      Hive.services.waggle.clearRuns().then(function () {
        state.runs = [];
        state.expandedRunId = null;
        renderRunsTab();
        state.$root.find('[data-wg-count="runs"]').text('0');
      });
    });
    $container.on('click.qWaggle', '.q-wg-run-row', function () {
      var rid = $(this).attr('data-run-id');
      state.expandedRunId = (state.expandedRunId === rid) ? null : rid;
      renderRunsTab();
    });
  }

  function unmount() {
    state.mountToken += 1;
    $(document).off('.qWaggleModal');
    cleanupDetachedModals();
    if (state.$root) {
      state.$root.off('.qWaggle');
      state.$root = null;
    }
  }

  Hive.router.register('/system/waggle', {
    title: 'Waggle Actions',
    group: 'System',
    mount: mount,
    unmount: unmount
  });
})(window, window.jQuery);

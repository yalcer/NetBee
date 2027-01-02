/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2027 Y.A.C. (yalcer)
   Project: NetBeeRF (https://github.com/yalcer/NetBee)

   Hive — Overview Module: Connected Devices Hub (#/overview/devices)
   Unified Home Router Device Center: Online Status, Traffic Activity,
   1-Click Internet Pause & Bedtime Schedule, Static IP Pinning, Parental Controls & WoL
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
    devices: [],
    smartMap: {},
    smartPolicies: {},
    smartRunning: false,
    lanIf: 'eth0',
    filter: 'all',
    search: '',
    editingDevice: null,
    refreshTimer: null,
    stateListener: null
  };

  function applySmartSnapshot(smart) {
    var map = {};
    if (smart && Array.isArray(smart.devices)) {
      smart.devices.forEach(function (sd) {
        if (sd && sd.mac) map[String(sd.mac).toLowerCase()] = sd;
      });
    }
    state.smartMap = map;
    state.smartPolicies = (smart && smart.config && smart.config.device_policies) || {};
    state.smartRunning = Boolean(smart && smart.running);
  }

  function fmtRateShort(bps) {
    var n = Number(bps || 0);
    if (!Number.isFinite(n) || n < 1000) return '0 Kbps';
    if (n >= 1000000) return (n / 1000000).toFixed(1) + ' Mbps';
    return Math.round(n / 1000) + ' Kbps';
  }

  function fmtTinLabel(tin) {
    if (tin === 'voice') return '<span class="ui mini label q-status-warning q-badge-square">' + esc(tr('devices.tin_voice', 'Voice')) + '</span>';
    if (tin === 'video') return '<span class="ui mini label q-status-info q-badge-square">' + esc(tr('devices.tin_video', 'Video')) + '</span>';
    if (tin === 'bulk') return '<span class="ui mini label q-badge-square">' + esc(tr('devices.tin_bulk', 'Bulk')) + '</span>';
    return '';
  }

  function cleanupModals() {
    $('#q-dev-modal').modal('hide').remove();
  }

  function esc(v) {
    return Hive.format && Hive.format.escapeHtml ? Hive.format.escapeHtml(v) : String(v || '');
  }

  function fmtConnectedAt(ms, source) {
    if (!ms || !Number.isFinite(ms) || ms <= 0) {
      return { html: '<span class="q-text-muted">—</span>', plain: '—' };
    }
    var diffSec = Math.max(0, Math.floor((Date.now() - ms) / 1000));
    var rel;
    if (diffSec < 60) {
      rel = tr('devices.just_now', 'Just now');
    } else if (diffSec < 3600) {
      rel = tr('devices.mins_ago', { m: Math.floor(diffSec / 60) }, '{m}m ago');
    } else if (diffSec < 86400) {
      var h = Math.floor(diffSec / 3600);
      var m = Math.floor((diffSec % 3600) / 60);
      rel = tr('devices.hours_mins_ago', { h: h, m: m }, '{h}h {m}m ago');
    } else {
      var days = Math.floor(diffSec / 86400);
      var remH = Math.floor((diffSec % 86400) / 3600);
      rel = tr('devices.days_hours_ago', { d: days, h: remH }, '{d}d {h}h ago');
    }
    var dt = new Date(ms);
    var hh = String(dt.getHours()).padStart(2, '0');
    var mm = String(dt.getMinutes()).padStart(2, '0');
    var timeStr = hh + ':' + mm;
    var fullStr = dt.toLocaleString() + (source ? (' (' + source + ')') : '');
    return {
      html: '<span class="q-mono" style="font-size:12.5px;" title="' + esc(fullStr) + '">' + esc(rel) + '</span>' +
            '<span class="q-rule-desc q-mono" title="' + esc(fullStr) + '">' + esc(timeStr) + '</span>',
      plain: rel + ' (' + timeStr + ')'
    };
  }

  function fmtBytes(b) {
    var n = Number(b || 0);
    if (!n || n <= 0) return '0 B';
    if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB';
    if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
    if (n >= 1024) return (n / 1024).toFixed(0) + ' KB';
    return n + ' B';
  }

  function isRandomizedMac(mac) {
    var s = String(mac || '').trim();
    if (!/^[0-9A-Fa-f]{2}:/.test(s)) return false;
    var firstByte = parseInt(s.slice(0, 2), 16);
    return Number.isFinite(firstByte) && (firstByte & 0x02) !== 0;
  }

  function pickDeviceIcon(dev) {
    if (dev.kind === 'vpn') return 'lock-keyhole';
    var name = (
      String(dev.profileName || '') + ' ' +
      String(dev.hostname || '') + ' ' +
      String(dev.displayName || '')
    ).toLowerCase();

    // 1. Explicit hostname / user profile cues (specific models & Turkish/EN labels)
    if (/ipad|tablet|galaxy[-_ ]?tab|mi[-_ ]?pad|matepad|surface|\bsm-[txp]\d/.test(name)) return 'tablet';
    if (/\btv\b|smarttv|bravia|webos|tizen|roku|chromecast|apple[-_ ]?tv|fire[-_ ]?tv|firestick|mi[-_ ]?box|mibox|shield|playstation|\bps[345]\b|xbox|nintendo|steamdeck/.test(name)) return 'tv';
    if (/printer|epson|canon|brother|xerox|kyocera|lexmark|\bhp-[a-z0-9]*(jet|laser|print|desk|envy|office)|\bnpi[0-9a-f]/.test(name)) return 'printer';
    if (/\bnas\b|server|proxmox|synology|qnap|truenas|ubuntu|debian|raspberry|\brpi\b|homeassistant|unifi|openwrt|mikrotik|omada|\bdeco\b|\barcher\b|\beap\d|tplink|tp-link/.test(name)) return 'server';
    if (/\besp\b|esp32|esp8266|espressif|tuya|shelly|sonoff|tasmota|wled|roborock|dreame|vacuum|supurge|\btapo\b|ezviz|\bcam(era)?\b|homepod|\becho\b|alexa|smartplug|thermostat/.test(name)) return 'cpu';
    if (/iphone|android|phone|pixel|galaxy|redmi|xiaomi|poco|\bmi[-_ ]?(9|10|11|12|13|14|15|a\d|mix|note|lite)|oneplus|oppo|realme|vivo|honor|huawei|nova|motorola|\bmoto[-_ ]|xperia|nothing[-_ ]?phone|tecno|infinix|general[-_ ]?mobile|\bgm[-_ ]?\d|telefon|\bcep\b|mobil|mobile|\bsm-[sgafnmj]\d|\bcph\d{4}\b|\brmx\d{4}\b|\b2[1-6]\d{4,6}[a-z0-9]{1,3}\b|\bm2[01]\d{3}[a-z0-9]+\b/.test(name)) return 'smartphone';
    if (/desktop|laptop|macbook|imac|mac[-_ ]?(mini|pro|studio)|thinkpad|ideapad|zenbook|vivobook|\bxps\b|latitude|inspiron|pavilion|elitebook|probook|omen|legion|\brog\b|\btuf\b|acer|lenovo|dell|workstation|\bwin[-_ ]|\bpc\b|computer|bilgisayar|masaustu|masaüstü/.test(name)) return 'laptop';

    // 2. DHCP Option 60/55 OS fingerprint from netbee-dhcpd
    var hint = String(dev.deviceHint || '').toLowerCase();
    if (hint === 'smartphone') return 'smartphone';
    if (hint === 'tablet') return 'tablet';
    if (hint === 'tv') return 'tv';
    if (hint === 'printer') return 'printer';
    if (hint === 'server') return 'server';
    if (hint === 'iot') return 'cpu';
    if (hint === 'laptop') return 'laptop';

    var vc = String(dev.vendorClass || '').toLowerCase();
    if (vc) {
      if (/android|huawei|oppo|xiaomi/.test(vc)) return 'smartphone';
      if (/xbox|playstation|nintendo/.test(vc)) return 'tv';
      if (/^msft/.test(vc)) return 'laptop';
      if (/espressif|lwip|tuya|shelly/.test(vc)) return 'cpu';
    }

    // 3. Locally-administered (randomized) Wi-Fi MAC without a desktop fingerprint
    if (isRandomizedMac(dev.mac)) return 'smartphone';

    // 4. Neutral fallback rather than mislabeling unknown devices as PCs
    return 'monitor-smartphone';
  }

  function reconcileDevicesWithSmart(devices) {
    if (!Array.isArray(devices) || !state.smartRunning) return;
    devices.forEach(function (d) {
      if (!d || d.kind === 'vpn' || !d.mac) return;
      var sd = state.smartMap[String(d.mac).toLowerCase()];
      if (!sd) return;
      var seenSec = typeof sd.last_seen_sec === 'number' ? sd.last_seen_sec : -1;
      // Only treat recent LAN-originated ingress traffic (<=30s) as live proof of presence
      // when the host is not already failed in ARP.
      if (seenSec >= 0 && seenSec <= 30 && d.arpState && d.arpState.indexOf('FAILED') === -1) {
        d.online = true;
        d.idle = false;
      }
    });
  }

  function getFilteredDevices() {
    var q = String(state.search || '').toLowerCase().trim();
    return (state.devices || []).filter(function (d) {
      if (state.filter === 'online' && !d.online) return false;
      if (state.filter === 'paused' && !(d.paused || d.hasSchedule)) return false;
      if (state.filter === 'static' && !d.staticLease) return false;
      if (state.filter === 'vpn' && d.kind !== 'vpn') return false;
      if (q) {
        var hay = (d.displayName + ' ' + d.hostname + ' ' + d.ip + ' ' + (d.ipv6 || '') + ' ' + d.mac + ' ' + d.iface).toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });
  }

  function renderKpis() {
    if (!state.$root) return;
    var all = state.devices || [];
    var onlineCount = all.filter(function (d) { return d.online; }).length;
    var pausedCount = all.filter(function (d) { return d.paused; }).length;
    var staticCount = all.filter(function (d) { return d.staticLease; }).length;

    state.$root.find('#q-dev-kpi-online').text(onlineCount);
    state.$root.find('#q-dev-kpi-total').text(all.length);
    state.$root.find('#q-dev-kpi-paused').text(pausedCount);
    state.$root.find('#q-dev-kpi-static').text(staticCount);
  }

  function renderTable() {
    if (!state.$root) return;
    renderKpis();
    var rows = getFilteredDevices();
    var $tbody = state.$root.find('#q-dev-tbody');

    if (!rows.length) {
      $tbody.html(
        '<tr><td colspan="8" style="text-align:center;padding:28px;color:var(--q-text-muted);">' +
        esc(state.devices.length ? tr('devices.empty_filtered', 'No devices match your current search or filter.') : tr('devices.empty_none', 'No LAN or VPN devices detected yet. Connected devices appear automatically as soon as they communicate.')) +
        '</td></tr>'
      );
      return;
    }

    var html = rows.map(function (d) {
      var iconName = pickDeviceIcon(d);
      var iconCls = d.paused ? 'is-paused' : (d.kind === 'vpn' ? 'is-vpn' : (d.online ? 'is-online' : ''));

      var statusBadge = '';
      if (d.paused) {
        statusBadge = d.hasSchedule
          ? '<span class="ui mini label q-status-danger"><span class="q-status-dot is-danger"></span>' + esc(tr('devices.status_bedtime', 'Bedtime Active')) + '</span>'
          : '<span class="ui mini label q-status-danger"><span class="q-status-dot is-danger"></span>' + esc(tr('common.paused', 'Paused')) + '</span>';
      } else if (d.hasSchedule && d.online) {
        statusBadge = '<span class="ui mini label q-status-warning"><span class="q-status-dot is-warning"></span>' + esc(tr('devices.status_scheduled', 'Scheduled')) + '</span>';
      } else if (d.online) {
        statusBadge = '<span class="ui mini label q-status-success"><span class="q-status-dot is-success"></span>' + esc(tr('common.online', 'Online')) + '</span>';
      } else if (d.idle) {
        statusBadge = '<span class="ui mini label"><span class="q-status-dot"></span>' + esc(tr('common.idle', 'Idle')) + '</span>';
      } else {
        statusBadge = '<span class="ui mini label"><span class="q-status-dot"></span>' + esc(tr('common.offline', 'Offline')) + '</span>';
      }

      var tags = [];
      if (d.hasSchedule && d.pauseRule && d.pauseRule.start_time && d.pauseRule.stop_time) {
        tags.push('<span class="ui mini label q-status-warning q-badge-square" title="' + esc(tr('devices.bedtime_tip', 'Recurring bedtime quiet hours')) + '">' + esc(tr('devices.bedtime_badge', 'Bedtime')) + ' ' + esc(d.pauseRule.start_time) + '–' + esc(d.pauseRule.stop_time) + '</span>');
      }
      if (d.kind === 'vpn') tags.push('<span class="ui mini label q-badge-square">WireGuard</span>');
      if (d.profile) {
        if (d.profile.parental_enabled) tags.push('<span class="ui mini label q-status-warning q-badge-square">' + esc(tr('devices.tag_parental', 'Parental')) + '</span>');
        if (d.profile.safe_search && d.profile.safe_search.enabled) tags.push('<span class="ui mini label q-status-info q-badge-square">SafeSearch</span>');
        if (d.profile.use_global_settings === false && !d.profile.filtering_enabled) tags.push('<span class="ui mini label q-badge-square">' + esc(tr('devices.tag_adblock_off', 'AdBlock Off')) + '</span>');
      }

      var ipBadge = d.staticLease
        ? '<span class="ui mini label q-status-info q-badge-square" title="' + esc(tr('devices.static_badge_tip', 'Pinned Static DHCP Reservation')) + '">' + esc(tr('common.static', 'Static')) + '</span>'
        : (d.dhcpLease ? '<span class="ui mini label q-badge-square">DHCP</span>' : '');

      var macKey = String(d.mac || '').toLowerCase();
      var sd = macKey ? state.smartMap[macKey] : null;
      var isLiveLan = d.kind !== 'vpn' && state.smartRunning;
      var totalBytes = sd ? ((sd.rx_bytes || 0) + (sd.tx_bytes || 0)) : ((d.bytesRx || 0) + (d.bytesTx || 0));
      // When eBPF flowd is active on LAN, never fall back to zombie conntrack counts once active_flows expires to 0.
      var flowCount = isLiveLan ? (sd ? (sd.active_flows || 0) : 0) : ((d.online || d.idle) ? (d.flows || 0) : 0);
      var seenSec = (sd && typeof sd.last_seen_sec === 'number') ? sd.last_seen_sec : -1;
      var isRecentlyActive = d.online && (!isLiveLan || seenSec < 0 || seenSec <= 30);
      var hasLiveRate = Boolean(isRecentlyActive && sd && ((sd.rx_bps || 0) >= 1000 || (sd.tx_bps || 0) >= 1000));
      if (!d.online && !d.idle) {
        flowCount = 0;
        hasLiveRate = false;
      }
      var tinChip = (flowCount > 0 && sd) ? fmtTinLabel(sd.dominant_tin) : '';
      var activityHtml;
      var flowText = tn('devices.activity_flows', flowCount, null, '{count} flow', '{count} flows');
      if (hasLiveRate) {
        activityHtml =
          '<div class="q-dev-activity-wrap">' +
          '  <span class="q-mono q-dev-activity-line">↓ ' + esc(fmtRateShort(sd.rx_bps)) + ' / ↑ ' + esc(fmtRateShort(sd.tx_bps)) + '</span>' +
          '  <span class="q-rule-desc q-mono q-dev-activity-sub">' + esc(flowText) + ' · ' + esc(fmtBytes(totalBytes)) + (tinChip ? (' ' + tinChip) : '') + '</span>' +
          '</div>';
      } else if (flowCount > 0) {
        activityHtml =
          '<div class="q-dev-activity-wrap">' +
          '  <span class="q-mono q-dev-activity-line">' + esc(flowText) + (tinChip ? (' ' + tinChip) : '') + '</span>' +
          '  <span class="q-rule-desc q-mono q-dev-activity-sub">' + esc(fmtBytes(totalBytes)) + '</span>' +
          '</div>';
      } else {
        activityHtml =
          '<div class="q-dev-activity-wrap">' +
          '  <span class="q-text-muted q-dev-activity-idle">' + esc(tr('devices.no_active_traffic', 'No active traffic')) + '</span>' +
          '</div>';
      }

      var curPolicy = (macKey && state.smartPolicies[macKey]) || (sd && sd.policy) || 'auto';
      var qosCellHtml = (macKey && d.kind !== 'vpn')
        ? '<select class="q-dev-qos-select' + (curPolicy !== 'auto' ? ' is-override' : '') + '" data-mac="' + esc(macKey) + '" data-name="' + esc(d.displayName || macKey) + '" aria-label="QoS profile for ' + esc(d.displayName || macKey) + '">' +
          '<option value="auto"' + (curPolicy === 'auto' ? ' selected' : '') + '>' + esc(tr('common.auto', 'Auto')) + '</option>' +
          '<option value="gaming"' + (curPolicy === 'gaming' ? ' selected' : '') + '>' + esc(tr('devices.qos_gaming', 'Gaming')) + '</option>' +
          '<option value="streaming"' + (curPolicy === 'streaming' ? ' selected' : '') + '>' + esc(tr('devices.qos_streaming', 'Streaming')) + '</option>' +
          '<option value="normal"' + (curPolicy === 'normal' ? ' selected' : '') + '>' + esc(tr('devices.qos_normal', 'Normal')) + '</option>' +
          '<option value="bulk"' + (curPolicy === 'bulk' ? ' selected' : '') + '>' + esc(tr('devices.qos_bulk', 'Bulk')) + '</option>' +
          '</select>'
        : '<span class="q-text-muted">—</span>';

      var pauseBtnCls = d.paused ? 'primary' : 'basic negative';
      var pauseBtnIcon = d.paused ? 'play' : 'pause';
      var pauseBtnLabel = d.paused ? tr('common.resume', 'Resume') : tr('common.pause', 'Pause');

      return (
        '<tr>' +
        '  <td>' +
        '    <div class="q-dev-cell">' +
        '      <span class="q-dev-icon ' + iconCls + '"><i data-lucide="' + esc(iconName) + '" class="q-icon q-icon-sm"></i></span>' +
        '      <div class="q-dev-meta">' +
        '        <div class="q-dev-name-row">' +
        '          <span class="q-dev-name">' + esc(d.displayName) + '</span>' +
        '          ' + (tags.length ? '<span class="q-dev-tags">' + tags.join('') + '</span>' : '') +
        '        </div>' +
        '        <span class="q-rule-desc q-mono">' + esc(d.iface) + (d.hostname && d.hostname !== d.displayName ? (' · ' + esc(d.hostname)) : '') + '</span>' +
        '      </div>' +
        '    </div>' +
        '  </td>' +
        '  <td>' + statusBadge + '</td>' +
        '  <td><span class="q-mono">' + esc(d.ip || '—') + '</span> ' + ipBadge + (d.ipv6 && d.ipv6 !== d.ip ? '<span class="q-rule-desc q-mono" style="word-break:break-all;">' + esc(d.ipv6) + ' <span class="ui mini label q-status-info q-badge-square">v6</span></span>' : '') + '</td>' +
        '  <td>' +
        (d.mac
          ? '<button type="button" class="ui mini button q-btn-ghost q-mono" style="padding:2px 6px;" data-q-copy="' + esc(d.mac) + '" data-q-copy-label="MAC address">' + esc(d.mac) + '</button>'
          : '<span class="q-text-muted q-mono">—</span>') +
        '  </td>' +
        '  <td>' + fmtConnectedAt(d.connectedAt, d.connectedSource).html + '</td>' +
        '  <td class="q-dev-activity-cell">' + activityHtml + '</td>' +
        '  <td>' + qosCellHtml + '</td>' +
        '  <td>' +
        '    <div class="q-row-actions">' +
        '      <button type="button" class="ui mini ' + pauseBtnCls + ' button q-dev-pause-btn" data-key="' + esc(d.key) + '" title="' + esc(d.paused ? tr('devices.resume_tip', 'Restore internet access') : tr('devices.pause_tip', 'Pause internet access immediately')) + '"><i data-lucide="' + pauseBtnIcon + '" class="q-icon q-icon-xs"></i><span>' + esc(pauseBtnLabel) + '</span></button>' +
        '      <button type="button" class="ui mini secondary button q-dev-manage-btn" data-key="' + esc(d.key) + '"><i data-lucide="sliders-horizontal" class="q-icon q-icon-xs"></i><span>' + esc(tr('common.manage', 'Manage')) + '</span></button>' +
        '    </div>' +
        '  </td>' +
        '</tr>'
      );
    }).join('');

    $tbody.html(html);
    if (Hive.icons) Hive.icons.render($tbody[0]);
  }

  function renderModalHtml() {
    return (
      '<div class="ui small modal" id="q-dev-modal" role="dialog" aria-labelledby="q-dev-modal-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-dev-modal-title"><i data-lucide="laptop" class="q-icon q-text-accent"></i><span id="q-dev-modal-heading">' + esc(tr('devices.modal_title', 'Manage Device')) + '</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="' + esc(tr('common.close', 'Close')) + '"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <div class="q-setup-info-box" id="q-dev-modal-summary" style="margin-bottom:16px;"></div>' +
      '    <form class="ui form" id="q-dev-form" novalidate>' +
      '      <div class="two fields">' +
      '        <div class="field">' +
      '          <label for="q-dev-name-inp">' + esc(tr('devices.modal_friendly_name', 'Friendly Device Name')) + '</label>' +
      '          <input id="q-dev-name-inp" type="text" placeholder="' + esc(tr('devices.modal_name_placeholder', 'Living Room TV / Kids iPad')) + '">' +
      '        </div>' +
      '        <div class="field">' +
      '          <label for="q-dev-ip-inp">' + esc(tr('devices.modal_static_ip', 'Static IPv4 Address')) + '</label>' +
      '          <input id="q-dev-ip-inp" type="text" class="q-mono" placeholder="192.168.10.120">' +
      '        </div>' +
      '      </div>' +
      '      <div class="field" id="q-dev-static-wrap">' +
      '        <div class="ui toggle checkbox" id="q-dev-static-chk">' +
      '          <input type="checkbox" id="q-dev-static">' +
      '          <label for="q-dev-static">' + esc(tr('devices.modal_pin_static', 'Pin this IPv4 address permanently (Static DHCP Lease)')) + '</label>' +
      '        </div>' +
      '      </div>' +
      '      <div class="q-setup-subpanel" style="margin-bottom:14px;">' +
      '        <div style="font-weight:600;color:var(--q-text);margin-bottom:10px;display:flex;align-items:center;gap:8px;"><i data-lucide="shield-check" class="q-icon q-icon-sm q-text-accent"></i><span>' + esc(tr('devices.modal_parental_title', 'Device Protection & Parental Controls')) + '</span></div>' +
      '        <div class="three fields" style="margin-bottom:0;">' +
      '          <div class="field"><div class="ui toggle checkbox" id="q-dev-adblock-chk"><input type="checkbox" id="q-dev-adblock" checked><label for="q-dev-adblock">' + esc(tr('devices.modal_adblock', 'Ad & Tracker Block')) + '</label></div></div>' +
      '          <div class="field"><div class="ui toggle checkbox" id="q-dev-parental-chk"><input type="checkbox" id="q-dev-parental"><label for="q-dev-parental">' + esc(tr('devices.modal_adult_filter', 'Adult Content Filter')) + '</label></div></div>' +
      '          <div class="field"><div class="ui toggle checkbox" id="q-dev-safesearch-chk"><input type="checkbox" id="q-dev-safesearch"><label for="q-dev-safesearch">' + esc(tr('devices.modal_safesearch', 'Enforce SafeSearch')) + '</label></div></div>' +
      '        </div>' +
      '      </div>' +
      '      <div class="q-setup-subpanel" style="margin-bottom:0;">' +
      '        <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;">' +
      '          <div class="ui toggle checkbox" id="q-dev-pause-chk"><input type="checkbox" id="q-dev-pause"><label for="q-dev-pause" style="font-weight:600;">' + esc(tr('devices.modal_pause_internet', 'Pause Internet Access for This Device')) + '</label></div>' +
      '        </div>' +
      '        <div class="q-collapse q-collapse-mt-md" id="q-dev-sched-wrap" aria-hidden="true" inert><div class="q-collapse-inner">' +
      '          <div class="ui toggle checkbox" id="q-dev-sched-chk"><input type="checkbox" id="q-dev-sched"><label for="q-dev-sched">' + esc(tr('devices.modal_bedtime_toggle', 'Limit pause to a recurring Bedtime / Quiet Hours window')) + '</label></div>' +
      '          <div class="q-collapse q-collapse-mt-sm q-collapse-mb-sm" id="q-dev-sched-times" aria-hidden="true" inert><div class="q-collapse-inner"><div class="two fields" style="margin-bottom:0;">' +
      '            <div class="field"><label for="q-dev-sched-start">' + esc(tr('devices.modal_pause_from', 'Pause From (24h HH:MM)')) + '</label><input id="q-dev-sched-start" type="time" class="q-mono" value="22:00"></div>' +
      '            <div class="field"><label for="q-dev-sched-stop">' + esc(tr('devices.modal_resume_at', 'Resume At (24h HH:MM)')) + '</label><input id="q-dev-sched-stop" type="time" class="q-mono" value="07:00"></div>' +
      '          </div></div></div>' +
      '          <div class="q-collapse" id="q-dev-sched-days-wrap" aria-hidden="true" inert><div class="q-collapse-inner"><div class="field" style="margin-bottom:0;">' +
      '            <label>' + esc(tr('devices.modal_active_days', 'Active Days')) + ' <span class="q-text-muted">' + esc(tr('devices.modal_active_days_hint', '(Leave all unchecked for every day)')) + '</span></label>' +
      '            <div style="display:flex;flex-wrap:wrap;gap:10px;margin-top:4px;">' +
      '              <div class="ui checkbox"><input type="checkbox" class="q-dev-day-chk" value="Monday"><label>' + esc(tr('common.day_mon', 'Mon')) + '</label></div>' +
      '              <div class="ui checkbox"><input type="checkbox" class="q-dev-day-chk" value="Tuesday"><label>' + esc(tr('common.day_tue', 'Tue')) + '</label></div>' +
      '              <div class="ui checkbox"><input type="checkbox" class="q-dev-day-chk" value="Wednesday"><label>' + esc(tr('common.day_wed', 'Wed')) + '</label></div>' +
      '              <div class="ui checkbox"><input type="checkbox" class="q-dev-day-chk" value="Thursday"><label>' + esc(tr('common.day_thu', 'Thu')) + '</label></div>' +
      '              <div class="ui checkbox"><input type="checkbox" class="q-dev-day-chk" value="Friday"><label>' + esc(tr('common.day_fri', 'Fri')) + '</label></div>' +
      '              <div class="ui checkbox"><input type="checkbox" class="q-dev-day-chk" value="Saturday"><label>' + esc(tr('common.day_sat', 'Sat')) + '</label></div>' +
      '              <div class="ui checkbox"><input type="checkbox" class="q-dev-day-chk" value="Sunday"><label>' + esc(tr('common.day_sun', 'Sun')) + '</label></div>' +
      '            </div>' +
      '          </div></div></div>' +
      '        </div></div>' +
      '      </div>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions" style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">' +
      '    <button type="button" class="ui mini secondary button" id="q-dev-wol-btn" hidden><i data-lucide="zap" class="q-icon q-icon-xs"></i><span>Wake-on-LAN</span></button>' +
      '    <div style="display:flex;gap:8px;margin-left:auto;">' +
      '      <button type="button" class="ui secondary cancel button">' + esc(tr('common.cancel', 'Cancel')) + '</button>' +
      '      <button type="button" class="ui primary button" id="q-dev-save-btn">' + esc(tr('devices.save_settings', 'Save Device Settings')) + '</button>' +
      '    </div>' +
      '  </div>' +
      '</div>'
    );
  }

  function openDeviceModal(key) {
    var d = (state.devices || []).find(function (x) { return x.key === key; });
    if (!d) return;
    state.editingDevice = d;

    $('#q-dev-modal-heading').text(tr('devices.modal_manage_name', { name: d.displayName }, 'Manage {name}'));
    var connSummary = fmtConnectedAt(d.connectedAt, d.connectedSource);
    $('#q-dev-modal-summary').html(
      '<span class="q-mono" style="font-size:12.5px;">IP: <strong>' + esc(d.ip || '—') + '</strong> · MAC: <strong>' + esc(d.mac || '—') + '</strong>' +
      (d.connectedAt ? (' · ' + esc(tr('devices.col_connected', 'Connected')) + ': <strong>' + esc(connSummary.plain) + '</strong>') : '') + '</span>' +
      '<span class="ui mini label q-mono">' + esc(d.iface) + '</span>'
    );
    $('#q-dev-name-inp').val(d.displayName || '');
    $('#q-dev-ip-inp').val(d.ip || '').prop('disabled', !d.mac || d.kind === 'vpn' || !d.staticLease);
    $('#q-dev-static-wrap').prop('hidden', !d.mac || d.kind === 'vpn');
    $('#q-dev-static-chk').checkbox(d.staticLease ? 'set checked' : 'set unchecked');

    var prof = d.profile;
    var stAb = (Hive.store && Hive.store.getState().adblock) || {};
    var useGlobal = !prof || prof.use_global_settings !== false;
    var adblockOn = useGlobal ? (stAb.enabled !== false) : (prof.filtering_enabled !== false);
    var parentalOn = useGlobal ? Boolean(stAb.parental) : Boolean(prof.parental_enabled);
    var safeSearchOn = useGlobal ? Boolean(stAb.safeSearch && stAb.safeSearch.enabled) : Boolean(prof.safe_search && prof.safe_search.enabled);

    $('#q-dev-adblock-chk').checkbox(adblockOn ? 'set checked' : 'set unchecked');
    $('#q-dev-parental-chk').checkbox(parentalOn ? 'set checked' : 'set unchecked');
    $('#q-dev-safesearch-chk').checkbox(safeSearchOn ? 'set checked' : 'set unchecked');

    var hasPauseRule = Boolean(d.paused || d.hasSchedule || d.pauseRule);
    $('#q-dev-pause-chk').checkbox(hasPauseRule ? 'set checked' : 'set unchecked');
    Hive.ui.setCollapse('#q-dev-sched-wrap', hasPauseRule, true);
    var hasSched = Boolean(d.pauseRule && d.pauseRule.start_time && d.pauseRule.stop_time);
    $('#q-dev-sched-chk').checkbox(hasSched ? 'set checked' : 'set unchecked');
    Hive.ui.setCollapse('#q-dev-sched-times', hasSched, true);
    Hive.ui.setCollapse('#q-dev-sched-days-wrap', hasSched, true);
    $('#q-dev-sched-start').val((d.pauseRule && d.pauseRule.start_time) || '22:00');
    $('#q-dev-sched-stop').val((d.pauseRule && d.pauseRule.stop_time) || '07:00');
    var savedDays = (d.pauseRule && Array.isArray(d.pauseRule.weekdays)) ? d.pauseRule.weekdays : [];
    $('#q-dev-sched-days-wrap .q-dev-day-chk').each(function () {
      var checked = savedDays.indexOf($(this).val()) !== -1;
      $(this).closest('.ui.checkbox').checkbox(checked ? 'set checked' : 'set unchecked');
    });
    $('#q-dev-wol-btn').prop('hidden', !d.mac || d.kind === 'vpn');

    Hive.ui.openModal('#q-dev-modal');
    if (Hive.icons) Hive.icons.render($('#q-dev-modal')[0]);
  }

  function saveDeviceModal() {
    var d = state.editingDevice;
    if (!d) return;
    var name = $.trim($('#q-dev-name-inp').val()) || d.displayName || 'LAN Device';
    var wantStatic = $('#q-dev-static').is(':checked');
    var ip = wantStatic ? ($.trim($('#q-dev-ip-inp').val()) || d.ip) : d.ip;
    var adblockOn = $('#q-dev-adblock').is(':checked');
    var parentalOn = $('#q-dev-parental').is(':checked');
    var safeSearchOn = $('#q-dev-safesearch').is(':checked');
    var wantPaused = $('#q-dev-pause').is(':checked');
    var wantSched = wantPaused && $('#q-dev-sched').is(':checked');
    var startTime = wantSched ? $.trim($('#q-dev-sched-start').val()) : '';
    var stopTime = wantSched ? $.trim($('#q-dev-sched-stop').val()) : '';

    if (wantStatic && d.mac && !Hive.validators.isIPv4(ip)) {
      Hive.ui.notify({ title: tr('devices.invalid_static_ip_title', 'Invalid Static IP'), message: tr('devices.invalid_static_ip_msg', 'Enter a valid IPv4 address for the static DHCP lease.'), type: 'error' });
      return;
    }

    if (wantSched) {
      if (!startTime || !stopTime) {
        Hive.ui.notify({ title: tr('devices.invalid_bedtime_title', 'Invalid Bedtime Schedule'), message: tr('devices.invalid_bedtime_missing_msg', 'Select both a start time and a stop time for quiet hours.'), type: 'warning' });
        return;
      }
      if (startTime === stopTime) {
        Hive.ui.notify({ title: tr('devices.invalid_bedtime_title', 'Invalid Bedtime Schedule'), message: tr('devices.invalid_bedtime_same_msg', 'Start time and stop time cannot be identical (leave schedule unchecked for a 24/7 pause).'), type: 'warning' });
        return;
      }
    }

    var $btn = $('#q-dev-save-btn').addClass('loading disabled');
    var ops = [];

    // 1. Static DHCP lease pin / unpin (use atomic PUT when updating an existing lease)
    if (d.mac && d.kind !== 'vpn') {
      var cleanHost = name.replace(/[^a-zA-Z0-9-]/g, '-').replace(/^-+|-+$/g, '').slice(0, 32) || 'device';
      var prevCleanHost = String(d.hostname || '').replace(/[^a-zA-Z0-9-]/g, '-').replace(/^-+|-+$/g, '').slice(0, 32);
      if (wantStatic && (!d.staticLease || ip !== d.ip || cleanHost !== prevCleanHost)) {
        ops.push(function () {
          if (d.staticLease && typeof Hive.services.devices.updateStaticIp === 'function') {
            return Hive.services.devices.updateStaticIp(d.mac, ip, cleanHost);
          }
          return Hive.services.devices.pinStaticIp(d.mac, ip, cleanHost);
        });
      } else if (!wantStatic && d.staticLease) {
        ops.push(function () {
          return Hive.services.devices.unpinStaticIp(d.mac, d.ip, d.hostname || name);
        });
      }
    }

    // 2. Friendly name & per-device DNS protection profile (only save when changed; preserve all extra fields)
    var existing = d.profile;
    var stAbCur = (Hive.store && Hive.store.getState().adblock) || {};
    var globalAdblock = stAbCur.enabled !== false;
    var globalParental = Boolean(stAbCur.parental);
    var globalSafeSearch = Boolean(stAbCur.safeSearch && stAbCur.safeSearch.enabled);
    var prevUseGlobal = !existing || existing.use_global_settings !== false;
    var prevAdblockOn = prevUseGlobal ? globalAdblock : (existing.filtering_enabled !== false);
    var prevParentalOn = prevUseGlobal ? globalParental : Boolean(existing.parental_enabled);
    var prevSafeSearchOn = prevUseGlobal ? globalSafeSearch : Boolean(existing.safesearch_enabled || (existing.safe_search && existing.safe_search.enabled));
    var profileFieldsChanged =
      name !== d.displayName ||
      adblockOn !== prevAdblockOn ||
      parentalOn !== prevParentalOn ||
      safeSearchOn !== prevSafeSearchOn;
    var needProfile = profileFieldsChanged && (Boolean(existing) || name !== d.displayName || adblockOn !== globalAdblock || parentalOn !== globalParental || safeSearchOn !== globalSafeSearch);
    if (needProfile) {
      ops.push(function () {
        var ids = existing && Array.isArray(existing.ids) ? existing.ids.slice() : [];
        var macLow = d.mac ? d.mac.toLowerCase() : '';
        if (macLow && ids.indexOf(macLow) === -1) ids.push(macLow);
        if ((!macLow || wantStatic) && ip && ids.indexOf(ip) === -1) ids.push(ip);
        var customPolicy = (adblockOn !== globalAdblock) || (parentalOn !== globalParental) || (safeSearchOn !== globalSafeSearch);
        var safeSearchObj = (existing && existing.safe_search && typeof existing.safe_search === 'object')
          ? Object.assign({}, existing.safe_search, { enabled: safeSearchOn })
          : undefined;
        return Hive.services.devices.saveDeviceProfile(existing ? existing.name : '', {
          name: name,
          ids: ids,
          useGlobalSettings: !customPolicy,
          filteringEnabled: adblockOn,
          safebrowsingEnabled: existing ? Boolean(existing.safebrowsing_enabled) : true,
          parentalEnabled: parentalOn,
          safesearchEnabled: safeSearchOn,
          safeSearch: safeSearchObj,
          useGlobalBlockedServices: existing ? existing.use_global_blocked_services !== false : true,
          blockedServices: existing && Array.isArray(existing.blocked_services) ? existing.blocked_services.slice() : [],
          blockedServicesSchedule: existing && existing.blocked_services_schedule ? existing.blocked_services_schedule : undefined,
          upstreams: existing && Array.isArray(existing.upstreams) ? existing.upstreams.slice() : [],
          tags: existing && Array.isArray(existing.tags) ? existing.tags.slice() : [],
          ignoreQueryLog: existing ? Boolean(existing.ignore_querylog) : false,
          ignoreStatistics: existing ? Boolean(existing.ignore_statistics) : false,
          upstreamsCacheEnabled: existing ? Boolean(existing.upstreams_cache_enabled) : false,
          upstreamsCacheSize: existing ? Number(existing.upstreams_cache_size || 0) : 0
        });
      });
    }

    // 3. Internet Pause / Bedtime Schedule
    var prevPauseRuleExists = Boolean(d.paused || d.hasSchedule || d.pauseRule);
    var prevStart = (d.pauseRule && d.pauseRule.start_time) || '';
    var prevStop = (d.pauseRule && d.pauseRule.stop_time) || '';
    var prevWeekdays = (d.pauseRule && Array.isArray(d.pauseRule.weekdays)) ? d.pauseRule.weekdays : [];
    var selectedWeekdays = [];
    if (wantSched) {
      $('#q-dev-sched-days-wrap .q-dev-day-chk:checked').each(function () {
        selectedWeekdays.push($(this).val());
      });
    }
    var daysChanged = JSON.stringify(selectedWeekdays) !== JSON.stringify(prevWeekdays);
    if (wantPaused !== prevPauseRuleExists || startTime !== prevStart || stopTime !== prevStop || daysChanged) {
      ops.push(function () {
        return Hive.services.devices.setPause({
          mac: d.mac || '',
          ip: ip || d.ip || '',
          name: name,
          paused: wantPaused,
          start_time: startTime,
          stop_time: stopTime,
          weekdays: wantSched ? selectedWeekdays : []
        });
      });
    }

    var chain = Promise.resolve();
    ops.forEach(function (fn) { chain = chain.then(fn); });

    chain
      .then(function () {
        $('#q-dev-modal').modal('hide');
        Hive.ui.notify({
          title: tr('devices.updated_title', 'Device Updated'),
          message: tr('devices.updated_msg', { name: name }, '{name} settings applied immediately.'),
          type: 'success'
        });
        loadAndRender();
      })
      .catch(function (err) {
        Hive.ui.notify({ title: tr('devices.update_failed_title', 'Update Failed'), message: (err && err.message) || tr('devices.update_failed_msg', 'Could not update device.'), type: 'error' });
      })
      .finally(function () {
        $btn.removeClass('loading disabled');
      });
  }

  function loadAndRender() {
    if (state.loadingOverview) return;
    state.loadingOverview = true;
    var token = state.mountToken;
    Promise.all([
      Hive.services.devices.getOverview(),
      (Hive.services.sqm && Hive.services.sqm.getSmart ? Hive.services.sqm.getSmart().catch(function () { return null; }) : Promise.resolve(null))
    ]).then(function (arr) {
      if (!state.$root || token !== state.mountToken) return;
      var data = arr[0];
      applySmartSnapshot(arr[1]);
      state.devices = (data && data.devices) || [];
      reconcileDevicesWithSmart(state.devices);
      state.lanIf = (data && data.lanIf) || 'eth0';
      renderTable();
    }).catch(function (err) {
      if (!state.$root || token !== state.mountToken) return;
      Hive.ui.notify({ title: tr('devices.refresh_failed_title', 'Devices Refresh Failed'), message: (err && err.message) || tr('devices.refresh_failed_msg', 'Could not refresh connected devices.'), type: 'error' });
    }).finally(function () {
      state.loadingOverview = false;
    });
  }

  function mount($container) {
    state.mountToken += 1;
    var token = state.mountToken;
    state.$root = $container;
    state.filter = 'all';
    state.search = '';
    cleanupModals();

    Promise.all([
      Hive.services.devices.getOverview(),
      (Hive.services.sqm && Hive.services.sqm.getSmart ? Hive.services.sqm.getSmart().catch(function () { return null; }) : Promise.resolve(null))
    ]).then(function (arr) {
      if (!state.$root || token !== state.mountToken) return;
      var data = arr[0];
      applySmartSnapshot(arr[1]);
      state.devices = (data && data.devices) || [];
      reconcileDevicesWithSmart(state.devices);
      state.lanIf = (data && data.lanIf) || 'eth0';

      var html =
        '<div class="q-page-header">' +
        '  <div>' +
        '    <h1 class="q-page-title">' + esc(tr('devices.page_title', 'Connected Devices')) + '</h1>' +
        '    <p class="q-page-subtitle">' + esc(tr('devices.page_subtitle', 'See every device on your home network in one place — pause internet access, schedule bedtime, pin static IPs, or toggle parental controls.')) + '</p>' +
        '  </div>' +
        '  <div class="q-page-actions">' +
        '    <button type="button" class="ui secondary small button" id="q-dev-refresh-btn"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>' + esc(tr('common.refresh', 'Refresh')) + '</span></button>' +
        '  </div>' +
        '</div>' +

        '<div class="q-kpi-grid" style="margin-bottom:var(--q-space-4);">' +
        '  <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('devices.kpi_online', 'Online Now')) + '</span><span class="q-kpi-icon"><i data-lucide="monitor-smartphone" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value q-text-success" id="q-dev-kpi-online">0</div><div class="q-kpi-sub">' + esc(tr('devices.kpi_online_sub', 'Active LAN & VPN hosts')) + '</div></div>' +
        '  <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('devices.kpi_known', 'Known Devices')) + '</span><span class="q-kpi-icon"><i data-lucide="laptop" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-dev-kpi-total">0</div><div class="q-kpi-sub">' + esc(tr('devices.kpi_known_sub', 'DHCP, ARP, Static & Peers')) + '</div></div>' +
        '  <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('devices.kpi_paused', 'Internet Paused')) + '</span><span class="q-kpi-icon"><i data-lucide="pause-circle" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value q-text-danger" id="q-dev-kpi-paused">0</div><div class="q-kpi-sub">' + esc(tr('devices.kpi_paused_sub', 'Blocked or bedtime scheduled')) + '</div></div>' +
        '  <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('devices.kpi_static', 'Static IPs')) + '</span><span class="q-kpi-icon"><i data-lucide="pin" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-dev-kpi-static">0</div><div class="q-kpi-sub">' + esc(tr('devices.kpi_static_sub', 'Pinned MAC reservations')) + '</div></div>' +
        '</div>' +

        '<div class="q-card">' +
        '  <div class="q-toolbar">' +
        '    <div class="q-toolbar-left">' +
        '      <div class="ui input q-input-icon"><i data-lucide="search" class="q-icon"></i><input type="search" id="q-dev-search" aria-label="' + esc(tr('devices.search_aria', 'Search connected devices')) + '" placeholder="' + esc(tr('devices.search_placeholder', 'Search name, IP, or MAC...')) + '"></div>' +
        '      <div class="q-dev-filter-pills">' +
        '        <button type="button" class="q-dev-pill is-active" data-dev-filter="all">' + esc(tr('common.all', 'All')) + '</button>' +
        '        <button type="button" class="q-dev-pill" data-dev-filter="online">' + esc(tr('common.online', 'Online')) + '</button>' +
        '        <button type="button" class="q-dev-pill" data-dev-filter="paused">' + esc(tr('common.paused', 'Paused')) + '</button>' +
        '        <button type="button" class="q-dev-pill" data-dev-filter="static">' + esc(tr('devices.filter_static', 'Static IP')) + '</button>' +
        '        <button type="button" class="q-dev-pill" data-dev-filter="vpn">WireGuard</button>' +
        '      </div>' +
        '    </div>' +
        '  </div>' +
        '  <div class="q-table-wrap">' +
        '    <table class="ui selectable striped table">' +
        '      <thead><tr><th>' + esc(tr('devices.col_device', 'Device')) + '</th><th style="width:112px;">' + esc(tr('common.status', 'Status')) + '</th><th style="width:168px;">' + esc(tr('devices.col_ip', 'IP Address')) + '</th><th style="width:144px;">' + esc(tr('devices.col_mac', 'MAC Address')) + '</th><th style="width:114px;">' + esc(tr('devices.col_connected', 'Connected')) + '</th><th class="q-dev-activity-col">' + esc(tr('devices.col_activity', 'Live Activity')) + '</th><th style="width:112px;">QoS</th><th style="width:180px;">' + esc(tr('common.actions', 'Actions')) + '</th></tr></thead>' +
        '      <tbody id="q-dev-tbody"></tbody>' +
        '    </table>' +
        '  </div>' +
        '</div>' +
        renderModalHtml();

      $container.html(html);
      if (Hive.icons) Hive.icons.render($container[0]);
      if (Hive.ui) Hive.ui.init($container);
      renderTable();

      // Skip background table refreshes while the device editor modal is open
      // so unsaved schedule or static-IP form edits are not disrupted.
      state.refreshTimer = window.setInterval(function () {
        if (document.hidden || !state.$root || token !== state.mountToken) return;
        if ($('#q-dev-modal').hasClass('active')) return;
        loadAndRender();
      }, 15000);
    }).catch(function (err) {
      if (!state.$root || token !== state.mountToken) return;
      state.$root.html(
        '<div class="ui negative message"><div class="header">' + esc(tr('devices.load_error_title', 'Unable to Load Connected Devices')) + '</div><p>' +
        esc((err && err.message) || tr('devices.load_error_msg', 'Failed to retrieve LAN/VPN device telemetry.')) +
        '</p></div>'
      );
    });

    $container.on('click.qDevices', '#q-dev-refresh-btn', loadAndRender);
    $container.on('input.qDevices', '#q-dev-search', function () {
      state.search = $(this).val() || '';
      renderTable();
    });
    $container.on('click.qDevices', '.q-dev-pill', function () {
      state.filter = $(this).attr('data-dev-filter') || 'all';
      $container.find('.q-dev-pill').removeClass('is-active');
      $(this).addClass('is-active');
      renderTable();
    });

    $container.on('click.qDevices', '.q-dev-pause-btn', function () {
      var $btn = $(this);
      if ($btn.hasClass('loading')) return;
      var key = $btn.attr('data-key');
      var d = (state.devices || []).find(function (x) { return x.key === key; });
      if (!d) return;
      var nextPaused = !d.paused;

      function executeToggle() {
        $btn.addClass('loading disabled');
        Hive.services.devices
          .setPause({
            mac: d.mac || '',
            ip: d.ip || '',
            name: d.displayName || d.ip || d.mac,
            paused: nextPaused
          })
          .then(function () {
            Hive.ui.notify({
              title: nextPaused ? tr('devices.paused_title', 'Internet Paused') : tr('devices.resumed_title', 'Internet Resumed'),
              message: nextPaused
                ? tr('devices.paused_msg', { name: d.displayName }, '{name} is now blocked from the internet.')
                : tr('devices.resumed_msg', { name: d.displayName }, '{name} can access the internet again.'),
              type: nextPaused ? 'warning' : 'success'
            });
            loadAndRender();
          })
          .catch(function (err) {
            Hive.ui.notify({ title: tr('common.action_failed', 'Action Failed'), message: (err && err.message) || tr('devices.pause_toggle_failed', 'Could not toggle device pause.'), type: 'error' });
          })
          .finally(function () {
            if (state.$root) $btn.removeClass('loading disabled');
          });
      }

      if (!nextPaused && d.hasSchedule) {
        Hive.ui.confirm({
          title: tr('devices.remove_schedule_title', 'Remove Bedtime Schedule?'),
          message: tr('devices.remove_schedule_msg', { name: d.displayName, start: d.pauseRule.start_time || '', stop: d.pauseRule.stop_time || '' }, 'Resuming {name} will remove its recurring bedtime pause schedule ({start} – {stop}). Continue?'),
          confirmText: tr('devices.remove_schedule_confirm', 'Resume & Remove Schedule'),
          danger: false,
          onConfirm: executeToggle
        });
        return;
      }
      if (nextPaused && d.hasSchedule) {
        Hive.ui.confirm({
          title: tr('devices.replace_schedule_title', 'Replace Bedtime Schedule with Permanent Pause?'),
          message: tr('devices.replace_schedule_msg', { name: d.displayName, start: d.pauseRule.start_time || '', stop: d.pauseRule.stop_time || '' }, '{name} already has a recurring bedtime schedule ({start} – {stop}). Pausing now will replace that schedule with an immediate 24/7 pause.'),
          confirmText: tr('devices.replace_schedule_confirm', 'Pause Now & Replace Schedule'),
          danger: true,
          onConfirm: executeToggle
        });
        return;
      }
      executeToggle();
    });

    $container.on('click.qDevices', '.q-dev-manage-btn', function () {
      openDeviceModal($(this).attr('data-key'));
    });

    $container.on('change.qDevices', '.q-dev-qos-select', function () {
      var $sel = $(this);
      var mac = String($sel.attr('data-mac') || '').toLowerCase();
      var name = String($sel.attr('data-name') || mac);
      var policy = String($sel.val() || 'auto');
      if (!mac) return;
      $sel.prop('disabled', true);
      Hive.services.sqm.setDevicePolicy(mac, policy).then(function () {
        if (policy === 'auto') delete state.smartPolicies[mac];
        else state.smartPolicies[mac] = policy;
        $sel.toggleClass('is-override', policy !== 'auto');
        var policyLabel = policy === 'gaming'
          ? tr('devices.qos_gaming', 'Gaming')
          : (policy === 'streaming'
            ? tr('devices.qos_streaming', 'Streaming')
            : (policy === 'normal'
              ? tr('devices.qos_normal', 'Normal')
              : (policy === 'bulk'
                ? tr('devices.qos_bulk', 'Bulk')
                : tr('devices.qos_auto', 'Auto'))));
        Hive.ui.notify({
          title: tr('devices.qos_updated_title', 'QoS Profile Updated'),
          message: tr('devices.qos_updated_msg', { name: name, policy: policyLabel }, '{name} priority set to {policy}.'),
          type: 'success'
        });
      }).catch(function (err) {
        Hive.ui.notify({ title: tr('devices.qos_failed_title', 'QoS Update Failed'), message: (err && err.message) || tr('devices.qos_failed_msg', 'Could not update device QoS profile.'), type: 'error' });
        loadAndRender();
      }).finally(function () {
        $sel.prop('disabled', false);
      });
    });

    $(document).on('change.qDevicesModal', '#q-dev-static', function () {
      var d = state.editingDevice;
      if (!d) return;
      var enable = Boolean(this.checked && d.mac && d.kind !== 'vpn');
      $('#q-dev-ip-inp').prop('disabled', !enable);
      if (!enable) $('#q-dev-ip-inp').val(d.ip || '');
    });
    $(document).on('change.qDevicesModal', '#q-dev-pause', function () {
      Hive.ui.setCollapse('#q-dev-sched-wrap', this.checked);
    });
    $(document).on('change.qDevicesModal', '#q-dev-sched', function () {
      Hive.ui.setCollapse('#q-dev-sched-times', this.checked);
      Hive.ui.setCollapse('#q-dev-sched-days-wrap', this.checked);
    });
    $(document).on('click.qDevicesModal', '#q-dev-wol-btn', function () {
      var d = state.editingDevice;
      if (!d || !d.mac) return;
      var $btn = $(this).addClass('loading disabled');
      Hive.services.devices.wakeOnLan(d.mac, state.lanIf)
        .then(function () {
          Hive.ui.notify({ title: tr('devices.wol_sent_title', 'Magic Packet Sent'), message: tr('devices.wol_sent_msg', { mac: d.mac }, 'Wake-on-LAN packet broadcast to {mac}.'), type: 'success' });
        })
        .catch(function (err) {
          Hive.ui.notify({ title: tr('devices.wol_failed_title', 'WoL Failed'), message: (err && err.message) || tr('devices.wol_failed_msg', 'Could not send Wake-on-LAN.'), type: 'error' });
        })
        .finally(function () {
          $btn.removeClass('loading disabled');
        });
    });
    $(document).on('click.qDevicesModal', '#q-dev-save-btn', saveDeviceModal);
    $(document).on('submit.qDevicesModal', '#q-dev-form', function (e) {
      e.preventDefault();
      saveDeviceModal();
    });

    state.stateListener = function (e) {
      var reason = e && e.detail ? e.detail.reason : '';
      if (Hive.store && Hive.store.isRuntimeOnlyReason(reason)) return;
      if ($('#q-dev-modal').hasClass('active')) return;
      loadAndRender();
    };
    window.addEventListener('hive:statechange', state.stateListener);
  }

  function unmount() {
    state.mountToken += 1;
    if (state.stateListener) {
      window.removeEventListener('hive:statechange', state.stateListener);
      state.stateListener = null;
    }
    if (state.refreshTimer) {
      window.clearInterval(state.refreshTimer);
      state.refreshTimer = null;
    }
    $(document).off('.qDevicesModal');
    cleanupModals();
    if (state.$root) {
      state.$root.off('.qDevices');
      state.$root = null;
    }
  }

  Hive.router.register('/overview/devices', {
    title: 'Connected Devices',
    group: 'Overview',
    mount: mount,
    unmount: unmount
  });
})(window, window.jQuery);

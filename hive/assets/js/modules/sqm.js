/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2027 Y.A.C. (yalcer)
   Project: NetBeeRF (https://github.com/yalcer/NetBee)

   Hive — SQM CAKE QoS (#/network/sqm)
   NetBeeRF Anti-Bufferbloat CAKE Shaping (/etc/netbee/sqm.conf + ifb0).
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
    sqm: null,
    smart: null,
    firewallConfig: null,
    interfaces: [],
    advancedOpen: false,
    statusOpen: false,
    smartTimer: null,
    smartInitialized: false,
    stateListener: null
  };

  function fmtBytesCompact(b) {
    var n = Number(b || 0);
    if (!Number.isFinite(n) || n <= 0) return '0 B';
    if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB';
    if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
    if (n >= 1024) return (n / 1024).toFixed(0) + ' KB';
    return Math.round(n) + ' B';
  }

  function updateSmartPanel(smart, syncInputs) {
    if (!state.$root) return;
    var esc = Hive.format.escapeHtml;
    state.smart = smart || null;
    var $badge = state.$root.find('#q-sqm-smart-badge');
    var $meta = state.$root.find('#q-sqm-smart-meta');
    if (!smart || !smart.running) {
      $badge.attr('class', 'ui mini label').html('<span class="q-status-dot"></span>' + esc(tr('sqm.smart_offline', 'Engine Offline')));
      $meta.text(tr('sqm.smart_offline_meta', 'netbee-flowd is not running'));
    } else if (smart.ebpf_attached && smart.dscp_active) {
      $badge.attr('class', 'ui mini label q-status-success').html('<span class="q-status-dot is-success"></span>' + esc(tr('sqm.smart_active', 'eBPF Active · DSCP On')));
      var activeFlows = Array.isArray(smart.flows) ? smart.flows : [];
      var voiceFlowCount = activeFlows.filter(function (f) { return f && f.tin === 'voice'; }).length;
      var devCount = smart.devices ? smart.devices.length : 0;
      var ifaceName = smart.iface || 'eth0';
      $meta.text(
        voiceFlowCount > 0
          ? tr('sqm.smart_meta_with_voice', { voice: voiceFlowCount, devices: devCount, flows: activeFlows.length, iface: ifaceName }, '{voice} Voice/Game · {devices} devices · {flows} flows on {iface}')
          : tr('sqm.smart_meta', { devices: devCount, flows: activeFlows.length, iface: ifaceName }, '{devices} devices · {flows} flows on {iface}')
      );
    } else if (smart.ebpf_attached) {
      $badge.attr('class', 'ui mini label q-status-info').html('<span class="q-status-dot is-info"></span>' + esc(tr('sqm.smart_monitor_only', 'eBPF Monitor-Only (SQM Off)')));
      $meta.text(tr('sqm.smart_monitor_meta', { iface: smart.iface || 'eth0' }, 'Passive per-device telemetry on {iface} · Enable SQM CAKE to activate DSCP'));
    } else {
      $badge.attr('class', 'ui mini label q-status-warning').html('<span class="q-status-dot is-warning"></span>' + esc(tr('sqm.smart_no_tc', 'No TC Hook')));
      $meta.text(tr('sqm.smart_no_tc_meta', 'Daemon online without TC eBPF attachment'));
    }

    var cfg = (smart && smart.config) || {};
    if (syncInputs || !state.smartInitialized) {
      $('#q-sqm-auto-dscp-chk').checkbox(cfg.auto_dscp !== false ? 'set checked' : 'set unchecked');
      if (cfg.bulk_threshold_mb) {
        $('#q-sqm-bulk-mb').val(cfg.bulk_threshold_mb);
      }
      state.smartInitialized = true;
    }

    var tins = (smart && smart.tins) || {};
    var v = Number(tins.voice_bytes || 0);
    var vi = Number(tins.video_bytes || 0);
    var be = Number(tins.best_effort_bytes || 0);
    var bk = Number(tins.bulk_bytes || 0);
    var total = v + vi + be + bk;
    var fmtPct = function (x) {
      if (total <= 0 || x <= 0) return '0%';
      var raw = (x / total) * 100;
      if (raw < 0.1) return '<0.1%';
      if (raw < 1) return raw.toFixed(1) + '%';
      return Math.round(raw) + '%';
    };
    // Keep non-zero low-bandwidth tins (e.g. gaming Voice/EF alongside large downloads) visibly represented on the bar
    var rawW = [v, vi, be, bk].map(function (x) {
      if (total <= 0 || x <= 0) return 0;
      return Math.max(1.5, (x / total) * 100);
    });
    var sumW = rawW[0] + rawW[1] + rawW[2] + rawW[3];
    var barW = sumW > 0 ? rawW.map(function (w) { return Number(((w / sumW) * 100).toFixed(2)); }) : [0, 0, 0, 0];

    state.$root.find('#q-sqm-tin-voice').css('width', barW[0] + '%');
    state.$root.find('#q-sqm-tin-video').css('width', barW[1] + '%');
    state.$root.find('#q-sqm-tin-be').css('width', barW[2] + '%');
    state.$root.find('#q-sqm-tin-bulk').css('width', barW[3] + '%');

    state.$root.find('#q-sqm-leg-voice').text(fmtPct(v) + ' · ' + fmtBytesCompact(v));
    state.$root.find('#q-sqm-leg-video').text(fmtPct(vi) + ' · ' + fmtBytesCompact(vi));
    state.$root.find('#q-sqm-leg-be').text(fmtPct(be) + ' · ' + fmtBytesCompact(be));
    state.$root.find('#q-sqm-leg-bulk').text(fmtPct(bk) + ' · ' + fmtBytesCompact(bk));
  }

  function refreshSmartTelemetry(syncInputs) {
    var token = state.mountToken;
    if (!Hive.services || !Hive.services.sqm || !Hive.services.sqm.getSmart) return;
    Hive.services.sqm.getSmart().then(function (smart) {
      if (!state.$root || token !== state.mountToken) return;
      updateSmartPanel(smart, Boolean(syncInputs));
    }).catch(function () {
      if (!state.$root || token !== state.mountToken) return;
      updateSmartPanel(null, false);
    });
  }

  function formatKbpsHint(kbps) {
    var n = Number(kbps);
    if (!Number.isFinite(n) || n <= 0) return tr('sqm.invalid_rate', 'Invalid rate');
    return Hive.format.number(Math.round(n)) + ' kbit/s';
  }

  function kbpsToMbpsInput(kbps) {
    var n = Number(kbps);
    if (!Number.isFinite(n) || n <= 0) return '';
    return String(Number((n / 1000).toFixed(2)));
  }

  function readDraftFromForm() {
    if (!state.$root) return state.sqm;
    var downMbps = Number($.trim($('#q-sqm-down').val()) || 0);
    var upMbps = Number($.trim($('#q-sqm-up').val()) || 0);
    return {
      enabled: $('#q-sqm-enabled').is(':checked'),
      iface: $('#q-sqm-iface').val() || (state.sqm ? state.sqm.iface : 'eth1'),
      downloadKbps: Number.isFinite(downMbps) ? Math.round(downMbps * 1000) : 0,
      uploadKbps: Number.isFinite(upMbps) ? Math.round(upMbps * 1000) : 0,
      overheadBytes: Number($.trim($('#q-sqm-overhead').val()) || 0),
      diffserv: $('#q-sqm-diffserv').val() || 'diffserv4',
      isolation: $('#q-sqm-isolation').val() || 'dual_host',
      ackFilter: $('#q-sqm-ack').is(':checked'),
      ingressEcn: true,
      washDscp: $('#q-sqm-wash').is(':checked'),
      mpu: Number($.trim($('#q-sqm-mpu').val()) || 0),
      rttMs: Number($.trim($('#q-sqm-rtt').val()) || 50)
    };
  }

  function cakeIsolationFlags(iso) {
    if (iso === 'triple_isolate') return { eg: 'triple-isolate', ig: 'triple-isolate', label: 'triple-isolate' };
    if (iso === 'hosts') return { eg: 'srchost', ig: 'dsthost', label: 'srchost / dsthost' };
    if (iso === 'flows') return { eg: 'flows', ig: 'flows', label: tr('sqm.iso_per_flow', 'per-flow') };
    return { eg: 'dual-srchost', ig: 'dual-dsthost', label: 'dual-srchost / dsthost' };
  }

  function updateLivePreviewAndKpis(cfg) {
    if (!state.$root || !cfg) return;
    var fmt = Hive.format;
    var esc = fmt.escapeHtml;
    var iso = cakeIsolationFlags(cfg.isolation || 'dual_host');
    var diffserv = cfg.diffserv || 'diffserv4';
    var mpuArg = cfg.mpu > 0 ? (' mpu ' + cfg.mpu) : '';
    var rttVal = cfg.rttMs > 0 ? cfg.rttMs : 50;
    var rttArg = rttVal !== 100 ? (' rtt ' + rttVal + 'ms') : '';
    var ackArg = cfg.ackFilter ? ' ack-filter' : ' no-ack-filter';
    var washArg = cfg.washDscp !== false ? ' wash' : ' nowash';

    state.$root.find('#q-sqm-down-hint').text(formatKbpsHint(cfg.downloadKbps));
    state.$root.find('#q-sqm-up-hint').text(formatKbpsHint(cfg.uploadKbps));

    state.$root.find('#q-sqm-kpi-state').html(cfg.enabled ? '<span class="q-text-success">' + esc(tr('common.active', 'Active')) + '</span>' : '<span class="q-text-muted">' + esc(tr('common.disabled', 'Disabled')) + '</span>');
    state.$root.find('#q-sqm-kpi-iface').text(cfg.iface);
    state.$root.find('#q-sqm-kpi-down').text(fmt.mbps(cfg.downloadKbps / 1000));
    state.$root.find('#q-sqm-kpi-down-sub').text(fmt.number(cfg.downloadKbps) + ' kbit/s');
    state.$root.find('#q-sqm-kpi-up').text(fmt.mbps(cfg.uploadKbps / 1000));
    state.$root.find('#q-sqm-kpi-up-sub').text(fmt.number(cfg.uploadKbps) + ' kbit/s');
    state.$root.find('#q-sqm-kpi-diffserv').text(diffserv);
    state.$root.find('#q-sqm-kpi-ovh').text('+' + cfg.overheadBytes + ' B' + (cfg.mpu > 0 ? ' · MPU ' + cfg.mpu : ''));
    state.$root.find('#q-sqm-kpi-iso').text(iso.label);
    state.$root.find('#q-sqm-adv-summary').text(diffserv + ' · ' + iso.label + ' · RTT ' + rttVal + ' ms');

    state.$root.find('.q-sqm-preset-btn').each(function () {
      var $btn = $(this);
      $btn.toggleClass('active', Number($btn.attr('data-overhead')) === Number(cfg.overheadBytes));
    });

    var egGsoArg = Number(cfg.uploadKbps) >= 200000 ? ' no-split-gso memlimit 32Mb' : ' split-gso';
    var igGsoArg = Number(cfg.downloadKbps) >= 200000 ? ' no-split-gso memlimit 32Mb' : ' split-gso';
    var preview = [
      '# Active CAKE Traffic Shaping Policy',
      'STATE=' + (cfg.enabled ? 'ACTIVE' : 'STANDBY') + '  UPLINK="' + cfg.iface + '"  DIFFSERV="' + diffserv + '"  ISOLATION="' + (cfg.isolation || 'dual_host') + '"  RTT=' + rttVal + 'ms',
      'tc qdisc replace dev ' + cfg.iface + ' root cake bandwidth ' + cfg.uploadKbps + 'kbit ' + diffserv + ' ' + iso.eg + ' nat nowash' + ackArg + egGsoArg + ' overhead ' + cfg.overheadBytes + mpuArg + rttArg,
      'tc qdisc replace dev ifb0 root cake bandwidth ' + cfg.downloadKbps + 'kbit ' + diffserv + ' ' + iso.ig + ' nat' + washArg + ' ingress' + igGsoArg + ' overhead ' + cfg.overheadBytes + mpuArg + rttArg
    ];
    if (state.sqm && state.sqm.statusOutput) {
      preview.push('', '# Live kernel qdisc status:', state.sqm.statusOutput.trim());
    }
    state.$root.find('#q-sqm-preview-code').text(preview.join('\n'));
  }

  function populateFormFromState() {
    if (!state.$root || !state.sqm) return;
    var s = state.sqm;
    var esc = Hive.format.escapeHtml;

    var stStore = Hive.store ? Hive.store.getState() : {};
    var lanIf = (stStore.lanConfig && stStore.lanConfig.interface) || 'eth0';
    var wanCfg = stStore.wanConfig || {};
    var wanIf = wanCfg.interface || (lanIf === 'eth1' ? 'eth0' : 'eth1');
    var desiredIface = (s.iface && s.iface !== lanIf) ? s.iface : wanIf;
    var ifaceMatch = state.interfaces.filter(function (i) { return i.device === desiredIface; })[0];
    var ifaceDesc = (ifaceMatch && ifaceMatch.label)
      ? ifaceMatch.label
      : (desiredIface === 'ppp0' ? tr('sqm.iface_desc_pppoe', 'PPPoE / Fiber ONT Session') : tr('sqm.iface_desc_wan', 'Active WAN Uplink'));
    $('#q-sqm-iface').val(desiredIface);
    $('#q-sqm-iface-label').text(desiredIface);
    $('#q-sqm-iface-desc').text(ifaceDesc);

    $('#q-sqm-enabled-chk').checkbox(s.enabled ? 'set checked' : 'set unchecked');
    $('#q-sqm-down').val(kbpsToMbpsInput(s.downloadKbps));
    $('#q-sqm-up').val(kbpsToMbpsInput(s.uploadKbps));
    $('#q-sqm-overhead').val(s.overheadBytes);
    $('#q-sqm-diffserv-dd').dropdown('set selected', s.diffserv || 'diffserv4');
    $('#q-sqm-isolation-dd').dropdown('set selected', s.isolation || 'dual_host');
    $('#q-sqm-mpu').val(s.mpu !== undefined ? s.mpu : 0);
    $('#q-sqm-rtt').val(s.rttMs !== undefined ? s.rttMs : 50);
    $('#q-sqm-ack-chk').checkbox(s.ackFilter ? 'set checked' : 'set unchecked');
    $('#q-sqm-wash-chk').checkbox(s.washDscp !== false ? 'set checked' : 'set unchecked');

    $('#q-sqm-down-field, #q-sqm-up-field, #q-sqm-overhead-field, #q-sqm-mpu-field, #q-sqm-rtt-field').removeClass('error');
    $('#q-sqm-down-err, #q-sqm-up-err, #q-sqm-overhead-err, #q-sqm-mpu-err, #q-sqm-rtt-err').attr('hidden', true);

    updateLivePreviewAndKpis(s);
  }

  function stageForm() {
    var draft = readDraftFromForm();
    var ok = true;

    $('#q-sqm-down-field, #q-sqm-up-field, #q-sqm-overhead-field, #q-sqm-mpu-field, #q-sqm-rtt-field').removeClass('error');
    $('#q-sqm-down-err, #q-sqm-up-err, #q-sqm-overhead-err, #q-sqm-mpu-err, #q-sqm-rtt-err').attr('hidden', true);

    if (!Number.isInteger(draft.downloadKbps) || draft.downloadKbps < 500 || draft.downloadKbps > 10000000) {
      $('#q-sqm-down-field').addClass('error');
      $('#q-sqm-down-err').removeAttr('hidden');
      ok = false;
    }
    if (!Number.isInteger(draft.uploadKbps) || draft.uploadKbps < 250 || draft.uploadKbps > 10000000) {
      $('#q-sqm-up-field').addClass('error');
      $('#q-sqm-up-err').removeAttr('hidden');
      ok = false;
    }
    if (!Number.isInteger(draft.overheadBytes) || draft.overheadBytes < 0 || draft.overheadBytes > 128) {
      $('#q-sqm-overhead-field').addClass('error');
      $('#q-sqm-overhead-err').removeAttr('hidden');
      ok = false;
    }
    if (!Number.isInteger(draft.mpu) || draft.mpu < 0 || draft.mpu > 256) {
      $('#q-sqm-mpu-field').addClass('error');
      $('#q-sqm-mpu-err').removeAttr('hidden');
      ok = false;
    }
    if (!Number.isInteger(draft.rttMs) || draft.rttMs < 1 || draft.rttMs > 1000) {
      $('#q-sqm-rtt-field').addClass('error');
      $('#q-sqm-rtt-err').removeAttr('hidden');
      ok = false;
    }
    if (!ok) return;

    Hive.services.sqm.update(draft).then(function () {
      if (Hive.ui && Hive.ui.clearDirtyCards) Hive.ui.clearDirtyCards(state.$root);
      Hive.ui.notify({
        title: tr('sqm.toast_saved_title', 'Smart Queue Settings Saved'),
        message: tr('sqm.toast_saved_msg', {
          down: (draft.downloadKbps / 1000).toFixed(1),
          up: (draft.uploadKbps / 1000).toFixed(1),
          iface: draft.iface
        }, 'Download {down} Mbps / Upload {up} Mbps on {iface} saved — click Apply Changes to activate.'),
        type: 'success'
      });
    });
  }

  function loadAndRender() {
    var token = state.mountToken;
    Hive.services.sqm.getOverview().then(function (data) {
      if (!state.$root || token !== state.mountToken) return;
      state.sqm = data.sqm;
      state.firewallConfig = data.firewallConfig;
      state.interfaces = data.interfaces;
      populateFormFromState();
    });
  }

  function mount($container) {
    state.mountToken += 1;
    var token = state.mountToken;
    state.$root = $container;
    state.advancedOpen = false;
    state.statusOpen = false;

    Hive.services.sqm.getOverview().then(function (data) {
      if (!state.$root || token !== state.mountToken) return;
      state.sqm = data.sqm;
      state.firewallConfig = data.firewallConfig;
      state.interfaces = data.interfaces;

      var esc = Hive.format.escapeHtml;
      var html =
        '<div class="q-page-header">' +
        '  <div>' +
        '    <h1 class="q-page-title">' + esc(tr('sqm.page_title', 'Smart Queue (QoS)')) + '</h1>' +
        '    <p class="q-page-subtitle">' + esc(tr('sqm.page_subtitle', 'Anti-bufferbloat bandwidth shaping (CAKE) for low-latency gaming, video calls, and fair speed sharing across all devices.')) + '</p>' +
        '  </div>' +
        '</div>' +

        '<div class="q-kpi-grid">' +
        '  <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('sqm.kpi_status', 'Shaping Status')) + '</span><span class="q-kpi-icon"><i data-lucide="gauge" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-sqm-kpi-state">—</div><div class="q-kpi-sub"><span>WAN <strong class="q-mono" id="q-sqm-kpi-iface">eth1</strong></span><span>CAKE</span></div></div>' +
        '  <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('sqm.kpi_download', 'Download (Ingress)')) + '</span><span class="q-kpi-icon"><i data-lucide="download" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-sqm-kpi-down">—</div><div class="q-kpi-sub"><span class="q-mono" id="q-sqm-kpi-down-sub">0 kbit/s</span><span>' + esc(tr('sqm.kpi_ingress_shaper', 'Ingress Shaper')) + '</span></div></div>' +
        '  <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('sqm.kpi_upload', 'Upload (Egress)')) + '</span><span class="q-kpi-icon"><i data-lucide="upload" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-sqm-kpi-up">—</div><div class="q-kpi-sub"><span class="q-mono" id="q-sqm-kpi-up-sub">0 kbit/s</span><span class="q-mono" id="q-sqm-kpi-diffserv">diffserv4</span></div></div>' +
        '  <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('sqm.kpi_overhead', 'Framing Overhead')) + '</span><span class="q-kpi-icon"><i data-lucide="layers" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-sqm-kpi-ovh">+44 B</div><div class="q-kpi-sub"><span id="q-sqm-kpi-iso">dual-srchost / dsthost</span><span>' + esc(tr('sqm.kpi_nat_aware', 'NAT aware')) + '</span></div></div>' +
        '</div>' +

        '<form class="ui form" id="q-sqm-form" data-q-dirty-track novalidate>' +
        '  <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '    <div class="q-card-header">' +
        '      <div style="flex:1 1 260px;min-width:0;">' +
        '        <h2 class="q-card-title"><i data-lucide="sliders-horizontal" class="q-icon q-text-accent"></i><span>' + esc(tr('sqm.card_bw_title', 'Bandwidth & Link Framing')) + '</span></h2>' +
        '        <p class="q-card-subtitle">' + esc(tr('sqm.card_bw_sub', 'Enabling SQM CAKE automatically suspends fastpath flow offload so packets traverse traffic shaping queues; disabling SQM restores full gigabit offload.')) + '</p>' +
        '      </div>' +
        '      <div style="display:flex;align-items:center;justify-content:flex-end;gap:12px;flex-wrap:wrap;flex-shrink:0;margin-left:auto;">' +
        '        <div class="ui toggle checkbox" id="q-sqm-enabled-chk" style="white-space:nowrap;">' +
        '          <input type="checkbox" id="q-sqm-enabled">' +
        '          <label for="q-sqm-enabled">' + esc(tr('sqm.enable_toggle', 'Enable Smart Queue (QoS)')) + '</label>' +
        '        </div>' +
        '        <button type="submit" class="ui primary small button" id="q-sqm-save-btn"><i data-lucide="check" class="q-icon q-icon-sm"></i><span>' + esc(tr('sqm.stage_btn', 'Stage Queue Settings')) + '</span></button>' +
        '      </div>' +
        '    </div>' +

        '    <div class="two fields">' +
        '      <div class="field">' +
        '        <label>' + esc(tr('sqm.target_wan_label', 'Target WAN Uplink')) + '</label>' +
        '        <input type="hidden" id="q-sqm-iface" value="eth1">' +
        '        <div class="q-readonly-pill" title="' + esc(tr('sqm.target_wan_tooltip', 'Automatically matched to your active WAN uplink (PPP / VLAN / Ethernet)')) + '">' +
        '          <span class="q-status-dot is-success"></span>' +
        '          <strong class="q-mono" id="q-sqm-iface-label">eth1</strong>' +
        '          <span class="q-text-muted" id="q-sqm-iface-desc">' + esc(tr('sqm.iface_desc_wan', 'Active WAN Uplink')) + '</span>' +
        '          <span class="ui mini label q-status-neutral" style="margin-left:auto;">' + esc(tr('common.auto', 'Auto')) + '</span>' +
        '        </div>' +
        '        <span class="q-field-hint">' + esc(tr('sqm.target_wan_hint', 'Tracks your active WAN interface automatically (ppp0, VLAN, or Ethernet).')) + '</span>' +
        '      </div>' +
        '      <div class="field required" id="q-sqm-overhead-field">' +
        '        <label for="q-sqm-overhead">' + esc(tr('sqm.overhead_label', 'Link Layer Overhead (0 – 128 bytes)')) + '</label>' +
        '        <input id="q-sqm-overhead" type="number" class="q-mono" min="0" max="128" value="44">' +
        '        <span class="q-field-error" id="q-sqm-overhead-err" hidden>' + esc(tr('sqm.err_overhead', 'Enter an integer between 0 and 128 bytes.')) + '</span>' +
        '      </div>' +
        '    </div>' +

        '    <div class="two fields">' +
        '      <div class="field required" id="q-sqm-down-field">' +
        '        <label for="q-sqm-down">' + esc(tr('sqm.down_label', 'Download Speed Limit (Mbps)')) + '</label>' +
        '        <input id="q-sqm-down" type="number" class="q-mono" min="0.5" max="10000" step="any" placeholder="' + esc(tr('sqm.down_placeholder', 'e.g. 95')) + '">' +
        '        <span class="q-field-hint">' + esc(tr('sqm.down_hint_prefix', 'Set to 85–90% of your speed-test download')) + ' (<span class="q-mono" id="q-sqm-down-hint"></span>). ' + esc(tr('sqm.down_hint_range', 'Range: 0.5 – 10,000 Mbps.')) + '</span>' +
        '        <span class="q-field-error" id="q-sqm-down-err" hidden>' + esc(tr('sqm.err_down', 'Enter between 0.5 and 10,000 Mbps.')) + '</span>' +
        '      </div>' +
        '      <div class="field required" id="q-sqm-up-field">' +
        '        <label for="q-sqm-up">' + esc(tr('sqm.up_label', 'Upload Speed Limit (Mbps)')) + '</label>' +
        '        <input id="q-sqm-up" type="number" class="q-mono" min="0.25" max="10000" step="any" placeholder="' + esc(tr('sqm.up_placeholder', 'e.g. 19')) + '">' +
        '        <span class="q-field-hint">' + esc(tr('sqm.up_hint_prefix', 'Set to 85–90% of your speed-test upload')) + ' (<span class="q-mono" id="q-sqm-up-hint"></span>). ' + esc(tr('sqm.up_hint_range', 'Range: 0.25 – 10,000 Mbps.')) + '</span>' +
        '        <span class="q-field-error" id="q-sqm-up-err" hidden>' + esc(tr('sqm.err_up', 'Enter between 0.25 and 10,000 Mbps.')) + '</span>' +
        '      </div>' +
        '    </div>' +

        '    <div>' +
        '      <div class="q-field-hint" style="margin-top:0;margin-bottom:8px;">' + esc(tr('sqm.presets_label', 'Quick Overhead Presets:')) + '</div>' +
        '      <div class="q-sqm-preset-row">' +
        '        <button type="button" class="ui mini secondary button q-sqm-preset-btn" data-overhead="0">' + esc(tr('sqm.preset_raw_ip', 'Raw IP · 0 B')) + '</button>' +
        '        <button type="button" class="ui mini secondary button q-sqm-preset-btn" data-overhead="18">' + esc(tr('sqm.preset_eth_cable', 'Ethernet / Cable · 18 B')) + '</button>' +
        '        <button type="button" class="ui mini secondary button q-sqm-preset-btn" data-overhead="22">' + esc(tr('sqm.preset_vdsl2', 'VDSL2 · 22 B')) + '</button>' +
        '        <button type="button" class="ui mini secondary button q-sqm-preset-btn" data-overhead="44">' + esc(tr('sqm.preset_fiber_pppoe', 'Fiber ONT / PPPoE · 44 B')) + '</button>' +
        '      </div>' +
        '    </div>' +
        '  </div>' +

        '</form>' +

        '<div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '  <div class="q-card-header" style="margin-bottom:var(--q-space-3);padding-bottom:var(--q-space-2);">' +
        '    <div>' +
        '      <h2 class="q-card-title" style="font-size:var(--q-text-base);"><i data-lucide="sparkles" class="q-icon q-text-accent"></i><span>' + esc(tr('sqm.smart_title', 'Smart eBPF Flow Classifier')) + '</span></h2>' +
        '      <p class="q-card-subtitle">' + esc(tr('sqm.smart_sub', 'Automatic in-kernel DSCP tagging for games, VoIP, DNS, and bulk downloads with bidirectional CAKE tin restoration.')) + '</p>' +
        '    </div>' +
        '    <span class="ui mini label" id="q-sqm-smart-badge"><span class="q-status-dot"></span>' + esc(tr('sqm.checking', 'Checking…')) + '</span>' +
        '  </div>' +
        '  <div class="q-smart-qos-controls">' +
        '    <div class="ui toggle checkbox" id="q-sqm-auto-dscp-chk">' +
        '      <input type="checkbox" id="q-sqm-auto-dscp" checked>' +
        '      <label for="q-sqm-auto-dscp">' + esc(tr('sqm.auto_dscp_label', 'Auto-DSCP Heuristic Classification')) + '</label>' +
        '    </div>' +
        '    <div class="q-smart-qos-threshold">' +
        '      <label for="q-sqm-bulk-mb">' + esc(tr('sqm.bulk_demotion_label', 'Bulk demotion after')) + '</label>' +
        '      <input id="q-sqm-bulk-mb" type="number" class="q-mono" min="10" max="10240" value="250">' +
        '      <span>MB</span>' +
        '      <button type="button" class="ui mini secondary button" id="q-sqm-bulk-save">' + esc(tr('common.save', 'Save')) + '</button>' +
        '    </div>' +
        '  </div>' +
        '  <div class="q-proto-bar" role="img" aria-label="' + esc(tr('sqm.tin_bar_aria', 'CAKE DSCP tin distribution')) + '">' +
        '    <div class="q-proto-seg is-tin-voice" id="q-sqm-tin-voice"></div>' +
        '    <div class="q-proto-seg is-tin-video" id="q-sqm-tin-video"></div>' +
        '    <div class="q-proto-seg is-tin-be" id="q-sqm-tin-be"></div>' +
        '    <div class="q-proto-seg is-tin-bulk" id="q-sqm-tin-bulk"></div>' +
        '  </div>' +
        '  <div class="q-proto-legend" style="justify-content:space-between;">' +
        '    <div style="display:flex;flex-wrap:wrap;gap:14px;">' +
        '      <span class="q-legend-item" title="' + esc(tr('sqm.tin_voice_tip', 'Online games, VoIP, STUN/SIP, DNS & NTP (EF / CS5)')) + '"><span class="q-legend-dot is-tin-voice"></span> ' + esc(tr('sqm.tin_voice', 'Voice/Game')) + ' <strong class="q-mono" id="q-sqm-leg-voice">0%</strong></span>' +
        '      <span class="q-legend-item" title="' + esc(tr('sqm.tin_video_tip', 'Live video calls (Zoom, Meet, Discord, FaceTime), SSH/RDP & Streaming-profile devices (AF41)')) + '"><span class="q-legend-dot is-tin-video"></span> ' + esc(tr('sqm.tin_video', 'Video/Calls')) + ' <strong class="q-mono" id="q-sqm-leg-video">0%</strong></span>' +
        '      <span class="q-legend-item" title="' + esc(tr('sqm.tin_be_tip', 'Web browsing & buffered streaming such as YouTube/Netflix (CS0)')) + '"><span class="q-legend-dot is-tin-be"></span> ' + esc(tr('sqm.tin_be', 'Best Effort')) + ' <strong class="q-mono" id="q-sqm-leg-be">0%</strong></span>' +
        '      <span class="q-legend-item" title="' + esc(tr('sqm.tin_bulk_tip', 'Large transfers >250 MB, backups, SCP & BitTorrent (CS1)')) + '"><span class="q-legend-dot is-tin-bulk"></span> ' + esc(tr('sqm.tin_bulk', 'Bulk')) + ' <strong class="q-mono" id="q-sqm-leg-bulk">0%</strong></span>' +
        '    </div>' +
        '    <span class="q-text-muted q-mono" style="font-size:11.5px;" id="q-sqm-smart-meta">—</span>' +
        '  </div>' +
        '</div>' +

        '<form class="ui form" id="q-sqm-adv-form" data-q-dirty-track novalidate>' +
        '  <div class="q-card">' +
        '    <div class="q-collapsible-toggle-bar">' +
        '      <div>' +
        '        <h2 class="q-card-title"><i data-lucide="cpu" class="q-icon q-text-accent"></i><span>' + esc(tr('sqm.adv_title', 'Advanced CAKE Queue & Fairness Discipline')) + '</span></h2>' +
        '        <p class="q-card-subtitle">' + esc(tr('sqm.adv_sub', 'Fine-tune DiffServ priority tins, per-LAN-host isolation, TCP ACK thinning, DSCP washing, MPU, and AQM target RTT')) + ' (<span class="q-mono" id="q-sqm-adv-summary">diffserv4 · dual-srchost / dsthost · RTT 50 ms</span>).</p>' +
        '      </div>' +
        '      <button type="button" class="ui secondary small button" id="q-sqm-adv-toggle" aria-expanded="false" aria-controls="q-sqm-advanced-body">' +
        '        <span id="q-sqm-adv-icon"><i data-lucide="sliders-horizontal" class="q-icon q-icon-sm"></i></span>' +
        '        <span id="q-sqm-adv-btn-lbl">' + esc(tr('sqm.adv_show_btn', 'Show Advanced CAKE Settings')) + '</span>' +
        '      </button>' +
        '    </div>' +
        '    <div class="q-collapsible-body q-collapse q-collapse-section" id="q-sqm-advanced-body" aria-hidden="true" inert>' +
        '      <div class="q-collapse-inner"><div class="q-collapse-section-body">' +
        '      <div class="four fields">' +
        '      <div class="field">' +
        '        <label>' + esc(tr('sqm.diffserv_label', 'DiffServ Priority Tins')) + ' <button type="button" class="q-help-tip" data-q-popup data-content="' + esc(tr('sqm.diffserv_help', 'Separates traffic into priority queues using DSCP tags (Voice, Video, Best Effort, Bulk) so calls and games stay responsive during downloads.')) + '" aria-label="' + esc(tr('sqm.diffserv_help_aria', 'Help: DiffServ Priority Tins')) + '">?</button></label>' +
        '        <div class="ui fluid selection dropdown" id="q-sqm-diffserv-dd" data-q-manual-init>' +
        '          <input type="hidden" id="q-sqm-diffserv" value="diffserv4"><i class="dropdown icon"></i><div class="text">diffserv4</div>' +
        '          <div class="menu">' +
        '            <div class="item" data-value="diffserv4">' + esc(tr('sqm.diffserv4_opt', 'diffserv4 (Voice/Video/BestEffort/Bulk)')) + '</div>' +
        '            <div class="item" data-value="diffserv3">' + esc(tr('sqm.diffserv3_opt', 'diffserv3 (Voice/BestEffort/Bulk)')) + '</div>' +
        '            <div class="item" data-value="diffserv8">' + esc(tr('sqm.diffserv8_opt', 'diffserv8 (8 CS Tins)')) + '</div>' +
        '            <div class="item" data-value="besteffort">' + esc(tr('sqm.besteffort_opt', 'besteffort (Single Tin — Ignore DSCP)')) + '</div>' +
        '          </div>' +
        '        </div>' +
        '      </div>' +
        '      <div class="field">' +
        '        <label>' + esc(tr('sqm.isolation_label', 'Host & Flow Isolation')) + ' <button type="button" class="q-help-tip" data-q-popup data-content="' + esc(tr('sqm.isolation_help', 'Dual-Host shares bandwidth fairly per LAN device first, then per flow inside each device, preventing one heavy downloader from starving other devices.')) + '" aria-label="' + esc(tr('sqm.isolation_help_aria', 'Help: Host and Flow Isolation')) + '">?</button></label>' +
        '        <div class="ui fluid selection dropdown" id="q-sqm-isolation-dd" data-q-manual-init>' +
        '          <input type="hidden" id="q-sqm-isolation" value="dual_host"><i class="dropdown icon"></i><div class="text">dual_host</div>' +
        '          <div class="menu">' +
        '            <div class="item" data-value="dual_host">' + esc(tr('sqm.iso_dual_host_opt', 'Dual-Host + Flow (dual-srchost / dsthost)')) + '</div>' +
        '            <div class="item" data-value="triple_isolate">' + esc(tr('sqm.iso_triple_opt', 'Triple-Isolate (Symmetric Src+Dst)')) + '</div>' +
        '            <div class="item" data-value="hosts">' + esc(tr('sqm.iso_hosts_opt', 'Strict Per-Host Only (srchost / dsthost)')) + '</div>' +
        '            <div class="item" data-value="flows">' + esc(tr('sqm.iso_flows_opt', 'Per-Flow Only (flows)')) + '</div>' +
        '          </div>' +
        '        </div>' +
        '      </div>' +
        '      <div class="field" id="q-sqm-mpu-field">' +
        '        <label for="q-sqm-mpu">' + esc(tr('sqm.mpu_label', 'Min Packet Unit — MPU (0–256 B)')) + ' <button type="button" class="q-help-tip" data-q-popup data-content="' + esc(tr('sqm.mpu_help', 'Minimum wire frame size accounted per packet. Leave 0 for automatic defaults, or 84 for strict Ethernet + inter-frame gap accounting.')) + '" aria-label="' + esc(tr('sqm.mpu_help_aria', 'Help: MPU')) + '">?</button></label>' +
        '        <input id="q-sqm-mpu" type="number" class="q-mono" min="0" max="256" value="0">' +
        '        <span class="q-field-hint">' + esc(tr('sqm.mpu_hint', '0 = auto, 84 = Ethernet+IFG')) + '</span>' +
        '        <span class="q-field-error" id="q-sqm-mpu-err" hidden>' + esc(tr('sqm.err_mpu', 'Enter 0 – 256 bytes.')) + '</span>' +
        '      </div>' +
        '      <div class="field" id="q-sqm-rtt-field">' +
        '        <label for="q-sqm-rtt">' + esc(tr('sqm.rtt_label', 'AQM Target RTT (1–1000 ms)')) + ' <button type="button" class="q-help-tip" data-q-popup data-content="' + esc(tr('sqm.rtt_help', 'Expected round-trip latency to typical internet peers. Lowering to 50 ms reacts faster to bufferbloat on fiber/cable links.')) + '" aria-label="' + esc(tr('sqm.rtt_help_aria', 'Help: AQM Target RTT')) + '">?</button></label>' +
        '        <input id="q-sqm-rtt" type="number" class="q-mono" min="1" max="1000" value="100">' +
        '        <span class="q-field-hint">' + esc(tr('sqm.rtt_hint', '100 ms global default (50 ms low-latency fiber, 300 ms satellite)')) + '</span>' +
        '        <span class="q-field-error" id="q-sqm-rtt-err" hidden>' + esc(tr('sqm.err_rtt', 'Enter 1 – 1000 ms.')) + '</span>' +
        '      </div>' +
        '    </div>' +
        '    <div style="display:flex;gap:24px;flex-wrap:wrap;margin-top:4px;align-items:center;">' +
        '      <div style="display:inline-flex;align-items:center;gap:6px;"><div class="ui toggle checkbox" id="q-sqm-ack-chk"><input type="checkbox" id="q-sqm-ack"><label for="q-sqm-ack">' + esc(tr('sqm.ack_filter_label', 'Egress TCP ACK-Filter')) + ' (<code>ack-filter</code>)</label></div><button type="button" class="q-help-tip" data-q-popup data-content="' + esc(tr('sqm.ack_filter_help', 'Drops redundant duplicate TCP ACK packets on asymmetric upload links (e.g. cable/VDSL) to keep downloads fast. Usually unnecessary on symmetric fiber.')) + '" aria-label="' + esc(tr('sqm.ack_filter_help_aria', 'Help: ACK-Filter')) + '">?</button></div>' +
        '      <div style="display:inline-flex;align-items:center;gap:6px;"><div class="ui toggle checkbox" id="q-sqm-wash-chk"><input type="checkbox" id="q-sqm-wash" checked><label for="q-sqm-wash">' + esc(tr('sqm.wash_dscp_label', 'Wash Inbound ISP DSCP')) + ' (<code>wash</code>)</label></div><button type="button" class="q-help-tip" data-q-popup data-content="' + esc(tr('sqm.wash_dscp_help', 'Resets untrusted ISP QoS markings on incoming internet packets to Best Effort before queueing so external markings cannot starve LAN traffic.')) + '" aria-label="' + esc(tr('sqm.wash_dscp_help_aria', 'Help: Wash DSCP')) + '">?</button></div>' +
        '    </div>' +
        '    <div style="display:flex;justify-content:flex-end;margin-top:var(--q-space-4);padding-top:var(--q-space-3);border-top:1px solid var(--q-border-subtle);">' +
        '      <button type="submit" class="ui primary small button" id="q-sqm-adv-save-btn"><i data-lucide="check" class="q-icon q-icon-sm"></i><span>' + esc(tr('sqm.stage_btn', 'Stage Queue Settings')) + '</span></button>' +
        '    </div>' +
        '      </div></div>' +
        '    </div>' +
        '  </div>' +
        '</form>' +

        '<div class="q-card" style="margin-top:var(--q-space-4);">' +
        '  <div class="q-collapsible-toggle-bar">' +
        '    <div>' +
        '      <h2 class="q-card-title" style="font-size:var(--q-text-base);"><i data-lucide="terminal" class="q-icon q-text-accent"></i><span>' + esc(tr('sqm.status_title', 'Effective CAKE Qdisc & Runtime Status')) + '</span></h2>' +
        '      <p class="q-card-subtitle">' + esc(tr('sqm.status_sub', 'Inspect the rendered Linux tc qdisc commands and live kernel CAKE egress/ingress queue statistics.')) + '</p>' +
        '    </div>' +
        '    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">' +
        '      <button type="button" class="ui secondary small button" id="q-sqm-status-toggle" aria-expanded="false" aria-controls="q-sqm-status-body">' +
        '        <span id="q-sqm-status-icon"><i data-lucide="terminal" class="q-icon q-icon-sm"></i></span>' +
        '        <span id="q-sqm-status-btn-lbl">' + esc(tr('sqm.status_show_btn', 'Show Qdisc Status')) + '</span>' +
        '      </button>' +
        '    </div>' +
        '  </div>' +
        '  <div class="q-collapsible-body q-collapse q-collapse-section" id="q-sqm-status-body" aria-hidden="true" inert>' +
        '    <div class="q-collapse-inner"><div class="q-collapse-section-body">' +
        '    <div style="display:flex;justify-content:flex-end;margin-bottom:8px;">' +
        '      <button type="button" class="ui mini secondary button" data-q-copy-target="#q-sqm-preview-code" data-q-copy-label="' + esc(tr('sqm.copy_policy_label', 'CAKE policy')) + '"><i data-lucide="copy" class="q-icon q-icon-xs"></i><span>' + esc(tr('sqm.copy_policy_btn', 'Copy Policy')) + '</span></button>' +
        '    </div>' +
        '    <pre class="q-code-block" id="q-sqm-preview-code"></pre>' +
        '    </div></div>' +
        '  </div>' +
        '</div>';

      $container.html(html);
      if (Hive.icons) Hive.icons.render($container[0]);
      if (Hive.ui) Hive.ui.init($container);

      $('#q-sqm-diffserv-dd, #q-sqm-isolation-dd').dropdown({
        onChange: function () { updateLivePreviewAndKpis(readDraftFromForm()); }
      });

      populateFormFromState();
      state.smartInitialized = false;
      refreshSmartTelemetry(true);
      if (state.smartTimer) window.clearInterval(state.smartTimer);
      state.smartTimer = window.setInterval(function () {
        if (document.hidden || !state.$root || token !== state.mountToken) return;
        refreshSmartTelemetry(false);
      }, 5000);
    }).catch(function (err) {
      if (!state.$root || token !== state.mountToken) return;
      Hive.ui.renderErrorState($container, {
        title: tr('sqm.load_error_title', 'Failed to Load Smart Queue (QoS)'),
        message: (err && err.message) || tr('sqm.load_error_msg', 'Could not load CAKE traffic shaping settings.'),
        onRetry: function () { mount($container); }
      });
    });

    $container.on('input.qSqm', '#q-sqm-down, #q-sqm-up, #q-sqm-overhead, #q-sqm-mpu, #q-sqm-rtt', function () {
      updateLivePreviewAndKpis(readDraftFromForm());
    });

    $container.on('change.qSqm', '#q-sqm-ack, #q-sqm-wash', function () {
      updateLivePreviewAndKpis(readDraftFromForm());
    });

    $container.on('change.qSqm', '#q-sqm-enabled', function () {
      updateLivePreviewAndKpis(readDraftFromForm());
      stageForm();
    });
    $container.on('submit.qSqm', '#q-sqm-form, #q-sqm-adv-form', function (e) { e.preventDefault(); stageForm(); });

    $container.on('click.qSqm', '#q-sqm-adv-toggle', function () {
      state.advancedOpen = !state.advancedOpen;
      var $body = state.$root.find('#q-sqm-advanced-body');
      Hive.ui.setCollapse($body, state.advancedOpen);
      $(this).attr('aria-expanded', String(state.advancedOpen));
      state.$root.find('#q-sqm-adv-btn-lbl').text(state.advancedOpen ? tr('sqm.adv_hide_btn', 'Hide Advanced CAKE Settings') : tr('sqm.adv_show_btn', 'Show Advanced CAKE Settings'));
      state.$root.find('#q-sqm-adv-icon').html('<i data-lucide="' + (state.advancedOpen ? 'chevron-up' : 'sliders-horizontal') + '" class="q-icon q-icon-sm"></i>');
      if (Hive.icons) Hive.icons.render(this);
    });

    $container.on('click.qSqm', '#q-sqm-status-toggle', function () {
      state.statusOpen = !state.statusOpen;
      var $body = state.$root.find('#q-sqm-status-body');
      Hive.ui.setCollapse($body, state.statusOpen);
      $(this).attr('aria-expanded', String(state.statusOpen));
      state.$root.find('#q-sqm-status-btn-lbl').text(state.statusOpen ? tr('sqm.status_hide_btn', 'Hide Qdisc Status') : tr('sqm.status_show_btn', 'Show Qdisc Status'));
      state.$root.find('#q-sqm-status-icon').html('<i data-lucide="' + (state.statusOpen ? 'chevron-up' : 'terminal') + '" class="q-icon q-icon-sm"></i>');
      if (Hive.icons) Hive.icons.render(this);
    });

    $container.on('click.qSqm', '.q-sqm-preset-btn', function () {
      $('#q-sqm-overhead').val($(this).attr('data-overhead'));
      updateLivePreviewAndKpis(readDraftFromForm());
    });

    $container.on('change.qSqm', '#q-sqm-auto-dscp', function () {
      var $chk = $(this);
      var enabled = Boolean(this.checked);
      $chk.prop('disabled', true);
      Hive.services.sqm.saveSmart({ auto_dscp: enabled }).then(function () {
        Hive.ui.notify({
          title: tr('sqm.toast_classifier_title', 'Smart Classifier Updated'),
          message: enabled
            ? tr('sqm.toast_classifier_enabled', 'Automatic eBPF DSCP classification enabled.')
            : tr('sqm.toast_classifier_paused', 'Automatic eBPF DSCP classification paused (monitor-only).'),
          type: 'success'
        });
        refreshSmartTelemetry(true);
      }).catch(function (err) {
        Hive.ui.notify({
          title: tr('sqm.toast_update_failed_title', 'Update Failed'),
          message: (err && err.message) || tr('sqm.toast_update_failed_msg', 'Could not update Smart QoS.'),
          type: 'error'
        });
        refreshSmartTelemetry(true);
      }).finally(function () {
        $chk.prop('disabled', false);
      });
    });

    $container.on('click.qSqm', '#q-sqm-bulk-save', function () {
      var val = Math.round(Number($('#q-sqm-bulk-mb').val() || 250));
      if (!Number.isFinite(val) || val < 10 || val > 10240) {
        Hive.ui.notify({
          title: tr('sqm.toast_invalid_thresh_title', 'Invalid Threshold'),
          message: tr('sqm.toast_invalid_thresh_msg', 'Enter a bulk demotion threshold between 10 and 10240 MB.'),
          type: 'warning'
        });
        return;
      }
      var $btn = $(this).addClass('loading disabled');
      Hive.services.sqm.saveSmart({ bulk_threshold_mb: val }).then(function () {
        Hive.ui.notify({
          title: tr('sqm.toast_bulk_saved_title', 'Bulk Threshold Saved'),
          message: tr('sqm.toast_bulk_saved_msg', { mb: val }, 'Sustained TCP flows exceeding {mb} MB will demote to Bulk (CS1).'),
          type: 'success'
        });
        refreshSmartTelemetry(true);
      }).catch(function (err) {
        Hive.ui.notify({
          title: tr('sqm.toast_save_failed_title', 'Save Failed'),
          message: (err && err.message) || tr('sqm.toast_save_failed_msg', 'Could not save bulk threshold.'),
          type: 'error'
        });
      }).finally(function () {
        $btn.removeClass('loading disabled');
      });
    });

    state.stateListener = function (e) {
      var reason = e && e.detail ? e.detail.reason : '';
      if (Hive.store.isRuntimeOnlyReason(reason) || reason === 'inline-toggle') return;
      loadAndRender();
    };
    window.addEventListener('hive:statechange', state.stateListener);
  }

  function unmount() {
    state.mountToken += 1;
    if (state.smartTimer) {
      window.clearInterval(state.smartTimer);
      state.smartTimer = null;
    }
    if (state.stateListener) {
      window.removeEventListener('hive:statechange', state.stateListener);
      state.stateListener = null;
    }
    if (state.$root) {
      state.$root.off('.qSqm');
      state.$root = null;
    }
  }

  Hive.router.register('/network/sqm', {
    title: 'Smart Queue (QoS)',
    group: 'Network',
    mount: mount,
    unmount: unmount
  });
})(window, window.jQuery);

/* ==========================================================================
   Hive — SQM CAKE QoS (#/network/sqm)
   NetBee OS Anti-Bufferbloat CAKE Shaping (/etc/netbee/sqm.conf + ifb0).
   ========================================================================== */
(function (window, $) {
  'use strict';

  var Hive = (window.Hive = window.Hive || {});

  var state = {
    $root: null,
    mountToken: 0,
    sqm: null,
    firewallConfig: null,
    interfaces: [],
    advancedOpen: false,
    stateListener: null
  };

  function formatKbpsHint(kbps) {
    var n = Number(kbps);
    if (!Number.isFinite(n) || n <= 0) return 'Invalid rate';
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
      ingressEcn: $('#q-sqm-ecn').is(':checked'),
      washDscp: $('#q-sqm-wash').is(':checked'),
      mpu: Number($.trim($('#q-sqm-mpu').val()) || 0),
      rttMs: Number($.trim($('#q-sqm-rtt').val()) || 100)
    };
  }

  function cakeIsolationFlags(iso) {
    if (iso === 'triple_isolate') return { eg: 'triple-isolate', ig: 'triple-isolate', label: 'triple-isolate' };
    if (iso === 'hosts') return { eg: 'srchost', ig: 'dsthost', label: 'srchost / dsthost' };
    if (iso === 'flows') return { eg: 'flows', ig: 'flows', label: 'per-flow' };
    return { eg: 'dual-srchost', ig: 'dual-dsthost', label: 'dual-srchost / dsthost' };
  }

  function updateLivePreviewAndKpis(cfg) {
    if (!state.$root || !cfg) return;
    var fmt = Hive.format;
    var iso = cakeIsolationFlags(cfg.isolation || 'dual_host');
    var diffserv = cfg.diffserv || 'diffserv4';
    var mpuArg = cfg.mpu > 0 ? (' mpu ' + cfg.mpu) : '';
    var rttVal = cfg.rttMs > 0 ? cfg.rttMs : 100;
    var rttArg = rttVal !== 100 ? (' rtt ' + rttVal + 'ms') : '';
    var ackArg = cfg.ackFilter ? ' ack-filter' : ' no-ack-filter';
    var washArg = cfg.washDscp !== false ? ' wash' : ' nowash';
    var ecnArg = cfg.ingressEcn !== false ? ' ecn' : ' noecn';

    state.$root.find('#q-sqm-down-hint').text(formatKbpsHint(cfg.downloadKbps));
    state.$root.find('#q-sqm-up-hint').text(formatKbpsHint(cfg.uploadKbps));

    state.$root.find('#q-sqm-kpi-state').html(cfg.enabled ? '<span class="q-text-success">Active</span>' : '<span class="q-text-muted">Disabled</span>');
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

    var preview = [
      '# Active CAKE Traffic Shaping Policy',
      'STATE=' + (cfg.enabled ? 'ACTIVE' : 'STANDBY') + '  UPLINK="' + cfg.iface + '"  DIFFSERV="' + diffserv + '"  ISOLATION="' + (cfg.isolation || 'dual_host') + '"  RTT=' + rttVal + 'ms',
      'tc qdisc replace dev ' + cfg.iface + ' root cake bandwidth ' + cfg.uploadKbps + 'kbit ' + diffserv + ' ' + iso.eg + ' nat nowash' + ackArg + ' split-gso overhead ' + cfg.overheadBytes + mpuArg + rttArg,
      'tc qdisc replace dev ifb0 root cake bandwidth ' + cfg.downloadKbps + 'kbit ' + diffserv + ' ' + iso.ig + ' nat' + washArg + ' ingress' + ecnArg + ' split-gso overhead ' + cfg.overheadBytes + mpuArg + rttArg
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

    var seenDevices = {};
    var stStore = Hive.store ? Hive.store.getState() : {};
    var lanIf = (stStore.lanConfig && stStore.lanConfig.interface) || 'eth0';
    var wanCfg = stStore.wanConfig || {};
    var wanIf = wanCfg.interface || (lanIf === 'eth1' ? 'eth0' : 'eth1');
    var nonLan = state.interfaces.filter(function (i) { return i.zone !== 'lan' && i.device !== lanIf; });
    nonLan.forEach(function (i) { seenDevices[i.device] = true; });
    if (wanIf && wanIf !== lanIf && !seenDevices[wanIf]) {
      nonLan.push({ device: wanIf, label: 'WAN Ethernet Interface' });
      seenDevices[wanIf] = true;
    }
    if ((wanCfg.vlanEnabled || wanCfg.mode === 'ont_vlan') && Number(wanCfg.vlanId || 0) > 0 && wanCfg.mode !== 'pppoe' && wanCfg.mode !== 'ont_vlan') {
      var vlanDev = wanIf + '.' + Number(wanCfg.vlanId);
      if (!seenDevices[vlanDev]) {
        nonLan.push({ device: vlanDev, label: 'WAN VLAN ' + Number(wanCfg.vlanId) });
        seenDevices[vlanDev] = true;
      }
    }
    if (!seenDevices.ppp0) {
      nonLan.push({ device: 'ppp0', label: 'PPPoE / Fiber ONT Session' });
    }
    var ifaceHtml = nonLan
      .map(function (i) {
        return '<div class="item" data-value="' + esc(i.device) + '"><span class="q-mono">' + esc(i.device) + '</span> — ' + esc(i.label) + '</div>';
      })
      .join('');
    var $ifDd = $('#q-sqm-iface-dd');
    $ifDd.find('.menu').html(ifaceHtml);
    var desiredIface = (s.iface && s.iface !== lanIf) ? s.iface : wanIf;
    $ifDd.dropdown('refresh').dropdown('set selected', desiredIface);

    $('#q-sqm-enabled-chk').checkbox(s.enabled ? 'set checked' : 'set unchecked');
    $('#q-sqm-down').val(kbpsToMbpsInput(s.downloadKbps));
    $('#q-sqm-up').val(kbpsToMbpsInput(s.uploadKbps));
    $('#q-sqm-overhead').val(s.overheadBytes);
    $('#q-sqm-diffserv-dd').dropdown('set selected', s.diffserv || 'diffserv4');
    $('#q-sqm-isolation-dd').dropdown('set selected', s.isolation || 'dual_host');
    $('#q-sqm-mpu').val(s.mpu !== undefined ? s.mpu : 0);
    $('#q-sqm-rtt').val(s.rttMs !== undefined ? s.rttMs : 100);
    $('#q-sqm-ack-chk').checkbox(s.ackFilter ? 'set checked' : 'set unchecked');
    $('#q-sqm-ecn-chk').checkbox(s.ingressEcn !== false ? 'set checked' : 'set unchecked');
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
      Hive.ui.notify({
        title: 'Smart Queue Settings Queued',
        message: 'Download ' + (draft.downloadKbps / 1000).toFixed(1) + ' Mbps / Upload ' + (draft.uploadKbps / 1000).toFixed(1) + ' Mbps on ' + draft.iface + ' queued — click Apply to activate.',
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

    Hive.services.sqm.getOverview().then(function (data) {
      if (!state.$root || token !== state.mountToken) return;
      state.sqm = data.sqm;
      state.firewallConfig = data.firewallConfig;
      state.interfaces = data.interfaces;

      var html =
        '<div class="q-page-header">' +
        '  <div>' +
        '    <h1 class="q-page-title">Smart Queue (QoS)</h1>' +
        '    <p class="q-page-subtitle">Anti-bufferbloat bandwidth shaping (CAKE) for low-latency gaming, video calls, and fair speed sharing across all devices.</p>' +
        '  </div>' +
        '</div>' +

        '<div class="q-kpi-grid">' +
        '  <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">Shaping Status</span><span class="q-kpi-icon"><i data-lucide="gauge" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-sqm-kpi-state">—</div><div class="q-kpi-sub"><span>WAN <strong class="q-mono" id="q-sqm-kpi-iface">eth1</strong></span><span>CAKE</span></div></div>' +
        '  <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">Download (Ingress)</span><span class="q-kpi-icon"><i data-lucide="download" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-sqm-kpi-down">—</div><div class="q-kpi-sub"><span class="q-mono" id="q-sqm-kpi-down-sub">0 kbit/s</span><span>Ingress Shaper</span></div></div>' +
        '  <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">Upload (Egress)</span><span class="q-kpi-icon"><i data-lucide="upload" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-sqm-kpi-up">—</div><div class="q-kpi-sub"><span class="q-mono" id="q-sqm-kpi-up-sub">0 kbit/s</span><span class="q-mono" id="q-sqm-kpi-diffserv">diffserv4</span></div></div>' +
        '  <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">Framing Overhead</span><span class="q-kpi-icon"><i data-lucide="layers" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-sqm-kpi-ovh">+44 B</div><div class="q-kpi-sub"><span id="q-sqm-kpi-iso">dual-srchost / dsthost</span><span>NAT aware</span></div></div>' +
        '</div>' +

        '<form class="ui form" id="q-sqm-form" novalidate>' +
        '  <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '    <div class="q-card-header">' +
        '      <div>' +
        '        <h2 class="q-card-title"><i data-lucide="sliders-horizontal" class="q-icon q-text-accent"></i><span>Bandwidth &amp; Link Framing</span></h2>' +
        '        <p class="q-card-subtitle">Enabling SQM CAKE automatically suspends fastpath flow offload so packets traverse traffic shaping queues; disabling SQM restores full gigabit offload.</p>' +
        '      </div>' +
        '      <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap;">' +
        '        <div class="ui toggle checkbox" id="q-sqm-enabled-chk">' +
        '          <input type="checkbox" id="q-sqm-enabled">' +
        '          <label for="q-sqm-enabled">Enable Smart Queue (QoS)</label>' +
        '        </div>' +
        '        <button type="button" class="ui primary small button" id="q-sqm-save-btn"><i data-lucide="check" class="q-icon q-icon-sm"></i><span>Stage Queue Settings</span></button>' +
        '      </div>' +
        '    </div>' +

        '    <div class="two fields">' +
        '      <div class="field required">' +
        '        <label>WAN Uplink Interface <span class="q-text-muted">(Auto-Detected)</span></label>' +
        '        <div class="ui fluid disabled selection dropdown" id="q-sqm-iface-dd" data-q-manual-init title="Automatically matched to your active WAN uplink (PPP / VLAN / Ethernet)">' +
        '          <input type="hidden" id="q-sqm-iface" value="eth1"><i class="dropdown icon"></i><div class="text">eth1</div>' +
        '          <div class="menu"></div>' +
        '        </div>' +
        '        <span class="q-field-hint">Automatically targets your active WAN uplink (<code>ppp0</code> for PPPoE/ONT, VLAN subinterface, or primary WAN port).</span>' +
        '      </div>' +
        '      <div class="field required" id="q-sqm-overhead-field">' +
        '        <label for="q-sqm-overhead">Link Layer Overhead (0 – 128 bytes)</label>' +
        '        <input id="q-sqm-overhead" type="number" class="q-mono" min="0" max="128" value="44">' +
        '        <span class="q-field-error" id="q-sqm-overhead-err" hidden>Enter an integer between 0 and 128 bytes.</span>' +
        '      </div>' +
        '    </div>' +

        '    <div class="two fields">' +
        '      <div class="field required" id="q-sqm-down-field">' +
        '        <label for="q-sqm-down">Download Speed Limit (Mbps)</label>' +
        '        <input id="q-sqm-down" type="number" class="q-mono" min="0.5" max="10000" step="any" placeholder="e.g. 95">' +
        '        <span class="q-field-hint">Set to 85–90% of your speed-test download (<span class="q-mono" id="q-sqm-down-hint"></span>). Range: 0.5 – 10,000 Mbps.</span>' +
        '        <span class="q-field-error" id="q-sqm-down-err" hidden>Enter between 0.5 and 10,000 Mbps.</span>' +
        '      </div>' +
        '      <div class="field required" id="q-sqm-up-field">' +
        '        <label for="q-sqm-up">Upload Speed Limit (Mbps)</label>' +
        '        <input id="q-sqm-up" type="number" class="q-mono" min="0.25" max="10000" step="any" placeholder="e.g. 19">' +
        '        <span class="q-field-hint">Set to 85–90% of your speed-test upload (<span class="q-mono" id="q-sqm-up-hint"></span>). Range: 0.25 – 10,000 Mbps.</span>' +
        '        <span class="q-field-error" id="q-sqm-up-err" hidden>Enter between 0.25 and 10,000 Mbps.</span>' +
        '      </div>' +
        '    </div>' +

        '    <div>' +
        '      <div class="q-field-hint" style="margin-top:0;margin-bottom:8px;">Quick Overhead Presets:</div>' +
        '      <div class="q-sqm-preset-row">' +
        '        <button type="button" class="ui mini secondary button q-sqm-preset-btn" data-overhead="0">Raw IP · 0 B</button>' +
        '        <button type="button" class="ui mini secondary button q-sqm-preset-btn" data-overhead="18">Ethernet / Cable · 18 B</button>' +
        '        <button type="button" class="ui mini secondary button q-sqm-preset-btn" data-overhead="22">VDSL2 · 22 B</button>' +
        '        <button type="button" class="ui mini secondary button q-sqm-preset-btn" data-overhead="44">Fiber ONT / PPPoE · 44 B</button>' +
        '      </div>' +
        '    </div>' +
        '  </div>' +

        '  <div class="q-card">' +
        '    <div class="q-collapsible-toggle-bar">' +
        '      <div>' +
        '        <h2 class="q-card-title"><i data-lucide="cpu" class="q-icon q-text-accent"></i><span>Advanced CAKE Queue &amp; Fairness Discipline</span></h2>' +
        '        <p class="q-card-subtitle">Fine-tune DiffServ priority tins, per-LAN-host isolation, TCP ACK thinning, DSCP washing, MPU, and AQM target RTT (<span class="q-mono" id="q-sqm-adv-summary">diffserv4 · dual-srchost / dsthost · RTT 100 ms</span>).</p>' +
        '      </div>' +
        '      <button type="button" class="ui secondary small button" id="q-sqm-adv-toggle" aria-expanded="false" aria-controls="q-sqm-advanced-body">' +
        '        <span id="q-sqm-adv-icon"><i data-lucide="sliders-horizontal" class="q-icon q-icon-sm"></i></span>' +
        '        <span id="q-sqm-adv-btn-lbl">Show Advanced CAKE Settings</span>' +
        '      </button>' +
        '    </div>' +
        '    <div class="q-collapsible-body" id="q-sqm-advanced-body" hidden style="margin-top:var(--q-space-4);padding-top:var(--q-space-4);border-top:1px solid var(--q-border-subtle);">' +
        '      <div class="four fields">' +
        '      <div class="field">' +
        '        <label>DiffServ Priority Tins</label>' +
        '        <div class="ui fluid selection dropdown" id="q-sqm-diffserv-dd" data-q-manual-init>' +
        '          <input type="hidden" id="q-sqm-diffserv" value="diffserv4"><i class="dropdown icon"></i><div class="text">diffserv4</div>' +
        '          <div class="menu">' +
        '            <div class="item" data-value="diffserv4">diffserv4 (Voice/Video/BestEffort/Bulk)</div>' +
        '            <div class="item" data-value="diffserv3">diffserv3 (Voice/BestEffort/Bulk)</div>' +
        '            <div class="item" data-value="diffserv8">diffserv8 (8 CS Tins)</div>' +
        '            <div class="item" data-value="besteffort">besteffort (Single Tin — Ignore DSCP)</div>' +
        '          </div>' +
        '        </div>' +
        '      </div>' +
        '      <div class="field">' +
        '        <label>Host &amp; Flow Isolation</label>' +
        '        <div class="ui fluid selection dropdown" id="q-sqm-isolation-dd" data-q-manual-init>' +
        '          <input type="hidden" id="q-sqm-isolation" value="dual_host"><i class="dropdown icon"></i><div class="text">dual_host</div>' +
        '          <div class="menu">' +
        '            <div class="item" data-value="dual_host">Dual-Host + Flow (dual-srchost / dsthost)</div>' +
        '            <div class="item" data-value="triple_isolate">Triple-Isolate (Symmetric Src+Dst)</div>' +
        '            <div class="item" data-value="hosts">Strict Per-Host Only (srchost / dsthost)</div>' +
        '            <div class="item" data-value="flows">Per-Flow Only (flows)</div>' +
        '          </div>' +
        '        </div>' +
        '      </div>' +
        '      <div class="field" id="q-sqm-mpu-field">' +
        '        <label for="q-sqm-mpu">Min Packet Unit — MPU (0–256 B)</label>' +
        '        <input id="q-sqm-mpu" type="number" class="q-mono" min="0" max="256" value="0">' +
        '        <span class="q-field-hint">0 = auto, 84 = Ethernet+IFG</span>' +
        '        <span class="q-field-error" id="q-sqm-mpu-err" hidden>Enter 0 – 256 bytes.</span>' +
        '      </div>' +
        '      <div class="field" id="q-sqm-rtt-field">' +
        '        <label for="q-sqm-rtt">AQM Target RTT (1–1000 ms)</label>' +
        '        <input id="q-sqm-rtt" type="number" class="q-mono" min="1" max="1000" value="100">' +
        '        <span class="q-field-hint">100 ms default (50 LAN/Metro, 300 Sat)</span>' +
        '        <span class="q-field-error" id="q-sqm-rtt-err" hidden>Enter 1 – 1000 ms.</span>' +
        '      </div>' +
        '    </div>' +
        '    <div style="display:flex;gap:24px;flex-wrap:wrap;margin-top:4px;">' +
        '      <div class="ui toggle checkbox" id="q-sqm-ack-chk"><input type="checkbox" id="q-sqm-ack"><label for="q-sqm-ack">Egress TCP ACK-Filter (<code>ack-filter</code>)</label></div>' +
        '      <div class="ui toggle checkbox" id="q-sqm-ecn-chk"><input type="checkbox" id="q-sqm-ecn" checked><label for="q-sqm-ecn">Ingress ECN Marking (<code>ecn</code>)</label></div>' +
        '      <div class="ui toggle checkbox" id="q-sqm-wash-chk"><input type="checkbox" id="q-sqm-wash" checked><label for="q-sqm-wash">Wash Inbound ISP DSCP (<code>wash</code>)</label></div>' +
        '    </div>' +
        '    </div>' +
        '  </div>' +
        '</form>' +

        '<div class="q-card" style="margin-top:var(--q-space-5);">' +
        '  <div class="q-card-header" style="margin-bottom:var(--q-space-3);padding-bottom:var(--q-space-2);">' +
        '    <div><h2 class="q-card-title" style="font-size:var(--q-text-base);"><i data-lucide="terminal" class="q-icon q-text-accent"></i><span>Effective CAKE Qdisc &amp; Runtime Status</span></h2></div>' +
        '  </div>' +
        '  <pre class="q-code-block" id="q-sqm-preview-code"></pre>' +
        '</div>';

      $container.html(html);
      if (Hive.icons) Hive.icons.render();
      if (Hive.ui) Hive.ui.init($container);

      $('#q-sqm-iface-dd, #q-sqm-diffserv-dd, #q-sqm-isolation-dd').dropdown({
        onChange: function () { updateLivePreviewAndKpis(readDraftFromForm()); }
      });

      populateFormFromState();
    });

    $container.on('input.qSqm', '#q-sqm-down, #q-sqm-up, #q-sqm-overhead, #q-sqm-mpu, #q-sqm-rtt', function () {
      updateLivePreviewAndKpis(readDraftFromForm());
    });

    $container.on('change.qSqm', '#q-sqm-ack, #q-sqm-ecn, #q-sqm-wash', function () {
      updateLivePreviewAndKpis(readDraftFromForm());
    });

    $container.on('change.qSqm', '#q-sqm-enabled', function () {
      var draft = readDraftFromForm();
      updateLivePreviewAndKpis(draft);
      if (Number.isInteger(draft.downloadKbps) && draft.downloadKbps >= 500 && draft.downloadKbps <= 10000000 &&
          Number.isInteger(draft.uploadKbps) && draft.uploadKbps >= 250 && draft.uploadKbps <= 10000000 &&
          Number.isInteger(draft.overheadBytes) && draft.overheadBytes >= 0 && draft.overheadBytes <= 128) {
        Hive.services.sqm.update(draft, { reason: 'inline-toggle' });
      } else {
        Hive.services.sqm.toggleEnabled(this.checked);
      }
    });

    $container.on('click.qSqm', '#q-sqm-save-btn', stageForm);
    $container.on('submit.qSqm', '#q-sqm-form', function (e) { e.preventDefault(); stageForm(); });

    $container.on('click.qSqm', '#q-sqm-adv-toggle', function () {
      state.advancedOpen = !state.advancedOpen;
      var $body = state.$root.find('#q-sqm-advanced-body');
      if (state.advancedOpen) $body.removeAttr('hidden');
      else $body.attr('hidden', true);
      $(this).attr('aria-expanded', String(state.advancedOpen));
      state.$root.find('#q-sqm-adv-btn-lbl').text(state.advancedOpen ? 'Hide Advanced CAKE Settings' : 'Show Advanced CAKE Settings');
      state.$root.find('#q-sqm-adv-icon').html('<i data-lucide="' + (state.advancedOpen ? 'chevron-up' : 'sliders-horizontal') + '" class="q-icon q-icon-sm"></i>');
      if (Hive.icons) Hive.icons.render(this);
    });

    $container.on('click.qSqm', '.q-sqm-preset-btn', function () {
      $('#q-sqm-overhead').val($(this).attr('data-overhead'));
      updateLivePreviewAndKpis(readDraftFromForm());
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

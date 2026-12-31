/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2026 Y.A.C. (yalcer)
   Project: NetBee OS (https://github.com/yalcer/NetBee)

   Hive — Security Module: NAT & Port Forward (#/security/nat)
   NetBee OS WAN Masquerade Status & Inbound DNAT Port Forwarding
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

  function getPresetDesc(p) {
    if (!p) return '';
    if (p.key === 'https') return tr('nat.preset_https_desc', 'HTTPS Web Server');
    if (p.key === 'http') return tr('nat.preset_http_desc', 'HTTP Web Server');
    if (p.key === 'ssh') return tr('nat.preset_ssh_desc', 'SSH Server');
    if (p.key === 'minecraft') return tr('nat.preset_minecraft_desc', 'Minecraft Server');
    if (p.key === 'plex') return tr('nat.preset_plex_desc', 'Plex Media Server');
    return p.desc;
  }

  var state = {
    $root: null,
    mountToken: 0,
    nat: null,
    wanConfig: null,
    interfaces: [],
    lanDevices: [],
    editingPfId: null,
    stateListener: null
  };

  var PORT_FORWARD_PRESETS = [
    { key: 'https', label: 'HTTPS (443)', proto: 'TCP', port: '443', desc: 'HTTPS Web Server' },
    { key: 'http', label: 'HTTP (80)', proto: 'TCP', port: '80', desc: 'HTTP Web Server' },
    { key: 'ha', label: 'Home Assistant (8123)', proto: 'TCP', port: '8123', desc: 'Home Assistant' },
    { key: 'ssh', label: 'SSH (22)', proto: 'TCP', port: '22', desc: 'SSH Server' },
    { key: 'minecraft', label: 'Minecraft (25565)', proto: 'TCP+UDP', port: '25565', desc: 'Minecraft Server' },
    { key: 'plex', label: 'Plex (32400)', proto: 'TCP', port: '32400', desc: 'Plex Media Server' }
  ];

  function cleanupDetachedModals() {
    $('#q-pf-modal').modal('hide').remove();
  }

  function isSingleOrRangePort(val) {
    var s = String(val || '').trim();
    if (!s || s.toLowerCase() === 'any' || s.indexOf(',') !== -1) return false;
    return Hive.validators.isPortSpec(s);
  }

  function populateDevicePicker() {
    var esc = Hive.format.escapeHtml;
    var items = '<div class="item" data-value="">' + esc(tr('nat.enter_ip_manual', 'Enter IP manually below...')) + '</div>';
    var seen = {};
    var list = Array.isArray(state.lanDevices) ? state.lanDevices : [];
    list.forEach(function (d) {
      if (!d || !d.ip || d.kind === 'vpn' || seen[d.ip]) return;
      seen[d.ip] = true;
      var name = d.displayName || d.hostname || d.profileName || d.mac || tr('nat.lan_device', 'LAN Device');
      items += '<div class="item" data-value="' + esc(d.ip) + '"><strong>' + esc(name) + '</strong> <span class="q-mono q-text-muted" style="margin-left:6px;">' + esc(d.ip) + '</span></div>';
    });
    var $dd = $('#q-pf-device-dd');
    if ($dd.length) {
      var prevVal = $('#q-pf-device').val();
      $dd.find('.menu').html(items);
      if ($dd.data('moduleDropdown')) {
        $dd.dropdown('refresh');
        if (prevVal) $dd.dropdown('set selected', prevVal);
      }
    }
  }

  function refreshLanDevices() {
    var token = state.mountToken;
    var st = Hive.store ? Hive.store.getState() : {};
    var fallback = [];
    ((st.dhcp && st.dhcp.leases) || []).forEach(function (l) {
      if (l && l.ip) fallback.push({ ip: l.ip, displayName: l.hostname || l.mac || l.ip, mac: l.mac || '', kind: 'lan' });
    });
    ((st.dhcp && st.dhcp.reservations) || []).forEach(function (r) {
      if (r && r.ip) fallback.push({ ip: r.ip, displayName: r.hostname || r.mac || r.ip, mac: r.mac || '', kind: 'lan' });
    });
    state.lanDevices = fallback;
    populateDevicePicker();

    if (Hive.services && Hive.services.devices && Hive.services.devices.listLanHints) {
      Hive.services.devices.listLanHints().then(function (list) {
        if (!state.$root || token !== state.mountToken) return;
        if (Array.isArray(list) && list.length) {
          state.lanDevices = list;
          populateDevicePicker();
        }
      }).catch(function () {});
    }
  }

  function renderModalsHtml() {
    var esc = Hive.format.escapeHtml;
    var presetBtns = PORT_FORWARD_PRESETS.map(function (p) {
      return '<button type="button" class="ui mini basic button q-pf-preset-btn" data-preset="' + esc(p.key) + '">' + esc(p.label) + '</button>';
    }).join('');
    return (
      '<div class="ui small modal" id="q-pf-modal" role="dialog" aria-labelledby="q-pf-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-pf-title"><i data-lucide="arrow-left-right" class="q-icon q-text-accent"></i><span id="q-pf-heading">' + esc(tr('nat.add_pf_title', 'Add Port Forward')) + '</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="' + esc(tr('common.close', 'Close')) + '"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <form class="ui form" id="q-pf-form" novalidate>' +
      '      <div class="field">' +
      '        <label>' + esc(tr('nat.quick_presets', 'Quick Service Presets')) + '</label>' +
      '        <div style="display:flex;gap:6px;flex-wrap:wrap;">' + presetBtns + '</div>' +
      '      </div>' +
      '      <div class="two fields">' +
      '        <div class="field"><label>' + esc(tr('nat.field_protocol', 'Protocol')) + '</label>' +
      '          <div class="ui fluid selection dropdown" id="q-pf-proto-dd">' +
      '            <input type="hidden" id="q-pf-proto" value="TCP"><i class="dropdown icon"></i><div class="text">TCP</div>' +
      '            <div class="menu">' +
      '              <div class="item" data-value="TCP">TCP</div>' +
      '              <div class="item" data-value="UDP">UDP</div>' +
      '              <div class="item" data-value="TCP+UDP">TCP + UDP</div>' +
      '            </div>' +
      '          </div>' +
      '        </div>' +
      '        <div class="field required" id="q-pf-ext-field">' +
      '          <label for="q-pf-ext">' + esc(tr('nat.field_ext_port', 'External WAN Port / Range')) + '</label>' +
      '          <input id="q-pf-ext" type="text" class="q-mono" placeholder="' + esc(tr('nat.ext_port_placeholder', '8443 or 8000-8010')) + '">' +
      '          <span class="q-field-error" id="q-pf-ext-err" hidden>' + esc(tr('nat.ext_port_err', 'Enter a port (1-65535) or range (8000-8010).')) + '</span>' +
      '        </div>' +
      '      </div>' +
      '      <div class="field">' +
      '        <label>' + esc(tr('nat.field_pick_device', 'Pick Connected LAN Device (Optional)')) + '</label>' +
      '        <div class="ui fluid search selection dropdown" id="q-pf-device-dd" data-q-manual-init>' +
      '          <input type="hidden" id="q-pf-device" value=""><i class="dropdown icon"></i><div class="default text">' + esc(tr('nat.pick_device_placeholder', 'Select a LAN device to auto-fill IP...')) + '</div>' +
      '          <div class="menu"><div class="item" data-value="">' + esc(tr('nat.enter_ip_manual', 'Enter IP manually below...')) + '</div></div>' +
      '        </div>' +
      '      </div>' +
      '      <div class="two fields">' +
      '        <div class="field required" id="q-pf-ip-field">' +
      '          <label for="q-pf-ip">' + esc(tr('nat.field_target_ip', 'Internal LAN Target IPv4')) + '</label>' +
      '          <input id="q-pf-ip" type="text" class="q-mono" placeholder="192.168.10.20">' +
      '          <span class="q-field-error" id="q-pf-ip-err" hidden>' + esc(tr('nat.target_ip_err', 'Enter a valid IPv4 host address.')) + '</span>' +
      '        </div>' +
      '        <div class="field" id="q-pf-tport-field">' +
      '          <label for="q-pf-tport">' + esc(tr('nat.field_target_port', 'Internal Target Port')) + '</label>' +
      '          <input id="q-pf-tport" type="text" class="q-mono" placeholder="' + esc(tr('nat.target_port_placeholder', 'Same as external (or 1-65535)')) + '">' +
      '          <span class="q-field-error" id="q-pf-tport-err" hidden>' + esc(tr('nat.target_port_err', 'Enter a single port 1-65535 (leave blank for port ranges).')) + '</span>' +
      '        </div>' +
      '      </div>' +
      '      <div class="two fields">' +
      '        <div class="field" id="q-pf-src-field">' +
      '          <label for="q-pf-src">' + esc(tr('nat.field_allowed_src', 'Allowed Source IPv4 / CIDR (Optional)')) + ' <button type="button" class="q-help-tip" data-q-popup data-content="' + esc(tr('nat.allowed_src_tip', 'Restricts who on the internet can reach this forwarded port (e.g. an office IP or subnet). Leave empty to allow any WAN client.')) + '" aria-label="' + esc(tr('nat.help_allowed_src_aria', 'Help: Allowed Source IP')) + '">?</button></label>' +
      '          <input id="q-pf-src" type="text" class="q-mono" placeholder="' + esc(tr('nat.allowed_src_placeholder', 'Any WAN source (or 203.0.113.0/24)')) + '">' +
      '          <span class="q-field-error" id="q-pf-src-err" hidden>' + esc(tr('nat.allowed_src_err', 'Enter a valid IPv4 address or CIDR, or leave blank.')) + '</span>' +
      '        </div>' +
      '        <div class="field">' +
      '          <label for="q-pf-desc">' + esc(tr('common.description', 'Description')) + '</label>' +
      '          <input id="q-pf-desc" type="text" placeholder="' + esc(tr('nat.desc_placeholder', 'Home HTTPS reverse proxy')) + '">' +
      '        </div>' +
      '      </div>' +
      '      <div class="field">' +
      '        <div style="display:inline-flex;align-items:center;gap:6px;"><div class="ui toggle checkbox" id="q-pf-loopback-chk"><input type="checkbox" id="q-pf-loopback" checked><label for="q-pf-loopback">' + esc(tr('nat.field_loopback', 'Enable NAT Loopback (Hairpin NAT)')) + '</label></div><button type="button" class="q-help-tip" data-q-popup data-content="' + esc(tr('nat.loopback_tip', 'Allows devices inside your home LAN to connect to this forwarded service using your public WAN IP or DDNS domain name.')) + '" aria-label="' + esc(tr('nat.help_loopback_aria', 'Help: NAT Loopback')) + '">?</button></div>' +
      '      </div>' +
      '      <div class="field" style="margin-bottom:0;">' +
      '        <div class="ui toggle checkbox" id="q-pf-enabled-chk"><input type="checkbox" id="q-pf-enabled" checked><label for="q-pf-enabled">' + esc(tr('nat.field_enabled', 'Rule enabled (automatically allows inbound traffic to this port)')) + '</label></div>' +
      '      </div>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions">' +
      '    <button type="button" class="ui secondary cancel button">' + esc(tr('common.cancel', 'Cancel')) + '</button>' +
      '    <button type="button" class="ui primary button" id="q-pf-save-btn">' + esc(tr('nat.save_pf', 'Save Port Forward')) + '</button>' +
      '  </div>' +
      '</div>'
    );
  }

  function renderTables() {
    if (!state.$root || !state.nat) return;
    var esc = Hive.format.escapeHtml;
    var wanCfg = state.wanConfig || {};
    var wanMode = (wanCfg.mode || 'dhcp').toUpperCase();
    var baseWanIf = wanCfg.interface || 'eth1';
    var wanVlanActive = Boolean(wanCfg.vlanEnabled || wanCfg.mode === 'ont_vlan');
    var wanVlanSuffix = wanVlanActive && Number(wanCfg.vlanId || 0) > 0 ? ('.' + Number(wanCfg.vlanId)) : '';
    var wanDev = wanCfg.mode === 'pppoe' || wanCfg.mode === 'ont_vlan'
      ? 'ppp0 (' + baseWanIf + wanVlanSuffix + ')'
      : (baseWanIf + wanVlanSuffix);

    state.$root.find('#q-nat-wan-summary').html(
      '<span class="ui label q-net-wan q-badge-square q-mono">' + esc(wanDev) + '</span> ' +
      '<span class="q-text-secondary" style="margin-left:6px;">' + esc(tr('nat.wan_mode_label', 'Mode:')) + ' <strong class="q-mono">' + esc(wanMode) + '</strong> · ' + esc(tr('nat.wan_auto_nat_active', 'Automatic outbound NAT active on WAN uplink')) + '</span>'
    );

    var list = state.nat.portForwards || [];
    state.$root.find('[data-nat-count="dnat"]').text(list.length);

    if (!list.length) {
      var $natBody = state.$root.find('#q-nat-dnat-tbody');
      $natBody.html(Hive.ui.renderEmptyRow({
        colspan: 7,
        icon: 'arrow-left-right',
        title: tr('nat.empty_title', 'No inbound port forwards configured'),
        message: tr('nat.empty_msg', 'All unsolicited inbound WAN traffic is safely dropped. Forward a port only when hosting a service on your LAN.'),
        ctaLabel: tr('nat.add_pf_title', 'Add Port Forward'),
        ctaTrigger: '#q-add-pf-btn'
      }));
      if (Hive.icons) Hive.icons.render(state.$root[0]);
      return;
    }

    var dnatRows = list
      .map(function (r) {
        var srcLabel = r.sourceCidr ? '<span class="q-mono">' + esc(r.sourceCidr) + '</span>' : '<span class="q-text-muted">' + esc(tr('nat.any_wan', 'Any WAN')) + '</span>';
        var tgtPort = r.intPortRaw === 0 ? esc(r.extPort) : esc(r.targetPort || r.extPort);
        var loopbackBadge = r.natLoopback
          ? ' <span class="ui mini label q-status-info q-badge-square q-mono" style="margin-left:6px;" title="' + esc(tr('nat.loopback_badge_tip', 'Hairpin NAT / NAT Loopback enabled on LAN')) + '">' + esc(tr('nat.badge_loopback', 'LOOPBACK')) + '</span>'
          : '';
        return (
          '<tr class="' + (r.enabled ? '' : 'q-rule-disabled') + '">' +
          '  <td><span class="ui label q-net-wan q-badge-square q-mono">WAN</span></td>' +
          '  <td class="q-mono">' + esc(r.protocol) + '</td>' +
          '  <td class="q-mono"><strong>:' + esc(r.extPort) + '</strong></td>' +
          '  <td>' + srcLabel + '</td>' +
          '  <td class="q-mono">' + esc(r.targetIp) + '<span class="q-text-muted">:</span>' + tgtPort + loopbackBadge + '<span class="q-rule-desc">' + esc(r.description) + '</span></td>' +
          '  <td><div class="ui fitted toggle checkbox q-pf-toggle" data-id="' + esc(r.id) + '"><input type="checkbox"' + (r.enabled ? ' checked' : '') + ' aria-label="' + esc(tr('nat.toggle_pf_aria', { port: r.extPort }, 'Toggle port forward {port}')) + '"><label></label></div></td>' +
          '  <td><div class="q-row-actions">' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-pf-edit-btn" data-id="' + esc(r.id) + '" aria-label="' + esc(tr('nat.edit_pf_aria', 'Edit port forward')) + '"><i data-lucide="pencil" class="q-icon q-icon-sm"></i></button>' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-pf-del-btn" data-id="' + esc(r.id) + '" aria-label="' + esc(tr('nat.delete_pf_aria', 'Delete port forward')) + '"><i data-lucide="trash-2" class="q-icon q-icon-sm q-text-danger"></i></button>' +
          '  </div></td>' +
          '</tr>'
        );
      })
      .join('');
    state.$root.find('#q-nat-dnat-tbody').html(dnatRows);

    if (Hive.icons) Hive.icons.render();
    state.$root.find('#q-nat-dnat-tbody .ui.checkbox').checkbox();
  }

  function syncTargetPortState() {
    var extVal = $.trim($('#q-pf-ext').val());
    var isRange = extVal.indexOf('-') !== -1;
    var $tport = $('#q-pf-tport');
    $tport.prop('disabled', isRange);
    if (isRange) {
      $tport.val('');
      $tport.attr('placeholder', tr('nat.target_port_range_preserved', '1:1 range preserved'));
    } else {
      $tport.attr('placeholder', tr('nat.target_port_placeholder', 'Same as external (or 1-65535)'));
    }
  }

  function openPfModal(id) {
    state.editingPfId = id || null;
    var r = id ? (state.nat.portForwards || []).find(function (x) { return x.id === id; }) : null;
    $('#q-pf-heading').text(r ? tr('nat.edit_pf_title', 'Edit Port Forward') : tr('nat.add_pf_title', 'Add Port Forward'));
    $('#q-pf-proto-dd').dropdown('set selected', r ? r.protocol : 'TCP');
    $('#q-pf-ext').val(r ? r.extPort : '');
    $('#q-pf-ip').val(r ? r.targetIp : '');
    $('#q-pf-tport').val(r && r.intPortRaw > 0 ? String(r.intPortRaw) : '');
    $('#q-pf-src').val(r ? (r.sourceCidr || '') : '');
    $('#q-pf-desc').val(r ? r.description : '');
    $('#q-pf-loopback-chk').checkbox(r ? (r.natLoopback ? 'set checked' : 'set unchecked') : 'set checked');
    $('#q-pf-enabled-chk').checkbox(!r || r.enabled ? 'set checked' : 'set unchecked');
    syncTargetPortState();
    populateDevicePicker();
    if (!$('#q-pf-device-dd').data('moduleDropdown')) {
      $('#q-pf-device-dd').dropdown({
        fullTextSearch: true,
        onChange: function (val) {
          if (val) {
            $('#q-pf-ip').val(val);
            $('#q-pf-ip-field').removeClass('error');
            $('#q-pf-ip-err').attr('hidden', true);
          }
        }
      });
    }
    if (r && r.targetIp) {
      $('#q-pf-device-dd').dropdown('set selected', r.targetIp);
    } else {
      $('#q-pf-device-dd').dropdown('clear');
    }

    $('#q-pf-ext-field, #q-pf-ip-field, #q-pf-tport-field, #q-pf-src-field').removeClass('error');
    $('#q-pf-ext-err').text(tr('nat.ext_port_err', 'Enter a port (1-65535) or range (8000-8010).')).attr('hidden', true);
    $('#q-pf-ip-err, #q-pf-tport-err, #q-pf-src-err').attr('hidden', true);
    Hive.ui.openModal('#q-pf-modal');
  }

  function savePfModal() {
    var v = Hive.validators;
    var protocol = $('#q-pf-proto').val() || 'TCP';
    var extPort = $.trim($('#q-pf-ext').val());
    var targetIp = $.trim($('#q-pf-ip').val());
    var targetPortRaw = $.trim($('#q-pf-tport').val());
    var sourceCidr = $.trim($('#q-pf-src').val());
    var description = $.trim($('#q-pf-desc').val()) || tr('nat.default_pf_desc', { proto: protocol, extPort: extPort, targetIp: targetIp }, 'Port Forward {proto}/{extPort} -> {targetIp}');
    var natLoopback = $('#q-pf-loopback').is(':checked');
    var enabled = $('#q-pf-enabled').is(':checked');

    var ok = true;
    $('#q-pf-ext-field, #q-pf-ip-field, #q-pf-tport-field, #q-pf-src-field').removeClass('error');
    $('#q-pf-ext-err, #q-pf-ip-err, #q-pf-tport-err, #q-pf-src-err').attr('hidden', true);

    if (!isSingleOrRangePort(extPort)) {
      $('#q-pf-ext-field').addClass('error');
      $('#q-pf-ext-err').text(tr('nat.ext_port_err', 'Enter a port (1-65535) or range (8000-8010).')).removeAttr('hidden');
      ok = false;
    }
    if (!v.isIPv4(targetIp)) {
      $('#q-pf-ip-field').addClass('error');
      $('#q-pf-ip-err').removeAttr('hidden');
      ok = false;
    }
    var isRange = extPort.indexOf('-') !== -1;
    if (!isRange && targetPortRaw !== '' && !v.isPortNumber(targetPortRaw)) {
      $('#q-pf-tport-field').addClass('error');
      $('#q-pf-tport-err').removeAttr('hidden');
      ok = false;
    }
    if (sourceCidr !== '' && !v.isIPv4OrCIDR(sourceCidr)) {
      $('#q-pf-src-field').addClass('error');
      $('#q-pf-src-err').removeAttr('hidden');
      ok = false;
    }
    if (!ok) return;

    var intPortNum = !isRange && targetPortRaw !== '' ? Number(targetPortRaw) : 0;

    function parsePortRange(spec) {
      var parts = String(spec || '').split('-');
      var lo = Number(parts[0]);
      var hi = parts.length > 1 ? Number(parts[1]) : lo;
      return [lo, hi];
    }
    function protosOverlap(a, b) {
      var pa = String(a || '').toUpperCase();
      var pb = String(b || '').toUpperCase();
      if (pa === 'TCP+UDP' || pa === 'BOTH' || pb === 'TCP+UDP' || pb === 'BOTH') return true;
      return pa === pb;
    }

    if (enabled) {
      var nextRange = parsePortRange(extPort);
      var conflict = (state.nat && state.nat.portForwards || []).find(function (other) {
        if (!other || !other.enabled || other.id === state.editingPfId) return false;
        if (!protosOverlap(protocol, other.protocol)) return false;
        var oRange = parsePortRange(other.extPort);
        return nextRange[0] <= oRange[1] && oRange[0] <= nextRange[1];
      });
      if (conflict) {
        $('#q-pf-ext-field').addClass('error');
        $('#q-pf-ext-err').text(
          tr('nat.port_overlap_err', { desc: (conflict.description || conflict.extPort), proto: conflict.protocol, port: conflict.extPort }, 'External port overlaps active rule "{desc}" ({proto}/{port}).')
        ).removeAttr('hidden');
        return;
      }

      var wgCfg = Hive.store && Hive.store.getState().vpn && Hive.store.getState().vpn.wireguard;
      var wgPort = Number((wgCfg && wgCfg.listenPort) || 51820);
      if (wgCfg && wgCfg.enabled && protosOverlap(protocol, 'UDP') && nextRange[0] <= wgPort && wgPort <= nextRange[1]) {
        Hive.ui.notify({
          title: tr('nat.wg_conflict_title', 'WireGuard Port Conflict'),
          message: tr('nat.wg_conflict_msg', { port: wgPort }, 'Forwarding WAN UDP/{port} intercepts traffic before NetBee\'s own WireGuard server (wg0). Use a different external port or change wg0\'s listen port.'),
          type: 'warning',
          displayTime: 7000
        });
      }
    }

    Hive.services.nat
      .savePortForward({
        id: state.editingPfId,
        protocol: protocol,
        extPort: extPort,
        targetIp: targetIp,
        targetPort: intPortNum > 0 ? String(intPortNum) : extPort,
        intPortRaw: intPortNum,
        sourceCidr: sourceCidr,
        natLoopback: natLoopback,
        description: description,
        enabled: enabled
      })
      .then(function () {
        $('#q-pf-modal').modal('hide');
        Hive.ui.notify({
          title: tr('nat.pf_saved_title', 'Port Forward Saved'),
          message: tr('nat.pf_saved_msg', 'Port forwarding rule queued — click Apply to activate.'),
          type: 'success'
        });
      });
  }

  function loadAndRender() {
    var token = state.mountToken;
    Hive.services.nat.getOverview().then(function (data) {
      if (!state.$root || token !== state.mountToken) return;
      state.nat = data.nat;
      state.wanConfig = data.wanConfig;
      state.interfaces = data.interfaces || [];
      renderTables();
    });
  }

  function mount($container) {
    state.mountToken += 1;
    var token = state.mountToken;
    state.$root = $container;
    cleanupDetachedModals();

    Hive.services.nat.getOverview().then(function (data) {
      if (!state.$root || token !== state.mountToken) return;
      state.nat = data.nat;
      state.wanConfig = data.wanConfig;
      state.interfaces = data.interfaces || [];
      var esc = Hive.format.escapeHtml;

      var html =
        '<div class="q-page-header">' +
        '  <div>' +
        '    <h1 class="q-page-title">' + esc(tr('nat.page_title', 'NAT & Port Forward')) + '</h1>' +
        '    <p class="q-page-subtitle">' + esc(tr('nat.page_subtitle', 'Forward external internet ports to devices on your home network with optional NAT loopback and source IP restrictions.')) + '</p>' +
        '  </div>' +
        '</div>' +

        // Outbound Masquerade Architecture Card
        '<div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '  <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;">' +
        '    <div>' +
        '      <h2 class="q-card-title" style="margin-bottom:4px;"><i data-lucide="shield-check" class="q-icon q-text-accent"></i><span>' + esc(tr('nat.outbound_title', 'Outbound Internet NAT')) + '</span></h2>' +
        '      <div id="q-nat-wan-summary"></div>' +
        '    </div>' +
        '    <span class="ui label q-status-success q-mono">' + esc(tr('nat.auto_nat_active', 'Auto-NAT Active')) + '</span>' +
        '  </div>' +
        '  <p class="q-text-secondary" style="margin:var(--q-space-3) 0 0;font-size:12.5px;">' + esc(tr('nat.outbound_desc', 'Outbound LAN and WireGuard traffic is automatically translated across your active WAN connection (DHCP, Static, PPPoE, or Fiber VLAN). Enabled port forwards automatically permit matching inbound traffic.')) + '</p>' +
        '</div>' +

        // Port Forwarding Table Card
        '<div class="q-card">' +
        '  <div class="q-card-header">' +
        '    <div>' +
        '      <h2 class="q-card-title">' + esc(tr('nat.rules_title', 'Port Forwarding Rules')) + ' <span class="ui label q-mono" data-nat-count="dnat" style="margin-left:6px;">0</span></h2>' +
        '      <p class="q-card-subtitle">' + esc(tr('nat.rules_subtitle', 'Route incoming TCP/UDP ports or ranges to internal LAN devices with optional source filtering and NAT loopback.')) + '</p>' +
        '    </div>' +
        '    <button type="button" class="ui primary small button" id="q-add-pf-btn"><i data-lucide="plus" class="q-icon q-icon-sm"></i><span>' + esc(tr('nat.add_pf_title', 'Add Port Forward')) + '</span></button>' +
        '  </div>' +
        '  <div class="q-table-wrap">' +
        '    <table class="ui selectable striped table">' +
        '      <thead><tr><th style="width:104px;">' + esc(tr('nat.col_ingress', 'Ingress')) + '</th><th style="width:92px;">' + esc(tr('nat.col_proto', 'Proto')) + '</th><th style="width:124px;">' + esc(tr('nat.col_ext_port', 'Ext Port')) + '</th><th>' + esc(tr('nat.col_allowed_src', 'Allowed Source')) + '</th><th>' + esc(tr('nat.col_target_desc', 'Internal Target & Description')) + '</th><th style="width:66px;">' + esc(tr('common.state', 'State')) + '</th><th style="width:86px;">' + esc(tr('common.edit', 'Edit')) + '</th></tr></thead>' +
        '      <tbody id="q-nat-dnat-tbody"></tbody>' +
        '    </table>' +
        '  </div>' +
        '</div>' +
        renderModalsHtml();

      $container.html(html);
      if (Hive.icons) Hive.icons.render($container[0]);
      if (Hive.ui) Hive.ui.init($container);
      renderTables();
      refreshLanDevices();
    }).catch(function (err) {
      if (!state.$root || token !== state.mountToken) return;
      Hive.ui.renderErrorState($container, {
        title: tr('nat.load_err_title', 'Failed to Load NAT & Port Forward'),
        message: (err && err.message) || tr('nat.load_err_msg', 'Could not load port forwarding configuration.'),
        onRetry: function () { mount($container); }
      });
    });

    $(document).on('click.qNatModal', '.q-pf-preset-btn', function () {
      var key = $(this).attr('data-preset');
      var preset = PORT_FORWARD_PRESETS.find(function (p) { return p.key === key; });
      if (!preset) return;
      $('#q-pf-proto-dd').dropdown('set selected', preset.proto);
      $('#q-pf-ext').val(preset.port);
      $('#q-pf-tport').val('');
      var curDesc = $.trim($('#q-pf-desc').val());
      var isPresetDesc = !curDesc || PORT_FORWARD_PRESETS.some(function (p) { return p.desc === curDesc || getPresetDesc(p) === curDesc; });
      if (isPresetDesc) {
        $('#q-pf-desc').val(getPresetDesc(preset));
      }
      syncTargetPortState();
    });

    $container.on('click.qNat', '#q-add-pf-btn', function () { openPfModal(null); });
    $container.on('click.qNat', '.q-pf-edit-btn', function () { openPfModal($(this).attr('data-id')); });

    $container.on('change.qNat', '.q-pf-toggle input', function () {
      var $toggle = $(this).closest('.q-pf-toggle');
      var id = $toggle.attr('data-id');
      var enabled = this.checked;
      $toggle.closest('tr').toggleClass('q-rule-disabled', !enabled);
      Hive.services.nat.togglePortForward(id, enabled);
    });

    $container.on('click.qNat', '.q-pf-del-btn', function () {
      var id = $(this).attr('data-id');
      var rule = (state.nat && state.nat.portForwards || []).find(function (r) { return r.id === id; });
      var label = (rule && (rule.description || (rule.protocol + '/' + rule.extPort))) || tr('nat.this_pf', 'this port forward');
      Hive.ui.confirm({
        title: tr('nat.delete_pf_confirm_title', 'Delete Port Forward'),
        message: tr('nat.delete_pf_confirm_msg', { label: label }, 'Stage deletion of "{label}"? Click Apply to remove it from WAN.'),
        confirmText: tr('nat.remove_rule_btn', 'Remove Rule'),
        danger: true,
        onConfirm: function () {
          Hive.services.nat.deletePortForward(id).then(function () {
            Hive.ui.notify({
              title: tr('nat.pf_removed_title', 'Port Forward Removed'),
              message: tr('nat.pf_removed_msg', 'Rule deletion staged — click Apply to activate.'),
              type: 'warning'
            });
          });
        }
      });
    });

    $(document).on('input.qNatModal', '#q-pf-ext', syncTargetPortState);
    $(document).on('click.qNatModal', '#q-pf-save-btn', savePfModal);
    $(document).on('submit.qNatModal', '#q-pf-form', function (e) { e.preventDefault(); savePfModal(); });

    state.stateListener = function (e) {
      var reason = e && e.detail ? e.detail.reason : '';
      if (Hive.store.isRuntimeOnlyReason(reason)) return;
      if (reason === 'inline-toggle') {
        Hive.services.nat.getOverview().then(function (data) { state.nat = data.nat; });
        return;
      }
      loadAndRender();
    };
    window.addEventListener('hive:statechange', state.stateListener);
  }

  function unmount() {
    state.mountToken += 1;
    $(document).off('.qNatModal');
    cleanupDetachedModals();
    if (state.stateListener) {
      window.removeEventListener('hive:statechange', state.stateListener);
      state.stateListener = null;
    }
    if (state.$root) {
      state.$root.off('.qNat');
      state.$root = null;
    }
  }

  Hive.router.register('/security/nat', {
    title: 'NAT & Port Forward',
    group: 'Security',
    mount: mount,
    unmount: unmount
  });
})(window, window.jQuery);

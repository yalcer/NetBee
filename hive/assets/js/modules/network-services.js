/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2027 Y.A.C. (yalcer)
   Project: NetBeeRF (https://github.com/yalcer/NetBee)

   Hive — DHCP & DNS Services (#/network/services)
   Single-LAN DHCP Pool, Static Leases, Upstreams, Cache & Rewrites.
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
    dhcp: null,
    dns: null,
    interfaces: [],
    dhcpInterfaces: [],
    leaseSearch: '',
    editingScopeId: null,
    editingResId: null,
    editingDnsId: null,
    stateListener: null
  };

  function cleanupDetachedModals() {
    $('#q-scope-modal, #q-res-modal, #q-dns-ov-modal').modal('hide').remove();
  }

  function notifyError(title, err) {
    Hive.ui.notify({
      title: title || tr('netsvc.err_request_failed', 'Request Failed'),
      message: (err && err.message) || String(err || tr('netsvc.err_unexpected', 'Unexpected error.')),
      type: 'error'
    });
  }

  function decodeCertificateChain(value) {
    if (!value) return '';
    try {
      return window.atob(value);
    } catch (_err) {
      return '';
    }
  }

  function validUpstreamResolver(val) {
    var s = String(val || '').trim();
    if (!s) return false;
    if (s.charAt(0) === '#') return true;
    // Support domain-scoped upstreams like [/lan/]192.168.10.2
    if (s.charAt(0) === '[' && s.indexOf('/]') !== -1) {
      var closeIdx = s.indexOf('/]');
      var domSpec = s.slice(1, closeIdx + 1);
      var rest = s.slice(closeIdx + 2).trim();
      if (domSpec !== '//' && !/^\/[^/\s]+(\/[^/\s]+)*\/$/.test(domSpec)) return false;
      if (rest === '#') return true;
      s = rest;
    }
    if (Hive.validators.isIPv4(s) || Hive.validators.isIPv6(s)) return true;
    // IPv4:port
    var v4Port = s.match(/^(\d+\.\d+\.\d+\.\d+):(\d{1,5})$/);
    if (v4Port) {
      return Hive.validators.isIPv4(v4Port[1]) && Hive.validators.isPortNumber(Number(v4Port[2]));
    }
    // [IPv6]:port
    var v6Port = s.match(/^\[([0-9a-fA-F:]+)\]:(\d{1,5})$/);
    if (v6Port) {
      return Hive.validators.isIPv6(v6Port[1]) && Hive.validators.isPortNumber(Number(v6Port[2]));
    }
    return /^(udp|tcp|tls|https):\/\/\S+$/i.test(s);
  }

  function validBootstrapResolver(val) {
    var s = String(val || '').trim();
    if (Hive.validators.isIPv4(s) || Hive.validators.isIPv6(s)) return true;
    var v4Port = s.match(/^(\d+\.\d+\.\d+\.\d+):(\d{1,5})$/);
    if (v4Port) return Hive.validators.isIPv4(v4Port[1]) && Hive.validators.isPortNumber(Number(v4Port[2]));
    var v6Port = s.match(/^\[([0-9a-fA-F:]+)\]:(\d{1,5})$/);
    return Boolean(v6Port && Hive.validators.isIPv6(v6Port[1]) && Hive.validators.isPortNumber(Number(v6Port[2])));
  }

  function setDropdownValue($dd, value) {
    if (!$dd || !$dd.length) return;
    if (!$dd.data('moduleDropdown')) {
      $dd.dropdown({ fullTextSearch: 'exact' });
    }
    $dd.dropdown('set selected', String(value || ''));
  }

  function fallbackDhcpInterfaces() {
    return (state.interfaces || [])
      .map(function (i) {
        if (!i || !i.device) return null;
        return {
          name: i.device,
          mac: i.mac || '',
          mtu: Number(i.mtu || 0),
          ipv4: i.ipv4 && i.ipv4 !== '—' ? [i.ipv4] : [],
          ipv6: i.ipv6 && i.ipv6 !== '—' ? [i.ipv6] : [],
          gateway: i.gateway && i.gateway !== '—' ? i.gateway : '',
          flags: i.status === 'up' ? 'UP' : 'DOWN',
          up: i.status === 'up'
        };
      })
      .filter(Boolean);
  }

  function populateDhcpInterfaceDropdown(list, preserveSelection) {
    if (!state.$root) return;
    var esc = Hive.format.escapeHtml;
    var items = Array.isArray(list) ? list : [];
    state.dhcpInterfaces = items;

    var $dd = state.$root.find('#q-dhcp-iface-dd');
    var $input = state.$root.find('#q-dhcp-iface');
    var $menu = $dd.find('.menu');
    var prevVal = $.trim($input.val());

    var menuHtml = items
      .map(function (item) {
        var primaryIp = Array.isArray(item.ipv4) && item.ipv4.length ? item.ipv4[0] : '';
        return (
          '<div class="item" data-value="' + esc(item.name) + '">' +
          '<span class="q-mono">' + esc(item.name) + '</span>' +
          (primaryIp ? ' <span class="q-text-muted q-mono" style="margin-left:6px;font-size:12px;">' + esc(primaryIp) + '</span>' : '') +
          '</div>'
        );
      })
      .join('');

    $menu.html(menuHtml);

    if ($dd.data('moduleDropdown')) {
      $dd.dropdown('refresh');
    } else {
      $dd.dropdown({ fullTextSearch: 'exact' });
    }

    var names = items.map(function (item) { return item.name; });
    var target = '';
    if (preserveSelection && prevVal && names.indexOf(prevVal) !== -1) {
      target = prevVal;
    } else {
      var scopeIface = (state.dhcp && state.dhcp.scopes && state.dhcp.scopes[0] && state.dhcp.scopes[0].iface) || 'eth0';
      if (names.indexOf(scopeIface) !== -1) {
        target = scopeIface;
      } else if (names.length) {
        target = names[0];
      }
    }

    if (target) {
      $dd.dropdown('set selected', target);
    } else {
      $input.val('');
      $dd.dropdown('clear');
    }
  }

  function renderDhcpInterfacesTable(list) {
    var esc = Hive.format.escapeHtml;
    if (!Array.isArray(list) || !list.length) {
      return '<div class="q-text-muted">' + esc(tr('netsvc.dhcp_ifaces_empty', 'No DHCP-capable network interfaces reported by NetBee DHCP.')) + '</div>';
    }
    var rows = list
      .map(function (item) {
        var v4 = Array.isArray(item.ipv4) && item.ipv4.length ? item.ipv4.join(', ') : '—';
        var v6 = Array.isArray(item.ipv6) && item.ipv6.length ? item.ipv6.join(', ') : '—';
        var badge = item.up
          ? '<span class="ui mini label q-status-success">' + esc(tr('netsvc.iface_up', 'UP')) + '</span>'
          : '<span class="ui mini label q-status-warning">' + esc(tr('netsvc.iface_down', 'DOWN')) + '</span>';
        var flagsText = item.flags ? ' <span class="q-text-muted q-mono" style="font-size:11px;">' + esc(item.flags) + '</span>' : '';
        return (
          '<tr>' +
          '  <td class="q-mono"><strong>' + esc(item.name) + '</strong></td>' +
          '  <td class="q-mono q-text-secondary">' + esc(item.mac || '—') + '</td>' +
          '  <td class="q-mono">' + esc(v4) + '</td>' +
          '  <td class="q-mono q-text-secondary">' + esc(v6) + '</td>' +
          '  <td class="q-mono">' + esc(item.gateway || '—') + '</td>' +
          '  <td>' + badge + flagsText + '</td>' +
          '</tr>'
        );
      })
      .join('');

    return (
      '<div class="q-table-wrap">' +
      '  <table class="ui compact striped table" style="margin:0;">' +
      '    <thead><tr><th>' + esc(tr('netsvc.col_name', 'Name')) + '</th><th>MAC</th><th>IPv4</th><th>IPv6</th><th>' + esc(tr('netsvc.col_gateway', 'Gateway')) + '</th><th>' + esc(tr('netsvc.col_state_flags', 'State / Flags')) + '</th></tr></thead>' +
      '    <tbody>' + rows + '</tbody>' +
      '  </table>' +
      '</div>'
    );
  }

  function renderDhcpFindResult(iface, response) {
    var esc = Hive.format.escapeHtml;
    var data = (response && (response.data || response.result)) || response || {};
    var v4 = data.v4 || {};
    var v6 = data.v6 || {};
    var v4Other = v4.other_server || {};
    var v4Static = v4.static_ip || {};
    var v6Other = v6.other_server || {};

    function otherServerBadge(foundVal) {
      var norm = String(foundVal || '').toLowerCase();
      if (norm === 'no' || norm === 'false') return '<span class="ui mini label q-status-success">' + esc(tr('netsvc.diag_no_other_server', 'No Other Server')) + '</span>';
      if (norm === 'yes' || norm === 'true') return '<span class="ui mini label q-status-warning">' + esc(tr('netsvc.diag_other_server_found', 'Other Server Found')) + '</span>';
      if (norm === 'error') return '<span class="ui mini label q-status-danger">' + esc(tr('netsvc.diag_probe_error', 'Probe Error')) + '</span>';
      return '<span class="ui mini label">' + esc(foundVal || tr('common.unknown', 'Unknown')) + '</span>';
    }

    function staticIpBadge(staticVal) {
      var norm = String(staticVal || '').toLowerCase();
      if (norm === 'yes' || norm === 'true') return '<span class="ui mini label q-status-success">' + esc(tr('netsvc.diag_static_ip', 'Static IP')) + '</span>';
      if (norm === 'no' || norm === 'false') return '<span class="ui mini label q-status-warning">' + esc(tr('netsvc.diag_non_static', 'Non-Static')) + '</span>';
      if (norm === 'error') return '<span class="ui mini label q-status-danger">' + esc(tr('netsvc.diag_check_error', 'Check Error')) + '</span>';
      return '<span class="ui mini label">' + esc(staticVal || tr('common.unknown', 'Unknown')) + '</span>';
    }

    return (
      '<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:10px;">' +
      '  <span class="q-text-secondary" style="font-size:12px;">' + esc(tr('netsvc.diag_probe_completed', { iface: iface }, 'Active DHCP probe completed on {iface}')) + '</span>' +
      '</div>' +
      '<div class="q-diag-cards">' +
      '  <div class="q-diag-card">' +
      '    <div class="q-diag-card-head"><span class="q-diag-card-title">' + esc(tr('netsvc.diag_v4_other_title', 'DHCPv4 Other Server')) + '</span>' + otherServerBadge(v4Other.found) + '</div>' +
      (v4Other.error ? '<div class="q-text-danger" style="font-size:12px;">' + esc(v4Other.error) + '</div>' : '<div class="q-text-muted" style="font-size:12px;">' + esc(String(v4Other.found || '').toLowerCase() === 'yes' ? tr('netsvc.diag_v4_other_yes', 'Another DHCPv4 server responded on this link.') : tr('netsvc.diag_v4_other_no', 'No conflicting DHCPv4 server detected.')) + '</div>') +
      '  </div>' +
      '  <div class="q-diag-card">' +
      '    <div class="q-diag-card-head"><span class="q-diag-card-title">' + esc(tr('netsvc.diag_v4_static_title', 'Static IPv4 Status')) + '</span>' + staticIpBadge(v4Static.static) + '</div>' +
      '    <div class="q-mono" style="font-size:12px;">' + esc(v4Static.ip || (String(v4Static.static || '').toLowerCase() === 'yes' ? tr('netsvc.diag_v4_static_confirmed', 'Static IPv4 confirmed on interface') : tr('netsvc.diag_v4_none_reported', 'No IPv4 reported'))) + '</div>' +
      (v4Static.error ? '<div class="q-text-danger" style="font-size:12px;">' + esc(v4Static.error) + '</div>' : '') +
      '  </div>' +
      '  <div class="q-diag-card">' +
      '    <div class="q-diag-card-head"><span class="q-diag-card-title">' + esc(tr('netsvc.diag_v6_other_title', 'DHCPv6 Other Server')) + '</span>' + otherServerBadge(v6Other.found) + '</div>' +
      (v6Other.error ? '<div class="q-text-danger" style="font-size:12px;">' + esc(v6Other.error) + '</div>' : '<div class="q-text-muted" style="font-size:12px;">' + esc(String(v6Other.found || '').toLowerCase() === 'yes' ? tr('netsvc.diag_v6_other_yes', 'Another DHCPv6 server responded on this link.') : tr('netsvc.diag_v6_other_no', 'No conflicting DHCPv6 server detected.')) + '</div>') +
      '  </div>' +
      '</div>' +
      '<details style="margin-top:10px;">' +
      '  <summary class="q-text-muted" style="cursor:pointer;font-size:12px;">' + esc(tr('netsvc.diag_raw_json', 'Raw diagnostic JSON')) + '</summary>' +
      '  <pre class="q-mono" style="white-space:pre-wrap;margin:8px 0 0;font-size:12px;color:var(--q-text-secondary);">' + esc(JSON.stringify(response, null, 2)) + '</pre>' +
      '</details>'
    );
  }

  function renderUpstreamTestResults(response) {
    var esc = Hive.format.escapeHtml;
    var map = (response && (response.results || response.data)) || response || {};
    if (typeof map !== 'object' || Array.isArray(map)) {
      return '<div class="q-text-muted q-mono">' + esc(JSON.stringify(response, null, 2)) + '</div>';
    }
    var keys = Object.keys(map);
    if (!keys.length) {
      return '<div class="q-text-muted">' + esc(tr('netsvc.dns_test_empty', 'No upstream test results returned.')) + '</div>';
    }
    var okCount = 0;
    var rows = keys
      .map(function (server) {
        var val = String(map[server] || '');
        var isOk = val.toUpperCase() === 'OK';
        if (isOk) okCount += 1;
        return (
          '<div class="q-upstream-test-row">' +
          '  <span class="q-mono">' + esc(server) + '</span>' +
          '  <span style="display:inline-flex;align-items:center;gap:8px;flex-wrap:wrap;">' +
          (isOk
            ? '<span class="ui mini label q-status-success">' + esc(tr('netsvc.status_ok', 'OK')) + '</span>'
            : '<span class="ui mini label q-status-danger">' + esc(tr('netsvc.status_failed', 'Failed')) + '</span><span class="q-text-danger" style="font-size:12px;">' + esc(val || tr('netsvc.status_unreachable', 'Unreachable')) + '</span>') +
          '  </span>' +
          '</div>'
        );
      })
      .join('');

    var reachableLabel = esc(tr('netsvc.dns_test_reachable', { ok: okCount, total: keys.length }, '{ok} / {total} Reachable'));
    var summaryBadge = okCount === keys.length
      ? '<span class="ui mini label q-status-success">' + reachableLabel + '</span>'
      : '<span class="ui mini label q-status-warning">' + reachableLabel + '</span>';

    return (
      '<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px;">' +
      '  <span class="q-text-secondary" style="font-size:12px;font-weight:600;">' + esc(tr('netsvc.dns_test_title', 'Upstream Connectivity Check')) + '</span>' +
      summaryBadge +
      '</div>' +
      rows
    );
  }

  function renderEncryptionResult(validate, response) {
    var esc = Hive.format.escapeHtml;
    var data = response && typeof response === 'object' ? response : {};
    var valid = data.valid_cert !== false && data.valid_key !== false && data.valid_pair !== false && !data.warning_validation;
    var badge = valid
      ? '<span class="ui mini label q-status-success">' + esc(validate ? tr('netsvc.enc_valid_config', 'Valid Configuration') : tr('netsvc.enc_saved', 'Saved')) + '</span>'
      : '<span class="ui mini label q-status-warning">' + esc(tr('netsvc.enc_check_warnings', 'Check Warnings')) + '</span>';
    var details = [];
    if (data.subject) details.push(tr('netsvc.enc_subject', { value: data.subject }, 'Subject: {value}'));
    if (data.issuer) details.push(tr('netsvc.enc_issuer', { value: data.issuer }, 'Issuer: {value}'));
    if (data.not_after) details.push(tr('netsvc.enc_expires', { value: data.not_after }, 'Expires: {value}'));
    if (data.warning_validation) details.push(tr('netsvc.enc_warning', { value: data.warning_validation }, 'Warning: {value}'));

    return (
      '<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;">' +
      '  <span class="q-text-secondary" style="font-size:12px;">' + esc(validate ? tr('netsvc.enc_validation_result', 'Encryption validation result') : tr('netsvc.enc_settings_saved', 'Encryption settings saved')) + '</span>' +
      badge +
      '</div>' +
      (details.length ? '<div class="q-mono q-text-secondary" style="font-size:12px;margin-top:6px;">' + esc(details.join(' · ')) + '</div>' : '') +
      '<details style="margin-top:8px;">' +
      '  <summary class="q-text-muted" style="cursor:pointer;font-size:12px;">' + esc(tr('netsvc.raw_response_json', 'Raw response JSON')) + '</summary>' +
      '  <pre class="q-mono" style="white-space:pre-wrap;margin:8px 0 0;font-size:12px;color:var(--q-text-secondary);">' + esc(JSON.stringify(response, null, 2)) + '</pre>' +
      '</details>'
    );
  }

  function syncBlockingModeFields() {
    if (!state.$root) return;
    var mode = state.$root.find('#q-dns-blocking-mode').val() || 'default';
    Hive.ui.setCollapse(state.$root.find('#q-dns-custom-block-fields'), mode === 'custom_ip');
  }

  function syncCustomEcsField() {
    if (!state.$root) return;
    var checked = state.$root.find('#q-dns-edns-custom').is(':checked');
    Hive.ui.setCollapse(state.$root.find('#q-dns-edns-custom-ip-wrap'), checked);
  }

  function syncEncryptionFields() {
    if (!state.$root) return;
    var enabled = state.$root.find('#q-dns-en-enabled').is(':checked');
    Hive.ui.setCollapse(state.$root.find('#q-dns-en-cert-fields'), enabled);
    state.$root.find('#q-dns-en-disabled-note').prop('hidden', enabled);
  }

  function renderModalsHtml() {
    var esc = Hive.format.escapeHtml;
    return (
      '<div class="ui small modal" id="q-scope-modal" role="dialog" aria-labelledby="q-scope-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-scope-title"><i data-lucide="sliders-horizontal" class="q-icon q-text-accent"></i><span>' + esc(tr('netsvc.modal_scope_title', 'Edit LAN DHCP Pool')) + ' <span class="q-mono" id="q-sc-dev"></span></span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="' + esc(tr('common.close', 'Close')) + '"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <form class="ui form" id="q-scope-form" novalidate>' +
      '      <div class="two fields">' +
      '        <div class="field required" id="q-sc-start-field"><label for="q-sc-start">' + esc(tr('netsvc.field_pool_start', 'Pool Start IP')) + '</label><input id="q-sc-start" type="text" class="q-mono"><span class="q-field-error" id="q-sc-start-err" hidden>' + esc(tr('netsvc.err_invalid_ipv4', 'Enter a valid IPv4 address.')) + '</span></div>' +
      '        <div class="field required" id="q-sc-end-field"><label for="q-sc-end">' + esc(tr('netsvc.field_pool_end', 'Pool End IP')) + '</label><input id="q-sc-end" type="text" class="q-mono"><span class="q-field-error" id="q-sc-end-err" hidden>' + esc(tr('netsvc.err_invalid_ipv4', 'Enter a valid IPv4 address.')) + '</span></div>' +
      '      </div>' +
      '      <div class="two fields">' +
      '        <div class="field"><label for="q-sc-lease">' + esc(tr('netsvc.field_v4_lease', 'DHCPv4 Lease Duration')) + '</label><input id="q-sc-lease" type="number" class="q-mono" min="1" max="720" value="24"><div class="q-field-hint">' + esc(tr('netsvc.hint_hours_range', 'Hours (1–720).')) + '</div></div>' +
      '        <div class="field" id="q-sc-v6-start-field"><label for="q-sc-v6-start">' + esc(tr('netsvc.field_v6_start', 'DHCPv6 Range Start')) + '</label><input id="q-sc-v6-start" type="text" class="q-mono" placeholder="fd00::100"><div class="q-field-hint">' + esc(tr('netsvc.hint_v6_start', 'Leave empty to disable DHCPv6.')) + '</div><span class="q-field-error" id="q-sc-v6-start-err" hidden>' + esc(tr('netsvc.err_invalid_v6_start', 'Enter a valid IPv6 address or leave empty to disable DHCPv6.')) + '</span></div>' +
      '      </div>' +
      '      <div class="field"><label for="q-sc-v6-lease">' + esc(tr('netsvc.field_v6_lease', 'DHCPv6 Lease Duration')) + '</label><input id="q-sc-v6-lease" type="number" class="q-mono" min="1" max="720" value="24"><div class="q-field-hint">' + esc(tr('netsvc.hint_hours_range', 'Hours (1–720).')) + '</div></div>' +
      '      <div class="field" id="q-sc-opts-field">' +
      '        <label for="q-sc-opts">' + esc(tr('netsvc.field_custom_opts', 'Custom DHCPv4 Options')) + '</label>' +
      '        <textarea id="q-sc-opts" rows="3" class="q-mono" placeholder="42 ip 192.168.10.1&#10;6 ips 192.168.10.1,1.1.1.1&#10;66 text 192.168.10.50"></textarea>' +
      '        <div class="q-field-hint">' + esc(tr('netsvc.hint_custom_opts', 'One per line:')) + ' <code>&lt;code 1-254&gt; &lt;ip|ips|text|hex&gt; &lt;value&gt;</code></div>' +
      '        <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:6px;">' +
      '          <button type="button" class="ui mini basic button q-dhcp-opt-preset" data-opt="42 ip {LAN_IP}">' + esc(tr('netsvc.opt_preset_ntp', '+ Opt 42 NTP (Router)')) + '</button>' +
      '          <button type="button" class="ui mini basic button q-dhcp-opt-preset" data-opt="6 ips {LAN_IP},1.1.1.1">' + esc(tr('netsvc.opt_preset_dns', '+ Opt 6 DNS List')) + '</button>' +
      '          <button type="button" class="ui mini basic button q-dhcp-opt-preset" data-opt="66 text {LAN_IP}">' + esc(tr('netsvc.opt_preset_tftp', '+ Opt 66 TFTP Server')) + '</button>' +
      '        </div>' +
      '        <span class="q-field-error" id="q-sc-opts-err" hidden>' + esc(tr('netsvc.err_invalid_opts', 'Each line must match "<1-254> <ip|ips|text|hex> <value>".')) + '</span>' +
      '      </div>' +
      '      <div class="field" style="margin-bottom:0;"><div class="ui toggle checkbox" id="q-sc-enabled-chk"><input type="checkbox" id="q-sc-enabled"><label for="q-sc-enabled">' + esc(tr('netsvc.field_enable_dhcp', 'Enable LAN DHCPv4 Server')) + '</label></div></div>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions">' +
      '    <button type="button" class="ui secondary cancel button">' + esc(tr('common.cancel', 'Cancel')) + '</button>' +
      '    <button type="button" class="ui primary button" id="q-sc-save-btn">' + esc(tr('netsvc.btn_save_pool', 'Save DHCP Pool')) + '</button>' +
      '  </div>' +
      '</div>' +

      '<div class="ui small modal" id="q-res-modal" role="dialog" aria-labelledby="q-res-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-res-title"><i data-lucide="pin" class="q-icon q-text-accent"></i><span id="q-res-heading">' + esc(tr('netsvc.modal_res_add_title', 'Add Static DHCP Lease')) + '</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="' + esc(tr('common.close', 'Close')) + '"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <form class="ui form" id="q-res-form" novalidate>' +
      '      <div class="field required" id="q-res-host-field"><label for="q-res-host">' + esc(tr('netsvc.field_client_hostname', 'Client Hostname')) + '</label><input id="q-res-host" type="text" class="q-mono" placeholder="nas-01"><span class="q-field-error" id="q-res-host-err" hidden>' + esc(tr('netsvc.err_invalid_hostname', 'Enter a valid hostname.')) + '</span></div>' +
      '      <div class="two fields" style="margin-bottom:0;">' +
      '        <div class="field required" id="q-res-mac-field"><label for="q-res-mac">' + esc(tr('netsvc.field_mac_addr', 'MAC Address')) + '</label><input id="q-res-mac" type="text" class="q-mono" placeholder="02:11:22:33:44:55"><span class="q-field-error" id="q-res-mac-err" hidden>' + esc(tr('netsvc.err_invalid_mac', 'Enter a valid MAC (AA:BB:CC:DD:EE:FF).')) + '</span></div>' +
      '        <div class="field required" id="q-res-ip-field"><label for="q-res-ip">' + esc(tr('netsvc.field_pinned_ip', 'Pinned IPv4 Address')) + '</label><input id="q-res-ip" type="text" class="q-mono" placeholder="192.168.10.20"><span class="q-field-error" id="q-res-ip-err" hidden>' + esc(tr('netsvc.err_invalid_ipv4', 'Enter a valid IPv4 address.')) + '</span></div>' +
      '      </div>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions">' +
      '    <button type="button" class="ui secondary cancel button">' + esc(tr('common.cancel', 'Cancel')) + '</button>' +
      '    <button type="button" class="ui primary button" id="q-res-save-btn">' + esc(tr('netsvc.btn_save_res', 'Save Static Lease')) + '</button>' +
      '  </div>' +
      '</div>' +

      '<div class="ui small modal" id="q-dns-ov-modal" role="dialog" aria-labelledby="q-dns-ov-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-dns-ov-title"><i data-lucide="globe" class="q-icon q-text-accent"></i><span id="q-dns-ov-heading">' + esc(tr('netsvc.modal_dns_add_title', 'Add DNS Rewrite')) + '</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="' + esc(tr('common.close', 'Close')) + '"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <form class="ui form" id="q-dns-ov-form" novalidate>' +
      '      <div class="field required" id="q-dns-host-field"><label for="q-dns-host">' + esc(tr('netsvc.field_domain_fqdn', 'Domain / FQDN')) + '</label><input id="q-dns-host" type="text" class="q-mono" placeholder="homeassistant.lan"><div class="q-field-hint">' + esc(tr('netsvc.hint_domain_fqdn', 'Exact domain or wildcard (e.g. *.lan).')) + '</div><span class="q-field-error" id="q-dns-host-err" hidden>' + esc(tr('netsvc.err_invalid_domain', 'Enter a valid hostname or domain.')) + '</span></div>' +
      '      <div class="field required" id="q-dns-val-field" style="margin-bottom:0;"><label for="q-dns-val">' + esc(tr('netsvc.field_answer', 'Answer')) + '</label><input id="q-dns-val" type="text" class="q-mono" placeholder="192.168.10.25"><div class="q-field-hint">' + esc(tr('netsvc.hint_answer', 'IPv4, IPv6, or CNAME target hostname.')) + '</div><span class="q-field-error" id="q-dns-val-err" hidden>' + esc(tr('netsvc.err_invalid_answer', 'Enter a valid IP address or target domain.')) + '</span></div>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions">' +
      '    <button type="button" class="ui secondary cancel button">' + esc(tr('common.cancel', 'Cancel')) + '</button>' +
      '    <button type="button" class="ui primary button" id="q-dns-ov-save-btn">' + esc(tr('netsvc.btn_save_rewrite', 'Save Rewrite')) + '</button>' +
      '  </div>' +
      '</div>'
    );
  }

  function renderActiveTab() {
    if (!state.$root || !state.dhcp || !state.dns) return;
    var esc = Hive.format.escapeHtml;
    var scopes = state.dhcp.scopes || [];
    var leases = state.dhcp.leases || [];
    var reservations = state.dhcp.reservations || [];
    var overrides = state.dns.overrides || [];

    state.$root.find('[data-svc-count="leases"]').text(leases.length);
    state.$root.find('[data-svc-count="reservations"]').text(reservations.length);
    state.$root.find('[data-svc-count="dns"]').text(overrides.length);

    var scopesHtml = scopes
      .map(function (sc) {
        var used = leases.length;
        var pct = used > 0 ? Math.min(100, Math.max(2, Math.round((used / Math.max(1, sc.poolSize)) * 100))) : 0;
        var dhcpOpts = state.dhcp.options || [];
        var optsSummary = dhcpOpts.length ? dhcpOpts.join(' · ') : tr('netsvc.opts_default_summary', 'Default (Router DNS + Gateway)');
        var dhcpV6 = state.dhcp.v6 || {};
        var v6Summary = dhcpV6.rangeStart
          ? tr('netsvc.v6_summary', { start: dhcpV6.rangeStart, hours: dhcpV6.leaseHours || 24 }, '{start} · Lease {hours}h')
          : tr('common.disabled', 'Disabled');
        return (
          '<div class="q-card">' +
          '  <div class="q-iface-card-top">' +
          '    <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;"><span class="q-iface-dev q-mono">' + esc(sc.iface) + '</span> <span class="ui label q-net-lan q-badge-square q-mono">LAN</span> <span class="ui label ' + (sc.enabled ? 'q-status-success' : '') + '">' + esc(sc.enabled ? tr('netsvc.dhcp_active', 'DHCP Active') : tr('common.disabled', 'Disabled')) + '</span></div>' +
          '    <button type="button" class="ui mini secondary button q-sc-edit-btn" data-id="' + esc(sc.id) + '"><i data-lucide="pencil" class="q-icon q-icon-sm"></i><span>' + esc(tr('netsvc.btn_edit_pool', 'Edit Pool & Options')) + '</span></button>' +
          '  </div>' +
          '  <div class="q-kv-list" style="margin-bottom:10px;">' +
          '    <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('netsvc.kv_pool_range', 'Pool Range')) + '</span><span class="q-kv-value q-mono">' + esc(sc.rangeStart + ' – ' + sc.rangeEnd) + '</span></div>' +
          '    <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('netsvc.kv_gateway_dns', 'Gateway / DNS')) + '</span><span class="q-kv-value q-mono">' + esc(tr('netsvc.gw_lease_summary', { gw: sc.gatewayIp || sc.dnsServer, hours: sc.leaseHours }, '{gw} · Lease {hours}h')) + '</span></div>' +
          '    <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('netsvc.kv_custom_opts', 'Custom DHCP Options')) + '</span><span class="q-kv-value q-mono">' + esc(optsSummary) + '</span></div>' +
          '    <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('netsvc.kv_v6_pool', 'DHCPv6 Pool')) + '</span><span class="q-kv-value q-mono">' + esc(v6Summary) + '</span></div>' +
          '    <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('netsvc.kv_active_leases', 'Active Leases')) + '</span><span class="q-kv-value q-mono">' + used + ' / ' + sc.poolSize + '</span></div>' +
          '  </div>' +
          '  <div class="ui tiny progress" data-percent="' + pct + '"><div class="bar" style="width:' + pct + '%;min-width:0;' + (pct === 0 ? 'display:none;' : '') + '"></div></div>' +
          '</div>'
        );
      })
      .join('');
    state.$root.find('#q-dhcp-scopes').html(scopesHtml);

    var q = state.leaseSearch.toLowerCase();
    var filteredLeases = leases.filter(function (l) {
      if (!q) return true;
      return (l.ip + ' ' + l.mac + ' ' + l.hostname).toLowerCase().indexOf(q) !== -1;
    });

    var leaseRows = filteredLeases.length
      ? filteredLeases
          .map(function (l) {
            var pinned = reservations.some(function (r) { return r.mac.toLowerCase() === l.mac.toLowerCase(); });
            var rawExp = l.expires || '';
            var expText = rawExp || tr('common.active', 'Active');
            if (rawExp && /^\d{4}-\d{2}-\d{2}T/.test(rawExp)) {
              var expMs = Date.parse(rawExp);
              if (!isNaN(expMs)) {
                var remSec = Math.max(0, Math.floor((expMs - Date.now()) / 1000));
                if (remSec <= 0) expText = '< 1m';
                else if (remSec < 3600) expText = Math.ceil(remSec / 60) + 'm';
                else if (remSec < 86400) expText = Math.floor(remSec / 3600) + 'h ' + Math.floor((remSec % 3600) / 60) + 'm';
                else expText = Math.floor(remSec / 86400) + 'd ' + Math.floor((remSec % 86400) / 3600) + 'h';
              }
            }
            return (
              '<tr>' +
              '  <td class="q-mono"><strong>' + esc(l.ip) + '</strong></td>' +
              '  <td class="q-mono q-text-secondary">' + esc(l.mac) + '</td>' +
              '  <td>' + esc(l.hostname) + '</td>' +
              '  <td><span class="ui label q-net-lan q-badge-square q-mono">' + esc(l.iface) + '</span></td>' +
              '  <td class="q-mono q-text-muted" title="' + esc(rawExp) + '">' + esc(expText) + '</td>' +
              '  <td>' +
              (pinned
                ? '<span class="ui label q-status-success">' + esc(tr('netsvc.badge_pinned', 'Pinned')) + '</span>'
                : '<button type="button" class="ui mini secondary button q-promote-lease-btn" data-id="' + esc(l.id) + '"><i data-lucide="pin" class="q-icon q-icon-sm"></i><span>' + esc(tr('netsvc.btn_pin_static', 'Pin Static')) + '</span></button>') +
              '  </td>' +
              '</tr>'
            );
          })
          .join('')
      : '<tr><td colspan="6" style="text-align:center;padding:24px;color:var(--q-text-muted);">' + esc(tr('netsvc.leases_empty', 'No active dynamic DHCP leases.')) + '</td></tr>';
    state.$root.find('#q-dhcp-leases-tbody').html(leaseRows);

    var resRows = reservations
      .map(function (r) {
        return (
          '<tr>' +
          '  <td class="q-mono"><strong>' + esc(r.hostname) + '</strong></td>' +
          '  <td class="q-mono">' + esc(r.ip) + '</td>' +
          '  <td class="q-mono q-text-secondary">' + esc(r.mac) + '</td>' +
          '  <td><span class="ui label q-badge-square q-mono">' + esc(r.iface) + '</span></td>' +
          '  <td><div class="q-row-actions">' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-res-wol-btn" data-mac="' + esc(r.mac) + '" data-iface="' + esc(r.iface) + '" title="' + esc(tr('netsvc.wol_tooltip', 'Send Wake-on-LAN Magic Packet')) + '" aria-label="' + esc(tr('netsvc.aria_wake_host', { host: r.hostname }, 'Wake {host}')) + '"><i data-lucide="zap" class="q-icon q-icon-sm q-text-accent"></i></button>' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-res-edit-btn" data-id="' + esc(r.id) + '" aria-label="' + esc(tr('netsvc.aria_edit_res', { host: r.hostname }, 'Edit static lease {host}')) + '"><i data-lucide="pencil" class="q-icon q-icon-sm"></i></button>' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-res-del-btn" data-id="' + esc(r.id) + '" aria-label="' + esc(tr('netsvc.aria_del_res', { host: r.hostname }, 'Delete static lease {host}')) + '"><i data-lucide="trash-2" class="q-icon q-icon-sm q-text-danger"></i></button>' +
          '  </div></td>' +
          '</tr>'
        );
      })
      .join('');
    state.$root.find('#q-dhcp-res-tbody').html(resRows || '<tr><td colspan="5" style="text-align:center;padding:24px;color:var(--q-text-muted);">' + esc(tr('netsvc.res_empty', 'No static MAC reservations configured.')) + '</td></tr>');

    var $dnsForm = state.$root.find('#q-dns-settings-form');
    var dnsEditing = $dnsForm.length && $dnsForm[0].contains(document.activeElement);
    if (!dnsEditing) {
      state.$root.find('#q-dns-upstreams').val((state.dns.resolvers || []).join('\n'));
      setDropdownValue(state.$root.find('#q-dns-mode-dd'), state.dns.upstreamMode || 'load_balance');
      state.$root.find('#q-dns-bootstrap').val((state.dns.bootstrapDns || []).join(', '));
      state.$root.find('#q-dns-fallback').val((state.dns.fallbackDns || []).join('\n'));
      setDropdownValue(state.$root.find('#q-dns-blocking-mode-dd'), state.dns.blockingMode || 'default');
      state.$root.find('#q-dns-blocking-ipv4').val(state.dns.blockingIpv4 || '');
      state.$root.find('#q-dns-blocking-ipv6').val(state.dns.blockingIpv6 || '');
      state.$root.find('#q-dns-ratelimit').val(state.dns.ratelimit !== undefined ? state.dns.ratelimit : 0);
      var cacheMb = state.dns.cacheSize !== undefined ? Number((Number(state.dns.cacheSize) / 1048576).toFixed(2)) : 4;
      state.$root.find('#q-dns-cache').val(cacheMb);
      state.$root.find('#q-dns-cache-enabled-chk').checkbox(state.dns.cacheEnabled !== false ? 'set checked' : 'set unchecked');
      state.$root.find('#q-dns-cache-ttl-min').val(state.dns.cacheTtlMin || 0);
      state.$root.find('#q-dns-cache-ttl-max').val(state.dns.cacheTtlMax || 0);
      state.$root.find('#q-dns-blocked-ttl').val(state.dns.blockedResponseTtl || 0);
      state.$root.find('#q-dns-upstream-timeout').val(state.dns.upstreamTimeout || 10);
      state.$root.find('#q-dns-ratelimit-v4-prefix').val(state.dns.ratelimitSubnetLenIpv4 !== undefined ? state.dns.ratelimitSubnetLenIpv4 : 24);
      state.$root.find('#q-dns-ratelimit-v6-prefix').val(state.dns.ratelimitSubnetLenIpv6 !== undefined ? state.dns.ratelimitSubnetLenIpv6 : 56);
      state.$root.find('#q-dns-ratelimit-whitelist').val((state.dns.ratelimitWhitelist || []).join('\n'));
      state.$root.find('#q-dns-disable-ipv6-chk').checkbox(state.dns.disableIpv6 ? 'set checked' : 'set unchecked');
      state.$root.find('#q-dns-private-ptr-chk').checkbox(state.dns.usePrivatePtrResolvers ? 'set checked' : 'set unchecked');
      state.$root.find('#q-dns-resolve-clients-chk').checkbox(state.dns.resolveClients !== false ? 'set checked' : 'set unchecked');
      state.$root.find('#q-dns-edns-custom-chk').checkbox(state.dns.ednsCsUseCustom ? 'set checked' : 'set unchecked');
      state.$root.find('#q-dns-edns-custom-ip').val(state.dns.ednsCsCustomIp || '');
      state.$root.find('#q-dns-local-ptr').val((state.dns.localPtrUpstreams || []).join('\n'));
      var defaultPtrs = (state.dns.defaultLocalPtrUpstreams || []).join(', ') || tr('netsvc.dns_netbee_defaults', 'NetBee DNS defaults');
      state.$root.find('#q-dns-local-ptr-defaults').text(tr('netsvc.dns_local_ptr_defaults', { resolvers: defaultPtrs }, 'Default private PTR resolvers: {resolvers}'));
      state.$root.find('#q-dns-upstream-file').val(state.dns.upstreamDnsFile || '');
      state.$root.find('#q-dns-sec-chk').checkbox(state.dns.dnssecEnabled ? 'set checked' : 'set unchecked');
      state.$root.find('#q-dns-optcache-chk').checkbox(state.dns.cacheOptimistic !== false ? 'set checked' : 'set unchecked');
      state.$root.find('#q-dns-edns-chk').checkbox(state.dns.ednsCsEnabled ? 'set checked' : 'set unchecked');
      syncBlockingModeFields();
      syncCustomEcsField();
    }

    var encryption = state.dns.encryption || {};
    var encryptionForm = state.$root.find('#q-dns-encryption-form')[0];
    var mobileConfigForm = state.$root.find('#q-dns-mobile-config')[0];
    var encryptionEditing = (encryptionForm && encryptionForm.contains(document.activeElement)) || (mobileConfigForm && mobileConfigForm.contains(document.activeElement));
    if (!encryptionEditing) {
      state.$root.find('#q-dns-en-enabled-chk').checkbox(encryption.enabled ? 'set checked' : 'set unchecked');
      state.$root.find('#q-dns-en-server').val(encryption.server_name || encryption.serverName || '');
      state.$root.find('#q-dns-en-https-port').val(encryption.port_https !== undefined ? encryption.port_https : (encryption.portHttps !== undefined ? encryption.portHttps : 0));
      state.$root.find('#q-dns-en-dot-port').val(encryption.port_dns_over_tls !== undefined ? encryption.port_dns_over_tls : (encryption.portDnsOverTls !== undefined ? encryption.portDnsOverTls : 853));
      state.$root.find('#q-dns-en-cert-path').val(encryption.certificate_path || encryption.certificatePath || '');
      state.$root.find('#q-dns-en-key-path').val(encryption.private_key_path || encryption.privateKeyPath || '');
      state.$root.find('#q-dns-en-cert-chain').val(decodeCertificateChain(encryption.certificate_chain));
      state.$root.find('#q-dns-en-private-key').val('');
      state.$root.find('#q-dns-mobile-host').val(encryption.server_name || encryption.serverName || '');
      state.$root.find('#q-dns-en-plain-chk').checkbox(encryption.serve_plain_dns !== false ? 'set checked' : 'set unchecked');
      syncEncryptionFields();
    }

    var access = state.dns.access || {};
    var accessEditing = state.$root.find('#q-dns-access-form').length && state.$root.find('#q-dns-access-form')[0].contains(document.activeElement);
    if (!accessEditing) {
      state.$root.find('#q-dns-access-allow').val((access.allowed_clients || access.allowedClients || []).join('\n'));
      state.$root.find('#q-dns-access-deny').val((access.disallowed_clients || access.disallowedClients || []).join('\n'));
      state.$root.find('#q-dns-access-blocked').val((access.blocked_hosts || access.blockedHosts || []).join('\n'));
    }
    state.$root.find('#q-dns-rewrites-enabled-chk').checkbox(state.dns.rewritesEnabled !== false ? 'set checked' : 'set unchecked');

    var ovRows = overrides
      .map(function (ov) {
        return (
          '<tr>' +
          '  <td class="q-mono"><strong>' + esc(ov.hostname) + '</strong></td>' +
          '  <td><span class="ui label q-net-lan q-badge-square q-mono">' + esc(ov.type) + '</span></td>' +
          '  <td class="q-mono">' + esc(ov.value) + '</td>' +
          '  <td><div class="q-row-actions">' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-dns-edit-btn" data-id="' + esc(ov.id) + '" aria-label="' + esc(tr('netsvc.aria_edit_dns', { host: ov.hostname }, 'Edit DNS rewrite {host}')) + '"><i data-lucide="pencil" class="q-icon q-icon-sm"></i></button>' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-dns-del-btn" data-id="' + esc(ov.id) + '" aria-label="' + esc(tr('netsvc.aria_del_dns', { host: ov.hostname }, 'Delete DNS rewrite {host}')) + '"><i data-lucide="trash-2" class="q-icon q-icon-sm q-text-danger"></i></button>' +
          '  </div></td>' +
          '</tr>'
        );
      })
      .join('');
    state.$root.find('#q-dns-ov-tbody').html(ovRows || '<tr><td colspan="4" style="text-align:center;padding:24px;color:var(--q-text-muted);">' + esc(tr('netsvc.dns_rewrites_empty', 'No local DNS rewrites configured.')) + '</td></tr>');

    if (Hive.icons) Hive.icons.render();
  }

  function openScopeModal(id) {
    var scopes = (state.dhcp && state.dhcp.scopes) || [];
    var sc = scopes.find(function (s) { return s.id === id; }) || scopes[0];
    if (!sc) return;
    state.editingScopeId = sc.id;
    $('#q-sc-dev').text(sc.iface);
    $('#q-sc-start').val(sc.rangeStart);
    $('#q-sc-end').val(sc.rangeEnd);
    $('#q-sc-lease').val(sc.leaseHours);
    $('#q-sc-v6-start').val((state.dhcp.v6 && state.dhcp.v6.rangeStart) || '');
    $('#q-sc-v6-lease').val((state.dhcp.v6 && state.dhcp.v6.leaseHours) || 24);
    $('#q-sc-opts').val((state.dhcp.options || []).join('\n'));
    $('#q-sc-enabled-chk').checkbox(sc.enabled ? 'set checked' : 'set unchecked');
    $('#q-sc-start-field, #q-sc-end-field, #q-sc-v6-start-field, #q-sc-opts-field').removeClass('error');
    $('#q-sc-start-err, #q-sc-end-err, #q-sc-v6-start-err, #q-sc-opts-err').attr('hidden', true);
    Hive.ui.openModal('#q-scope-modal');
  }

  function saveScopeModal() {
    var v = Hive.validators;
    var rangeStart = $.trim($('#q-sc-start').val());
    var rangeEnd = $.trim($('#q-sc-end').val());
    var leaseHours = Math.max(1, Math.min(720, Math.round(Number($('#q-sc-lease').val()) || 24)));
    var v6RangeStart = $.trim($('#q-sc-v6-start').val());
    var v6LeaseHours = Math.max(1, Math.min(720, Math.round(Number($('#q-sc-v6-lease').val()) || 24)));
    var optLines = String($('#q-sc-opts').val() || '')
      .split('\n')
      .map(function (s) { return $.trim(s); })
      .filter(Boolean);
    var enabled = $('#q-sc-enabled').is(':checked');

    var ok = true;
    $('#q-sc-start-field, #q-sc-end-field, #q-sc-v6-start-field, #q-sc-opts-field').removeClass('error');
    $('#q-sc-start-err').text(tr('netsvc.err_invalid_ipv4', 'Enter a valid IPv4 address.')).attr('hidden', true);
    $('#q-sc-end-err').text(tr('netsvc.err_invalid_ipv4', 'Enter a valid IPv4 address.')).attr('hidden', true);
    $('#q-sc-v6-start-err').attr('hidden', true);
    $('#q-sc-opts-err').attr('hidden', true);

    if (!v.isIPv4(rangeStart)) { $('#q-sc-start-field').addClass('error'); $('#q-sc-start-err').removeAttr('hidden'); ok = false; }
    if (!v.isIPv4(rangeEnd)) { $('#q-sc-end-field').addClass('error'); $('#q-sc-end-err').removeAttr('hidden'); ok = false; }
    if (v6RangeStart && !v.isIPv6(v6RangeStart)) {
      $('#q-sc-v6-start-field').addClass('error');
      $('#q-sc-v6-start-err').removeAttr('hidden');
      ok = false;
    }
    if (optLines.length > 32 || !optLines.every(v.isDhcpOptionLine)) {
      $('#q-sc-opts-field').addClass('error');
      $('#q-sc-opts-err').removeAttr('hidden');
      ok = false;
    }
    if (ok && v.ipv4ToInt(rangeStart) > v.ipv4ToInt(rangeEnd)) {
      $('#q-sc-end-field').addClass('error');
      $('#q-sc-end-err').text(tr('netsvc.err_end_before_start', 'End IP must be >= Start IP.')).removeAttr('hidden');
      ok = false;
    }
    if (ok && Hive.store) {
      var lanCfg = Hive.store.getState().lanConfig || {};
      var lanIp = lanCfg.ip || '192.168.10.1';
      var lanMask = lanCfg.netmask || '255.255.255.0';
      if (v.isIPv4(lanIp) && v.isIPv4(lanMask)) {
        var maskInt = v.ipv4ToInt(lanMask);
        var netInt = (v.ipv4ToInt(lanIp) & maskInt) >>> 0;
        var sInt = v.ipv4ToInt(rangeStart);
        var eInt = v.ipv4ToInt(rangeEnd);
        var gwInt = v.ipv4ToInt(lanIp);
        if (((sInt & maskInt) >>> 0) !== netInt) {
          $('#q-sc-start-field').addClass('error');
          $('#q-sc-start-err').text(tr('netsvc.err_start_outside_lan', { ip: lanIp, mask: lanMask }, 'Start IP must belong to LAN subnet ({ip}/{mask}).')).removeAttr('hidden');
          ok = false;
        } else if (((eInt & maskInt) >>> 0) !== netInt) {
          $('#q-sc-end-field').addClass('error');
          $('#q-sc-end-err').text(tr('netsvc.err_end_outside_lan', { ip: lanIp, mask: lanMask }, 'End IP must belong to LAN subnet ({ip}/{mask}).')).removeAttr('hidden');
          ok = false;
        } else if (gwInt >= sInt && gwInt <= eInt) {
          $('#q-sc-start-field').addClass('error');
          $('#q-sc-start-err').text(tr('netsvc.err_pool_includes_gw', { ip: lanIp }, 'Pool range cannot include the router LAN IP ({ip}).')).removeAttr('hidden');
          ok = false;
        }
      }
    }
    if (!ok) return;

    Hive.services.dhcpDns.updateScope(state.editingScopeId, { rangeStart: rangeStart, rangeEnd: rangeEnd, leaseHours: leaseHours, v6RangeStart: v6RangeStart, v6LeaseHours: v6LeaseHours, options: optLines, enabled: enabled }).then(function () {
      $('#q-scope-modal').modal('hide');
      Hive.ui.notify({ title: tr('netsvc.toast_pool_saved_title', 'DHCP Pool Saved'), message: tr('netsvc.toast_pool_saved_msg', 'Click Apply Changes to update LAN DHCP pool & options.'), type: 'info' });
    }).catch(function (err) { notifyError(tr('netsvc.err_pool_save_failed', 'DHCP Pool Save Failed'), err); });
  }

  function openResModal(id) {
    state.editingResId = id || null;
    var reservations = (state.dhcp && state.dhcp.reservations) || [];
    var r = id ? reservations.find(function (x) { return x.id === id; }) : null;
    $('#q-res-heading').text(r ? tr('netsvc.modal_res_edit_title', 'Edit Static DHCP Lease') : tr('netsvc.modal_res_add_title', 'Add Static DHCP Lease'));
    $('#q-res-host').val(r ? r.hostname : '');
    $('#q-res-mac').val(r ? r.mac : '');
    $('#q-res-ip').val(r ? r.ip : '');
    $('#q-res-host-field, #q-res-mac-field, #q-res-ip-field').removeClass('error');
    $('#q-res-host-err, #q-res-mac-err, #q-res-ip-err').attr('hidden', true);
    Hive.ui.openModal('#q-res-modal');
  }

  function saveResModal() {
    var v = Hive.validators;
    var hostname = $.trim($('#q-res-host').val());
    var mac = $.trim($('#q-res-mac').val()).toUpperCase();
    var ip = $.trim($('#q-res-ip').val());

    var ok = true;
    $('#q-res-host-field, #q-res-mac-field, #q-res-ip-field').removeClass('error');
    $('#q-res-host-err').text(tr('netsvc.err_invalid_hostname', 'Enter a valid hostname.')).attr('hidden', true);
    $('#q-res-mac-err').text(tr('netsvc.err_invalid_mac', 'Enter a valid MAC (AA:BB:CC:DD:EE:FF).')).attr('hidden', true);
    $('#q-res-ip-err').text(tr('netsvc.err_invalid_ipv4', 'Enter a valid IPv4 address.')).attr('hidden', true);
    if (!v.isHostname(hostname)) { $('#q-res-host-field').addClass('error'); $('#q-res-host-err').removeAttr('hidden'); ok = false; }
    if (!v.isMAC(mac)) { $('#q-res-mac-field').addClass('error'); $('#q-res-mac-err').removeAttr('hidden'); ok = false; }
    if (!v.isIPv4(ip)) { $('#q-res-ip-field').addClass('error'); $('#q-res-ip-err').removeAttr('hidden'); ok = false; }
    if (ok && state.dhcp && Array.isArray(state.dhcp.reservations)) {
      var dupMac = state.dhcp.reservations.some(function (r) { return r.id !== state.editingResId && r.mac.toUpperCase() === mac; });
      var dupIp = state.dhcp.reservations.some(function (r) { return r.id !== state.editingResId && r.ip === ip; });
      if (dupMac) {
        $('#q-res-mac-field').addClass('error');
        $('#q-res-mac-err').text(tr('netsvc.err_dup_mac', 'This MAC address already has a static reservation.')).removeAttr('hidden');
        ok = false;
      }
      if (dupIp) {
        $('#q-res-ip-field').addClass('error');
        $('#q-res-ip-err').text(tr('netsvc.err_dup_ip', 'This IPv4 address is already assigned to another reservation.')).removeAttr('hidden');
        ok = false;
      }
    }
    if (!ok) return;

    Hive.services.dhcpDns.saveReservation({ id: state.editingResId, hostname: hostname, mac: mac, ip: ip }).then(function () {
      $('#q-res-modal').modal('hide');
      $('#q-svc-tabs-ctx .ui.secondary.pointing.menu .item[data-tab="reservations"]').tab('change tab', 'reservations');
      Hive.ui.notify({ title: tr('netsvc.toast_res_saved_title', 'Static Lease Saved'), message: tr('netsvc.toast_res_saved_msg', { host: hostname, ip: ip }, '{host} ({ip}) ready — click Apply Changes.'), type: 'success' });
    }).catch(function (err) { notifyError(tr('netsvc.err_res_save_failed', 'Static Lease Save Failed'), err); });
  }

  function openDnsOvModal(id) {
    state.editingDnsId = id || null;
    var overrides = (state.dns && state.dns.overrides) || [];
    var ov = id ? overrides.find(function (x) { return x.id === id; }) : null;
    $('#q-dns-ov-heading').text(ov ? tr('netsvc.modal_dns_edit_title', 'Edit DNS Rewrite') : tr('netsvc.modal_dns_add_title', 'Add DNS Rewrite'));
    $('#q-dns-host').val(ov ? ov.hostname : '');
    $('#q-dns-val').val(ov ? ov.value : '');
    $('#q-dns-host-field, #q-dns-val-field').removeClass('error');
    $('#q-dns-host-err, #q-dns-val-err').attr('hidden', true);
    Hive.ui.openModal('#q-dns-ov-modal');
  }

  function saveDnsOvModal() {
    var v = Hive.validators;
    var hostname = $.trim($('#q-dns-host').val()).toLowerCase().replace(/\.$/, '');
    var value = $.trim($('#q-dns-val').val()).replace(/\.$/, '');

    var ok = true;
    $('#q-dns-host-field, #q-dns-val-field').removeClass('error');
    $('#q-dns-host-err, #q-dns-val-err').attr('hidden', true);
    var validRewriteHost =
      Boolean(hostname) &&
      (v.isHostname(hostname) || v.isDomainOrWildcard(hostname) || /^\*\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i.test(hostname));
    if (!validRewriteHost) { $('#q-dns-host-field').addClass('error'); $('#q-dns-host-err').removeAttr('hidden'); ok = false; }
    if (!v.isIPv4(value) && !v.isIPv6(value) && !v.isHostname(value)) {
      $('#q-dns-val-field').addClass('error');
      $('#q-dns-val-err').text(tr('netsvc.err_invalid_dns_target', 'Enter a valid IPv4, IPv6, or hostname target.')).removeAttr('hidden');
      ok = false;
    }
    if (ok && state.dns && Array.isArray(state.dns.overrides)) {
      var dupRewrite = state.dns.overrides.some(function (ov) {
        return ov.id !== state.editingDnsId &&
          String(ov.hostname || '').toLowerCase() === hostname &&
          String(ov.value || '').toLowerCase() === value.toLowerCase();
      });
      if (dupRewrite) {
        $('#q-dns-val-field').addClass('error');
        $('#q-dns-val-err').text(tr('netsvc.err_dup_rewrite', 'An identical rewrite rule already exists.')).removeAttr('hidden');
        ok = false;
      }
    }
    if (!ok) return;

    Hive.services.dhcpDns.saveDnsOverride({ id: state.editingDnsId, hostname: hostname, value: value }).then(function () {
      $('#q-dns-ov-modal').modal('hide');
      $('#q-svc-tabs-ctx .ui.secondary.pointing.menu .item[data-tab="dns"]').tab('change tab', 'dns');
      var rewritesEl = state.$root && state.$root.find('#q-dns-section-rewrites')[0];
      if (rewritesEl && typeof rewritesEl.scrollIntoView === 'function') {
        rewritesEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
      Hive.ui.notify({ title: tr('netsvc.toast_dns_saved_title', 'DNS Rewrite Saved'), message: tr('netsvc.toast_dns_saved_msg', { host: hostname, value: value }, '{host} -> {value} (click Apply Changes).'), type: 'success' });
    }).catch(function (err) { notifyError(tr('netsvc.err_dns_save_failed', 'DNS Rewrite Save Failed'), err); });
  }

  function loadAndRender() {
    var token = state.mountToken;
    Hive.services.dhcpDns.getOverview().then(function (data) {
      if (!state.$root || token !== state.mountToken) return;
      state.dhcp = data.dhcp;
      state.dns = data.dns;
      state.interfaces = data.interfaces;
      renderActiveTab();
    }).catch(function (err) {
      if (state.$root && token === state.mountToken) notifyError(tr('netsvc.err_refresh_failed', 'DHCP & DNS Refresh Failed'), err);
    });
  }

  function mount($container) {
    state.mountToken += 1;
    var token = state.mountToken;
    state.$root = $container;
    state.leaseSearch = '';
    cleanupDetachedModals();

    Hive.services.dhcpDns.getOverview().then(function (data) {
      if (!state.$root || token !== state.mountToken) return;
      state.dhcp = data.dhcp;
      state.dns = data.dns;
      state.interfaces = data.interfaces;
      var esc = Hive.format.escapeHtml;

      var html =
        '<div class="q-page-header">' +
        '  <div>' +
        '    <h1 class="q-page-title">' + esc(tr('netsvc.page_title', 'DHCP & DNS Services')) + '</h1>' +
        '    <p class="q-page-subtitle">' + esc(tr('netsvc.page_subtitle', 'Manage LAN DHCP leases, static IP reservations, encrypted upstream DNS, and local rewrites.')) + '</p>' +
        '  </div>' +
        '</div>' +

        '<div id="q-svc-tabs-ctx">' +
        '  <div class="q-zone-tabs-bar">' +
        '    <div class="ui secondary pointing menu" data-tab-context="#q-svc-tabs-ctx">' +
        '      <a class="item active" data-tab="leases">' + esc(tr('netsvc.tab_leases', 'LAN DHCP Pool & Leases')) + ' <span class="ui label q-mono" data-svc-count="leases">0</span></a>' +
        '      <a class="item" data-tab="reservations">' + esc(tr('netsvc.tab_reservations', 'Static Leases')) + ' <span class="ui label q-mono" data-svc-count="reservations">0</span></a>' +
        '      <a class="item" data-tab="dns">' + esc(tr('netsvc.tab_dns', 'Upstream DNS & Rewrites')) + ' <span class="ui label q-mono" data-svc-count="dns">0</span></a>' +
        '    </div>' +
        '  </div>' +

        '  <div class="ui tab active q-tab-plain" data-tab="leases">' +
        '    <div style="margin-bottom:var(--q-space-4);" id="q-dhcp-scopes"></div>' +
        '    <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '      <div class="q-toolbar">' +
        '        <div class="q-toolbar-left">' +
        '          <h2 class="q-card-title" style="margin-right:12px;">' + esc(tr('netsvc.leases_title', 'Active DHCP Leases')) + '</h2>' +
        '          <div class="ui input q-input-icon"><i data-lucide="search" class="q-icon"></i><input type="search" id="q-lease-search" aria-label="' + esc(tr('netsvc.leases_filter_aria', 'Filter active DHCP leases')) + '" placeholder="' + esc(tr('netsvc.leases_filter_placeholder', 'Filter IP, MAC, hostname...')) + '"></div>' +
        '        </div>' +
        '        <div class="q-toolbar-right">' +
        '          <button type="button" class="ui mini secondary button" id="q-dhcp-leases-refresh"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>' + esc(tr('netsvc.btn_refresh_leases', 'Refresh Leases')) + '</span></button>' +
        '        </div>' +
        '      </div>' +
        '      <div class="q-table-wrap">' +
        '        <table class="ui selectable striped table">' +
        '          <thead><tr><th>' + esc(tr('netsvc.col_ipv4_addr', 'IPv4 Address')) + '</th><th>' + esc(tr('netsvc.col_mac_addr', 'MAC Address')) + '</th><th>' + esc(tr('netsvc.col_hostname', 'Hostname')) + '</th><th>' + esc(tr('common.interface', 'Interface')) + '</th><th>' + esc(tr('netsvc.col_expires', 'Expires')) + '</th><th style="width:128px;">' + esc(tr('common.static', 'Static')) + '</th></tr></thead>' +
        '          <tbody id="q-dhcp-leases-tbody"></tbody>' +
        '        </table>' +
        '      </div>' +
        '    </div>' +
        '    <div class="q-card">' +
        '      <div class="q-collapsible-toggle-bar">' +
        '        <div>' +
        '          <h2 class="q-card-title"><i data-lucide="wrench" class="q-icon q-text-accent"></i><span>' + esc(tr('netsvc.diag_card_title', 'Advanced DHCP Diagnostics & Recovery')) + '</span></h2>' +
        '          <p class="q-card-subtitle">' + esc(tr('netsvc.diag_card_subtitle', 'Probe interfaces for rogue DHCP servers, inspect raw interface capabilities, or reset DHCP leases.')) + '</p>' +
        '        </div>' +
        '        <button type="button" class="ui secondary small button q-adv-toggle-btn" id="q-dhcp-diag-toggle" data-target="#q-dhcp-diag-body" data-show-label="' + esc(tr('netsvc.diag_show_btn', 'Show DHCP Diagnostics')) + '" data-hide-label="' + esc(tr('netsvc.diag_hide_btn', 'Hide DHCP Diagnostics')) + '" aria-expanded="false">' +
        '          <i data-lucide="sliders-horizontal" class="q-icon q-icon-sm"></i><span>' + esc(tr('netsvc.diag_show_btn', 'Show DHCP Diagnostics')) + '</span>' +
        '        </button>' +
        '      </div>' +
        '      <div class="q-collapsible-body q-collapse q-collapse-section" id="q-dhcp-diag-body" aria-hidden="true" inert>' +
        '        <div class="q-collapse-inner"><div class="q-collapse-section-body">' +
        '        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:var(--q-space-3);">' +
        '          <button type="button" class="ui mini secondary button" id="q-dhcp-ifaces-btn"><i data-lucide="network" class="q-icon q-icon-sm"></i><span>' + esc(tr('netsvc.btn_list_ifaces', 'List Interfaces')) + '</span></button>' +
        '          <button type="button" class="ui mini secondary button" id="q-dhcp-find-btn"><i data-lucide="radar" class="q-icon q-icon-sm"></i><span>' + esc(tr('netsvc.btn_find_dhcp', 'Find Active DHCP')) + '</span></button>' +
        '          <button type="button" class="ui mini basic negative button" id="q-dhcp-reset-leases-btn">' + esc(tr('netsvc.btn_reset_leases', 'Reset Leases')) + '</button>' +
        '          <button type="button" class="ui mini basic negative button" id="q-dhcp-reset-btn">' + esc(tr('netsvc.btn_reset_dhcp_cfg', 'Reset DHCP Config')) + '</button>' +
        '        </div>' +
        '        <div class="ui form">' +
        '          <div class="field" style="max-width:420px;">' +
        '            <label for="q-dhcp-iface">' + esc(tr('netsvc.field_net_iface', 'Network Interface')) + '</label>' +
        '            <div class="ui fluid selection dropdown" id="q-dhcp-iface-dd" data-q-manual-init>' +
        '              <input type="hidden" id="q-dhcp-iface" value="">' +
        '              <i class="dropdown icon"></i>' +
        '              <div class="default text">' + esc(tr('netsvc.select_iface_placeholder', 'Select interface')) + '</div>' +
        '              <div class="menu"></div>' +
        '            </div>' +
        '            <div class="q-field-hint">' + esc(tr('netsvc.hint_probe_iface', 'Select the interface to probe for active DHCPv4/DHCPv6 servers.')) + '</div>' +
        '          </div>' +
        '          <div id="q-dhcp-diagnostic-result" class="q-diag-result-box">' +
        '            <span class="q-text-muted" style="font-size:13px;">' + esc(tr('netsvc.diag_empty_hint', 'No diagnostic run yet. Click List Interfaces or Find Active DHCP to inspect.')) + '</span>' +
        '          </div>' +
        '        </div>' +
        '        </div></div>' +
        '      </div>' +
        '    </div>' +
        '  </div>' +

        '  <div class="ui tab q-tab-plain" data-tab="reservations">' +
        '    <div class="q-card">' +
        '      <div class="q-card-header">' +
        '        <div><h2 class="q-card-title">' + esc(tr('netsvc.res_card_title', 'Static MAC Reservations')) + '</h2><p class="q-card-subtitle">' + esc(tr('netsvc.res_card_subtitle', 'Deterministic IPv4 address bindings assigned by client hardware MAC address.')) + '</p></div>' +
        '        <button type="button" class="ui primary small button" id="q-add-res-btn"><i data-lucide="plus" class="q-icon q-icon-sm"></i><span>' + esc(tr('netsvc.btn_add_res', 'Add Static Lease')) + '</span></button>' +
        '      </div>' +
        '      <div class="q-table-wrap">' +
        '        <table class="ui selectable striped table">' +
        '          <thead><tr><th>' + esc(tr('netsvc.col_hostname', 'Hostname')) + '</th><th>' + esc(tr('netsvc.col_pinned_ipv4', 'Pinned IPv4')) + '</th><th>' + esc(tr('netsvc.col_mac_addr', 'MAC Address')) + '</th><th>' + esc(tr('common.interface', 'Interface')) + '</th><th style="width:86px;">' + esc(tr('common.edit', 'Edit')) + '</th></tr></thead>' +
        '          <tbody id="q-dhcp-res-tbody"></tbody>' +
        '        </table>' +
        '      </div>' +
        '    </div>' +
        '  </div>' +

        '  <div class="ui tab q-tab-plain" data-tab="dns">' +

        '    <section class="q-dns-section" id="q-dns-section-resolvers">' +
        '      <div class="q-dns-section-head">' +
        '        <span class="q-dns-section-icon" aria-hidden="true"><i data-lucide="server" class="q-icon q-icon-sm"></i></span>' +
        '        <div>' +
        '          <h2 class="q-dns-section-title">' + esc(tr('netsvc.dns_sec_resolvers_title', 'Upstream Resolvers & Core Policy')) + '</h2>' +
        '          <p class="q-dns-section-desc">' + esc(tr('netsvc.dns_sec_resolvers_desc', 'Primary DNS upstreams, caching behavior, blocking responses, rate limiting, and advanced resolver tuning.')) + '</p>' +
        '        </div>' +
        '      </div>' +
        '      <form class="ui form" id="q-dns-settings-form" novalidate>' +

        '        <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '          <div class="q-card-header">' +
        '            <div><h2 class="q-card-title">' + esc(tr('netsvc.dns_upstreams_card_title', 'Resolvers & Upstreams')) + '</h2><p class="q-card-subtitle">' + esc(tr('netsvc.dns_upstreams_card_subtitle', 'Encrypted and plain upstream resolvers, query strategy, fallback, and bootstrap IPs.')) + '</p></div>' +
        '            <div style="display:flex;gap:8px;flex-wrap:wrap;">' +
        '              <button type="button" class="ui secondary small button" id="q-dns-test-upstreams-btn"><i data-lucide="activity" class="q-icon q-icon-sm"></i><span>' + esc(tr('netsvc.btn_test_upstreams', 'Test Upstreams')) + '</span></button>' +
        '              <button type="button" class="ui secondary small button" id="q-clear-dns-cache-btn"><i data-lucide="eraser" class="q-icon q-icon-sm"></i><span>' + esc(tr('netsvc.btn_clear_cache', 'Clear DNS Cache')) + '</span></button>' +
        '            </div>' +
        '          </div>' +
        '          <div style="margin-bottom:var(--q-space-3);">' +
        '            <div class="q-field-hint" style="margin-top:0;margin-bottom:6px;">' + esc(tr('netsvc.dns_presets_label', 'Quick Encrypted DNS Presets (DoH / DoT):')) + '</div>' +
        '            <div style="display:flex;gap:6px;flex-wrap:wrap;">' +
        '              <button type="button" class="ui mini secondary button q-dns-preset-btn" data-preset="cloudflare"><i data-lucide="lock" class="q-icon q-icon-sm"></i><span>' + esc(tr('netsvc.preset_btn_cloudflare', 'Cloudflare DoH')) + '</span></button>' +
        '              <button type="button" class="ui mini secondary button q-dns-preset-btn" data-preset="quad9"><i data-lucide="shield-check" class="q-icon q-icon-sm"></i><span>' + esc(tr('netsvc.preset_btn_quad9', 'Quad9 (Malware Block)')) + '</span></button>' +
        '              <button type="button" class="ui mini secondary button q-dns-preset-btn" data-preset="google"><i data-lucide="globe" class="q-icon q-icon-sm"></i><span>' + esc(tr('netsvc.preset_btn_google', 'Google DoH')) + '</span></button>' +
        '              <button type="button" class="ui mini secondary button q-dns-preset-btn" data-preset="mullvad"><i data-lucide="shield" class="q-icon q-icon-sm"></i><span>' + esc(tr('netsvc.preset_btn_mullvad', 'Mullvad DNS')) + '</span></button>' +
        '              <button type="button" class="ui mini secondary button q-dns-preset-btn" data-preset="cloudflare-family"><i data-lucide="users" class="q-icon q-icon-sm"></i><span>' + esc(tr('netsvc.preset_btn_cloudflare_family', 'Cloudflare Family')) + '</span></button>' +
        '            </div>' +
        '          </div>' +
        '          <div class="two fields">' +
        '            <div class="field">' +
        '              <label for="q-dns-upstreams">' + esc(tr('netsvc.field_upstreams', 'Upstream DNS Servers')) + '</label>' +
        '              <textarea id="q-dns-upstreams" rows="5" class="q-mono" placeholder="tls://1.1.1.1&#10;https://dns.quad9.net/dns-query"></textarea>' +
        '              <div class="q-field-hint">' + esc(tr('netsvc.hint_upstreams', 'One per line. Supports IP, tls://, https://, and domain-scoped [/lan/]192.168.10.2.')) + '</div>' +
        '            </div>' +
        '            <div class="field">' +
        '              <label>' + esc(tr('netsvc.field_query_mode', 'Upstream Query Mode')) + '</label>' +
        '              <div class="ui fluid selection dropdown" id="q-dns-mode-dd">' +
        '                <input type="hidden" id="q-dns-mode" value="load_balance">' +
        '                <i class="dropdown icon"></i>' +
        '                <div class="text">' + esc(tr('netsvc.mode_load_balance', 'Load Balance (Weighted RTT)')) + '</div>' +
        '                <div class="menu">' +
        '                  <div class="item" data-value="load_balance">' + esc(tr('netsvc.mode_load_balance', 'Load Balance (Weighted RTT)')) + '</div>' +
        '                  <div class="item" data-value="parallel">' + esc(tr('netsvc.mode_parallel', 'Parallel Queries (Lowest Latency)')) + '</div>' +
        '                  <div class="item" data-value="fastest_addr">' + esc(tr('netsvc.mode_fastest_addr', 'Fastest IP Address (Probe A/AAAA)')) + '</div>' +
        '                </div>' +
        '              </div>' +
        '              <div class="q-field-hint">' + esc(tr('netsvc.hint_query_mode', 'Controls how queries are dispatched across multiple upstreams.')) + '</div>' +
        '              <label for="q-dns-bootstrap" style="margin-top:12px;">' + esc(tr('netsvc.field_bootstrap', 'Bootstrap DNS Servers')) + '</label>' +
        '              <input id="q-dns-bootstrap" type="text" class="q-mono" placeholder="1.1.1.1, 9.9.9.9">' +
        '              <div class="q-field-hint">' + esc(tr('netsvc.hint_bootstrap', 'Comma-separated plain IPs used to resolve DoH/DoT hostnames.')) + '</div>' +
        '            </div>' +
        '          </div>' +
        '          <div class="field" style="margin-bottom:0;">' +
        '            <label for="q-dns-fallback">' + esc(tr('netsvc.field_fallback', 'Fallback DNS Servers')) + '</label>' +
        '            <textarea id="q-dns-fallback" rows="2" class="q-mono" placeholder="tls://1.1.1.1&#10;https://dns.quad9.net/dns-query"></textarea>' +
        '            <div class="q-field-hint">' + esc(tr('netsvc.hint_fallback', 'Optional backup resolvers queried only when all primary upstreams fail.')) + '</div>' +
        '          </div>' +
        '          <div id="q-dns-upstream-test-result" class="q-upstream-test-list" hidden></div>' +
        '        </div>' +

        '        <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '          <div class="q-collapsible-toggle-bar">' +
        '            <div>' +
        '              <h2 class="q-card-title"><i data-lucide="sliders-horizontal" class="q-icon q-text-accent"></i><span>' + esc(tr('netsvc.dns_tuning_title', 'Advanced DNS Cache, Rate Limit & Resolver Tuning')) + '</span></h2>' +
        '              <p class="q-card-subtitle">' + esc(tr('netsvc.dns_tuning_subtitle', 'Cache size/TTL bounds, DNSSEC, blocking response mode, per-client rate limiting, EDNS Client Subnet, and local PTR.')) + '</p>' +
        '            </div>' +
        '            <button type="button" class="ui secondary small button q-adv-toggle-btn" id="q-dns-tuning-toggle" data-target="#q-dns-tuning-body" data-show-label="' + esc(tr('netsvc.dns_tuning_show_btn', 'Show Advanced DNS Settings')) + '" data-hide-label="' + esc(tr('netsvc.dns_tuning_hide_btn', 'Hide Advanced DNS Settings')) + '" aria-expanded="false">' +
        '              <i data-lucide="sliders-horizontal" class="q-icon q-icon-sm"></i><span>' + esc(tr('netsvc.dns_tuning_show_btn', 'Show Advanced DNS Settings')) + '</span>' +
        '            </button>' +
        '          </div>' +
        '          <div class="q-collapsible-body q-collapse q-collapse-section" id="q-dns-tuning-body" aria-hidden="true" inert>' +
        '            <div class="q-collapse-inner"><div class="q-collapse-section-body">' +

        '        <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '          <div class="q-card-header">' +
        '            <div><h2 class="q-card-title">' + esc(tr('netsvc.dns_cache_title', 'Cache & Performance')) + '</h2><p class="q-card-subtitle">' + esc(tr('netsvc.dns_cache_subtitle', 'In-memory response caching, TTL bounds, DNSSEC validation, and resolver timeout.')) + '</p></div>' +
        '            <div class="ui toggle checkbox" id="q-dns-cache-enabled-chk"><input type="checkbox" id="q-dns-cache-enabled"><label for="q-dns-cache-enabled">' + esc(tr('netsvc.field_cache_enabled', 'Enable DNS Cache')) + '</label></div>' +
        '          </div>' +
        '          <div class="four fields">' +
        '            <div class="field">' +
        '              <label for="q-dns-cache">' + esc(tr('netsvc.field_cache_size', 'Cache Size (MB)')) + '</label>' +
        '              <input id="q-dns-cache" type="number" class="q-mono" min="0" max="64" step="1">' +
        '              <div class="q-field-hint">' + esc(tr('netsvc.hint_cache_size', 'RAM cache in Megabytes (max 64 MB).')) + '</div>' +
        '            </div>' +
        '            <div class="field">' +
        '              <label for="q-dns-cache-ttl-min">' + esc(tr('netsvc.field_cache_ttl_min', 'Cache TTL Min')) + '</label>' +
        '              <input id="q-dns-cache-ttl-min" type="number" min="0" class="q-mono">' +
        '              <div class="q-field-hint">' + esc(tr('netsvc.hint_cache_ttl_min', 'Seconds (0 = respect upstream).')) + '</div>' +
        '            </div>' +
        '            <div class="field">' +
        '              <label for="q-dns-cache-ttl-max">' + esc(tr('netsvc.field_cache_ttl_max', 'Cache TTL Max')) + '</label>' +
        '              <input id="q-dns-cache-ttl-max" type="number" min="0" class="q-mono">' +
        '              <div class="q-field-hint">' + esc(tr('netsvc.hint_cache_ttl_max', 'Seconds (0 = no override).')) + '</div>' +
        '            </div>' +
        '            <div class="field">' +
        '              <label for="q-dns-upstream-timeout">' + esc(tr('netsvc.field_upstream_timeout', 'Upstream Timeout')) + '</label>' +
        '              <input id="q-dns-upstream-timeout" type="number" min="1" class="q-mono" value="10">' +
        '              <div class="q-field-hint">' + esc(tr('netsvc.hint_upstream_timeout', 'Seconds before failing over.')) + '</div>' +
        '            </div>' +
        '          </div>' +
        '          <div class="three fields" style="margin-bottom:0;">' +
        '            <div class="field"><div class="ui toggle checkbox" id="q-dns-optcache-chk"><input type="checkbox" id="q-dns-optcache" checked><label for="q-dns-optcache">' + esc(tr('netsvc.field_opt_cache', 'Optimistic Caching')) + '</label></div><div class="q-field-hint">' + esc(tr('netsvc.hint_opt_cache', 'Serve expired entries while refreshing in background.')) + '</div></div>' +
        '            <div class="field"><div class="ui toggle checkbox" id="q-dns-sec-chk"><input type="checkbox" id="q-dns-sec"><label for="q-dns-sec">' + esc(tr('netsvc.field_dnssec', 'DNSSEC Validation')) + '</label></div><div class="q-field-hint">' + esc(tr('netsvc.hint_dnssec', 'Request and validate DNSSEC signatures.')) + '</div></div>' +
        '            <div class="field"><div class="ui toggle checkbox" id="q-dns-disable-ipv6-chk"><input type="checkbox" id="q-dns-disable-ipv6"><label for="q-dns-disable-ipv6">' + esc(tr('netsvc.field_disable_ipv6', 'Disable IPv6 Answers')) + '</label></div><div class="q-field-hint">' + esc(tr('netsvc.hint_disable_ipv6', 'Drop AAAA responses for IPv4-only networks.')) + '</div></div>' +
        '          </div>' +
        '        </div>' +

        '        <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '          <div class="q-card-header">' +
        '            <div><h2 class="q-card-title">' + esc(tr('netsvc.dns_blocking_title', 'Blocking & Rate Limiting')) + '</h2><p class="q-card-subtitle">' + esc(tr('netsvc.dns_blocking_subtitle', 'Control how blocked domains respond and throttle abusive per-client query floods.')) + '</p></div>' +
        '          </div>' +
        '          <div class="two fields">' +
        '            <div class="field">' +
        '              <label>' + esc(tr('netsvc.field_blocking_mode', 'Blocking Mode')) + '</label>' +
        '              <div class="ui fluid selection dropdown" id="q-dns-blocking-mode-dd">' +
        '                <input type="hidden" id="q-dns-blocking-mode" value="default">' +
        '                <i class="dropdown icon"></i>' +
        '                <div class="text">' + esc(tr('common.default', 'Default')) + '</div>' +
        '                <div class="menu">' +
        '                  <div class="item" data-value="default">' + esc(tr('netsvc.block_mode_default', 'Default (Recommended — Null IP / Rule-Specific)')) + '</div>' +
        '                  <div class="item" data-value="refused">' + esc(tr('netsvc.block_mode_refused', 'REFUSED (Reject Query)')) + '</div>' +
        '                  <div class="item" data-value="nxdomain">' + esc(tr('netsvc.block_mode_nxdomain', 'NXDOMAIN (Domain Does Not Exist)')) + '</div>' +
        '                  <div class="item" data-value="null_ip">' + esc(tr('netsvc.block_mode_null_ip', 'Null IP (Always Return 0.0.0.0 / ::)')) + '</div>' +
        '                  <div class="item" data-value="custom_ip">' + esc(tr('netsvc.block_mode_custom_ip', 'Custom IP Address')) + '</div>' +
        '                </div>' +
        '              </div>' +
        '              <div class="q-field-hint">' + esc(tr('netsvc.hint_blocking_mode', 'DNS response returned when a domain matches a blocklist.')) + '</div>' +
        '            </div>' +
        '            <div class="field">' +
        '              <label for="q-dns-blocked-ttl">' + esc(tr('netsvc.field_blocked_ttl', 'Blocked Response TTL')) + '</label>' +
        '              <input id="q-dns-blocked-ttl" type="number" min="0" class="q-mono" value="0">' +
        '              <div class="q-field-hint">' + esc(tr('netsvc.hint_blocked_ttl', 'Seconds clients cache blocked answers (0 = default).')) + '</div>' +
        '            </div>' +
        '          </div>' +
        '          <div class="q-collapse" id="q-dns-custom-block-fields" aria-hidden="true" inert><div class="q-collapse-inner"><div class="two fields">' +
        '            <div class="field">' +
        '              <label for="q-dns-blocking-ipv4">' + esc(tr('netsvc.field_custom_block_v4', 'Custom Blocking IPv4')) + '</label>' +
        '              <input id="q-dns-blocking-ipv4" type="text" class="q-mono" placeholder="0.0.0.0">' +
        '              <div class="q-field-hint">' + esc(tr('netsvc.hint_custom_block_v4', 'Returned for blocked A queries in Custom IP mode.')) + '</div>' +
        '            </div>' +
        '            <div class="field">' +
        '              <label for="q-dns-blocking-ipv6">' + esc(tr('netsvc.field_custom_block_v6', 'Custom Blocking IPv6')) + '</label>' +
        '              <input id="q-dns-blocking-ipv6" type="text" class="q-mono" placeholder="::">' +
        '              <div class="q-field-hint">' + esc(tr('netsvc.hint_custom_block_v6', 'Returned for blocked AAAA queries in Custom IP mode.')) + '</div>' +
        '            </div>' +
        '          </div></div></div>' +
        '          <div class="three fields">' +
        '            <div class="field">' +
        '              <label for="q-dns-ratelimit">' + esc(tr('netsvc.field_ratelimit', 'Rate Limit')) + '</label>' +
        '              <input id="q-dns-ratelimit" type="number" class="q-mono" min="0" max="10000" value="0">' +
        '              <div class="q-field-hint">' + esc(tr('netsvc.hint_ratelimit', 'Requests/sec per client (0 = unlimited).')) + '</div>' +
        '            </div>' +
        '            <div class="field">' +
        '              <label for="q-dns-ratelimit-v4-prefix">' + esc(tr('netsvc.field_rl_v4_prefix', 'IPv4 Subnet Prefix')) + '</label>' +
        '              <input id="q-dns-ratelimit-v4-prefix" type="number" min="0" max="32" class="q-mono">' +
        '              <div class="q-field-hint">' + esc(tr('netsvc.hint_rl_v4_prefix', 'Mask length (0–32, default 24).')) + '</div>' +
        '            </div>' +
        '            <div class="field">' +
        '              <label for="q-dns-ratelimit-v6-prefix">' + esc(tr('netsvc.field_rl_v6_prefix', 'IPv6 Subnet Prefix')) + '</label>' +
        '              <input id="q-dns-ratelimit-v6-prefix" type="number" min="0" max="128" class="q-mono">' +
        '              <div class="q-field-hint">' + esc(tr('netsvc.hint_rl_v6_prefix', 'Mask length (0–128, default 56).')) + '</div>' +
        '            </div>' +
        '          </div>' +
        '          <div class="field" style="margin-bottom:0;">' +
        '            <label for="q-dns-ratelimit-whitelist">' + esc(tr('netsvc.field_rl_whitelist', 'Rate-Limit Whitelist')) + '</label>' +
        '            <textarea id="q-dns-ratelimit-whitelist" rows="2" class="q-mono" placeholder="192.168.10.10"></textarea>' +
        '            <div class="q-field-hint">' + esc(tr('netsvc.hint_rl_whitelist', 'Client IPv4/IPv6 addresses exempt from rate limiting (one per line).')) + '</div>' +
        '          </div>' +
        '        </div>' +

        '        <details class="q-dns-advanced-details">' +
        '          <summary>' +
        '            <div>' +
        '              <h2 class="q-card-title" style="margin:0;">' + esc(tr('netsvc.dns_adv_tuning_title', 'Advanced Resolver Tuning')) + '</h2>' +
        '              <p class="q-card-subtitle" style="margin:2px 0 0;">' + esc(tr('netsvc.dns_adv_tuning_subtitle', 'EDNS Client Subnet (ECS), private reverse DNS (PTR), client hostname resolution, and external upstream file.')) + '</p>' +
        '            </div>' +
        '            <span class="q-dns-details-chevron" aria-hidden="true"><i data-lucide="chevron-down" class="q-icon q-icon-sm"></i></span>' +
        '          </summary>' +
        '          <div class="q-dns-advanced-body">' +
        '            <div class="two fields">' +
        '              <div class="field"><div class="ui toggle checkbox" id="q-dns-edns-chk"><input type="checkbox" id="q-dns-edns"><label for="q-dns-edns">' + esc(tr('netsvc.field_edns', 'EDNS Client Subnet (ECS)')) + '</label></div><div class="q-field-hint">' + esc(tr('netsvc.hint_edns', 'Forward client subnet hint to upstream resolvers for CDN geo-routing.')) + '</div></div>' +
        '              <div class="field"><div class="ui toggle checkbox" id="q-dns-edns-custom-chk"><input type="checkbox" id="q-dns-edns-custom"><label for="q-dns-edns-custom">' + esc(tr('netsvc.field_edns_custom', 'Use Custom ECS Address')) + '</label></div><div class="q-field-hint">' + esc(tr('netsvc.hint_edns_custom', 'Send a fixed public IP instead of the client subnet.')) + '</div></div>' +
        '            </div>' +
        '            <div class="field q-collapse" id="q-dns-edns-custom-ip-wrap" style="max-width:360px;" aria-hidden="true" inert><div class="q-collapse-inner">' +
        '              <label for="q-dns-edns-custom-ip">' + esc(tr('netsvc.field_edns_custom_ip', 'Custom ECS IP')) + '</label>' +
        '              <input id="q-dns-edns-custom-ip" type="text" class="q-mono" placeholder="203.0.113.1">' +
        '              <div class="q-field-hint">' + esc(tr('netsvc.hint_edns_custom_ip', 'IPv4 or IPv6 address advertised in EDNS Client Subnet option.')) + '</div>' +
        '            </div></div>' +
        '            <div class="two fields">' +
        '              <div class="field"><div class="ui toggle checkbox" id="q-dns-private-ptr-chk"><input type="checkbox" id="q-dns-private-ptr"><label for="q-dns-private-ptr">' + esc(tr('netsvc.field_private_ptr', 'Use Private Reverse DNS Resolvers')) + '</label></div><div class="q-field-hint">' + esc(tr('netsvc.hint_private_ptr', 'Query local PTR servers for RFC1918 reverse lookups.')) + '</div></div>' +
        '              <div class="field"><div class="ui toggle checkbox" id="q-dns-resolve-clients-chk"><input type="checkbox" id="q-dns-resolve-clients"><label for="q-dns-resolve-clients">' + esc(tr('netsvc.field_resolve_clients', 'Resolve Client Hostnames')) + '</label></div><div class="q-field-hint">' + esc(tr('netsvc.hint_resolve_clients', 'Perform rDNS lookups to label LAN clients in query logs.')) + '</div></div>' +
        '            </div>' +
        '            <div class="two fields" style="margin-bottom:0;">' +
        '              <div class="field">' +
        '                <label for="q-dns-local-ptr">' + esc(tr('netsvc.field_local_ptr', 'Local PTR Upstreams')) + '</label>' +
        '                <textarea id="q-dns-local-ptr" rows="3" class="q-mono"></textarea>' +
        '                <div id="q-dns-local-ptr-defaults" class="q-field-hint"></div>' +
        '              </div>' +
        '              <div class="field">' +
        '                <label for="q-dns-upstream-file">' + esc(tr('netsvc.field_upstream_file', 'Upstream DNS File Path')) + '</label>' +
        '                <input id="q-dns-upstream-file" type="text" class="q-mono" autocomplete="off" placeholder="/etc/netbee/upstreams.txt">' +
        '                <div class="q-field-hint">' + esc(tr('netsvc.hint_upstream_file', 'Optional server-side file path overriding the upstream list above.')) + '</div>' +
        '              </div>' +
        '            </div>' +
        '          </div>' +
        '        </details>' +
        '            </div></div>' +
        '          </div>' +
        '        </div>' +

        '        <div class="q-dns-stage-bar">' +
        '          <span class="q-text-secondary" style="font-size:12.5px;">' + esc(tr('netsvc.dns_stage_note', 'Changes to Resolvers, Cache, Blocking, and Advanced Tuning are staged together until you click Apply.')) + '</span>' +
        '          <button type="submit" class="ui primary button"><i data-lucide="check" class="q-icon q-icon-sm"></i><span>' + esc(tr('netsvc.btn_save_dns', 'Save DNS Settings')) + '</span></button>' +
        '        </div>' +
        '      </form>' +
        '    </section>' +

        '    <section class="q-dns-section" id="q-dns-section-rewrites">' +
        '      <div class="q-dns-section-head">' +
        '        <span class="q-dns-section-icon" aria-hidden="true"><i data-lucide="globe" class="q-icon q-icon-sm"></i></span>' +
        '        <div>' +
        '          <h2 class="q-dns-section-title">' + esc(tr('netsvc.dns_rewrites_sec_title', 'Local DNS Rewrites')) + '</h2>' +
        '          <p class="q-dns-section-desc">' + esc(tr('netsvc.dns_rewrites_sec_desc', 'Authoritative split-horizon domain overrides for internal LAN and WireGuard services.')) + '</p>' +
        '        </div>' +
        '      </div>' +
        '      <div class="q-card">' +
        '        <div class="q-card-header">' +
        '          <div><h2 class="q-card-title">' + esc(tr('netsvc.dns_rewrites_card_title', 'Configured Domain Rewrites')) + '</h2><p class="q-card-subtitle">' + esc(tr('netsvc.dns_rewrites_card_subtitle', 'Return fixed IPv4, IPv6, or CNAME targets before querying upstream DNS.')) + '</p></div>' +
        '          <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap;">' +
        '            <div class="ui toggle checkbox" id="q-dns-rewrites-enabled-chk"><input type="checkbox" id="q-dns-rewrites-enabled"><label for="q-dns-rewrites-enabled">' + esc(tr('netsvc.field_rewrites_enabled', 'Rewrites Enabled')) + '</label></div>' +
        '            <button type="button" class="ui primary small button" id="q-add-dns-btn"><i data-lucide="plus" class="q-icon q-icon-sm"></i><span>' + esc(tr('netsvc.btn_add_rewrite', 'Add DNS Rewrite')) + '</span></button>' +
        '          </div>' +
        '        </div>' +
        '        <div class="q-table-wrap">' +
        '          <table class="ui selectable striped table">' +
        '            <thead><tr><th>' + esc(tr('netsvc.field_domain_fqdn', 'Domain / FQDN')) + '</th><th>' + esc(tr('common.type', 'Type')) + '</th><th>' + esc(tr('netsvc.field_answer', 'Answer')) + '</th><th style="width:86px;">' + esc(tr('common.edit', 'Edit')) + '</th></tr></thead>' +
        '            <tbody id="q-dns-ov-tbody"></tbody>' +
        '          </table>' +
        '        </div>' +
        '      </div>' +
        '    </section>' +

        '    <div class="q-card" style="margin-top:var(--q-space-4);">' +
        '      <div class="q-collapsible-toggle-bar">' +
        '        <div>' +
        '          <h2 class="q-card-title"><i data-lucide="shield-check" class="q-icon q-text-accent"></i><span>' + esc(tr('netsvc.dns_adv_sec_title', 'Advanced DNS Access Control & Encrypted Listeners (DoH / DoT)')) + '</span></h2>' +
        '          <p class="q-card-subtitle">' + esc(tr('netsvc.dns_adv_sec_subtitle', 'Configure per-client allow/deny DNS ACLs, router-hosted DoH/DoT TLS certificates, and Apple mobileconfig profiles.')) + '</p>' +
        '        </div>' +
        '        <button type="button" class="ui secondary small button q-adv-toggle-btn" id="q-dns-adv-sec-toggle" data-target="#q-dns-adv-sec-body" data-show-label="' + esc(tr('netsvc.dns_adv_sec_show_btn', 'Show Access & Encryption')) + '" data-hide-label="' + esc(tr('netsvc.dns_adv_sec_hide_btn', 'Hide Access & Encryption')) + '" aria-expanded="false">' +
        '          <i data-lucide="sliders-horizontal" class="q-icon q-icon-sm"></i><span>' + esc(tr('netsvc.dns_adv_sec_show_btn', 'Show Access & Encryption')) + '</span>' +
        '        </button>' +
        '      </div>' +
        '      <div class="q-collapsible-body q-collapse q-collapse-section" id="q-dns-adv-sec-body" aria-hidden="true" inert>' +
        '        <div class="q-collapse-inner"><div class="q-collapse-section-body">' +

        '    <section class="q-dns-section" id="q-dns-section-access">' +
        '      <div class="q-dns-section-head">' +
        '        <span class="q-dns-section-icon" aria-hidden="true"><i data-lucide="lock" class="q-icon q-icon-sm"></i></span>' +
        '        <div>' +
        '          <h2 class="q-dns-section-title">' + esc(tr('netsvc.dns_access_sec_title', 'Access Control')) + '</h2>' +
        '          <p class="q-dns-section-desc">' + esc(tr('netsvc.dns_access_sec_desc', 'Allow or refuse DNS queries by client IP, CIDR, ClientID, or disallowed domain.')) + '</p>' +
        '        </div>' +
        '      </div>' +
        '      <div class="q-card">' +
        '        <div class="q-card-header">' +
        '          <div><h2 class="q-card-title">' + esc(tr('netsvc.dns_access_card_title', 'DNS Client & Host Access Lists')) + '</h2><p class="q-card-subtitle">' + esc(tr('netsvc.dns_access_card_subtitle', 'Restrict resolver access and drop disallowed domains before upstream lookup. Saved immediately.')) + '</p></div>' +
        '          <button type="button" class="ui small primary button" id="q-dns-access-save">' + esc(tr('netsvc.btn_save_access', 'Save Access Lists')) + '</button>' +
        '        </div>' +
        '        <div class="ui form" id="q-dns-access-form">' +
        '          <div class="three fields" style="margin-bottom:0;">' +
        '            <div class="field">' +
        '              <label for="q-dns-access-allow">' + esc(tr('netsvc.field_allowed_clients', 'Allowed Clients')) + '</label>' +
        '              <textarea id="q-dns-access-allow" rows="5" class="q-mono" placeholder="192.168.10.0/24"></textarea>' +
        '              <div class="q-field-hint">' + esc(tr('netsvc.hint_allowed_clients', 'One IP, CIDR, or ClientID per line. Leave empty to allow all.')) + '</div>' +
        '            </div>' +
        '            <div class="field">' +
        '              <label for="q-dns-access-deny">' + esc(tr('netsvc.field_disallowed_clients', 'Disallowed Clients')) + '</label>' +
        '              <textarea id="q-dns-access-deny" rows="5" class="q-mono"></textarea>' +
        '              <div class="q-field-hint">' + esc(tr('netsvc.hint_disallowed_clients', 'Clients explicitly refused by the DNS server.')) + '</div>' +
        '            </div>' +
        '            <div class="field">' +
        '              <label for="q-dns-access-blocked">' + esc(tr('netsvc.field_disallowed_domains', 'Disallowed Domains / Hosts')) + '</label>' +
        '              <textarea id="q-dns-access-blocked" rows="5" class="q-mono" placeholder="example.com"></textarea>' +
        '              <div class="q-field-hint">' + esc(tr('netsvc.hint_disallowed_domains', 'Domains or DNS filter rules dropped before upstream lookup.')) + '</div>' +
        '            </div>' +
        '          </div>' +
        '        </div>' +
        '      </div>' +
        '    </section>' +

        '    <section class="q-dns-section" id="q-dns-section-encryption">' +
        '      <div class="q-dns-section-head">' +
        '        <span class="q-dns-section-icon" aria-hidden="true"><i data-lucide="shield-check" class="q-icon q-icon-sm"></i></span>' +
        '        <div>' +
        '          <h2 class="q-dns-section-title">' + esc(tr('netsvc.dns_enc_sec_title', 'Encrypted DNS & Client Profiles')) + '</h2>' +
        '          <p class="q-dns-section-desc">' + esc(tr('netsvc.dns_enc_sec_desc', 'Serve DNS-over-HTTPS (DoH) and DNS-over-TLS (DoT) endpoints with TLS certificates and generate Apple device profiles.')) + '</p>' +
        '        </div>' +
        '      </div>' +
        '      <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '        <div class="q-card-header">' +
        '          <div><h2 class="q-card-title">' + esc(tr('netsvc.dns_enc_card_title', 'Encrypted DNS Listeners')) + '</h2><p class="q-card-subtitle">' + esc(tr('netsvc.dns_enc_card_subtitle', 'Configure DoH and DoT listeners with TLS certificates. Saved immediately.')) + '</p></div>' +
        '          <div style="display:flex;gap:8px;flex-wrap:wrap;">' +
        '            <button type="button" class="ui mini secondary button" id="q-dns-encryption-validate">' + esc(tr('netsvc.btn_validate', 'Validate')) + '</button>' +
        '            <button type="button" class="ui mini primary button" id="q-dns-encryption-save">' + esc(tr('netsvc.btn_save_encryption', 'Save Encryption')) + '</button>' +
        '          </div>' +
        '        </div>' +
        '        <div class="ui form" id="q-dns-encryption-form">' +
        '          <div class="two fields">' +
        '            <div class="field">' +
        '              <div class="ui toggle checkbox" id="q-dns-en-enabled-chk" style="margin-top:6px;"><input type="checkbox" id="q-dns-en-enabled"><label for="q-dns-en-enabled">' + esc(tr('netsvc.field_enc_enabled', 'Enable Encrypted DNS')) + '</label></div>' +
        '              <div class="q-field-hint">' + esc(tr('netsvc.hint_enc_enabled', 'Serve DNS-over-HTTPS (DoH) and DNS-over-TLS (DoT) listeners.')) + '</div>' +
        '            </div>' +
        '            <div class="field">' +
        '              <label for="q-dns-en-server">' + esc(tr('netsvc.field_server_name', 'Server Name')) + '</label>' +
        '              <input id="q-dns-en-server" type="text" class="q-mono" placeholder="dns.example.net">' +
        '              <div class="q-field-hint">' + esc(tr('netsvc.hint_server_name', 'FQDN matching the TLS certificate SAN/CN.')) + '</div>' +
        '            </div>' +
        '          </div>' +
        '          <div class="two fields">' +
        '            <div class="field"><label for="q-dns-en-https-port">' + esc(tr('netsvc.field_https_port', 'HTTPS (DoH) Port')) + '</label><input id="q-dns-en-https-port" type="number" class="q-mono" min="0" max="65535"><div class="q-field-hint">' + esc(tr('netsvc.hint_https_port', '0 disables; avoid 443 (used by Hive).')) + '</div></div>' +
        '            <div class="field"><label for="q-dns-en-dot-port">' + esc(tr('netsvc.field_dot_port', 'DoT Port')) + '</label><input id="q-dns-en-dot-port" type="number" class="q-mono" min="0" max="65535"><div class="q-field-hint">' + esc(tr('netsvc.hint_dot_port', 'Default 853.')) + '</div></div>' +
        '          </div>' +
        '          <div class="field">' +
        '            <div class="ui toggle checkbox" id="q-dns-en-plain-chk"><input type="checkbox" id="q-dns-en-plain"><label for="q-dns-en-plain">' + esc(tr('netsvc.field_plain_dns', 'Allow Plain DNS (Port 53)')) + '</label></div>' +
        '          </div>' +
        '          <div id="q-dns-en-disabled-note" class="q-field-hint" style="margin-top:4px;">' + esc(tr('netsvc.enc_disabled_note', 'Enable Encrypted DNS above to configure TLS certificate paths, PEM chains, and private keys.')) + '</div>' +
        '          <div class="q-collapse q-collapse-mt-sm" id="q-dns-en-cert-fields" aria-hidden="true" inert><div class="q-collapse-inner">' +
        '            <div class="two fields">' +
        '              <div class="field"><label for="q-dns-en-cert-path">' + esc(tr('netsvc.field_cert_path', 'Certificate Path')) + '</label><input id="q-dns-en-cert-path" type="text" class="q-mono" autocomplete="off"><div class="q-field-hint">' + esc(tr('netsvc.hint_router_path', 'Path on router filesystem.')) + '</div></div>' +
        '              <div class="field"><label for="q-dns-en-key-path">' + esc(tr('netsvc.field_key_path', 'Private Key Path')) + '</label><input id="q-dns-en-key-path" type="text" class="q-mono" autocomplete="off"><div class="q-field-hint">' + esc(tr('netsvc.hint_router_path', 'Path on router filesystem.')) + '</div></div>' +
        '            </div>' +
        '            <div class="two fields" style="margin-bottom:0;">' +
        '              <div class="field">' +
        '                <label for="q-dns-en-cert-chain">' + esc(tr('netsvc.field_cert_chain', 'Certificate Chain PEM')) + '</label>' +
        '                <textarea id="q-dns-en-cert-chain" rows="4" class="q-mono" placeholder="-----BEGIN CERTIFICATE-----"></textarea>' +
        '                <div class="q-field-hint">' + esc(tr('netsvc.hint_cert_chain', 'Inline PEM certificate chain (alternative to file path).')) + '</div>' +
        '              </div>' +
        '              <div class="field">' +
        '                <label for="q-dns-en-private-key">' + esc(tr('netsvc.field_priv_key', 'Private Key PEM')) + '</label>' +
        '                <textarea id="q-dns-en-private-key" rows="4" class="q-mono" autocomplete="off" placeholder="' + esc(tr('netsvc.placeholder_priv_key', 'Paste only when adding or replacing the key')) + '"></textarea>' +
        '                <div class="q-field-hint">' + esc(tr('netsvc.hint_priv_key', 'Never returned by netbeed. Leave blank to keep the saved key.')) + '</div>' +
        '              </div>' +
        '            </div>' +
        '          </div></div>' +
        '        </div>' +
        '        <div id="q-dns-encryption-result" class="q-diag-result-box" hidden></div>' +
        '      </div>' +

        '      <div class="q-card">' +
        '        <div class="q-card-header">' +
        '          <div><h2 class="q-card-title">' + esc(tr('netsvc.dns_mobile_title', 'Apple DNS Configuration Profiles')) + '</h2><p class="q-card-subtitle">' + esc(tr('netsvc.dns_mobile_subtitle', 'Download signed-ready .mobileconfig profiles for iOS, iPadOS, and macOS clients.')) + '</p></div>' +
        '        </div>' +
        '        <div class="ui form" id="q-dns-mobile-config">' +
        '          <div class="three fields" style="margin-bottom:0;">' +
        '            <div class="field">' +
        '              <label for="q-dns-mobile-host">' + esc(tr('netsvc.field_mobile_host', 'DNS Hostname')) + '</label>' +
        '              <input id="q-dns-mobile-host" type="text" class="q-mono" placeholder="dns.example.net">' +
        '              <div class="q-field-hint">' + esc(tr('netsvc.hint_mobile_host', 'Public or LAN FQDN serving DoH/DoT.')) + '</div>' +
        '            </div>' +
        '            <div class="field">' +
        '              <label for="q-dns-mobile-client">' + esc(tr('netsvc.field_mobile_client', 'Client ID')) + '</label>' +
        '              <input id="q-dns-mobile-client" type="text" class="q-mono" placeholder="family-phone">' +
        '              <div class="q-field-hint">' + esc(tr('netsvc.hint_mobile_client', 'Optional per-device identifier.')) + '</div>' +
        '            </div>' +
        '            <div class="field" style="display:flex;align-items:center;gap:8px;padding-top:22px;flex-wrap:wrap;">' +
        '              <button type="button" class="ui small secondary button" id="q-dns-mobile-doh"><i data-lucide="download" class="q-icon q-icon-sm"></i><span>' + esc(tr('netsvc.btn_doh_profile', 'DoH Profile')) + '</span></button>' +
        '              <button type="button" class="ui small secondary button" id="q-dns-mobile-dot"><i data-lucide="download" class="q-icon q-icon-sm"></i><span>' + esc(tr('netsvc.btn_dot_profile', 'DoT Profile')) + '</span></button>' +
        '            </div>' +
        '          </div>' +
        '        </div>' +
        '      </div>' +
        '    </section>' +
        '        </div></div>' +
        '      </div>' +
        '    </div>' +

        '  </div>' +
        '</div>' +
        renderModalsHtml();

      $container.html(html);
      if (Hive.icons) Hive.icons.render();
      if (Hive.ui) Hive.ui.init($container);
      renderActiveTab();

      // Populate DHCP interface dropdown immediately with fallback, then hydrate live from netbee-dhcpd
      populateDhcpInterfaceDropdown(fallbackDhcpInterfaces(), false);
      Hive.services.dhcpDns.getDhcpInterfaces().then(function (list) {
        if (!state.$root || token !== state.mountToken) return;
        if (Array.isArray(list) && list.length) {
          populateDhcpInterfaceDropdown(list, false);
        }
      }).catch(function () {
        // Fallback interfaces already populated cleanly
      });
    }).catch(function (err) {
      if (!state.$root || token !== state.mountToken) return;
      Hive.ui.renderErrorState($container, {
        title: tr('netsvc.err_load_title', 'Failed to Load DHCP & DNS Services'),
        message: (err && err.message) || tr('netsvc.err_load_msg', 'Could not load DHCP leases and upstream DNS configuration.'),
        onRetry: function () { mount($container); }
      });
    });

    $container.on('change.qDhcpDns', '#q-dns-blocking-mode', syncBlockingModeFields);
    $container.on('change.qDhcpDns', '#q-dns-edns-custom', syncCustomEcsField);
    $container.on('change.qDhcpDns', '#q-dns-en-enabled', syncEncryptionFields);

    $container.on('click.qDhcpDns', '.q-adv-toggle-btn', function () {
      var $btn = $(this);
      var targetSel = $btn.attr('data-target');
      var $body = state.$root.find(targetSel);
      if (!$body.length) return;
      var willShow = !$body.hasClass('is-open');
      Hive.ui.setCollapse($body, willShow);
      $btn.attr('aria-expanded', String(willShow));
      $btn.find('span').text(willShow ? ($btn.attr('data-hide-label') || tr('netsvc.adv_hide_fallback', 'Hide Advanced Settings')) : ($btn.attr('data-show-label') || tr('netsvc.adv_show_fallback', 'Show Advanced Settings')));
    });

    $container.on('input.qDhcpDns', '#q-lease-search', function () {
      state.leaseSearch = $.trim($(this).val());
      renderActiveTab();
    });

    $container.on('click.qDhcpDns', '#q-dhcp-leases-refresh', function () {
      var $btn = $(this).addClass('loading disabled');
      Hive.services.dhcpDns.refreshLeases().then(function (dhcp) {
        if (!state.$root) return;
        state.dhcp = dhcp;
        renderActiveTab();
      }).catch(function (err) {
        notifyError(tr('netsvc.err_lease_refresh', 'Lease Refresh Failed'), err);
      }).finally(function () {
        if (state.$root) $btn.removeClass('loading disabled');
      });
    });

    $container.on('click.qDhcpDns', '#q-dhcp-ifaces-btn', function () {
      var $btn = $(this).addClass('loading disabled');
      Hive.services.dhcpDns.getDhcpInterfaces().then(function (list) {
        if (!state.$root) return;
        var resolved = Array.isArray(list) && list.length ? list : fallbackDhcpInterfaces();
        populateDhcpInterfaceDropdown(resolved, true);
        state.$root.find('#q-dhcp-diagnostic-result').html(renderDhcpInterfacesTable(resolved));
      }).catch(function (err) {
        notifyError(tr('netsvc.err_iface_discovery', 'Interface Discovery Failed'), err);
      }).finally(function () {
        if (state.$root) $btn.removeClass('loading disabled');
      });
    });

    $container.on('click.qDhcpDns', '#q-dhcp-find-btn', function () {
      var iface = $.trim(state.$root.find('#q-dhcp-iface').val());
      if (!iface) {
        Hive.ui.notify({ title: tr('netsvc.toast_iface_req_title', 'Interface Required'), message: tr('netsvc.toast_iface_req_msg', 'Select a network interface before probing for active DHCP servers.'), type: 'warning' });
        return;
      }
      var $btn = $(this).addClass('loading disabled');
      Hive.services.dhcpDns.findActiveDhcp(iface).then(function (response) {
        if (!state.$root) return;
        state.$root.find('#q-dhcp-diagnostic-result').html(renderDhcpFindResult(iface, response));
        Hive.ui.notify({ title: tr('netsvc.toast_diag_done_title', 'DHCP Diagnostic Complete'), message: tr('netsvc.toast_diag_done_msg', { iface: iface }, 'Active DHCP probe finished on {iface}.'), type: 'info' });
      }).catch(function (err) {
        notifyError(tr('netsvc.err_dhcp_discovery', 'DHCP Discovery Failed'), err);
      }).finally(function () {
        if (state.$root) $btn.removeClass('loading disabled');
      });
    });

    $container.on('click.qDhcpDns', '#q-dhcp-reset-btn, #q-dhcp-reset-leases-btn', function () {
      var $btn = $(this);
      var resetLeases = $btn.is('#q-dhcp-reset-leases-btn');
      Hive.ui.confirm({
        title: resetLeases ? tr('netsvc.confirm_reset_leases_title', 'Reset DHCP Leases?') : tr('netsvc.confirm_reset_dhcp_title', 'Reset DHCP Configuration?'),
        message: resetLeases
          ? tr('netsvc.confirm_reset_leases_msg', 'Remove all current dynamic DHCP leases? This does not delete static reservations.')
          : tr('netsvc.confirm_reset_dhcp_msg', 'Restore default LAN DHCP pool (.100–.200, 12h lease) for your active LAN subnet and clear custom DHCPv4 options?'),
        confirmText: resetLeases ? tr('netsvc.btn_reset_leases', 'Reset Leases') : tr('netsvc.btn_reset_dhcp', 'Reset DHCP'),
        danger: true,
        onConfirm: function () {
          $btn.addClass('loading disabled');
          var request = resetLeases ? Hive.services.dhcpDns.resetDhcpLeases() : Hive.services.dhcpDns.resetDhcp();
          request.then(function (response) {
            if (!state.$root) return;
            var esc = Hive.format.escapeHtml;
            var summary = resetLeases ? tr('netsvc.reset_leases_done', 'Dynamic DHCP leases were cleared.') : tr('netsvc.reset_dhcp_done', 'DHCP configuration was reset to defaults.');
            state.$root.find('#q-dhcp-diagnostic-result').html(
              '<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;">' +
              '  <span>' + esc(summary) + '</span>' +
              '  <span class="ui mini label q-status-success">' + esc(tr('netsvc.status_completed', 'Completed')) + '</span>' +
              '</div>' +
              (response ? '<details style="margin-top:8px;"><summary class="q-text-muted" style="cursor:pointer;font-size:12px;">' + esc(tr('netsvc.raw_response_json', 'Raw response JSON')) + '</summary><pre class="q-mono" style="white-space:pre-wrap;margin:8px 0 0;font-size:12px;color:var(--q-text-secondary);">' + esc(JSON.stringify(response, null, 2)) + '</pre></details>' : '')
            );
            Hive.ui.notify({ title: resetLeases ? tr('netsvc.toast_leases_reset_title', 'DHCP Leases Reset') : tr('netsvc.toast_dhcp_reset_title', 'DHCP Configuration Reset'), message: summary, type: 'success' });
            return Hive.services.dhcpDns.getOverview().then(function (data) {
              if (!state.$root) return;
              state.dhcp = data.dhcp;
              state.dns = data.dns;
              state.interfaces = data.interfaces;
              renderActiveTab();
            });
          }).catch(function (err) {
            notifyError(resetLeases ? tr('netsvc.err_lease_reset', 'Lease Reset Failed') : tr('netsvc.err_dhcp_reset', 'DHCP Reset Failed'), err);
          }).finally(function () {
            if (state.$root) $btn.removeClass('loading disabled');
          });
        }
      });
    });

    $container.on('click.qDhcpDns', '#q-dns-test-upstreams-btn', function () {
      var $btn = $(this).addClass('loading disabled');
      var upstreams = String(state.$root.find('#q-dns-upstreams').val() || '').split('\n').map(function (line) { return $.trim(line); }).filter(Boolean);
      var bootstrapDns = String(state.$root.find('#q-dns-bootstrap').val() || '').split(',').map(function (ip) { return $.trim(ip); }).filter(Boolean);
      var fallbackDns = String(state.$root.find('#q-dns-fallback').val() || '').split('\n').map(function (line) { return $.trim(line); }).filter(Boolean);
      if (!upstreams.length || !upstreams.every(validUpstreamResolver) || !fallbackDns.every(validUpstreamResolver)) {
        $btn.removeClass('loading disabled');
        Hive.ui.notify({ title: tr('netsvc.err_invalid_upstreams_title', 'Invalid Upstreams'), message: tr('netsvc.err_invalid_upstreams_test', 'Enter valid upstream and fallback resolvers before testing.'), type: 'error' });
        return;
      }
      if (bootstrapDns.length && !bootstrapDns.every(validBootstrapResolver)) {
        $btn.removeClass('loading disabled');
        Hive.ui.notify({ title: tr('netsvc.err_invalid_bootstrap_title', 'Invalid Bootstrap DNS'), message: tr('netsvc.err_invalid_bootstrap_msg', 'Bootstrap servers must be plain IPv4/IPv6 addresses.'), type: 'error' });
        return;
      }
      var privateUpstreams = String(state.$root.find('#q-dns-local-ptr').val() || '').split('\n').map(function (line) { return $.trim(line); }).filter(Boolean);
      if (!privateUpstreams.every(validUpstreamResolver)) {
        $btn.removeClass('loading disabled');
        Hive.ui.notify({ title: tr('netsvc.err_invalid_ptr_title', 'Invalid Local PTR Upstream'), message: tr('netsvc.err_invalid_ptr_msg', 'Each local PTR resolver must be a valid upstream address.'), type: 'error' });
        return;
      }
      Hive.services.dhcpDns.testUpstreams({ upstream_dns: upstreams, bootstrap_dns: bootstrapDns, fallback_dns: fallbackDns, private_upstream: privateUpstreams }).then(function (response) {
        if (!state.$root) return;
        state.$root.find('#q-dns-upstream-test-result').html(renderUpstreamTestResults(response)).prop('hidden', false);
      }).catch(function (err) {
        notifyError(tr('netsvc.err_upstream_test', 'Upstream Test Failed'), err);
      }).finally(function () {
        if (state.$root) $btn.removeClass('loading disabled');
      });
    });

    $container.on('click.qDhcpDns', '#q-dns-encryption-validate, #q-dns-encryption-save', function () {
      var $btn = $(this);
      var validate = $btn.is('#q-dns-encryption-validate');
      var certPem = String(state.$root.find('#q-dns-en-cert-chain').val() || '').trim();
      var privateKeyPem = String(state.$root.find('#q-dns-en-private-key').val() || '').trim();
      var privateKeyPath = $.trim(state.$root.find('#q-dns-en-key-path').val());
      var config = {
        enabled: state.$root.find('#q-dns-en-enabled').is(':checked'),
        server_name: $.trim(state.$root.find('#q-dns-en-server').val()),
        port_https: Number(state.$root.find('#q-dns-en-https-port').val()) || 0,
        port_dns_over_tls: Number(state.$root.find('#q-dns-en-dot-port').val()) || 0,
        port_dns_over_quic: 0,
        certificate_path: $.trim(state.$root.find('#q-dns-en-cert-path').val()),
        private_key_path: privateKeyPath,
        private_key_saved: Boolean(!privateKeyPem && !privateKeyPath && state.dns.encryption && state.dns.encryption.private_key_saved),
        force_https: false,
        serve_plain_dns: state.$root.find('#q-dns-en-plain').is(':checked')
      };
      try {
        if (certPem) config.certificate_chain = window.btoa(certPem);
        if (privateKeyPem) config.private_key = window.btoa(privateKeyPem);
      } catch (encodeErr) {
        notifyError(tr('netsvc.err_invalid_pem', 'Invalid PEM Text'), encodeErr);
        return;
      }
      $btn.addClass('loading disabled');
      var request = validate ? Hive.services.dhcpDns.validateEncryption(config) : Hive.services.dhcpDns.saveEncryption(config);
      request.then(function (response) {
        if (!state.$root) return;
        state.$root.find('#q-dns-encryption-result').html(renderEncryptionResult(validate, response)).prop('hidden', false);
        if (!validate) {
          var savedConfig = Object.assign({}, (response && response.config) || config);
          if (privateKeyPem) savedConfig.private_key_saved = true;
          delete savedConfig.private_key;
          state.dns.encryption = savedConfig;
          state.$root.find('#q-dns-en-private-key').val('');
          Hive.ui.notify({ title: tr('netsvc.toast_enc_saved_title', 'DNS Encryption Saved'), message: tr('netsvc.toast_enc_saved_msg', 'Encrypted DNS listener settings were saved.'), type: 'success' });
        } else {
          Hive.ui.notify({ title: tr('netsvc.toast_enc_valid_title', 'DNS Encryption Validated'), message: tr('netsvc.toast_enc_valid_msg', 'Validation completed.'), type: 'success' });
        }
      }).catch(function (err) {
        notifyError(validate ? tr('netsvc.err_enc_validate', 'Encryption Validation Failed') : tr('netsvc.err_enc_save', 'Encryption Save Failed'), err);
      }).finally(function () {
        if (state.$root) $btn.removeClass('loading disabled');
      });
    });

    $container.on('click.qDhcpDns', '#q-dns-mobile-doh, #q-dns-mobile-dot', function () {
      var $btn = $(this).addClass('loading disabled');
      var protocol = $btn.is('#q-dns-mobile-dot') ? 'dot' : 'doh';
      var host = $.trim(state.$root.find('#q-dns-mobile-host').val());
      var clientId = $.trim(state.$root.find('#q-dns-mobile-client').val());
      if (!host) {
        $btn.removeClass('loading disabled');
        notifyError(tr('netsvc.err_dns_host_req_title', 'DNS Hostname Required'), new Error(tr('netsvc.err_dns_host_req_msg', 'Enter the public hostname configured for encrypted DNS.')));
        return;
      }
      Hive.services.dhcpDns.downloadMobileConfig(protocol, host, clientId).then(function (filename) {
        Hive.ui.notify({ title: tr('netsvc.toast_profile_dl_title', 'DNS Profile Downloaded'), message: tr('netsvc.toast_profile_dl_msg', { filename: filename }, '{filename} was generated by NetBee DNS.'), type: 'success' });
      }).catch(function (err) {
        notifyError(tr('netsvc.err_profile_dl', 'DNS Profile Download Failed'), err);
      }).finally(function () {
        if (state.$root) $btn.removeClass('loading disabled');
      });
    });

    $container.on('click.qDhcpDns', '#q-dns-access-save', function () {
      var $btn = $(this).addClass('loading disabled');
      function lines(selector) { return String(state.$root.find(selector).val() || '').split('\n').map(function (line) { return $.trim(line); }).filter(Boolean); }
      var config = { allowed_clients: lines('#q-dns-access-allow'), disallowed_clients: lines('#q-dns-access-deny'), blocked_hosts: lines('#q-dns-access-blocked') };
      Hive.services.dhcpDns.saveDnsAccess(config).then(function () {
        state.dns.access = config;
        Hive.ui.notify({ title: tr('netsvc.toast_access_saved_title', 'DNS Access Lists Saved'), message: tr('netsvc.toast_access_saved_msg', 'Client allow/deny and blocked host lists were saved.'), type: 'success' });
      }).catch(function (err) {
        notifyError(tr('netsvc.err_access_save', 'DNS Access Save Failed'), err);
      }).finally(function () {
        if (state.$root) $btn.removeClass('loading disabled');
      });
    });

    $container.on('change.qDhcpDns', '#q-dns-rewrites-enabled', function () {
      var enabled = this.checked;
      Hive.services.dhcpDns.saveRewriteSettings(enabled).then(function () {
        state.dns.rewritesEnabled = enabled;
        Hive.ui.notify({
          title: tr('netsvc.toast_rewrite_toggle_title', 'DNS Rewrite Setting Saved'),
          message: enabled ? tr('netsvc.toast_rewrites_enabled', 'Local rewrites enabled.') : tr('netsvc.toast_rewrites_disabled', 'Local rewrites disabled.'),
          type: 'success'
        });
      }).catch(function (err) {
        if (state.$root) {
          state.$root.find('#q-dns-rewrites-enabled-chk').checkbox(state.dns.rewritesEnabled ? 'set checked' : 'set unchecked');
        }
        notifyError(tr('netsvc.err_rewrite_toggle', 'Rewrite Setting Save Failed'), err);
      });
    });

    $container.on('click.qDhcpDns', '#q-clear-dns-cache-btn', function () {
      var $btn = $(this).addClass('loading disabled');
      Hive.services.dhcpDns
        .clearCache()
        .then(function () {
          Hive.ui.notify({ title: tr('netsvc.toast_cache_cleared_title', 'DNS Cache Cleared'), message: tr('netsvc.toast_cache_cleared_msg', 'Flushed NetBee DNS resolver cache.'), type: 'success' });
        })
        .catch(function (err) {
          notifyError(tr('netsvc.err_clear_failed', 'Clear Failed'), err);
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });

    $container.on('click.qDhcpDns', '.q-sc-edit-btn', function () { openScopeModal($(this).attr('data-id')); });
    $container.on('click.qDhcpDns', '#q-add-res-btn', function () { openResModal(null); });
    $container.on('click.qDhcpDns', '.q-res-edit-btn', function () { openResModal($(this).attr('data-id')); });
    $container.on('click.qDhcpDns', '#q-add-dns-btn', function () { openDnsOvModal(null); });
    $container.on('click.qDhcpDns', '.q-dns-edit-btn', function () { openDnsOvModal($(this).attr('data-id')); });

    $container.on('click.qDhcpDns', '.q-promote-lease-btn', function () {
      Hive.services.dhcpDns.promoteLease($(this).attr('data-id')).then(function (res) {
        if (res.ok) Hive.ui.notify({ title: tr('netsvc.toast_res_saved_title', 'Static Lease Saved'), message: tr('netsvc.toast_lease_pinned_msg', { host: res.hostname, ip: res.ip }, '{host} ({ip}) pinned — click Apply Changes.'), type: 'success' });
        else Hive.ui.notify({ title: tr('netsvc.toast_notice', 'Notice'), message: res.reason, type: 'warning' });
      }).catch(function (err) { notifyError(tr('netsvc.err_lease_promote', 'Lease Promotion Failed'), err); });
    });

    $container.on('click.qDhcpDns', '.q-res-del-btn', function () {
      var id = $(this).attr('data-id');
      Hive.ui.confirm({
        title: tr('netsvc.confirm_del_res_title', 'Delete Static Lease?'),
        message: tr('netsvc.confirm_del_res_msg', { id: id }, 'Queue static DHCP reservation "{id}" for removal? Changes apply when you click Apply Changes.'),
        confirmText: tr('netsvc.btn_queue_removal', 'Queue Removal'),
        danger: true,
        onConfirm: function () {
          Hive.services.dhcpDns.deleteReservation(id).then(function () {
            Hive.ui.notify({ title: tr('netsvc.toast_res_removed_title', 'Static Lease Removed'), message: tr('netsvc.toast_queued_del_msg', 'Queued for deletion — click Apply Changes below.'), type: 'warning' });
          }).catch(function (err) { notifyError(tr('netsvc.err_res_del', 'Static Lease Removal Failed'), err); });
        }
      });
    });

    $container.on('click.qDhcpDns', '.q-res-wol-btn', function () {
      var $btn = $(this);
      if ($btn.hasClass('loading')) return;
      var mac = $btn.attr('data-mac');
      var iface = $btn.attr('data-iface') || 'eth0';
      $btn.addClass('loading disabled');
      Hive.services.diagnostics
        .wakeOnLan(mac, iface, 9)
        .then(function () {
          Hive.ui.notify({ title: tr('netsvc.toast_wol_sent_title', 'Magic Packet Sent'), message: tr('netsvc.toast_wol_sent_msg', { mac: mac }, 'Sent Wake-on-LAN frame to {mac}.'), type: 'success' });
        })
        .catch(function (err) {
          Hive.ui.notify({ title: tr('netsvc.err_wol_title', 'Wake-on-LAN Failed'), message: (err && err.message) || tr('netsvc.err_wol_msg', 'Could not transmit Magic Packet.'), type: 'error' });
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });

    $container.on('click.qDhcpDns', '.q-dns-del-btn', function () {
      var id = $(this).attr('data-id');
      Hive.ui.confirm({
        title: tr('netsvc.confirm_del_dns_title', 'Delete DNS Rewrite?'),
        message: tr('netsvc.confirm_del_dns_msg', { id: id }, 'Queue local DNS rewrite "{id}" for removal? Changes apply when you click Apply Changes.'),
        confirmText: tr('netsvc.btn_queue_removal', 'Queue Removal'),
        danger: true,
        onConfirm: function () {
          Hive.services.dhcpDns.deleteDnsOverride(id).then(function () {
            Hive.ui.notify({ title: tr('netsvc.toast_dns_removed_title', 'DNS Rewrite Removed'), message: tr('netsvc.toast_queued_del_msg', 'Queued for deletion — click Apply Changes below.'), type: 'warning' });
          }).catch(function (err) { notifyError(tr('netsvc.err_dns_del', 'DNS Rewrite Removal Failed'), err); });
        }
      });
    });

    var DNS_UPSTREAM_PRESETS = {
      cloudflare: {
        label: tr('netsvc.preset_cloudflare_label', 'Cloudflare Encrypted DNS (DoH)'),
        upstreams: ['https://1.1.1.1/dns-query', 'https://1.0.0.1/dns-query'],
        bootstrap: '1.1.1.1, 1.0.0.1'
      },
      quad9: {
        label: tr('netsvc.preset_quad9_label', 'Quad9 Malware-Blocking DNS (DoH/DoT)'),
        upstreams: ['https://dns.quad9.net/dns-query', 'tls://dns.quad9.net'],
        bootstrap: '9.9.9.9, 149.112.112.112'
      },
      google: {
        label: tr('netsvc.preset_google_label', 'Google Public DNS (DoH/DoT)'),
        upstreams: ['https://dns.google/dns-query', 'tls://dns.google'],
        bootstrap: '8.8.8.8, 8.8.4.4'
      },
      mullvad: {
        label: tr('netsvc.preset_mullvad_label', 'Mullvad DNS (DoH/DoT)'),
        upstreams: ['https://dns.mullvad.net/dns-query', 'tls://dns.mullvad.net'],
        bootstrap: '194.242.2.2, 1.1.1.1'
      },
      'cloudflare-family': {
        label: tr('netsvc.preset_cloudflare_family_label', 'Cloudflare for Families (Malware + Adult Filter)'),
        upstreams: ['https://family.cloudflare-dns.com/dns-query'],
        bootstrap: '1.1.1.3, 1.0.0.3'
      }
    };

    $container.on('click.qDhcpDns', '.q-dns-preset-btn', function () {
      var key = $(this).attr('data-preset');
      var preset = DNS_UPSTREAM_PRESETS[key];
      if (!preset) return;
      state.$root.find('#q-dns-upstreams').val(preset.upstreams.join('\n'));
      state.$root.find('#q-dns-bootstrap').val(preset.bootstrap);
      state.$root.find('.q-dns-preset-btn').removeClass('active');
      $(this).addClass('active');
      Hive.ui.notify({
        title: tr('netsvc.toast_preset_loaded_title', { label: preset.label }, '{label} Loaded'),
        message: tr('netsvc.toast_preset_loaded_msg', 'Click "Save DNS Settings" below and then Apply Changes to activate these resolvers.'),
        type: 'info',
        displayTime: 3200
      });
    });

    $container.on('submit.qDhcpDns', '#q-dns-settings-form', function (e) {
      e.preventDefault();
      var v = Hive.validators;
      var lines = String($('#q-dns-upstreams').val() || '')
        .split('\n')
        .map(function (s) { return $.trim(s); })
        .filter(Boolean);
      var upstreamDnsFile = $.trim($('#q-dns-upstream-file').val());
      if ((!lines.length && !upstreamDnsFile) || !lines.every(validUpstreamResolver)) {
        Hive.ui.notify({ title: tr('netsvc.err_invalid_upstream_title', 'Invalid Upstream'), message: tr('netsvc.err_invalid_upstream_msg', 'Provide valid IPv4/IPv6 or tls:///https:// upstream resolvers (or specify an upstream file).'), type: 'error' });
        return;
      }
      var bootServers = String($('#q-dns-bootstrap').val() || '')
        .split(',')
        .map(function (s) { return $.trim(s); })
        .filter(Boolean);
      if (bootServers.length && !bootServers.every(validBootstrapResolver)) {
        Hive.ui.notify({ title: tr('netsvc.err_invalid_bootstrap_title', 'Invalid Bootstrap DNS'), message: tr('netsvc.err_invalid_bootstrap_entries', 'Bootstrap DNS entries must be plain IPv4/IPv6 addresses.'), type: 'error' });
        return;
      }
      var fallbackServers = String($('#q-dns-fallback').val() || '').split('\n').map(function (s) { return $.trim(s); }).filter(Boolean);
      if (!fallbackServers.every(validUpstreamResolver)) {
        Hive.ui.notify({ title: tr('netsvc.err_invalid_fallback_title', 'Invalid Fallback DNS'), message: tr('netsvc.err_invalid_fallback_msg', 'Provide valid resolver addresses or tls:// or https:// endpoints.'), type: 'error' });
        return;
      }
      var blockingMode = $('#q-dns-blocking-mode').val() || 'default';
      var blockingIpv4 = $.trim($('#q-dns-blocking-ipv4').val());
      var blockingIpv6 = $.trim($('#q-dns-blocking-ipv6').val());
      if (blockingMode === 'custom_ip' && (!v.isIPv4(blockingIpv4) || !v.isIPv6(blockingIpv6))) {
        Hive.ui.notify({ title: tr('netsvc.err_invalid_custom_block_title', 'Invalid Custom Block Address'), message: tr('netsvc.err_invalid_custom_block_msg', 'Custom IP mode requires both a valid IPv4 and a valid IPv6 address.'), type: 'error' });
        return;
      }
      var cacheRaw = $.trim($('#q-dns-cache').val());
      var cacheMbVal = cacheRaw === '' ? 4 : Math.max(0, Math.min(64, Number(cacheRaw) || 0));
      var cacheSize = Math.round(cacheMbVal * 1048576);
      var cacheEnabled = $('#q-dns-cache-enabled').is(':checked');
      var cacheTtlMin = Math.max(0, Math.round(Number($('#q-dns-cache-ttl-min').val()) || 0));
      var cacheTtlMax = Math.max(0, Math.round(Number($('#q-dns-cache-ttl-max').val()) || 0));
      var blockedResponseTtl = Math.max(0, Math.round(Number($('#q-dns-blocked-ttl').val()) || 0));
      var upstreamTimeoutRaw = $.trim($('#q-dns-upstream-timeout').val());
      var upstreamTimeout = upstreamTimeoutRaw === '' ? 10 : Math.round(Number(upstreamTimeoutRaw));
      var ratelimit = Math.max(0, Math.min(10000, Math.round(Number($('#q-dns-ratelimit').val()) || 0)));
      var v4PrefixRaw = $.trim($('#q-dns-ratelimit-v4-prefix').val());
      var v6PrefixRaw = $.trim($('#q-dns-ratelimit-v6-prefix').val());
      var ratelimitSubnetLenIpv4 = v4PrefixRaw === '' ? 24 : Number(v4PrefixRaw);
      var ratelimitSubnetLenIpv6 = v6PrefixRaw === '' ? 56 : Number(v6PrefixRaw);
      var ratelimitWhitelist = String($('#q-dns-ratelimit-whitelist').val() || '').split('\n').map(function (ip) { return $.trim(ip); }).filter(Boolean);
      var customEcs = $('#q-dns-edns-custom').is(':checked');
      var customEcsIp = $.trim($('#q-dns-edns-custom-ip').val());
      var localPtrUpstreams = String($('#q-dns-local-ptr').val() || '').split('\n').map(function (line) { return $.trim(line); }).filter(Boolean);
      if (!Number.isInteger(ratelimitSubnetLenIpv4) || ratelimitSubnetLenIpv4 < 0 || ratelimitSubnetLenIpv4 > 32 || !Number.isInteger(ratelimitSubnetLenIpv6) || ratelimitSubnetLenIpv6 < 0 || ratelimitSubnetLenIpv6 > 128) {
        Hive.ui.notify({ title: tr('netsvc.err_invalid_rl_subnet_title', 'Invalid Rate-Limit Subnet'), message: tr('netsvc.err_invalid_rl_subnet_msg', 'IPv4 prefix must be 0–32 and IPv6 prefix 0–128.'), type: 'error' });
        return;
      }
      if (!Number.isInteger(upstreamTimeout) || upstreamTimeout < 1 || (cacheEnabled && cacheSize <= 0) || (cacheTtlMin > 0 && cacheTtlMax > 0 && cacheTtlMin > cacheTtlMax)) {
        Hive.ui.notify({ title: tr('netsvc.err_invalid_cache_title', 'Invalid DNS Cache or Timeout'), message: tr('netsvc.err_invalid_cache_msg', 'Enable cache requires a positive cache size, TTL maximum must not be below minimum, and upstream timeout must be at least 1 second.'), type: 'error' });
        return;
      }
      if (!ratelimitWhitelist.every(function (ip) { return v.isIPv4(ip) || v.isIPv6(ip); })) {
        Hive.ui.notify({ title: tr('netsvc.err_invalid_rl_wl_title', 'Invalid Rate-Limit Whitelist'), message: tr('netsvc.err_invalid_rl_wl_msg', 'Rate-limit exclusions must be valid IPv4 or IPv6 addresses.'), type: 'error' });
        return;
      }
      if (customEcs && !v.isIPv4(customEcsIp) && !v.isIPv6(customEcsIp)) {
        Hive.ui.notify({ title: tr('netsvc.err_invalid_ecs_title', 'Invalid EDNS Client Subnet'), message: tr('netsvc.err_invalid_ecs_msg', 'Custom ECS requires a valid IPv4 or IPv6 address.'), type: 'error' });
        return;
      }
      if (!localPtrUpstreams.every(validUpstreamResolver)) {
        Hive.ui.notify({ title: tr('netsvc.err_invalid_ptr_title', 'Invalid Local PTR Upstream'), message: tr('netsvc.err_invalid_ptr_msg', 'Each local PTR resolver must be a valid upstream address.'), type: 'error' });
        return;
      }
      Hive.services.dhcpDns
        .updateDnsSettings({
          resolvers: lines,
          upstreamMode: $('#q-dns-mode').val() || 'load_balance',
          bootstrapDns: bootServers,
          fallbackDns: fallbackServers,
          blockingMode: blockingMode,
          blockingIpv4: blockingIpv4,
          blockingIpv6: blockingIpv6,
          ratelimit: ratelimit,
          ratelimitSubnetLenIpv4: ratelimitSubnetLenIpv4,
          ratelimitSubnetLenIpv6: ratelimitSubnetLenIpv6,
          ratelimitWhitelist: ratelimitWhitelist,
          blockedResponseTtl: blockedResponseTtl,
          cacheOptimistic: $('#q-dns-optcache').is(':checked'),
          cacheEnabled: cacheEnabled,
          cacheTtlMin: cacheTtlMin,
          cacheTtlMax: cacheTtlMax,
          ednsCsEnabled: $('#q-dns-edns').is(':checked'),
          ednsCsUseCustom: customEcs,
          ednsCsCustomIp: customEcsIp,
          disableIpv6: $('#q-dns-disable-ipv6').is(':checked'),
          usePrivatePtrResolvers: $('#q-dns-private-ptr').is(':checked'),
          resolveClients: $('#q-dns-resolve-clients').is(':checked'),
          localPtrUpstreams: localPtrUpstreams,
          upstreamTimeout: upstreamTimeout,
          upstreamDnsFile: $.trim($('#q-dns-upstream-file').val()),
          dnssecEnabled: $('#q-dns-sec').is(':checked'),
          cacheSize: cacheSize
        })
        .then(function () {
          Hive.ui.notify({ title: tr('netsvc.toast_dns_settings_saved_title', 'DNS Settings Saved'), message: tr('netsvc.toast_dns_settings_saved_msg', 'Click Apply Changes below to activate updated DNS settings.'), type: 'success' });
        }).catch(function (err) {
          notifyError(tr('netsvc.err_dns_settings_failed', 'DNS Settings Failed'), err);
        });
    });

    $(document).on('click.qDhcpDnsModal', '.q-dhcp-opt-preset', function () {
      var lanIp = (Hive.store && Hive.store.getState().lanConfig && Hive.store.getState().lanConfig.ip) || '192.168.10.1';
      var line = String($(this).attr('data-opt') || '').replace(/\{LAN_IP\}/g, lanIp);
      var cur = $.trim($('#q-sc-opts').val());
      var arr = cur ? cur.split('\n').map(function (s) { return $.trim(s); }).filter(Boolean) : [];
      if (arr.indexOf(line) === -1) arr.push(line);
      $('#q-sc-opts').val(arr.join('\n'));
    });

    $(document).on('click.qDhcpDnsModal', '#q-sc-save-btn', saveScopeModal);
    $(document).on('click.qDhcpDnsModal', '#q-res-save-btn', saveResModal);
    $(document).on('click.qDhcpDnsModal', '#q-dns-ov-save-btn', saveDnsOvModal);
    $(document).on('submit.qDhcpDnsModal', '#q-scope-form', function (e) { e.preventDefault(); saveScopeModal(); });
    $(document).on('submit.qDhcpDnsModal', '#q-res-form', function (e) { e.preventDefault(); saveResModal(); });
    $(document).on('submit.qDhcpDnsModal', '#q-dns-ov-form', function (e) { e.preventDefault(); saveDnsOvModal(); });

    state.stateListener = function (e) {
      var reason = e && e.detail ? e.detail.reason : '';
      if (Hive.store.isRuntimeOnlyReason(reason)) return;
      loadAndRender();
    };
    window.addEventListener('hive:statechange', state.stateListener);
  }

  function unmount() {
    state.mountToken += 1;
    $(document).off('.qDhcpDnsModal');
    cleanupDetachedModals();
    if (state.stateListener) {
      window.removeEventListener('hive:statechange', state.stateListener);
      state.stateListener = null;
    }
    if (state.$root) {
      state.$root.off('.qDhcpDns');
      state.$root = null;
    }
  }

  Hive.router.register('/network/services', {
    title: 'DHCP & DNS',
    group: 'Network',
    mount: mount,
    unmount: unmount
  });
})(window, window.jQuery);

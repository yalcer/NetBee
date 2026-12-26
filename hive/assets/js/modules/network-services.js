/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2026 Y.A.C. (yalcer)
   Project: NetBee OS (https://github.com/yalcer/NetBee)

   Hive — DHCP & DNS Services (#/network/services)
   AdGuardHome Single-LAN DHCP Pool, Static Leases, Upstreams, Cache & Rewrites.
   ========================================================================== */
(function (window, $) {
  'use strict';

  var Hive = (window.Hive = window.Hive || {});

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
    Hive.ui.notify({ title: title || 'Request Failed', message: (err && err.message) || String(err || 'Unexpected error.'), type: 'error' });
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
    // Support AdGuardHome domain-scoped upstreams like [/lan/]192.168.10.2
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
    return /^(udp|tcp|tls|https|h3|quic|sdns):\/\/\S+$/i.test(s);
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
      return '<div class="q-text-muted">No DHCP-capable network interfaces reported by AdGuardHome.</div>';
    }
    var rows = list
      .map(function (item) {
        var v4 = Array.isArray(item.ipv4) && item.ipv4.length ? item.ipv4.join(', ') : '—';
        var v6 = Array.isArray(item.ipv6) && item.ipv6.length ? item.ipv6.join(', ') : '—';
        var badge = item.up
          ? '<span class="ui mini label q-status-success">UP</span>'
          : '<span class="ui mini label q-status-warning">DOWN</span>';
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
      '    <thead><tr><th>Name</th><th>MAC</th><th>IPv4</th><th>IPv6</th><th>Gateway</th><th>State / Flags</th></tr></thead>' +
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
      if (norm === 'no' || norm === 'false') return '<span class="ui mini label q-status-success">No Other Server</span>';
      if (norm === 'yes' || norm === 'true') return '<span class="ui mini label q-status-warning">Other Server Found</span>';
      if (norm === 'error') return '<span class="ui mini label q-status-danger">Probe Error</span>';
      return '<span class="ui mini label">' + esc(foundVal || 'Unknown') + '</span>';
    }

    function staticIpBadge(staticVal) {
      var norm = String(staticVal || '').toLowerCase();
      if (norm === 'yes' || norm === 'true') return '<span class="ui mini label q-status-success">Static IP</span>';
      if (norm === 'no' || norm === 'false') return '<span class="ui mini label q-status-warning">Non-Static</span>';
      if (norm === 'error') return '<span class="ui mini label q-status-danger">Check Error</span>';
      return '<span class="ui mini label">' + esc(staticVal || 'Unknown') + '</span>';
    }

    return (
      '<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:10px;">' +
      '  <span class="q-text-secondary" style="font-size:12px;">Active DHCP probe completed on <strong class="q-mono">' + esc(iface) + '</strong></span>' +
      '</div>' +
      '<div class="q-diag-cards">' +
      '  <div class="q-diag-card">' +
      '    <div class="q-diag-card-head"><span class="q-diag-card-title">DHCPv4 Other Server</span>' + otherServerBadge(v4Other.found) + '</div>' +
      (v4Other.error ? '<div class="q-text-danger" style="font-size:12px;">' + esc(v4Other.error) + '</div>' : '<div class="q-text-muted" style="font-size:12px;">' + (String(v4Other.found || '').toLowerCase() === 'yes' ? 'Another DHCPv4 server responded on this link.' : 'No conflicting DHCPv4 server detected.') + '</div>') +
      '  </div>' +
      '  <div class="q-diag-card">' +
      '    <div class="q-diag-card-head"><span class="q-diag-card-title">Static IPv4 Status</span>' + staticIpBadge(v4Static.static) + '</div>' +
      '    <div class="q-mono" style="font-size:12px;">' + esc(v4Static.ip || (String(v4Static.static || '').toLowerCase() === 'yes' ? 'Static IPv4 confirmed on interface' : 'No IPv4 reported')) + '</div>' +
      (v4Static.error ? '<div class="q-text-danger" style="font-size:12px;">' + esc(v4Static.error) + '</div>' : '') +
      '  </div>' +
      '  <div class="q-diag-card">' +
      '    <div class="q-diag-card-head"><span class="q-diag-card-title">DHCPv6 Other Server</span>' + otherServerBadge(v6Other.found) + '</div>' +
      (v6Other.error ? '<div class="q-text-danger" style="font-size:12px;">' + esc(v6Other.error) + '</div>' : '<div class="q-text-muted" style="font-size:12px;">' + (String(v6Other.found || '').toLowerCase() === 'yes' ? 'Another DHCPv6 server responded on this link.' : 'No conflicting DHCPv6 server detected.') + '</div>') +
      '  </div>' +
      '</div>' +
      '<details style="margin-top:10px;">' +
      '  <summary class="q-text-muted" style="cursor:pointer;font-size:12px;">Raw diagnostic JSON</summary>' +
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
      return '<div class="q-text-muted">No upstream test results returned.</div>';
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
            ? '<span class="ui mini label q-status-success">OK</span>'
            : '<span class="ui mini label q-status-danger">Failed</span><span class="q-text-danger" style="font-size:12px;">' + esc(val || 'Unreachable') + '</span>') +
          '  </span>' +
          '</div>'
        );
      })
      .join('');

    var summaryBadge = okCount === keys.length
      ? '<span class="ui mini label q-status-success">' + okCount + ' / ' + keys.length + ' Reachable</span>'
      : '<span class="ui mini label q-status-warning">' + okCount + ' / ' + keys.length + ' Reachable</span>';

    return (
      '<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px;">' +
      '  <span class="q-text-secondary" style="font-size:12px;font-weight:600;">Upstream Connectivity Check</span>' +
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
      ? '<span class="ui mini label q-status-success">' + (validate ? 'Valid Configuration' : 'Saved') + '</span>'
      : '<span class="ui mini label q-status-warning">Check Warnings</span>';
    var details = [];
    if (data.subject) details.push('Subject: ' + data.subject);
    if (data.issuer) details.push('Issuer: ' + data.issuer);
    if (data.not_after) details.push('Expires: ' + data.not_after);
    if (data.warning_validation) details.push('Warning: ' + data.warning_validation);

    return (
      '<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;">' +
      '  <span class="q-text-secondary" style="font-size:12px;">' + (validate ? 'Encryption validation result' : 'Encryption settings saved') + '</span>' +
      badge +
      '</div>' +
      (details.length ? '<div class="q-mono q-text-secondary" style="font-size:12px;margin-top:6px;">' + esc(details.join(' · ')) + '</div>' : '') +
      '<details style="margin-top:8px;">' +
      '  <summary class="q-text-muted" style="cursor:pointer;font-size:12px;">Raw response JSON</summary>' +
      '  <pre class="q-mono" style="white-space:pre-wrap;margin:8px 0 0;font-size:12px;color:var(--q-text-secondary);">' + esc(JSON.stringify(response, null, 2)) + '</pre>' +
      '</details>'
    );
  }

  function syncBlockingModeFields() {
    if (!state.$root) return;
    var mode = state.$root.find('#q-dns-blocking-mode').val() || 'default';
    state.$root.find('#q-dns-custom-block-fields').prop('hidden', mode !== 'custom_ip');
  }

  function syncCustomEcsField() {
    if (!state.$root) return;
    var checked = state.$root.find('#q-dns-edns-custom').is(':checked');
    state.$root.find('#q-dns-edns-custom-ip-wrap').prop('hidden', !checked);
  }

  function syncEncryptionFields() {
    if (!state.$root) return;
    var enabled = state.$root.find('#q-dns-en-enabled').is(':checked');
    state.$root.find('#q-dns-en-cert-fields').prop('hidden', !enabled);
    state.$root.find('#q-dns-en-disabled-note').prop('hidden', enabled);
  }

  function renderModalsHtml() {
    return (
      '<div class="ui small modal" id="q-scope-modal" role="dialog" aria-labelledby="q-scope-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-scope-title"><i data-lucide="sliders-horizontal" class="q-icon q-text-accent"></i><span>Edit LAN DHCP Pool <span class="q-mono" id="q-sc-dev"></span></span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="Close"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <form class="ui form" id="q-scope-form" novalidate>' +
      '      <div class="two fields">' +
      '        <div class="field required" id="q-sc-start-field"><label for="q-sc-start">Pool Start IP</label><input id="q-sc-start" type="text" class="q-mono"><span class="q-field-error" id="q-sc-start-err" hidden>Enter a valid IPv4 address.</span></div>' +
      '        <div class="field required" id="q-sc-end-field"><label for="q-sc-end">Pool End IP</label><input id="q-sc-end" type="text" class="q-mono"><span class="q-field-error" id="q-sc-end-err" hidden>Enter a valid IPv4 address.</span></div>' +
      '      </div>' +
      '      <div class="two fields">' +
      '        <div class="field"><label for="q-sc-lease">DHCPv4 Lease Duration</label><input id="q-sc-lease" type="number" class="q-mono" min="1" max="720" value="24"><div class="q-field-hint">Hours (1–720).</div></div>' +
      '        <div class="field" id="q-sc-v6-start-field"><label for="q-sc-v6-start">DHCPv6 Range Start</label><input id="q-sc-v6-start" type="text" class="q-mono" placeholder="fd00::100"><div class="q-field-hint">Leave empty to disable DHCPv6.</div><span class="q-field-error" id="q-sc-v6-start-err" hidden>Enter a valid IPv6 address or leave empty to disable DHCPv6.</span></div>' +
      '      </div>' +
      '      <div class="field"><label for="q-sc-v6-lease">DHCPv6 Lease Duration</label><input id="q-sc-v6-lease" type="number" class="q-mono" min="1" max="720" value="24"><div class="q-field-hint">Hours (1–720).</div></div>' +
      '      <div class="field" id="q-sc-opts-field">' +
      '        <label for="q-sc-opts">Custom DHCPv4 Options</label>' +
      '        <textarea id="q-sc-opts" rows="3" class="q-mono" placeholder="42 ip 192.168.10.1&#10;6 ips 192.168.10.1,1.1.1.1&#10;66 text 192.168.10.50"></textarea>' +
      '        <div class="q-field-hint">One per line: <code>&lt;code 1-254&gt; &lt;ip|ips|text|hex&gt; &lt;value&gt;</code></div>' +
      '        <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:6px;">' +
      '          <button type="button" class="ui mini basic button q-dhcp-opt-preset" data-opt="42 ip {LAN_IP}">+ Opt 42 NTP (Router)</button>' +
      '          <button type="button" class="ui mini basic button q-dhcp-opt-preset" data-opt="6 ips {LAN_IP},1.1.1.1">+ Opt 6 DNS List</button>' +
      '          <button type="button" class="ui mini basic button q-dhcp-opt-preset" data-opt="66 text {LAN_IP}">+ Opt 66 TFTP Server</button>' +
      '        </div>' +
      '        <span class="q-field-error" id="q-sc-opts-err" hidden>Each line must match "&lt;1-254&gt; &lt;ip|ips|text|hex&gt; &lt;value&gt;".</span>' +
      '      </div>' +
      '      <div class="field" style="margin-bottom:0;"><div class="ui toggle checkbox" id="q-sc-enabled-chk"><input type="checkbox" id="q-sc-enabled"><label for="q-sc-enabled">Enable LAN DHCPv4 Server</label></div></div>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions">' +
      '    <button type="button" class="ui secondary cancel button">Cancel</button>' +
      '    <button type="button" class="ui primary button" id="q-sc-save-btn">Save DHCP Pool</button>' +
      '  </div>' +
      '</div>' +

      '<div class="ui small modal" id="q-res-modal" role="dialog" aria-labelledby="q-res-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-res-title"><i data-lucide="pin" class="q-icon q-text-accent"></i><span id="q-res-heading">Add Static DHCP Lease</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="Close"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <form class="ui form" id="q-res-form" novalidate>' +
      '      <div class="field required" id="q-res-host-field"><label for="q-res-host">Client Hostname</label><input id="q-res-host" type="text" class="q-mono" placeholder="nas-01"><span class="q-field-error" id="q-res-host-err" hidden>Enter a valid hostname.</span></div>' +
      '      <div class="two fields" style="margin-bottom:0;">' +
      '        <div class="field required" id="q-res-mac-field"><label for="q-res-mac">MAC Address</label><input id="q-res-mac" type="text" class="q-mono" placeholder="02:11:22:33:44:55"><span class="q-field-error" id="q-res-mac-err" hidden>Enter a valid MAC (AA:BB:CC:DD:EE:FF).</span></div>' +
      '        <div class="field required" id="q-res-ip-field"><label for="q-res-ip">Pinned IPv4 Address</label><input id="q-res-ip" type="text" class="q-mono" placeholder="192.168.10.20"><span class="q-field-error" id="q-res-ip-err" hidden>Enter a valid IPv4 address.</span></div>' +
      '      </div>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions">' +
      '    <button type="button" class="ui secondary cancel button">Cancel</button>' +
      '    <button type="button" class="ui primary button" id="q-res-save-btn">Save Static Lease</button>' +
      '  </div>' +
      '</div>' +

      '<div class="ui small modal" id="q-dns-ov-modal" role="dialog" aria-labelledby="q-dns-ov-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-dns-ov-title"><i data-lucide="globe" class="q-icon q-text-accent"></i><span id="q-dns-ov-heading">Add DNS Rewrite</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="Close"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <form class="ui form" id="q-dns-ov-form" novalidate>' +
      '      <div class="field required" id="q-dns-host-field"><label for="q-dns-host">Domain / FQDN</label><input id="q-dns-host" type="text" class="q-mono" placeholder="homeassistant.lan"><div class="q-field-hint">Exact domain or wildcard (e.g. <code>*.lan</code>).</div><span class="q-field-error" id="q-dns-host-err" hidden>Enter a valid hostname or domain.</span></div>' +
      '      <div class="field required" id="q-dns-val-field" style="margin-bottom:0;"><label for="q-dns-val">Answer</label><input id="q-dns-val" type="text" class="q-mono" placeholder="192.168.10.25"><div class="q-field-hint">IPv4, IPv6, or CNAME target hostname.</div><span class="q-field-error" id="q-dns-val-err" hidden>Enter a valid IP address or target domain.</span></div>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions">' +
      '    <button type="button" class="ui secondary cancel button">Cancel</button>' +
      '    <button type="button" class="ui primary button" id="q-dns-ov-save-btn">Save Rewrite</button>' +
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
        var optsSummary = dhcpOpts.length ? dhcpOpts.join(' · ') : 'Default (Router DNS + Gateway)';
        var dhcpV6 = state.dhcp.v6 || {};
        var v6Summary = dhcpV6.rangeStart ? dhcpV6.rangeStart + ' · Lease ' + (dhcpV6.leaseHours || 24) + 'h' : 'Disabled';
        return (
          '<div class="q-card">' +
          '  <div class="q-iface-card-top">' +
          '    <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;"><span class="q-iface-dev q-mono">' + esc(sc.iface) + '</span> <span class="ui label q-net-lan q-badge-square q-mono">LAN</span> <span class="ui label ' + (sc.enabled ? 'q-status-success' : '') + '">' + (sc.enabled ? 'DHCP Active' : 'Disabled') + '</span></div>' +
          '    <button type="button" class="ui mini secondary button q-sc-edit-btn" data-id="' + esc(sc.id) + '"><i data-lucide="pencil" class="q-icon q-icon-sm"></i><span>Edit Pool &amp; Options</span></button>' +
          '  </div>' +
          '  <div class="q-kv-list" style="margin-bottom:10px;">' +
          '    <div class="q-kv-row"><span class="q-kv-label">Pool Range</span><span class="q-kv-value q-mono">' + esc(sc.rangeStart + ' – ' + sc.rangeEnd) + '</span></div>' +
          '    <div class="q-kv-row"><span class="q-kv-label">Gateway / DNS</span><span class="q-kv-value q-mono">' + esc(sc.gatewayIp || sc.dnsServer) + ' · Lease ' + esc(String(sc.leaseHours)) + 'h</span></div>' +
          '    <div class="q-kv-row"><span class="q-kv-label">Custom DHCP Options</span><span class="q-kv-value q-mono">' + esc(optsSummary) + '</span></div>' +
          '    <div class="q-kv-row"><span class="q-kv-label">DHCPv6 Pool</span><span class="q-kv-value q-mono">' + esc(v6Summary) + '</span></div>' +
          '    <div class="q-kv-row"><span class="q-kv-label">Active Leases</span><span class="q-kv-value q-mono">' + used + ' / ' + sc.poolSize + '</span></div>' +
          '  </div>' +
          '  <div class="ui tiny ' + (sc.enabled ? 'success' : '') + ' progress" data-percent="' + pct + '"><div class="bar" style="width:' + pct + '%;min-width:0;' + (pct === 0 ? 'display:none;' : '') + '"></div></div>' +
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
            return (
              '<tr>' +
              '  <td class="q-mono"><strong>' + esc(l.ip) + '</strong></td>' +
              '  <td class="q-mono q-text-secondary">' + esc(l.mac) + '</td>' +
              '  <td>' + esc(l.hostname) + '</td>' +
              '  <td><span class="ui label q-net-lan q-badge-square q-mono">' + esc(l.iface) + '</span></td>' +
              '  <td class="q-mono q-text-muted">' + esc(l.expires || 'Active') + '</td>' +
              '  <td>' +
              (pinned
                ? '<span class="ui label q-status-success">Pinned</span>'
                : '<button type="button" class="ui mini secondary button q-promote-lease-btn" data-id="' + esc(l.id) + '"><i data-lucide="pin" class="q-icon q-icon-sm"></i><span>Pin Static</span></button>') +
              '  </td>' +
              '</tr>'
            );
          })
          .join('')
      : '<tr><td colspan="6" style="text-align:center;padding:24px;color:var(--q-text-muted);">No active dynamic DHCP leases.</td></tr>';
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
          '    <button type="button" class="ui mini icon button q-btn-ghost q-res-wol-btn" data-mac="' + esc(r.mac) + '" data-iface="' + esc(r.iface) + '" title="Send Wake-on-LAN Magic Packet" aria-label="Wake ' + esc(r.hostname) + '"><i data-lucide="zap" class="q-icon q-icon-sm q-text-accent"></i></button>' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-res-edit-btn" data-id="' + esc(r.id) + '" aria-label="Edit static lease ' + esc(r.hostname) + '"><i data-lucide="pencil" class="q-icon q-icon-sm"></i></button>' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-res-del-btn" data-id="' + esc(r.id) + '" aria-label="Delete static lease ' + esc(r.hostname) + '"><i data-lucide="trash-2" class="q-icon q-icon-sm q-text-danger"></i></button>' +
          '  </div></td>' +
          '</tr>'
        );
      })
      .join('');
    state.$root.find('#q-dhcp-res-tbody').html(resRows || '<tr><td colspan="5" style="text-align:center;padding:24px;color:var(--q-text-muted);">No static MAC reservations configured.</td></tr>');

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
      state.$root.find('#q-dns-local-ptr-defaults').text('Default private PTR resolvers: ' + ((state.dns.defaultLocalPtrUpstreams || []).join(', ') || 'AdGuardHome defaults'));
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
      state.$root.find('#q-dns-en-doq-port').val(encryption.port_dns_over_quic !== undefined ? encryption.port_dns_over_quic : (encryption.portDnsOverQuic !== undefined ? encryption.portDnsOverQuic : 853));
      state.$root.find('#q-dns-en-dnscrypt-port').val(encryption.port_dnscrypt || 0);
      state.$root.find('#q-dns-en-cert-path').val(encryption.certificate_path || encryption.certificatePath || '');
      state.$root.find('#q-dns-en-key-path').val(encryption.private_key_path || encryption.privateKeyPath || '');
      state.$root.find('#q-dns-en-dnscrypt-file').val(encryption.dnscrypt_config_file || '');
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
          '    <button type="button" class="ui mini icon button q-btn-ghost q-dns-edit-btn" data-id="' + esc(ov.id) + '" aria-label="Edit DNS rewrite ' + esc(ov.hostname) + '"><i data-lucide="pencil" class="q-icon q-icon-sm"></i></button>' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-dns-del-btn" data-id="' + esc(ov.id) + '" aria-label="Delete DNS rewrite ' + esc(ov.hostname) + '"><i data-lucide="trash-2" class="q-icon q-icon-sm q-text-danger"></i></button>' +
          '  </div></td>' +
          '</tr>'
        );
      })
      .join('');
    state.$root.find('#q-dns-ov-tbody').html(ovRows || '<tr><td colspan="4" style="text-align:center;padding:24px;color:var(--q-text-muted);">No local DNS rewrites configured.</td></tr>');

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
    $('#q-sc-start-err').text('Enter a valid IPv4 address.').attr('hidden', true);
    $('#q-sc-end-err').text('Enter a valid IPv4 address.').attr('hidden', true);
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
      $('#q-sc-end-err').text('End IP must be >= Start IP.').removeAttr('hidden');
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
          $('#q-sc-start-err').text('Start IP must belong to LAN subnet (' + lanIp + '/' + lanMask + ').').removeAttr('hidden');
          ok = false;
        } else if (((eInt & maskInt) >>> 0) !== netInt) {
          $('#q-sc-end-field').addClass('error');
          $('#q-sc-end-err').text('End IP must belong to LAN subnet (' + lanIp + '/' + lanMask + ').').removeAttr('hidden');
          ok = false;
        } else if (gwInt >= sInt && gwInt <= eInt) {
          $('#q-sc-start-field').addClass('error');
          $('#q-sc-start-err').text('Pool range cannot include the router LAN IP (' + lanIp + ').').removeAttr('hidden');
          ok = false;
        }
      }
    }
    if (!ok) return;

    Hive.services.dhcpDns.updateScope(state.editingScopeId, { rangeStart: rangeStart, rangeEnd: rangeEnd, leaseHours: leaseHours, v6RangeStart: v6RangeStart, v6LeaseHours: v6LeaseHours, options: optLines, enabled: enabled }).then(function () {
      $('#q-scope-modal').modal('hide');
      Hive.ui.notify({ title: 'DHCP Pool Saved', message: 'Click Apply Changes to update LAN DHCP pool & options.', type: 'info' });
    }).catch(function (err) { notifyError('DHCP Pool Save Failed', err); });
  }

  function openResModal(id) {
    state.editingResId = id || null;
    var reservations = (state.dhcp && state.dhcp.reservations) || [];
    var r = id ? reservations.find(function (x) { return x.id === id; }) : null;
    $('#q-res-heading').text(r ? 'Edit Static DHCP Lease' : 'Add Static DHCP Lease');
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
    $('#q-res-host-err').text('Enter a valid hostname.').attr('hidden', true);
    $('#q-res-mac-err').text('Enter a valid MAC (AA:BB:CC:DD:EE:FF).').attr('hidden', true);
    $('#q-res-ip-err').text('Enter a valid IPv4 address.').attr('hidden', true);
    if (!v.isHostname(hostname)) { $('#q-res-host-field').addClass('error'); $('#q-res-host-err').removeAttr('hidden'); ok = false; }
    if (!v.isMAC(mac)) { $('#q-res-mac-field').addClass('error'); $('#q-res-mac-err').removeAttr('hidden'); ok = false; }
    if (!v.isIPv4(ip)) { $('#q-res-ip-field').addClass('error'); $('#q-res-ip-err').removeAttr('hidden'); ok = false; }
    if (ok && state.dhcp && Array.isArray(state.dhcp.reservations)) {
      var dupMac = state.dhcp.reservations.some(function (r) { return r.id !== state.editingResId && r.mac.toUpperCase() === mac; });
      var dupIp = state.dhcp.reservations.some(function (r) { return r.id !== state.editingResId && r.ip === ip; });
      if (dupMac) {
        $('#q-res-mac-field').addClass('error');
        $('#q-res-mac-err').text('This MAC address already has a static reservation.').removeAttr('hidden');
        ok = false;
      }
      if (dupIp) {
        $('#q-res-ip-field').addClass('error');
        $('#q-res-ip-err').text('This IPv4 address is already assigned to another reservation.').removeAttr('hidden');
        ok = false;
      }
    }
    if (!ok) return;

    Hive.services.dhcpDns.saveReservation({ id: state.editingResId, hostname: hostname, mac: mac, ip: ip }).then(function () {
      $('#q-res-modal').modal('hide');
      $('#q-svc-tabs-ctx .ui.secondary.pointing.menu .item[data-tab="reservations"]').tab('change tab', 'reservations');
      Hive.ui.notify({ title: 'Static Lease Saved', message: hostname + ' (' + ip + ') ready — click Apply Changes.', type: 'success' });
    }).catch(function (err) { notifyError('Static Lease Save Failed', err); });
  }

  function openDnsOvModal(id) {
    state.editingDnsId = id || null;
    var overrides = (state.dns && state.dns.overrides) || [];
    var ov = id ? overrides.find(function (x) { return x.id === id; }) : null;
    $('#q-dns-ov-heading').text(ov ? 'Edit DNS Rewrite' : 'Add DNS Rewrite');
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
      $('#q-dns-val-err').text('Enter a valid IPv4, IPv6, or hostname target.').removeAttr('hidden');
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
        $('#q-dns-val-err').text('An identical rewrite rule already exists.').removeAttr('hidden');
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
      Hive.ui.notify({ title: 'DNS Rewrite Saved', message: hostname + ' -> ' + value + ' (click Apply Changes).', type: 'success' });
    }).catch(function (err) { notifyError('DNS Rewrite Save Failed', err); });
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
      if (state.$root && token === state.mountToken) notifyError('DHCP & DNS Refresh Failed', err);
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

      var html =
        '<div class="q-page-header">' +
        '  <div>' +
        '    <h1 class="q-page-title">DHCP &amp; DNS Services</h1>' +
        '    <p class="q-page-subtitle">Manage LAN DHCP leases, static IP reservations, encrypted upstream DNS, and local rewrites.</p>' +
        '  </div>' +
        '</div>' +

        '<div id="q-svc-tabs-ctx">' +
        '  <div class="q-zone-tabs-bar">' +
        '    <div class="ui secondary pointing menu" data-tab-context="#q-svc-tabs-ctx">' +
        '      <a class="item active" data-tab="leases">LAN DHCP Pool &amp; Leases <span class="ui label q-mono" data-svc-count="leases">0</span></a>' +
        '      <a class="item" data-tab="reservations">Static Leases <span class="ui label q-mono" data-svc-count="reservations">0</span></a>' +
        '      <a class="item" data-tab="dns">Upstream DNS &amp; Rewrites <span class="ui label q-mono" data-svc-count="dns">0</span></a>' +
        '    </div>' +
        '  </div>' +

        '  <div class="ui tab active q-tab-plain" data-tab="leases">' +
        '    <div style="margin-bottom:var(--q-space-4);" id="q-dhcp-scopes"></div>' +
        '    <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '      <div class="q-toolbar">' +
        '        <div class="q-toolbar-left">' +
        '          <h2 class="q-card-title" style="margin-right:12px;">Active DHCP Leases</h2>' +
        '          <div class="ui input q-input-icon"><i data-lucide="search" class="q-icon"></i><input type="search" id="q-lease-search" aria-label="Filter active DHCP leases" placeholder="Filter IP, MAC, hostname..."></div>' +
        '        </div>' +
        '        <div class="q-toolbar-right">' +
        '          <button type="button" class="ui mini secondary button" id="q-dhcp-leases-refresh"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>Refresh Leases</span></button>' +
        '        </div>' +
        '      </div>' +
        '      <div class="q-table-wrap">' +
        '        <table class="ui selectable striped table">' +
        '          <thead><tr><th>IPv4 Address</th><th>MAC Address</th><th>Hostname</th><th>Interface</th><th>Expires</th><th style="width:128px;">Static</th></tr></thead>' +
        '          <tbody id="q-dhcp-leases-tbody"></tbody>' +
        '        </table>' +
        '      </div>' +
        '    </div>' +
        '    <div class="q-card">' +
        '      <div class="q-collapsible-toggle-bar">' +
        '        <div>' +
        '          <h2 class="q-card-title"><i data-lucide="wrench" class="q-icon q-text-accent"></i><span>Advanced DHCP Diagnostics &amp; Recovery</span></h2>' +
        '          <p class="q-card-subtitle">Probe interfaces for rogue DHCP servers, inspect raw interface capabilities, or reset DHCP leases.</p>' +
        '        </div>' +
        '        <button type="button" class="ui secondary small button q-adv-toggle-btn" id="q-dhcp-diag-toggle" data-target="#q-dhcp-diag-body" data-show-label="Show DHCP Diagnostics" data-hide-label="Hide DHCP Diagnostics" aria-expanded="false">' +
        '          <i data-lucide="sliders-horizontal" class="q-icon q-icon-sm"></i><span>Show DHCP Diagnostics</span>' +
        '        </button>' +
        '      </div>' +
        '      <div class="q-collapsible-body" id="q-dhcp-diag-body" hidden style="margin-top:var(--q-space-4);padding-top:var(--q-space-4);border-top:1px solid var(--q-border-subtle);">' +
        '        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:var(--q-space-3);">' +
        '          <button type="button" class="ui mini secondary button" id="q-dhcp-ifaces-btn"><i data-lucide="network" class="q-icon q-icon-sm"></i><span>List Interfaces</span></button>' +
        '          <button type="button" class="ui mini secondary button" id="q-dhcp-find-btn"><i data-lucide="radar" class="q-icon q-icon-sm"></i><span>Find Active DHCP</span></button>' +
        '          <button type="button" class="ui mini basic negative button" id="q-dhcp-reset-leases-btn">Reset Leases</button>' +
        '          <button type="button" class="ui mini basic negative button" id="q-dhcp-reset-btn">Reset DHCP Config</button>' +
        '        </div>' +
        '        <div class="ui form">' +
        '          <div class="field" style="max-width:420px;">' +
        '            <label for="q-dhcp-iface">Network Interface</label>' +
        '            <div class="ui fluid selection dropdown" id="q-dhcp-iface-dd" data-q-manual-init>' +
        '              <input type="hidden" id="q-dhcp-iface" value="">' +
        '              <i class="dropdown icon"></i>' +
        '              <div class="default text">Select interface</div>' +
        '              <div class="menu"></div>' +
        '            </div>' +
        '            <div class="q-field-hint">Select the interface to probe for active DHCPv4/DHCPv6 servers.</div>' +
        '          </div>' +
        '          <div id="q-dhcp-diagnostic-result" class="q-diag-result-box">' +
        '            <span class="q-text-muted" style="font-size:13px;">No diagnostic run yet. Click List Interfaces or Find Active DHCP to inspect.</span>' +
        '          </div>' +
        '        </div>' +
        '      </div>' +
        '    </div>' +
        '  </div>' +

        '  <div class="ui tab q-tab-plain" data-tab="reservations">' +
        '    <div class="q-card">' +
        '      <div class="q-card-header">' +
        '        <div><h2 class="q-card-title">Static MAC Reservations</h2><p class="q-card-subtitle">Deterministic IPv4 address bindings assigned by client hardware MAC address.</p></div>' +
        '        <button type="button" class="ui primary small button" id="q-add-res-btn"><i data-lucide="plus" class="q-icon q-icon-sm"></i><span>Add Static Lease</span></button>' +
        '      </div>' +
        '      <div class="q-table-wrap">' +
        '        <table class="ui selectable striped table">' +
        '          <thead><tr><th>Hostname</th><th>Pinned IPv4</th><th>MAC Address</th><th>Interface</th><th style="width:86px;">Edit</th></tr></thead>' +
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
        '          <h2 class="q-dns-section-title">Upstream Resolvers &amp; Core Policy</h2>' +
        '          <p class="q-dns-section-desc">Primary DNS upstreams, caching behavior, blocking responses, rate limiting, and advanced resolver tuning.</p>' +
        '        </div>' +
        '      </div>' +
        '      <form class="ui form" id="q-dns-settings-form" novalidate>' +

        '        <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '          <div class="q-card-header">' +
        '            <div><h2 class="q-card-title">Resolvers &amp; Upstreams</h2><p class="q-card-subtitle">Encrypted and plain upstream resolvers, query strategy, fallback, and bootstrap IPs.</p></div>' +
        '            <div style="display:flex;gap:8px;flex-wrap:wrap;">' +
        '              <button type="button" class="ui secondary small button" id="q-dns-test-upstreams-btn"><i data-lucide="activity" class="q-icon q-icon-sm"></i><span>Test Upstreams</span></button>' +
        '              <button type="button" class="ui secondary small button" id="q-clear-dns-cache-btn"><i data-lucide="eraser" class="q-icon q-icon-sm"></i><span>Clear DNS Cache</span></button>' +
        '            </div>' +
        '          </div>' +
        '          <div style="margin-bottom:var(--q-space-3);">' +
        '            <div class="q-field-hint" style="margin-top:0;margin-bottom:6px;">Quick Encrypted DNS Presets (DoH / DoT):</div>' +
        '            <div style="display:flex;gap:6px;flex-wrap:wrap;">' +
        '              <button type="button" class="ui mini secondary button q-dns-preset-btn" data-preset="cloudflare"><i data-lucide="lock" class="q-icon q-icon-sm"></i><span>Cloudflare DoH</span></button>' +
        '              <button type="button" class="ui mini secondary button q-dns-preset-btn" data-preset="quad9"><i data-lucide="shield-check" class="q-icon q-icon-sm"></i><span>Quad9 (Malware Block)</span></button>' +
        '              <button type="button" class="ui mini secondary button q-dns-preset-btn" data-preset="google"><i data-lucide="globe" class="q-icon q-icon-sm"></i><span>Google DoH</span></button>' +
        '              <button type="button" class="ui mini secondary button q-dns-preset-btn" data-preset="adguard"><i data-lucide="shield" class="q-icon q-icon-sm"></i><span>AdGuard DNS</span></button>' +
        '              <button type="button" class="ui mini secondary button q-dns-preset-btn" data-preset="cloudflare-family"><i data-lucide="users" class="q-icon q-icon-sm"></i><span>Cloudflare Family</span></button>' +
        '            </div>' +
        '          </div>' +
        '          <div class="two fields">' +
        '            <div class="field">' +
        '              <label for="q-dns-upstreams">Upstream DNS Servers</label>' +
        '              <textarea id="q-dns-upstreams" rows="5" class="q-mono" placeholder="tls://1.1.1.1&#10;https://dns.quad9.net/dns-query"></textarea>' +
        '              <div class="q-field-hint">One per line. Supports IP, <code>tls://</code>, <code>https://</code>, <code>quic://</code>, and domain-scoped <code>[/lan/]192.168.10.2</code>.</div>' +
        '            </div>' +
        '            <div class="field">' +
        '              <label>Upstream Query Mode</label>' +
        '              <div class="ui fluid selection dropdown" id="q-dns-mode-dd">' +
        '                <input type="hidden" id="q-dns-mode" value="load_balance">' +
        '                <i class="dropdown icon"></i>' +
        '                <div class="text">Load Balance (Weighted RTT)</div>' +
        '                <div class="menu">' +
        '                  <div class="item" data-value="load_balance">Load Balance (Weighted RTT)</div>' +
        '                  <div class="item" data-value="parallel">Parallel Queries (Lowest Latency)</div>' +
        '                  <div class="item" data-value="fastest_addr">Fastest IP Address (Probe A/AAAA)</div>' +
        '                </div>' +
        '              </div>' +
        '              <div class="q-field-hint">Controls how queries are dispatched across multiple upstreams.</div>' +
        '              <label for="q-dns-bootstrap" style="margin-top:12px;">Bootstrap DNS Servers</label>' +
        '              <input id="q-dns-bootstrap" type="text" class="q-mono" placeholder="1.1.1.1, 9.9.9.9">' +
        '              <div class="q-field-hint">Comma-separated plain IPs used to resolve DoH/DoT hostnames.</div>' +
        '            </div>' +
        '          </div>' +
        '          <div class="field" style="margin-bottom:0;">' +
        '            <label for="q-dns-fallback">Fallback DNS Servers</label>' +
        '            <textarea id="q-dns-fallback" rows="2" class="q-mono" placeholder="tls://1.1.1.1&#10;https://dns.quad9.net/dns-query"></textarea>' +
        '            <div class="q-field-hint">Optional backup resolvers queried only when all primary upstreams fail.</div>' +
        '          </div>' +
        '          <div id="q-dns-upstream-test-result" class="q-upstream-test-list" hidden></div>' +
        '        </div>' +

        '        <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '          <div class="q-collapsible-toggle-bar">' +
        '            <div>' +
        '              <h2 class="q-card-title"><i data-lucide="sliders-horizontal" class="q-icon q-text-accent"></i><span>Advanced DNS Cache, Rate Limit &amp; Resolver Tuning</span></h2>' +
        '              <p class="q-card-subtitle">Cache size/TTL bounds, DNSSEC, blocking response mode, per-client rate limiting, EDNS Client Subnet, and local PTR.</p>' +
        '            </div>' +
        '            <button type="button" class="ui secondary small button q-adv-toggle-btn" id="q-dns-tuning-toggle" data-target="#q-dns-tuning-body" data-show-label="Show Advanced DNS Settings" data-hide-label="Hide Advanced DNS Settings" aria-expanded="false">' +
        '              <i data-lucide="sliders-horizontal" class="q-icon q-icon-sm"></i><span>Show Advanced DNS Settings</span>' +
        '            </button>' +
        '          </div>' +
        '          <div class="q-collapsible-body" id="q-dns-tuning-body" hidden style="margin-top:var(--q-space-4);padding-top:var(--q-space-4);border-top:1px solid var(--q-border-subtle);">' +

        '        <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '          <div class="q-card-header">' +
        '            <div><h2 class="q-card-title">Cache &amp; Performance</h2><p class="q-card-subtitle">In-memory response caching, TTL bounds, DNSSEC validation, and resolver timeout.</p></div>' +
        '            <div class="ui toggle checkbox" id="q-dns-cache-enabled-chk"><input type="checkbox" id="q-dns-cache-enabled"><label for="q-dns-cache-enabled">Enable DNS Cache</label></div>' +
        '          </div>' +
        '          <div class="four fields">' +
        '            <div class="field">' +
        '              <label for="q-dns-cache">Cache Size (MB)</label>' +
        '              <input id="q-dns-cache" type="number" class="q-mono" min="0" max="64" step="1">' +
        '              <div class="q-field-hint">RAM cache in Megabytes (max 64 MB).</div>' +
        '            </div>' +
        '            <div class="field">' +
        '              <label for="q-dns-cache-ttl-min">Cache TTL Min</label>' +
        '              <input id="q-dns-cache-ttl-min" type="number" min="0" class="q-mono">' +
        '              <div class="q-field-hint">Seconds (0 = respect upstream).</div>' +
        '            </div>' +
        '            <div class="field">' +
        '              <label for="q-dns-cache-ttl-max">Cache TTL Max</label>' +
        '              <input id="q-dns-cache-ttl-max" type="number" min="0" class="q-mono">' +
        '              <div class="q-field-hint">Seconds (0 = no override).</div>' +
        '            </div>' +
        '            <div class="field">' +
        '              <label for="q-dns-upstream-timeout">Upstream Timeout</label>' +
        '              <input id="q-dns-upstream-timeout" type="number" min="1" class="q-mono" value="10">' +
        '              <div class="q-field-hint">Seconds before failing over.</div>' +
        '            </div>' +
        '          </div>' +
        '          <div class="three fields" style="margin-bottom:0;">' +
        '            <div class="field"><div class="ui toggle checkbox" id="q-dns-optcache-chk"><input type="checkbox" id="q-dns-optcache" checked><label for="q-dns-optcache">Optimistic Caching</label></div><div class="q-field-hint">Serve expired entries while refreshing in background.</div></div>' +
        '            <div class="field"><div class="ui toggle checkbox" id="q-dns-sec-chk"><input type="checkbox" id="q-dns-sec"><label for="q-dns-sec">DNSSEC Validation</label></div><div class="q-field-hint">Request and validate DNSSEC signatures.</div></div>' +
        '            <div class="field"><div class="ui toggle checkbox" id="q-dns-disable-ipv6-chk"><input type="checkbox" id="q-dns-disable-ipv6"><label for="q-dns-disable-ipv6">Disable IPv6 Answers</label></div><div class="q-field-hint">Drop AAAA responses for IPv4-only networks.</div></div>' +
        '          </div>' +
        '        </div>' +

        '        <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '          <div class="q-card-header">' +
        '            <div><h2 class="q-card-title">Blocking &amp; Rate Limiting</h2><p class="q-card-subtitle">Control how blocked domains respond and throttle abusive per-client query floods.</p></div>' +
        '          </div>' +
        '          <div class="two fields">' +
        '            <div class="field">' +
        '              <label>Blocking Mode</label>' +
        '              <div class="ui fluid selection dropdown" id="q-dns-blocking-mode-dd">' +
        '                <input type="hidden" id="q-dns-blocking-mode" value="default">' +
        '                <i class="dropdown icon"></i>' +
        '                <div class="text">Default</div>' +
        '                <div class="menu">' +
        '                  <div class="item" data-value="default">Default (Recommended — Null IP / Rule-Specific)</div>' +
        '                  <div class="item" data-value="refused">REFUSED (Reject Query)</div>' +
        '                  <div class="item" data-value="nxdomain">NXDOMAIN (Domain Does Not Exist)</div>' +
        '                  <div class="item" data-value="null_ip">Null IP (Always Return 0.0.0.0 / ::)</div>' +
        '                  <div class="item" data-value="custom_ip">Custom IP Address</div>' +
        '                </div>' +
        '              </div>' +
        '              <div class="q-field-hint">DNS response returned when a domain matches a blocklist.</div>' +
        '            </div>' +
        '            <div class="field">' +
        '              <label for="q-dns-blocked-ttl">Blocked Response TTL</label>' +
        '              <input id="q-dns-blocked-ttl" type="number" min="0" class="q-mono" value="0">' +
        '              <div class="q-field-hint">Seconds clients cache blocked answers (0 = default).</div>' +
        '            </div>' +
        '          </div>' +
        '          <div class="two fields" id="q-dns-custom-block-fields" hidden>' +
        '            <div class="field">' +
        '              <label for="q-dns-blocking-ipv4">Custom Blocking IPv4</label>' +
        '              <input id="q-dns-blocking-ipv4" type="text" class="q-mono" placeholder="0.0.0.0">' +
        '              <div class="q-field-hint">Returned for blocked A queries in Custom IP mode.</div>' +
        '            </div>' +
        '            <div class="field">' +
        '              <label for="q-dns-blocking-ipv6">Custom Blocking IPv6</label>' +
        '              <input id="q-dns-blocking-ipv6" type="text" class="q-mono" placeholder="::">' +
        '              <div class="q-field-hint">Returned for blocked AAAA queries in Custom IP mode.</div>' +
        '            </div>' +
        '          </div>' +
        '          <div class="three fields">' +
        '            <div class="field">' +
        '              <label for="q-dns-ratelimit">Rate Limit</label>' +
        '              <input id="q-dns-ratelimit" type="number" class="q-mono" min="0" max="10000" value="0">' +
        '              <div class="q-field-hint">Requests/sec per client (0 = unlimited).</div>' +
        '            </div>' +
        '            <div class="field">' +
        '              <label for="q-dns-ratelimit-v4-prefix">IPv4 Subnet Prefix</label>' +
        '              <input id="q-dns-ratelimit-v4-prefix" type="number" min="0" max="32" class="q-mono">' +
        '              <div class="q-field-hint">Mask length (0–32, default 24).</div>' +
        '            </div>' +
        '            <div class="field">' +
        '              <label for="q-dns-ratelimit-v6-prefix">IPv6 Subnet Prefix</label>' +
        '              <input id="q-dns-ratelimit-v6-prefix" type="number" min="0" max="128" class="q-mono">' +
        '              <div class="q-field-hint">Mask length (0–128, default 56).</div>' +
        '            </div>' +
        '          </div>' +
        '          <div class="field" style="margin-bottom:0;">' +
        '            <label for="q-dns-ratelimit-whitelist">Rate-Limit Whitelist</label>' +
        '            <textarea id="q-dns-ratelimit-whitelist" rows="2" class="q-mono" placeholder="192.168.10.10"></textarea>' +
        '            <div class="q-field-hint">Client IPv4/IPv6 addresses exempt from rate limiting (one per line).</div>' +
        '          </div>' +
        '        </div>' +

        '        <details class="q-dns-advanced-details">' +
        '          <summary>' +
        '            <div>' +
        '              <h2 class="q-card-title" style="margin:0;">Advanced Resolver Tuning</h2>' +
        '              <p class="q-card-subtitle" style="margin:2px 0 0;">EDNS Client Subnet (ECS), private reverse DNS (PTR), client hostname resolution, and external upstream file.</p>' +
        '            </div>' +
        '            <span class="q-dns-details-chevron" aria-hidden="true"><i data-lucide="chevron-down" class="q-icon q-icon-sm"></i></span>' +
        '          </summary>' +
        '          <div class="q-dns-advanced-body">' +
        '            <div class="two fields">' +
        '              <div class="field"><div class="ui toggle checkbox" id="q-dns-edns-chk"><input type="checkbox" id="q-dns-edns"><label for="q-dns-edns">EDNS Client Subnet (ECS)</label></div><div class="q-field-hint">Forward client subnet hint to upstream resolvers for CDN geo-routing.</div></div>' +
        '              <div class="field"><div class="ui toggle checkbox" id="q-dns-edns-custom-chk"><input type="checkbox" id="q-dns-edns-custom"><label for="q-dns-edns-custom">Use Custom ECS Address</label></div><div class="q-field-hint">Send a fixed public IP instead of the client subnet.</div></div>' +
        '            </div>' +
        '            <div class="field" id="q-dns-edns-custom-ip-wrap" style="max-width:360px;" hidden>' +
        '              <label for="q-dns-edns-custom-ip">Custom ECS IP</label>' +
        '              <input id="q-dns-edns-custom-ip" type="text" class="q-mono" placeholder="203.0.113.1">' +
        '              <div class="q-field-hint">IPv4 or IPv6 address advertised in EDNS Client Subnet option.</div>' +
        '            </div>' +
        '            <div class="two fields">' +
        '              <div class="field"><div class="ui toggle checkbox" id="q-dns-private-ptr-chk"><input type="checkbox" id="q-dns-private-ptr"><label for="q-dns-private-ptr">Use Private Reverse DNS Resolvers</label></div><div class="q-field-hint">Query local PTR servers for RFC1918 reverse lookups.</div></div>' +
        '              <div class="field"><div class="ui toggle checkbox" id="q-dns-resolve-clients-chk"><input type="checkbox" id="q-dns-resolve-clients"><label for="q-dns-resolve-clients">Resolve Client Hostnames</label></div><div class="q-field-hint">Perform rDNS lookups to label LAN clients in query logs.</div></div>' +
        '            </div>' +
        '            <div class="two fields" style="margin-bottom:0;">' +
        '              <div class="field">' +
        '                <label for="q-dns-local-ptr">Local PTR Upstreams</label>' +
        '                <textarea id="q-dns-local-ptr" rows="3" class="q-mono"></textarea>' +
        '                <div id="q-dns-local-ptr-defaults" class="q-field-hint"></div>' +
        '              </div>' +
        '              <div class="field">' +
        '                <label for="q-dns-upstream-file">Upstream DNS File Path</label>' +
        '                <input id="q-dns-upstream-file" type="text" class="q-mono" autocomplete="off" placeholder="/etc/adguardhome/upstreams.txt">' +
        '                <div class="q-field-hint">Optional server-side file path overriding the upstream list above.</div>' +
        '              </div>' +
        '            </div>' +
        '          </div>' +
        '        </details>' +
        '          </div>' +
        '        </div>' +

        '        <div class="q-dns-stage-bar">' +
        '          <span class="q-text-secondary" style="font-size:12.5px;">Changes to Resolvers, Cache, Blocking, and Advanced Tuning are staged together until you click Apply.</span>' +
        '          <button type="submit" class="ui primary button"><i data-lucide="check" class="q-icon q-icon-sm"></i><span>Save DNS Settings</span></button>' +
        '        </div>' +
        '      </form>' +
        '    </section>' +

        '    <section class="q-dns-section" id="q-dns-section-rewrites">' +
        '      <div class="q-dns-section-head">' +
        '        <span class="q-dns-section-icon" aria-hidden="true"><i data-lucide="globe" class="q-icon q-icon-sm"></i></span>' +
        '        <div>' +
        '          <h2 class="q-dns-section-title">Local DNS Rewrites</h2>' +
        '          <p class="q-dns-section-desc">Authoritative split-horizon domain overrides for internal LAN and WireGuard services.</p>' +
        '        </div>' +
        '      </div>' +
        '      <div class="q-card">' +
        '        <div class="q-card-header">' +
        '          <div><h2 class="q-card-title">Configured Domain Rewrites</h2><p class="q-card-subtitle">Return fixed IPv4, IPv6, or CNAME targets before querying upstream DNS.</p></div>' +
        '          <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap;">' +
        '            <div class="ui toggle checkbox" id="q-dns-rewrites-enabled-chk"><input type="checkbox" id="q-dns-rewrites-enabled"><label for="q-dns-rewrites-enabled">Rewrites Enabled</label></div>' +
        '            <button type="button" class="ui primary small button" id="q-add-dns-btn"><i data-lucide="plus" class="q-icon q-icon-sm"></i><span>Add DNS Rewrite</span></button>' +
        '          </div>' +
        '        </div>' +
        '        <div class="q-table-wrap">' +
        '          <table class="ui selectable striped table">' +
        '            <thead><tr><th>Domain / FQDN</th><th>Type</th><th>Answer</th><th style="width:86px;">Edit</th></tr></thead>' +
        '            <tbody id="q-dns-ov-tbody"></tbody>' +
        '          </table>' +
        '        </div>' +
        '      </div>' +
        '    </section>' +

        '    <div class="q-card" style="margin-top:var(--q-space-4);">' +
        '      <div class="q-collapsible-toggle-bar">' +
        '        <div>' +
        '          <h2 class="q-card-title"><i data-lucide="shield-check" class="q-icon q-text-accent"></i><span>Advanced DNS Access Control &amp; Encrypted Listeners (DoH / DoT / DoQ)</span></h2>' +
        '          <p class="q-card-subtitle">Configure per-client allow/deny DNS ACLs, router-hosted DoH/DoT/DoQ TLS certificates, and Apple mobileconfig profiles.</p>' +
        '        </div>' +
        '        <button type="button" class="ui secondary small button q-adv-toggle-btn" id="q-dns-adv-sec-toggle" data-target="#q-dns-adv-sec-body" data-show-label="Show Access &amp; Encryption" data-hide-label="Hide Access &amp; Encryption" aria-expanded="false">' +
        '          <i data-lucide="sliders-horizontal" class="q-icon q-icon-sm"></i><span>Show Access &amp; Encryption</span>' +
        '        </button>' +
        '      </div>' +
        '      <div class="q-collapsible-body" id="q-dns-adv-sec-body" hidden style="margin-top:var(--q-space-4);padding-top:var(--q-space-4);border-top:1px solid var(--q-border-subtle);">' +

        '    <section class="q-dns-section" id="q-dns-section-access">' +
        '      <div class="q-dns-section-head">' +
        '        <span class="q-dns-section-icon" aria-hidden="true"><i data-lucide="lock" class="q-icon q-icon-sm"></i></span>' +
        '        <div>' +
        '          <h2 class="q-dns-section-title">Access Control</h2>' +
        '          <p class="q-dns-section-desc">Allow or refuse DNS queries by client IP, CIDR, ClientID, or disallowed domain.</p>' +
        '        </div>' +
        '      </div>' +
        '      <div class="q-card">' +
        '        <div class="q-card-header">' +
        '          <div><h2 class="q-card-title">DNS Client &amp; Host Access Lists</h2><p class="q-card-subtitle">Restrict resolver access and drop disallowed domains before upstream lookup. Saved immediately.</p></div>' +
        '          <button type="button" class="ui small primary button" id="q-dns-access-save">Save Access Lists</button>' +
        '        </div>' +
        '        <div class="ui form" id="q-dns-access-form">' +
        '          <div class="three fields" style="margin-bottom:0;">' +
        '            <div class="field">' +
        '              <label for="q-dns-access-allow">Allowed Clients</label>' +
        '              <textarea id="q-dns-access-allow" rows="5" class="q-mono" placeholder="192.168.10.0/24"></textarea>' +
        '              <div class="q-field-hint">One IP, CIDR, or ClientID per line. Leave empty to allow all.</div>' +
        '            </div>' +
        '            <div class="field">' +
        '              <label for="q-dns-access-deny">Disallowed Clients</label>' +
        '              <textarea id="q-dns-access-deny" rows="5" class="q-mono"></textarea>' +
        '              <div class="q-field-hint">Clients explicitly refused by the DNS server.</div>' +
        '            </div>' +
        '            <div class="field">' +
        '              <label for="q-dns-access-blocked">Disallowed Domains / Hosts</label>' +
        '              <textarea id="q-dns-access-blocked" rows="5" class="q-mono" placeholder="example.com"></textarea>' +
        '              <div class="q-field-hint">Domains or AdGuard rules dropped before upstream lookup.</div>' +
        '            </div>' +
        '          </div>' +
        '        </div>' +
        '      </div>' +
        '    </section>' +

        '    <section class="q-dns-section" id="q-dns-section-encryption">' +
        '      <div class="q-dns-section-head">' +
        '        <span class="q-dns-section-icon" aria-hidden="true"><i data-lucide="shield-check" class="q-icon q-icon-sm"></i></span>' +
        '        <div>' +
        '          <h2 class="q-dns-section-title">Encrypted DNS &amp; Client Profiles</h2>' +
        '          <p class="q-dns-section-desc">Serve DoH, DoT, DoQ, and DNSCrypt endpoints with TLS certificates and generate Apple device profiles.</p>' +
        '        </div>' +
        '      </div>' +
        '      <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '        <div class="q-card-header">' +
        '          <div><h2 class="q-card-title">Encrypted DNS Listeners</h2><p class="q-card-subtitle">Configure DoH, DoT, DoQ, and DNSCrypt listeners with TLS certificates. Saved immediately.</p></div>' +
        '          <div style="display:flex;gap:8px;flex-wrap:wrap;">' +
        '            <button type="button" class="ui mini secondary button" id="q-dns-encryption-validate">Validate</button>' +
        '            <button type="button" class="ui mini primary button" id="q-dns-encryption-save">Save Encryption</button>' +
        '          </div>' +
        '        </div>' +
        '        <div class="ui form" id="q-dns-encryption-form">' +
        '          <div class="two fields">' +
        '            <div class="field">' +
        '              <div class="ui toggle checkbox" id="q-dns-en-enabled-chk" style="margin-top:6px;"><input type="checkbox" id="q-dns-en-enabled"><label for="q-dns-en-enabled">Enable Encrypted DNS</label></div>' +
        '              <div class="q-field-hint">Serve DNS-over-HTTPS, DNS-over-TLS, and DNS-over-QUIC listeners.</div>' +
        '            </div>' +
        '            <div class="field">' +
        '              <label for="q-dns-en-server">Server Name</label>' +
        '              <input id="q-dns-en-server" type="text" class="q-mono" placeholder="dns.example.net">' +
        '              <div class="q-field-hint">FQDN matching the TLS certificate SAN/CN.</div>' +
        '            </div>' +
        '          </div>' +
        '          <div class="four fields">' +
        '            <div class="field"><label for="q-dns-en-https-port">HTTPS (DoH) Port</label><input id="q-dns-en-https-port" type="number" class="q-mono" min="0" max="65535"><div class="q-field-hint">0 disables; avoid 443 (used by Hive).</div></div>' +
        '            <div class="field"><label for="q-dns-en-dot-port">DoT Port</label><input id="q-dns-en-dot-port" type="number" class="q-mono" min="0" max="65535"><div class="q-field-hint">Default 853.</div></div>' +
        '            <div class="field"><label for="q-dns-en-doq-port">DoQ Port</label><input id="q-dns-en-doq-port" type="number" class="q-mono" min="0" max="65535"><div class="q-field-hint">Default 853.</div></div>' +
        '            <div class="field"><label for="q-dns-en-dnscrypt-port">DNSCrypt Port</label><input id="q-dns-en-dnscrypt-port" type="number" class="q-mono" min="0" max="65535"><div class="q-field-hint">0 disables.</div></div>' +
        '          </div>' +
        '          <div class="field">' +
        '            <div class="ui toggle checkbox" id="q-dns-en-plain-chk"><input type="checkbox" id="q-dns-en-plain"><label for="q-dns-en-plain">Allow Plain DNS (Port 53)</label></div>' +
        '          </div>' +
        '          <div id="q-dns-en-disabled-note" class="q-field-hint" style="margin-top:4px;">Enable Encrypted DNS above to configure TLS certificate paths, PEM chains, and private keys.</div>' +
        '          <div id="q-dns-en-cert-fields" hidden>' +
        '            <div class="three fields">' +
        '              <div class="field"><label for="q-dns-en-cert-path">Certificate Path</label><input id="q-dns-en-cert-path" type="text" class="q-mono" autocomplete="off"><div class="q-field-hint">Path on router filesystem.</div></div>' +
        '              <div class="field"><label for="q-dns-en-key-path">Private Key Path</label><input id="q-dns-en-key-path" type="text" class="q-mono" autocomplete="off"><div class="q-field-hint">Path on router filesystem.</div></div>' +
        '              <div class="field"><label for="q-dns-en-dnscrypt-file">DNSCrypt Config File</label><input id="q-dns-en-dnscrypt-file" type="text" class="q-mono" autocomplete="off"><div class="q-field-hint">Optional YAML config path.</div></div>' +
        '            </div>' +
        '            <div class="two fields" style="margin-bottom:0;">' +
        '              <div class="field">' +
        '                <label for="q-dns-en-cert-chain">Certificate Chain PEM</label>' +
        '                <textarea id="q-dns-en-cert-chain" rows="4" class="q-mono" placeholder="-----BEGIN CERTIFICATE-----"></textarea>' +
        '                <div class="q-field-hint">Inline PEM certificate chain (alternative to file path).</div>' +
        '              </div>' +
        '              <div class="field">' +
        '                <label for="q-dns-en-private-key">Private Key PEM</label>' +
        '                <textarea id="q-dns-en-private-key" rows="4" class="q-mono" autocomplete="off" placeholder="Paste only when adding or replacing the key"></textarea>' +
        '                <div class="q-field-hint">Never returned by netbeed. Leave blank to keep the saved key.</div>' +
        '              </div>' +
        '            </div>' +
        '          </div>' +
        '        </div>' +
        '        <div id="q-dns-encryption-result" class="q-diag-result-box" hidden></div>' +
        '      </div>' +

        '      <div class="q-card">' +
        '        <div class="q-card-header">' +
        '          <div><h2 class="q-card-title">Apple DNS Configuration Profiles</h2><p class="q-card-subtitle">Download signed-ready <code>.mobileconfig</code> profiles for iOS, iPadOS, and macOS clients.</p></div>' +
        '        </div>' +
        '        <div class="ui form" id="q-dns-mobile-config">' +
        '          <div class="three fields" style="margin-bottom:0;">' +
        '            <div class="field">' +
        '              <label for="q-dns-mobile-host">DNS Hostname</label>' +
        '              <input id="q-dns-mobile-host" type="text" class="q-mono" placeholder="dns.example.net">' +
        '              <div class="q-field-hint">Public or LAN FQDN serving DoH/DoT.</div>' +
        '            </div>' +
        '            <div class="field">' +
        '              <label for="q-dns-mobile-client">Client ID</label>' +
        '              <input id="q-dns-mobile-client" type="text" class="q-mono" placeholder="family-phone">' +
        '              <div class="q-field-hint">Optional per-device identifier.</div>' +
        '            </div>' +
        '            <div class="field" style="display:flex;align-items:center;gap:8px;padding-top:22px;flex-wrap:wrap;">' +
        '              <button type="button" class="ui small secondary button" id="q-dns-mobile-doh"><i data-lucide="download" class="q-icon q-icon-sm"></i><span>DoH Profile</span></button>' +
        '              <button type="button" class="ui small secondary button" id="q-dns-mobile-dot"><i data-lucide="download" class="q-icon q-icon-sm"></i><span>DoT Profile</span></button>' +
        '            </div>' +
        '          </div>' +
        '        </div>' +
        '      </div>' +
        '    </section>' +
        '      </div>' +
        '    </div>' +

        '  </div>' +
        '</div>' +
        renderModalsHtml();

      $container.html(html);
      if (Hive.icons) Hive.icons.render();
      if (Hive.ui) Hive.ui.init($container);
      renderActiveTab();

      // Populate DHCP interface dropdown immediately with fallback, then hydrate live from AdGuardHome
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
        title: 'Failed to Load DHCP & DNS Services',
        message: (err && err.message) || 'Could not load DHCP leases and upstream DNS configuration.',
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
      var willShow = $body.is('[hidden]');
      $body.prop('hidden', !willShow);
      $btn.attr('aria-expanded', String(willShow));
      $btn.find('span').text(willShow ? ($btn.attr('data-hide-label') || 'Hide Advanced Settings') : ($btn.attr('data-show-label') || 'Show Advanced Settings'));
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
        notifyError('Lease Refresh Failed', err);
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
        notifyError('Interface Discovery Failed', err);
      }).finally(function () {
        if (state.$root) $btn.removeClass('loading disabled');
      });
    });

    $container.on('click.qDhcpDns', '#q-dhcp-find-btn', function () {
      var iface = $.trim(state.$root.find('#q-dhcp-iface').val());
      if (!iface) {
        Hive.ui.notify({ title: 'Interface Required', message: 'Select a network interface before probing for active DHCP servers.', type: 'warning' });
        return;
      }
      var $btn = $(this).addClass('loading disabled');
      Hive.services.dhcpDns.findActiveDhcp(iface).then(function (response) {
        if (!state.$root) return;
        state.$root.find('#q-dhcp-diagnostic-result').html(renderDhcpFindResult(iface, response));
        Hive.ui.notify({ title: 'DHCP Diagnostic Complete', message: 'Active DHCP probe finished on ' + iface + '.', type: 'info' });
      }).catch(function (err) {
        notifyError('DHCP Discovery Failed', err);
      }).finally(function () {
        if (state.$root) $btn.removeClass('loading disabled');
      });
    });

    $container.on('click.qDhcpDns', '#q-dhcp-reset-btn, #q-dhcp-reset-leases-btn', function () {
      var $btn = $(this);
      var resetLeases = $btn.is('#q-dhcp-reset-leases-btn');
      Hive.ui.confirm({
        title: resetLeases ? 'Reset DHCP Leases?' : 'Reset DHCP Configuration?',
        message: resetLeases
          ? 'Remove all current dynamic DHCP leases? This does not delete static reservations.'
          : 'Restore default LAN DHCP pool (.100–.200, 12h lease) for your active LAN subnet and clear custom DHCPv4 options?',
        confirmText: resetLeases ? 'Reset Leases' : 'Reset DHCP',
        danger: true,
        onConfirm: function () {
          $btn.addClass('loading disabled');
          var request = resetLeases ? Hive.services.dhcpDns.resetDhcpLeases() : Hive.services.dhcpDns.resetDhcp();
          request.then(function (response) {
            if (!state.$root) return;
            var esc = Hive.format.escapeHtml;
            var summary = resetLeases ? 'Dynamic DHCP leases were cleared.' : 'DHCP configuration was reset to defaults.';
            state.$root.find('#q-dhcp-diagnostic-result').html(
              '<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;">' +
              '  <span>' + esc(summary) + '</span>' +
              '  <span class="ui mini label q-status-success">Completed</span>' +
              '</div>' +
              (response ? '<details style="margin-top:8px;"><summary class="q-text-muted" style="cursor:pointer;font-size:12px;">Raw response JSON</summary><pre class="q-mono" style="white-space:pre-wrap;margin:8px 0 0;font-size:12px;color:var(--q-text-secondary);">' + esc(JSON.stringify(response, null, 2)) + '</pre></details>' : '')
            );
            Hive.ui.notify({ title: resetLeases ? 'DHCP Leases Reset' : 'DHCP Configuration Reset', message: summary, type: 'success' });
            return Hive.services.dhcpDns.getOverview().then(function (data) {
              if (!state.$root) return;
              state.dhcp = data.dhcp;
              state.dns = data.dns;
              state.interfaces = data.interfaces;
              renderActiveTab();
            });
          }).catch(function (err) {
            notifyError(resetLeases ? 'Lease Reset Failed' : 'DHCP Reset Failed', err);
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
        Hive.ui.notify({ title: 'Invalid Upstreams', message: 'Enter valid upstream and fallback resolvers before testing.', type: 'error' });
        return;
      }
      if (bootstrapDns.length && !bootstrapDns.every(validBootstrapResolver)) {
        $btn.removeClass('loading disabled');
        Hive.ui.notify({ title: 'Invalid Bootstrap DNS', message: 'Bootstrap servers must be plain IPv4/IPv6 addresses.', type: 'error' });
        return;
      }
      var privateUpstreams = String(state.$root.find('#q-dns-local-ptr').val() || '').split('\n').map(function (line) { return $.trim(line); }).filter(Boolean);
      if (!privateUpstreams.every(validUpstreamResolver)) {
        $btn.removeClass('loading disabled');
        Hive.ui.notify({ title: 'Invalid Local PTR Upstream', message: 'Each local PTR resolver must be a valid upstream address.', type: 'error' });
        return;
      }
      Hive.services.dhcpDns.testUpstreams({ upstream_dns: upstreams, bootstrap_dns: bootstrapDns, fallback_dns: fallbackDns, private_upstream: privateUpstreams }).then(function (response) {
        if (!state.$root) return;
        state.$root.find('#q-dns-upstream-test-result').html(renderUpstreamTestResults(response)).prop('hidden', false);
      }).catch(function (err) {
        notifyError('Upstream Test Failed', err);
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
        port_dns_over_quic: Number(state.$root.find('#q-dns-en-doq-port').val()) || 0,
        port_dnscrypt: Number(state.$root.find('#q-dns-en-dnscrypt-port').val()) || 0,
        dnscrypt_config_file: $.trim(state.$root.find('#q-dns-en-dnscrypt-file').val()),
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
        notifyError('Invalid PEM Text', encodeErr);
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
          Hive.ui.notify({ title: 'DNS Encryption Saved', message: 'Encrypted DNS listener settings were saved.', type: 'success' });
        } else {
          Hive.ui.notify({ title: 'DNS Encryption Validated', message: 'Validation completed.', type: 'success' });
        }
      }).catch(function (err) {
        notifyError(validate ? 'Encryption Validation Failed' : 'Encryption Save Failed', err);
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
        notifyError('DNS Hostname Required', new Error('Enter the public hostname configured for encrypted DNS.'));
        return;
      }
      Hive.services.dhcpDns.downloadMobileConfig(protocol, host, clientId).then(function (filename) {
        Hive.ui.notify({ title: 'DNS Profile Downloaded', message: filename + ' was generated by AdGuardHome.', type: 'success' });
      }).catch(function (err) {
        notifyError('DNS Profile Download Failed', err);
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
        Hive.ui.notify({ title: 'DNS Access Lists Saved', message: 'Client allow/deny and blocked host lists were saved.', type: 'success' });
      }).catch(function (err) {
        notifyError('DNS Access Save Failed', err);
      }).finally(function () {
        if (state.$root) $btn.removeClass('loading disabled');
      });
    });

    $container.on('change.qDhcpDns', '#q-dns-rewrites-enabled', function () {
      var enabled = this.checked;
      Hive.services.dhcpDns.saveRewriteSettings(enabled).then(function () {
        state.dns.rewritesEnabled = enabled;
        Hive.ui.notify({ title: 'DNS Rewrite Setting Saved', message: 'Local rewrites ' + (enabled ? 'enabled.' : 'disabled.'), type: 'success' });
      }).catch(function (err) {
        if (state.$root) {
          state.$root.find('#q-dns-rewrites-enabled-chk').checkbox(state.dns.rewritesEnabled ? 'set checked' : 'set unchecked');
        }
        notifyError('Rewrite Setting Save Failed', err);
      });
    });

    $container.on('click.qDhcpDns', '#q-clear-dns-cache-btn', function () {
      var $btn = $(this).addClass('loading disabled');
      Hive.services.dhcpDns
        .clearCache()
        .then(function () {
          Hive.ui.notify({ title: 'DNS Cache Cleared', message: 'Flushed AdGuardHome resolver cache.', type: 'success' });
        })
        .catch(function (err) {
          notifyError('Clear Failed', err);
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
        if (res.ok) Hive.ui.notify({ title: 'Static Lease Saved', message: res.hostname + ' (' + res.ip + ') pinned — click Apply Changes.', type: 'success' });
        else Hive.ui.notify({ title: 'Notice', message: res.reason, type: 'warning' });
      }).catch(function (err) { notifyError('Lease Promotion Failed', err); });
    });

    $container.on('click.qDhcpDns', '.q-res-del-btn', function () {
      var id = $(this).attr('data-id');
      Hive.ui.confirm({
        title: 'Delete Static Lease?',
        message: 'Queue static DHCP reservation "' + id + '" for removal? Changes apply when you click Apply Changes.',
        confirmText: 'Queue Removal',
        danger: true,
        onConfirm: function () {
          Hive.services.dhcpDns.deleteReservation(id).then(function () {
            Hive.ui.notify({ title: 'Static Lease Removed', message: 'Queued for deletion — click Apply Changes below.', type: 'warning' });
          }).catch(function (err) { notifyError('Static Lease Removal Failed', err); });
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
          Hive.ui.notify({ title: 'Magic Packet Sent', message: 'Sent Wake-on-LAN frame to ' + mac + '.', type: 'success' });
        })
        .catch(function (err) {
          Hive.ui.notify({ title: 'Wake-on-LAN Failed', message: (err && err.message) || 'Could not transmit Magic Packet.', type: 'error' });
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });

    $container.on('click.qDhcpDns', '.q-dns-del-btn', function () {
      var id = $(this).attr('data-id');
      Hive.ui.confirm({
        title: 'Delete DNS Rewrite?',
        message: 'Queue local DNS rewrite "' + id + '" for removal? Changes apply when you click Apply Changes.',
        confirmText: 'Queue Removal',
        danger: true,
        onConfirm: function () {
          Hive.services.dhcpDns.deleteDnsOverride(id).then(function () {
            Hive.ui.notify({ title: 'DNS Rewrite Removed', message: 'Queued for deletion — click Apply Changes below.', type: 'warning' });
          }).catch(function (err) { notifyError('DNS Rewrite Removal Failed', err); });
        }
      });
    });

    var DNS_UPSTREAM_PRESETS = {
      cloudflare: {
        label: 'Cloudflare Encrypted DNS (DoH)',
        upstreams: ['https://1.1.1.1/dns-query', 'https://1.0.0.1/dns-query'],
        bootstrap: '1.1.1.1, 1.0.0.1'
      },
      quad9: {
        label: 'Quad9 Malware-Blocking DNS (DoH/DoT)',
        upstreams: ['https://dns.quad9.net/dns-query', 'tls://dns.quad9.net'],
        bootstrap: '9.9.9.9, 149.112.112.112'
      },
      google: {
        label: 'Google Public DNS (DoH/DoT)',
        upstreams: ['https://dns.google/dns-query', 'tls://dns.google'],
        bootstrap: '8.8.8.8, 8.8.4.4'
      },
      adguard: {
        label: 'AdGuard DNS (DoH/DoT)',
        upstreams: ['https://dns.adguard-dns.com/dns-query', 'tls://dns.adguard-dns.com'],
        bootstrap: '94.140.14.14, 94.140.15.15'
      },
      'cloudflare-family': {
        label: 'Cloudflare for Families (Malware + Adult Filter)',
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
        title: preset.label + ' Loaded',
        message: 'Click "Save DNS Settings" below and then Apply Changes to activate these resolvers.',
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
        Hive.ui.notify({ title: 'Invalid Upstream', message: 'Provide valid IPv4/IPv6 or tls:///https:// upstream resolvers (or specify an upstream file).', type: 'error' });
        return;
      }
      var bootServers = String($('#q-dns-bootstrap').val() || '')
        .split(',')
        .map(function (s) { return $.trim(s); })
        .filter(Boolean);
      if (bootServers.length && !bootServers.every(validBootstrapResolver)) {
        Hive.ui.notify({ title: 'Invalid Bootstrap DNS', message: 'Bootstrap DNS entries must be plain IPv4/IPv6 addresses.', type: 'error' });
        return;
      }
      var fallbackServers = String($('#q-dns-fallback').val() || '').split('\n').map(function (s) { return $.trim(s); }).filter(Boolean);
      if (!fallbackServers.every(validUpstreamResolver)) {
        Hive.ui.notify({ title: 'Invalid Fallback DNS', message: 'Provide valid resolver addresses or tls://, https://, or quic:// endpoints.', type: 'error' });
        return;
      }
      var blockingMode = $('#q-dns-blocking-mode').val() || 'default';
      var blockingIpv4 = $.trim($('#q-dns-blocking-ipv4').val());
      var blockingIpv6 = $.trim($('#q-dns-blocking-ipv6').val());
      if (blockingMode === 'custom_ip' && (!v.isIPv4(blockingIpv4) || !v.isIPv6(blockingIpv6))) {
        Hive.ui.notify({ title: 'Invalid Custom Block Address', message: 'Custom IP mode requires both a valid IPv4 and a valid IPv6 address.', type: 'error' });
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
        Hive.ui.notify({ title: 'Invalid Rate-Limit Subnet', message: 'IPv4 prefix must be 0–32 and IPv6 prefix 0–128.', type: 'error' });
        return;
      }
      if (!Number.isInteger(upstreamTimeout) || upstreamTimeout < 1 || (cacheEnabled && cacheSize <= 0) || (cacheTtlMin > 0 && cacheTtlMax > 0 && cacheTtlMin > cacheTtlMax)) {
        Hive.ui.notify({ title: 'Invalid DNS Cache or Timeout', message: 'Enable cache requires a positive cache size, TTL maximum must not be below minimum, and upstream timeout must be at least 1 second.', type: 'error' });
        return;
      }
      if (!ratelimitWhitelist.every(function (ip) { return v.isIPv4(ip) || v.isIPv6(ip); })) {
        Hive.ui.notify({ title: 'Invalid Rate-Limit Whitelist', message: 'Rate-limit exclusions must be valid IPv4 or IPv6 addresses.', type: 'error' });
        return;
      }
      if (customEcs && !v.isIPv4(customEcsIp) && !v.isIPv6(customEcsIp)) {
        Hive.ui.notify({ title: 'Invalid EDNS Client Subnet', message: 'Custom ECS requires a valid IPv4 or IPv6 address.', type: 'error' });
        return;
      }
      if (!localPtrUpstreams.every(validUpstreamResolver)) {
        Hive.ui.notify({ title: 'Invalid Local PTR Upstream', message: 'Each local PTR resolver must be a valid upstream address.', type: 'error' });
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
          Hive.ui.notify({ title: 'DNS Settings Saved', message: 'Click Apply Changes below to activate updated DNS settings.', type: 'success' });
        }).catch(function (err) {
          notifyError('DNS Settings Failed', err);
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

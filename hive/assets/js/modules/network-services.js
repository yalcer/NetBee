/* ==========================================================================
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
      if (!/^\/[^/\s]+(\/[^/\s]+)*\/$/.test(domSpec)) return false;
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
    return /^(tcp|tls|https|h3|quic|sdns):\/\/\S+$/i.test(s);
  }

  function validBootstrapResolver(val) {
    var s = String(val || '').trim();
    if (Hive.validators.isIPv4(s) || Hive.validators.isIPv6(s)) return true;
    var v4Port = s.match(/^(\d+\.\d+\.\d+\.\d+):(\d{1,5})$/);
    if (v4Port) return Hive.validators.isIPv4(v4Port[1]) && Hive.validators.isPortNumber(Number(v4Port[2]));
    var v6Port = s.match(/^\[([0-9a-fA-F:]+)\]:(\d{1,5})$/);
    return Boolean(v6Port && Hive.validators.isIPv6(v6Port[1]) && Hive.validators.isPortNumber(Number(v6Port[2])));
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
      '      <div class="two fields"><div class="field"><label for="q-sc-lease">DHCPv4 Lease Duration (Hours)</label><input id="q-sc-lease" type="number" class="q-mono" min="1" max="720" value="24"></div><div class="field"><label for="q-sc-v6-start">DHCPv6 Range Start (empty disables DHCPv6)</label><input id="q-sc-v6-start" type="text" class="q-mono" placeholder="fd00::100"><span class="q-field-error" id="q-sc-v6-start-err" hidden>Enter a valid IPv6 address or leave empty to disable DHCPv6.</span></div></div>' +
      '      <div class="field"><label for="q-sc-v6-lease">DHCPv6 Lease Duration (Hours)</label><input id="q-sc-v6-lease" type="number" class="q-mono" min="1" max="720" value="24"></div>' +
      '      <div class="field" id="q-sc-opts-field">' +
      '        <label for="q-sc-opts">Custom DHCPv4 Options (1 per line — <code>&lt;code 1-254&gt; &lt;ip|ips|text|hex&gt; &lt;value&gt;</code>)</label>' +
      '        <textarea id="q-sc-opts" rows="3" class="q-mono" placeholder="42 ip 192.168.10.1&#10;6 ips 192.168.10.1,1.1.1.1&#10;66 text 192.168.10.50"></textarea>' +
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
      '    <button type="button" class="ui primary button" id="q-sc-save-btn">Stage DHCP Pool</button>' +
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
      '        <div class="field required" id="q-res-mac-field"><label for="q-res-mac">MAC Address</label><input id="q-res-mac" type="text" class="q-mono" placeholder="00:11:32:AB:44:20"><span class="q-field-error" id="q-res-mac-err" hidden>Enter a valid MAC (AA:BB:CC:DD:EE:FF).</span></div>' +
      '        <div class="field required" id="q-res-ip-field"><label for="q-res-ip">Pinned IPv4 Address</label><input id="q-res-ip" type="text" class="q-mono" placeholder="192.168.10.20"><span class="q-field-error" id="q-res-ip-err" hidden>Enter a valid IPv4 address.</span></div>' +
      '      </div>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions">' +
      '    <button type="button" class="ui secondary cancel button">Cancel</button>' +
      '    <button type="button" class="ui primary button" id="q-res-save-btn">Stage Static Lease</button>' +
      '  </div>' +
      '</div>' +

      '<div class="ui small modal" id="q-dns-ov-modal" role="dialog" aria-labelledby="q-dns-ov-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-dns-ov-title"><i data-lucide="globe" class="q-icon q-text-accent"></i><span id="q-dns-ov-heading">Add DNS Rewrite</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="Close"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <form class="ui form" id="q-dns-ov-form" novalidate>' +
      '      <div class="field required" id="q-dns-host-field"><label for="q-dns-host">Domain / FQDN</label><input id="q-dns-host" type="text" class="q-mono" placeholder="homeassistant.lan"><span class="q-field-error" id="q-dns-host-err" hidden>Enter a valid hostname or domain.</span></div>' +
      '      <div class="field required" id="q-dns-val-field" style="margin-bottom:0;"><label for="q-dns-val">Answer (IPv4, IPv6, or CNAME Target)</label><input id="q-dns-val" type="text" class="q-mono" placeholder="192.168.10.25"><span class="q-field-error" id="q-dns-val-err" hidden>Enter a valid IP address or target domain.</span></div>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions">' +
      '    <button type="button" class="ui secondary cancel button">Cancel</button>' +
      '    <button type="button" class="ui primary button" id="q-dns-ov-save-btn">Stage Rewrite</button>' +
      '  </div>' +
      '</div>'
    );
  }

  function renderActiveTab() {
    if (!state.$root || !state.dhcp || !state.dns) return;
    var fmt = Hive.format;
    var esc = fmt.escapeHtml;

    state.$root.find('[data-svc-count="leases"]').text(state.dhcp.leases.length);
    state.$root.find('[data-svc-count="reservations"]').text(state.dhcp.reservations.length);
    state.$root.find('[data-svc-count="dns"]').text(state.dns.overrides.length);

    var scopesHtml = state.dhcp.scopes
      .map(function (sc) {
        var used = state.dhcp.leases.length;
        var pct = Math.max(2, Math.round((used / Math.max(1, sc.poolSize)) * 100));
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
          '    <div class="q-kv-row"><span class="q-kv-label">Gateway / DNS</span><span class="q-kv-value q-mono">' + esc(sc.gatewayIp || sc.dnsServer) + ' · Lease ' + sc.leaseHours + 'h</span></div>' +
          '    <div class="q-kv-row"><span class="q-kv-label">Custom DHCP Options</span><span class="q-kv-value q-mono">' + esc(optsSummary) + '</span></div>' +
          '    <div class="q-kv-row"><span class="q-kv-label">DHCPv6 Pool</span><span class="q-kv-value q-mono">' + esc(v6Summary) + '</span></div>' +
          '    <div class="q-kv-row"><span class="q-kv-label">Active Leases</span><span class="q-kv-value q-mono">' + used + ' / ' + sc.poolSize + '</span></div>' +
          '  </div>' +
          '  <div class="ui tiny ' + (sc.enabled ? 'success' : '') + ' progress" data-percent="' + pct + '"><div class="bar" style="width:' + pct + '%;"></div></div>' +
          '</div>'
        );
      })
      .join('');
    state.$root.find('#q-dhcp-scopes').html(scopesHtml);

    var q = state.leaseSearch.toLowerCase();
    var filteredLeases = state.dhcp.leases.filter(function (l) {
      if (!q) return true;
      return (l.ip + ' ' + l.mac + ' ' + l.hostname).toLowerCase().indexOf(q) !== -1;
    });

    var leaseRows = filteredLeases.length
      ? filteredLeases
          .map(function (l) {
            var pinned = state.dhcp.reservations.some(function (r) { return r.mac.toLowerCase() === l.mac.toLowerCase(); });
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

    var resRows = state.dhcp.reservations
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
      state.$root.find('#q-dns-mode-dd').dropdown('set selected', state.dns.upstreamMode || 'load_balance');
      state.$root.find('#q-dns-bootstrap').val((state.dns.bootstrapDns || []).join(', '));
      state.$root.find('#q-dns-fallback').val((state.dns.fallbackDns || []).join('\n'));
      state.$root.find('#q-dns-blocking-mode').dropdown('set selected', state.dns.blockingMode || 'default');
      state.$root.find('#q-dns-blocking-ipv4').val(state.dns.blockingIpv4 || '');
      state.$root.find('#q-dns-blocking-ipv6').val(state.dns.blockingIpv6 || '');
      state.$root.find('#q-dns-ratelimit').val(state.dns.ratelimit !== undefined ? state.dns.ratelimit : 0);
      state.$root.find('#q-dns-cache').val(state.dns.cacheSize !== undefined ? state.dns.cacheSize : 4194304);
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
    }

    var encryption = state.dns.encryption || {};
    var encryptionForm = state.$root.find('#q-dns-encryption-form')[0];
    var mobileConfigForm = state.$root.find('#q-dns-mobile-config')[0];
    var encryptionEditing = (encryptionForm && encryptionForm.contains(document.activeElement)) || (mobileConfigForm && mobileConfigForm.contains(document.activeElement));
    if (!encryptionEditing) {
      state.$root.find('#q-dns-en-enabled-chk').checkbox(encryption.enabled ? 'set checked' : 'set unchecked');
      state.$root.find('#q-dns-en-server').val(encryption.server_name || encryption.serverName || '');
      state.$root.find('#q-dns-en-https-port').val(encryption.port_https !== undefined ? encryption.port_https : (encryption.portHttps || 443));
      state.$root.find('#q-dns-en-dot-port').val(encryption.port_dns_over_tls !== undefined ? encryption.port_dns_over_tls : (encryption.portDnsOverTls || 853));
      state.$root.find('#q-dns-en-doq-port').val(encryption.port_dns_over_quic !== undefined ? encryption.port_dns_over_quic : (encryption.portDnsOverQuic || 853));
      state.$root.find('#q-dns-en-dnscrypt-port').val(encryption.port_dnscrypt || 0);
      state.$root.find('#q-dns-en-cert-path').val(encryption.certificate_path || encryption.certificatePath || '');
      state.$root.find('#q-dns-en-key-path').val(encryption.private_key_path || encryption.privateKeyPath || '');
      state.$root.find('#q-dns-en-dnscrypt-file').val(encryption.dnscrypt_config_file || '');
      state.$root.find('#q-dns-en-cert-chain').val(decodeCertificateChain(encryption.certificate_chain));
      state.$root.find('#q-dns-en-private-key').val('');
      state.$root.find('#q-dns-mobile-host').val(encryption.server_name || encryption.serverName || '');
      state.$root.find('#q-dns-en-force-chk').checkbox(encryption.force_https ? 'set checked' : 'set unchecked');
      state.$root.find('#q-dns-en-http3-chk').checkbox(encryption.serve_http3 ? 'set checked' : 'set unchecked');
      state.$root.find('#q-dns-en-plain-chk').checkbox(encryption.serve_plain_dns !== false ? 'set checked' : 'set unchecked');
    }
    var access = state.dns.access || {};
    var accessEditing = state.$root.find('#q-dns-access-form').length && state.$root.find('#q-dns-access-form')[0].contains(document.activeElement);
    if (!accessEditing) {
      state.$root.find('#q-dns-access-allow').val((access.allowed_clients || access.allowedClients || []).join('\n'));
      state.$root.find('#q-dns-access-deny').val((access.disallowed_clients || access.disallowedClients || []).join('\n'));
      state.$root.find('#q-dns-access-blocked').val((access.blocked_hosts || access.blockedHosts || []).join('\n'));
    }
    state.$root.find('#q-dns-rewrites-enabled-chk').checkbox(state.dns.rewritesEnabled !== false ? 'set checked' : 'set unchecked');

    var ovRows = state.dns.overrides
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
    var sc = state.dhcp.scopes[0];
    if (!sc) return;
    state.editingScopeId = id;
    $('#q-sc-dev').text(sc.iface);
    $('#q-sc-start').val(sc.rangeStart);
    $('#q-sc-end').val(sc.rangeEnd);
    $('#q-sc-lease').val(sc.leaseHours);
    $('#q-sc-v6-start').val(state.dhcp.v6 && state.dhcp.v6.rangeStart || '');
    $('#q-sc-v6-lease').val(state.dhcp.v6 && state.dhcp.v6.leaseHours || 24);
    $('#q-sc-opts').val((state.dhcp.options || []).join('\n'));
    $('#q-sc-enabled-chk').checkbox(sc.enabled ? 'set checked' : 'set unchecked');
    $('#q-sc-start-field, #q-sc-end-field, #q-sc-opts-field').removeClass('error');
    $('#q-sc-start-err, #q-sc-end-err, #q-sc-opts-err').attr('hidden', true);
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
    $('#q-sc-start-field, #q-sc-end-field, #q-sc-opts-field').removeClass('error');
    $('#q-sc-start-err').text('Enter a valid IPv4 address.').attr('hidden', true);
    $('#q-sc-end-err').text('Enter a valid IPv4 address.').attr('hidden', true);
    $('#q-sc-opts-err').attr('hidden', true);

    if (!v.isIPv4(rangeStart)) { $('#q-sc-start-field').addClass('error'); $('#q-sc-start-err').removeAttr('hidden'); ok = false; }
    if (!v.isIPv4(rangeEnd)) { $('#q-sc-end-field').addClass('error'); $('#q-sc-end-err').removeAttr('hidden'); ok = false; }
    if (v6RangeStart && !v.isIPv6(v6RangeStart)) {
      $('#q-sc-v6-start').closest('.field').addClass('error');
      $('#q-sc-v6-start-err').removeAttr('hidden');
      ok = false;
    } else {
      $('#q-sc-v6-start').closest('.field').removeClass('error');
      $('#q-sc-v6-start-err').attr('hidden', true);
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
      Hive.ui.notify({ title: 'DHCP Pool Staged', message: 'Click Apply to commit AdGuardHome DHCP pool & options.', type: 'info' });
    }).catch(function (err) { notifyError('DHCP Pool Save Failed', err); });
  }

  function openResModal(id) {
    state.editingResId = id || null;
    var r = id ? state.dhcp.reservations.find(function (x) { return x.id === id; }) : null;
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
      $('#q-svc-tabs-ctx .ui.menu .item[data-tab="reservations"]').tab('change tab', 'reservations');
      Hive.ui.notify({ title: 'Static Lease Staged', message: hostname + ' (' + ip + ') queued.', type: 'success' });
    }).catch(function (err) { notifyError('Static Lease Save Failed', err); });
  }

  function openDnsOvModal(id) {
    state.editingDnsId = id || null;
    var ov = id ? state.dns.overrides.find(function (x) { return x.id === id; }) : null;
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
      $('#q-dns-val-err').removeAttr('hidden');
      ok = false;
    }
    if (!ok) return;

    Hive.services.dhcpDns.saveDnsOverride({ id: state.editingDnsId, hostname: hostname, value: value }).then(function () {
      $('#q-dns-ov-modal').modal('hide');
      $('#q-svc-tabs-ctx .ui.menu .item[data-tab="dns"]').tab('change tab', 'dns');
      Hive.ui.notify({ title: 'DNS Rewrite Staged', message: hostname + ' -> ' + value, type: 'success' });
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
        '    <p class="q-page-subtitle">Unified LAN DHCPv4 address allocation, deterministic MAC reservations, encrypted upstream DNS resolvers, and local domain rewrites.</p>' +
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
        '      <div class="q-card-header"><div><h2 class="q-card-title">DHCP Diagnostics &amp; Recovery</h2><p class="q-card-subtitle">Inspect AdGuardHome network interfaces, locate active DHCP servers, or explicitly reset DHCP configuration and active leases.</p></div>' +
        '        <div style="display:flex;gap:8px;flex-wrap:wrap;"><button type="button" class="ui mini secondary button" id="q-dhcp-ifaces-btn">List Interfaces</button><button type="button" class="ui mini secondary button" id="q-dhcp-find-btn">Find Active DHCP</button><button type="button" class="ui mini basic negative button" id="q-dhcp-reset-leases-btn">Reset Leases</button><button type="button" class="ui mini basic negative button" id="q-dhcp-reset-btn">Reset DHCP Config</button></div>' +
        '      </div>' +
        '      <div class="two fields" style="margin-bottom:8px;"><div class="field"><label for="q-dhcp-iface">Interface</label><select class="ui dropdown" id="q-dhcp-iface"><option value="">Select interface</option></select></div><div class="field"><label>Diagnostic result</label><pre id="q-dhcp-diagnostic-result" class="q-mono" style="white-space:pre-wrap;margin:0;color:var(--q-text-secondary);">No diagnostic run yet.</pre></div></div>' +
        '    </div>' +
        '    <div class="q-card">' +
        '      <div class="q-toolbar">' +
        '        <div class="q-toolbar-left">' +
        '          <h2 class="q-card-title" style="margin-right:12px;">Active DHCP Leases</h2>' +
        '          <div class="ui input q-input-icon"><i data-lucide="search" class="q-icon"></i><input type="search" id="q-lease-search" placeholder="Filter IP, MAC, hostname..."></div>' +
        '        </div>' +
        '      </div>' +
        '      <div class="q-table-wrap">' +
        '        <table class="ui selectable striped table">' +
        '          <thead><tr><th>IPv4 Address</th><th>MAC Address</th><th>Hostname</th><th>Interface</th><th>Expires</th><th style="width:128px;">Static</th></tr></thead>' +
        '          <tbody id="q-dhcp-leases-tbody"></tbody>' +
        '        </table>' +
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
        '    <div class="q-card" style="margin-bottom:var(--q-space-5);">' +
        '      <div class="q-card-header">' +
        '        <div><h2 class="q-card-title">Upstream DNS Resolvers</h2><p class="q-card-subtitle">One resolver per line — supports IPv4/IPv6, DNS-over-TLS (<code>tls://</code>), DNS-over-HTTPS (<code>https://</code>), and DNS-over-QUIC (<code>quic://</code>).</p></div>' +
        '        <div style="display:flex;gap:8px;flex-wrap:wrap;"><button type="button" class="ui secondary small button" id="q-dns-test-upstreams-btn"><i data-lucide="activity" class="q-icon q-icon-sm"></i><span>Test Upstreams</span></button><button type="button" class="ui secondary small button" id="q-clear-dns-cache-btn"><i data-lucide="eraser" class="q-icon q-icon-sm"></i><span>Clear DNS Cache</span></button></div>' +
        '      </div>' +
        '      <form class="ui form" id="q-dns-settings-form" novalidate>' +
        '        <div class="two fields">' +
        '          <div class="field"><label for="q-dns-upstreams">Upstream Servers (1 per line)</label><textarea id="q-dns-upstreams" rows="4" class="q-mono" placeholder="tls://1.1.1.1\nhttps://dns.quad9.net/dns-query"></textarea></div>' +
        '          <div class="field">' +
        '            <label>Upstream Query Strategy</label>' +
        '            <div class="ui fluid selection dropdown" id="q-dns-mode-dd">' +
        '              <input type="hidden" id="q-dns-mode" value="load_balance"><i class="dropdown icon"></i><div class="text">Load Balance</div>' +
        '              <div class="menu">' +
        '                <div class="item" data-value="load_balance">Load Balance (Weighted RTT)</div>' +
        '                <div class="item" data-value="parallel">Parallel Queries (Lowest Latency)</div>' +
        '                <div class="item" data-value="fastest_addr">Fastest IP Address (Probe A/AAAA)</div>' +
        '              </div>' +
        '            </div>' +
        '            <label for="q-dns-bootstrap" style="margin-top:12px;">Bootstrap DNS IPs (for DoH/DoT Hostnames)</label>' +
        '            <input id="q-dns-bootstrap" type="text" class="q-mono" placeholder="1.1.1.1, 9.9.9.9">' +
        '            <label for="q-dns-fallback" style="margin-top:12px;">Fallback DNS (one resolver per line)</label>' +
        '            <textarea id="q-dns-fallback" rows="2" class="q-mono" placeholder="tls://1.1.1.1\nhttps://dns.quad9.net/dns-query"></textarea>' +
        '          </div>' +
        '        </div>' +
        '        <div class="three fields">' +
        '          <div class="field"><label for="q-dns-blocking-mode">Blocked response mode</label><select class="ui dropdown" id="q-dns-blocking-mode"><option value="default">Default</option><option value="refused">Refused</option><option value="nxdomain">NXDOMAIN</option><option value="null_ip">Null IP</option><option value="custom_ip">Custom IP</option></select></div>' +
        '          <div class="field"><label for="q-dns-blocking-ipv4">Custom blocked IPv4</label><input id="q-dns-blocking-ipv4" type="text" class="q-mono" placeholder="0.0.0.0"></div>' +
        '          <div class="field"><label for="q-dns-blocking-ipv6">Custom blocked IPv6</label><input id="q-dns-blocking-ipv6" type="text" class="q-mono" placeholder="::"></div>' +
        '        </div>' +
        '        <div class="two fields">' +
        '          <div class="field">' +
        '            <div class="ui toggle checkbox" id="q-dns-cache-enabled-chk"><input type="checkbox" id="q-dns-cache-enabled"><label for="q-dns-cache-enabled">Enable DNS response cache</label></div>' +
        '            <label for="q-dns-cache" style="margin-top:10px;">DNS Cache Size (Bytes, max 67,108,864)</label>' +
        '            <input id="q-dns-cache" type="number" class="q-mono" min="0" max="67108864">' +
        '          </div>' +
        '          <div class="field">' +
        '            <label for="q-dns-ratelimit">Per-Client Rate Limit (Queries/sec, 0 = Unlimited)</label>' +
        '            <input id="q-dns-ratelimit" type="number" class="q-mono" min="0" max="10000" value="0">' +
        '            <label for="q-dns-blocked-ttl" style="margin-top:10px;">Blocked response TTL (seconds)</label>' +
        '            <input id="q-dns-blocked-ttl" type="number" min="0" class="q-mono" value="0">' +
        '          </div>' +
        '        </div>' +
        '        <div class="three fields">' +
        '          <div class="field"><label for="q-dns-cache-ttl-min">Minimum cache TTL (seconds)</label><input id="q-dns-cache-ttl-min" type="number" min="0" class="q-mono"></div>' +
        '          <div class="field"><label for="q-dns-cache-ttl-max">Maximum cache TTL (seconds)</label><input id="q-dns-cache-ttl-max" type="number" min="0" class="q-mono"></div>' +
        '          <div class="field"><label for="q-dns-upstream-timeout">Upstream timeout (seconds)</label><input id="q-dns-upstream-timeout" type="number" min="1" class="q-mono" value="10"></div>' +
        '        </div>' +
        '        <div class="three fields">' +
        '          <div class="field"><label for="q-dns-ratelimit-v4-prefix">Rate-limit IPv4 subnet prefix</label><input id="q-dns-ratelimit-v4-prefix" type="number" min="0" max="32" class="q-mono"></div>' +
        '          <div class="field"><label for="q-dns-ratelimit-v6-prefix">Rate-limit IPv6 subnet prefix</label><input id="q-dns-ratelimit-v6-prefix" type="number" min="0" max="128" class="q-mono"></div>' +
        '          <div class="field"><label for="q-dns-ratelimit-whitelist">Rate-limit whitelist (one IP per line)</label><textarea id="q-dns-ratelimit-whitelist" rows="2" class="q-mono"></textarea></div>' +
        '        </div>' +
        '        <div class="three fields">' +
        '          <div class="field"><div class="ui toggle checkbox" id="q-dns-disable-ipv6-chk"><input type="checkbox" id="q-dns-disable-ipv6"><label for="q-dns-disable-ipv6">Disable IPv6 DNS answers</label></div></div>' +
        '          <div class="field"><div class="ui toggle checkbox" id="q-dns-private-ptr-chk"><input type="checkbox" id="q-dns-private-ptr"><label for="q-dns-private-ptr">Use private PTR resolvers</label></div></div>' +
        '          <div class="field"><div class="ui toggle checkbox" id="q-dns-resolve-clients-chk"><input type="checkbox" id="q-dns-resolve-clients"><label for="q-dns-resolve-clients">Resolve client names</label></div></div>' +
        '        </div>' +
        '        <div class="two fields">' +
        '          <div class="field"><div class="ui toggle checkbox" id="q-dns-edns-custom-chk"><input type="checkbox" id="q-dns-edns-custom"><label for="q-dns-edns-custom">Use custom EDNS Client Subnet address</label></div><label for="q-dns-edns-custom-ip" style="margin-top:10px;">Custom ECS IP</label><input id="q-dns-edns-custom-ip" type="text" class="q-mono" placeholder="203.0.113.1"></div>' +
        '          <div class="field"><label for="q-dns-local-ptr">Local PTR upstreams (one per line)</label><textarea id="q-dns-local-ptr" rows="3" class="q-mono"></textarea><div id="q-dns-local-ptr-defaults" class="q-text-muted" style="font-size:11px;"></div></div>' +
        '        </div>' +
        '        <div class="field"><label for="q-dns-upstream-file">Upstream DNS file path (optional)</label><input id="q-dns-upstream-file" type="text" class="q-mono" autocomplete="off"></div>' +
        '        <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:16px;">' +
        '          <div style="display:flex;gap:22px;flex-wrap:wrap;">' +
        '            <div class="ui toggle checkbox" id="q-dns-sec-chk"><input type="checkbox" id="q-dns-sec"><label for="q-dns-sec">DNSSEC Validation</label></div>' +
        '            <div class="ui toggle checkbox" id="q-dns-optcache-chk"><input type="checkbox" id="q-dns-optcache" checked><label for="q-dns-optcache">Optimistic Cache</label></div>' +
        '            <div class="ui toggle checkbox" id="q-dns-edns-chk"><input type="checkbox" id="q-dns-edns"><label for="q-dns-edns">EDNS Client Subnet (ECS)</label></div>' +
        '          </div>' +
        '          <button type="submit" class="ui primary small button">Stage Resolver Settings</button>' +
        '        </div>' +
        '      </form>' +
        '      <pre id="q-dns-upstream-test-result" class="q-mono" style="white-space:pre-wrap;margin:12px 0 0;color:var(--q-text-secondary);" hidden></pre>' +
        '    </div>' +

        '    <div class="q-card" style="margin-bottom:var(--q-space-5);">' +
        '      <div class="q-card-header"><div><h2 class="q-card-title">DNS Encryption</h2><p class="q-card-subtitle">Configure DoH/DoT/DoQ listener and certificate options. Validate before saving.</p></div><div style="display:flex;gap:8px;"><button type="button" class="ui mini secondary button" id="q-dns-encryption-validate">Validate</button><button type="button" class="ui mini primary button" id="q-dns-encryption-save">Save Encryption</button></div></div>' +
        '      <div class="ui form" id="q-dns-encryption-form">' +
        '        <div class="three fields"><div class="field"><div class="ui toggle checkbox" id="q-dns-en-enabled-chk"><input type="checkbox" id="q-dns-en-enabled"><label for="q-dns-en-enabled">Enable encrypted DNS</label></div></div><div class="field"><label for="q-dns-en-server">Server name</label><input id="q-dns-en-server" type="text" class="q-mono" placeholder="dns.example.net"></div><div class="field"><label for="q-dns-en-https-port">HTTPS port</label><input id="q-dns-en-https-port" type="number" class="q-mono" min="0" max="65535"></div></div>' +
        '        <div class="three fields"><div class="field"><label for="q-dns-en-dot-port">DNS-over-TLS port</label><input id="q-dns-en-dot-port" type="number" class="q-mono" min="0" max="65535"></div><div class="field"><label for="q-dns-en-doq-port">DNS-over-QUIC port</label><input id="q-dns-en-doq-port" type="number" class="q-mono" min="0" max="65535"></div><div class="field"><label for="q-dns-en-dnscrypt-port">DNSCrypt port (0 disables)</label><input id="q-dns-en-dnscrypt-port" type="number" class="q-mono" min="0" max="65535"></div></div>' +
        '        <div class="two fields"><div class="field"><label for="q-dns-en-cert-path">Certificate path</label><input id="q-dns-en-cert-path" type="text" class="q-mono" autocomplete="off"></div><div class="field"><label for="q-dns-en-key-path">Private key path</label><input id="q-dns-en-key-path" type="text" class="q-mono" autocomplete="off"></div></div>' +
        '        <div class="two fields"><div class="field"><label for="q-dns-en-dnscrypt-file">DNSCrypt configuration file</label><input id="q-dns-en-dnscrypt-file" type="text" class="q-mono" autocomplete="off"></div><div class="field" style="display:flex;gap:16px;align-items:center;padding-top:24px;"><div class="ui toggle checkbox" id="q-dns-en-force-chk"><input type="checkbox" id="q-dns-en-force"><label for="q-dns-en-force">Force HTTPS</label></div><div class="ui toggle checkbox" id="q-dns-en-http3-chk"><input type="checkbox" id="q-dns-en-http3"><label for="q-dns-en-http3">Serve HTTP/3</label></div><div class="ui toggle checkbox" id="q-dns-en-plain-chk"><input type="checkbox" id="q-dns-en-plain"><label for="q-dns-en-plain">Allow plain DNS</label></div></div></div>' +
        '        <div class="field"><label for="q-dns-en-cert-chain">Certificate chain PEM</label><textarea id="q-dns-en-cert-chain" rows="4" class="q-mono" placeholder="-----BEGIN CERTIFICATE-----"></textarea></div>' +
        '        <div class="field"><label for="q-dns-en-private-key">Private key PEM</label><textarea id="q-dns-en-private-key" rows="4" class="q-mono" autocomplete="off" placeholder="Paste only when adding or replacing the key"></textarea><div class="q-text-muted" style="font-size:11px;">Private keys are sent only when saved or validated and are never returned by netbeed. Leave blank to keep the saved key.</div></div>' +
        '      </div>' +
        '      <div class="ui form" id="q-dns-mobile-config" style="margin-top:14px;padding-top:12px;border-top:1px solid var(--q-border-subtle);"><div class="q-card-subtitle" style="margin-bottom:10px;">Generate Apple DNS configuration profiles. A DNS hostname is required; Client ID is optional.</div><div class="three fields"><div class="field"><label for="q-dns-mobile-host">DNS hostname</label><input id="q-dns-mobile-host" type="text" class="q-mono" placeholder="dns.example.net"></div><div class="field"><label for="q-dns-mobile-client">Client ID (optional)</label><input id="q-dns-mobile-client" type="text" class="q-mono" placeholder="family-phone"></div><div class="field" style="display:flex;align-items:flex-end;gap:8px;"><button type="button" class="ui mini secondary button" id="q-dns-mobile-doh">Download DoH Profile</button><button type="button" class="ui mini secondary button" id="q-dns-mobile-dot">Download DoT Profile</button></div></div></div>' +
        '      <pre id="q-dns-encryption-result" class="q-mono" style="white-space:pre-wrap;margin:8px 0 0;color:var(--q-text-secondary);" hidden></pre>' +
        '    </div>' +

        '    <div class="q-card" style="margin-bottom:var(--q-space-5);">' +
        '      <div class="q-card-header"><div><h2 class="q-card-title">DNS Access Lists</h2><p class="q-card-subtitle">Allow, deny, and block host patterns using one entry per line.</p></div><button type="button" class="ui mini primary button" id="q-dns-access-save">Save Access Lists</button></div>' +
        '      <div class="ui form" id="q-dns-access-form"><div class="three fields"><div class="field"><label for="q-dns-access-allow">Allowed clients</label><textarea id="q-dns-access-allow" rows="3" class="q-mono" placeholder="192.168.10.0/24"></textarea></div><div class="field"><label for="q-dns-access-deny">Disallowed clients</label><textarea id="q-dns-access-deny" rows="3" class="q-mono"></textarea></div><div class="field"><label for="q-dns-access-blocked">Blocked hosts</label><textarea id="q-dns-access-blocked" rows="3" class="q-mono"></textarea></div></div></div>' +
        '    </div>' +

        '    <div class="q-card">' +
        '      <div class="q-card-header">' +
        '        <div><h2 class="q-card-title">Local DNS Rewrites</h2><p class="q-card-subtitle">Split-horizon domain answers served authoritatively across LAN &amp; WireGuard clients.</p></div>' +
        '        <div style="display:flex;align-items:center;gap:12px;"><div class="ui toggle checkbox" id="q-dns-rewrites-enabled-chk"><input type="checkbox" id="q-dns-rewrites-enabled"><label for="q-dns-rewrites-enabled">Enabled</label></div>' +
        '        <button type="button" class="ui primary small button" id="q-add-dns-btn"><i data-lucide="plus" class="q-icon q-icon-sm"></i><span>Add DNS Rewrite</span></button></div>' +
        '      </div>' +
        '      <div class="q-table-wrap">' +
        '        <table class="ui selectable striped table">' +
        '          <thead><tr><th>Domain / FQDN</th><th>Type</th><th>Answer</th><th style="width:86px;">Edit</th></tr></thead>' +
        '          <tbody id="q-dns-ov-tbody"></tbody>' +
        '        </table>' +
        '      </div>' +
        '    </div>' +
        '  </div>' +
        '</div>' +
        renderModalsHtml();

      $container.html(html);
      if (Hive.icons) Hive.icons.render();
      if (Hive.ui) Hive.ui.init($container);
      renderActiveTab();
    }).catch(function (err) {
      if (token === state.mountToken) notifyError('DHCP & DNS Load Failed', err);
    });

    $container.on('input.qDhcpDns', '#q-lease-search', function () {
      state.leaseSearch = $.trim($(this).val());
      renderActiveTab();
    });

    $container.on('click.qDhcpDns', '#q-dhcp-ifaces-btn', function () {
      var $btn = $(this).addClass('loading disabled');
      Hive.services.dhcpDns.getDhcpInterfaces().then(function (response) {
        if (!state.$root) return;
        var interfaces = response && (response.interfaces || response.data || response);
        var list = Array.isArray(interfaces) ? interfaces : Object.keys(interfaces || {}).map(function (name) {
          var details = interfaces[name];
          return Object.assign({ name: name }, details && typeof details === 'object' ? details : {});
        });
        state.dhcpInterfaces = list;
        var $select = state.$root.find('#q-dhcp-iface').empty().append($('<option>').val('').text('Select interface'));
        list.forEach(function (item) {
          var name = typeof item === 'string' ? item : (item.name || item.interface || item.iface || item.device || '');
          if (name) $select.append($('<option>').val(name).text(name + (item && item.ip ? ' — ' + item.ip : '')));
        });
        if (!list.length) $select.append($('<option>').val('').text('No DHCP interfaces found'));
        $select.dropdown('refresh');
        state.$root.find('#q-dhcp-diagnostic-result').text(JSON.stringify(response, null, 2));
      }).catch(function (err) {
        notifyError('Interface Discovery Failed', err);
      }).finally(function () {
        if (state.$root) $btn.removeClass('loading disabled');
      });
    });

    $container.on('click.qDhcpDns', '#q-dhcp-find-btn', function () {
      var $btn = $(this).addClass('loading disabled');
      Hive.services.dhcpDns.findActiveDhcp(state.$root.find('#q-dhcp-iface').val()).then(function (response) {
        if (!state.$root) return;
        state.$root.find('#q-dhcp-diagnostic-result').text(JSON.stringify(response, null, 2));
        Hive.ui.notify({ title: 'DHCP Diagnostic Complete', message: 'Active DHCP discovery result received.', type: 'info' });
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
        message: resetLeases ? 'Remove all current dynamic DHCP leases? This does not delete static reservations.' : 'Reset AdGuardHome DHCP configuration? Review the pool configuration after the reset.',
        confirmText: resetLeases ? 'Reset Leases' : 'Reset DHCP',
        danger: true,
        onConfirm: function () {
          $btn.addClass('loading disabled');
          var request = resetLeases ? Hive.services.dhcpDns.resetDhcpLeases() : Hive.services.dhcpDns.resetDhcp();
          request.then(function (response) {
            if (!state.$root) return;
            state.$root.find('#q-dhcp-diagnostic-result').text(JSON.stringify(response, null, 2));
            Hive.ui.notify({ title: resetLeases ? 'DHCP Leases Reset' : 'DHCP Configuration Reset', message: 'The requested reset completed.', type: 'success' });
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
        state.$root.find('#q-dns-upstream-test-result').text(JSON.stringify(response, null, 2)).prop('hidden', false);
      }).catch(function (err) {
        notifyError('Upstream Test Failed', err);
      }).finally(function () {
        if (state.$root) $btn.removeClass('loading disabled');
      });
    });

    $container.on('click.qDhcpDns', '#q-dns-encryption-validate, #q-dns-encryption-save', function () {
      var $btn = $(this);
      var validate = $btn.is('#q-dns-encryption-validate');
      var config = {
        enabled: state.$root.find('#q-dns-en-enabled').is(':checked'),
        server_name: $.trim(state.$root.find('#q-dns-en-server').val()),
        port_https: Number(state.$root.find('#q-dns-en-https-port').val()) || 0,
        port_dns_over_tls: Number(state.$root.find('#q-dns-en-dot-port').val()) || 0,
        port_dns_over_quic: Number(state.$root.find('#q-dns-en-doq-port').val()) || 0,
        port_dnscrypt: Number(state.$root.find('#q-dns-en-dnscrypt-port').val()) || 0,
        dnscrypt_config_file: $.trim(state.$root.find('#q-dns-en-dnscrypt-file').val()),
        certificate_path: $.trim(state.$root.find('#q-dns-en-cert-path').val()),
        private_key_path: $.trim(state.$root.find('#q-dns-en-key-path').val()),
        private_key_saved: Boolean(state.dns.encryption && state.dns.encryption.private_key_saved),
        force_https: state.$root.find('#q-dns-en-force').is(':checked'),
        serve_http3: state.$root.find('#q-dns-en-http3').is(':checked'),
        serve_plain_dns: state.$root.find('#q-dns-en-plain').is(':checked')
      };
      var certPem = String(state.$root.find('#q-dns-en-cert-chain').val() || '').trim();
      var privateKeyPem = String(state.$root.find('#q-dns-en-private-key').val() || '').trim();
      try {
        if (certPem) config.certificate_chain = window.btoa(certPem);
        if (privateKeyPem) config.private_key = window.btoa(privateKeyPem);
      } catch (encodeErr) {
        notifyError('Invalid PEM Text', encodeErr);
        $btn.removeClass('loading disabled');
        return;
      }
      $btn.addClass('loading disabled');
      var request = validate ? Hive.services.dhcpDns.validateEncryption(config) : Hive.services.dhcpDns.saveEncryption(config);
      request.then(function (response) {
        state.$root.find('#q-dns-encryption-result').text(JSON.stringify(response, null, 2)).prop('hidden', false);
        if (!validate) {
          var savedConfig = Object.assign({}, (response && response.config) || config);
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
        state.$root.find('#q-dns-rewrites-enabled-chk').checkbox(state.dns.rewritesEnabled ? 'set checked' : 'set unchecked');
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
          Hive.ui.notify({ title: 'Clear Failed', message: err.message, type: 'error' });
        })
        .then(function () {
          $btn.removeClass('loading disabled');
        });
    });

    $container.on('click.qDhcpDns', '.q-sc-edit-btn', function () { openScopeModal($(this).attr('data-id')); });
    $container.on('click.qDhcpDns', '#q-add-res-btn', function () { openResModal(null); });
    $container.on('click.qDhcpDns', '.q-res-edit-btn', function () { openResModal($(this).attr('data-id')); });
    $container.on('click.qDhcpDns', '#q-add-dns-btn', function () { openDnsOvModal(null); });
    $container.on('click.qDhcpDns', '.q-dns-edit-btn', function () { openDnsOvModal($(this).attr('data-id')); });

    $container.on('click.qDhcpDns', '.q-promote-lease-btn', function () {
      Hive.services.dhcpDns.promoteLease($(this).attr('data-id')).then(function (res) {
        if (res.ok) Hive.ui.notify({ title: 'Static Lease Staged', message: res.hostname + ' (' + res.ip + ') pinned.', type: 'success' });
        else Hive.ui.notify({ title: 'Notice', message: res.reason, type: 'warning' });
      }).catch(function (err) { notifyError('Lease Promotion Failed', err); });
    });

    $container.on('click.qDhcpDns', '.q-res-del-btn', function () {
      Hive.services.dhcpDns.deleteReservation($(this).attr('data-id')).then(function () {
        Hive.ui.notify({ title: 'Static Lease Removed', message: 'Queued for deletion.', type: 'warning' });
      }).catch(function (err) { notifyError('Static Lease Removal Failed', err); });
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
          Hive.ui.notify({ title: 'Wake-on-LAN Failed', message: err.message || 'Could not transmit Magic Packet.', type: 'error' });
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });

    $container.on('click.qDhcpDns', '.q-dns-del-btn', function () {
      Hive.services.dhcpDns.deleteDnsOverride($(this).attr('data-id')).then(function () {
        Hive.ui.notify({ title: 'DNS Rewrite Removed', message: 'Queued for deletion.', type: 'warning' });
      }).catch(function (err) { notifyError('DNS Rewrite Removal Failed', err); });
    });

    $container.on('submit.qDhcpDns', '#q-dns-settings-form', function (e) {
      e.preventDefault();
      var v = Hive.validators;
      var lines = String($('#q-dns-upstreams').val() || '')
        .split('\n')
        .map(function (s) { return $.trim(s); })
        .filter(Boolean);
      if (!lines.length || !lines.every(validUpstreamResolver)) {
        Hive.ui.notify({ title: 'Invalid Upstream', message: 'Provide valid IPv4/IPv6 or tls:///https:// upstream resolvers.', type: 'error' });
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
      if (blockingMode === 'custom_ip' && ((!blockingIpv4 && !blockingIpv6) || (blockingIpv4 && !v.isIPv4(blockingIpv4)) || (blockingIpv6 && !v.isIPv6(blockingIpv6)))) {
        Hive.ui.notify({ title: 'Invalid Custom Block Address', message: 'Custom IP mode needs at least one valid IPv4 or IPv6 address.', type: 'error' });
        return;
      }
      var cacheRaw = $.trim($('#q-dns-cache').val());
      var cacheSize = cacheRaw === '' ? 4194304 : Math.max(0, Math.min(67108864, Math.round(Number(cacheRaw) || 0)));
      var cacheEnabled = $('#q-dns-cache-enabled').is(':checked');
      var cacheTtlMin = Math.max(0, Math.round(Number($('#q-dns-cache-ttl-min').val()) || 0));
      var cacheTtlMax = Math.max(0, Math.round(Number($('#q-dns-cache-ttl-max').val()) || 0));
      var blockedResponseTtl = Math.max(0, Math.round(Number($('#q-dns-blocked-ttl').val()) || 0));
      var upstreamTimeout = Math.round(Number($('#q-dns-upstream-timeout').val()) || 10);
      var ratelimit = Math.max(0, Math.min(10000, Math.round(Number($('#q-dns-ratelimit').val()) || 0)));
      var ratelimitSubnetLenIpv4 = Number($('#q-dns-ratelimit-v4-prefix').val());
      var ratelimitSubnetLenIpv6 = Number($('#q-dns-ratelimit-v6-prefix').val());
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
          Hive.ui.notify({ title: 'DNS Settings Staged', message: 'Upstream, fallback/bootstrap, blocking, cache & rate-limit settings queued.', type: 'success' });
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

/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2027 Y.A.C. (yalcer)
   Project: NetBeeRF (https://github.com/yalcer/NetBee)

   Hive — Security Module: WireGuard VPN (#/security/vpn)
   NetBeeRF WireGuard (wg0) Server Configuration, Live Keygen & Peer Profiles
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

  var sessionPeerConfigs = {};
  window.addEventListener('hive:unauthorized', function () {
    sessionPeerConfigs = {};
  });

  var state = {
    $root: null,
    mountToken: 0,
    vpn: null,
    clients: [],
    maxClients: 6,
    editingClientIface: null, // null = editor closed, '' = adding new tunnel, 'wgN' = editing wgN
    lanDevices: [],
    editingPeerId: null,
    exportPeerName: 'peer',
    exportBaseConfig: '',
    exportActiveConfig: '',
    exportIsOneTime: false,
    exportQrSvg: '',
    stateListener: null
  };

  function ensureQrCode() {
    if (Hive.qrcode && typeof Hive.qrcode.toSvg === 'function') {
      return Promise.resolve(Hive.qrcode);
    }
    if (Hive.lazy && typeof Hive.lazy.loadScript === 'function') {
      return Hive.lazy.loadScript('assets/js/core/qrcode.js').then(function () {
        return Hive.qrcode || null;
      }).catch(function () {
        return null;
      });
    }
    return Promise.resolve(null);
  }

  function formatEndpointValue(rawHost, defaultPort) {
    var host = String(rawHost || '').trim();
    if (!host) return '';
    if (/^\[[^\]]+\]:\d+$/.test(host)) return host;
    var colonCount = (host.match(/:/g) || []).length;
    if (colonCount === 1 && /:\d+$/.test(host)) return host;
    if (colonCount > 1) return '[' + host + ']:' + defaultPort;
    return host + ':' + defaultPort;
  }

  function applyConfigOverrides(baseConfig, privKeyOverride, endpointOverride, pskOverride) {
    var text = String(baseConfig || '');
    var port = (state.vpn && state.vpn.wireguard && state.vpn.wireguard.listenPort) || 51820;
    var cleanPriv = String(privKeyOverride || '').trim();
    if (cleanPriv) {
      text = text.replace(/^PrivateKey\s*=\s*.*$/m, 'PrivateKey = ' + cleanPriv);
    }
    var cleanPsk = String(pskOverride || '').trim();
    if (cleanPsk) {
      text = text.replace(/^PresharedKey\s*=\s*.*$/m, 'PresharedKey = ' + cleanPsk);
    }
    var cleanEp = formatEndpointValue(endpointOverride, port);
    if (cleanEp) {
      text = text.replace(/^Endpoint\s*=\s*.*$/m, 'Endpoint = ' + cleanEp);
    }
    return text;
  }

  function refreshExportModalPreview() {
    var privInput = $.trim($('#q-wg-exp-privkey').val());
    var pskInput = $.trim($('#q-wg-exp-psk').val());
    var epInput = $.trim($('#q-wg-exp-endpoint').val());
    var validPriv = !privInput || (Hive.validators && Hive.validators.isWireGuardKey(privInput));
    var validPsk = !pskInput || (Hive.validators && Hive.validators.isWireGuardKey(pskInput));
    var effective = applyConfigOverrides(
      state.exportBaseConfig,
      validPriv ? privInput : '',
      epInput,
      validPsk ? pskInput : ''
    );
    state.exportActiveConfig = effective;
    $('#q-wg-exp-code').text(effective);

    var baseMissingEndpoint = state.exportBaseConfig.indexOf('<YOUR_PUBLIC_IP_OR_DDNS>') !== -1;
    var baseMissingPsk = state.exportBaseConfig.indexOf('<CONFIGURED_AT_CREATION>') !== -1;
    var missingPriv = effective.indexOf('<CLIENT_PRIVATE_KEY>') !== -1;
    var missingPsk = effective.indexOf('<CONFIGURED_AT_CREATION>') !== -1;
    var missingSrvKey = effective.indexOf('<ENABLE_SERVER_FIRST>') !== -1;
    var missingEndpoint = effective.indexOf('<YOUR_PUBLIC_IP_OR_DDNS>') !== -1;

    $('#q-wg-exp-ep-warn').prop('hidden', !baseMissingEndpoint);
    $('#q-wg-exp-priv-wrap').prop('hidden', state.exportIsOneTime);
    $('#q-wg-exp-priv-wrap').toggleClass('error', Boolean(privInput && !validPriv));
    $('#q-wg-exp-psk-wrap').prop('hidden', state.exportIsOneTime || !baseMissingPsk);
    $('#q-wg-exp-psk-wrap').toggleClass('error', Boolean(pskInput && !validPsk));

    var $qrBox = $('#q-wg-qr-box');
    var $qrEmpty = $('#q-wg-qr-empty');
    var $qrCaption = $('#q-wg-qr-caption');
    var $dlSvgBtn = $('#q-wg-exp-download-qr');

    if (missingPriv || missingPsk || missingSrvKey) {
      state.exportQrSvg = '';
      $qrBox.empty().prop('hidden', true);
      $qrEmpty.prop('hidden', false);
      $qrCaption.text(
        missingSrvKey
          ? tr('vpn.qr_enable_server_first', 'Enable & Apply the WireGuard server first to generate its server key.')
          : (privInput && !validPriv)
            ? tr('vpn.qr_invalid_privkey', 'Enter a valid 44-character Base64 WireGuard PrivateKey to render the QR code.')
            : (pskInput && !validPsk)
              ? tr('vpn.qr_invalid_psk', 'Enter a valid 44-character Base64 PresharedKey to render the QR code.')
              : missingPsk
                ? tr('vpn.qr_needs_psk', 'This peer uses a PresharedKey. Paste both the client PrivateKey and saved PresharedKey (or create a new peer) to generate a valid scannable QR code.')
                : tr('vpn.qr_needs_privkey', 'Client private keys are never stored on disk. Paste the client PrivateKey or create a new peer to generate a scannable QR code.')
      );
      $dlSvgBtn.addClass('disabled').prop('disabled', true);
      return;
    }

    ensureQrCode().then(function (qr) {
      if (!qr || typeof qr.toSvg !== 'function') {
        state.exportQrSvg = '';
        $qrBox.empty().prop('hidden', true);
        $qrEmpty.prop('hidden', false);
        $qrCaption.text(tr('vpn.qr_load_failed', 'QR generator failed to load.'));
        $dlSvgBtn.addClass('disabled').prop('disabled', true);
        return;
      }
      try {
        var svg = qr.toSvg(effective, {
          ecLevel: 'L',
          border: 4,
          ariaLabel: tr('vpn.qr_aria_label', { peer: state.exportPeerName }, 'WireGuard QR code for {peer}')
        });
        if (missingEndpoint) {
          state.exportQrSvg = '';
          $qrBox.empty().prop('hidden', true);
          $qrEmpty.prop('hidden', false);
          $qrCaption.text(tr('vpn.qr_missing_endpoint', 'Enter your Public IP / DDNS on the right before scanning so your phone can reach the router.'));
          $dlSvgBtn.addClass('disabled').prop('disabled', true);
          return;
        }
        state.exportQrSvg = svg;
        $qrEmpty.prop('hidden', true);
        $qrBox.html(svg).prop('hidden', false);
        $qrCaption.text(tr('vpn.qr_scan_instructions', 'Open the WireGuard mobile app (iOS / Android) → + → Create from QR code.'));
        $dlSvgBtn.removeClass('disabled').prop('disabled', false);
      } catch (err) {
        state.exportQrSvg = '';
        $qrBox.empty().prop('hidden', true);
        $qrEmpty.prop('hidden', false);
        $qrCaption.text((err && err.message) || tr('vpn.qr_encode_failed', 'Could not encode QR code.'));
        $dlSvgBtn.addClass('disabled').prop('disabled', true);
      }
    });
  }

  function cleanupDetachedModals() {
    $('#q-wg-srv-modal, #q-wg-peer-modal, #q-wg-export-modal, #q-wgc-modal').modal('hide').remove();
  }

  function renderModalsHtml() {
    var esc = Hive.format.escapeHtml;
    return (
      // WireGuard Server Settings Modal
      '<div class="ui small modal" id="q-wg-srv-modal" role="dialog" aria-labelledby="q-wg-srv-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-wg-srv-title"><i data-lucide="settings" class="q-icon q-text-accent"></i><span>' + esc(tr('vpn.srv_modal_title', 'WireGuard Server Configuration (wg0)')) + '</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="' + esc(tr('common.close', 'Close')) + '"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <form class="ui form" id="q-wg-srv-form" novalidate>' +
      '      <div class="two fields">' +
      '        <div class="field required" id="q-wgs-sub-field">' +
      '          <label for="q-wgs-subnet">' + esc(tr('vpn.srv_tunnel_cidr', 'Tunnel Interface CIDR')) + '</label>' +
      '          <input id="q-wgs-subnet" type="text" class="q-mono" placeholder="10.66.66.1/24">' +
      '          <span class="q-field-error" id="q-wgs-sub-err" hidden>' + esc(tr('vpn.srv_subnet_err', 'Enter a subnet CIDR (e.g. 10.66.66.1/24, not /32).')) + '</span>' +
      '        </div>' +
      '        <div class="field required" id="q-wgs-port-field">' +
      '          <label for="q-wgs-port">' + esc(tr('vpn.srv_udp_port', 'UDP Listen Port')) + '</label>' +
      '          <input id="q-wgs-port" type="number" class="q-mono" min="1" max="65535" placeholder="51820">' +
      '          <span class="q-field-error" id="q-wgs-port-err" hidden>' + esc(tr('vpn.srv_port_err', 'Enter a valid port 1–65535.')) + '</span>' +
      '        </div>' +
      '      </div>' +
      '      <div class="two fields" style="margin-bottom:6px;">' +
      '        <div class="field" id="q-wgs-ep-field">' +
      '          <label for="q-wgs-endpoint">' + esc(tr('vpn.srv_public_endpoint', 'Public Endpoint Host / IP (For Client Profiles)')) + '</label>' +
      '          <input id="q-wgs-endpoint" type="text" class="q-mono" placeholder="' + esc(tr('vpn.srv_endpoint_placeholder', 'vpn.example.com or 203.0.113.10')) + '">' +
      '          <span class="q-field-error" id="q-wgs-ep-err" hidden>' + esc(tr('vpn.srv_endpoint_err', 'Enter a valid hostname or public IP.')) + '</span>' +
      '        </div>' +
      '        <div class="field" id="q-wgs-dns-field">' +
      '          <label for="q-wgs-dns">' + esc(tr('vpn.srv_client_dns', 'Client DNS Server(s)')) + '</label>' +
      '          <input id="q-wgs-dns" type="text" class="q-mono" placeholder="192.168.10.1">' +
      '          <span class="q-field-error" id="q-wgs-dns-err" hidden>' + esc(tr('vpn.srv_dns_err', 'Enter valid IPv4/IPv6 DNS server address(es).')) + '</span>' +
      '        </div>' +
      '      </div>' +
      '      <div class="q-field-hint" style="margin-top:0;margin-bottom:var(--q-space-4);">' + esc(tr('vpn.srv_ddns_hint', 'Using a dynamic home IP?')) + ' <a href="#/system/settings?tab=ddns" class="q-wg-ddns-link" style="text-decoration:underline;white-space:nowrap;">' + esc(tr('vpn.srv_ddns_link', 'Configure Dynamic DNS (DDNS) →')) + '</a></div>' +
      '      <div class="two fields" style="margin-bottom:0;">' +
      '        <div class="field"><div class="ui toggle checkbox" id="q-wgs-enabled-chk"><input type="checkbox" id="q-wgs-enabled"><label for="q-wgs-enabled">' + esc(tr('vpn.srv_enable_wg0', 'Enable WireGuard Interface (wg0)')) + '</label></div></div>' +
      '        <div class="field"><div class="ui toggle checkbox" id="q-wgs-fw-chk"><input type="checkbox" id="q-wgs-fw"><label for="q-wgs-fw">' + esc(tr('vpn.srv_open_wan_fw', 'Open UDP port on WAN Firewall')) + '</label></div></div>' +
      '      </div>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions">' +
      '    <button type="button" class="ui secondary cancel button">' + esc(tr('common.cancel', 'Cancel')) + '</button>' +
      '    <button type="button" class="ui primary button" id="q-wgs-save-btn">' + esc(tr('vpn.srv_save_btn', 'Save Server Settings')) + '</button>' +
      '  </div>' +
      '</div>' +

      // Add / Edit WireGuard Peer Modal
      '<div class="ui small modal" id="q-wg-peer-modal" role="dialog" aria-labelledby="q-wg-peer-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-wg-peer-title"><i data-lucide="lock-keyhole" class="q-icon q-text-accent"></i><span id="q-wg-peer-heading">' + esc(tr('vpn.add_peer', 'Add WireGuard Peer')) + '</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="' + esc(tr('common.close', 'Close')) + '"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <form class="ui form" id="q-wg-peer-form" novalidate>' +
      '      <div class="two fields">' +
      '        <div class="field required" id="q-wg-name-field">' +
      '          <label for="q-wg-name">' + esc(tr('vpn.peer_name', 'Peer Name')) + '</label>' +
      '          <input id="q-wg-name" type="text" class="q-mono" placeholder="phone-admin">' +
      '          <span class="q-field-error" id="q-wg-name-err" hidden>' + esc(tr('vpn.peer_name_err', 'Enter a valid peer name (letters, digits, hyphens).')) + '</span>' +
      '        </div>' +
      '        <div class="field required" id="q-wg-ips-field">' +
      '          <label for="q-wg-ips">' + esc(tr('vpn.peer_allowed_ips', 'Tunnel Allowed IP / CIDR')) + '</label>' +
      '          <input id="q-wg-ips" type="text" class="q-mono" value="10.66.66.2/32">' +
      '          <span class="q-field-error" id="q-wg-ips-err" hidden>' + esc(tr('vpn.peer_ips_err', 'Enter a valid client tunnel IP/CIDR inside the wg0 subnet.')) + '</span>' +
      '        </div>' +
      '      </div>' +
      '      <div class="field" id="q-wg-pub-field">' +
      '        <label for="q-wg-pub">' + esc(tr('vpn.peer_pubkey', 'Client Public Key')) + ' <span class="q-text-muted">' + esc(tr('vpn.peer_pubkey_hint', '(Leave blank for 1-click QR code & keygen)')) + '</span></label>' +
      '        <input id="q-wg-pub" type="text" class="q-mono" placeholder="' + esc(tr('vpn.peer_pubkey_placeholder', 'Auto-generate Curve25519 keypair, mobile QR code & .conf')) + '">' +
      '        <span class="q-field-error" id="q-wg-pub-err" hidden>' + esc(tr('vpn.peer_pubkey_err', 'Enter a valid 44-char Base64 WireGuard public key, or leave blank.')) + '</span>' +
      '      </div>' +
      '      <div class="two fields" style="margin-bottom:0;">' +
      '        <div class="field" id="q-wg-psk-wrap"><div class="ui toggle checkbox" id="q-wg-psk-chk"><input type="checkbox" id="q-wg-psk" checked><label for="q-wg-psk">' + esc(tr('vpn.peer_gen_psk', 'Generate PresharedKey (Post-Quantum PSK)')) + '</label></div></div>' +
      '        <div class="field" id="q-wg-enabled-wrap"><div class="ui toggle checkbox" id="q-wg-enabled-chk"><input type="checkbox" id="q-wg-enabled" checked><label for="q-wg-enabled">' + esc(tr('vpn.peer_enabled', 'Peer enabled')) + '</label></div></div>' +
      '      </div>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions">' +
      '    <button type="button" class="ui secondary cancel button">' + esc(tr('common.cancel', 'Cancel')) + '</button>' +
      '    <button type="button" class="ui primary button" id="q-wg-save-btn">' + esc(tr('vpn.create_peer', 'Create Peer')) + '</button>' +
      '  </div>' +
      '</div>' +

      // Export WireGuard QR Code & .conf Modal
      '<div class="ui modal" id="q-wg-export-modal" role="dialog" aria-labelledby="q-wg-exp-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-wg-exp-title"><i data-lucide="qr-code" class="q-icon q-text-accent"></i><span>' + esc(tr('vpn.export_title_prefix', 'Mobile QR & Client Profile:')) + ' <span class="q-mono" id="q-wg-exp-name"></span>.conf</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="' + esc(tr('common.close', 'Close')) + '"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <p id="q-wg-exp-notice" class="q-text-secondary" style="margin-bottom:var(--q-space-4);"></p>' +
      '    <div class="q-wg-enroll-grid">' +
      '      <div class="q-wg-qr-col">' +
      '        <div class="q-wg-qr-frame" id="q-wg-qr-box" hidden></div>' +
      '        <div class="q-wg-qr-empty" id="q-wg-qr-empty" hidden>' +
      '          <i data-lucide="qr-code" class="q-icon q-icon-lg q-text-muted"></i>' +
      '          <div class="q-wg-qr-empty-title">' + esc(tr('vpn.qr_unavailable', 'QR Code Unavailable')) + '</div>' +
      '          <div class="q-text-muted" style="font-size:12px;">' + esc(tr('vpn.qr_requires_privkey', 'Requires client PrivateKey')) + '</div>' +
      '          <button type="button" class="ui mini primary button" id="q-wg-exp-new-peer" style="margin-top:8px;"><i data-lucide="plus" class="q-icon q-icon-sm"></i><span>' + esc(tr('vpn.new_mobile_peer', 'New Mobile Peer')) + '</span></button>' +
      '        </div>' +
      '        <p class="q-wg-qr-caption" id="q-wg-qr-caption"></p>' +
      '      </div>' +
      '      <div class="q-wg-conf-col">' +
      '        <div class="ui form" style="margin-bottom:var(--q-space-3);">' +
      '          <div class="field" id="q-wg-exp-ep-warn" hidden>' +
      '            <label for="q-wg-exp-endpoint" class="q-text-warning">' + esc(tr('vpn.exp_endpoint_label', 'Public Endpoint Host / IP (Updates QR Live)')) + '</label>' +
      '            <input id="q-wg-exp-endpoint" type="text" class="q-mono" placeholder="' + esc(tr('vpn.srv_endpoint_placeholder', 'vpn.example.com or 203.0.113.10')) + '">' +
      '            <div class="q-field-hint">' + esc(tr('vpn.exp_endpoint_hint', 'Public Endpoint is not set in Server Settings. Enter your router IP/DDNS here to update the QR code immediately.')) + '</div>' +
      '          </div>' +
      '          <div class="field" id="q-wg-exp-priv-wrap" hidden>' +
      '            <label for="q-wg-exp-privkey">' + esc(tr('vpn.exp_privkey_label', 'Paste Client PrivateKey (Local Browser Only)')) + '</label>' +
      '            <input id="q-wg-exp-privkey" type="password" class="q-mono" autocomplete="off" placeholder="' + esc(tr('vpn.exp_privkey_placeholder', 'Optional: paste 44-char key to render live QR')) + '">' +
      '            <div class="q-field-hint">' + esc(tr('vpn.exp_privkey_hint', 'Processed solely in your browser to generate a scannable QR code; never sent to the router.')) + '</div>' +
      '          </div>' +
      '          <div class="field" id="q-wg-exp-psk-wrap" hidden>' +
      '            <label for="q-wg-exp-psk">' + esc(tr('vpn.exp_psk_label', 'Paste Peer PresharedKey (Local Browser Only)')) + '</label>' +
      '            <input id="q-wg-exp-psk" type="password" class="q-mono" autocomplete="off" placeholder="' + esc(tr('vpn.exp_psk_placeholder', 'Paste saved 44-char PSK to render valid QR')) + '">' +
      '            <div class="q-field-hint">' + esc(tr('vpn.exp_psk_hint', 'Required for PSK-protected peers so the mobile QR code contains a valid PresharedKey instead of a placeholder.')) + '</div>' +
      '          </div>' +
      '        </div>' +
      '        <pre class="q-code-block" id="q-wg-exp-code" style="margin:0;"></pre>' +
      '      </div>' +
      '    </div>' +
      '  </div>' +
      '  <div class="actions">' +
      '    <button type="button" class="ui basic cancel button">' + esc(tr('common.close', 'Close')) + '</button>' +
      '    <button type="button" class="ui secondary button" id="q-wg-exp-copy"><i data-lucide="copy" class="q-icon q-icon-sm"></i><span>' + esc(tr('vpn.copy_conf', 'Copy .conf')) + '</span></button>' +
      '    <button type="button" class="ui secondary button" id="q-wg-exp-download-qr"><i data-lucide="qr-code" class="q-icon q-icon-sm"></i><span>' + esc(tr('vpn.download_qr', 'Download QR (.svg)')) + '</span></button>' +
      '    <button type="button" class="ui primary button" id="q-wg-exp-download"><i data-lucide="download" class="q-icon q-icon-sm"></i><span>' + esc(tr('vpn.download_conf', 'Download .conf')) + '</span></button>' +
      '  </div>' +
      '</div>' +

      // Add / Edit Outbound WireGuard VPN Client Tunnel Modal (wg1..wg6)
      '<div class="ui large modal" id="q-wgc-modal" role="dialog" aria-labelledby="q-wgc-modal-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-wgc-modal-title"><i data-lucide="globe-lock" class="q-icon q-text-accent"></i><span id="q-wgc-editor-title">' + esc(tr('vpn.editor_new_title', 'Add Outbound VPN Tunnel')) + '</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="' + esc(tr('common.close', 'Close')) + '"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="scrolling content">' +
      '    <div class="q-wgc-modal-toolbar">' +
      '      <p class="q-text-muted" style="margin:0;font-size:12.5px;flex:1 1 240px;">' + esc(tr('vpn.client_import_sub', 'Upload or paste a standard WireGuard configuration file from Mullvad, ProtonVPN, Surfshark, IVPN, or a remote router.')) + '</p>' +
      '      <div class="q-wgc-modal-toolbar-btns">' +
      '        <input type="file" id="q-wgc-file-input" accept=".conf,.txt" hidden>' +
      '        <button type="button" class="ui small secondary button" id="q-wgc-upload-btn"><i data-lucide="file-up" class="q-icon q-icon-sm"></i><span>' + esc(tr('vpn.upload_conf', 'Upload .conf File')) + '</span></button>' +
      '        <button type="button" class="ui small basic button" id="q-wgc-paste-toggle-btn"><i data-lucide="clipboard-paste" class="q-icon q-icon-sm"></i><span>' + esc(tr('vpn.paste_conf', 'Paste .conf Text')) + '</span></button>' +
      '      </div>' +
      '    </div>' +
      '    <div class="q-collapse q-collapse-mb-lg" id="q-wgc-paste-wrap" aria-hidden="true" inert><div class="q-collapse-inner"><div class="q-setup-subpanel ui form" style="margin-bottom:0;">' +
      '      <div class="field" style="margin-bottom:8px;">' +
      '        <label for="q-wgc-paste-text">' + esc(tr('vpn.paste_conf_label', 'Paste WireGuard .conf Contents')) + '</label>' +
      '        <textarea id="q-wgc-paste-text" rows="5" class="q-mono" placeholder="[Interface]&#10;PrivateKey = ...&#10;Address = 10.64.12.34/32&#10;&#10;[Peer]&#10;PublicKey = ...&#10;Endpoint = ...:51820"></textarea>' +
      '      </div>' +
      '      <div style="display:flex;justify-content:flex-end;gap:8px;">' +
      '        <button type="button" class="ui mini basic button" id="q-wgc-paste-cancel-btn">' + esc(tr('common.cancel', 'Cancel')) + '</button>' +
      '        <button type="button" class="ui mini primary button" id="q-wgc-paste-parse-btn"><i data-lucide="check" class="q-icon q-icon-xs"></i><span>' + esc(tr('vpn.parse_fill', 'Parse & Fill Form')) + '</span></button>' +
      '      </div>' +
      '    </div></div></div>' +
      '    <form class="ui form" id="q-wgc-form" novalidate>' +
      '      <div class="three fields">' +
      '        <div class="field"><label for="q-wgc-name">' + esc(tr('vpn.client_label', 'Profile Label')) + '</label><input id="q-wgc-name" type="text" placeholder="Mullvad DE-Frankfurt"></div>' +
      '        <div class="field"><label for="q-wgc-endpoint">' + esc(tr('vpn.client_endpoint', 'VPN Server Endpoint (host:port)')) + '</label><input id="q-wgc-endpoint" type="text" class="q-mono" placeholder="198.51.100.10:51820"></div>' +
      '        <div class="field"><label for="q-wgc-address">' + esc(tr('vpn.client_address', 'Client Tunnel IP / CIDR')) + '</label><input id="q-wgc-address" type="text" class="q-mono" placeholder="10.64.12.34/32"></div>' +
      '      </div>' +
      '      <div class="two fields">' +
      '        <div class="field"><label for="q-wgc-privkey">' + esc(tr('vpn.client_privkey', 'Client Private Key')) + '</label><input id="q-wgc-privkey" type="password" class="q-mono" autocomplete="new-password" placeholder="' + esc(tr('vpn.client_privkey_ph', '44-character Base64 PrivateKey')) + '"></div>' +
      '        <div class="field"><label for="q-wgc-pubkey">' + esc(tr('vpn.client_pubkey', 'VPN Server Public Key')) + '</label><input id="q-wgc-pubkey" type="text" class="q-mono" placeholder="' + esc(tr('vpn.client_pubkey_ph', '44-character Base64 PublicKey')) + '"></div>' +
      '      </div>' +
      '      <div class="three fields">' +
      '        <div class="field"><label for="q-wgc-psk">' + esc(tr('vpn.client_psk', 'Preshared Key (Optional)')) + '</label><input id="q-wgc-psk" type="password" class="q-mono" autocomplete="new-password" placeholder="' + esc(tr('vpn.client_psk_short_ph', 'Optional 44-char PSK')) + '"></div>' +
      '        <div class="field"><label for="q-wgc-mtu">' + esc(tr('vpn.client_mtu', 'Tunnel MTU (1280–1500)')) + '</label><input id="q-wgc-mtu" type="number" class="q-mono" min="1280" max="1500" value="1420"></div>' +
      '        <div class="field"><label for="q-wgc-keepalive">' + esc(tr('vpn.client_keepalive', 'Persistent Keepalive (sec)')) + '</label><input id="q-wgc-keepalive" type="number" class="q-mono" min="0" max="600" value="25"></div>' +
      '      </div>' +
      '      <div class="field">' +
      '        <label for="q-wgc-dns">' + esc(tr('vpn.client_dns', 'VPN Tunnel DNS Server (Optional — Anti-DNS Leak)')) + '</label>' +
      '        <input id="q-wgc-dns" type="text" class="q-mono" placeholder="' + esc(tr('vpn.client_dns_ph', 'e.g. 10.64.0.1 (Mullvad) or leave blank to use local NetBee DNS DoH')) + '">' +
      '        <div class="q-field-hint">' + esc(tr('vpn.client_dns_hint', 'When set, DNS queries (:53) from devices assigned to this tunnel are forced through it (zero ISP DNS leak; bypasses local AdBlock for routed devices). Leave blank to keep NetBee DNS encrypted DoH filtering.')) + '</div>' +
      '      </div>' +
      '      <div class="q-setup-subpanel" style="margin-top:4px;margin-bottom:0;">' +
      '        <div style="font-weight:600;color:var(--q-text);margin-bottom:10px;display:flex;align-items:center;gap:8px;"><i data-lucide="git-fork" class="q-icon q-icon-sm q-text-accent"></i><span>' + esc(tr('vpn.split_ks_title', 'Split Tunneling & Kill Switch Policy')) + '</span></div>' +
      '        <div class="two fields" style="margin-bottom:0;">' +
      '          <div class="field">' +
      '            <label>' + esc(tr('vpn.routing_scope', 'Traffic Routing Scope')) + '</label>' +
      '            <div class="ui fluid selection dropdown" id="q-wgc-route-mode-dd" data-q-manual-init>' +
      '              <input type="hidden" id="q-wgc-route-mode" value="all_lan"><i class="dropdown icon"></i><div class="text">' + esc(tr('vpn.scope_all_lan', 'All Home Devices (Entire LAN through VPN)')) + '</div>' +
      '              <div class="menu">' +
      '                <div class="item" data-value="all_lan">' + esc(tr('vpn.scope_all_lan', 'All Home Devices (Entire LAN through VPN)')) + '</div>' +
      '                <div class="item" data-value="selected_devices">' + esc(tr('vpn.scope_selected', 'Selected Devices Only (Split Tunneling)')) + '</div>' +
      '              </div>' +
      '            </div>' +
      '          </div>' +
      '          <div class="field" style="display:flex;align-items:flex-end;padding-bottom:6px;">' +
      '            <div class="ui toggle checkbox" id="q-wgc-killswitch-chk"><input type="checkbox" id="q-wgc-killswitch"><label for="q-wgc-killswitch"><strong>' + esc(tr('vpn.kill_switch', 'Kill Switch')) + '</strong> — ' + esc(tr('vpn.kill_switch_desc', 'Block WAN egress if VPN drops')) + '</label></div>' +
      '          </div>' +
      '        </div>' +
      '        <div class="q-collapse q-collapse-mt-md" id="q-wgc-devices-wrap" aria-hidden="true" inert>' +
      '          <div class="q-collapse-inner">' +
      '            <div class="field" style="margin-bottom:10px;">' +
      '              <label>' + esc(tr('vpn.quick_select_devices', 'Quick Select Connected LAN Devices')) + '</label>' +
      '              <div class="q-wgc-device-chips" id="q-wgc-device-chips"></div>' +
      '            </div>' +
      '            <div class="field" style="margin-bottom:0;">' +
      '              <label for="q-wgc-routed-ips">' + esc(tr('vpn.routed_ips_label', 'VPN-Routed Device IPv4s / CIDRs (Comma-Separated)')) + '</label>' +
      '              <input id="q-wgc-routed-ips" type="text" class="q-mono" placeholder="192.168.10.120, 192.168.10.135">' +
      '              <div class="q-field-hint">' + esc(tr('vpn.routed_ips_hint', 'Only these LAN devices will exit through this tunnel; unassigned devices use direct ISP WAN (or an All-LAN tunnel if enabled).')) + '</div>' +
      '            </div>' +
      '          </div>' +
      '        </div>' +
      '      </div>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions q-wgc-modal-actions">' +
      '    <div class="ui toggle checkbox" id="q-wgc-enabled-chk"><input type="checkbox" id="q-wgc-enabled"><label for="q-wgc-enabled"><strong>' + esc(tr('vpn.enable_tunnel_label', 'Enable This Outbound Tunnel')) + '</strong></label></div>' +
      '    <div class="q-wgc-modal-actions-right">' +
      '      <button type="button" class="ui secondary cancel button" id="q-wgc-cancel-btn">' + esc(tr('common.cancel', 'Cancel')) + '</button>' +
      '      <button type="button" class="ui primary button" id="q-wgc-save-btn"><i data-lucide="check" class="q-icon q-icon-sm"></i><span>' + esc(tr('vpn.save_apply_client', 'Save & Apply VPN Client')) + '</span></button>' +
      '    </div>' +
      '  </div>' +
      '</div>'
    );
  }

  function renderContent() {
    if (!state.$root || !state.vpn) return;
    var wg = state.vpn.wireguard;
    var fwCfg = state.vpn.firewallConfig || {};
    var fmt = Hive.format;
    var esc = fmt.escapeHtml;

    var peers = wg.peers || [];
    var connectedCount = peers.filter(function (p) { return p.enabled && p.status === 'connected'; }).length;

    $('#q-wg-top-enabled-chk').checkbox(wg.enabled ? 'set checked' : 'set unchecked');
    state.$root.find('#q-add-wg-btn').prop('hidden', peers.length === 0);

    var statusPill = wg.active
      ? '<span class="ui label q-status-success q-mono">' + esc(tr('common.active', 'Active')) + '</span>'
      : wg.enabled
      ? '<span class="ui label q-status-warning q-mono">' + esc(tr('vpn.status_staged', 'Staged / Starting')) + '</span>'
      : '<span class="ui label q-badge-square q-mono">' + esc(tr('common.disabled', 'Disabled')) + '</span>';

    var effectiveFwPort = fwCfg.wireguardPort || wg.listenPort || 51820;
    var fwNote = fwCfg.exposeWireguard
      ? '<span class="q-text-success">' + esc(tr('vpn.wan_udp_open', { port: effectiveFwPort }, 'WAN UDP/{port} Open')) + '</span>'
      : '<span class="q-text-warning">' + esc(tr('vpn.wan_port_closed', 'WAN Port Closed')) + '</span>';
    var pubKeyDisplay = wg.publicKey || tr('vpn.pubkey_auto_generated', 'Generated automatically when WireGuard is enabled');

    state.$root.find('#q-wg-hero').html(
      '<div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('vpn.kpi_tunnel_interface', 'Tunnel Interface')) + '</span>' + statusPill + '</div><div class="q-kpi-value">' + esc(wg.iface || 'wg0') + '</div><div class="q-kpi-sub"><span class="q-mono">' + esc(wg.tunnelSubnet) + '</span><span>UDP/' + wg.listenPort + '</span></div></div>' +
      '<div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('vpn.kpi_connected_peers', 'Connected Peers')) + '</span><span class="q-kpi-icon"><i data-lucide="lock-keyhole" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-wg-active-count">' + connectedCount + '/' + peers.length + '</div><div class="q-kpi-sub"><span>' + esc(tr('vpn.recent_handshakes', 'Recent handshakes (<3m)')) + '</span>' + fwNote + '</div></div>' +
      '<div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('vpn.kpi_public_endpoint', 'Public Endpoint')) + '</span></div><div class="q-kpi-value" style="font-size:15px;">' + esc(wg.endpointHost || tr('vpn.not_set_edit_server', 'Not set (edit server)')) + '</div><div class="q-kpi-sub"><span>' + esc(tr('vpn.client_dns_label', 'Client DNS:')) + ' <span class="q-mono">' + esc(wg.dns) + '</span></span></div></div>' +
      '<div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('vpn.kpi_server_pubkey', 'Server Public Key')) + '</span>' + (wg.publicKey ? '<button type="button" class="ui mini icon button q-btn-ghost" data-q-copy="' + esc(wg.publicKey) + '" data-q-copy-label="' + esc(tr('vpn.server_pubkey_copy_label', 'Server public key')) + '" title="' + esc(tr('vpn.copy_pubkey', 'Copy public key')) + '"><i data-lucide="copy" class="q-icon q-icon-sm"></i></button>' : '') + '</div><div class="q-mono" style="font-size:12px;word-break:break-all;color:var(--q-text-secondary);">' + esc(pubKeyDisplay) + '</div></div>'
    );

    if (!peers.length) {
      var $wgBody = state.$root.find('#q-wg-peers-tbody');
      $wgBody.html(Hive.ui.renderEmptyRow({
        colspan: 7,
        icon: 'lock-keyhole',
        title: tr('vpn.empty_peers_title', 'No WireGuard VPN peers yet'),
        message: tr('vpn.empty_peers_msg', 'Create a peer profile with instant QR code and config download to connect phones or laptops securely from anywhere.'),
        ctaLabel: tr('vpn.add_peer', 'Add WireGuard Peer'),
        ctaTrigger: '#q-add-wg-btn'
      }));
      if (Hive.icons) Hive.icons.render(state.$root[0]);
      return;
    }

    var peerRows = peers
      .map(function (p) {
        var dotCls = p.status === 'connected' ? 'is-success' : p.status === 'idle' ? 'is-info' : 'is-danger';
        var stCls = p.status === 'connected' ? 'q-status-success' : p.status === 'idle' ? 'q-status-info' : '';
        var statusLabel = p.status === 'connected'
          ? tr('common.connected', 'Connected')
          : p.status === 'idle'
            ? tr('vpn.status_idle', 'Idle')
            : p.status === 'disabled'
              ? tr('common.disabled', 'Disabled')
              : (p.status || tr('common.offline', 'Offline'));
        var pskBadge = p.hasPsk ? ' <span class="ui mini label q-badge-square q-mono" title="' + esc(tr('vpn.psk_configured', 'PresharedKey configured')) + '">PSK</span>' : '';
        return (
          '<tr class="' + (p.enabled ? '' : 'q-rule-disabled') + '">' +
          '  <td><strong class="q-mono">' + esc(p.name) + '</strong>' + pskBadge + '<span class="q-rule-desc q-mono">' + esc(p.endpoint || tr('vpn.roaming', 'Roaming')) + '</span></td>' +
          '  <td><div class="q-key-copy-row"><span class="q-key-trunc" title="' + esc(p.publicKey) + '">' + esc(p.publicKey) + '</span><button type="button" class="ui mini icon button q-btn-ghost" data-q-copy="' + esc(p.publicKey) + '" data-q-copy-label="' + esc(tr('vpn.peer_pubkey_copy_label', 'Peer public key')) + '" aria-label="' + esc(tr('vpn.copy_peer_key_aria', 'Copy peer key')) + '"><i data-lucide="copy" class="q-icon q-icon-sm"></i></button></div></td>' +
          '  <td class="q-mono">' + esc(p.allowedIps) + '</td>' +
          '  <td class="q-mono q-text-secondary">' + esc(p.lastHandshake) + '<span class="q-rule-desc">↓ ' + fmt.bytesGb(p.rxGb) + ' · ↑ ' + fmt.bytesGb(p.txGb) + '</span></td>' +
          '  <td><span class="ui label ' + stCls + '"><span class="q-status-dot ' + dotCls + '"></span>' + esc(statusLabel) + '</span></td>' +
          '  <td><div class="ui fitted toggle checkbox q-wg-toggle" data-id="' + esc(p.id) + '"><input type="checkbox"' + (p.enabled ? ' checked' : '') + ' aria-label="' + esc(tr('vpn.toggle_peer_aria', { name: p.name }, 'Toggle peer {name}')) + '"><label></label></div></td>' +
          '  <td><div class="q-row-actions">' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-wg-qr-btn" data-id="' + esc(p.id) + '" title="' + esc(tr('vpn.qr_btn_title', 'Mobile QR Code & .conf profile')) + '" aria-label="' + esc(tr('vpn.qr_btn_aria', { name: p.name }, 'Show QR code for {name}')) + '"><i data-lucide="qr-code" class="q-icon q-icon-sm"></i></button>' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-wg-export-btn" data-id="' + esc(p.id) + '" title="' + esc(tr('vpn.export_btn_title', 'Download client .conf')) + '" aria-label="' + esc(tr('vpn.export_btn_aria', { name: p.name }, 'Export config for {name}')) + '"><i data-lucide="download" class="q-icon q-icon-sm"></i></button>' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-wg-edit-btn" data-id="' + esc(p.id) + '" title="' + esc(tr('vpn.edit_peer_title', 'Edit peer')) + '" aria-label="' + esc(tr('vpn.edit_peer_aria', { name: p.name }, 'Edit peer {name}')) + '"><i data-lucide="pencil" class="q-icon q-icon-sm"></i></button>' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-wg-del-btn" data-id="' + esc(p.id) + '" title="' + esc(tr('vpn.delete_peer_title', 'Delete peer')) + '" aria-label="' + esc(tr('vpn.delete_peer_aria', { name: p.name }, 'Delete peer {name}')) + '"><i data-lucide="trash-2" class="q-icon q-icon-sm q-text-danger"></i></button>' +
          '  </div></td>' +
          '</tr>'
        );
      })
      .join('');
    state.$root.find('#q-wg-peers-tbody').html(peerRows);

    if (Hive.icons) Hive.icons.render();
    state.$root.find('#q-wg-peers-tbody .ui.checkbox').checkbox();
  }

  function nextUniquePeerIp() {
    var wg = (state.vpn && state.vpn.wireguard) || {};
    var subnet = wg.tunnelSubnet || '10.66.66.1/24';
    var baseIp = subnet.split('/')[0] || '10.66.66.1';
    var octets = baseIp.split('.');
    var prefix3 = octets.length === 4 ? (octets[0] + '.' + octets[1] + '.' + octets[2] + '.') : '10.66.66.';
    var srvHost = Number(octets[3] || 1);
    var peers = wg.peers || [];
    for (var host = 2; host < 254; host++) {
      if (host === srvHost) continue;
      var candidate = prefix3 + host;
      var taken = peers.some(function (p) {
        return String(p.allowedIps || '').indexOf(candidate + '/') !== -1 || String(p.allowedIps || '') === candidate;
      });
      if (!taken) return candidate + '/32';
    }
    return prefix3 + '250/32';
  }

  function openServerModal() {
    var wg = state.vpn.wireguard;
    var fw = state.vpn.firewallConfig || {};
    $('#q-wgs-subnet').val(wg.tunnelSubnet || '10.66.66.1/24');
    $('#q-wgs-port').val(wg.listenPort || 51820);
    $('#q-wgs-endpoint').val(wg.endpointHost || '');
    $('#q-wgs-dns').val(wg.dns || '192.168.10.1');
    $('#q-wgs-enabled-chk').checkbox({
      onChecked: function () { $('#q-wgs-fw-chk').checkbox('set checked'); },
      onUnchecked: function () { $('#q-wgs-fw-chk').checkbox('set unchecked'); }
    });
    $('#q-wgs-enabled-chk').checkbox(wg.enabled ? 'set checked' : 'set unchecked');
    $('#q-wgs-fw-chk').checkbox(fw.exposeWireguard ? 'set checked' : 'set unchecked');
    $('#q-wgs-sub-field, #q-wgs-port-field, #q-wgs-ep-field, #q-wgs-dns-field').removeClass('error');
    $('#q-wgs-sub-err, #q-wgs-port-err, #q-wgs-ep-err, #q-wgs-dns-err').attr('hidden', true);
    Hive.ui.openModal('#q-wg-srv-modal');
  }

  function saveServerModal() {
    var v = Hive.validators;
    var subnet = $.trim($('#q-wgs-subnet').val());
    var port = Number($('#q-wgs-port').val() || 51820);
    var endpoint = $.trim($('#q-wgs-endpoint').val());
    var dns = $.trim($('#q-wgs-dns').val());
    var enabled = $('#q-wgs-enabled').is(':checked');
    var exposeFw = $('#q-wgs-fw').is(':checked');

    var ok = true;
    $('#q-wgs-sub-field, #q-wgs-port-field, #q-wgs-ep-field, #q-wgs-dns-field').removeClass('error');
    $('#q-wgs-sub-err, #q-wgs-port-err, #q-wgs-ep-err, #q-wgs-dns-err').attr('hidden', true);

    if (!v.isCIDR(subnet) || Number(subnet.split('/')[1]) >= 32) {
      $('#q-wgs-sub-field').addClass('error');
      $('#q-wgs-sub-err').removeAttr('hidden');
      ok = false;
    }
    if (!v.isPortNumber(port)) {
      $('#q-wgs-port-field').addClass('error');
      $('#q-wgs-port-err').removeAttr('hidden');
      ok = false;
    }
    if (endpoint && !v.isHostname(endpoint) && !v.isIPv4(endpoint) && !v.isIPv6(endpoint)) {
      $('#q-wgs-ep-field').addClass('error');
      $('#q-wgs-ep-err').removeAttr('hidden');
      ok = false;
    }
    var dnsParts = dns ? dns.split(',').map(function (s) { return s.trim(); }).filter(Boolean) : [];
    if (!dnsParts.length || !dnsParts.every(function (ip) { return v.isIPv4(ip) || v.isIPv6(ip); })) {
      $('#q-wgs-dns-field').addClass('error');
      $('#q-wgs-dns-err').removeAttr('hidden');
      ok = false;
    }
    if (!ok) return;

    Hive.services.vpn
      .stageServer({
        enabled: enabled,
        tunnelSubnet: subnet,
        listenPort: port,
        endpointHost: endpoint,
        dns: dnsParts.join(', '),
        exposeWireguard: exposeFw
      })
      .then(function () {
        $('#q-wg-srv-modal').modal('hide');
        Hive.ui.notify({
          title: tr('vpn.srv_saved_title', 'WireGuard Server Saved'),
          message: tr('vpn.srv_saved_msg', 'Server configuration queued in pending changes.'),
          type: 'success'
        });
      });
  }

  function openWgPeerModal(id) {
    state.editingPeerId = id || null;
    var p = id ? (state.vpn.wireguard.peers || []).find(function (x) { return x.id === id; }) : null;
    var isEdit = Boolean(p);
    $('#q-wg-peer-heading').text(isEdit ? tr('vpn.edit_peer_heading', { name: p.name }, 'Edit WireGuard Peer ({name})') : tr('vpn.add_peer', 'Add WireGuard Peer'));
    $('#q-wg-name').val(isEdit ? p.name : '');
    $('#q-wg-ips').val(isEdit ? p.allowedIps : nextUniquePeerIp());
    $('#q-wg-pub').val(isEdit ? p.publicKey : '').prop('readonly', isEdit);
    $('#q-wg-psk-wrap').toggle(!isEdit);
    $('#q-wg-psk-chk').checkbox('set checked');
    $('#q-wg-enabled-wrap').toggle(isEdit);
    $('#q-wg-enabled-chk').checkbox(!p || p.enabled ? 'set checked' : 'set unchecked');
    $('#q-wg-save-btn').text(isEdit ? tr('vpn.save_peer_changes', 'Save Peer Changes') : tr('vpn.generate_add_peer', 'Generate & Add Peer'));

    $('#q-wg-name-field, #q-wg-pub-field, #q-wg-ips-field').removeClass('error');
    $('#q-wg-name-err, #q-wg-pub-err, #q-wg-ips-err').attr('hidden', true);
    Hive.ui.openModal('#q-wg-peer-modal');
  }

  function showConfigModal(peerName, configText, isOneTimeKey) {
    var esc = Hive.format.escapeHtml;
    state.exportPeerName = peerName || 'wg-client';
    state.exportBaseConfig = String(configText || '');
    state.exportIsOneTime = Boolean(isOneTimeKey);
    $('#q-wg-exp-name').text(state.exportPeerName);
    $('#q-wg-exp-privkey').val('');
    $('#q-wg-exp-psk').val('');
    $('#q-wg-exp-endpoint').val((state.vpn && state.vpn.wireguard && state.vpn.wireguard.endpointHost) || '');
    $('#q-wg-exp-notice').html(
      isOneTimeKey
        ? '<strong class="q-text-warning">' + esc(tr('vpn.exp_onetime_lead', 'Scan this QR code or save the profile now:')) + '</strong> ' + esc(tr('vpn.exp_onetime_body', 'NetBeeRF generated the client PrivateKey in memory and never stores it on disk.'))
        : esc(tr('vpn.exp_template_notice', 'Client profile template. NetBeeRF never stores client private keys on disk—paste the client PrivateKey locally or create a new peer to generate a mobile QR code.'))
    );
    refreshExportModalPreview();
    Hive.ui.openModal('#q-wg-export-modal');
  }

  function saveWgPeerModal() {
    var v = Hive.validators;
    var name = $.trim($('#q-wg-name').val());
    var allowedIps = $.trim($('#q-wg-ips').val());
    var publicKey = $.trim($('#q-wg-pub').val());
    var usePsk = $('#q-wg-psk').is(':checked');
    var enabled = $('#q-wg-enabled').is(':checked');

    var ok = true;
    $('#q-wg-name-field, #q-wg-pub-field, #q-wg-ips-field').removeClass('error');
    $('#q-wg-name-err, #q-wg-pub-err, #q-wg-ips-err').attr('hidden', true);

    if (!name || !/^[A-Za-z0-9._-]{1,48}$/.test(name)) {
      $('#q-wg-name-field').addClass('error');
      $('#q-wg-name-err').removeAttr('hidden');
      ok = false;
    }
    if (!v.isIPv4OrCIDR(allowedIps) && !v.isIPv6(allowedIps)) {
      $('#q-wg-ips-field').addClass('error');
      $('#q-wg-ips-err').removeAttr('hidden');
      ok = false;
    }
    if (!state.editingPeerId && publicKey !== '' && !v.isWireGuardKey(publicKey)) {
      $('#q-wg-pub-field').addClass('error');
      $('#q-wg-pub-err').removeAttr('hidden');
      ok = false;
    }
    if (!ok) return;

    if (state.editingPeerId) {
      Hive.services.vpn
        .saveWgPeer({ id: state.editingPeerId, name: name, allowedIps: allowedIps, enabled: enabled })
        .then(function () {
          $('#q-wg-peer-modal').modal('hide');
          Hive.ui.notify({
            title: tr('vpn.peer_saved_title', 'Peer Changes Saved'),
            message: tr('vpn.peer_saved_msg', { name: name }, 'Updates for {name} ready — click Apply Changes.'),
            type: 'success'
          });
        });
      return;
    }

    var $btn = $('#q-wg-save-btn');
    if ($btn.hasClass('loading')) return;
    $btn.addClass('loading disabled');

    Hive.services.vpn
      .createPeerLive({ name: name, allowedIps: allowedIps, publicKey: publicKey, usePsk: usePsk })
      .then(function (res) {
        $('#q-wg-peer-modal').modal('hide');
        Hive.ui.notify({
          title: tr('vpn.peer_created_title', 'WireGuard Peer Created'),
          message: tr('vpn.peer_created_msg', { name: name }, 'Peer "{name}" provisioned — scan the QR code to pair your device.'),
          type: 'success'
        });
        if (res && res.clientConfig) {
          if (res.peer && res.peer.id) {
            sessionPeerConfigs[res.peer.id] = res.clientConfig;
          }
          window.setTimeout(function () {
            showConfigModal(name, res.clientConfig, publicKey === '');
          }, 220);
        }
      })
      .catch(function (err) {
        Hive.ui.notify({
          title: tr('vpn.peer_create_failed_title', 'Failed to Create Peer'),
          message: (err && err.message) || tr('vpn.peer_create_failed_msg', 'Check tunnel IP against wg0 subnet.'),
          type: 'error',
          displayTime: 4500
        });
      })
      .finally(function () {
        $btn.removeClass('loading disabled');
      });
  }

  function openExportModal(id) {
    var p = (state.vpn.wireguard.peers || []).find(function (x) { return x.id === id; });
    if (!p) return;
    if (sessionPeerConfigs[id]) {
      showConfigModal(p.name, sessionPeerConfigs[id], true);
      return;
    }
    showConfigModal(p.name, Hive.services.vpn.buildWgClientConfig(id), false);
  }

  function fmtTransferBytes(b) {
    var n = Number(b || 0);
    if (!n || n <= 0) return '0 B';
    if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB';
    if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
    if (n >= 1024) return (n / 1024).toFixed(0) + ' KB';
    return n + ' B';
  }

  function syncClientRouteModeUI(mode, immediate) {
    var m = String(mode || $('#q-wgc-route-mode').val() || 'all_lan');
    var open = m === 'selected_devices';
    Hive.ui.setCollapse('#q-wgc-devices-wrap', open, immediate);
  }

  function formatHandshakeAge(tsSec) {
    if (!tsSec || Number(tsSec) <= 0) return tr('vpn.no_handshake_yet', 'No handshake yet');
    var ago = Math.max(0, Math.floor(Date.now() / 1000) - Number(tsSec));
    if (ago < 60) return tr('vpn.hs_seconds_ago', { n: ago }, '{n}s ago');
    if (ago < 3600) return tr('vpn.hs_minutes_ago', { n: Math.floor(ago / 60) }, '{n}m ago');
    return tr('vpn.hs_hours_ago', { n: Math.floor(ago / 3600) }, '{n}h ago');
  }

  function findClientItem(iface) {
    var list = Array.isArray(state.clients) ? state.clients : [];
    for (var i = 0; i < list.length; i++) {
      if (list[i] && list[i].config && list[i].config.interface === iface) return list[i];
    }
    return null;
  }

  function getClaimedDevicesMap(excludeIface) {
    var claimed = {};
    (state.clients || []).forEach(function (item) {
      var cfg = item && item.config;
      if (!cfg || !cfg.enabled || cfg.route_mode !== 'selected_devices') return;
      if (excludeIface && cfg.interface === excludeIface) return;
      (cfg.routed_devices || []).forEach(function (ip) {
        claimed[ip] = { iface: cfg.interface, name: cfg.name || cfg.interface };
      });
    });
    return claimed;
  }

  function renderClientDeviceChips() {
    var $wrap = $('#q-wgc-device-chips');
    if (!$wrap.length) return;
    var esc = Hive.format.escapeHtml;
    var currentIps = String($('#q-wgc-routed-ips').val() || '')
      .split(',')
      .map(function (s) { return s.trim(); })
      .filter(Boolean);
    var selectedMap = {};
    currentIps.forEach(function (ip) { selectedMap[ip] = true; });
    var claimedMap = getClaimedDevicesMap(state.editingClientIface || '');

    var devs = (state.lanDevices || []).filter(function (d) { return d.ip && d.kind !== 'vpn'; });
    if (!devs.length) {
      $wrap.html('<span class="q-text-muted" style="font-size:12px;">' + esc(tr('vpn.client_devices_hint', 'Enter LAN IPv4 addresses or CIDRs below (e.g. 192.168.10.120).')) + '</span>');
      return;
    }
    var html = devs.map(function (d) {
      var active = Boolean(selectedMap[d.ip]);
      var claim = claimedMap[d.ip];
      if (claim && !active) {
        var claimTip = tr('vpn.device_claimed_tip', { tunnel: claim.name }, 'Already assigned to active tunnel {tunnel}');
        return (
          '<button type="button" class="q-wgc-dev-chip is-claimed" disabled title="' + esc(claimTip) + '">' +
          '  <span class="q-wgc-chip-name">' + esc(d.displayName) + '</span>' +
          '  <span class="q-wgc-chip-ip q-mono">' + esc(d.ip) + ' · ' + esc(claim.iface) + '</span>' +
          '</button>'
        );
      }
      return (
        '<button type="button" class="q-wgc-dev-chip' + (active ? ' is-active' : '') + '" data-ip="' + esc(d.ip) + '" aria-pressed="' + (active ? 'true' : 'false') + '">' +
        '  <span class="q-wgc-chip-dot" aria-hidden="true"></span>' +
        '  <span class="q-wgc-chip-name">' + esc(d.displayName) + '</span>' +
        '  <span class="q-wgc-chip-ip q-mono">' + esc(d.ip) + '</span>' +
        '</button>'
      );
    }).join('');
    $wrap.html(html);
  }

  function populateClientEditorForm(cfg, isNew) {
    var c = cfg || {
      enabled: true,
      interface: '',
      name: '',
      address: '',
      dns: '',
      mtu: 1420,
      peer_public_key: '',
      endpoint: '',
      allowed_ips: '0.0.0.0/0, ::/0',
      persistent_keepalive: 25,
      route_mode: 'all_lan',
      routed_devices: [],
      kill_switch: true,
      has_private_key: false,
      has_psk: false
    };
    state.importedClientClearPsk = false;
    state.importedClientAllowedIps = c.allowed_ips || '0.0.0.0/0, ::/0';

    var titleText = isNew
      ? tr('vpn.editor_new_title', 'Add Outbound VPN Tunnel')
      : tr('vpn.editor_edit_title', { iface: c.interface, name: c.name || c.interface }, 'Edit Tunnel {iface} ({name})');
    $('#q-wgc-editor-title').text(titleText);
    $('#q-wgc-enabled-chk').checkbox(c.enabled ? 'set checked' : 'set unchecked');
    $('#q-wgc-name').val(c.name || '');
    $('#q-wgc-endpoint').val(c.endpoint || '');
    $('#q-wgc-address').val(c.address || '');
    $('#q-wgc-privkey').val('').attr('placeholder', c.has_private_key ? tr('vpn.client_privkey_saved_ph', 'Saved private key on router — leave blank to keep') : tr('vpn.client_privkey_ph', '44-character Base64 PrivateKey'));
    $('#q-wgc-pubkey').val(c.peer_public_key || '');
    $('#q-wgc-psk').val('').attr('placeholder', c.has_psk ? tr('vpn.client_psk_saved_ph', 'Saved PresharedKey on router — leave blank to keep') : tr('vpn.client_psk_ph', 'Optional 44-character Base64 PresharedKey'));
    $('#q-wgc-mtu').val(c.mtu || 1420);
    $('#q-wgc-keepalive').val(c.persistent_keepalive !== undefined ? c.persistent_keepalive : 25);
    $('#q-wgc-dns').val(c.dns || '');
    var modeVal = c.route_mode || 'all_lan';
    $('#q-wgc-route-mode-dd').dropdown('set selected', modeVal);
    $('#q-wgc-routed-ips').val((c.routed_devices || []).join(', '));
    $('#q-wgc-killswitch-chk').checkbox(c.kill_switch ? 'set checked' : 'set unchecked');
    syncClientRouteModeUI(modeVal, true);
    renderClientDeviceChips();
  }

  function openClientEditor(iface) {
    if (iface) {
      var item = findClientItem(iface);
      if (!item) return;
      state.editingClientIface = iface;
      populateClientEditorForm(item.config, false);
    } else {
      state.editingClientIface = '';
      populateClientEditorForm(null, true);
    }
    Hive.ui.setCollapse('#q-wgc-paste-wrap', false, true);
    $('#q-wgc-route-mode-dd').dropdown({ onChange: function (val) { syncClientRouteModeUI(val, false); } });
    renderClientSection();
    Hive.ui.openModal('#q-wgc-modal', {
      onHidden: function () {
        state.editingClientIface = null;
        Hive.ui.setCollapse('#q-wgc-paste-wrap', false, true);
        if (state.$root) renderClientSection();
      }
    });
  }

  function closeClientEditor() {
    Hive.ui.setCollapse('#q-wgc-paste-wrap', false, true);
    $('#q-wgc-modal').modal('hide');
  }

  function renderClientSection() {
    if (!state.$root) return;
    var list = Array.isArray(state.clients) ? state.clients : [];
    var maxClients = Number(state.maxClients || 6);
    var esc = Hive.format.escapeHtml;

    var activeItems = list.filter(function (x) { return Boolean(x && x.active); });
    var enabledItems = list.filter(function (x) { return Boolean(x && x.config && x.config.enabled); });
    var totalRx = 0;
    var totalTx = 0;
    var latestHs = 0;
    var latestEp = '';
    var liveHsCount = 0;
    var ksCount = 0;
    var routedDevTotal = 0;
    var hasAllLan = false;

    list.forEach(function (item) {
      var cfg = item.config || {};
      var live = item.live || null;
      if (live) {
        totalRx += Number(live.rx_bytes || 0);
        totalTx += Number(live.tx_bytes || 0);
        if (Number(live.latest_handshake) > 0) {
          liveHsCount++;
          if (Number(live.latest_handshake) > latestHs) {
            latestHs = Number(live.latest_handshake);
            latestEp = (live.endpoint && live.endpoint !== '(none)') ? live.endpoint : (cfg.endpoint || '');
          }
        }
      }
      if (cfg.enabled) {
        if (cfg.kill_switch) ksCount++;
        if (cfg.route_mode === 'selected_devices') {
          routedDevTotal += (cfg.routed_devices || []).length;
        } else {
          hasAllLan = true;
        }
      }
    });

    // Top 4 KPI summary cards
    var activeIfacesStr = activeItems.map(function (x) { return x.config.interface; }).join(' · ');
    state.$root.find('#q-wgc-kpi-state').html(
      activeItems.length > 0
        ? '<span class="q-text-success">' + esc(tr('vpn.multi_active_count', { active: activeItems.length, max: maxClients }, '{active} / {max} Active')) + '</span>'
        : (enabledItems.length > 0
          ? '<span class="q-text-warning">' + esc(tr('vpn.client_configured', 'Configured')) + '</span>'
          : '<span class="q-text-muted">' + esc(tr('common.disabled', 'Disabled')) + '</span>')
    );
    state.$root.find('#q-wgc-kpi-name').text(
      activeIfacesStr || (list.length ? tr('vpn.multi_configured_sub', { count: list.length }, '{count} configured profile(s)') : tr('vpn.client_none_configured', 'No outbound tunnel configured'))
    );
    state.$root.find('#q-wgc-kpi-hs').text(latestHs > 0 ? formatHandshakeAge(latestHs) : tr('vpn.no_handshake_yet', 'No handshake yet'));
    state.$root.find('#q-wgc-kpi-ep').text(
      liveHsCount > 1
        ? tr('vpn.multi_live_sessions', { count: liveHsCount }, '{count} live tunnels')
        : (latestEp || (list[0] && list[0].config && list[0].config.endpoint) || '—')
    );
    state.$root.find('#q-wgc-kpi-xfer').text(fmtTransferBytes(totalRx) + ' ↓ / ' + fmtTransferBytes(totalTx) + ' ↑');

    var policyLbl = tr('common.disabled', 'Disabled');
    if (hasAllLan && routedDevTotal > 0) {
      policyLbl = tr('vpn.multi_policy_hybrid', { count: routedDevTotal }, 'All LAN + {count} override(s)');
    } else if (hasAllLan) {
      policyLbl = tr('vpn.client_entire_lan', 'Entire Home LAN');
    } else if (routedDevTotal > 0) {
      policyLbl = tn('vpn.client_split_tunnel', routedDevTotal, null, 'Split Tunnel ({count} device)', 'Split Tunnel ({count} devices)');
    }
    state.$root.find('#q-wgc-kpi-policy').text(policyLbl);
    state.$root.find('#q-wgc-kpi-ks').html(
      ksCount > 0
        ? '<span class="q-text-success">' + esc(tr('vpn.multi_ks_armed', { count: ksCount }, 'Kill Switch ({count})')) + '</span>'
        : '<span class="q-text-muted">' + esc(tr('vpn.ks_off', 'Kill Switch Off')) + '</span>'
    );

    // Add button: hidden when 0 tunnels exist (empty-state CTA shown instead); capacity-guarded when populated
    var atCap = list.length >= maxClients;
    state.$root.find('#q-wgc-add-btn')
      .prop('hidden', list.length === 0)
      .prop('disabled', atCap)
      .attr('title', atCap ? tr('vpn.multi_max_reached', { max: maxClients }, 'Maximum of {max} outbound tunnels reached') : '');

    // Render outbound tunnels table (matching Authorized WireGuard Peers table layout)
    var $tbody = state.$root.find('#q-wgc-tunnels-tbody');
    if (!list.length) {
      $tbody.html(Hive.ui.renderEmptyRow({
        colspan: 6,
        icon: 'globe-lock',
        title: tr('vpn.multi_empty_title', 'No Outbound VPN Tunnels Yet'),
        message: tr('vpn.multi_empty_desc', 'Add up to 6 WireGuard client tunnels (wg1–wg6) to route specific home devices through different VPN locations simultaneously, or protect the entire LAN.'),
        ctaLabel: tr('vpn.btn_add_tunnel', 'Add VPN Tunnel'),
        ctaTrigger: '#q-wgc-add-btn'
      }));
    } else {
      var rowsHtml = list.map(function (item) {
        var cfg = item.config || {};
        var live = item.live || null;
        var active = Boolean(item.active);
        var dotCls = active ? 'is-success' : (cfg.enabled ? 'is-warning' : 'is-danger');
        var stCls = active ? 'q-status-success' : (cfg.enabled ? 'q-status-warning' : '');
        var statusLabel = active
          ? tr('common.active', 'Active')
          : (cfg.enabled ? tr('vpn.client_configured', 'Configured') : tr('common.disabled', 'Disabled'));

        var routeText = cfg.route_mode === 'selected_devices'
          ? (cfg.routed_devices && cfg.routed_devices.length
            ? (cfg.routed_devices.length <= 2
              ? cfg.routed_devices.join(', ')
              : (cfg.routed_devices.slice(0, 2).join(', ') + ' +' + (cfg.routed_devices.length - 2)))
            : tr('vpn.multi_no_devices', 'No devices assigned'))
          : tr('vpn.client_entire_lan', 'Entire Home LAN');

        var hsTxt = live && Number(live.latest_handshake) > 0 ? formatHandshakeAge(live.latest_handshake) : tr('vpn.no_handshake_yet', 'No handshake yet');
        var xferTxt = live ? (fmtTransferBytes(live.rx_bytes) + ' ↓ · ' + fmtTransferBytes(live.tx_bytes) + ' ↑') : '0 B ↓ · 0 B ↑';
        var ksBadge = cfg.kill_switch
          ? ' <span class="ui mini label q-status-info">' + esc(tr('vpn.kill_switch', 'Kill Switch')) + '</span>'
          : '';
        var dnsBadge = cfg.dns
          ? ' <span class="ui mini label q-badge-square q-mono">DNS ' + esc(cfg.dns.split(',')[0].trim()) + '</span>'
          : '';

        return (
          '<tr class="q-wgc-tunnel-row' + (cfg.enabled ? '' : ' q-rule-disabled') + '" data-iface="' + esc(cfg.interface) + '">' +
          '  <td><strong class="q-mono">' + esc(cfg.name || cfg.endpoint || cfg.interface) + '</strong> <span class="ui mini label q-badge-square q-mono">' + esc(cfg.interface) + '</span><span class="q-rule-desc q-mono">' + esc(cfg.endpoint || '—') + '</span></td>' +
          '  <td><span class="q-mono">' + esc(routeText) + '</span><span class="q-rule-desc">' + (ksBadge || dnsBadge ? (ksBadge + dnsBadge) : esc(cfg.address || '—')) + '</span></td>' +
          '  <td class="q-mono q-text-secondary">' + esc(hsTxt) + '<span class="q-rule-desc">' + esc(xferTxt) + '</span></td>' +
          '  <td><span class="ui label ' + stCls + '"><span class="q-status-dot ' + dotCls + '"></span>' + esc(statusLabel) + '</span></td>' +
          '  <td><div class="ui fitted toggle checkbox q-wgc-row-toggle" data-iface="' + esc(cfg.interface) + '" title="' + esc(tr('vpn.toggle_tunnel_tip', 'Enable or disable this tunnel')) + '"><input type="checkbox"' + (cfg.enabled ? ' checked' : '') + ' aria-label="' + esc(cfg.interface) + '"><label></label></div></td>' +
          '  <td><div class="q-row-actions">' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-wgc-edit-btn" data-iface="' + esc(cfg.interface) + '" title="' + esc(tr('common.edit', 'Edit')) + '" aria-label="' + esc(tr('common.edit', 'Edit')) + '"><i data-lucide="pencil" class="q-icon q-icon-sm"></i></button>' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-wgc-del-btn" data-iface="' + esc(cfg.interface) + '" title="' + esc(tr('common.delete', 'Delete')) + '" aria-label="' + esc(tr('common.delete', 'Delete')) + '"><i data-lucide="trash-2" class="q-icon q-icon-sm q-text-danger"></i></button>' +
          '  </div></td>' +
          '</tr>'
        );
      }).join('');
      $tbody.html(rowsHtml);
      $tbody.find('.q-wgc-row-toggle').checkbox();
    }

    if (state.editingClientIface !== null) {
      renderClientDeviceChips();
    }
    if (Hive.icons) Hive.icons.render(state.$root.find('[data-tab="client"]')[0]);
  }

  function loadAndRender() {
    var token = state.mountToken;
    Promise.all([
      Hive.services.vpn.getOverview(),
      Hive.services.vpn.getClients().catch(function () { return null; })
    ]).then(function (arr) {
      if (!state.$root || token !== state.mountToken) return;
      state.vpn = arr[0];
      if (arr[1] && Array.isArray(arr[1].clients)) {
        state.clients = arr[1].clients;
        state.maxClients = Number(arr[1].max_clients || 6);
      }
      renderContent();
      renderClientSection();
    });
  }

  function mount($container) {
    state.mountToken += 1;
    var token = state.mountToken;
    state.$root = $container;
    state.editingClientIface = null;
    cleanupDetachedModals();
    ensureQrCode();

    var devReq = Hive.services.devices && Hive.services.devices.listLanHints
      ? Hive.services.devices.listLanHints().catch(function () { return []; })
      : Promise.resolve([]);

    Promise.all([
      Hive.services.vpn.getOverview(),
      Hive.services.vpn.getClients().catch(function () { return null; }),
      devReq
    ]).then(function (arr) {
      if (!state.$root || token !== state.mountToken) return;
      state.vpn = arr[0];
      state.clients = (arr[1] && Array.isArray(arr[1].clients)) ? arr[1].clients : [];
      state.maxClients = (arr[1] && Number(arr[1].max_clients)) || 6;
      state.lanDevices = arr[2] || [];

      var esc = Hive.format.escapeHtml;
      var html =
        '<div class="q-page-header">' +
        '  <div>' +
        '    <h1 class="q-page-title">' + esc(tr('vpn.title', 'WireGuard VPN')) + '</h1>' +
        '    <p class="q-page-subtitle">' + esc(tr('vpn.subtitle', 'Remote-access VPN Server (wg0) and Multi-Tunnel Outbound VPN Clients (wg1–wg6) with per-device split tunneling and kill switch protection.')) + '</p>' +
        '  </div>' +
        '</div>' +

        '<div id="q-vpn-tabs-ctx">' +
        '  <div class="q-zone-tabs-bar">' +
        '    <div class="ui secondary pointing menu" data-tab-context="#q-vpn-tabs-ctx">' +
        '      <a class="item active" data-tab="server"><i data-lucide="lock-keyhole" class="q-icon q-icon-sm" style="margin-right:6px;"></i>' + esc(tr('vpn.tab_server', 'VPN Server (wg0 — Remote Access)')) + '</a>' +
        '      <a class="item" data-tab="client"><i data-lucide="globe-lock" class="q-icon q-icon-sm" style="margin-right:6px;"></i>' + esc(tr('vpn.tab_clients', 'VPN Clients (wg1–wg6 — Outbound Tunnels)')) + '</a>' +
        '    </div>' +
        '  </div>' +

        // Tab 1: WireGuard Server (wg0)
        '  <div class="ui tab active q-tab-plain" data-tab="server">' +
        '    <div class="q-card" style="margin-bottom:var(--q-space-4);display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;">' +
        '      <div>' +
        '        <h2 class="q-card-title" style="margin-bottom:4px;"><i data-lucide="lock-keyhole" class="q-icon q-text-accent"></i><span>' + esc(tr('vpn.srv_listener_title', 'WireGuard Server Listener (wg0)')) + '</span></h2>' +
        '        <p class="q-card-subtitle">' + esc(tr('vpn.srv_listener_sub', 'Configure tunnel subnet, UDP listen port, public DDNS/IP endpoint, and inbound WAN firewall access.')) + '</p>' +
        '      </div>' +
        '      <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap;">' +
        '        <div class="ui toggle checkbox" id="q-wg-top-enabled-chk"><input type="checkbox" id="q-wg-top-enabled"><label for="q-wg-top-enabled">' + esc(tr('vpn.enable_wg0', 'Enable wg0')) + '</label></div>' +
        '        <button type="button" class="ui small secondary button" id="q-wg-srv-btn"><i data-lucide="settings" class="q-icon q-icon-sm"></i><span>' + esc(tr('vpn.server_settings', 'Server Settings')) + '</span></button>' +
        '      </div>' +
        '    </div>' +

        '    <div class="q-wg-hero" id="q-wg-hero"></div>' +

        '    <div class="q-card">' +
        '      <div class="q-card-header">' +
        '        <div>' +
        '          <h2 class="q-card-title">' + esc(tr('vpn.peers_title', 'Authorized WireGuard Peers')) + '</h2>' +
        '          <p class="q-card-subtitle">' + esc(tr('vpn.peers_sub', 'Real-time peer handshake timestamps and encrypted tunnel transfer counters.')) + '</p>' +
        '        </div>' +
        '        <div style="display:flex;gap:8px;flex-wrap:wrap;">' +
        '          <button type="button" class="ui small basic button" id="q-wg-refresh-btn"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>' + esc(tr('vpn.refresh_handshakes', 'Refresh Handshakes')) + '</span></button>' +
        '          <button type="button" class="ui small primary button" id="q-add-wg-btn"><i data-lucide="plus" class="q-icon q-icon-sm"></i><span>' + esc(tr('vpn.add_peer', 'Add WireGuard Peer')) + '</span></button>' +
        '        </div>' +
        '      </div>' +
        '      <div class="q-table-wrap">' +
        '        <table class="ui selectable striped table">' +
        '          <thead><tr><th>' + esc(tr('vpn.col_peer_endpoint', 'Peer & Endpoint')) + '</th><th>' + esc(tr('vpn.col_public_key', 'Public Key')) + '</th><th>' + esc(tr('vpn.col_allowed_ips', 'Allowed IPs')) + '</th><th>' + esc(tr('vpn.col_handshake_transfer', 'Handshake / Transfer')) + '</th><th>' + esc(tr('common.status', 'Status')) + '</th><th>' + esc(tr('common.state', 'State')) + '</th><th style="width:146px;">' + esc(tr('common.actions', 'Actions')) + '</th></tr></thead>' +
        '          <tbody id="q-wg-peers-tbody"></tbody>' +
        '        </table>' +
        '      </div>' +
        '    </div>' +
        '  </div>' +

        // Tab 2: Multi-Tunnel WireGuard Outbound Clients (wg1..wg6)
        '  <div class="ui tab q-tab-plain" data-tab="client">' +
        '    <div class="q-kpi-grid" style="margin-bottom:var(--q-space-4);">' +
        '      <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('vpn.kpi_client_tunnels', 'Outbound Tunnels')) + '</span><span class="q-kpi-icon"><i data-lucide="globe-lock" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-wgc-kpi-state">—</div><div class="q-kpi-sub"><span class="q-mono" id="q-wgc-kpi-name"></span></div></div>' +
        '      <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('vpn.kpi_latest_handshake', 'Latest Handshake')) + '</span><span class="q-kpi-icon"><i data-lucide="activity" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-wgc-kpi-hs">—</div><div class="q-kpi-sub"><span class="q-mono" id="q-wgc-kpi-ep"></span></div></div>' +
        '      <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('vpn.kpi_tunnel_transfer', 'Tunnel Transfer')) + '</span><span class="q-kpi-icon"><i data-lucide="arrow-up-down" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value q-mono" id="q-wgc-kpi-xfer">0 B ↓ / 0 B ↑</div><div class="q-kpi-sub">' + esc(tr('vpn.kpi_encrypted_outbound', 'Encrypted outbound session')) + '</div></div>' +
        '      <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('vpn.kpi_routing_policy', 'Routing Policy')) + '</span><span class="q-kpi-icon"><i data-lucide="shield" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-wgc-kpi-policy">—</div><div class="q-kpi-sub" id="q-wgc-kpi-ks"></div></div>' +
        '    </div>' +

        '    <div class="q-card" id="q-wgc-tunnels-card">' +
        '      <div class="q-card-header">' +
        '        <div style="min-width:0;flex:1 1 auto;">' +
        '          <h2 class="q-card-title">' + esc(tr('vpn.multi_list_title', 'Outbound WireGuard Tunnels (wg1–wg6)')) + '</h2>' +
        '          <p class="q-card-subtitle">' + esc(tr('vpn.multi_list_sub', 'Route individual LAN devices through separate VPN providers or regions simultaneously — with isolated DNS and Kill Switch per tunnel.')) + '</p>' +
        '        </div>' +
        '        <div style="display:flex;gap:8px;flex-wrap:wrap;flex-shrink:0;align-items:center;">' +
        '          <button type="button" class="ui small basic button" id="q-wgc-refresh-btn"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>' + esc(tr('common.refresh_status', 'Refresh Status')) + '</span></button>' +
        '          <button type="button" class="ui small primary button" id="q-wgc-add-btn" hidden><i data-lucide="plus" class="q-icon q-icon-sm"></i><span>' + esc(tr('vpn.btn_add_tunnel', 'Add VPN Tunnel')) + '</span></button>' +
        '        </div>' +
        '      </div>' +
        '      <div class="q-table-wrap" id="q-wgc-tunnels-list">' +
        '        <table class="ui selectable striped table">' +
        '          <thead><tr><th>' + esc(tr('vpn.col_tunnel_endpoint', 'Tunnel & Endpoint')) + '</th><th>' + esc(tr('vpn.col_routing_policy', 'Routing Policy')) + '</th><th>' + esc(tr('vpn.col_handshake_transfer', 'Handshake / Transfer')) + '</th><th>' + esc(tr('common.status', 'Status')) + '</th><th>' + esc(tr('common.state', 'State')) + '</th><th style="width:96px;">' + esc(tr('common.actions', 'Actions')) + '</th></tr></thead>' +
        '          <tbody id="q-wgc-tunnels-tbody"></tbody>' +
        '        </table>' +
        '      </div>' +
        '    </div>' +
        '  </div>' +
        '</div>' +
        renderModalsHtml();

      $container.html(html);
      if (Hive.icons) Hive.icons.render();
      if (Hive.ui) Hive.ui.init($container);
      $('#q-wgc-route-mode-dd').dropdown({ onChange: function (val) { syncClientRouteModeUI(val, false); } });
      renderContent();
      renderClientSection();
    }).catch(function (err) {
      if (!state.$root || token !== state.mountToken) return;
      Hive.ui.renderErrorState($container, {
        title: tr('vpn.load_error_title', 'Failed to Load WireGuard VPN'),
        message: (err && err.message) || tr('vpn.load_error_msg', 'Could not load WireGuard server and client state.'),
        onRetry: function () { mount($container); }
      });
    });

    $container.on('change.qVpn', '#q-wg-top-enabled', function () {
      if (!state.vpn || !state.vpn.wireguard) return;
      var enabled = this.checked;
      var wg = state.vpn.wireguard;
      var fw = state.vpn.firewallConfig || {};
      Hive.services.vpn
        .stageServer({
          enabled: enabled,
          tunnelSubnet: wg.tunnelSubnet || '10.66.66.1/24',
          listenPort: wg.listenPort || 51820,
          endpointHost: wg.endpointHost || '',
          dns: wg.dns || '192.168.10.1',
          exposeWireguard: Boolean(enabled)
        })
        .then(function () {
          Hive.ui.notify({
            title: enabled ? tr('vpn.wg_enabled_title', 'WireGuard Enabled') : tr('vpn.wg_disabled_title', 'WireGuard Disabled'),
            message: tr('vpn.wg_state_queued', 'wg0 server state queued in pending changes.'),
            type: 'info',
            displayTime: 2200
          });
        });
    });

    $container.on('click.qVpn', '#q-wg-srv-btn', openServerModal);
    $container.on('click.qVpn', '#q-add-wg-btn', function () { openWgPeerModal(null); });
    $container.on('click.qVpn', '#q-wg-refresh-btn', function () {
      var $btn = $(this);
      if ($btn.hasClass('loading')) return;
      $btn.addClass('loading disabled');
      Hive.services.vpn
        .getOverview()
        .then(function (data) {
          if (!state.$root) return;
          state.vpn = data;
          renderContent();
          Hive.ui.notify({
            title: tr('vpn.handshakes_refreshed_title', 'Handshakes Refreshed'),
            message: tr('vpn.handshakes_refreshed_msg', 'Updated live WireGuard peer counters.'),
            type: 'info',
            displayTime: 1800
          });
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });
    $container.on('click.qVpn', '.q-wg-edit-btn', function () { openWgPeerModal($(this).attr('data-id')); });
    $container.on('click.qVpn', '.q-wg-qr-btn', function () { openExportModal($(this).attr('data-id')); });
    $container.on('click.qVpn', '.q-wg-export-btn', function () {
      var id = $(this).attr('data-id');
      var cached = id && sessionPeerConfigs[id];
      if (cached) {
        var peer = state.vpn && state.vpn.wireguard && (state.vpn.wireguard.peers || []).find(function (x) { return x.id === id; });
        var fname = ((peer && peer.name) || 'wireguard-peer').replace(/[^a-zA-Z0-9._-]/g, '_') + '.conf';
        Hive.ui.downloadBlob(fname, cached, 'text/plain;charset=utf-8');
        Hive.ui.notify({
          title: tr('vpn.profile_downloaded_title', 'Profile Downloaded'),
          message: tr('vpn.profile_downloaded_msg', { file: fname }, 'Saved {file}.'),
          type: 'success'
        });
        return;
      }
      openExportModal(id);
    });

    $container.on('change.qVpn', '.q-wg-toggle input', function () {
      var $toggle = $(this).closest('.q-wg-toggle');
      var id = $toggle.attr('data-id');
      var enabled = this.checked;
      $toggle.closest('tr').toggleClass('q-rule-disabled', !enabled);
      Hive.services.vpn.toggleWgPeer(id, enabled);
    });

    $container.on('click.qVpn', '.q-wg-del-btn', function () {
      var id = $(this).attr('data-id');
      var peer = state.vpn && state.vpn.wireguard && (state.vpn.wireguard.peers || []).find(function (x) { return x.id === id; });
      var label = (peer && peer.name) || id || tr('vpn.this_peer', 'this peer');
      Hive.ui.confirm({
        title: tr('vpn.remove_peer_title', 'Remove WireGuard Peer'),
        message: tr('vpn.remove_peer_msg', { label: label }, 'Stage removal of peer "{label}"? Click Apply to revoke its tunnel access.'),
        confirmText: tr('vpn.remove_peer_confirm', 'Remove Peer'),
        danger: true,
        onConfirm: function () {
          if (id && sessionPeerConfigs[id]) delete sessionPeerConfigs[id];
          Hive.services.vpn.deleteWgPeer(id).then(function () {
            Hive.ui.notify({
              title: tr('vpn.peer_removed_title', 'Peer Removed'),
              message: tr('vpn.peer_removed_msg', 'Click Apply Changes below to revoke this peer.'),
              type: 'warning'
            });
          });
        }
      });
    });

    function parseAndPopulateClientConf(text, sourceLabel) {
      var raw = String(text || '').trim();
      if (!raw) {
        Hive.ui.notify({
          title: tr('vpn.empty_conf_title', 'Empty Config'),
          message: tr('vpn.empty_conf_msg', 'Paste or upload a valid WireGuard .conf file first.'),
          type: 'error'
        });
        return Promise.resolve();
      }
      return Hive.services.vpn
        .importClientConf(raw)
        .then(function (res) {
          var p = (res && res.parsed) || {};
          var cleanName = String(sourceLabel || '').replace(/\.conf$/i, '');
          if (cleanName && !$.trim($('#q-wgc-name').val())) $('#q-wgc-name').val(cleanName);
          if (p.endpoint) $('#q-wgc-endpoint').val(p.endpoint);
          if (p.address) $('#q-wgc-address').val(p.address);
          if (p.private_key) $('#q-wgc-privkey').val(p.private_key);
          if (p.peer_public_key) $('#q-wgc-pubkey').val(p.peer_public_key);
          if (p.preshared_key) {
            $('#q-wgc-psk').val(p.preshared_key);
            state.importedClientClearPsk = false;
          } else {
            $('#q-wgc-psk').val('');
            state.importedClientClearPsk = true;
          }
          if (p.mtu) $('#q-wgc-mtu').val(p.mtu);
          if (p.persistent_keepalive !== undefined) $('#q-wgc-keepalive').val(p.persistent_keepalive);
          $('#q-wgc-dns').val(p.dns || '');
          state.importedClientAllowedIps = p.allowed_ips || '';
          Hive.ui.setCollapse('#q-wgc-paste-wrap', false);
          $('#q-wgc-paste-text').val('');
          Hive.ui.notify({
            title: tr('vpn.conf_imported_title', 'Config Imported'),
            message: tr('vpn.conf_imported_msg', { source: sourceLabel || tr('vpn.pasted_config', 'pasted config') }, 'Parsed {source}. Review routing policy and click Save & Apply VPN Client.'),
            type: 'success'
          });
        })
        .catch(function (err) {
          Hive.ui.notify({
            title: tr('vpn.import_failed_title', 'Import Failed'),
            message: (err && err.message) || tr('vpn.import_failed_msg', 'Invalid WireGuard .conf file.'),
            type: 'error'
          });
        });
    }

    // Tab 2: Multi-Tunnel Outbound WireGuard Clients (wg1..wg6)
    $container.on('click.qVpn', '#q-wgc-add-btn, #q-wgc-empty-add-btn', function () {
      openClientEditor('');
    });

    $container.on('click.qVpn', '.q-wgc-edit-btn', function () {
      var iface = $(this).attr('data-iface');
      if (iface) openClientEditor(iface);
    });

    $container.on('change.qVpn', '.q-wgc-row-toggle input', function () {
      var $tog = $(this).closest('.q-wgc-row-toggle');
      var iface = $tog.attr('data-iface');
      var item = findClientItem(iface);
      if (!item || !item.config) return;
      var wantEnabled = this.checked;
      var payload = Object.assign({}, item.config, {
        enabled: wantEnabled,
        private_key: '',
        preshared_key: ''
      });
      Hive.services.vpn.updateClient(iface, payload)
        .then(function () {
          Hive.ui.notify({
            title: wantEnabled ? tr('vpn.client_active_title', 'VPN Client Active') : tr('vpn.client_saved_title', 'VPN Client Saved'),
            message: wantEnabled
              ? tr('vpn.multi_tunnel_enabled_msg', { iface: iface }, 'Outbound tunnel {iface} enabled.')
              : tr('vpn.multi_tunnel_disabled_msg', { iface: iface }, 'Outbound tunnel {iface} disabled.'),
            type: 'success'
          });
          loadAndRender();
        })
        .catch(function (err) {
          $tog.checkbox(wantEnabled ? 'set unchecked' : 'set checked');
          Hive.ui.notify({
            title: tr('vpn.client_error_title', 'VPN Client Error'),
            message: (err && err.message) || tr('vpn.client_error_msg', 'Failed to apply WireGuard client settings.'),
            type: 'error',
            displayTime: 5500
          });
        });
    });

    $container.on('click.qVpn', '.q-wgc-del-btn', function () {
      var iface = $(this).attr('data-iface');
      var item = findClientItem(iface);
      if (!iface || !item) return;
      var label = (item.config && item.config.name) || iface;
      Hive.ui.confirm({
        title: tr('vpn.multi_del_title', { iface: iface }, 'Delete VPN Tunnel ({iface})?'),
        message: tr('vpn.multi_del_msg', { name: label, iface: iface }, 'Remove outbound tunnel "{name}" ({iface})? Devices assigned to it will immediately revert to direct WAN routing.'),
        confirmText: tr('common.delete', 'Delete'),
        danger: true,
        onConfirm: function () {
          Hive.services.vpn.deleteClient(iface)
            .then(function () {
              if (state.editingClientIface === iface) closeClientEditor();
              Hive.ui.notify({
                title: tr('vpn.multi_deleted_title', 'VPN Tunnel Deleted'),
                message: tr('vpn.multi_deleted_msg', { iface: iface }, 'Removed outbound WireGuard tunnel {iface}.'),
                type: 'success'
              });
              loadAndRender();
            })
            .catch(function (err) {
              Hive.ui.notify({
                title: tr('vpn.client_error_title', 'VPN Client Error'),
                message: (err && err.message) || tr('vpn.client_error_msg', 'Failed to delete WireGuard tunnel.'),
                type: 'error'
              });
            });
        }
      });
    });

    $container.on('click.qVpn', '#q-wgc-refresh-btn', function () {
      var $btn = $(this).addClass('loading disabled');
      Hive.services.vpn.getClients()
        .then(function (res) {
          if (!state.$root) return;
          state.clients = (res && Array.isArray(res.clients)) ? res.clients : [];
          state.maxClients = (res && Number(res.max_clients)) || 6;
          renderClientSection();
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });

    function submitClientModalForm() {
      var editingIface = state.editingClientIface || '';
      var existingItem = editingIface ? findClientItem(editingIface) : null;
      var curCfg = (existingItem && existingItem.config) || {};
      var routed = String($('#q-wgc-routed-ips').val() || '')
        .split(',')
        .map(function (s) { return s.trim(); })
        .filter(Boolean);
      var routeMode = $('#q-wgc-route-mode').val() || 'selected_devices';
      var wantEnabled = $('#q-wgc-enabled').is(':checked');
      if (wantEnabled && routeMode === 'selected_devices' && !routed.length) {
        Hive.ui.notify({
          title: tr('vpn.select_device_title', 'Select at Least One Device'),
          message: tr('vpn.select_device_msg', 'Split-Tunnel "Selected Devices Only" requires at least one LAN IP address or switch to "All LAN Traffic".'),
          type: 'error'
        });
        return;
      }
      var rawPsk = $.trim($('#q-wgc-psk').val());
      var keepExistingPsk = Boolean(curCfg.has_psk && !rawPsk && !state.importedClientClearPsk);
      var endpointVal = $.trim($('#q-wgc-endpoint').val());
      var addressVal = $.trim($('#q-wgc-address').val());
      var privKeyVal = $.trim($('#q-wgc-privkey').val());
      var pubKeyVal = $.trim($('#q-wgc-pubkey').val());
      var mtuVal = Number($('#q-wgc-mtu').val() || 1420);
      var keepaliveVal = Number($('#q-wgc-keepalive').val() || 25);

      if (wantEnabled) {
        if (!endpointVal || endpointVal.indexOf(':') === -1) {
          Hive.ui.notify({
            title: tr('vpn.endpoint_req_title', 'Endpoint Required'),
            message: tr('vpn.endpoint_req_msg', 'Enter a WireGuard server endpoint in host:port format (e.g. vpn.provider.net:51820).'),
            type: 'error'
          });
          $('#q-wgc-endpoint').trigger('focus');
          return;
        }
        if (!addressVal || addressVal.indexOf('/') === -1) {
          Hive.ui.notify({
            title: tr('vpn.address_req_title', 'Tunnel Address Required'),
            message: tr('vpn.address_req_msg', 'Enter a tunnel interface CIDR (e.g. 10.64.0.2/32).'),
            type: 'error'
          });
          $('#q-wgc-address').trigger('focus');
          return;
        }
        if (!privKeyVal && !curCfg.has_private_key) {
          Hive.ui.notify({
            title: tr('vpn.privkey_req_title', 'Private Key Required'),
            message: tr('vpn.privkey_req_msg', 'Provide the client WireGuard private key (or import a provider .conf file).'),
            type: 'error'
          });
          $('#q-wgc-privkey').trigger('focus');
          return;
        }
        if (!pubKeyVal) {
          Hive.ui.notify({
            title: tr('vpn.pubkey_req_title', 'Server Public Key Required'),
            message: tr('vpn.pubkey_req_msg', 'Enter the remote VPN server WireGuard public key.'),
            type: 'error'
          });
          $('#q-wgc-pubkey').trigger('focus');
          return;
        }
      }
      if (!Number.isInteger(mtuVal) || mtuVal < 1280 || mtuVal > 1500) {
        Hive.ui.notify({
          title: tr('vpn.invalid_mtu_title', 'Invalid WireGuard MTU'),
          message: tr('vpn.invalid_mtu_msg', 'MTU must be an integer between 1280 and 1500 (recommended: 1420).'),
          type: 'error'
        });
        $('#q-wgc-mtu').trigger('focus');
        return;
      }
      if (!Number.isInteger(keepaliveVal) || keepaliveVal < 0 || keepaliveVal > 600) {
        Hive.ui.notify({
          title: tr('vpn.invalid_keepalive_title', 'Invalid Keepalive'),
          message: tr('vpn.invalid_keepalive_msg', 'Persistent keepalive must be between 0 and 600 seconds.'),
          type: 'error'
        });
        $('#q-wgc-keepalive').trigger('focus');
        return;
      }

      var payload = {
        enabled: wantEnabled,
        interface: editingIface,
        name: $.trim($('#q-wgc-name').val()),
        endpoint: endpointVal,
        address: addressVal,
        private_key: privKeyVal,
        peer_public_key: pubKeyVal,
        preshared_key: rawPsk,
        has_psk: Boolean(rawPsk) || keepExistingPsk,
        allowed_ips: state.importedClientAllowedIps || curCfg.allowed_ips || '0.0.0.0/0, ::/0',
        dns: $.trim($('#q-wgc-dns').val()),
        mtu: mtuVal,
        persistent_keepalive: keepaliveVal,
        route_mode: routeMode,
        routed_devices: routed,
        kill_switch: $('#q-wgc-killswitch').is(':checked')
      };

      function executeClientSave() {
        var $btn = $('#q-wgc-save-btn').addClass('loading disabled');
        var reqPromise = editingIface
          ? Hive.services.vpn.updateClient(editingIface, payload)
          : Hive.services.vpn.createClient(payload);
        reqPromise
          .then(function (res) {
            state.importedClientClearPsk = false;
            state.importedClientAllowedIps = '';
            var savedIface = (res && ((res.config && res.config.interface) || (res.client && res.client.config && res.client.config.interface))) || editingIface || 'wg1';
            closeClientEditor();
            Hive.ui.notify({
              title: payload.enabled ? tr('vpn.client_active_title', 'VPN Client Active') : tr('vpn.client_saved_title', 'VPN Client Saved'),
              message: payload.enabled
                ? (payload.kill_switch
                  ? tr('vpn.multi_applied_ks_msg', { iface: savedIface }, 'Outbound WireGuard tunnel ({iface}) applied with Kill Switch armed.')
                  : tr('vpn.multi_applied_msg', { iface: savedIface }, 'Outbound WireGuard tunnel ({iface}) applied.'))
                : tr('vpn.client_disabled_msg', 'Outbound WireGuard tunnel disabled.'),
              type: 'success'
            });
            loadAndRender();
          })
          .catch(function (err) {
            Hive.ui.notify({
              title: tr('vpn.client_error_title', 'VPN Client Error'),
              message: (err && err.message) || tr('vpn.client_error_msg', 'Failed to apply WireGuard client settings.'),
              type: 'error',
              displayTime: 5500
            });
          })
          .finally(function () {
            $btn.removeClass('loading disabled');
          });
      }

      if (payload.enabled && payload.kill_switch && payload.route_mode === 'all_lan' && !curCfg.enabled) {
        Hive.ui.confirm({
          title: tr('vpn.split_ks_title', 'Split Tunneling & Kill Switch Policy'),
          message: tr('vpn.multi_all_lan_ks_confirm', 'Enable Entire-LAN VPN routing with Kill Switch? If the VPN tunnel disconnects, all LAN devices will lose WAN access until reconnected.'),
          confirmText: tr('common.confirm', 'Confirm'),
          danger: true,
          onConfirm: executeClientSave
        });
        return;
      }
      executeClientSave();
    }

    // Outbound VPN Client Modal interactions (bound on document because Fomantic detaches modals to body)
    $(document).on('click.qVpnModal', '#q-wgc-upload-btn', function () {
      $('#q-wgc-file-input').val('').trigger('click');
    });
    $(document).on('click.qVpnModal', '#q-wgc-paste-toggle-btn', function () {
      var $wrap = $('#q-wgc-paste-wrap');
      var willShow = !$wrap.hasClass('is-open');
      Hive.ui.setCollapse($wrap, willShow);
      if (willShow) $('#q-wgc-paste-text').trigger('focus');
    });
    $(document).on('click.qVpnModal', '#q-wgc-paste-cancel-btn', function () {
      Hive.ui.setCollapse('#q-wgc-paste-wrap', false);
    });
    $(document).on('click.qVpnModal', '#q-wgc-paste-parse-btn', function () {
      var $btn = $(this).addClass('loading disabled');
      parseAndPopulateClientConf($('#q-wgc-paste-text').val(), '').finally(function () {
        $btn.removeClass('loading disabled');
      });
    });
    $(document).on('change.qVpnModal', '#q-wgc-file-input', function () {
      var file = this.files && this.files[0];
      if (!file) return;
      var reader = new window.FileReader();
      reader.onload = function () {
        parseAndPopulateClientConf(reader.result, file.name);
      };
      reader.readAsText(file);
    });
    $(document).on('click.qVpnModal', '#q-wgc-modal .q-wgc-dev-chip', function () {
      if ($(this).prop('disabled')) return;
      var ip = $(this).attr('data-ip');
      if (!ip) return;
      var list = String($('#q-wgc-routed-ips').val() || '')
        .split(',')
        .map(function (s) { return s.trim(); })
        .filter(Boolean);
      var idx = list.indexOf(ip);
      if (idx === -1) list.push(ip);
      else list.splice(idx, 1);
      $('#q-wgc-routed-ips').val(list.join(', '));
      renderClientDeviceChips();
    });
    $(document).on('input.qVpnModal', '#q-wgc-routed-ips', renderClientDeviceChips);
    $(document).on('click.qVpnModal', '#q-wgc-save-btn', submitClientModalForm);
    $(document).on('submit.qVpnModal', '#q-wgc-form', function (e) {
      e.preventDefault();
      submitClientModalForm();
    });

    $(document).on('click.qVpnModal', '#q-wgs-save-btn', saveServerModal);
    $(document).on('click.qVpnModal', '.q-wg-ddns-link', function () { $('#q-wg-srv-modal').modal('hide'); });
    $(document).on('submit.qVpnModal', '#q-wg-srv-form', function (e) { e.preventDefault(); saveServerModal(); });
    $(document).on('click.qVpnModal', '#q-wg-save-btn', saveWgPeerModal);
    $(document).on('submit.qVpnModal', '#q-wg-peer-form', function (e) { e.preventDefault(); saveWgPeerModal(); });

    $(document).on('input.qVpnModal', '#q-wg-exp-privkey, #q-wg-exp-psk, #q-wg-exp-endpoint', refreshExportModalPreview);

    $(document).on('click.qVpnModal', '#q-wg-exp-new-peer', function () {
      $('#q-wg-export-modal').modal('hide');
      window.setTimeout(function () {
        openWgPeerModal(null);
      }, 220);
    });

    $(document).on('click.qVpnModal', '#q-wg-exp-copy', function () {
      var text = state.exportActiveConfig || $('#q-wg-exp-code').text();
      function onCopyOk() {
        Hive.ui.notify({
          title: tr('vpn.conf_copied_title', 'Config Copied'),
          message: tr('vpn.conf_copied_msg', { name: state.exportPeerName }, '{name}.conf copied to clipboard.'),
          type: 'success'
        });
      }
      function execFallback() {
        try {
          var ta = document.createElement('textarea');
          ta.value = text;
          ta.setAttribute('readonly', '');
          ta.style.position = 'fixed';
          ta.style.opacity = '0';
          document.body.appendChild(ta);
          ta.select();
          var ok = document.execCommand && document.execCommand('copy');
          document.body.removeChild(ta);
          if (ok) { onCopyOk(); return true; }
        } catch (e) {}
        return false;
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(onCopyOk).catch(function () {
          if (!execFallback()) {
            Hive.ui.notify({
              title: tr('vpn.copy_unavail_title', 'Copy Unavailable'),
              message: tr('vpn.copy_denied_msg', 'Clipboard access denied in this browser context. Use Download .conf instead.'),
              type: 'warning'
            });
          }
        });
      } else if (!execFallback()) {
        Hive.ui.notify({
          title: tr('vpn.copy_unavail_title', 'Copy Unavailable'),
          message: tr('vpn.copy_api_unavail_msg', 'Clipboard API unavailable. Use Download .conf instead.'),
          type: 'warning'
        });
      }
    });

    $(document).on('click.qVpnModal', '#q-wg-exp-download-qr', function () {
      if (!state.exportQrSvg) return;
      var file = state.exportPeerName + '-qr.svg';
      Hive.ui.downloadBlob(file, state.exportQrSvg, 'image/svg+xml;charset=utf-8');
      Hive.ui.notify({
        title: tr('vpn.qr_exported_title', 'QR Code Exported'),
        message: tr('vpn.qr_exported_msg', { file: file }, 'Downloaded {file}.'),
        type: 'info'
      });
    });

    $(document).on('click.qVpnModal', '#q-wg-exp-download', function () {
      var text = state.exportActiveConfig || $('#q-wg-exp-code').text();
      var file = state.exportPeerName + '.conf';
      Hive.ui.downloadBlob(file, text, 'text/plain;charset=utf-8');
      Hive.ui.notify({
        title: tr('vpn.profile_exported_title', 'Profile Exported'),
        message: tr('vpn.profile_exported_msg', { file: file }, 'Downloaded {file}.'),
        type: 'info'
      });
    });

    state.stateListener = function (e) {
      var reason = e && e.detail ? e.detail.reason : '';
      if (Hive.store.isRuntimeOnlyReason(reason)) return;
      if (reason === 'inline-toggle') {
        var cur = Hive.store.getState();
        state.vpn = {
          wireguard: JSON.parse(JSON.stringify(cur.vpn.wireguard)),
          firewallConfig: JSON.parse(JSON.stringify(cur.firewallConfig))
        };
        return;
      }
      var st = Hive.store.getState();
      state.vpn = {
        wireguard: JSON.parse(JSON.stringify(st.vpn.wireguard)),
        firewallConfig: JSON.parse(JSON.stringify(st.firewallConfig))
      };
      renderContent();
    };
    window.addEventListener('hive:statechange', state.stateListener);
  }

  function unmount() {
    state.mountToken += 1;
    $(document).off('.qVpnModal');
    cleanupDetachedModals();
    if (state.stateListener) {
      window.removeEventListener('hive:statechange', state.stateListener);
      state.stateListener = null;
    }
    if (state.$root) {
      state.$root.off('.qVpn');
      state.$root = null;
    }
  }

  Hive.router.register('/security/vpn', {
    title: 'WireGuard VPN',
    group: 'Security',
    mount: mount,
    unmount: unmount
  });
})(window, window.jQuery);

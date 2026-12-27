/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2026 Y.A.C. (yalcer)
   Project: NetBee OS (https://github.com/yalcer/NetBee)

   Hive — System Module: Users & Access (#/system/access)
   Web Admin & OS Passwords, Dropbear SSH Policy, Authorized Keys & TLS Certs
   ========================================================================== */
(function (window, $) {
  'use strict';

  var Hive = (window.Hive = window.Hive || {});

  var state = {
    $root: null,
    mountToken: 0,
    access: null,
    targetOsUser: 'root',
    syncingSshSvc: false,
    togglingSshSvc: false,
    stateListener: null
  };

  function cleanupDetachedModals() {
    $('#q-os-pw-modal, #q-ssh-modal').modal('hide').remove();
  }

  function validOpenSshKey(raw) {
    var s = $.trim(raw || '');
    if (!s || s.length > 4096 || /[\r\n]/.test(s)) return false;
    return Hive.validators.isSshPublicKey(s);
  }

  function renderModalsHtml() {
    return (
      // Set OS Account Password Modal (root / netbee)
      '<div class="ui mini modal" id="q-os-pw-modal" role="dialog" aria-labelledby="q-ospw-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-ospw-title"><i data-lucide="lock-keyhole" class="q-icon q-text-accent"></i><span>Set SSH / Console Password: <span class="q-mono" id="q-ospw-user"></span></span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="Close"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <form class="ui form" id="q-ospw-form" novalidate>' +
      '      <div class="field required" id="q-ospw-p1-field">' +
      '        <label for="q-ospw-p1">New UNIX Password (min 8 characters)</label>' +
      '        <input id="q-ospw-p1" type="password" autocomplete="new-password" placeholder="Minimum 8 characters">' +
      '        <span class="q-field-error" id="q-ospw-err" hidden>Password must be 8–128 characters and match confirmation.</span>' +
      '      </div>' +
      '      <div class="field required" style="margin-bottom:0;">' +
      '        <label for="q-ospw-p2">Confirm Password</label>' +
      '        <input id="q-ospw-p2" type="password" autocomplete="new-password" placeholder="Repeat password">' +
      '      </div>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions">' +
      '    <button type="button" class="ui secondary cancel button">Cancel</button>' +
      '    <button type="button" class="ui primary button" id="q-ospw-save-btn">Update OS Password</button>' +
      '  </div>' +
      '</div>' +

      // Authorize SSH Public Key Modal
      '<div class="ui small modal" id="q-ssh-modal" role="dialog" aria-labelledby="q-ssh-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-ssh-title"><i data-lucide="key-round" class="q-icon q-text-accent"></i><span>Authorize SSH Public Key</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="Close"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <form class="ui form" id="q-ssh-form" novalidate>' +
      '      <input type="hidden" id="q-ssh-owner" value="root">' +
      '      <div class="field">' +
      '        <label>Target Account</label>' +
      '        <div class="q-mono" style="padding:8px 10px;border-radius:var(--q-radius-sm);border:1px solid var(--q-border-subtle);background:var(--q-elevated);font-size:12.5px;">root <span class="q-text-muted">— /root/.ssh/authorized_keys</span></div>' +
      '      </div>' +
      '      <div class="field required" id="q-ssh-key-field" style="margin-bottom:0;">' +
      '        <label for="q-ssh-key">OpenSSH Public Key (ssh-ed25519 / ecdsa / ssh-rsa)</label>' +
      '        <textarea id="q-ssh-key" rows="3" class="q-mono" placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... admin@workstation"></textarea>' +
      '        <span class="q-field-error" id="q-ssh-key-err" hidden>Paste a valid single-line OpenSSH public key.</span>' +
      '      </div>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions">' +
      '    <button type="button" class="ui secondary cancel button">Cancel</button>' +
      '    <button type="button" class="ui primary button" id="q-ssh-save-btn">Add Authorized Key</button>' +
      '  </div>' +
      '</div>'
    );
  }

  function syncSshDaemonState() {
    if (!state.$root || state.togglingSshSvc) return;
    var stDaemons = (Hive.store && Hive.store.getState().daemons) || [];
    var dropbearSvc = stDaemons.find(function (d) { return d && String(d.name || '').toLowerCase() === 'dropbear'; });
    var sshRunning = dropbearSvc ? Boolean(dropbearSvc.running) : false;
    state.syncingSshSvc = true;
    $('#q-ssh-svc-chk').removeClass('disabled').checkbox(sshRunning ? 'set checked' : 'set unchecked');
    state.syncingSshSvc = false;
    state.$root.find('#q-ssh-svc-badge')
      .attr('class', 'ui label ' + (sshRunning ? 'q-status-success' : 'q-badge-square'))
      .text(sshRunning ? 'SSH Running' : 'SSH Stopped');
  }

  function renderTables() {
    if (!state.$root || !state.access) return;
    var esc = Hive.format.escapeHtml;
    var acc = state.access;
    var ssh = acc.ssh || {};
    var tls = acc.tls || {};

    var users = acc.osUsers && acc.osUsers.length
      ? acc.osUsers
      : [
          { username: 'root', uid: 0, gid: 0, role: 'superuser', home: '/root', shell: '/bin/sh', login_enabled: true, groups: ['root', 'wheel'], ssh_keys_count: 0 }
        ];

    var interactiveUsers = users.filter(function (u) { return u.login_enabled || u.username === 'root'; });
    var daemonUsers = users.filter(function (u) { return !u.login_enabled && u.username !== 'root'; });

    state.$root.find('[data-acc-count="users"]').text(interactiveUsers.length);
    state.$root.find('[data-acc-count="keys"]').text((ssh.sshKeys || []).length);

    // Tab 1: Administrator OS Accounts (hide non-interactive Linux daemons behind collapsible details)
    function renderUserRow(u) {
      var canSetPw = u.username === 'root';
      var roleCls = u.role === 'superuser' ? 'q-net-firewall' : u.role === 'admin' ? 'q-net-wan' : 'q-badge-square';
      return (
        '<tr>' +
        '  <td><strong class="q-mono">' + esc(u.username) + '</strong><span class="q-rule-desc q-mono">UID ' + Number(u.uid || 0) + ':' + Number(u.gid || 0) + ' · ' + esc(u.home) + '</span></td>' +
        '  <td><span class="ui label ' + roleCls + ' q-badge-square">' + esc(u.role || 'service') + '</span></td>' +
        '  <td class="q-mono q-text-secondary">' + esc(u.shell || '/sbin/nologin') + '<span class="q-rule-desc">' + esc((u.groups || []).join(', ') || '—') + '</span></td>' +
        '  <td class="q-mono">' + (canSetPw ? (Number(u.ssh_keys_count || 0) + ' keys') : '<span class="q-text-muted">Isolated</span>') + '</td>' +
        '  <td>' + (u.login_enabled ? '<span class="ui label q-status-success">Interactive</span>' : '<span class="ui label q-badge-square">Locked Daemon</span>') + '</td>' +
        '  <td>' + (canSetPw ? '<button type="button" class="ui mini secondary button q-os-pw-btn" data-user="' + esc(u.username) + '">Set Password</button>' : '<span class="q-text-muted" style="font-size:11px;">System</span>') + '</td>' +
        '</tr>'
      );
    }
    state.$root.find('#q-os-users-tbody').html(interactiveUsers.map(renderUserRow).join(''));
    var rootPwDef = Boolean(Hive.auth && Hive.auth.getSession().rootPasswordDefault);
    state.$root.find('#q-acc-root-default-alert').prop('hidden', !rootPwDef);
    var $daemonDetails = state.$root.find('#q-os-daemons-details');
    if (daemonUsers.length) {
      state.$root.find('#q-os-daemons-count').text(daemonUsers.length);
      state.$root.find('#q-os-daemons-tbody').html(daemonUsers.map(renderUserRow).join(''));
      $daemonDetails.removeAttr('hidden');
    } else {
      $daemonDetails.attr('hidden', true);
    }

    // Tab 2: Dropbear SSH Policy & Authorized Keys
    syncSshDaemonState();

    var $sshForm = state.$root.find('#q-ssh-pol-form');
    var sshEditing = $sshForm.length && $sshForm[0].contains(document.activeElement);
    if (!sshEditing) {
      $('#q-ssh-pwauth-chk').checkbox(ssh.passwordAuth ? 'set checked' : 'set unchecked');
      $('#q-ssh-timeout').val(ssh.idleTimeout !== undefined ? ssh.idleTimeout : 600);
    }

    var keys = ssh.sshKeys || [];
    var keyRows = keys
      .map(function (k) {
        var shortBody = k.keyBody && k.keyBody.length > 28 ? (k.keyBody.slice(0, 16) + '…' + k.keyBody.slice(-10)) : k.keyBody;
        var ownerCls = k.owner === 'root' ? 'q-net-firewall' : 'q-net-wan';
        return (
          '<tr>' +
          '  <td><span class="ui label ' + ownerCls + ' q-badge-square q-mono">' + esc(k.owner) + '</span></td>' +
          '  <td><strong class="q-mono">' + esc(k.label) + '</strong><span class="q-rule-desc q-mono">' + esc(k.type) + '</span></td>' +
          '  <td><div class="q-key-copy-row"><span class="q-mono q-text-secondary">' + esc(shortBody) + '</span><button type="button" class="ui mini icon button q-btn-ghost" data-q-copy="' + esc(k.publicKey) + '" data-q-copy-label="SSH public key" title="Copy full public key" aria-label="Copy SSH public key ' + esc(k.label) + '"><i data-lucide="copy" class="q-icon q-icon-sm"></i></button></div></td>' +
          '  <td><button type="button" class="ui mini icon button q-btn-ghost q-ssh-del-btn" data-owner="' + esc(k.owner) + '" data-index="' + k.index + '" data-label="' + esc(k.label) + '" title="Revoke SSH key" aria-label="Revoke SSH key ' + esc(k.label) + '"><i data-lucide="trash-2" class="q-icon q-icon-sm q-text-danger"></i></button></td>' +
          '</tr>'
        );
      })
      .join('');
    var $sshTbody = state.$root.find('#q-ssh-tbody');
    $sshTbody.html(keyRows || Hive.ui.renderEmptyRow({
      colspan: 4,
      icon: 'key-round',
      title: 'No SSH public keys authorized yet',
      message: 'Add an Ed25519 or RSA key for passwordless admin login before disabling SSH password authentication.',
      ctaLabel: 'Add SSH Key',
      ctaTrigger: '#q-open-ssh-btn'
    }));
    if (Hive.icons) Hive.icons.render(state.$root[0]);

    // Tab 3: HTTPS / TLS Certificate Metadata
    var sanList = [].concat(tls.dnsNames || [], tls.ipAddresses || []);
    state.$root.find('#q-tls-badge')
      .attr('class', 'ui label q-mono ' + (tls.autoSelfSigned ? 'q-status-info' : 'q-status-success'))
      .text(tls.autoSelfSigned ? (tls.caPresent ? 'Per-Device Local CA (ECDSA)' : 'Auto Self-Signed ECDSA') : 'Custom X.509 Certificate');

    state.$root.find('#q-tls-meta').html(
      '<div class="q-kv-row"><span class="q-kv-label">Subject</span><span class="q-kv-value q-mono">' + esc(tls.subject || 'CN=netbee.lan') + '</span></div>' +
      '<div class="q-kv-row"><span class="q-kv-label">Issuer</span><span class="q-kv-value q-mono">' + esc(tls.issuer || 'NetBee OS Local Root CA') + '</span></div>' +
      '<div class="q-kv-row"><span class="q-kv-label">Valid From → Until</span><span class="q-kv-value q-mono">' + esc(tls.notBefore || '—') + ' → ' + esc(tls.notAfter || '—') + '</span></div>' +
      '<div class="q-kv-row"><span class="q-kv-label">SAN (DNS &amp; IPs)</span><span class="q-kv-value q-mono">' + esc(sanList.join(', ') || 'netbee.lan, 192.168.10.1') + '</span></div>'
    );
    $('#q-tls-reset-btn').toggle(!tls.autoSelfSigned);

    var $caCard = state.$root.find('#q-tls-ca-card');
    if (tls.caPresent) {
      state.$root.find('#q-tls-ca-subj').text(tls.caSubject || 'NetBee OS Local Root CA');
      state.$root.find('#q-tls-ca-fp').text(tls.caFingerprint || '—');
      state.$root.find('#q-tls-ca-fp-copy').attr('data-q-copy', tls.caFingerprint || '');
      state.$root.find('#q-tls-ca-exp').text(tls.caNotAfter || '—');
      $caCard.removeAttr('hidden');
    } else {
      $caCard.attr('hidden', true);
    }

    if (Hive.icons) Hive.icons.render();
  }

  function loadAndRender() {
    var token = state.mountToken;
    Hive.services.access.getOverview().then(function (data) {
      if (!state.$root || token !== state.mountToken) return;
      state.access = data;
      renderTables();
    });
  }

  function mount($container) {
    state.mountToken += 1;
    var token = state.mountToken;
    state.$root = $container;
    cleanupDetachedModals();

    var stInitDaemons = (Hive.store && Hive.store.getState().daemons) || [];
    var initLoad = stInitDaemons.length
      ? Hive.services.access.getOverview()
      : Promise.all([Hive.services.access.getOverview(), Hive.services.system.getSnapshot().catch(function () { return null; })]).then(function (res) { return res[0]; });

    initLoad.then(function (data) {
      if (!state.$root || token !== state.mountToken) return;
      state.access = data;

      var html =
        '<div class="q-page-header">' +
        '  <div>' +
        '    <h1 class="q-page-title">Users &amp; Access</h1>' +
        '    <p class="q-page-subtitle">Web administrator credentials, local system accounts, SSH access policies &amp; authorized keys, and HTTPS TLS certificates.</p>' +
        '  </div>' +
        '</div>' +

        '<div id="q-acc-tabs-ctx">' +
        '  <div class="q-zone-tabs-bar">' +
        '    <div class="ui secondary pointing menu" data-tab-context="#q-acc-tabs-ctx">' +
        '      <a class="item active" data-tab="accounts">Passwords &amp; OS Accounts <span class="ui label q-mono" data-acc-count="users">0</span></a>' +
        '      <a class="item" data-tab="ssh">SSH Access &amp; Keys <span class="ui label q-mono" data-acc-count="keys">0</span></a>' +
        '      <a class="item" data-tab="tls">HTTPS / TLS Certificate</a>' +
        '    </div>' +
        '  </div>' +

        // Tab 1: Web Password & Pre-Created OS Accounts
        '  <div class="ui tab active q-tab-plain" data-tab="accounts">' +
        '    <div class="ui negative message" id="q-acc-root-default-alert" style="margin-bottom:var(--q-space-4);align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;" hidden>' +
        '      <div style="display:flex;align-items:flex-start;gap:10px;"><i data-lucide="shield-alert" class="q-icon q-message-icon"></i>' +
        '      <div class="q-message-body"><div class="header">Default <code class="q-mono">root</code> SSH &amp; Console Password Still Active</div><p>Linux <code class="q-mono">root</code> still uses the factory default password (<code class="q-mono">netbee</code>). Update it below or disable SSH on the next tab.</p></div></div>' +
        '      <button type="button" class="ui mini negative button q-os-pw-btn" data-user="root">Set Root Password Now</button>' +
        '    </div>' +
        '    <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '      <div class="q-card-header"><div><h2 class="q-card-title"><i data-lucide="shield-check" class="q-icon q-text-accent"></i><span>Change Web Control Plane Password (<code>admin</code>)</span></h2><p class="q-card-subtitle">Protected with salted cryptographic hashing. Optionally synchronize with the local <code>root</code> SSH &amp; console password.</p></div></div>' +
        '      <form class="ui form" id="q-web-pw-form" novalidate>' +
        '        <div class="three fields">' +
        '          <div class="field required"><label for="q-wpw-cur">Current Web Password</label><input id="q-wpw-cur" type="password" autocomplete="current-password" placeholder="Enter current password"></div>' +
        '          <div class="field required"><label for="q-wpw-new">New Password (min 8 chars)</label><input id="q-wpw-new" type="password" autocomplete="new-password" placeholder="Minimum 8 characters"></div>' +
        '          <div class="field required"><label for="q-wpw-cfm">Confirm New Password</label><input id="q-wpw-cfm" type="password" autocomplete="new-password" placeholder="Repeat new password"></div>' +
        '        </div>' +
        '        <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:16px;">' +
        '          <div style="display:flex;gap:24px;flex-wrap:wrap;">' +
        '            <div class="ui checkbox" id="q-wpw-sync-root-chk"><input type="checkbox" id="q-wpw-sync-root" checked><label for="q-wpw-sync-root">Also synchronize with <code>root</code> SSH/console password</label></div>' +
        '          </div>' +
        '          <button type="submit" class="ui primary small button" id="q-wpw-btn">Update Web Password</button>' +
        '        </div>' +
        '      </form>' +
        '    </div>' +

        '    <div class="q-card">' +
        '      <div class="q-card-header"><div><h2 class="q-card-title"><i data-lucide="users" class="q-icon q-text-accent"></i><span>Administrator OS Account</span></h2><p class="q-card-subtitle">Interactive shell &amp; SSH administrator account on NetBee OS.</p></div></div>' +
        '      <div class="q-table-wrap">' +
        '        <table class="ui selectable striped table">' +
        '          <thead><tr><th>Account &amp; Home</th><th>Role</th><th>Shell &amp; Groups</th><th>SSH Keys</th><th>Login Posture</th><th style="width:136px;">Password</th></tr></thead>' +
        '          <tbody id="q-os-users-tbody"></tbody>' +
        '        </table>' +
        '      </div>' +
        '      <details id="q-os-daemons-details" style="margin-top:var(--q-space-3);" hidden>' +
        '        <summary class="q-text-muted" style="cursor:pointer;font-size:12px;">Internal Locked System Daemons (<span id="q-os-daemons-count">0</span>)</summary>' +
        '        <div class="q-table-wrap" style="margin-top:8px;"><table class="ui striped table"><thead><tr><th>Daemon Account</th><th>Role</th><th>Shell &amp; Groups</th><th>SSH Keys</th><th>Posture</th><th>Action</th></tr></thead><tbody id="q-os-daemons-tbody"></tbody></table></div>' +
        '      </details>' +
        '    </div>' +
        '  </div>' +

        // Tab 2: Dropbear SSH Policy & Authorized Keys
        '  <div class="ui tab q-tab-plain" data-tab="ssh">' +
        '    <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '      <div class="q-card-header" style="margin-bottom:var(--q-space-3);padding-bottom:var(--q-space-2);"><div><h2 class="q-card-title"><i data-lucide="terminal" class="q-icon q-text-accent"></i><span>SSH Access Policy (:22)</span></h2><p class="q-card-subtitle">Bound to your router LAN IP (accessible from LAN and WireGuard VPN, never WAN).</p></div><div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap;"><div class="ui toggle checkbox" id="q-ssh-svc-chk"><input type="checkbox" id="q-ssh-svc-toggle"><label for="q-ssh-svc-toggle">Enable SSH Server</label></div><span class="ui label q-status-success" id="q-ssh-svc-badge">SSH Running</span></div></div>' +
        '      <form class="ui form" id="q-ssh-pol-form" novalidate>' +
        '        <div style="display:flex;align-items:flex-end;justify-content:space-between;flex-wrap:wrap;gap:16px 24px;">' +
        '          <div style="display:flex;align-items:center;flex-wrap:wrap;gap:16px 24px;padding-bottom:8px;">' +
        '            <div class="ui toggle checkbox" id="q-ssh-pwauth-chk"><input type="checkbox" id="q-ssh-pwauth"><label for="q-ssh-pwauth">Allow SSH Password Login (disable once an SSH key is added)</label></div>' +
        '          </div>' +
        '          <div style="display:flex;align-items:flex-end;gap:12px;flex-wrap:wrap;">' +
        '            <div class="field" style="margin:0;width:210px;"><label for="q-ssh-timeout">Idle Timeout (sec, 0 = none)</label><input id="q-ssh-timeout" type="number" class="q-mono" min="0" max="86400" value="600"></div>' +
        '            <button type="submit" class="ui primary small button" style="height:38px;">Save SSH Policy</button>' +
        '          </div>' +
        '        </div>' +
        '      </form>' +
        '    </div>' +

        '    <div class="q-card">' +
        '      <div class="q-card-header"><div><h2 class="q-card-title"><i data-lucide="key-round" class="q-icon q-text-accent"></i><span>Authorized OpenSSH Public Keys</span></h2><p class="q-card-subtitle">Ed25519 and RSA public keys authorized for administrative SSH access.</p></div><button type="button" class="ui secondary small button" id="q-open-ssh-btn"><i data-lucide="plus" class="q-icon q-icon-sm"></i><span>Add SSH Key</span></button></div>' +
        '      <div class="q-table-wrap"><table class="ui striped table"><thead><tr><th style="width:100px;">Account</th><th>Comment / Algorithm</th><th>Key Material</th><th style="width:68px;">Revoke</th></tr></thead><tbody id="q-ssh-tbody"></tbody></table></div>' +
        '    </div>' +
        '  </div>' +

        // Tab 3: HTTPS / TLS Certificate
        '  <div class="ui tab q-tab-plain" data-tab="tls">' +
        '    <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '      <div class="q-card-header"><div><h2 class="q-card-title"><i data-lucide="lock" class="q-icon q-text-accent"></i><span>Active HTTPS Listener Certificate</span></h2><p class="q-card-subtitle">Active TLS 1.2+ X.509 certificate securing HTTPS management on TCP/443.</p></div><span class="ui label q-mono" id="q-tls-badge">—</span></div>' +
        '      <div class="q-kv-list" id="q-tls-meta"></div>' +
        '      <div style="display:flex;justify-content:flex-end;margin-top:var(--q-space-3);">' +
        '        <button type="button" class="ui basic negative small button" id="q-tls-reset-btn" style="display:none;">Revert to Local CA Certificate</button>' +
        '      </div>' +
        '    </div>' +

        '    <div class="q-card" id="q-tls-ca-card" style="margin-bottom:var(--q-space-4);" hidden>' +
        '      <div class="q-card-header">' +
        '        <div><h2 class="q-card-title"><i data-lucide="shield-check" class="q-icon q-text-accent"></i><span>Device Local Root CA (Browser Trust Setup)</span></h2><p class="q-card-subtitle">Generated uniquely on this router at first boot (never shared). Install this public CA certificate once on your devices to remove HTTPS warnings for <code>https://netbee.lan</code> and your LAN IP.</p></div>' +
        '        <button type="button" class="ui primary small button" id="q-tls-dl-ca-btn"><i data-lucide="download" class="q-icon q-icon-sm"></i><span>Download Local CA (.crt)</span></button>' +
        '      </div>' +
        '      <div class="q-kv-list" style="margin-bottom:14px;">' +
        '        <div class="q-kv-row"><span class="q-kv-label">CA Subject</span><span class="q-kv-value q-mono" id="q-tls-ca-subj">—</span></div>' +
        '        <div class="q-kv-row"><span class="q-kv-label">SHA-256 Fingerprint</span><span class="q-kv-value" style="display:inline-flex;align-items:center;gap:6px;"><span class="q-mono" id="q-tls-ca-fp" style="font-size:11.5px;word-break:break-all;">—</span><button type="button" class="ui mini icon button q-btn-ghost" id="q-tls-ca-fp-copy" data-q-copy="" data-q-copy-label="CA SHA-256 fingerprint" aria-label="Copy CA fingerprint"><i data-lucide="copy" class="q-icon q-icon-xs"></i></button></span></div>' +
        '        <div class="q-kv-row"><span class="q-kv-label">CA Valid Until</span><span class="q-kv-value q-mono" id="q-tls-ca-exp">—</span></div>' +
        '      </div>' +
        '      <details>' +
        '        <summary class="q-text-secondary" style="cursor:pointer;font-size:12.5px;font-weight:500;">Step-by-step trust guide (iPhone/iPad, Android, Windows, macOS, Firefox &amp; Linux)</summary>' +
        '        <div style="margin-top:10px;display:grid;gap:8px;font-size:12px;line-height:1.5;">' +
        '          <div><strong>iPhone / iPad (iOS / iPadOS):</strong> Download in Safari &rarr; tap <em>Allow</em> &rarr; <strong>Settings &rarr; Profile Downloaded &rarr; Install</strong> &rarr; then enable full trust at <strong>Settings &rarr; General &rarr; About &rarr; Certificate Trust Settings</strong>.</div>' +
        '          <div><strong>Android:</strong> Download <code>.crt</code> &rarr; <strong>Settings &rarr; Security &amp; privacy &rarr; Encryption &amp; credentials &rarr; Install a certificate &rarr; CA certificate</strong> &rarr; select <code>netbee-local-ca.crt</code>.</div>' +
        '          <div><strong>Windows (GUI or PowerShell):</strong> Double-click <code>netbee-local-ca.crt</code> &rarr; <em>Install Certificate &rarr; Local Machine &rarr; Trusted Root Certification Authorities</em> (or Admin PowerShell: <code class="q-mono">certutil -addstore -f Root netbee-local-ca.crt</code>).</div>' +
        '          <div><strong>macOS (GUI or Terminal):</strong> Double-click <code>netbee-local-ca.crt</code> in Keychain Access &rarr; <em>System</em> &rarr; set <em>When using this certificate</em> to <em>Always Trust</em> (or Terminal: <code class="q-mono">sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain netbee-local-ca.crt</code>).</div>' +
        '          <div><strong>Firefox (Desktop):</strong> Open <code>about:config</code> &rarr; set <code>security.enterprise_roots.enabled</code> to <code>true</code>, or import via <strong>Settings &rarr; Privacy &amp; Security &rarr; View Certificates &rarr; Authorities &rarr; Import</strong>.</div>' +
        '          <div><strong>Linux:</strong> Fedora/Arch: <code class="q-mono">sudo trust anchor netbee-local-ca.crt</code> · Debian/Ubuntu: <code class="q-mono">sudo cp netbee-local-ca.crt /usr/local/share/ca-certificates/ &amp;&amp; sudo update-ca-certificates</code> · Chromium NSS: <code class="q-mono">certutil -d sql:$HOME/.pki/nssdb -A -t "CT,C,C" -n "NetBee Local CA" -i netbee-local-ca.crt</code></div>' +
        '        </div>' +
        '      </details>' +
        '    </div>' +

        '    <div class="q-card">' +
        '      <div class="q-card-header"><div><h2 class="q-card-title"><i data-lucide="upload" class="q-icon q-text-accent"></i><span>Install Custom PEM Certificate &amp; Private Key</span></h2><p class="q-card-subtitle">Validates X.509 keypair match before atomic replacement.</p></div></div>' +
        '      <form class="ui form" id="q-tls-form" novalidate>' +
        '        <div class="two fields">' +
        '          <div class="field required"><label for="q-tls-cert">Certificate Chain (PEM)</label><textarea id="q-tls-cert" rows="6" class="q-mono" placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"></textarea></div>' +
        '          <div class="field required"><label for="q-tls-key">Private Key (PEM, unencrypted)</label><textarea id="q-tls-key" rows="6" class="q-mono" placeholder="-----BEGIN EC PRIVATE KEY-----&#10;...&#10;-----END EC PRIVATE KEY-----"></textarea></div>' +
        '        </div>' +
        '        <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;">' +
        '          <div class="ui toggle checkbox" id="q-tls-reload-chk"><input type="checkbox" id="q-tls-reload" checked><label for="q-tls-reload">Hot-reload HTTPS listener immediately</label></div>' +
        '          <button type="submit" class="ui primary small button" id="q-tls-save-btn">Install TLS Certificate</button>' +
        '        </div>' +
        '      </form>' +
        '    </div>' +
        '  </div>' +
        '</div>' +
        renderModalsHtml();

      $container.html(html);
      if (Hive.icons) Hive.icons.render($container[0]);
      if (Hive.ui) Hive.ui.init($container);
      renderTables();
    }).catch(function (err) {
      if (!state.$root || token !== state.mountToken) return;
      Hive.ui.renderErrorState($container, {
        title: 'Failed to Load Users & Access',
        message: (err && err.message) || 'Could not load accounts, SSH, and TLS status.',
        onRetry: function () { mount($container); }
      });
    });

    // Web Password Change
    $container.on('submit.qAccess', '#q-web-pw-form', function (e) {
      e.preventDefault();
      var cur = $('#q-wpw-cur').val() || '';
      var nw = $('#q-wpw-new').val() || '';
      var cfm = $('#q-wpw-cfm').val() || '';
      if (!cur) {
        Hive.ui.notify({ title: 'Current Password Required', message: 'Enter your current administrator password.', type: 'error' });
        return;
      }
      if (nw.length < 8 || nw.length > 128) {
        Hive.ui.notify({ title: 'Password Too Short', message: 'New password must be between 8 and 128 characters.', type: 'error' });
        return;
      }
      if (nw !== cfm) {
        Hive.ui.notify({ title: 'Password Mismatch', message: 'New password and confirmation do not match.', type: 'error' });
        return;
      }
      var $btn = $('#q-wpw-btn');
      $btn.addClass('loading disabled');
      Hive.services.access
        .changeWebPassword({
          currentPassword: cur,
          newPassword: nw,
          syncRootSsh: $('#q-wpw-sync-root').is(':checked')
        })
        .then(function (res) {
          $('#q-wpw-cur, #q-wpw-new, #q-wpw-cfm').val('');
          if (Hive.auth && typeof Hive.auth.clearMustChangePassword === 'function') {
            Hive.auth.clearMustChangePassword();
          }
          if (Hive.auth && typeof Hive.auth.setRootPasswordDefault === 'function' && res && res.root_password_default !== undefined) {
            Hive.auth.setRootPasswordDefault(res.root_password_default);
          }
          if (Hive.shell && typeof Hive.shell.syncRouterHealthIndicators === 'function') {
            Hive.shell.syncRouterHealthIndicators();
          }
          renderTables();
          if (res && res.ssh_warning) {
            Hive.ui.notify({ title: 'Web Password Updated (SSH Warning)', message: 'Web password changed, but root SSH password sync reported: ' + res.ssh_warning, type: 'warning', displayTime: 6500 });
          } else {
            Hive.ui.notify({ title: 'Password Updated', message: 'Administrator password updated cleanly.', type: 'success' });
          }
        })
        .catch(function (err) {
          Hive.ui.notify({ title: 'Password Update Failed', message: err.message || 'Check current password.', type: 'error' });
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });

    // Open OS Account Password Modal
    $container.on('click.qAccess', '.q-os-pw-btn', function () {
      state.targetOsUser = $(this).attr('data-user') || 'root';
      $('#q-ospw-user').text(state.targetOsUser);
      $('#q-ospw-p1, #q-ospw-p2').val('');
      $('#q-ospw-p1-field').removeClass('error');
      $('#q-ospw-err').attr('hidden', true);
      Hive.ui.openModal('#q-os-pw-modal');
    });

    // Immediate Dropbear SSH Server Enable / Disable toggle (runtime + boot autostart, confirmed both ways)
    $container.on('change.qAccess', '#q-ssh-svc-toggle', function () {
      if (state.syncingSshSvc || state.togglingSshSvc) return;
      var wantStart = this.checked;
      // Always revert visually until the operator confirms the change
      state.syncingSshSvc = true;
      $('#q-ssh-svc-chk').checkbox(wantStart ? 'set unchecked' : 'set checked');
      state.syncingSshSvc = false;

      var executeToggle = function () {
        state.togglingSshSvc = true;
        $('#q-ssh-svc-chk').addClass('disabled');
        if (state.$root) {
          state.$root.find('#q-ssh-svc-badge')
            .attr('class', 'ui label q-status-warning')
            .text(wantStart ? 'Starting…' : 'Stopping…');
        }
        var req = wantStart
          ? Hive.services.settings.toggleServiceAutostart('dropbear', true).then(function () {
              return Hive.services.settings.serviceAction('dropbear', 'start');
            })
          : Hive.services.settings.serviceAction('dropbear', 'stop').then(function () {
              return Hive.services.settings.toggleServiceAutostart('dropbear', false);
            });
        req
          .then(function () {
            Hive.ui.notify({
              title: wantStart ? 'SSH Server Enabled' : 'SSH Server Disabled',
              message: wantStart
                ? 'Dropbear SSH daemon is now running on LAN :22 and enabled on boot.'
                : 'Dropbear SSH listener has been stopped and disabled on boot.',
              type: wantStart ? 'success' : 'warning'
            });
          })
          .catch(function (err) {
            Hive.ui.notify({ title: 'SSH Toggle Failed', message: (err && err.message) || 'Could not toggle Dropbear SSH service.', type: 'error' });
          })
          .finally(function () {
            state.togglingSshSvc = false;
            syncSshDaemonState();
            loadAndRender();
          });
      };

      if (wantStart) {
        Hive.ui.confirm({
          title: 'Enable Dropbear SSH Server?',
          message: 'Starting Dropbear SSH opens administrative shell access on LAN and WireGuard VPN (:22) and enables SSH autostart on future boots. Ensure your root password or SSH key is configured.',
          confirmText: 'Enable SSH',
          danger: false,
          onConfirm: executeToggle
        });
        return;
      }

      Hive.ui.confirm({
        title: 'Disable Dropbear SSH Server?',
        message: 'Stopping Dropbear SSH immediately closes the SSH listener on LAN :22 and disables SSH autostart on boot. Existing open SSH sessions will not keep the server running, and Hive Web UI remains accessible.',
        confirmText: 'Disable SSH',
        danger: true,
        onConfirm: executeToggle
      });
    });

    // Stage Dropbear SSH Policy
    $container.on('submit.qAccess', '#q-ssh-pol-form', function (e) {
      e.preventDefault();
      var pwAuth = $('#q-ssh-pwauth').is(':checked');
      var idle = Math.max(0, Math.min(86400, Number($('#q-ssh-timeout').val() || 0)));
      var keys = (state.access && state.access.ssh && state.access.ssh.sshKeys) || [];

      if (!pwAuth && !keys.length) {
        Hive.ui.notify({
          title: 'Anti-Lockout Guard',
          message: 'Authorize at least one SSH public key for root before disabling password login.',
          type: 'warning',
          displayTime: 4800
        });
        return;
      }

      var curAllowRoot = (state.access && state.access.ssh && state.access.ssh.allowRootLogin !== undefined)
        ? Boolean(state.access.ssh.allowRootLogin)
        : true;
      Hive.services.access
        .stageSshPolicy({ passwordAuth: pwAuth, allowRootLogin: curAllowRoot, idleTimeout: idle })
        .then(function () {
          Hive.ui.notify({ title: 'SSH Policy Saved', message: 'Click Apply Changes below to activate SSH policy.', type: 'success' });
        });
    });

    // Open SSH Key Modal & Delete Key
    $container.on('click.qAccess', '#q-open-ssh-btn', function () {
      $('#q-ssh-owner').val('root');
      $('#q-ssh-key').val('');
      $('#q-ssh-key-field').removeClass('error');
      $('#q-ssh-key-err').attr('hidden', true);
      Hive.ui.openModal('#q-ssh-modal');
    });

    $container.on('click.qAccess', '.q-ssh-del-btn', function () {
      var owner = $(this).attr('data-owner');
      var idx = Number($(this).attr('data-index'));
      var keyLbl = $(this).attr('data-label') || ('key #' + (idx + 1));
      Hive.ui.confirm({
        title: 'Revoke Authorized SSH Key?',
        message: 'Remove "' + keyLbl + '" from ' + owner + ' authorized_keys immediately?',
        confirmText: 'Revoke Key',
        danger: true,
        onConfirm: function () {
          Hive.services.access
            .deleteSshKey(owner, idx)
            .then(function () {
              Hive.ui.notify({ title: 'SSH Key Revoked', message: 'Removed key from ' + owner + ' authorized_keys.', type: 'warning' });
              loadAndRender();
            })
            .catch(function (err) {
              Hive.ui.notify({ title: 'Cannot Revoke Key', message: err.message || 'Anti-lockout check prevented removal.', type: 'error', displayTime: 4500 });
            });
        }
      });
    });

    // TLS Certificate Upload & Reset
    $container.on('submit.qAccess', '#q-tls-form', function (e) {
      e.preventDefault();
      var certPem = $.trim($('#q-tls-cert').val());
      var keyPem = $.trim($('#q-tls-key').val());
      var reload = $('#q-tls-reload').is(':checked');
      if (certPem.indexOf('BEGIN CERTIFICATE') === -1 || keyPem.indexOf('PRIVATE KEY') === -1) {
        Hive.ui.notify({ title: 'Invalid PEM Input', message: 'Provide both a PEM certificate chain and PEM private key.', type: 'error' });
        return;
      }
      var $btn = $('#q-tls-save-btn');
      $btn.addClass('loading disabled');
      Hive.services.access
        .saveTls({ certPem: certPem, keyPem: keyPem, reload: reload })
        .then(function () {
          $('#q-tls-cert, #q-tls-key').val('');
          Hive.ui.notify({ title: 'TLS Certificate Installed', message: 'X.509 certificate verified and persisted.', type: 'success' });
          if (reload && Hive.ui && Hive.ui.showReconnectOverlay) {
            Hive.ui.showReconnectOverlay({
              title: 'Reconnecting With New TLS Certificate',
              message: 'The HTTPS listener reloaded with your new certificate. If your browser prompts for trust, open the URL directly.',
              targetUrl: window.location.origin + '/#/system/access?tab=tls',
              waitBeforePollMs: 2500,
              maxWaitMs: 30000
            });
          } else {
            loadAndRender();
          }
        })
        .catch(function (err) {
          Hive.ui.notify({ title: 'Certificate Validation Failed', message: err.message || 'Mismatched or malformed PEM.', type: 'error', displayTime: 4800 });
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });

    $container.on('click.qAccess', '#q-tls-dl-ca-btn', function () {
      var $btn = $(this).addClass('loading disabled');
      Hive.services.access
        .downloadLocalCa()
        .then(function (res) {
          var blob = (res && res.blob) || res;
          var fname = (res && res.filename) || 'netbee-local-ca.crt';
          Hive.ui.downloadBlob(fname, blob, 'application/x-x509-ca-cert');
          Hive.ui.notify({ title: 'Local CA Downloaded', message: 'Saved ' + fname + '. Install it as a trusted Root CA on your device.', type: 'success' });
        })
        .catch(function (err) {
          Hive.ui.notify({ title: 'CA Download Failed', message: (err && err.message) || 'Local Root CA certificate is not available.', type: 'error' });
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });

    $container.on('click.qAccess', '#q-tls-reset-btn', function () {
      Hive.ui.confirm({
        title: 'Revert Custom TLS Certificate?',
        message: 'Delete the custom X.509 certificate and regenerate NetBee OS automatic self-signed ECDSA certificate?',
        confirmText: 'Revert Certificate',
        danger: true,
        onConfirm: function () {
          Hive.services.access
            .deleteTls()
            .then(function () {
              Hive.ui.notify({ title: 'Custom TLS Removed', message: 'Reverted to automatic self-signed ECDSA certificate.', type: 'info' });
              if (Hive.ui && Hive.ui.showReconnectOverlay) {
                Hive.ui.showReconnectOverlay({
                  title: 'Reconnecting With Self-Signed TLS',
                  message: 'HTTPS listener reverted to the automatic NetBee OS certificate.',
                  targetUrl: window.location.origin + '/#/system/access?tab=tls',
                  waitBeforePollMs: 2500,
                  maxWaitMs: 30000
                });
              } else {
                loadAndRender();
              }
            })
            .catch(function (err) {
              Hive.ui.notify({ title: 'TLS Reset Error', message: err.message || 'Could not reset certificate.', type: 'error' });
            });
        }
      });
    });

    // Modal Handlers
    function saveOsPassword() {
      var p1 = $('#q-ospw-p1').val() || '';
      var p2 = $('#q-ospw-p2').val() || '';
      if (p1.length < 8 || p1.length > 128 || p1 !== p2) {
        $('#q-ospw-p1-field').addClass('error');
        $('#q-ospw-err').removeAttr('hidden');
        return;
      }
      var $btn = $('#q-ospw-save-btn');
      $btn.addClass('loading disabled');
      Hive.services.access
        .setOsUserPassword(state.targetOsUser, p1)
        .then(function (res) {
          $('#q-os-pw-modal').modal('hide');
          if (state.targetOsUser === 'root' && Hive.auth && typeof Hive.auth.setRootPasswordDefault === 'function') {
            Hive.auth.setRootPasswordDefault(Boolean(res && res.root_password_default));
          }
          if (Hive.shell && typeof Hive.shell.syncRouterHealthIndicators === 'function') {
            Hive.shell.syncRouterHealthIndicators();
          }
          renderTables();
          Hive.ui.notify({ title: 'OS Password Updated', message: 'Updated UNIX shadow password for ' + state.targetOsUser + '.', type: 'success' });
        })
        .catch(function (err) {
          Hive.ui.notify({ title: 'Update Failed', message: err.message || 'chpasswd error.', type: 'error' });
        })
        .finally(function () {
          $btn.removeClass('loading disabled');
        });
    }

    function saveSshKey() {
      var owner = $('#q-ssh-owner').val() || 'root';
      var pubKey = $.trim($('#q-ssh-key').val());
      $('#q-ssh-key-field').removeClass('error');
      $('#q-ssh-key-err').attr('hidden', true);
      if (!validOpenSshKey(pubKey)) {
        $('#q-ssh-key-field').addClass('error');
        $('#q-ssh-key-err').removeAttr('hidden');
        return;
      }
      var $btn = $('#q-ssh-save-btn');
      $btn.addClass('loading disabled');
      Hive.services.access
        .addSshKey(owner, pubKey)
        .then(function () {
          $('#q-ssh-modal').modal('hide');
          Hive.ui.notify({ title: 'SSH Key Authorized', message: 'Added key to ' + owner + ' authorized_keys.', type: 'success' });
          loadAndRender();
        })
        .catch(function (err) {
          Hive.ui.notify({ title: 'SSH Key Rejected', message: err.message || 'Invalid or duplicate key.', type: 'error' });
        })
        .finally(function () {
          $btn.removeClass('loading disabled');
        });
    }

    $(document).on('click.qAccessModal', '#q-ospw-save-btn', saveOsPassword);
    $(document).on('submit.qAccessModal', '#q-ospw-form', function (e) { e.preventDefault(); saveOsPassword(); });
    $(document).on('click.qAccessModal', '#q-ssh-save-btn', saveSshKey);
    $(document).on('submit.qAccessModal', '#q-ssh-form', function (e) { e.preventDefault(); saveSshKey(); });

    state.stateListener = function (e) {
      var reason = e && e.detail ? e.detail.reason : '';
      if (Hive.store.isRuntimeOnlyReason(reason)) {
        syncSshDaemonState();
        return;
      }
      if (reason === 'inline-toggle') return;
      state.access = JSON.parse(JSON.stringify(Hive.store.getState().access));
      renderTables();
    };
    window.addEventListener('hive:statechange', state.stateListener);
  }

  function unmount() {
    state.mountToken += 1;
    $(document).off('.qAccessModal');
    cleanupDetachedModals();
    if (state.stateListener) {
      window.removeEventListener('hive:statechange', state.stateListener);
      state.stateListener = null;
    }
    if (state.$root) {
      state.$root.off('.qAccess');
      state.$root = null;
    }
  }

  Hive.router.register('/system/access', {
    title: 'Users & Access',
    group: 'System',
    mount: mount,
    unmount: unmount
  });
})(window, window.jQuery);

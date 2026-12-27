/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2026 Y.A.C. (yalcer)
   Project: NetBee OS (https://github.com/yalcer/NetBee)

   Hive — Security Module: Firewall Rules (#/security/firewall)
   NetBee OS nftables Input/Forward chains, Global Toggles, Raw .nft & Simulator
   ========================================================================== */
(function (window, $) {
  'use strict';

  var Hive = (window.Hive = window.Hive || {});

  var state = {
    $root: null,
    mountToken: 0,
    rules: [],
    config: {
      transparentDns: true,
      exposeWireguard: false,
      wireguardPort: 51820,
      flowOffload: true,
      offloadActive: false
    },
    counters: {},
    aliases: {},
    interfaces: [],
    activeChain: 'all',
    actionFilter: 'all',
    search: '',
    simOpen: false,
    matchedRuleId: null,
    editingId: null,
    editingAliasName: null,
    dragSourceId: null,
    dragTargetId: null,
    dragPosition: null,
    lastMouseDownTarget: null,
    lastReorderedId: null,
    refocusHandleId: null,
    reorderFlashTimer: null,
    stateListener: null
  };

  function cleanupDetachedModals() {
    $('#q-fw-rule-modal, #q-fw-aliases-modal, #q-fw-raw-modal').modal('hide').remove();
  }

  function clearDragVisuals() {
    state.dragSourceId = null;
    state.dragTargetId = null;
    state.dragPosition = null;
    if (state.$root) {
      state.$root.find('#q-fw-tbody tr').removeClass('is-dragging q-drop-before q-drop-after');
    }
  }

  function scheduleReorderFlash(ruleId) {
    state.lastReorderedId = ruleId;
    if (state.reorderFlashTimer) window.clearTimeout(state.reorderFlashTimer);
    state.reorderFlashTimer = window.setTimeout(function () {
      state.lastReorderedId = null;
      state.reorderFlashTimer = null;
      if (state.$root) state.$root.find('#q-fw-tbody tr.q-rule-reordered').removeClass('q-rule-reordered');
    }, 700);
  }

  function getFilteredRules() {
    var q = state.search.toLowerCase();
    return state.rules.filter(function (r) {
      var chain = r.chain || 'input';
      if (state.activeChain !== 'all' && chain !== state.activeChain) return false;
      if (state.actionFilter !== 'all' && r.action !== state.actionFilter) return false;
      if (q) {
        var hay = (
          r.id + ' ' + chain + ' ' + (r.inIface || 'any') + ' ' + (r.outIface || '') + ' ' +
          r.action + ' ' + r.protocol + ' ' + (r.srcMac || '') + ' ' + r.source + ' ' + (r.srcPort || '') + ' ' +
          r.destination + ' ' + r.port + ' ' + (r.icmpType || '') + ' ' + (r.setDscp || '') + ' ' +
          ((r.weekdays || []).join(' ')) + ' ' + (r.startTime || '') + ' ' + (r.stopTime || '') + ' ' + r.description
        ).toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });
  }

  function resolveSingleAddr(val, aliases) {
    var s = String(val || '').trim();
    if (!s || s.toLowerCase() === 'any') return '';
    if (aliases && aliases[s] && Array.isArray(aliases[s].members) && aliases[s].members.length) {
      return String(aliases[s].members[0] || '').trim();
    }
    return s;
  }

  function formatEndpoint(value) {
    var esc = Hive.format.escapeHtml;
    var v = value || 'any';
    var alias = state.aliases[v];
    if (alias) {
      var title = alias.description + ' (' + (alias.members || []).join(', ') + ')';
      return '<span class="q-alias-chip" data-q-popup data-content="' + esc(title) + '" data-position="top center">' + esc(v) + '</span>';
    }
    return '<span class="q-mono">' + esc(v) + '</span>';
  }

  function buildInterfaceItems(includeAny) {
    var esc = Hive.format.escapeHtml;
    var seen = {};
    var items = [];
    if (includeAny) {
      items.push('<div class="item" data-value="">Any Interface</div>');
    }
    (state.interfaces || []).forEach(function (iface) {
      if (iface.device && !seen[iface.device]) {
        seen[iface.device] = true;
        var zoneTag = iface.zone ? String(iface.zone).toUpperCase() : '';
        var lbl = iface.label || zoneTag || iface.device;
        items.push('<div class="item" data-value="' + esc(iface.device) + '"><span class="q-mono">' + esc(iface.device) + '</span> — ' + esc(lbl) + '</div>');
      }
    });
    var defaults = [
      { dev: 'eth0', label: 'LAN' },
      { dev: 'eth1', label: 'WAN' },
      { dev: 'ppp0', label: 'PPPoE WAN' },
      { dev: 'wg0', label: 'WireGuard VPN' }
    ];
    defaults.forEach(function (d) {
      if (!seen[d.dev]) {
        seen[d.dev] = true;
        items.push('<div class="item" data-value="' + esc(d.dev) + '"><span class="q-mono">' + esc(d.dev) + '</span> — ' + esc(d.label) + '</div>');
      }
    });
    return items.join('');
  }

  function renderAliasesTable() {
    var $tbody = $('#q-fw-aliases-tbody');
    if (!$tbody.length) return;
    var esc = Hive.format.escapeHtml;
    var names = Object.keys(state.aliases || {});
    if (!names.length) {
      $tbody.html('<tr><td colspan="5" style="text-align:center;padding:18px;color:var(--q-text-muted);">No local helper aliases defined.</td></tr>');
      return;
    }
    var html = names
      .map(function (name) {
        var a = state.aliases[name];
        return (
          '<tr>' +
          '  <td><span class="q-alias-chip">' + esc(name) + '</span></td>' +
          '  <td><span class="ui label q-badge-square q-mono">' + esc(a.type) + '</span></td>' +
          '  <td class="q-mono">' + esc((a.members || []).join(', ')) + '</td>' +
          '  <td class="q-text-secondary">' + esc(a.description) + '</td>' +
          '  <td><div class="q-row-actions">' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-al-edit-btn" data-name="' + esc(name) + '" aria-label="Edit alias ' + esc(name) + '"><i data-lucide="pencil" class="q-icon q-icon-sm"></i></button>' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-al-del-btn" data-name="' + esc(name) + '" aria-label="Delete alias ' + esc(name) + '"><i data-lucide="trash-2" class="q-icon q-icon-sm q-text-danger"></i></button>' +
          '  </div></td>' +
          '</tr>'
        );
      })
      .join('');
    $tbody.html(html);
    if (Hive.icons) Hive.icons.render();
  }

  function resetAliasForm() {
    state.editingAliasName = null;
    $('#q-al-form-title').text('Add Local Helper Alias');
    $('#q-al-name').val('');
    $('#q-al-type-dd').dropdown('set selected', 'network');
    $('#q-al-members').val('');
    $('#q-al-desc').val('');
    $('#q-al-save-btn').text('Save Alias');
    $('#q-al-cancel-edit').attr('hidden', true);
    $('#q-al-name-field, #q-al-mem-field').removeClass('error');
    $('#q-al-name-err, #q-al-mem-err').attr('hidden', true);
  }

  function saveAliasForm() {
    var v = Hive.validators;
    var name = $.trim($('#q-al-name').val()).toUpperCase();
    var type = $('#q-al-type').val() || 'network';
    var rawMembers = $.trim($('#q-al-members').val());
    var description = $.trim($('#q-al-desc').val()) || 'Local helper alias';
    var members = rawMembers.split(',').map(function (s) { return s.trim(); }).filter(Boolean);

    var ok = true;
    $('#q-al-name-field, #q-al-mem-field').removeClass('error');
    $('#q-al-name-err, #q-al-mem-err').attr('hidden', true);

    if (!v.isAliasName(name)) {
      $('#q-al-name-field').addClass('error');
      $('#q-al-name-err').text('Use 2–32 letters, digits, or underscores starting with a letter.').removeAttr('hidden');
      ok = false;
    } else if (name !== state.editingAliasName && state.aliases[name]) {
      $('#q-al-name-field').addClass('error');
      $('#q-al-name-err').text('An alias with this name already exists.').removeAttr('hidden');
      ok = false;
    }

    var membersValid = false;
    if (members.length >= 1 && members.length <= 32) {
      if (type === 'port') {
        membersValid = members.every(function (m) {
          return m.toLowerCase() !== 'any' && v.isPortSpec(m);
        });
      } else {
        membersValid = v.isAddressSpec(members.join(','), null);
      }
    }
    if (!membersValid) {
      $('#q-al-mem-field').addClass('error');
      $('#q-al-mem-err').text(type === 'port' ? 'Enter 1–32 ports or ranges (e.g. 80, 443, 8000-8080).' : 'Enter 1–32 valid IP or CIDR targets of the same IP family.').removeAttr('hidden');
      ok = false;
    }
    if (!ok) return;

    var origName = state.editingAliasName;
    var resolvedLiteral = members.join(',');
    Hive.services.firewall
      .saveAlias({ originalName: origName, name: name, type: type, members: members, description: description })
      .then(function () {
        if (Hive.store) {
          var matchName = origName || name;
          var rules = Hive.store.getState().firewallRules || [];
          var hasRefs = rules.some(function (r) {
            return r.source === matchName || r.destination === matchName || r.port === matchName || r.srcPort === matchName;
          });
          if (hasRefs) {
            Hive.store.stageMutation({ module: 'Firewall' }, function (st) {
              (st.firewallRules || []).forEach(function (r) {
                var touched = false;
                if (r.source === matchName) { r.source = name; touched = true; }
                if (r.destination === matchName) { r.destination = name; touched = true; }
                if (r.port === matchName) { r.port = name; touched = true; }
                if (r.srcPort === matchName) { r.srcPort = name; touched = true; }
                if (touched) r._aliasRev = resolvedLiteral;
              });
            });
          }
        }
        resetAliasForm();
        Hive.ui.notify({
          title: 'Alias Saved',
          message: 'Alias ' + name + ' updated.' + (hasRefs ? ' Referenced rules staged — click Apply to sync nftables.' : ''),
          type: 'success'
        });
      });
  }

  function renderModalsHtml() {
    var ifaceMenu = buildInterfaceItems(true);
    return (
      // Add / Edit Firewall Rule Modal
      '<div class="ui small modal" id="q-fw-rule-modal" role="dialog" aria-labelledby="q-fw-modal-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-fw-modal-title"><i data-lucide="shield" class="q-icon q-text-accent"></i><span id="q-fw-modal-heading">Add Firewall Rule</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="Close"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <form class="ui form" id="q-fw-rule-form" novalidate>' +
      '      <div class="three fields">' +
      '        <div class="field"><label>Traffic Scope (Chain)</label>' +
      '          <div class="ui fluid selection dropdown" id="q-fw-chain-dd" data-q-manual-init>' +
      '            <input type="hidden" id="q-fw-chain" value="forward"><i class="dropdown icon"></i><div class="text">Forward (LAN / WG ↔ WAN)</div>' +
      '            <div class="menu">' +
      '              <div class="item" data-value="outbound">Outbound (LAN + Router)</div>' +
      '              <div class="item" data-value="forward">Forward (LAN / WG ↔ WAN)</div>' +
      '              <div class="item" data-value="output">Output (Router Self)</div>' +
      '              <div class="item" data-value="input">Input (Inbound to Router)</div>' +
      '            </div>' +
      '          </div>' +
      '        </div>' +
      '        <div class="field"><label>Action</label>' +
      '          <div class="ui fluid selection dropdown" id="q-fw-action-dd">' +
      '            <input type="hidden" id="q-fw-action" value="block"><i class="dropdown icon"></i><div class="text">Block</div>' +
      '            <div class="menu">' +
      '              <div class="item" data-value="pass">Pass (Accept)</div>' +
      '              <div class="item" data-value="block">Block (Drop)</div>' +
      '              <div class="item" data-value="reject">Reject</div>' +
      '            </div>' +
      '          </div>' +
      '        </div>' +
      '        <div class="field"><label>Protocol</label>' +
      '          <div class="ui fluid selection dropdown" id="q-fw-proto-dd" data-q-manual-init>' +
      '            <input type="hidden" id="q-fw-proto" value="ANY"><i class="dropdown icon"></i><div class="text">ANY</div>' +
      '            <div class="menu">' +
      '              <div class="item" data-value="ANY">ANY (TCP / UDP / ICMP)</div>' +
      '              <div class="item" data-value="TCP">TCP</div>' +
      '              <div class="item" data-value="UDP">UDP</div>' +
      '              <div class="item" data-value="TCP+UDP">TCP + UDP</div>' +
      '              <div class="item" data-value="ICMP">ICMP</div>' +
      '              <div class="item" data-value="ICMPV6">ICMPv6</div>' +
      '            </div>' +
      '          </div>' +
      '        </div>' +
      '      </div>' +
      '      <div class="field">' +
      '        <label>Quick-Pick Connected Device (Optional — fills Source IP)</label>' +
      '        <div class="ui fluid search selection dropdown" id="q-fw-dev-dd" data-q-manual-init>' +
      '          <input type="hidden" id="q-fw-dev" value=""><i class="dropdown icon"></i>' +
      '          <div class="default text">Select a connected or reserved LAN device...</div>' +
      '          <div class="menu"></div>' +
      '        </div>' +
      '      </div>' +
      '      <div class="two fields">' +
      '        <div class="field required" id="q-fw-src-field"><label for="q-fw-src">Source IP / CIDR / Alias</label><input id="q-fw-src" type="text" class="q-mono" value="any" placeholder="any, 192.168.10.50, LAN_NET"><span class="q-field-error" id="q-fw-src-err" hidden>Enter any, a valid IP/CIDR, or a defined alias.</span></div>' +
      '        <div class="field required" id="q-fw-dst-field"><label for="q-fw-dst">Destination IP / CIDR / Alias</label><input id="q-fw-dst" type="text" class="q-mono" value="any" placeholder="any, 1.1.1.1, 2001:db8::/32"><span class="q-field-error" id="q-fw-dst-err" hidden>Enter any, a valid IP/CIDR, or a defined alias.</span></div>' +
      '      </div>' +
      '      <div class="two fields">' +
      '        <div class="field" id="q-fw-port-field"><label for="q-fw-port">Destination Port / Range</label><input id="q-fw-port" type="text" class="q-mono" value="any" placeholder="any, 443, 8000-8080"><span class="q-field-error" id="q-fw-port-err" hidden>Enter any, a port (1-65535), or a range (8000-8080).</span></div>' +
      '        <div class="field"><label for="q-fw-desc">Rule Name / Description</label><input id="q-fw-desc" type="text" placeholder="Block IoT camera WAN egress"></div>' +
      '      </div>' +
      '      <div class="field" style="padding:10px 12px;border-radius:var(--q-radius-sm);border:1px solid var(--q-border-subtle);background:var(--q-elevated);">' +
      '        <div class="q-collapsible-toggle-bar">' +
      '          <span style="font-size:12.5px;font-weight:600;color:var(--q-text);">Advanced Packet Matching (Interfaces, MAC, Source Port, ICMP, DSCP, Logging)</span>' +
      '          <button type="button" class="ui mini secondary button" id="q-fw-adv-match-toggle" aria-expanded="false"><span>Show Advanced</span></button>' +
      '        </div>' +
      '        <div id="q-fw-adv-match-body" hidden style="margin-top:12px;padding-top:12px;border-top:1px solid var(--q-border-subtle);">' +
      '          <div class="two fields">' +
      '            <div class="field"><label>Inbound Interface (Input / Forward)</label>' +
      '              <div class="ui fluid selection dropdown" id="q-fw-inif-dd">' +
      '                <input type="hidden" id="q-fw-inif" value=""><i class="dropdown icon"></i><div class="text">Any Interface</div>' +
      '                <div class="menu">' + ifaceMenu + '</div>' +
      '              </div>' +
      '            </div>' +
      '            <div class="field" id="q-fw-outif-wrap"><label>Outbound Interface (Forward / Output)</label>' +
      '              <div class="ui fluid selection dropdown" id="q-fw-outif-dd">' +
      '                <input type="hidden" id="q-fw-outif" value=""><i class="dropdown icon"></i><div class="text">Any Interface</div>' +
      '                <div class="menu">' + ifaceMenu + '</div>' +
      '              </div>' +
      '            </div>' +
      '          </div>' +
      '          <div class="two fields">' +
      '            <div class="field" id="q-fw-mac-field"><label for="q-fw-mac">Source MAC (Optional)</label><input id="q-fw-mac" type="text" class="q-mono" placeholder="AA:BB:CC:DD:EE:FF"><span class="q-field-error" id="q-fw-mac-err" hidden>Enter 1–32 valid MAC addresses.</span></div>' +
      '            <div class="field" id="q-fw-sport-field"><label for="q-fw-sport">Source Port / Range</label><input id="q-fw-sport" type="text" class="q-mono" value="any" placeholder="any, 1024-65535"><span class="q-field-error" id="q-fw-sport-err" hidden>Enter any, port, or range.</span></div>' +
      '          </div>' +
      '          <div class="two fields">' +
      '            <div class="field" id="q-fw-icmp-wrap">' +
      '              <label>ICMP / ICMPv6 Type</label>' +
      '              <div class="ui fluid selection dropdown" id="q-fw-icmptype-dd">' +
      '                <input type="hidden" id="q-fw-icmptype" value=""><i class="dropdown icon"></i><div class="text">Any ICMP Type</div>' +
      '                <div class="menu">' +
      '                  <div class="item" data-value="">Any ICMP Type</div>' +
      '                  <div class="item" data-value="echo-request">echo-request (Ping)</div>' +
      '                  <div class="item" data-value="echo-reply">echo-reply (Pong)</div>' +
      '                  <div class="item" data-value="destination-unreachable">destination-unreachable</div>' +
      '                  <div class="item" data-value="time-exceeded">time-exceeded (Traceroute)</div>' +
      '                  <div class="item" data-value="parameter-problem">parameter-problem</div>' +
      '                  <div class="item" data-value="packet-too-big" data-v6-only="1">packet-too-big (ICMPv6)</div>' +
      '                  <div class="item" data-value="nd-router-solicit" data-v6-only="1">nd-router-solicit (ICMPv6)</div>' +
      '                  <div class="item" data-value="nd-router-advert" data-v6-only="1">nd-router-advert (ICMPv6)</div>' +
      '                  <div class="item" data-value="nd-neighbor-solicit" data-v6-only="1">nd-neighbor-solicit (ICMPv6)</div>' +
      '                  <div class="item" data-value="nd-neighbor-advert" data-v6-only="1">nd-neighbor-advert (ICMPv6)</div>' +
      '                </div>' +
      '              </div>' +
      '            </div>' +
      '            <div class="field">' +
      '              <label>QoS DSCP Remarking</label>' +
      '              <div class="ui fluid selection dropdown" id="q-fw-dscp-dd">' +
      '                <input type="hidden" id="q-fw-dscp" value=""><i class="dropdown icon"></i><div class="text">No DSCP Change</div>' +
      '                <div class="menu">' +
      '                  <div class="item" data-value="">No DSCP Change</div>' +
      '                  <div class="item" data-value="ef">EF — Voice / Gaming (CAKE Voice Tin)</div>' +
      '                  <div class="item" data-value="cs4">CS4 — Real-Time Video</div>' +
      '                  <div class="item" data-value="af41">AF41 — Multimedia Streaming</div>' +
      '                  <div class="item" data-value="cs3">CS3 — Call Signaling</div>' +
      '                  <div class="item" data-value="af21">AF21 — Low-Latency Data</div>' +
      '                  <div class="item" data-value="cs0">CS0 — Best Effort Reset</div>' +
      '                  <div class="item" data-value="cs1">CS1 — Scavenger / Bulk (CAKE Bulk Tin)</div>' +
      '                </div>' +
      '              </div>' +
      '            </div>' +
      '          </div>' +
      '          <div class="field" style="margin-bottom:0;"><div class="ui toggle checkbox" id="q-fw-log-chk"><input type="checkbox" id="q-fw-log"><label for="q-fw-log">Log matched packets (rate-limited)</label></div></div>' +
      '        </div>' +
      '      </div>' +
      '      <div class="field" id="q-fw-sched-field" style="padding:10px 12px;border-radius:var(--q-radius-sm);border:1px solid var(--q-border-subtle);background:var(--q-elevated);">' +
      '        <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;">' +
      '          <div class="ui toggle checkbox" id="q-fw-sched-en-chk"><input type="checkbox" id="q-fw-sched-en"><label for="q-fw-sched-en" style="font-weight:600;">Enable Time Schedule (Active Window &amp; Days)</label></div>' +
      '          <div id="q-fw-sched-presets" style="display:flex;gap:4px;" hidden>' +
      '            <button type="button" class="ui mini basic button q-fw-day-preset" data-days="Monday,Tuesday,Wednesday,Thursday,Friday">Weekdays</button>' +
      '            <button type="button" class="ui mini basic button q-fw-day-preset" data-days="Saturday,Sunday">Weekends</button>' +
      '            <button type="button" class="ui mini button q-btn-ghost q-fw-day-preset" data-days="">Clear</button>' +
      '          </div>' +
      '        </div>' +
      '        <div id="q-fw-sched-body" style="margin-top:10px;" hidden>' +
      '          <div class="three fields" style="margin-bottom:6px;align-items:center;">' +
      '            <div class="field"><label for="q-fw-start">Start Time (24h)</label><input id="q-fw-start" type="time" class="q-mono"></div>' +
      '            <div class="field"><label for="q-fw-stop">Stop Time (24h)</label><input id="q-fw-stop" type="time" class="q-mono"></div>' +
      '            <div class="field"><label>Active Days (empty = every day)</label>' +
      '              <div class="q-weekday-row" id="q-fw-weekdays">' +
      '                <span class="q-weekday-chip" data-day="Monday" tabindex="0" role="checkbox" aria-checked="false">Mon</span>' +
      '                <span class="q-weekday-chip" data-day="Tuesday" tabindex="0" role="checkbox" aria-checked="false">Tue</span>' +
      '                <span class="q-weekday-chip" data-day="Wednesday" tabindex="0" role="checkbox" aria-checked="false">Wed</span>' +
      '                <span class="q-weekday-chip" data-day="Thursday" tabindex="0" role="checkbox" aria-checked="false">Thu</span>' +
      '                <span class="q-weekday-chip" data-day="Friday" tabindex="0" role="checkbox" aria-checked="false">Fri</span>' +
      '                <span class="q-weekday-chip" data-day="Saturday" tabindex="0" role="checkbox" aria-checked="false">Sat</span>' +
      '                <span class="q-weekday-chip" data-day="Sunday" tabindex="0" role="checkbox" aria-checked="false">Sun</span>' +
      '              </div>' +
      '            </div>' +
      '          </div>' +
      '          <span class="q-field-error" id="q-fw-sched-err" hidden>Provide both Start and Stop times as distinct 24-hour HH:MM values (e.g. 22:00 to 07:00).</span>' +
      '        </div>' +
      '      </div>' +
      '      <div class="field" style="margin-bottom:0;">' +
      '        <div class="ui toggle checkbox" id="q-fw-enabled-chk"><input type="checkbox" id="q-fw-enabled" checked><label for="q-fw-enabled">Rule enabled</label></div>' +
      '      </div>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions">' +
      '    <button type="button" class="ui secondary cancel button">Cancel</button>' +
      '    <button type="button" class="ui primary button" id="q-fw-save-btn">Save Rule</button>' +
      '  </div>' +
      '</div>' +

      // Local Helper Aliases Modal
      '<div class="ui modal" id="q-fw-aliases-modal" role="dialog" aria-labelledby="q-fw-aliases-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-fw-aliases-title"><i data-lucide="tag" class="q-icon q-text-accent"></i><span>Local Helper Aliases</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="Close"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <p class="q-text-secondary" style="margin-bottom:var(--q-space-3);">Reusable network, host, and port shortcuts expanded to concrete IPs/ports when rules are applied. Alias definitions are saved on the router (<code>state.json</code>) across devices and included in configuration backups.</p>' +
      '    <div class="q-table-wrap" style="margin-bottom:var(--q-space-4);"><table class="ui compact striped table"><thead><tr><th>Alias</th><th>Type</th><th>Target</th><th>Purpose</th><th style="width:78px;">Edit</th></tr></thead><tbody id="q-fw-aliases-tbody"></tbody></table></div>' +
      '    <form class="ui form" id="q-al-form" novalidate style="padding-top:var(--q-space-3);border-top:1px solid var(--q-border-subtle);">' +
      '      <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:var(--q-space-3);">' +
      '        <strong id="q-al-form-title" style="color:var(--q-text);">Add Local Helper Alias</strong>' +
      '        <button type="button" class="ui mini button q-btn-ghost" id="q-al-cancel-edit" hidden>Cancel Edit</button>' +
      '      </div>' +
      '      <div class="three fields">' +
      '        <div class="field required" id="q-al-name-field"><label for="q-al-name">Alias Name</label><input id="q-al-name" type="text" class="q-mono" placeholder="NAS_HOST"><span class="q-field-error" id="q-al-name-err" hidden>Use 2–32 letters, digits, or underscores.</span></div>' +
      '        <div class="field"><label>Type</label><div class="ui fluid selection dropdown" id="q-al-type-dd"><input type="hidden" id="q-al-type" value="network"><i class="dropdown icon"></i><div class="text">network</div><div class="menu"><div class="item" data-value="network">network (CIDR)</div><div class="item" data-value="host">host (IP)</div><div class="item" data-value="port">port (Port / Range)</div></div></div></div>' +
      '        <div class="field required" id="q-al-mem-field"><label for="q-al-members">Target Value</label><input id="q-al-members" type="text" class="q-mono" placeholder="192.168.10.20 or 8000-8080"><span class="q-field-error" id="q-al-mem-err" hidden>Enter a valid IP/CIDR or port/range.</span></div>' +
      '      </div>' +
      '      <div style="display:flex;align-items:end;gap:12px;flex-wrap:wrap;">' +
      '        <div class="field" style="flex:1;min-width:220px;margin:0;"><label for="q-al-desc">Description</label><input id="q-al-desc" type="text" placeholder="Home NAS server"></div>' +
      '        <button type="submit" class="ui primary small button" id="q-al-save-btn" style="height:38px;">Save Alias</button>' +
      '      </div>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions"><button type="button" class="ui secondary cancel button">Close</button></div>' +
      '</div>' +

      // Raw Custom .nft & Live Ruleset Inspector Modal
      '<div class="ui modal" id="q-fw-raw-modal" role="dialog" aria-labelledby="q-fw-raw-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-fw-raw-title"><i data-lucide="file-code" class="q-icon q-text-accent"></i><span>Advanced Policy Rules &amp; Active Ruleset</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="Close"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content" id="q-fw-raw-tabs-ctx">' +
      '    <div class="ui secondary pointing menu" data-tab-context="#q-fw-raw-tabs-ctx" style="margin-bottom:var(--q-space-3);">' +
      '      <a class="item active" data-tab="dropin">Advanced Policy Statements</a>' +
      '      <a class="item" data-tab="ruleset" id="q-fw-load-ruleset-tab">Active Kernel Ruleset</a>' +
      '    </div>' +
      '    <div class="ui tab active q-tab-plain" data-tab="dropin">' +
      '      <p class="q-text-secondary" style="margin-bottom:var(--q-space-3);">Syntax-validated atomically prior to activation and protected by the 60-second automatic rollback safeguard.</p>' +
      '      <div class="ui form"><div class="field"><textarea id="q-fw-raw-editor" rows="12" class="q-mono" placeholder="# Optional custom nftables policy statements"></textarea></div></div>' +
      '      <div style="display:flex;justify-content:flex-end;margin-top:var(--q-space-3);">' +
      '        <button type="button" class="ui primary small button" id="q-fw-raw-save-btn"><i data-lucide="check" class="q-icon q-icon-sm"></i><span>Validate &amp; Apply Drop-In</span></button>' +
      '      </div>' +
      '    </div>' +
      '    <div class="ui tab q-tab-plain" data-tab="ruleset">' +
      '      <pre class="q-code-block" id="q-fw-ruleset-pre" style="max-height:380px;">Loading active kernel ruleset...</pre>' +
      '    </div>' +
      '  </div>' +
      '  <div class="actions"><button type="button" class="ui secondary cancel button">Close</button></div>' +
      '</div>'
    );
  }

  function renderTogglesCard() {
    if (!state.$root) return;
    var cfg = state.config || {};
    $('#q-fw-offload-chk').checkbox(cfg.flowOffload ? 'set checked' : 'set unchecked');
    $('#q-fw-tdns-chk').checkbox(cfg.transparentDns ? 'set checked' : 'set unchecked');
    $('#q-fw-wanping-chk').checkbox(cfg.blockWanPing ? 'set checked' : 'set unchecked');
    $('#q-fw-wgexp-chk').checkbox(cfg.exposeWireguard ? 'set checked' : 'set unchecked');
    $('#q-fw-wgport').val(cfg.wireguardPort || 51820);
    state.$root.find('[data-posture-tile="offload"]').toggleClass('is-enabled', Boolean(cfg.flowOffload));
    state.$root.find('[data-posture-tile="tdns"]').toggleClass('is-enabled', Boolean(cfg.transparentDns));
    state.$root.find('[data-posture-tile="wanping"]').toggleClass('is-enabled', Boolean(cfg.blockWanPing));
    state.$root.find('[data-posture-tile="wgexp"]').toggleClass('is-enabled', Boolean(cfg.exposeWireguard));

    var $badge = state.$root.find('#q-fw-offload-badge');
    var stFull = Hive.store ? Hive.store.getState() : {};
    var sqmOn = Boolean(stFull.sqm && stFull.sqm.enabled);
    var wgClientOn = Boolean((stFull.interfaces || []).some(function (i) { return i && i.device === 'wg1' && i.status === 'up'; }));
    var wanMode = String((stFull.wanConfig && stFull.wanConfig.mode) || 'dhcp').toLowerCase();
    var isPpp = wanMode === 'pppoe' || wanMode === 'ont_vlan';
    if (cfg.offloadActive) {
      $badge.attr('class', 'ui label q-status-success q-mono').text('Fastpath Active');
    } else if (cfg.flowOffload && sqmOn) {
      $badge.attr('class', 'ui label q-status-warning q-mono').text('Paused (SQM Active)');
    } else if (cfg.flowOffload && wgClientOn) {
      $badge.attr('class', 'ui label q-status-warning q-mono').text('Paused (VPN Client Active)');
    } else if (cfg.flowOffload && isPpp) {
      $badge.attr('class', 'ui label q-status-warning q-mono').text('Bypassed (PPPoE WAN)');
    } else if (cfg.flowOffload) {
      $badge.attr('class', 'ui label q-status-warning q-mono').text('Configured (Pending)');
    } else {
      $badge.attr('class', 'ui label q-badge-square q-mono').text('Offload Disabled');
    }

    var $v6Badge = state.$root.find('#q-fw-ipv6-badge');
    if ($v6Badge.length) {
      var v6Cfg = stFull.ipv6Config || {};
      var v6On = Boolean(v6Cfg.enabled || v6Cfg.ipv6Pd || v6Cfg.radvdEnabled);
      if (v6On) {
        $v6Badge
          .attr('class', 'ui mini label q-status-info q-badge-square q-mono')
          .attr('title', 'IPv6 active — RFC 4890/6092 stateful WAN drop, RFC 5095 RH0 drop, NDP HopLimit=255, WAN bogon filter, and accept_ra=0 enforced')
          .text('IPv6 Shield: Stateful · RH0 · NDP HL=255');
      } else {
        $v6Badge
          .attr('class', 'ui mini label q-badge-square q-mono')
          .attr('title', 'IPv6 is opt-in and disabled by default — all WAN and forwarded IPv6 traffic is blocked by the firewall gate. Enable in Network → Interfaces.')
          .text('IPv6: Disabled (Blocked)');
      }
    }
  }

  function renderTable() {
    if (!state.$root) return;
    var rows = getFilteredRules();
    var fmt = Hive.format;
    var esc = fmt.escapeHtml;

    var $policy = state.$root.find('#q-fw-zone-policy');
    if (state.activeChain === 'all') {
      $policy.html('Showing all chains · <strong class="q-mono">' + rows.length + ' custom rules</strong>');
    } else if (state.activeChain === 'input') {
      $policy.html('Router Input Policy · WAN Default: <span class="ui label q-status-danger q-badge-square q-mono">DROP</span> · LAN: <span class="ui label q-status-success q-badge-square q-mono">ALLOW</span>');
    } else if (state.activeChain === 'output') {
      $policy.html('Router Output Policy · Filters traffic originating from the router itself');
    } else if (state.activeChain === 'outbound') {
      $policy.html('Global Outbound Policy · Enforced on both LAN/VPN transit (Forward) and Router (Output)');
    } else {
      $policy.html('Transit Forward Policy · Evaluated prior to default LAN/VPN outbound allow');
    }

    var counts = { all: state.rules.length, outbound: 0, forward: 0, output: 0, input: 0 };
    state.rules.forEach(function (r) {
      var ch = (r.chain === 'forward' || r.chain === 'output' || r.chain === 'outbound') ? r.chain : 'input';
      counts[ch] += 1;
    });
    Object.keys(counts).forEach(function (k) {
      state.$root.find('[data-chain-count="' + k + '"]').text(counts[k]);
    });

    var isFiltered = Boolean(state.search) || state.actionFilter !== 'all';
    var $hint = state.$root.find('#q-fw-dnd-hint');
    if (isFiltered) {
      $hint.addClass('is-locked').html('<i data-lucide="lock" class="q-icon" style="width:12px;height:12px;"></i><span>Clear filters to drag &amp; reorder</span>');
    } else {
      $hint.removeClass('is-locked').html('<i data-lucide="grip-vertical" class="q-icon" style="width:12px;height:12px;"></i><span>Drag rows to reorder priority</span>');
    }

    var $tbody = state.$root.find('#q-fw-tbody');
    $tbody.find('[data-q-popup]').popup('destroy');

    if (!rows.length) {
      $tbody.html(Hive.ui.renderEmptyRow({
        colspan: 10,
        icon: 'shield-check',
        title: 'No custom firewall rules in this view',
        message: 'NetBee base hardened nftables protection remains active. Add a custom rule to allow, block, or schedule specific traffic.',
        ctaLabel: 'Add Rule',
        ctaTrigger: '#q-fw-add-btn'
      }));
      if (Hive.icons) Hive.icons.render(state.$root[0]);
      return;
    }

    function fmtHitBytes(b) {
      var n = Number(b || 0);
      if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB';
      if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
      if (n >= 1024) return (n / 1024).toFixed(0) + ' KB';
      return n + ' B';
    }

    var canDrag = !isFiltered && rows.length > 1;
    var html = rows
      .map(function (r, idx) {
        var rowClasses = [];
        if (canDrag) rowClasses.push('q-fw-draggable');
        if (!r.enabled) rowClasses.push('q-rule-disabled');
        if (state.matchedRuleId === r.id) rowClasses.push('q-rule-matched');
        if (state.lastReorderedId === r.id) rowClasses.push('q-rule-reordered');

        var handleAttrs = canDrag
          ? 'tabindex="0" role="button" title="Drag to reorder (or press Arrow Up / Down)" aria-label="Reorder rule ' + esc(r.id) + '"'
          : 'tabindex="-1" aria-disabled="true"';

        var chLabel = (r.chain || 'input').toUpperCase();
        var chCls = r.chain === 'outbound' ? 'q-status-info' : (r.chain === 'forward' ? 'q-net-vpn' : (r.chain === 'output' ? 'q-net-lan' : 'q-net-wan'));
        var ifSummary = (r.chain === 'output' || r.chain === 'outbound')
          ? (r.outIface ? ('→ ' + esc(r.outIface)) : 'any')
          : (r.inIface ? esc(r.inIface) : 'any');
        if (r.chain === 'forward' && r.outIface) {
          ifSummary += ' → ' + esc(r.outIface);
        }

        var protoHtml = esc(r.protocol) + (r.icmpType ? '<span class="q-rule-desc q-mono">' + esc(r.icmpType) + '</span>' : '');
        var srcHtml =
          formatEndpoint(r.source) +
          (r.srcPort && r.srcPort !== 'any' ? ' <span class="q-text-muted">:</span> ' + formatEndpoint(r.srcPort) : '') +
          (r.srcMac ? '<span class="q-rule-desc q-mono">MAC ' + esc(r.srcMac) + '</span>' : '');
        var extraBadges = '';
        if (r.setDscp) {
          extraBadges += ' <span class="ui mini label q-status-info q-badge-square q-mono">DSCP ' + esc(String(r.setDscp).toUpperCase()) + '</span>';
        }
        if ((r.weekdays && r.weekdays.length) || (r.startTime && r.stopTime)) {
          var dayShort = (r.weekdays || []).map(function (w) { return String(w).slice(0, 3); }).join(',');
          var timeLbl = (r.startTime && r.stopTime) ? (r.startTime + '–' + r.stopTime) : '';
          extraBadges += ' <span class="ui mini label q-badge-square q-mono" title="Time-scheduled rule">' + esc((dayShort ? dayShort + ' ' : '') + timeLbl) + '</span>';
        }

        var ctr = (state.counters && state.counters[r.id]) || null;
        var pkts = ctr ? Number(ctr.packets || 0) : 0;
        var hitHtml = pkts > 0
          ? '<span class="q-mono ' + (r.action === 'pass' ? 'q-text-success' : 'q-text-warning') + '" style="font-weight:600;">' + fmt.number(pkts) + '</span>' +
            '<span class="q-rule-desc q-mono">' + esc(fmtHitBytes(ctr.bytes)) + '</span>'
          : '<span class="q-mono q-text-muted">0</span>';

        var touchReorderHtml = canDrag
          ? '<span class="q-touch-reorder-btns">' +
            '  <button type="button" class="ui mini icon button q-btn-ghost q-fw-move-btn" data-id="' + esc(r.id) + '" data-dir="up"' + (idx === 0 ? ' disabled' : '') + ' title="Move rule up" aria-label="Move rule ' + esc(r.id) + ' up"><i data-lucide="arrow-up" class="q-icon q-icon-sm"></i></button>' +
            '  <button type="button" class="ui mini icon button q-btn-ghost q-fw-move-btn" data-id="' + esc(r.id) + '" data-dir="down"' + (idx === rows.length - 1 ? ' disabled' : '') + ' title="Move rule down" aria-label="Move rule ' + esc(r.id) + ' down"><i data-lucide="arrow-down" class="q-icon q-icon-sm"></i></button>' +
            '</span>'
          : '';

        return (
          '<tr class="' + rowClasses.join(' ') + '" data-rule-id="' + esc(r.id) + '"' + (canDrag ? ' draggable="true"' : ' draggable="false"') + '>' +
          '  <td>' +
          '    <div class="q-order-cell">' +
          '      <span class="q-drag-handle' + (canDrag ? '' : ' is-disabled') + '" data-id="' + esc(r.id) + '" ' + handleAttrs + '>' +
          '        <i data-lucide="grip-vertical" class="q-icon q-icon-sm"></i>' +
          '      </span>' +
          '      <span class="q-order-badge">#' + (idx + 1) + '</span>' +
                 touchReorderHtml +
          '    </div>' +
          '  </td>' +
          '  <td><span class="ui label ' + fmt.actionBadgeClass(r.action) + ' q-badge-square q-mono">' + esc(r.action.toUpperCase()) + '</span></td>' +
          '  <td><span class="ui label ' + chCls + ' q-badge-square q-mono">' + esc(chLabel) + '</span><span class="q-rule-desc q-mono">' + ifSummary + '</span></td>' +
          '  <td class="q-mono">' + protoHtml + '</td>' +
          '  <td>' + srcHtml + '</td>' +
          '  <td>' + formatEndpoint(r.destination) + (r.port && r.port !== 'any' ? ' <span class="q-text-muted">:</span> ' + formatEndpoint(r.port) : '') + extraBadges + '<span class="q-rule-desc">' + esc(r.description) + '</span></td>' +
          '  <td>' + hitHtml + '</td>' +
          '  <td class="q-mono q-text-secondary">' + (r.log ? '<span class="ui mini label q-badge-square q-status-warning">LOG</span>' : '<span class="q-text-muted">—</span>') + '</td>' +
          '  <td><div class="ui fitted toggle checkbox q-fw-toggle" data-id="' + esc(r.id) + '"><input type="checkbox"' + (r.enabled ? ' checked' : '') + ' aria-label="Toggle rule ' + esc(r.id) + '"><label></label></div></td>' +
          '  <td>' +
          '    <div class="q-row-actions">' +
          '      <button type="button" class="ui mini icon button q-btn-ghost q-fw-edit-btn" data-id="' + esc(r.id) + '" title="Edit rule" aria-label="Edit rule ' + esc(r.id) + '"><i data-lucide="pencil" class="q-icon q-icon-sm"></i></button>' +
          '      <button type="button" class="ui mini icon button q-btn-ghost q-fw-del-btn" data-id="' + esc(r.id) + '" title="Delete rule" aria-label="Delete rule ' + esc(r.id) + '"><i data-lucide="trash-2" class="q-icon q-icon-sm q-text-danger"></i></button>' +
          '    </div>' +
          '  </td>' +
          '</tr>'
        );
      })
      .join('');

    $tbody.html(html);
    if (Hive.icons) Hive.icons.render();
    if (Hive.ui) Hive.ui.init($tbody);

    if (state.refocusHandleId) {
      var targetId = state.refocusHandleId;
      state.refocusHandleId = null;
      $tbody.find('tr[data-rule-id]').filter(function () { return $(this).attr('data-rule-id') === targetId; }).find('.q-drag-handle').trigger('focus');
    }
  }

  function syncRuleProtoAndChain(proto, chain) {
    var p = String(proto !== undefined ? proto : ($('#q-fw-proto').val() || 'TCP')).toUpperCase();
    var c = String(chain !== undefined ? chain : ($('#q-fw-chain').val() || 'input')).toLowerCase();
    var hasPort = p === 'TCP' || p === 'UDP' || p === 'TCP+UDP';
    var isIcmp = p === 'ICMP' || p === 'ICMPV6';
    var $port = $('#q-fw-port');
    var $sport = $('#q-fw-sport');
    $port.prop('disabled', !hasPort);
    $sport.prop('disabled', !hasPort);
    if (!hasPort) {
      $port.val('any');
      $sport.val('any');
    }

    var $icmpDd = $('#q-fw-icmptype-dd');
    if (isIcmp) {
      $icmpDd.removeClass('disabled');
      $icmpDd.find('.menu .item[data-v6-only="1"]').toggle(p === 'ICMPV6');
      if (p === 'ICMP' && $icmpDd.find('.menu .item[data-value="' + ($('#q-fw-icmptype').val() || '') + '"]').attr('data-v6-only') === '1') {
        $icmpDd.dropdown('set exactly', '');
      }
    } else {
      $icmpDd.dropdown('set exactly', '').addClass('disabled');
    }

    var $inDd = $('#q-fw-inif-dd');
    var $outDd = $('#q-fw-outif-dd');
    var $macInput = $('#q-fw-mac');
    var allowIn = c === 'input' || c === 'forward';
    var allowOut = c === 'forward' || c === 'output' || c === 'outbound';
    if (allowIn) {
      $inDd.removeClass('disabled');
      $macInput.prop('disabled', false);
    } else {
      $inDd.dropdown('set exactly', '').addClass('disabled');
      $macInput.val('').prop('disabled', true);
    }
    if (allowOut) {
      $outDd.removeClass('disabled');
    } else {
      $outDd.dropdown('set exactly', '').addClass('disabled');
    }
  }

  function setWeekdayChips(days) {
    var set = {};
    (days || []).forEach(function (d) { set[d] = true; });
    $('#q-fw-weekdays .q-weekday-chip').each(function () {
      var $chip = $(this);
      var active = Boolean(set[$chip.attr('data-day')]);
      $chip.toggleClass('is-active', active).attr('aria-checked', String(active));
    });
  }

  function readWeekdayChips() {
    var out = [];
    $('#q-fw-weekdays .q-weekday-chip.is-active').each(function () {
      out.push($(this).attr('data-day'));
    });
    return out;
  }

  function syncScheduleToggle(enabled) {
    var on = enabled !== undefined ? Boolean(enabled) : $('#q-fw-sched-en').is(':checked');
    $('#q-fw-sched-body').prop('hidden', !on);
    $('#q-fw-sched-presets').prop('hidden', !on);
    if (!on) {
      $('#q-fw-sched-field').removeClass('error');
      $('#q-fw-sched-err').attr('hidden', true);
    }
  }

  function populateRuleDevicePicker() {
    var $dd = $('#q-fw-dev-dd');
    if (!$dd.length || !Hive.store) return;
    var esc = Hive.format.escapeHtml;
    var st = Hive.store.getState();
    var seen = {};
    var items = ['<div class="item" data-value="">Any / Enter IP manually</div>'];
    var addDev = function (ip, label, tag) {
      var cleanIp = String(ip || '').trim();
      if (!cleanIp || seen[cleanIp]) return;
      seen[cleanIp] = true;
      var nameTxt = label && label !== cleanIp ? (label + ' — ' + cleanIp) : cleanIp;
      items.push('<div class="item" data-value="' + esc(cleanIp) + '">' + esc(nameTxt) + (tag ? ' <span class="ui mini label">' + esc(tag) + '</span>' : '') + '</div>');
    };
    ((st.dhcp && st.dhcp.reservations) || []).forEach(function (r) { addDev(r.ip, r.hostname, 'Static'); });
    ((st.dhcp && st.dhcp.leases) || []).forEach(function (l) { addDev(l.ip, l.hostname, 'DHCP'); });
    (st.neighbors || []).forEach(function (n) {
      if (n.ip && n.ip.indexOf(':') === -1) addDev(n.ip, n.hostname || n.mac, 'LAN');
    });
    $dd.find('.menu').html(items.join(''));
    if (!$dd.data('moduleDropdown')) {
      $dd.dropdown({
        fullTextSearch: true,
        onChange: function (val) {
          if (val) {
            $('#q-fw-src').val(val);
            $('#q-fw-src-field').removeClass('error');
            $('#q-fw-src-err').attr('hidden', true);
          }
        }
      });
    } else {
      $dd.dropdown('refresh');
    }
  }

  function openRuleModal(id) {
    state.editingId = id || null;
    var r = id ? state.rules.find(function (x) { return x.id === id; }) : null;
    var defaultChain = (state.activeChain === 'input' || state.activeChain === 'forward' || state.activeChain === 'output' || state.activeChain === 'outbound')
      ? state.activeChain
      : 'forward';
    var chain = r ? (r.chain || 'input') : defaultChain;
    var proto = r ? r.protocol : 'ANY';

    populateRuleDevicePicker();
    $('#q-fw-dev-dd').dropdown('clear');
    $('#q-fw-modal-heading').text(r ? 'Edit Firewall Rule (' + r.id + ')' : 'Add Firewall Rule');
    $('#q-fw-chain-dd')
      .dropdown({ onChange: function (val) { syncRuleProtoAndChain(undefined, val); } })
      .dropdown('set selected', chain);
    $('#q-fw-action-dd').dropdown('set selected', r ? r.action : 'block');
    $('#q-fw-proto-dd')
      .dropdown({ onChange: function (val) { syncRuleProtoAndChain(val, undefined); } })
      .dropdown('set selected', proto);

    $('#q-fw-inif-dd').dropdown('set selected', r ? (r.inIface || '') : (chain === 'input' ? 'eth1' : ''));
    $('#q-fw-outif-dd').dropdown('set selected', r && (chain === 'forward' || chain === 'output' || chain === 'outbound') ? (r.outIface || '') : '');

    $('#q-fw-src').val(r ? r.source : 'any');
    $('#q-fw-dst').val(r ? r.destination : 'any');
    $('#q-fw-mac').val(r ? (r.srcMac || '') : '');
    $('#q-fw-sport').val(r ? (r.srcPort || 'any') : 'any');
    $('#q-fw-port').val(r ? r.port : 'any');
    $('#q-fw-icmptype-dd').dropdown('set exactly', r ? (r.icmpType || '') : '');
    $('#q-fw-dscp-dd').dropdown('set exactly', r ? (r.setDscp || '') : '');
    $('#q-fw-start').val(r ? (r.startTime || '') : '');
    $('#q-fw-stop').val(r ? (r.stopTime || '') : '');
    setWeekdayChips(r ? (r.weekdays || []) : []);
    var hasSched = Boolean(r && ((r.startTime && r.stopTime) || (r.weekdays && r.weekdays.length)));
    $('#q-fw-sched-en-chk').checkbox(hasSched ? 'set checked' : 'set unchecked');
    syncScheduleToggle(hasSched);
    syncRuleProtoAndChain(proto, chain);

    $('#q-fw-desc').val(r ? r.description : '');
    $('#q-fw-log-chk').checkbox(r && r.log ? 'set checked' : 'set unchecked');
    $('#q-fw-enabled-chk').checkbox(!r || r.enabled ? 'set checked' : 'set unchecked');

    var hasAdvMatch = Boolean(
      r && (
        r.srcMac ||
        (r.srcPort && r.srcPort !== 'any') ||
        r.icmpType ||
        r.setDscp ||
        r.inIface ||
        r.outIface ||
        r.log
      )
    );
    $('#q-fw-adv-match-body').prop('hidden', !hasAdvMatch);
    $('#q-fw-adv-match-toggle')
      .attr('aria-expanded', String(hasAdvMatch))
      .find('span')
      .text(hasAdvMatch ? 'Hide Advanced' : 'Show Advanced');

    $('#q-fw-src-field, #q-fw-dst-field, #q-fw-mac-field, #q-fw-sport-field, #q-fw-port-field, #q-fw-sched-field').removeClass('error');
    $('#q-fw-src-err, #q-fw-dst-err, #q-fw-mac-err, #q-fw-sport-err, #q-fw-port-err, #q-fw-sched-err').attr('hidden', true);

    Hive.ui.openModal('#q-fw-rule-modal');
  }

  function saveRuleModal() {
    var v = Hive.validators;
    var chain = $('#q-fw-chain').val() || 'outbound';
    var action = $('#q-fw-action').val() || 'block';
    var protocol = ($('#q-fw-proto').val() || 'ANY').toUpperCase();
    var inIface = (chain === 'input' || chain === 'forward') ? ($('#q-fw-inif').val() || '') : '';
    var outIface = (chain === 'forward' || chain === 'output' || chain === 'outbound') ? ($('#q-fw-outif').val() || '') : '';
    var srcMac = (chain === 'input' || chain === 'forward') ? $.trim($('#q-fw-mac').val()) : '';
    var source = $.trim($('#q-fw-src').val()) || 'any';
    var destination = $.trim($('#q-fw-dst').val()) || 'any';
    var hasPort = protocol === 'TCP' || protocol === 'UDP' || protocol === 'TCP+UDP';
    var isIcmp = protocol === 'ICMP' || protocol === 'ICMPV6';
    var srcPort = hasPort ? ($.trim($('#q-fw-sport').val()) || 'any') : 'any';
    var port = hasPort ? ($.trim($('#q-fw-port').val()) || 'any') : 'any';
    var icmpType = isIcmp ? ($('#q-fw-icmptype').val() || '') : '';
    var setDscp = $('#q-fw-dscp').val() || '';
    var schedEnabled = $('#q-fw-sched-en').is(':checked');
    var startTime = schedEnabled ? $.trim($('#q-fw-start').val()) : '';
    var stopTime = schedEnabled ? $.trim($('#q-fw-stop').val()) : '';
    var weekdays = schedEnabled ? readWeekdayChips() : [];
    var description = $.trim($('#q-fw-desc').val()) || (action.toUpperCase() + ' ' + protocol + ' rule');
    var log = $('#q-fw-log').is(':checked');
    var enabled = $('#q-fw-enabled').is(':checked');

    var ok = true;
    $('#q-fw-src-field, #q-fw-dst-field, #q-fw-mac-field, #q-fw-sport-field, #q-fw-port-field, #q-fw-sched-field').removeClass('error');
    $('#q-fw-src-err, #q-fw-dst-err, #q-fw-mac-err, #q-fw-sport-err, #q-fw-port-err, #q-fw-sched-err').attr('hidden', true);

    if (!v.isAddressSpec(source, state.aliases)) {
      $('#q-fw-src-field').addClass('error');
      $('#q-fw-src-err').text('Enter any, a valid IP/CIDR, or a defined alias.').removeAttr('hidden');
      ok = false;
    }
    if (!v.isAddressSpec(destination, state.aliases)) {
      $('#q-fw-dst-field').addClass('error');
      $('#q-fw-dst-err').text('Enter any, a valid IP/CIDR, or a defined alias.').removeAttr('hidden');
      ok = false;
    }
    if (srcMac && !v.isMacSpec(srcMac)) {
      $('#q-fw-mac-field').addClass('error');
      $('#q-fw-mac-err').removeAttr('hidden');
      ok = false;
    }

    var resSrc = resolveSingleAddr(source, state.aliases);
    var resDst = resolveSingleAddr(destination, state.aliases);
    if (ok && resSrc && resDst && v.isIPv6(resSrc) !== v.isIPv6(resDst)) {
      $('#q-fw-dst-field').addClass('error');
      $('#q-fw-dst-err').text('Source and destination must use the same IP family (IPv4 or IPv6).').removeAttr('hidden');
      ok = false;
    }
    if (ok && protocol === 'ICMPV6' && ((resSrc && !v.isIPv6(resSrc)) || (resDst && !v.isIPv6(resDst)))) {
      $('#q-fw-src-field').addClass('error');
      $('#q-fw-src-err').text('ICMPv6 cannot be combined with IPv4 addresses.').removeAttr('hidden');
      ok = false;
    }
    if (hasPort && !v.isPortSpec(srcPort, state.aliases)) {
      $('#q-fw-sport-field').addClass('error');
      $('#q-fw-sport-err').removeAttr('hidden');
      ok = false;
    }
    if (hasPort && !v.isPortSpec(port, state.aliases)) {
      $('#q-fw-port-field').addClass('error');
      $('#q-fw-port-err').text('Enter any, ports/ranges (80, 443, 8000-8080), or a port alias.').removeAttr('hidden');
      ok = false;
    }
    if ((startTime !== '') !== (stopTime !== '') || (startTime && (!v.isTimeHHMM(startTime) || !v.isTimeHHMM(stopTime) || startTime === stopTime))) {
      $('#q-fw-sched-field').addClass('error');
      $('#q-fw-sched-err').removeAttr('hidden');
      ok = false;
    }
    if (!ok) return;

    if (srcMac) {
      srcMac = srcMac
        .split(',')
        .map(function (m) { return m.trim().replace(/-/g, ':').toLowerCase(); })
        .filter(Boolean)
        .join(',');
    }

    var stRef = Hive.store ? Hive.store.getState() : {};
    var lanIf = (stRef.lanConfig && stRef.lanConfig.interface) || 'eth0';
    var wgIf = (stRef.vpn && stRef.vpn.wireguard && stRef.vpn.wireguard.iface) || 'wg0';
    var zone = inIface === lanIf ? 'lan' : inIface === wgIf ? 'vpn' : 'wan';

    Hive.services.firewall
      .saveRule({
        id: state.editingId,
        chain: chain,
        inIface: inIface,
        outIface: outIface,
        zone: zone,
        action: action,
        protocol: protocol,
        srcMac: srcMac,
        source: source,
        srcPort: srcPort,
        destination: destination,
        port: port,
        icmpType: icmpType,
        setDscp: setDscp,
        weekdays: weekdays,
        startTime: startTime,
        stopTime: stopTime,
        log: log,
        enabled: enabled,
        description: description
      })
      .then(function () {
        $('#q-fw-rule-modal').modal('hide');
        Hive.ui.notify({
          title: 'Firewall Rule Saved',
          message: 'Rule queued in pending changes (validated via nft -c on Apply).',
          type: 'success'
        });
      });
  }

  function openRawModal() {
    $('#q-fw-raw-editor').val('Loading advanced policy statements...');
    $('#q-fw-ruleset-pre').text('Select tab to inspect active kernel ruleset...');
    Hive.ui.openModal('#q-fw-raw-modal');
    Hive.services.firewall
      .getRaw()
      .then(function (res) {
        $('#q-fw-raw-editor').val((res && res.content) || '');
      })
      .catch(function (err) {
        $('#q-fw-raw-editor').val('# Error reading custom drop-in: ' + (err.message || err));
      });
  }

  function runPacketSimulator() {
    var v = Hive.validators;
    var chain = $('#q-sim-chain').val() || 'forward';
    var inIface = $('#q-sim-inif').val() || 'eth1';
    var outIface = (chain === 'forward' || chain === 'output') ? ($('#q-sim-outif').val() || '') : '';
    var protocol = $('#q-sim-proto').val() || 'TCP';
    var srcMac = $.trim($('#q-sim-mac').val());
    var source = $.trim($('#q-sim-src').val());
    var srcPort = $.trim($('#q-sim-sport').val());
    var destination = $.trim($('#q-sim-dst').val());
    var port = $.trim($('#q-sim-port').val());
    var simDay = $('#q-sim-day').val() || '';
    var simTime = $.trim($('#q-sim-time').val());

    if (!v.isIP(source) || !v.isIP(destination) || v.isIPv6(source) !== v.isIPv6(destination)) {
      Hive.ui.notify({
        title: 'Invalid Test Packet',
        message: 'Provide valid Source and Destination IP addresses of the same IP family (IPv4 or IPv6).',
        type: 'error'
      });
      return;
    }
    if (srcMac && !v.isMAC(srcMac)) {
      Hive.ui.notify({ title: 'Invalid Source MAC', message: 'Enter a valid MAC address (AA:BB:CC:DD:EE:FF) or leave blank.', type: 'error' });
      return;
    }
    if ((protocol === 'TCP' || protocol === 'UDP') && !v.isPortNumber(port)) {
      Hive.ui.notify({
        title: 'Invalid Destination Port',
        message: 'Enter a valid TCP/UDP destination port between 1 and 65535.',
        type: 'error'
      });
      return;
    }
    if (srcPort && !v.isPortNumber(srcPort)) {
      Hive.ui.notify({ title: 'Invalid Source Port', message: 'Enter a valid source port (1–65535) or leave blank.', type: 'error' });
      return;
    }
    if (simTime && !v.isTimeHHMM(simTime)) {
      Hive.ui.notify({ title: 'Invalid Time', message: 'Enter time in 24h HH:MM format (e.g. 22:30) or leave blank.', type: 'error' });
      return;
    }

    Hive.services.firewall
      .simulatePacket({
        chain: chain,
        inIface: inIface,
        outIface: outIface,
        protocol: protocol,
        srcMac: srcMac,
        source: source,
        srcPort: srcPort,
        destination: destination,
        port: port,
        weekday: simDay,
        time: simTime
      })
      .then(function (res) {
        var fmt = Hive.format;
        var esc = fmt.escapeHtml;
        state.matchedRuleId = res.matched ? res.rule.id : null;

        if (state.search || state.actionFilter !== 'all') {
          state.search = '';
          state.actionFilter = 'all';
          $('#q-fw-search').val('');
          $('#q-fw-action-filter').dropdown('set selected', 'all');
        }
        var targetTab = (res.matched && res.rule && res.rule.chain) ? res.rule.chain : chain;
        if (state.activeChain !== 'all' && state.activeChain !== targetTab) {
          state.activeChain = targetTab;
          state.$root.find('#q-fw-chain-tabs .item').removeClass('active').filter('[data-chain="' + targetTab + '"]').addClass('active');
        }
        renderTable();

        var badge = '<span class="ui label ' + fmt.actionBadgeClass(res.action) + ' q-badge-square q-mono">' + esc(res.action.toUpperCase()) + '</span>';
        var dscpBadge = res.setDscp ? ' <span class="ui mini label q-status-info q-badge-square q-mono">DSCP ' + esc(res.setDscp.toUpperCase()) + '</span>' : '';
        var detail = res.matched
          ? 'Matched custom rule <strong class="q-mono">' + esc(res.rule.id) + '</strong> (#' + res.ruleIndex + ' in <code>' + esc(chain) + '</code>): ' + esc(res.rule.description)
          : 'No custom rule matched in <code>' + esc(chain) + '</code> — fell through to base policy (<strong class="q-mono">' + esc(res.defaultPolicy) + '</strong>).';

        state.$root
          .find('#q-sim-result')
          .html('<div>' + badge + dscpBadge + ' <span style="margin-left:8px;">' + detail + '</span></div><button type="button" class="ui mini button q-btn-ghost" id="q-sim-clear-btn">Clear highlight</button>')
          .removeAttr('hidden');
      });
  }

  function loadAndRender() {
    var token = state.mountToken;
    Hive.services.firewall.getOverview().then(function (data) {
      if (!state.$root || token !== state.mountToken) return;
      state.rules = data.rules || [];
      state.config = data.config || state.config;
      state.counters = data.counters || state.counters;
      state.aliases = data.aliases || {};
      state.interfaces = data.interfaces || [];
      renderTogglesCard();
      renderTable();
      renderAliasesTable();
    });
  }

  function mount($container) {
    state.mountToken += 1;
    var token = state.mountToken;
    state.$root = $container;
    state.activeChain = 'all';
    state.actionFilter = 'all';
    state.search = '';
    state.simOpen = false;
    state.matchedRuleId = null;
    state.lastReorderedId = null;
    clearDragVisuals();
    cleanupDetachedModals();

    Hive.services.firewall.getOverview().then(function (data) {
      if (!state.$root || token !== state.mountToken) return;
      state.rules = data.rules || [];
      state.config = data.config || state.config;
      state.counters = data.counters || {};
      state.aliases = data.aliases || {};
      state.interfaces = data.interfaces || [];

      var html =
        '<div class="q-page-header">' +
        '  <div>' +
        '    <h1 class="q-page-title">Firewall Rules</h1>' +
        '    <p class="q-page-subtitle">Control traffic across LAN, WAN, and VPN zones with fastpath offload and rule testing.</p>' +
        '  </div>' +
        '</div>' +

        // Global Firewall Posture & Fastpath Card
        '<div class="q-card q-fw-posture-card">' +
        '  <div class="q-card-header q-fw-posture-head">' +
        '    <div class="q-fw-posture-title-wrap">' +
        '      <span class="q-fw-posture-head-icon" aria-hidden="true"><i data-lucide="zap" class="q-icon"></i></span>' +
        '      <div>' +
        '        <h2 class="q-card-title" style="margin:0;">Global Security Posture &amp; Fastpath Acceleration</h2>' +
        '        <p class="q-card-subtitle">Kernel fastpath offload, DNS enforcement, WAN stealth &amp; VPN ingress policy.</p>' +
        '      </div>' +
        '    </div>' +
        '    <div class="q-fw-posture-actions">' +
        '      <span class="ui label q-mono" id="q-fw-offload-badge">—</span>' +
        '      <button type="button" class="ui mini basic button" id="q-fw-raw-btn"><i data-lucide="file-code" class="q-icon q-icon-sm"></i><span>Advanced Ruleset</span></button>' +
        '      <button type="button" class="ui mini secondary button" id="q-fw-reload-btn"><i data-lucide="rotate-cw" class="q-icon q-icon-sm"></i><span>Reload Policy</span></button>' +
        '    </div>' +
        '  </div>' +
        '  <form class="ui form" id="q-fw-toggles-form" data-q-no-dirty>' +
        '    <div class="q-fw-posture-grid">' +
        '      <div class="q-fw-posture-tile" data-posture-tile="offload">' +
        '        <div class="q-fw-tile-icon" aria-hidden="true"><i data-lucide="zap" class="q-icon q-icon-sm"></i></div>' +
        '        <div class="q-fw-tile-meta">' +
        '          <div class="q-fw-tile-head"><label class="q-fw-tile-title" for="q-fw-offload">Gigabit Flowtable Offload</label><span class="q-fw-tile-tag q-mono">Fastpath</span></div>' +
        '          <p class="q-fw-tile-desc">Bypasses netfilter for established flows to cut CPU load. Auto-pauses when SQM CAKE or VPN client is active.</p>' +
        '        </div>' +
        '        <div class="ui fitted toggle checkbox q-fw-tile-toggle" id="q-fw-offload-chk"><input type="checkbox" id="q-fw-offload" aria-label="Toggle Gigabit Flowtable Offload"><label></label></div>' +
        '      </div>' +
        '      <div class="q-fw-posture-tile" data-posture-tile="tdns">' +
        '        <div class="q-fw-tile-icon" aria-hidden="true"><i data-lucide="shield-check" class="q-icon q-icon-sm"></i></div>' +
        '        <div class="q-fw-tile-meta">' +
        '          <div class="q-fw-tile-head"><label class="q-fw-tile-title" for="q-fw-tdns">Transparent LAN DNS</label><span class="q-fw-tile-tag q-mono">UDP/TCP :53</span></div>' +
        '          <p class="q-fw-tile-desc">Intercepts LAN devices using hardcoded external DNS (e.g. 8.8.8.8) and redirects queries into AdGuard Home.</p>' +
        '        </div>' +
        '        <div class="ui fitted toggle checkbox q-fw-tile-toggle" id="q-fw-tdns-chk"><input type="checkbox" id="q-fw-tdns" aria-label="Toggle Transparent LAN DNS"><label></label></div>' +
        '      </div>' +
        '      <div class="q-fw-posture-tile" data-posture-tile="wanping">' +
        '        <div class="q-fw-tile-icon" aria-hidden="true"><i data-lucide="eye-off" class="q-icon q-icon-sm"></i></div>' +
        '        <div class="q-fw-tile-meta">' +
        '          <div class="q-fw-tile-head"><label class="q-fw-tile-title" for="q-fw-wanping">Stealth WAN</label><span class="q-fw-tile-tag q-mono">Drop ICMP</span></div>' +
        '          <p class="q-fw-tile-desc">Silently drops unsolicited WAN ping probes so your router stays invisible to automated internet scanners.</p>' +
        '        </div>' +
        '        <div class="ui fitted toggle checkbox q-fw-tile-toggle" id="q-fw-wanping-chk"><input type="checkbox" id="q-fw-wanping" aria-label="Toggle Stealth WAN Drop Ping"><label></label></div>' +
        '      </div>' +
        '      <div class="q-fw-posture-tile" data-posture-tile="wgexp">' +
        '        <div class="q-fw-tile-icon" aria-hidden="true"><i data-lucide="key-round" class="q-icon q-icon-sm"></i></div>' +
        '        <div class="q-fw-tile-meta">' +
        '          <div class="q-fw-tile-head"><label class="q-fw-tile-title" for="q-fw-wgexp">Allow WireGuard on WAN</label><span class="q-fw-tile-tag q-mono">wg0</span></div>' +
        '          <p class="q-fw-tile-desc">Opens inbound WAN UDP traffic for remote WireGuard Server peers.</p>' +
        '          <div class="q-fw-wgport-inline" title="Synced with the WireGuard Server (wg0) listen port — edit in WireGuard VPN">' +
        '            <span class="q-fw-wgport-pill"><label for="q-fw-wgport">UDP Port</label><input type="number" id="q-fw-wgport" class="q-mono" readonly aria-readonly="true" value="51820"></span>' +
        '            <a href="#/security/vpn" class="q-fw-wgport-link">Edit in VPN <i data-lucide="arrow-up-right" class="q-icon q-icon-xs"></i></a>' +
        '          </div>' +
        '        </div>' +
        '        <div class="ui fitted toggle checkbox q-fw-tile-toggle" id="q-fw-wgexp-chk"><input type="checkbox" id="q-fw-wgexp" aria-label="Toggle Allow WireGuard on WAN"><label></label></div>' +
        '      </div>' +
        '    </div>' +
        '    <div class="q-fw-posture-footer">' +
        '      <div class="q-fw-posture-footer-left">' +
        '        <span class="ui mini label q-badge-square q-mono" id="q-fw-ipv6-badge">IPv6: Disabled (Blocked)</span>' +
        '        <a href="#/network/interfaces" class="q-fw-posture-meta-link">IPv6 Settings <i data-lucide="arrow-up-right" class="q-icon q-icon-xs"></i></a>' +
        '      </div>' +
        '      <span class="q-fw-posture-stage-hint"><i data-lucide="layers" class="q-icon q-icon-xs"></i><span>Changes queue automatically for Apply</span></span>' +
        '    </div>' +
        '  </form>' +
        '</div>' +

        // Collapsible Packet Match Simulator
        '<div class="q-sim-panel" id="q-fw-sim-panel"' + (state.simOpen ? '' : ' hidden') + '>' +
        '  <div class="q-card-header" style="margin-bottom:var(--q-space-3);padding-bottom:var(--q-space-2);">' +
        '    <div>' +
        '      <h2 class="q-card-title" style="font-size:var(--q-text-base);"><i data-lucide="radar" class="q-icon q-text-accent"></i><span>Packet Match Simulator</span></h2>' +
        '      <p class="q-card-subtitle">Evaluate a synthetic IPv4 or IPv6 packet against custom <code>input</code>, <code>forward</code>, or <code>output</code> rules and zone baseline defaults (excludes raw <code>00-custom.nft</code> snippets and <code>wg1</code> kill-switch overrides).</p>' +
        '    </div>' +
        '  </div>' +
        '  <form class="ui form q-sim-grid" id="q-sim-form" novalidate>' +
        '    <div class="field" style="margin:0;"><label>Chain</label>' +
        '      <div class="ui fluid selection dropdown" id="q-sim-chain-dd"><input type="hidden" id="q-sim-chain" value="forward"><i class="dropdown icon"></i><div class="text">forward</div>' +
        '        <div class="menu"><div class="item" data-value="forward">forward (LAN transit + outbound)</div><div class="item" data-value="output">output (router self + outbound)</div><div class="item" data-value="input">input (to router)</div></div>' +
        '      </div>' +
        '    </div>' +
        '    <div class="field" style="margin:0;"><label>In Interface</label>' +
        '      <div class="ui fluid selection dropdown" id="q-sim-inif-dd"><input type="hidden" id="q-sim-inif" value="' + Hive.format.escapeHtml((Hive.store && Hive.store.getState().lanConfig && Hive.store.getState().lanConfig.interface) || 'eth0') + '"><i class="dropdown icon"></i><div class="text">' + Hive.format.escapeHtml((Hive.store && Hive.store.getState().lanConfig && Hive.store.getState().lanConfig.interface) || 'eth0') + '</div>' +
        '        <div class="menu">' + buildInterfaceItems(false) + '</div>' +
        '      </div>' +
        '    </div>' +
        '    <div class="field" style="margin:0;"><label>Out Iface (Fwd)</label>' +
        '      <div class="ui fluid selection dropdown" id="q-sim-outif-dd"><input type="hidden" id="q-sim-outif" value="' + Hive.format.escapeHtml((Hive.store && Hive.store.getState().wanConfig && Hive.store.getState().wanConfig.interface) || 'eth1') + '"><i class="dropdown icon"></i><div class="text">' + Hive.format.escapeHtml((Hive.store && Hive.store.getState().wanConfig && Hive.store.getState().wanConfig.interface) || 'eth1') + '</div>' +
        '        <div class="menu">' + buildInterfaceItems(true) + '</div>' +
        '      </div>' +
        '    </div>' +
        '    <div class="field" style="margin:0;"><label>Protocol</label>' +
        '      <div class="ui fluid selection dropdown" id="q-sim-proto-dd" data-q-manual-init><input type="hidden" id="q-sim-proto" value="TCP"><i class="dropdown icon"></i><div class="text">TCP</div>' +
        '        <div class="menu"><div class="item" data-value="TCP">TCP</div><div class="item" data-value="UDP">UDP</div><div class="item" data-value="ICMP">ICMP</div><div class="item" data-value="ICMPV6">ICMPv6</div></div>' +
        '      </div>' +
        '    </div>' +
        '    <div class="field" style="margin:0;"><label for="q-sim-src">Source IP</label><input id="q-sim-src" type="text" class="q-mono" value="' + Hive.format.escapeHtml(((Hive.store && Hive.store.getState().lanConfig && Hive.store.getState().lanConfig.ip) || '192.168.10.1').split('.').slice(0, 3).join('.') + '.100') + '"></div>' +
        '    <div class="field" style="margin:0;"><label for="q-sim-dst">Destination IP</label><input id="q-sim-dst" type="text" class="q-mono" value="1.1.1.1"></div>' +
        '    <div class="field" style="margin:0;"><label for="q-sim-port">Dest Port</label><input id="q-sim-port" type="number" class="q-mono" value="443"></div>' +
        '    <div class="field" style="margin:0;"><label for="q-sim-mac">Src MAC (Opt)</label><input id="q-sim-mac" type="text" class="q-mono" placeholder="AA:BB:..."></div>' +
        '    <div class="field" style="margin:0;"><label for="q-sim-sport">Src Port (Opt)</label><input id="q-sim-sport" type="number" class="q-mono" placeholder="any"></div>' +
        '    <div class="field" style="margin:0;"><label>Day (Opt)</label><div class="ui fluid selection dropdown" id="q-sim-day-dd"><input type="hidden" id="q-sim-day" value=""><i class="dropdown icon"></i><div class="text">Any Day</div><div class="menu"><div class="item" data-value="">Any Day</div><div class="item" data-value="Monday">Mon</div><div class="item" data-value="Tuesday">Tue</div><div class="item" data-value="Wednesday">Wed</div><div class="item" data-value="Thursday">Thu</div><div class="item" data-value="Friday">Fri</div><div class="item" data-value="Saturday">Sat</div><div class="item" data-value="Sunday">Sun</div></div></div></div>' +
        '    <div class="field" style="margin:0;"><label for="q-sim-time">Time (Opt)</label><input id="q-sim-time" type="time" class="q-mono"></div>' +
        '    <button type="submit" class="ui primary button" id="q-sim-run-btn" style="height:38px;">Evaluate</button>' +
        '  </form>' +
        '  <div class="q-sim-result" id="q-sim-result" hidden></div>' +
        '</div>' +

        // Chain Tabs Bar
        '<div class="q-zone-tabs-bar">' +
        '  <div class="ui secondary pointing menu" id="q-fw-chain-tabs">' +
        '    <a class="item active" data-chain="all">All Rules <span class="ui label q-mono" data-chain-count="all" style="padding:1px 6px;">0</span></a>' +
        '    <a class="item" data-chain="outbound">Outbound (LAN + Router) <span class="ui label q-mono" data-chain-count="outbound" style="padding:1px 6px;">0</span></a>' +
        '    <a class="item" data-chain="forward">Forward (Transit) <span class="ui label q-mono" data-chain-count="forward" style="padding:1px 6px;">0</span></a>' +
        '    <a class="item" data-chain="output">Output (Router) <span class="ui label q-mono" data-chain-count="output" style="padding:1px 6px;">0</span></a>' +
        '    <a class="item" data-chain="input">Input (Router) <span class="ui label q-mono" data-chain-count="input" style="padding:1px 6px;">0</span></a>' +
        '  </div>' +
        '  <div class="q-zone-policy-pill" id="q-fw-zone-policy"></div>' +
        '</div>' +

        // Toolbar
        '<div class="q-toolbar">' +
        '  <div class="q-toolbar-left">' +
        '    <div class="ui input q-input-icon"><i data-lucide="search" class="q-icon"></i><input type="search" id="q-fw-search" aria-label="Search firewall rules" placeholder="Search IP, port, alias, rule..."></div>' +
        '    <div class="ui selection dropdown" id="q-fw-action-filter" data-q-manual-init style="min-width:140px;">' +
        '      <input type="hidden" value="all"><i class="dropdown icon"></i><div class="text">All Actions</div>' +
        '      <div class="menu">' +
        '        <div class="item" data-value="all">All Actions</div>' +
        '        <div class="item" data-value="pass">Pass</div>' +
        '        <div class="item" data-value="block">Block</div>' +
        '        <div class="item" data-value="reject">Reject</div>' +
        '      </div>' +
        '    </div>' +
        '    <span class="q-dnd-hint" id="q-fw-dnd-hint"></span>' +
        '  </div>' +
        '  <div class="q-toolbar-right">' +
        '    <button type="button" class="ui small basic button" id="q-fw-hits-refresh"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>Refresh Hits</span></button>' +
        '    <button type="button" class="ui small basic button" id="q-fw-aliases-btn"><i data-lucide="tag" class="q-icon q-icon-sm"></i><span>Aliases</span></button>' +
        '    <button type="button" class="ui small secondary button" id="q-fw-sim-toggle"><i data-lucide="radar" class="q-icon q-icon-sm"></i><span>Simulator</span></button>' +
        '    <button type="button" class="ui small primary button" id="q-fw-add-btn"><i data-lucide="plus" class="q-icon q-icon-sm"></i><span>Add Rule</span></button>' +
        '  </div>' +
        '</div>' +

        // Rules Table
        '<div class="q-table-wrap">' +
        '  <table class="ui selectable striped table">' +
        '    <thead><tr><th style="width:86px;">Order</th><th style="width:92px;">Action</th><th style="width:128px;">Chain / Iface</th><th style="width:76px;">Proto</th><th>Source</th><th>Destination &amp; Description</th><th style="width:96px;">Hits</th><th style="width:72px;">Log</th><th style="width:66px;">State</th><th style="width:82px;">Edit</th></tr></thead>' +
        '    <tbody id="q-fw-tbody"></tbody>' +
        '  </table>' +
        '</div>' +
        renderModalsHtml();

      $container.html(html);
      if (Hive.icons) Hive.icons.render();
      if (Hive.ui) Hive.ui.init($container);

      $('#q-fw-action-filter').dropdown({
        onChange: function (val) {
          state.actionFilter = val || 'all';
          renderTable();
        }
      });

      $('#q-sim-proto-dd').dropdown({
        onChange: function (val) {
          var pUp = String(val || '').toUpperCase();
          var isIcmp = pUp === 'ICMP' || pUp === 'ICMPV6';
          var $port = $('#q-sim-port');
          $port.prop('disabled', isIcmp);
          if (isIcmp) $port.val('');
          else if (!$.trim($port.val())) $port.val('443');
        }
      });

      renderTogglesCard();
      renderTable();
    }).catch(function (err) {
      if (!state.$root || token !== state.mountToken) return;
      Hive.ui.renderErrorState($container, {
        title: 'Failed to Load Firewall Rules',
        message: (err && err.message) || 'Could not load nftables ruleset and posture.',
        onRetry: function () { mount($container); }
      });
    });

    // Global Toggles & WireGuard Port Auto-Stage
    $container.on('change.qFirewall', '#q-fw-offload, #q-fw-tdns, #q-fw-wanping, #q-fw-wgexp, #q-fw-wgport', function () {
      var wgPort = Number($('#q-fw-wgport').val() || 51820);
      if (this.id === 'q-fw-wgport' && !Hive.validators.isPortNumber(wgPort)) {
        Hive.ui.notify({ title: 'Invalid WireGuard Port', message: 'Enter a UDP port between 1 and 65535.', type: 'warning' });
        return;
      }
      var wantOffload = $('#q-fw-offload').is(':checked');
      if (this.id === 'q-fw-offload' && wantOffload && Hive.store) {
        var stCur = Hive.store.getState();
        if (stCur.sqm && stCur.sqm.enabled) {
          Hive.ui.notify({
            title: 'SQM QoS Takes Precedence',
            message: 'Flowtable Offload stays suspended while Smart Queue (SQM) is enabled. Disable SQM first to activate fastpath offload.',
            type: 'warning',
            displayTime: 5000
          });
        }
      }
      var patch = {
        flowOffload: wantOffload,
        transparentDns: $('#q-fw-tdns').is(':checked'),
        blockWanPing: $('#q-fw-wanping').is(':checked'),
        exposeWireguard: $('#q-fw-wgexp').is(':checked'),
        wireguardPort: Hive.validators.isPortNumber(wgPort) ? wgPort : (state.config.wireguardPort || 51820)
      };
      Hive.services.firewall.stageToggles(patch, { reason: 'inline-toggle' }).then(function () {
        state.config = JSON.parse(JSON.stringify(Hive.store.getState().firewallConfig));
        renderTogglesCard();
      });
    });

    $container.on('submit.qFirewall', '#q-fw-toggles-form', function (e) {
      e.preventDefault();
      var wgPort = Number($('#q-fw-wgport').val() || 51820);
      if (!Hive.validators.isPortNumber(wgPort)) {
        Hive.ui.notify({ title: 'Invalid WireGuard Port', message: 'Enter a UDP port between 1 and 65535.', type: 'error' });
        return;
      }
      Hive.services.firewall
        .stageToggles({
          flowOffload: $('#q-fw-offload').is(':checked'),
          transparentDns: $('#q-fw-tdns').is(':checked'),
          blockWanPing: $('#q-fw-wanping').is(':checked'),
          exposeWireguard: $('#q-fw-wgexp').is(':checked'),
          wireguardPort: wgPort
        })
        .then(function () {
          Hive.ui.notify({ title: 'Security Posture Saved', message: 'Click Apply Changes below to activate firewall toggles.', type: 'success' });
        });
    });

    // Drag-and-Drop Priority Reordering Events
    $container.on('mousedown.qFirewall', '#q-fw-tbody tr.q-fw-draggable', function (e) {
      state.lastMouseDownTarget = e.target;
    });

    $container.on('dragstart.qFirewall', '#q-fw-tbody tr.q-fw-draggable', function (e) {
      if (state.lastMouseDownTarget && $(state.lastMouseDownTarget).closest('button, input, a, .ui.checkbox, .q-alias-chip').length) {
        e.preventDefault();
        return;
      }
      var $row = $(this);
      var ruleId = $row.attr('data-rule-id');
      state.dragSourceId = ruleId;
      state.dragTargetId = null;
      state.dragPosition = null;

      var dt = e.originalEvent && e.originalEvent.dataTransfer;
      if (dt) {
        dt.effectAllowed = 'move';
        dt.setData('text/plain', ruleId);
      }

      window.requestAnimationFrame(function () {
        if (state.dragSourceId === ruleId) $row.addClass('is-dragging');
      });
    });

    $container.on('dragover.qFirewall', '#q-fw-tbody tr.q-fw-draggable', function (e) {
      if (!state.dragSourceId) return;
      e.preventDefault();
      var dt = e.originalEvent && e.originalEvent.dataTransfer;
      if (dt) dt.dropEffect = 'move';

      var $target = $(this);
      var targetId = $target.attr('data-rule-id');
      if (targetId === state.dragSourceId) {
        if (state.dragTargetId) {
          state.$root.find('#q-fw-tbody tr').removeClass('q-drop-before q-drop-after');
          state.dragTargetId = null;
          state.dragPosition = null;
        }
        return;
      }

      var rect = this.getBoundingClientRect();
      var clientY = e.originalEvent ? e.originalEvent.clientY : rect.top;
      var pos = clientY < rect.top + rect.height / 2 ? 'before' : 'after';

      if (state.dragTargetId !== targetId || state.dragPosition !== pos) {
        state.dragTargetId = targetId;
        state.dragPosition = pos;
        state.$root.find('#q-fw-tbody tr').removeClass('q-drop-before q-drop-after');
        $target.addClass(pos === 'before' ? 'q-drop-before' : 'q-drop-after');
      }
    });

    $container.on('dragleave.qFirewall', '#q-fw-tbody', function (e) {
      var related = e.originalEvent && e.originalEvent.relatedTarget;
      if (!related || !this.contains(related)) {
        state.$root.find('#q-fw-tbody tr').removeClass('q-drop-before q-drop-after');
        state.dragTargetId = null;
        state.dragPosition = null;
      }
    });

    $container.on('drop.qFirewall', '#q-fw-tbody tr.q-fw-draggable, #q-fw-tbody', function (e) {
      if (!state.dragSourceId) return;
      e.preventDefault();
      e.stopPropagation();

      var srcId = state.dragSourceId;
      var $row = $(this).closest('tr[data-rule-id]');
      var tgtId = ($row.length ? $row.attr('data-rule-id') : null) || state.dragTargetId;
      var pos = state.dragPosition || 'before';
      clearDragVisuals();

      if (!tgtId || srcId === tgtId) return;

      Hive.services.firewall.moveRule(srcId, tgtId, pos, state.activeChain).then(function (res) {
        if (res && res.moved) {
          scheduleReorderFlash(srcId);
          renderTable();
          Hive.ui.notify({
            title: 'Rule Priority Updated',
            message: 'Moved ' + srcId + ' from #' + res.fromIndex + ' to #' + res.toIndex + ' (staged).',
            type: 'info',
            displayTime: 2200
          });
        }
      });
    });

    $container.on('dragend.qFirewall', '#q-fw-tbody tr.q-fw-draggable', function () {
      clearDragVisuals();
      state.lastMouseDownTarget = null;
    });

    $container.on('keydown.qFirewall', '.q-drag-handle:not(.is-disabled)', function (e) {
      if (e.key !== 'ArrowUp' && e.key !== 'ArrowDown') return;
      e.preventDefault();
      var id = $(this).attr('data-id');
      var dir = e.key === 'ArrowUp' ? 'up' : 'down';
      Hive.services.firewall.reorderRule(id, dir, state.activeChain).then(function (res) {
        if (res && res.moved) {
          state.refocusHandleId = id;
          scheduleReorderFlash(id);
          renderTable();
        }
      });
    });

    $container.on('click.qFirewall', '.q-fw-move-btn:not(:disabled)', function () {
      var id = $(this).attr('data-id');
      var dir = $(this).attr('data-dir');
      Hive.services.firewall.reorderRule(id, dir, state.activeChain).then(function (res) {
        if (res && res.moved) {
          scheduleReorderFlash(id);
          renderTable();
        }
      });
    });

    $container.on('click.qFirewall', '#q-fw-chain-tabs .item', function () {
      state.activeChain = $(this).attr('data-chain') || 'all';
      $(this).addClass('active').siblings().removeClass('active');
      renderTable();
    });

    $container.on('input.qFirewall', '#q-fw-search', function () {
      state.search = $.trim($(this).val());
      renderTable();
    });

    $container.on('click.qFirewall', '#q-fw-hits-refresh', function () {
      var $btn = $(this).addClass('loading disabled');
      Hive.services.firewall.refreshCounters().then(function (ctrs) {
        if (!state.$root) return;
        state.counters = ctrs || {};
        renderTable();
      }).finally(function () {
        if (state.$root) $btn.removeClass('loading disabled');
      });
    });

    $container.on('click.qFirewall', '#q-fw-add-btn', function () {
      openRuleModal(null);
    });

    $container.on('click.qFirewall', '#q-fw-raw-btn', openRawModal);

    $container.on('click.qFirewall', '#q-fw-reload-btn', function () {
      var $btn = $(this);
      if ($btn.hasClass('loading')) return;
      $btn.addClass('loading disabled');
      Hive.services.firewall
        .reload()
        .then(function () {
          Hive.ui.notify({ title: 'Firewall Reloaded', message: 'Firewall rules reloaded cleanly.', type: 'success' });
        })
        .catch(function (err) {
          Hive.ui.notify({ title: 'Reload Failed', message: err.message || 'nftables reload error', type: 'error' });
        })
        .finally(function () {
          $btn.removeClass('loading disabled');
        });
    });

    $container.on('click.qFirewall', '#q-fw-aliases-btn', function () {
      renderAliasesTable();
      resetAliasForm();
      Hive.ui.openModal('#q-fw-aliases-modal');
    });

    $container.on('click.qFirewall', '#q-fw-sim-toggle', function () {
      state.simOpen = !state.simOpen;
      var $panel = $('#q-fw-sim-panel');
      if (state.simOpen) {
        $panel.removeAttr('hidden');
      } else {
        $panel.attr('hidden', true);
        state.matchedRuleId = null;
        renderTable();
      }
    });

    $container.on('submit.qFirewall', '#q-sim-form', function (e) {
      e.preventDefault();
      runPacketSimulator();
    });

    $container.on('click.qFirewall', '#q-sim-clear-btn', function () {
      state.matchedRuleId = null;
      $('#q-sim-result').attr('hidden', true);
      renderTable();
    });

    $container.on('click.qFirewall', '.q-fw-edit-btn', function () {
      openRuleModal($(this).attr('data-id'));
    });

    $container.on('click.qFirewall', '.q-fw-del-btn', function () {
      var id = $(this).attr('data-id');
      var rule = (state.rules || []).find(function (r) { return r.id === id; });
      var desc = (rule && rule.description) ? ('"' + rule.description + '"') : ('Rule ' + id);
      Hive.ui.confirm({
        title: 'Delete Firewall Rule?',
        message: 'Queue ' + desc + ' for removal? You can still review or cancel it in Pending Changes before applying.',
        confirmText: 'Queue Removal',
        danger: true,
        onConfirm: function () {
          Hive.services.firewall.deleteRule(id).then(function () {
            Hive.ui.notify({
              title: 'Firewall Rule Removed',
              message: desc + ' queued for removal — click Apply Changes below.',
              type: 'warning',
              displayTime: 2600
            });
          });
        }
      });
    });

    $container.on('change.qFirewall', '.q-fw-toggle input', function () {
      var $toggle = $(this).closest('.q-fw-toggle');
      var id = $toggle.attr('data-id');
      var enabled = this.checked;
      $toggle.closest('tr').toggleClass('q-rule-disabled', !enabled);
      Hive.services.firewall.toggleRule(id, enabled);
    });

    $(document).on('click.qFirewallModal', '#q-fw-save-btn', saveRuleModal);
    $(document).on('submit.qFirewallModal', '#q-fw-rule-form', function (e) { e.preventDefault(); saveRuleModal(); });
    $(document).on('change.qFirewallModal', '#q-fw-sched-en', function () { syncScheduleToggle(this.checked); });
    $(document).on('click.qFirewallModal', '#q-fw-adv-match-toggle', function () {
      var $btn = $(this);
      var $body = $('#q-fw-adv-match-body');
      var willShow = $body.is('[hidden]');
      $body.prop('hidden', !willShow);
      $btn.attr('aria-expanded', String(willShow)).find('span').text(willShow ? 'Hide Advanced' : 'Show Advanced');
    });
    $(document).on('click.qFirewallModal', '.q-weekday-chip', function () {
      var $c = $(this);
      var next = !$c.hasClass('is-active');
      $c.toggleClass('is-active', next).attr('aria-checked', String(next));
    });
    $(document).on('keydown.qFirewallModal', '.q-weekday-chip', function (e) {
      if (e.key === ' ' || e.key === 'Enter') {
        e.preventDefault();
        $(this).trigger('click');
      }
    });
    $(document).on('click.qFirewallModal', '.q-fw-day-preset', function () {
      var raw = $(this).attr('data-days') || '';
      setWeekdayChips(raw ? raw.split(',') : []);
    });
    $(document).on('submit.qFirewallModal', '#q-al-form', function (e) { e.preventDefault(); saveAliasForm(); });
    $(document).on('click.qFirewallModal', '#q-al-cancel-edit', resetAliasForm);
    $(document).on('click.qFirewallModal', '.q-al-edit-btn', function () {
      var name = $(this).attr('data-name');
      var a = state.aliases[name];
      if (!a) return;
      state.editingAliasName = name;
      $('#q-al-form-title').text('Edit Alias (' + name + ')');
      $('#q-al-name').val(name);
      $('#q-al-type-dd').dropdown('set selected', a.type);
      $('#q-al-members').val((a.members || []).join(', '));
      $('#q-al-desc').val(a.description || '');
      $('#q-al-save-btn').text('Update Alias');
      $('#q-al-cancel-edit').removeAttr('hidden');
    });
    $(document).on('click.qFirewallModal', '.q-al-del-btn', function () {
      var name = $(this).attr('data-name');
      var inUse = (state.rules || []).some(function (r) {
        return r.source === name || r.destination === name || r.port === name || r.srcPort === name;
      });
      if (inUse) {
        Hive.ui.notify({
          title: 'Alias In Use',
          message: 'Alias "' + name + '" is referenced by one or more firewall rules. Update or remove those rules first.',
          type: 'warning',
          displayTime: 4200
        });
        return;
      }
      Hive.ui.confirm({
        title: 'Delete Alias?',
        message: 'Delete unused alias "' + name + '" from your saved alias catalog?',
        confirmText: 'Delete Alias',
        danger: true,
        onConfirm: function () {
          Hive.services.firewall.deleteAlias(name).then(function () {
            if (state.editingAliasName === name) resetAliasForm();
            Hive.ui.notify({ title: 'Alias Removed', message: 'Alias ' + name + ' deleted.', type: 'warning' });
          });
        }
      });
    });

    $(document).on('click.qFirewallModal', '#q-fw-load-ruleset-tab', function () {
      $('#q-fw-ruleset-pre').text('Querying live kernel ruleset...');
      Hive.services.firewall
        .getRuleset('text')
        .then(function (rs) {
          var out = (rs && typeof rs.ruleset === 'string') ? rs.ruleset : JSON.stringify(rs, null, 2);
          $('#q-fw-ruleset-pre').text(out || '# (empty ruleset)');
        })
        .catch(function (err) {
          $('#q-fw-ruleset-pre').text('Error reading ruleset: ' + (err.message || err));
        });
    });

    $(document).on('click.qFirewallModal', '#q-fw-raw-save-btn', function () {
      var $btn = $(this);
      if ($btn.hasClass('loading')) return;
      $btn.addClass('loading disabled');
      var content = $('#q-fw-raw-editor').val() || '';
      Hive.services.firewall
        .saveRaw(content)
        .then(function () {
          $('#q-fw-raw-modal').modal('hide');
          Hive.ui.notify({
            title: 'Advanced Policy Applied',
            message: 'Policy statements validated and activated. Confirm within 60s in the rollback banner.',
            type: 'warning',
            displayTime: 4500
          });
        })
        .catch(function (err) {
          Hive.ui.notify({ title: 'Policy Validation Failed', message: err.message || 'Syntax error in advanced policy statements.', type: 'error', displayTime: 5000 });
        })
        .finally(function () {
          $btn.removeClass('loading disabled');
        });
    });

    state.stateListener = function (e) {
      var reason = e && e.detail ? e.detail.reason : '';
      if (Hive.store.isRuntimeOnlyReason(reason)) return;
      if (reason === 'inline-toggle') {
        Hive.services.firewall.getOverview().then(function (data) {
          state.rules = data.rules || [];
          state.config = data.config || state.config;
          state.aliases = data.aliases || {};
        });
        return;
      }
      loadAndRender();
    };
    window.addEventListener('hive:statechange', state.stateListener);
  }

  function unmount() {
    state.mountToken += 1;
    if (state.reorderFlashTimer) {
      window.clearTimeout(state.reorderFlashTimer);
      state.reorderFlashTimer = null;
    }
    clearDragVisuals();
    $(document).off('.qFirewallModal');
    cleanupDetachedModals();
    if (state.stateListener) {
      window.removeEventListener('hive:statechange', state.stateListener);
      state.stateListener = null;
    }
    if (state.$root) {
      state.$root.off('.qFirewall');
      state.$root = null;
    }
  }

  Hive.router.register('/security/firewall', {
    title: 'Firewall Rules',
    group: 'Security',
    mount: mount,
    unmount: unmount
  });
})(window, window.jQuery);

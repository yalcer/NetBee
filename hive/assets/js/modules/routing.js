/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2026 Y.A.C. (yalcer)
   Project: NetBee OS (https://github.com/yalcer/NetBee)

   Hive — Routing & Gateways (#/network/routing)
   WAN Upstream Gateway, Persisted Static Routes, LPM Lookup & ARP/NDP Table.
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
    gateways: [],
    staticRoutes: [],
    connectedRoutes: [],
    neighbors: [],
    interfaces: [],
    search: '',
    neighSearch: '',
    matchedRouteId: null,
    editingRouteId: null,
    stateListener: null
  };

  function cleanupDetachedModals() {
    $('#q-rt-modal').modal('hide').remove();
  }

  function renderModalsHtml() {
    var esc = Hive.format.escapeHtml;
    var ifaceOptions = state.interfaces
      .map(function (i) {
        return '<div class="item" data-value="' + esc(i.device) + '"><span class="q-mono">' + esc(i.device) + '</span> — ' + esc(i.label) + '</div>';
      })
      .join('');

    return (
      '<div class="ui small modal" id="q-rt-modal" role="dialog" aria-labelledby="q-rt-modal-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-rt-modal-title"><i data-lucide="git-fork" class="q-icon q-text-accent"></i><span id="q-rt-modal-heading">' + esc(tr('routing.add_static_route', 'Add Static Route')) + '</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="' + esc(tr('common.close', 'Close')) + '"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <form class="ui form" id="q-rt-form" novalidate>' +
      '      <div class="two fields">' +
      '        <div class="field required" id="q-rt-dst-field"><label for="q-rt-dst">' + esc(tr('routing.dst_network', 'Destination Network (CIDR)')) + '</label><input id="q-rt-dst" type="text" class="q-mono" placeholder="10.80.0.0/16"><span class="q-field-error" id="q-rt-dst-err" hidden>' + esc(tr('routing.dst_err', 'Enter a valid IPv4/IPv6 CIDR (e.g. 10.80.0.0/16).')) + '</span></div>' +
      '        <div class="field" id="q-rt-gw-field"><label for="q-rt-gw">' + esc(tr('routing.next_hop_gateway', 'Next-Hop Gateway')) + '</label><input id="q-rt-gw" type="text" class="q-mono" placeholder="192.168.10.2"><span class="q-field-error" id="q-rt-gw-err" hidden>' + esc(tr('routing.gw_err', 'Enter a valid gateway IP or select an egress interface.')) + '</span></div>' +
      '      </div>' +
      '      <div class="two fields">' +
      '        <div class="field"><label>' + esc(tr('routing.egress_interface', 'Egress Interface')) + '</label>' +
      '          <div class="ui fluid selection dropdown" id="q-rt-iface-dd"><input type="hidden" id="q-rt-iface" value="eth0"><i class="dropdown icon"></i><div class="text">eth0</div><div class="menu">' + ifaceOptions + '</div></div>' +
      '        </div>' +
      '        <div class="field required" id="q-rt-metric-field"><label for="q-rt-metric">' + esc(tr('routing.metric_range', 'Metric (0 – 65535)')) + ' <button type="button" class="q-help-tip" data-q-popup data-content="' + esc(tr('routing.metric_help', 'Route priority tie-breaker when two routes share the same prefix length: lower numbers are preferred first.')) + '" aria-label="' + esc(tr('routing.metric_help_aria', 'Help: Route Metric')) + '">?</button></label><input id="q-rt-metric" type="number" class="q-mono" value="100" min="0" max="65535"><span class="q-field-error" id="q-rt-metric-err" hidden>' + esc(tr('routing.metric_err', 'Enter an integer metric between 0 and 65535.')) + '</span></div>' +
      '      </div>' +
      '      <div class="field"><label for="q-rt-desc">' + esc(tr('common.description', 'Description')) + '</label><input id="q-rt-desc" type="text" placeholder="' + esc(tr('routing.desc_placeholder', 'Remote subnet via LAN router or VPN')) + '"></div>' +
      '      <div class="field" style="margin-bottom:0;"><div class="ui toggle checkbox" id="q-rt-enabled-chk"><input type="checkbox" id="q-rt-enabled" checked><label for="q-rt-enabled">' + esc(tr('routing.route_enabled', 'Route enabled')) + '</label></div></div>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions">' +
      '    <button type="button" class="ui secondary cancel button">' + esc(tr('common.cancel', 'Cancel')) + '</button>' +
      '    <button type="button" class="ui primary button" id="q-rt-save-btn">' + esc(tr('routing.save_route', 'Save Route')) + '</button>' +
      '  </div>' +
      '</div>'
    );
  }

  function renderContent() {
    if (!state.$root) return;
    var esc = Hive.format.escapeHtml;

    var gwHtml = state.gateways
      .map(function (gw) {
        var online = gw.status === 'online';
        return (
          '<div class="q-card q-rt-gw-card">' +
          '  <div class="q-gateway-top" style="margin-bottom:8px;">' +
          '    <span class="q-gateway-name"><span class="q-status-dot ' + (online ? 'is-success' : 'is-warning') + '"></span><span class="q-mono">' + esc(gw.name) + '</span></span>' +
          '    <div style="display:flex;align-items:center;gap:8px;">' +
          '      <span class="ui label ' + (online ? 'q-status-success' : 'q-status-warning') + '">' + esc(online ? tr('routing.active_default_route', 'Active Default Route') : tr('routing.awaiting_uplink', 'Awaiting Uplink')) + '</span>' +
          '      <button type="button" class="ui mini secondary button q-rt-wan-recon-btn"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>' + esc(tr('routing.reconnect_wan', 'Reconnect WAN')) + '</span></button>' +
          '    </div>' +
          '  </div>' +
          '  <div class="q-gateway-metrics">' +
          '    <div><span class="q-gateway-metric-label">' + esc(tr('routing.col_next_hop', 'Next Hop')) + '</span><span class="q-gateway-metric-val q-mono">' + esc(gw.address) + '</span></div>' +
          '    <div><span class="q-gateway-metric-label">' + esc(tr('routing.wan_device', 'WAN Device')) + '</span><span class="q-gateway-metric-val q-mono">' + esc(gw.iface) + '</span></div>' +
          '    <div><span class="q-gateway-metric-label">' + esc(tr('routing.role', 'Role')) + '</span><span class="q-gateway-metric-val">' + esc(gw.role) + '</span></div>' +
          '  </div>' +
          '</div>'
        );
      })
      .join('');
    state.$root.find('#q-rt-gateways').html(gwHtml);

    var q = state.search.toLowerCase();
    var filteredStatic = state.staticRoutes.filter(function (r) {
      if (!q) return true;
      return (r.destination + ' ' + r.gateway + ' ' + r.iface + ' ' + r.description).toLowerCase().indexOf(q) !== -1;
    });

    var staticRows = filteredStatic.length
      ? filteredStatic
          .map(function (r) {
            var cls = [];
            if (!r.enabled) cls.push('q-rule-disabled');
            if (state.matchedRouteId === r.id) cls.push('q-rule-matched');
            return (
              '<tr class="' + cls.join(' ') + '">' +
              '  <td class="q-mono"><strong>' + esc(r.destination) + '</strong><span class="q-rule-desc">' + esc(r.description) + '</span></td>' +
              '  <td class="q-mono">' + esc(r.gateway || tr('routing.direct', 'Direct')) + '</td>' +
              '  <td><span class="ui label q-badge-square q-mono">' + esc(r.iface || tr('common.auto', 'auto')) + '</span></td>' +
              '  <td class="q-mono">' + r.metric + '</td>' +
              '  <td><span class="ui label ' + (r.enabled ? 'q-status-success' : '') + '">' + esc(r.enabled ? tr('common.active', 'Active') : tr('common.disabled', 'Disabled')) + '</span></td>' +
              '  <td><div class="ui fitted toggle checkbox q-rt-toggle" data-id="' + esc(r.id) + '"><input type="checkbox"' + (r.enabled ? ' checked' : '') + '><label></label></div></td>' +
              '  <td><div class="q-row-actions">' +
              '    <button type="button" class="ui mini icon button q-btn-ghost q-rt-edit-btn" data-id="' + esc(r.id) + '" aria-label="' + esc(tr('routing.edit_route_aria', 'Edit route')) + '"><i data-lucide="pencil" class="q-icon q-icon-sm"></i></button>' +
              '    <button type="button" class="ui mini icon button q-btn-ghost q-rt-del-btn" data-id="' + esc(r.id) + '" aria-label="' + esc(tr('routing.delete_route_aria', 'Delete route')) + '"><i data-lucide="trash-2" class="q-icon q-icon-sm q-text-danger"></i></button>' +
              '  </div></td>' +
              '</tr>'
            );
          })
          .join('')
      : Hive.ui.renderEmptyRow({
          colspan: 7,
          icon: 'route',
          title: tr('routing.empty_static_title', 'No static routes configured'),
          message: tr('routing.empty_static_msg', 'Add a static IPv4 or IPv6 route to reach downstream subnets behind another LAN router or VPN peer.'),
          ctaLabel: tr('routing.add_static_route', 'Add Static Route'),
          ctaTrigger: '#q-rt-add-btn'
        });
    var $rtBody = state.$root.find('#q-rt-static-tbody');
    $rtBody.html(staticRows);
    if (Hive.icons) Hive.icons.render(state.$root[0]);

    var connRows = state.connectedRoutes.length
      ? state.connectedRoutes
          .map(function (c) {
            var cls = state.matchedRouteId === c.id ? 'q-rule-matched' : '';
            return (
              '<tr class="' + cls + '">' +
              '  <td class="q-mono"><strong>' + esc(c.destination) + '</strong></td>' +
              '  <td class="q-text-secondary">' + esc(c.gateway) + '</td>' +
              '  <td><span class="ui label q-badge-square q-mono">' + esc(c.iface) + '</span></td>' +
              '  <td class="q-mono">' + c.metric + '</td>' +
              '  <td class="q-text-muted">' + esc(c.description) + '</td>' +
              '</tr>'
            );
          })
          .join('')
      : '<tr><td colspan="5" style="text-align:center;padding:20px;color:var(--q-text-muted);">' + esc(tr('routing.empty_connected', 'No connected kernel routes reported.')) + '</td></tr>';
    state.$root.find('#q-rt-conn-tbody').html(connRows);

    // ARP / IPv6 NDP Neighbors Table
    var nq = state.neighSearch.toLowerCase();
    var neighFiltered = state.neighbors.filter(function (n) {
      if (!nq) return true;
      return (n.ip + ' ' + n.mac + ' ' + n.iface + ' ' + n.state).toLowerCase().indexOf(nq) !== -1;
    });
    state.$root.find('#q-nb-count').text(tn('routing.neighbor_count', neighFiltered.length, null, '{count} neighbor', '{count} neighbors'));
    var lanDev = (Hive.store && Hive.store.getState().lanConfig && Hive.store.getState().lanConfig.interface) || 'eth0';
    var neighRows = neighFiltered.length
      ? neighFiltered
          .map(function (n) {
            var reach = n.state.indexOf('REACHABLE') !== -1 || n.state.indexOf('PERMANENT') !== -1;
            var canWol = Hive.validators && Hive.validators.isMAC(n.mac) && n.iface === lanDev;
            return (
              '<tr>' +
              '  <td class="q-mono"><strong>' + esc(n.ip) + '</strong></td>' +
              '  <td class="q-mono q-text-secondary">' + esc(n.mac) + '</td>' +
              '  <td><span class="ui label q-badge-square q-mono">' + esc(n.iface) + '</span></td>' +
              '  <td><span class="ui label ' + (reach ? 'q-status-success' : '') + ' q-mono">' + esc(n.state) + '</span></td>' +
              '  <td>' +
              (canWol
                ? '<button type="button" class="ui mini basic button q-nb-wol-btn" data-mac="' + esc(n.mac) + '" data-iface="' + esc(n.iface) + '" title="' + esc(tr('routing.wol_title', 'Send Wake-on-LAN Magic Packet')) + '"><i data-lucide="zap" class="q-icon q-icon-sm"></i><span>' + esc(tr('routing.wake', 'Wake')) + '</span></button>'
                : '<span class="q-text-muted">—</span>') +
              '  </td>' +
              '</tr>'
            );
          })
          .join('')
      : '<tr><td colspan="5" style="text-align:center;padding:20px;color:var(--q-text-muted);">' + esc(tr('routing.empty_neighbors', 'No ARP / NDP neighbor entries found.')) + '</td></tr>';
    state.$root.find('#q-nb-tbody').html(neighRows);

    if (Hive.icons) Hive.icons.render();
    state.$root.find('#q-rt-static-tbody .ui.checkbox').checkbox();
  }

  function openRouteModal(id) {
    state.editingRouteId = id || null;
    var r = id ? state.staticRoutes.find(function (x) { return x.id === id; }) : null;
    var esc = Hive.format.escapeHtml;
    var ifaceOptions = state.interfaces
      .map(function (i) {
        return '<div class="item" data-value="' + esc(i.device) + '"><span class="q-mono">' + esc(i.device) + '</span> — ' + esc(i.label) + '</div>';
      })
      .join('');
    var $dd = $('#q-rt-iface-dd');
    $dd.find('.menu').html(ifaceOptions);
    $dd.dropdown('refresh').dropdown('set selected', r ? r.iface : 'eth0');

    $('#q-rt-modal-heading').text(r ? tr('routing.edit_static_route', 'Edit Static Route') : tr('routing.add_static_route', 'Add Static Route'));
    $('#q-rt-dst').val(r ? r.destination : '');
    $('#q-rt-gw').val(r ? r.gateway : '');
    $('#q-rt-metric').val(r ? r.metric : 100);
    $('#q-rt-desc').val(r ? r.description : '');
    $('#q-rt-enabled-chk').checkbox(!r || r.enabled ? 'set checked' : 'set unchecked');
    $('#q-rt-dst-field, #q-rt-gw-field, #q-rt-metric-field').removeClass('error');
    $('#q-rt-dst-err, #q-rt-gw-err, #q-rt-metric-err').attr('hidden', true);
    Hive.ui.openModal('#q-rt-modal');
  }

  function saveRouteModal() {
    var v = Hive.validators;
    var destination = $.trim($('#q-rt-dst').val());
    var gateway = $.trim($('#q-rt-gw').val());
    var iface = $('#q-rt-iface').val() || '';
    var metric = Number($('#q-rt-metric').val() || 0);
    var description = $.trim($('#q-rt-desc').val()) || tr('routing.default_route_desc', { destination: destination }, 'Static route {destination}');
    var enabled = $('#q-rt-enabled').is(':checked');

    var ok = true;
    $('#q-rt-dst-field, #q-rt-gw-field, #q-rt-metric-field').removeClass('error');
    $('#q-rt-dst-err, #q-rt-gw-err, #q-rt-metric-err').attr('hidden', true);

    var validDst = v.isCIDR(destination) || v.isIPv4(destination) || v.isIPv6(destination);
    if (!validDst) {
      $('#q-rt-dst-field').addClass('error');
      $('#q-rt-dst-err').removeAttr('hidden');
      ok = false;
    }
    if (!gateway && !iface) {
      $('#q-rt-gw-field').addClass('error');
      $('#q-rt-gw-err').removeAttr('hidden');
      ok = false;
    } else if (gateway && !v.isIPv4(gateway) && !v.isIPv6(gateway)) {
      $('#q-rt-gw-field').addClass('error');
      $('#q-rt-gw-err').removeAttr('hidden');
      ok = false;
    }
    if (!Number.isInteger(metric) || metric < 0 || metric > 65535) {
      $('#q-rt-metric-field').addClass('error');
      $('#q-rt-metric-err').removeAttr('hidden');
      ok = false;
    }
    if (!ok) return;

    Hive.services.routing
      .saveRoute({ id: state.editingRouteId, destination: destination, gateway: gateway, iface: iface, metric: metric, description: description, enabled: enabled })
      .then(function () {
        $('#q-rt-modal').modal('hide');
        Hive.ui.notify({
          title: tr('routing.route_saved_title', 'Static Route Saved'),
          message: tr('routing.route_saved_msg', { destination: destination }, '{destination} ready — click Apply Changes.'),
          type: 'success'
        });
      });
  }

  function runLpmLookup() {
    var ip = $.trim($('#q-lpm-ip').val());
    if (!Hive.validators.isIP(ip)) {
      Hive.ui.notify({
        title: tr('routing.invalid_ip_title', 'Invalid IP Address'),
        message: tr('routing.invalid_ip_msg', 'Enter a valid IPv4 or IPv6 address (e.g. 192.168.10.42, 1.1.1.1, or 2001:db8::1).'),
        type: 'error'
      });
      return;
    }
    Hive.services.routing.lookupRoute(ip).then(function (match) {
      var esc = Hive.format.escapeHtml;
      var $res = $('#q-lpm-result');
      if (!match) {
        state.matchedRouteId = null;
        renderContent();
        $res
          .html(
            '<span class="ui label q-status-danger">' + esc(tr('routing.no_route', 'No Route')) + '</span> ' +
            '<span>' + esc(tr('routing.no_route_matched', { ip: ip }, 'No active route matched {ip}.')) + '</span>'
          )
          .removeAttr('hidden');
        return;
      }
      var r = match.route;
      state.matchedRouteId = r.id;
      renderContent();
      window.requestAnimationFrame(function () {
        var matched = state.$root && state.$root.find('tr.q-rule-matched')[0];
        if (matched && typeof matched.scrollIntoView === 'function') {
          var reduced = Hive.ui && Hive.ui.prefersReducedMotion && Hive.ui.prefersReducedMotion();
          matched.scrollIntoView({ behavior: reduced ? 'auto' : 'smooth', block: 'center' });
        }
      });
      $res
        .html(
          '<div><span class="ui primary label q-badge-square q-mono">/' + match.prefixLength + ' LPM</span> ' +
          '<strong class="q-mono" style="margin-left:6px;">' + esc(ip) + '</strong> → ' +
          '<span class="q-mono">' + esc(r.destination) + '</span> ' + esc(tr('routing.lpm_via', 'via')) + ' <strong class="q-mono">' + esc(r.gateway || tr('routing.direct', 'Direct')) + '</strong> ' +
          esc(tr('routing.lpm_on', 'on')) + ' <span class="ui label q-badge-square q-mono">' + esc(r.iface) + '</span> ' +
          '<span class="q-text-muted">(' + esc(r.sourceType) + ')</span></div>' +
          '<button type="button" class="ui mini button q-btn-ghost" id="q-lpm-clear">' + esc(tr('common.clear', 'Clear')) + '</button>'
        )
        .removeAttr('hidden');
    });
  }

  function loadAndRender() {
    var token = state.mountToken;
    Hive.services.routing.getOverview().then(function (data) {
      if (!state.$root || token !== state.mountToken) return;
      state.gateways = data.gateways;
      state.staticRoutes = data.staticRoutes;
      state.connectedRoutes = data.connectedRoutes;
      state.neighbors = data.neighbors || [];
      state.interfaces = data.interfaces;
      renderContent();
    });
  }

  function mount($container) {
    state.mountToken += 1;
    var token = state.mountToken;
    state.$root = $container;
    state.search = '';
    state.neighSearch = '';
    state.matchedRouteId = null;
    cleanupDetachedModals();

    Hive.services.routing.getOverview().then(function (data) {
      if (!state.$root || token !== state.mountToken) return;
      state.gateways = data.gateways;
      state.staticRoutes = data.staticRoutes;
      state.connectedRoutes = data.connectedRoutes;
      state.neighbors = data.neighbors || [];
      state.interfaces = data.interfaces;

      var esc = Hive.format.escapeHtml;
      var html =
        '<div class="q-page-header">' +
        '  <div>' +
        '    <h1 class="q-page-title">' + esc(tr('routing.title', 'Routing & Gateways')) + '</h1>' +
        '    <p class="q-page-subtitle">' + esc(tr('routing.subtitle', 'Inspect WAN gateways, manage static IPv4/IPv6 routes, and view active network neighbors.')) + '</p>' +
        '  </div>' +
        '</div>' +

        '<div style="margin-bottom:var(--q-space-5);" id="q-rt-gateways"></div>' +

        '<div class="q-card" style="margin-bottom: var(--q-space-5);">' +
        '  <div class="q-toolbar">' +
        '    <div class="q-toolbar-left">' +
        '      <h2 class="q-card-title" style="margin-right:12px;"><i data-lucide="git-fork" class="q-icon q-text-accent"></i><span>' + esc(tr('routing.static_routes_title', 'Persisted Static Routes')) + '</span></h2>' +
        '      <div class="ui input q-input-icon"><i data-lucide="search" class="q-icon"></i><input type="search" id="q-rt-search" aria-label="' + esc(tr('routing.filter_static_aria', 'Filter static routes')) + '" placeholder="' + esc(tr('routing.filter_static_placeholder', 'Filter CIDR, gateway, interface...')) + '"></div>' +
        '    </div>' +
        '    <div class="q-toolbar-right">' +
        '      <button type="button" class="ui primary small button" id="q-rt-add-btn"><i data-lucide="plus" class="q-icon q-icon-sm"></i><span>' + esc(tr('routing.add_static_route', 'Add Static Route')) + '</span></button>' +
        '    </div>' +
        '  </div>' +
        '  <div class="q-table-wrap">' +
        '    <table class="ui selectable striped table">' +
        '      <thead><tr><th>' + esc(tr('routing.col_destination_desc', 'Destination & Description')) + '</th><th>' + esc(tr('routing.col_next_hop', 'Next Hop')) + '</th><th>' + esc(tr('common.interface', 'Interface')) + '</th><th>' + esc(tr('routing.col_metric', 'Metric')) + '</th><th>' + esc(tr('common.status', 'Status')) + '</th><th>' + esc(tr('common.state', 'State')) + '</th><th style="width:86px;">' + esc(tr('common.edit', 'Edit')) + '</th></tr></thead>' +
        '      <tbody id="q-rt-static-tbody"></tbody>' +
        '    </table>' +
        '  </div>' +
        '</div>' +

        '<div class="q-card" style="margin-bottom: var(--q-space-5);">' +
        '  <div class="q-card-header" style="margin-bottom:var(--q-space-3);padding-bottom:var(--q-space-2);">' +
        '    <div>' +
        '      <h2 class="q-card-title" style="font-size:var(--q-text-base);"><i data-lucide="radar" class="q-icon q-text-accent"></i><span>' + esc(tr('routing.lpm_title', 'Route Lookup (Longest Prefix Match)')) + '</span></h2>' +
        '      <p class="q-card-subtitle">' + esc(tr('routing.lpm_subtitle', 'Evaluate egress interface and next hop across connected subnets, static routes, and default gateway.')) + '</p>' +
        '    </div>' +
        '  </div>' +
        '  <form class="ui form q-lpm-bar" id="q-lpm-form" novalidate>' +
        '    <div class="field" style="margin:0;"><label for="q-lpm-ip">' + esc(tr('routing.lpm_dst_ip', 'Destination IP Address')) + '</label><input id="q-lpm-ip" type="text" class="q-mono" value="1.1.1.1" placeholder="' + esc(tr('routing.lpm_dst_placeholder', 'e.g. 192.168.10.42, 1.1.1.1, or 2001:db8::1')) + '"></div>' +
        '    <button type="submit" class="ui primary button" style="height:38px;">' + esc(tr('routing.resolve_route', 'Resolve Route')) + '</button>' +
        '  </form>' +
        '  <div class="q-sim-result" id="q-lpm-result" hidden></div>' +
        '</div>' +

        '<div class="q-card" style="margin-bottom: var(--q-space-5);">' +
        '  <div class="q-card-header">' +
        '    <div>' +
        '      <h2 class="q-card-title"><i data-lucide="link" class="q-icon q-text-accent"></i><span>' + esc(tr('routing.connected_title', 'Directly Connected Subnets')) + '</span></h2>' +
        '      <p class="q-card-subtitle">' + esc(tr('routing.connected_subtitle', 'Active link-local and interface-attached prefixes in the kernel forwarding table.')) + '</p>' +
        '    </div>' +
        '  </div>' +
        '  <div class="q-table-wrap">' +
        '    <table class="ui striped table">' +
        '      <thead><tr><th>' + esc(tr('routing.col_connected_cidr', 'Connected CIDR')) + '</th><th>' + esc(tr('routing.col_origin', 'Origin')) + '</th><th>' + esc(tr('common.interface', 'Interface')) + '</th><th>' + esc(tr('routing.col_metric', 'Metric')) + '</th><th>' + esc(tr('routing.col_protocol', 'Protocol')) + '</th></tr></thead>' +
        '      <tbody id="q-rt-conn-tbody"></tbody>' +
        '    </table>' +
        '  </div>' +
        '</div>' +

        '<div class="q-card">' +
        '  <div class="q-toolbar">' +
        '    <div class="q-toolbar-left">' +
        '      <h2 class="q-card-title" style="margin-right:12px;"><i data-lucide="users" class="q-icon q-text-accent"></i><span>' + esc(tr('routing.neighbors_title', 'ARP & IPv6 NDP Neighbor Table')) + '</span></h2>' +
        '      <div class="ui input q-input-icon"><i data-lucide="search" class="q-icon"></i><input type="search" id="q-nb-search" aria-label="' + esc(tr('routing.filter_neighbors_aria', 'Filter network neighbors')) + '" placeholder="' + esc(tr('routing.filter_neighbors_placeholder', 'Filter IP, MAC, interface...')) + '"></div>' +
        '    </div>' +
        '    <div class="q-toolbar-right"><span class="ui label q-mono" id="q-nb-count"></span></div>' +
        '  </div>' +
        '  <div class="q-table-wrap">' +
        '    <table class="ui selectable striped table">' +
        '      <thead><tr><th>' + esc(tr('routing.col_neighbor_ip', 'Neighbor IP')) + '</th><th>' + esc(tr('routing.col_mac', 'Hardware MAC (LLAddr)')) + '</th><th>' + esc(tr('common.interface', 'Interface')) + '</th><th>' + esc(tr('routing.col_nud_state', 'NUD State')) + '</th><th style="width:94px;">' + esc(tr('routing.wake', 'Wake')) + '</th></tr></thead>' +
        '      <tbody id="q-nb-tbody"></tbody>' +
        '    </table>' +
        '  </div>' +
        '</div>' +
        renderModalsHtml();

      $container.html(html);
      if (Hive.icons) Hive.icons.render($container[0]);
      if (Hive.ui) Hive.ui.init($container);
      renderContent();
    }).catch(function (err) {
      if (!state.$root || token !== state.mountToken) return;
      Hive.ui.renderErrorState($container, {
        title: tr('routing.load_error_title', 'Failed to Load Routing & Gateways'),
        message: (err && err.message) || tr('routing.load_error_msg', 'Could not fetch kernel routes and neighbors.'),
        onRetry: function () { mount($container); }
      });
    });

    $container.on('input.qRouting', '#q-rt-search', function () {
      state.search = $.trim($(this).val());
      renderContent();
    });

    $container.on('input.qRouting', '#q-nb-search', function () {
      state.neighSearch = $.trim($(this).val());
      renderContent();
    });

    $container.on('submit.qRouting', '#q-lpm-form', function (e) {
      e.preventDefault();
      runLpmLookup();
    });

    $container.on('click.qRouting', '#q-lpm-clear', function () {
      state.matchedRouteId = null;
      $('#q-lpm-result').attr('hidden', true);
      renderContent();
    });

    $container.on('click.qRouting', '#q-rt-add-btn', function () { openRouteModal(null); });
    $container.on('click.qRouting', '.q-rt-edit-btn', function () { openRouteModal($(this).attr('data-id')); });

    $container.on('click.qRouting', '.q-rt-wan-recon-btn', function () {
      var $btn = $(this).addClass('loading disabled');
      Hive.services.interfaces
        .reconnectWan()
        .then(function () {
          Hive.ui.notify({
            title: tr('routing.wan_reconnected_title', 'WAN Reconnected'),
            message: tr('routing.wan_reconnected_msg', 'Renewed WAN uplink session.'),
            type: 'success'
          });
          loadAndRender();
        })
        .catch(function (err) {
          Hive.ui.notify({ title: tr('routing.wan_reconnect_failed_title', 'Reconnect Failed'), message: err.message, type: 'error' });
        })
        .then(function () {
          $btn.removeClass('loading disabled');
        });
    });

    $container.on('change.qRouting', '.q-rt-toggle input', function () {
      var esc = Hive.format.escapeHtml;
      var $toggle = $(this).closest('.q-rt-toggle');
      var id = $toggle.attr('data-id');
      var enabled = this.checked;
      var $row = $toggle.closest('tr');
      $row.toggleClass('q-rule-disabled', !enabled);
      $row.find('td').eq(4).html('<span class="ui label ' + (enabled ? 'q-status-success' : '') + '">' + esc(enabled ? tr('common.active', 'Active') : tr('common.disabled', 'Disabled')) + '</span>');
      Hive.services.routing.toggleRoute(id, enabled);
    });

    $container.on('click.qRouting', '.q-rt-del-btn', function () {
      var $row = $(this).closest('tr');
      var id = $(this).attr('data-id');
      var rt = (state.staticRoutes || []).find(function (r) { return r.id === id; });
      var label = (rt && rt.destination) ? rt.destination : id;
      Hive.ui.confirm({
        title: tr('routing.delete_confirm_title', 'Delete Static Route?'),
        message: tr('routing.delete_confirm_msg', { label: label }, 'Queue static route "{label}" for removal? Changes take effect when you click Apply Changes.'),
        confirmText: tr('routing.queue_removal', 'Queue Removal'),
        danger: true,
        onConfirm: function () {
          Hive.ui.animateRowRemove($row, function () {
            Hive.services.routing.deleteRoute(id).then(function () {
              Hive.ui.notify({
                title: tr('routing.route_removed_title', 'Static Route Removed'),
                message: tr('routing.route_removed_msg', 'Click Apply Changes below to delete this route.'),
                type: 'warning'
              });
            });
          });
        }
      });
    });

    $container.on('click.qRouting', '.q-nb-wol-btn', function () {
      var $btn = $(this);
      if ($btn.hasClass('loading')) return;
      var mac = $btn.attr('data-mac');
      var iface = $btn.attr('data-iface') || 'eth0';
      $btn.addClass('loading disabled');
      Hive.services.diagnostics
        .wakeOnLan(mac, iface, 9)
        .then(function () {
          Hive.ui.notify({
            title: tr('routing.wol_sent_title', 'Magic Packet Sent'),
            message: tr('routing.wol_sent_msg', { mac: mac, iface: iface }, 'Broadcasted 102-byte WoL packet to {mac} on {iface}.'),
            type: 'success'
          });
        })
        .catch(function (err) {
          Hive.ui.notify({
            title: tr('routing.wol_failed_title', 'Wake-on-LAN Failed'),
            message: (err && err.message) || tr('routing.wol_failed_msg', 'Could not send Magic Packet.'),
            type: 'error'
          });
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });

    $(document).on('click.qRoutingModal', '#q-rt-save-btn', saveRouteModal);
    $(document).on('submit.qRoutingModal', '#q-rt-form', function (e) { e.preventDefault(); saveRouteModal(); });

    state.stateListener = function (e) {
      var reason = e && e.detail ? e.detail.reason : '';
      if (reason === 'core-refresh') {
        var modalOpen = $('.ui.modal.active, .ui.modal.visible').length > 0;
        var activeEl = document.activeElement;
        var editingInput = activeEl && /^(INPUT|TEXTAREA|SELECT)$/i.test(activeEl.tagName || '');
        if (!modalOpen && !editingInput) {
          loadAndRender();
        }
        return;
      }
      if (Hive.store.isRuntimeOnlyReason(reason)) return;
      if (reason === 'inline-toggle') {
        state.staticRoutes = JSON.parse(JSON.stringify(Hive.store.getState().staticRoutes || []));
        return;
      }
      loadAndRender();
    };
    window.addEventListener('hive:statechange', state.stateListener);
  }

  function unmount() {
    state.mountToken += 1;
    $(document).off('.qRoutingModal');
    cleanupDetachedModals();
    if (state.stateListener) {
      window.removeEventListener('hive:statechange', state.stateListener);
      state.stateListener = null;
    }
    if (state.$root) {
      state.$root.off('.qRouting');
      state.$root = null;
    }
  }

  Hive.router.register('/network/routing', {
    title: 'Routing & Gateways',
    group: 'Network',
    mount: mount,
    unmount: unmount
  });
})(window, window.jQuery);

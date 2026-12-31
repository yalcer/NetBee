/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2026 Y.A.C. (yalcer)
   Project: NetBee OS (https://github.com/yalcer/NetBee)

   Hive — Network Diagnostics (#/network/diagnostics)
   Live Ping, MTR Traceroute, nslookup, Bounded tcpdump & iperf3 Benchmark.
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
    interfaces: [],
    packets: [],
    iperfSrvStatus: { running: false, remaining_seconds: 0 },
    iperfPollTimer: null
  };

  function formatMtrOutput(data, target) {
    if (!data || !data.report || !Array.isArray(data.report.hubs)) {
      return data && data.raw ? data.raw : JSON.stringify(data, null, 2);
    }
    var lines = [
      tr('diag.mtr_report_header', { target: target }, 'MTR Report to {target}'),
      'Hop  Host                          Loss%   Snt   Last    Avg   Best   Wrst',
      '--------------------------------------------------------------------------'
    ];
    data.report.hubs.forEach(function (h) {
      var hop = String(h.count || '?').padStart(3, ' ');
      var host = String(h.host || '???').padEnd(28, ' ').slice(0, 28);
      var loss = (Number(h['Loss%'] || 0).toFixed(1) + '%').padStart(7, ' ');
      var snt = String(h.Snt || 0).padStart(5, ' ');
      var last = Number(h.Last || 0).toFixed(1).padStart(6, ' ');
      var avg = Number(h.Avg || 0).toFixed(1).padStart(6, ' ');
      var best = Number(h.Best || 0).toFixed(1).padStart(6, ' ');
      var wrst = Number(h.Wrst || 0).toFixed(1).padStart(6, ' ');
      lines.push(hop + '  ' + host + ' ' + loss + ' ' + snt + ' ' + last + ' ' + avg + ' ' + best + ' ' + wrst);
    });
    return lines.join('\n');
  }

  function formatIperfClientSummary(data) {
    if (!data || !data.end) {
      return (data && data.error) ? tr('diag.iperf_error', { error: data.error }, 'iperf3 error: {error}') : JSON.stringify(data, null, 2);
    }
    var sent = data.end.sum_sent || {};
    var recv = data.end.sum_received || {};
    var sentMbps = ((Number(sent.bits_per_second) || 0) / 1e6).toFixed(2);
    var recvMbps = ((Number(recv.bits_per_second) || 0) / 1e6).toFixed(2);
    var retrans = sent.retransmits !== undefined ? sent.retransmits : 0;
    return [
      tr('diag.iperf_complete', 'iperf3 Benchmark Complete'),
      '--------------------------------------------------',
      tr('diag.iperf_sender_rate', { rate: sentMbps, retrans: retrans }, 'Sender Rate   : {rate} Mbps  (Retransmits: {retrans})'),
      tr('diag.iperf_receiver_rate', { rate: recvMbps }, 'Receiver Rate : {rate} Mbps'),
      tr('diag.iperf_duration', { sec: Number(sent.seconds || recv.seconds || 0).toFixed(1) }, 'Duration      : {sec} sec')
    ].join('\n');
  }

  function renderIperfServerPanel() {
    if (!state.$root) return;
    var st = state.iperfSrvStatus || { running: false };
    var esc = Hive.format.escapeHtml;
    var $box = state.$root.find('#q-iperf-srv-status');
    if (st.running) {
      $box.html(
        '<div class="q-kv-list" style="margin-bottom:12px;">' +
        '  <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('diag.iperf_srv_state', 'Server State')) + '</span><span class="q-kv-value"><span class="ui label q-status-success">' + esc(tr('diag.iperf_listening_pid', { pid: st.pid }, 'Listening (PID {pid})')) + '</span></span></div>' +
        '  <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('diag.iperf_auto_stop_ttl', 'Auto-Stop TTL')) + '</span><span class="q-kv-value q-mono">' + esc(tr('diag.seconds_remaining', { sec: st.remaining_seconds }, '{sec}s remaining')) + '</span></div>' +
        '  <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('diag.iperf_lan_client_cmd', 'LAN Client Command')) + '</span><span class="q-kv-value q-mono" style="display:inline-flex;align-items:center;gap:6px;"><span>' + esc(st.client_command || ('iperf3 -c ' + st.bind_ip + ' -p ' + st.port)) + '</span><button type="button" class="q-copy-inline-btn" data-q-copy="' + esc(st.client_command || ('iperf3 -c ' + st.bind_ip + ' -p ' + st.port)) + '" data-q-copy-label="iperf3"><i data-lucide="copy" class="q-icon q-icon-xs"></i></button></span></div>' +
        '</div>' +
        '<button type="button" class="ui negative small button" id="q-iperf-srv-stop-btn"><i data-lucide="square" class="q-icon q-icon-sm"></i><span>' + esc(tr('diag.iperf_stop_srv', 'Stop Local Server')) + '</span></button>'
      );
    } else {
      $box.html(
        '<p class="q-text-muted" style="margin-bottom:12px;">' + esc(tr('diag.iperf_srv_desc', 'Starts an unprivileged iperf3 -s listener on LAN & WireGuard with temporary firewall rules that auto-expire when the timer ends.')) + '</p>' +
        '<button type="button" class="ui primary small button" id="q-iperf-srv-start-btn"><i data-lucide="play" class="q-icon q-icon-sm"></i><span>' + esc(tr('diag.iperf_start_srv', 'Start Temporary Server')) + '</span></button>'
      );
    }
    if (Hive.icons) Hive.icons.render();
  }

  function refreshIperfServer() {
    var token = state.mountToken;
    Hive.services.diagnostics
      .getIperfServer()
      .then(function (st) {
        if (!state.$root || token !== state.mountToken) return;
        state.iperfSrvStatus = st || { running: false };
        renderIperfServerPanel();
      })
      .catch(function () {});
  }

  function populateIfaceDropdowns() {
    var esc = Hive.format.escapeHtml;
    var opts = state.interfaces
      .map(function (i) {
        return '<div class="item" data-value="' + esc(i.device) + '"><span class="q-mono">' + esc(i.device) + '</span> — ' + esc(i.label) + '</div>';
      })
      .join('');
    var $dd = $('#q-cap-iface-dd');
    var cur = $dd.find('input[type="hidden"]').val() || 'eth0';
    $dd.find('.menu').html(opts);
    $dd.dropdown('refresh').dropdown('set selected', cur);

    var lanIf = (Hive.store && Hive.store.getState().lanConfig && Hive.store.getState().lanConfig.interface) || 'eth0';
    var $wolIf = $('#q-wol-iface-dd');
    if ($wolIf.length) {
      var lanOpts = state.interfaces
        .filter(function (i) { return i.zone === 'lan' || i.device === lanIf; })
        .map(function (i) {
          return '<div class="item" data-value="' + esc(i.device) + '"><span class="q-mono">' + esc(i.device) + '</span> — ' + esc(i.label) + '</div>';
        })
        .join('');
      $wolIf.find('.menu').html(lanOpts || '<div class="item" data-value="' + esc(lanIf) + '"><span class="q-mono">' + esc(lanIf) + '</span> — LAN</div>');
      $wolIf.dropdown('refresh').dropdown('set selected', lanIf);
    }

    var $wolDev = $('#q-wol-dev-dd');
    if ($wolDev.length && Hive.store) {
      var st = Hive.store.getState();
      var seenMac = {};
      var devItems = ['<div class="item" data-value="">' + esc(tr('diag.wol_select_device', 'Select known LAN device (optional)...')) + '</div>'];
      ((st.dhcp && st.dhcp.reservations) || []).forEach(function (r) {
        if (r.mac && !seenMac[r.mac.toUpperCase()]) {
          seenMac[r.mac.toUpperCase()] = true;
          devItems.push('<div class="item" data-value="' + esc(r.mac.toUpperCase()) + '"><strong>' + esc(r.hostname) + '</strong> (' + esc(r.ip) + ') — <span class="q-mono">' + esc(r.mac.toUpperCase()) + '</span></div>');
        }
      });
      ((st.dhcp && st.dhcp.leases) || []).forEach(function (l) {
        if (l.mac && !seenMac[l.mac.toUpperCase()]) {
          seenMac[l.mac.toUpperCase()] = true;
          devItems.push('<div class="item" data-value="' + esc(l.mac.toUpperCase()) + '"><strong>' + esc(l.hostname) + '</strong> (' + esc(l.ip) + ') — <span class="q-mono">' + esc(l.mac.toUpperCase()) + '</span></div>');
        }
      });
      (st.neighbors || []).forEach(function (n) {
        if (Hive.validators && Hive.validators.isMAC(n.mac) && !seenMac[n.mac.toUpperCase()]) {
          seenMac[n.mac.toUpperCase()] = true;
          devItems.push('<div class="item" data-value="' + esc(n.mac.toUpperCase()) + '"><span class="q-mono">' + esc(n.ip) + '</span> — <span class="q-mono">' + esc(n.mac.toUpperCase()) + '</span></div>');
        }
      });
      $wolDev.find('.menu').html(devItems.join(''));
      if ($wolDev.data('moduleDropdown')) {
        $wolDev.dropdown('refresh');
      } else {
        $wolDev.dropdown({
          onChange: function (val) {
            if (val) $('#q-wol-mac').val(val);
          }
        });
      }
    }
  }

  function renderPacketTable(summary) {
    if (!state.$root) return;
    var esc = Hive.format.escapeHtml;
    state.$root.find('#q-cap-count').text(tn('diag.packets_count', state.packets.length, null, '{count} packet', '{count} packets'));
    var hasPkts = state.packets.length > 0;
    state.$root.find('#q-cap-export-btn').prop('disabled', !hasPkts).toggleClass('disabled', !hasPkts);
    if (summary) state.$root.find('#q-cap-summary').text(summary);

    var $tbody = state.$root.find('#q-cap-tbody');
    if (!state.packets.length) {
      $tbody.html('<tr><td style="text-align:center;padding:24px;color:var(--q-text-muted);">' + esc(tr('diag.cap_empty', 'Select an interface and click "Capture Packets" to run bounded tcpdump.')) + '</td></tr>');
      return;
    }
    $tbody.html(
      state.packets
        .map(function (line) {
          return '<tr><td class="q-mono" style="font-size:12px;">' + esc(line) + '</td></tr>';
        })
        .join('')
    );
  }

  function mount($container) {
    state.mountToken += 1;
    var token = state.mountToken;
    state.$root = $container;
    state.packets = [];

    Hive.services.interfaces.list().then(function (ifaces) {
      if (!state.$root || token !== state.mountToken) return;
      state.interfaces = ifaces;

      var esc = Hive.format.escapeHtml;
      var html =
        '<div class="q-page-header">' +
        '  <div>' +
        '    <h1 class="q-page-title">' + esc(tr('diag.title', 'Network Diagnostics')) + '</h1>' +
        '    <p class="q-page-subtitle">' + esc(tr('diag.subtitle', 'Run Ping, MTR traceroute, DNS lookups, packet capture, speed tests, and Wake-on-LAN.')) + '</p>' +
        '  </div>' +
        '</div>' +

        '<div id="q-diag-tabs-ctx">' +
        '  <div class="q-zone-tabs-bar">' +
        '    <div class="ui secondary pointing menu" data-tab-context="#q-diag-tabs-ctx">' +
        '      <a class="item active" data-tab="ping">' + esc(tr('diag.tab_ping', 'Ping & MTR Traceroute')) + '</a>' +
        '      <a class="item" data-tab="dns">' + esc(tr('diag.tab_dns', 'DNS Lookup (nslookup)')) + '</a>' +
        '      <a class="item" data-tab="capture">' + esc(tr('diag.tab_capture', 'Packet Capture (tcpdump)')) + '</a>' +
        '      <a class="item" data-tab="iperf">' + esc(tr('diag.tab_iperf', 'Bandwidth Benchmark (iperf3)')) + '</a>' +
        '      <a class="item" data-tab="wol">' + esc(tr('diag.tab_wol', 'Wake-on-LAN (WoL)')) + '</a>' +
        '    </div>' +
        '  </div>' +

        // Tab 1: Ping & MTR
        '  <div class="ui tab active q-tab-plain" data-tab="ping">' +
        '    <div class="q-card">' +
        '      <form class="ui form" id="q-dg-ping-form" novalidate style="margin-bottom:var(--q-space-4);">' +
        '        <div class="three fields">' +
        '          <div class="field"><label>' + esc(tr('diag.ping_tool', 'Diagnostic Tool')) + '</label><div class="ui fluid selection dropdown" id="q-dg-tool-dd"><input type="hidden" id="q-dg-tool" value="ping"><i class="dropdown icon"></i><div class="text">' + esc(tr('diag.tool_icmp_ping', 'ICMP Ping')) + '</div><div class="menu"><div class="item" data-value="ping">' + esc(tr('diag.tool_icmp_ping', 'ICMP Ping')) + '</div><div class="item" data-value="mtr">' + esc(tr('diag.tool_mtr', 'MTR Path Traceroute')) + '</div></div></div></div>' +
        '          <div class="field required"><label for="q-dg-target">' + esc(tr('diag.ping_target', 'Target IP / Hostname')) + '</label><input id="q-dg-target" type="text" class="q-mono" value="1.1.1.1" placeholder="' + esc(tr('diag.ping_target_ph', '1.1.1.1 or cloudflare.com')) + '"></div>' +
        '          <div class="field"><label for="q-dg-count">' + esc(tr('diag.ping_count', 'Packets / Cycles (1 – 10)')) + '</label><input id="q-dg-count" type="number" class="q-mono" value="4" min="1" max="10"></div>' +
        '        </div>' +
        '        <div style="display:flex;gap:8px;flex-wrap:wrap;">' +
        '          <button type="submit" class="ui primary small button" id="q-dg-run-btn"><i data-lucide="play" class="q-icon q-icon-sm"></i><span>' + esc(tr('diag.ping_run', 'Run Probe')) + '</span></button>' +
        '          <button type="button" class="ui secondary small button" id="q-dg-copy-btn"><i data-lucide="copy" class="q-icon q-icon-sm"></i><span>' + esc(tr('diag.copy_output', 'Copy Output')) + '</span></button>' +
        '        </div>' +
        '      </form>' +
        '      <div class="q-console">' +
        '        <div class="q-console-header"><span>' + esc(tr('diag.console_title', 'Diagnostic Output')) + '</span><span id="q-dg-console-status">' + esc(tr('diag.status_ready', 'ready')) + '</span></div>' +
        '        <pre class="q-console-body" id="q-dg-console">' + esc(tr('diag.ping_initial', 'Select ICMP Ping or MTR Traceroute and click "Run Probe".')) + '</pre>' +
        '      </div>' +
        '    </div>' +
        '  </div>' +

        // Tab 2: DNS Lookup
        '  <div class="ui tab q-tab-plain" data-tab="dns">' +
        '    <div class="q-card">' +
        '      <form class="ui form" id="q-dg-dns-form" novalidate style="margin-bottom:var(--q-space-4);">' +
        '        <div class="two fields">' +
        '          <div class="field required"><label for="q-dg-dns-host">' + esc(tr('diag.dns_host', 'Hostname / Domain')) + '</label><input id="q-dg-dns-host" type="text" class="q-mono" value="cloudflare.com" placeholder="example.com"></div>' +
        '          <div class="field"><label for="q-dg-dns-srv">' + esc(tr('diag.dns_server', 'DNS Server (Optional — leave blank for local resolver)')) + '</label><input id="q-dg-dns-srv" type="text" class="q-mono" placeholder="' + esc(tr('diag.dns_server_ph', '127.0.0.1 or 1.1.1.1')) + '"></div>' +
        '        </div>' +
        '        <button type="submit" class="ui primary small button" id="q-dg-dns-btn"><i data-lucide="search" class="q-icon q-icon-sm"></i><span>' + esc(tr('diag.dns_run', 'Run nslookup')) + '</span></button>' +
        '      </form>' +
        '      <div class="q-console">' +
        '        <div class="q-console-header"><span>nslookup</span><span id="q-dg-dns-st">' + esc(tr('diag.status_ready', 'ready')) + '</span></div>' +
        '        <pre class="q-console-body" id="q-dg-dns-out">' + esc(tr('diag.dns_initial', 'Enter a domain name and run nslookup.')) + '</pre>' +
        '      </div>' +
        '    </div>' +
        '  </div>' +

        // Tab 3: Bounded Packet Capture
        '  <div class="ui tab q-tab-plain" data-tab="capture">' +
        '    <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '      <form class="ui form" id="q-cap-form" novalidate>' +
        '        <div class="four fields" style="align-items:end;margin-bottom:0;">' +
        '          <div class="field"><label>' + esc(tr('common.interface', 'Interface')) + '</label><div class="ui fluid selection dropdown" id="q-cap-iface-dd"><input type="hidden" id="q-cap-iface" value="eth0"><i class="dropdown icon"></i><div class="text">eth0</div><div class="menu"></div></div></div>' +
        '          <div class="field"><label>' + esc(tr('diag.cap_proto', 'Protocol Filter')) + '</label><div class="ui fluid selection dropdown" id="q-cap-proto-dd"><input type="hidden" id="q-cap-proto" value=""><i class="dropdown icon"></i><div class="text">' + esc(tr('diag.cap_proto_any', 'ANY')) + '</div><div class="menu"><div class="item" data-value="">' + esc(tr('diag.cap_proto_any', 'ANY')) + '</div><div class="item" data-value="tcp">TCP</div><div class="item" data-value="udp">UDP</div><div class="item" data-value="icmp">ICMP</div><div class="item" data-value="arp">ARP</div></div></div></div>' +
        '          <div class="field"><label for="q-cap-port">' + esc(tr('diag.cap_port', 'Port (Optional)')) + '</label><input id="q-cap-port" type="number" class="q-mono" min="1" max="65535" placeholder="' + esc(tr('diag.cap_port_ph', 'e.g. 53 or 443')) + '"></div>' +
        '          <div class="field"><label for="q-cap-cnt">' + esc(tr('diag.cap_max_pkts', 'Max Packets (1–50)')) + '</label><input id="q-cap-cnt" type="number" class="q-mono" min="1" max="50" value="20"></div>' +
        '        </div>' +
        '        <div style="display:flex;gap:8px;margin-top:12px;">' +
        '          <button type="submit" class="ui primary small button" id="q-cap-run-btn"><i data-lucide="radio" class="q-icon q-icon-sm"></i><span>' + esc(tr('diag.cap_run', 'Capture Packets')) + '</span></button>' +
        '          <button type="button" class="ui secondary small button disabled" id="q-cap-export-btn" disabled><i data-lucide="download" class="q-icon q-icon-sm"></i><span>' + esc(tr('diag.cap_export', 'Export .txt')) + '</span></button>' +
        '        </div>' +
        '      </form>' +
        '    </div>' +
        '    <div class="q-toolbar"><div class="q-toolbar-left"><span class="q-mono q-text-muted" id="q-cap-summary">' + esc(tr('common.idle', 'Idle')) + '</span></div><div class="q-toolbar-right"><span class="ui label q-mono" id="q-cap-count">' + esc(tn('diag.packets_count', 0, null, '{count} packet', '{count} packets')) + '</span></div></div>' +
        '    <div class="q-table-wrap"><table class="ui striped table"><thead><tr><th>' + esc(tr('diag.cap_table_header', 'Captured Frame Summary (tcpdump -nn)')) + '</th></tr></thead><tbody id="q-cap-tbody"></tbody></table></div>' +
        '  </div>' +

        // Tab 4: iperf3 Client & Local Temporary Server
        '  <div class="ui tab q-tab-plain" data-tab="iperf">' +
        '    <div class="q-backup-grid">' +
        '      <div class="q-card">' +
        '        <div class="q-card-header"><div><h2 class="q-card-title"><i data-lucide="gauge" class="q-icon q-text-accent"></i><span>' + esc(tr('diag.iperf_cli_title', 'iperf3 Client Test')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('diag.iperf_cli_subtitle', 'Benchmark throughput against a remote or LAN iperf3 server.')) + '</p></div></div>' +
        '        <form class="ui form" id="q-iperf-cli-form" novalidate>' +
        '          <div class="two fields">' +
        '            <div class="field required"><label for="q-ipf-host">' + esc(tr('diag.iperf_cli_host', 'Remote iperf3 Host')) + '</label><input id="q-ipf-host" type="text" class="q-mono" placeholder="192.168.10.50"></div>' +
        '            <div class="field"><label for="q-ipf-port">' + esc(tr('diag.port', 'Port')) + '</label><input id="q-ipf-port" type="number" class="q-mono" value="5201" min="1" max="65535"></div>' +
        '          </div>' +
        '          <div class="two fields" style="align-items:end;">' +
        '            <div class="field"><label for="q-ipf-dur">' + esc(tr('diag.iperf_cli_dur', 'Duration (1–15s)')) + '</label><input id="q-ipf-dur" type="number" class="q-mono" value="5" min="1" max="15"></div>' +
        '            <div class="field"><div class="ui toggle checkbox"><input type="checkbox" id="q-ipf-rev"><label for="q-ipf-rev">' + esc(tr('diag.iperf_cli_rev', 'Reverse Mode (-R Download)')) + '</label></div></div>' +
        '          </div>' +
        '          <button type="submit" class="ui primary small button" id="q-ipf-cli-btn"><i data-lucide="play" class="q-icon q-icon-sm"></i><span>' + esc(tr('diag.iperf_cli_run', 'Run Client Benchmark')) + '</span></button>' +
        '        </form>' +
        '        <pre class="q-code-block" id="q-ipf-cli-out" style="margin-top:var(--q-space-3);">' + esc(tr('diag.iperf_cli_initial', 'Ready to run iperf3 client benchmark.')) + '</pre>' +
        '      </div>' +

        '      <div class="q-card">' +
        '        <div class="q-card-header"><div><h2 class="q-card-title"><i data-lucide="server" class="q-icon q-text-accent"></i><span>' + esc(tr('diag.iperf_srv_title', 'Local Temporary iperf3 Server')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('diag.iperf_srv_subtitle', 'Test LAN Wi-Fi/Ethernet or WireGuard speed directly to the router.')) + '</p></div></div>' +
        '        <div class="ui form" style="margin-bottom:var(--q-space-3);">' +
        '          <div class="two fields">' +
        '            <div class="field"><label for="q-ipf-srv-port">' + esc(tr('diag.iperf_srv_port', 'Listen Port (1024–65535)')) + '</label><input id="q-ipf-srv-port" type="number" class="q-mono" value="5201" min="1024" max="65535"></div>' +
        '            <div class="field"><label for="q-ipf-srv-ttl">' + esc(tr('diag.iperf_srv_ttl', 'Auto-Expire TTL (Seconds)')) + '</label><input id="q-ipf-srv-ttl" type="number" class="q-mono" value="300" min="10" max="3600"></div>' +
        '          </div>' +
        '        </div>' +
        '        <div id="q-iperf-srv-status"></div>' +
        '      </div>' +
        '    </div>' +
        '  </div>' +

        // Tab 5: Wake-on-LAN Magic Packet Sender
        '  <div class="ui tab q-tab-plain" data-tab="wol">' +
        '    <div class="q-card">' +
        '      <div class="q-card-header"><div><h2 class="q-card-title"><i data-lucide="zap" class="q-icon q-text-accent"></i><span>' + esc(tr('diag.wol_title', 'Wake-on-LAN Magic Packet Transmitter')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('diag.wol_subtitle', 'Broadcasts an IEEE 802.3 102-byte Magic Packet (FF:FF:FF:FF:FF:FF + 16x MAC) across the LAN broadcast domain.')) + '</p></div></div>' +
        '      <form class="ui form" id="q-wol-form" novalidate style="margin-bottom:var(--q-space-4);">' +
        '        <div class="field">' +
        '          <label>' + esc(tr('diag.wol_quick_pick', 'Quick-Pick Known LAN Host (Static Leases, DHCP Leases & ARP)')) + '</label>' +
        '          <div class="ui fluid search selection dropdown" id="q-wol-dev-dd" data-q-manual-init><input type="hidden" id="q-wol-dev" value=""><i class="dropdown icon"></i><div class="default text">' + esc(tr('diag.wol_select_device', 'Select known LAN device (optional)...')) + '</div><div class="menu"></div></div>' +
        '        </div>' +
        '        <div class="three fields">' +
        '          <div class="field required" id="q-wol-mac-field">' +
        '            <label for="q-wol-mac">' + esc(tr('diag.wol_mac_label', 'Target Hardware MAC Address')) + '</label>' +
        '            <input id="q-wol-mac" type="text" class="q-mono" placeholder="AA:BB:CC:DD:EE:FF">' +
        '            <span class="q-field-error" id="q-wol-mac-err" hidden>' + esc(tr('diag.wol_mac_invalid', 'Enter a valid 48-bit MAC address (AA:BB:CC:DD:EE:FF).')) + '</span>' +
        '          </div>' +
        '          <div class="field">' +
        '            <label>' + esc(tr('diag.wol_iface_label', 'Broadcast Interface')) + '</label>' +
        '            <div class="ui fluid selection dropdown" id="q-wol-iface-dd"><input type="hidden" id="q-wol-iface" value="eth0"><i class="dropdown icon"></i><div class="text">eth0</div><div class="menu"></div></div>' +
        '          </div>' +
        '          <div class="field">' +
        '            <label>' + esc(tr('diag.wol_port_label', 'Destination UDP Port')) + '</label>' +
        '            <div class="ui fluid selection dropdown" id="q-wol-port-dd"><input type="hidden" id="q-wol-port" value="9"><i class="dropdown icon"></i><div class="text">' + esc(tr('diag.wol_port_9', 'UDP 9 (Discard — Standard)')) + '</div><div class="menu"><div class="item" data-value="9">' + esc(tr('diag.wol_port_9', 'UDP 9 (Discard — Standard)')) + '</div><div class="item" data-value="7">' + esc(tr('diag.wol_port_7', 'UDP 7 (Echo)')) + '</div></div></div>' +
        '          </div>' +
        '        </div>' +
        '        <button type="submit" class="ui primary small button" id="q-wol-send-btn"><i data-lucide="zap" class="q-icon q-icon-sm"></i><span>' + esc(tr('diag.wol_send_btn', 'Send Magic Packet')) + '</span></button>' +
        '      </form>' +
        '      <div class="q-console">' +
        '        <div class="q-console-header"><span>wake-on-lan</span><span id="q-wol-st">' + esc(tr('diag.status_ready', 'ready')) + '</span></div>' +
        '        <pre class="q-console-body" id="q-wol-out">' + esc(tr('diag.wol_initial', 'Select a known LAN host or enter a MAC address and click "Send Magic Packet".')) + '</pre>' +
        '      </div>' +
        '    </div>' +
        '  </div>' +
        '</div>';

      $container.html(html);
      if (Hive.icons) Hive.icons.render();
      if (Hive.ui) Hive.ui.init($container);
      populateIfaceDropdowns();
      renderPacketTable(tr('common.idle', 'Idle'));
      refreshIperfServer();

      if (Hive.services && Hive.services.ensureDomain) {
        Hive.services.ensureDomain('dhcpDns').then(function () {
          if (!state.$root || token !== state.mountToken) return;
          populateIfaceDropdowns();
        }).catch(function () { });
      }

      state.iperfPollTimer = window.setInterval(function () {
        if (!document.hidden && state.iperfSrvStatus && state.iperfSrvStatus.running) refreshIperfServer();
      }, 3000);
    }).catch(function (err) {
      if (!state.$root || token !== state.mountToken) return;
      Hive.ui.renderErrorState($container, {
        title: tr('diag.load_error_title', 'Failed to Load Network Diagnostics'),
        message: (err && err.message) || tr('diag.load_error_msg', 'Could not query router interfaces for diagnostics.'),
        onRetry: function () { mount($container); }
      });
    });

    $container.on('submit.qDiag', '#q-dg-ping-form', function (e) {
      e.preventDefault();
      var tool = $('#q-dg-tool').val() || 'ping';
      var host = $.trim($('#q-dg-target').val());
      var count = Math.max(1, Math.min(10, Number($('#q-dg-count').val()) || 4));
      if (!host) {
        Hive.ui.notify({ title: tr('diag.ping_target_req_title', 'Target Host Required'), message: tr('diag.ping_target_req_msg', 'Enter an IP address or hostname to probe.'), type: 'warning' });
        $('#q-dg-target').trigger('focus');
        return;
      }
      var $btn = $('#q-dg-run-btn').addClass('loading disabled');
      var $out = $('#q-dg-console').addClass('q-console-running').text(tr('diag.ping_running', { tool: tool, host: host }, 'Running {tool} against {host} ...'));
      $('#q-dg-console-status').text(tr('diag.status_running', 'running...'));

      var req = tool === 'mtr' ? Hive.services.diagnostics.mtr(host, count) : Hive.services.diagnostics.ping(host, count);
      req
        .then(function (res) {
          if (tool === 'mtr') {
            $out.text(formatMtrOutput(res, host));
            $('#q-dg-console-status').text(tr('diag.status_completed', 'completed'));
          } else {
            $out.text(res.output || tr('diag.no_output', 'No output'));
            $('#q-dg-console-status').text(res.ok ? tr('diag.status_completed', 'completed') : tr('diag.status_packet_loss', 'packet loss'));
          }
        })
        .catch(function (err) {
          $out.text(tr('diag.error_prefix', { msg: err.message }, 'Error: {msg}'));
          $('#q-dg-console-status').text(tr('diag.status_error', 'error'));
        })
        .then(function () {
          $btn.removeClass('loading disabled');
          $out.removeClass('q-console-running');
        });
    });

    $container.on('click.qDiag', '#q-dg-copy-btn', function () {
      if (Hive.ui && Hive.ui.copyText) {
        Hive.ui.copyText($('#q-dg-console').text(), tr('diag.console_title', 'Diagnostic Output'));
      }
    });

    $container.on('submit.qDiag', '#q-dg-dns-form', function (e) {
      e.preventDefault();
      var host = $.trim($('#q-dg-dns-host').val());
      var srv = $.trim($('#q-dg-dns-srv').val());
      if (!host) {
        Hive.ui.notify({ title: tr('diag.dns_domain_req_title', 'Domain Required'), message: tr('diag.dns_domain_req_msg', 'Enter a domain name to resolve (e.g. cloudflare.com).'), type: 'warning' });
        $('#q-dg-dns-host').trigger('focus');
        return;
      }
      var $btn = $('#q-dg-dns-btn').addClass('loading disabled');
      $('#q-dg-dns-st').text(tr('diag.status_resolving', 'resolving...'));
      Hive.services.diagnostics
        .dnsLookup(host, srv)
        .then(function (res) {
          $('#q-dg-dns-out').text(res.output || tr('diag.no_output', 'No output'));
          $('#q-dg-dns-st').text(res.ok ? 'NOERROR' : tr('diag.status_failed', 'failed'));
        })
        .catch(function (err) {
          $('#q-dg-dns-out').text(tr('diag.error_prefix', { msg: err.message }, 'Error: {msg}'));
          $('#q-dg-dns-st').text(tr('diag.status_error', 'error'));
        })
        .then(function () {
          $btn.removeClass('loading disabled');
        });
    });

    $container.on('submit.qDiag', '#q-cap-form', function (e) {
      e.preventDefault();
      var iface = $('#q-cap-iface').val() || 'eth0';
      var proto = $('#q-cap-proto').val() || '';
      var port = Number($('#q-cap-port').val() || 0);
      var cnt = Math.max(1, Math.min(50, Number($('#q-cap-cnt').val()) || 20));
      var $btn = $('#q-cap-run-btn').addClass('loading disabled');
      $('#q-cap-summary').text(tn('diag.cap_capturing', cnt, { iface: iface }, 'Capturing up to {count} packet on {iface} (12s max timeout)...', 'Capturing up to {count} packets on {iface} (12s max timeout)...'));

      Hive.services.diagnostics
        .capture({ interface: iface, proto: proto, port: port, count: cnt })
        .then(function (res) {
          state.packets = res.packets || [];
          renderPacketTable(res.summary || tr('diag.cap_complete', 'Capture complete'));
        })
        .catch(function (err) {
          Hive.ui.notify({ title: tr('diag.cap_error_title', 'Capture Error'), message: err.message, type: 'error' });
          $('#q-cap-summary').text(tr('diag.cap_failed', 'Capture failed'));
        })
        .then(function () {
          $btn.removeClass('loading disabled');
        });
    });

    $container.on('click.qDiag', '#q-cap-export-btn', function () {
      if (!state.packets.length) return;
      Hive.ui.downloadBlob('netbee-capture.txt', state.packets.join('\n'), 'text/plain;charset=utf-8');
    });

    $container.on('submit.qDiag', '#q-iperf-cli-form', function (e) {
      e.preventDefault();
      var host = $.trim($('#q-ipf-host').val());
      var port = Number($('#q-ipf-port').val() || 5201);
      var dur = Math.max(1, Math.min(15, Number($('#q-ipf-dur').val()) || 5));
      var rev = $('#q-ipf-rev').is(':checked');
      if (!host) {
        Hive.ui.notify({ title: tr('diag.iperf_host_req_title', 'Host Required'), message: tr('diag.iperf_host_req_msg', 'Enter target iperf3 server IP/hostname.'), type: 'warning' });
        return;
      }
      var $btn = $('#q-ipf-cli-btn').addClass('loading disabled');
      $('#q-ipf-cli-out').text(tr('diag.iperf_running', { cmd: 'iperf3 -c ' + host + ' -p ' + port + ' -t ' + dur + (rev ? ' -R' : '') }, 'Running {cmd} ...'));

      Hive.services.diagnostics
        .iperfClient({ host: host, port: port, duration: dur, reverse: rev })
        .then(function (res) {
          $('#q-ipf-cli-out').text(formatIperfClientSummary(res));
        })
        .catch(function (err) {
          $('#q-ipf-cli-out').text(tr('diag.error_prefix', { msg: err.message }, 'Error: {msg}'));
        })
        .then(function () {
          $btn.removeClass('loading disabled');
        });
    });

    $container.on('click.qDiag', '#q-iperf-srv-start-btn', function () {
      var port = Number($('#q-ipf-srv-port').val() || 5201);
      var ttl = Number($('#q-ipf-srv-ttl').val() || 300);
      var $btn = $(this).addClass('loading disabled');
      Hive.services.diagnostics
        .startIperfServer({ port: port, durationSeconds: ttl })
        .then(function (st) {
          state.iperfSrvStatus = st;
          renderIperfServerPanel();
          Hive.ui.notify({ title: tr('diag.iperf_srv_started_title', 'iperf3 Server Started'), message: tr('diag.iperf_srv_started_msg', { port: port, ttl: ttl }, 'Listening on port {port} for {ttl}s.'), type: 'success' });
        })
        .catch(function (err) {
          Hive.ui.notify({ title: tr('diag.iperf_srv_start_fail', 'Start Failed'), message: err.message, type: 'error' });
          $btn.removeClass('loading disabled');
        });
    });

    $container.on('click.qDiag', '#q-iperf-srv-stop-btn', function () {
      var $btn = $(this).addClass('loading disabled');
      Hive.services.diagnostics
        .stopIperfServer()
        .then(function () {
          state.iperfSrvStatus = { running: false };
          renderIperfServerPanel();
          Hive.ui.notify({ title: tr('diag.iperf_srv_stopped_title', 'iperf3 Server Stopped'), message: tr('diag.iperf_srv_stopped_msg', 'Closed listener and removed temporary firewall rule.'), type: 'info' });
        })
        .catch(function (err) {
          Hive.ui.notify({ title: tr('diag.iperf_srv_stop_fail', 'Stop Failed'), message: err.message, type: 'error' });
          $btn.removeClass('loading disabled');
        });
    });

    $container.on('submit.qDiag', '#q-wol-form', function (e) {
      e.preventDefault();
      var mac = $.trim($('#q-wol-mac').val()).replace(/-/g, ':').toUpperCase();
      var iface = $('#q-wol-iface').val() || 'eth0';
      var port = Number($('#q-wol-port').val() || 9);
      $('#q-wol-mac-field').removeClass('error');
      $('#q-wol-mac-err').attr('hidden', true);

      if (!Hive.validators.isMAC(mac)) {
        $('#q-wol-mac-field').addClass('error');
        $('#q-wol-mac-err').removeAttr('hidden');
        return;
      }

      var $btn = $('#q-wol-send-btn').addClass('loading disabled');
      $('#q-wol-st').text(tr('diag.status_transmitting', 'transmitting...'));
      Hive.services.diagnostics
        .wakeOnLan(mac, iface, port)
        .then(function (res) {
          var targets = (res && Array.isArray(res.targets) && res.targets.length) ? res.targets.join(', ') : ('broadcast:' + port);
          $('#q-wol-out').text(
            tr('diag.wol_sent_log', { mac: mac, iface: iface, targets: targets }, 'Transmitted 102-byte IEEE 802.3 Magic Packet\n  Target MAC : {mac}\n  Interface  : {iface}\n  Broadcast  : {targets}')
          );
          $('#q-wol-st').text(tr('diag.status_sent', 'sent'));
          Hive.ui.notify({ title: tr('diag.wol_sent_title', 'Magic Packet Sent'), message: tr('diag.wol_sent_msg', { mac: mac }, 'Sent Wake-on-LAN frame to {mac}.'), type: 'success' });
        })
        .catch(function (err) {
          $('#q-wol-out').text(tr('diag.error_prefix', { msg: err.message || tr('diag.wol_send_fail_msg', 'Failed to send Magic Packet.') }, 'Error: {msg}'));
          $('#q-wol-st').text(tr('diag.status_error', 'error'));
          Hive.ui.notify({ title: tr('diag.wol_fail_title', 'Wake-on-LAN Failed'), message: err.message || tr('diag.wol_transmit_fail_msg', 'Failed to transmit Magic Packet.'), type: 'error' });
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });
  }

  function unmount() {
    state.mountToken += 1;
    if (state.iperfPollTimer) {
      window.clearInterval(state.iperfPollTimer);
      state.iperfPollTimer = null;
    }
    if (state.$root) {
      state.$root.off('.qDiag');
      state.$root = null;
    }
  }

  Hive.router.register('/network/diagnostics', {
    title: 'Diagnostics',
    group: 'Network',
    mount: mount,
    unmount: unmount
  });
})(window, window.jQuery);

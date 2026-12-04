/* ==========================================================================
   Hive — System Module: Unified System Logs (#/system/logs)
   Combines Service Logs (/var/log/messages) & Kernel Logs (dmesg) under a
   single navigation view with an internal menu, live terminal-style raw output,
   structured parsed log tables, lazy tab/row hydration, rotate/clear & exports.
   ========================================================================== */
(function (window, $) {
  'use strict';

  var Hive = (window.Hive = window.Hive || {});

  var state = {
    $root: null,
    mountToken: 0,
    activeTab: 'service',

    serviceLoaded: false,
    serviceLogs: [],
    serviceLimit: 300,
    serviceSearch: '',
    serviceModFilter: 'all',
    serviceSevFilter: 'all',
    serviceWrap: false,

    kernelLoaded: false,
    kernelLogs: [],
    kernelLimit: 400,
    kernelSearch: '',
    kernelSubFilter: 'all',
    kernelLvlFilter: 'all',
    kernelWrap: false,

    stateListener: null
  };

  function cleanupDetachedModals() {
    $('#q-svc-log-modal, #q-kern-log-modal').modal('hide').remove();
    if (Hive.lazy && state.$root) {
      Hive.lazy.disconnect(state.$root);
    }
  }

  function highlightUnifiedNav() {
    $('.q-nav-item').removeClass('is-active');
    $('.q-nav-item')
      .filter(function () { return $(this).attr('data-q-route') === '/system/logs'; })
      .addClass('is-active');
  }

  /* ---- Filtering Helpers ---- */

  function getFilteredService() {
    var q = state.serviceSearch.toLowerCase();
    return state.serviceLogs.filter(function (row) {
      if (state.serviceModFilter !== 'all' && row.module !== state.serviceModFilter) return false;
      if (state.serviceSevFilter !== 'all' && row.severity !== state.serviceSevFilter) return false;
      if (q) {
        var hay = (row.timestamp + ' ' + row.actor + ' ' + row.sourceIp + ' ' + row.module + ' ' + row.summary + ' ' + (row.raw || '')).toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });
  }

  function getFilteredKernel() {
    var q = state.kernelSearch.toLowerCase();
    return state.kernelLogs.filter(function (row) {
      if (state.kernelSubFilter !== 'all' && row.subsystem !== state.kernelSubFilter) return false;
      if (state.kernelLvlFilter !== 'all' && row.level !== state.kernelLvlFilter) return false;
      if (q) {
        var hay = (row.bootTime + ' ' + row.subsystem + ' ' + row.level + ' ' + row.device + ' ' + row.message + ' ' + (row.raw || '')).toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });
  }

  function formatRawServiceLines(rows) {
    if (!rows.length) {
      return '# No syslog lines in /var/log/messages match the active filters.';
    }
    return rows
      .slice()
      .reverse()
      .map(function (r) {
        return r.raw || (r.timestamp + ' ' + (r.sourceIp || 'netbee') + ' ' + r.module + '[' + r.actor + ']: ' + r.summary);
      })
      .join('\n');
  }

  function formatRawKernelLines(rows) {
    if (!rows.length) {
      return '# No kernel ring-buffer (dmesg) entries match the active filters.';
    }
    return rows
      .slice()
      .reverse()
      .map(function (r) {
        return r.raw || ('[' + r.bootTime + '] ' + r.subsystem + ': ' + r.message);
      })
      .join('\n');
  }

  /* ---- Dropdown Sync ---- */

  function refreshProcessDropdown() {
    if (!state.$root) return;
    var esc = Hive.format.escapeHtml;
    var seen = {};
    var procs = [];
    state.serviceLogs.forEach(function (r) {
      if (r.module && !seen[r.module]) {
        seen[r.module] = true;
        procs.push(r.module);
      }
    });
    procs.sort();
    var items = '<div class="item" data-value="all">All Processes</div>' +
      procs.map(function (p) { return '<div class="item" data-value="' + esc(p) + '">' + esc(p) + '</div>'; }).join('');
    var $dd = state.$root.find('#q-slog-mod-dd');
    if ($dd.length) {
      $dd.find('.menu').html(items);
      $dd.dropdown('refresh');
    }
  }

  function refreshSubsystemDropdown() {
    if (!state.$root) return;
    var esc = Hive.format.escapeHtml;
    var seen = {};
    var subs = [];
    state.kernelLogs.forEach(function (r) {
      if (r.subsystem && !seen[r.subsystem]) {
        seen[r.subsystem] = true;
        subs.push(r.subsystem);
      }
    });
    subs.sort();
    var items = '<div class="item" data-value="all">All Subsystems</div>' +
      subs.map(function (s) { return '<div class="item" data-value="' + esc(s) + '">' + esc(s) + '</div>'; }).join('');
    var $dd = state.$root.find('#q-klog-sub-dd');
    if ($dd.length) {
      $dd.find('.menu').html(items);
      $dd.dropdown('refresh');
    }
  }

  /* ---- Renderers (Terminal + Progressive Lazy Table) ---- */

  function renderServiceRowHtml(r) {
    var esc = Hive.format.escapeHtml;
    var sevMap = {
      success: { cls: 'q-status-success', dot: 'is-success' },
      warning: { cls: 'q-status-warning', dot: 'is-warning' },
      error:   { cls: 'q-status-danger',  dot: 'is-danger' },
      info:    { cls: 'q-status-info',    dot: 'is-info' }
    };
    var s = sevMap[r.severity] || sevMap.info;
    return (
      '<tr class="q-audit-row-clickable q-slog-row" tabindex="0" role="button" data-id="' + esc(r.id) + '">' +
      '  <td class="q-mono q-text-secondary" style="white-space:nowrap;">' + esc(r.timestamp) + '</td>' +
      '  <td><span class="ui label ' + s.cls + '"><span class="q-status-dot ' + s.dot + '"></span>' + esc(r.severity) + '</span></td>' +
      '  <td><span class="ui label q-badge-square q-mono">' + esc(r.module) + '</span></td>' +
      '  <td class="q-mono q-text-secondary">' + esc(r.actor) + '</td>' +
      '  <td class="q-mono" style="font-size:12.5px;">' + esc(r.summary) + '</td>' +
      '  <td><button type="button" class="ui mini icon button q-btn-ghost q-slog-view-btn" data-id="' + esc(r.id) + '" aria-label="Inspect syslog line"><i data-lucide="eye" class="q-icon q-icon-sm"></i></button></td>' +
      '</tr>'
    );
  }

  function renderKernelRowHtml(r) {
    var esc = Hive.format.escapeHtml;
    var lvlMap = {
      err:    { cls: 'q-status-danger',  dot: 'is-danger' },
      warn:   { cls: 'q-status-warning', dot: 'is-warning' },
      notice: { cls: 'q-status-success', dot: 'is-success' },
      info:   { cls: 'q-status-info',    dot: 'is-info' }
    };
    var lv = lvlMap[r.level] || lvlMap.info;
    return (
      '<tr class="q-audit-row-clickable q-klog-row" tabindex="0" role="button" data-id="' + esc(r.id) + '">' +
      '  <td class="q-mono q-text-muted" style="white-space:nowrap;">[' + esc(r.bootTime) + ']</td>' +
      '  <td><span class="ui label ' + lv.cls + ' q-mono"><span class="q-status-dot ' + lv.dot + '"></span>' + esc(r.level) + '</span></td>' +
      '  <td><span class="ui label q-badge-square q-mono">' + esc(r.subsystem) + '</span></td>' +
      '  <td class="q-mono q-text-secondary">' + esc(r.device || '—') + '</td>' +
      '  <td class="q-mono" style="font-size:12.5px;">' + esc(r.message) + '</td>' +
      '  <td><button type="button" class="ui mini icon button q-btn-ghost q-klog-view-btn" data-id="' + esc(r.id) + '" aria-label="Inspect kernel message"><i data-lucide="eye" class="q-icon q-icon-sm"></i></button></td>' +
      '</tr>'
    );
  }

  function renderServiceView(scrollTerminalBottom) {
    if (!state.$root) return;
    var rows = getFilteredService();

    state.$root.find('[data-log-count="service"]').text(state.serviceLogs.length);
    state.$root.find('#q-slog-count').text(rows.length + ' of ' + state.serviceLogs.length + ' lines');

    // 1. Terminal-style raw output (same style as Live Chrony Synchronization Status)
    var $term = state.$root.find('#q-slog-terminal');
    if ($term.length) {
      $term.toggleClass('is-wrapped', state.serviceWrap);
      $term.text(formatRawServiceLines(rows));
      if (scrollTerminalBottom && $term[0]) {
        $term[0].scrollTop = $term[0].scrollHeight;
      }
    }

    // 2. Structured parsed table (progressive lazy batched rendering)
    var $tbody = state.$root.find('#q-slog-tbody');
    if (!rows.length) {
      if (Hive.lazy) Hive.lazy.disconnect($tbody);
      $tbody.html('<tr><td colspan="6" style="text-align:center;padding:28px;color:var(--q-text-muted);">No syslog entries match the active filters.</td></tr>');
      return;
    }

    if (Hive.lazy && Hive.lazy.renderTableRows) {
      Hive.lazy.renderTableRows($tbody, rows, renderServiceRowHtml, {
        batchSize: 50,
        colspan: 6,
        onBatchRendered: function (el) {
          if (Hive.icons) Hive.icons.render(el);
        }
      });
    } else {
      $tbody.html(rows.map(renderServiceRowHtml).join(''));
      if (Hive.icons) Hive.icons.render($tbody[0]);
    }
  }

  function renderKernelView(scrollTerminalBottom) {
    if (!state.$root) return;
    var rows = getFilteredKernel();

    state.$root.find('[data-log-count="kernel"]').text(state.kernelLogs.length);
    state.$root.find('#q-klog-count').text(rows.length + ' of ' + state.kernelLogs.length + ' ring entries');

    // 1. Terminal-style raw output (same style as Live Chrony Synchronization Status)
    var $term = state.$root.find('#q-klog-terminal');
    if ($term.length) {
      $term.toggleClass('is-wrapped', state.kernelWrap);
      $term.text(formatRawKernelLines(rows));
      if (scrollTerminalBottom && $term[0]) {
        $term[0].scrollTop = $term[0].scrollHeight;
      }
    }

    // 2. Structured parsed table (progressive lazy batched rendering)
    var $tbody = state.$root.find('#q-klog-tbody');
    if (!rows.length) {
      if (Hive.lazy) Hive.lazy.disconnect($tbody);
      $tbody.html('<tr><td colspan="6" style="text-align:center;padding:28px;color:var(--q-text-muted);">No kernel ring-buffer messages match the active filters.</td></tr>');
      return;
    }

    if (Hive.lazy && Hive.lazy.renderTableRows) {
      Hive.lazy.renderTableRows($tbody, rows, renderKernelRowHtml, {
        batchSize: 50,
        colspan: 6,
        onBatchRendered: function (el) {
          if (Hive.icons) Hive.icons.render(el);
        }
      });
    } else {
      $tbody.html(rows.map(renderKernelRowHtml).join(''));
      if (Hive.icons) Hive.icons.render($tbody[0]);
    }
  }

  /* ---- Detail Modals ---- */

  function openServiceDetailModal(id) {
    var r = state.serviceLogs.find(function (x) { return x.id === id; });
    if (!r) return;
    var esc = Hive.format.escapeHtml;
    $('#q-slog-det-id').text(r.id);
    $('#q-slog-det-meta').html(
      '<div class="q-kv-row"><span class="q-kv-label">Timestamp</span><span class="q-kv-value q-mono">' + esc(r.timestamp) + '</span></div>' +
      '<div class="q-kv-row"><span class="q-kv-label">Process / PID</span><span class="q-kv-value q-mono">' + esc(r.module + ' (' + r.actor + ')') + '</span></div>' +
      '<div class="q-kv-row"><span class="q-kv-label">Facility.Level</span><span class="q-kv-value q-mono">' + esc(((r.details && r.details.facility) || 'daemon') + '.' + ((r.details && r.details.level) || r.severity)) + '</span></div>'
    );
    $('#q-slog-det-raw').text(r.raw || r.summary);
    Hive.ui.openModal('#q-svc-log-modal');
  }

  function openKernelDetailModal(id) {
    var r = state.kernelLogs.find(function (x) { return x.id === id; });
    if (!r) return;
    var esc = Hive.format.escapeHtml;
    $('#q-klog-det-id').text(r.id);
    $('#q-klog-det-meta').html(
      '<div class="q-kv-row"><span class="q-kv-label">Monotonic Boot Offset</span><span class="q-kv-value q-mono">[' + esc(r.bootTime) + ']</span></div>' +
      '<div class="q-kv-row"><span class="q-kv-label">Subsystem / Device</span><span class="q-kv-value q-mono">' + esc(r.subsystem + ' · ' + (r.device || 'kernel')) + '</span></div>' +
      '<div class="q-kv-row"><span class="q-kv-label">Severity</span><span class="q-kv-value q-mono">kern.' + esc(r.level) + '</span></div>'
    );
    $('#q-klog-det-raw').text(r.raw || ('[' + r.bootTime + '] ' + r.subsystem + ': ' + r.message));
    Hive.ui.openModal('#q-kern-log-modal');
  }

  /* ---- Data Loaders (Lazy per-tab hydration) ---- */

  function loadServiceLogs(scrollBottom) {
    var token = state.mountToken;
    return Hive.services.logs.listService(state.serviceLimit).then(function (list) {
      if (!state.$root || token !== state.mountToken) return;
      state.serviceLoaded = true;
      state.serviceLogs = list || [];
      refreshProcessDropdown();
      renderServiceView(scrollBottom !== false);
    }).catch(function (err) {
      if (!state.$root || token !== state.mountToken) return;
      var msg = (err && err.message) || 'Failed to load system service logs.';
      state.$root.find('#q-slog-count').text('Load failed');
      state.$root.find('#q-slog-terminal').text('# Error loading syslog: ' + msg);
      state.$root.find('#q-slog-tbody').html('<tr><td colspan="6" style="text-align:center;padding:24px;color:var(--q-danger-text);">' + Hive.format.escapeHtml(msg) + '</td></tr>');
    });
  }

  function loadKernelLogs(scrollBottom) {
    var token = state.mountToken;
    return Hive.services.logs.listKernel(state.kernelLimit).then(function (list) {
      if (!state.$root || token !== state.mountToken) return;
      state.kernelLoaded = true;
      state.kernelLogs = list || [];
      refreshSubsystemDropdown();
      renderKernelView(scrollBottom !== false);
    }).catch(function (err) {
      if (!state.$root || token !== state.mountToken) return;
      var msg = (err && err.message) || 'Failed to load kernel ring buffer (dmesg).';
      state.$root.find('#q-klog-count').text('Load failed');
      state.$root.find('#q-klog-terminal').text('# Error loading dmesg: ' + msg);
      state.$root.find('#q-klog-tbody').html('<tr><td colspan="6" style="text-align:center;padding:24px;color:var(--q-danger-text);">' + Hive.format.escapeHtml(msg) + '</td></tr>');
    });
  }

  function activateLogTab(tabName) {
    state.activeTab = tabName === 'kernel' ? 'kernel' : 'service';

    if (state.activeTab === 'service' && !state.serviceLoaded) {
      loadServiceLogs(true);
    } else if (state.activeTab === 'kernel' && !state.kernelLoaded) {
      loadKernelLogs(true);
    }
  }

  function buildShellHtml(initialTab) {
    var esc = Hive.format.escapeHtml;
    var kernelName = (Hive.store && Hive.store.getState().system && Hive.store.getState().system.kernel) || 'Linux aarch64';
    var isSvc = initialTab !== 'kernel';

    return (
      '<div class="q-page-header">' +
      '  <div>' +
      '    <h1 class="q-page-title">System Logs</h1>' +
      '    <p class="q-page-subtitle">Unified system service event stream and Linux kernel ring buffer diagnostics (<span class="q-mono">' + esc(kernelName) + '</span>) with live terminal and structured views.</p>' +
      '  </div>' +
      '</div>' +

      '<div id="q-logs-tabs-ctx">' +
      '  <div class="q-zone-tabs-bar">' +
      '    <div class="ui secondary pointing menu" id="q-logs-tab-menu" data-tab-context="#q-logs-tabs-ctx" data-q-manual-init>' +
      '      <a class="item' + (isSvc ? ' active' : '') + '" data-tab="service">' +
      '        <i data-lucide="scroll-text" class="q-icon q-icon-sm"></i>' +
      '        <span>Service Logs</span>' +
      '        <span class="ui label q-mono" data-log-count="service">0</span>' +
      '      </a>' +
      '      <a class="item' + (!isSvc ? ' active' : '') + '" data-tab="kernel">' +
      '        <i data-lucide="cpu" class="q-icon q-icon-sm"></i>' +
      '        <span>Kernel Logs</span>' +
      '        <span class="ui label q-mono" data-log-count="kernel">0</span>' +
      '      </a>' +
      '    </div>' +
      '  </div>' +

      // ---- Menu 1: Service Logs ----
      '  <div class="ui tab' + (isSvc ? ' active' : '') + ' q-tab-plain" data-tab="service">' +
      '    <div class="q-toolbar">' +
      '      <div class="q-toolbar-left">' +
      '        <div class="ui input q-input-icon"><i data-lucide="search" class="q-icon"></i><input type="search" id="q-slog-search" placeholder="Search process, PID, message..."></div>' +
      '        <div class="ui selection dropdown" id="q-slog-mod-dd" data-q-manual-init style="min-width:158px;">' +
      '          <input type="hidden" value="all"><i class="dropdown icon"></i><div class="text">All Processes</div>' +
      '          <div class="menu"><div class="item" data-value="all">All Processes</div></div>' +
      '        </div>' +
      '        <div class="ui selection dropdown" id="q-slog-sev-dd" data-q-manual-init style="min-width:140px;">' +
      '          <input type="hidden" value="all"><i class="dropdown icon"></i><div class="text">All Severities</div>' +
      '          <div class="menu">' +
      '            <div class="item" data-value="all">All Severities</div>' +
      '            <div class="item" data-value="info">Info</div>' +
      '            <div class="item" data-value="success">Success</div>' +
      '            <div class="item" data-value="warning">Warning</div>' +
      '            <div class="item" data-value="error">Error</div>' +
      '          </div>' +
      '        </div>' +
      '        <span class="ui label q-mono" id="q-slog-count">Loading...</span>' +
      '      </div>' +
      '      <div class="q-toolbar-right">' +
      '        <button type="button" class="ui mini basic button" id="q-slog-rotate-btn"><i data-lucide="archive" class="q-icon q-icon-sm"></i><span>Rotate</span></button>' +
      '        <button type="button" class="ui mini basic negative button" id="q-slog-clear-btn"><i data-lucide="trash-2" class="q-icon q-icon-sm"></i><span>Clear</span></button>' +
      '        <button type="button" class="ui mini secondary button" id="q-slog-refresh-btn"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>Refresh</span></button>' +
      '        <button type="button" class="ui mini basic primary button" id="q-slog-export-csv"><i data-lucide="download" class="q-icon q-icon-sm"></i><span>Export CSV</span></button>' +
      '      </div>' +
      '    </div>' +

      '    <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
      '      <div class="q-card-header">' +
      '        <div>' +
      '          <h2 class="q-card-title"><i data-lucide="terminal" class="q-icon q-text-accent"></i><span>Live Service Event Terminal</span></h2>' +
      '          <p class="q-card-subtitle">Real-time output stream across control plane, SSH, DNS/DHCP, WAN clients, and scheduled services.</p>' +
      '        </div>' +
      '        <div class="q-log-term-actions">' +
      '          <button type="button" class="ui mini basic button" id="q-slog-wrap-btn" aria-pressed="false"><i data-lucide="wrap-text" class="q-icon q-icon-sm"></i><span>Wrap</span></button>' +
      '          <button type="button" class="ui mini basic button" id="q-slog-bottom-btn"><i data-lucide="arrow-down" class="q-icon q-icon-sm"></i><span>Latest</span></button>' +
      '          <button type="button" class="ui mini basic button" id="q-slog-copy-btn"><i data-lucide="copy" class="q-icon q-icon-sm"></i><span>Copy</span></button>' +
      '        </div>' +
      '      </div>' +
      '      <pre class="q-code-block q-log-terminal" id="q-slog-terminal">Loading service event stream...</pre>' +
      '    </div>' +

      '    <div class="q-table-wrap">' +
      '      <table class="ui selectable striped table">' +
      '        <thead><tr><th style="width:142px;">Timestamp</th><th style="width:104px;">Severity</th><th style="width:132px;">Process</th><th style="width:94px;">PID</th><th>Syslog Message</th><th style="width:56px;">View</th></tr></thead>' +
      '        <tbody id="q-slog-tbody"><tr><td colspan="6" style="text-align:center;padding:24px;color:var(--q-text-muted);">Loading service log entries...</td></tr></tbody>' +
      '      </table>' +
      '    </div>' +
      '  </div>' +

      // ---- Menu 2: Kernel Logs ----
      '  <div class="ui tab' + (!isSvc ? ' active' : '') + ' q-tab-plain" data-tab="kernel">' +
      '    <div class="q-toolbar">' +
      '      <div class="q-toolbar-left">' +
      '        <div class="ui input q-input-icon"><i data-lucide="search" class="q-icon"></i><input type="search" id="q-klog-search" placeholder="Search kernel subsystem, eth0, eth1..."></div>' +
      '        <div class="ui selection dropdown" id="q-klog-sub-dd" data-q-manual-init style="min-width:158px;">' +
      '          <input type="hidden" value="all"><i class="dropdown icon"></i><div class="text">All Subsystems</div>' +
      '          <div class="menu"><div class="item" data-value="all">All Subsystems</div></div>' +
      '        </div>' +
      '        <div class="ui selection dropdown" id="q-klog-lvl-dd" data-q-manual-init style="min-width:135px;">' +
      '          <input type="hidden" value="all"><i class="dropdown icon"></i><div class="text">All Levels</div>' +
      '          <div class="menu">' +
      '            <div class="item" data-value="all">All Levels</div>' +
      '            <div class="item" data-value="err">err</div>' +
      '            <div class="item" data-value="warn">warn</div>' +
      '            <div class="item" data-value="notice">notice</div>' +
      '            <div class="item" data-value="info">info</div>' +
      '          </div>' +
      '        </div>' +
      '        <span class="ui label q-mono" id="q-klog-count">Loading...</span>' +
      '      </div>' +
      '      <div class="q-toolbar-right">' +
      '        <button type="button" class="ui mini secondary button" id="q-klog-poll-btn"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>Refresh Kernel Log</span></button>' +
      '        <button type="button" class="ui mini basic primary button" id="q-klog-export-dmesg"><i data-lucide="download" class="q-icon q-icon-sm"></i><span>Export .log</span></button>' +
      '      </div>' +
      '    </div>' +

      '    <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
      '      <div class="q-card-header">' +
      '        <div>' +
      '          <h2 class="q-card-title"><i data-lucide="terminal" class="q-icon q-text-accent"></i><span>Live Kernel Ring Terminal</span></h2>' +
      '          <p class="q-card-subtitle">Monotonic hardware, Ethernet PHY, packet filter, WireGuard, and traffic shaper events.</p>' +
      '        </div>' +
      '        <div class="q-log-term-actions">' +
      '          <button type="button" class="ui mini basic button" id="q-klog-wrap-btn" aria-pressed="false"><i data-lucide="wrap-text" class="q-icon q-icon-sm"></i><span>Wrap</span></button>' +
      '          <button type="button" class="ui mini basic button" id="q-klog-bottom-btn"><i data-lucide="arrow-down" class="q-icon q-icon-sm"></i><span>Latest</span></button>' +
      '          <button type="button" class="ui mini basic button" id="q-klog-copy-btn"><i data-lucide="copy" class="q-icon q-icon-sm"></i><span>Copy</span></button>' +
      '        </div>' +
      '      </div>' +
      '      <pre class="q-code-block q-log-terminal" id="q-klog-terminal">Loading kernel ring buffer...</pre>' +
      '    </div>' +

      '    <div class="q-table-wrap">' +
      '      <table class="ui selectable striped table">' +
      '        <thead><tr><th style="width:136px;">Boot Offset</th><th style="width:94px;">Level</th><th style="width:128px;">Subsystem</th><th style="width:86px;">Device</th><th>Kernel Ring Message</th><th style="width:56px;">View</th></tr></thead>' +
      '        <tbody id="q-klog-tbody"><tr><td colspan="6" style="text-align:center;padding:24px;color:var(--q-text-muted);">Loading dmesg entries...</td></tr></tbody>' +
      '      </table>' +
      '    </div>' +
      '  </div>' +
      '</div>' +

      // Modals
      '<div class="ui small modal" id="q-svc-log-modal" role="dialog" aria-labelledby="q-slog-det-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-slog-det-title"><i data-lucide="scroll-text" class="q-icon q-text-accent"></i><span>Syslog Entry <span class="q-mono" id="q-slog-det-id"></span></span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="Close"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <div class="q-kv-list" id="q-slog-det-meta" style="margin-bottom:var(--q-space-4);"></div>' +
      '    <div class="q-ds-group-label" style="margin-bottom:6px;font-size:11px;text-transform:uppercase;color:var(--q-text-muted);font-weight:600;">Raw Syslog Line</div>' +
      '    <pre class="q-code-block" id="q-slog-det-raw" style="white-space:pre-wrap;word-break:break-word;"></pre>' +
      '  </div>' +
      '  <div class="actions"><button type="button" class="ui primary cancel button">Close</button></div>' +
      '</div>' +

      '<div class="ui small modal" id="q-kern-log-modal" role="dialog" aria-labelledby="q-klog-det-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-klog-det-title"><i data-lucide="cpu" class="q-icon q-text-accent"></i><span>Kernel Ring Entry <span class="q-mono" id="q-klog-det-id"></span></span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="Close"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <div class="q-kv-list" id="q-klog-det-meta" style="margin-bottom:var(--q-space-4);"></div>' +
      '    <div class="q-ds-group-label" style="margin-bottom:6px;font-size:11px;text-transform:uppercase;color:var(--q-text-muted);font-weight:600;">Raw dmesg Output</div>' +
      '    <pre class="q-code-block" id="q-klog-det-raw" style="white-space:pre-wrap;word-break:break-word;"></pre>' +
      '  </div>' +
      '  <div class="actions"><button type="button" class="ui primary cancel button">Close</button></div>' +
      '</div>'
    );
  }

  function copyRawText(text, label) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).catch(function () {});
    }
    Hive.ui.notify({
      title: 'Copied Terminal Output',
      message: label + ' copied to clipboard.',
      type: 'success',
      displayTime: 2000
    });
  }

  function mountWithTab($container, forcedTab) {
    state.mountToken += 1;
    state.$root = $container;

    state.serviceLoaded = false;
    state.serviceLogs = [];
    state.serviceSearch = '';
    state.serviceModFilter = 'all';
    state.serviceSevFilter = 'all';

    state.kernelLoaded = false;
    state.kernelLogs = [];
    state.kernelSearch = '';
    state.kernelSubFilter = 'all';
    state.kernelLvlFilter = 'all';

    if (forcedTab === 'service' || forcedTab === 'kernel') {
      state.activeTab = forcedTab;
    }

    cleanupDetachedModals();
    highlightUnifiedNav();

    $container.html(buildShellHtml(state.activeTab));
    if (Hive.icons) Hive.icons.render($container[0]);
    if (Hive.ui) Hive.ui.init($container);

    // Tab switch hook (lazy loads second log source on first switch)
    $container.find('#q-logs-tab-menu .item[data-tab]').tab({
      context: '#q-logs-tabs-ctx',
      autoTabActivation: false,
      onVisible: function (tabPath) {
        if (Hive.icons) Hive.icons.render(this);
        activateLogTab(tabPath);
      }
    });

    $container.on('click.qLogs', '#q-logs-tab-menu .item[data-tab]', function () {
      var tabPath = $(this).attr('data-tab');
      if (tabPath) activateLogTab(tabPath);
    });

    $container.find('#q-slog-mod-dd').dropdown({
      onChange: function (v) { state.serviceModFilter = v || 'all'; renderServiceView(false); }
    });
    $container.find('#q-slog-sev-dd').dropdown({
      onChange: function (v) { state.serviceSevFilter = v || 'all'; renderServiceView(false); }
    });
    $container.find('#q-klog-sub-dd').dropdown({
      onChange: function (v) { state.kernelSubFilter = v || 'all'; renderKernelView(false); }
    });
    $container.find('#q-klog-lvl-dd').dropdown({
      onChange: function (v) { state.kernelLvlFilter = v || 'all'; renderKernelView(false); }
    });

    // Load active tab immediately; keep inactive tab lazy until opened (and update badge count from store if cached)
    var cached = Hive.store ? Hive.store.getState() : null;
    if (cached && Array.isArray(cached.auditLogs) && cached.auditLogs.length) {
      $container.find('[data-log-count="service"]').text(cached.auditLogs.length);
    }
    if (cached && Array.isArray(cached.kernelLogs) && cached.kernelLogs.length) {
      $container.find('[data-log-count="kernel"]').text(cached.kernelLogs.length);
    }
    activateLogTab(state.activeTab);

    // ---- Service Logs Events ----
    $container.on('input.qLogs', '#q-slog-search', function () {
      state.serviceSearch = $.trim($(this).val());
      renderServiceView(false);
    });

    $container.on('click.qLogs', '#q-slog-refresh-btn', function () {
      var $btn = $(this).addClass('loading');
      loadServiceLogs(true).finally(function () {
        if (state.$root) $btn.removeClass('loading');
      });
    });

    $container.on('click.qLogs', '#q-slog-rotate-btn', function () {
      Hive.services.logs.rotate().then(function () {
        Hive.ui.notify({ title: 'Logs Rotated', message: 'System service logs rotated and archived cleanly.', type: 'success' });
        loadServiceLogs(true);
      });
    });

    $container.on('click.qLogs', '#q-slog-clear-btn', function () {
      Hive.ui.confirm({
        title: 'Clear All System Logs?',
        message: 'Truncate /var/log/messages in RAM? Previous syslog lines will be permanently discarded.',
        confirmText: 'Clear Logs',
        danger: true,
        onConfirm: function () {
          Hive.services.logs.clear().then(function () {
            Hive.ui.notify({ title: 'RAM Syslog Cleared', message: 'Truncated /var/log/messages.', type: 'warning' });
            loadServiceLogs(true);
          });
        }
      });
    });

    $container.on('click.qLogs', '#q-slog-export-csv', function () {
      var rows = getFilteredService();
      Hive.ui.downloadBlob('netbee-syslog.csv', Hive.services.logs.toServiceCsv(rows), 'text/csv;charset=utf-8');
      Hive.ui.notify({ title: 'Syslog Exported', message: 'Downloaded ' + rows.length + ' lines as CSV.', type: 'success' });
    });

    $container.on('click.qLogs', '#q-slog-wrap-btn', function () {
      state.serviceWrap = !state.serviceWrap;
      $(this).toggleClass('active', state.serviceWrap).attr('aria-pressed', String(state.serviceWrap));
      $container.find('#q-slog-terminal').toggleClass('is-wrapped', state.serviceWrap);
    });

    $container.on('click.qLogs', '#q-slog-bottom-btn', function () {
      var el = $container.find('#q-slog-terminal')[0];
      if (el) el.scrollTop = el.scrollHeight;
    });

    $container.on('click.qLogs', '#q-slog-copy-btn', function () {
      copyRawText(formatRawServiceLines(getFilteredService()), 'Syslog terminal output');
    });

    $container.on('click.qLogs', '.q-slog-view-btn', function (e) {
      e.stopPropagation();
      openServiceDetailModal($(this).attr('data-id'));
    });

    $container.on('click.qLogs', '.q-slog-row', function () {
      openServiceDetailModal($(this).attr('data-id'));
    });

    $container.on('keydown.qLogs', '.q-slog-row', function (e) {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        openServiceDetailModal($(this).attr('data-id'));
      }
    });

    // ---- Kernel Logs Events ----
    $container.on('input.qLogs', '#q-klog-search', function () {
      state.kernelSearch = $.trim($(this).val());
      renderKernelView(false);
    });

    $container.on('click.qLogs', '#q-klog-poll-btn', function () {
      var $btn = $(this).addClass('loading');
      loadKernelLogs(true)
        .then(function () {
          Hive.ui.notify({ title: 'Kernel Ring Refreshed', message: 'Fetched latest dmesg lines.', type: 'info', displayTime: 1800 });
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading');
        });
    });

    $container.on('click.qLogs', '#q-klog-export-dmesg', function () {
      var rows = getFilteredKernel();
      Hive.ui.downloadBlob('netbee-dmesg.log', Hive.services.logs.toDmesgText(rows), 'text/plain;charset=utf-8');
      Hive.ui.notify({ title: 'Kernel Log Exported', message: 'Downloaded netbee-dmesg.log (' + rows.length + ' lines).', type: 'success' });
    });

    $container.on('click.qLogs', '#q-klog-wrap-btn', function () {
      state.kernelWrap = !state.kernelWrap;
      $(this).toggleClass('active', state.kernelWrap).attr('aria-pressed', String(state.kernelWrap));
      $container.find('#q-klog-terminal').toggleClass('is-wrapped', state.kernelWrap);
    });

    $container.on('click.qLogs', '#q-klog-bottom-btn', function () {
      var el = $container.find('#q-klog-terminal')[0];
      if (el) el.scrollTop = el.scrollHeight;
    });

    $container.on('click.qLogs', '#q-klog-copy-btn', function () {
      copyRawText(formatRawKernelLines(getFilteredKernel()), 'Kernel dmesg output');
    });

    $container.on('click.qLogs', '.q-klog-view-btn', function (e) {
      e.stopPropagation();
      openKernelDetailModal($(this).attr('data-id'));
    });

    $container.on('click.qLogs', '.q-klog-row', function () {
      openKernelDetailModal($(this).attr('data-id'));
    });

    $container.on('keydown.qLogs', '.q-klog-row', function (e) {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        openKernelDetailModal($(this).attr('data-id'));
      }
    });

    state.stateListener = function (e) {
      var reason = e && e.detail ? e.detail.reason : '';
      if (Hive.store.isRuntimeOnlyReason(reason)) return;
      if (state.activeTab === 'service') loadServiceLogs(false);
      else loadKernelLogs(false);
    };
    window.addEventListener('hive:statechange', state.stateListener);
  }

  function unmount() {
    state.mountToken += 1;
    cleanupDetachedModals();
    if (state.stateListener) {
      window.removeEventListener('hive:statechange', state.stateListener);
      state.stateListener = null;
    }
    if (state.$root) {
      state.$root.off('.qLogs');
      state.$root = null;
    }
  }

  Hive.router.register('/system/logs', {
    title: 'System Logs',
    group: 'System',
    mount: function ($c) { mountWithTab($c, null); },
    unmount: unmount
  });

  // Backward-compatible deep-link aliases for direct Service / Kernel log navigation
  Hive.router.register('/system/service-logs', {
    title: 'System Logs · Service Logs',
    group: 'System',
    navRoute: '/system/logs',
    mount: function ($c) { mountWithTab($c, 'service'); },
    unmount: unmount
  });

  Hive.router.register('/system/kernel-logs', {
    title: 'System Logs · Kernel Logs',
    group: 'System',
    navRoute: '/system/logs',
    mount: function ($c) { mountWithTab($c, 'kernel'); },
    unmount: unmount
  });
})(window, window.jQuery);

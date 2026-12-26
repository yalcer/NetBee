/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2026 Y.A.C. (yalcer)
   Project: NetBee OS (https://github.com/yalcer/NetBee)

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
    serviceLimit: 1000,
    serviceVisible: 25,
    serviceSortKey: 'timestamp',
    serviceSortDir: 'desc',
    serviceSearch: '',
    serviceModFilter: 'all',
    serviceSevFilter: 'all',
    serviceViewMode: 'table',
    serviceWrap: false,

    kernelLoaded: false,
    kernelLogs: [],
    kernelLimit: 1000,
    kernelVisible: 25,
    kernelSortKey: 'bootTime',
    kernelSortDir: 'desc',
    kernelSearch: '',
    kernelSubFilter: 'all',
    kernelLvlFilter: 'all',
    kernelViewMode: 'table',
    kernelWrap: false,

    pollTimer: null,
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

  /* ---- Filtering & Sorting Helpers ---- */

  var SERVICE_SEV_RANK = { error: 4, warning: 3, success: 2, info: 1 };
  var KERNEL_LVL_RANK = { err: 4, warn: 3, notice: 2, info: 1 };

  function compareStrings(a, b) {
    return String(a || '').localeCompare(String(b || ''), undefined, { numeric: true, sensitivity: 'base' });
  }

  function sortServiceRows(rows) {
    var key = state.serviceSortKey || 'timestamp';
    var dir = state.serviceSortDir === 'asc' ? 1 : -1;
    return rows.slice().sort(function (a, b) {
      var diff = 0;
      if (key === 'timestamp') {
        // serviceLogs arrives newest-first (index 0 = newest); fallback to string compare
        var ia = Number(a._orderIdx);
        var ib = Number(b._orderIdx);
        if (Number.isFinite(ia) && Number.isFinite(ib)) {
          // Higher chronological time = smaller _orderIdx
          diff = ib - ia;
        } else {
          diff = compareStrings(a.timestamp, b.timestamp);
        }
      } else if (key === 'severity') {
        diff = (SERVICE_SEV_RANK[a.severity] || 0) - (SERVICE_SEV_RANK[b.severity] || 0);
      } else if (key === 'module') {
        diff = compareStrings(a.module, b.module);
      } else if (key === 'actor') {
        var pa = parseInt(String(a.actor || '').replace(/[^0-9]/g, ''), 10);
        var pb = parseInt(String(b.actor || '').replace(/[^0-9]/g, ''), 10);
        if (Number.isFinite(pa) && Number.isFinite(pb) && pa !== pb) diff = pa - pb;
        else diff = compareStrings(a.actor, b.actor);
      } else if (key === 'summary') {
        diff = compareStrings(a.summary, b.summary);
      }
      if (diff === 0) {
        diff = (Number(b._orderIdx) || 0) - (Number(a._orderIdx) || 0);
      }
      return diff * dir;
    });
  }

  function sortKernelRows(rows) {
    var key = state.kernelSortKey || 'bootTime';
    var dir = state.kernelSortDir === 'asc' ? 1 : -1;
    return rows.slice().sort(function (a, b) {
      var diff = 0;
      if (key === 'bootTime') {
        var ta = parseFloat(a.bootTime);
        var tb = parseFloat(b.bootTime);
        if (Number.isFinite(ta) && Number.isFinite(tb) && ta !== tb) {
          diff = ta - tb;
        } else {
          diff = (Number(b._orderIdx) || 0) - (Number(a._orderIdx) || 0);
        }
      } else if (key === 'level') {
        diff = (KERNEL_LVL_RANK[a.level] || 0) - (KERNEL_LVL_RANK[b.level] || 0);
      } else if (key === 'subsystem') {
        diff = compareStrings(a.subsystem, b.subsystem);
      } else if (key === 'device') {
        diff = compareStrings(a.device || '', b.device || '');
      } else if (key === 'message') {
        diff = compareStrings(a.message, b.message);
      }
      if (diff === 0) {
        diff = (Number(b._orderIdx) || 0) - (Number(a._orderIdx) || 0);
      }
      return diff * dir;
    });
  }

  function syncSortHeaders(tableSel, activeKey, activeDir) {
    if (!state.$root) return;
    state.$root.find(tableSel + ' th[data-sort]').each(function () {
      var $th = $(this);
      var k = $th.attr('data-sort');
      var isActive = k === activeKey;
      $th.toggleClass('is-sorted', isActive);
      $th.attr('aria-sort', isActive ? (activeDir === 'asc' ? 'ascending' : 'descending') : 'none');
      var iconName = isActive ? (activeDir === 'asc' ? 'arrow-up' : 'arrow-down') : 'chevrons-up-down';
      $th.find('.q-sort-icon').html('<i data-lucide="' + iconName + '" class="q-icon" style="width:12px;height:12px;"></i>');
    });
    if (Hive.icons) Hive.icons.render(state.$root.find(tableSel + ' thead')[0]);
  }

  function getFilteredServiceBase() {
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

  function getFilteredService() {
    return sortServiceRows(getFilteredServiceBase());
  }

  function getFilteredKernelBase() {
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

  function getFilteredKernel() {
    return sortKernelRows(getFilteredKernelBase());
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
      if (state.serviceModFilter !== 'all' && !seen[state.serviceModFilter]) {
        state.serviceModFilter = 'all';
      }
      $dd.find('.menu').html(items);
      $dd.dropdown('refresh');
      if (state.serviceModFilter === 'all') $dd.dropdown('set selected', 'all');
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
      if (state.kernelSubFilter !== 'all' && !seen[state.kernelSubFilter]) {
        state.kernelSubFilter = 'all';
      }
      $dd.find('.menu').html(items);
      $dd.dropdown('refresh');
      if (state.kernelSubFilter === 'all') $dd.dropdown('set selected', 'all');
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

  function syncViewVisibility(kind) {
    if (!state.$root) return;
    var isRaw = kind === 'kernel' ? state.kernelViewMode === 'raw' : state.serviceViewMode === 'raw';
    var prefix = kind === 'kernel' ? '#q-klog' : '#q-slog';
    state.$root.find(prefix + '-terminal-card').prop('hidden', !isRaw);
    state.$root.find(prefix + '-table-wrap').prop('hidden', isRaw);
    state.$root.find(prefix + '-view-group .button').each(function () {
      var mode = $(this).attr('data-view');
      $(this).toggleClass('active', mode === (isRaw ? 'raw' : 'table'));
    });
  }

  function renderServiceView(scrollTerminalBottom) {
    if (!state.$root) return;
    var chronoRows = getFilteredServiceBase();
    var rows = sortServiceRows(chronoRows);
    var shown = rows.slice(0, state.serviceVisible);
    var remaining = Math.max(0, rows.length - shown.length);

    state.$root.find('[data-log-count="service"]').text(state.serviceLogs.length);
    state.$root.find('#q-slog-count').text(rows.length + ' of ' + state.serviceLogs.length + ' lines');
    syncViewVisibility('service');
    syncSortHeaders('#q-slog-table', state.serviceSortKey, state.serviceSortDir);

    // 1. Chronological raw terminal output (populated only when Raw Terminal view is active)
    var $term = state.$root.find('#q-slog-terminal');
    if ($term.length && state.serviceViewMode === 'raw') {
      $term.toggleClass('is-wrapped', state.serviceWrap);
      $term.text(formatRawServiceLines(chronoRows));
      if (scrollTerminalBottom && $term[0]) {
        $term[0].scrollTop = $term[0].scrollHeight;
      }
    }

    // 2. Structured parsed table (25-row pagination with Load More +25)
    var $tbody = state.$root.find('#q-slog-tbody');
    var $loadMore = state.$root.find('#q-slog-load-more');
    state.$root.find('#q-slog-page-info').text('Showing ' + shown.length + ' of ' + rows.length + (rows.length === 1 ? ' entry' : ' entries'));
    $loadMore.prop('disabled', remaining <= 0);
    $loadMore.find('span').text(remaining > 0 ? ('Load More (+' + Math.min(25, remaining) + ')') : 'All Loaded');

    if (!shown.length) {
      $tbody.html('<tr><td colspan="6" style="text-align:center;padding:28px;color:var(--q-text-muted);">No syslog entries match the active filters.</td></tr>');
      return;
    }

    $tbody.html(shown.map(renderServiceRowHtml).join(''));
    if (Hive.icons) Hive.icons.render($tbody[0]);
  }

  function renderKernelView(scrollTerminalBottom) {
    if (!state.$root) return;
    var chronoRows = getFilteredKernelBase();
    var rows = sortKernelRows(chronoRows);
    var shown = rows.slice(0, state.kernelVisible);
    var remaining = Math.max(0, rows.length - shown.length);

    state.$root.find('[data-log-count="kernel"]').text(state.kernelLogs.length);
    state.$root.find('#q-klog-count').text(rows.length + ' of ' + state.kernelLogs.length + ' ring entries');
    syncViewVisibility('kernel');
    syncSortHeaders('#q-klog-table', state.kernelSortKey, state.kernelSortDir);

    // 1. Chronological raw terminal output (populated only when Raw Terminal view is active)
    var $term = state.$root.find('#q-klog-terminal');
    if ($term.length && state.kernelViewMode === 'raw') {
      $term.toggleClass('is-wrapped', state.kernelWrap);
      $term.text(formatRawKernelLines(chronoRows));
      if (scrollTerminalBottom && $term[0]) {
        $term[0].scrollTop = $term[0].scrollHeight;
      }
    }

    // 2. Structured parsed table (25-row pagination with Load More +25)
    var $tbody = state.$root.find('#q-klog-tbody');
    var $loadMore = state.$root.find('#q-klog-load-more');
    state.$root.find('#q-klog-page-info').text('Showing ' + shown.length + ' of ' + rows.length + (rows.length === 1 ? ' entry' : ' entries'));
    $loadMore.prop('disabled', remaining <= 0);
    $loadMore.find('span').text(remaining > 0 ? ('Load More (+' + Math.min(25, remaining) + ')') : 'All Loaded');

    if (!shown.length) {
      $tbody.html('<tr><td colspan="6" style="text-align:center;padding:28px;color:var(--q-text-muted);">No kernel ring-buffer messages match the active filters.</td></tr>');
      return;
    }

    $tbody.html(shown.map(renderKernelRowHtml).join(''));
    if (Hive.icons) Hive.icons.render($tbody[0]);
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

  function loadServiceLogs(scrollBottom, resetVisible) {
    var token = state.mountToken;
    return Hive.services.logs.listService(state.serviceLimit).then(function (list) {
      if (!state.$root || token !== state.mountToken) return;
      state.serviceLoaded = true;
      if (resetVisible !== false) state.serviceVisible = 25;
      state.serviceLogs = (list || []).map(function (item, idx) {
        item._orderIdx = idx;
        return item;
      });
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

  function loadKernelLogs(scrollBottom, resetVisible) {
    var token = state.mountToken;
    return Hive.services.logs.listKernel(state.kernelLimit).then(function (list) {
      if (!state.$root || token !== state.mountToken) return;
      state.kernelLoaded = true;
      if (resetVisible !== false) state.kernelVisible = 25;
      state.kernelLogs = (list || []).map(function (item, idx) {
        item._orderIdx = idx;
        return item;
      });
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

  function loadTelemetryEvents() {
    var token = state.mountToken;
    if (!Hive.services.logs || !Hive.services.logs.getTelemetryEvents) return Promise.resolve();
    return Hive.services.logs.getTelemetryEvents(150).then(function (res) {
      if (!state.$root || token !== state.mountToken) return;
      state.telemetryLoaded = true;
      var events = (res && Array.isArray(res.events)) ? res.events : [];
      var esc = Hive.format.escapeHtml;
      state.$root.find('[data-log-count="telemetry"]').text(events.length);
      var rows = events.map(function (ev) {
        var lvl = String(ev.level || 'info').toLowerCase();
        var cls = (lvl === 'error' || lvl === 'critical') ? 'q-status-danger' : (lvl === 'warn' || lvl === 'warning') ? 'q-status-warning' : 'q-status-info';
        var ts = String(ev.ts || '').replace('T', ' ').replace('Z', '');
        return (
          '<tr>' +
          '  <td class="q-mono q-text-secondary" style="white-space:nowrap;">' + esc(ts) + '</td>' +
          '  <td><span class="ui mini label ' + cls + '">' + esc(lvl) + '</span></td>' +
          '  <td><span class="ui mini label q-badge-square q-mono">' + esc(ev.category || 'system') + '</span></td>' +
          '  <td class="q-mono" style="font-size:12px;">' + esc(ev.code || '—') + '</td>' +
          '  <td>' + esc(ev.message || '') + (ev.slot ? (' <span class="q-text-muted q-mono">(Slot ' + esc(ev.slot) + ')</span>') : '') + '</td>' +
          '</tr>'
        );
      }).join('');
      state.$root.find('#q-tlog-tbody').html(rows || '<tr><td colspan="5" style="text-align:center;padding:24px;color:var(--q-text-muted);">No boot, thermal, or OTA fault events recorded.</td></tr>');
      var failTxt = (res && res.rauc_last_fail) ? String(res.rauc_last_fail).trim() : '';
      state.$root.find('#q-tlog-fail-card').prop('hidden', !failTxt);
      if (failTxt) state.$root.find('#q-tlog-fail-pre').text(failTxt);
    }).catch(function (err) {
      if (!state.$root || token !== state.mountToken) return;
      state.$root.find('#q-tlog-tbody').html('<tr><td colspan="5" style="text-align:center;padding:24px;color:var(--q-danger-text);">' + Hive.format.escapeHtml((err && err.message) || 'Failed to load telemetry events.') + '</td></tr>');
    });
  }

  function activateLogTab(tabName) {
    state.activeTab = tabName === 'kernel' ? 'kernel' : (tabName === 'telemetry' ? 'telemetry' : 'service');

    if (state.activeTab === 'service') {
      if (!state.serviceLoaded) loadServiceLogs(true, true);
      else renderServiceView(false);
    } else if (state.activeTab === 'kernel') {
      if (!state.kernelLoaded) loadKernelLogs(true, true);
      else renderKernelView(false);
    } else if (state.activeTab === 'telemetry') {
      loadTelemetryEvents();
    }
  }

  function buildShellHtml(initialTab) {
    var esc = Hive.format.escapeHtml;
    var kernelName = (Hive.store && Hive.store.getState().system && Hive.store.getState().system.kernel) || 'Linux aarch64';
    var isSvc = initialTab !== 'kernel' && initialTab !== 'telemetry';
    var isKern = initialTab === 'kernel';
    var isTel = initialTab === 'telemetry';

    return (
      '<div class="q-page-header">' +
      '  <div>' +
      '    <h1 class="q-page-title">System Logs</h1>' +
      '    <p class="q-page-subtitle">Inspect system service logs, Linux kernel messages (<span class="q-mono">' + esc(kernelName) + '</span>), and local boot/OTA diagnostics.</p>' +
      '  </div>' +
      '  <div class="q-page-actions">' +
      '    <button type="button" class="ui small secondary button" id="q-logs-support-btn" title="Download a sanitized diagnostic archive with all passwords and private keys removed"><i data-lucide="life-buoy" class="q-icon q-icon-sm"></i><span>Support Bundle</span></button>' +
      '  </div>' +
      '</div>' +

      '<div id="q-logs-tabs-ctx">' +
      '  <div class="q-zone-tabs-bar">' +
      '    <div class="ui secondary pointing menu" id="q-logs-tab-menu" data-tab-context="#q-logs-tabs-ctx" data-q-manual-init>' +
      '      <a class="item' + (isSvc ? ' active' : '') + '" data-tab="service">' +
      '        <i data-lucide="scroll-text" class="q-icon q-icon-sm"></i>' +
      '        <span>Service Logs</span>' +
      '        <span class="ui label q-mono" data-log-count="service">—</span>' +
      '      </a>' +
      '      <a class="item' + (isKern ? ' active' : '') + '" data-tab="kernel">' +
      '        <i data-lucide="cpu" class="q-icon q-icon-sm"></i>' +
      '        <span>Kernel Logs</span>' +
      '        <span class="ui label q-mono" data-log-count="kernel">—</span>' +
      '      </a>' +
      '      <a class="item' + (isTel ? ' active' : '') + '" data-tab="telemetry">' +
      '        <i data-lucide="activity" class="q-icon q-icon-sm"></i>' +
      '        <span>Boot &amp; OTA Events</span>' +
      '        <span class="ui label q-mono" data-log-count="telemetry">—</span>' +
      '      </a>' +
      '    </div>' +
      '  </div>' +

      // ---- Menu 1: Service Logs ----
      '  <div class="ui tab' + (isSvc ? ' active' : '') + ' q-tab-plain" data-tab="service">' +
      '    <div class="q-toolbar">' +
      '      <div class="q-toolbar-left">' +
      '        <div class="ui input q-input-icon"><i data-lucide="search" class="q-icon"></i><input type="search" id="q-slog-search" aria-label="Search service logs" placeholder="Search process, PID, message..."></div>' +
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
      '        <div class="ui mini buttons" id="q-slog-view-group" role="group" aria-label="Service log display mode">' +
      '          <button type="button" class="ui button' + (state.serviceViewMode !== 'raw' ? ' active' : '') + '" data-view="table"><i data-lucide="table-2" class="q-icon q-icon-sm"></i><span>Table</span></button>' +
      '          <button type="button" class="ui button' + (state.serviceViewMode === 'raw' ? ' active' : '') + '" data-view="raw"><i data-lucide="terminal" class="q-icon q-icon-sm"></i><span>Raw</span></button>' +
      '        </div>' +
      '        <button type="button" class="ui mini basic button" id="q-slog-rotate-btn"><i data-lucide="archive" class="q-icon q-icon-sm"></i><span>Rotate</span></button>' +
      '        <button type="button" class="ui mini basic negative button" id="q-slog-clear-btn"><i data-lucide="trash-2" class="q-icon q-icon-sm"></i><span>Clear</span></button>' +
      '        <button type="button" class="ui mini secondary button" id="q-slog-refresh-btn"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>Refresh</span></button>' +
      '        <button type="button" class="ui mini basic primary button" id="q-slog-export-csv"><i data-lucide="download" class="q-icon q-icon-sm"></i><span>Export CSV</span></button>' +
      '      </div>' +
      '    </div>' +

      '    <div class="q-card" id="q-slog-terminal-card" style="margin-bottom:var(--q-space-4);"' + (state.serviceViewMode !== 'raw' ? ' hidden' : '') + '>' +
      '      <div class="q-card-header">' +
      '        <div>' +
      '          <h2 class="q-card-title"><i data-lucide="terminal" class="q-icon q-text-accent"></i><span>Service Event Terminal</span></h2>' +
      '          <p class="q-card-subtitle">Chronological raw syslog snapshot across control plane, SSH, DNS/DHCP, WAN clients, and scheduled services.</p>' +
      '        </div>' +
      '        <div class="q-log-term-actions">' +
      '          <button type="button" class="ui mini basic button" id="q-slog-wrap-btn" aria-pressed="false"><i data-lucide="wrap-text" class="q-icon q-icon-sm"></i><span>Wrap</span></button>' +
      '          <button type="button" class="ui mini basic button" id="q-slog-bottom-btn"><i data-lucide="arrow-down" class="q-icon q-icon-sm"></i><span>Latest</span></button>' +
      '          <button type="button" class="ui mini basic button" id="q-slog-copy-btn"><i data-lucide="copy" class="q-icon q-icon-sm"></i><span>Copy</span></button>' +
      '        </div>' +
      '      </div>' +
      '      <pre class="q-code-block q-log-terminal" id="q-slog-terminal">Loading service event log...</pre>' +
      '    </div>' +

      '    <div class="q-table-wrap" id="q-slog-table-wrap"' + (state.serviceViewMode === 'raw' ? ' hidden' : '') + '>' +
      '      <table class="ui selectable striped table" id="q-slog-table">' +
      '        <thead><tr>' +
      '          <th class="q-th-sort is-sorted" data-sort="timestamp" style="width:154px;" tabindex="0" role="button" aria-sort="descending"><span class="q-th-sort-inner">Timestamp <span class="q-sort-icon"><i data-lucide="arrow-down" class="q-icon" style="width:12px;height:12px;"></i></span></span></th>' +
      '          <th class="q-th-sort" data-sort="severity" style="width:116px;" tabindex="0" role="button" aria-sort="none"><span class="q-th-sort-inner">Severity <span class="q-sort-icon"><i data-lucide="chevrons-up-down" class="q-icon" style="width:12px;height:12px;"></i></span></span></th>' +
      '          <th class="q-th-sort" data-sort="module" style="width:138px;" tabindex="0" role="button" aria-sort="none"><span class="q-th-sort-inner">Process <span class="q-sort-icon"><i data-lucide="chevrons-up-down" class="q-icon" style="width:12px;height:12px;"></i></span></span></th>' +
      '          <th class="q-th-sort" data-sort="actor" style="width:98px;" tabindex="0" role="button" aria-sort="none"><span class="q-th-sort-inner">PID <span class="q-sort-icon"><i data-lucide="chevrons-up-down" class="q-icon" style="width:12px;height:12px;"></i></span></span></th>' +
      '          <th class="q-th-sort" data-sort="summary" tabindex="0" role="button" aria-sort="none"><span class="q-th-sort-inner">Syslog Message <span class="q-sort-icon"><i data-lucide="chevrons-up-down" class="q-icon" style="width:12px;height:12px;"></i></span></span></th>' +
      '          <th style="width:56px;">View</th>' +
      '        </tr></thead>' +
      '        <tbody id="q-slog-tbody"><tr><td colspan="6" style="text-align:center;padding:24px;color:var(--q-text-muted);">Loading service log entries...</td></tr></tbody>' +
      '      </table>' +
      '      <div class="q-ab-qlog-footer">' +
      '        <span class="q-text-muted q-mono" style="font-size:12px;" id="q-slog-page-info">Showing 0 entries</span>' +
      '        <button type="button" class="ui mini secondary button" id="q-slog-load-more" disabled><i data-lucide="chevrons-down" class="q-icon q-icon-sm"></i><span>Load More (+25)</span></button>' +
      '      </div>' +
      '    </div>' +
      '  </div>' +

      // ---- Menu 2: Kernel Logs ----
      '  <div class="ui tab' + (isKern ? ' active' : '') + ' q-tab-plain" data-tab="kernel">' +
      '    <div class="q-toolbar">' +
      '      <div class="q-toolbar-left">' +
      '        <div class="ui input q-input-icon"><i data-lucide="search" class="q-icon"></i><input type="search" id="q-klog-search" aria-label="Search kernel logs" placeholder="Search kernel subsystem, eth0, eth1..."></div>' +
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
      '        <div class="ui mini buttons" id="q-klog-view-group" role="group" aria-label="Kernel log display mode">' +
      '          <button type="button" class="ui button' + (state.kernelViewMode !== 'raw' ? ' active' : '') + '" data-view="table"><i data-lucide="table-2" class="q-icon q-icon-sm"></i><span>Table</span></button>' +
      '          <button type="button" class="ui button' + (state.kernelViewMode === 'raw' ? ' active' : '') + '" data-view="raw"><i data-lucide="terminal" class="q-icon q-icon-sm"></i><span>Raw</span></button>' +
      '        </div>' +
      '        <button type="button" class="ui mini secondary button" id="q-klog-poll-btn"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>Refresh Kernel Log</span></button>' +
      '        <button type="button" class="ui mini basic primary button" id="q-klog-export-dmesg"><i data-lucide="download" class="q-icon q-icon-sm"></i><span>Export .log</span></button>' +
      '      </div>' +
      '    </div>' +

      '    <div class="q-card" id="q-klog-terminal-card" style="margin-bottom:var(--q-space-4);"' + (state.kernelViewMode !== 'raw' ? ' hidden' : '') + '>' +
      '      <div class="q-card-header">' +
      '        <div>' +
      '          <h2 class="q-card-title"><i data-lucide="terminal" class="q-icon q-text-accent"></i><span>Kernel Ring Buffer (dmesg)</span></h2>' +
      '          <p class="q-card-subtitle">Chronological hardware, Ethernet PHY, packet filter, WireGuard, and traffic shaper events.</p>' +
      '        </div>' +
      '        <div class="q-log-term-actions">' +
      '          <button type="button" class="ui mini basic button" id="q-klog-wrap-btn" aria-pressed="false"><i data-lucide="wrap-text" class="q-icon q-icon-sm"></i><span>Wrap</span></button>' +
      '          <button type="button" class="ui mini basic button" id="q-klog-bottom-btn"><i data-lucide="arrow-down" class="q-icon q-icon-sm"></i><span>Latest</span></button>' +
      '          <button type="button" class="ui mini basic button" id="q-klog-copy-btn"><i data-lucide="copy" class="q-icon q-icon-sm"></i><span>Copy</span></button>' +
      '        </div>' +
      '      </div>' +
      '      <pre class="q-code-block q-log-terminal" id="q-klog-terminal">Loading kernel ring buffer...</pre>' +
      '    </div>' +

      '    <div class="q-table-wrap" id="q-klog-table-wrap"' + (state.kernelViewMode === 'raw' ? ' hidden' : '') + '>' +
      '      <table class="ui selectable striped table" id="q-klog-table">' +
      '        <thead><tr>' +
      '          <th class="q-th-sort is-sorted" data-sort="bootTime" style="width:148px;" tabindex="0" role="button" aria-sort="descending"><span class="q-th-sort-inner">Boot Offset <span class="q-sort-icon"><i data-lucide="arrow-down" class="q-icon" style="width:12px;height:12px;"></i></span></span></th>' +
      '          <th class="q-th-sort" data-sort="level" style="width:104px;" tabindex="0" role="button" aria-sort="none"><span class="q-th-sort-inner">Level <span class="q-sort-icon"><i data-lucide="chevrons-up-down" class="q-icon" style="width:12px;height:12px;"></i></span></span></th>' +
      '          <th class="q-th-sort" data-sort="subsystem" style="width:136px;" tabindex="0" role="button" aria-sort="none"><span class="q-th-sort-inner">Subsystem <span class="q-sort-icon"><i data-lucide="chevrons-up-down" class="q-icon" style="width:12px;height:12px;"></i></span></span></th>' +
      '          <th class="q-th-sort" data-sort="device" style="width:98px;" tabindex="0" role="button" aria-sort="none"><span class="q-th-sort-inner">Device <span class="q-sort-icon"><i data-lucide="chevrons-up-down" class="q-icon" style="width:12px;height:12px;"></i></span></span></th>' +
      '          <th class="q-th-sort" data-sort="message" tabindex="0" role="button" aria-sort="none"><span class="q-th-sort-inner">Kernel Ring Message <span class="q-sort-icon"><i data-lucide="chevrons-up-down" class="q-icon" style="width:12px;height:12px;"></i></span></span></th>' +
      '          <th style="width:56px;">View</th>' +
      '        </tr></thead>' +
      '        <tbody id="q-klog-tbody"><tr><td colspan="6" style="text-align:center;padding:24px;color:var(--q-text-muted);">Loading dmesg entries...</td></tr></tbody>' +
      '      </table>' +
      '      <div class="q-ab-qlog-footer">' +
      '        <span class="q-text-muted q-mono" style="font-size:12px;" id="q-klog-page-info">Showing 0 entries</span>' +
      '        <button type="button" class="ui mini secondary button" id="q-klog-load-more" disabled><i data-lucide="chevrons-down" class="q-icon q-icon-sm"></i><span>Load More (+25)</span></button>' +
      '      </div>' +
      '    </div>' +
      '  </div>' +

      // ---- Menu 3: Boot & OTA Diagnostic Events ----
      '  <div class="ui tab' + (isTel ? ' active' : '') + ' q-tab-plain" data-tab="telemetry">' +
      '    <div class="q-toolbar">' +
      '      <div class="q-toolbar-left"><span class="q-text-secondary" style="font-size:13px;">Persistent local diagnostics (boot health, RAUC A/B slot switches, thermal &amp; PSU undervoltage events).</span></div>' +
      '      <div class="q-toolbar-right">' +
      '        <button type="button" class="ui mini basic negative button" id="q-tlog-clear-btn"><i data-lucide="trash-2" class="q-icon q-icon-sm"></i><span>Clear Events</span></button>' +
      '        <button type="button" class="ui mini secondary button" id="q-tlog-refresh-btn"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>Refresh</span></button>' +
      '      </div>' +
      '    </div>' +
      '    <div class="q-card" id="q-tlog-fail-card" style="margin-bottom:var(--q-space-4);" hidden>' +
      '      <div class="q-card-header"><div><h2 class="q-card-title"><i data-lucide="alert-triangle" class="q-icon q-text-danger"></i><span>Last Failed OTA Slot Boot Log</span></h2><p class="q-card-subtitle">Captured automatically before RAUC fallback restored your working slot.</p></div></div>' +
      '      <pre class="q-code-block" id="q-tlog-fail-pre"></pre>' +
      '    </div>' +
      '    <div class="q-table-wrap">' +
      '      <table class="ui compact striped table">' +
      '        <thead><tr><th style="width:168px;">Timestamp (UTC)</th><th style="width:96px;">Level</th><th style="width:110px;">Category</th><th style="width:180px;">Event Code</th><th>Details</th></tr></thead>' +
      '        <tbody id="q-tlog-tbody"><tr><td colspan="5" style="text-align:center;padding:24px;color:var(--q-text-muted);">Loading boot &amp; OTA events...</td></tr></tbody>' +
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
      '  <div class="actions"><button type="button" class="ui secondary cancel button">Close</button></div>' +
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
      '  <div class="actions"><button type="button" class="ui secondary cancel button">Close</button></div>' +
      '</div>'
    );
  }

  function copyRawText(text, label) {
    if (Hive.ui && Hive.ui.copyText) {
      Hive.ui.copyText(text, label || 'Terminal output');
    }
  }

  function mountWithTab($container, forcedTab) {
    state.mountToken += 1;
    state.$root = $container;

    state.serviceLoaded = false;
    state.serviceLogs = [];
    state.serviceVisible = 25;
    state.serviceSortKey = 'timestamp';
    state.serviceSortDir = 'desc';
    state.serviceSearch = '';
    state.serviceModFilter = 'all';
    state.serviceSevFilter = 'all';
    state.serviceWrap = false;

    state.kernelLoaded = false;
    state.kernelLogs = [];
    state.kernelVisible = 25;
    state.kernelSortKey = 'bootTime';
    state.kernelSortDir = 'desc';
    state.kernelSearch = '';
    state.kernelSubFilter = 'all';
    state.kernelLvlFilter = 'all';
    state.kernelWrap = false;

    var qTab = (Hive.router && Hive.router.getQueryParam) ? Hive.router.getQueryParam('tab') : '';
    if (forcedTab === 'service' || forcedTab === 'kernel' || forcedTab === 'telemetry') {
      state.activeTab = forcedTab;
    } else if (qTab === 'service' || qTab === 'kernel' || qTab === 'telemetry') {
      state.activeTab = qTab;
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
        if (Hive.router && Hive.router.setQueryParam) Hive.router.setQueryParam('tab', tabPath);
      }
    });

    $container.find('#q-slog-mod-dd').dropdown({
      onChange: function (v) { state.serviceModFilter = v || 'all'; state.serviceVisible = 25; renderServiceView(false); }
    });
    $container.find('#q-slog-sev-dd').dropdown({
      onChange: function (v) { state.serviceSevFilter = v || 'all'; state.serviceVisible = 25; renderServiceView(false); }
    });
    $container.find('#q-klog-sub-dd').dropdown({
      onChange: function (v) { state.kernelSubFilter = v || 'all'; state.kernelVisible = 25; renderKernelView(false); }
    });
    $container.find('#q-klog-lvl-dd').dropdown({
      onChange: function (v) { state.kernelLvlFilter = v || 'all'; state.kernelVisible = 25; renderKernelView(false); }
    });

    // Eagerly hydrate BOTH service and kernel logs on mount so both tab badges show real counts immediately
    var cached = Hive.store ? Hive.store.getState() : null;
    if (cached && Array.isArray(cached.auditLogs) && cached.auditLogs.length) {
      $container.find('[data-log-count="service"]').text(cached.auditLogs.length);
    }
    if (cached && Array.isArray(cached.kernelLogs) && cached.kernelLogs.length) {
      $container.find('[data-log-count="kernel"]').text(cached.kernelLogs.length);
    }
    if (state.activeTab === 'kernel') {
      loadKernelLogs(true, true);
    } else if (state.activeTab === 'telemetry') {
      loadTelemetryEvents();
    } else {
      loadServiceLogs(true, true);
    }

    $container.on('click.qLogs', '#q-logs-support-btn', function () {
      var $btn = $(this);
      if ($btn.hasClass('loading') || !Hive.services.firmware || !Hive.services.firmware.downloadSupportBundle) return;
      $btn.addClass('loading disabled');
      Hive.services.firmware.downloadSupportBundle().then(function (res) {
        Hive.ui.downloadBlob((res && res.filename) || 'netbee-support-bundle.tar.gz', res.blob);
        Hive.ui.notify({ title: 'Support Bundle Downloaded', message: 'Sanitized diagnostics saved (passwords and private keys removed).', type: 'success' });
      }).catch(function (err) {
        Hive.ui.notify({ title: 'Support Bundle Failed', message: (err && err.message) || 'Could not generate support bundle.', type: 'error' });
      }).finally(function () {
        if (state.$root) $btn.removeClass('loading disabled');
      });
    });

    $container.on('click.qLogs', '#q-tlog-refresh-btn', function () {
      var $btn = $(this).addClass('loading disabled');
      loadTelemetryEvents().finally(function () {
        if (state.$root) $btn.removeClass('loading disabled');
      });
    });

    $container.on('click.qLogs', '#q-tlog-clear-btn', function () {
      Hive.ui.confirm({
        title: 'Clear Boot & OTA Event Log?',
        message: 'Clear recorded local boot, thermal, and OTA diagnostic events?',
        confirmText: 'Clear Events',
        danger: true,
        onConfirm: function () {
          Hive.services.logs.clearTelemetryEvents().then(function () {
            Hive.ui.notify({ title: 'Events Cleared', message: 'Local diagnostic telemetry log cleared.', type: 'info' });
            loadTelemetryEvents();
          }).catch(function (err) {
            Hive.ui.notify({ title: 'Clear Failed', message: (err && err.message) || 'Could not clear events.', type: 'error' });
          });
        }
      });
    });

    var mountTok = state.mountToken;
    if (state.pollTimer) window.clearInterval(state.pollTimer);
    state.pollTimer = window.setInterval(function () {
      if (document.hidden || !state.$root || mountTok !== state.mountToken) return;
      if ($('#q-svc-log-modal.active, #q-kern-log-modal.active').length) return;
      if (state.activeTab === 'kernel') loadKernelLogs(false, false);
      else loadServiceLogs(false, false);
    }, 15000);

    // ---- Service Logs Events ----
    $container.on('input.qLogs', '#q-slog-search', function () {
      state.serviceSearch = $.trim($(this).val());
      state.serviceVisible = 25;
      renderServiceView(false);
    });

    function toggleServiceSort(key) {
      if (!key) return;
      if (state.serviceSortKey === key) {
        state.serviceSortDir = state.serviceSortDir === 'desc' ? 'asc' : 'desc';
      } else {
        state.serviceSortKey = key;
        state.serviceSortDir = (key === 'timestamp' || key === 'severity') ? 'desc' : 'asc';
      }
      state.serviceVisible = 25;
      renderServiceView(false);
    }

    $container.on('click.qLogs', '#q-slog-table th[data-sort]', function () {
      toggleServiceSort($(this).attr('data-sort'));
    });
    $container.on('keydown.qLogs', '#q-slog-table th[data-sort]', function (e) {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        toggleServiceSort($(this).attr('data-sort'));
      }
    });
    $container.on('click.qLogs', '#q-slog-load-more', function () {
      if ($(this).prop('disabled')) return;
      state.serviceVisible += 25;
      renderServiceView(false);
    });

    $container.on('click.qLogs', '#q-slog-refresh-btn', function () {
      var $btn = $(this).addClass('loading');
      loadServiceLogs(true).finally(function () {
        if (state.$root) $btn.removeClass('loading');
      });
    });

    $container.on('click.qLogs', '#q-slog-view-group .button', function () {
      var mode = $(this).attr('data-view');
      if (mode !== 'table' && mode !== 'raw') return;
      state.serviceViewMode = mode;
      syncViewVisibility('service');
      if (mode === 'raw') {
        renderServiceView(true);
        var el = $container.find('#q-slog-terminal')[0];
        if (el) el.scrollTop = el.scrollHeight;
      }
    });

    $container.on('click.qLogs', '#q-slog-rotate-btn', function () {
      var $btn = $(this).addClass('loading');
      Hive.services.logs.rotate().then(function () {
        Hive.ui.notify({ title: 'Logs Rotated', message: 'System service logs rotated and archived cleanly.', type: 'success' });
        loadServiceLogs(true);
      }).catch(function (err) {
        Hive.ui.notify({ title: 'Rotate Failed', message: (err && err.message) || 'Could not rotate service logs.', type: 'error' });
      }).finally(function () {
        if (state.$root) $btn.removeClass('loading');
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
          }).catch(function (err) {
            Hive.ui.notify({ title: 'Clear Failed', message: (err && err.message) || 'Could not clear system logs.', type: 'error' });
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
      copyRawText(formatRawServiceLines(getFilteredServiceBase()), 'Syslog terminal output');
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
      state.kernelVisible = 25;
      renderKernelView(false);
    });

    function toggleKernelSort(key) {
      if (!key) return;
      if (state.kernelSortKey === key) {
        state.kernelSortDir = state.kernelSortDir === 'desc' ? 'asc' : 'desc';
      } else {
        state.kernelSortKey = key;
        state.kernelSortDir = (key === 'bootTime' || key === 'level') ? 'desc' : 'asc';
      }
      state.kernelVisible = 25;
      renderKernelView(false);
    }

    $container.on('click.qLogs', '#q-klog-table th[data-sort]', function () {
      toggleKernelSort($(this).attr('data-sort'));
    });
    $container.on('keydown.qLogs', '#q-klog-table th[data-sort]', function (e) {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        toggleKernelSort($(this).attr('data-sort'));
      }
    });
    $container.on('click.qLogs', '#q-klog-load-more', function () {
      if ($(this).prop('disabled')) return;
      state.kernelVisible += 25;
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

    $container.on('click.qLogs', '#q-klog-view-group .button', function () {
      var mode = $(this).attr('data-view');
      if (mode !== 'table' && mode !== 'raw') return;
      state.kernelViewMode = mode;
      syncViewVisibility('kernel');
      if (mode === 'raw') {
        renderKernelView(true);
        var el = $container.find('#q-klog-terminal')[0];
        if (el) el.scrollTop = el.scrollHeight;
      }
    });

    $container.on('click.qLogs', '#q-klog-copy-btn', function () {
      copyRawText(formatRawKernelLines(getFilteredKernelBase()), 'Kernel dmesg output');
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
      if (reason !== 'commit' && reason !== 'rollback') return;
      if (state.activeTab === 'kernel') loadKernelLogs(false, false);
      else loadServiceLogs(false, false);
    };
    window.addEventListener('hive:statechange', state.stateListener);
  }

  function unmount() {
    state.mountToken += 1;
    if (state.pollTimer) {
      window.clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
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

/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2027 Y.A.C. (yalcer)
   Project: NetBeeRF (https://github.com/yalcer/NetBee)

   Hive — Route Script Lazy Loader & Viewport Progressive DOM Renderer
   1. Deduplicated on-demand <script> loading + hover-intent prefetching
   2. IntersectionObserver chunked table/grid rendering for large datasets
   3. Offscreen element visibility observer with clean unmount teardown
   ========================================================================== */
(function (window, $) {
  'use strict';

  var Hive = (window.Hive = window.Hive || {});

  var scriptPromises = {};
  var activeObservers = [];

  function trackObserver(obs, rootEl) {
    activeObservers.push({ obs: obs, root: rootEl });
    return obs;
  }

  function untrackObserver(obs) {
    if (!obs) return;
    try { obs.disconnect(); } catch (err) {}
    activeObservers = activeObservers.filter(function (entry) {
      return entry.obs !== obs;
    });
  }

  function disconnect(scope) {
    var rootNode = scope ? (scope.jquery ? scope[0] : scope) : null;
    if (!rootNode) return;

    var remaining = [];
    for (var i = 0; i < activeObservers.length; i++) {
      var entry = activeObservers[i];
      var detached = entry.root && entry.root.isConnected === false;
      if (detached || (entry.root && (entry.root === rootNode || (rootNode.contains && rootNode.contains(entry.root))))) {
        try {
          entry.obs.disconnect();
        } catch (err) {}
      } else {
        remaining.push(entry);
      }
    }
    activeObservers = remaining;
  }

  /**
   * Dynamically load a local JS bundle once and cache the Promise.
   */
  function loadScript(src) {
    if (!src) return Promise.reject(new Error('Missing script URL'));
    if (scriptPromises[src]) return scriptPromises[src];

    // Check if already present in DOM (e.g. preloaded or test environment)
    var existing = null;
    if (document.scripts) {
      for (var i = 0; i < document.scripts.length; i++) {
        var sc = document.scripts[i];
        if (sc.getAttribute('src') === src || sc.getAttribute('data-q-lazy-src') === src) { existing = sc; break; }
      }
    }
    if (existing && existing.getAttribute('data-q-loaded') === 'true') {
      scriptPromises[src] = Promise.resolve(src);
      return scriptPromises[src];
    }

    scriptPromises[src] = new Promise(function (resolve, reject) {
      if (!document || !document.createElement || !document.body) {
        reject(new Error('DOM unavailable for lazy script: ' + src));
        return;
      }
      var s = document.createElement('script');
      s.src = src;
      s.async = true;
      s.setAttribute('data-q-lazy-src', src);
      s.onload = function () {
        s.setAttribute('data-q-loaded', 'true');
        resolve(src);
      };
      s.onerror = function () {
        delete scriptPromises[src];
        if (s.parentNode) s.parentNode.removeChild(s);
        reject(new Error('Failed to lazy-load module script: ' + src));
      };
      document.body.appendChild(s);
    });

    return scriptPromises[src];
  }

  /**
   * Warm browser HTTP cache for a module script on hover/idle without blocking UI.
   */
  function prefetchScript(src) {
    if (!src || scriptPromises[src] || !document || !document.head || !document.createElement) return;
    var links = document.head.getElementsByTagName('link');
    for (var j = 0; j < links.length; j++) {
      if (links[j].rel === 'prefetch' && links[j].getAttribute('href') === src) return;
    }
    var link = document.createElement('link');
    link.rel = 'prefetch';
    link.as = 'script';
    link.href = src;
    document.head.appendChild(link);
  }

  /**
   * Progressively render large <tbody> row lists in viewport-driven chunks.
   */
  function renderTableRows($tbody, rows, renderRowFn, options) {
    if (!$tbody || !$tbody.length) return;
    disconnect($tbody);

    var opts = options || {};
    var batchSize = Math.max(15, Number(opts.batchSize) || 50);
    var colspan = Math.max(1, Number(opts.colspan) || 6);
    var total = Array.isArray(rows) ? rows.length : 0;

    if (!total) {
      $tbody.empty();
      return;
    }

    // In environments without IntersectionObserver or small lists, render in one pass
    if (total <= batchSize || typeof window.IntersectionObserver !== 'function') {
      $tbody.html(rows.map(renderRowFn).join(''));
      if (typeof opts.onBatchRendered === 'function') {
        opts.onBatchRendered($tbody[0]);
      }
      return;
    }

    var cursor = 0;
    $tbody.empty();

    var $sentinel = $(
      '<tr class="q-lazy-sentinel-row" aria-hidden="true">' +
      '  <td colspan="' + colspan + '" style="text-align:center;padding:12px;color:var(--q-text-muted);font-size:12px;">' +
      '    <span class="q-mono" data-q-lazy-progress></span>' +
      '  </td>' +
      '</tr>'
    );
    $tbody.append($sentinel);

    var obs = null;

    function appendNextBatch() {
      if (cursor >= total) return;
      var nextEnd = Math.min(total, cursor + batchSize);
      var sliceHtml = '';
      for (var i = cursor; i < nextEnd; i++) {
        sliceHtml += renderRowFn(rows[i], i);
      }
      cursor = nextEnd;
      $sentinel.before(sliceHtml);

      if (cursor >= total) {
        if (obs) untrackObserver(obs);
        $sentinel.remove();
      } else {
        $sentinel.find('[data-q-lazy-progress]').text('Showing ' + cursor + ' of ' + total + ' entries — scroll for more...');
      }

      if (typeof opts.onBatchRendered === 'function') {
        opts.onBatchRendered($tbody[0]);
      }
    }

    appendNextBatch();

    if (cursor < total && $sentinel[0]) {
      obs = trackObserver(
        new window.IntersectionObserver(
          function (entries) {
            for (var j = 0; j < entries.length; j++) {
              if (entries[j].isIntersecting) {
                appendNextBatch();
                break;
              }
            }
          },
          // Expand the root margin vertically so the next chunk renders just before
          // the sentinel enters view, keeping long table scrolling seamless.
          { root: opts.scrollRoot || null, rootMargin: '260px 0px' }
        ),
        $tbody[0]
      );
      obs.observe($sentinel[0]);
    }
  }

  /**
   * Progressively render large card/item grids in viewport-driven chunks.
   */
  function renderGrid($grid, items, renderItemFn, options) {
    if (!$grid || !$grid.length) return;
    disconnect($grid);

    var opts = options || {};
    var batchSize = Math.max(12, Number(opts.batchSize) || 36);
    var total = Array.isArray(items) ? items.length : 0;

    if (!total) {
      $grid.empty();
      return;
    }

    if (total <= batchSize || typeof window.IntersectionObserver !== 'function') {
      $grid.html(items.map(renderItemFn).join(''));
      if (typeof opts.onBatchRendered === 'function') {
        opts.onBatchRendered($grid[0]);
      }
      return;
    }

    var cursor = 0;
    $grid.empty();

    var $sentinel = $(
      '<div class="q-lazy-grid-sentinel q-mono" aria-hidden="true" style="grid-column:1/-1;text-align:center;padding:12px;color:var(--q-text-muted);font-size:12px;"></div>'
    );
    $grid.append($sentinel);

    var obs = null;

    function appendNextBatch() {
      if (cursor >= total) return;
      var nextEnd = Math.min(total, cursor + batchSize);
      var $chunk = $(items.slice(cursor, nextEnd).map(renderItemFn).join(''));
      cursor = nextEnd;
      $sentinel.before($chunk);

      if (cursor >= total) {
        if (obs) untrackObserver(obs);
        $sentinel.remove();
      } else {
        $sentinel.text('Showing ' + cursor + ' of ' + total + ' items — scroll for more...');
      }

      if (typeof opts.onBatchRendered === 'function') {
        opts.onBatchRendered($grid[0], $chunk);
      }
    }

    appendNextBatch();

    if (cursor < total && $sentinel[0]) {
      obs = trackObserver(
        new window.IntersectionObserver(
          function (entries) {
            for (var j = 0; j < entries.length; j++) {
              if (entries[j].isIntersecting) {
                appendNextBatch();
                break;
              }
            }
          },
          { root: opts.scrollRoot || null, rootMargin: '240px 0px' }
        ),
        $grid[0]
      );
      obs.observe($sentinel[0]);
    }
  }

  /**
   * Render an instant structured shimmer skeleton matching Hive page anatomy
   * so route script loads and async API hydrations never display a blank screen.
   */
  function renderRouteSkeleton($mount, route, title) {
    if (!$mount || !$mount.length) return;
    var safeTitle = (Hive.format && Hive.format.escapeHtml) ? Hive.format.escapeHtml(title || 'Module') : 'Module';
    if (route === '/setup') {
      $mount.html(
        '<div class="q-setup-shell" role="status" aria-live="polite" aria-label="Loading ' + safeTitle + '">' +
        '  <div class="q-setup-topbar">' +
        '    <span class="q-skeleton-bar" style="width:190px;height:36px;border-radius:10px;"></span>' +
        '    <span class="q-skeleton-bar" style="width:140px;height:30px;border-radius:8px;"></span>' +
        '  </div>' +
        '  <div class="q-setup-card" style="padding:26px 28px;gap:16px;">' +
        '    <span class="q-skeleton-bar" style="width:100%;height:44px;border-radius:10px;"></span>' +
        '    <span class="q-skeleton-bar" style="width:45%;height:22px;"></span>' +
        '    <span class="q-skeleton-bar" style="width:82%;height:13px;"></span>' +
        '    <span class="q-skeleton-bar" style="width:100%;height:42px;"></span>' +
        '    <span class="q-skeleton-bar" style="width:100%;height:42px;"></span>' +
        '  </div>' +
        '</div>'
      );
      return;
    }
    var isOverview = !route || route === '/overview/system' || route === '/overview/statistics';

    var kpisHtml =
      '<div class="q-skeleton-kpi-grid">' +
      '  <div class="q-skeleton-card"><span class="q-skeleton-bar" style="width:42%;height:12px;"></span><span class="q-skeleton-bar" style="width:58%;height:26px;"></span><span class="q-skeleton-bar" style="width:85%;height:8px;"></span></div>' +
      '  <div class="q-skeleton-card"><span class="q-skeleton-bar" style="width:46%;height:12px;"></span><span class="q-skeleton-bar" style="width:52%;height:26px;"></span><span class="q-skeleton-bar" style="width:80%;height:8px;"></span></div>' +
      '  <div class="q-skeleton-card"><span class="q-skeleton-bar" style="width:48%;height:12px;"></span><span class="q-skeleton-bar" style="width:44%;height:26px;"></span><span class="q-skeleton-bar" style="width:76%;height:8px;"></span></div>' +
      '  <div class="q-skeleton-card"><span class="q-skeleton-bar" style="width:40%;height:12px;"></span><span class="q-skeleton-bar" style="width:62%;height:26px;"></span><span class="q-skeleton-bar" style="width:82%;height:8px;"></span></div>' +
      '</div>';

    var bodyHtml = isOverview
      ? '<div class="q-overview-grid">' +
        '  <div class="q-span-8"><div class="q-skeleton-card"><span class="q-skeleton-bar" style="width:32%;height:16px;"></span><span class="q-skeleton-bar" style="width:54%;height:11px;"></span><span class="q-skeleton-bar" style="width:100%;height:190px;margin-top:8px;"></span></div></div>' +
        '  <div class="q-span-4"><div class="q-skeleton-card" style="height:100%;"><span class="q-skeleton-bar" style="width:45%;height:16px;"></span><span class="q-skeleton-bar" style="width:100%;height:78px;margin-top:8px;"></span><span class="q-skeleton-bar" style="width:100%;height:78px;"></span></div></div>' +
        '</div>'
      : '<div class="q-skeleton-card">' +
        '  <span class="q-skeleton-bar" style="width:28%;height:16px;"></span>' +
        '  <span class="q-skeleton-bar" style="width:100%;height:36px;margin-top:6px;"></span>' +
        '  <span class="q-skeleton-bar" style="width:100%;height:36px;"></span>' +
        '  <span class="q-skeleton-bar" style="width:100%;height:36px;"></span>' +
        '  <span class="q-skeleton-bar" style="width:92%;height:36px;"></span>' +
        '</div>';

    $mount.html(
      '<div class="q-skeleton-page" role="status" aria-live="polite" aria-label="Loading ' + safeTitle + '">' +
      '  <div class="q-skeleton-header">' +
      '    <div style="flex:1;display:flex;flex-direction:column;gap:8px;">' +
      '      <span class="q-skeleton-bar" style="width:220px;max-width:65%;height:24px;"></span>' +
      '      <span class="q-skeleton-bar" style="width:380px;max-width:90%;height:13px;"></span>' +
      '    </div>' +
      '  </div>' +
      kpisHtml +
      bodyHtml +
      '</div>'
    );
  }

  function ensureCharts() {
    if (Hive.charts) return Promise.resolve();
    return loadScript('assets/js/core/charts.js');
  }

  Hive.lazy = {
    loadScript: loadScript,
    prefetchScript: prefetchScript,
    ensureCharts: ensureCharts,
    renderRouteSkeleton: renderRouteSkeleton,
    renderTableRows: renderTableRows,
    renderGrid: renderGrid,
    disconnect: disconnect
  };
})(window, window.jQuery);

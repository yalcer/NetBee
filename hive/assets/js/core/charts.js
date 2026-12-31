/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2026 Y.A.C. (yalcer)
   Project: NetBee OS (https://github.com/yalcer/NetBee)

   Hive — Pure-SVG Fluid Telemetry Charts (Zero External Dependencies)
   - Monotone cubic Hermite splines (zero overshoot below baseline)
   - Auto-ranging Y-axis from sub-Mbps (Kbps) up to multi-Gbps
   - In-place rAF path interpolation & live endpoint pulse (zero DOM flicker)
   - Pixel-aware collision-free X-axis timestamp layout
   ========================================================================== */
(function (window, $) {
  'use strict';

  var Hive = (window.Hive = window.Hive || {});

  function tr(k, params, fb) {
    return Hive.i18n ? Hive.i18n.t(k, params, fb) : (typeof params === 'string' ? params : (fb || k));
  }

  var NICE_CEILINGS = [0.5, 1, 2, 4, 8, 10, 20, 40, 60, 100, 200, 400, 600, 1000, 2000, 4000, 10000];

  function pickNiceCeiling(peakMbps) {
    var target = Math.max(0.4, Number(peakMbps || 0) * 1.18);
    for (var i = 0; i < NICE_CEILINGS.length; i++) {
      if (NICE_CEILINGS[i] >= target) return NICE_CEILINGS[i];
    }
    return Math.ceil(target / 1000) * 1000;
  }

  function formatAxisRate(mbpsVal) {
    if (mbpsVal <= 0) return '0';
    if (mbpsVal >= 1000) {
      var g = mbpsVal / 1000;
      return (g % 1 === 0 ? g.toFixed(0) : g.toFixed(1)) + 'G';
    }
    if (mbpsVal < 1) {
      return Math.round(mbpsVal * 1000) + 'K';
    }
    return (mbpsVal % 1 === 0 ? mbpsVal.toFixed(0) : mbpsVal.toFixed(1)) + 'M';
  }

  /**
   * Build a smooth monotone cubic Hermite SVG path (`M ... C ...`)
   * guaranteed never to overshoot above local maxima or below baselineY.
   */
  function buildSmoothPath(points, baselineY) {
    var n = points.length;
    if (!n) return '';
    if (n === 1) {
      return 'M' + points[0].x.toFixed(1) + ',' + points[0].y.toFixed(1);
    }
    if (n === 2) {
      return (
        'M' + points[0].x.toFixed(1) + ',' + points[0].y.toFixed(1) +
        ' L' + points[1].x.toFixed(1) + ',' + points[1].y.toFixed(1)
      );
    }

    var dx = [];
    var dy = [];
    var slopes = [];
    for (var i = 0; i < n - 1; i++) {
      var dxi = points[i + 1].x - points[i].x;
      var dyi = points[i + 1].y - points[i].y;
      dx.push(dxi || 1);
      dy.push(dyi);
      slopes.push(dyi / (dxi || 1));
    }

    // Fritsch-Carlson harmonic-mean tangents keep cubic segments strictly monotone
    // between samples so flat telemetry troughs never dip below zero.
    var tangents = [slopes[0]];
    for (var j = 1; j < n - 1; j++) {
      var m0 = slopes[j - 1];
      var m1 = slopes[j];
      if (m0 * m1 <= 0) {
        tangents.push(0);
      } else {
        var c0 = dx[j - 1];
        var c1 = dx[j];
        var common = c0 + c1;
        tangents.push((3 * common) / ((common + c1) / m0 + (common + c0) / m1));
      }
    }
    tangents.push(slopes[n - 2]);

    var d = 'M' + points[0].x.toFixed(1) + ',' + points[0].y.toFixed(1);
    for (var k = 0; k < n - 1; k++) {
      var p0 = points[k];
      var p1 = points[k + 1];
      var seg = dx[k] / 3;
      var cp1x = p0.x + seg;
      var cp1y = p0.y + tangents[k] * seg;
      var cp2x = p1.x - seg;
      var cp2y = p1.y - tangents[k + 1] * seg;
      if (baselineY !== undefined) {
        if (cp1y > baselineY) cp1y = baselineY;
        if (cp2y > baselineY) cp2y = baselineY;
      }
      d +=
        ' C' +
        cp1x.toFixed(1) + ',' + cp1y.toFixed(1) + ' ' +
        cp2x.toFixed(1) + ',' + cp2y.toFixed(1) + ' ' +
        p1.x.toFixed(1) + ',' + p1.y.toFixed(1);
    }
    return d;
  }

  function buildSmoothArea(points, baselineY) {
    if (!points.length) return '';
    var line = buildSmoothPath(points, baselineY);
    var last = points[points.length - 1];
    var first = points[0];
    return (
      line +
      ' L' + last.x.toFixed(1) + ',' + baselineY.toFixed(1) +
      ' L' + first.x.toFixed(1) + ',' + baselineY.toFixed(1) + ' Z'
    );
  }

  function buildGridMarkup(pad, W, plotH, yMax) {
    var html = '';
    var gridLines = 4;
    for (var g = 0; g <= gridLines; g++) {
      var frac = g / gridLines;
      var gy = pad.top + frac * plotH;
      var gVal = yMax * (1 - frac);
      var gLabel = formatAxisRate(Number(gVal.toFixed(3)));
      html += '<line class="q-chart-grid-line" x1="' + pad.left + '" y1="' + gy.toFixed(1) + '" x2="' + (W - pad.right) + '" y2="' + gy.toFixed(1) + '"></line>';
      html += '<text class="q-chart-axis-text" x="' + (pad.left - 8) + '" y="' + (gy + 3.5).toFixed(1) + '" text-anchor="end">' + gLabel + '</text>';
    }
    return html;
  }

  /**
   * Build X-axis labels with guaranteed pixel-aware spacing so HH:MM:SS
   * timestamps never collide or overlap at any viewport width or point count.
   */
  function buildXLabelsMarkup(points, pad, W, H, stepX, containerPxW) {
    var n = points.length;
    if (!n) return '';
    var esc = Hive.format ? Hive.format.escapeHtml : function (s) { return String(s || ''); };

    if (n === 1) {
      return '<text class="q-chart-axis-text" x="' + (pad.left + (W - pad.left - pad.right)).toFixed(1) + '" y="' + (H - 6) + '" text-anchor="end">' + esc(points[0].label) + '</text>';
    }

    var effectivePx = Math.max(280, Number(containerPxW) || W);
    var minGapSvg = Math.max(98, Math.ceil((82 / effectivePx) * W));

    var lastIdx = n - 1;
    var firstX = pad.left;
    var lastX = pad.left + lastIdx * stepX;

    if (lastX - firstX < minGapSvg) {
      return '<text class="q-chart-axis-text" x="' + lastX.toFixed(1) + '" y="' + (H - 6) + '" text-anchor="end">' + esc(points[lastIdx].label) + '</text>';
    }

    var selected = [0];
    var prevX = firstX;
    for (var idx = 1; idx < lastIdx; idx++) {
      var x = pad.left + idx * stepX;
      if (x - prevX >= minGapSvg && lastX - x >= minGapSvg) {
        selected.push(idx);
        prevX = x;
      }
    }
    selected.push(lastIdx);

    var html = '';
    for (var s = 0; s < selected.length; s++) {
      var pIdx = selected[s];
      var lx = pad.left + pIdx * stepX;
      var anchor = pIdx === 0 ? 'start' : pIdx === lastIdx ? 'end' : 'middle';
      html += '<text class="q-chart-axis-text" x="' + lx.toFixed(1) + '" y="' + (H - 6) + '" text-anchor="' + anchor + '">' + esc(points[pIdx].label) + '</text>';
    }
    return html;
  }

  function applyGeometry($wrap, rxPts, txPts, baselineY) {
    var lastRx = rxPts[rxPts.length - 1];
    var lastTx = txPts[txPts.length - 1];
    $wrap.find('.q-chart-area-tx').attr('d', buildSmoothArea(txPts, baselineY));
    $wrap.find('.q-chart-area-rx').attr('d', buildSmoothArea(rxPts, baselineY));
    $wrap.find('.q-chart-line-tx').attr('d', buildSmoothPath(txPts, baselineY));
    $wrap.find('.q-chart-line-rx').attr('d', buildSmoothPath(rxPts, baselineY));
    if (lastRx) {
      $wrap.find('[data-live-rx]').attr({ cx: lastRx.x.toFixed(1), cy: lastRx.y.toFixed(1) });
      $wrap.find('[data-pulse-rx]').attr({ cx: lastRx.x.toFixed(1), cy: lastRx.y.toFixed(1) });
    }
    if (lastTx) {
      $wrap.find('[data-live-tx]').attr({ cx: lastTx.x.toFixed(1), cy: lastTx.y.toFixed(1) });
    }
  }

  function bindInteractiveHover($wrap, W, pad, plotW) {
    var $svg = $wrap.find('svg.q-chart-svg');
    var $line = $wrap.find('.q-chart-hover-line');
    var $dotRx = $wrap.find('[data-dot="rx"]');
    var $dotTx = $wrap.find('[data-dot="tx"]');
    var $tip = $wrap.find('.q-chart-tooltip');

    function updateAtClientX(clientX) {
      var st = $wrap.data('qChartState');
      if (!st || !st.points || !st.points.length || !$svg[0] || !$svg[0].getBoundingClientRect) return;
      var rect = $svg[0].getBoundingClientRect();
      if (!rect.width) return;

      var svgX = ((clientX - rect.left) / rect.width) * W;
      var rel = Math.max(0, Math.min(plotW, svgX - pad.left));
      var idx = st.stepX > 0 ? Math.round(rel / st.stepX) : 0;
      idx = Math.max(0, Math.min(st.points.length - 1, idx));

      var rxP = st.rxPts[idx];
      var txP = st.txPts[idx];
      var pt = st.points[idx];
      if (!rxP || !txP || !pt) return;

      $line.attr({ x1: rxP.x.toFixed(1), x2: rxP.x.toFixed(1) }).show();
      $dotRx.attr({ cx: rxP.x.toFixed(1), cy: rxP.y.toFixed(1) }).show();
      $dotTx.attr({ cx: txP.x.toFixed(1), cy: txP.y.toFixed(1) }).show();

      $tip
        .html(
          '<div class="q-chart-tooltip-time">' + Hive.format.escapeHtml(pt.label) + '</div>' +
          '<div class="q-chart-tooltip-row"><span><span class="q-legend-dot is-rx"></span> ' + escHtml(tr('charts.download_rx', 'Download (RX)')) + '</span><strong class="q-mono">' + Hive.format.mbps(pt.rx) + '</strong></div>' +
          '<div class="q-chart-tooltip-row"><span><span class="q-legend-dot is-tx"></span> ' + escHtml(tr('charts.upload_tx', 'Upload (TX)')) + '</span><strong class="q-mono">' + Hive.format.mbps(pt.tx) + '</strong></div>'
        )
        .removeAttr('hidden');

      var pxX = (rxP.x / W) * rect.width;
      var tipW = Math.min($tip.outerWidth() || 170, Math.max(120, rect.width - 12));
      var leftPos = pxX + 14;
      if (leftPos + tipW > rect.width - 6) {
        leftPos = pxX - tipW - 14;
      }
      leftPos = Math.max(6, Math.min(rect.width - tipW - 6, leftPos));
      $tip.css('left', leftPos + 'px');
    }

    function clearHover() {
      $line.hide();
      $dotRx.hide();
      $dotTx.hide();
      $tip.attr('hidden', true);
    }

    $wrap.find('.q-chart-hit')
      .on('mousemove', function (e) { updateAtClientX(e.clientX); })
      .on('touchstart touchmove', function (e) {
        var touches = e.originalEvent && e.originalEvent.touches;
        if (touches && touches.length) updateAtClientX(touches[0].clientX);
      })
      .on('mouseleave touchend touchcancel', clearHover);
  }

  /**
   * Render or smoothly morph a dual-series RX/TX throughput SVG chart.
   * @param {jQuery} $container
   * @param {Array<{label:string, rx:number, tx:number}>} points
   */
  function renderThroughput($container, points) {
    if (!$container || !$container.length || !points || !points.length) return;

    var containerPxW = ($container[0] && $container[0].clientWidth) || 680;
    var isCompact = containerPxW < 460;
    var W = 680;
    var H = isCompact ? 264 : 252;
    var pad = { top: 14, right: 16, bottom: 28, left: 52 };
    var plotW = W - pad.left - pad.right;
    var plotH = H - pad.top - pad.bottom;
    var baselineY = pad.top + plotH;

    var peakVal = 0;
    for (var m = 0; m < points.length; m++) {
      var rxV = Math.max(0, Number(points[m].rx || 0));
      var txV = Math.max(0, Number(points[m].tx || 0));
      if (rxV > peakVal) peakVal = rxV;
      if (txV > peakVal) peakVal = txV;
    }
    var yMax = pickNiceCeiling(peakVal);

    var n = points.length;
    var stepX = n > 1 ? plotW / (n - 1) : plotW;
    var rxPts = [];
    var txPts = [];

    for (var i = 0; i < n; i++) {
      var x = n > 1 ? (pad.left + i * stepX) : (pad.left + plotW);
      var rxClamped = Math.max(0, Math.min(yMax, Number(points[i].rx || 0)));
      var txClamped = Math.max(0, Math.min(yMax, Number(points[i].tx || 0)));
      rxPts.push({ x: x, y: pad.top + plotH - (rxClamped / yMax) * plotH, raw: points[i] });
      txPts.push({ x: x, y: pad.top + plotH - (txClamped / yMax) * plotH, raw: points[i] });
    }

    var gridHtml = buildGridMarkup(pad, W, plotH, yMax);
    var xLabelsHtml = buildXLabelsMarkup(points, pad, W, H, stepX, containerPxW);

    var $existingWrap = $container.find('.q-chart-wrap');
    if ($existingWrap.length && $existingWrap.find('svg.q-chart-svg').length) {
      var prevState = $existingWrap.data('qChartState') || null;
      if (prevState && prevState.rafId && typeof window.cancelAnimationFrame === 'function') {
        window.cancelAnimationFrame(prevState.rafId);
      }

      $existingWrap.find('svg.q-chart-svg').attr('viewBox', '0 0 ' + W + ' ' + H);
      $existingWrap.find('.q-chart-hover-line').attr({ y1: pad.top, y2: baselineY });
      $existingWrap.find('.q-chart-hit').attr({ x: pad.left, y: pad.top, width: plotW, height: plotH });
      $existingWrap.find('.q-chart-grid-group').html(gridHtml);
      $existingWrap.find('.q-chart-xlabel-group').html(xLabelsHtml);

      var nextState = {
        points: points,
        rxPts: rxPts,
        txPts: txPts,
        stepX: stepX,
        yMax: yMax,
        rafId: 0
      };
      $existingWrap.data('qChartState', nextState);

      var reduced = Hive.ui && typeof Hive.ui.prefersReducedMotion === 'function' && Hive.ui.prefersReducedMotion();
      var canMorph =
        !reduced &&
        prevState &&
        prevState.rxPts &&
        prevState.rxPts.length === rxPts.length &&
        typeof window.requestAnimationFrame === 'function' &&
        typeof window.performance !== 'undefined';

      if (!canMorph) {
        applyGeometry($existingWrap, rxPts, txPts, baselineY);
        return;
      }

      var fromRx = prevState.rxPts;
      var fromTx = prevState.txPts;
      var startTs = window.performance.now();
      var durationMs = 420;

      // Keep starting geometry until requestAnimationFrame advances smoothly to target
      applyGeometry($existingWrap, fromRx, fromTx, baselineY);

      nextState.rafId = window.requestAnimationFrame(function stepMorph(nowTs) {
        var t = Math.min(1, Math.max(0, (nowTs - startTs) / durationMs));
        // Cubic ease-out
        var ease = 1 - Math.pow(1 - t, 3);
        var interpRx = [];
        var interpTx = [];
        for (var idx = 0; idx < rxPts.length; idx++) {
          interpRx.push({
            x: rxPts[idx].x,
            y: fromRx[idx].y + (rxPts[idx].y - fromRx[idx].y) * ease
          });
          interpTx.push({
            x: txPts[idx].x,
            y: fromTx[idx].y + (txPts[idx].y - fromTx[idx].y) * ease
          });
        }
        applyGeometry($existingWrap, interpRx, interpTx, baselineY);
        if (t < 1) {
          nextState.rafId = window.requestAnimationFrame(stepMorph);
        } else {
          nextState.rafId = 0;
        }
      });
      return;
    }

    var lastRx = rxPts[rxPts.length - 1] || { x: pad.left + plotW, y: baselineY };
    var lastTx = txPts[txPts.length - 1] || { x: pad.left + plotW, y: baselineY };

    var uid = 'tp-' + Math.random().toString(36).slice(2, 8);
    var gradRx = 'q-chart-grad-rx-' + uid;
    var gradTx = 'q-chart-grad-tx-' + uid;
    var svg =
      '<div class="q-chart-wrap">' +
      '<svg class="q-chart-svg" viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="' + escHtml(tr('charts.throughput_aria', 'Network RX and TX throughput chart')) + '">' +
      '<defs>' +
      '  <linearGradient id="' + gradRx + '" gradientUnits="userSpaceOnUse" x1="0" y1="' + pad.top + '" x2="0" y2="' + baselineY + '">' +
      '    <stop offset="0%" stop-color="var(--q-primary)" stop-opacity="0.26"></stop>' +
      '    <stop offset="78%" stop-color="var(--q-primary)" stop-opacity="0.07"></stop>' +
      '    <stop offset="100%" stop-color="var(--q-primary)" stop-opacity="0.01"></stop>' +
      '  </linearGradient>' +
      '  <linearGradient id="' + gradTx + '" gradientUnits="userSpaceOnUse" x1="0" y1="' + pad.top + '" x2="0" y2="' + baselineY + '">' +
      '    <stop offset="0%" stop-color="var(--q-lan)" stop-opacity="0.20"></stop>' +
      '    <stop offset="78%" stop-color="var(--q-lan)" stop-opacity="0.05"></stop>' +
      '    <stop offset="100%" stop-color="var(--q-lan)" stop-opacity="0.01"></stop>' +
      '  </linearGradient>' +
      '</defs>' +
      '<g class="q-chart-grid-group">' + gridHtml + '</g>' +
      '<g class="q-chart-xlabel-group">' + xLabelsHtml + '</g>' +
      '<path class="q-chart-area-tx" fill="url(#' + gradTx + ')" d="' + buildSmoothArea(txPts, baselineY) + '"></path>' +
      '<path class="q-chart-area-rx" fill="url(#' + gradRx + ')" d="' + buildSmoothArea(rxPts, baselineY) + '"></path>' +
      '<path class="q-chart-line q-chart-line-tx" d="' + buildSmoothPath(txPts, baselineY) + '"></path>' +
      '<path class="q-chart-line q-chart-line-rx" d="' + buildSmoothPath(rxPts, baselineY) + '"></path>' +
      '<circle class="q-chart-live-pulse" data-pulse-rx cx="' + lastRx.x.toFixed(1) + '" cy="' + lastRx.y.toFixed(1) + '" r="4" fill="var(--q-primary)"></circle>' +
      '<circle class="q-chart-live-dot" data-live-tx cx="' + lastTx.x.toFixed(1) + '" cy="' + lastTx.y.toFixed(1) + '" r="3.2" fill="var(--q-lan)"></circle>' +
      '<circle class="q-chart-live-dot" data-live-rx cx="' + lastRx.x.toFixed(1) + '" cy="' + lastRx.y.toFixed(1) + '" r="3.8" fill="var(--q-primary)"></circle>' +
      '<line class="q-chart-hover-line" x1="0" y1="' + pad.top + '" x2="0" y2="' + baselineY + '" style="display:none;"></line>' +
      '<circle class="q-chart-dot" data-dot="rx" r="4.2" fill="var(--q-primary)" style="display:none;"></circle>' +
      '<circle class="q-chart-dot" data-dot="tx" r="4.2" fill="var(--q-lan)" style="display:none;"></circle>' +
      '<rect class="q-chart-hit" x="' + pad.left + '" y="' + pad.top + '" width="' + plotW + '" height="' + plotH + '" fill="transparent"></rect>' +
      '</svg>' +
      '<div class="q-chart-tooltip" hidden></div>' +
      '</div>';

    $container.html(svg);
    var $wrap = $container.find('.q-chart-wrap');
    $wrap.data('qChartState', {
      points: points,
      rxPts: rxPts,
      txPts: txPts,
      stepX: stepX,
      yMax: yMax,
      rafId: 0
    });
    bindInteractiveHover($wrap, W, pad, plotW);
  }

  function escHtml(v) {
    if (Hive.format && Hive.format.escapeHtml) return Hive.format.escapeHtml(v);
    return String(v === undefined || v === null ? '' : v)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatBytesAxis(bytes) {
    var b = Math.max(0, Number(bytes || 0));
    if (b >= 1099511627776) return (b / 1099511627776).toFixed(1) + ' TB';
    if (b >= 1073741824) return (b / 1073741824).toFixed(b >= 10737418240 ? 0 : 1) + ' GB';
    if (b >= 1048576) return (b / 1048576).toFixed(b >= 10485760 ? 0 : 1) + ' MB';
    if (b >= 1024) return (b / 1024).toFixed(0) + ' KB';
    return b.toFixed(0) + ' B';
  }

  function pickNiceBytesCeiling(peakBytes) {
    var p = Math.max(1048576, Number(peakBytes || 0) * 1.15);
    var unit = 1048576;
    if (p >= 1099511627776) unit = 1099511627776;
    else if (p >= 1073741824) unit = 1073741824;
    var scaled = p / unit;
    var steps = [1, 2, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000];
    for (var i = 0; i < steps.length; i++) {
      if (scaled <= steps[i]) return steps[i] * unit;
    }
    return Math.ceil(scaled / 100) * 100 * unit;
  }

  function pickNiceCountCeiling(peak) {
    var p = Math.max(4, Number(peak || 0) * 1.18);
    var mag = Math.pow(10, Math.floor(Math.log10(p)));
    var norm = p / mag;
    var step = norm <= 1 ? 1 : norm <= 2 ? 2 : norm <= 5 ? 5 : 10;
    return step * mag;
  }

  function formatCompactCount(n) {
    var v = Number(n || 0);
    if (v >= 1000000) return (v / 1000000).toFixed(1) + 'M';
    if (v >= 1000) return (v / 1000).toFixed(v >= 10000 ? 0 : 1) + 'K';
    return String(Math.round(v));
  }

  /**
   * Grouped vertical bar chart with smooth in-place morphing (no SVG destroy/replay).
   * @param {jQuery} $container
   * @param {Array<{label:string, fullLabel?:string, a:number, b:number, meta?:string}>} items
   * @param {Object} opts
   */
  function renderGroupedBars($container, items, opts) {
    if (!$container || !$container.length) return;
    var o = opts || {};
    var data = Array.isArray(items) ? items : [];
    if (!data.length) {
      var $oldW = $container.find('.q-chart-wrap');
      var oldSt = $oldW.length ? $oldW.data('qBarState') : null;
      if (oldSt && oldSt.rafId && typeof window.cancelAnimationFrame === 'function') {
        window.cancelAnimationFrame(oldSt.rafId);
      }
      $container.html('<div class="q-stat-empty">' + escHtml(o.emptyText || tr('charts.no_historical_samples', 'No historical samples recorded yet.')) + '</div>');
      return;
    }

    var fmtValue = typeof o.formatValue === 'function' ? o.formatValue : formatBytesAxis;
    var fmtAxis = typeof o.formatAxis === 'function' ? o.formatAxis : fmtValue;
    var labelA = o.labelA || tr('charts.download_rx', 'Download (RX)');
    var labelB = o.labelB || tr('charts.upload_tx', 'Upload (TX)');
    var colorA = o.colorA || 'var(--q-primary)';
    var colorB = o.colorB || 'var(--q-lan)';
    var isBytes = o.unit === 'bytes' || !o.unit;

    var containerPxW = ($container[0] && $container[0].clientWidth) || 680;
    var isCompact = containerPxW < 460;
    var W = 680;
    var H = isCompact ? 260 : 244;
    var pad = { top: 16, right: 16, bottom: 32, left: 58 };
    var plotW = W - pad.left - pad.right;
    var plotH = H - pad.top - pad.bottom;
    var baselineY = pad.top + plotH;

    var peak = 0;
    for (var i = 0; i < data.length; i++) {
      var av = Math.max(0, Number(data[i].a || 0));
      var bv = Math.max(0, Number(data[i].b || 0));
      if (av > peak) peak = av;
      if (bv > peak) peak = bv;
    }
    var yMax = isBytes ? pickNiceBytesCeiling(peak) : pickNiceCountCeiling(peak);

    var gridHtml = '';
    var yTicks = 4;
    for (var g = 0; g <= yTicks; g++) {
      var val = (yMax / yTicks) * g;
      var gy = baselineY - (g / yTicks) * plotH;
      gridHtml +=
        '<line class="q-chart-grid-line" x1="' + pad.left + '" y1="' + gy.toFixed(1) + '" x2="' + (W - pad.right) + '" y2="' + gy.toFixed(1) + '"></line>' +
        '<text class="q-chart-axis-text" x="' + (pad.left - 8) + '" y="' + (gy + 3.5).toFixed(1) + '" text-anchor="end">' + escHtml(fmtAxis(val)) + '</text>';
    }

    var n = data.length;
    var slotW = plotW / n;
    var innerGap = slotW > 26 ? 3 : 1.5;
    var barW = Math.max(3, Math.min(18, (slotW * 0.72 - innerGap) / 2));
    var groupW = barW * 2 + innerGap;
    var maxLabels = isCompact ? 5 : (n <= 12 ? n : 8);
    var labelStep = Math.max(1, Math.ceil(n / maxLabels));

    var targets = [];
    var labelsHtml = '';
    var hitHtml = '';
    var lastLabelIdx = -999;
    var minEndGap = Math.max(2, Math.ceil(labelStep * 0.6));
    for (var idx = 0; idx < n; idx++) {
      var item = data[idx];
      var cx = pad.left + idx * slotW + slotW / 2;
      var xA = cx - groupW / 2;
      var xB = xA + barW + innerGap;
      var aVal = Math.max(0, Number(item.a || 0));
      var bVal = Math.max(0, Number(item.b || 0));
      var hA = aVal > 0 ? Math.max(2, (aVal / yMax) * plotH) : 0;
      var hB = bVal > 0 ? Math.max(2, (bVal / yMax) * plotH) : 0;
      targets.push({
        xA: xA, xB: xB, w: barW, rx: Math.min(3, barW / 2),
        hA: hA, hB: hB, yA: baselineY - hA, yB: baselineY - hB,
        bgX: pad.left + idx * slotW + 1, bgW: Math.max(2, slotW - 2)
      });
      var showLabel = (idx % labelStep === 0) || (idx === n - 1 && (idx - lastLabelIdx) >= minEndGap);
      if (showLabel) {
        lastLabelIdx = idx;
        labelsHtml += '<text class="q-chart-axis-text" x="' + cx.toFixed(1) + '" y="' + (H - 8) + '" text-anchor="middle">' + escHtml(item.label) + '</text>';
      }
      hitHtml += '<rect class="q-bar-hit" data-bar-idx="' + idx + '" x="' + (pad.left + idx * slotW).toFixed(1) + '" y="' + pad.top + '" width="' + slotW.toFixed(1) + '" height="' + plotH + '" fill="transparent" style="cursor:pointer;"></rect>';
    }

    function buildBarsMarkup(bars, initialFlat) {
      var out = '';
      for (var k = 0; k < bars.length; k++) {
        var b = bars[k];
        var hA0 = initialFlat ? 0 : b.hA;
        var hB0 = initialFlat ? 0 : b.hB;
        var yA0 = baselineY - hA0;
        var yB0 = baselineY - hB0;
        out +=
          '<g class="q-bar-group" data-bar-idx="' + k + '">' +
          '  <rect class="q-bar-hover-bg" x="' + b.bgX.toFixed(1) + '" y="' + pad.top + '" width="' + b.bgW.toFixed(1) + '" height="' + plotH + '" rx="4" fill="var(--q-primary)" fill-opacity="0"></rect>' +
          '  <rect class="q-bar-rect" data-series="a" x="' + b.xA.toFixed(1) + '" y="' + yA0.toFixed(1) + '" width="' + b.w.toFixed(1) + '" height="' + hA0.toFixed(1) + '" rx="' + b.rx.toFixed(1) + '" fill="' + colorA + '"></rect>' +
          '  <rect class="q-bar-rect" data-series="b" x="' + b.xB.toFixed(1) + '" y="' + yB0.toFixed(1) + '" width="' + b.w.toFixed(1) + '" height="' + hB0.toFixed(1) + '" rx="' + b.rx.toFixed(1) + '" fill="' + colorB + '"></rect>' +
          '</g>';
      }
      return out;
    }

    function animateBars($wrap, fromBars, toBars, stateObj) {
      var rectA = $wrap.find('.q-bar-rect[data-series="a"]');
      var rectB = $wrap.find('.q-bar-rect[data-series="b"]');
      if (typeof window.requestAnimationFrame !== 'function' || typeof window.performance === 'undefined') {
        for (var j = 0; j < toBars.length; j++) {
          rectA.eq(j).attr({ y: toBars[j].yA.toFixed(1), height: toBars[j].hA.toFixed(1) });
          rectB.eq(j).attr({ y: toBars[j].yB.toFixed(1), height: toBars[j].hB.toFixed(1) });
        }
        return;
      }
      var startTs = window.performance.now();
      var durationMs = 380;
      stateObj.rafId = window.requestAnimationFrame(function step(nowTs) {
        var t = Math.min(1, Math.max(0, (nowTs - startTs) / durationMs));
        var ease = 1 - Math.pow(1 - t, 3);
        for (var j = 0; j < toBars.length; j++) {
          var f = fromBars[j] || { hA: 0, hB: 0 };
          var to = toBars[j];
          var curHA = f.hA + (to.hA - f.hA) * ease;
          var curHB = f.hB + (to.hB - f.hB) * ease;
          rectA.eq(j).attr({ y: (baselineY - curHA).toFixed(1), height: Math.max(0, curHA).toFixed(1) });
          rectB.eq(j).attr({ y: (baselineY - curHB).toFixed(1), height: Math.max(0, curHB).toFixed(1) });
        }
        if (t < 1) {
          stateObj.rafId = window.requestAnimationFrame(step);
        } else {
          stateObj.rafId = 0;
        }
      });
    }

    var $existingWrap = $container.find('.q-chart-wrap');
    if ($existingWrap.length && $existingWrap.find('svg.q-chart-svg').length) {
      var prevState = $existingWrap.data('qBarState') || null;
      if (prevState && prevState.rafId && typeof window.cancelAnimationFrame === 'function') {
        window.cancelAnimationFrame(prevState.rafId);
      }

      $existingWrap.find('svg.q-chart-svg').attr('viewBox', '0 0 ' + W + ' ' + H);
      $existingWrap.find('.q-chart-grid-group').html(gridHtml);
      $existingWrap.find('.q-chart-xlabel-group').html(labelsHtml);
      $existingWrap.find('.q-chart-hit-group').html(hitHtml);

      var sameCount = prevState && prevState.targets && prevState.targets.length === targets.length;
      var nextState = {
        data: data,
        targets: targets,
        W: W,
        pad: pad,
        slotW: slotW,
        fmtValue: fmtValue,
        labelA: labelA,
        labelB: labelB,
        colorA: colorA,
        colorB: colorB,
        rafId: 0
      };
      $existingWrap.data('qBarState', nextState);

      if (sameCount) {
        animateBars($existingWrap, prevState.targets, targets, nextState);
      } else {
        $existingWrap.find('.q-chart-bars-group').html(buildBarsMarkup(targets, true));
        var zeros = targets.map(function () { return { hA: 0, hB: 0 }; });
        animateBars($existingWrap, zeros, targets, nextState);
      }
      return;
    }

    var svg =
      '<div class="q-chart-wrap">' +
      '<svg class="q-chart-svg" viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="' + escHtml(o.ariaLabel || tr('charts.grouped_bar_aria', 'Grouped bar chart')) + '">' +
      '<g class="q-chart-grid-group">' + gridHtml + '</g>' +
      '<g class="q-chart-bars-group">' + buildBarsMarkup(targets, false) + '</g>' +
      '<g class="q-chart-xlabel-group">' + labelsHtml + '</g>' +
      '<g class="q-chart-hit-group">' + hitHtml + '</g>' +
      '</svg>' +
      '<div class="q-chart-tooltip" hidden></div>' +
      '</div>';

    $container.html(svg);
    var $wrap = $container.find('.q-chart-wrap');
    var $tip = $wrap.find('.q-chart-tooltip');
    $wrap.data('qBarState', {
      data: data,
      targets: targets,
      W: W,
      pad: pad,
      slotW: slotW,
      fmtValue: fmtValue,
      labelA: labelA,
      labelB: labelB,
      colorA: colorA,
      colorB: colorB,
      rafId: 0
    });

    $wrap.on('mousemove.qBars touchstart.qBars', '.q-bar-hit', function () {
      var st = $wrap.data('qBarState');
      if (!st || !st.data) return;
      var bIdx = Number($(this).attr('data-bar-idx'));
      var bItem = st.data[bIdx];
      if (!bItem) return;
      $wrap.find('.q-bar-hover-bg').attr('fill-opacity', '0');
      $wrap.find('.q-bar-group[data-bar-idx="' + bIdx + '"] .q-bar-hover-bg').attr('fill-opacity', '0.08');

      var total = Number(bItem.a || 0) + Number(bItem.b || 0);
      var html =
        '<div class="q-chart-tooltip-time">' + escHtml(bItem.fullLabel || bItem.label) + '</div>' +
        (bItem.empty && total === 0
          ? '<div class="q-chart-tooltip-row"><span class="q-text-muted">' + escHtml(tr('charts.no_traffic_period', 'No traffic recorded in this period')) + '</span></div>'
          : (
            '<div class="q-chart-tooltip-row"><span><span class="q-legend-dot" style="background:' + st.colorA + ';"></span> ' + escHtml(st.labelA) + '</span><strong class="q-mono">' + escHtml(st.fmtValue(bItem.a || 0)) + '</strong></div>' +
            '<div class="q-chart-tooltip-row"><span><span class="q-legend-dot" style="background:' + st.colorB + ';"></span> ' + escHtml(st.labelB) + '</span><strong class="q-mono">' + escHtml(st.fmtValue(bItem.b || 0)) + '</strong></div>' +
            '<div class="q-chart-tooltip-row" style="border-top:1px solid var(--q-border-subtle);padding-top:4px;margin-top:4px;"><span>' + escHtml(tr('common.total', 'Total')) + '</span><strong class="q-mono">' + escHtml(st.fmtValue(total)) + '</strong></div>' +
            (bItem.meta ? '<div class="q-chart-tooltip-row"><span class="q-text-muted">' + escHtml(tr('charts.avg_rate', 'Avg Rate')) + '</span><span class="q-mono q-text-secondary">' + escHtml(bItem.meta) + '</span></div>' : '')
          ));
      $tip.html(html).removeAttr('hidden');

      var rect = $wrap[0].getBoundingClientRect();
      var pctX = (st.pad.left + bIdx * st.slotW + st.slotW / 2) / st.W;
      var tipW = $tip.outerWidth() || 176;
      var pxLeft = pctX * rect.width + 12;
      if (pxLeft + tipW > rect.width - 6) pxLeft = Math.max(6, pctX * rect.width - tipW - 12);
      $tip.css({ left: pxLeft.toFixed(0) + 'px' });
    });

    $wrap.on('mouseleave.qBars touchend.qBars touchcancel.qBars', function () {
      $wrap.find('.q-bar-hover-bg').attr('fill-opacity', '0');
      $tip.attr('hidden', true);
    });
  }

  /**
   * Semi-circular speedometer radial arc gauge with smooth in-place CSS arc & needle transitions.
   * @param {jQuery} $container
   * @param {Object} opts { label, liveMbps, peakMbps, maxMbps, peakAt, color }
   */
  function renderSpeedGauge($container, opts) {
    if (!$container || !$container.length) return;
    var o = opts || {};
    var live = Math.max(0, Number(o.liveMbps || 0));
    var peak = Math.max(live, Number(o.peakMbps || 0));
    var maxScale = Math.max(10, Number(o.maxMbps || 1000));
    if (peak > maxScale) maxScale = pickNiceCeiling(peak);
    var color = o.color || 'var(--q-primary)';
    var label = o.label || tr('charts.speed', 'Speed');
    var fmtSpeed = (Hive.format && Hive.format.mbps) ? Hive.format.mbps : function (v) { return Number(v || 0).toFixed(1) + ' Mbps'; };

    var cx = 110;
    var cy = 108;
    var r = 82;
    var startDeg = 150;
    var sweepDeg = 240;
    var arcLen = (2 * Math.PI * r) * (sweepDeg / 360);

    function polar(deg, radius) {
      var rad = (deg * Math.PI) / 180;
      return { x: cx + radius * Math.cos(rad), y: cy + radius * Math.sin(rad) };
    }

    function arcPath(degStart, degEnd, radius) {
      var p1 = polar(degStart, radius);
      var p2 = polar(degEnd, radius);
      var delta = degEnd - degStart;
      var largeArc = delta > 180 ? 1 : 0;
      return 'M ' + p1.x.toFixed(2) + ' ' + p1.y.toFixed(2) + ' A ' + radius + ' ' + radius + ' 0 ' + largeArc + ' 1 ' + p2.x.toFixed(2) + ' ' + p2.y.toFixed(2);
    }

    var liveFrac = live > 0 ? Math.min(1, Math.max(0.012, live / maxScale)) : 0;
    var peakFrac = peak > 0 ? Math.min(1, Math.max(0.012, peak / maxScale)) : 0;
    var liveOffset = arcLen * (1 - liveFrac);
    var peakOffset = arcLen * (1 - peakFrac);
    var peakRotateDeg = startDeg + sweepDeg * peakFrac;
    var peakCapPct = maxScale > 0 ? Math.min(100, (peak / maxScale) * 100).toFixed(0) : '0';

    var $existing = $container.find('.q-gauge-card-inner');
    if ($existing.length && $existing.find('svg.q-gauge-svg').length) {
      $existing.find('[data-q-gauge-peak-arc]')
        .attr('stroke-dashoffset', peakOffset.toFixed(2))
        .css('opacity', peak > 0 ? '0.30' : '0');
      $existing.find('[data-q-gauge-live-arc]')
        .attr('stroke-dashoffset', liveOffset.toFixed(2))
        .css('opacity', live > 0 ? '1' : '0');
      $existing.find('[data-q-gauge-peak-needle]')
        .css({
          transform: 'rotate(' + peakRotateDeg.toFixed(1) + 'deg)',
          opacity: peak > 0 ? '1' : '0'
        });
      $existing.find('[data-q-gauge-peak-val]').text(fmtSpeed(peak));
      $existing.find('[data-q-gauge-live-val]').text(tr('charts.live_val', { value: fmtSpeed(live) }, 'Live: {value}'));
      $existing.find('[data-q-gauge-max-val]').text(fmtSpeed(maxScale));
      $existing.find('[data-q-gauge-peak-at]').html(o.peakAt ? (escHtml(tr('charts.reached', 'Reached:')) + ' <strong class="q-mono">' + escHtml(o.peakAt) + '</strong>') : escHtml(tr('charts.waiting_sample', 'Waiting for traffic sample')));
      $existing.find('[data-q-gauge-pct]').text(tr('charts.pct_of_scale', { pct: peakCapPct }, '{pct}% of scale'));
      return;
    }

    var fullArc = arcPath(startDeg, startDeg + sweepDeg, r);
    var ticksHtml = '';
    for (var t = 0; t <= 4; t++) {
      var td = startDeg + (sweepDeg / 4) * t;
      var tp1 = polar(td, r - 14);
      var tp2 = polar(td, r - 9);
      ticksHtml += '<line x1="' + tp1.x.toFixed(1) + '" y1="' + tp1.y.toFixed(1) + '" x2="' + tp2.x.toFixed(1) + '" y2="' + tp2.y.toFixed(1) + '" stroke="var(--q-border-strong)" stroke-width="1.5" stroke-linecap="round"></line>';
    }

    var svg =
      '<div class="q-gauge-card-inner">' +
      '  <svg class="q-gauge-svg" viewBox="0 0 220 176" role="img" aria-label="' + escHtml(tr('charts.gauge_aria', { label: label }, '{label} gauge')) + '">' +
      '    <path d="' + fullArc + '" fill="none" stroke="var(--q-border)" stroke-width="12" stroke-linecap="round" opacity="0.55"></path>' +
      '    <path class="q-gauge-arc-peak" data-q-gauge-peak-arc d="' + fullArc + '" fill="none" stroke="' + color + '" stroke-width="12" stroke-linecap="round" stroke-dasharray="' + arcLen.toFixed(2) + '" stroke-dashoffset="' + peakOffset.toFixed(2) + '" style="opacity:' + (peak > 0 ? '0.30' : '0') + ';"></path>' +
      '    <path class="q-gauge-arc-live" data-q-gauge-live-arc d="' + fullArc + '" fill="none" stroke="' + color + '" stroke-width="12" stroke-linecap="round" stroke-dasharray="' + arcLen.toFixed(2) + '" stroke-dashoffset="' + liveOffset.toFixed(2) + '" style="opacity:' + (live > 0 ? '1' : '0') + ';"></path>' +
      '    ' + ticksHtml +
      '    <g class="q-gauge-peak-needle" data-q-gauge-peak-needle style="transform-origin:' + cx + 'px ' + cy + 'px;transform:rotate(' + peakRotateDeg.toFixed(1) + 'deg);opacity:' + (peak > 0 ? '1' : '0') + ';">' +
      '      <line x1="' + (cx + r - 11) + '" y1="' + cy + '" x2="' + (cx + r + 9) + '" y2="' + cy + '" stroke="var(--q-text)" stroke-width="2.2" stroke-linecap="round"></line>' +
      '      <circle cx="' + (cx + r) + '" cy="' + cy + '" r="4.2" fill="' + color + '" stroke="var(--q-surface)" stroke-width="2"></circle>' +
      '    </g>' +
      '    <text x="' + cx + '" y="96" text-anchor="middle" class="q-gauge-val-primary" data-q-gauge-peak-val fill="var(--q-text)">' + escHtml(fmtSpeed(peak)) + '</text>' +
      '    <text x="' + cx + '" y="115" text-anchor="middle" class="q-gauge-val-label" fill="var(--q-text-muted)">' + escHtml(tr('charts.peak_label', { label: label.toUpperCase() }, 'PEAK {label}')) + '</text>' +
      '    <text x="' + cx + '" y="136" text-anchor="middle" class="q-gauge-val-live" data-q-gauge-live-val fill="' + color + '">' + escHtml(tr('charts.live_val', { value: fmtSpeed(live) }, 'Live: {value}')) + '</text>' +
      '    <text x="18" y="168" text-anchor="start" class="q-chart-axis-text">0</text>' +
      '    <text x="202" y="168" text-anchor="end" class="q-chart-axis-text" data-q-gauge-max-val>' + escHtml(fmtSpeed(maxScale)) + '</text>' +
      '  </svg>' +
      '  <div class="q-gauge-meta">' +
      '    <span class="q-text-muted" data-q-gauge-peak-at>' + (o.peakAt ? (escHtml(tr('charts.reached', 'Reached:')) + ' <strong class="q-mono">' + escHtml(o.peakAt) + '</strong>') : escHtml(tr('charts.waiting_sample', 'Waiting for traffic sample'))) + '</span>' +
      '    <span class="ui mini label q-mono" data-q-gauge-pct>' + escHtml(tr('charts.pct_of_scale', { pct: peakCapPct }, '{pct}% of scale')) + '</span>' +
      '  </div>' +
      '</div>';

    $container.html(svg);
  }

  /**
   * Interactive Donut / Ring Chart with smooth in-place arc updates.
   * @param {jQuery} $container
   * @param {Array<{label:string, value:number, color:string, formatted?:string}>} segments
   * @param {Object} opts { centerValue, centerLabel, formatValue, emptyText }
   */
  function renderDonut($container, segments, opts) {
    if (!$container || !$container.length) return;
    var o = opts || {};
    var segs = (Array.isArray(segments) ? segments : []).filter(function (s) { return Number(s && s.value || 0) > 0; });
    var total = segs.reduce(function (sum, s) { return sum + Number(s.value || 0); }, 0);
    if (!segs.length || total <= 0) {
      $container.html('<div class="q-stat-empty">' + escHtml(o.emptyText || tr('charts.no_data', 'No data available yet.')) + '</div>');
      return;
    }

    var fmt = typeof o.formatValue === 'function' ? o.formatValue : formatCompactCount;
    var size = 168;
    var cx = size / 2;
    var cy = size / 2;
    var r = 62;
    var strokeW = 19;
    var circ = 2 * Math.PI * r;
    var centerValTxt = o.centerValue !== undefined ? o.centerValue : fmt(total);
    var centerLblTxt = o.centerLabel || tr('charts.total_upper', 'TOTAL');
    var keySig = segs.map(function (s) { return s.label; }).join('|');

    var $existing = $container.find('.q-donut-layout');
    if ($existing.length && $existing.attr('data-donut-sig') === keySig) {
      var curOff = 0;
      segs.forEach(function (s, idx) {
        var val = Number(s.value || 0);
        var frac = val / total;
        var dashLen = Math.max(1.5, frac * circ - (segs.length > 1 ? 2.5 : 0));
        var pct = (frac * 100).toFixed(1);
        $existing.find('.q-donut-seg[data-seg-idx="' + idx + '"]')
          .attr('stroke-dasharray', dashLen.toFixed(2) + ' ' + circ.toFixed(2))
          .attr('stroke-dashoffset', (-curOff).toFixed(2));
        curOff += frac * circ;
        $existing.find('.q-donut-legend-row[data-seg-idx="' + idx + '"] .q-donut-legend-val')
          .html('<strong>' + escHtml(s.formatted || fmt(val)) + '</strong> <span class="q-text-muted">(' + pct + '%)</span>');
      });
      $existing.find('.q-donut-center-val').text(centerValTxt);
      $existing.find('.q-donut-center-lbl').text(centerLblTxt);
      return;
    }

    var offset = 0;
    var arcsHtml = '';
    var legendHtml = '';
    segs.forEach(function (s, idx) {
      var val = Number(s.value || 0);
      var frac = val / total;
      var dashLen = Math.max(1.5, frac * circ - (segs.length > 1 ? 2.5 : 0));
      var pct = (frac * 100).toFixed(1);
      arcsHtml +=
        '<circle class="q-donut-seg" data-seg-idx="' + idx + '" cx="' + cx + '" cy="' + cy + '" r="' + r + '" fill="none" stroke="' + s.color + '" stroke-width="' + strokeW + '" stroke-dasharray="' + dashLen.toFixed(2) + ' ' + circ.toFixed(2) + '" stroke-dashoffset="' + (-offset).toFixed(2) + '" transform="rotate(-90 ' + cx + ' ' + cy + ')"></circle>';
      offset += frac * circ;

      legendHtml +=
        '<div class="q-donut-legend-row" data-seg-idx="' + idx + '">' +
        '  <span class="q-donut-legend-label"><span class="q-donut-dot" style="background:' + s.color + ';"></span><span>' + escHtml(s.label) + '</span></span>' +
        '  <span class="q-donut-legend-val q-mono"><strong>' + escHtml(s.formatted || fmt(val)) + '</strong> <span class="q-text-muted">(' + pct + '%)</span></span>' +
        '</div>';
    });

    var html =
      '<div class="q-donut-layout" data-donut-sig="' + escHtml(keySig) + '">' +
      '  <div class="q-donut-svg-box">' +
      '    <svg class="q-donut-svg" viewBox="0 0 ' + size + ' ' + size + '" role="img" aria-label="' + escHtml(o.ariaLabel || tr('charts.donut_aria', 'Distribution donut chart')) + '">' +
      '      <circle cx="' + cx + '" cy="' + cy + '" r="' + r + '" fill="none" stroke="var(--q-border)" stroke-width="' + strokeW + '" opacity="0.35"></circle>' +
      '      ' + arcsHtml +
      '      <text x="' + cx + '" y="' + (cy - 2) + '" text-anchor="middle" class="q-donut-center-val" fill="var(--q-text)">' + escHtml(centerValTxt) + '</text>' +
      '      <text x="' + cx + '" y="' + (cy + 16) + '" text-anchor="middle" class="q-donut-center-lbl" fill="var(--q-text-muted)">' + escHtml(centerLblTxt) + '</text>' +
      '    </svg>' +
      '  </div>' +
      '  <div class="q-donut-legend">' + legendHtml + '</div>' +
      '</div>';

    $container.html(html);
  }

  /**
   * Generic smooth dual-series Area + Line chart with cubic-ease-out in-place path morphing.
   * @param {jQuery} $container
   * @param {Array<{label:string, a:number, b:number}>} points
   * @param {Object} opts
   */
  function renderDualArea($container, points, opts) {
    if (!$container || !$container.length) return;
    var o = opts || {};
    var pts = Array.isArray(points) ? points : [];
    if (!pts.length) {
      var $oldW = $container.find('.q-chart-wrap');
      var oldSt = $oldW.length ? $oldW.data('qDualAreaState') : null;
      if (oldSt && oldSt.rafId && typeof window.cancelAnimationFrame === 'function') {
        window.cancelAnimationFrame(oldSt.rafId);
      }
      $container.html('<div class="q-stat-empty">' + escHtml(o.emptyText || tr('charts.no_trend_data', 'No trend data available yet.')) + '</div>');
      return;
    }

    var labelA = o.labelA || tr('charts.series_a', 'Series A');
    var labelB = o.labelB || tr('charts.series_b', 'Series B');
    var colorA = o.colorA || 'var(--q-lan)';
    var colorB = o.colorB || 'var(--q-danger-text)';
    var fmtVal = typeof o.formatValue === 'function' ? o.formatValue : formatCompactCount;

    var containerPxW = ($container[0] && $container[0].clientWidth) || 680;
    var isCompact = containerPxW < 460;
    var W = 680;
    var H = isCompact ? 240 : 220;
    var pad = { top: 14, right: 16, bottom: 28, left: 50 };
    var plotW = W - pad.left - pad.right;
    var plotH = H - pad.top - pad.bottom;
    var baselineY = pad.top + plotH;

    var peak = 0;
    for (var m = 0; m < pts.length; m++) {
      peak = Math.max(peak, Number(pts[m].a || 0), Number(pts[m].b || 0));
    }
    var yMax = pickNiceCountCeiling(peak);
    var n = pts.length;
    var stepX = n > 1 ? plotW / (n - 1) : plotW;
    var aPts = [];
    var bPts = [];

    for (var i = 0; i < n; i++) {
      var x = n > 1 ? (pad.left + i * stepX) : (pad.left + plotW);
      var av = Math.max(0, Math.min(yMax, Number(pts[i].a || 0)));
      var bv = Math.max(0, Math.min(yMax, Number(pts[i].b || 0)));
      aPts.push({ x: x, y: pad.top + plotH - (av / yMax) * plotH });
      bPts.push({ x: x, y: pad.top + plotH - (bv / yMax) * plotH });
    }

    var gridHtml = '';
    for (var g = 0; g <= 4; g++) {
      var gv = (yMax / 4) * g;
      var gy = baselineY - (g / 4) * plotH;
      gridHtml +=
        '<line class="q-chart-grid-line" x1="' + pad.left + '" y1="' + gy.toFixed(1) + '" x2="' + (W - pad.right) + '" y2="' + gy.toFixed(1) + '"></line>' +
        '<text class="q-chart-axis-text" x="' + (pad.left - 8) + '" y="' + (gy + 3.5).toFixed(1) + '" text-anchor="end">' + escHtml(fmtVal(gv)) + '</text>';
    }

    var xLabelsHtml = buildXLabelsMarkup(pts, pad, W, H, stepX, containerPxW);

    function applyDualGeom($w, curA, curB) {
      $w.find('[data-da-area="a"]').attr('d', buildSmoothArea(curA, baselineY));
      $w.find('[data-da-area="b"]').attr('d', buildSmoothArea(curB, baselineY));
      $w.find('[data-da-line="a"]').attr('d', buildSmoothPath(curA, baselineY));
      $w.find('[data-da-line="b"]').attr('d', buildSmoothPath(curB, baselineY));
    }

    var $existingWrap = $container.find('.q-chart-wrap');
    if ($existingWrap.length && $existingWrap.find('[data-da-line="a"]').length) {
      var prevState = $existingWrap.data('qDualAreaState') || null;
      if (prevState && prevState.rafId && typeof window.cancelAnimationFrame === 'function') {
        window.cancelAnimationFrame(prevState.rafId);
      }
      $existingWrap.find('svg.q-chart-svg').attr('viewBox', '0 0 ' + W + ' ' + H);
      $existingWrap.find('.q-chart-hover-line').attr({ y1: pad.top, y2: baselineY });
      $existingWrap.find('.q-chart-hit').attr({ x: pad.left, y: pad.top, width: plotW, height: plotH });
      $existingWrap.find('.q-chart-grid-group').html(gridHtml);
      $existingWrap.find('.q-chart-xlabel-group').html(xLabelsHtml);

      var nextState = {
        pts: pts,
        aPts: aPts,
        bPts: bPts,
        stepX: stepX,
        W: W,
        pad: pad,
        plotW: plotW,
        labelA: labelA,
        labelB: labelB,
        colorA: colorA,
        colorB: colorB,
        fmtVal: fmtVal,
        showRatio: Boolean(o.showRatio),
        rafId: 0
      };
      $existingWrap.data('qDualAreaState', nextState);

      var reducedDual = Hive.ui && typeof Hive.ui.prefersReducedMotion === 'function' && Hive.ui.prefersReducedMotion();
      var canMorph =
        !reducedDual &&
        prevState &&
        prevState.aPts &&
        prevState.aPts.length === aPts.length &&
        typeof window.requestAnimationFrame === 'function' &&
        typeof window.performance !== 'undefined';

      if (!canMorph) {
        applyDualGeom($existingWrap, aPts, bPts);
        return;
      }

      var fromA = prevState.aPts;
      var fromB = prevState.bPts;
      var startTs = window.performance.now();
      var durationMs = 420;
      nextState.rafId = window.requestAnimationFrame(function step(nowTs) {
        var t = Math.min(1, Math.max(0, (nowTs - startTs) / durationMs));
        var ease = 1 - Math.pow(1 - t, 3);
        var curA = [];
        var curB = [];
        for (var k = 0; k < aPts.length; k++) {
          curA.push({ x: aPts[k].x, y: fromA[k].y + (aPts[k].y - fromA[k].y) * ease });
          curB.push({ x: bPts[k].x, y: fromB[k].y + (bPts[k].y - fromB[k].y) * ease });
        }
        applyDualGeom($existingWrap, curA, curB);
        if (t < 1) nextState.rafId = window.requestAnimationFrame(step);
        else nextState.rafId = 0;
      });
      return;
    }

    var gradIdA = 'q-da-grad-a-' + Math.random().toString(36).slice(2, 7);
    var gradIdB = 'q-da-grad-b-' + Math.random().toString(36).slice(2, 7);

    var svg =
      '<div class="q-chart-wrap">' +
      '<svg class="q-chart-svg" viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="' + escHtml(o.ariaLabel || tr('charts.dual_area_aria', 'Dual area chart')) + '">' +
      '<defs>' +
      '  <linearGradient id="' + gradIdA + '" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="' + colorA + '" stop-opacity="0.28"></stop><stop offset="100%" stop-color="' + colorA + '" stop-opacity="0.01"></stop></linearGradient>' +
      '  <linearGradient id="' + gradIdB + '" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="' + colorB + '" stop-opacity="0.30"></stop><stop offset="100%" stop-color="' + colorB + '" stop-opacity="0.02"></stop></linearGradient>' +
      '</defs>' +
      '<g class="q-chart-grid-group">' + gridHtml + '</g>' +
      '<g class="q-chart-xlabel-group">' + xLabelsHtml + '</g>' +
      '<path data-da-area="a" d="' + buildSmoothArea(aPts, baselineY) + '" fill="url(#' + gradIdA + ')"></path>' +
      '<path data-da-area="b" d="' + buildSmoothArea(bPts, baselineY) + '" fill="url(#' + gradIdB + ')"></path>' +
      '<path data-da-line="a" class="q-chart-line" style="stroke:' + colorA + ';" d="' + buildSmoothPath(aPts, baselineY) + '"></path>' +
      '<path data-da-line="b" class="q-chart-line" style="stroke:' + colorB + ';" d="' + buildSmoothPath(bPts, baselineY) + '"></path>' +
      '<line class="q-chart-hover-line" x1="0" y1="' + pad.top + '" x2="0" y2="' + baselineY + '" style="display:none;"></line>' +
      '<circle class="q-chart-dot" data-dot="a" r="4" fill="' + colorA + '" style="display:none;"></circle>' +
      '<circle class="q-chart-dot" data-dot="b" r="4" fill="' + colorB + '" style="display:none;"></circle>' +
      '<rect class="q-chart-hit" x="' + pad.left + '" y="' + pad.top + '" width="' + plotW + '" height="' + plotH + '" fill="transparent"></rect>' +
      '</svg>' +
      '<div class="q-chart-tooltip" hidden></div>' +
      '</div>';

    $container.html(svg);
    var $wrap = $container.find('.q-chart-wrap');
    var $hit = $wrap.find('.q-chart-hit');
    var $hoverLine = $wrap.find('.q-chart-hover-line');
    var $dotA = $wrap.find('[data-dot="a"]');
    var $dotB = $wrap.find('[data-dot="b"]');
    var $tip = $wrap.find('.q-chart-tooltip');

    $wrap.data('qDualAreaState', {
      pts: pts,
      aPts: aPts,
      bPts: bPts,
      stepX: stepX,
      W: W,
      pad: pad,
      plotW: plotW,
      labelA: labelA,
      labelB: labelB,
      colorA: colorA,
      colorB: colorB,
      fmtVal: fmtVal,
      showRatio: Boolean(o.showRatio),
      rafId: 0
    });

    function showDualTooltipAt(clientX) {
      var st = $wrap.data('qDualAreaState');
      if (!st || !st.pts || !st.pts.length) return;
      var rect = $wrap[0].getBoundingClientRect();
      var relX = ((clientX - rect.left) / rect.width) * st.W;
      var clampedX = Math.max(st.pad.left, Math.min(st.pad.left + st.plotW, relX));
      var len = st.pts.length;
      var idx = len > 1 ? Math.round((clampedX - st.pad.left) / st.stepX) : 0;
      idx = Math.max(0, Math.min(len - 1, idx));
      var p = st.pts[idx];
      var pa = st.aPts[idx];
      var pb = st.bPts[idx];
      $hoverLine.attr({ x1: pa.x.toFixed(1), x2: pa.x.toFixed(1) }).show();
      $dotA.attr({ cx: pa.x.toFixed(1), cy: pa.y.toFixed(1) }).show();
      $dotB.attr({ cx: pb.x.toFixed(1), cy: pb.y.toFixed(1) }).show();
      var pct = Number(p.a || 0) > 0 ? ((Number(p.b || 0) / Number(p.a || 0)) * 100).toFixed(1) + '%' : '0%';
      $tip.html(
        '<div class="q-chart-tooltip-time">' + escHtml(p.label) + '</div>' +
        '<div class="q-chart-tooltip-row"><span><span class="q-legend-dot" style="background:' + st.colorA + ';"></span> ' + escHtml(st.labelA) + '</span><strong class="q-mono">' + escHtml(st.fmtVal(p.a || 0)) + '</strong></div>' +
        '<div class="q-chart-tooltip-row"><span><span class="q-legend-dot" style="background:' + st.colorB + ';"></span> ' + escHtml(st.labelB) + '</span><strong class="q-mono">' + escHtml(st.fmtVal(p.b || 0)) + '</strong></div>' +
        (st.showRatio ? '<div class="q-chart-tooltip-row"><span class="q-text-muted">' + escHtml(tr('charts.block_ratio', 'Block Ratio')) + '</span><span class="q-mono">' + pct + '</span></div>' : '')
      ).removeAttr('hidden');
      var tipW = $tip.outerWidth() || 170;
      var pxLeft = (pa.x / st.W) * rect.width + 12;
      if (pxLeft + tipW > rect.width - 8) pxLeft = Math.max(8, (pa.x / st.W) * rect.width - tipW - 12);
      $tip.css({ left: pxLeft.toFixed(0) + 'px' });
    }

    $hit.on('mousemove.qDualArea', function (ev) {
      showDualTooltipAt(ev.clientX);
    });

    $hit.on('touchstart.qDualArea touchmove.qDualArea', function (ev) {
      var orig = ev.originalEvent || ev;
      if (orig.touches && orig.touches.length) {
        showDualTooltipAt(orig.touches[0].clientX);
      }
    });

    $hit.on('mouseleave.qDualArea touchend.qDualArea touchcancel.qDualArea', function () {
      $hoverLine.hide();
      $dotA.hide();
      $dotB.hide();
      $tip.attr('hidden', true);
    });
  }

  /**
   * Ranked Horizontal Progress Comparison Bar Chart with smooth in-place width updates.
   * @param {jQuery} $container
   * @param {Array<{label:string, sub?:string, value:number, formatted:string, color?:string}>} items
   * @param {Object} opts { emptyText, defaultColor }
   */
  function renderHorizontalBars($container, items, opts) {
    if (!$container || !$container.length) return;
    var o = opts || {};
    var rows = Array.isArray(items) ? items : [];
    if (!rows.length) {
      $container.html('<div class="q-stat-empty">' + escHtml(o.emptyText || tr('charts.no_records', 'No records collected yet.')) + '</div>');
      return;
    }
    var maxVal = 0;
    for (var i = 0; i < rows.length; i++) {
      var v = Math.max(0, Number(rows[i].value || 0));
      if (v > maxVal) maxVal = v;
    }
    if (maxVal <= 0) maxVal = 1;
    var defColor = o.defaultColor || 'var(--q-primary)';
    var sig = rows.map(function (r) { return r.label; }).join('|');

    var $existing = $container.find('.q-hbar-list');
    if ($existing.length && $existing.attr('data-hbar-sig') === sig) {
      rows.forEach(function (item, idx) {
        var pct = Math.max(2, Math.min(100, (Number(item.value || 0) / maxVal) * 100));
        var $row = $existing.find('.q-hbar-row[data-hbar-idx="' + idx + '"]');
        $row.find('.q-hbar-val').text(item.formatted || String(item.value || 0));
        if (item.sub) $row.find('.q-hbar-sub').text(item.sub);
        $row.find('.q-hbar-fill').css('width', pct.toFixed(1) + '%');
      });
      return;
    }

    var html = '<div class="q-hbar-list" data-hbar-sig="' + escHtml(sig) + '">';
    rows.forEach(function (item, idx) {
      var pct = Math.max(2, Math.min(100, (Number(item.value || 0) / maxVal) * 100));
      var col = item.color || defColor;
      html +=
        '<div class="q-hbar-row" data-hbar-idx="' + idx + '">' +
        '  <div class="q-hbar-head">' +
        '    <span class="q-hbar-name"><span class="q-hbar-rank q-mono">' + (idx + 1) + '</span><span class="q-hbar-label">' + escHtml(item.label) + '</span>' + (item.sub ? '<span class="q-hbar-sub q-mono">' + escHtml(item.sub) + '</span>' : '') + '</span>' +
        '    <strong class="q-hbar-val q-mono">' + escHtml(item.formatted || String(item.value || 0)) + '</strong>' +
        '  </div>' +
        '  <div class="q-hbar-track"><div class="q-hbar-fill" style="width:' + pct.toFixed(1) + '%;background:' + col + ';"></div></div>' +
        '</div>';
    });
    html += '</div>';
    $container.html(html);
  }

  function destroy($scope) {
    var $root = ($scope && $scope.length) ? $scope : $(document);
    $root.find('.q-chart-wrap').each(function () {
      var st = $(this).data('qChartState');
      if (st && st.rafId) {
        window.cancelAnimationFrame(st.rafId);
        st.rafId = 0;
      }
      var dst = $(this).data('qDualAreaState');
      if (dst && dst.rafId) {
        window.cancelAnimationFrame(dst.rafId);
        dst.rafId = 0;
      }
      var bst = $(this).data('qBarState');
      if (bst && bst.rafId) {
        window.cancelAnimationFrame(bst.rafId);
        bst.rafId = 0;
      }
    });
  }

  Hive.charts = {
    renderThroughput: renderThroughput,
    renderGroupedBars: renderGroupedBars,
    renderSpeedGauge: renderSpeedGauge,
    renderDonut: renderDonut,
    renderDualArea: renderDualArea,
    renderHorizontalBars: renderHorizontalBars,
    destroy: destroy
  };
})(window, window.jQuery);

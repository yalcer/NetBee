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
          '<div class="q-chart-tooltip-row"><span><span class="q-legend-dot is-rx"></span> Download (RX)</span><strong class="q-mono">' + Hive.format.mbps(pt.rx) + '</strong></div>' +
          '<div class="q-chart-tooltip-row"><span><span class="q-legend-dot is-tx"></span> Upload (TX)</span><strong class="q-mono">' + Hive.format.mbps(pt.tx) + '</strong></div>'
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
    var H = isCompact ? 256 : 216;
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

      var canMorph =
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

    var svg =
      '<div class="q-chart-wrap">' +
      '<svg class="q-chart-svg" viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="Network RX and TX throughput chart">' +
      '<defs>' +
      '  <linearGradient id="q-chart-grad-rx" x1="0" y1="0" x2="0" y2="1">' +
      '    <stop offset="0%" stop-color="var(--q-primary)" stop-opacity="0.28"></stop>' +
      '    <stop offset="100%" stop-color="var(--q-primary)" stop-opacity="0.01"></stop>' +
      '  </linearGradient>' +
      '  <linearGradient id="q-chart-grad-tx" x1="0" y1="0" x2="0" y2="1">' +
      '    <stop offset="0%" stop-color="var(--q-lan)" stop-opacity="0.22"></stop>' +
      '    <stop offset="100%" stop-color="var(--q-lan)" stop-opacity="0.01"></stop>' +
      '  </linearGradient>' +
      '</defs>' +
      '<g class="q-chart-grid-group">' + gridHtml + '</g>' +
      '<g class="q-chart-xlabel-group">' + xLabelsHtml + '</g>' +
      '<path class="q-chart-area-tx" d="' + buildSmoothArea(txPts, baselineY) + '"></path>' +
      '<path class="q-chart-area-rx" d="' + buildSmoothArea(rxPts, baselineY) + '"></path>' +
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

  Hive.charts = {
    renderThroughput: renderThroughput
  };
})(window, window.jQuery);

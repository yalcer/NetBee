/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2026 Y.A.C. (yalcer)
   Project: NetBee OS (https://github.com/yalcer/NetBee)

   Hive — Offline ISO/IEC 18004 QR Code Generator (Byte Mode, Versions 1–20)
   Zero external dependencies / 100% offline-ready SVG QR encoder for
   WireGuard mobile device pairing and appliance configuration export.
   ========================================================================== */
(function (window) {
  'use strict';

  var Hive = (window.Hive = window.Hive || {});

  // ISO/IEC 18004 Table 9: EC codewords per block & number of blocks (Versions 1..20)
  var EC_LEVELS = {
    L: {
      formatBits: 1,
      ecPerBlock: [0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28],
      numBlocks:  [0, 1,  1,  1,  1,  1,  2,  2,  2,  2,  4,  4,  4,  4,  4,  6,  6,  6,  6,  7,  8]
    },
    M: {
      formatBits: 0,
      ecPerBlock: [0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26],
      numBlocks:  [0,  1,  1,  1,  2,  2,  4,  4,  4,  5,  5,  5,  8,  9,  9, 10, 10, 11, 13, 14, 16]
    }
  };

  var MAX_VERSION = 20;

  function toUtf8Bytes(str) {
    var s = String(str === undefined || str === null ? '' : str);
    if (typeof window.TextEncoder === 'function') {
      return Array.prototype.slice.call(new window.TextEncoder().encode(s));
    }
    var bytes = [];
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c < 0x80) {
        bytes.push(c);
      } else if (c < 0x800) {
        bytes.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
      } else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
        var next = s.charCodeAt(++i);
        var cp = 0x10000 + (((c & 0x3ff) << 10) | (next & 0x3ff));
        bytes.push(
          0xf0 | (cp >> 18),
          0x80 | ((cp >> 12) & 0x3f),
          0x80 | ((cp >> 6) & 0x3f),
          0x80 | (cp & 0x3f)
        );
      } else {
        bytes.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
      }
    }
    return bytes;
  }

  function getAlignmentPositions(ver) {
    if (ver === 1) return [];
    var size = ver * 4 + 17;
    var numAlign = Math.floor(ver / 7) + 2;
    var step = ver === 32 ? 26 : Math.ceil((size - 13) / (numAlign - 1) / 2) * 2;
    var result = [6];
    for (var pos = size - 7; result.length < numAlign; pos -= step) {
      result.splice(1, 0, pos);
    }
    return result;
  }

  function getNumRawDataModules(ver) {
    var result = (16 * ver + 128) * ver + 64;
    if (ver >= 2) {
      var numAlign = Math.floor(ver / 7) + 2;
      result -= (25 * numAlign - 10) * numAlign - 55;
      if (ver >= 7) {
        result -= 36;
      }
    }
    return result;
  }

  function getNumDataCodewords(ver, ecl) {
    return Math.floor(getNumRawDataModules(ver) / 8) - ecl.ecPerBlock[ver] * ecl.numBlocks[ver];
  }

  // GF(256) multiplication modulo x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
  function rsMultiply(x, y) {
    var z = 0;
    for (var i = 7; i >= 0; i--) {
      z = (z << 1) ^ ((z >>> 7) * 0x11d);
      z ^= ((y >>> i) & 1) * x;
    }
    return z;
  }

  function rsComputeDivisor(degree) {
    var result = new Array(degree);
    for (var i = 0; i < degree; i++) result[i] = 0;
    result[degree - 1] = 1;

    var root = 1;
    for (var k = 0; k < degree; k++) {
      for (var j = 0; j < degree; j++) {
        result[j] = rsMultiply(result[j], root);
        if (j + 1 < degree) {
          result[j] ^= result[j + 1];
        }
      }
      root = rsMultiply(root, 0x02);
    }
    return result;
  }

  function rsComputeRemainder(data, divisor) {
    var result = new Array(divisor.length);
    for (var i = 0; i < divisor.length; i++) result[i] = 0;

    for (var d = 0; d < data.length; d++) {
      var factor = data[d] ^ result.shift();
      result.push(0);
      for (var j = 0; j < divisor.length; j++) {
        result[j] ^= rsMultiply(divisor[j], factor);
      }
    }
    return result;
  }

  function appendBits(val, len, buf) {
    for (var i = len - 1; i >= 0; i--) {
      buf.push((val >>> i) & 1);
    }
  }

  function buildDataCodewords(bytes, ver, ecl) {
    var dataCap = getNumDataCodewords(ver, ecl);
    var bits = [];

    // Byte mode indicator (0100) + character count (8 bits for v1..9, 16 bits for v10..20)
    appendBits(0x4, 4, bits);
    appendBits(bytes.length, ver <= 9 ? 8 : 16, bits);
    for (var i = 0; i < bytes.length; i++) {
      appendBits(bytes[i], 8, bits);
    }

    var capBits = dataCap * 8;
    var terminatorLen = Math.min(4, capBits - bits.length);
    appendBits(0, terminatorLen, bits);
    appendBits(0, (8 - (bits.length % 8)) % 8, bits);

    var pad = 0xec;
    while (bits.length < capBits) {
      appendBits(pad, 8, bits);
      pad ^= 0xec ^ 0x11;
    }

    var codewords = new Array(dataCap);
    for (var b = 0; b < dataCap; b++) {
      var cw = 0;
      for (var k = 0; k < 8; k++) {
        cw = (cw << 1) | bits[b * 8 + k];
      }
      codewords[b] = cw;
    }
    return codewords;
  }

  function addEccAndInterleave(data, ver, ecl) {
    var numBlocks = ecl.numBlocks[ver];
    var blockEccLen = ecl.ecPerBlock[ver];
    var rawCodewords = Math.floor(getNumRawDataModules(ver) / 8);
    var numShortBlocks = numBlocks - (rawCodewords % numBlocks);
    var shortBlockLen = Math.floor(rawCodewords / numBlocks);

    var blocks = [];
    var rsDiv = rsComputeDivisor(blockEccLen);
    var offset = 0;
    for (var i = 0; i < numBlocks; i++) {
      var dataLen = shortBlockLen - blockEccLen + (i < numShortBlocks ? 0 : 1);
      var dat = data.slice(offset, offset + dataLen);
      offset += dataLen;
      var ecc = rsComputeRemainder(dat, rsDiv);
      if (i < numShortBlocks) {
        dat.push(0); // sentinel for equal-length interleaving pass
      }
      blocks.push(dat.concat(ecc));
    }

    var result = [];
    for (var col = 0; col < blocks[0].length; col++) {
      for (var row = 0; row < blocks.length; row++) {
        if (col !== shortBlockLen - blockEccLen || row >= numShortBlocks) {
          result.push(blocks[row][col]);
        }
      }
    }
    return result;
  }

  function createMatrix(size) {
    var m = new Array(size);
    for (var y = 0; y < size; y++) {
      var row = new Array(size);
      for (var x = 0; x < size; x++) row[x] = false;
      m[y] = row;
    }
    return m;
  }

  function setFunctionModule(modules, isFunc, x, y, isDark) {
    modules[y][x] = isDark;
    isFunc[y][x] = true;
  }

  function drawFinderPattern(modules, isFunc, size, cx, cy) {
    for (var dy = -4; dy <= 4; dy++) {
      for (var dx = -4; dx <= 4; dx++) {
        var xx = cx + dx;
        var yy = cy + dy;
        if (xx >= 0 && xx < size && yy >= 0 && yy < size) {
          var dist = Math.max(Math.abs(dx), Math.abs(dy));
          setFunctionModule(modules, isFunc, xx, yy, dist !== 2 && dist !== 4);
        }
      }
    }
  }

  function drawAlignmentPattern(modules, isFunc, cx, cy) {
    for (var dy = -2; dy <= 2; dy++) {
      for (var dx = -2; dx <= 2; dx++) {
        var dist = Math.max(Math.abs(dx), Math.abs(dy));
        setFunctionModule(modules, isFunc, cx + dx, cy + dy, dist !== 1);
      }
    }
  }

  function drawFormatBits(modules, isFunc, size, ecl, mask) {
    var data = (ecl.formatBits << 3) | mask;
    var rem = data;
    for (var i = 0; i < 10; i++) {
      rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    }
    var bits = ((data << 10) | rem) ^ 0x5412;

    for (var a = 0; a <= 5; a++) setFunctionModule(modules, isFunc, 8, a, ((bits >>> a) & 1) !== 0);
    setFunctionModule(modules, isFunc, 8, 7, ((bits >>> 6) & 1) !== 0);
    setFunctionModule(modules, isFunc, 8, 8, ((bits >>> 7) & 1) !== 0);
    setFunctionModule(modules, isFunc, 7, 8, ((bits >>> 8) & 1) !== 0);
    for (var b = 9; b < 15; b++) setFunctionModule(modules, isFunc, 14 - b, 8, ((bits >>> b) & 1) !== 0);

    for (var c = 0; c < 8; c++) setFunctionModule(modules, isFunc, size - 1 - c, 8, ((bits >>> c) & 1) !== 0);
    for (var d = 8; d < 15; d++) setFunctionModule(modules, isFunc, 8, size - 15 + d, ((bits >>> d) & 1) !== 0);
    setFunctionModule(modules, isFunc, 8, size - 8, true); // Dark module
  }

  function drawVersionBits(modules, isFunc, size, ver) {
    if (ver < 7) return;
    var rem = ver;
    for (var i = 0; i < 12; i++) {
      rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
    }
    var bits = (ver << 12) | rem;
    for (var k = 0; k < 18; k++) {
      var dark = ((bits >>> k) & 1) !== 0;
      var a = size - 11 + (k % 3);
      var b = Math.floor(k / 3);
      setFunctionModule(modules, isFunc, a, b, dark);
      setFunctionModule(modules, isFunc, b, a, dark);
    }
  }

  function drawFunctionPatterns(modules, isFunc, size, ver, ecl) {
    // Timing patterns
    for (var i = 0; i < size; i++) {
      setFunctionModule(modules, isFunc, 6, i, i % 2 === 0);
      setFunctionModule(modules, isFunc, i, 6, i % 2 === 0);
    }
    // 3 Finder patterns
    drawFinderPattern(modules, isFunc, size, 3, 3);
    drawFinderPattern(modules, isFunc, size, size - 4, 3);
    drawFinderPattern(modules, isFunc, size, 3, size - 4);

    // Alignment patterns
    var alignPos = getAlignmentPositions(ver);
    var n = alignPos.length;
    for (var iy = 0; iy < n; iy++) {
      for (var ix = 0; ix < n; ix++) {
        if ((ix === 0 && iy === 0) || (ix === 0 && iy === n - 1) || (ix === n - 1 && iy === 0)) {
          continue;
        }
        drawAlignmentPattern(modules, isFunc, alignPos[ix], alignPos[iy]);
      }
    }

    // Reserve format & version slots
    drawFormatBits(modules, isFunc, size, ecl, 0);
    drawVersionBits(modules, isFunc, size, ver);
  }

  function drawCodewords(modules, isFunc, size, data) {
    var bitIdx = 0;
    for (var right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (var vert = 0; vert < size; vert++) {
        for (var j = 0; j < 2; j++) {
          var x = right - j;
          var upward = ((right + 1) & 2) === 0;
          var y = upward ? size - 1 - vert : vert;
          if (!isFunc[y][x] && bitIdx < data.length * 8) {
            modules[y][x] = ((data[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1) !== 0;
            bitIdx++;
          }
        }
      }
    }
  }

  function applyMask(modules, isFunc, size, mask) {
    for (var y = 0; y < size; y++) {
      for (var x = 0; x < size; x++) {
        if (isFunc[y][x]) continue;
        var invert = false;
        switch (mask) {
          case 0: invert = (x + y) % 2 === 0; break;
          case 1: invert = y % 2 === 0; break;
          case 2: invert = x % 3 === 0; break;
          case 3: invert = (x + y) % 3 === 0; break;
          case 4: invert = (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0; break;
          case 5: invert = ((x * y) % 2) + ((x * y) % 3) === 0; break;
          case 6: invert = (((x * y) % 2) + ((x * y) % 3)) % 2 === 0; break;
          case 7: invert = (((x + y) % 2) + ((x * y) % 3)) % 2 === 0; break;
        }
        if (invert) modules[y][x] = !modules[y][x];
      }
    }
  }

  function finderPenaltyCountPatterns(runHistory) {
    var n = runHistory[1];
    var core = n > 0 && runHistory[2] === n && runHistory[3] === n * 3 && runHistory[4] === n && runHistory[5] === n;
    return (core && runHistory[0] >= n * 4 && runHistory[6] >= n ? 1 : 0) +
           (core && runHistory[6] >= n * 4 && runHistory[0] >= n ? 1 : 0);
  }

  function finderPenaltyTerminateAndCount(currentRunColor, currentRunLength, runHistory, size) {
    if (currentRunColor) {
      finderPenaltyAddHistory(currentRunLength, runHistory, size);
      currentRunLength = 0;
    }
    currentRunLength += size;
    finderPenaltyAddHistory(currentRunLength, runHistory, size);
    return finderPenaltyCountPatterns(runHistory);
  }

  function finderPenaltyAddHistory(currentRunLength, runHistory, size) {
    if (runHistory[0] === 0) currentRunLength += size;
    runHistory.pop();
    runHistory.unshift(currentRunLength);
  }

  function getPenaltyScore(modules, size) {
    var result = 0;
    var y, x, runColor, runX, runY, runHistory;

    // Rule 1 & Rule 3 horizontally
    for (y = 0; y < size; y++) {
      runColor = false;
      runX = 0;
      runHistory = [0, 0, 0, 0, 0, 0, 0];
      for (x = 0; x < size; x++) {
        if (modules[y][x] === runColor) {
          runX++;
          if (runX === 5) result += 3;
          else if (runX > 5) result += 1;
        } else {
          finderPenaltyAddHistory(runX, runHistory, size);
          if (!runColor) result += finderPenaltyCountPatterns(runHistory) * 40;
          runColor = modules[y][x];
          runX = 1;
        }
      }
      result += finderPenaltyTerminateAndCount(runColor, runX, runHistory, size) * 40;
    }

    // Rule 1 & Rule 3 vertically
    for (x = 0; x < size; x++) {
      runColor = false;
      runY = 0;
      runHistory = [0, 0, 0, 0, 0, 0, 0];
      for (y = 0; y < size; y++) {
        if (modules[y][x] === runColor) {
          runY++;
          if (runY === 5) result += 3;
          else if (runY > 5) result += 1;
        } else {
          finderPenaltyAddHistory(runY, runHistory, size);
          if (!runColor) result += finderPenaltyCountPatterns(runHistory) * 40;
          runColor = modules[y][x];
          runY = 1;
        }
      }
      result += finderPenaltyTerminateAndCount(runColor, runY, runHistory, size) * 40;
    }

    // Rule 2: 2x2 same-color blocks
    for (y = 0; y < size - 1; y++) {
      for (x = 0; x < size - 1; x++) {
        var c = modules[y][x];
        if (c === modules[y][x + 1] && c === modules[y + 1][x] && c === modules[y + 1][x + 1]) {
          result += 3;
        }
      }
    }

    // Rule 4: dark/light balance
    var dark = 0;
    for (y = 0; y < size; y++) {
      for (x = 0; x < size; x++) {
        if (modules[y][x]) dark++;
      }
    }
    var total = size * size;
    var k = Math.ceil(Math.abs(dark * 20 - total * 10) / total) - 1;
    result += Math.max(0, k) * 10;
    return result;
  }

  /**
   * Encode text into a QR matrix object: { version, size, ecLevel, mask, modules }.
   */
  function encode(text, options) {
    var opts = options || {};
    var levelKey = opts.ecLevel === 'L' ? 'L' : 'M';
    var ecl = EC_LEVELS[levelKey];
    var bytes = toUtf8Bytes(text);

    var version = -1;
    for (var v = 1; v <= MAX_VERSION; v++) {
      var capBits = getNumDataCodewords(v, ecl) * 8;
      var headerBits = 4 + (v <= 9 ? 8 : 16);
      if (headerBits + bytes.length * 8 <= capBits) {
        version = v;
        break;
      }
    }
    // Fall back from M to L automatically if payload exceeds Version 20 M (666 bytes)
    if (version === -1 && levelKey !== 'L') {
      levelKey = 'L';
      ecl = EC_LEVELS.L;
      for (var vL = 1; vL <= MAX_VERSION; vL++) {
        var capBitsL = getNumDataCodewords(vL, ecl) * 8;
        var headerBitsL = 4 + (vL <= 9 ? 8 : 16);
        if (headerBitsL + bytes.length * 8 <= capBitsL) {
          version = vL;
          break;
        }
      }
    }
    if (version === -1) {
      throw new Error('QR payload too large (max 858 bytes)');
    }

    var size = version * 4 + 17;
    var modules = createMatrix(size);
    var isFunc = createMatrix(size);

    drawFunctionPatterns(modules, isFunc, size, version, ecl);
    var dataCodewords = buildDataCodewords(bytes, version, ecl);
    var allCodewords = addEccAndInterleave(dataCodewords, version, ecl);
    drawCodewords(modules, isFunc, size, allCodewords);

    var bestMask = 0;
    var bestPenalty = Infinity;
    for (var m = 0; m < 8; m++) {
      applyMask(modules, isFunc, size, m);
      drawFormatBits(modules, isFunc, size, ecl, m);
      var penalty = getPenaltyScore(modules, size);
      if (penalty < bestPenalty) {
        bestPenalty = penalty;
        bestMask = m;
      }
      applyMask(modules, isFunc, size, m); // undo
    }

    applyMask(modules, isFunc, size, bestMask);
    drawFormatBits(modules, isFunc, size, ecl, bestMask);

    return {
      version: version,
      size: size,
      ecLevel: levelKey,
      mask: bestMask,
      modules: modules
    };
  }

  /**
   * Render text as a crisp, high-contrast vector SVG QR Code (always dark-on-white
   * with a 4-module quiet zone so phone cameras scan reliably in any UI theme).
   */
  function toSvg(text, options) {
    var opts = options || {};
    var rawBorder = opts.border !== undefined ? opts.border : opts.quietZone;
    var border = rawBorder !== undefined ? Math.max(2, Number(rawBorder) || 4) : 4;
    var qr = encode(text, opts);
    var viewSize = qr.size + border * 2;
    var parts = [];
    for (var y = 0; y < qr.size; y++) {
      var row = qr.modules[y];
      var x = 0;
      while (x < qr.size) {
        if (!row[x]) {
          x++;
          continue;
        }
        var run = 1;
        while (x + run < qr.size && row[x + run]) {
          run++;
        }
        parts.push('M' + (x + border) + ',' + (y + border) + 'h' + run + 'v1h-' + run + 'z');
        x += run;
      }
    }
    var label = opts.ariaLabel
      ? String(opts.ariaLabel)
          .replace(/&/g, '&amp;')
          .replace(/</g, '&lt;')
          .replace(/>/g, '&gt;')
          .replace(/"/g, '&quot;')
          .replace(/'/g, '&#39;')
      : 'WireGuard QR Code';
    return (
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + viewSize + ' ' + viewSize + '" ' +
      'width="100%" height="100%" role="img" aria-label="' + label + '" shape-rendering="crispEdges">' +
      '<rect width="100%" height="100%" fill="#ffffff"/>' +
      '<path fill="#000000" d="' + parts.join('') + '"/>' +
      '</svg>'
    );
  }

  Hive.qrcode = {
    encode: encode,
    toSvg: toSvg
  };
})(window);

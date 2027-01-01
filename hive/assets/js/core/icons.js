/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2026 Y.A.C. (yalcer)
   Project: NetBee OS (https://github.com/yalcer/NetBee)

   Hive — Lucide Icons Wrapper
   Provides safe initial and scoped icon rendering across dynamic DOM updates.
   ========================================================================== */
(function (window) {
  'use strict';

  var Hive = (window.Hive = window.Hive || {});

  var pascalCache = Object.create(null);

  function toPascalCase(kebab) {
    if (pascalCache[kebab]) return pascalCache[kebab];
    var parts = String(kebab || '').split('-');
    var out = '';
    for (var i = 0; i < parts.length; i++) {
      var p = parts[i];
      if (p) out += p.charAt(0).toUpperCase() + p.slice(1);
    }
    pascalCache[kebab] = out;
    return out;
  }

  function render(scope, options) {
    if (!window.lucide) return;
    var hasScope = scope && (scope.nodeType === 1 || scope.nodeType === 9);
    var root = hasScope ? scope : document;
    var rawOpts = hasScope ? options : scope;
    if (root && root !== document && root.nodeType === 1) {
      var mountEl = document.getElementById('q-module-mount');
      if (mountEl && mountEl.contains(root)) {
        root = mountEl;
      }
    }
    var nodes = root.querySelectorAll('i[data-lucide]');
    if (!nodes || !nodes.length) return;

    var baseAttrs = Object.assign({ 'stroke-width': 1.75 }, (rawOpts && rawOpts.attrs) || {});

    // Fast scoped path: directly replace only matching placeholders inside `root`
    // without scanning the entire document on every dynamic table/widget update.
    if (typeof window.lucide.createElement === 'function' && window.lucide.icons) {
      var unresolved = false;
      for (var i = 0; i < nodes.length; i++) {
        var el = nodes[i];
        var iconName = el.getAttribute('data-lucide');
        if (!iconName || !el.parentNode) continue;
        var def = window.lucide.icons[toPascalCase(iconName)];
        if (!def) {
          unresolved = true;
          continue;
        }
        var attrs = Object.assign({}, baseAttrs);
        for (var a = 0; a < el.attributes.length; a++) {
          var attr = el.attributes[a];
          if (attr.name === 'data-lucide') continue;
          attrs[attr.name] = attr.value;
        }
        var extraClass = attrs['class'] || '';
        delete attrs['class'];
        var svg = window.lucide.createElement(def);
        var attrKeys = Object.keys(attrs);
        for (var k = 0; k < attrKeys.length; k++) {
          svg.setAttribute(attrKeys[k], String(attrs[attrKeys[k]]));
        }
        if (extraClass) {
          var existingCls = svg.getAttribute('class') || '';
          svg.setAttribute('class', existingCls ? (existingCls + ' ' + extraClass) : extraClass);
        }
        el.parentNode.replaceChild(svg, el);
      }
      if (!unresolved) return;
    }

    if (typeof window.lucide.createIcons === 'function') {
      window.lucide.createIcons(Object.assign({ attrs: baseAttrs }, rawOpts || {}));
      var rendered = root.querySelectorAll('svg[data-lucide]');
      for (var j = 0; j < rendered.length; j++) {
        rendered[j].removeAttribute('data-lucide');
      }
    }
  }

  Hive.icons = {
    render: render
  };
})(window);


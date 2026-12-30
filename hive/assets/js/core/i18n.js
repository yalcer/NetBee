/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2026 Y.A.C. (yalcer)
   Project: NetBee OS (https://github.com/yalcer/NetBee)

   Hive — Core Internationalization (LTR i18n) Engine
   Built-in English ("en") is always available offline with zero disk overhead.
   Optional LTR language packs downloaded via netbeed are hydrated from
   localStorage pre-paint and synced against GET /api/v1/i18n/active (ETag).
   All lookups default gracefully to English and escape values safely.
   ========================================================================== */
(function (window) {
  'use strict';

  var Hive = (window.Hive = window.Hive || {});
  var CACHE_KEY = 'hive_i18n_cache_v1';

  var state = {
    lang: 'en',
    name: 'English',
    nativeName: 'English',
    version: '',
    etag: '',
    missingPack: false,
    requestedCode: '',
    installed: [{ code: 'en', name: 'English', native_name: 'English' }],
    strings: Object.create(null),
    pluralRules: null,
    initialized: false
  };

  function escapeHtml(str) {
    if (Hive.format && typeof Hive.format.escapeHtml === 'function') {
      return Hive.format.escapeHtml(str);
    }
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function interpolate(template, params, shouldEscapeParams) {
    var text = String(template == null ? '' : template);
    if (!params || typeof params !== 'object') return text;
    return text.replace(/\{([a-zA-Z0-9_]+)\}/g, function (match, name) {
      if (!Object.prototype.hasOwnProperty.call(params, name)) return match;
      var val = params[name] == null ? '' : String(params[name]);
      return shouldEscapeParams ? escapeHtml(val) : val;
    });
  }

  function applyDocumentAttrs(code) {
    if (typeof document === 'undefined' || !document.documentElement) return;
    document.documentElement.setAttribute('lang', code || 'en');
    document.documentElement.setAttribute('dir', 'ltr');
  }

  function buildPluralRules(code) {
    try {
      if (typeof window.Intl === 'object' && typeof window.Intl.PluralRules === 'function') {
        return new window.Intl.PluralRules(code || 'en');
      }
    } catch (_e) {}
    return null;
  }

  function loadPackIntoMemory(payload) {
    if (!payload || typeof payload !== 'object') return;
    var code = typeof payload.code === 'string' && payload.code ? payload.code : 'en';
    state.lang = code;
    state.name = payload.name || (code === 'en' ? 'English' : code);
    state.nativeName = payload.native_name || state.name;
    state.version = payload.version || '';
    state.etag = payload.etag || '';
    state.missingPack = Boolean(payload.missing_pack);
    state.requestedCode = payload.requested_code || '';
    if (Array.isArray(payload.installed) && payload.installed.length) {
      state.installed = payload.installed;
    }
    var dict = Object.create(null);
    if (code !== 'en' && payload.strings && typeof payload.strings === 'object') {
      var keys = Object.keys(payload.strings);
      for (var i = 0; i < keys.length; i++) {
        var k = keys[i];
        if (typeof payload.strings[k] === 'string') {
          dict[k] = payload.strings[k];
        }
      }
    }
    state.strings = dict;
    state.pluralRules = buildPluralRules(code);
    applyDocumentAttrs(code);
  }

  function hydrateFromCache() {
    try {
      if (!window.localStorage) return;
      var raw = window.localStorage.getItem(CACHE_KEY);
      if (!raw) return;
      var parsed = JSON.parse(raw);
      if (parsed && typeof parsed.code === 'string') {
        loadPackIntoMemory(parsed);
      }
    } catch (_e) {}
  }

  function persistCache(payload) {
    try {
      if (!window.localStorage) return;
      if (!payload || payload.code === 'en') {
        window.localStorage.setItem(CACHE_KEY, JSON.stringify({
          code: 'en',
          name: 'English',
          native_name: 'English',
          version: payload ? (payload.version || '') : '',
          etag: payload ? (payload.etag || '') : '',
          installed: (payload && payload.installed) || state.installed,
          strings: {}
        }));
      } else {
        window.localStorage.setItem(CACHE_KEY, JSON.stringify({
          code: payload.code,
          name: payload.name || payload.code,
          native_name: payload.native_name || payload.code,
          version: payload.version || '',
          etag: payload.etag || '',
          installed: payload.installed || state.installed,
          strings: payload.strings || {}
        }));
      }
    } catch (_e) {}
  }

  function clearCache() {
    try {
      if (window.localStorage) window.localStorage.removeItem(CACHE_KEY);
    } catch (_e) {}
  }

  /**
   * Translates a key into plain text with optional {param} interpolation and
   * guaranteed English fallback so raw keys never appear to operators.
   *
   * Supported call forms:
   *   t('common.save', 'Save')
   *   t('sqm.saved', { iface: 'ppp0' }, 'Saved on {iface}')
   */
  function t(key, paramsOrFallback, maybeFallback) {
    var params = null;
    var fallback = '';
    if (typeof paramsOrFallback === 'string') {
      fallback = paramsOrFallback;
    } else if (paramsOrFallback && typeof paramsOrFallback === 'object') {
      params = paramsOrFallback;
      fallback = typeof maybeFallback === 'string' ? maybeFallback : '';
    } else if (typeof maybeFallback === 'string') {
      fallback = maybeFallback;
    }

    var raw = (state.lang !== 'en' && key && state.strings[key] !== undefined)
      ? state.strings[key]
      : (fallback || key || '');
    return interpolate(raw, params, false);
  }

  /**
   * Plural-aware translation using native Intl.PluralRules (zero external libs).
   * Looks up `<keyBase>_<category>` (e.g. `devices.flows_one`, `devices.flows_other`).
   */
  function tn(keyBase, count, params, fallbackOne, fallbackOther) {
    var n = Number(count || 0);
    var cat = 'other';
    if (state.pluralRules) {
      try {
        cat = state.pluralRules.select(n);
      } catch (_e) {
        cat = n === 1 ? 'one' : 'other';
      }
    } else {
      cat = n === 1 ? 'one' : 'other';
    }
    var merged = Object.assign({ count: n }, params || {});
    var fullKey = keyBase + '_' + cat;
    var fallback = (cat === 'one' && fallbackOne) ? fallbackOne : (fallbackOther || fallbackOne || '');
    if (state.lang !== 'en') {
      if (state.strings[fullKey] !== undefined) {
        return interpolate(state.strings[fullKey], merged, false);
      }
      if (state.strings[keyBase + '_other'] !== undefined) {
        return interpolate(state.strings[keyBase + '_other'], merged, false);
      }
    }
    return interpolate(fallback || fullKey, merged, false);
  }

  /**
   * HTML-safe translation: escapes both translated template and interpolated params
   * so untrusted community language packs can never inject XSS markup.
   */
  function tHtml(key, paramsOrFallback, maybeFallback) {
    var params = null;
    var fallback = '';
    if (typeof paramsOrFallback === 'string') {
      fallback = paramsOrFallback;
    } else if (paramsOrFallback && typeof paramsOrFallback === 'object') {
      params = paramsOrFallback;
      fallback = typeof maybeFallback === 'string' ? maybeFallback : '';
    } else if (typeof maybeFallback === 'string') {
      fallback = maybeFallback;
    }

    var raw = (state.lang !== 'en' && key && state.strings[key] !== undefined)
      ? state.strings[key]
      : (fallback || key || '');
    return interpolate(escapeHtml(raw), params, true);
  }

  /**
   * Translates declarative static DOM nodes inside rootEl using safe textContent
   * and attribute setters (never innerHTML).
   */
  function translateDom(rootEl) {
    var root = rootEl && (rootEl.nodeType === 1 || rootEl.nodeType === 9) ? rootEl : (typeof document !== 'undefined' ? document : null);
    if (!root || typeof root.querySelectorAll !== 'function') return;

    var textNodes = root.querySelectorAll('[data-i18n]');
    for (var i = 0; i < textNodes.length; i++) {
      var el = textNodes[i];
      var key = el.getAttribute('data-i18n');
      if (!key) continue;
      if (!el.hasAttribute('data-i18n-en')) {
        el.setAttribute('data-i18n-en', el.textContent || '');
      }
      var enFb = el.getAttribute('data-i18n-en') || '';
      el.textContent = t(key, enFb);
    }

    var attrSpecs = [
      ['data-i18n-placeholder', 'placeholder'],
      ['data-i18n-title', 'title'],
      ['data-i18n-aria-label', 'aria-label'],
      ['data-i18n-tooltip', 'data-tooltip']
    ];
    for (var a = 0; a < attrSpecs.length; a++) {
      var dataAttr = attrSpecs[a][0];
      var targetAttr = attrSpecs[a][1];
      var enAttr = dataAttr + '-en';
      var nodes = root.querySelectorAll('[' + dataAttr + ']');
      for (var j = 0; j < nodes.length; j++) {
        var node = nodes[j];
        var aKey = node.getAttribute(dataAttr);
        if (!aKey) continue;
        if (!node.hasAttribute(enAttr)) {
          node.setAttribute(enAttr, node.getAttribute(targetAttr) || '');
        }
        node.setAttribute(targetAttr, t(aKey, node.getAttribute(enAttr) || ''));
      }
    }
  }

  function formatDate(dateVal, opts) {
    var d = dateVal instanceof Date ? dateVal : new Date(dateVal);
    if (isNaN(d.getTime())) return '—';
    try {
      if (typeof window.Intl === 'object' && typeof window.Intl.DateTimeFormat === 'function') {
        return new window.Intl.DateTimeFormat(state.lang || 'en', opts || {
          year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'
        }).format(d);
      }
    } catch (_e) {}
    return d.toLocaleString();
  }

  function formatNumber(numVal, opts) {
    var n = Number(numVal);
    if (!Number.isFinite(n)) return '0';
    try {
      if (typeof window.Intl === 'object' && typeof window.Intl.NumberFormat === 'function') {
        return new window.Intl.NumberFormat(state.lang || 'en', opts).format(n);
      }
    } catch (_e) {}
    return String(n);
  }

  function init() {
    hydrateFromCache();
    if (typeof window.fetch !== 'function') {
      state.initialized = true;
      return Promise.resolve(state.lang);
    }
    var base = (Hive.config && Hive.config.api && Hive.config.api.baseUrl) || '/api/v1';
    var headers = { Accept: 'application/json' };
    if (state.etag) {
      headers['If-None-Match'] = state.etag;
    }
    return window.fetch(base + '/i18n/active', {
      method: 'GET',
      credentials: 'same-origin',
      headers: headers
    }).then(function (resp) {
      if (resp.status === 304) {
        state.initialized = true;
        return state.lang;
      }
      if (!resp.ok) {
        state.initialized = true;
        return state.lang;
      }
      return resp.json().then(function (data) {
        loadPackIntoMemory(data);
        persistCache(data);
        state.initialized = true;
        return state.lang;
      });
    }).catch(function () {
      state.initialized = true;
      return state.lang;
    });
  }

  function reloadWithLanguage() {
    clearCache();
    if (typeof window !== 'undefined' && window.location && typeof window.location.reload === 'function') {
      window.location.reload();
    }
  }

  // Hydrate synchronously from localStorage so early module definitions & boot have active language
  hydrateFromCache();

  Hive.i18n = {
    init: init,
    t: t,
    tn: tn,
    tHtml: tHtml,
    translateDom: translateDom,
    formatDate: formatDate,
    formatNumber: formatNumber,
    clearCache: clearCache,
    reloadWithLanguage: reloadWithLanguage,
    getLang: function () { return state.lang; },
    getMeta: function () {
      return {
        code: state.lang,
        name: state.name,
        nativeName: state.nativeName,
        version: state.version,
        missingPack: state.missingPack,
        requestedCode: state.requestedCode,
        installed: state.installed.slice()
      };
    },
    _loadForTest: loadPackIntoMemory
  };
})(window);

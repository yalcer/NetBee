/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2027 Y.A.C. (yalcer)
   Project: NetBeeRF (https://github.com/yalcer/NetBee)

   Hive — Security Module: Ad/Tracker Block (#/security/adblock)
   NetBee DNSBL Feeds, Custom Rules, Blocked Apps, Family Safety &
   Per-Client Profiles, and Live Query Log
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

  var SAFESEARCH_ENGINE_KEYS = ['google', 'youtube', 'bing', 'duckduckgo', 'yandex', 'pixabay', 'ecosia'];

  function getSafeSearchEngineLabel(key) {
    if (key === 'google') return tr('adblock.ss_google', 'Google Search');
    if (key === 'youtube') return tr('adblock.ss_youtube', 'YouTube Restricted Mode');
    if (key === 'bing') return 'Microsoft Bing';
    if (key === 'duckduckgo') return 'DuckDuckGo';
    if (key === 'yandex') return 'Yandex';
    if (key === 'pixabay') return 'Pixabay';
    if (key === 'ecosia') return 'Ecosia';
    return String(key || '');
  }

  var DEFAULT_SERVICES = [
    { id: 'youtube', name: 'YouTube' },
    { id: 'tiktok', name: 'TikTok' },
    { id: 'instagram', name: 'Instagram' },
    { id: 'facebook', name: 'Facebook' },
    { id: 'discord', name: 'Discord' },
    { id: 'snapchat', name: 'Snapchat' },
    { id: 'twitch', name: 'Twitch' },
    { id: 'netflix', name: 'Netflix' },
    { id: 'steam', name: 'Steam' },
    { id: 'roblox', name: 'Roblox' },
    { id: 'epic_games', name: 'Epic Games' },
    { id: 'reddit', name: 'Reddit' }
  ];

  var SERVICE_GROUP_KEYS = [
    'all',
    'streaming',
    'social_network',
    'gaming',
    'ai',
    'messenger',
    'shopping',
    'cdn',
    'hosting',
    'software',
    'privacy',
    'dating',
    'gambling'
  ];

  var state = {
    $root: null,
    mountToken: 0,
    adblock: null,
    editingFeedId: null,
    editingClientId: null,
    serviceSearch: '',
    serviceGroup: 'all',
    querySearch: '',
    queryAction: 'all',
    queryLivePolling: true,
    queryPollTimer: null,
    querySearchTimer: null,
    clientSearchResults: [],
    stateListener: null
  };

  function resolveFilterName(filterId) {
    var num = Number(filterId);
    if (!Number.isFinite(num)) return '';
    if (num === 0) return tr('adblock.filter_custom_rules', 'Custom User Rules');
    if (num === -2) return tr('adblock.filter_blocked_service', 'Blocked Service');
    if (num === -1) return tr('adblock.filter_system_hosts', 'System / Hosts');
    var feeds = (state.adblock && state.adblock.feeds) || [];
    var match = feeds.find(function (f) { return Number(f.numericId) === num; });
    return match ? match.name : tr('adblock.filter_number', { id: num }, 'Filter #{id}');
  }

  function formatQueryReasonBadge(r) {
    var reason = String((r && (r.reason || r.source)) || 'NotFilteredNotFound');
    var map = {
      FilteredBlackList: { label: tr('adblock.status_blocked', 'Blocked'), cls: 'q-status-danger', dot: 'is-danger' },
      FilteredBlockedService: { label: tr('adblock.status_blocked_app', 'Blocked App'), cls: 'q-status-danger', dot: 'is-danger' },
      FilteredSafeBrowsing: { label: tr('adblock.status_safe_browsing', 'Safe Browsing'), cls: 'q-status-danger', dot: 'is-danger' },
      FilteredParental: { label: tr('adblock.status_parental', 'Parental'), cls: 'q-status-danger', dot: 'is-danger' },
      FilteredSafeSearch: { label: 'SafeSearch', cls: 'q-status-warning', dot: 'is-warning' },
      FilteredInvalid: { label: tr('adblock.status_invalid', 'Invalid'), cls: 'q-status-danger', dot: 'is-danger' },
      NotFilteredWhiteList: { label: tr('adblock.status_allowlisted', 'Allowlisted'), cls: 'q-status-info', dot: 'is-info' },
      Rewrite: { label: tr('adblock.status_rewritten', 'Rewritten'), cls: 'q-status-info', dot: 'is-info' },
      RewriteEtcHosts: { label: tr('adblock.status_hosts_rewrite', 'Hosts Rewrite'), cls: 'q-status-info', dot: 'is-info' },
      RewriteRule: { label: tr('adblock.status_rule_rewrite', 'Rule Rewrite'), cls: 'q-status-info', dot: 'is-info' },
      NotFilteredError: { label: tr('adblock.status_upstream_err', 'Upstream Err'), cls: 'q-status-warning', dot: 'is-warning' },
      NotFilteredNotFound: { label: tr('adblock.status_processed', 'Processed'), cls: 'q-status-success', dot: 'is-success' }
    };
    return map[reason] || (r && r.action === 'blocked'
      ? { label: tr('adblock.status_blocked', 'Blocked'), cls: 'q-status-danger', dot: 'is-danger' }
      : { label: tr('adblock.status_processed', 'Processed'), cls: 'q-status-success', dot: 'is-success' });
  }

  function stopQueryLivePolling() {
    if (state.queryPollTimer) {
      window.clearInterval(state.queryPollTimer);
      state.queryPollTimer = null;
    }
  }

  var cachedIconMap = null;
  var cachedCatalogLen = -1;

  function getIconCatalogMap() {
    var list = Hive.serviceCatalog;
    if (!Array.isArray(list) || !list.length) return {};
    if (cachedIconMap && cachedCatalogLen === list.length) return cachedIconMap;
    var map = {};
    for (var i = 0; i < list.length; i++) {
      var entry = list[i];
      if (entry && entry.id) map[entry.id] = entry;
    }
    cachedIconMap = map;
    cachedCatalogLen = list.length;
    return map;
  }

  var SVG_ALLOWED_TAGS = {
    svg: true, g: true, path: true, circle: true, ellipse: true, rect: true,
    polygon: true, polyline: true, line: true, defs: true, clippath: true, title: true
  };
  var SVG_ALLOWED_ATTRS = {
    viewbox: true, width: true, height: true, fill: true, 'fill-rule': true,
    'clip-rule': true, stroke: true, 'stroke-width': true, 'stroke-linecap': true,
    'stroke-linejoin': true, d: true, cx: true, cy: true, r: true, rx: true, ry: true,
    x: true, y: true, points: true, x1: true, y1: true, x2: true, y2: true,
    transform: true, opacity: true, xmlns: true, id: true
  };

  function sanitizeSvgNodeTree(node) {
    var i;
    var attrs = node.attributes ? Array.prototype.slice.call(node.attributes) : [];
    for (i = 0; i < attrs.length; i++) {
      var aName = String(attrs[i].name || '').toLowerCase();
      var aVal = String(attrs[i].value || '');
      if (!SVG_ALLOWED_ATTRS[aName] || /javascript:|data:|expression\s*\(|url\s*\(/i.test(aVal)) {
        node.removeAttribute(attrs[i].name);
      }
    }
    var children = Array.prototype.slice.call(node.childNodes || []);
    for (i = 0; i < children.length; i++) {
      var child = children[i];
      if (child.nodeType === 1) {
        var tag = String(child.localName || child.tagName || '').toLowerCase();
        if (!SVG_ALLOWED_TAGS[tag]) {
          node.removeChild(child);
        } else {
          sanitizeSvgNodeTree(child);
        }
      } else if (child.nodeType !== 3) {
        node.removeChild(child);
      }
    }
  }

  function sanitizeInlineSvg(raw) {
    if (!raw || typeof raw !== 'string') return '';
    var trimmed = raw.trim();
    if (trimmed.indexOf('<svg') !== 0 || trimmed.indexOf('</svg>') === -1) return '';
    if (typeof window.DOMParser !== 'function' || typeof window.XMLSerializer !== 'function') return '';
    try {
      var doc = new window.DOMParser().parseFromString(trimmed, 'image/svg+xml');
      if (!doc || !doc.documentElement) return '';
      if (doc.getElementsByTagName('parsererror').length > 0) return '';
      var root = doc.documentElement;
      if (String(root.localName || root.tagName || '').toLowerCase() !== 'svg') return '';
      sanitizeSvgNodeTree(root);
      if (!root.getAttribute('fill')) {
        root.setAttribute('fill', 'currentColor');
      }
      return new window.XMLSerializer().serializeToString(root);
    } catch (e) {
      return '';
    }
  }

  function resolveServiceIconHtml(svc) {
    if (svc && svc.iconSvg && typeof window.atob === 'function') {
      try {
        var decoded = sanitizeInlineSvg(window.atob(svc.iconSvg));
        if (decoded) return decoded;
      } catch (e) {}
    }
    var map = getIconCatalogMap();
    var entry = svc && map[svc.id];
    if (entry && entry.path) {
      return '<svg class="q-service-brand-svg" viewBox="0 0 24 24" width="16" height="16" fill="currentColor" aria-hidden="true"><path d="' + Hive.format.escapeHtml(entry.path) + '"/></svg>';
    }
    var grp = (svc && svc.group) || (entry && entry.group) || '';
    var groupIcons = Hive.serviceGroupIcons || {};
    var iconName = groupIcons[grp] || 'app-window';
    return '<i data-lucide="' + Hive.format.escapeHtml(iconName) + '" class="q-icon q-icon-sm"></i>';
  }

  function cleanupDetachedModals() {
    $('#q-ab-feed-modal, #q-ab-rule-modal, #q-ab-client-modal').modal('hide').remove();
  }

  function notifyActionError(title, err) {
    Hive.ui.notify({
      title: title || tr('adblock.err_request_failed', 'Request Failed'),
      message: (err && err.message) || String(err || tr('adblock.err_unexpected', 'Unexpected error.')),
      type: 'error'
    });
  }

  function getServiceCatalog() {
    var map = getIconCatalogMap();
    if (state.adblock && state.adblock.availableServices && state.adblock.availableServices.length) {
      return state.adblock.availableServices.map(function (s) {
        var cat = map[s.id];
        return {
          id: s.id,
          name: s.name || (cat && cat.name) || s.id,
          group: s.group || (cat && cat.group) || 'other',
          iconSvg: s.iconSvg || ''
        };
      });
    }
    if (Array.isArray(Hive.serviceCatalog) && Hive.serviceCatalog.length) {
      return Hive.serviceCatalog.map(function (s) {
        return { id: s.id, name: s.name, group: s.group || 'other', iconSvg: '' };
      });
    }
    return DEFAULT_SERVICES;
  }

  function clientIdentifiers(client) {
    var ids = client && (client.ids || client.identifiers);
    if (Array.isArray(ids)) return ids;
    if (typeof ids === 'string' && ids) return [ids];
    return client && client.ip ? [client.ip] : [];
  }

  function validClientIdentifier(val) {
    var v = Hive.validators;
    var s = String(val || '').trim();
    if (!s) return false;
    return v.isIP(s) || v.isCIDR(s) || v.isIPv6(s) || v.isMAC(s) || /^[a-z0-9][a-z0-9_-]{0,62}$/i.test(s);
  }

  function normalizeRuleDomainInput(raw, selectedType) {
    var s = String(raw || '').trim();
    var listType = selectedType || 'block';
    if (!s) return { valid: false, domain: '', listType: listType };

    var hostsMatch = s.match(/^(?:0\.0\.0\.0|127\.0\.0\.1|::1?)\s+(\S+)$/);
    if (hostsMatch) {
      s = hostsMatch[1];
    }

    if (s.indexOf('@@||') === 0) {
      listType = 'allow';
      s = s.slice(4);
      var cA = s.indexOf('^');
      if (cA !== -1) s = s.slice(0, cA);
    } else if (s.indexOf('||') === 0) {
      s = s.slice(2);
      var cB = s.indexOf('^');
      if (cB !== -1) s = s.slice(0, cB);
    } else if (/^https?:\/\//i.test(s)) {
      s = s.replace(/^https?:\/\//i, '').split(/[/?#]/)[0].split(':')[0];
    }

    s = s.trim().toLowerCase().replace(/\.$/, '');
    var domainCheck = s.replace(/^\*\./, '');
    var validLabelDomain = /[a-z0-9]/i.test(domainCheck) &&
      /^(?=.{1,253}$)(?:_[a-z0-9-]+|[a-z0-9*](?:[a-z0-9*-]{0,61}[a-z0-9*])?)(?:\.(?:_[a-z0-9-]+|\*|[a-z0-9*](?:[a-z0-9*-]{0,61}[a-z0-9*])?))+$/i.test(domainCheck);
    var isValid = Hive.validators.isDomainOrWildcard(s) || validLabelDomain;
    return { valid: isValid, domain: s, listType: listType };
  }

  function renderModalsHtml() {
    var esc = Hive.format.escapeHtml;
    var svcMenu = getServiceCatalog()
      .map(function (s) {
        return '<div class="item" data-value="' + esc(s.id) + '"><span style="display:inline-flex;align-items:center;gap:8px;"><span style="width:15px;height:15px;display:inline-flex;align-items:center;">' + resolveServiceIconHtml(s) + '</span><span>' + esc(s.name) + '</span></span></div>';
      })
      .join('');

    return (
      // Add / Edit Custom Blocklist Feed Modal
      '<div class="ui small modal" id="q-ab-feed-modal" role="dialog" aria-labelledby="q-ab-feed-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-ab-feed-title"><i data-lucide="list" class="q-icon q-text-accent"></i><span id="q-ab-feed-heading">' + esc(tr('adblock.modal_add_feed_title', 'Add DNSBL Filter List')) + '</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="' + esc(tr('common.close', 'Close')) + '"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <form class="ui form" id="q-ab-feed-form" novalidate>' +
      '      <div class="field required" id="q-ab-fname-field"><label for="q-ab-fname">' + esc(tr('adblock.feed_name_label', 'Filter Name')) + '</label><input id="q-ab-fname" type="text" placeholder="OISD Big / HaGeZi Pro"><span class="q-field-error" id="q-ab-fname-err" hidden>' + esc(tr('adblock.feed_name_err', 'Enter a filter list name.')) + '</span></div>' +
      '      <div class="field required" id="q-ab-furl-field"><label for="q-ab-furl">' + esc(tr('adblock.feed_url_label', 'Filter URL (HTTP / HTTPS)')) + '</label><input id="q-ab-furl" type="url" class="q-mono" placeholder="https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/light.txt"><span class="q-field-error" id="q-ab-furl-err" hidden>' + esc(tr('adblock.feed_url_err', 'Enter a valid http:// or https:// URL.')) + '</span></div>' +
      '      <div class="field" style="margin-bottom:0;"><div class="ui toggle checkbox" id="q-ab-fwhitelist-chk"><input type="checkbox" id="q-ab-fwhitelist"><label for="q-ab-fwhitelist">' + esc(tr('adblock.feed_whitelist_label', 'Whitelist feed (allow rules)')) + '</label></div></div>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions">' +
      '    <button type="button" class="ui secondary cancel button">' + esc(tr('common.cancel', 'Cancel')) + '</button>' +
      '    <button type="button" class="ui primary button" id="q-ab-feed-save-btn">' + esc(tr('adblock.btn_save_feed', 'Save Filter List')) + '</button>' +
      '  </div>' +
      '</div>' +

      // Add Custom Block / Allowlist Rule Modal
      '<div class="ui small modal" id="q-ab-rule-modal" role="dialog" aria-labelledby="q-ab-rule-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-ab-rule-title"><i data-lucide="shield-alert" class="q-icon q-text-accent"></i><span>' + esc(tr('adblock.modal_add_rule_title', 'Add Custom Filtering Rule')) + '</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="' + esc(tr('common.close', 'Close')) + '"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <form class="ui form" id="q-ab-rule-form" novalidate>' +
      '      <div class="two fields">' +
      '        <div class="field"><label>' + esc(tr('adblock.rule_action_label', 'Rule Action')) + '</label><div class="ui fluid selection dropdown" id="q-ab-rtype-dd"><input type="hidden" id="q-ab-rtype" value="block"><i class="dropdown icon"></i><div class="text">' + esc(tr('adblock.rule_action_block', 'Block Domain (||domain^)')) + '</div><div class="menu"><div class="item" data-value="block">' + esc(tr('adblock.rule_action_block', 'Block Domain (||domain^)')) + '</div><div class="item" data-value="allow">' + esc(tr('adblock.rule_action_allow', 'Allow Domain (@@||domain^)')) + '</div></div></div></div>' +
      '        <div class="field required" id="q-ab-rdom-field"><label for="q-ab-rdom">' + esc(tr('adblock.rule_domain_label', 'Domain')) + '</label><input id="q-ab-rdom" type="text" class="q-mono" placeholder="telemetry.example.com"><span class="q-field-error" id="q-ab-rdom-err" hidden>' + esc(tr('adblock.rule_domain_err', 'Enter a valid domain or *.wildcard domain.')) + '</span></div>' +
      '      </div>' +
      '      <div class="field"><label for="q-ab-rreason">' + esc(tr('adblock.rule_note_label', 'Note (Optional)')) + '</label><input id="q-ab-rreason" type="text" placeholder="' + esc(tr('adblock.rule_note_placeholder', 'e.g. Smart TV telemetry or local service exception')) + '"></div>' +
      '      <div class="q-field-hint" style="margin-bottom:0;">' + esc(tr('adblock.rule_syntax_hint', 'Blocking uses ||domain^ and allowlisting uses @@||domain^, automatically matching the domain and all of its subdomains.')) + '</div>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions">' +
      '    <button type="button" class="ui secondary cancel button">' + esc(tr('common.cancel', 'Cancel')) + '</button>' +
      '    <button type="button" class="ui primary button" id="q-ab-rule-save-btn">' + esc(tr('adblock.btn_save_rule', 'Save Rule')) + '</button>' +
      '  </div>' +
      '</div>' +

      // Add / Edit Per-Client Profile Modal
      '<div class="ui small modal" id="q-ab-client-modal" role="dialog" aria-labelledby="q-ab-client-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-ab-client-title"><i data-lucide="users" class="q-icon q-text-accent"></i><span id="q-ab-client-heading">' + esc(tr('adblock.modal_add_client_title', 'Add Client DNS Profile')) + '</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="' + esc(tr('common.close', 'Close')) + '"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <form class="ui form" id="q-ab-client-form" novalidate>' +
      '      <div class="field">' +
      '        <label>' + esc(tr('adblock.client_quick_pick_label', 'Quick-Pick Known LAN Device (Optional)')) + '</label>' +
      '        <div class="ui fluid search selection dropdown" id="q-ab-cdev-dd" data-q-manual-init><input type="hidden" id="q-ab-cdev" value=""><i class="dropdown icon"></i><div class="default text">' + esc(tr('adblock.client_quick_pick_placeholder', 'Select DHCP / Static / Active LAN host...')) + '</div><div class="menu"></div></div>' +
      '      </div>' +
      '      <div class="two fields">' +
      '        <div class="field required" id="q-ab-cname-field"><label for="q-ab-cname">' + esc(tr('adblock.client_name_label', 'Client Profile Name')) + '</label><input id="q-ab-cname" type="text" placeholder="' + esc(tr('adblock.client_name_placeholder', 'Kids iPad / Living Room TV')) + '"><span class="q-field-error" id="q-ab-cname-err" hidden>' + esc(tr('adblock.client_name_err', 'Enter a profile name (1–64 chars).')) + '</span></div>' +
      '        <div class="field required" id="q-ab-cids-field"><label for="q-ab-cids">' + esc(tr('adblock.client_ids_label', 'Identifiers (IP, CIDR, or MAC)')) + '</label><input id="q-ab-cids" type="text" class="q-mono" placeholder="192.168.10.88, AA:BB:CC:DD:EE:FF"><span class="q-field-error" id="q-ab-cids-err" hidden>' + esc(tr('adblock.client_ids_err', 'Enter 1–16 valid IP, CIDR, or MAC identifiers.')) + '</span></div>' +
      '      </div>' +
      '      <div class="field">' +
      '        <div class="ui toggle checkbox" id="q-ab-cglobal-chk"><input type="checkbox" id="q-ab-cglobal"><label for="q-ab-cglobal">' + esc(tr('adblock.client_use_global_settings', 'Use Global Filtering & Family Safety Settings')) + '</label></div>' +
      '      </div>' +
      '      <div id="q-ab-cpolicy-overrides" style="padding:10px 12px;border-radius:var(--q-radius-sm);border:1px solid var(--q-border-subtle);background:var(--q-elevated);margin-bottom:var(--q-space-3);">' +
      '        <div class="two fields" style="margin-bottom:8px;">' +
      '          <div class="field"><div class="ui toggle checkbox" id="q-ab-cfilt-chk"><input type="checkbox" id="q-ab-cfilt" checked><label for="q-ab-cfilt">' + esc(tr('adblock.client_dnsbl_filtering', 'DNS Blocklist Filtering')) + '</label></div></div>' +
      '          <div class="field"><div class="ui toggle checkbox" id="q-ab-csb-chk"><input type="checkbox" id="q-ab-csb"><label for="q-ab-csb">' + esc(tr('adblock.client_safe_browsing', 'Safe Browsing (Malware/Phishing)')) + '</label></div></div>' +
      '        </div>' +
      '        <div class="two fields" style="margin-bottom:0;">' +
      '          <div class="field"><div class="ui toggle checkbox" id="q-ab-cpar-chk"><input type="checkbox" id="q-ab-cpar"><label for="q-ab-cpar">' + esc(tr('adblock.client_parental_control', 'Parental Control (Adult Block)')) + '</label></div></div>' +
      '          <div class="field"><div class="ui toggle checkbox" id="q-ab-css-chk"><input type="checkbox" id="q-ab-css"><label for="q-ab-css">' + esc(tr('adblock.enforce_safesearch', 'Enforce SafeSearch')) + '</label></div></div>' +
      '        </div>' +
      '      </div>' +
      '      <div class="field">' +
      '        <div class="ui toggle checkbox" id="q-ab-cglobsvc-chk"><input type="checkbox" id="q-ab-cglobsvc" checked><label for="q-ab-cglobsvc">' + esc(tr('adblock.client_use_global_apps', 'Use Global Blocked Apps List')) + '</label></div>' +
      '      </div>' +
      '      <div class="field" id="q-ab-csvcs-wrap">' +
      '        <label>' + esc(tr('adblock.client_blocked_apps_label', 'Per-Client Blocked Apps (when overriding global apps)')) + '</label>' +
      '        <div class="ui fluid multiple search selection dropdown" id="q-ab-csvcs-dd">' +
      '          <input type="hidden" id="q-ab-csvcs" value=""><i class="dropdown icon"></i><div class="default text">' + esc(tr('adblock.client_blocked_apps_placeholder', 'Select apps to block for this client (YouTube, TikTok, Roblox...)')) + '</div>' +
      '          <div class="menu">' + svcMenu + '</div>' +
      '        </div>' +
      '      </div>' +
      '      <details style="margin-top:8px;">' +
      '        <summary class="q-text-muted" style="cursor:pointer;font-size:12.5px;font-weight:600;">' + esc(tr('adblock.client_advanced_summary', 'Advanced Client Overrides (Custom Upstreams, Tags & JSON Schedule)')) + '</summary>' +
      '        <div style="margin-top:12px;">' +
      '          <div class="two fields">' +
      '            <div class="field"><label for="q-ab-cupstreams">' + esc(tr('adblock.client_upstreams_label', 'Client-specific upstreams (one per line)')) + '</label><textarea id="q-ab-cupstreams" rows="2" class="q-mono" placeholder="' + esc(tr('adblock.client_upstreams_placeholder', 'Leave empty to use global upstreams')) + '"></textarea></div>' +
      '            <div class="field"><label for="q-ab-ctags">' + esc(tr('adblock.client_tags_label', 'Client tags (comma separated)')) + '</label><input id="q-ab-ctags" type="text" class="q-mono" placeholder="' + esc(tr('adblock.client_tags_placeholder', 'kids, trusted')) + '"></div>' +
      '          </div>' +
      '          <div class="field"><label for="q-ab-csafesearch">' + esc(tr('adblock.client_safesearch_json_label', 'Client SafeSearch policy (JSON, optional)')) + '</label><textarea id="q-ab-csafesearch" rows="3" class="q-mono" placeholder="{ &quot;enabled&quot;: true, &quot;google&quot;: true }"></textarea><div class="q-text-muted" style="font-size:11px;">' + esc(tr('adblock.client_safesearch_json_hint', 'Leave blank to use the SafeSearch toggle above and engine defaults.')) + '</div></div>' +
      '          <div class="two fields">' +
      '            <div class="field"><div class="ui toggle checkbox" id="q-ab-cignore-qlog-chk"><input type="checkbox" id="q-ab-cignore-qlog"><label for="q-ab-cignore-qlog">' + esc(tr('adblock.client_ignore_qlog', 'Ignore this client in query log')) + '</label></div></div>' +
      '            <div class="field"><div class="ui toggle checkbox" id="q-ab-cignore-stats-chk"><input type="checkbox" id="q-ab-cignore-stats"><label for="q-ab-cignore-stats">' + esc(tr('adblock.client_ignore_stats', 'Ignore this client in statistics')) + '</label></div></div>' +
      '          </div>' +
      '          <div class="two fields">' +
      '            <div class="field"><div class="ui toggle checkbox" id="q-ab-cupcache-chk"><input type="checkbox" id="q-ab-cupcache"><label for="q-ab-cupcache">' + esc(tr('adblock.client_enable_upcache', 'Enable upstream cache')) + '</label></div></div>' +
      '            <div class="field"><label for="q-ab-cupcache-size">' + esc(tr('adblock.client_upcache_size', 'Upstream cache size')) + '</label><input id="q-ab-cupcache-size" type="number" min="0" class="q-mono" value="0"></div>' +
      '          </div>' +
      '          <div class="field" style="margin-bottom:0;"><label for="q-ab-cschedule">' + esc(tr('adblock.client_schedule_label', 'Client blocked-services schedule (JSON)')) + '</label><textarea id="q-ab-cschedule" rows="3" class="q-mono" placeholder="{ &quot;time_zone&quot;: &quot;Local&quot; }"></textarea></div>' +
      '        </div>' +
      '      </details>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions">' +
      '    <button type="button" class="ui secondary cancel button">' + esc(tr('common.cancel', 'Cancel')) + '</button>' +
      '    <button type="button" class="ui primary button" id="q-ab-client-save-btn">' + esc(tr('adblock.btn_save_client', 'Save Client Profile')) + '</button>' +
      '  </div>' +
      '</div>'
    );
  }

  function updateKpis() {
    if (!state.$root || !state.adblock) return;
    var ab = state.adblock;
    var fmt = Hive.format;
    var esc = fmt.escapeHtml;

    var activeRules = (ab.feeds || []).reduce(function (sum, f) { return sum + (f.enabled ? Number(f.domains || 0) : 0); }, 0) + (ab.customBlocked || []).length;
    var activeFeeds = (ab.feeds || []).filter(function (f) { return f.enabled; }).length;
    var blockedServicesCount = (ab.blockedServices || []).length;

    var filterActive = Boolean(ab.enabled && ab.filteringEnabled !== false);
    state.$root.find('#q-ab-kpi-status').html(
      filterActive
        ? '<span class="q-text-success">' + esc(tr('adblock.status_protected', 'Protected')) + '</span>'
        : (!ab.enabled
          ? '<span class="q-text-warning">' + esc(tr('common.paused', 'Paused')) + '</span>'
          : '<span class="q-text-warning">' + esc(tr('adblock.status_filtering_off', 'Filtering Off')) + '</span>')
    );
    state.$root.find('#q-ab-kpi-running').text(
      ab.running
        ? (filterActive ? tr('adblock.engine_active', 'Filtering Engine Active') : tr('adblock.engine_blocklists_disabled', 'Blocklists Disabled'))
        : tr('adblock.engine_offline', 'Engine Offline')
    );
    state.$root.find('#q-ab-kpi-blocked').text(fmt.number(ab.blockedToday || 0));
    state.$root.find('#q-ab-kpi-pct').text(
      tr('adblock.kpi_blocked_pct_of', { pct: ab.blockedPercent || 0, queries: fmt.number(ab.queriesToday || 0) }, '{pct}% of {queries} queries')
    );
    state.$root.find('#q-ab-kpi-domains').text(fmt.number(activeRules));
    state.$root.find('#q-ab-kpi-feeds-sub').text(
      tr('adblock.kpi_feeds_apps_sub', { active: activeFeeds, total: (ab.feeds || []).length, apps: blockedServicesCount }, '{active}/{total} lists · {apps} apps blocked')
    );
    state.$root.find('#q-ab-kpi-latency').text((ab.avgLatencyMs || 0) + ' ms');
    state.$root.find('#q-ab-kpi-forcedns').html(
      ab.forceDns
        ? '<span class="q-text-success">' + esc(tr('adblock.force_dns_on', 'Force :53 On')) + '</span>'
        : '<span class="q-text-muted">' + esc(tr('adblock.force_dns_off', 'Force :53 Off')) + '</span>'
    );
    state.$root.find('#q-ab-header-pill').html(
      filterActive
        ? '<span class="ui small label q-status-success"><span class="q-status-dot is-success"></span>' + esc(tr('adblock.pill_protection_active', 'Protection Active')) + '</span>'
        : (!ab.enabled
          ? '<span class="ui small label q-status-warning"><span class="q-status-dot is-warning"></span>' + esc(tr('adblock.pill_protection_paused', 'Protection Paused')) + '</span>'
          : '<span class="ui small label q-status-warning"><span class="q-status-dot is-warning"></span>' + esc(tr('adblock.status_filtering_off', 'Filtering Off')) + '</span>')
    );
    state.$root.find('#q-ab-quick-pause-wrap').prop('hidden', !ab.enabled);
    state.$root.find('#q-ab-resume-now-btn').prop('hidden', Boolean(ab.enabled));
  }

  var SCHED_DAY_KEYS = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'];

  function getSchedDayLabel(key) {
    if (key === 'mon') return tr('common.day_mon', 'Mon');
    if (key === 'tue') return tr('common.day_tue', 'Tue');
    if (key === 'wed') return tr('common.day_wed', 'Wed');
    if (key === 'thu') return tr('common.day_thu', 'Thu');
    if (key === 'fri') return tr('common.day_fri', 'Fri');
    if (key === 'sat') return tr('common.day_sat', 'Sat');
    if (key === 'sun') return tr('common.day_sun', 'Sun');
    return String(key || '');
  }

  function msToTimeStr(ms) {
    var totalMin = Math.max(0, Math.min(1439, Math.round(Number(ms || 0) / 60000)));
    var hh = String(Math.floor(totalMin / 60)).padStart(2, '0');
    var mm = String(totalMin % 60).padStart(2, '0');
    return hh + ':' + mm;
  }

  function timeStrToMs(str) {
    var m = String(str || '').match(/^(\d{1,2}):(\d{2})$/);
    if (!m) return 0;
    var hh = Math.max(0, Math.min(23, Number(m[1])));
    var mm = Math.max(0, Math.min(59, Number(m[2])));
    return (hh * 60 + mm) * 60000;
  }

  function syncVisualScheduleFromObj(sched) {
    if (!state.$root) return;
    var obj = (sched && typeof sched === 'object' && !Array.isArray(sched)) ? sched : { time_zone: 'Local' };
    var firstWin = null;
    SCHED_DAY_KEYS.forEach(function (dayKey) {
      var win = obj[dayKey];
      var hasWin = Boolean(win && typeof win === 'object' && Number.isFinite(Number(win.start)) && Number.isFinite(Number(win.end)) && Number(win.end) > Number(win.start));
      state.$root.find('.q-ab-sched-day[data-day="' + dayKey + '"]').prop('checked', hasWin);
      if (hasWin && !firstWin) firstWin = win;
    });
    state.$root.find('#q-ab-sched-start').val(firstWin ? msToTimeStr(firstWin.start) : '18:00');
    state.$root.find('#q-ab-sched-end').val(firstWin ? msToTimeStr(firstWin.end) : '21:00');
  }

  function buildScheduleObjFromVisual(silent) {
    var existingTz = (state.adblock && state.adblock.blockedServicesSchedule && state.adblock.blockedServicesSchedule.time_zone) || 'Local';
    var obj = { time_zone: existingTz };
    var startMs = timeStrToMs(state.$root.find('#q-ab-sched-start').val() || '18:00');
    var endMs = timeStrToMs(state.$root.find('#q-ab-sched-end').val() || '21:00');
    if (endMs <= startMs) {
      if (!silent) {
        Hive.ui.notify({
          title: tr('adblock.notify_invalid_window_title', 'Invalid Time Window'),
          message: tr('adblock.notify_invalid_window_msg', '"Allow Until" must be later than "Allow From" on the same day (e.g. 18:00 to 21:00).'),
          type: 'warning',
          displayTime: 4500
        });
      }
      return null;
    }
    SCHED_DAY_KEYS.forEach(function (dayKey) {
      if (state.$root.find('.q-ab-sched-day[data-day="' + dayKey + '"]').is(':checked')) {
        obj[dayKey] = { start: startMs, end: endMs };
      }
    });
    return obj;
  }

  function parseStatEntries(entries) {
    if (!Array.isArray(entries) || !entries.length) return [];
    var parsed = [];
    entries.forEach(function (entry) {
      var label = '';
      var num = NaN;
      if (entry && typeof entry === 'object') {
        label = entry.domain_or_ip || entry.domain || entry.client || entry.upstream || entry.name || '';
        ['count', 'value', 'hits', 'responses', 'avg_time'].some(function (key) {
          if (entry[key] !== undefined && entry[key] !== null) {
            num = Number(entry[key]);
            return true;
          }
          return false;
        });
        if (!label || !Number.isFinite(num)) {
          var keys = Object.keys(entry);
          if (keys.length === 1) {
            if (!label) label = keys[0];
            if (!Number.isFinite(num)) num = Number(entry[keys[0]]);
          } else {
            keys.some(function (key) {
              if (key === 'domain_or_ip' || key === 'name') return false;
              if (!label) label = key;
              if (!Number.isFinite(num) && Number.isFinite(Number(entry[key]))) num = Number(entry[key]);
              return Boolean(label && Number.isFinite(num));
            });
          }
        }
      } else if (entry) {
        label = String(entry);
      }
      if (label) {
        parsed.push({ label: String(label), value: Number.isFinite(num) ? num : 0 });
      }
    });
    parsed.sort(function (a, b) { return b.value - a.value; });
    return parsed.slice(0, 8);
  }

  function renderStatPanelList(entries, opts) {
    var esc = Hive.format.escapeHtml;
    var items = parseStatEntries(entries);
    if (!items.length) {
      return '<div class="q-ab-stat-empty">' + esc((opts && opts.emptyText) || tr('adblock.stats_no_data', 'No data recorded yet.')) + '</div>';
    }
    var maxVal = items.reduce(function (m, it) { return it.value > m ? it.value : m; }, 0);
    var fillCls = (opts && opts.fillClass) ? (' ' + opts.fillClass) : '';
    var isSeconds = Boolean(opts && opts.isSeconds);
    return (
      '<div class="q-ab-stat-list">' +
      items.map(function (it, idx) {
        var pct = maxVal > 0 ? Math.max(4, Math.min(100, Math.round((it.value / maxVal) * 100))) : 0;
        var formatted = isSeconds
          ? ((it.value * 1000).toFixed(1) + ' ms')
          : Hive.format.number(Math.round(it.value));
        return (
          '<div class="q-ab-stat-row">' +
          '  <div class="q-ab-stat-row-top">' +
          '    <span class="q-ab-stat-label-wrap">' +
          '      <span class="q-ab-stat-rank q-mono">#' + (idx + 1) + '</span>' +
          '      <span class="q-ab-stat-label q-mono" title="' + esc(it.label) + '">' + esc(it.label) + '</span>' +
          '    </span>' +
          '    <span class="q-ab-stat-val q-mono">' + esc(formatted) + '</span>' +
          '  </div>' +
          '  <div class="q-ab-stat-track"><div class="q-ab-stat-fill' + fillCls + '" style="width:' + pct + '%;"></div></div>' +
          '</div>'
        );
      }).join('') +
      '</div>'
    );
  }

  function renderStatistics() {
    if (!state.$root || !state.adblock) return;
    var stats = state.adblock.statistics || {};
    var panels = [
      { id: '#q-ab-stats-top-queried', badge: '#q-ab-stats-cnt-queried', data: stats.top_queried_domains, opts: { fillClass: 'is-info', emptyText: tr('adblock.stats_empty_queried', 'No DNS queries recorded.') } },
      { id: '#q-ab-stats-top-blocked', badge: '#q-ab-stats-cnt-blocked', data: stats.top_blocked_domains, opts: { fillClass: 'is-danger', emptyText: tr('adblock.stats_empty_blocked', 'No blocked domains recorded.') } },
      { id: '#q-ab-stats-top-clients', badge: '#q-ab-stats-cnt-clients', data: stats.top_clients, opts: { fillClass: '', emptyText: tr('adblock.stats_empty_clients', 'No client query activity recorded.') } },
      { id: '#q-ab-stats-upstreams', badge: '#q-ab-stats-cnt-upstreams', data: stats.top_upstreams_responses, opts: { fillClass: 'is-info', emptyText: tr('adblock.stats_empty_upstreams', 'No upstream resolver responses yet.') } },
      { id: '#q-ab-stats-upstream-time', badge: '#q-ab-stats-cnt-latency', data: stats.top_upstreams_avg_time, opts: { fillClass: 'is-warning', isSeconds: true, emptyText: tr('adblock.stats_empty_latency', 'No upstream latency samples yet.') } }
    ];
    panels.forEach(function (p) {
      var count = Array.isArray(p.data) ? Math.min(8, p.data.length) : 0;
      state.$root.find(p.id).html(renderStatPanelList(p.data, p.opts));
      state.$root.find(p.badge).text(count ? tr('adblock.stats_top_n', { count: count }, 'Top {count}') : '0');
    });
  }

  function formatServiceGroupBadge(grp) {
    if (grp === 'all') return tr('adblock.group_all', 'All Apps');
    if (grp === 'streaming') return tr('adblock.group_streaming', 'Streaming');
    if (grp === 'social_network') return tr('adblock.group_social', 'Social');
    if (grp === 'gaming') return tr('adblock.group_gaming', 'Gaming');
    if (grp === 'ai') return tr('adblock.group_ai', 'AI');
    if (grp === 'messenger') return tr('adblock.group_messenger', 'Messaging');
    if (grp === 'shopping') return tr('adblock.group_shopping', 'Shopping');
    if (grp === 'cdn') return 'CDN';
    if (grp === 'hosting') return tr('adblock.group_hosting', 'Hosting');
    if (grp === 'software') return tr('adblock.group_software', 'Software');
    if (grp === 'privacy') return tr('adblock.group_privacy', 'Privacy');
    if (grp === 'dating') return tr('adblock.group_dating', 'Dating');
    if (grp === 'gambling') return tr('adblock.group_gambling', 'Gambling');
    return grp ? grp.replace(/_/g, ' ') : tr('adblock.group_service', 'Service');
  }

  function renderBlockedServicesGrid() {
    if (!state.$root || !state.adblock) return;
    var esc = Hive.format.escapeHtml;
    var ab = state.adblock;
    var blockedSet = {};
    (ab.blockedServices || []).forEach(function (id) { blockedSet[id] = true; });

    var catalog = getServiceCatalog();
    var q = state.serviceSearch.toLowerCase();
    var grp = state.serviceGroup || 'all';
    var filtered = catalog.filter(function (s) {
      if (grp !== 'all' && s.group !== grp) return false;
      return !q || s.name.toLowerCase().indexOf(q) !== -1 || s.id.toLowerCase().indexOf(q) !== -1;
    });

    state.$root.find('[data-ab-count="services"]').text((ab.blockedServices || []).length);
    state.$root.find('.q-ab-grp-btn').each(function () {
      var $b = $(this);
      $b.toggleClass('primary', $b.attr('data-group') === grp).toggleClass('basic', $b.attr('data-group') !== grp);
    });

    var $grid = state.$root.find('#q-ab-services-grid');
    if (!filtered.length) {
      if (Hive.lazy) Hive.lazy.disconnect($grid);
      $grid.html('<div style="grid-column:1/-1;padding:24px;text-align:center;color:var(--q-text-muted);">' + esc(tr('adblock.services_empty', 'No services match the active filter.')) + '</div>');
      return;
    }

    function renderSvcCard(svc) {
      var isBlk = Boolean(blockedSet[svc.id]);
      var iconHtml = resolveServiceIconHtml(svc);
      var groupText = formatServiceGroupBadge(svc.group);
      return (
        '<div class="q-service-block-item' + (isBlk ? ' is-blocked' : '') + '" data-svc-card="' + esc(svc.id) + '" role="group" aria-label="' + esc(svc.name) + '">' +
        '  <div class="q-service-brand" style="cursor:pointer;">' +
        '    <span class="q-service-icon-badge" aria-hidden="true">' + iconHtml + '</span>' +
        '    <div style="min-width:0;">' +
        '      <div class="q-service-name">' + esc(svc.name) + '</div>' +
        '      <div class="q-mono q-text-muted" style="font-size:11px;text-transform:capitalize;">' + esc(groupText) + '</div>' +
        '    </div>' +
        '  </div>' +
        '  <div class="ui fitted toggle checkbox q-ab-svc-toggle" data-svc-id="' + esc(svc.id) + '">' +
        '    <input type="checkbox"' + (isBlk ? ' checked' : '') + ' aria-label="' + esc(tr('adblock.aria_block_service', { name: svc.name }, 'Block {name}')) + '"><label></label>' +
        '  </div>' +
        '</div>'
      );
    }

    if (Hive.lazy && Hive.lazy.renderGrid) {
      Hive.lazy.renderGrid($grid, filtered, renderSvcCard, {
        batchSize: 42,
        onBatchRendered: function (gridEl, $chunk) {
          var $scope = $chunk && $chunk.length ? $chunk : $(gridEl);
          $scope.find('.ui.checkbox').each(function () {
            if (!$(this).data('moduleCheckbox')) $(this).checkbox();
          });
          if (Hive.icons) Hive.icons.render(gridEl);
        }
      });
    } else {
      $grid.html(filtered.map(renderSvcCard).join(''));
      $grid.find('.ui.checkbox').checkbox();
      if (Hive.icons) Hive.icons.render($grid[0]);
    }
  }

  function renderSafetyAndClients() {
    if (!state.$root || !state.adblock) return;
    var esc = Hive.format.escapeHtml;
    var ab = state.adblock;
    var ss = ab.safeSearch || { enabled: false, google: true, youtube: true, bing: true, duckduckgo: true, yandex: true, pixabay: true, ecosia: true };

    $('#q-ab-sb-chk').checkbox(ab.safeBrowsing ? 'set checked' : 'set unchecked');
    $('#q-ab-parental-chk').checkbox(ab.parental ? 'set checked' : 'set unchecked');
    $('#q-ab-ss-enabled-chk').checkbox(ss.enabled ? 'set checked' : 'set unchecked');

    var engHtml = SAFESEARCH_ENGINE_KEYS
      .map(function (engKey) {
        var isOn = ss[engKey] !== false;
        var label = getSafeSearchEngineLabel(engKey);
        return (
          '<div class="q-service-block-item" style="' + (ss.enabled ? (isOn ? 'border-color:var(--q-primary-border);background:var(--q-primary-soft);' : '') : 'opacity:0.6;') + '">' +
          '  <div><div style="font-weight:600;color:var(--q-text);">' + esc(label) + '</div><div class="q-mono q-text-muted" style="font-size:11px;">' + esc(engKey) + '</div></div>' +
          '  <div class="ui fitted toggle checkbox q-ab-ss-eng' + (ss.enabled ? '' : ' disabled') + '" data-eng="' + esc(engKey) + '">' +
          '    <input type="checkbox"' + (isOn ? ' checked' : '') + (ss.enabled ? '' : ' disabled') + ' aria-label="' + esc(tr('adblock.aria_safesearch_engine', { engine: label }, 'SafeSearch {engine}')) + '"><label></label>' +
          '  </div>' +
          '</div>'
        );
      })
      .join('');
    state.$root.find('#q-ab-ss-engines-grid').html(engHtml);
    state.$root.find('#q-ab-ss-engines-grid .ui.checkbox').checkbox();

    var clients = ab.clients || [];
    state.$root.find('[data-ab-count="clients"]').text(clients.length);
    var cliRows = clients
      .map(function (c) {
        var badges = [];
        if (c.useGlobalSettings) {
          badges.push('<span class="ui mini label q-badge-square">' + esc(tr('adblock.badge_global_policy', 'Global Policy')) + '</span>');
        } else {
          if (c.filteringEnabled) badges.push('<span class="ui mini label q-status-info q-badge-square">DNSBL</span>');
          if (c.safebrowsingEnabled) badges.push('<span class="ui mini label q-status-success q-badge-square">' + esc(tr('adblock.badge_safebrowsing', 'SafeBrowsing')) + '</span>');
          if (c.parentalEnabled) badges.push('<span class="ui mini label q-status-warning q-badge-square">' + esc(tr('adblock.status_parental', 'Parental')) + '</span>');
          if (c.safesearchEnabled) badges.push('<span class="ui mini label q-status-info q-badge-square">SafeSearch</span>');
          if (!badges.length) badges.push('<span class="ui mini label q-badge-square">' + esc(tr('adblock.badge_unfiltered_bypass', 'Unfiltered Bypass')) + '</span>');
        }
        if (!c.useGlobalBlockedServices) {
          var appCnt = (c.blockedServices || []).length;
          badges.push('<span class="ui mini label q-status-danger q-badge-square">' + esc(tn('adblock.badge_custom_apps_blocked', appCnt, { count: appCnt }, '{count} Custom App Blocked', '{count} Custom Apps Blocked')) + '</span>');
        }
        if ((c.upstreams || []).length) badges.push('<span class="ui mini label q-badge-square">' + esc(tr('adblock.badge_custom_upstreams', 'Custom Upstreams')) + '</span>');
        if ((c.tags || []).length) badges.push('<span class="ui mini label q-badge-square">' + esc(c.tags.join(', ')) + '</span>');

        return (
          '<tr>' +
          '  <td><strong>' + esc(c.name) + '</strong></td>' +
          '  <td class="q-mono">' + esc((c.ids || []).join(', ')) + '</td>' +
          '  <td><div style="display:flex;gap:4px;flex-wrap:wrap;">' + badges.join('') + '</div></td>' +
          '  <td><div class="q-row-actions">' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-ab-client-edit" data-id="' + esc(c.id) + '" aria-label="' + esc(tr('adblock.aria_edit_client', { name: c.name }, 'Edit client profile {name}')) + '"><i data-lucide="pencil" class="q-icon q-icon-sm"></i></button>' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-ab-client-del" data-id="' + esc(c.id) + '" aria-label="' + esc(tr('adblock.aria_delete_client', { name: c.name }, 'Delete client profile {name}')) + '"><i data-lucide="trash-2" class="q-icon q-icon-sm q-text-danger"></i></button>' +
          '  </div></td>' +
          '</tr>'
        );
      })
      .join('');
    state.$root.find('#q-ab-clients-tbody').html(
      cliRows || '<tr><td colspan="4" style="text-align:center;padding:24px;color:var(--q-text-muted);">' + esc(tr('adblock.clients_empty', 'No per-client policies configured. All LAN & WireGuard devices use global settings.')) + '</td></tr>'
    );

    var autoRows = (ab.autoClients || []).map(function (client) {
      var ids = clientIdentifiers(client);
      var whoisOrg = (client.whois_info && (client.whois_info.orgname || client.whois_info.org)) || '';
      return '<tr><td><strong>' + esc(client.name || client.hostname || tr('adblock.unknown_client', 'Unknown client')) + '</strong><span class="q-rule-desc">' + esc(client.source || client.source_name || tr('adblock.detected_automatically', 'Detected automatically')) + '</span></td><td class="q-mono">' + esc(ids.join(', ')) + '</td><td class="q-mono">' + esc((client.mac || client.ip || '') + (whoisOrg ? ' · ' + whoisOrg : '')) + '</td></tr>';
    }).join('');
    state.$root.find('#q-ab-autoclients-tbody').html(autoRows || '<tr><td colspan="3" style="text-align:center;padding:16px;color:var(--q-text-muted);">' + esc(tr('adblock.autoclients_empty', 'No automatically detected clients reported by NetBee DNS.')) + '</td></tr>');

    var searchRows = state.clientSearchResults.map(function (client) {
      var ids = clientIdentifiers(client);
      return '<tr><td><strong>' + esc(client.name || client.hostname || (ids[0] || tr('adblock.col_client', 'Client'))) + '</strong></td><td class="q-mono">' + esc(ids.join(', ') || '—') + '</td><td>' + esc(client.source || client.source_name || tr('adblock.client_match', 'Client match')) + '</td></tr>';
    }).join('');
    state.$root.find('#q-ab-client-search-results').html(searchRows ? '<div class="q-table-wrap"><table class="ui very basic compact table"><thead><tr><th>' + esc(tr('adblock.col_client', 'Client')) + '</th><th>' + esc(tr('adblock.col_identifiers', 'Identifiers')) + '</th><th>' + esc(tr('adblock.col_source', 'Source')) + '</th></tr></thead><tbody>' + searchRows + '</tbody></table></div>' : '');
    if (Hive.icons) Hive.icons.render(state.$root[0]);
  }

  function renderQueryLog() {
    if (!state.$root || !state.adblock) return;
    var esc = Hive.format.escapeHtml;
    var q = state.querySearch.toLowerCase();
    var rows = (state.adblock.queryLog || []).filter(function (r) {
      if (state.queryAction === 'blocked' && r.action !== 'blocked') return false;
      if (state.queryAction === 'allowed' && r.action === 'blocked') return false;
      if (state.queryAction === 'rewritten' && r.action !== 'rewritten') return false;
      if (state.queryAction === 'allowlisted' && r.action !== 'allowlisted') return false;
      if (state.queryAction === 'blocked_service' && r.reason !== 'FilteredBlockedService') return false;
      if (q) {
        var ruleTxt = (r.rules || []).map(function (x) { return x.text; }).join(' ');
        var hay = (r.domain + ' ' + r.clientName + ' ' + r.clientIp + ' ' + r.source + ' ' + (r.upstream || '') + ' ' + (r.serviceName || '') + ' ' + ruleTxt).toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });

    var totalLoaded = (state.adblock.queryLog || []).length;
    var hasMore = Boolean(state.adblock && state.adblock.queryLogHasMore);
    var $loadMoreBtn = state.$root.find('#q-ab-qlog-load-more');
    $loadMoreBtn.prop('disabled', !hasMore);
    $loadMoreBtn.find('span').text(hasMore ? tr('adblock.btn_load_more', 'Load More (+20)') : tr('adblock.btn_all_loaded', 'All Loaded'));
    state.$root.find('#q-ab-qlog-count').text(
      rows.length === totalLoaded
        ? tn('adblock.qlog_showing_count', rows.length, { count: rows.length }, 'Showing {count} query', 'Showing {count} queries')
        : tr('adblock.qlog_showing_filtered', { shown: rows.length, total: totalLoaded }, 'Showing {shown} of {total} loaded queries')
    );

    var $tbody = state.$root.find('#q-ab-qlog-tbody');
    var openDetailsMap = {};
    $tbody.find('details[data-qlog-id][open]').each(function () {
      openDetailsMap[$(this).attr('data-qlog-id')] = true;
    });
    if (!rows.length) {
      if (Hive.lazy) Hive.lazy.disconnect($tbody);
      $tbody.html('<tr><td colspan="6" style="text-align:center;padding:24px;color:var(--q-text-muted);">' + esc(tr('adblock.qlog_empty', 'No DNS queries recorded matching the current filter.')) + '</td></tr>');
      return;
    }

    function renderQlogRow(r) {
      var isBlocked = r.action === 'blocked';
      var normDom = String(r.domain || '').toLowerCase();
      var canToggle = Boolean(normDom && normDom !== '—');
      var alreadyAllowed = canToggle && (state.adblock.allowlist || []).some(function (a) { return a.domain.toLowerCase() === normDom; });
      var alreadyBlocked = canToggle && (state.adblock.customBlocked || []).some(function (b) { return b.domain.toLowerCase() === normDom; });

      var actionBtn = !canToggle
        ? '<span class="q-text-muted">—</span>'
        : isBlocked
        ? (alreadyAllowed
            ? '<span class="ui mini label q-status-success">' + esc(tr('adblock.status_allowlisted', 'Allowlisted')) + '</span>'
            : '<button type="button" class="ui mini secondary button q-ab-quick-allow" data-domain="' + esc(r.domain) + '">' + esc(tr('adblock.btn_allow', 'Allow')) + '</button>')
        : (alreadyBlocked
            ? '<span class="ui mini label q-status-danger">' + esc(tr('adblock.status_blocked', 'Blocked')) + '</span>'
            : '<button type="button" class="ui mini basic negative button q-ab-quick-block" data-domain="' + esc(r.domain) + '">' + esc(tr('adblock.btn_block', 'Block')) + '</button>');

      var badge = formatQueryReasonBadge(r);
      var firstRule = Array.isArray(r.rules) && r.rules.length ? r.rules[0] : null;
      var filterLabel = '';
      if (r.serviceName) {
        filterLabel = tr('adblock.qlog_app_prefix', { name: r.serviceName }, 'App: {name}');
      } else if (firstRule) {
        var fName = firstRule.filterListId !== null ? resolveFilterName(firstRule.filterListId) : '';
        filterLabel = fName ? (fName + (firstRule.text ? ' · ' + firstRule.text : '')) : firstRule.text;
      } else if (r.upstream) {
        filterLabel = r.upstream;
      } else {
        filterLabel = badge.label;
      }

      var metaTags = [];
      if (r.cached) metaTags.push(tr('adblock.tag_cached', 'cached'));
      if (r.dnssec) metaTags.push('DNSSEC');
      if (r.rcode) metaTags.push(r.rcode);
      metaTags.push(r.latencyMs + ' ms');

      var answerPreview = '';
      if (Array.isArray(r.answers) && r.answers.length) {
        answerPreview = r.answers.slice(0, 3).map(function (a) {
          return (a.type ? a.type + ' ' : '') + a.value + (a.ttl !== null ? ' (TTL ' + a.ttl + 's)' : '');
        }).join(', ');
      }

      var detailParts = [];
      if (answerPreview) detailParts.push('<div><strong>' + esc(tr('adblock.qlog_detail_answer', 'Answer:')) + '</strong> <span class="q-mono">' + esc(answerPreview) + '</span></div>');
      if (firstRule && firstRule.text) detailParts.push('<div><strong>' + esc(tr('adblock.qlog_detail_rule', 'Rule:')) + '</strong> <code class="q-mono">' + esc(firstRule.text) + '</code>' + (firstRule.filterListId !== null ? ' (' + esc(resolveFilterName(firstRule.filterListId)) + ')' : '') + '</div>');
      if (r.upstream) detailParts.push('<div><strong>' + esc(tr('adblock.qlog_detail_upstream', 'Upstream:')) + '</strong> <span class="q-mono">' + esc(r.upstream) + '</span></div>');
      if (r.clientProto) detailParts.push('<div><strong>' + esc(tr('adblock.qlog_detail_protocol', 'Protocol:')) + '</strong> <span class="q-mono">' + esc(r.clientProto.toUpperCase()) + '</span></div>');
      if (r.timeRaw) detailParts.push('<div><strong>' + esc(tr('adblock.qlog_detail_timestamp', 'Timestamp:')) + '</strong> <span class="q-mono">' + esc(r.timeRaw) + '</span></div>');

      var isDetailOpen = Boolean(r.id && openDetailsMap[r.id]);
      var detailBlock = detailParts.length
        ? '<details data-qlog-id="' + esc(r.id || '') + '" style="margin-top:4px;"' + (isDetailOpen ? ' open' : '') + '><summary class="q-text-muted" style="cursor:pointer;font-size:11px;">' + esc(tr('adblock.qlog_details', 'Details')) + '</summary><div style="margin-top:4px;font-size:11.5px;display:flex;flex-direction:column;gap:2px;">' + detailParts.join('') + '</div></details>'
        : '';

      return (
        '<tr>' +
        '  <td class="q-mono q-text-muted" style="white-space:nowrap;font-size:11.5px;">' + esc(r.time) + '</td>' +
        '  <td><strong class="q-mono">' + esc(r.clientIp) + '</strong>' + (r.clientName && r.clientName !== r.clientIp ? '<span class="q-rule-desc">' + esc(r.clientName) + '</span>' : '') + '</td>' +
        '  <td class="q-mono"><strong>' + esc(r.domain) + '</strong> <span class="q-text-muted">(' + esc(r.type) + ')</span>' + detailBlock + '</td>' +
        '  <td><span class="ui label ' + badge.cls + '"><span class="q-status-dot ' + badge.dot + '"></span>' + esc(badge.label) + '</span></td>' +
        '  <td class="q-text-secondary" style="max-width:280px;overflow-wrap:anywhere;">' + esc(filterLabel) + '<span class="q-rule-desc q-mono">' + esc(metaTags.join(' · ')) + '</span></td>' +
        '  <td>' + actionBtn + '</td>' +
        '</tr>'
      );
    }

    if (Hive.lazy && Hive.lazy.renderTableRows) {
      Hive.lazy.renderTableRows($tbody, rows, renderQlogRow, {
        batchSize: 50,
        colspan: 6
      });
    } else {
      $tbody.html(rows.map(renderQlogRow).join(''));
    }
  }

  function renderAllTabs() {
    if (!state.$root || !state.adblock) return;
    var ab = state.adblock;
    var fmt = Hive.format;
    var esc = fmt.escapeHtml;

    state.$root.find('#q-ab-force-chk').checkbox(ab.forceDns ? 'set checked' : 'set unchecked');
    state.$root.find('#q-ab-force-status').text(ab.forceDns ? tr('adblock.force_dns_active', 'Active (:53 intercepted)') : tr('common.disabled', 'Disabled')).toggleClass('q-status-success', Boolean(ab.forceDns));
    $('#q-ab-filtering-enabled-chk').checkbox(ab.filteringEnabled !== false ? 'set checked' : 'set unchecked');
    if (!state.$root.find('#q-ab-filtering-form')[0] || !state.$root.find('#q-ab-filtering-form')[0].contains(document.activeElement)) {
      state.$root.find('#q-ab-filter-interval').val(ab.filteringInterval || 24);
    }
    var qlogCfg = ab.queryLogConfig || {};
    var statsCfg = ab.statsConfig || {};
    if (!state.$root.find('#q-ab-history-form')[0] || !state.$root.find('#q-ab-history-form')[0].contains(document.activeElement)) {
      state.$root.find('#q-ab-qlog-enabled-chk').checkbox(qlogCfg.enabled !== false ? 'set checked' : 'set unchecked');
      state.$root.find('#q-ab-qlog-interval').val(Math.max(1, Math.round(Number(qlogCfg.interval || 7776000000) / 86400000)));
      state.$root.find('#q-ab-qlog-anon-chk').checkbox(qlogCfg.anonymize_client_ip ? 'set checked' : 'set unchecked');
      state.$root.find('#q-ab-qlog-ignored-enabled-chk').checkbox(qlogCfg.ignored_enabled ? 'set checked' : 'set unchecked');
      state.$root.find('#q-ab-qlog-ignored').val((qlogCfg.ignored || []).join('\n'));
      state.$root.find('#q-ab-stats-enabled-chk').checkbox(statsCfg.enabled !== false ? 'set checked' : 'set unchecked');
      state.$root.find('#q-ab-stats-interval').val(Math.max(1, Math.round(Number(statsCfg.interval || 86400000) / 86400000)));
      state.$root.find('#q-ab-stats-ignored-enabled-chk').checkbox(statsCfg.ignored_enabled ? 'set checked' : 'set unchecked');
      state.$root.find('#q-ab-stats-ignored').val((statsCfg.ignored || []).join('\n'));
    }
    if (!state.$root.find('#q-ab-schedule-form')[0] || !state.$root.find('#q-ab-schedule-form')[0].contains(document.activeElement)) {
      var schedObj = ab.blockedServicesSchedule || { time_zone: 'Local' };
      state.$root.find('#q-ab-blocked-schedule').val(JSON.stringify(schedObj, null, 2));
      syncVisualScheduleFromObj(schedObj);
    }
    state.$root.find('[data-ab-count="feeds"]').text((ab.feeds || []).length);
    state.$root.find('[data-ab-count="rules"]').text((ab.customBlocked || []).length + (ab.allowlist || []).length);
    updateKpis();

    var feedRows = (ab.feeds || [])
      .map(function (f) {
        return (
          '<tr class="' + (f.enabled ? '' : 'q-rule-disabled') + '">' +
          '  <td><strong>' + esc(f.name) + (f.whitelist ? ' <span class="ui mini label q-status-success q-badge-square">' + esc(tr('adblock.badge_whitelist', 'Whitelist')) + '</span>' : '') + '</strong><span class="q-rule-desc q-mono">' + esc(f.url) + '</span></td>' +
          '  <td class="q-mono">' + fmt.number(f.domains) + '</td>' +
          '  <td class="q-mono q-text-muted">' + esc(f.lastUpdated) + '</td>' +
          '  <td><div class="ui fitted toggle checkbox q-ab-feed-toggle" data-id="' + esc(f.id) + '"><input type="checkbox"' + (f.enabled ? ' checked' : '') + ' aria-label="' + esc(tr('adblock.aria_toggle_feed', { name: f.name }, 'Toggle feed {name}')) + '"><label></label></div></td>' +
          '  <td><div class="q-row-actions">' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-ab-feed-edit" data-id="' + esc(f.id) + '" aria-label="' + esc(tr('adblock.aria_edit_feed', { name: f.name }, 'Edit filter list {name}')) + '"><i data-lucide="pencil" class="q-icon q-icon-sm"></i></button>' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-ab-feed-del" data-id="' + esc(f.id) + '" aria-label="' + esc(tr('adblock.aria_remove_feed', { name: f.name }, 'Remove filter list {name}')) + '"><i data-lucide="trash-2" class="q-icon q-icon-sm q-text-danger"></i></button>' +
          '  </div></td>' +
          '</tr>'
        );
      })
      .join('');
    state.$root.find('#q-ab-feeds-tbody').html(feedRows || '<tr><td colspan="5" style="text-align:center;padding:24px;color:var(--q-text-muted);">' + esc(tr('adblock.feeds_empty', 'No blocklist feeds configured.')) + '</td></tr>');

    var blkRows = (ab.customBlocked || [])
      .map(function (r) {
        return (
          '<tr>' +
          '  <td class="q-mono"><strong>' + esc(r.domain) + '</strong><span class="q-rule-desc">' + esc(r.reason) + '</span></td>' +
          '  <td class="q-mono q-text-muted">' + esc(r.addedAt) + '</td>' +
          '  <td><button type="button" class="ui mini icon button q-btn-ghost q-ab-rule-del" data-list="block" data-id="' + esc(r.id) + '" aria-label="' + esc(tr('adblock.aria_delete_blocked_domain', 'Delete blocked domain')) + '"><i data-lucide="trash-2" class="q-icon q-icon-sm q-text-danger"></i></button></td>' +
          '</tr>'
        );
      })
      .join('');
    state.$root.find('#q-ab-blk-tbody').html(blkRows || '<tr><td colspan="3" style="text-align:center;padding:20px;color:var(--q-text-muted);">' + esc(tr('adblock.custom_blocked_empty', 'No custom blocked domains.')) + '</td></tr>');

    var alwRows = (ab.allowlist || [])
      .map(function (r) {
        return (
          '<tr>' +
          '  <td class="q-mono"><strong>' + esc(r.domain) + '</strong><span class="q-rule-desc">' + esc(r.reason) + '</span></td>' +
          '  <td class="q-mono q-text-muted">' + esc(r.addedAt) + '</td>' +
          '  <td><button type="button" class="ui mini icon button q-btn-ghost q-ab-rule-del" data-list="allow" data-id="' + esc(r.id) + '" aria-label="' + esc(tr('adblock.aria_delete_allowlist_domain', 'Delete allowlist domain')) + '"><i data-lucide="trash-2" class="q-icon q-icon-sm q-text-danger"></i></button></td>' +
          '</tr>'
        );
      })
      .join('');
    state.$root.find('#q-ab-alw-tbody').html(alwRows || '<tr><td colspan="3" style="text-align:center;padding:20px;color:var(--q-text-muted);">' + esc(tr('adblock.allowlist_empty', 'No allowlist exceptions configured.')) + '</td></tr>');
    var $advancedRules = state.$root.find('#q-ab-advanced-rules');
    if (!$advancedRules.length || !$advancedRules[0].contains(document.activeElement)) {
      var combined = Hive.services.adblock.getCombinedUserRules(ab);
      $advancedRules.val(combined.join('\n'));
    }

    renderBlockedServicesGrid();
    renderSafetyAndClients();
    renderStatistics();
    renderQueryLog();

    if (Hive.icons) Hive.icons.render();
    state.$root.find('#q-ab-feeds-tbody .ui.checkbox').checkbox();
  }

  function syncClientModalSections() {
    var useGlobal = $('#q-ab-cglobal').is(':checked');
    $('#q-ab-cpolicy-overrides').css('opacity', useGlobal ? '0.5' : '1');
    $('#q-ab-cpolicy-overrides input').prop('disabled', useGlobal);

    var useGlobSvc = $('#q-ab-cglobsvc').is(':checked');
    $('#q-ab-csvcs-dd').toggleClass('disabled', useGlobSvc);
  }

  function openClientModal(id) {
    state.editingClientId = id || null;
    var c = id && state.adblock && state.adblock.clients
      ? state.adblock.clients.find(function (x) { return x.id === id; })
      : null;

    var esc = Hive.format.escapeHtml;
    var st = Hive.store ? Hive.store.getState() : {};
    var devItems = ['<div class="item" data-value="">' + esc(tr('adblock.client_quick_pick_placeholder', 'Select DHCP / Static / Active LAN host...')) + '</div>'];
    var seen = {};
    ((st.dhcp && st.dhcp.reservations) || []).forEach(function (r) {
      if (r.ip && !seen[r.ip]) {
        seen[r.ip] = true;
        devItems.push('<div class="item" data-value="' + esc(r.ip) + '" data-host="' + esc(r.hostname) + '"><strong>' + esc(r.hostname) + '</strong> — <span class="q-mono">' + esc(r.ip) + '</span></div>');
      }
    });
    ((st.dhcp && st.dhcp.leases) || []).forEach(function (l) {
      if (l.ip && !seen[l.ip]) {
        seen[l.ip] = true;
        devItems.push('<div class="item" data-value="' + esc(l.ip) + '" data-host="' + esc(l.hostname) + '"><strong>' + esc(l.hostname) + '</strong> — <span class="q-mono">' + esc(l.ip) + '</span></div>');
      }
    });
    ((state.adblock && state.adblock.autoClients) || []).forEach(function (ac) {
      if (ac.ip && !seen[ac.ip]) {
        seen[ac.ip] = true;
        devItems.push('<div class="item" data-value="' + esc(ac.ip) + '" data-host="' + esc(ac.name || '') + '"><span class="q-mono">' + esc(ac.ip) + '</span>' + (ac.name ? ' — ' + esc(ac.name) : '') + '</div>');
      }
    });
    var $devDd = $('#q-ab-cdev-dd');
    $devDd.find('.menu').html(devItems.join(''));
    $devDd.dropdown({
      onChange: function (val, _text, $choice) {
        if (!val) return;
        $('#q-ab-cids').val(val);
        if (!$.trim($('#q-ab-cname').val()) && $choice && $choice.attr('data-host')) {
          $('#q-ab-cname').val($choice.attr('data-host'));
        }
      }
    }).dropdown('clear');

    var svcMenu = getServiceCatalog()
      .map(function (s) {
        return '<div class="item" data-value="' + esc(s.id) + '"><span style="display:inline-flex;align-items:center;gap:8px;"><span style="width:15px;height:15px;display:inline-flex;align-items:center;">' + resolveServiceIconHtml(s) + '</span><span>' + esc(s.name) + '</span></span></div>';
      })
      .join('');
    var $svcDd = $('#q-ab-csvcs-dd');
    $svcDd.find('.menu').html(svcMenu);
    if (Hive.icons) Hive.icons.render($svcDd[0]);
    if (!$svcDd.data('moduleDropdown')) $svcDd.dropdown();
    $svcDd.dropdown('refresh').dropdown('clear');
    if (c && Array.isArray(c.blockedServices) && c.blockedServices.length) {
      $svcDd.dropdown('set selected', c.blockedServices);
    }

    $('#q-ab-client-heading').text(c ? tr('adblock.modal_edit_client_title', 'Edit Client DNS Profile') : tr('adblock.modal_add_client_title', 'Add Client DNS Profile'));
    $('#q-ab-cname').val(c ? c.name : '');
    $('#q-ab-cids').val(c ? (c.ids || []).join(', ') : '');
    $('#q-ab-cglobal-chk').checkbox(c ? (c.useGlobalSettings ? 'set checked' : 'set unchecked') : 'set unchecked');
    $('#q-ab-cfilt-chk').checkbox(!c || c.filteringEnabled ? 'set checked' : 'set unchecked');
    $('#q-ab-csb-chk').checkbox(c ? (c.safebrowsingEnabled ? 'set checked' : 'set unchecked') : 'set checked');
    $('#q-ab-cpar-chk').checkbox(c ? (c.parentalEnabled ? 'set checked' : 'set unchecked') : 'set checked');
    $('#q-ab-css-chk').checkbox(c ? (c.safesearchEnabled ? 'set checked' : 'set unchecked') : 'set checked');
    $('#q-ab-cglobsvc-chk').checkbox(!c || c.useGlobalBlockedServices ? 'set checked' : 'set unchecked');
    $('#q-ab-cupstreams').val(c && Array.isArray(c.upstreams) ? c.upstreams.join('\n') : '');
    $('#q-ab-ctags').val(c && Array.isArray(c.tags) ? c.tags.join(', ') : '');
    $('#q-ab-csafesearch').val(c && c.safeSearch ? JSON.stringify(c.safeSearch, null, 2) : '');
    $('#q-ab-cignore-qlog-chk').checkbox(c && c.ignoreQueryLog ? 'set checked' : 'set unchecked');
    $('#q-ab-cignore-stats-chk').checkbox(c && c.ignoreStatistics ? 'set checked' : 'set unchecked');
    $('#q-ab-cupcache-chk').checkbox(c && c.upstreamsCacheEnabled ? 'set checked' : 'set unchecked');
    $('#q-ab-cupcache-size').val(c && c.upstreamsCacheSize ? c.upstreamsCacheSize : 0);
    $('#q-ab-cschedule').val(JSON.stringify(c && c.blockedServicesSchedule || { time_zone: 'Local' }, null, 2));
    syncClientModalSections();

    $('#q-ab-cname-field, #q-ab-cids-field').removeClass('error');
    $('#q-ab-cname-err, #q-ab-cids-err').attr('hidden', true);
    Hive.ui.openModal('#q-ab-client-modal');
  }

  function saveClientModal() {
    var name = $.trim($('#q-ab-cname').val());
    var ids = String($('#q-ab-cids').val() || '')
      .split(',')
      .map(function (s) { return $.trim(s); })
      .filter(Boolean);
    var useGlobal = $('#q-ab-cglobal').is(':checked');
    var useGlobSvc = $('#q-ab-cglobsvc').is(':checked');
    var rawSvcs = String($('#q-ab-csvcs').val() || '');
    var blockedServices = rawSvcs ? rawSvcs.split(',').map(function (s) { return $.trim(s); }).filter(Boolean) : [];

    var ok = true;
    $('#q-ab-cname-field, #q-ab-cids-field').removeClass('error');
    $('#q-ab-cname-err').text(tr('adblock.client_name_err', 'Enter a profile name (1–64 chars).')).attr('hidden', true);
    $('#q-ab-cids-err').attr('hidden', true);

    if (!name || name.length > 64) {
      $('#q-ab-cname-field').addClass('error');
      $('#q-ab-cname-err').removeAttr('hidden');
      ok = false;
    }
    if (!ids.length || ids.length > 16 || !ids.every(validClientIdentifier)) {
      $('#q-ab-cids-field').addClass('error');
      $('#q-ab-cids-err').removeAttr('hidden');
      ok = false;
    }
    if (!ok) return;

    var clientUpstreams = String($('#q-ab-cupstreams').val() || '').split('\n').map(function (line) { return $.trim(line); }).filter(Boolean);
    var clientTags = String($('#q-ab-ctags').val() || '').split(',').map(function (tag) { return $.trim(tag); }).filter(Boolean);
    var safeSearchPolicy = null;
    var blockedServicesSchedule;
    try {
      blockedServicesSchedule = JSON.parse($('#q-ab-cschedule').val() || '{"time_zone":"Local"}');
      if (!blockedServicesSchedule || typeof blockedServicesSchedule !== 'object' || Array.isArray(blockedServicesSchedule)) throw new Error(tr('adblock.err_schedule_json_object', 'Schedule must be a JSON object.'));
    } catch (scheduleErr) {
      Hive.ui.notify({ title: tr('adblock.notify_invalid_client_schedule_title', 'Invalid Client Schedule'), message: scheduleErr.message || tr('adblock.err_invalid_schedule_json', 'Enter a valid schedule JSON object.'), type: 'error' });
      return;
    }
    var safeSearchRaw = $.trim($('#q-ab-csafesearch').val());
    var ssToggle = $('#q-ab-css').is(':checked');
    if (safeSearchRaw) {
      try {
        safeSearchPolicy = JSON.parse(safeSearchRaw);
        if (!safeSearchPolicy || typeof safeSearchPolicy !== 'object' || Array.isArray(safeSearchPolicy)) throw new Error(tr('adblock.err_expected_json_object', 'Expected a JSON object.'));
        // Keep the top-level Enforce SafeSearch toggle authoritative on save
        safeSearchPolicy.enabled = ssToggle;
      } catch (err) {
        Hive.ui.notify({ title: tr('adblock.notify_invalid_safesearch_title', 'Invalid SafeSearch Policy'), message: err.message || tr('adblock.err_enter_json_object', 'Enter a valid JSON object.'), type: 'error' });
        return;
      }
    }

    Hive.services.adblock
      .saveClient({
        id: state.editingClientId,
        name: name,
        ids: ids,
        useGlobalSettings: useGlobal,
        filteringEnabled: $('#q-ab-cfilt').is(':checked'),
        safebrowsingEnabled: $('#q-ab-csb').is(':checked'),
        parentalEnabled: $('#q-ab-cpar').is(':checked'),
        safesearchEnabled: ssToggle,
        useGlobalBlockedServices: useGlobSvc,
        blockedServices: useGlobSvc ? [] : blockedServices,
        upstreams: clientUpstreams,
        tags: clientTags,
        safeSearch: safeSearchPolicy,
        ignoreQueryLog: $('#q-ab-cignore-qlog').is(':checked'),
        ignoreStatistics: $('#q-ab-cignore-stats').is(':checked'),
        upstreamsCacheEnabled: $('#q-ab-cupcache').is(':checked'),
        upstreamsCacheSize: Math.max(0, Number($('#q-ab-cupcache-size').val()) || 0),
        blockedServicesSchedule: blockedServicesSchedule
      })
      .then(function (res) {
        if (res && res.ok === false) {
          $('#q-ab-cname-field').addClass('error');
          $('#q-ab-cname-err').text(res.reason || tr('adblock.err_duplicate_client_name', 'Duplicate client name.')).removeAttr('hidden');
          return;
        }
        $('#q-ab-client-modal').modal('hide');
        Hive.ui.notify({
          title: state.editingClientId ? tr('adblock.notify_client_updated_title', 'Client Profile Updated') : tr('adblock.notify_client_saved_title', 'Client Profile Saved'),
          message: tr('adblock.notify_queued_pending', { name: name }, '"{name}" queued in pending changes.'),
          type: 'success'
        });
      }).catch(function (err) {
        Hive.ui.notify({ title: tr('adblock.notify_client_save_failed_title', 'Client Profile Save Failed'), message: err.message || tr('adblock.notify_client_save_failed_msg', 'Could not stage client profile.'), type: 'error' });
      });
  }

  function openFeedModal(id) {
    state.editingFeedId = id || null;
    var f = id && state.adblock && state.adblock.feeds
      ? state.adblock.feeds.find(function (x) { return x.id === id; })
      : null;
    $('#q-ab-feed-heading').text(f ? tr('adblock.modal_edit_feed_title', 'Edit Filter List') : tr('adblock.modal_add_feed_title_short', 'Add Filter List'));
    $('#q-ab-fname').val(f ? f.name : '');
    $('#q-ab-furl').val(f ? f.url : '');
    $('#q-ab-fwhitelist-chk').checkbox(f && f.whitelist ? 'set checked' : 'set unchecked');
    $('#q-ab-fname-field, #q-ab-furl-field').removeClass('error');
    $('#q-ab-fname-err').text(tr('adblock.feed_name_err', 'Enter a filter list name.')).attr('hidden', true);
    $('#q-ab-furl-err').text(tr('adblock.feed_url_err', 'Enter a valid http:// or https:// URL.')).attr('hidden', true);
    Hive.ui.openModal('#q-ab-feed-modal');
  }

  function saveFeedModal() {
    var name = $.trim($('#q-ab-fname').val());
    var url = $.trim($('#q-ab-furl').val());
    var ok = true;
    $('#q-ab-fname-field, #q-ab-furl-field').removeClass('error');
    $('#q-ab-fname-err, #q-ab-furl-err').attr('hidden', true);
    if (!name) { $('#q-ab-fname-field').addClass('error'); $('#q-ab-fname-err').removeAttr('hidden'); ok = false; }
    if (!Hive.validators.isHttpUrl(url)) { $('#q-ab-furl-field').addClass('error'); $('#q-ab-furl-err').text(tr('adblock.feed_url_err', 'Enter a valid http:// or https:// URL.')).removeAttr('hidden'); ok = false; }
    if (!ok) return;

    Hive.services.adblock.saveFeed({ id: state.editingFeedId, name: name, url: url, whitelist: $('#q-ab-fwhitelist').is(':checked') }).then(function (res) {
      if (res && res.ok === false) {
        $('#q-ab-furl-field').addClass('error');
        $('#q-ab-furl-err').text(res.reason || tr('adblock.err_duplicate_feed_url', 'Duplicate filter URL.')).removeAttr('hidden');
        return;
      }
      $('#q-ab-feed-modal').modal('hide');
      Hive.ui.notify({
        title: state.editingFeedId ? tr('adblock.notify_feed_updated_title', 'Filter List Updated') : tr('adblock.notify_feed_saved_title', 'Filter List Saved'),
        message: tr('adblock.notify_queued_pending', { name: name }, '"{name}" queued in pending changes.'),
        type: 'success'
      });
    }).catch(function (err) {
      Hive.ui.notify({ title: tr('adblock.notify_feed_save_failed_title', 'Filter List Save Failed'), message: err.message || tr('adblock.notify_feed_save_failed_msg', 'Could not stage filter list.'), type: 'error' });
    });
  }

  function saveRuleModal() {
    var selectedType = $('#q-ab-rtype').val() || 'block';
    var parsed = normalizeRuleDomainInput($('#q-ab-rdom').val(), selectedType);
    var reason = $.trim($('#q-ab-rreason').val());
    $('#q-ab-rdom-field').removeClass('error');
    $('#q-ab-rdom-err').text(tr('adblock.rule_domain_err_detailed', 'Enter a valid domain (e.g. ads.example.com, *.example.com, or ||domain^).')).attr('hidden', true);

    if (!parsed.valid) {
      $('#q-ab-rdom-field').addClass('error');
      $('#q-ab-rdom-err').removeAttr('hidden');
      return;
    }

    Hive.services.adblock.addRule(parsed.listType, { domain: parsed.domain, reason: reason }).then(function (res) {
      if (!res.ok) {
        $('#q-ab-rdom-field').addClass('error');
        $('#q-ab-rdom-err').text(res.reason).removeAttr('hidden');
        return;
      }
      $('#q-ab-rule-modal').modal('hide');
      $('#q-ab-tabs-ctx .ui.menu .item[data-tab="rules"]').tab('change tab', 'rules');
      Hive.ui.notify({
        title: parsed.listType === 'allow' ? tr('adblock.notify_allow_rule_saved_title', 'Allowlist Rule Saved') : tr('adblock.notify_block_rule_saved_title', 'Block Rule Saved'),
        message: tr('adblock.notify_domain_queued_commit', { domain: parsed.domain }, '{domain} queued for commit.'),
        type: 'success'
      });
    }).catch(function (err) {
      notifyActionError(tr('adblock.notify_rule_save_failed_title', 'Rule Save Failed'), err);
    });
  }

  function renderCheckHostResult(host, response) {
    var esc = Hive.format.escapeHtml;
    var res = response && typeof response === 'object' ? response : {};
    var reason = String(res.reason || 'NotFilteredNotFound');
    var isBlocked = reason.indexOf('Filtered') === 0;
    var isRewrite = reason.indexOf('Rewrite') === 0;

    var reasonLabels = {
      NotFilteredNotFound: tr('adblock.check_reason_allowed', 'Allowed (Not Filtered)'),
      NotFilteredWhiteList: tr('adblock.check_reason_allowlist', 'Allowed (Allowlist)'),
      NotFilteredError: tr('adblock.check_reason_error', 'Allowed (Filter Error)'),
      FilteredBlackList: tr('adblock.check_reason_blacklist', 'Blocked (Filter List)'),
      FilteredSafeBrowsing: tr('adblock.check_reason_safebrowsing', 'Blocked (Safe Browsing)'),
      FilteredParental: tr('adblock.check_reason_parental', 'Blocked (Parental Control)'),
      FilteredInvalid: tr('adblock.check_reason_invalid', 'Blocked (Invalid)'),
      FilteredSafeSearch: tr('adblock.check_reason_safesearch', 'Blocked (SafeSearch)'),
      FilteredBlockedService: tr('adblock.check_reason_blocked_service', 'Blocked (Blocked Service)'),
      Rewrite: tr('adblock.check_reason_rewrite', 'Rewritten (DNS Rewrite)'),
      RewriteEtcHosts: tr('adblock.check_reason_hosts', 'Rewritten (/etc/hosts)'),
      RewriteRule: tr('adblock.check_reason_rule', 'Rewritten (Custom Rule)')
    };
    var statusLabel = reasonLabels[reason] || reason;
    var badgeClass = isBlocked ? 'q-status-danger' : (isRewrite ? 'q-status-info' : 'q-status-success');
    var dotClass = isBlocked ? 'is-danger' : (isRewrite ? 'is-info' : 'is-success');

    var rules = [];
    if (res.rule) rules.push(String(res.rule));
    if (Array.isArray(res.rules)) {
      res.rules.forEach(function (entry) {
        if (entry && entry.text && rules.indexOf(String(entry.text)) === -1) {
          rules.push(String(entry.text));
        }
      });
    }

    var filterIds = [];
    if (res.filter_id !== undefined && res.filter_id !== null && (Number(res.filter_id) !== 0 || rules.length)) {
      filterIds.push(String(res.filter_id));
    }
    if (Array.isArray(res.rules)) {
      res.rules.forEach(function (entry) {
        if (entry && entry.filter_list_id !== undefined && entry.filter_list_id !== null) {
          var fid = String(entry.filter_list_id);
          if (filterIds.indexOf(fid) === -1) filterIds.push(fid);
        }
      });
    }

    var metaRows = [];
    if (rules.length) {
      metaRows.push('<div><span class="q-text-muted">' + esc(tr('adblock.check_matched_rule', 'Matched Rule:')) + '</span> <code class="q-mono">' + esc(rules.join(', ')) + '</code></div>');
    }
    if (filterIds.length) {
      var filterLabels = filterIds.map(function (fid) {
        var resolved = resolveFilterName(fid);
        return resolved ? (resolved + ' (#' + fid + ')') : ('#' + fid);
      });
      metaRows.push('<div><span class="q-text-muted">' + esc(tr('adblock.check_filter_source', 'Filter Source:')) + '</span> <span class="q-mono">' + esc(filterLabels.join(', ')) + '</span></div>');
    }
    if (res.service_name) {
      metaRows.push('<div><span class="q-text-muted">' + esc(tr('adblock.check_service', 'Service:')) + '</span> <strong>' + esc(res.service_name) + '</strong></div>');
    }
    if (res.cname) {
      metaRows.push('<div><span class="q-text-muted">CNAME:</span> <span class="q-mono">' + esc(res.cname) + '</span></div>');
    }
    if (Array.isArray(res.ip_addrs) && res.ip_addrs.length) {
      metaRows.push('<div><span class="q-text-muted">' + esc(tr('adblock.check_ip_addresses', 'IP Addresses:')) + '</span> <span class="q-mono">' + esc(res.ip_addrs.join(', ')) + '</span></div>');
    }

    // Cross-check if any resolved IP (from check_host or recent query log) is blocked by a Layer-3/4 Firewall rule
    var fwBlockedNotes = [];
    var fwRules = (Hive.store && Hive.store.getState().firewallRules) || [];
    var candidateIps = Array.isArray(res.ip_addrs) ? res.ip_addrs.slice() : [];
    if (!candidateIps.length && state.adblock && Array.isArray(state.adblock.queryLog)) {
      var hostLow = String(host || '').toLowerCase();
      state.adblock.queryLog.some(function (qRow) {
        if (String(qRow.domain || '').toLowerCase() === hostLow && Array.isArray(qRow.answers) && qRow.answers.length) {
          qRow.answers.forEach(function (a) {
            if (a && a.value && (a.type === 'A' || a.type === 'AAAA') && candidateIps.indexOf(a.value) === -1) {
              candidateIps.push(a.value);
            }
          });
          return true;
        }
        return false;
      });
    }
    if (candidateIps.length && fwRules.length && Hive.validators && Hive.validators.ipMatchesRuleTarget) {
      var aliases = (Hive.store && Hive.store.getState().aliases) || {};
      candidateIps.forEach(function (ip) {
        fwRules.forEach(function (fr) {
          if (!fr || !fr.enabled || (fr.action !== 'block' && fr.action !== 'reject')) return;
          if (!fr.destination || String(fr.destination).toLowerCase() === 'any') return;
          if (Hive.validators.ipMatchesRuleTarget(ip, fr.destination, aliases)) {
            var note = tr('adblock.check_fw_rule_note', { ip: ip, rule: fr.description || fr.id }, '{ip} (Firewall rule: {rule})');
            if (fwBlockedNotes.indexOf(note) === -1) fwBlockedNotes.push(note);
          }
        });
      });
    }
    if (fwBlockedNotes.length) {
      metaRows.push(
        '<div style="margin-top:4px;padding:6px 10px;border-radius:var(--q-radius-sm);background:var(--q-surface);border:1px solid var(--q-border-subtle);font-size:12px;">' +
        '  <span class="ui mini label q-status-warning" style="margin-right:6px;">' + esc(tr('adblock.check_l3_l4_firewall', 'L3/L4 Firewall')) + '</span>' +
        '  <span>' + esc(tr('adblock.check_fw_blocked_prefix', 'Resolved IP blocked at packet layer:')) + ' <strong class="q-mono">' + esc(fwBlockedNotes.join(', ')) + '</strong>. ' + esc(tr('adblock.check_fw_blocked_suffix', 'DNS lookup itself stays allowed unless blocked in AdBlock.')) + '</span>' +
        '</div>'
      );
    }

    return (
      '<div style="padding:12px 14px;border-radius:var(--q-radius-sm);border:1px solid var(--q-border-subtle);background:var(--q-elevated);">' +
      '  <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;">' +
      '    <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">' +
      '      <span class="ui label ' + badgeClass + '"><span class="q-status-dot ' + dotClass + '"></span>' + esc(statusLabel) + '</span>' +
      '      <strong class="q-mono">' + esc(host) + '</strong>' +
      '    </div>' +
      '    <span class="q-mono q-text-muted" style="font-size:12px;">' + esc(reason) + '</span>' +
      '  </div>' +
      (metaRows.length ? '  <div style="margin-top:8px;display:flex;flex-direction:column;gap:4px;font-size:13px;">' + metaRows.join('') + '</div>' : '') +
      '  <details style="margin-top:10px;"><summary class="q-text-muted" style="cursor:pointer;">' + esc(tr('adblock.check_raw_response', 'Raw response')) + '</summary><pre class="q-mono" style="white-space:pre-wrap;overflow:auto;margin:6px 0 0;">' + esc(JSON.stringify(res, null, 2)) + '</pre></details>' +
      '</div>'
    );
  }

  function loadAndRender() {
    var token = state.mountToken;
    Hive.services.adblock.getOverview().then(function (data) {
      if (!state.$root || token !== state.mountToken) return;
      state.adblock = data;
      renderAllTabs();
    }).catch(function (err) {
      if (state.$root && token === state.mountToken) notifyActionError(tr('adblock.notify_refresh_failed_title', 'AdBlock Refresh Failed'), err);
    });
  }

  function mount($container) {
    state.mountToken += 1;
    var token = state.mountToken;
    state.$root = $container;
    state.serviceSearch = '';
    state.serviceGroup = 'all';
    state.querySearch = '';
    state.queryAction = 'all';
    state.queryLivePolling = true;
    stopQueryLivePolling();
    state.clientSearchResults = [];
    cleanupDetachedModals();

    if (Hive.lazy && typeof Hive.lazy.loadScript === 'function' && !Hive.serviceCatalog) {
      Hive.lazy.loadScript('assets/js/data/service-catalog.js').then(function () {
        if (state.$root && token === state.mountToken && state.adblock) {
          renderBlockedServicesGrid();
        }
      }).catch(function () {});
    }

    Hive.services.adblock.getOverview().then(function (data) {
      if (!state.$root || token !== state.mountToken) return;
      state.adblock = data;
      var esc = Hive.format.escapeHtml;

      var groupPillsHtml = SERVICE_GROUP_KEYS.map(function (gKey) {
        var active = gKey === state.serviceGroup;
        return '<button type="button" class="ui mini ' + (active ? 'primary' : 'basic') + ' button q-ab-grp-btn" data-group="' + esc(gKey) + '">' + esc(formatServiceGroupBadge(gKey)) + '</button>';
      }).join('');

      var html =
        '<div class="q-page-header">' +
        '  <div>' +
        '    <h1 class="q-page-title">' + esc(tr('adblock.page_title', 'Ad/Tracker Block')) + '</h1>' +
        '    <p class="q-page-subtitle">' + esc(tr('adblock.page_subtitle', 'Block ads, trackers, and apps network-wide with per-device profiles and live DNS query logs.')) + '</p>' +
        '  </div>' +
        '  <div class="q-page-actions" style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">' +
        '    <span id="q-ab-header-pill"></span>' +
        '    <div id="q-ab-quick-pause-wrap" style="display:inline-flex;align-items:center;gap:6px;flex-wrap:wrap;">' +
        '      <button type="button" class="ui mini secondary button q-ab-instant-pause-btn" data-pause-ms="900000" title="' + esc(tr('adblock.pause_15m_title', 'Immediately pause ad blocking for 15 minutes')) + '"><i data-lucide="pause" class="q-icon q-icon-sm"></i><span>' + esc(tr('adblock.btn_pause_15m', 'Pause 15m')) + '</span></button>' +
        '      <button type="button" class="ui mini secondary button q-ab-instant-pause-btn" data-pause-ms="3600000" title="' + esc(tr('adblock.pause_1h_title', 'Immediately pause ad blocking for 1 hour')) + '"><i data-lucide="clock" class="q-icon q-icon-sm"></i><span>' + esc(tr('adblock.btn_pause_1h', 'Pause 1h')) + '</span></button>' +
        '      <button type="button" class="ui mini basic button q-ab-instant-pause-btn" data-pause-ms="0" title="' + esc(tr('adblock.pause_indef_title', 'Pause ad blocking until manually resumed')) + '"><i data-lucide="pause-circle" class="q-icon q-icon-sm"></i><span>' + esc(tr('adblock.btn_pause_indef', 'Pause Indefinitely')) + '</span></button>' +
        '    </div>' +
        '    <button type="button" class="ui mini positive button" id="q-ab-resume-now-btn" hidden><i data-lucide="play" class="q-icon q-icon-sm"></i><span>' + esc(tr('adblock.btn_resume_protection', 'Resume Protection')) + '</span></button>' +
        '  </div>' +
        '</div>' +

        // KPI Strip
        '<div class="q-kpi-grid">' +
        '  <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('adblock.kpi_protection_status', 'Protection Status')) + '</span><span class="q-kpi-icon"><i data-lucide="shield-alert" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-ab-kpi-status">—</div><div class="q-kpi-sub"><span id="q-ab-kpi-running"></span><span>DNS :53</span></div></div>' +
        '  <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('adblock.kpi_blocked_queries', 'Blocked Queries')) + '</span><span class="q-kpi-icon"><i data-lucide="activity" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-ab-kpi-blocked">0</div><div class="q-kpi-sub"><span id="q-ab-kpi-pct"></span></div></div>' +
        '  <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('adblock.kpi_active_rules', 'Active Filter Rules')) + '</span><span class="q-kpi-icon"><i data-lucide="list" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-ab-kpi-domains">0</div><div class="q-kpi-sub"><span id="q-ab-kpi-feeds-sub"></span></div></div>' +
        '  <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('adblock.kpi_avg_latency', 'Avg DNS Latency')) + '</span><span class="q-kpi-icon"><i data-lucide="globe" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-ab-kpi-latency">0 ms</div><div class="q-kpi-sub"><span id="q-ab-kpi-forcedns"></span></div></div>' +
        '</div>' +

        '<div id="q-ab-tabs-ctx">' +
        '  <div class="q-zone-tabs-bar">' +
        '    <div class="ui secondary pointing menu" data-tab-context="#q-ab-tabs-ctx">' +
        '      <a class="item active" data-tab="feeds">' + esc(tr('adblock.tab_feeds', 'Blocklist Feeds')) + ' <span class="ui label q-mono" data-ab-count="feeds">0</span></a>' +
        '      <a class="item" data-tab="rules">' + esc(tr('adblock.tab_rules', 'Custom Rules & Allowlist')) + ' <span class="ui label q-mono" data-ab-count="rules">0</span></a>' +
        '      <a class="item" data-tab="services">' + esc(tr('adblock.tab_services', 'Blocked Apps')) + ' <span class="ui label q-mono" data-ab-count="services">0</span></a>' +
        '      <a class="item" data-tab="safety">' + esc(tr('adblock.tab_safety', 'Safety & SafeSearch')) + '</a>' +
        '      <a class="item" data-tab="clients">' + esc(tr('adblock.tab_clients', 'Client Profiles')) + ' <span class="ui label q-mono" data-ab-count="clients">0</span></a>' +
        '      <a class="item" data-tab="queries">' + esc(tr('adblock.tab_queries', 'Live Query Log')) + '</a>' +
        '    </div>' +
        '  </div>' +

        // Tab 1: Blocklist Feeds
        '  <div class="ui tab active q-tab-plain" data-tab="feeds">' +
        '    <div class="q-card q-ab-global-card">' +
        '      <form class="ui form q-ab-global-bar" id="q-ab-filtering-form">' +
        '        <div class="q-ab-global-left">' +
        '          <h2 class="q-card-title" style="margin:0;font-size:14px;">' + esc(tr('adblock.global_filtering_title', 'Global Filtering')) + '</h2>' +
        '          <div class="ui toggle checkbox" id="q-ab-filtering-enabled-chk"><input type="checkbox" id="q-ab-filtering-enabled"><label for="q-ab-filtering-enabled">' + esc(tr('adblock.enable_global_filtering', 'Enable global filtering')) + '</label></div>' +
        '        </div>' +
        '        <div class="q-ab-global-right">' +
        '          <div class="q-ab-interval-group">' +
        '            <label for="q-ab-filter-interval" class="q-text-secondary" style="font-size:12.5px;margin:0;white-space:nowrap;">' + esc(tr('adblock.update_interval_label', 'Update interval')) + '</label>' +
        '            <input type="number" min="1" max="720" id="q-ab-filter-interval" class="q-mono" value="24" style="width:76px;padding:6px 8px;">' +
        '            <span class="q-text-muted" style="font-size:12px;">' + esc(tr('adblock.unit_hrs', 'hrs')) + '</span>' +
        '          </div>' +
        '          <button type="submit" class="ui mini primary button" style="margin:0;">' + esc(tr('adblock.btn_save_filtering', 'Save Filtering Settings')) + '</button>' +
        '        </div>' +
        '      </form>' +
        '    </div>' +
        '    <div class="q-card">' +
        '      <div class="q-card-header">' +
        '        <div><h2 class="q-card-title">' + esc(tr('adblock.feeds_card_title', 'Subscribed DNSBL Filter Lists')) + '</h2><p class="q-card-subtitle">' + esc(tr('adblock.feeds_card_subtitle', 'Manage active threat, adware, and tracker blocklist subscriptions.')) + '</p></div>' +
        '        <div style="display:flex;gap:8px;flex-wrap:wrap;">' +
        '          <button type="button" class="ui small secondary button" id="q-ab-refresh-btn"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>' + esc(tr('adblock.btn_sync_lists', 'Sync Lists')) + '</span></button>' +
        '          <button type="button" class="ui small primary button" id="q-ab-open-feed-btn"><i data-lucide="plus" class="q-icon q-icon-sm"></i><span>' + esc(tr('adblock.btn_add_filter_list', 'Add Filter List')) + '</span></button>' +
        '        </div>' +
        '      </div>' +
        '      <div class="q-table-wrap"><table class="ui selectable striped table"><thead><tr><th>' + esc(tr('adblock.col_filter_name_url', 'Filter Name & URL')) + '</th><th style="width:120px;">' + esc(tr('adblock.col_rules', 'Rules')) + '</th><th style="width:160px;">' + esc(tr('adblock.col_last_synced', 'Last Synced')) + '</th><th style="width:66px;">' + esc(tr('common.state', 'State')) + '</th><th style="width:86px;">' + esc(tr('common.edit', 'Edit')) + '</th></tr></thead><tbody id="q-ab-feeds-tbody"></tbody></table></div>' +
        '    </div>' +
        '  </div>' +

        // Tab 2: Custom Rules & Allowlist
        '  <div class="ui tab q-tab-plain" data-tab="rules">' +
        '    <div class="q-toolbar">' +
        '      <div class="q-toolbar-left"><span class="q-text-secondary" style="font-size:13px;">' + esc(tr('adblock.rules_toolbar_note', 'Custom domain block and allowlist exception policies take precedence over subscribed filter lists.')) + '</span></div>' +
        '      <div class="q-toolbar-right"><button type="button" class="ui primary small button" id="q-ab-open-rule-btn"><i data-lucide="plus" class="q-icon q-icon-sm"></i><span>' + esc(tr('adblock.btn_add_domain_rule', 'Add Domain Rule')) + '</span></button></div>' +
        '    </div>' +
        '    <div class="q-ab-rules-grid">' +
        '      <div class="q-card">' +
        '        <div class="q-card-header"><div><h2 class="q-card-title"><i data-lucide="shield-alert" class="q-icon q-text-danger"></i><span>' + esc(tr('adblock.custom_blocked_title', 'Custom Blocked Domains')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('adblock.custom_blocked_subtitle', 'Domains and subdomains blocked unconditionally across LAN & VPN clients.')) + '</p></div></div>' +
        '        <div class="q-table-wrap"><table class="ui striped table"><thead><tr><th>' + esc(tr('adblock.col_domain_note', 'Domain & Note')) + '</th><th style="width:94px;">' + esc(tr('common.status', 'Status')) + '</th><th style="width:52px;">' + esc(tr('adblock.col_del', 'Del')) + '</th></tr></thead><tbody id="q-ab-blk-tbody"></tbody></table></div>' +
        '      </div>' +
        '      <div class="q-card">' +
        '        <div class="q-card-header"><div><h2 class="q-card-title"><i data-lucide="shield-check" class="q-icon q-text-success"></i><span>' + esc(tr('adblock.allowlist_title', 'Allowlist Exceptions')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('adblock.allowlist_subtitle', 'Trusted domains explicitly exempted from blocklist filtering.')) + '</p></div></div>' +
        '        <div class="q-table-wrap"><table class="ui striped table"><thead><tr><th>' + esc(tr('adblock.col_domain_note', 'Domain & Note')) + '</th><th style="width:94px;">' + esc(tr('common.status', 'Status')) + '</th><th style="width:52px;">' + esc(tr('adblock.col_del', 'Del')) + '</th></tr></thead><tbody id="q-ab-alw-tbody"></tbody></table></div>' +
        '      </div>' +
        '    </div>' +
        '    <div class="q-card" style="margin-top:var(--q-space-4);">' +
        '      <div class="q-collapsible-toggle-bar">' +
        '        <div><h2 class="q-card-title"><i data-lucide="code-2" class="q-icon q-text-accent"></i><span>' + esc(tr('adblock.raw_rules_title', 'Advanced & Combined Filter Rules')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('adblock.raw_rules_subtitle', 'Edit raw DNS filter syntax (||domain^, @@||domain^, modifiers). Automatically synced with the tables above.')) + '</p></div>' +
        '        <button type="button" class="ui secondary small button q-ab-adv-toggle" id="q-ab-rawrules-toggle" data-target="#q-ab-rawrules-body" data-show-label="' + esc(tr('adblock.btn_show_advanced_rules', 'Show Advanced Rules')) + '" data-hide-label="' + esc(tr('adblock.btn_hide_advanced_rules', 'Hide Advanced Rules')) + '" aria-expanded="false"><i data-lucide="sliders-horizontal" class="q-icon q-icon-sm"></i><span>' + esc(tr('adblock.btn_show_advanced_rules', 'Show Advanced Rules')) + '</span></button>' +
        '      </div>' +
        '      <div class="q-collapsible-body q-collapse q-collapse-section" id="q-ab-rawrules-body" aria-hidden="true" inert>' +
        '        <div class="q-collapse-inner"><div class="q-collapse-section-body">' +
        '        <form class="ui form" id="q-ab-advanced-rules-form">' +
        '          <div class="field"><label for="q-ab-advanced-rules">' + esc(tr('adblock.raw_rules_field_label', 'One filter rule per line')) + '</label><textarea id="q-ab-advanced-rules" rows="6" class="q-mono" placeholder="||ads.example.com^&#10;@@||safe.example.com^&#10;||example.org^$important"></textarea><div class="q-text-muted" style="font-size:11px;">' + esc(tr('adblock.raw_rules_hint', 'Edits here automatically sync with the tables above. Click Apply in the pending changes bar to push to NetBee DNS.')) + '</div></div>' +
        '          <div style="display:flex;justify-content:flex-end;"><button type="submit" class="ui mini primary button">' + esc(tr('adblock.btn_save_rules', 'Save Rules')) + '</button></div>' +
        '        </form>' +
        '        </div></div>' +
        '      </div>' +
        '    </div>' +
        '  </div>' +

        // Tab 3: Blocked Services (1-Click App Blocking)
        '  <div class="ui tab q-tab-plain" data-tab="services">' +
        '    <div class="q-card">' +
        '      <div class="q-toolbar">' +
        '        <div class="q-toolbar-left">' +
        '          <div><h2 class="q-card-title">' + esc(tr('adblock.services_title', '1-Click Service & Application Blocking')) + '</h2><p class="q-card-subtitle">' + esc(tr('adblock.services_subtitle', 'Block entire platforms (including all associated API, media, and CDN domains) across LAN & WireGuard clients.')) + '</p></div>' +
        '        </div>' +
        '        <div class="q-toolbar-right">' +
        '          <div class="ui input q-input-icon"><i data-lucide="search" class="q-icon"></i><input type="search" id="q-ab-svc-search" placeholder="' + esc(tr('adblock.services_search_placeholder', 'Search YouTube, TikTok, Steam...')) + '"></div>' +
        '        </div>' +
        '      </div>' +
        '      <div class="q-service-group-pills" style="margin-bottom:var(--q-space-4);">' + groupPillsHtml + '</div>' +
        '      <div class="q-service-block-grid" id="q-ab-services-grid"></div>' +
        '    </div>' +
        '    <div class="q-card" style="margin-top:var(--q-space-4);">' +
        '      <div class="q-collapsible-toggle-bar">' +
        '        <div><h2 class="q-card-title"><i data-lucide="clock" class="q-icon q-text-accent"></i><span>' + esc(tr('adblock.schedule_title', 'Blocked Apps Allow-Window Schedule')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('adblock.schedule_subtitle', 'Optionally choose days and hours when blocked apps are temporarily allowed (e.g., evening or weekend screen time).')) + '</p></div>' +
        '        <button type="button" class="ui secondary small button q-ab-adv-toggle" id="q-ab-sched-toggle" data-target="#q-ab-sched-body" data-show-label="' + esc(tr('adblock.btn_configure_schedule', 'Configure Schedule')) + '" data-hide-label="' + esc(tr('adblock.btn_hide_schedule', 'Hide Schedule')) + '" aria-expanded="false"><i data-lucide="clock" class="q-icon q-icon-sm"></i><span>' + esc(tr('adblock.btn_configure_schedule', 'Configure Schedule')) + '</span></button>' +
        '      </div>' +
        '      <div class="q-collapsible-body q-collapse q-collapse-section" id="q-ab-sched-body" aria-hidden="true" inert>' +
        '        <div class="q-collapse-inner"><div class="q-collapse-section-body">' +
        '        <form class="ui form" id="q-ab-schedule-form">' +
        '          <div class="field">' +
        '            <label>' + esc(tr('adblock.schedule_days_label', 'Days Blocked Apps Are Temporarily Allowed')) + '</label>' +
        '            <div style="display:flex;gap:12px;flex-wrap:wrap;margin-top:6px;">' +
        SCHED_DAY_KEYS.map(function (dayKey) {
          return '<label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer;font-size:13px;"><input type="checkbox" class="q-ab-sched-day" data-day="' + esc(dayKey) + '"> <span>' + esc(getSchedDayLabel(dayKey)) + '</span></label>';
        }).join('') +
        '            </div>' +
        '          </div>' +
        '          <div class="two fields">' +
        '            <div class="field"><label for="q-ab-sched-start">' + esc(tr('adblock.schedule_allow_from', 'Allow From')) + '</label><input type="time" id="q-ab-sched-start" class="q-mono" value="18:00"></div>' +
        '            <div class="field"><label for="q-ab-sched-end">' + esc(tr('adblock.schedule_allow_until', 'Allow Until')) + '</label><input type="time" id="q-ab-sched-end" class="q-mono" value="21:00"></div>' +
        '          </div>' +
        '          <details style="margin-bottom:var(--q-space-3);">' +
        '            <summary class="q-text-muted" style="cursor:pointer;font-size:12px;">' + esc(tr('adblock.schedule_raw_json_summary', 'Advanced Raw Schedule JSON')) + '</summary>' +
        '            <div class="field" style="margin-top:8px;"><label for="q-ab-blocked-schedule">' + esc(tr('adblock.schedule_json_label', 'Schedule JSON')) + '</label><textarea id="q-ab-blocked-schedule" rows="5" class="q-mono" spellcheck="false"></textarea></div>' +
        '          </details>' +
        '          <div style="display:flex;justify-content:flex-end;gap:8px;">' +
        '            <button type="button" class="ui mini secondary button" id="q-ab-sched-clear-btn">' + esc(tr('adblock.btn_clear_schedule', 'Clear Schedule')) + '</button>' +
        '            <button type="submit" class="ui mini primary button">' + esc(tr('adblock.btn_save_schedule', 'Save Schedule')) + '</button>' +
        '          </div>' +
        '        </form>' +
        '        </div></div>' +
        '      </div>' +
        '    </div>' +
        '  </div>' +

        // Tab 4: Family Safety & SafeSearch
        '  <div class="ui tab q-tab-plain" data-tab="safety">' +
        '    <div class="q-ab-rules-grid" style="margin-bottom:var(--q-space-4);">' +
        '      <div class="q-card">' +
        '        <div style="display:flex;align-items:center;justify-content:space-between;gap:16px;">' +
        '          <div><h2 class="q-card-title" style="margin-bottom:4px;"><i data-lucide="shield-check" class="q-icon q-text-success"></i><span>' + esc(tr('adblock.safebrowsing_title', 'Browsing Security (Malware & Phishing)')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('adblock.safebrowsing_subtitle', 'Checks queried domains locally against malware and phishing threat feeds.')) + '</p></div>' +
        '          <div class="ui toggle checkbox" id="q-ab-sb-chk"><input type="checkbox" id="q-ab-sb"><label></label></div>' +
        '        </div>' +
        '      </div>' +
        '      <div class="q-card">' +
        '        <div style="display:flex;align-items:center;justify-content:space-between;gap:16px;">' +
        '          <div><h2 class="q-card-title" style="margin-bottom:4px;"><i data-lucide="lock" class="q-icon q-text-warning"></i><span>' + esc(tr('adblock.parental_title', 'Parental Control (Adult Domains)')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('adblock.parental_subtitle', 'Blocks adult and explicit domains network-wide (or override per device in Client Profiles).')) + '</p></div>' +
        '          <div class="ui toggle checkbox" id="q-ab-parental-chk"><input type="checkbox" id="q-ab-parental"><label></label></div>' +
        '        </div>' +
        '      </div>' +
        '    </div>' +
        '    <div class="q-card">' +
        '      <div class="q-card-header">' +
        '        <div><h2 class="q-card-title"><i data-lucide="search" class="q-icon q-text-accent"></i><span>' + esc(tr('adblock.safesearch_title', 'SafeSearch Engine Enforcement')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('adblock.safesearch_subtitle', 'Rewrites search engine DNS answers to their strict SafeSearch / Restricted Mode CNAME endpoints.')) + '</p></div>' +
        '        <div class="ui toggle checkbox" id="q-ab-ss-enabled-chk"><input type="checkbox" id="q-ab-ss-enabled"><label for="q-ab-ss-enabled">' + esc(tr('adblock.enforce_safesearch', 'Enforce SafeSearch')) + '</label></div>' +
        '      </div>' +
        '      <div class="q-service-block-grid" id="q-ab-ss-engines-grid"></div>' +
        '    </div>' +
        '  </div>' +

        // Tab 5: Per-Client Profiles
        '  <div class="ui tab q-tab-plain" data-tab="clients">' +
        '    <div class="q-card">' +
        '      <div class="q-card-header">' +
        '        <div><h2 class="q-card-title"><i data-lucide="users" class="q-icon q-text-accent"></i><span>' + esc(tr('adblock.clients_title', 'Per-Client DNS Filtering & Parental Profiles')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('adblock.clients_subtitle', 'Assign device-specific filtering, SafeSearch, Parental Control, or app blocks by IP, CIDR, or MAC address.')) + '</p></div>' +
        '        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">' +
        '          <a href="#/overview/devices" class="ui secondary small button"><i data-lucide="laptop" class="q-icon q-icon-sm"></i><span>' + esc(tr('adblock.btn_connected_devices', 'Connected Devices')) + '</span></a>' +
        '          <button type="button" class="ui primary small button" id="q-ab-open-client-btn"><i data-lucide="plus" class="q-icon q-icon-sm"></i><span>' + esc(tr('adblock.btn_add_client_profile', 'Add Client Profile')) + '</span></button>' +
        '        </div>' +
        '      </div>' +
        '      <div class="q-table-wrap"><table class="ui selectable striped table"><thead><tr><th>' + esc(tr('adblock.col_client_name', 'Client Name')) + '</th><th>' + esc(tr('adblock.col_matched_ids', 'Matched IP / CIDR / MAC')) + '</th><th>' + esc(tr('adblock.col_effective_policy', 'Effective Policy')) + '</th><th style="width:86px;">' + esc(tr('common.edit', 'Edit')) + '</th></tr></thead><tbody id="q-ab-clients-tbody"></tbody></table></div>' +
        '    </div>' +
        '    <div class="q-card" style="margin-top:var(--q-space-4);">' +
        '      <div class="q-card-header"><div><h2 class="q-card-title">' + esc(tr('adblock.autoclients_title', 'Automatically Detected Clients')) + '</h2><p class="q-card-subtitle">' + esc(tr('adblock.autoclients_subtitle', 'Devices known to NetBee DNS/DHCP but not explicitly configured as client profiles.')) + '</p></div></div>' +
        '      <div class="q-table-wrap"><table class="ui selectable striped table"><thead><tr><th>' + esc(tr('adblock.col_client', 'Client')) + '</th><th>' + esc(tr('adblock.col_identifiers', 'Identifiers')) + '</th><th>' + esc(tr('adblock.col_details', 'Details')) + '</th></tr></thead><tbody id="q-ab-autoclients-tbody"></tbody></table></div>' +
        '      <form class="ui form" id="q-ab-client-search-form" style="padding:12px 14px 0;"><div class="fields"><div class="twelve wide field"><label for="q-ab-client-search">' + esc(tr('adblock.client_search_label', 'Lookup client by IP, CIDR, MAC, or ClientID')) + '</label><input id="q-ab-client-search" type="search" placeholder="' + esc(tr('adblock.client_search_placeholder', 'e.g. 192.168.10.20 or aa:bb:cc:dd:ee:ff')) + '"></div><div class="four wide field" style="display:flex;align-items:flex-end;"><button type="submit" class="ui mini secondary button" id="q-ab-client-search-btn">' + esc(tr('adblock.btn_search_clients', 'Search Clients')) + '</button></div></div></form>' +
        '      <div id="q-ab-client-search-results" style="padding:0 14px 10px;"></div>' +
        '    </div>' +
        '  </div>' +

        // Tab 6: Live Query Log & Transparent DNS Redirect
        '  <div class="ui tab q-tab-plain" data-tab="queries">' +
        '    <div class="q-card" style="margin-bottom:var(--q-space-4);padding:12px 16px;">' +
        '      <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;">' +
        '        <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">' +
        '          <i data-lucide="shield-check" class="q-icon q-icon-sm q-text-accent"></i>' +
        '          <span style="font-size:13px;color:var(--q-text-secondary);">' + esc(tr('adblock.transparent_dns_notice', 'Transparent LAN DNS (:53) redirect is managed in Firewall Posture:')) + '</span>' +
        '          <div class="ui toggle checkbox" id="q-ab-force-chk" hidden><input type="checkbox" id="q-ab-force"></div>' +
        '          <span class="ui mini label q-mono" id="q-ab-force-status">—</span>' +
        '        </div>' +
        '        <a href="#/security/firewall" class="ui mini secondary button"><i data-lucide="shield" class="q-icon q-icon-xs"></i><span>' + esc(tr('adblock.btn_manage_in_firewall', 'Manage in Firewall →')) + '</span></a>' +
        '      </div>' +
        '    </div>' +
        '    <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '      <div class="q-collapsible-toggle-bar">' +
        '        <div><h2 class="q-card-title"><i data-lucide="database" class="q-icon q-text-accent"></i><span>' + esc(tr('adblock.retention_title', 'Advanced Query Log & Statistics Retention')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('adblock.retention_subtitle', 'Adjust log retention window, client IP anonymization, and domains excluded from query logs/statistics.')) + '</p></div>' +
        '        <button type="button" class="ui secondary small button q-ab-adv-toggle" id="q-ab-retention-toggle" data-target="#q-ab-retention-body" data-show-label="' + esc(tr('adblock.btn_show_retention', 'Show Retention Settings')) + '" data-hide-label="' + esc(tr('adblock.btn_hide_retention', 'Hide Retention Settings')) + '" aria-expanded="false"><i data-lucide="sliders-horizontal" class="q-icon q-icon-sm"></i><span>' + esc(tr('adblock.btn_show_retention', 'Show Retention Settings')) + '</span></button>' +
        '      </div>' +
        '      <div class="q-collapsible-body q-collapse q-collapse-section" id="q-ab-retention-body" aria-hidden="true" inert>' +
        '        <div class="q-collapse-inner"><div class="q-collapse-section-body">' +
        '        <form class="ui form" id="q-ab-history-form"><div class="two fields">' +
        '          <div class="field"><div class="ui toggle checkbox" id="q-ab-qlog-enabled-chk"><input type="checkbox" id="q-ab-qlog-enabled"><label for="q-ab-qlog-enabled">' + esc(tr('adblock.retention_enable_qlog', 'Enable query log')) + '</label></div><label for="q-ab-qlog-interval" style="margin-top:10px;">' + esc(tr('adblock.retention_qlog_window', 'Query history window (days, 1–365)')) + '</label><input id="q-ab-qlog-interval" type="number" min="1" max="365" class="q-mono" value="1"><div class="q-field-hint">' + esc(tr('adblock.retention_qlog_hint', 'RAM-only ring buffer (up to 5,000 recent queries; clears on reboot to protect microSD flash).')) + '</div><div class="ui toggle checkbox" id="q-ab-qlog-anon-chk" style="margin-top:10px;"><input type="checkbox" id="q-ab-qlog-anon"><label for="q-ab-qlog-anon">' + esc(tr('adblock.retention_anonymize_ips', 'Anonymize client IPs')) + '</label></div><div class="ui toggle checkbox" id="q-ab-qlog-ignored-enabled-chk" style="margin-top:10px;"><input type="checkbox" id="q-ab-qlog-ignored-enabled"><label for="q-ab-qlog-ignored-enabled">' + esc(tr('adblock.retention_apply_ignored', 'Apply ignored domains')) + '</label></div><label for="q-ab-qlog-ignored" style="margin-top:10px;">' + esc(tr('adblock.retention_qlog_ignored_label', 'Ignored query-log domains (one per line)')) + '</label><textarea id="q-ab-qlog-ignored" rows="3" class="q-mono"></textarea></div>' +
        '          <div class="field"><div class="ui toggle checkbox" id="q-ab-stats-enabled-chk"><input type="checkbox" id="q-ab-stats-enabled"><label for="q-ab-stats-enabled">' + esc(tr('adblock.retention_enable_stats', 'Enable DNS statistics')) + '</label></div><label for="q-ab-stats-interval" style="margin-top:10px;">' + esc(tr('adblock.retention_stats_interval', 'Statistics history interval (days, 1–365)')) + '</label><input id="q-ab-stats-interval" type="number" min="1" max="365" class="q-mono" value="1"><div class="ui toggle checkbox" id="q-ab-stats-ignored-enabled-chk" style="margin-top:10px;"><input type="checkbox" id="q-ab-stats-ignored-enabled"><label for="q-ab-stats-ignored-enabled">' + esc(tr('adblock.retention_apply_ignored', 'Apply ignored domains')) + '</label></div><label for="q-ab-stats-ignored" style="margin-top:10px;">' + esc(tr('adblock.retention_stats_ignored_label', 'Ignored statistics domains (one per line)')) + '</label><textarea id="q-ab-stats-ignored" rows="3" class="q-mono"></textarea></div>' +
        '        </div><div style="display:flex;justify-content:flex-end;"><button type="submit" class="ui small primary button">' + esc(tr('adblock.btn_save_retention', 'Save & Apply Retention')) + '</button></div></form>' +
        '        </div></div>' +
        '      </div>' +
        '    </div>' +
        '    <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '      <div class="q-toolbar">' +
        '        <div class="q-toolbar-left">' +
        '          <h2 class="q-card-title" style="margin-right:12px;">' + esc(tr('adblock.qlog_title', 'Recent DNS Queries')) + '</h2>' +
        '          <div class="ui input q-input-icon"><i data-lucide="search" class="q-icon"></i><input type="search" id="q-ab-qsearch" placeholder="' + esc(tr('adblock.qlog_search_placeholder', 'Search domain or client IP...')) + '"></div>' +
        '          <div class="ui selection dropdown" id="q-ab-qact-dd" data-q-manual-init style="min-width:154px;"><input type="hidden" value="all"><i class="dropdown icon"></i><div class="text">' + esc(tr('adblock.qlog_filter_all', 'All Queries')) + '</div><div class="menu"><div class="item" data-value="all">' + esc(tr('adblock.qlog_filter_all', 'All Queries')) + '</div><div class="item" data-value="blocked">' + esc(tr('adblock.qlog_filter_blocked', 'Blocked Only')) + '</div><div class="item" data-value="blocked_service">' + esc(tr('adblock.qlog_filter_blocked_apps', 'Blocked Apps')) + '</div><div class="item" data-value="allowed">' + esc(tr('adblock.qlog_filter_resolved', 'Resolved Only')) + '</div><div class="item" data-value="allowlisted">' + esc(tr('adblock.status_allowlisted', 'Allowlisted')) + '</div><div class="item" data-value="rewritten">' + esc(tr('adblock.status_rewritten', 'Rewritten')) + '</div></div></div>' +
        '        </div>' +
        '        <div class="q-toolbar-right">' +
        '          <button type="button" class="ui mini primary button" id="q-ab-qlog-live-btn" aria-pressed="true"><i data-lucide="radio" class="q-icon q-icon-sm"></i><span>' + esc(tr('adblock.live_polling_on', 'Live 5s: On')) + '</span></button>' +
        '          <button type="button" class="ui mini basic button" id="q-ab-stats-reset"><i data-lucide="rotate-ccw" class="q-icon q-icon-sm"></i><span>' + esc(tr('adblock.btn_reset_stats', 'Reset Stats')) + '</span></button>' +
        '          <button type="button" class="ui mini basic negative button" id="q-ab-qlog-clear"><i data-lucide="trash-2" class="q-icon q-icon-sm"></i><span>' + esc(tr('adblock.btn_clear_log', 'Clear Log')) + '</span></button>' +
        '          <button type="button" class="ui mini secondary button" id="q-ab-qlog-refresh"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>' + esc(tr('adblock.btn_refresh_log', 'Refresh Log')) + '</span></button>' +
        '        </div>' +
        '      </div>' +
        '      <div class="q-table-wrap"><table class="ui selectable striped table"><thead><tr><th style="width:148px;">' + esc(tr('adblock.col_time', 'Time')) + '</th><th>' + esc(tr('adblock.col_client', 'Client')) + '</th><th>' + esc(tr('adblock.col_queried_domain', 'Queried Domain')) + '</th><th style="width:128px;">' + esc(tr('common.status', 'Status')) + '</th><th>' + esc(tr('adblock.col_rule_upstream', 'Rule / Upstream')) + '</th><th style="width:94px;">' + esc(tr('adblock.col_quick_rule', 'Quick Rule')) + '</th></tr></thead><tbody id="q-ab-qlog-tbody"></tbody></table></div>' +
        '      <div class="q-ab-qlog-footer">' +
        '        <span class="q-text-muted q-mono" style="font-size:12px;" id="q-ab-qlog-count">' + esc(tn('adblock.qlog_showing_count', 0, { count: 0 }, 'Showing {count} query', 'Showing {count} queries')) + '</span>' +
        '        <button type="button" class="ui mini secondary button" id="q-ab-qlog-load-more" disabled><i data-lucide="chevrons-down" class="q-icon q-icon-sm"></i><span>' + esc(tr('adblock.btn_load_more', 'Load More (+20)')) + '</span></button>' +
        '      </div>' +
        '    </div>' +
        '    <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '      <div class="q-card-header">' +
        '        <div><h2 class="q-card-title">' + esc(tr('adblock.stats_title', 'DNS Statistics')) + '</h2><p class="q-card-subtitle">' + esc(tr('adblock.stats_subtitle', 'Top queried domains, blocked hosts, active clients, and upstream resolver performance.')) + '</p></div>' +
        '        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">' +
        '          <div class="ui selection dropdown" id="q-ab-stats-recent-dd" style="min-width:170px;"><input type="hidden" id="q-ab-stats-recent" value=""><i class="dropdown icon"></i><div class="text">' + esc(tr('adblock.stats_range_all', 'All retained history')) + '</div><div class="menu"><div class="item active selected" data-value="">' + esc(tr('adblock.stats_range_all', 'All retained history')) + '</div><div class="item" data-value="86400000">' + esc(tr('adblock.stats_range_24h', 'Last 24 hours')) + '</div><div class="item" data-value="604800000">' + esc(tr('adblock.stats_range_7d', 'Last 7 days')) + '</div><div class="item" data-value="2592000000">' + esc(tr('adblock.stats_range_30d', 'Last 30 days')) + '</div></div></div>' +
        '          <button type="button" class="ui mini secondary button" id="q-ab-stats-refresh"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>' + esc(tr('common.refresh', 'Refresh')) + '</span></button>' +
        '        </div>' +
        '      </div>' +
        '      <div class="q-ab-stats-grid">' +
        '        <div class="q-ab-stat-panel"><div class="q-ab-stat-panel-head"><h3 class="q-ab-stat-panel-title"><i data-lucide="globe" class="q-icon q-icon-sm q-text-accent"></i><span>' + esc(tr('adblock.stats_top_queried', 'Top Queried Domains')) + '</span></h3><span class="ui mini label q-mono" id="q-ab-stats-cnt-queried">0</span></div><div id="q-ab-stats-top-queried"></div></div>' +
        '        <div class="q-ab-stat-panel"><div class="q-ab-stat-panel-head"><h3 class="q-ab-stat-panel-title"><i data-lucide="shield-ban" class="q-icon q-icon-sm q-text-danger"></i><span>' + esc(tr('adblock.stats_top_blocked', 'Top Blocked Domains')) + '</span></h3><span class="ui mini label q-mono" id="q-ab-stats-cnt-blocked">0</span></div><div id="q-ab-stats-top-blocked"></div></div>' +
        '        <div class="q-ab-stat-panel"><div class="q-ab-stat-panel-head"><h3 class="q-ab-stat-panel-title"><i data-lucide="users" class="q-icon q-icon-sm q-text-accent"></i><span>' + esc(tr('adblock.stats_top_clients', 'Top Clients')) + '</span></h3><span class="ui mini label q-mono" id="q-ab-stats-cnt-clients">0</span></div><div id="q-ab-stats-top-clients"></div></div>' +
        '        <div class="q-ab-stat-panel"><div class="q-ab-stat-panel-head"><h3 class="q-ab-stat-panel-title"><i data-lucide="server" class="q-icon q-icon-sm q-text-accent"></i><span>' + esc(tr('adblock.stats_upstreams', 'Upstream Responses')) + '</span></h3><span class="ui mini label q-mono" id="q-ab-stats-cnt-upstreams">0</span></div><div id="q-ab-stats-upstreams"></div></div>' +
        '        <div class="q-ab-stat-panel is-full"><div class="q-ab-stat-panel-head"><h3 class="q-ab-stat-panel-title"><i data-lucide="gauge" class="q-icon q-icon-sm q-text-warning"></i><span>' + esc(tr('adblock.stats_upstream_time', 'Upstream Average Response Time')) + '</span></h3><span class="ui mini label q-mono" id="q-ab-stats-cnt-latency">0</span></div><div id="q-ab-stats-upstream-time"></div></div>' +
        '      </div>' +
        '    </div>' +
        '    <div class="q-card">' +
        '      <div class="q-card-header"><div><h2 class="q-card-title">' + esc(tr('adblock.check_title', 'Filtering Check')) + '</h2><p class="q-card-subtitle">' + esc(tr('adblock.check_subtitle', 'Check how a hostname is evaluated by NetBee DNS filtering rules. Layer-3/4 Firewall IP blocks are noted when resolved IPs match.')) + '</p></div></div>' +
        '      <form class="ui form" id="q-ab-check-host-form"><div class="fields"><div class="six wide field"><label for="q-ab-check-host">' + esc(tr('adblock.check_hostname_label', 'Hostname')) + '</label><input id="q-ab-check-host" type="text" class="q-mono" placeholder="ads.example.com"></div><div class="four wide field"><label for="q-ab-check-client">' + esc(tr('adblock.check_client_label', 'Client identifier (optional)')) + '</label><input id="q-ab-check-client" type="text" class="q-mono" placeholder="192.168.10.20"></div><div class="three wide field"><label>' + esc(tr('adblock.check_qtype_label', 'Query type')) + '</label><div class="ui fluid selection dropdown" id="q-ab-check-qtype-dd"><input type="hidden" id="q-ab-check-qtype" value=""><i class="dropdown icon"></i><div class="text">' + esc(tr('adblock.check_qtype_any', 'Any')) + '</div><div class="menu"><div class="item active selected" data-value="">' + esc(tr('adblock.check_qtype_any', 'Any')) + '</div><div class="item" data-value="A">A</div><div class="item" data-value="AAAA">AAAA</div><div class="item" data-value="HTTPS">HTTPS</div><div class="item" data-value="CNAME">CNAME</div><div class="item" data-value="TXT">TXT</div><div class="item" data-value="MX">MX</div><div class="item" data-value="SRV">SRV</div><div class="item" data-value="PTR">PTR</div><div class="item" data-value="NS">NS</div><div class="item" data-value="CAA">CAA</div></div></div></div><div class="three wide field" style="display:flex;align-items:flex-end;"><button type="submit" class="ui mini secondary button" id="q-ab-check-host-btn">' + esc(tr('adblock.btn_check_host', 'Check Host')) + '</button></div></div></form><div id="q-ab-check-host-result" style="margin:8px 14px 14px;" hidden></div>' +
        '    </div>' +
        '  </div>' +
        '</div>' +
        renderModalsHtml();

      $container.html(html);
      if (Hive.icons) Hive.icons.render();
      if (Hive.ui) Hive.ui.init($container);
      if (state.$root.find('.ui.tab[data-tab="queries"]').hasClass('active')) {
        fetchQueryLog(true, { preserveLoaded: true });
      }

      $('#q-ab-qact-dd').dropdown({
        onChange: function (v) {
          state.queryAction = v || 'all';
          fetchQueryLog(true);
        }
      });
      renderAllTabs();
      startQueryLivePolling();
    }).catch(function (err) {
      if (!state.$root || token !== state.mountToken) return;
      Hive.ui.renderErrorState($container, {
        title: tr('adblock.err_load_title', 'Failed to Load Ad/Tracker Block'),
        message: (err && err.message) || tr('adblock.err_load_msg', 'Could not connect to NetBee DNS filtering engine.'),
        onRetry: function () { mount($container); }
      });
    });

    $container.on('click.qAdblock', '.q-ab-adv-toggle', function () {
      var $btn = $(this);
      var $body = state.$root.find($btn.attr('data-target'));
      if (!$body.length) return;
      var willShow = !$body.hasClass('is-open');
      Hive.ui.setCollapse($body, willShow);
      $btn.attr('aria-expanded', String(willShow));
      $btn.find('span').text(willShow ? ($btn.attr('data-hide-label') || tr('adblock.btn_hide_advanced', 'Hide Advanced Settings')) : ($btn.attr('data-show-label') || tr('adblock.btn_show_advanced', 'Show Advanced Settings')));
    });

    $container.on('submit.qAdblock', '#q-ab-advanced-rules-form', function (e) {
      e.preventDefault();
      var rules = String(state.$root.find('#q-ab-advanced-rules').val() || '').split('\n').map(function (line) { return $.trim(line); }).filter(Boolean);
      if (rules.length > 1000 || rules.some(function (line) { return line.length > 4096; })) {
        Hive.ui.notify({ title: tr('adblock.notify_rules_too_large_title', 'Advanced Rules Too Large'), message: tr('adblock.notify_rules_too_large_msg', 'Use at most 1000 rules, with each line no longer than 4096 characters.'), type: 'error' });
        return;
      }
      Hive.services.adblock.saveCombinedUserRules(rules).then(function () {
        Hive.ui.notify({ title: tr('adblock.notify_rules_saved_title', 'Filter Rules Saved'), message: tr('adblock.notify_rules_saved_msg', 'Custom rules synced — click Apply Changes to activate.'), type: 'success' });
      }).catch(function (err) {
        Hive.ui.notify({ title: tr('adblock.notify_rules_failed_title', 'Filter Rules Failed'), message: err.message || tr('adblock.notify_rules_failed_msg', 'Could not stage rules.'), type: 'error' });
      });
    });

    $container.on('submit.qAdblock', '#q-ab-filtering-form', function (e) {
      e.preventDefault();
      var rawInt = Number(state.$root.find('#q-ab-filter-interval').val());
      var interval = Number.isFinite(rawInt) ? Math.max(0, Math.min(720, Math.round(rawInt))) : 24;
      Hive.services.adblock.setFilteringConfig(state.$root.find('#q-ab-filtering-enabled').is(':checked'), interval).then(function () {
        Hive.ui.notify({ title: tr('adblock.notify_filtering_saved_title', 'Filtering Settings Saved'), message: tr('adblock.notify_filtering_saved_msg', 'Click Apply Changes below to activate filtering settings.'), type: 'success' });
      }).catch(function (err) {
        Hive.ui.notify({ title: tr('adblock.notify_filtering_failed_title', 'Filtering Settings Failed'), message: err.message || tr('adblock.notify_filtering_failed_msg', 'Could not stage filtering settings.'), type: 'error' });
      });
    });

    $container.on('change.qAdblock', '.q-ab-sched-day, #q-ab-sched-start, #q-ab-sched-end', function () {
      var obj = buildScheduleObjFromVisual(false);
      if (obj) {
        state.$root.find('#q-ab-blocked-schedule').val(JSON.stringify(obj, null, 2));
      }
    });

    $container.on('click.qAdblock', '#q-ab-sched-clear-btn', function () {
      var emptySched = { time_zone: 'Local' };
      syncVisualScheduleFromObj(emptySched);
      state.$root.find('#q-ab-blocked-schedule').val(JSON.stringify(emptySched, null, 2));
    });

    $container.on('click.qAdblock', '.q-ab-instant-pause-btn', function () {
      var $btn = $(this).addClass('loading disabled');
      var rawMs = $btn.attr('data-pause-ms');
      var ms = rawMs === '0' ? 0 : (Number(rawMs) || 900000);
      var pausedMsg = ms === 0
        ? tr('adblock.notify_paused_indef_msg', 'DNS ad & tracker filtering paused immediately until manually resumed.')
        : (ms === 3600000
          ? tr('adblock.notify_paused_1h_msg', 'DNS ad & tracker filtering paused immediately for 1 hour.')
          : tr('adblock.notify_paused_15m_msg', 'DNS ad & tracker filtering paused immediately for 15 minutes.'));
      Hive.api.request('/dns/protection', {
        method: 'POST',
        body: { enabled: false, duration: ms }
      }).then(function () {
        if (state.adblock) {
          state.adblock.enabled = false;
          state.adblock.protectionPauseDuration = ms;
        }
        if (Hive.store && Hive.store.updateRuntimeState) {
          Hive.store.updateRuntimeState(function (st) {
            st.adblock.enabled = false;
            st.adblock.protectionPauseDuration = ms;
          }, 'adblock-pause');
        }
        renderAllTabs();
        Hive.ui.notify({
          title: tr('adblock.notify_paused_title', 'Ad Protection Paused'),
          message: pausedMsg,
          type: 'warning',
          displayTime: 4500
        });
      }).catch(function (err) {
        notifyActionError(tr('adblock.notify_pause_failed_title', 'Pause Failed'), err);
      }).finally(function () {
        if (state.$root) $btn.removeClass('loading disabled');
      });
    });

    $container.on('click.qAdblock', '#q-ab-resume-now-btn', function () {
      var $btn = $(this).addClass('loading disabled');
      Hive.api.request('/dns/protection', {
        method: 'POST',
        body: { enabled: true, duration: 0 }
      }).then(function () {
        if (state.adblock) {
          state.adblock.enabled = true;
          state.adblock.protectionPauseDuration = 0;
        }
        if (Hive.store && Hive.store.updateRuntimeState) {
          Hive.store.updateRuntimeState(function (st) {
            st.adblock.enabled = true;
            st.adblock.protectionPauseDuration = 0;
          }, 'adblock-pause');
        }
        renderAllTabs();
        Hive.ui.notify({
          title: tr('adblock.notify_resumed_title', 'Ad Protection Resumed'),
          message: tr('adblock.notify_resumed_msg', 'Network-wide DNS ad & tracker filtering is active again.'),
          type: 'success',
          displayTime: 3500
        });
      }).catch(function (err) {
        notifyActionError(tr('adblock.notify_resume_failed_title', 'Resume Failed'), err);
      }).finally(function () {
        if (state.$root) $btn.removeClass('loading disabled');
      });
    });

    $container.on('submit.qAdblock', '#q-ab-schedule-form', function (e) {
      e.preventDefault();
      var $rawWrap = state.$root.find('#q-ab-blocked-schedule').closest('details');
      var rawOpen = Boolean($rawWrap.length && $rawWrap.prop('open'));
      var schedule;
      if (!rawOpen) {
        schedule = buildScheduleObjFromVisual(false);
        if (!schedule) return;
        state.$root.find('#q-ab-blocked-schedule').val(JSON.stringify(schedule, null, 2));
      } else {
        try {
          schedule = JSON.parse(state.$root.find('#q-ab-blocked-schedule').val() || '{}');
          if (!schedule || typeof schedule !== 'object' || Array.isArray(schedule)) throw new Error(tr('adblock.err_schedule_json_object', 'Schedule must be a JSON object.'));
        } catch (err) {
          Hive.ui.notify({ title: tr('adblock.notify_invalid_schedule_title', 'Invalid Schedule'), message: err.message || tr('adblock.err_enter_valid_schedule_json', 'Enter valid schedule JSON.'), type: 'error' });
          return;
        }
      }
      Hive.services.adblock.saveBlockedServicesSchedule(schedule).then(function () {
        Hive.ui.notify({ title: tr('adblock.notify_schedule_saved_title', 'Schedule Saved'), message: tr('adblock.notify_schedule_saved_msg', 'Blocked-service schedule ready — click Apply Changes.'), type: 'success' });
      }).catch(function (err) {
        Hive.ui.notify({ title: tr('adblock.notify_schedule_failed_title', 'Schedule Save Failed'), message: err.message || tr('adblock.notify_schedule_failed_msg', 'Could not stage blocked-service schedule.'), type: 'error' });
      });
    });

    $container.on('submit.qAdblock', '#q-ab-history-form', function (e) {
      e.preventDefault();
      var queryInterval = Number(state.$root.find('#q-ab-qlog-interval').val());
      var statsInterval = Number(state.$root.find('#q-ab-stats-interval').val());
      if (!Number.isInteger(queryInterval) || queryInterval < 1 || queryInterval > 365 || !Number.isInteger(statsInterval) || statsInterval < 1 || statsInterval > 365) {
        Hive.ui.notify({ title: tr('adblock.notify_invalid_interval_title', 'Invalid History Interval'), message: tr('adblock.notify_invalid_interval_msg', 'Enter a whole number of days from 1 to 365.'), type: 'error' });
        return;
      }
      function readIgnored(selector) {
        return String(state.$root.find(selector).val() || '').split('\n').map(function (line) { return $.trim(line); }).filter(Boolean);
      }
      var queryConfig = {
        enabled: state.$root.find('#q-ab-qlog-enabled').is(':checked'),
        intervalDays: queryInterval,
        anonymize_client_ip: state.$root.find('#q-ab-qlog-anon').is(':checked'),
        ignored: readIgnored('#q-ab-qlog-ignored'),
        ignored_enabled: state.$root.find('#q-ab-qlog-ignored-enabled').is(':checked')
      };
      var statsConfig = {
        enabled: state.$root.find('#q-ab-stats-enabled').is(':checked'),
        intervalDays: statsInterval,
        ignored: readIgnored('#q-ab-stats-ignored'),
        ignored_enabled: state.$root.find('#q-ab-stats-ignored-enabled').is(':checked')
      };
      var $btn = state.$root.find('#q-ab-history-form button[type="submit"]').addClass('loading disabled');
      Promise.all([Hive.services.adblock.saveQueryLogConfig(queryConfig), Hive.services.adblock.saveStatsConfig(statsConfig)]).then(function () {
        Hive.ui.notify({ title: tr('adblock.notify_history_saved_title', 'History Settings Saved'), message: tr('adblock.notify_history_saved_msg', 'Query log and statistics configuration updated.'), type: 'success' });
      }).catch(function (err) {
        Hive.ui.notify({ title: tr('adblock.notify_history_failed_title', 'History Settings Failed'), message: err.message || tr('adblock.notify_history_failed_msg', 'Could not save query/statistics configuration.'), type: 'error' });
      }).finally(function () {
        if (state.$root) $btn.removeClass('loading disabled');
      });
    });

    $container.on('submit.qAdblock', '#q-ab-check-host-form', function (e) {
      e.preventDefault();
      var host = $.trim(state.$root.find('#q-ab-check-host').val());
      if (!host) {
        Hive.ui.notify({ title: tr('adblock.notify_hostname_required_title', 'Hostname Required'), message: tr('adblock.notify_hostname_required_msg', 'Enter a hostname to check.'), type: 'error' });
        return;
      }
      var $btn = state.$root.find('#q-ab-check-host-btn').addClass('loading disabled');
      var client = $.trim(state.$root.find('#q-ab-check-client').val());
      var qtype = state.$root.find('#q-ab-check-qtype').val();
      Hive.services.adblock.checkHost(host, client, qtype).then(function (response) {
        if (!state.$root) return;
        state.$root.find('#q-ab-check-host-result').html(renderCheckHostResult(host, response)).prop('hidden', false);
      }).catch(function (err) {
        Hive.ui.notify({ title: tr('adblock.notify_check_host_failed_title', 'Filtering Check Failed'), message: err.message || tr('adblock.notify_check_host_failed_msg', 'Could not check hostname.'), type: 'error' });
      }).finally(function () {
        if (state.$root) $btn.removeClass('loading disabled');
      });
    });

    $container.on('submit.qAdblock', '#q-ab-client-search-form', function (e) {
      e.preventDefault();
      var query = $.trim(state.$root.find('#q-ab-client-search').val());
      if (!query) {
        Hive.ui.notify({ title: tr('adblock.notify_search_required_title', 'Search Required'), message: tr('adblock.notify_search_required_msg', 'Enter a client name, address, or identifier.'), type: 'error' });
        return;
      }
      var $btn = state.$root.find('#q-ab-client-search-btn').addClass('loading disabled');
      Hive.services.adblock.searchClients(query).then(function (response) {
        var rawList = Array.isArray(response) ? response : ((response && (response.clients || response.results || response.data)) || []);
        var found = [];
        if (Array.isArray(rawList)) {
          rawList.forEach(function (item) {
            if (!item || typeof item !== 'object') return;
            // netbee-dnsd POST /control/clients/search returns [{"192.168.10.20": {name, ids, ...}}]
            var keys = Object.keys(item);
            if (keys.length === 1 && item[keys[0]] && typeof item[keys[0]] === 'object' && !Array.isArray(item[keys[0]]) && item.name === undefined && item.ids === undefined) {
              var k = keys[0];
              var val = item[k];
              found.push(Object.assign({ name: val.name || k, ids: val.ids || [k] }, val));
            } else {
              found.push(item);
            }
          });
        } else if (rawList && typeof rawList === 'object') {
          Object.keys(rawList).forEach(function (key) {
            var value = rawList[key] && typeof rawList[key] === 'object' ? rawList[key] : {};
            found.push(Object.assign({ name: value.name || key, ids: value.ids || [key] }, value));
          });
        }
        state.clientSearchResults = found;
        renderSafetyAndClients();
        if (!found.length) Hive.ui.notify({ title: tr('adblock.notify_no_clients_title', 'No Matching Clients'), message: tr('adblock.notify_no_clients_msg', 'No client records matched this search.'), type: 'info' });
      }).catch(function (err) {
        Hive.ui.notify({ title: tr('adblock.notify_client_search_failed_title', 'Client Search Failed'), message: err.message || tr('adblock.notify_client_search_failed_msg', 'Could not search clients.'), type: 'error' });
      }).finally(function () {
        if (state.$root) $btn.removeClass('loading disabled');
      });
    });

    $container.on('change.qAdblock', '#q-ab-force', function () {
      var enabled = this.checked;
      if (state.adblock) state.adblock.forceDns = enabled;
      updateKpis();
      Hive.services.adblock.toggleForceDns(enabled).then(function () {
        Hive.ui.notify({
          title: tr('adblock.notify_force_dns_saved_title', 'Transparent DNS Saved'),
          message: enabled
            ? tr('adblock.notify_force_dns_enabled_msg', 'Port 53 redirect enabled — click Apply Changes.')
            : tr('adblock.notify_force_dns_disabled_msg', 'Port 53 redirect disabled — click Apply Changes.'),
          type: 'info',
          displayTime: 2200
        });
      }).catch(function (err) { notifyActionError(tr('adblock.notify_force_dns_failed_title', 'Transparent DNS Update Failed'), err); });
    });

    $container.on('change.qAdblock', '#q-ab-sb', function () {
      Hive.services.adblock.toggleSafeBrowsing(this.checked).catch(function (err) { notifyActionError(tr('adblock.notify_sb_failed_title', 'Safe Browsing Update Failed'), err); });
    });

    $container.on('change.qAdblock', '#q-ab-parental', function () {
      Hive.services.adblock.toggleParental(this.checked).catch(function (err) { notifyActionError(tr('adblock.notify_parental_failed_title', 'Parental Control Update Failed'), err); });
    });

    $container.on('change.qAdblock', '#q-ab-ss-enabled', function () {
      var enabled = this.checked;
      Hive.services.adblock.updateSafeSearch({ enabled: enabled }).then(function () {
        state.adblock = JSON.parse(JSON.stringify(Hive.store.getState().adblock));
        renderSafetyAndClients();
      }).catch(function (err) { notifyActionError(tr('adblock.notify_safesearch_failed_title', 'SafeSearch Update Failed'), err); });
    });

    $container.on('change.qAdblock', '.q-ab-ss-eng input', function () {
      var eng = $(this).closest('.q-ab-ss-eng').attr('data-eng');
      var patch = {};
      patch[eng] = this.checked;
      Hive.services.adblock.updateSafeSearch(patch).then(function () {
        state.adblock = JSON.parse(JSON.stringify(Hive.store.getState().adblock));
        renderSafetyAndClients();
      }).catch(function (err) { notifyActionError(tr('adblock.notify_safesearch_failed_title', 'SafeSearch Update Failed'), err); });
    });

    $container.on('click.qAdblock', '#q-ab-open-client-btn', function () {
      openClientModal(null);
    });

    $container.on('click.qAdblock', '.q-ab-client-edit', function () {
      openClientModal($(this).attr('data-id'));
    });

    $container.on('click.qAdblock', '.q-ab-client-del', function () {
      var id = $(this).attr('data-id');
      Hive.ui.confirm({
        title: tr('adblock.confirm_delete_client_title', 'Delete Client Profile?'),
        message: tr('adblock.confirm_delete_client_msg', { id: id }, 'Queue per-device filtering & parental profile "{id}" for removal? Changes apply when you click Apply Changes.'),
        confirmText: tr('adblock.btn_queue_removal', 'Queue Removal'),
        danger: true,
        onConfirm: function () {
          Hive.services.adblock.deleteClient(id).then(function () {
            Hive.ui.notify({ title: tr('adblock.notify_client_removed_title', 'Client Profile Removed'), message: tr('adblock.notify_client_removed_msg', 'Click Apply Changes below to remove this client profile.'), type: 'warning' });
          }).catch(function (err) { notifyActionError(tr('adblock.notify_client_remove_failed_title', 'Client Profile Removal Failed'), err); });
        }
      });
    });

    $container.on('change.qAdblock', '.q-ab-feed-toggle input', function () {
      var $toggle = $(this).closest('.q-ab-feed-toggle');
      var id = $toggle.attr('data-id');
      var enabled = this.checked;
      $toggle.closest('tr').toggleClass('q-rule-disabled', !enabled);
      Hive.services.adblock.toggleFeed(id, enabled).catch(function (err) { notifyActionError(tr('adblock.notify_feed_toggle_failed_title', 'Filter Toggle Failed'), err); });
    });

    $container.on('click.qAdblock', '.q-service-block-item[data-svc-card]', function (e) {
      if ($(e.target).closest('.q-ab-svc-toggle').length) return;
      $(this).find('.q-ab-svc-toggle').checkbox('toggle');
    });

    $container.on('change.qAdblock', '.q-ab-svc-toggle input', function () {
      var $toggle = $(this).closest('.q-ab-svc-toggle');
      var svcId = $toggle.attr('data-svc-id');
      var blocked = this.checked;
      $toggle.closest('.q-service-block-item').toggleClass('is-blocked', blocked);
      Hive.services.adblock.toggleBlockedService(svcId, blocked).catch(function (err) { notifyActionError(tr('adblock.notify_svc_update_failed_title', 'Blocked Service Update Failed'), err); });
    });

    $container.on('input.qAdblock', '#q-ab-svc-search', function () {
      state.serviceSearch = $.trim($(this).val());
      renderBlockedServicesGrid();
    });

    $container.on('click.qAdblock', '.q-ab-grp-btn', function () {
      state.serviceGroup = $(this).attr('data-group') || 'all';
      renderBlockedServicesGrid();
    });

    $container.on('click.qAdblock', '#q-ab-qlog-clear', function () {
      var $btn = $(this);
      if ($btn.hasClass('loading')) return;
      Hive.ui.confirm({
        title: tr('adblock.confirm_clear_qlog_title', 'Clear DNS Query Log?'),
        message: tr('adblock.confirm_clear_qlog_msg', 'Permanently clear all recorded entries in the DNS query log?'),
        confirmText: tr('adblock.btn_clear_qlog', 'Clear Query Log'),
        danger: true,
        onConfirm: function () {
          $btn.addClass('loading disabled');
          Hive.services.adblock
            .clearQueryLog()
            .then(function (data) {
              if (!state.$root) return;
              state.adblock = data;
              updateKpis();
              renderQueryLog();
              Hive.ui.notify({ title: tr('adblock.notify_qlog_cleared_title', 'Query Log Cleared'), message: tr('adblock.notify_qlog_cleared_msg', 'DNS query history cleared.'), type: 'warning' });
            })
            .catch(function (err) {
              Hive.ui.notify({ title: tr('adblock.notify_clear_failed_title', 'Clear Failed'), message: err.message || tr('adblock.notify_clear_failed_msg', 'Could not clear query log.'), type: 'error' });
            })
            .finally(function () {
              if (state.$root) $btn.removeClass('loading disabled');
            });
        }
      });
    });

    $container.on('click.qAdblock', '#q-ab-stats-reset', function () {
      var $btn = $(this);
      if ($btn.hasClass('loading')) return;
      Hive.ui.confirm({
        title: tr('adblock.confirm_reset_stats_title', 'Reset DNS Statistics?'),
        message: tr('adblock.confirm_reset_stats_msg', 'Reset cumulative query and blocked-domain counters to zero?'),
        confirmText: tr('adblock.btn_reset_stats_confirm', 'Reset Statistics'),
        danger: true,
        onConfirm: function () {
          $btn.addClass('loading disabled');
          Hive.services.adblock
            .resetStats()
            .then(function (data) {
              if (!state.$root) return;
              state.adblock = data;
              updateKpis();
              renderStatistics();
              Hive.ui.notify({ title: tr('adblock.notify_stats_reset_title', 'Statistics Reset'), message: tr('adblock.notify_stats_reset_msg', 'DNS telemetry counters reset to zero.'), type: 'info' });
            })
            .catch(function (err) {
              Hive.ui.notify({ title: tr('adblock.notify_reset_failed_title', 'Reset Failed'), message: err.message || tr('adblock.notify_reset_failed_msg', 'Could not reset statistics.'), type: 'error' });
            })
            .finally(function () {
              if (state.$root) $btn.removeClass('loading disabled');
            });
        }
      });
    });

    $container.on('click.qAdblock', '#q-ab-refresh-btn', function () {
      var $btn = $(this);
      if ($btn.hasClass('loading')) return;
      $btn.addClass('loading disabled');
      Hive.ui.notify({ title: tr('adblock.notify_syncing_feeds_title', 'Syncing Filter Lists'), message: tr('adblock.notify_syncing_feeds_msg', 'Downloading filter lists, this can take up to 2 minutes.'), type: 'info', displayTime: 4500 });
      Hive.services.adblock
        .refreshFeeds()
        .then(function () {
          Hive.ui.notify({ title: tr('adblock.notify_feeds_synced_title', 'Filter Lists Synced'), message: tr('adblock.notify_feeds_synced_msg', 'NetBee DNS refreshed all active DNSBL subscriptions.'), type: 'success' });
          loadAndRender();
        })
        .catch(function (err) {
          Hive.ui.notify({ title: tr('adblock.notify_refresh_failed_short_title', 'Refresh Failed'), message: err.message || tr('adblock.notify_refresh_feeds_failed_msg', 'Could not refresh filter lists.'), type: 'error' });
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });

    $container.on('change.qAdblock', '#q-ab-stats-recent', function () {
      state.$root.find('#q-ab-stats-refresh').trigger('click');
    });

    $container.on('click.qAdblock', '#q-ab-stats-refresh', function () {
      var $btn = $(this);
      if ($btn.hasClass('loading')) return;
      $btn.addClass('loading disabled');
      Hive.services.adblock.refreshStats(Number(state.$root.find('#q-ab-stats-recent').val()) || 0).then(function () {
        if (!state.$root) return;
        state.adblock = JSON.parse(JSON.stringify(Hive.store.getState().adblock));
        updateKpis();
        renderStatistics();
      }).catch(function (err) {
        Hive.ui.notify({ title: tr('adblock.notify_stats_refresh_failed_title', 'Statistics Refresh Failed'), message: err.message || tr('adblock.notify_stats_refresh_failed_msg', 'Could not fetch DNS statistics.'), type: 'error' });
      }).finally(function () {
        if (state.$root) $btn.removeClass('loading disabled');
      });
    });

    function buildQueryLogFilters(opts) {
      var o = opts || {};
      var reasons = [];
      if (state.queryAction === 'blocked') {
        reasons = ['FilteredBlackList', 'FilteredSafeBrowsing', 'FilteredParental', 'FilteredInvalid', 'FilteredSafeSearch', 'FilteredBlockedService'];
      } else if (state.queryAction === 'blocked_service') {
        reasons = ['FilteredBlockedService'];
      } else if (state.queryAction === 'allowed') {
        reasons = ['NotFilteredNotFound', 'NotFilteredWhiteList', 'NotFilteredError', 'Rewrite', 'RewriteEtcHosts', 'RewriteRule'];
      } else if (state.queryAction === 'allowlisted') {
        reasons = ['NotFilteredWhiteList'];
      } else if (state.queryAction === 'rewritten') {
        reasons = ['Rewrite', 'RewriteEtcHosts', 'RewriteRule'];
      }
      var curLoaded = (state.adblock && Array.isArray(state.adblock.queryLog)) ? state.adblock.queryLog.length : 0;
      var filters = {
        limit: (!o.append && o.preserveLoaded && curLoaded > 20) ? Math.min(curLoaded, 200) : 20,
        search: state.$root ? $.trim(state.$root.find('#q-ab-qsearch').val()) : '',
        reason: reasons
      };
      if (o.append && o.olderThan) {
        filters.older_than = o.olderThan;
        filters.append = true;
      }
      return filters;
    }

    function fetchQueryLog(silent, opts) {
      if (!state.$root) return Promise.resolve();
      var o = opts || {};
      var $btn = state.$root.find(o.append ? '#q-ab-qlog-load-more' : '#q-ab-qlog-refresh');
      if (!silent) $btn.addClass('loading disabled');
      return Hive.services.adblock
        .refreshQueryLog(buildQueryLogFilters(o))
        .then(function (data) {
          if (!state.$root) return;
          state.adblock = data;
          updateKpis();
          if (!o.append) renderStatistics();
          renderQueryLog();
          if (!silent && !o.append) {
            Hive.ui.notify({ title: tr('adblock.notify_qlog_refreshed_title', 'Query Log Refreshed'), message: tr('adblock.notify_qlog_refreshed_msg', 'Fetched latest 20 DNS queries and counters.'), type: 'info', displayTime: 1600 });
          }
        })
        .catch(function (err) {
          if (!silent) {
            Hive.ui.notify({ title: tr('adblock.notify_qlog_refresh_failed_title', 'Query Log Refresh Failed'), message: err.message || tr('adblock.notify_qlog_refresh_failed_msg', 'Could not fetch DNS query history.'), type: 'error' });
          }
        })
        .finally(function () {
          if (state.$root && !silent) $btn.removeClass('loading disabled');
        });
    }

    function startQueryLivePolling() {
      stopQueryLivePolling();
      if (!state.queryLivePolling) return;
      state.queryPollTimer = window.setInterval(function () {
        if (!state.$root || !state.queryLivePolling) {
          stopQueryLivePolling();
          return;
        }
        if (document.hidden) return;
        if (state.$root.find('.ui.tab[data-tab="queries"]').hasClass('active')) {
          // Pause live re-render while inspecting an expanded query row or browsing paginated history (>20 rows)
          var autoPaused =
            state.$root.find('#q-ab-qlog-tbody details[open]').length > 0 ||
            (state.adblock && Array.isArray(state.adblock.queryLog) && state.adblock.queryLog.length > 20);
          var $liveBtn = state.$root.find('#q-ab-qlog-live-btn');
          if (autoPaused) {
            $liveBtn.removeClass('primary').addClass('basic').find('span').text(tr('common.paused', 'Paused'));
            return;
          }
          $liveBtn.addClass('primary').removeClass('basic').find('span').text(tr('adblock.live_polling_on', 'Live 5s: On'));
          fetchQueryLog(true, { preserveLoaded: true });
        }
      }, 5000);
    }

    $container.on('click.qAdblock', '#q-ab-tabs-ctx .item[data-tab="queries"]', function () {
      if (state.queryLivePolling) {
        fetchQueryLog(true, { preserveLoaded: true });
      }
    });

    $container.on('click.qAdblock', '#q-ab-qlog-refresh', function () {
      if ($(this).hasClass('loading')) return;
      fetchQueryLog(false);
    });

    $container.on('click.qAdblock', '#q-ab-qlog-live-btn', function () {
      state.queryLivePolling = !state.queryLivePolling;
      var $btn = $(this);
      $btn.attr('aria-pressed', String(state.queryLivePolling));
      $btn.toggleClass('primary', state.queryLivePolling).toggleClass('basic', !state.queryLivePolling);
      $btn.find('span').text(state.queryLivePolling ? tr('adblock.live_polling_on', 'Live 5s: On') : tr('adblock.live_polling_off', 'Live 5s: Off'));
      stopQueryLivePolling();
      if (state.queryLivePolling) {
        fetchQueryLog(true, { preserveLoaded: true });
        startQueryLivePolling();
      }
    });

    $container.on('click.qAdblock', '#q-ab-qlog-load-more', function () {
      if ($(this).hasClass('loading') || $(this).prop('disabled')) return;
      var rows = (state.adblock && state.adblock.queryLog) || [];
      var cursor = (state.adblock && state.adblock.queryLogOldest) || (rows.length ? rows[rows.length - 1].timeRaw : '');
      if (!cursor) return;
      fetchQueryLog(false, { append: true, olderThan: cursor });
    });

    $container.on('click.qAdblock', '#q-ab-open-feed-btn', function () {
      openFeedModal(null);
    });

    $container.on('click.qAdblock', '.q-ab-feed-edit', function () {
      openFeedModal($(this).attr('data-id'));
    });

    $container.on('click.qAdblock', '#q-ab-open-rule-btn', function () {
      $('#q-ab-rdom, #q-ab-rreason').val('');
      $('#q-ab-rtype').val('block');
      var $rtypeDd = $('#q-ab-rtype-dd');
      if ($rtypeDd.data('moduleDropdown')) {
        $rtypeDd.dropdown('set selected', 'block');
      } else {
        $rtypeDd.dropdown().dropdown('set selected', 'block');
      }
      $('#q-ab-rdom-field').removeClass('error');
      $('#q-ab-rdom-err').attr('hidden', true);
      Hive.ui.openModal('#q-ab-rule-modal');
    });

    $container.on('click.qAdblock', '.q-ab-feed-del', function () {
      var id = $(this).attr('data-id');
      var feed = ((state.adblock && state.adblock.feeds) || []).find(function (f) { return String(f.id) === String(id); });
      var label = (feed && feed.name) ? feed.name : tr('adblock.feed_number', { id: id }, 'Feed #{id}');
      Hive.ui.confirm({
        title: tr('adblock.confirm_remove_feed_title', 'Remove Blocklist Feed?'),
        message: tr('adblock.confirm_remove_feed_msg', { label: label }, 'Queue DNSBL subscription "{label}" for removal? Changes apply when you click Apply Changes.'),
        confirmText: tr('adblock.btn_queue_removal', 'Queue Removal'),
        danger: true,
        onConfirm: function () {
          Hive.services.adblock.deleteFeed(id).then(function () {
            Hive.ui.notify({ title: tr('adblock.notify_feed_removed_title', 'Filter List Removed'), message: tr('adblock.notify_feed_removed_msg', 'Click Apply Changes below to remove this filter list.'), type: 'warning' });
          }).catch(function (err) { notifyActionError(tr('adblock.notify_feed_remove_failed_title', 'Filter List Removal Failed'), err); });
        }
      });
    });

    $container.on('click.qAdblock', '.q-ab-rule-del', function () {
      var listType = $(this).attr('data-list');
      Hive.services.adblock.deleteRule(listType, $(this).attr('data-id')).then(function () {
        Hive.ui.notify({ title: tr('adblock.notify_rule_removed_title', 'Rule Removed'), message: tr('adblock.notify_rule_removed_msg', 'Click Apply Changes below to remove this domain rule.'), type: 'warning' });
      }).catch(function (err) { notifyActionError(tr('adblock.notify_rule_remove_failed_title', 'Rule Removal Failed'), err); });
    });

    $container.on('click.qAdblock', '.q-ab-quick-allow', function () {
      var dom = $.trim($(this).attr('data-domain') || '');
      if (!dom || dom === '—') return;
      Hive.services.adblock.addRule('allow', { domain: dom, reason: tr('adblock.reason_allowed_from_qlog', 'Allowed from query log') }).then(function (res) {
        if (res.ok) Hive.ui.notify({ title: tr('adblock.notify_added_allowlist_title', 'Added to Allowlist'), message: tr('adblock.notify_domain_saved_apply', { domain: dom }, '{domain} saved — click Apply Changes to enforce.'), type: 'success' });
        else Hive.ui.notify({ title: tr('adblock.notify_allowlist_unchanged_title', 'Allowlist Not Changed'), message: res.reason || tr('adblock.notify_allowlist_add_failed_msg', 'Could not add allowlist rule.'), type: 'warning' });
      }).catch(function (err) { notifyActionError(tr('adblock.notify_allowlist_update_failed_title', 'Allowlist Update Failed'), err); });
    });

    $container.on('click.qAdblock', '.q-ab-quick-block', function () {
      var dom = $.trim($(this).attr('data-domain') || '');
      if (!dom || dom === '—') return;
      Hive.services.adblock.addRule('block', { domain: dom, reason: tr('adblock.reason_blocked_from_qlog', 'Blocked from query log') }).then(function (res) {
        if (res.ok) Hive.ui.notify({ title: tr('adblock.notify_added_blocklist_title', 'Added to Blocklist'), message: tr('adblock.notify_domain_saved_apply', { domain: dom }, '{domain} saved — click Apply Changes to enforce.'), type: 'warning' });
        else Hive.ui.notify({ title: tr('adblock.notify_block_unchanged_title', 'Block Rule Not Changed'), message: res.reason || tr('adblock.notify_block_add_failed_msg', 'Could not add block rule.'), type: 'warning' });
      }).catch(function (err) { notifyActionError(tr('adblock.notify_block_update_failed_title', 'Block Rule Update Failed'), err); });
    });

    $container.on('input.qAdblock', '#q-ab-qsearch', function () {
      state.querySearch = $.trim($(this).val());
      renderQueryLog();
      if (state.querySearchTimer) window.clearTimeout(state.querySearchTimer);
      state.querySearchTimer = window.setTimeout(function () {
        if (state.$root) fetchQueryLog(true);
      }, 450);
    });

    $(document).on('click.qAdblockModal', '#q-ab-feed-save-btn', saveFeedModal);
    $(document).on('click.qAdblockModal', '#q-ab-rule-save-btn', saveRuleModal);
    $(document).on('click.qAdblockModal', '#q-ab-client-save-btn', saveClientModal);
    $(document).on('change.qAdblockModal', '#q-ab-cglobal, #q-ab-cglobsvc', syncClientModalSections);
    $(document).on('submit.qAdblockModal', '#q-ab-feed-form', function (e) { e.preventDefault(); saveFeedModal(); });
    $(document).on('submit.qAdblockModal', '#q-ab-rule-form', function (e) { e.preventDefault(); saveRuleModal(); });
    $(document).on('submit.qAdblockModal', '#q-ab-client-form', function (e) { e.preventDefault(); saveClientModal(); });

    state.stateListener = function (e) {
      var reason = e && e.detail ? e.detail.reason : '';
      if (Hive.store.isRuntimeOnlyReason(reason)) return;
      if (reason === 'inline-toggle') {
        state.adblock = JSON.parse(JSON.stringify(Hive.store.getState().adblock));
        if (state.$root) {
          state.$root.find('[data-ab-count="feeds"]').text((state.adblock.feeds || []).length);
          state.$root.find('[data-ab-count="services"]').text((state.adblock.blockedServices || []).length);
          state.$root.find('[data-ab-count="clients"]').text((state.adblock.clients || []).length);
          $('#q-ab-force-chk').checkbox(state.adblock.forceDns ? 'set checked' : 'set unchecked');
          state.$root.find('#q-ab-force-status').text(state.adblock.forceDns ? tr('adblock.force_dns_active', 'Active (:53 intercepted)') : tr('common.disabled', 'Disabled')).toggleClass('q-status-success', Boolean(state.adblock.forceDns));
          updateKpis();
        }
        return;
      }
      state.adblock = JSON.parse(JSON.stringify(Hive.store.getState().adblock));
      renderAllTabs();
    };
    window.addEventListener('hive:statechange', state.stateListener);
  }

  function unmount() {
    state.mountToken += 1;
    state.queryLivePolling = false;
    stopQueryLivePolling();
    if (state.querySearchTimer) {
      window.clearTimeout(state.querySearchTimer);
      state.querySearchTimer = null;
    }
    $(document).off('.qAdblockModal');
    cleanupDetachedModals();
    if (Hive.lazy && state.$root) {
      Hive.lazy.disconnect(state.$root);
    }
    if (state.stateListener) {
      window.removeEventListener('hive:statechange', state.stateListener);
      state.stateListener = null;
    }
    if (state.$root) {
      state.$root.off('.qAdblock');
      state.$root = null;
    }
  }

  Hive.router.register('/security/adblock', {
    title: 'Ad/Tracker Block',
    group: 'Security',
    mount: mount,
    unmount: unmount
  });
})(window, window.jQuery);

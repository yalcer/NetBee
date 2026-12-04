/* ==========================================================================
   Hive — Security Module: Ad/Tracker Block (#/security/adblock)
   AdGuardHome DNSBL Feeds, Custom Rules, Blocked Apps, Family Safety &
   Per-Client Profiles, and Live Query Log
   ========================================================================== */
(function (window, $) {
  'use strict';

  var Hive = (window.Hive = window.Hive || {});

  var SAFESEARCH_ENGINES = [
    { key: 'google', label: 'Google Search' },
    { key: 'youtube', label: 'YouTube Restricted Mode' },
    { key: 'bing', label: 'Microsoft Bing' },
    { key: 'duckduckgo', label: 'DuckDuckGo' },
    { key: 'yandex', label: 'Yandex' },
    { key: 'pixabay', label: 'Pixabay' },
    { key: 'ecosia', label: 'Ecosia' }
  ];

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

  var SERVICE_GROUP_LABELS = {
    all: 'All Apps',
    streaming: 'Streaming',
    social_network: 'Social',
    gaming: 'Gaming',
    ai: 'AI',
    messenger: 'Messaging',
    shopping: 'Shopping'
  };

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
    stateListener: null
  };

  var cachedIconMap = null;
  var cachedCatalogLen = -1;

  function getIconCatalogMap() {
    var list = Hive.adguardServiceCatalog;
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

  function sanitizeInlineSvg(raw) {
    if (!raw || typeof raw !== 'string') return '';
    var trimmed = raw.trim();
    if (trimmed.indexOf('<svg') !== 0 || trimmed.lastIndexOf('</svg>') === -1) return '';
    var clean = trimmed
      .replace(/<script[\s\S]*?<\/script>/gi, '')
      .replace(/<foreignObject[\s\S]*?<\/foreignObject>/gi, '')
      .replace(/\son[a-z]+\s*=\s*(['"]).*?\1/gi, '')
      .replace(/javascript:/gi, '');
    if (clean.indexOf('fill=') === -1) {
      clean = clean.replace('<svg', '<svg fill="currentColor"');
    }
    return clean;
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
    if (entry && entry.svg) {
      var clean = sanitizeInlineSvg(entry.svg);
      if (clean) return clean;
    }
    return '<i data-lucide="app-window" class="q-icon q-icon-sm"></i>';
  }

  function cleanupDetachedModals() {
    $('#q-ab-feed-modal, #q-ab-rule-modal, #q-ab-client-modal').modal('hide').remove();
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
    if (Array.isArray(Hive.adguardServiceCatalog) && Hive.adguardServiceCatalog.length) {
      return Hive.adguardServiceCatalog.map(function (s) {
        return { id: s.id, name: s.name, group: s.group || 'other', iconSvg: '' };
      });
    }
    return DEFAULT_SERVICES;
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
    var validLabelDomain = /^(?=.{1,253}$)(?:_[a-z0-9-]+|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:_[a-z0-9-]+|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))+$/i.test(domainCheck);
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
      '    <span class="q-modal-header-title" id="q-ab-feed-title"><i data-lucide="list" class="q-icon q-text-accent"></i><span id="q-ab-feed-heading">Add DNSBL Filter List</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="Close"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <form class="ui form" id="q-ab-feed-form" novalidate>' +
      '      <div class="field required" id="q-ab-fname-field"><label for="q-ab-fname">Filter Name</label><input id="q-ab-fname" type="text" placeholder="OISD Big / HaGeZi Pro"><span class="q-field-error" id="q-ab-fname-err" hidden>Enter a filter list name.</span></div>' +
      '      <div class="field required" id="q-ab-furl-field" style="margin-bottom:0;"><label for="q-ab-furl">Blocklist URL (HTTP / HTTPS)</label><input id="q-ab-furl" type="url" class="q-mono" placeholder="https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"><span class="q-field-error" id="q-ab-furl-err" hidden>Enter a valid http:// or https:// URL.</span></div>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions">' +
      '    <button type="button" class="ui secondary cancel button">Cancel</button>' +
      '    <button type="button" class="ui primary button" id="q-ab-feed-save-btn">Stage Filter List</button>' +
      '  </div>' +
      '</div>' +

      // Add Custom Block / Allowlist Rule Modal
      '<div class="ui small modal" id="q-ab-rule-modal" role="dialog" aria-labelledby="q-ab-rule-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-ab-rule-title"><i data-lucide="shield-alert" class="q-icon q-text-accent"></i><span>Add Custom Filtering Rule</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="Close"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <form class="ui form" id="q-ab-rule-form" novalidate>' +
      '      <div class="two fields">' +
      '        <div class="field"><label>Rule Action</label><div class="ui fluid selection dropdown" id="q-ab-rtype-dd"><input type="hidden" id="q-ab-rtype" value="block"><i class="dropdown icon"></i><div class="text">Block Domain (||domain^)</div><div class="menu"><div class="item" data-value="block">Block Domain (||domain^)</div><div class="item" data-value="allow">Allow Domain (@@||domain^)</div></div></div></div>' +
      '        <div class="field required" id="q-ab-rdom-field"><label for="q-ab-rdom">Domain</label><input id="q-ab-rdom" type="text" class="q-mono" placeholder="telemetry.example.com"><span class="q-field-error" id="q-ab-rdom-err" hidden>Enter a valid domain or *.wildcard domain.</span></div>' +
      '      </div>' +
      '      <div class="field" style="margin-bottom:0;"><label for="q-ab-rreason">Note (Optional)</label><input id="q-ab-rreason" type="text" placeholder="Optional note"></div>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions">' +
      '    <button type="button" class="ui secondary cancel button">Cancel</button>' +
      '    <button type="button" class="ui primary button" id="q-ab-rule-save-btn">Stage Rule</button>' +
      '  </div>' +
      '</div>' +

      // Add / Edit Per-Client Profile Modal
      '<div class="ui small modal" id="q-ab-client-modal" role="dialog" aria-labelledby="q-ab-client-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-ab-client-title"><i data-lucide="users" class="q-icon q-text-accent"></i><span id="q-ab-client-heading">Add Client DNS Profile</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="Close"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <form class="ui form" id="q-ab-client-form" novalidate>' +
      '      <div class="field">' +
      '        <label>Quick-Pick Known LAN Device (Optional)</label>' +
      '        <div class="ui fluid search selection dropdown" id="q-ab-cdev-dd" data-q-manual-init><input type="hidden" id="q-ab-cdev" value=""><i class="dropdown icon"></i><div class="default text">Select DHCP / Static / Active LAN host...</div><div class="menu"></div></div>' +
      '      </div>' +
      '      <div class="two fields">' +
      '        <div class="field required" id="q-ab-cname-field"><label for="q-ab-cname">Client Profile Name</label><input id="q-ab-cname" type="text" placeholder="Kids iPad / Living Room TV"><span class="q-field-error" id="q-ab-cname-err" hidden>Enter a profile name (1–64 chars).</span></div>' +
      '        <div class="field required" id="q-ab-cids-field"><label for="q-ab-cids">Identifiers (IP, CIDR, or MAC)</label><input id="q-ab-cids" type="text" class="q-mono" placeholder="192.168.10.88, AA:BB:CC:DD:EE:FF"><span class="q-field-error" id="q-ab-cids-err" hidden>Enter 1–16 valid IP, CIDR, or MAC identifiers.</span></div>' +
      '      </div>' +
      '      <div class="field">' +
      '        <div class="ui toggle checkbox" id="q-ab-cglobal-chk"><input type="checkbox" id="q-ab-cglobal"><label for="q-ab-cglobal">Use Global Filtering &amp; Family Safety Settings</label></div>' +
      '      </div>' +
      '      <div id="q-ab-cpolicy-overrides" style="padding:10px 12px;border-radius:var(--q-radius-sm);border:1px solid var(--q-border-subtle);background:var(--q-elevated);margin-bottom:var(--q-space-3);">' +
      '        <div class="two fields" style="margin-bottom:8px;">' +
      '          <div class="field"><div class="ui toggle checkbox" id="q-ab-cfilt-chk"><input type="checkbox" id="q-ab-cfilt" checked><label for="q-ab-cfilt">DNS Blocklist Filtering</label></div></div>' +
      '          <div class="field"><div class="ui toggle checkbox" id="q-ab-csb-chk"><input type="checkbox" id="q-ab-csb"><label for="q-ab-csb">Safe Browsing (Malware/Phishing)</label></div></div>' +
      '        </div>' +
      '        <div class="two fields" style="margin-bottom:0;">' +
      '          <div class="field"><div class="ui toggle checkbox" id="q-ab-cpar-chk"><input type="checkbox" id="q-ab-cpar"><label for="q-ab-cpar">Parental Control (Adult Block)</label></div></div>' +
      '          <div class="field"><div class="ui toggle checkbox" id="q-ab-css-chk"><input type="checkbox" id="q-ab-css"><label for="q-ab-css">Enforce SafeSearch</label></div></div>' +
      '        </div>' +
      '      </div>' +
      '      <div class="field">' +
      '        <div class="ui toggle checkbox" id="q-ab-cglobsvc-chk"><input type="checkbox" id="q-ab-cglobsvc" checked><label for="q-ab-cglobsvc">Use Global Blocked Apps List</label></div>' +
      '      </div>' +
      '      <div class="field" id="q-ab-csvcs-wrap" style="margin-bottom:0;">' +
      '        <label>Per-Client Blocked Apps (when overriding global apps)</label>' +
      '        <div class="ui fluid multiple search selection dropdown" id="q-ab-csvcs-dd">' +
      '          <input type="hidden" id="q-ab-csvcs" value=""><i class="dropdown icon"></i><div class="default text">Select apps to block for this client (YouTube, TikTok, Roblox...)</div>' +
      '          <div class="menu">' + svcMenu + '</div>' +
      '        </div>' +
      '      </div>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions">' +
      '    <button type="button" class="ui secondary cancel button">Cancel</button>' +
      '    <button type="button" class="ui primary button" id="q-ab-client-save-btn">Stage Client Profile</button>' +
      '  </div>' +
      '</div>'
    );
  }

  function updateKpis() {
    if (!state.$root || !state.adblock) return;
    var ab = state.adblock;
    var fmt = Hive.format;

    var activeRules = (ab.feeds || []).reduce(function (sum, f) { return sum + (f.enabled ? Number(f.domains || 0) : 0); }, 0) + (ab.customBlocked || []).length;
    var activeFeeds = (ab.feeds || []).filter(function (f) { return f.enabled; }).length;
    var blockedServicesCount = (ab.blockedServices || []).length;

    state.$root.find('#q-ab-kpi-status').html(
      ab.enabled
        ? '<span class="q-text-success">Protected</span>'
        : '<span class="q-text-warning">Paused</span>'
    );
    state.$root.find('#q-ab-kpi-running').text(ab.running ? 'Filtering Engine Active' : 'Engine Offline');
    state.$root.find('#q-ab-kpi-blocked').text(fmt.number(ab.blockedToday || 0));
    state.$root.find('#q-ab-kpi-pct').text((ab.blockedPercent || 0) + '% of ' + fmt.number(ab.queriesToday || 0) + ' queries');
    state.$root.find('#q-ab-kpi-domains').text(fmt.number(activeRules));
    state.$root.find('#q-ab-kpi-feeds-sub').text(activeFeeds + '/' + (ab.feeds || []).length + ' lists · ' + blockedServicesCount + ' apps blocked');
    state.$root.find('#q-ab-kpi-latency').text((ab.avgLatencyMs || 0) + ' ms');
    state.$root.find('#q-ab-kpi-forcedns').html(ab.forceDns ? '<span class="q-text-success">Force :53 On</span>' : '<span class="q-text-muted">Force :53 Off</span>');
  }

  function formatServiceGroupBadge(grp) {
    return SERVICE_GROUP_LABELS[grp] || (grp ? grp.replace(/_/g, ' ') : 'Service');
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
      $grid.html('<div style="grid-column:1/-1;padding:24px;text-align:center;color:var(--q-text-muted);">No services match the active filter.</div>');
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
        '    <input type="checkbox"' + (isBlk ? ' checked' : '') + ' aria-label="Block ' + esc(svc.name) + '"><label></label>' +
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

    var engHtml = SAFESEARCH_ENGINES
      .map(function (e) {
        var isOn = ss[e.key] !== false;
        return (
          '<div class="q-service-block-item' + (ss.enabled && isOn ? ' is-blocked' : '') + '" style="' + (ss.enabled ? '' : 'opacity:0.6;') + '">' +
          '  <div><div style="font-weight:600;color:var(--q-text);">' + esc(e.label) + '</div><div class="q-mono q-text-muted" style="font-size:11px;">' + esc(e.key) + '</div></div>' +
          '  <div class="ui fitted toggle checkbox q-ab-ss-eng" data-eng="' + esc(e.key) + '">' +
          '    <input type="checkbox"' + (isOn ? ' checked' : '') + ' aria-label="SafeSearch ' + esc(e.label) + '"><label></label>' +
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
          badges.push('<span class="ui mini label q-badge-square">Global Policy</span>');
        } else {
          if (c.filteringEnabled) badges.push('<span class="ui mini label q-status-info q-badge-square">DNSBL</span>');
          if (c.safebrowsingEnabled) badges.push('<span class="ui mini label q-status-success q-badge-square">SafeBrowsing</span>');
          if (c.parentalEnabled) badges.push('<span class="ui mini label q-status-warning q-badge-square">Parental</span>');
          if (c.safesearchEnabled) badges.push('<span class="ui mini label q-status-info q-badge-square">SafeSearch</span>');
          if (!badges.length) badges.push('<span class="ui mini label q-badge-square">Unfiltered Bypass</span>');
        }
        if (!c.useGlobalBlockedServices) {
          badges.push('<span class="ui mini label q-status-danger q-badge-square">' + (c.blockedServices || []).length + ' Custom Apps Blocked</span>');
        }

        return (
          '<tr>' +
          '  <td><strong>' + esc(c.name) + '</strong></td>' +
          '  <td class="q-mono">' + esc((c.ids || []).join(', ')) + '</td>' +
          '  <td><div style="display:flex;gap:4px;flex-wrap:wrap;">' + badges.join('') + '</div></td>' +
          '  <td><div class="q-row-actions">' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-ab-client-edit" data-id="' + esc(c.id) + '" aria-label="Edit client profile ' + esc(c.name) + '"><i data-lucide="pencil" class="q-icon q-icon-sm"></i></button>' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-ab-client-del" data-id="' + esc(c.id) + '" aria-label="Delete client profile ' + esc(c.name) + '"><i data-lucide="trash-2" class="q-icon q-icon-sm q-text-danger"></i></button>' +
          '  </div></td>' +
          '</tr>'
        );
      })
      .join('');
    state.$root.find('#q-ab-clients-tbody').html(
      cliRows || '<tr><td colspan="4" style="text-align:center;padding:24px;color:var(--q-text-muted);">No per-client policies configured. All LAN &amp; WireGuard devices use global settings.</td></tr>'
    );
  }

  function renderQueryLog() {
    if (!state.$root || !state.adblock) return;
    var esc = Hive.format.escapeHtml;
    var q = state.querySearch.toLowerCase();
    var rows = (state.adblock.queryLog || []).filter(function (r) {
      if (state.queryAction === 'blocked' && r.action !== 'blocked') return false;
      if (state.queryAction === 'allowed' && r.action === 'blocked') return false;
      if (q && (r.domain + ' ' + r.clientName + ' ' + r.clientIp + ' ' + r.source).toLowerCase().indexOf(q) === -1) return false;
      return true;
    });

    var $tbody = state.$root.find('#q-ab-qlog-tbody');
    if (!rows.length) {
      if (Hive.lazy) Hive.lazy.disconnect($tbody);
      $tbody.html('<tr><td colspan="6" style="text-align:center;padding:24px;color:var(--q-text-muted);">No DNS queries recorded matching the current filter.</td></tr>');
      return;
    }

    function renderQlogRow(r) {
      var isBlocked = r.action === 'blocked';
      var alreadyAllowed = (state.adblock.allowlist || []).some(function (a) { return a.domain.toLowerCase() === r.domain.toLowerCase(); });
      var alreadyBlocked = (state.adblock.customBlocked || []).some(function (b) { return b.domain.toLowerCase() === r.domain.toLowerCase(); });

      var actionBtn = isBlocked
        ? (alreadyAllowed
            ? '<span class="ui mini label q-status-success">Allowlisted</span>'
            : '<button type="button" class="ui mini secondary button q-ab-quick-allow" data-domain="' + esc(r.domain) + '">Allow</button>')
        : (alreadyBlocked
            ? '<span class="ui mini label q-status-danger">Blocked</span>'
            : '<button type="button" class="ui mini basic negative button q-ab-quick-block" data-domain="' + esc(r.domain) + '">Block</button>');

      return (
        '<tr>' +
        '  <td class="q-mono q-text-muted">' + esc(r.time) + '</td>' +
        '  <td><strong class="q-mono">' + esc(r.clientIp) + '</strong>' + (r.clientName && r.clientName !== r.clientIp ? '<span class="q-rule-desc">' + esc(r.clientName) + '</span>' : '') + '</td>' +
        '  <td class="q-mono"><strong>' + esc(r.domain) + '</strong> <span class="q-text-muted">(' + esc(r.type) + ')</span></td>' +
        '  <td><span class="ui label ' + (isBlocked ? 'q-status-danger' : 'q-status-success') + '"><span class="q-status-dot ' + (isBlocked ? 'is-danger' : 'is-success') + '"></span>' + (isBlocked ? 'Blocked' : 'Resolved') + '</span></td>' +
        '  <td class="q-text-secondary">' + esc(r.source) + '<span class="q-rule-desc q-mono">' + r.latencyMs + ' ms</span></td>' +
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

    $('#q-ab-enabled-chk').checkbox(ab.enabled ? 'set checked' : 'set unchecked');
    $('#q-ab-force-chk').checkbox(ab.forceDns ? 'set checked' : 'set unchecked');
    state.$root.find('[data-ab-count="feeds"]').text((ab.feeds || []).length);
    state.$root.find('[data-ab-count="rules"]').text((ab.customBlocked || []).length + (ab.allowlist || []).length);
    updateKpis();

    var feedRows = (ab.feeds || [])
      .map(function (f) {
        return (
          '<tr class="' + (f.enabled ? '' : 'q-rule-disabled') + '">' +
          '  <td><strong>' + esc(f.name) + '</strong><span class="q-rule-desc q-mono">' + esc(f.url) + '</span></td>' +
          '  <td class="q-mono">' + fmt.number(f.domains) + '</td>' +
          '  <td class="q-mono q-text-muted">' + esc(f.lastUpdated) + '</td>' +
          '  <td><div class="ui fitted toggle checkbox q-ab-feed-toggle" data-id="' + esc(f.id) + '"><input type="checkbox"' + (f.enabled ? ' checked' : '') + ' aria-label="Toggle feed ' + esc(f.name) + '"><label></label></div></td>' +
          '  <td><div class="q-row-actions">' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-ab-feed-edit" data-id="' + esc(f.id) + '" aria-label="Edit filter list ' + esc(f.name) + '"><i data-lucide="pencil" class="q-icon q-icon-sm"></i></button>' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-ab-feed-del" data-id="' + esc(f.id) + '" aria-label="Remove filter list ' + esc(f.name) + '"><i data-lucide="trash-2" class="q-icon q-icon-sm q-text-danger"></i></button>' +
          '  </div></td>' +
          '</tr>'
        );
      })
      .join('');
    state.$root.find('#q-ab-feeds-tbody').html(feedRows || '<tr><td colspan="5" style="text-align:center;padding:24px;color:var(--q-text-muted);">No blocklist feeds configured.</td></tr>');

    var blkRows = (ab.customBlocked || [])
      .map(function (r) {
        return (
          '<tr>' +
          '  <td class="q-mono"><strong>' + esc(r.domain) + '</strong><span class="q-rule-desc">' + esc(r.reason) + '</span></td>' +
          '  <td class="q-mono q-text-muted">' + esc(r.addedAt) + '</td>' +
          '  <td><button type="button" class="ui mini icon button q-btn-ghost q-ab-rule-del" data-list="block" data-id="' + esc(r.id) + '" aria-label="Delete blocked domain"><i data-lucide="trash-2" class="q-icon q-icon-sm q-text-danger"></i></button></td>' +
          '</tr>'
        );
      })
      .join('');
    state.$root.find('#q-ab-blk-tbody').html(blkRows || '<tr><td colspan="3" style="text-align:center;padding:20px;color:var(--q-text-muted);">No custom blocked domains.</td></tr>');

    var alwRows = (ab.allowlist || [])
      .map(function (r) {
        return (
          '<tr>' +
          '  <td class="q-mono"><strong>' + esc(r.domain) + '</strong><span class="q-rule-desc">' + esc(r.reason) + '</span></td>' +
          '  <td class="q-mono q-text-muted">' + esc(r.addedAt) + '</td>' +
          '  <td><button type="button" class="ui mini icon button q-btn-ghost q-ab-rule-del" data-list="allow" data-id="' + esc(r.id) + '" aria-label="Delete allowlist domain"><i data-lucide="trash-2" class="q-icon q-icon-sm q-text-danger"></i></button></td>' +
          '</tr>'
        );
      })
      .join('');
    state.$root.find('#q-ab-alw-tbody').html(alwRows || '<tr><td colspan="3" style="text-align:center;padding:20px;color:var(--q-text-muted);">No allowlist exceptions configured.</td></tr>');

    renderBlockedServicesGrid();
    renderSafetyAndClients();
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
    var devItems = ['<div class="item" data-value="">Select DHCP / Static / Active LAN host...</div>'];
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
    $svcDd.dropdown('refresh').dropdown('clear');
    if (c && Array.isArray(c.blockedServices) && c.blockedServices.length) {
      $svcDd.dropdown('set selected', c.blockedServices);
    }

    $('#q-ab-client-heading').text(c ? 'Edit Client DNS Profile' : 'Add Client DNS Profile');
    $('#q-ab-cname').val(c ? c.name : '');
    $('#q-ab-cids').val(c ? (c.ids || []).join(', ') : '');
    $('#q-ab-cglobal-chk').checkbox(c ? (c.useGlobalSettings ? 'set checked' : 'set unchecked') : 'set unchecked');
    $('#q-ab-cfilt-chk').checkbox(!c || c.filteringEnabled ? 'set checked' : 'set unchecked');
    $('#q-ab-csb-chk').checkbox(c ? (c.safebrowsingEnabled ? 'set checked' : 'set unchecked') : 'set checked');
    $('#q-ab-cpar-chk').checkbox(c ? (c.parentalEnabled ? 'set checked' : 'set unchecked') : 'set checked');
    $('#q-ab-css-chk').checkbox(c ? (c.safesearchEnabled ? 'set checked' : 'set unchecked') : 'set checked');
    $('#q-ab-cglobsvc-chk').checkbox(!c || c.useGlobalBlockedServices ? 'set checked' : 'set unchecked');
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
    $('#q-ab-cname-err').text('Enter a profile name (1–64 chars).').attr('hidden', true);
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

    Hive.services.adblock
      .saveClient({
        id: state.editingClientId,
        name: name,
        ids: ids,
        useGlobalSettings: useGlobal,
        filteringEnabled: $('#q-ab-cfilt').is(':checked'),
        safebrowsingEnabled: $('#q-ab-csb').is(':checked'),
        parentalEnabled: $('#q-ab-cpar').is(':checked'),
        safesearchEnabled: $('#q-ab-css').is(':checked'),
        useGlobalBlockedServices: useGlobSvc,
        blockedServices: useGlobSvc ? [] : blockedServices
      })
      .then(function (res) {
        if (res && res.ok === false) {
          $('#q-ab-cname-field').addClass('error');
          $('#q-ab-cname-err').text(res.reason || 'Duplicate client name.').removeAttr('hidden');
          return;
        }
        $('#q-ab-client-modal').modal('hide');
        Hive.ui.notify({
          title: state.editingClientId ? 'Client Profile Updated' : 'Client Profile Staged',
          message: '"' + name + '" queued in pending changes.',
          type: 'success'
        });
      });
  }

  function openFeedModal(id) {
    state.editingFeedId = id || null;
    var f = id && state.adblock && state.adblock.feeds
      ? state.adblock.feeds.find(function (x) { return x.id === id; })
      : null;
    $('#q-ab-feed-heading').text(f ? 'Edit DNSBL Filter List' : 'Add DNSBL Filter List');
    $('#q-ab-fname').val(f ? f.name : '');
    $('#q-ab-furl').val(f ? f.url : '');
    $('#q-ab-fname-field, #q-ab-furl-field').removeClass('error');
    $('#q-ab-fname-err').text('Enter a filter list name.').attr('hidden', true);
    $('#q-ab-furl-err').text('Enter a valid http:// or https:// URL.').attr('hidden', true);
    Hive.ui.openModal('#q-ab-feed-modal');
  }

  function saveFeedModal() {
    var name = $.trim($('#q-ab-fname').val());
    var url = $.trim($('#q-ab-furl').val());
    var ok = true;
    $('#q-ab-fname-field, #q-ab-furl-field').removeClass('error');
    $('#q-ab-fname-err, #q-ab-furl-err').attr('hidden', true);
    if (!name) { $('#q-ab-fname-field').addClass('error'); $('#q-ab-fname-err').removeAttr('hidden'); ok = false; }
    if (!Hive.validators.isHttpUrl(url)) { $('#q-ab-furl-field').addClass('error'); $('#q-ab-furl-err').text('Enter a valid http:// or https:// URL.').removeAttr('hidden'); ok = false; }
    if (!ok) return;

    Hive.services.adblock.saveFeed({ id: state.editingFeedId, name: name, url: url }).then(function (res) {
      if (res && res.ok === false) {
        $('#q-ab-furl-field').addClass('error');
        $('#q-ab-furl-err').text(res.reason || 'Duplicate filter URL.').removeAttr('hidden');
        return;
      }
      $('#q-ab-feed-modal').modal('hide');
      Hive.ui.notify({
        title: state.editingFeedId ? 'Filter List Updated' : 'Filter List Staged',
        message: '"' + name + '" queued in pending changes.',
        type: 'success'
      });
    });
  }

  function saveRuleModal() {
    var selectedType = $('#q-ab-rtype').val() || 'block';
    var parsed = normalizeRuleDomainInput($('#q-ab-rdom').val(), selectedType);
    var reason = $.trim($('#q-ab-rreason').val());
    $('#q-ab-rdom-field').removeClass('error');
    $('#q-ab-rdom-err').text('Enter a valid domain (e.g. ads.example.com, *.example.com, or ||domain^).').attr('hidden', true);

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
        title: parsed.listType === 'allow' ? 'Allowlist Rule Staged' : 'Block Rule Staged',
        message: parsed.domain + ' queued for commit.',
        type: 'success'
      });
    });
  }

  function loadAndRender() {
    var token = state.mountToken;
    Hive.services.adblock.getOverview().then(function (data) {
      if (!state.$root || token !== state.mountToken) return;
      state.adblock = data;
      renderAllTabs();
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
    cleanupDetachedModals();

    if (Hive.lazy && typeof Hive.lazy.loadScript === 'function' && !Hive.adguardServiceCatalog) {
      Hive.lazy.loadScript('assets/js/data/adguard-icons.js').then(function () {
        if (state.$root && token === state.mountToken && state.adblock) {
          renderBlockedServicesGrid();
        }
      }).catch(function () {});
    }

    Hive.services.adblock.getOverview().then(function (data) {
      if (!state.$root || token !== state.mountToken) return;
      state.adblock = data;

      var groupPillsHtml = Object.keys(SERVICE_GROUP_LABELS).map(function (gKey) {
        var active = gKey === state.serviceGroup;
        return '<button type="button" class="ui mini ' + (active ? 'primary' : 'basic') + ' button q-ab-grp-btn" data-group="' + gKey + '">' + SERVICE_GROUP_LABELS[gKey] + '</button>';
      }).join('');

      var html =
        '<div class="q-page-header">' +
        '  <div>' +
        '    <h1 class="q-page-title">Ad/Tracker Block</h1>' +
        '    <p class="q-page-subtitle">Network-wide DNS threat &amp; tracker filtering, 1-click application controls, family safety policies, per-device profiles, and live query auditing.</p>' +
        '  </div>' +
        '  <div class="q-page-actions">' +
        '    <div class="ui toggle checkbox" id="q-ab-enabled-chk"><input type="checkbox" id="q-ab-enabled"><label for="q-ab-enabled">DNS Protection</label></div>' +
        '  </div>' +
        '</div>' +

        // KPI Strip
        '<div class="q-kpi-grid">' +
        '  <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">Protection Status</span><span class="q-kpi-icon"><i data-lucide="shield-alert" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-ab-kpi-status">—</div><div class="q-kpi-sub"><span id="q-ab-kpi-running"></span><span>DNS :53</span></div></div>' +
        '  <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">Blocked Queries</span><span class="q-kpi-icon"><i data-lucide="activity" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-ab-kpi-blocked">0</div><div class="q-kpi-sub"><span id="q-ab-kpi-pct"></span></div></div>' +
        '  <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">Active Filter Rules</span><span class="q-kpi-icon"><i data-lucide="list" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-ab-kpi-domains">0</div><div class="q-kpi-sub"><span id="q-ab-kpi-feeds-sub"></span></div></div>' +
        '  <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">Avg DNS Latency</span><span class="q-kpi-icon"><i data-lucide="globe" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-ab-kpi-latency">0 ms</div><div class="q-kpi-sub"><span id="q-ab-kpi-forcedns"></span></div></div>' +
        '</div>' +

        '<div id="q-ab-tabs-ctx">' +
        '  <div class="q-zone-tabs-bar">' +
        '    <div class="ui secondary pointing menu" data-tab-context="#q-ab-tabs-ctx">' +
        '      <a class="item active" data-tab="feeds">Blocklist Feeds <span class="ui label q-mono" data-ab-count="feeds">0</span></a>' +
        '      <a class="item" data-tab="rules">Custom Rules &amp; Allowlist <span class="ui label q-mono" data-ab-count="rules">0</span></a>' +
        '      <a class="item" data-tab="services">Blocked Apps <span class="ui label q-mono" data-ab-count="services">0</span></a>' +
        '      <a class="item" data-tab="safety">Safety &amp; SafeSearch</a>' +
        '      <a class="item" data-tab="clients">Client Profiles <span class="ui label q-mono" data-ab-count="clients">0</span></a>' +
        '      <a class="item" data-tab="queries">Live Query Log</a>' +
        '    </div>' +
        '  </div>' +

        // Tab 1: Blocklist Feeds
        '  <div class="ui tab active q-tab-plain" data-tab="feeds">' +
        '    <div class="q-card">' +
        '      <div class="q-card-header">' +
        '        <div><h2 class="q-card-title">Subscribed DNSBL Filter Lists</h2><p class="q-card-subtitle">Manage active threat, adware, and tracker blocklist subscriptions.</p></div>' +
        '        <div style="display:flex;gap:8px;flex-wrap:wrap;">' +
        '          <button type="button" class="ui small secondary button" id="q-ab-refresh-btn"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>Sync Lists</span></button>' +
        '          <button type="button" class="ui small primary button" id="q-ab-open-feed-btn"><i data-lucide="plus" class="q-icon q-icon-sm"></i><span>Add Filter List</span></button>' +
        '        </div>' +
        '      </div>' +
        '      <div class="q-table-wrap"><table class="ui selectable striped table"><thead><tr><th>Filter Name &amp; URL</th><th style="width:120px;">Rules</th><th style="width:160px;">Last Synced</th><th style="width:66px;">State</th><th style="width:86px;">Edit</th></tr></thead><tbody id="q-ab-feeds-tbody"></tbody></table></div>' +
        '    </div>' +
        '  </div>' +

        // Tab 2: Custom Rules & Allowlist
        '  <div class="ui tab q-tab-plain" data-tab="rules">' +
        '    <div class="q-toolbar">' +
        '      <div class="q-toolbar-left"><span class="q-text-secondary" style="font-size:13px;">Custom domain block and allowlist exception policies take precedence over subscribed filter lists.</span></div>' +
        '      <div class="q-toolbar-right"><button type="button" class="ui primary small button" id="q-ab-open-rule-btn"><i data-lucide="plus" class="q-icon q-icon-sm"></i><span>Add Domain Rule</span></button></div>' +
        '    </div>' +
        '    <div class="q-ab-rules-grid">' +
        '      <div class="q-card">' +
        '        <div class="q-card-header"><div><h2 class="q-card-title"><i data-lucide="shield-alert" class="q-icon q-text-danger"></i><span>Custom Blocked Domains</span></h2><p class="q-card-subtitle">Domains and subdomains blocked unconditionally across LAN &amp; VPN clients.</p></div></div>' +
        '        <div class="q-table-wrap"><table class="ui striped table"><thead><tr><th>Domain &amp; Note</th><th style="width:94px;">Status</th><th style="width:52px;">Del</th></tr></thead><tbody id="q-ab-blk-tbody"></tbody></table></div>' +
        '      </div>' +
        '      <div class="q-card">' +
        '        <div class="q-card-header"><div><h2 class="q-card-title"><i data-lucide="shield-check" class="q-icon q-text-success"></i><span>Allowlist Exceptions</span></h2><p class="q-card-subtitle">Trusted domains explicitly exempted from blocklist filtering.</p></div></div>' +
        '        <div class="q-table-wrap"><table class="ui striped table"><thead><tr><th>Domain &amp; Note</th><th style="width:94px;">Status</th><th style="width:52px;">Del</th></tr></thead><tbody id="q-ab-alw-tbody"></tbody></table></div>' +
        '      </div>' +
        '    </div>' +
        '  </div>' +

        // Tab 3: Blocked Services (1-Click App Blocking)
        '  <div class="ui tab q-tab-plain" data-tab="services">' +
        '    <div class="q-card">' +
        '      <div class="q-toolbar">' +
        '        <div class="q-toolbar-left">' +
        '          <div><h2 class="q-card-title">1-Click Service &amp; Application Blocking</h2><p class="q-card-subtitle">Block entire platforms (including all associated API, media, and CDN domains) across LAN &amp; WireGuard clients.</p></div>' +
        '        </div>' +
        '        <div class="q-toolbar-right">' +
        '          <div class="ui input q-input-icon"><i data-lucide="search" class="q-icon"></i><input type="search" id="q-ab-svc-search" placeholder="Search YouTube, TikTok, Steam..."></div>' +
        '        </div>' +
        '      </div>' +
        '      <div class="q-service-group-pills" style="margin-bottom:var(--q-space-4);">' + groupPillsHtml + '</div>' +
        '      <div class="q-service-block-grid" id="q-ab-services-grid"></div>' +
        '    </div>' +
        '  </div>' +

        // Tab 4: Family Safety & SafeSearch
        '  <div class="ui tab q-tab-plain" data-tab="safety">' +
        '    <div class="q-ab-rules-grid" style="margin-bottom:var(--q-space-4);">' +
        '      <div class="q-card">' +
        '        <div style="display:flex;align-items:center;justify-content:space-between;gap:16px;">' +
        '          <div><h2 class="q-card-title" style="margin-bottom:4px;"><i data-lucide="shield-check" class="q-icon q-text-success"></i><span>Browsing Security (Malware &amp; Phishing)</span></h2><p class="q-card-subtitle">Checks queried domains against AdGuard Safe Browsing privacy-preserving prefix hashes.</p></div>' +
        '          <div class="ui toggle checkbox" id="q-ab-sb-chk"><input type="checkbox" id="q-ab-sb"><label></label></div>' +
        '        </div>' +
        '      </div>' +
        '      <div class="q-card">' +
        '        <div style="display:flex;align-items:center;justify-content:space-between;gap:16px;">' +
        '          <div><h2 class="q-card-title" style="margin-bottom:4px;"><i data-lucide="lock" class="q-icon q-text-warning"></i><span>Parental Control (Adult Domains)</span></h2><p class="q-card-subtitle">Blocks adult and explicit domains network-wide (or override per device in Client Profiles).</p></div>' +
        '          <div class="ui toggle checkbox" id="q-ab-parental-chk"><input type="checkbox" id="q-ab-parental"><label></label></div>' +
        '        </div>' +
        '      </div>' +
        '    </div>' +
        '    <div class="q-card">' +
        '      <div class="q-card-header">' +
        '        <div><h2 class="q-card-title"><i data-lucide="search" class="q-icon q-text-accent"></i><span>SafeSearch Engine Enforcement</span></h2><p class="q-card-subtitle">Rewrites search engine DNS answers to their strict SafeSearch / Restricted Mode CNAME endpoints.</p></div>' +
        '        <div class="ui toggle checkbox" id="q-ab-ss-enabled-chk"><input type="checkbox" id="q-ab-ss-enabled"><label for="q-ab-ss-enabled">Enforce SafeSearch</label></div>' +
        '      </div>' +
        '      <div class="q-service-block-grid" id="q-ab-ss-engines-grid"></div>' +
        '    </div>' +
        '  </div>' +

        // Tab 5: Per-Client Profiles
        '  <div class="ui tab q-tab-plain" data-tab="clients">' +
        '    <div class="q-card">' +
        '      <div class="q-card-header">' +
        '        <div><h2 class="q-card-title"><i data-lucide="users" class="q-icon q-text-accent"></i><span>Per-Client DNS Filtering &amp; Parental Profiles</span></h2><p class="q-card-subtitle">Assign device-specific filtering, SafeSearch, Parental Control, or app blocks by IP, CIDR, or MAC address.</p></div>' +
        '        <button type="button" class="ui primary small button" id="q-ab-open-client-btn"><i data-lucide="plus" class="q-icon q-icon-sm"></i><span>Add Client Profile</span></button>' +
        '      </div>' +
        '      <div class="q-table-wrap"><table class="ui selectable striped table"><thead><tr><th>Client Name</th><th>Matched IP / CIDR / MAC</th><th>Effective Policy</th><th style="width:86px;">Edit</th></tr></thead><tbody id="q-ab-clients-tbody"></tbody></table></div>' +
        '    </div>' +
        '  </div>' +

        // Tab 6: Live Query Log & Transparent DNS Redirect
        '  <div class="ui tab q-tab-plain" data-tab="queries">' +
        '    <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '      <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:16px;">' +
        '        <div>' +
        '          <h2 class="q-card-title" style="margin-bottom:4px;">Enforce Router DNS (Intercept Hardcoded :53 Bypasses)</h2>' +
        '          <p class="q-card-subtitle">Transparently redirects outbound LAN TCP/UDP port 53 queries aimed at external resolvers into the local DNS filtering engine.</p>' +
        '        </div>' +
        '        <div class="ui toggle checkbox" id="q-ab-force-chk"><input type="checkbox" id="q-ab-force"><label for="q-ab-force">Transparent :53 Redirect</label></div>' +
        '      </div>' +
        '    </div>' +

        '    <div class="q-card">' +
        '      <div class="q-toolbar">' +
        '        <div class="q-toolbar-left">' +
        '          <h2 class="q-card-title" style="margin-right:12px;">Recent DNS Queries</h2>' +
        '          <div class="ui input q-input-icon"><i data-lucide="search" class="q-icon"></i><input type="search" id="q-ab-qsearch" placeholder="Search domain, client IP, reason..."></div>' +
        '          <div class="ui selection dropdown" id="q-ab-qact-dd" data-q-manual-init style="min-width:136px;"><input type="hidden" value="all"><i class="dropdown icon"></i><div class="text">All Queries</div><div class="menu"><div class="item" data-value="all">All Queries</div><div class="item" data-value="blocked">Blocked Only</div><div class="item" data-value="allowed">Resolved Only</div></div></div>' +
        '        </div>' +
        '        <div class="q-toolbar-right">' +
        '          <button type="button" class="ui mini basic button" id="q-ab-stats-reset"><i data-lucide="rotate-ccw" class="q-icon q-icon-sm"></i><span>Reset Stats</span></button>' +
        '          <button type="button" class="ui mini basic negative button" id="q-ab-qlog-clear"><i data-lucide="trash-2" class="q-icon q-icon-sm"></i><span>Clear Log</span></button>' +
        '          <button type="button" class="ui mini secondary button" id="q-ab-qlog-refresh"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>Refresh Log</span></button>' +
        '        </div>' +
        '      </div>' +
        '      <div class="q-table-wrap"><table class="ui selectable striped table"><thead><tr><th style="width:86px;">Time</th><th>Client</th><th>Queried Domain</th><th style="width:112px;">Status</th><th>Filter / Latency</th><th style="width:94px;">Quick Rule</th></tr></thead><tbody id="q-ab-qlog-tbody"></tbody></table></div>' +
        '    </div>' +
        '  </div>' +
        '</div>' +
        renderModalsHtml();

      $container.html(html);
      if (Hive.icons) Hive.icons.render();
      if (Hive.ui) Hive.ui.init($container);

      $('#q-ab-qact-dd').dropdown({ onChange: function (v) { state.queryAction = v || 'all'; renderQueryLog(); } });
      renderAllTabs();
    });

    $container.on('change.qAdblock', '#q-ab-enabled', function () {
      var enabled = this.checked;
      if (state.adblock) state.adblock.enabled = enabled;
      updateKpis();
      Hive.services.adblock.toggleEnabled(enabled).then(function () {
        Hive.ui.notify({ title: 'DNS Protection Staged', message: 'Protection ' + (enabled ? 'enabled' : 'paused') + ' in pending changes.', type: 'info', displayTime: 2200 });
      });
    });

    $container.on('change.qAdblock', '#q-ab-force', function () {
      var enabled = this.checked;
      if (state.adblock) state.adblock.forceDns = enabled;
      updateKpis();
      Hive.services.adblock.toggleForceDns(enabled).then(function () {
        Hive.ui.notify({ title: 'Transparent DNS Staged', message: 'Port 53 redirect ' + (enabled ? 'enabled' : 'disabled') + ' in pending changes.', type: 'info', displayTime: 2200 });
      });
    });

    $container.on('change.qAdblock', '#q-ab-sb', function () {
      Hive.services.adblock.toggleSafeBrowsing(this.checked);
    });

    $container.on('change.qAdblock', '#q-ab-parental', function () {
      Hive.services.adblock.toggleParental(this.checked);
    });

    $container.on('change.qAdblock', '#q-ab-ss-enabled', function () {
      var enabled = this.checked;
      Hive.services.adblock.updateSafeSearch({ enabled: enabled }).then(function () {
        state.adblock = JSON.parse(JSON.stringify(Hive.store.getState().adblock));
        renderSafetyAndClients();
      });
    });

    $container.on('change.qAdblock', '.q-ab-ss-eng input', function () {
      var eng = $(this).closest('.q-ab-ss-eng').attr('data-eng');
      var patch = {};
      patch[eng] = this.checked;
      Hive.services.adblock.updateSafeSearch(patch).then(function () {
        state.adblock = JSON.parse(JSON.stringify(Hive.store.getState().adblock));
        renderSafetyAndClients();
      });
    });

    $container.on('click.qAdblock', '#q-ab-open-client-btn', function () {
      openClientModal(null);
    });

    $container.on('click.qAdblock', '.q-ab-client-edit', function () {
      openClientModal($(this).attr('data-id'));
    });

    $container.on('click.qAdblock', '.q-ab-client-del', function () {
      Hive.services.adblock.deleteClient($(this).attr('data-id')).then(function () {
        Hive.ui.notify({ title: 'Client Profile Removal Staged', message: 'Client policy queued for removal.', type: 'warning' });
      });
    });

    $container.on('change.qAdblock', '.q-ab-feed-toggle input', function () {
      var $toggle = $(this).closest('.q-ab-feed-toggle');
      var id = $toggle.attr('data-id');
      var enabled = this.checked;
      $toggle.closest('tr').toggleClass('q-rule-disabled', !enabled);
      Hive.services.adblock.toggleFeed(id, enabled);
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
      Hive.services.adblock.toggleBlockedService(svcId, blocked);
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
        title: 'Clear DNS Query Log?',
        message: 'Permanently clear all recorded entries in the DNS query log?',
        confirmText: 'Clear Query Log',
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
              Hive.ui.notify({ title: 'Query Log Cleared', message: 'DNS query history cleared.', type: 'warning' });
            })
            .catch(function (err) {
              Hive.ui.notify({ title: 'Clear Failed', message: err.message || 'Could not clear query log.', type: 'error' });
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
        title: 'Reset DNS Statistics?',
        message: 'Reset cumulative query and blocked-domain counters to zero?',
        confirmText: 'Reset Statistics',
        danger: true,
        onConfirm: function () {
          $btn.addClass('loading disabled');
          Hive.services.adblock
            .resetStats()
            .then(function (data) {
              if (!state.$root) return;
              state.adblock = data;
              updateKpis();
              Hive.ui.notify({ title: 'Statistics Reset', message: 'DNS telemetry counters reset to zero.', type: 'info' });
            })
            .catch(function (err) {
              Hive.ui.notify({ title: 'Reset Failed', message: err.message || 'Could not reset statistics.', type: 'error' });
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
      Hive.services.adblock
        .refreshFeeds()
        .then(function () {
          Hive.ui.notify({ title: 'Filter Lists Synced', message: 'AdGuardHome refreshed all active DNSBL subscriptions.', type: 'success' });
          loadAndRender();
        })
        .catch(function (err) {
          Hive.ui.notify({ title: 'Refresh Failed', message: err.message || 'Could not refresh filter lists.', type: 'error' });
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });

    $container.on('click.qAdblock', '#q-ab-qlog-refresh', function () {
      var $btn = $(this);
      if ($btn.hasClass('loading')) return;
      $btn.addClass('loading disabled');
      Hive.services.adblock
        .refreshQueryLog()
        .then(function (data) {
          if (!state.$root) return;
          state.adblock = data;
          updateKpis();
          renderQueryLog();
          Hive.ui.notify({ title: 'Query Log Refreshed', message: 'Fetched latest DNS queries and counters.', type: 'info', displayTime: 1800 });
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });

    $container.on('click.qAdblock', '#q-ab-open-feed-btn', function () {
      openFeedModal(null);
    });

    $container.on('click.qAdblock', '.q-ab-feed-edit', function () {
      openFeedModal($(this).attr('data-id'));
    });

    $container.on('click.qAdblock', '#q-ab-open-rule-btn', function () {
      $('#q-ab-rdom, #q-ab-rreason').val('');
      $('#q-ab-rdom-field').removeClass('error');
      $('#q-ab-rdom-err').attr('hidden', true);
      Hive.ui.openModal('#q-ab-rule-modal');
    });

    $container.on('click.qAdblock', '.q-ab-feed-del', function () {
      Hive.services.adblock.deleteFeed($(this).attr('data-id')).then(function () {
        Hive.ui.notify({ title: 'Filter List Removal Staged', message: 'Subscription queued for removal.', type: 'warning' });
      });
    });

    $container.on('click.qAdblock', '.q-ab-rule-del', function () {
      var listType = $(this).attr('data-list');
      Hive.services.adblock.deleteRule(listType, $(this).attr('data-id')).then(function () {
        Hive.ui.notify({ title: 'Rule Removal Staged', message: 'Domain rule queued for deletion.', type: 'warning' });
      });
    });

    $container.on('click.qAdblock', '.q-ab-quick-allow', function () {
      var dom = $(this).attr('data-domain');
      Hive.services.adblock.addRule('allow', { domain: dom, reason: 'Allowed from query log' }).then(function (res) {
        if (res.ok) Hive.ui.notify({ title: 'Allowlist Staged', message: dom + ' added to Allowlist exceptions.', type: 'success' });
      });
    });

    $container.on('click.qAdblock', '.q-ab-quick-block', function () {
      var dom = $(this).attr('data-domain');
      Hive.services.adblock.addRule('block', { domain: dom, reason: 'Blocked from query log' }).then(function (res) {
        if (res.ok) Hive.ui.notify({ title: 'Block Rule Staged', message: dom + ' added to Custom Blocked Domains.', type: 'warning' });
      });
    });

    $container.on('input.qAdblock', '#q-ab-qsearch', function () {
      state.querySearch = $.trim($(this).val());
      renderQueryLog();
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
          $('#q-ab-enabled-chk').checkbox(state.adblock.enabled ? 'set checked' : 'set unchecked');
          $('#q-ab-force-chk').checkbox(state.adblock.forceDns ? 'set checked' : 'set unchecked');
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

/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2027 Y.A.C. (yalcer)
   Project: NetBeeRF (https://github.com/yalcer/NetBee)

   Hive — Modular Client-Side Hash Router (with On-Demand Lazy Module Loading)
   Manages route registry, async lazy script loading, mount()/unmount()
   lifecycle, breadcrumbs, hover prefetching & fallback placeholder.
   ========================================================================== */
(function (window, $) {
  'use strict';

  var Hive = (window.Hive = window.Hive || {});
  var registry = {};
  var activeModule = null;
  var activeRoute = '';
  // Monotonic navigation counter used to discard stale async lazy-load completions
  // when the user switches routes before an earlier module script finishes loading.
  var resolveSeq = 0;
  var DEFAULT_ROUTE = '/overview/system';

  function register(route, moduleDef) {
    registry[route] = moduleDef;
  }

  function parseHashParts(explicitRaw) {
    var raw = explicitRaw !== undefined && explicitRaw !== null
      ? String(explicitRaw)
      : (window.location.hash ? window.location.hash.slice(1) : '');
    if (raw.charAt(0) === '#') raw = raw.slice(1);
    var qIdx = raw.indexOf('?');
    var pathPart = qIdx >= 0 ? raw.slice(0, qIdx) : raw;
    var queryPart = qIdx >= 0 ? raw.slice(qIdx + 1) : '';
    if (!pathPart || pathPart === '/') pathPart = DEFAULT_ROUTE;
    else if (pathPart.charAt(0) !== '/') pathPart = '/' + pathPart;
    return { path: pathPart, query: queryPart };
  }

  function parseHash() {
    return parseHashParts().path;
  }

  function getQueryParam(key) {
    if (!key) return '';
    var q = parseHashParts().query;
    if (!q) return '';
    if (typeof window.URLSearchParams === 'function') {
      return window.URLSearchParams ? (new window.URLSearchParams(q).get(key) || '') : '';
    }
    var pairs = q.split('&');
    for (var i = 0; i < pairs.length; i++) {
      var kv = pairs[i].split('=');
      if (decodeURIComponent(kv[0] || '') === key) {
        return decodeURIComponent(kv.slice(1).join('=') || '');
      }
    }
    return '';
  }

  function setQueryParam(key, value) {
    if (!key) return;
    var parts = parseHashParts();
    var nextQuery = '';
    if (typeof window.URLSearchParams === 'function') {
      var params = new window.URLSearchParams(parts.query);
      if (value === undefined || value === null || value === '') {
        params.delete(key);
      } else {
        params.set(key, String(value));
      }
      nextQuery = params.toString();
    } else if (value !== undefined && value !== null && value !== '') {
      nextQuery = encodeURIComponent(key) + '=' + encodeURIComponent(String(value));
    }
    var nextHash = '#' + parts.path + (nextQuery ? '?' + nextQuery : '');
    if (window.location.hash === nextHash) return;
    try {
      window.history.replaceState(null, '', nextHash);
    } catch (e) {
      // Fallback ignored to avoid recursive hashchange navigation on restricted origins
    }
  }

  function tr(k, p, fb) {
    return Hive.i18n ? Hive.i18n.t(k, p, fb) : (typeof p === 'string' ? p : (fb || k));
  }

  function localizeNavItem(item, groupObj) {
    if (!item) return null;
    var gId = (groupObj && groupObj.id) || String(item.group || '').toLowerCase();
    return Object.assign({}, item, {
      label: tr('nav.' + item.id, item.label),
      group: tr('nav.group.' + gId, (groupObj && groupObj.label) || item.group),
      description: tr('nav.desc.' + item.id, item.description || '')
    });
  }

  function findNavItem(route) {
    var lookup = route;
    if (route === '/system/service-logs' || route === '/system/kernel-logs') {
      lookup = '/system/logs';
    }
    var groups = (Hive.config && Hive.config.navigation) || [];
    for (var i = 0; i < groups.length; i++) {
      var items = groups[i].items || [];
      for (var j = 0; j < items.length; j++) {
        if (items[j].route === lookup) {
          return localizeNavItem(items[j], groups[i]);
        }
      }
    }
    return null;
  }

  function getModuleScript(route) {
    var map = (Hive.config && Hive.config.moduleScripts) || {};
    return map[route] || '';
  }

  function prefetch(route) {
    if (!route || registry[route]) return;
    var src = getModuleScript(route);
    if (src && Hive.lazy && Hive.lazy.prefetchScript) {
      Hive.lazy.prefetchScript(src);
    }
  }

  function unmountCurrent() {
    var $mount = $('#q-module-mount');
    if (Hive.lazy && $mount.length) {
      Hive.lazy.disconnect($mount);
    }
    if (Hive.charts && typeof Hive.charts.destroy === 'function' && $mount.length) {
      Hive.charts.destroy($mount);
    }
    if (activeModule && typeof activeModule.unmount === 'function') {
      try {
        activeModule.unmount();
      } catch (err) {
        // Ensure navigation continues even if a module teardown fails
      }
    }
    activeModule = null;

    // Clean any orphaned detached module modals and unlock body scroll if no shell modal is open
    $('.ui.dimmer.modals.page > .ui.modal:not(.q-shell-modal)').remove();
    if (!$('.ui.modal.q-shell-modal.active').length) {
      $('.ui.dimmer.modals.page').removeClass('visible active animating');
      $('body').removeClass('dimmed scrolling');
    }
  }

  function navigate(route) {
    var normalized = route.charAt(0) === '/' ? route : '/' + route;
    if (window.location.hash === '#' + normalized) {
      resolve(normalized);
    } else {
      window.location.hash = '#' + normalized;
    }
  }

  function triggerViewEnter($el) {
    if (!$el || !$el.length) return;
    $el.removeClass('q-view-animate');
    // Force a synchronous reflow so re-adding the animation class restarts CSS transitions.
    void $el[0].offsetWidth;
    $el.addClass('q-view-animate');
  }

  function renderLazyLoadingSkeleton($mount, title, route) {
    if (Hive.lazy && typeof Hive.lazy.renderRouteSkeleton === 'function') {
      Hive.lazy.renderRouteSkeleton($mount, route, title);
      return;
    }
    var loadMsg = Hive.i18n ? Hive.i18n.tHtml('router.loading_module', { title: title || tr('router.module', 'Module') }, 'Loading {title}...') : ('Loading ' + (title || 'Module') + '...');
    $mount.html(
      '<div class="q-lazy-route-loader" role="status" aria-live="polite">' +
      '  <div class="ui active inline loader"></div>' +
      '  <span class="q-text-muted">' + loadMsg + '</span>' +
      '</div>'
    );
  }

  function mountRegisteredModule(route, mod, navItem, $mount, $placeholder) {
    $placeholder.attr('hidden', true);
    $mount.removeAttr('hidden').empty();

    var navTarget = mod.navRoute || (navItem ? navItem.route : route);
    $('.q-nav-item, .q-bottom-nav-item').removeClass('is-active').removeAttr('aria-current');
    var $activeNav = $('.q-nav-item, .q-bottom-nav-item')
      .filter(function () { return $(this).attr('data-q-route') === navTarget; })
      .addClass('is-active')
      .attr('aria-current', 'page');
    var sidebarActive = $activeNav.filter('.q-nav-item')[0];
    if (sidebarActive && typeof sidebarActive.scrollIntoView === 'function') {
      try { sidebarActive.scrollIntoView({ block: 'nearest' }); } catch (e) {}
    }

    var groupName = navItem ? navItem.group : (mod.groupKey ? tr(mod.groupKey, mod.group) : (mod.group || tr('router.module', 'Module')));
    var title = navItem ? navItem.label : (mod.titleKey ? tr(mod.titleKey, mod.title) : (mod.title || 'Hive'));

    if (Hive.shell && Hive.shell.updateBreadcrumbs) {
      Hive.shell.updateBreadcrumbs([
        { label: 'Hive', href: '#/overview/system' },
        { label: groupName },
        { label: title }
      ]);
    }
    document.title = title + ' — Hive';
    if (typeof window.scrollTo === 'function') window.scrollTo(0, 0);
    var ann = document.getElementById('q-route-announcer');
    if (!ann) {
      ann = document.createElement('div');
      ann.id = 'q-route-announcer';
      ann.setAttribute('aria-live', 'polite');
      ann.setAttribute('aria-atomic', 'true');
      ann.style.cssText = 'position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap;';
      document.body.appendChild(ann);
    }
    ann.textContent = title;

    // Show structured shimmer immediately while async module getOverview() resolves
    renderLazyLoadingSkeleton($mount, title, route);

    activeModule = mod;
    mod.mount($mount);
    triggerViewEnter($mount);

    if (Hive.icons) Hive.icons.render($mount[0]);
    if (Hive.ui) Hive.ui.init($mount);
  }

  function renderUnknownPlaceholder(route, navItem, $mount, $placeholder) {
    $mount.empty().attr('hidden', true);
    $placeholder.removeAttr('hidden');
    triggerViewEnter($placeholder);

    if (navItem) {
      $('.q-nav-item')
        .filter(function () { return $(this).attr('data-q-route') === navItem.route; })
        .addClass('is-active');
      $('#q-placeholder-group').text(navItem.group);
      $('#q-placeholder-title').text(navItem.label);
      $('#q-placeholder-desc').text(navItem.description);
      $('#q-placeholder-route').text(navItem.route);
      $('#q-placeholder-icon-wrap').html('<i data-lucide="' + navItem.icon + '" class="q-icon q-icon-xl"></i>');

      if (Hive.shell && Hive.shell.updateBreadcrumbs) {
        Hive.shell.updateBreadcrumbs([
          { label: 'Hive', href: '#/overview/system' },
          { label: navItem.group },
          { label: navItem.label }
        ]);
      }
      document.title = navItem.label + ' — Hive';
    } else {
      $('#q-placeholder-group').text(tr('router.route', 'Route'));
      $('#q-placeholder-title').text(tr('router.module_not_found', 'Module Not Found'));
      $('#q-placeholder-desc').text(tr('router.no_module_at_route', 'No module is registered at this route.'));
      $('#q-placeholder-route').text(route);
      $('#q-placeholder-icon-wrap').html('<i data-lucide="compass" class="q-icon q-icon-xl"></i>');
      if (Hive.shell && Hive.shell.updateBreadcrumbs) {
        Hive.shell.updateBreadcrumbs([
          { label: 'Hive', href: '#/overview/system' },
          { label: tr('router.not_found', 'Not Found') }
        ]);
      }
      document.title = tr('router.not_found', 'Not Found') + ' — Hive';
    }

    if (Hive.icons) Hive.icons.render();
  }

  function resolve(explicitRoute) {
    var route = explicitRoute ? parseHashParts(explicitRoute).path : parseHash();
    // Enforce mandatory First-Boot Setup Wizard until default password is changed
    if (
      Hive.auth &&
      typeof Hive.auth.isAuthenticated === 'function' &&
      Hive.auth.isAuthenticated() &&
      Hive.auth.getSession().mustChangePassword &&
      route !== '/setup'
    ) {
      route = '/setup';
      if (window.location.hash !== '#/setup') {
        try {
          window.history.replaceState(null, '', '#/setup');
        } catch (e) {
          window.location.hash = '#/setup';
        }
      }
    }
    var $mount = $('#q-module-mount');
    var $placeholder = $('#q-shell-placeholder-view');

    if (!$mount.length) return;

    // Preserve mounted module state when navigating only between ?tab= panes on the same route
    if (!explicitRoute && route === activeRoute && activeModule) {
      var targetTab = getQueryParam('tab');
      if (targetTab) {
        var $tabItem = $mount.find('.q-zone-tabs-bar .ui.menu .item[data-tab="' + targetTab + '"]');
        if ($tabItem.length && !$tabItem.hasClass('active')) {
          $tabItem.trigger('click');
          return;
        }
      }
      if (!targetTab) return;
    }

    resolveSeq += 1;
    var seq = resolveSeq;

    unmountCurrent();
    document.documentElement.classList.toggle('q-setup-mode', route === '/setup');
    activeRoute = route;
    $('.q-nav-item, .q-bottom-nav-item').removeClass('is-active');

    var mod = registry[route];
    var navItem = findNavItem(route);

    if (mod) {
      mountRegisteredModule(route, mod, navItem, $mount, $placeholder);
      return;
    }

    // Lazy-load route script on first visit
    var scriptSrc = getModuleScript(route);
    if (scriptSrc && Hive.lazy && typeof Hive.lazy.loadScript === 'function') {
      $placeholder.attr('hidden', true);
      $mount.removeAttr('hidden');
      if (navItem) {
        $('.q-nav-item, .q-bottom-nav-item')
          .filter(function () { return $(this).attr('data-q-route') === navItem.route; })
          .addClass('is-active');
        if (Hive.shell && Hive.shell.updateBreadcrumbs) {
          Hive.shell.updateBreadcrumbs([
            { label: 'Hive', href: '#/overview/system' },
            { label: navItem.group },
            { label: navItem.label }
          ]);
        }
      }
      renderLazyLoadingSkeleton($mount, navItem ? navItem.label : route, route);

      Hive.lazy
        .loadScript(scriptSrc)
        .then(function () {
          if (seq !== resolveSeq) return;
          var loadedMod = registry[route];
          if (loadedMod) {
            mountRegisteredModule(route, loadedMod, navItem, $mount, $placeholder);
          } else {
            renderUnknownPlaceholder(route, navItem, $mount, $placeholder);
          }
        })
        .catch(function () {
          if (seq !== resolveSeq) return;
          renderUnknownPlaceholder(route, navItem, $mount, $placeholder);
        });
      return;
    }

    renderUnknownPlaceholder(route, navItem, $mount, $placeholder);
  }

  function start() {
    $(window).off('hashchange.qRouter').on('hashchange.qRouter', function () {
      resolve();
    });
    resolve();
  }

  Hive.router = {
    defaultRoute: DEFAULT_ROUTE,
    register: register,
    navigate: navigate,
    prefetch: prefetch,
    resolve: resolve,
    getQueryParam: getQueryParam,
    setQueryParam: setQueryParam,
    current: function () { return activeRoute; },
    start: start
  };
})(window, window.jQuery);

/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2027 Y.A.C. (yalcer)
   Project: NetBeeRF (https://github.com/yalcer/NetBee)

   Hive — Application Shell Controller (Auth, Live SSE Stream & 60s Rollback)
   ========================================================================== */
(function (window, $) {
  'use strict';

  var Hive = (window.Hive = window.Hive || {});
  var SIDEBAR_KEY = (Hive.config && Hive.config.storageKeys.sidebarCollapsed) || 'hive.sidebarCollapsed';
  var MOBILE_BREAKPOINT = 992;

  var sseSource = null;
  var sseReconnectTimer = null;
  var sseWatchdogTimer = null;
  var lastSseActivityAt = 0;
  var lastNetSig = '';
  var lastSseIfaceKeys = '';
  var wanSyncTimer = null;
  var lastCoreRefreshAt = 0;
  var routerOffline = false;
  var routerOfflineSince = 0;
  var offlineProbeTimer = null;
  var offlineTickTimer = null;
  var healthProbeInFlight = false;
  var rollbackInterval = null;
  var rollbackExpiresMs = 0;
  var activeRollbackExpiresAt = '';
  var dismissedRollbackExpiresAt = '';
  var dismissedRollbackAtMs = 0;
  var routerStarted = false;

  function tr(k, params, fb) {
    return Hive.i18n ? Hive.i18n.t(k, params, fb) : (typeof params === 'string' ? params : (fb || k));
  }

  function tn(k, count, params, fbOne, fbOther) {
    return Hive.i18n ? Hive.i18n.tn(k, count, params, fbOne, fbOther) : (count === 1 ? fbOne : fbOther);
  }

  function safeEscape(str) {
    if (Hive.format && Hive.format.escapeHtml) return Hive.format.escapeHtml(str);
    return String(str === undefined || str === null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function renderSidebarNav(pageType) {
    var $container = $('#q-sidebar-nav-groups');
    if (!$container.length) return;

    var groups = (Hive.config && Hive.config.navigation) || [];
    var html = '';

    groups.forEach(function (group) {
      var gLabel = safeEscape(tr('nav.group.' + group.id, group.label));
      html += '<div class="q-nav-group" role="group" aria-labelledby="q-nav-group-' + group.id + '">';
      html += '<div class="q-nav-group-label" id="q-nav-group-' + group.id + '">' + gLabel + '</div>';
      html += '<ul class="q-nav-list">';

      group.items.forEach(function (item) {
        var href = '#' + item.route;
        var iLabel = safeEscape(tr('nav.' + item.id, item.label));
        html += '<li>';
        html +=
          '<a href="' +
          href +
          '" class="q-nav-item" data-q-route="' +
          item.route +
          '" data-q-label="' +
          iLabel +
          '" title="' +
          iLabel +
          '">';
        html += '<i data-lucide="' + item.icon + '" class="q-icon"></i>';
        html += '<span class="q-nav-label">' + iLabel + '</span>';
        html += '</a>';
        html += '</li>';
      });

      html += '</ul></div>';
    });

    $container.html(html);
  }

  function syncQuickLangSwitcher() {
    var $dd = $('#q-topbar-lang-dd');
    var $menu = $('#q-topbar-lang-menu');
    if (!$dd.length || !$menu.length || !Hive.i18n || typeof Hive.i18n.getMeta !== 'function') return;
    var meta = Hive.i18n.getMeta();
    var installed = Array.isArray(meta.installed) && meta.installed.length
      ? meta.installed
      : [{ code: 'en', name: 'English', native_name: 'English' }];
    var cur = meta.code || 'en';
    var itemsHtml = '<div class="header">' + safeEscape(tr('shell.language_menu_title', 'Interface Language')) + '</div>';
    installed.forEach(function (lang) {
      var code = lang.code || 'en';
      var label = lang.native_name || lang.name || code;
      var active = code === cur;
      itemsHtml +=
        '<div class="item' + (active ? ' active selected' : '') + '" data-q-switch-lang="' + safeEscape(code) + '">' +
        '  <span style="display:flex;align-items:center;justify-content:space-between;gap:12px;width:100%;">' +
        '    <span>' + safeEscape(label) + '</span>' +
        '    <span class="q-mono q-text-muted" style="font-size:11px;">' + safeEscape(code.toUpperCase()) + (active ? ' ✓' : '') + '</span>' +
        '  </span>' +
        '</div>';
    });
    itemsHtml += '<div class="divider"></div>';
    itemsHtml += '<div class="item" data-q-action="open-lang-settings"><i data-lucide="download" class="q-icon"></i><span>' + safeEscape(tr('shell.manage_languages', 'Manage Languages…')) + '</span></div>';
    $menu.html(itemsHtml);
    $dd.removeAttr('hidden');
    if (Hive.icons) Hive.icons.render($dd[0]);
  }

  function updateBreadcrumbs(segments) {
    var html = '<ol>';
    segments.forEach(function (seg, idx) {
      var isLast = idx === segments.length - 1;
      html += '<li>';
      if (idx > 0) {
        html += '<span class="q-breadcrumb-sep" aria-hidden="true">/</span>';
      }
      if (isLast) {
        html += '<span class="q-breadcrumb-current" aria-current="page">' + safeEscape(seg.label) + '</span>';
      } else if (seg.href) {
        html += '<a class="q-breadcrumb-link" href="' + safeEscape(seg.href) + '">' + safeEscape(seg.label) + '</a>';
      } else {
        html += '<span>' + safeEscape(seg.label) + '</span>';
      }
      html += '</li>';
    });
    html += '</ol>';

    $('[data-q-breadcrumbs]').html(html);
  }

  var sidebarTooltipTimer = null;

  function syncCollapsedTooltips(collapsed) {
    var $items = $('#q-sidebar .q-nav-item');
    if (!$items.length || typeof $items.popup !== 'function') return;

    $items.popup('destroy');
    if (collapsed && window.innerWidth > MOBILE_BREAKPOINT) {
      $items.each(function () {
        var $el = $(this);
        var label = $el.attr('data-q-label') || $el.find('.q-nav-label').text();
        if (label) {
          $el.removeAttr('title');
          $el.popup({
            content: label,
            position: 'right center',
            variation: 'mini',
            delay: { show: 80, hide: 0 }
          });
        }
      });
    } else {
      $items.each(function () {
        var $el = $(this);
        var label = $el.attr('data-q-label') || $el.find('.q-nav-label').text();
        if (label) $el.attr('title', label);
      });
    }
  }

  function setDesktopCollapsed(collapsed) {
    var root = document.documentElement;
    if (sidebarTooltipTimer) {
      window.clearTimeout(sidebarTooltipTimer);
      sidebarTooltipTimer = null;
    }
    if (!collapsed) {
      var $items = $('#q-sidebar .q-nav-item');
      if ($items.length && typeof $items.popup === 'function') {
        $items.popup('destroy');
      }
    }
    root.classList.toggle('q-sidebar-collapsed', collapsed);
    $('[data-q-sidebar-toggle]').attr('aria-expanded', String(!collapsed));

    sidebarTooltipTimer = window.setTimeout(function () {
      sidebarTooltipTimer = null;
      syncCollapsedTooltips(collapsed);
    }, 220);

    try {
      window.localStorage.setItem(SIDEBAR_KEY, String(collapsed));
    } catch (err) {
      // Ignore storage errors
    }
  }

  var lastDrawerFocusEl = null;

  function setMobileDrawer(open) {
    var root = document.documentElement;
    var wasOpen = root.classList.contains('q-mobile-nav-open');
    root.classList.toggle('q-mobile-nav-open', open);
    if (document.body) {
      document.body.classList.toggle('q-drawer-scroll-lock', open);
    }
    $('[data-q-mobile-menu]').attr('aria-expanded', String(open));
    var isMob = window.innerWidth <= MOBILE_BREAKPOINT;
    $('#q-sidebar').attr('aria-hidden', isMob ? String(!open) : 'false');
    var mainWrap = document.querySelector('.q-main-wrapper');
    if (mainWrap && 'inert' in mainWrap) {
      mainWrap.inert = Boolean(open && isMob);
    }
    if (open && !wasOpen) {
      lastDrawerFocusEl = document.activeElement;
      var firstFocus = document.querySelector('#q-sidebar .q-nav-item.is-active, #q-sidebar .q-nav-item');
      if (firstFocus && typeof firstFocus.focus === 'function') {
        window.setTimeout(function () { firstFocus.focus(); }, 40);
      }
    } else if (!open && wasOpen && lastDrawerFocusEl && typeof lastDrawerFocusEl.focus === 'function') {
      try { lastDrawerFocusEl.focus(); } catch (e) {}
      lastDrawerFocusEl = null;
    }
  }

  function bindMobileDrawerGestures() {
    var sidebar = document.getElementById('q-sidebar');
    if (!sidebar || sidebar.dataset.qSwipeBound) return;
    sidebar.dataset.qSwipeBound = '1';

    var startX = 0;
    var startY = 0;
    var startScrollTop = 0;
    var tracking = false;

    sidebar.addEventListener('touchstart', function (e) {
      if (!document.documentElement.classList.contains('q-mobile-nav-open')) return;
      if (!e.touches || e.touches.length !== 1) return;
      var navEl = sidebar.querySelector('.q-sidebar-nav');
      startX = e.touches[0].clientX;
      startY = e.touches[0].clientY;
      startScrollTop = navEl ? navEl.scrollTop : 0;
      tracking = true;
    }, { passive: true });

    sidebar.addEventListener('touchend', function (e) {
      if (!tracking || !e.changedTouches || !e.changedTouches.length) return;
      tracking = false;
      var dx = e.changedTouches[0].clientX - startX;
      var dy = e.changedTouches[0].clientY - startY;
      if (window.innerWidth <= 768) {
        if (startScrollTop <= 2 && dy > 55 && Math.abs(dx) < 60) {
          setMobileDrawer(false);
        }
      } else if (dx < -60 && Math.abs(dy) < 60) {
        setMobileDrawer(false);
      }
    }, { passive: true });
  }

  function syncHostnameDisplay() {
    if (!Hive.store) return;
    var st = Hive.store.getState();
    var sys = st.system || {};
    var host = sys.hostname || 'netbee';
    $('[data-q-host-label]').text(host);
    $('[data-q-login-host]').text(host + '.lan');
    $('[data-q-copy-host]').attr('data-q-copy-host', host).attr('aria-label', tr('shell.copy_host_aria', { host: host }, 'Copy appliance hostname {host}'));
    $('[data-q-fqdn-label]').text(sys.fqdn || (host + '.lan'));
    $('[data-q-mgmt-endpoint]').text((window.location.host || ((st.lanConfig && st.lanConfig.ip) || '192.168.10.1') + ':443'));
    if (sys.firmware) {
      $('[data-q-os-version]').text(sys.firmware);
    }
    if (Hive.auth) {
      var sess = Hive.auth.getSession();
      var uname = sess.username || 'admin';
      $('[data-q-user-name]').text(uname);
      $('[data-q-session-user]').text(uname);
      $('[data-q-user-initials]').text(uname.slice(0, 2).toUpperCase());
      $('[data-q-session-exp]').text(sess.expiresAt ? String(sess.expiresAt).replace('T', ' ').slice(0, 19) : tr('common.active', 'Active'));
    }
    syncRouterHealthIndicators();
  }

  function pickActiveWanEntry(st) {
    var ifaces = (st && st.interfaces) || [];
    var wanCfg = (st && st.wanConfig) || {};
    var sys = (st && st.system) || {};
    var wanList = ifaces.filter(function (i) { return i && i.zone === 'wan'; });
    if (!wanList.length) return null;

    var mode = String(wanCfg.mode || 'dhcp').toLowerCase();
    var isPpp = mode === 'pppoe' || mode === 'ont_vlan';
    var hasVlan = Boolean(wanCfg.vlanEnabled || mode === 'ont_vlan');
    var baseDev = wanCfg.interface || 'eth1';
    var gwDev = (sys.gateways && sys.gateways[0] && sys.gateways[0].iface) || '';

    if (isPpp) {
      var ppp = wanList.find(function (i) { return i.device === 'ppp0'; });
      if (ppp) return ppp;
    }
    if (hasVlan && wanCfg.vlanId) {
      var vDev = baseDev + '.' + wanCfg.vlanId;
      var vlanIf = wanList.find(function (i) { return i.device === vDev; });
      if (vlanIf) return vlanIf;
    }
    if (gwDev) {
      var gwIf = wanList.find(function (i) { return i.device === gwDev; });
      if (gwIf) return gwIf;
    }
    var withIp = wanList.find(function (i) { return i.status === 'up' && i.ipv4 && i.ipv4 !== '—'; });
    return withIp || wanList[0];
  }

  function isGlobalIpv6(addr) {
    var s = String(addr || '').trim().toLowerCase();
    return Boolean(s && s !== '—' && s.indexOf(':') !== -1 && s.indexOf('fe80:') !== 0 && s.indexOf('::1') !== 0);
  }

  function isWanOnline(st, wanEntry) {
    if (!wanEntry || wanEntry.status !== 'up') return false;
    var wanCfg = (st && st.wanConfig) || {};
    var mode = String(wanCfg.mode || 'dhcp').toLowerCase();
    var hasIp = Boolean((wanEntry.ipv4 && wanEntry.ipv4 !== '—') || isGlobalIpv6(wanEntry.ipv6));
    var hasGw = Boolean(st && st.system && Array.isArray(st.system.gateways) && st.system.gateways.some(function (g) { return g && g.status === 'online'; }));
    if (mode === 'pppoe' || mode === 'ont_vlan') {
      return wanEntry.device === 'ppp0' && (hasIp || hasGw);
    }
    return hasIp || hasGw;
  }

  function syncRouterHealthIndicators() {
    if (!Hive.store) return;
    var st = Hive.store.getState();
    var sys = st.system || {};
    var v6Cfg = st.ipv6Config || {};
    var wanEntry = pickActiveWanEntry(st);
    var wanUp = isWanOnline(st, wanEntry);
    var wanIp = (wanEntry && wanEntry.ipv4 && wanEntry.ipv4 !== '—') ? wanEntry.ipv4.split('/')[0] : '';
    var wanV6 = (v6Cfg.wanIpv6 || (wanEntry && isGlobalIpv6(wanEntry.ipv6) ? wanEntry.ipv6 : '') || '').split('/')[0];
    var ipv6Detected = Boolean(v6Cfg.detected || wanV6);

    var $wanDot = $('[data-q-wan-dot]');
    $wanDot.removeClass('is-success is-warning is-danger').addClass(wanUp ? 'is-success' : 'is-warning');
    $('[data-q-wan-label]').text(wanUp ? (ipv6Detected ? tr('shell.wan_v4v6', 'WAN · IPv4/v6') : tr('shell.wan_online', 'WAN Online')) : (wanEntry ? tr('shell.wan_offline', 'WAN Offline') : tr('shell.no_wan', 'No WAN')));
    $('[data-q-wan-ip-label]').text(wanUp ? (wanIp || wanV6 || tr('common.online', 'Online')) : (wanEntry ? tr('common.offline', 'Offline') : tr('shell.no_wan', 'No WAN')));
    $('[data-q-wan-chip]').attr(
      'data-tooltip',
      wanUp
        ? ('WAN ' + wanEntry.device + (wanIp ? (' · ' + wanIp) : (' · ' + tr('common.online', 'Online'))) + (wanV6 ? (' · IPv6 ' + wanV6) : (ipv6Detected ? (' · ' + tr('shell.ipv6_active', 'IPv6 Active')) : '')))
        : (wanEntry ? tr('shell.wan_offline_tip', { dev: wanEntry.device }, 'WAN offline on {dev} (no IP / session)') : tr('shell.no_wan_adapter', 'No WAN adapter detected'))
    );

    // Build real live router health notices for the topbar bell
    var notices = [];
    if (!wanEntry) {
      notices.push({ sev: 'warning', title: tr('health.no_wan_title', 'WAN Adapter Not Detected'), meta: tr('health.no_wan_meta', 'Plug a USB-Ethernet or PCIe adapter into Raspberry Pi 5.'), route: '/network/interfaces' });
    } else if (!wanUp) {
      notices.push({ sev: 'warning', title: tr('health.wan_offline_title', { dev: wanEntry.device }, 'WAN Offline ({dev})'), meta: tr('health.wan_offline_meta', 'Check the Ethernet cable or ISP PPPoE/DHCP settings.'), route: '/network/interfaces' });
    }
    if (sys.undervoltage) {
      notices.push({ sev: 'danger', title: tr('health.undervoltage_title', 'PSU Undervoltage Detected'), meta: tr('health.undervoltage_meta', 'Use an official 27W USB-C power adapter for stable routing.'), route: '/overview/system' });
    }
    if (sys.cpuTempC !== null && sys.cpuTempC !== undefined && Number(sys.cpuTempC) >= 75) {
      notices.push({ sev: Number(sys.cpuTempC) >= 82 ? 'danger' : 'warning', title: tr('health.high_temp_title', { temp: Number(sys.cpuTempC).toFixed(1) }, 'High SoC Temperature ({temp} °C)'), meta: tr('health.high_temp_meta', 'Check Active Cooler fan and airflow.'), route: '/overview/system' });
    }
    if (Hive.auth && Hive.auth.getSession().mustChangePassword) {
      notices.push({ sev: 'warning', title: tr('health.default_pw_title', 'Default Password Active'), meta: tr('health.default_pw_meta', 'Change the default admin password immediately.'), route: '/system/access' });
    } else if (Hive.auth && Hive.auth.getSession().rootPasswordDefault) {
      notices.push({ sev: 'danger', title: tr('health.default_root_title', 'Default Root SSH Password Active'), meta: tr('health.default_root_meta', 'Linux root SSH/console still uses factory password (netbee).'), route: '/system/access' });
    }
    if ($('#q-rollback-banner').hasClass('is-visible')) {
      notices.push({ sev: 'warning', title: tr('health.rollback_title', 'Confirmation Required (60s Rollback)'), meta: tr('health.rollback_meta', 'Confirm recent network/firewall changes to keep them.'), route: '' });
    }

    var $dot = $('#q-notif-dot');
    var $badge = $('#q-notif-count-badge');
    var $list = $('#q-notif-list');
    var noticeKey = notices.map(function (n) { return n.sev + '|' + n.title + '|' + n.meta + '|' + (n.route || ''); }).join('\n');
    if (noticeKey === syncRouterHealthIndicators._lastNoticeKey) return;
    syncRouterHealthIndicators._lastNoticeKey = noticeKey;
    if (notices.length > 0) {
      $dot.removeAttr('hidden');
      $badge.removeClass('q-status-success').addClass('q-status-warning').text(tn('shell.alert_count', notices.length, null, '{count} alert', '{count} alerts'));
      $list.html(notices.map(function (n) {
        var dotCls = n.sev === 'danger' ? 'is-danger' : 'is-warning';
        return (
          '<div class="item q-notif-item"' + (n.route ? (' data-q-notif-route="' + safeEscape(n.route) + '"') : '') + '>' +
          '  <span class="q-status-dot ' + dotCls + '" style="margin-top:6px;"></span>' +
          '  <div>' +
          '    <div class="q-notif-item-title">' + safeEscape(n.title) + '</div>' +
          '    <div class="q-notif-item-meta">' + safeEscape(n.meta) + '</div>' +
          '  </div>' +
          '</div>'
        );
      }).join(''));
    } else {
      $dot.attr('hidden', true);
      $badge.removeClass('q-status-warning').addClass('q-status-success').text('OK');
      $list.html(
        '<div class="item q-notif-item">' +
        '  <span class="q-status-dot is-success" style="margin-top:6px;"></span>' +
        '  <div>' +
        '    <div class="q-notif-item-title">' + safeEscape(tr('shell.all_healthy', 'All Systems Healthy')) + '</div>' +
        '    <div class="q-notif-item-meta">' + safeEscape(tr('shell.all_healthy_detail', 'WAN link, thermal rail, and firewall are operating normally.')) + '</div>' +
        '  </div>' +
        '</div>'
      );
    }
  }

  /* ---- Staged Diff & 60-Second Server Auto-Rollback Dock ---- */

  function syncStagedIndicator() {
    if (!Hive.services || !Hive.services.staging) return;
    var list = Hive.services.staging.list();
    var count = list.length;
    var $btn = $('#q-pending-btn');
    var $dock = $('#q-staged-banner');
    var rollbackVisible = $('#q-rollback-banner').hasClass('is-visible');
    var wasVisible = $dock.hasClass('is-visible');

    var prevCount = syncStagedIndicator._lastCount;
    syncStagedIndicator._lastCount = count;
    var $counts = $('[data-q-pending-count]');
    $counts.text(count);
    if (count > 0 && prevCount !== undefined && count !== prevCount) {
      $counts.removeClass('q-badge-bump');
      if ($counts.length) void $counts[0].offsetWidth;
      $counts.addClass('q-badge-bump');
      window.setTimeout(function () { $counts.removeClass('q-badge-bump'); }, 220);
    }

    if (count > 0 && !rollbackVisible) {
      var latest = list[0];
      var mods = [];
      list.forEach(function (item) {
        if (item && item.module && mods.indexOf(item.module) === -1) mods.push(item.module);
      });
      var summary = count === 1 && latest
        ? latest.summary
        : (mods.length
          ? tr('shell.staged_mods_ready', { mods: mods.join(', '), count: count }, '{mods} — {count} changes ready')
          : tn('shell.staged_ready', count, null, '{count} change ready to apply', '{count} changes ready to apply'));
      $('[data-q-pending-summary]').text(summary).attr('title', summary);
      $btn.removeAttr('hidden');
      if (!wasVisible) {
        $dock.removeClass('is-minimized');
        $('[data-q-staged-minimize]').attr('aria-expanded', 'true');
      }
      $dock.addClass('is-visible').attr('aria-hidden', 'false');
    } else {
      $btn.attr('hidden', true);
      $dock.removeClass('is-visible is-minimized').attr('aria-hidden', 'true');
      if ((count === 0 || rollbackVisible) && $('#q-staged-modal').hasClass('active')) {
        $('#q-staged-modal').modal('hide');
      }
    }
  }

  function clearRollbackTimer() {
    if (rollbackInterval) {
      window.clearInterval(rollbackInterval);
      rollbackInterval = null;
    }
    rollbackExpiresMs = 0;
    activeRollbackExpiresAt = '';
    $('#q-rollback-banner').removeClass('is-visible').attr('aria-hidden', 'true');
    syncStagedIndicator();
    syncRouterHealthIndicators();
  }

  function syncRollbackBanner(status) {
    var isPending = Boolean(status && (status.active || status.pending));
    if (!isPending) {
      clearRollbackTimer();
      return;
    }
    var expKey = status.expires_at ? String(status.expires_at) : '';
    if ((expKey && expKey === dismissedRollbackExpiresAt) || (!expKey && Date.now() - dismissedRollbackAtMs < 4000)) {
      return;
    }
    if (expKey && expKey === activeRollbackExpiresAt && $('#q-rollback-banner').hasClass('is-visible')) {
      return;
    }
    activeRollbackExpiresAt = expKey;
    var rem = Math.max(1, Number(status.remaining_seconds || 60));
    rollbackExpiresMs = Date.now() + rem * 1000;
    $('#q-rollback-reason').text(tr('shell.rollback_reason_fmt', { reason: status.reason || tr('shell.config_change', 'Configuration change') }, '{reason} — confirm or auto-reverts.'));
    $('#q-rollback-countdown').text(rem + 's');
    $('#q-staged-banner').removeClass('is-visible').attr('aria-hidden', 'true');
    $('#q-rollback-banner').addClass('is-visible').attr('aria-hidden', 'false');
    syncRouterHealthIndicators();
    if (Hive.icons) Hive.icons.render($('#q-rollback-banner')[0]);

    if (rollbackInterval) window.clearInterval(rollbackInterval);
    rollbackInterval = window.setInterval(function () {
      var left = Math.max(0, Math.ceil((rollbackExpiresMs - Date.now()) / 1000));
      $('#q-rollback-countdown').text(left + 's');
      if (left <= 0) {
        dismissedRollbackExpiresAt = activeRollbackExpiresAt;
        dismissedRollbackAtMs = Date.now();
        clearRollbackTimer();
        Hive.ui.notify({
          title: tr('shell.rollback_triggered_title', 'Auto-Rollback Triggered'),
          message: tr('shell.rollback_triggered_msg', 'Unconfirmed changes expired and reverted on the router.'),
          type: 'warning',
          displayTime: 5500
        });
        window.setTimeout(function () {
          if (Hive.services && Hive.services.bootstrapAll) {
            Hive.services.bootstrapAll().catch(function () {});
          }
        }, 1200);
      }
    }, 1000);
  }

  function openStagedReviewModal() {
    if (!Hive.services || !Hive.services.staging) return;
    var list = Hive.services.staging.list();
    var esc = safeEscape;
    var $list = $('#q-staged-diff-list');

    if (!list.length) {
      $list.html('<p class="q-text-muted" style="margin:0;">' + safeEscape(tr('shell.no_pending_changes', 'No pending configuration changes.')) + '</p>');
    } else {
      var badgeMap = {
        ADD: 'q-status-success',
        EDIT: 'q-status-info',
        DELETE: 'q-status-danger',
        REORDER: 'q-status-warning'
      };
      var html = list
        .map(function (item) {
          return (
            '<div class="q-diff-item">' +
            '  <div class="q-diff-main">' +
            '    <span class="ui label ' + (badgeMap[item.action] || '') + ' q-badge-square q-mono">' + esc(item.action) + '</span>' +
            '    <div>' +
            '      <div class="q-diff-summary">' + esc(item.summary) + '</div>' +
            '      <div class="q-diff-detail"><span class="q-mono">' + esc(item.module) + '</span>' + (item.detail ? ' · ' + esc(item.detail) : '') + '</div>' +
            '    </div>' +
            '  </div>' +
            '  <span class="q-diff-time">' + esc(item.timestamp) + '</span>' +
            '</div>'
          );
        })
        .join('');
      $list.html(html);
    }

    Hive.ui.openModal('#q-staged-modal');
  }

  /* ---- Live SSE Telemetry Stream (/api/v1/system/stream), WAN Sync & LAN Disconnect Watchdog ---- */

  function isReconnectOverlayOpen() {
    return $('#q-reconnect-overlay').length > 0;
  }

  function clearWanSyncTimer() {
    if (wanSyncTimer) {
      window.clearTimeout(wanSyncTimer);
      wanSyncTimer = null;
    }
  }

  function clearOfflineTimers() {
    if (offlineProbeTimer) {
      window.clearTimeout(offlineProbeTimer);
      offlineProbeTimer = null;
    }
    if (offlineTickTimer) {
      window.clearInterval(offlineTickTimer);
      offlineTickTimer = null;
    }
  }

  function updateOfflineStatusLine() {
    if (!routerOffline) return;
    var elapsedSec = Math.max(0, Math.floor((Date.now() - routerOfflineSince) / 1000));
    $('#q-offline-status').text(tr('ui.recon_checking_sec', { sec: elapsedSec }, 'Checking router availability… ({sec}s elapsed)'));
  }

  function setRouterOffline(offline) {
    var next = Boolean(offline);
    if (next && isReconnectOverlayOpen()) {
      return;
    }
    if (next === routerOffline) {
      if (next) updateOfflineStatusLine();
      return;
    }
    routerOffline = next;
    var $banner = $('#q-offline-banner');
    if (next) {
      routerOfflineSince = Date.now();
      clearWanSyncTimer();
      stopTelemetryStream();
      $('#q-app-shell').addClass('q-router-offline');
      $('[data-q-stream-dot]').removeClass('is-success is-warning').addClass('is-danger');
      $('#q-ov-sim-badge').html('<span class="q-status-dot is-danger"></span>' + safeEscape(tr('common.offline', 'Offline')));
      updateOfflineStatusLine();
      $banner.removeAttr('hidden');
      if (Hive.icons && $banner[0]) Hive.icons.render($banner[0]);
      if (!offlineTickTimer) {
        offlineTickTimer = window.setInterval(updateOfflineStatusLine, 1000);
      }
    } else {
      routerOfflineSince = 0;
      clearOfflineTimers();
      $('#q-app-shell').removeClass('q-router-offline');
      $banner.attr('hidden', true);
      $('#q-offline-status').text('');
      $('#q-offline-retry-btn').removeClass('loading disabled');
    }
  }

  function scheduleWanSync() {
    clearWanSyncTimer();
    if (document.hidden || routerOffline || !Hive.auth || !Hive.auth.isAuthenticated()) return;
    var st = Hive.store ? Hive.store.getState() : null;
    var wanEntry = st ? pickActiveWanEntry(st) : null;
    var wanUp = st ? isWanOnline(st, wanEntry) : false;
    // Fast 5s cadence while WAN is offline/recovering; gentle 20s cadence while WAN is online
    var delayMs = wanUp ? 20000 : 5000;
    wanSyncTimer = window.setTimeout(function () {
      wanSyncTimer = null;
      triggerCoreRefresh(false);
    }, delayMs);
  }

  function triggerCoreRefresh(force) {
    if (document.hidden || routerOffline || isReconnectOverlayOpen() || !Hive.auth || !Hive.auth.isAuthenticated()) return;
    if (!Hive.services || typeof Hive.services.refreshCore !== 'function') return;
    var now = Date.now();
    if (!force && now - lastCoreRefreshAt < 1500) {
      scheduleWanSync();
      return;
    }
    lastCoreRefreshAt = now;
    Hive.services
      .refreshCore()
      .catch(function () {})
      .finally(function () {
        scheduleWanSync();
      });
  }

  function scheduleOfflineProbe(delayMs) {
    if (offlineProbeTimer) {
      window.clearTimeout(offlineProbeTimer);
      offlineProbeTimer = null;
    }
    if (!routerOffline || document.hidden || !Hive.auth || !Hive.auth.isAuthenticated()) return;
    offlineProbeTimer = window.setTimeout(function () {
      offlineProbeTimer = null;
      probeRouterHealth({ auto: true });
    }, Math.max(1000, Number(delayMs || 3000)));
  }

  function probeRouterHealth(opts) {
    opts = opts || {};
    if (!Hive.auth || !Hive.auth.isAuthenticated() || isReconnectOverlayOpen()) return;
    if (healthProbeInFlight) return;
    healthProbeInFlight = true;

    var $retryBtn = opts.manual ? $('#q-offline-retry-btn').addClass('loading disabled') : $();
    var controller = typeof window.AbortController === 'function' ? new window.AbortController() : null;
    var timeoutId = null;
    var fetchOpts = { method: 'GET', cache: 'no-store', credentials: 'same-origin' };
    if (controller) {
      fetchOpts.signal = controller.signal;
      timeoutId = window.setTimeout(function () {
        try { controller.abort(); } catch (e) {}
      }, 2500);
    }

    window.fetch('/api/v1/health?_=' + Date.now(), fetchOpts)
      .then(function (resp) {
        if (timeoutId) { window.clearTimeout(timeoutId); timeoutId = null; }
        if (!resp || !resp.ok) {
          throw new Error('HTTP ' + (resp ? resp.status : 0));
        }
        return true;
      })
      .then(function () {
        if (!Hive.auth || !Hive.auth.isAuthenticated()) return;
        var wasOffline = routerOffline;
        return Hive.auth.checkSession({ timeoutMs: 4000, suppressOfflineSignal: true }).then(function (sess) {
          if (sess && sess.authenticated) {
            if (wasOffline) {
              setRouterOffline(false);
              if (Hive.ui && Hive.ui.notify) {
                Hive.ui.notify({
                  title: tr('common.online', 'Online'),
                  message: tr('ui.recon_back_online', 'Router is back online! Reconnecting…'),
                  type: 'success',
                  displayTime: 3500
                });
              }
            }
            if (!sseSource && !document.hidden) {
              startTelemetryStream();
            }
            triggerCoreRefresh(true);
          } else {
            setRouterOffline(false);
            if (typeof Hive.auth.handleUnauthorized === 'function') {
              Hive.auth.handleUnauthorized(true);
            }
          }
        });
      })
      .catch(function () {
        if (timeoutId) { window.clearTimeout(timeoutId); timeoutId = null; }
        if (!Hive.auth || !Hive.auth.isAuthenticated() || isReconnectOverlayOpen()) return;
        setRouterOffline(true);
        scheduleOfflineProbe(3000);
      })
      .finally(function () {
        healthProbeInFlight = false;
        if ($retryBtn.length) $retryBtn.removeClass('loading disabled');
      });
  }

  function stopTelemetryStream() {
    if (sseReconnectTimer) {
      window.clearTimeout(sseReconnectTimer);
      sseReconnectTimer = null;
    }
    if (sseWatchdogTimer) {
      window.clearInterval(sseWatchdogTimer);
      sseWatchdogTimer = null;
    }
    if (sseSource) {
      try {
        sseSource.close();
      } catch (err) {}
      sseSource = null;
    }
  }

  function startTelemetryStream() {
    stopTelemetryStream();
    if (document.hidden || routerOffline || !window.EventSource || !Hive.auth || !Hive.auth.isAuthenticated()) return;

    try {
      sseSource = new window.EventSource('/api/v1/system/stream');
    } catch (err) {
      return;
    }

    lastSseActivityAt = Date.now();
    sseWatchdogTimer = window.setInterval(function () {
      if (document.hidden || routerOffline || !Hive.auth || !Hive.auth.isAuthenticated()) return;
      if (lastSseActivityAt && (Date.now() - lastSseActivityAt) >= 6500) {
        // Missed 3 consecutive 2-second SSE frames (e.g. half-open TCP after router power-off or LAN cable pull)
        stopTelemetryStream();
        probeRouterHealth({ reason: 'watchdog' });
      }
    }, 2000);

    sseSource.onopen = function () {
      lastSseActivityAt = Date.now();
      if (routerOffline) setRouterOffline(false);
      $('[data-q-stream-dot]').removeClass('is-warning is-danger').addClass('is-success');
      $('#q-ov-sim-badge').html('<span class="q-status-dot is-success"></span>' + safeEscape(tr('shell.live_telemetry', 'Live Telemetry')));
      scheduleWanSync();
    };

    sseSource.onmessage = function (ev) {
      lastSseActivityAt = Date.now();
      if (routerOffline) setRouterOffline(false);
      if (!ev || !ev.data || !Hive.store) return;
      var frame = null;
      try {
        frame = JSON.parse(ev.data);
      } catch (e) {
        return;
      }

      var shouldRefreshCore = false;
      if (typeof frame.net_sig === 'string' && frame.net_sig) {
        if (lastNetSig && frame.net_sig !== lastNetSig) {
          shouldRefreshCore = true;
        }
        lastNetSig = frame.net_sig;
      }

      var rates = frame.interfaces || {};
      var ifaceKeys = Object.keys(rates).sort().join(',');
      if (ifaceKeys) {
        if (lastSseIfaceKeys && ifaceKeys !== lastSseIfaceKeys) {
          shouldRefreshCore = true;
        }
        lastSseIfaceKeys = ifaceKeys;
      }

      var wanTrafficActive = false;
      Hive.store.updateTelemetry(function (sys, st) {
        sys.cpuPercent = Number(Number(frame.cpu_pct || 0).toFixed(1));
        sys.cpuSampled = true;
        if (frame.cpu_freq_mhz !== undefined) sys.cpuFreqMhz = frame.cpu_freq_mhz;
        if (frame.mem_used_mb !== undefined) sys.memUsedMb = Number(frame.mem_used_mb);
        if (frame.mem_total_mb !== undefined) sys.memTotalMb = Number(frame.mem_total_mb);
        sys.memUsedGb = Number((sys.memUsedMb / 1024).toFixed(2));
        sys.memTotalGb = Number((sys.memTotalMb / 1024).toFixed(2));
        if (Array.isArray(frame.load_avg)) sys.loadAvg = frame.load_avg;
        if (frame.uptime_seconds !== undefined) sys.uptimeSeconds = Number(frame.uptime_seconds);
        if (frame.cpu_temp_c !== undefined) sys.cpuTempC = frame.cpu_temp_c;
        if (frame.fan_rpm !== undefined) sys.fanRpm = frame.fan_rpm;
        sys.undervoltage = Boolean(frame.undervoltage);
        if (frame.power_watts !== undefined) sys.powerWatts = frame.power_watts;
        if (frame.ext_5v !== undefined) sys.ext5v = frame.ext_5v;
        if (frame.conntrack_count !== undefined) sys.statesActive = Number(frame.conntrack_count);

        var wanDev = (sys.gateways && sys.gateways[0] && sys.gateways[0].iface) || (st.wanConfig && st.wanConfig.interface) || 'eth1';
        if (rates.ppp0 && (st.wanConfig.mode === 'pppoe' || st.wanConfig.mode === 'ont_vlan')) {
          wanDev = 'ppp0';
        }
        var wanRate = rates[wanDev] || rates[st.wanConfig.interface] || { rx_bps: 0, tx_bps: 0 };
        var wanRxMbps = Number((((Number(wanRate.rx_bps) || 0) * 8) / 1e6).toFixed(4));
        var wanTxMbps = Number((((Number(wanRate.tx_bps) || 0) * 8) / 1e6).toFixed(4));
        if (wanRxMbps > 0.005 || wanTxMbps > 0.005) {
          wanTrafficActive = true;
        }

        var nowLabel = Hive.format ? Hive.format.clockNow() : '';
        if (!Array.isArray(sys.throughput['15m'])) sys.throughput['15m'] = [];
        if (sys.throughput['15m'].length < 6 || (sys.throughput['15m'].length === 1 && sys.throughput['15m'][0].label === 'Now')) {
          var seeded = [];
          var nowMs = Date.now();
          for (var sIdx = 29; sIdx >= 1; sIdx--) {
            var sd = new Date(nowMs - sIdx * 2000);
            seeded.push({ label: sd.toTimeString().slice(0, 8), rx: 0, tx: 0 });
          }
          sys.throughput['15m'] = seeded;
        }
        sys.throughput['15m'].push({ label: nowLabel, rx: wanRxMbps, tx: wanTxMbps });
        while (sys.throughput['15m'].length > 30) sys.throughput['15m'].shift();

        (st.interfaces || []).forEach(function (ifc) {
          var r = rates[ifc.device];
          if (r) {
            ifc.rxMbps = Number((((Number(r.rx_bps) || 0) * 8) / 1e6).toFixed(4));
            ifc.txMbps = Number((((Number(r.tx_bps) || 0) * 8) / 1e6).toFixed(4));
            if (r.rx_bytes !== undefined) ifc.rxTotalGb = Number(((Number(r.rx_bytes) || 0) / 1073741824).toFixed(2));
            if (r.tx_bytes !== undefined) ifc.txTotalGb = Number(((Number(r.tx_bytes) || 0) / 1073741824).toFixed(2));
          }
        });
      });

      if (!shouldRefreshCore && wanTrafficActive && Hive.store) {
        var curSt = Hive.store.getState();
        if (!isWanOnline(curSt, pickActiveWanEntry(curSt))) {
          shouldRefreshCore = true;
        }
      }
      if (shouldRefreshCore) {
        triggerCoreRefresh(false);
      }
    };

    sseSource.onerror = function () {
      $('[data-q-stream-dot]').removeClass('is-success').addClass('is-warning');
      $('#q-ov-sim-badge').html('<span class="q-status-dot is-warning"></span>' + safeEscape(tr('shell.reconnecting', 'Reconnecting...')));
      stopTelemetryStream();
      if (Hive.auth && Hive.auth.isAuthenticated()) {
        probeRouterHealth({ reason: 'sse-error' });
      }
    };
  }

  /* ---- Login / Session Lifecycle ---- */

  function resetLoginPasswordInput() {
    $('#q-login-pass').val('').attr('type', 'password');
    $('#q-login-toggle-pw').attr('aria-pressed', 'false').html('<i data-lucide="eye" class="q-icon q-icon-sm"></i>');
  }

  function showLoginScreen(errMessage) {
    stopTelemetryStream();
    clearWanSyncTimer();
    setRouterOffline(false);
    clearRollbackTimer();
    resetLoginPasswordInput();
    $('#q-app-shell').attr('hidden', true);
    document.documentElement.classList.remove('q-setup-mode');
    $('#q-staged-banner').removeClass('is-visible').attr('aria-hidden', 'true');
    $('#q-login-screen').removeAttr('hidden');
    if (errMessage) {
      $('#q-login-error').text(errMessage).removeAttr('hidden');
    } else {
      $('#q-login-error').attr('hidden', true).text('');
    }
    if (Hive.icons) Hive.icons.render();

    // Warm Overview and Setup Wizard scripts while user enters credentials so post-login renders in 0ms
    if (Hive.router && typeof Hive.router.prefetch === 'function') {
      Hive.router.prefetch(Hive.router.defaultRoute || '/overview/system');
      Hive.router.prefetch('/setup');
      if (Hive.lazy && Hive.lazy.prefetchScript) {
        Hive.lazy.prefetchScript('assets/js/core/charts.js');
      }
    }

    window.setTimeout(function () {
      $('#q-login-pass').trigger('focus');
    }, 50);
  }

  function enterAuthenticatedShell(session, opts) {
    var fromLogin = Boolean(opts && opts.fromLogin);
    var mustSetup = Boolean(session && session.mustChangePassword);
    var defaultHash = '#' + ((Hive.router && Hive.router.defaultRoute) || '/overview/system');
    var desiredHash = mustSetup ? '#/setup' : (fromLogin ? defaultHash : '');
    if (desiredHash && window.location.hash !== desiredHash) {
      if (window.history && typeof window.history.replaceState === 'function') {
        window.history.replaceState(null, '', desiredHash);
      } else {
        window.location.hash = desiredHash;
      }
    }

    var enteringSetup = mustSetup || window.location.hash === '#/setup' || window.location.hash.indexOf('#/setup?') === 0;
    document.documentElement.classList.toggle('q-setup-mode', enteringSetup);

    $('#q-login-screen').attr('hidden', true);
    $('#q-login-error').attr('hidden', true);
    resetLoginPasswordInput();
    $('#q-app-shell').removeAttr('hidden');

    syncHostnameDisplay();

    // Start router & live SSE stream immediately (0ms, renders structured shimmer skeleton right away)
    if (!routerStarted && Hive.router) {
      routerStarted = true;
      Hive.router.start();
    } else if (Hive.router) {
      Hive.router.resolve();
    }
    startTelemetryStream();

    // Hydrate only lightweight core router slices upfront; domain modules hydrate lazily on visit
    var bootFn = Hive.services.bootstrapCore || Hive.services.bootstrapAll;
    bootFn()
      .catch(function () {})
      .then(function () {
        syncHostnameDisplay();
        syncStagedIndicator();
        scheduleWanSync();

        // Prefetch high-frequency module bundles during browser idle time
        var scheduleIdle = window.requestIdleCallback || function (cb) { return window.setTimeout(cb, 1200); };
        scheduleIdle(function () {
          if (!Hive.router || typeof Hive.router.prefetch !== 'function') return;
          ['/overview/devices', '/network/interfaces', '/network/services', '/security/firewall', '/security/adblock'].forEach(function (r) {
            Hive.router.prefetch(r);
          });
        });
      });
  }

  /* ---- Quick Command Palette (Ctrl+K / Cmd+K) ---- */

  var cmdState = { items: [], selectedIdx: 0 };

  function buildCommandItems(query) {
    var q = String(query || '').toLowerCase().trim();
    var all = [];

    var groups = (Hive.config && Hive.config.navigation) || [];
    var grpNav = tr('cmd.group_navigation', 'Navigation');
    groups.forEach(function (g) {
      var gLbl = tr('nav.group.' + g.id, g.label);
      (g.items || []).forEach(function (item) {
        var iLbl = tr('nav.' + item.id, item.label);
        all.push({
          group: grpNav,
          label: gLbl + ' → ' + iLbl,
          sub: item.route,
          icon: item.icon,
          keywords: (g.label + ' ' + gLbl + ' ' + item.label + ' ' + iLbl + ' ' + item.route + ' ' + (item.description || '')).toLowerCase(),
          run: function () {
            if (Hive.router) Hive.router.navigate(item.route);
          }
        });
      });
    });

    if (Hive.store) {
      var st = Hive.store.getState();
      var grpIfaces = tr('cmd.group_interfaces', 'Interfaces');
      (st.interfaces || []).forEach(function (iface) {
        all.push({
          group: grpIfaces,
          label: iface.device + ' — ' + iface.label,
          sub: iface.ipv4,
          icon: 'network',
          keywords: (iface.device + ' ' + iface.label + ' ' + iface.ipv4 + ' ' + iface.zone + ' ' + grpIfaces + ' interfaces').toLowerCase(),
          run: function () {
            if (Hive.router) Hive.router.navigate('/network/interfaces');
          }
        });
      });

      var grpPeers = tr('cmd.group_wg_peers', 'WireGuard Peers');
      ((st.vpn && st.vpn.wireguard && st.vpn.wireguard.peers) || []).forEach(function (peer) {
        all.push({
          group: grpPeers,
          label: peer.name,
          sub: peer.allowedIps,
          icon: 'lock-keyhole',
          keywords: (peer.name + ' ' + peer.allowedIps + ' ' + grpPeers + ' wireguard vpn peers').toLowerCase(),
          run: function () {
            if (Hive.router) Hive.router.navigate('/security/vpn');
          }
        });
      });

      // Connected LAN devices (from hydrated DHCP leases & static reservations)
      var grpDevices = tr('cmd.group_devices', 'Connected Devices');
      var seenDev = {};
      var dhcpLeases = (st.dhcp && st.dhcp.leases) || [];
      var dhcpResv = (st.dhcp && st.dhcp.reservations) || [];
      dhcpLeases.concat(dhcpResv).forEach(function (d) {
        if (!d || (!d.ip && !d.mac)) return;
        var key = String(d.mac || d.ip).toLowerCase();
        if (seenDev[key]) return;
        seenDev[key] = true;
        var name = d.hostname || d.name || d.ip || d.mac;
        all.push({
          group: grpDevices,
          label: name,
          sub: (d.ip || '—') + (d.mac ? ' · ' + d.mac : ''),
          icon: 'laptop',
          keywords: (name + ' ' + (d.ip || '') + ' ' + (d.mac || '') + ' ' + grpDevices + ' device client lan lease').toLowerCase(),
          run: function () {
            if (Hive.router) Hive.router.navigate('/overview/devices');
          }
        });
      });

      var grpDaemons = tr('cmd.group_daemons', 'System Daemons');
      (st.daemons || []).forEach(function (svc) {
        all.push({
          group: grpDaemons,
          label: svc.name + ' (' + svc.status + ')',
          sub: 'PID ' + svc.pid,
          icon: 'cpu',
          keywords: (svc.name + ' ' + svc.description + ' ' + grpDaemons + ' daemon service restart').toLowerCase(),
          run: function () {
            if (Hive.router) Hive.router.navigate('/system/settings?tab=daemons');
          }
        });
      });
    }

    // Direct Sub-Tab Deep Links
    var grpQuickJump = tr('cmd.group_quick_jump', 'Quick Jump');
    [
      { label: tr('cmd.jump_adblock_services', 'Ad/Tracker Block → Blocked Apps'), sub: '/security/adblock?tab=services', icon: 'shield-ban', kw: 'ad/tracker block adblock blocked apps youtube tiktok gaming instagram social' },
      { label: tr('cmd.jump_adblock_rules', 'Ad/Tracker Block → Custom Rules & Allowlist'), sub: '/security/adblock?tab=rules', icon: 'list-filter', kw: 'ad/tracker block adblock custom rules allowlist whitelist blocklist domain' },
      { label: tr('cmd.jump_adblock_clients', 'Ad/Tracker Block → Client Profiles'), sub: '/security/adblock?tab=clients', icon: 'users', kw: 'ad/tracker block adblock client profiles parental kids device policy' },
      { label: tr('cmd.jump_adblock_queries', 'Ad/Tracker Block → Live Query Log'), sub: '/security/adblock?tab=queries', icon: 'activity', kw: 'ad/tracker block adblock live dns query log history audit' },
      { label: tr('cmd.jump_dhcp_reservations', 'DHCP & DNS → Static Leases'), sub: '/network/services?tab=reservations', icon: 'pin', kw: 'dhcp dns static leases reservation mac ip pin' },
      { label: tr('cmd.jump_dns_upstreams', 'DHCP & DNS → Upstream DNS & Rewrites'), sub: '/network/services?tab=dns', icon: 'globe', kw: 'dhcp dns upstream doh dot quad9 cloudflare rewrites local domain' },
      { label: tr('cmd.jump_vpn_client', 'WireGuard VPN → Outbound VPN Clients (wg1–wg6)'), sub: '/security/vpn?tab=client', icon: 'globe-lock', kw: 'wireguard vpn client wg1 wg2 wg3 wg4 wg5 wg6 outbound tunnel multi kill switch split tunneling' },
      { label: tr('cmd.jump_diag_capture', 'Diagnostics → Packet Capture (tcpdump)'), sub: '/network/diagnostics?tab=capture', icon: 'radar', kw: 'diagnostics packet capture tcpdump pcap sniff' },
      { label: tr('cmd.jump_diag_iperf', 'Diagnostics → Bandwidth Benchmark (iperf3)'), sub: '/network/diagnostics?tab=iperf', icon: 'gauge', kw: 'diagnostics iperf3 speedtest bandwidth benchmark throughput' },
      { label: tr('cmd.jump_diag_wol', 'Diagnostics → Wake-on-LAN (WoL)'), sub: '/network/diagnostics?tab=wol', icon: 'power', kw: 'diagnostics wol wake-on-lan wake on lan magic packet' },
      { label: tr('cmd.jump_access_ssh', 'Users & Access → Dropbear SSH & Keys'), sub: '/system/access?tab=ssh', icon: 'key-round', kw: 'users access ssh dropbear authorized keys public key root' },
      { label: tr('cmd.jump_access_tls', 'Users & Access → HTTPS / TLS Certificate'), sub: '/system/access?tab=tls', icon: 'shield-check', kw: 'users access https tls ssl certificate local ca root trust' },
      { label: tr('cmd.jump_settings_daemons', 'General & Services → System Daemons'), sub: '/system/settings?tab=daemons', icon: 'server', kw: 'general services system daemons start stop restart autostart' },
      { label: tr('cmd.jump_waggle', 'Waggle Actions → Automations & Schedules'), sub: '/system/waggle', icon: 'zap', kw: 'waggle actions shortcuts automations schedules cron trigger webhook rules' },
      { label: tr('cmd.jump_settings_ddns', 'General & Services → Dynamic DNS (DDNS)'), sub: '/system/settings?tab=ddns', icon: 'globe', kw: 'general services ddns dynamic dns duckdns cloudflare noip remote vpn hostname' },
      { label: tr('cmd.jump_logs_service', 'System Logs → Service Logs (Syslog)'), sub: '/system/service-logs', icon: 'scroll-text', kw: 'system service logs syslog messages daemon audit' },
      { label: tr('cmd.jump_logs_kernel', 'System Logs → Kernel Logs (dmesg)'), sub: '/system/kernel-logs', icon: 'cpu', kw: 'system kernel logs dmesg ring buffer driver nftables' },
      { label: tr('cmd.jump_setup_wizard', 'First-Boot Setup Wizard'), sub: '/setup', icon: 'sparkles', kw: 'first-boot setup wizard onboarding first boot password timezone wan' }
    ].forEach(function (t) {
      all.push({
        group: grpQuickJump,
        label: t.label,
        sub: t.sub,
        icon: t.icon,
        keywords: (t.label + ' ' + t.sub + ' ' + t.kw).toLowerCase(),
        run: function () {
          if (Hive.router) Hive.router.navigate(t.sub);
        }
      });
    });

    // Live Operational Quick Actions
    var grpAct = tr('cmd.group_actions', 'Actions');
    var adblockActive = !(Hive.store && Hive.store.getState().adblock && Hive.store.getState().adblock.enabled === false);
    all.push({
      group: grpAct,
      label: adblockActive ? tr('cmd.pause_adblock', 'Pause Ad/Tracker Block (15 minutes)') : tr('cmd.resume_adblock', 'Resume Ad/Tracker Block Protection'),
      sub: adblockActive ? tr('cmd.pause_15m', 'Instant 15m Pause') : tr('cmd.reenable_shield', 'Re-enable DNS Shield'),
      icon: adblockActive ? 'pause-circle' : 'play-circle',
      keywords: 'adblock pause resume protection disable enable 15m shield dns',
      run: function () {
        var nextEnabled = !adblockActive;
        var duration = nextEnabled ? 0 : 900000;
        Hive.api.request('/dns/protection', {
          method: 'POST',
          body: { enabled: nextEnabled, duration: duration }
        }).then(function () {
          if (Hive.store && Hive.store.updateRuntimeState) {
            Hive.store.updateRuntimeState(function (s) {
              if (s.adblock) {
                s.adblock.enabled = nextEnabled;
                s.adblock.protectionPauseDuration = duration;
              }
            }, 'cmd-adblock-toggle');
          }
          Hive.ui.notify({
            title: nextEnabled ? tr('cmd.adblock_resumed_title', 'Ad Protection Resumed') : tr('cmd.adblock_paused_title', 'Ad Protection Paused'),
            message: nextEnabled ? tr('cmd.adblock_resumed_msg', 'Network-wide DNS filtering is active again.') : tr('cmd.adblock_paused_msg', 'DNS ad & tracker filtering paused for 15 minutes.'),
            type: nextEnabled ? 'success' : 'warning'
          });
        }).catch(function (err) {
          Hive.ui.notify({
            title: tr('cmd.adblock_failed_title', 'AdBlock Action Failed'),
            message: (err && err.message) || tr('cmd.adblock_failed_msg', 'Could not update protection state.'),
            type: 'error'
          });
        });
      }
    });

    all.push({
      group: grpAct,
      label: tr('cmd.flush_dns', 'Flush DNS Cache'),
      sub: tr('cmd.dns_resolver_sub', 'NetBee DNS Resolver'),
      icon: 'eraser',
      keywords: 'flush clear dns cache resolver adblock refresh',
      run: function () {
        if (!Hive.services || !Hive.services.dns || !Hive.services.dns.clearCache) return;
        Hive.services.dns.clearCache().then(function () {
          Hive.ui.notify({
            title: tr('cmd.dns_cleared_title', 'DNS Cache Cleared'),
            message: tr('cmd.dns_cleared_msg', 'Flushed all cached DNS records.'),
            type: 'success'
          });
        }).catch(function (err) {
          Hive.ui.notify({
            title: tr('cmd.dns_flush_failed_title', 'DNS Cache Flush Failed'),
            message: (err && err.message) || tr('cmd.dns_flush_failed_msg', 'Could not clear DNS cache.'),
            type: 'error'
          });
        });
      }
    });

    all.push({
      group: grpAct,
      label: tr('cmd.reconnect_wan', 'Reconnect WAN Uplink'),
      sub: tr('cmd.renew_wan', 'Renew DHCP / PPPoE'),
      icon: 'plug-zap',
      keywords: 'wan reconnect renew dhcp pppoe internet uplink reset',
      run: function () {
        if (!Hive.services || !Hive.services.interfaces || !Hive.services.interfaces.reconnectWan) return;
        Hive.ui.confirm({
          title: tr('cmd.reconnect_wan', 'Reconnect WAN Uplink'),
          message: tr('cmd.wan_reconnected_msg', 'Renewing active WAN uplink session.'),
          confirmText: tr('common.confirm', 'Confirm'),
          danger: true,
          onConfirm: function () {
            Hive.services.interfaces.reconnectWan().then(function () {
              Hive.ui.notify({
                title: tr('cmd.wan_reconnected_title', 'WAN Reconnect Triggered'),
                message: tr('cmd.wan_reconnected_msg', 'Renewing active WAN uplink session.'),
                type: 'info'
              });
            }).catch(function (err) {
              Hive.ui.notify({
                title: tr('cmd.wan_reconnect_failed_title', 'WAN Reconnect Failed'),
                message: (err && err.message) || tr('cmd.wan_reconnect_failed_msg', 'Could not reconnect WAN.'),
                type: 'error'
              });
            });
          }
        });
      }
    });

    all.push({
      group: grpAct,
      label: tr('cmd.reload_firewall', 'Reload Firewall Policy'),
      sub: tr('cmd.nftables_reload', 'nftables Live Reload'),
      icon: 'shield-check',
      keywords: 'reload firewall nftables rules policy apply refresh',
      run: function () {
        if (!Hive.services || !Hive.services.firewall || !Hive.services.firewall.reload) return;
        Hive.services.firewall.reload().then(function () {
          Hive.ui.notify({
            title: tr('cmd.fw_reloaded_title', 'Firewall Reloaded'),
            message: tr('cmd.fw_reloaded_msg', 'Active nftables ruleset reloaded cleanly.'),
            type: 'success'
          });
        }).catch(function (err) {
          Hive.ui.notify({
            title: tr('cmd.fw_reload_failed_title', 'Firewall Reload Failed'),
            message: (err && err.message) || tr('cmd.fw_reload_failed_msg', 'Could not reload firewall.'),
            type: 'error'
          });
        });
      }
    });

    all.push({
      group: grpAct,
      label: tr('shell.reboot_router', 'Reboot Router'),
      sub: tr('cmd.restart_device', 'Restart Device'),
      icon: 'refresh-cw',
      keywords: 'reboot restart router power cycle',
      run: function () {
        $('[data-q-action="reboot-router"]').first().trigger('click');
      }
    });

    all.push({
      group: grpAct,
      label: tr('shell.poweroff_router', 'Power Off Router'),
      sub: tr('cmd.clean_shutdown', 'Clean Shutdown'),
      icon: 'power',
      keywords: 'power off shutdown halt router',
      run: function () {
        $('[data-q-action="poweroff-router"]').first().trigger('click');
      }
    });

    all.push({
      group: grpAct,
      label: tr('cmd.toggle_theme', 'Toggle Theme (Dark Honey / Light Honey)'),
      sub: 'Alt+T',
      icon: 'contrast',
      keywords: 'theme dark light honey switch appearance',
      run: function () {
        if (Hive.theme) Hive.theme.toggle({ notify: false });
      }
    });

    all.push({
      group: grpAct,
      label: tr('shell.sign_out', 'Sign Out'),
      sub: tr('cmd.end_session', 'End Session'),
      icon: 'log-out',
      keywords: 'logout sign out exit session',
      run: function () {
        if (Hive.auth) Hive.auth.logout();
      }
    });

    if (!q) return all;
    return all.filter(function (entry) {
      return entry.keywords.indexOf(q) !== -1 || entry.label.toLowerCase().indexOf(q) !== -1;
    });
  }

  function renderCommandList(query, preserveIdx) {
    var $list = $('#q-cmd-list');
    if (!$list.length) return;
    var esc = safeEscape;
    cmdState.items = buildCommandItems(query);
    cmdState.selectedIdx = preserveIdx ? Math.min(cmdState.selectedIdx || 0, Math.max(0, cmdState.items.length - 1)) : 0;

    if (!cmdState.items.length) {
      $list.html('<div class="q-empty-state" style="padding:24px;">' + safeEscape(tr('cmd.no_matches', 'No matching routes, interfaces, or actions.')) + '</div>');
      $('#q-cmd-input').attr('aria-activedescendant', '');
      return;
    }

    var lastGroup = '';
    var html = '';
    var sel = cmdState.selectedIdx;
    cmdState.items.forEach(function (item, idx) {
      if (item.group !== lastGroup) {
        html += '<div class="q-cmd-group" role="presentation">' + esc(item.group) + '</div>';
        lastGroup = item.group;
      }
      html +=
        '<button type="button" id="q-cmd-opt-' + idx + '" role="option" aria-selected="' + (idx === sel ? 'true' : 'false') + '" class="q-cmd-item' + (idx === sel ? ' is-selected' : '') + '" data-cmd-idx="' + idx + '">' +
        '  <span class="q-cmd-item-left"><i data-lucide="' + esc(item.icon) + '" class="q-icon q-icon-sm"></i><span>' + esc(item.label) + '</span></span>' +
        '  <span class="q-cmd-item-sub">' + esc(item.sub) + '</span>' +
        '</button>';
    });
    $list.html(html);
    $('#q-cmd-input').attr('aria-activedescendant', 'q-cmd-opt-' + sel);
    if (Hive.icons) Hive.icons.render($list[0]);
  }

  var cmdHydratedOnce = false;
  function openCommandPalette() {
    if (!Hive.auth || !Hive.auth.isAuthenticated()) return;
    if (Hive.auth.getSession().mustChangePassword) return;
    var $modal = $('#q-cmd-modal');
    if (!$modal.length) return;
    $('#q-cmd-input').val('');
    renderCommandList('');
    Hive.ui.openModal('#q-cmd-modal', {
      onVisible: function () {
        $('#q-cmd-input').trigger('focus');
      }
    });
    if (!cmdHydratedOnce && Hive.services && typeof Hive.services.ensureDomain === 'function') {
      cmdHydratedOnce = true;
      Promise.all([
        Hive.services.ensureDomain('vpn').catch(function () {}),
        Hive.services.ensureDomain('dhcpDns').catch(function () {}),
        Hive.services.ensureDomain('adblock').catch(function () {}),
        Hive.services.ensureDomain('settings').catch(function () {})
      ]).then(function () {
        if ($('#q-cmd-modal').hasClass('active')) {
          renderCommandList($('#q-cmd-input').val() || '', true);
        }
      });
    }
  }

  function executeCommandAt(idx) {
    var item = cmdState.items[idx];
    if (!item) return;
    $('#q-cmd-modal').modal('hide');
    item.run();
  }

  function bindShellEvents(pageType) {
    // Login form submission & password visibility toggle
    $(document).on('submit', '#q-login-form', function (e) {
      e.preventDefault();
      var user = $('#q-login-user').val();
      var pass = $('#q-login-pass').val();
      var $btn = $('#q-login-submit');
      $('#q-login-error').attr('hidden', true);
      $btn.addClass('loading disabled').prop('disabled', true);

      Hive.auth
        .login(user, pass)
        .then(function (sess) {
          enterAuthenticatedShell(sess, { fromLogin: true });
        })
        .catch(function (err) {
          $('#q-login-error').text(err && err.message ? err.message : tr('login.invalid_credentials', 'Invalid username or password.')).removeAttr('hidden');
        })
        .then(function () {
          $btn.removeClass('loading disabled').prop('disabled', false);
        });
    });

    window.addEventListener('hive:unauthorized', function (e) {
      var manual = Boolean(e && e.detail && e.detail.manual);
      showLoginScreen(manual ? '' : tr('login.session_ended', 'Your session has ended. Please sign in again.'));
    });

    window.addEventListener('hive:pendingcommit', function (e) {
      syncRollbackBanner(e.detail);
    });

    $(document).on('click', '[data-q-sidebar-toggle]', function () {
      var isCollapsed = document.documentElement.classList.contains('q-sidebar-collapsed');
      setDesktopCollapsed(!isCollapsed);
    });

    $(document).on('click', '[data-q-mobile-menu]', function () {
      var isOpen = document.documentElement.classList.contains('q-mobile-nav-open');
      setMobileDrawer(!isOpen);
    });

    $(document).on('click', '[data-q-drawer-close], #q-sidebar-backdrop, .q-bottom-nav-item[data-q-route]', function () {
      setMobileDrawer(false);
    });

    bindMobileDrawerGestures();

    $(document).on('mouseenter focusin', '.q-nav-item', function () {
      var route = $(this).attr('data-q-route');
      if (route && Hive.router && typeof Hive.router.prefetch === 'function') {
        Hive.router.prefetch(route);
      }
    });

    $(document).on('click', '.q-nav-item', function () {
      if (window.innerWidth <= MOBILE_BREAKPOINT) {
        setMobileDrawer(false);
      }
    });

    if (pageType === 'shell') {
      $(document).on('click', '#q-return-shell-btn', function (e) {
        e.preventDefault();
        if (Hive.router) Hive.router.navigate('/overview/system');
      });

      $(document).on('click', '[data-q-open-staged]', openStagedReviewModal);

      $(document).on('click', '[data-q-staged-minimize]', function () {
        var $dock = $('#q-staged-banner');
        var minimized = $dock.toggleClass('is-minimized').hasClass('is-minimized');
        $(this).attr('aria-expanded', String(!minimized));
      });

      $(document).on('click', '[data-q-apply-staged]', function () {
        if (!Hive.services || !Hive.services.staging) return;
        var $btns = $('[data-q-apply-staged]');
        $btns.addClass('loading disabled').prop('disabled', true);
        Hive.services.staging
          .apply()
          .then(function (result) {
            $('#q-staged-modal').modal('hide');
            if (!result || !result.count) return;
            if (result.pendingCommit && (result.pendingCommit.active || result.pendingCommit.pending)) {
              syncRollbackBanner(result.pendingCommit);
            }
            if (result.newUrl) {
              Hive.ui.showReconnectOverlay({
                title: tr('shell.lan_ip_updated_title', 'LAN IP Address Updated'),
                message: tr('shell.lan_ip_updated_msg', 'Router management moved to the new LAN address below. Open it and confirm your changes within 60 seconds to prevent automatic rollback.'),
                targetUrl: result.newUrl,
                waitBeforePollMs: 3000,
                maxWaitMs: 90000
              });
            } else {
              Hive.ui.notify({
                title: tr('shell.changes_applied_title', 'Changes Applied'),
                message: tn('shell.changes_applied_msg', result.count, null, 'Activated {count} configuration change on your router.', 'Activated {count} configuration changes on your router.'),
                type: 'success'
              });
            }
            if (Hive.ui && Hive.ui.clearDirtyCards) Hive.ui.clearDirtyCards();
          })
          .catch(function (err) {
            Hive.ui.notify({
              title: tr('shell.apply_failed_title', 'Apply Failed'),
              message: err && err.message ? err.message : tr('shell.apply_failed_msg', 'Backend rejected configuration update.'),
              type: 'error',
              displayTime: 5500
            });
          })
          .then(function () {
            $btns.removeClass('loading disabled').prop('disabled', false);
          });
      });

      $(document).on('click', '[data-q-discard-staged]', function () {
        if (!Hive.services || !Hive.services.staging) return;
        var pending = Hive.services.staging.list();
        var count = pending.length;
        if (!count) return;
        var doDiscard = function () {
          Hive.services.staging.discard().then(function (discarded) {
            $('#q-staged-modal').modal('hide');
            if (Hive.ui && Hive.ui.clearDirtyCards) Hive.ui.clearDirtyCards();
            if (!discarded) return;
            Hive.ui.notify({
              title: tr('shell.changes_discarded_title', 'Changes Discarded'),
              message: tn('shell.changes_discarded_msg', discarded, null, 'Reverted {count} unapplied change.', 'Reverted {count} unapplied changes.'),
              type: 'warning'
            });
          }).catch(function (err) {
            Hive.ui.notify({ title: tr('shell.discard_failed_title', 'Discard Failed'), message: (err && err.message) || tr('shell.discard_failed_msg', 'Could not discard changes.'), type: 'error' });
          });
        };
        Hive.ui.confirm({
          title: tr('shell.discard_confirm_title', 'Discard Unapplied Changes?'),
          message: tn('shell.discard_confirm_msg', count, null, "Revert {count} unapplied change back to the router's currently running configuration? This cannot be undone.", "Revert {count} unapplied changes back to the router's currently running configuration? This cannot be undone."),
          confirmText: tr('shell.discard_confirm_btn', 'Discard Changes'),
          danger: true,
          onConfirm: doDiscard
        });
      });

      // 60s Server Rollback Confirm & Revert actions (mutually locked during request)
      $(document).on('click', '#q-rollback-confirm-btn', function () {
        var $pair = $('#q-rollback-confirm-btn, #q-rollback-revert-btn');
        if ($pair.filter('.loading').length) return;
        var $btn = $(this).addClass('loading');
        $pair.addClass('disabled').prop('disabled', true);
        var confirmedKey = activeRollbackExpiresAt;
        Hive.services.system
          .confirmCommit()
          .then(function () {
            dismissedRollbackExpiresAt = confirmedKey;
            dismissedRollbackAtMs = Date.now();
            clearRollbackTimer();
            Hive.ui.notify({
              title: tr('shell.changes_confirmed_title', 'Changes Confirmed'),
              message: tr('shell.changes_confirmed_msg', 'Settings saved permanently; auto-rollback timer disarmed.'),
              type: 'success'
            });
          })
          .catch(function (err) {
            Hive.ui.notify({ title: tr('shell.confirm_failed_title', 'Confirm Failed'), message: err.message, type: 'error' });
          })
          .then(function () {
            $btn.removeClass('loading');
            $pair.removeClass('disabled').prop('disabled', false);
          });
      });

      $(document).on('click', '#q-rollback-revert-btn', function () {
        var $pair = $('#q-rollback-confirm-btn, #q-rollback-revert-btn');
        if ($pair.filter('.loading').length) return;
        var $btn = $(this).addClass('loading');
        $pair.addClass('disabled').prop('disabled', true);
        var revertedKey = activeRollbackExpiresAt;
        Hive.services.system
          .rollbackNow()
          .then(function () {
            dismissedRollbackExpiresAt = revertedKey;
            dismissedRollbackAtMs = Date.now();
            clearRollbackTimer();
            Hive.ui.notify({
              title: tr('shell.reverted_title', 'Reverted Previous Configuration'),
              message: tr('shell.reverted_msg', 'Restored pre-change router state immediately.'),
              type: 'warning'
            });
          })
          .catch(function (err) {
            Hive.ui.notify({ title: tr('shell.rollback_failed_title', 'Rollback Failed'), message: err.message, type: 'error' });
          })
          .then(function () {
            $btn.removeClass('loading');
            $pair.removeClass('disabled').prop('disabled', false);
          });
      });

      window.addEventListener('hive:statechange', function (e) {
        syncStagedIndicator();
        if (!e.detail || e.detail.reason !== 'telemetry') {
          syncHostnameDisplay();
        } else {
          syncRouterHealthIndicators();
        }
      });
    }

    // Generic copy-to-clipboard with textarea fallback and instant icon confirmation
    $(document).on('click', '[data-q-copy], [data-q-copy-target], [data-q-copy-host]', function (e) {
      e.stopPropagation();
      var $el = $(this);
      var targetSel = $el.attr('data-q-copy-target');
      var text = '';
      if (targetSel) {
        var $target = $(targetSel).first();
        if ($target.length) {
          text = $target.is('input, textarea') ? String($target.val() || '') : String($target.text() || '');
        }
      } else {
        text = $el.attr('data-q-copy') || $el.attr('data-q-copy-host') || 'netbee';
      }
      text = String(text || '').trim();
      if (!text) return;

      var label = $el.attr('data-q-copy-label') || tr('common.value', 'Value');
      var preview = text.length > 26 ? text.slice(0, 22) + '...' : text;

      function flashCopiedState() {
        var prevTimer = $el.data('qCopyTimer');
        if (prevTimer) window.clearTimeout(prevTimer);
        if ($el.hasClass('icon') || $el.hasClass('q-copy-inline-btn')) {
          if (!$el.data('qCopyOrigHtml')) {
            $el.data('qCopyOrigHtml', $el.html());
          }
          $el.addClass('is-copied').html('<i data-lucide="check" class="q-icon q-icon-xs"></i>');
          if (Hive.icons) Hive.icons.render($el[0]);
          $el.data('qCopyTimer', window.setTimeout(function () {
            var orig = $el.data('qCopyOrigHtml');
            $el.removeClass('is-copied');
            if (orig) $el.html(orig);
            $el.removeData('qCopyOrigHtml').removeData('qCopyTimer');
          }, 1400));
        }
        Hive.ui.notify({
          title: tr('shell.copied_title', 'Copied to Clipboard'),
          message: tr('shell.copied_msg', { label: label, preview: preview }, '{label} ({preview}) copied.'),
          type: 'success',
          displayTime: 2200
        });
      }

      function fallbackExecCopy() {
        try {
          var ta = document.createElement('textarea');
          ta.value = text;
          ta.setAttribute('readonly', '');
          ta.style.cssText = 'position:fixed;left:-9999px;top:-9999px;opacity:0;';
          document.body.appendChild(ta);
          ta.select();
          var copied = document.execCommand && document.execCommand('copy');
          document.body.removeChild(ta);
          return Boolean(copied);
        } catch (err) {
          return false;
        }
      }

      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(flashCopiedState).catch(function () {
          if (fallbackExecCopy()) {
            flashCopiedState();
          } else {
            Hive.ui.notify({
              title: tr('shell.clipboard_unavail_title', 'Clipboard Unavailable'),
              message: tr('shell.clipboard_blocked_msg', 'Browser blocked clipboard access. Copy manually.'),
              type: 'warning',
              displayTime: 3000
            });
          }
        });
      } else if (fallbackExecCopy()) {
        flashCopiedState();
      } else {
        Hive.ui.notify({
          title: tr('shell.clipboard_unavail_title', 'Clipboard Unavailable'),
          message: tr('shell.clipboard_manual_msg', 'Copy manually from the page.'),
          type: 'warning',
          displayTime: 3000
        });
      }
    });

    // Clickable health notice navigation
    $(document).on('click', '[data-q-notif-route]', function () {
      var route = $(this).attr('data-q-notif-route');
      if (route && Hive.router) Hive.router.navigate(route);
    });

    // Profile Menu Actions
    $(document).on('click', '[data-q-action="open-shortcuts"]', function () {
      Hive.ui.openModal('#q-shortcuts-modal');
    });

    $(document).on('click', '[data-q-action="open-session"]', function () {
      syncHostnameDisplay();
      Hive.ui.openModal('#q-session-modal');
    });

    $(document).on('click', '[data-q-action="toggle-theme"]', function () {
      Hive.theme.toggle({ notify: false });
    });

    $(document).on('keydown', '.q-profile-trigger', function (e) {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        $(this).dropdown('toggle');
      }
    });

    $(document).on('click', '[data-q-action="reboot-router"]', confirmReboot);
    $(document).on('click', '[data-q-action="poweroff-router"]', confirmPoweroff);

    $(document).on('click', '[data-q-action="sign-out"]', function () {
      Hive.auth.logout();
    });

    $(document).on('click', '[data-q-action="open-lang-settings"]', function () {
      if (Hive.router) Hive.router.navigate('/system/settings');
    });

    $(document).on('click', '[data-q-switch-lang]', function () {
      var code = $(this).attr('data-q-switch-lang');
      if (!code || (Hive.i18n && Hive.i18n.getLang() === code)) return;
      if (!Hive.services || !Hive.services.i18n) return;
      Hive.services.i18n.setActive(code).then(function () {
        Hive.i18n.reloadWithLanguage();
      }).catch(function (err) {
        Hive.ui.notify({
          title: tr('i18n.switch_failed_title', 'Language Switch Failed'),
          message: (err && err.message) || tr('i18n.switch_failed_msg', 'Could not switch interface language.'),
          type: 'error'
        });
      });
    });

    // Quick Command Palette
    $(document).on('click', '[data-q-open-cmd]', openCommandPalette);
    $(document).on('input', '#q-cmd-input', function () {
      renderCommandList($(this).val());
    });
    $(document).on('click', '#q-cmd-list .q-cmd-item', function () {
      executeCommandAt(Number($(this).attr('data-cmd-idx')));
    });
    $(document).on('keydown', '#q-cmd-input', function (e) {
      if (!cmdState.items.length) return;
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        cmdState.selectedIdx = (cmdState.selectedIdx + 1) % cmdState.items.length;
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        cmdState.selectedIdx = (cmdState.selectedIdx - 1 + cmdState.items.length) % cmdState.items.length;
      } else if (e.key === 'Enter') {
        e.preventDefault();
        executeCommandAt(cmdState.selectedIdx);
        return;
      } else {
        return;
      }
      var $items = $('#q-cmd-list .q-cmd-item');
      $items.removeClass('is-selected').attr('aria-selected', 'false');
      var $active = $items.eq(cmdState.selectedIdx).addClass('is-selected').attr('aria-selected', 'true');
      $('#q-cmd-input').attr('aria-activedescendant', 'q-cmd-opt-' + cmdState.selectedIdx);
      if ($active[0]) $active[0].scrollIntoView({ block: 'nearest' });
    });

    if (typeof navigator !== 'undefined' && /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent || '')) {
      $('.q-topbar-cmd-btn kbd').text('⌘ K');
    }

    // Global Keyboard Shortcuts
    $(document).on('keydown', function (e) {
      if ((e.ctrlKey || e.metaKey) && (e.key === 'k' || e.key === 'K')) {
        if (Hive.auth && Hive.auth.isAuthenticated()) {
          e.preventDefault();
          openCommandPalette();
        }
        return;
      }

      if ((e.ctrlKey || e.metaKey) && (e.key === 's' || e.key === 'S')) {
        var rollbackActive = $('#q-rollback-banner').hasClass('is-visible');
        if (!rollbackActive && Hive.auth && Hive.auth.isAuthenticated() && Hive.store && Hive.store.getPendingCount && Hive.store.getPendingCount() > 0) {
          e.preventDefault();
          openStagedReviewModal();
        }
        return;
      }

      var tag = (e.target.tagName || '').toLowerCase();
      var isInput = tag === 'input' || tag === 'textarea' || tag === 'select' || e.target.isContentEditable;

      if (e.key === 'Escape' && document.documentElement.classList.contains('q-mobile-nav-open')) {
        setMobileDrawer(false);
        return;
      }

      if (isInput) return;

      if (e.key === '[' && !e.ctrlKey && !e.metaKey && !e.altKey && window.innerWidth > MOBILE_BREAKPOINT) {
        if (!Hive.auth || !Hive.auth.isAuthenticated() || document.documentElement.classList.contains('q-setup-mode')) return;
        e.preventDefault();
        var isCollapsed = document.documentElement.classList.contains('q-sidebar-collapsed');
        setDesktopCollapsed(!isCollapsed);
      } else if (e.altKey && (e.key === 't' || e.key === 'T')) {
        e.preventDefault();
        Hive.theme.toggle({ notify: false });
      }
    });

    // Pause SSE telemetry while the browser tab is backgrounded to avoid idle router CPU/wakeups,
    // and reconnect immediately when the operator brings the tab back to the foreground.
    document.addEventListener('visibilitychange', function () {
      if (!Hive.auth || !Hive.auth.isAuthenticated()) return;
      if (document.hidden) {
        stopTelemetryStream();
        clearWanSyncTimer();
        clearOfflineTimers();
      } else if (routerOffline) {
        probeRouterHealth({ reason: 'visibility' });
      } else {
        if (!sseSource) startTelemetryStream();
        triggerCoreRefresh(true);
      }
    });

    // Immediate LAN / Router disconnect & recovery detection
    $(document).on('click', '#q-offline-retry-btn', function () {
      probeRouterHealth({ manual: true });
    });

    window.addEventListener('offline', function () {
      if (!Hive.auth || !Hive.auth.isAuthenticated()) return;
      setRouterOffline(true);
      scheduleOfflineProbe(3000);
    });

    window.addEventListener('online', function () {
      if (!Hive.auth || !Hive.auth.isAuthenticated()) return;
      if (routerOffline) {
        probeRouterHealth({ reason: 'browser-online' });
      } else {
        triggerCoreRefresh(true);
      }
    });

    window.addEventListener('hive:networkerror', function () {
      if (!Hive.auth || !Hive.auth.isAuthenticated() || routerOffline || document.hidden) return;
      probeRouterHealth({ reason: 'api-error' });
    });

    window.addEventListener('beforeunload', function (e) {
      if (Hive.store && typeof Hive.store.getPendingCount === 'function') {
        if (Hive.store.getPendingCount() > 0) {
          e.preventDefault();
          e.returnValue = '';
          return '';
        }
      }
    });

    var wasMobileViewport = window.innerWidth <= MOBILE_BREAKPOINT;
    var resizeTimer = null;
    $(window).on('resize', function () {
      var isMobile = window.innerWidth <= MOBILE_BREAKPOINT;
      if (!isMobile) {
        if (document.documentElement.classList.contains('q-mobile-nav-open')) {
          setMobileDrawer(false);
        } else {
          $('#q-sidebar').attr('aria-hidden', 'false');
        }
      } else if (!document.documentElement.classList.contains('q-mobile-nav-open')) {
        $('#q-sidebar').attr('aria-hidden', 'true');
      }
      if (isMobile !== wasMobileViewport) {
        wasMobileViewport = isMobile;
        if (resizeTimer) window.clearTimeout(resizeTimer);
        resizeTimer = window.setTimeout(function () {
          syncCollapsedTooltips(document.documentElement.classList.contains('q-sidebar-collapsed'));
        }, 120);
      }
    });
  }

  function init() {
    var pageType = document.body.getAttribute('data-q-page') || 'shell';

    if (window.innerWidth <= MOBILE_BREAKPOINT) {
      $('#q-sidebar').attr('aria-hidden', 'true');
    }

    var i18nReady = (Hive.i18n && typeof Hive.i18n.init === 'function')
      ? Hive.i18n.init()
      : Promise.resolve('en');

    var sessionReady = Hive.auth.checkSession().then(
      function (sess) { return { ok: true, sess: sess }; },
      function () { return { ok: false, sess: null }; }
    );

    Promise.all([i18nReady, sessionReady]).then(function (results) {
      var authRes = results[1];

      if (Hive.i18n && typeof Hive.i18n.translateDom === 'function') {
        Hive.i18n.translateDom(document);
      }
      renderSidebarNav(pageType);
      syncQuickLangSwitcher();

      if (Hive.theme) Hive.theme.init();
      if (Hive.icons) Hive.icons.render();
      if (Hive.ui) Hive.ui.init(document);

      $('.q-header-dropdown').dropdown({
        action: 'hide',
        transition: 'fade down',
        duration: 140
      });

      bindShellEvents(pageType);
      syncCollapsedTooltips(document.documentElement.classList.contains('q-sidebar-collapsed'));

      if (authRes && authRes.ok) {
        if (authRes.sess && authRes.sess.authenticated) {
          enterAuthenticatedShell(authRes.sess);
        } else {
          showLoginScreen();
        }
      } else {
        showLoginScreen(tr('login.api_unreachable', 'Unable to reach router API. Please check your connection and try again.'));
      }
    });
  }

  function confirmReboot() {
    Hive.ui.confirm({
      title: tr('shell.reboot_confirm_title', 'Reboot NetBeeRF Router'),
      message: tr('shell.reboot_confirm_msg', 'Active LAN/WAN sessions will pause briefly (~25 seconds) while the Raspberry Pi 5 restarts.'),
      confirmText: tr('shell.reboot_now', 'Reboot Now'),
      danger: true,
      onConfirm: function () {
        Hive.services.settings
          .reboot()
          .then(function () {
            Hive.ui.showReconnectOverlay({
              title: tr('shell.rebooting_title', 'Router Is Rebooting'),
              message: tr('shell.rebooting_msg', 'NetBeeRF is restarting (~25 seconds). This page will automatically reconnect once the router is back online.'),
              targetUrl: window.location.origin + '/',
              waitBeforePollMs: 8000,
              maxWaitMs: 180000
            });
          })
          .catch(function (err) {
            Hive.ui.notify({ title: tr('shell.reboot_failed', 'Reboot Failed'), message: err.message, type: 'error' });
          });
      }
    });
  }

  function confirmPoweroff() {
    Hive.ui.confirm({
      title: tr('shell.poweroff_confirm_title', 'Power Off NetBeeRF Router'),
      message: tr('shell.poweroff_confirm_msg', 'Warning: Shutting down the router halts all internet routing and web/SSH access until you cycle physical power.'),
      confirmText: tr('shell.poweroff_btn', 'Power Off'),
      danger: true,
      onConfirm: function () {
        Hive.services.settings
          .poweroff()
          .then(function () {
            Hive.ui.notify({
              title: tr('shell.shutting_down_title', 'Shutting Down Router'),
              message: tr('shell.shutting_down_msg', 'NetBeeRF is powering off cleanly.'),
              type: 'warning',
              displayTime: 8000
            });
          })
          .catch(function (err) {
            Hive.ui.notify({ title: tr('shell.shutdown_failed', 'Shutdown Failed'), message: err.message, type: 'error' });
          });
      }
    });
  }

  Hive.shell = {
    init: init,
    updateBreadcrumbs: updateBreadcrumbs,
    setDesktopCollapsed: setDesktopCollapsed,
    setMobileDrawer: setMobileDrawer,
    syncStagedIndicator: syncStagedIndicator,
    syncRollbackBanner: syncRollbackBanner,
    syncRouterHealthIndicators: syncRouterHealthIndicators,
    syncQuickLangSwitcher: syncQuickLangSwitcher,
    stopTelemetryStream: stopTelemetryStream,
    pickActiveWanEntry: pickActiveWanEntry,
    isWanOnline: isWanOnline,
    confirmReboot: confirmReboot,
    confirmPoweroff: confirmPoweroff
  };

  $(document).ready(function () {
    Hive.shell.init();
  });
})(window, window.jQuery);

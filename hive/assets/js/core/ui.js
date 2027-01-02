/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2027 Y.A.C. (yalcer)
   Project: NetBeeRF (https://github.com/yalcer/NetBee)

   Hive — Centralized Fomantic-UI Initializer & Component Helpers
   ========================================================================== */
(function (window, $) {
  'use strict';

  var Hive = (window.Hive = window.Hive || {});

  function tr(k, p, fb) {
    return Hive.i18n ? Hive.i18n.t(k, p, fb) : (typeof p === 'string' ? p : (fb || k));
  }

  /**
   * Automatically enhance standalone password/secret inputs with a show/hide eye toggle,
   * skipping inputs that already have an explicit .ui.action.input wrapper or opt-out flag.
   */
  function enhancePasswordInputs($scope) {
    if (!$scope || !$scope.length) return;
    $scope.find('input[type="password"]').each(function () {
      var $input = $(this);
      if (
        $input.is('[data-q-no-pw-toggle]') ||
        $input.closest('.ui.action.input').length ||
        $input.parent('.q-pw-wrap').length
      ) {
        return;
      }
      var showLbl = safeEscape(tr('common.show_password', 'Show password'));
      var $btn = $(
        '<button type="button" class="q-pw-toggle-btn" aria-label="' + showLbl + '" aria-pressed="false" title="' + showLbl + '">' +
        '<i data-lucide="eye" class="q-icon q-icon-sm"></i>' +
        '</button>'
      );
      var $parent = $input.parent();
      if ($parent.hasClass('ui') && $parent.hasClass('input')) {
        // Keep <input> a direct child of .ui.input so Fomantic's `.ui.input > input` rules stay intact
        $parent.addClass('q-pw-wrap');
      } else {
        $input.wrap('<div class="q-pw-wrap"></div>');
      }
      $input.after($btn);
      if (Hive.icons) Hive.icons.render($input.parent()[0]);
    });
  }

  $(document)
    .off('click.qPwToggle')
    .on('click.qPwToggle', '.q-pw-toggle-btn', function (e) {
      e.preventDefault();
      var $btn = $(this);
      var $input = $btn.siblings('input').first();
      if (!$input.length) return;
      var revealing = $input.attr('type') === 'password';
      $input.attr('type', revealing ? 'text' : 'password');
      var pwLbl = revealing ? tr('common.hide_password', 'Hide password') : tr('common.show_password', 'Show password');
      $btn
        .attr('aria-pressed', revealing ? 'true' : 'false')
        .attr('aria-label', pwLbl)
        .attr('title', pwLbl)
        .html('<i data-lucide="' + (revealing ? 'eye-off' : 'eye') + '" class="q-icon q-icon-sm"></i>');
      if (Hive.icons) Hive.icons.render($btn[0]);
    });

  function initPopups($scope, skipHiddenTabs) {
    if (!$scope || !$scope.length) return;
    $scope.find('[data-q-popup]').each(function () {
      var $trigger = $(this);
      if ($trigger.data('modulePopup')) return;
      if (skipHiddenTabs && $trigger.closest('.ui.tab:not(.active)').length) return;
      var position = $trigger.attr('data-position') || 'top center';
      var htmlTarget = $trigger.attr('data-popup-target');

      var isTouch = window.innerWidth <= 768 || (typeof window.matchMedia === 'function' && window.matchMedia('(hover: none), (pointer: coarse)').matches);
      var popupOpts = {
        position: position,
        hoverable: !isTouch,
        on: $trigger.attr('data-popup-on') || (isTouch ? 'click' : 'hover'),
        variation: 'small',
        delay: { show: 120, hide: 80 }
      };

      if (htmlTarget) {
        popupOpts.popup = $(htmlTarget);
      }

      $trigger.popup(popupOpts);
    });
  }

  function initWidgetsInPane($pane) {
    $pane.find('img:not([loading])').attr({ loading: 'lazy', decoding: 'async' });
    enhancePasswordInputs($pane);
    initPopups($pane);

    // Dropdowns (skip ones flagged with data-q-manual-init)
    $pane.find('.ui.dropdown:not([data-q-manual-init])').each(function () {
      var $el = $(this);
      if ($el.data('moduleDropdown')) {
        $el.dropdown('refresh');
        return;
      }
      var allowAdditions = $el.is('[data-allow-additions]');
      $el.dropdown({
        allowAdditions: allowAdditions,
        preserveHTML: !allowAdditions,
        fullTextSearch: 'exact'
      });
    });

    // Checkboxes, Radios & Toggles
    $pane.find('.ui.checkbox').each(function () {
      var $chk = $(this);
      if (!$chk.data('moduleCheckbox')) {
        $chk.checkbox();
      }
    });

    // Progress bars
    $pane.find('.ui.progress').each(function () {
      var $bar = $(this);
      var percent = $bar.attr('data-percent');
      if (percent !== undefined) {
        $bar.progress({ percent: Number(percent) });
      } else {
        $bar.progress();
      }
    });
  }

  /**
   * Initialize all standard Fomantic-UI interactive widgets inside a scope,
   * deferring hidden tab panes lazily until opened.
   */
  function updateTabScrollAffordance(menuEl) {
    if (!menuEl || menuEl.nodeType !== 1) return;
    var maxScroll = menuEl.scrollWidth - menuEl.clientWidth;
    var canLeft = menuEl.scrollLeft > 4;
    var canRight = maxScroll > 6 && (menuEl.scrollLeft < maxScroll - 4);
    menuEl.classList.toggle('is-scroll-left', canLeft);
    menuEl.classList.toggle('is-scroll-right', canRight);
  }

  function syncTabInk(menuEl, instant) {
    if (!menuEl || menuEl.nodeType !== 1) return;
    var active = menuEl.querySelector('.item.active');
    var ink = menuEl.querySelector(':scope > .q-tab-ink');
    if (!ink) {
      ink = document.createElement('span');
      ink.className = 'q-tab-ink';
      ink.setAttribute('aria-hidden', 'true');
      menuEl.appendChild(ink);
    }
    menuEl.classList.add('has-q-tab-ink');
    if (!active || !active.offsetWidth) {
      ink.classList.remove('is-ready');
      return;
    }
    if (instant) ink.classList.add('is-instant');
    ink.style.width = active.offsetWidth + 'px';
    ink.style.transform = 'translate3d(' + active.offsetLeft + 'px, 0, 0)';
    ink.classList.add('is-ready');
    if (instant) {
      void ink.offsetWidth;
      ink.classList.remove('is-instant');
    }
  }

  function initTabInk($scope) {
    if (!$scope || !$scope.length) return;
    $scope.find('.ui.secondary.pointing.menu').each(function () {
      var menuEl = this;
      if (!menuEl.querySelector('.item')) return;
      window.requestAnimationFrame(function () {
        syncTabInk(menuEl, true);
      });
    });
  }

  var tabInkResizeTimer = 0;
  $(document)
    .off('click.qHelpTipGuard')
    .on('click.qHelpTipGuard', '.q-help-tip', function (e) {
      e.preventDefault();
      e.stopPropagation();
    });

  $(document)
    .off('click.qTabInk')
    .on('click.qTabInk', '.ui.secondary.pointing.menu > .item', function () {
      var menuEl = this.parentNode;
      window.requestAnimationFrame(function () {
        syncTabInk(menuEl, false);
      });
    });
  $(window)
    .off('resize.qTabInk')
    .on('resize.qTabInk', function () {
      if (tabInkResizeTimer) window.clearTimeout(tabInkResizeTimer);
      tabInkResizeTimer = window.setTimeout(function () {
        tabInkResizeTimer = 0;
        var menus = document.querySelectorAll('.ui.secondary.pointing.menu.has-q-tab-ink');
        for (var i = 0; i < menus.length; i++) {
          syncTabInk(menus[i], true);
        }
      }, 100);
    });

  function init(scope) {
    var $root = scope ? $(scope) : $(document);

    $root.find('img:not([loading])').attr({ loading: 'lazy', decoding: 'async' });

    // Dropdowns outside inactive tabs
    $root.find('.ui.dropdown:not([data-q-manual-init])').filter(function () {
      return !$(this).closest('.ui.tab:not(.active)').length;
    }).each(function () {
      var $el = $(this);
      if ($el.data('moduleDropdown')) return;
      var allowAdditions = $el.is('[data-allow-additions]');
      $el.dropdown({
        allowAdditions: allowAdditions,
        preserveHTML: !allowAdditions,
        fullTextSearch: 'exact'
      });
    });

    // Checkboxes outside inactive tabs
    $root.find('.ui.checkbox').filter(function () {
      return !$(this).closest('.ui.tab:not(.active)').length;
    }).each(function () {
      var $chk = $(this);
      if (!$chk.data('moduleCheckbox')) {
        $chk.checkbox();
      }
    });

    // Tabs: initialize each menu's items as a single collection, persist primary page tabs via ?tab=,
    // and lazy-init widgets on tab reveal
    $root.find('.ui.menu:not([data-q-manual-init])').each(function () {
      var $menu = $(this);
      var $items = $menu.find('.item[data-tab]');
      if (!$items.length || $items.first().data('moduleTab')) return;
      var context = $menu.attr('data-tab-context');
      var isPrimaryTabs = Boolean($menu.closest('.q-zone-tabs-bar').length && !$menu.closest('.ui.modal').length);
      var defaultTab = $items.first().attr('data-tab') || '';

      $items.tab({
        context: context || 'parent',
        autoTabActivation: false,
        onVisible: function (tabPath) {
          var $pane = $(this);
          if (Hive.icons) Hive.icons.render($pane[0]);
          initWidgetsInPane($pane);
          if (isPrimaryTabs && tabPath && Hive.router && typeof Hive.router.setQueryParam === 'function') {
            Hive.router.setQueryParam('tab', tabPath === defaultTab ? '' : tabPath);
          }
          syncTabInk($menu[0], false);
          $menu.trigger('hive:tab-visible', [tabPath, $pane]);
        }
      });

      if (isPrimaryTabs && Hive.router && typeof Hive.router.getQueryParam === 'function') {
        var savedTab = Hive.router.getQueryParam('tab');
        var $savedItem = savedTab ? $items.filter(function () { return $(this).attr('data-tab') === savedTab; }) : $();
        if ($savedItem.length) {
          $items.tab('change tab', savedTab);
          window.requestAnimationFrame(function () {
            if ($savedItem[0] && typeof $savedItem[0].scrollIntoView === 'function') {
              $savedItem[0].scrollIntoView({ block: 'nearest', inline: 'center' });
            }
          });
        }
      }
    });

    // Bind horizontal scroll fade affordances on ALL .q-zone-tabs-bar menus (including Firewall data-chain & Logs manual-init)
    $root.find('.q-zone-tabs-bar .ui.secondary.pointing.menu').each(function () {
      var menuEl = this;
      var $m = $(menuEl);
      $m.off('scroll.qTabFade').on('scroll.qTabFade', function () {
        updateTabScrollAffordance(menuEl);
      });
      window.requestAnimationFrame(function () {
        updateTabScrollAffordance(menuEl);
      });
    });

    // Progress bars outside inactive tabs
    $root.find('.ui.progress').filter(function () {
      return !$(this).closest('.ui.tab:not(.active)').length;
    }).each(function () {
      var $bar = $(this);
      var percent = $bar.attr('data-percent');
      if (percent !== undefined) {
        $bar.progress({ percent: Number(percent) });
      } else {
        $bar.progress();
      }
    });

    // Tooltips / Popups (visible elements now; inactive tabs initialize via initWidgetsInPane)
    initPopups($root, true);

    initTabInk($root);
    enhancePasswordInputs($root);
    enhanceMobileTables($root);
    ensureTableObserver();
    ensureKpiTickObserver();
  }

  var ACTION_HEADER_RE = /^(action|actions|edit|del|delete|revoke|view|password|quick rule)$/i;
  var tableObserverStarted = false;
  var tableEnhanceRaf = 0;

  function classifyAndLabelTable(tableEl) {
    if (!tableEl || tableEl.nodeType !== 1) return;
    var thead = tableEl.tHead;
    var wrap = tableEl.closest('.q-table-wrap');

    // Compact / headerless or dense raw log tables stay in clean horizontal-scroll mode
    var id = tableEl.id || '';
    var hasCapTbody = Boolean(tableEl.querySelector('#q-cap-tbody'));
    var forceScroll =
      tableEl.classList.contains('q-table-scroll') ||
      !thead ||
      id === 'q-slog-table' ||
      id === 'q-klog-table' ||
      hasCapTbody;

    if (forceScroll) {
      tableEl.classList.add('q-table-scroll', 'unstackable');
      tableEl.classList.remove('q-table-cards');
      var scrollBody = tableEl.tBodies && tableEl.tBodies[0];
      var isEmptyScroll = Boolean(
        scrollBody &&
        scrollBody.rows.length === 1 &&
        scrollBody.rows[0].cells.length === 1 &&
        scrollBody.rows[0].cells[0].colSpan > 1
      );
      tableEl.classList.toggle('is-empty-scroll', isEmptyScroll);
      if (wrap) {
        wrap.classList.add('is-scroll-table');
        wrap.classList.remove('is-card-table');
      }
      return;
    }

    var ths = thead.querySelectorAll('tr:first-child > th');
    if (!ths.length) return;

    var labels = [];
    for (var h = 0; h < ths.length; h++) {
      var text = (ths[h].textContent || '').replace(/\s+/g, ' ').trim();
      labels.push(text);
    }

    tableEl.classList.add('q-table-cards', 'unstackable');
    tableEl.classList.remove('q-table-scroll');
    if (wrap) {
      wrap.classList.add('is-card-table');
      wrap.classList.remove('is-scroll-table');
    }

    var bodies = tableEl.tBodies;
    for (var b = 0; b < bodies.length; b++) {
      var rows = bodies[b].rows;
      for (var r = 0; r < rows.length; r++) {
        var row = rows[r];
        var cells = row.cells;
        if (cells.length === 1 && cells[0].colSpan > 1) {
          row.classList.add('q-row-empty');
          continue;
        }
        row.classList.remove('q-row-empty');
        for (var c = 0; c < cells.length; c++) {
          var cell = cells[c];
          var lbl = labels[c] || '';
          if (cell.getAttribute('data-label') !== lbl) {
            cell.setAttribute('data-label', lbl);
          }
          var thEl = ths[c];
          var isActionCol =
            (thEl && thEl.getAttribute('data-q-col') === 'actions') ||
            cell.getAttribute('data-q-col') === 'actions' ||
            Boolean(cell.querySelector('.q-row-actions')) ||
            ACTION_HEADER_RE.test(lbl) ||
            (c === cells.length - 1 && Boolean(cell.querySelector('.ui.button, a.ui.button')));
          cell.classList.toggle('q-td-actions', isActionCol);

          // Wrap cell children in .q-td-val once so flex card rows always align label left / value right
          if (cell.childNodes.length && !(cell.childNodes.length === 1 && cell.firstChild.nodeType === 1 && cell.firstChild.classList.contains('q-td-val'))) {
            var valWrap = document.createElement('div');
            valWrap.className = 'q-td-val';
            while (cell.firstChild) {
              valWrap.appendChild(cell.firstChild);
            }
            cell.appendChild(valWrap);
          }
        }
      }
    }
  }

  function isMobileTableViewport() {
    return typeof window.matchMedia === 'function'
      ? window.matchMedia('(max-width: 768px)').matches
      : window.innerWidth <= 768;
  }

  function enhanceMobileTables(scope) {
    if (!isMobileTableViewport()) return;
    var rootEl = scope && scope[0] ? scope[0] : (scope && scope.nodeType ? scope : document);
    if (!rootEl || typeof rootEl.querySelectorAll !== 'function') return;
    var tables = rootEl.querySelectorAll('table.ui.table');
    for (var i = 0; i < tables.length; i++) {
      classifyAndLabelTable(tables[i]);
    }
  }

  // Observe dynamic table updates to apply mobile card labels, short-circuiting
  // immediately on desktop viewports (>768px) to avoid unnecessary DOM work.
  function ensureTableObserver() {
    if (tableObserverStarted || typeof window.MutationObserver !== 'function') return;
    var mount = document.getElementById('q-module-mount');
    if (!mount) return;
    tableObserverStarted = true;

    if (typeof window.matchMedia === 'function') {
      var mq = window.matchMedia('(max-width: 768px)');
      var onViewportChange = function (e) {
        if (e && e.matches) enhanceMobileTables(mount);
      };
      if (typeof mq.addEventListener === 'function') mq.addEventListener('change', onViewportChange);
      else if (typeof mq.addListener === 'function') mq.addListener(onViewportChange);
    }

    var observer = new window.MutationObserver(function (mutations) {
      if (!isMobileTableViewport()) return;
      var needsPass = false;
      for (var i = 0; i < mutations.length; i++) {
        var m = mutations[i];
        if (m.type === 'childList' && (m.addedNodes.length || m.removedNodes.length)) {
          var target = m.target;
          if (target && (target.tagName === 'TBODY' || target.tagName === 'TABLE' || (target.querySelector && target.querySelector('table.ui.table')))) {
            needsPass = true;
            break;
          }
        }
      }
      if (!needsPass || tableEnhanceRaf) return;
      tableEnhanceRaf = window.requestAnimationFrame(function () {
        tableEnhanceRaf = 0;
        enhanceMobileTables(mount);
      });
    });

    observer.observe(mount, { childList: true, subtree: true });
  }

  var kpiTickObserverStarted = false;
  var kpiPrevValues = typeof WeakMap === 'function' ? new WeakMap() : null;

  function ensureKpiTickObserver() {
    if (kpiTickObserverStarted || !kpiPrevValues || typeof window.MutationObserver !== 'function') return;
    var mount = document.getElementById('main-content');
    if (!mount) return;
    kpiTickObserverStarted = true;

    function triggerTick(el) {
      var nextTxt = (el.textContent || '').trim();
      var prevTxt = kpiPrevValues.get(el);
      kpiPrevValues.set(el, nextTxt);
      if (!prevTxt || prevTxt === '—' || prevTxt === '-' || !nextTxt || nextTxt === prevTxt) return;
      el.classList.remove('q-val-tick');
      void el.offsetWidth;
      el.classList.add('q-val-tick');
    }

    var obs = new window.MutationObserver(function (mutations) {
      var touched = [];
      for (var i = 0; i < mutations.length; i++) {
        var t = mutations[i].target;
        var el = t && t.nodeType === 1 ? t.closest('.q-kpi-value') : (t && t.parentElement ? t.parentElement.closest('.q-kpi-value') : null);
        if (el && touched.indexOf(el) === -1) touched.push(el);
      }
      for (var j = 0; j < touched.length; j++) {
        triggerTick(touched[j]);
      }
    });
    obs.observe(mount, { childList: true, characterData: true, subtree: true });
  }

  function animateRowRemove($row, done) {
    var reduced = typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (!$row || !$row.length || reduced) {
      if (typeof done === 'function') done();
      return;
    }
    $row.addClass('q-row-removing');
    window.setTimeout(function () {
      if (typeof done === 'function') done();
    }, 145);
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

  /**
   * Show a styled Fomantic-UI toast notification safely (XSS-hardened).
   */
  function notify(options) {
    var opts = options || {};
    var typeClass = opts.type || 'info'; // info | success | warning | error | honey

    if (typeof $.toast === 'function') {
      var defaultTime = typeClass === 'error' ? 7500 : (typeClass === 'warning' ? 5500 : 3800);
      var showClose = opts.closeIcon !== undefined ? opts.closeIcon : (typeClass === 'error' || typeClass === 'warning');
      $.toast({
        title: String(opts.title || ''),
        message: String(opts.message || ''),
        preserveHTML: false,
        class: typeClass === 'honey' || typeClass === 'ocean' ? '' : typeClass,
        displayTime: opts.displayTime !== undefined ? opts.displayTime : defaultTime,
        showProgress: opts.showProgress !== undefined ? opts.showProgress : 'bottom',
        position: opts.position || 'top right',
        closeIcon: showClose,
        compact: false
      });
    }
  }

  function prefersReducedMotion() {
    return Boolean(typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  }

  /**
   * Open a Fomantic-UI modal cleanly with accessible focus trap & reduced-motion support.
   */
  function openModal(selector, options) {
    var $modal = $(selector);
    if (!$modal.length) return;

    var isTouchViewport =
      window.innerWidth <= 768 ||
      (typeof window.matchMedia === 'function' && window.matchMedia('(pointer: coarse)').matches);
    var reduced = prefersReducedMotion();

    var opts = options || {};
    var userOnShow = typeof opts.onShow === 'function' ? opts.onShow : null;
    var userOnHidden = typeof opts.onHidden === 'function' ? opts.onHidden : null;
    var trapNs = 'keydown.qModalTrap';

    var config = Object.assign(
      {
        autofocus: !isTouchViewport,
        restoreFocus: true,
        transition: reduced ? 'fade' : 'scale',
        duration: reduced ? 0 : 180
      },
      opts,
      {
        onHidden: function () {
          $(document).off(trapNs);
          if (userOnHidden) userOnHidden.apply(this, arguments);
        },
        onShow: function () {
          $(document).off(trapNs).on(trapNs, function (e) {
            if (e.key !== 'Tab' || !$modal.hasClass('active')) return;
            var focusables = $modal[0].querySelectorAll('a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])');
            var visible = [];
            for (var fi = 0; fi < focusables.length; fi++) {
              if (focusables[fi].offsetParent !== null) visible.push(focusables[fi]);
            }
            if (!visible.length) return;
            var first = visible[0];
            var last = visible[visible.length - 1];
            if (e.shiftKey && (document.activeElement === first || !$modal[0].contains(document.activeElement))) {
              e.preventDefault();
              last.focus();
            } else if (!e.shiftKey && document.activeElement === last) {
              e.preventDefault();
              first.focus();
            }
          });
          if (Hive.icons) {
            Hive.icons.render($modal[0]);
          }
          $modal.find('.ui.dropdown:not([data-q-manual-init])').each(function () {
            var $dd = $(this);
            if ($dd.data('moduleDropdown')) {
              $dd.dropdown('refresh');
            } else {
              $dd.dropdown();
            }
          });
          $modal.find('.ui.checkbox').each(function () {
            var $chk = $(this);
            if (!$chk.data('moduleCheckbox')) {
              $chk.checkbox();
            }
          });
          enhancePasswordInputs($modal);
          initPopups($modal);
          enhanceMobileTables($modal);
          if (userOnShow) {
            return userOnShow.apply(this, arguments);
          }
        }
      }
    );

    $modal.modal(config).modal('show');
  }

  /**
   * Show a unified accessible Fomantic-UI confirmation modal for destructive actions.
   */
  function confirm(options) {
    var opts = options || {};
    var $modal = $('#q-global-confirm-modal');
    if (!$modal.length) {
      $modal = $(
        '<div class="ui tiny modal q-shell-modal" id="q-global-confirm-modal" role="dialog" aria-modal="true" aria-labelledby="q-global-confirm-title">' +
        '  <div class="header">' +
        '    <span id="q-global-confirm-title">Confirm Action</span>' +
        '    <button type="button" class="ui mini icon button q-btn-ghost" data-q-modal-close aria-label="Close"><i data-lucide="x" class="q-icon"></i></button>' +
        '  </div>' +
        '  <div class="content"><p class="q-text-secondary" id="q-global-confirm-msg" style="margin:0;line-height:1.55;"></p></div>' +
        '  <div class="actions">' +
        '    <button type="button" class="ui secondary cancel button" id="q-global-confirm-cancel">Cancel</button>' +
        '    <button type="button" class="ui button" id="q-global-confirm-ok">Confirm</button>' +
        '  </div>' +
        '</div>'
      ).appendTo('body');
    }

    $modal.find('#q-global-confirm-title').text(opts.title || tr('ui.confirm_action', 'Confirm Action'));
    $modal.find('#q-global-confirm-msg').text(opts.message || tr('ui.confirm_proceed', 'Are you sure you want to proceed?'));
    $modal.find('#q-global-confirm-cancel').text(opts.cancelText || tr('common.cancel', 'Cancel'));

    var isDanger = opts.danger !== false;
    var $okBtn = $modal.find('#q-global-confirm-ok');
    $okBtn
      .attr('class', isDanger ? 'ui negative button' : 'ui primary button')
      .html(safeEscape(opts.confirmText || tr('common.confirm', 'Confirm')));

    $okBtn.off('click.qConfirm').on('click.qConfirm', function () {
      $modal.modal('hide');
      if (typeof opts.onConfirm === 'function') {
        opts.onConfirm();
      }
    });

    openModal($modal);
  }

  /**
   * Trigger a client-side file download from string/ArrayBuffer/Blob content.
   */
  function downloadBlob(filename, content, mimeType) {
    var blob = content instanceof Blob ? content : new Blob([content], { type: mimeType || 'text/plain;charset=utf-8' });
    var url = window.URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename || 'download.txt';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(function () {
      window.URL.revokeObjectURL(url);
    }, 1000);
  }

  /**
   * Build an action-oriented table empty state row with icon, brief benefit text,
   * and an optional CTA button wired to an existing trigger selector.
   */
  function renderEmptyRow(opts) {
    var o = opts || {};
    var cols = Math.max(1, Number(o.colspan || 1));
    var icon = safeEscape(o.icon || 'inbox');
    var title = safeEscape(o.title || tr('ui.nothing_configured', 'Nothing configured yet'));
    var msg = safeEscape(o.message || '');
    var ctaHtml = o.ctaLabel && o.ctaTrigger
      ? '<button type="button" class="ui mini secondary button" data-q-trigger="' + safeEscape(o.ctaTrigger) + '" style="margin-top:4px;"><i data-lucide="plus" class="q-icon q-icon-xs"></i><span>' + safeEscape(o.ctaLabel) + '</span></button>'
      : '';
    return (
      '<tr class="q-row-empty"><td colspan="' + cols + '" style="padding:0;">' +
      '  <div class="q-empty-state">' +
      '    <span class="q-empty-state-icon"><i data-lucide="' + icon + '" class="q-icon"></i></span>' +
      '    <div class="q-empty-state-title">' + title + '</div>' +
      (msg ? '    <div class="q-empty-state-desc">' + msg + '</div>' : '') +
      ctaHtml +
      '  </div>' +
      '</td></tr>'
    );
  }

  // Forward [data-q-trigger="#btn"] clicks to existing action triggers (used by empty-state CTAs)
  $(document)
    .off('click.qTriggerForward')
    .on('click.qTriggerForward', '[data-q-trigger]', function (e) {
      e.preventDefault();
      var sel = $(this).attr('data-q-trigger');
      if (sel) $(sel).first().trigger('click');
    });

  // Mark configuration form cards visually dirty on trusted user edits and clear on submit/reset
  function markCardDirtyFromEl(el) {
    if (!el) return;
    var $el = $(el);
    if ($el.closest('.ui.modal, .q-toolbar').length) return;
    if ($el.is('input[type="search"], [data-q-no-dirty]')) return;
    var $form = $el.closest('form.ui.form:not([data-q-no-dirty])');
    if (!$form.length) return;
    if (!$form.is('[data-q-dirty-track]') && !$form.find('button[type="submit"], input[type="submit"]').length) return;
    var $card = $el.closest('.q-card');
    if (!$card.length) $card = $form.find('.q-card').first();
    if ($card.length) $card.addClass('is-dirty');
  }

  function clearDirtyCards($scope) {
    var $root = $scope && $scope.length ? $scope : $('#q-module-mount');
    $root.find('.q-card.is-dirty').removeClass('is-dirty');
    if ($root.hasClass('q-card')) $root.removeClass('is-dirty');
  }

  $(document)
    .off('input.qDirtyTrack click.qDirtyTrack submit.qDirtyTrack reset.qDirtyTrack')
    .on('input.qDirtyTrack', '#q-module-mount form.ui.form input, #q-module-mount form.ui.form textarea, #q-module-mount form.ui.form select', function (e) {
      if (e.originalEvent && e.originalEvent.isTrusted) {
        markCardDirtyFromEl(this);
      }
    })
    .on('click.qDirtyTrack', '#q-module-mount form.ui.form .ui.checkbox, #q-module-mount form.ui.form .ui.dropdown .menu .item', function (e) {
      if (e.originalEvent && e.originalEvent.isTrusted) {
        markCardDirtyFromEl(this);
      }
    })
    .on('submit.qDirtyTrack reset.qDirtyTrack', '#q-module-mount form.ui.form', function () {
      var $form = $(this);
      clearDirtyCards($form.closest('.q-card').length ? $form.closest('.q-card') : $form);
    });

  // Handle modal header close (X) buttons cleanly across all inline and body-detached modals
  $(document)
    .off('click.qModalHeaderClose')
    .on('click.qModalHeaderClose', '.ui.modal > .header .cancel, .ui.modal [data-q-modal-close]', function (e) {
      e.preventDefault();
      $(this).closest('.ui.modal').modal('hide');
    });

  var reconnectState = {
    tickTimer: null,
    pollTimer: null,
    inFlight: false,
    active: false
  };

  function clearReconnectTimers() {
    if (reconnectState.tickTimer) {
      window.clearInterval(reconnectState.tickTimer);
      reconnectState.tickTimer = null;
    }
    if (reconnectState.pollTimer) {
      window.clearTimeout(reconnectState.pollTimer);
      reconnectState.pollTimer = null;
    }
    reconnectState.inFlight = false;
  }

  /**
   * Show a full-screen reconnect polling overlay after reboot, OTA slot switch,
   * factory reset, or LAN IP change, automatically redirecting once /api/v1/health responds.
   */
  function showReconnectOverlay(options) {
    var opts = options || {};
    clearReconnectTimers();
    reconnectState.active = true;

    if (Hive.shell && typeof Hive.shell.stopTelemetryStream === 'function') {
      Hive.shell.stopTelemetryStream();
    }

    var targetUrl = String(opts.targetUrl || (window.location.origin + '/'));
    var targetOrigin = window.location.origin;
    try {
      targetOrigin = new window.URL(targetUrl, window.location.origin).origin;
    } catch (e) {}
    var sameOrigin = targetOrigin === window.location.origin;

    var title = String(opts.title || tr('ui.reconnecting_title', 'Reconnecting to Router'));
    var message = String(opts.message || tr('ui.reconnecting_msg', 'NetBeeRF is restarting. This page will automatically reconnect once the router is back online.'));
    var waitBeforePollMs = Math.max(0, Number(opts.waitBeforePollMs !== undefined ? opts.waitBeforePollMs : 8000));
    var pollIntervalMs = Math.max(1500, Number(opts.pollIntervalMs || 2500));
    var maxWaitMs = Math.max(30000, Number(opts.maxWaitMs || 180000));
    var startedAt = Date.now();
    var attempts = 0;

    $('#q-reconnect-overlay').remove();
    var $overlay = $(
      '<div id="q-reconnect-overlay" role="dialog" aria-modal="true" aria-labelledby="q-recon-title" ' +
      'style="position:fixed;inset:0;z-index:9999;display:flex;align-items:center;justify-content:center;padding:20px;background:var(--q-overlay,rgba(12,13,16,0.78));backdrop-filter:blur(6px);">' +
      '  <div style="width:100%;max-width:460px;background:var(--q-surface,#181a1f);border:1px solid var(--q-border,rgba(255,255,255,0.12));border-radius:14px;padding:28px 26px;box-shadow:0 24px 64px rgba(0,0,0,0.45);text-align:center;">' +
      '    <div id="q-recon-spinner" style="margin:0 auto 16px;width:48px;height:48px;display:flex;align-items:center;justify-content:center;">' +
      '      <div class="ui active inline loader" style="transform:scale(1.1);"></div>' +
      '    </div>' +
      '    <h2 id="q-recon-title" style="margin:0 0 8px;font-size:18px;font-weight:600;color:var(--q-text,#f4f5f7);">' + safeEscape(title) + '</h2>' +
      '    <p id="q-recon-msg" style="margin:0 0 14px;font-size:13.5px;line-height:1.5;color:var(--q-text-secondary,#b6bcc6);">' + safeEscape(message) + '</p>' +
      '    <div style="padding:10px 12px;border-radius:8px;background:var(--q-elevated,rgba(255,255,255,0.04));border:1px solid var(--q-border,rgba(255,255,255,0.08));margin-bottom:16px;">' +
      '      <div class="q-mono" style="font-size:12px;color:var(--q-text,#f4f5f7);margin-bottom:4px;word-break:break-all;">' + safeEscape(targetUrl) + '</div>' +
      '      <div id="q-recon-status" style="font-size:12px;color:var(--q-text-muted,#8e96a3);">' + safeEscape(tr('ui.recon_waiting', 'Waiting before checking router…')) + '</div>' +
      '    </div>' +
      '    <div id="q-recon-cert-hint" style="font-size:12px;line-height:1.45;color:var(--q-warning-text,#f0b429);margin-bottom:14px;" hidden>' +
      '      ' + safeEscape(tr('ui.recon_cert_hint', 'If your browser blocks the new self-signed HTTPS certificate during background polling, click Open URL Directly below to accept it.')) +
      '    </div>' +
      '    <div style="display:flex;justify-content:center;gap:10px;flex-wrap:wrap;">' +
      '      <button type="button" class="ui secondary small button" id="q-recon-retry-btn"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>' + safeEscape(tr('ui.check_now', 'Check Now')) + '</span></button>' +
      '      <a href="' + safeEscape(targetUrl) + '" rel="noopener" class="ui primary small button" id="q-recon-open-btn"><i data-lucide="external-link" class="q-icon q-icon-sm"></i><span>' + safeEscape(tr('ui.open_url_directly', 'Open URL Directly')) + '</span></a>' +
      '    </div>' +
      '  </div>' +
      '</div>'
    ).appendTo('body');

    if (Hive.icons) Hive.icons.render($overlay[0]);

    function updateStatusLine(customText) {
      var elapsedSec = Math.max(0, Math.floor((Date.now() - startedAt) / 1000));
      if (customText) {
        $('#q-recon-status').text(customText);
        return;
      }
      var remGrace = Math.ceil((startedAt + waitBeforePollMs - Date.now()) / 1000);
      if (remGrace > 0) {
        $('#q-recon-status').text(tr('ui.recon_waiting_sec', { sec: remGrace }, 'Waiting for router restart ({sec}s before polling)…'));
      } else {
        $('#q-recon-status').text(tr('ui.recon_checking_sec', { sec: elapsedSec }, 'Checking router availability… ({sec}s elapsed)'));
      }
    }

    function handleOnline() {
      clearReconnectTimers();
      reconnectState.active = false;
      $('#q-recon-spinner').html('<i data-lucide="check-circle-2" class="q-icon" style="width:44px;height:44px;color:var(--q-success,#22c55e);"></i>');
      if (Hive.icons) Hive.icons.render($('#q-recon-spinner')[0]);
      updateStatusLine(tr('ui.recon_back_online', 'Router is back online! Reconnecting…'));
      window.setTimeout(function () {
        if (sameOrigin && targetUrl === window.location.href) {
          window.location.reload();
        } else {
          window.location.replace(targetUrl);
        }
      }, 700);
    }

    function scheduleNext(delayMs) {
      if (!reconnectState.active) return;
      if (Date.now() - startedAt >= maxWaitMs) {
        clearReconnectTimers();
        updateStatusLine(tr('ui.recon_still_waiting', { sec: Math.round(maxWaitMs / 1000) }, 'Still waiting after {sec}s. Check cables or click Open URL Directly.'));
        if (!sameOrigin) $('#q-recon-cert-hint').removeAttr('hidden');
        return;
      }
      reconnectState.pollTimer = window.setTimeout(probeOnce, delayMs);
    }

    function probeOnce() {
      if (!reconnectState.active || reconnectState.inFlight) return;
      reconnectState.inFlight = true;
      attempts += 1;
      updateStatusLine();

      var controller = typeof window.AbortController === 'function' ? new window.AbortController() : null;
      var abortTimer = controller ? window.setTimeout(function () { controller.abort(); }, 3500) : null;
      var probeUrl = (sameOrigin ? '/api/v1/health' : (targetOrigin + '/api/v1/health')) + '?_=' + Date.now();
      var fetchOpts = sameOrigin
        ? { method: 'GET', cache: 'no-store', credentials: 'same-origin' }
        : { method: 'GET', mode: 'no-cors', cache: 'no-store' };
      if (controller) fetchOpts.signal = controller.signal;

      window
        .fetch(probeUrl, fetchOpts)
        .then(function (resp) {
          if (abortTimer) window.clearTimeout(abortTimer);
          reconnectState.inFlight = false;
          if (!sameOrigin || (resp && resp.ok)) {
            handleOnline();
            return;
          }
          scheduleNext(pollIntervalMs);
        })
        .catch(function () {
          if (abortTimer) window.clearTimeout(abortTimer);
          reconnectState.inFlight = false;
          if (!sameOrigin && attempts >= 3) {
            $('#q-recon-cert-hint').removeAttr('hidden');
          }
          scheduleNext(pollIntervalMs);
        });
    }

    $overlay.on('click', '#q-recon-retry-btn', function () {
      startedAt = Math.min(startedAt, Date.now() - waitBeforePollMs);
      if (Date.now() - startedAt >= maxWaitMs) {
        startedAt = Date.now() - waitBeforePollMs;
      }
      if (reconnectState.pollTimer) {
        window.clearTimeout(reconnectState.pollTimer);
        reconnectState.pollTimer = null;
      }
      reconnectState.active = true;
      if (!reconnectState.tickTimer) {
        reconnectState.tickTimer = window.setInterval(function () {
          if (reconnectState.active) updateStatusLine();
        }, 1000);
      }
      probeOnce();
    });

    updateStatusLine();
    reconnectState.tickTimer = window.setInterval(function () {
      if (reconnectState.active) updateStatusLine();
    }, 1000);
    reconnectState.pollTimer = window.setTimeout(probeOnce, waitBeforePollMs);
  }

  // One-time document/window bindings (prevents double-firing across document + #q-module-mount)
  $(window)
    .off('resize.qTabFade')
    .on('resize.qTabFade', function () {
      document.querySelectorAll('.q-zone-tabs-bar .ui.secondary.pointing.menu').forEach(updateTabScrollAffordance);
    });

  $(document)
    .off('click.qMessage')
    .on('click.qMessage', '.ui.message .q-message-close', function () {
      $(this).closest('.ui.message').transition('fade');
    })
    .off('click.qMobileTabScroll')
    .on('click.qMobileTabScroll', '.ui.secondary.pointing.menu > .item', function () {
      if (window.innerWidth > 768) return;
      if (typeof this.scrollIntoView === 'function') {
        try {
          this.scrollIntoView({ behavior: 'smooth', block: 'nearest', inline: 'center' });
        } catch (err) {
          this.scrollIntoView(false);
        }
      }
    });

  /**
   * Render a standardized load-error card with optional Retry action so failed
   * module mounts never strand the user on an infinite shimmer skeleton.
   */
  function renderErrorState($container, opts) {
    if (!$container || !$container.length) return;
    var o = opts || {};
    var title = safeEscape(o.title || tr('ui.load_failed_title', 'Failed to Load View'));
    var msg = safeEscape(o.message || tr('ui.load_failed_msg', 'Could not reach the router API. Check your connection and try again.'));
    var retryHtml = typeof o.onRetry === 'function'
      ? '<button type="button" class="ui small primary button q-error-retry-btn" style="margin-top:8px;"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>' + safeEscape(tr('common.retry', 'Retry')) + '</span></button>'
      : '';
    $container.html(
      '<div class="q-card" role="alert">' +
      '  <div class="q-empty-state">' +
      '    <span class="q-empty-state-icon" style="color:var(--q-danger-text);border-color:var(--q-danger-border);background:var(--q-danger-soft);"><i data-lucide="alert-triangle" class="q-icon q-icon-md"></i></span>' +
      '    <div class="q-empty-state-title">' + title + '</div>' +
      '    <div class="q-empty-state-desc">' + msg + '</div>' +
      '    ' + retryHtml +
      '  </div>' +
      '</div>'
    );
    if (Hive.icons) Hive.icons.render($container[0]);
    if (typeof o.onRetry === 'function') {
      $container.off('click.qErrRetry').on('click.qErrRetry', '.q-error-retry-btn', function () {
        o.onRetry();
      });
    }
  }

  /**
   * Copy text to clipboard with execCommand fallback for self-signed HTTPS / HTTP LAN contexts.
   */
  function copyText(text, label) {
    var str = String(text === undefined || text === null ? '' : text);
    var what = label || tr('common.text', 'Text');
    var ok = function () {
      notify({ title: tr('common.copied', 'Copied'), message: tr('ui.copied_to_clipboard', { item: what }, '{item} copied to clipboard.'), type: 'success', displayTime: 2000 });
    };
    var fallback = function () {
      try {
        var ta = document.createElement('textarea');
        ta.value = str;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.left = '-9999px';
        document.body.appendChild(ta);
        ta.select();
        var copied = document.execCommand('copy');
        document.body.removeChild(ta);
        if (copied) { ok(); return; }
      } catch (e) {}
      notify({ title: tr('ui.clipboard_unavailable', 'Clipboard Unavailable'), message: tr('ui.clipboard_manual', 'Select and copy the text manually.'), type: 'warning', displayTime: 3000 });
    };
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(str).then(ok).catch(fallback);
    } else {
      fallback();
    }
  }

  /**
   * Smoothly expand or collapse a .q-collapse container using CSS grid-row transitions.
   * Sets inert + aria-hidden when collapsed, and marks .is-settled once expanded so
   * Fomantic dropdowns and focus rings inside are never clipped by overflow:hidden.
   */
  function setCollapse(target, open, immediate) {
    var $el = target && target.jquery ? target : $(target);
    if (!$el || !$el.length) return;
    var isOpen = Boolean(open);
    var instant = Boolean(immediate || prefersReducedMotion());
    $el.each(function () {
      var node = this;
      var $node = $(node);
      var prevTimer = $node.data('qCollapseTimer');
      if (prevTimer) {
        window.clearTimeout(prevTimer);
        $node.removeData('qCollapseTimer');
      }
      if (instant) {
        $node.addClass('q-collapse-instant');
      }
      if (node.hasAttribute('hidden')) node.removeAttribute('hidden');
      if (isOpen) {
        node.inert = false;
        node.setAttribute('aria-hidden', 'false');
        $node.addClass('is-open');
        if (instant) {
          $node.addClass('is-settled');
        } else {
          $node.removeClass('is-settled');
          var t = window.setTimeout(function () {
            $node.removeData('qCollapseTimer');
            if ($node.hasClass('is-open')) $node.addClass('is-settled');
          }, 275);
          $node.data('qCollapseTimer', t);
        }
      } else {
        $node.removeClass('is-settled is-open');
        node.setAttribute('aria-hidden', 'true');
        node.inert = true;
      }
      if (instant) {
        void node.offsetHeight;
        $node.removeClass('q-collapse-instant');
      }
    });
  }

  Hive.ui = {
    init: init,
    notify: notify,
    openModal: openModal,
    prefersReducedMotion: prefersReducedMotion,
    confirm: confirm,
    copyText: copyText,
    downloadBlob: downloadBlob,
    renderEmptyRow: renderEmptyRow,
    renderErrorState: renderErrorState,
    clearDirtyCards: clearDirtyCards,
    showReconnectOverlay: showReconnectOverlay,
    enhanceMobileTables: enhanceMobileTables,
    animateRowRemove: animateRowRemove,
    setCollapse: setCollapse
  };
})(window, window.jQuery);


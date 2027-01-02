/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2027 Y.A.C. (yalcer)
   Project: NetBeeRF (https://github.com/yalcer/NetBee)

   Hive — System Module: General & Services (#/system/settings)
   Hostname/Timezone/Chrony NTP, 18 System Daemons (Boot Autostart + rc.local),
   Connectivity Watchdog, Crond Scheduler, Packet Steering & Kernel Sysctl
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

  var state = {
    $root: null,
    mountToken: 0,
    data: null,
    ddns: null,
    i18nInstalled: null,
    i18nCatalog: null,
    i18nFilter: '',
    i18nSelectedCode: null,
    i18nUpdateChecked: {},
    i18nLoadingCatalog: false,
    pendingPowerAction: null,
    stateListener: null
  };

  function cleanupDetachedModals() {
    $('#q-power-modal').modal('hide').remove();
  }

  function svcActionLabel(act) {
    switch (act) {
      case 'start': return tr('settings.svc_act_start', 'Start');
      case 'stop': return tr('settings.svc_act_stop', 'Stop');
      case 'restart': return tr('settings.svc_act_restart', 'Restart');
      case 'reload': return tr('settings.svc_act_reload', 'Reload');
      default: return act ? (act.charAt(0).toUpperCase() + act.slice(1)) : '';
    }
  }

  function renderModalsHtml() { return ""; }

  function syncWatchdogRebootField(act) {
    var val = String(act || $('#q-wd-action').val() || 'wan_reconnect');
    $('#q-wd-reboot-after').prop('disabled', val !== 'wan_and_reboot');
  }

  function syncDdnsProviderFields(provider, immediate) {
    var p = String(provider || $('#q-ddns-provider').val() || 'duckdns').toLowerCase();
    var isCustom = p === 'custom';
    $('#q-ddns-host-wrap').prop('hidden', false);
    $('#q-ddns-token-wrap').prop('hidden', false);
    Hive.ui.setCollapse('#q-ddns-zone-wrap', p === 'cloudflare', immediate);
    Hive.ui.setCollapse('#q-ddns-user-wrap', p === 'noip', immediate);
    Hive.ui.setCollapse('#q-ddns-custom-wrap', isCustom, immediate);
    var tokenLbl = p === 'noip'
      ? tr('settings.ddns_token_noip', 'No-IP Password / Key')
      : (p === 'cloudflare'
        ? tr('settings.ddns_token_cloudflare', 'Cloudflare API Token (Zone.DNS:Edit)')
        : (isCustom
          ? tr('settings.ddns_token_custom', 'Bearer Auth Token (Optional — Authorization Header)')
          : tr('settings.ddns_token_duckdns', 'DuckDNS Account Token')));
    $('#q-ddns-token-label').text(tokenLbl);
  }

  function renderDdnsSection() {
    if (!state.$root) return;
    var esc = Hive.format.escapeHtml;
    var dd = state.ddns || {};
    var cfg = dd.config || { enabled: false, provider: 'duckdns', hostname: '', username: '', zone_id: '', custom_url: '', interval_min: 15, has_token: false };
    var st = dd.status || { last_result: 'idle', last_ip: '', last_message: '', last_updated_at: '' };

    var provMap = {
      duckdns: 'DuckDNS',
      cloudflare: 'Cloudflare',
      noip: 'No-IP',
      custom: tr('settings.ddns_prov_custom_short', 'Custom HTTPS')
    };
    var provLabel = provMap[cfg.provider] || cfg.provider || 'DuckDNS';

    state.$root.find('#q-ddns-kpi-state').html(
      cfg.enabled
        ? '<span class="q-text-success">' + esc(tr('common.active', 'Active')) + '</span>'
        : '<span class="q-text-muted">' + esc(tr('common.disabled', 'Disabled')) + '</span>'
    );
    state.$root.find('#q-ddns-kpi-prov').text(
      tr('settings.ddns_kpi_prov_interval', { provider: provLabel, minutes: cfg.interval_min || 15 }, '{provider} · Every {minutes} min')
    );
    state.$root.find('#q-ddns-kpi-ip').text(st.last_ip || '—');
    state.$root.find('#q-ddns-kpi-host').text(
      cfg.hostname || (cfg.provider === 'custom' ? tr('settings.ddns_custom_url_short', 'Custom URL') : tr('settings.ddns_no_hostname', 'No hostname configured'))
    );

    var resCls = st.last_result === 'ok' || st.last_result === 'unchanged'
      ? 'q-text-success'
      : (st.last_result === 'error' ? 'q-text-danger' : 'q-text-muted');
    var resTxt = st.last_result === 'ok'
      ? tr('settings.ddns_res_updated', 'Updated')
      : (st.last_result === 'unchanged'
        ? tr('settings.ddns_res_in_sync', 'In Sync')
        : (st.last_result === 'error' ? tr('settings.ddns_res_error', 'Error') : tr('common.idle', 'Idle')));
    state.$root.find('#q-ddns-kpi-result').html('<span class="' + resCls + '">' + esc(resTxt) + '</span>');
    state.$root.find('#q-ddns-kpi-msg').text(
      st.last_message || (st.last_updated_at
        ? tr('settings.ddns_last_updated', { time: st.last_updated_at }, 'Last updated {time}')
        : tr('settings.ddns_waiting_sync', 'Waiting for first sync'))
    );

    var $ddForm = state.$root.find('#q-ddns-form');
    var ddEditing = $ddForm.length && $ddForm[0].contains(document.activeElement);
    if (!ddEditing) {
      $('#q-ddns-enabled-chk').checkbox(cfg.enabled ? 'set checked' : 'set unchecked');
      $('#q-ddns-provider-dd').dropdown('set selected', cfg.provider || 'duckdns');
      $('#q-ddns-hostname').val(cfg.hostname || '');
      $('#q-ddns-username').val(cfg.username || '');
      $('#q-ddns-zone-id').val(cfg.zone_id || '');
      $('#q-ddns-custom-url').val(cfg.custom_url || '');
      $('#q-ddns-interval').val(cfg.interval_min || 15);
      $('#q-ddns-token')
        .val('')
        .attr('placeholder', cfg.has_token
          ? tr('settings.ddns_token_saved_placeholder', 'Saved token on device — leave blank to keep')
          : tr('settings.ddns_token_placeholder', 'Enter provider API token or password'));
      syncDdnsProviderFields(cfg.provider || 'duckdns', true);
    }
  }


  function formatPackSize(bytes) {
    var b = Number(bytes || 0);
    if (b <= 0) return '—';
    if (b >= 1024) return (b / 1024).toFixed(1) + ' KB';
    return b + ' B';
  }

  function renderLanguageSection() {
    if (!state.$root) return;
    var esc = Hive.format.escapeHtml;
    var meta = Hive.i18n && Hive.i18n.getMeta ? Hive.i18n.getMeta() : { code: 'en', name: 'English', nativeName: 'English', installed: [] };
    var instData = state.i18nInstalled || {};
    var activeCode = instData.active || meta.code || 'en';
    var rawInstalled = Array.isArray(instData.installed)
      ? instData.installed
      : (Array.isArray(instData.languages) ? instData.languages : []);
    var installed = rawInstalled.length
      ? rawInstalled
      : [{ code: 'en', name: 'English', native_name: 'English', built_in: true, active: activeCode === 'en' }];

    // Sync selected language with active language if unset or no longer installed
    var installedCodes = {};
    installed.forEach(function (lang) { installedCodes[lang.code] = true; });
    if (!state.i18nSelectedCode || !installedCodes[state.i18nSelectedCode]) {
      state.i18nSelectedCode = activeCode;
    }
    var selectedCode = state.i18nSelectedCode;

    // Missing pack recovery banner (e.g. after restoring .nbak backup)
    var $missing = state.$root.find('#q-lang-missing-banner');
    if (meta.missingPack && meta.requestedCode) {
      $missing.html(
        '<i data-lucide="download-cloud" class="q-icon q-icon-sm q-message-icon"></i>' +
        '<div class="q-message-body" style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;width:100%;">' +
        '  <span>' + esc(tr('i18n.missing_pack_notice', { code: meta.requestedCode }, 'Your restored configuration selected language "{code}", which is not installed on this device yet. Showing English until downloaded.')) + '</span>' +
        '  <button type="button" class="ui mini primary button q-lang-install-btn" data-code="' + esc(meta.requestedCode) + '" data-name="' + esc(meta.requestedCode) + '" data-mode="download"><i data-lucide="download" class="q-icon q-icon-xs"></i><span>' + esc(tr('i18n.download_pack', 'Download')) + '</span></button>' +
        '</div>'
      ).removeAttr('hidden');
    } else {
      $missing.attr('hidden', true).empty();
    }

    // Installed languages — compact selectable chips (applied explicitly via Apply button)
    var instHtml = installed.map(function (lang) {
      var isAct = lang.code === activeCode;
      var isSel = lang.code === selectedCode;
      var isBuiltin = Boolean(lang.built_in || lang.builtin || lang.code === 'en');
      var label = lang.native_name || lang.name || lang.code;
      var tipMeta = isBuiltin
        ? tr('i18n.default_offline_sub', 'Default · Built-in · Always available offline')
        : ((lang.name || lang.code) + (lang.version ? (' · v' + lang.version) : '') + (lang.bytes ? (' · ' + formatPackSize(lang.bytes)) : ''));
      var delBtn = !isBuiltin
        ? '<button type="button" class="q-lang-chip-del q-lang-del-btn" data-code="' + esc(lang.code) + '" data-name="' + esc(label) + '" title="' + esc(tr('i18n.delete_pack', 'Delete language pack')) + '" aria-label="' + esc(tr('i18n.delete_pack', 'Delete language pack')) + '"><i data-lucide="x" class="q-icon q-icon-xs"></i></button>'
        : '';
      var chipCls = 'q-lang-chip' + (isAct ? ' is-active' : '') + (isSel && !isAct ? ' is-selected' : '');
      var dotHtml = isAct
        ? '<span class="q-status-dot is-success" title="' + esc(tr('common.active', 'Active')) + '"></span>'
        : (isSel ? '<span class="q-status-dot is-warning"></span>' : '');
      return (
        '<div class="' + chipCls + '" title="' + esc(tipMeta) + '">' +
        '  <button type="button" class="q-lang-chip-btn q-lang-select-btn" data-code="' + esc(lang.code) + '" aria-pressed="' + (isSel ? 'true' : 'false') + '" title="' + esc(tipMeta) + '">' +
        '    ' + dotHtml +
        '    <span class="q-lang-chip-name">' + esc(label) + '</span>' +
        '  </button>' +
        delBtn +
        '</div>'
      );
    }).join('');
    state.$root.find('#q-lang-installed-list').html(instHtml);

    var canApply = Boolean(selectedCode && selectedCode !== activeCode);
    state.$root.find('#q-lang-apply-btn')
      .prop('disabled', !canApply)
      .toggleClass('disabled', !canApply);

    // Collapsible GitHub Catalog section (only shown when fetching or loaded)
    var $catSec = state.$root.find('#q-lang-catalog-section');
    var $catWrap = state.$root.find('#q-lang-catalog-wrap');
    var $batchWrap = state.$root.find('#q-lang-batch-update-bar');
    if (!state.i18nLoadingCatalog && !state.i18nCatalog) {
      Hive.ui.setCollapse($catSec, false);
      $batchWrap.attr('hidden', true);
    } else {
      Hive.ui.setCollapse($catSec, true);
      if (state.i18nLoadingCatalog) {
        $batchWrap.attr('hidden', true).empty();
        $catWrap.html('<div class="q-text-muted" style="padding:10px 8px;text-align:center;font-size:12.5px;"><div class="ui active mini inline loader" style="margin-right:8px;"></div>' + esc(tr('i18n.fetching_catalog', 'Fetching available language packs from GitHub…')) + '</div>');
      } else if (state.i18nCatalog.offline) {
        $batchWrap.attr('hidden', true).empty();
        $catWrap.html(
          '<div class="ui warning message" style="margin:0;padding:8px 12px;font-size:12.5px;">' +
          '  <i data-lucide="wifi-off" class="q-icon q-icon-sm q-message-icon"></i>' +
          '  <div class="q-message-body"><strong>' + esc(tr('i18n.offline_title', 'GitHub Language Catalog Unavailable')) + '</strong> — ' + esc(tr('i18n.offline_desc', 'Internet connectivity is required to download new language packs. You can still switch freely between installed languages offline.')) + '</div>' +
          '</div>'
        );
      } else {
        var filterQ = String(state.i18nFilter || '').toLowerCase().trim();
        var catalogList = Array.isArray(state.i18nCatalog.available) ? state.i18nCatalog.available : (Array.isArray(state.i18nCatalog.languages) ? state.i18nCatalog.languages : []);
        var updatableAll = catalogList.filter(function (l) { return Boolean(l && l.installed && l.update_available); });
        updatableAll.forEach(function (l) {
          if (state.i18nUpdateChecked[l.code] === undefined) {
            state.i18nUpdateChecked[l.code] = true;
          }
        });
        var selectedUpdateCodes = updatableAll.filter(function (l) { return Boolean(state.i18nUpdateChecked[l.code]); }).map(function (l) { return l.code; });

        if (updatableAll.length > 0) {
          var batchLbl = selectedUpdateCodes.length === updatableAll.length
            ? tr('i18n.update_all_btn', { count: selectedUpdateCodes.length }, 'Update All ({count})')
            : tr('i18n.update_selected_btn', { count: selectedUpdateCodes.length }, 'Update Selected ({count})');
          $batchWrap.html(
            '<span class="q-text-secondary" style="font-size:12px;">' +
            esc(tn('i18n.updates_available_count', updatableAll.length, null, '{count} installed language has an update available.', '{count} installed languages have updates available.')) +
            '</span>' +
            '<button type="button" class="ui mini primary button' + (selectedUpdateCodes.length ? '' : ' disabled') + '" id="q-lang-update-batch-btn"' + (selectedUpdateCodes.length ? '' : ' disabled') + '>' +
            '  <i data-lucide="refresh-cw" class="q-icon q-icon-xs"></i><span>' + esc(batchLbl) + '</span>' +
            '</button>'
          ).removeAttr('hidden');
        } else {
          $batchWrap.attr('hidden', true).empty();
        }

        var langs = catalogList.filter(function (l) {
          if (!filterQ) return true;
          return (String(l.code || '') + ' ' + String(l.name || '') + ' ' + String(l.native_name || '')).toLowerCase().indexOf(filterQ) !== -1;
        });
        if (!langs.length) {
          $catWrap.html('<div class="q-text-muted" style="padding:10px;text-align:center;font-size:12.5px;">' + esc(tr('i18n.catalog_empty', 'No matching language packs found.')) + '</div>');
        } else {
          var catHtml = langs.map(function (l) {
            var cov = Math.max(0, Math.min(100, Number(l.coverage || 0)));
            var covHtml = cov < 100
              ? '<span class="q-lang-row-cov q-mono">' + cov + '%</span>'
              : '';
            var nativeLbl = l.native_name || l.name || l.code;
            var enLbl = (l.name && l.name !== nativeLbl) ? l.name : '';
            var chkHtml = '';
            var btnHtml = '';
            if (l.installed && !l.update_available) {
              btnHtml = l.active
                ? '<span class="ui mini label q-status-success">' + esc(tr('common.active', 'Active')) + '</span>'
                : '<button type="button" class="ui mini secondary button q-lang-select-btn" data-code="' + esc(l.code) + '">' + esc(l.code === selectedCode ? tr('i18n.selected_label', 'Selected') : tr('i18n.select_label', 'Select')) + '</button>';
            } else if (l.installed && l.update_available) {
              chkHtml = '<input type="checkbox" class="q-lang-upd-chk" data-code="' + esc(l.code) + '"' + (state.i18nUpdateChecked[l.code] ? ' checked' : '') + ' aria-label="' + esc(nativeLbl) + '">';
              btnHtml = '<button type="button" class="ui mini primary button q-lang-install-btn" data-code="' + esc(l.code) + '" data-name="' + esc(nativeLbl) + '" data-mode="update"><i data-lucide="refresh-cw" class="q-icon q-icon-xs"></i><span>' + esc(tr('i18n.update_pack', 'Update')) + '</span></button>';
            } else {
              btnHtml = '<button type="button" class="ui mini primary button q-lang-install-btn" data-code="' + esc(l.code) + '" data-name="' + esc(nativeLbl) + '" data-mode="download"><i data-lucide="download" class="q-icon q-icon-xs"></i><span>' + esc(tr('i18n.download_pack', 'Download')) + '</span></button>';
            }
            var tipText = (l.name || l.code) + ' · v' + (l.version || '1') + ' · ' + formatPackSize(l.bytes) + (cov < 100 ? (' · ' + cov + '%') : '');
            return (
              '<div class="q-lang-row" title="' + esc(tipText) + '">' +
              '  <div class="q-lang-row-main">' +
              '    ' + chkHtml +
              '    <span class="q-lang-row-native">' + esc(nativeLbl) + '</span>' +
              (enLbl ? ('<span class="q-lang-row-en">' + esc(enLbl) + '</span>') : '') +
              covHtml +
              '  </div>' +
              '  <div class="q-lang-row-act">' + btnHtml + '</div>' +
              '</div>'
            );
          }).join('');
          $catWrap.html('<div class="q-lang-catalog-list">' + catHtml + '</div>');
        }
      }
    }

    if (Hive.icons) Hive.icons.render(state.$root.find('#q-lang-card')[0]);
  }

  function loadInstalledLanguages() {
    if (!Hive.services || !Hive.services.i18n) return Promise.resolve();
    var token = state.mountToken;
    return Hive.services.i18n.getInstalled().then(function (res) {
      if (!state.$root || token !== state.mountToken) return;
      state.i18nInstalled = res;
      renderLanguageSection();
    }).catch(function () {});
  }

  function fetchLanguageCatalog(forceRefresh) {
    if (!Hive.services || !Hive.services.i18n) return;
    var token = state.mountToken;
    state.i18nLoadingCatalog = true;
    renderLanguageSection();
    var $btn = state.$root ? state.$root.find('#q-lang-check-btn').addClass('loading disabled') : $();
    Hive.services.i18n.getCatalog(Boolean(forceRefresh)).then(function (res) {
      if (!state.$root || token !== state.mountToken) return;
      state.i18nCatalog = res;
      if (res && Array.isArray(res.installed)) {
        state.i18nInstalled = { active: res.active, installed: res.installed };
      }
    }).catch(function (err) {
      if (!state.$root || token !== state.mountToken) return;
      state.i18nCatalog = { offline: true, error: (err && err.message) || '' };
    }).finally(function () {
      state.i18nLoadingCatalog = false;
      if (state.$root && token === state.mountToken) {
        $btn.removeClass('loading disabled');
        renderLanguageSection();
      }
    });
  }

  function renderAll() {
    if (!state.$root || !state.data) return;
    var d = state.data;
    var esc = Hive.format.escapeHtml;
    var fmt = Hive.format;

    state.$root.find('[data-set-count="daemons"]').text((d.daemons || []).length);

    // Tab 1: General Identity & Chrony NTP
    var $genForm = state.$root.find('#q-set-general-form');
    var genEditing = $genForm.length && $genForm[0].contains(document.activeElement);
    if (!genEditing) {
      $('#q-set-host').val(d.hostname || 'netbee');
      var tzs = (d.general && d.general.availableTimezones && d.general.availableTimezones.length)
        ? d.general.availableTimezones
        : ['UTC', 'America/New_York', 'Europe/London', 'Europe/Berlin', 'Asia/Tokyo'];
      var curTz = (d.general && d.general.timezone) || 'UTC';
      if (tzs.indexOf(curTz) === -1) tzs = [curTz].concat(tzs);
      var tzItems = tzs.map(function (z) {
        return '<div class="item" data-value="' + esc(z) + '">' + esc(z) + '</div>';
      }).join('');
      var $tzDd = $('#q-set-tz-dd');
      $tzDd.find('.menu').html(tzItems);
      $tzDd.dropdown('refresh').dropdown('set selected', curTz);
      $('#q-set-ntp-list').val(((d.general && d.general.ntpServers) || ['0.pool.ntp.org']).join(', '));
      $('#q-set-ntp-lan-chk').checkbox(d.general && d.general.ntpServeLan ? 'set checked' : 'set unchecked');
    }
    var clockStr = (d.general && d.general.routerTime) || (new Date().toLocaleString());
    state.$root.find('#q-set-clock-now').text(clockStr);
    var stLan = Hive.store ? Hive.store.getState().lanConfig : null;
    var lanSubnetLbl = stLan && stLan.ip ? (stLan.ip.split('.').slice(0, 3).join('.') + '.0/24') : '192.168.10.0/24';
    if (stLan && stLan.netmask && stLan.netmask !== '255.255.255.0') {
      lanSubnetLbl = stLan.ip + ' / ' + stLan.netmask;
    }
    state.$root.find('#q-set-ntp-lan-subnet').text(lanSubnetLbl);

    var trackingOut = (d.general && d.general.ntpTracking) || tr('settings.chrony_unavailable', 'Chrony tracking telemetry unavailable in current environment.');
    var sourcesOut = (d.general && d.general.ntpSources) ? ('\n\n' + d.general.ntpSources) : '';
    state.$root.find('#q-set-ntp-status').text(trackingOut + sourcesOut);

    // Tab 2: Daemons Table + Custom Boot Script Editor
    var rows = (d.daemons || [])
      .map(function (svc) {
        var running = Boolean(svc.running);
        var kind = svc.kind || 'daemon';
        var autostart = svc.autostart !== false;
        var canToggleBoot = Boolean(svc.canToggleAutostart);
        var acts = Array.isArray(svc.actions) && svc.actions.length ? svc.actions : ['restart'];
        var btns = acts
          .map(function (act) {
            var isOneshot = kind === 'oneshot';
            var cls = 'secondary';
            var isDisabled = false;
            var tip = '';
            if (act === 'start') {
              if (isOneshot) {
                cls = 'secondary';
              } else if (running) {
                cls = 'basic';
                isDisabled = true;
                tip = tr('settings.svc_tip_already_running', 'Service is already running');
              } else {
                cls = 'primary';
              }
            } else if (act === 'stop') {
              cls = 'basic negative';
              if (!running && !isOneshot) {
                isDisabled = true;
                tip = tr('settings.svc_tip_already_stopped', 'Service is already stopped');
              }
            } else if (act === 'reload') {
              cls = 'secondary';
              if (!running && !isOneshot) {
                isDisabled = true;
                tip = tr('settings.svc_tip_start_before_reload', 'Start service before reloading');
              }
            } else if (act === 'restart') {
              cls = 'secondary';
            }
            var disAttr = isDisabled ? ' disabled aria-disabled="true"' : '';
            var tipAttr = tip ? ' title="' + esc(tip) + '"' : '';
            return '<button type="button" class="ui mini ' + cls + ' button q-svc-op-btn" data-name="' + esc(svc.name) + '" data-action="' + esc(act) + '"' + disAttr + tipAttr + '>' + esc(svcActionLabel(act)) + '</button>';
          })
          .join('');

        var bootCell = '';
        if (canToggleBoot) {
          bootCell =
            '<div class="ui fitted toggle checkbox q-svc-boot-toggle" data-name="' + esc(svc.name) + '">' +
            '  <input type="checkbox"' + (autostart ? ' checked' : '') + ' aria-label="' + esc(tr('settings.svc_boot_toggle_aria', { name: svc.name }, 'Toggle boot autostart for {name}')) + '"><label></label>' +
            '</div>';
        } else if (svc.initScript) {
          bootCell = '<span class="ui mini label q-badge-square q-mono" title="' + esc(tr('settings.svc_core_tip', 'Protected core system service')) + '">' + esc(tr('settings.svc_core_system', 'Core System')) + '</span>';
        } else {
          bootCell = '<span class="q-text-muted q-mono" style="font-size:11.5px;">' + esc(tr('settings.svc_on_demand', 'On-Demand')) + '</span>';
        }

        var statusLabel = running ? tr('settings.svc_status_running', 'running') : tr('settings.svc_status_stopped', 'stopped');
        var statusCls = running ? 'q-status-success' : 'q-status-danger';
        var dotCls = running ? 'is-success' : 'is-danger';
        var pidCellHtml = '';

        if (kind === 'kernel') {
          statusLabel = running ? tr('settings.svc_status_active', 'active') : tr('settings.svc_status_standby', 'standby');
          statusCls = running ? 'q-status-success' : '';
          dotCls = running ? 'is-success' : '';
          pidCellHtml = '<span class="ui mini label q-badge-square q-mono" title="' + esc(tr('settings.svc_kernel_tip', 'In-kernel subsystem')) + '">' + esc(tr('settings.svc_kernel', 'Kernel')) + '</span>';
        } else if (kind === 'oneshot') {
          statusLabel = running ? tr('settings.svc_status_enabled', 'enabled') : tr('settings.svc_status_disabled', 'disabled');
          statusCls = running ? 'q-status-info' : '';
          dotCls = running ? 'is-info' : '';
          pidCellHtml = '<span class="ui mini label q-badge-square q-mono" title="' + esc(tr('settings.svc_boot_hook_tip', 'Boot startup script')) + '">' + esc(tr('settings.svc_boot_hook', 'Boot Hook')) + '</span>';
        } else {
          var pidText = svc.pid && svc.pid !== '—' ? String(svc.pid) : (running ? tr('common.active', 'Active') : '—');
          pidCellHtml = '<span class="q-mono">' + esc(pidText) + '</span>';
        }

        return (
          '<tr>' +
          '  <td><strong class="q-mono">' + esc(svc.name) + '</strong><span class="q-rule-desc">' + esc(svc.description) + '</span></td>' +
          '  <td><span class="ui label ' + statusCls + '"><span class="q-status-dot ' + dotCls + '"></span>' + esc(statusLabel) + '</span></td>' +
          '  <td>' + bootCell + '</td>' +
          '  <td class="q-mono q-text-secondary">' + pidCellHtml + '</td>' +
          '  <td><div class="q-row-actions" style="flex-wrap:wrap;">' + btns + '</div></td>' +
          '</tr>'
        );
      })
      .join('');
    state.$root.find('#q-set-daemons-tbody').html(rows || '<tr><td colspan="5" style="text-align:center;padding:24px;color:var(--q-text-muted);">' + esc(tr('settings.daemons_empty', 'No service telemetry reported.')) + '</td></tr>');
    state.$root.find('#q-set-daemons-tbody .ui.checkbox').checkbox();

    var $rcEditor = state.$root.find('#q-rclocal-editor');
    if ($rcEditor.length && document.activeElement !== $rcEditor[0]) {
      $rcEditor.val(d.rcLocal || '#!/bin/sh\n# Custom startup commands executed at the end of system boot\nexit 0\n');
    }

    // Tab 3: Connectivity Watchdog (Watchcat)
    var wd = d.watchdog || {};
    var wdc = wd.config || { enabled: false, targets: ['1.1.1.1', '8.8.8.8'], intervalSec: 30, failThreshold: 6, action: 'wan_reconnect', rebootAfterChecks: 20 };
    var wds = wd.status || { online: true, consecutiveFailures: 0, recoveriesCount: 0 };

    state.$root.find('#q-wd-kpi-state').html(
      wdc.enabled
        ? '<span class="q-text-success">' + esc(tr('settings.wd_state_monitoring', 'Monitoring')) + '</span>'
        : '<span class="q-text-muted">' + esc(tr('common.disabled', 'Disabled')) + '</span>'
    );
    state.$root.find('#q-wd-kpi-intv').text(
      tr('settings.wd_kpi_intv', { sec: wdc.intervalSec || 30, fail: wdc.failThreshold || 6 }, 'Every {sec}s · Fail @ {fail}')
    );
    var hasProbed = Boolean(wds.lastTarget || wds.consecutiveFailures > 0 || wds.lastCheckAt);
    state.$root.find('#q-wd-kpi-health').html(
      !hasProbed && !wdc.enabled
        ? '<span class="q-text-muted">' + esc(tr('common.idle', 'Idle')) + '</span>'
        : (wds.online !== false
          ? '<span class="q-text-success">' + esc(tr('common.online', 'Online')) + '</span>'
          : '<span class="q-text-danger">' + esc(tr('settings.wd_unreachable', 'Unreachable')) + '</span>')
    );
    state.$root.find('#q-wd-kpi-probe').text(
      wds.lastTarget
        ? (wds.lastTarget + (wds.lastRttMs ? ' (' + Number(wds.lastRttMs).toFixed(1) + ' ms)' : ''))
        : (wds.consecutiveFailures > 0
          ? tn('settings.wd_failed_checks', wds.consecutiveFailures, null, '{count} failed check', '{count} failed checks')
          : tr('settings.wd_awaiting_probe', 'Awaiting probe'))
    );
    state.$root.find('#q-wd-kpi-rec').text(fmt.number(wds.recoveriesCount || 0));
    state.$root.find('#q-wd-kpi-lastact').text(wds.lastAction || tr('settings.wd_no_recovery', 'No recovery triggered'));

    var $wdForm = state.$root.find('#q-wd-form');
    var wdEditing = $wdForm.length && $wdForm[0].contains(document.activeElement);
    if (!wdEditing) {
      $('#q-wd-enabled-chk').checkbox(wdc.enabled ? 'set checked' : 'set unchecked');
      $('#q-wd-targets').val((Array.isArray(wdc.targets) && wdc.targets.length ? wdc.targets : ['1.1.1.1', '8.8.8.8']).join(', '));
      $('#q-wd-interval').val(wdc.intervalSec || 30);
      $('#q-wd-fail').val(wdc.failThreshold || 6);
      $('#q-wd-action-dd').dropdown('set selected', wdc.action || 'wan_reconnect');
      $('#q-wd-reboot-after').val(wdc.rebootAfterChecks || 20);
      syncWatchdogRebootField(wdc.action || 'wan_reconnect');
    }

    renderLanguageSection();

    // Tab 5: Dynamic DNS (DDNS)
    renderDdnsSection();

    if (Hive.icons) Hive.icons.render();
  }

  function saveRcLocalScript(runNow) {
    var content = $('#q-rclocal-editor').val() || '';
    var $btn = $(runNow ? '#q-rclocal-run-btn' : '#q-rclocal-save-btn');
    if ($btn.hasClass('loading')) return;
    $btn.addClass('loading disabled');
    Hive.services.settings
      .saveRcLocal(content, runNow)
      .then(function (res) {
        if (state.$root) {
          if (runNow) {
            state.$root.find('#q-rclocal-out').text((res && res.output) ? res.output : tr('settings.rclocal_no_stdout', 'Script executed with exit code 0 (no stdout).')).removeAttr('hidden');
          }
        }
        Hive.ui.notify({
          title: runNow ? tr('settings.rclocal_exec_title', 'Startup Script Executed') : tr('settings.rclocal_saved_title', 'Startup Script Saved'),
          message: runNow
            ? tr('settings.rclocal_exec_msg', 'Shell syntax verified and executed cleanly.')
            : tr('settings.rclocal_saved_msg', 'Shell syntax verified and persisted for system boot.'),
          type: 'success'
        });
        loadAndRender();
      })
      .catch(function (err) {
        Hive.ui.notify({
          title: tr('settings.rclocal_err_title', 'rc.local Error'),
          message: err.message || tr('settings.rclocal_err_msg', 'Syntax check or execution failed.'),
          type: 'error',
          displayTime: 5000
        });
      })
      .finally(function () {
        if (state.$root) $btn.removeClass('loading disabled');
      });
  }

  function loadAndRender() {
    var token = state.mountToken;
    var ddnsReq = Hive.services.ddns ? Hive.services.ddns.getConfig().catch(function () { return null; }) : Promise.resolve(null);
    Promise.all([Hive.services.settings.getOverview(), ddnsReq]).then(function (arr) {
      if (!state.$root || token !== state.mountToken) return;
      state.data = arr[0];
      if (arr[1]) state.ddns = arr[1];
      renderAll();
    });
  }

  function mount($container) {
    state.mountToken += 1;
    var token = state.mountToken;
    state.$root = $container;
    cleanupDetachedModals();

    var ddnsInitReq = Hive.services.ddns ? Hive.services.ddns.getConfig().catch(function () { return null; }) : Promise.resolve(null);
    Promise.all([Hive.services.settings.getOverview(), ddnsInitReq]).then(function (arr) {
      if (!state.$root || token !== state.mountToken) return;
      state.data = arr[0];
      state.ddns = arr[1] || null;

      var esc = Hive.format.escapeHtml;
      var html =
        '<div class="q-page-header">' +
        '  <div>' +
        '    <h1 class="q-page-title">' + esc(tr('settings.page_title', 'General & Services')) + '</h1>' +
        '    <p class="q-page-subtitle">' + esc(tr('settings.page_subtitle', 'Manage router identity, language, NTP time, system services, watchdog, and DDNS.')) + '</p>' +
        '  </div>' +
        '</div>' +

        '<div id="q-set-tabs-ctx">' +
        '  <div class="q-zone-tabs-bar">' +
        '    <div class="ui secondary pointing menu" data-tab-context="#q-set-tabs-ctx">' +
        '      <a class="item active" data-tab="general">' + esc(tr('settings.tab_general', 'Time & Identity')) + '</a>' +
        '      <a class="item" data-tab="daemons">' + esc(tr('settings.tab_daemons', 'System Daemons')) + ' <span class="ui label q-mono" data-set-count="daemons">0</span></a>' +
        '      <a class="item" data-tab="watchdog">' + esc(tr('settings.tab_watchdog', 'Connectivity Watchdog')) + '</a>' +
        '      <a class="item" data-tab="ddns">' + esc(tr('settings.tab_ddns', 'Dynamic DNS (DDNS)')) + '</a>' +
        '    </div>' +
        '  </div>' +

        // Tab 1: General Identity, Language & Time
        '  <div class="ui tab active q-tab-plain" data-tab="general">' +
        '    <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '      <div class="q-card-header"><div><h2 class="q-card-title"><i data-lucide="sliders-horizontal" class="q-icon q-text-accent"></i><span>' + esc(tr('settings.identity_card_title', 'Hostname, Timezone & Chrony NTP')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('settings.identity_card_sub', 'Configure router identity, local time zone, and authoritative NTP time servers.')) + '</p></div><span class="ui small label q-mono" title="' + esc(tr('settings.current_clock_tip', 'Current router system clock')) + '"><i data-lucide="clock" class="q-icon q-icon-xs" style="margin-right:4px;"></i><span id="q-set-clock-now">—</span></span></div>' +
        '      <form class="ui form" id="q-set-general-form" novalidate>' +
        '        <div class="two fields">' +
        '          <div class="field required" id="q-set-host-field"><label for="q-set-host">' + esc(tr('settings.hostname_label', 'Router Hostname')) + '</label><input id="q-set-host" type="text" class="q-mono" placeholder="netbee"><span class="q-field-error" id="q-set-host-err" hidden>' + esc(tr('settings.hostname_err', 'Enter a valid single-label RFC hostname (letters, digits, hyphens).')) + '</span></div>' +
        '          <div class="field"><div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:4px;"><label style="margin:0;">' + esc(tr('settings.timezone_label', 'Installed Timezone')) + '</label><button type="button" class="ui mini button q-btn-ghost" id="q-set-browser-tz-btn" style="padding:2px 6px;font-size:11px;">' + esc(tr('settings.match_browser_tz', 'Match Browser TZ')) + '</button></div><div class="ui fluid search selection dropdown" id="q-set-tz-dd"><input type="hidden" id="q-set-tz" value="UTC"><i class="dropdown icon"></i><div class="text">UTC</div><div class="menu"></div></div></div>' +
        '        </div>' +
        '        <div class="field required" id="q-set-ntp-field">' +
        '          <label for="q-set-ntp-list">' + esc(tr('settings.ntp_servers_label', 'Upstream NTP Servers (Comma-Separated)')) + '</label>' +
        '          <input id="q-set-ntp-list" type="text" class="q-mono" placeholder="0.pool.ntp.org, 1.pool.ntp.org, time.cloudflare.com">' +
        '          <span class="q-field-error" id="q-set-ntp-err" hidden>' + esc(tr('settings.ntp_servers_err', 'Enter one or more valid NTP hostnames or IP addresses.')) + '</span>' +
        '        </div>' +
        '        <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:16px;">' +
        '          <div class="ui toggle checkbox" id="q-set-ntp-lan-chk"><input type="checkbox" id="q-set-ntp-lan"><label for="q-set-ntp-lan">' + esc(tr('settings.serve_ntp_lan', 'Serve NTP time to LAN clients on')) + ' <span class="q-mono" id="q-set-ntp-lan-subnet">192.168.10.0/24</span> (UDP/123)</label></div>' +
        '          <button type="submit" class="ui primary small button">' + esc(tr('settings.save_identity_ntp', 'Save Identity & NTP')) + '</button>' +
        '        </div>' +
        '      </form>' +
        '    </div>' +

        // Interface Language Card (Compact, Self-Explanatory, Mobile-Ready)
        '    <div class="q-card q-lang-card" id="q-lang-card" style="margin-bottom:var(--q-space-4);">' +
        '      <div class="q-lang-head">' +
        '        <h2 class="q-card-title q-lang-title"><i data-lucide="globe" class="q-icon q-text-accent"></i><span>' + esc(tr('i18n.card_title', 'Interface Language')) + '</span></h2>' +
        '        <button type="button" class="ui mini secondary button q-lang-browse-btn" id="q-lang-check-btn"><i data-lucide="download-cloud" class="q-icon q-icon-xs"></i><span>' + esc(tr('i18n.check_catalog', 'Check for Languages / Updates')) + '</span></button>' +
        '      </div>' +
        '      <div class="ui warning message" id="q-lang-missing-banner" hidden style="margin-top:8px;margin-bottom:0;font-size:12.5px;"></div>' +
        '      <div class="q-lang-installed-row">' +
        '        <div id="q-lang-installed-list" class="q-lang-strip"></div>' +
        '        <button type="button" class="ui mini primary button disabled" id="q-lang-apply-btn" disabled><i data-lucide="check" class="q-icon q-icon-xs"></i><span>' + esc(tr('common.apply', 'Apply')) + '</span></button>' +
        '      </div>' +
        '      <div id="q-lang-catalog-section" class="q-collapse" aria-hidden="true" inert>' +
        '        <div class="q-collapse-inner"><div class="q-lang-catalog-section">' +
        '        <div class="q-lang-catalog-bar">' +
        '          <div class="ui mini icon input q-lang-search-wrap"><input type="search" id="q-lang-search" placeholder="' + esc(tr('i18n.filter_placeholder', 'Filter languages…')) + '" data-q-no-dirty><i class="search icon"></i></div>' +
        '          <button type="button" class="ui mini icon button q-btn-ghost" id="q-lang-catalog-refresh" title="' + esc(tr('common.refresh_status', 'Refresh Status')) + '" aria-label="' + esc(tr('common.refresh_status', 'Refresh Status')) + '"><i data-lucide="refresh-cw" class="q-icon q-icon-xs"></i></button>' +
        '          <button type="button" class="ui mini icon button q-btn-ghost" id="q-lang-catalog-close" title="' + esc(tr('common.close', 'Close')) + '" aria-label="' + esc(tr('common.close', 'Close')) + '"><i data-lucide="x" class="q-icon q-icon-xs"></i></button>' +
        '        </div>' +
        '        <div id="q-lang-batch-update-bar" class="q-lang-batch-bar" hidden></div>' +
        '        <div id="q-lang-catalog-wrap"></div>' +
        '        </div></div>' +
        '      </div>' +
        '    </div>' +

        '    <div class="q-card">' +
        '      <div class="q-card-header"><div><h2 class="q-card-title"><i data-lucide="clock" class="q-icon q-text-accent"></i><span>' + esc(tr('settings.chrony_card_title', 'Live Chrony Synchronization Status')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('settings.chrony_card_sub', 'Real-time clock stratum, reference offset, and upstream NTP peer reachability.')) + '</p></div></div>' +
        '      <pre class="q-code-block" id="q-set-ntp-status" style="max-height:240px;"></pre>' +
        '    </div>' +
        '  </div>' +

        // Tab 2: System Daemons & Custom Boot Script
        '  <div class="ui tab q-tab-plain" data-tab="daemons">' +
        '    <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '      <div class="q-card-header"><div><h2 class="q-card-title"><i data-lucide="cpu" class="q-icon q-text-accent"></i><span>' + esc(tr('settings.daemons_title', 'Managed System Services')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('settings.daemons_sub', 'Monitor active userland daemons, in-kernel subsystems, boot autostart policies, and service lifecycle controls.')) + '</p></div><button type="button" class="ui mini secondary button" id="q-set-svc-refresh"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>' + esc(tr('common.refresh_status', 'Refresh Status')) + '</span></button></div>' +
        '      <div class="q-table-wrap"><table class="ui selectable striped table"><thead><tr><th>' + esc(tr('settings.col_service_role', 'Service & Role')) + '</th><th style="width:116px;">' + esc(tr('common.status', 'Status')) + '</th><th style="width:124px;">' + esc(tr('settings.col_boot_autostart', 'Boot Autostart')) + '</th><th style="width:98px;">' + esc(tr('settings.col_pid_scope', 'PID / Scope')) + '</th><th style="width:250px;">' + esc(tr('common.actions', 'Actions')) + '</th></tr></thead><tbody id="q-set-daemons-tbody"></tbody></table></div>' +
        '    </div>' +

        '    <div class="q-card">' +
        '      <div class="q-card-header">' +
        '        <div><h2 class="q-card-title"><i data-lucide="file-terminal" class="q-icon q-text-accent"></i><span>' + esc(tr('settings.rclocal_title', 'Custom Startup Script')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('settings.rclocal_sub', 'Executed automatically at the end of system startup. Validated for POSIX shell syntax prior to saving and included in configuration backups.')) + '</p></div>' +
        '      </div>' +
        '      <div class="ui form">' +
        '        <div class="field"><textarea id="q-rclocal-editor" rows="7" class="q-mono" spellcheck="false"></textarea></div>' +
        '        <div style="display:flex;justify-content:flex-end;gap:8px;flex-wrap:wrap;">' +
        '          <button type="button" class="ui secondary small button" id="q-rclocal-run-btn"><i data-lucide="play" class="q-icon q-icon-sm"></i><span>' + esc(tr('settings.save_run_now', 'Save & Run Now')) + '</span></button>' +
        '          <button type="button" class="ui primary small button" id="q-rclocal-save-btn"><i data-lucide="check" class="q-icon q-icon-sm"></i><span>' + esc(tr('settings.save_apply_script', 'Save & Apply Script')) + '</span></button>' +
        '        </div>' +
        '      </div>' +
        '      <pre class="q-code-block" id="q-rclocal-out" style="margin-top:var(--q-space-3);" hidden></pre>' +
        '    </div>' +
        '  </div>' +

        // Tab 3: Connectivity Watchdog (Watchcat)
        '  <div class="ui tab q-tab-plain" data-tab="watchdog">' +
        '    <div class="q-kpi-grid q-kpi-grid-3">' +
        '      <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('settings.wd_kpi_engine', 'Watchdog Engine')) + '</span><span class="q-kpi-icon"><i data-lucide="shield-check" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-wd-kpi-state">—</div><div class="q-kpi-sub"><span class="q-mono" id="q-wd-kpi-intv"></span></div></div>' +
        '      <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('settings.wd_kpi_reach', 'WAN Reachability')) + '</span><span class="q-kpi-icon"><i data-lucide="activity" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-wd-kpi-health">—</div><div class="q-kpi-sub"><span class="q-mono" id="q-wd-kpi-probe"></span></div></div>' +
        '      <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('settings.wd_kpi_recoveries', 'Auto-Recoveries')) + '</span><span class="q-kpi-icon"><i data-lucide="rotate-cw" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-wd-kpi-rec">0</div><div class="q-kpi-sub"><span class="q-mono" id="q-wd-kpi-lastact"></span></div></div>' +
        '    </div>' +
        '    <div class="q-card">' +
        '      <div class="q-card-header">' +
        '        <div><h2 class="q-card-title"><i data-lucide="heart-pulse" class="q-icon q-text-accent"></i><span>' + esc(tr('settings.wd_title', 'WAN Connectivity Watchdog')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('settings.wd_sub', 'Continuously monitors upstream reachability and automatically triggers DHCP renewal or PPPoE reconnection upon link loss. Reboot escalation enforces a 10-minute minimum uptime guard.')) + '</p></div>' +
        '        <button type="button" class="ui secondary small button" id="q-wd-probe-btn"><i data-lucide="radar" class="q-icon q-icon-sm"></i><span>' + esc(tr('settings.wd_probe_now', 'Probe Now')) + '</span></button>' +
        '      </div>' +
        '      <form class="ui form" id="q-wd-form" novalidate>' +
        '        <div class="two fields">' +
        '          <div class="field required" id="q-wd-targets-field">' +
        '            <label for="q-wd-targets">' + esc(tr('settings.wd_targets_label', 'Probe Targets (1–8 Comma-Separated Hosts or IPs)')) + '</label>' +
        '            <input id="q-wd-targets" type="text" class="q-mono" value="1.1.1.1, 8.8.8.8" placeholder="1.1.1.1, 8.8.8.8">' +
        '            <span class="q-field-error" id="q-wd-targets-err" hidden>' + esc(tr('settings.wd_targets_err', 'Enter 1–8 valid IP addresses or hostnames.')) + '</span>' +
        '          </div>' +
        '          <div class="field">' +
        '            <label>' + esc(tr('settings.wd_action_label', 'Recovery Escalation Policy')) + '</label>' +
        '            <div class="ui fluid selection dropdown" id="q-wd-action-dd" data-q-manual-init>' +
        '              <input type="hidden" id="q-wd-action" value="wan_reconnect"><i class="dropdown icon"></i><div class="text">' + esc(tr('settings.wd_action_wan_short', 'Reconnect WAN Uplink Only')) + '</div>' +
        '              <div class="menu">' +
        '                <div class="item" data-value="wan_reconnect">' + esc(tr('settings.wd_action_wan_reconnect', 'Reconnect WAN Uplink Only (DHCP renew / PPPoE redial)')) + '</div>' +
        '                <div class="item" data-value="wan_and_reboot">' + esc(tr('settings.wd_action_wan_and_reboot', 'Reconnect WAN first, then Reboot Router if still offline')) + '</div>' +
        '              </div>' +
        '            </div>' +
        '          </div>' +
        '        </div>' +
        '        <div class="three fields">' +
        '          <div class="field"><label for="q-wd-interval">' + esc(tr('settings.wd_interval_label', 'Probe Interval (10 – 600 sec)')) + '</label><input id="q-wd-interval" type="number" class="q-mono" min="10" max="600" value="30"></div>' +
        '          <div class="field"><label for="q-wd-fail">' + esc(tr('settings.wd_fail_label', 'WAN Reconnect After Failures (1 – 60)')) + '</label><input id="q-wd-fail" type="number" class="q-mono" min="1" max="60" value="6"></div>' +
        '          <div class="field"><label for="q-wd-reboot-after">' + esc(tr('settings.wd_reboot_after_label', 'Reboot After Failures (> Reconnect Threshold)')) + '</label><input id="q-wd-reboot-after" type="number" class="q-mono" min="2" max="240" value="20"></div>' +
        '        </div>' +
        '        <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:16px;">' +
        '          <div class="ui toggle checkbox" id="q-wd-enabled-chk"><input type="checkbox" id="q-wd-enabled"><label for="q-wd-enabled">' + esc(tr('settings.wd_enabled_label', 'Enable background connectivity watchdog')) + '</label></div>' +
        '          <button type="submit" class="ui primary small button" id="q-wd-save-btn">' + esc(tr('settings.wd_save', 'Save & Apply Watchdog')) + '</button>' +
        '        </div>' +
        '      </form>' +
        '    </div>' +
        '  </div>' +

        // Tab 5: Dynamic DNS (DDNS)
        '  <div class="ui tab q-tab-plain" data-tab="ddns">' +
        '    <div class="q-kpi-grid q-kpi-grid-3">' +
        '      <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('settings.ddns_kpi_client', 'DDNS Client')) + '</span><span class="q-kpi-icon"><i data-lucide="globe" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-ddns-kpi-state">—</div><div class="q-kpi-sub"><span class="q-mono" id="q-ddns-kpi-prov"></span></div></div>' +
        '      <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('settings.ddns_kpi_ip', 'Published WAN IP')) + '</span><span class="q-kpi-icon"><i data-lucide="network" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value q-mono" id="q-ddns-kpi-ip">—</div><div class="q-kpi-sub"><span class="q-mono" id="q-ddns-kpi-host"></span></div></div>' +
        '      <div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('settings.ddns_kpi_result', 'Last Sync Result')) + '</span><span class="q-kpi-icon"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i></span></div><div class="q-kpi-value" id="q-ddns-kpi-result">—</div><div class="q-kpi-sub"><span class="q-mono" id="q-ddns-kpi-msg"></span></div></div>' +
        '    </div>' +
        '    <div class="q-card">' +
        '      <div class="q-card-header">' +
        '        <div><h2 class="q-card-title"><i data-lucide="globe" class="q-icon q-text-accent"></i><span>' + esc(tr('settings.ddns_title', 'Dynamic DNS (DDNS) Updater')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('settings.ddns_sub', 'Automatically keep a public hostname pointed at your dynamic ISP WAN IP for reliable remote WireGuard VPN access.')) + '</p></div>' +
        '        <button type="button" class="ui secondary small button" id="q-ddns-update-btn"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>' + esc(tr('settings.ddns_update_now', 'Update Now')) + '</span></button>' +
        '      </div>' +
        '      <form class="ui form" id="q-ddns-form" novalidate>' +
        '        <div class="two fields">' +
        '          <div class="field">' +
        '            <label>' + esc(tr('settings.ddns_provider_label', 'DDNS Provider')) + '</label>' +
        '            <div class="ui fluid selection dropdown" id="q-ddns-provider-dd" data-q-manual-init>' +
        '              <input type="hidden" id="q-ddns-provider" value="duckdns"><i class="dropdown icon"></i><div class="text">DuckDNS</div>' +
        '              <div class="menu">' +
        '                <div class="item" data-value="duckdns">' + esc(tr('settings.ddns_prov_duckdns', 'DuckDNS (Free & Simple)')) + '</div>' +
        '                <div class="item" data-value="cloudflare">' + esc(tr('settings.ddns_prov_cloudflare', 'Cloudflare DNS API')) + '</div>' +
        '                <div class="item" data-value="noip">' + esc(tr('settings.ddns_prov_noip', 'No-IP Dynamic DNS')) + '</div>' +
        '                <div class="item" data-value="custom">' + esc(tr('settings.ddns_prov_custom', 'Custom HTTPS Webhook URL')) + '</div>' +
        '              </div>' +
        '            </div>' +
        '          </div>' +
        '          <div class="field">' +
        '            <label for="q-ddns-interval">' + esc(tr('settings.ddns_interval_label', 'Check Interval (5 – 1440 min)')) + '</label>' +
        '            <input id="q-ddns-interval" type="number" class="q-mono" min="5" max="1440" value="15">' +
        '          </div>' +
        '        </div>' +
        '        <div class="two fields">' +
        '          <div class="field" id="q-ddns-host-wrap">' +
        '            <label for="q-ddns-hostname">' + esc(tr('settings.ddns_hostname_label', 'DDNS Hostname / FQDN')) + '</label>' +
        '            <input id="q-ddns-hostname" type="text" class="q-mono" placeholder="myhome.duckdns.org">' +
        '          </div>' +
        '          <div class="field" id="q-ddns-token-wrap">' +
        '            <label for="q-ddns-token" id="q-ddns-token-label">' + esc(tr('settings.ddns_token_label', 'API Token / Password')) + '</label>' +
        '            <input id="q-ddns-token" type="password" class="q-mono" autocomplete="new-password" placeholder="' + esc(tr('settings.ddns_token_placeholder', 'Enter provider API token or password')) + '">' +
        '          </div>' +
        '        </div>' +
        '        <div class="field q-collapse" id="q-ddns-zone-wrap" aria-hidden="true" inert><div class="q-collapse-inner">' +
        '          <label for="q-ddns-zone-id">' + esc(tr('settings.ddns_zone_id_label', 'Cloudflare Zone ID')) + '</label>' +
        '          <input id="q-ddns-zone-id" type="text" class="q-mono" placeholder="' + esc(tr('settings.ddns_zone_id_placeholder', '32-character Cloudflare Zone ID')) + '">' +
        '        </div></div>' +
        '        <div class="field q-collapse" id="q-ddns-user-wrap" aria-hidden="true" inert><div class="q-collapse-inner">' +
        '          <label for="q-ddns-username">' + esc(tr('settings.ddns_username_label', 'No-IP Username / Email')) + '</label>' +
        '          <input id="q-ddns-username" type="text" class="q-mono" placeholder="user@example.com">' +
        '        </div></div>' +
        '        <div class="field q-collapse" id="q-ddns-custom-wrap" aria-hidden="true" inert><div class="q-collapse-inner">' +
        '          <label for="q-ddns-custom-url">' + esc(tr('settings.ddns_custom_url_label', 'Custom HTTPS Update URL (use {ip} placeholder)')) + '</label>' +
        '          <input id="q-ddns-custom-url" type="url" class="q-mono" placeholder="https://example.com/nic/update?myip={ip}&amp;token=SECRET">' +
        '        </div></div>' +
        '        <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:16px;">' +
        '          <div class="ui toggle checkbox" id="q-ddns-enabled-chk"><input type="checkbox" id="q-ddns-enabled"><label for="q-ddns-enabled">' + esc(tr('settings.ddns_enabled_label', 'Enable background Dynamic DNS updates')) + '</label></div>' +
        '          <button type="submit" class="ui primary small button" id="q-ddns-save-btn">' + esc(tr('settings.ddns_save', 'Save & Apply DDNS')) + '</button>' +
        '        </div>' +
        '      </form>' +
        '    </div>' +
        '  </div>' +
        '</div>' +
        renderModalsHtml();

      $container.html(html);
      if (Hive.icons) Hive.icons.render($container[0]);
      if (Hive.ui) Hive.ui.init($container);
      $('#q-wd-action-dd').dropdown({ onChange: syncWatchdogRebootField });
      $('#q-ddns-provider-dd').dropdown({ onChange: function (val) { syncDdnsProviderFields(val, false); } });
      renderAll();
      loadInstalledLanguages();
    }).catch(function (err) {
      if (!state.$root || token !== state.mountToken) return;
      Hive.ui.renderErrorState($container, {
        title: tr('settings.load_err_title', 'Failed to Load General & Services'),
        message: (err && err.message) || tr('settings.load_err_msg', 'Could not load system settings and daemon status.'),
        onRetry: function () { mount($container); }
      });
    });

    // Language & Region Manager events
    $container.on('click.qSettings', '#q-lang-check-btn', function () {
      if (state.i18nCatalog && !state.i18nLoadingCatalog) {
        state.i18nCatalog = null;
        state.i18nFilter = '';
        if (state.$root) state.$root.find('#q-lang-search').val('');
        renderLanguageSection();
        return;
      }
      fetchLanguageCatalog(false);
    });
    $container.on('click.qSettings', '#q-lang-catalog-refresh', function () {
      fetchLanguageCatalog(true);
    });
    $container.on('click.qSettings', '#q-lang-catalog-close', function () {
      state.i18nCatalog = null;
      state.i18nFilter = '';
      if (state.$root) state.$root.find('#q-lang-search').val('');
      renderLanguageSection();
    });
    $container.on('input.qSettings', '#q-lang-search', function () {
      state.i18nFilter = $(this).val() || '';
      renderLanguageSection();
    });
    function applySelectedLanguage(code, $triggerBtn) {
      if (!code) return;
      if ($triggerBtn) $triggerBtn.addClass('loading disabled');
      Hive.services.i18n.setActive(code).then(function () {
        Hive.ui.notify({
          title: tr('i18n.switching_title', 'Applying Language'),
          message: tr('i18n.reloading_msg', 'Applying selected language and reloading Hive…'),
          type: 'success',
          displayTime: 2200
        });
        window.setTimeout(function () {
          Hive.i18n.reloadWithLanguage();
        }, 300);
      }).catch(function (err) {
        if ($triggerBtn) $triggerBtn.removeClass('loading disabled');
        Hive.ui.notify({
          title: tr('i18n.switch_failed_title', 'Language Switch Failed'),
          message: (err && err.message) || tr('i18n.switch_failed_msg', 'Could not switch interface language.'),
          type: 'error'
        });
      });
    }

    function markCatalogCodeInstalled(code) {
      if (!state.i18nCatalog) return;
      var list = Array.isArray(state.i18nCatalog.available) ? state.i18nCatalog.available : (Array.isArray(state.i18nCatalog.languages) ? state.i18nCatalog.languages : []);
      for (var i = 0; i < list.length; i++) {
        if (list[i] && list[i].code === code) {
          list[i].installed = true;
          list[i].update_available = false;
        }
      }
      delete state.i18nUpdateChecked[code];
    }

    $container.on('click.qSettings', '.q-lang-select-btn', function () {
      var code = $(this).attr('data-code');
      if (!code) return;
      state.i18nSelectedCode = code;
      renderLanguageSection();
    });

    $container.on('click.qSettings', '#q-lang-apply-btn', function () {
      var $btn = $(this);
      var code = state.i18nSelectedCode;
      var activeCode = (state.i18nInstalled && state.i18nInstalled.active) || (Hive.i18n && Hive.i18n.getMeta ? Hive.i18n.getMeta().code : 'en');
      if (!code || code === activeCode || $btn.hasClass('loading') || $btn.prop('disabled')) return;
      applySelectedLanguage(code, $btn);
    });

    $container.on('change.qSettings', '.q-lang-upd-chk', function () {
      var code = $(this).attr('data-code');
      if (!code) return;
      state.i18nUpdateChecked[code] = this.checked;
      renderLanguageSection();
    });

    $container.on('click.qSettings', '.q-lang-install-btn', function () {
      var $btn = $(this);
      var code = $btn.attr('data-code');
      var langName = $btn.attr('data-name') || code;
      var mode = $btn.attr('data-mode') || 'download';
      if (!code || $btn.hasClass('loading')) return;
      $btn.addClass('loading disabled');
      Hive.services.i18n.install(code, false).then(function () {
        markCatalogCodeInstalled(code);
        return loadInstalledLanguages().then(function () {
          var activeCode = (state.i18nInstalled && state.i18nInstalled.active) || (Hive.i18n && Hive.i18n.getMeta ? Hive.i18n.getMeta().code : 'en');
          if (mode === 'update') {
            Hive.ui.notify({
              title: tr('i18n.updated_title', 'Language Pack Updated'),
              message: tr('i18n.updated_single_msg', { name: langName }, 'Updated "{name}" to the latest version.'),
              type: 'success'
            });
            if (code === activeCode) {
              Hive.ui.confirm({
                title: tr('i18n.reload_updated_title', 'Reload Updated Language?'),
                message: tr('i18n.reload_updated_msg', { name: langName }, '"{name}" is currently active. Reload Hive now to apply the updated translations?'),
                confirmText: tr('i18n.reload_now', 'Reload Now'),
                cancelText: tr('i18n.later', 'Later'),
                danger: false,
                onConfirm: function () { Hive.i18n.reloadWithLanguage(); }
              });
            }
            return;
          }
          Hive.ui.notify({
            title: tr('i18n.installed_title', 'Language Pack Installed'),
            message: tr('i18n.downloaded_ready_msg', { name: langName }, '"{name}" has been downloaded and verified.'),
            type: 'success',
            displayTime: 3000
          });
          Hive.ui.confirm({
            title: tr('i18n.switch_prompt_title', 'Switch Interface Language?'),
            message: tr('i18n.switch_prompt_msg', { name: langName }, '"{name}" has been installed. Do you want to switch the interface to "{name}" now?'),
            confirmText: tr('i18n.switch_now', 'Switch Now'),
            cancelText: tr('i18n.stay_current', 'Keep Current'),
            danger: false,
            onConfirm: function () {
              applySelectedLanguage(code, null);
            }
          });
        });
      }).catch(function (err) {
        $btn.removeClass('loading disabled');
        Hive.ui.notify({
          title: tr('i18n.install_failed_title', 'Language Download Failed'),
          message: (err && err.message) || tr('i18n.install_failed_msg', 'Could not download or verify language pack.'),
          type: 'error',
          displayTime: 5500
        });
      });
    });

    $container.on('click.qSettings', '#q-lang-update-batch-btn', function () {
      var $btn = $(this);
      if ($btn.hasClass('loading') || $btn.prop('disabled')) return;
      var catalogList = (state.i18nCatalog && (Array.isArray(state.i18nCatalog.available) ? state.i18nCatalog.available : state.i18nCatalog.languages)) || [];
      var targets = catalogList.filter(function (l) {
        return l && l.installed && l.update_available && state.i18nUpdateChecked[l.code];
      });
      if (!targets.length) return;

      var token = state.mountToken;
      var activeCode = (state.i18nInstalled && state.i18nInstalled.active) || (Hive.i18n && Hive.i18n.getMeta ? Hive.i18n.getMeta().code : 'en');
      $btn.addClass('loading disabled');
      var succeeded = [];
      var failed = [];
      var chain = Promise.resolve();
      targets.forEach(function (item, idx) {
        chain = chain.then(function () {
          if (!state.$root || token !== state.mountToken) return;
          $btn.find('span').text(tr('i18n.updating_progress', { cur: idx + 1, total: targets.length }, 'Updating {cur}/{total}…'));
          return Hive.services.i18n.install(item.code, false).then(function () {
            markCatalogCodeInstalled(item.code);
            succeeded.push(item.code);
          }).catch(function (err) {
            failed.push((item.native_name || item.code) + ': ' + ((err && err.message) || 'error'));
          });
        });
      });

      chain.finally(function () {
        if (!state.$root || token !== state.mountToken) return;
        loadInstalledLanguages().finally(function () {
          if (!state.$root || token !== state.mountToken) return;
          renderLanguageSection();
          if (succeeded.length) {
            Hive.ui.notify({
              title: tr('i18n.batch_updated_title', 'Language Packs Updated'),
              message: tn('i18n.batch_updated_msg', succeeded.length, null, 'Updated {count} language pack successfully.', 'Updated {count} language packs successfully.'),
              type: failed.length ? 'warning' : 'success',
              displayTime: 4000
            });
          }
          if (failed.length) {
            Hive.ui.notify({
              title: tr('i18n.install_failed_title', 'Language Download Failed'),
              message: failed.join(' · '),
              type: 'error',
              displayTime: 5500
            });
          }
          if (succeeded.indexOf(activeCode) !== -1) {
            Hive.ui.confirm({
              title: tr('i18n.reload_updated_title', 'Reload Updated Language?'),
              message: tr('i18n.reload_active_batch_msg', 'Your active interface language was updated. Reload Hive now to apply the new translations?'),
              confirmText: tr('i18n.reload_now', 'Reload Now'),
              cancelText: tr('i18n.later', 'Later'),
              danger: false,
              onConfirm: function () { Hive.i18n.reloadWithLanguage(); }
            });
          }
        });
      });
    });
    $container.on('click.qSettings', '.q-lang-del-btn', function () {
      var code = $(this).attr('data-code');
      var name = $(this).attr('data-name') || code;
      if (!code || code === 'en') return;
      Hive.ui.confirm({
        title: tr('i18n.delete_confirm_title', 'Delete Language Pack?'),
        message: tr('i18n.delete_confirm_msg', { name: name }, 'Remove "{name}" from /data/i18n/? If it is currently active, Hive will switch back to English.'),
        confirmText: tr('common.delete', 'Delete'),
        danger: true,
        onConfirm: function () {
          Hive.services.i18n.deletePack(code).then(function (res) {
            if (res && res.reverted_to_english) {
              Hive.i18n.reloadWithLanguage();
              return;
            }
            Hive.ui.notify({
              title: tr('i18n.deleted_title', 'Language Pack Deleted'),
              message: tr('i18n.deleted_msg', { name: name }, 'Removed "{name}" from device storage.'),
              type: 'warning'
            });
            loadInstalledLanguages();
            if (state.i18nCatalog && !state.i18nCatalog.offline) {
              fetchLanguageCatalog(false);
            }
            if (Hive.shell && Hive.shell.syncQuickLangSwitcher) {
              Hive.i18n.init().then(Hive.shell.syncQuickLangSwitcher);
            }
          }).catch(function (err) {
            Hive.ui.notify({
              title: tr('i18n.delete_failed_title', 'Delete Failed'),
              message: (err && err.message) || tr('i18n.delete_failed_msg', 'Could not delete language pack.'),
              type: 'error'
            });
          });
        }
      });
    });

    // Tab 1 Submit
    $container.on('click.qSettings', '#q-set-browser-tz-btn', function () {
      var bTz = '';
      try { bTz = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (e) {}
      if (!bTz) {
        Hive.ui.notify({
          title: tr('settings.tz_unavail_title', 'Timezone Unavailable'),
          message: tr('settings.tz_unavail_msg', 'Browser did not report a local timezone.'),
          type: 'warning'
        });
        return;
      }
      var avail = (state.data && state.data.general && state.data.general.availableTimezones) || [];
      if (avail.length && avail.indexOf(bTz) === -1) {
        Hive.ui.notify({
          title: tr('settings.tz_not_installed_title', 'Timezone Not Installed'),
          message: tr('settings.tz_not_installed_msg', { tz: bTz }, 'Browser timezone "{tz}" is not installed on this device.'),
          type: 'warning'
        });
        return;
      }
      $('#q-set-tz-dd').dropdown('set selected', bTz);
      Hive.ui.notify({
        title: tr('settings.tz_selected_title', 'Timezone Selected'),
        message: tr('settings.tz_selected_msg', { tz: bTz }, 'Selected {tz} — click Save Identity & NTP below.'),
        type: 'info',
        displayTime: 3000
      });
    });

    $container.on('submit.qSettings', '#q-set-general-form', function (e) {
      e.preventDefault();
      var v = Hive.validators;
      var hostname = $.trim($('#q-set-host').val());
      var timezone = $('#q-set-tz').val() || 'UTC';
      var rawNtp = $.trim($('#q-set-ntp-list').val());
      var ntpServers = rawNtp.split(',').map(function (s) { return s.trim(); }).filter(Boolean);
      var serveLan = $('#q-set-ntp-lan').is(':checked');

      var ok = true;
      $('#q-set-host-field, #q-set-ntp-field').removeClass('error');
      $('#q-set-host-err, #q-set-ntp-err').attr('hidden', true);

      if (!v.isHostname(hostname) || hostname.indexOf('.') !== -1) {
        $('#q-set-host-field').addClass('error');
        $('#q-set-host-err').removeAttr('hidden');
        ok = false;
      }
      if (!ntpServers.length || !ntpServers.every(function (h) { return v.isHostname(h) || v.isIPv4(h) || v.isIPv6(h); })) {
        $('#q-set-ntp-field').addClass('error');
        $('#q-set-ntp-err').removeAttr('hidden');
        ok = false;
      }
      if (!ok) return;

      Hive.services.settings
        .updateGeneral({ hostname: hostname, timezone: timezone, ntpServers: ntpServers, ntpServeLan: serveLan })
        .then(function () {
          Hive.ui.notify({
            title: tr('settings.general_saved_title', 'Identity & NTP Saved'),
            message: tr('settings.general_saved_msg', { hostname: hostname, timezone: timezone }, '{hostname} ({timezone}) ready — click Apply Changes.'),
            type: 'success'
          });
        });
    });

    // Tab 2 Daemon Actions, Boot Autostart & /etc/rc.local
    $container.on('click.qSettings', '#q-set-svc-refresh', function () {
      Hive.services.system.getSnapshot().then(loadAndRender);
    });

    $container.on('change.qSettings', '.q-svc-boot-toggle input', function () {
      var $chk = $(this).closest('.q-svc-boot-toggle');
      var name = $chk.attr('data-name');
      var enable = this.checked;
      Hive.services.settings
        .toggleServiceAutostart(name, enable)
        .then(function () {
          Hive.ui.notify({
            title: enable
              ? tr('settings.autostart_enabled_title', 'Boot Autostart Enabled')
              : tr('settings.autostart_disabled_title', 'Boot Autostart Disabled'),
            message: enable
              ? tr('settings.autostart_enabled_msg', { name: name }, '{name} will start automatically on future boots.')
              : tr('settings.autostart_disabled_msg', { name: name }, '{name} will stay disabled on future boots.'),
            type: enable ? 'success' : 'warning'
          });
          loadAndRender();
        })
        .catch(function (err) {
          $chk.checkbox(enable ? 'set unchecked' : 'set checked');
          Hive.ui.notify({
            title: tr('settings.autostart_err_title', 'Autostart Change Blocked'),
            message: err.message || tr('settings.autostart_err_msg', 'Could not update boot autostart.'),
            type: 'error'
          });
        });
    });

    $container.on('click.qSettings', '#q-rclocal-save-btn', function () {
      saveRcLocalScript(false);
    });
    $container.on('click.qSettings', '#q-rclocal-run-btn', function () {
      saveRcLocalScript(true);
    });

    $container.on('click.qSettings', '.q-svc-op-btn', function () {
      var $btn = $(this);
      if ($btn.is(':disabled') || $btn.hasClass('disabled') || $btn.hasClass('loading')) return;
      var name = $btn.attr('data-name');
      var action = $btn.attr('data-action') || 'restart';

      function runServiceOp() {
        $btn.addClass('loading disabled');
        Hive.services.settings
          .serviceAction(name, action)
          .then(function () {
            Hive.ui.notify({
              title: tr('settings.svc_op_ok_title', { action: svcActionLabel(action) }, 'Service {action}'),
              message: tr('settings.svc_op_ok_msg', { name: name, action: action }, '{name} executed {action} cleanly.'),
              type: 'success'
            });
            loadAndRender();
          })
          .catch(function (err) {
            Hive.ui.notify({
              title: tr('settings.svc_op_err_title', 'Service Action Failed'),
              message: err.message || tr('settings.svc_op_err_msg', { name: name, action: action }, 'Failed to {action} {name}'),
              type: 'error'
            });
          })
          .finally(function () {
            if (state.$root) $btn.removeClass('loading disabled');
          });
      }

      if (action === 'stop') {
        Hive.ui.confirm({
          title: tr('settings.svc_stop_confirm_title', { name: name }, 'Stop System Service ({name})?'),
          message: tr('settings.svc_stop_confirm_msg', { name: name }, 'Stopping "{name}" immediately halts its daemon process on the live router until manually restarted.'),
          confirmText: tr('settings.svc_stop_confirm_btn', 'Stop Service'),
          danger: true,
          onConfirm: runServiceOp
        });
        return;
      }
      if (name === 'dropbear' && action === 'start') {
        Hive.ui.confirm({
          title: tr('settings.ssh_start_confirm_title', 'Enable Dropbear SSH Server?'),
          message: tr('settings.ssh_start_confirm_msg', 'Starting Dropbear SSH opens administrative shell access on LAN and WireGuard VPN (:22).'),
          confirmText: tr('settings.ssh_start_confirm_btn', 'Start SSH'),
          danger: false,
          onConfirm: runServiceOp
        });
        return;
      }
      runServiceOp();
    });

    // Tab 3 Watchdog
    $container.on('click.qSettings', '#q-wd-probe-btn', function () {
      var $btn = $(this);
      if ($btn.hasClass('loading')) return;
      $btn.addClass('loading disabled');
      Hive.services.settings
        .probeWatchdog()
        .then(function (res) {
          var st = (res && res.status) || {};
          var probeTarget = st.last_target || tr('settings.wd_probe_target_fallback', 'target');
          Hive.ui.notify({
            title: st.online ? tr('settings.wd_probe_ok_title', 'Watchdog Probe Succeeded') : tr('settings.wd_probe_fail_title', 'Watchdog Probe Unreachable'),
            message: st.online
              ? (st.last_rtt_ms
                ? tr('settings.wd_probe_ok_rtt_msg', { target: probeTarget, rtt: Number(st.last_rtt_ms).toFixed(1) }, 'Reached {target} in {rtt} ms.')
                : tr('settings.wd_probe_ok_msg', { target: probeTarget }, 'Reached {target}.'))
              : tr('settings.wd_probe_fail_msg', 'All configured probe targets timed out.'),
            type: st.online ? 'success' : 'warning'
          });
          loadAndRender();
        })
        .catch(function (err) {
          Hive.ui.notify({
            title: tr('settings.wd_probe_err_title', 'Probe Failed'),
            message: err.message || tr('settings.wd_probe_err_msg', 'Could not run watchdog probe.'),
            type: 'error'
          });
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });

    $container.on('submit.qSettings', '#q-wd-form', function (e) {
      e.preventDefault();
      var v = Hive.validators;
      var targets = String($('#q-wd-targets').val() || '')
        .split(',')
        .map(function (s) { return $.trim(s); })
        .filter(Boolean);
      var intervalSec = Number($('#q-wd-interval').val() || 30);
      var failThreshold = Number($('#q-wd-fail').val() || 6);
      var action = $('#q-wd-action').val() || 'wan_reconnect';
      var rebootAfter = Number($('#q-wd-reboot-after').val() || 20);
      var enabled = $('#q-wd-enabled').is(':checked');

      $('#q-wd-targets-field').removeClass('error');
      $('#q-wd-targets-err').attr('hidden', true);

      if (!targets.length || targets.length > 8 || !targets.every(function (t) { return v.isIPv4(t) || v.isIPv6(t) || v.isHostname(t); })) {
        $('#q-wd-targets-field').addClass('error');
        $('#q-wd-targets-err').removeAttr('hidden');
        return;
      }
      if (!Number.isInteger(intervalSec) || intervalSec < 10 || intervalSec > 600) {
        Hive.ui.notify({
          title: tr('settings.wd_invalid_intv_title', 'Invalid Interval'),
          message: tr('settings.wd_invalid_intv_msg', 'Probe interval must be between 10 and 600 seconds.'),
          type: 'error'
        });
        return;
      }
      if (!Number.isInteger(failThreshold) || failThreshold < 1 || failThreshold > 60) {
        Hive.ui.notify({
          title: tr('settings.wd_invalid_fail_title', 'Invalid Threshold'),
          message: tr('settings.wd_invalid_fail_msg', 'Failure threshold must be between 1 and 60 checks.'),
          type: 'error'
        });
        return;
      }
      if (action === 'wan_and_reboot' && (!Number.isInteger(rebootAfter) || rebootAfter <= failThreshold || rebootAfter > 240)) {
        Hive.ui.notify({
          title: tr('settings.wd_invalid_reboot_title', 'Invalid Reboot Threshold'),
          message: tr('settings.wd_invalid_reboot_msg', 'Reboot threshold must be greater than failure threshold (up to 240).'),
          type: 'error'
        });
        return;
      }

      var $btn = $('#q-wd-save-btn').addClass('loading disabled');
      Hive.services.settings
        .saveWatchdog({
          enabled: enabled,
          targets: targets,
          interval_sec: intervalSec,
          fail_threshold: failThreshold,
          action: action,
          reboot_after_checks: action === 'wan_and_reboot' ? rebootAfter : Math.max(failThreshold + 10, rebootAfter || 20)
        })
        .then(function () {
          Hive.ui.notify({
            title: tr('settings.wd_saved_title', 'Watchdog Policy Saved'),
            message: enabled
              ? tr('settings.wd_saved_active_msg', 'Connectivity watchdog is now active.')
              : tr('settings.wd_saved_disabled_msg', 'Connectivity watchdog disabled.'),
            type: 'success'
          });
          loadAndRender();
        })
        .catch(function (err) {
          Hive.ui.notify({
            title: tr('settings.wd_save_err_title', 'Watchdog Error'),
            message: err.message || tr('settings.wd_save_err_msg', 'Could not save watchdog policy.'),
            type: 'error'
          });
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });

    // Tab 5 Dynamic DNS (DDNS)
    $container.on('click.qSettings', '#q-ddns-update-btn', function () {
      var $btn = $(this);
      if ($btn.hasClass('loading')) return;
      $btn.addClass('loading disabled');
      Hive.services.ddns
        .triggerUpdate()
        .then(function (res) {
          var st = (res && res.status) || {};
          Hive.ui.notify({
            title: st.last_result === 'error'
              ? tr('settings.ddns_update_err_title', 'DDNS Update Failed')
              : tr('settings.ddns_synced_title', 'DDNS Synced'),
            message: st.last_message || (st.last_ip
              ? tr('settings.ddns_published_ip_msg', { ip: st.last_ip }, 'Published IP: {ip}')
              : tr('settings.ddns_check_done_msg', 'DDNS check completed.')),
            type: st.last_result === 'error' ? 'error' : 'success'
          });
          loadAndRender();
        })
        .catch(function (err) {
          Hive.ui.notify({
            title: tr('settings.ddns_update_err_title', 'DDNS Update Failed'),
            message: err.message || tr('settings.ddns_update_err_msg', 'Could not trigger DDNS update.'),
            type: 'error'
          });
          loadAndRender();
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });

    $container.on('submit.qSettings', '#q-ddns-form', function (e) {
      e.preventDefault();
      var provider = $('#q-ddns-provider').val() || 'duckdns';
      var intervalMin = Number($('#q-ddns-interval').val() || 15);
      if (!Number.isInteger(intervalMin) || intervalMin < 5 || intervalMin > 1440) {
        Hive.ui.notify({
          title: tr('settings.ddns_invalid_intv_title', 'Invalid Interval'),
          message: tr('settings.ddns_invalid_intv_msg', 'Check interval must be between 5 and 1440 minutes.'),
          type: 'error'
        });
        return;
      }
      var payload = {
        enabled: $('#q-ddns-enabled').is(':checked'),
        provider: provider,
        hostname: $.trim($('#q-ddns-hostname').val()),
        username: $.trim($('#q-ddns-username').val()),
        token: $.trim($('#q-ddns-token').val()),
        zone_id: $.trim($('#q-ddns-zone-id').val()),
        custom_url: $.trim($('#q-ddns-custom-url').val()),
        interval_min: intervalMin
      };
      if (payload.enabled) {
        var curHasToken = Boolean(state.ddns && state.ddns.config && state.ddns.config.has_token);
        if (provider === 'custom') {
          if (!payload.custom_url || !/^https?:\/\//i.test(payload.custom_url)) {
            Hive.ui.notify({
              title: tr('settings.ddns_url_req_title', 'Custom URL Required'),
              message: tr('settings.ddns_url_req_msg', 'Enter a valid HTTPS/HTTP webhook URL containing the {ip} placeholder.'),
              type: 'error'
            });
            $('#q-ddns-custom-url').trigger('focus');
            return;
          }
        } else {
          if (!payload.hostname) {
            Hive.ui.notify({
              title: tr('settings.ddns_host_req_title', 'Hostname Required'),
              message: tr('settings.ddns_host_req_msg', 'Enter your Dynamic DNS hostname / FQDN.'),
              type: 'error'
            });
            $('#q-ddns-hostname').trigger('focus');
            return;
          }
          if (!payload.token && !curHasToken) {
            Hive.ui.notify({
              title: tr('settings.ddns_token_req_title', 'API Token Required'),
              message: tr('settings.ddns_token_req_msg', 'Enter your provider API token or password.'),
              type: 'error'
            });
            $('#q-ddns-token').trigger('focus');
            return;
          }
          if (provider === 'cloudflare' && !payload.zone_id) {
            Hive.ui.notify({
              title: tr('settings.ddns_zone_req_title', 'Zone ID Required'),
              message: tr('settings.ddns_zone_req_msg', 'Enter your 32-character Cloudflare Zone ID.'),
              type: 'error'
            });
            $('#q-ddns-zone-id').trigger('focus');
            return;
          }
          if (provider === 'noip' && !payload.username) {
            Hive.ui.notify({
              title: tr('settings.ddns_user_req_title', 'Username Required'),
              message: tr('settings.ddns_user_req_msg', 'Enter your No-IP account username or email.'),
              type: 'error'
            });
            $('#q-ddns-username').trigger('focus');
            return;
          }
        }
      }
      var $btn = $('#q-ddns-save-btn').addClass('loading disabled');
      Hive.services.ddns
        .saveConfig(payload)
        .then(function (res) {
          if (res && res.config) state.ddns = res;
          Hive.ui.notify({
            title: tr('settings.ddns_saved_title', 'DDNS Policy Saved'),
            message: payload.enabled
              ? tr('settings.ddns_saved_active_msg', { provider: provider }, 'Dynamic DNS ({provider}) is active.')
              : tr('settings.ddns_saved_disabled_msg', 'Dynamic DNS disabled.'),
            type: 'success'
          });
          loadAndRender();
        })
        .catch(function (err) {
          Hive.ui.notify({
            title: tr('settings.ddns_save_err_title', 'DDNS Error'),
            message: err.message || tr('settings.ddns_save_err_msg', 'Could not save DDNS settings.'),
            type: 'error'
          });
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });


    $(document).on('click.qSettingsModal', '#q-power-confirm-btn', function () {
      var act = state.pendingPowerAction;
      $('#q-power-modal').modal('hide');
      if (act === 'reboot') {
        Hive.services.settings.reboot().then(function () {
          Hive.ui.showReconnectOverlay({
            title: tr('settings.power_rebooting_title', 'Router Is Rebooting'),
            message: tr('settings.power_rebooting_msg', 'NetBeeRF is restarting (~25 seconds). This page will automatically reconnect once the router is back online.'),
            targetUrl: window.location.origin + '/',
            waitBeforePollMs: 8000,
            maxWaitMs: 180000
          });
        }).catch(function (err) {
          Hive.ui.notify({
            title: tr('settings.power_reboot_err_title', 'Reboot Failed'),
            message: (err && err.message) || tr('settings.power_reboot_err_msg', 'Could not initiate reboot.'),
            type: 'error'
          });
        });
      } else if (act === 'poweroff') {
        Hive.services.settings.poweroff().then(function () {
          Hive.ui.notify({
            title: tr('settings.power_halting_title', 'Shutting Down'),
            message: tr('settings.power_halting_msg', 'Router is powering off cleanly.'),
            type: 'warning',
            displayTime: 6000
          });
        }).catch(function (err) {
          Hive.ui.notify({
            title: tr('settings.power_halt_err_title', 'Shutdown Failed'),
            message: (err && err.message) || tr('settings.power_halt_err_msg', 'Could not initiate power off.'),
            type: 'error'
          });
        });
      }
    });

    state.stateListener = function (e) {
      var reason = e && e.detail ? e.detail.reason : '';
      if (reason === 'watchdog-refresh') {
        loadAndRender();
        return;
      }
      if (Hive.store.isRuntimeOnlyReason(reason)) return;
      loadAndRender();
    };
    window.addEventListener('hive:statechange', state.stateListener);
  }

  function unmount() {
    state.mountToken += 1;
    $(document).off('.qSettingsModal');
    cleanupDetachedModals();
    if (state.stateListener) {
      window.removeEventListener('hive:statechange', state.stateListener);
      state.stateListener = null;
    }
    if (state.$root) {
      state.$root.off('.qSettings');
      state.$root = null;
    }
  }

  Hive.router.register('/system/settings', {
    title: 'General & Services',
    group: 'System',
    mount: mount,
    unmount: unmount
  });
})(window, window.jQuery);

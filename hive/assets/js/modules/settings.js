/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2026 Y.A.C. (yalcer)
   Project: NetBee OS (https://github.com/yalcer/NetBee)

   Hive — System Module: General & Services (#/system/settings)
   Hostname/Timezone/Chrony NTP, 18 System Daemons (Boot Autostart + rc.local),
   Connectivity Watchdog, Crond Scheduler, Packet Steering & Kernel Sysctl
   ========================================================================== */
(function (window, $) {
  'use strict';

  var Hive = (window.Hive = window.Hive || {});


  var CRON_SERVICE_TARGETS = [
    'netbee-dnsd',
    'netbee-dhcpd',
    'chronyd',
    'dhcpcd',
    'dropbear',
    'radvd',
    'vnstatd',
    'sqm',
    'nftables',
    'nft-offload'
  ];

  var CRON_SCRIPT_TEMPLATES = {
    health: {
      name: 'Log Router Temp & Memory',
      script:
        '#!/bin/sh\n' +
        '# Write SoC temperature & free memory to syslog\n' +
        'TEMP_MC="$(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null || echo 0)"\n' +
        'TEMP_C="$((TEMP_MC / 1000))"\n' +
        'MEM_AVAIL="$(awk \'/MemAvailable/ {print int($2/1024) "MB"}\' /proc/meminfo 2>/dev/null)"\n' +
        'logger -t user-task "Health check: SoC=${TEMP_C}C MemAvail=${MEM_AVAIL}"\n' +
        'echo "SoC=${TEMP_C}C MemAvail=${MEM_AVAIL}"\n'
    },
    wol: {
      name: 'Scheduled Wake-on-LAN',
      script:
        '#!/bin/sh\n' +
        '# Wake a LAN PC by MAC address (replace MAC below)\n' +
        'TARGET_MAC="AA:BB:CC:DD:EE:FF"\n' +
        'ether-wake -i eth0 "$TARGET_MAC"\n' +
        'echo "Sent WoL magic packet to $TARGET_MAC"\n'
    },
    webhook: {
      name: 'HTTPS Heartbeat Ping',
      script:
        '#!/bin/sh\n' +
        '# Ping a healthcheck / webhook endpoint over HTTPS\n' +
        'URL="https://hc-ping.com/your-uuid-here"\n' +
        'wget -q -T 10 -O - "$URL"\n'
    },
    clean: {
      name: 'Custom Shell Task',
      script:
        '#!/bin/sh\n' +
        '# POSIX shell script executed by BusyBox crond\n' +
        'set -e\n' +
        'echo "Task executed at $(date)"\n'
    }
  };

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
    i18nLoadingCatalog: false,
    editingCronId: null,
    pendingPowerAction: null,
    stateListener: null
  };

  function cleanupDetachedModals() {
    $('#q-cron-modal, #q-power-modal').modal('hide').remove();
  }

  function validCronExpr(expr) {
    var s = $.trim(expr || '');
    if (!s || /[#;\r\n]/.test(s)) return false;
    var parts = s.split(/\s+/);
    if (parts.length !== 5) return false;
    return parts.every(function (p) { return /^[0-9*,/-]+$/.test(p); });
  }

  function cronActionDesc(action, fallbackDesc) {
    switch (action) {
      case 'custom_script': return tr('settings.cron_act_custom_script', 'Run a custom POSIX shell script');
      case 'wan_reconnect': return tr('settings.cron_act_wan_reconnect', 'Reconnect WAN (renew DHCP or redial PPPoE/ONT)');
      case 'firewall_reload': return tr('settings.cron_act_firewall_reload', 'Reload nftables firewall ruleset');
      case 'sqm_start': return tr('settings.cron_act_sqm_start', 'Enable/restart SQM CAKE traffic shaping');
      case 'sqm_stop': return tr('settings.cron_act_sqm_stop', 'Stop SQM CAKE and re-enable gigabit flow offload');
      case 'logs_rotate': return tr('settings.cron_act_logs_rotate', 'Force immediate RAM syslog rotation');
      case 'conntrack_flush': return tr('settings.cron_act_conntrack_flush', 'Flush active NAT/conntrack session table');
      case 'service_restart': return tr('settings.cron_act_service_restart', 'Restart a specific managed service');
      case 'reboot': return tr('settings.cron_act_reboot', 'Reboot the router cleanly');
      default: return fallbackDesc || action;
    }
  }

  function cronTemplateName(key) {
    switch (key) {
      case 'health': return tr('settings.cron_tpl_health_name', 'Log Router Temp & Memory');
      case 'wol': return tr('settings.cron_tpl_wol_name', 'Scheduled Wake-on-LAN');
      case 'webhook': return tr('settings.cron_tpl_webhook_name', 'HTTPS Heartbeat Ping');
      case 'clean': return tr('settings.cron_tpl_clean_name', 'Custom Shell Task');
      default: return '';
    }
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

  function renderModalsHtml() {
    var esc = Hive.format.escapeHtml;
    var actions = (state.data && state.data.cron && state.data.cron.supportedActions) || [];
    if (!actions.length) {
      actions = [
        { action: 'custom_script', needs_target: false },
        { action: 'wan_reconnect', needs_target: false },
        { action: 'firewall_reload', needs_target: false },
        { action: 'sqm_start', needs_target: false },
        { action: 'sqm_stop', needs_target: false },
        { action: 'logs_rotate', needs_target: false },
        { action: 'conntrack_flush', needs_target: false },
        { action: 'service_restart', needs_target: true },
        { action: 'reboot', needs_target: false }
      ];
    }

    var actionMenu = actions
      .map(function (a) {
        return '<div class="item" data-value="' + esc(a.action) + '"><span class="q-mono">' + esc(a.action) + '</span> — ' + esc(cronActionDesc(a.action, a.description)) + '</div>';
      })
      .join('');

    var targetMenu = CRON_SERVICE_TARGETS
      .map(function (svc) {
        return '<div class="item" data-value="' + esc(svc) + '"><span class="q-mono">' + esc(svc) + '</span></div>';
      })
      .join('');

    return (
      // Scheduled Task (Cron) Modal
      '<div class="ui small modal" id="q-cron-modal" role="dialog" aria-labelledby="q-cron-title">' +
      '  <div class="header">' +
      '    <span class="q-modal-header-title" id="q-cron-title"><i data-lucide="clock" class="q-icon q-text-accent"></i><span id="q-cron-heading">' + esc(tr('settings.cron_modal_add_title', 'Add Scheduled Task')) + '</span></span>' +
      '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="' + esc(tr('common.close', 'Close')) + '"><i data-lucide="x" class="q-icon"></i></button>' +
      '  </div>' +
      '  <div class="content">' +
      '    <form class="ui form" id="q-cron-form" novalidate>' +
      '      <div class="field required" id="q-cron-name-field">' +
      '        <label for="q-cron-name">' + esc(tr('settings.col_task_name', 'Task Name')) + '</label>' +
      '        <input id="q-cron-name" type="text" placeholder="' + esc(tr('settings.cron_name_placeholder', 'Nightly PPPoE Reconnect')) + '">' +
      '        <span class="q-field-error" id="q-cron-name-err" hidden>' + esc(tr('settings.cron_name_err', 'Enter a safe task name (1–64 chars).')) + '</span>' +
      '      </div>' +
      '      <div class="q-cron-builder">' +
      '        <div class="q-cron-builder-head">' +
      '          <strong style="font-size:13px;color:var(--q-text);">' + esc(tr('settings.cron_builder_title', 'Schedule Builder')) + '</strong>' +
      '          <div style="display:flex;gap:5px;flex-wrap:wrap;">' +
      '            <button type="button" class="ui mini basic button q-cron-preset" data-expr="0 4 * * *">' + esc(tr('settings.cron_preset_daily_04', 'Daily 04:00')) + '</button>' +
      '            <button type="button" class="ui mini basic button q-cron-preset" data-expr="0 4 * * 0">' + esc(tr('settings.cron_preset_sun_04', 'Sun 04:00')) + '</button>' +
      '            <button type="button" class="ui mini basic button q-cron-preset" data-expr="*/30 * * * *">' + esc(tr('settings.cron_preset_30m', 'Every 30m')) + '</button>' +
      '            <button type="button" class="ui mini basic button q-cron-preset" data-expr="0 */6 * * *">' + esc(tr('settings.cron_preset_6h', 'Every 6h')) + '</button>' +
      '          </div>' +
      '        </div>' +
      '        <div class="two fields" style="margin-bottom:8px;">' +
      '          <div class="field" style="margin-bottom:0;">' +
      '            <label>' + esc(tr('settings.cron_repeat_freq', 'Repeat Frequency')) + '</label>' +
      '            <div class="ui fluid selection dropdown" id="q-cron-freq-dd" data-q-manual-init>' +
      '              <input type="hidden" id="q-cron-freq" value="daily"><i class="dropdown icon"></i><div class="text">' + esc(tr('settings.cron_freq_daily', 'Daily')) + '</div>' +
      '              <div class="menu">' +
      '                <div class="item" data-value="every_minutes">' + esc(tr('settings.cron_freq_every_minutes', 'Every N Minutes')) + '</div>' +
      '                <div class="item" data-value="hourly">' + esc(tr('settings.cron_freq_hourly', 'Hourly')) + '</div>' +
      '                <div class="item" data-value="every_hours">' + esc(tr('settings.cron_freq_every_hours', 'Every N Hours')) + '</div>' +
      '                <div class="item" data-value="daily">' + esc(tr('settings.cron_freq_daily', 'Daily')) + '</div>' +
      '                <div class="item" data-value="weekly">' + esc(tr('settings.cron_freq_weekly', 'Weekly (Select Days)')) + '</div>' +
      '                <div class="item" data-value="monthly">' + esc(tr('settings.cron_freq_monthly', 'Monthly (Day of Month)')) + '</div>' +
      '                <div class="item" data-value="custom">' + esc(tr('settings.cron_freq_custom', 'Custom Cron Expression')) + '</div>' +
      '              </div>' +
      '            </div>' +
      '          </div>' +
      '          <div class="field" id="q-cron-time-wrap" style="margin-bottom:0;">' +
      '            <label for="q-cron-time">' + esc(tr('settings.cron_run_time', 'Run Time (24h)')) + '</label>' +
      '            <input id="q-cron-time" type="time" class="q-mono" value="04:00">' +
      '          </div>' +
      '          <div class="field" id="q-cron-min-int-wrap" style="margin-bottom:0;" hidden>' +
      '            <label for="q-cron-min-int">' + esc(tr('settings.cron_interval_min', 'Interval (Minutes, 1–59)')) + '</label>' +
      '            <input id="q-cron-min-int" type="number" class="q-mono" min="1" max="59" value="30">' +
      '          </div>' +
      '          <div class="field" id="q-cron-hr-int-wrap" style="margin-bottom:0;" hidden>' +
      '            <label for="q-cron-hr-int">' + esc(tr('settings.cron_every_hours', 'Every N Hours (1–23)')) + '</label>' +
      '            <input id="q-cron-hr-int" type="number" class="q-mono" min="1" max="23" value="6">' +
      '          </div>' +
      '          <div class="field" id="q-cron-at-min-wrap" style="margin-bottom:0;" hidden>' +
      '            <label for="q-cron-at-min">' + esc(tr('settings.cron_at_minute', 'At Minute (0–59)')) + '</label>' +
      '            <input id="q-cron-at-min" type="number" class="q-mono" min="0" max="59" value="0">' +
      '          </div>' +
      '        </div>' +
      '        <div class="field" id="q-cron-days-wrap" style="margin-bottom:8px;" hidden>' +
      '          <label>' + esc(tr('settings.cron_days_of_week', 'Days of Week')) + '</label>' +
      '          <div class="q-weekday-row" id="q-cron-weekdays">' +
      '            <span class="q-weekday-chip" data-dow="1" tabindex="0" role="checkbox" aria-checked="false">' + esc(tr('common.day_mon', 'Mon')) + '</span>' +
      '            <span class="q-weekday-chip" data-dow="2" tabindex="0" role="checkbox" aria-checked="false">' + esc(tr('common.day_tue', 'Tue')) + '</span>' +
      '            <span class="q-weekday-chip" data-dow="3" tabindex="0" role="checkbox" aria-checked="false">' + esc(tr('common.day_wed', 'Wed')) + '</span>' +
      '            <span class="q-weekday-chip" data-dow="4" tabindex="0" role="checkbox" aria-checked="false">' + esc(tr('common.day_thu', 'Thu')) + '</span>' +
      '            <span class="q-weekday-chip" data-dow="5" tabindex="0" role="checkbox" aria-checked="false">' + esc(tr('common.day_fri', 'Fri')) + '</span>' +
      '            <span class="q-weekday-chip" data-dow="6" tabindex="0" role="checkbox" aria-checked="false">' + esc(tr('common.day_sat', 'Sat')) + '</span>' +
      '            <span class="q-weekday-chip is-active" data-dow="0" tabindex="0" role="checkbox" aria-checked="true">' + esc(tr('common.day_sun', 'Sun')) + '</span>' +
      '          </div>' +
      '        </div>' +
      '        <div class="field" id="q-cron-dom-wrap" style="margin-bottom:8px;" hidden>' +
      '          <label for="q-cron-dom">' + esc(tr('settings.cron_day_of_month', 'Day of Month (1–28)')) + '</label>' +
      '          <input id="q-cron-dom" type="number" class="q-mono" min="1" max="28" value="1" style="max-width:140px;">' +
      '        </div>' +
      '        <div class="field required" id="q-cron-sched-field" style="margin-bottom:0;" hidden>' +
      '          <label for="q-cron-sched">' + esc(tr('settings.cron_custom_expr_label', 'Custom 5-Field Cron (min hour dom mon dow)')) + '</label>' +
      '          <input id="q-cron-sched" type="text" class="q-mono" value="0 4 * * *" placeholder="0 4 * * *">' +
      '          <span class="q-field-error" id="q-cron-sched-err" hidden>' + esc(tr('settings.cron_sched_err', 'Enter a valid 5-field cron expression, e.g. 0 4 * * *.')) + '</span>' +
      '        </div>' +
      '        <div class="q-cron-preview">' +
      '          <span style="display:inline-flex;align-items:center;gap:6px;"><i data-lucide="calendar-clock" class="q-icon q-icon-sm q-text-accent"></i><strong id="q-cron-preview-text">' + esc(tr('settings.cron_desc_daily', { time: '04:00' }, 'Every day at {time}')) + '</strong></span>' +
      '          <code class="q-mono q-text-muted" id="q-cron-preview-expr">0 4 * * *</code>' +
      '        </div>' +
      '      </div>' +
      '      <div class="two fields">' +
      '        <div class="field">' +
      '          <label>' + esc(tr('settings.cron_task_action', 'Task Action')) + '</label>' +
      '          <div class="ui fluid selection dropdown" id="q-cron-action-dd" data-q-manual-init>' +
      '            <input type="hidden" id="q-cron-action" value="wan_reconnect"><i class="dropdown icon"></i><div class="text">wan_reconnect</div>' +
      '            <div class="menu">' + actionMenu + '</div>' +
      '          </div>' +
      '        </div>' +
      '        <div class="field" id="q-cron-target-wrap">' +
      '          <label>' + esc(tr('settings.cron_target_service', 'Target Service (for service_restart)')) + '</label>' +
      '          <div class="ui fluid selection dropdown" id="q-cron-target-dd">' +
      '            <input type="hidden" id="q-cron-target" value="netbee-dnsd"><i class="dropdown icon"></i><div class="text">netbee-dnsd</div>' +
      '            <div class="menu">' + targetMenu + '</div>' +
      '          </div>' +
      '        </div>' +
      '      </div>' +
      '      <div class="field required" id="q-cron-script-wrap" hidden>' +
      '        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:6px;">' +
      '          <label for="q-cron-script" style="margin:0;">' + esc(tr('settings.cron_custom_script_label', 'Custom POSIX Shell Script')) + ' (<span class="q-mono">/bin/sh</span>)</label>' +
      '          <div style="display:flex;gap:5px;flex-wrap:wrap;">' +
      '            <button type="button" class="ui mini basic button q-cron-tpl-btn" data-tpl="health">' + esc(tr('settings.cron_tpl_health', 'Temp & RAM Log')) + '</button>' +
      '            <button type="button" class="ui mini basic button q-cron-tpl-btn" data-tpl="wol">' + esc(tr('settings.cron_tpl_wol', 'Wake-on-LAN')) + '</button>' +
      '            <button type="button" class="ui mini basic button q-cron-tpl-btn" data-tpl="webhook">' + esc(tr('settings.cron_tpl_webhook', 'HTTPS Ping')) + '</button>' +
      '            <button type="button" class="ui mini basic button q-cron-tpl-btn" data-tpl="clean">' + esc(tr('settings.cron_tpl_clean', 'Blank Template')) + '</button>' +
      '          </div>' +
      '        </div>' +
      '        <textarea id="q-cron-script" rows="8" class="q-mono" spellcheck="false" placeholder="#!/bin/sh&#10;echo &quot;Hello from NetBee&quot;"></textarea>' +
      '        <span class="q-field-error" id="q-cron-script-err" hidden>' + esc(tr('settings.cron_script_err', 'Enter a non-empty POSIX shell script (max 16 KB).')) + '</span>' +
      '        <div class="q-field-hint">' + esc(tr('settings.cron_script_hint', 'Validated automatically with /bin/sh -n on save, stored persistently in /etc/netbee/scripts/, and preserved across OTA upgrades & backups.')) + '</div>' +
      '      </div>' +
      '      <div class="field" style="margin-bottom:0;">' +
      '        <div class="ui toggle checkbox" id="q-cron-enabled-chk"><input type="checkbox" id="q-cron-enabled" checked><label for="q-cron-enabled">' + esc(tr('settings.cron_enabled_label', 'Schedule enabled')) + '</label></div>' +
      '      </div>' +
      '    </form>' +
      '  </div>' +
      '  <div class="actions">' +
      '    <button type="button" class="ui secondary cancel button">' + esc(tr('common.cancel', 'Cancel')) + '</button>' +
      '    <button type="button" class="ui primary button" id="q-cron-save-btn">' + esc(tr('settings.cron_save_btn', 'Save Schedule')) + '</button>' +
      '  </div>' +
      '</div>'
    );
  }

  function syncWatchdogRebootField(act) {
    var val = String(act || $('#q-wd-action').val() || 'wan_reconnect');
    $('#q-wd-reboot-after').prop('disabled', val !== 'wan_and_reboot');
  }

  function syncDdnsProviderFields(provider) {
    var p = String(provider || $('#q-ddns-provider').val() || 'duckdns').toLowerCase();
    var isCustom = p === 'custom';
    $('#q-ddns-host-wrap').prop('hidden', false);
    $('#q-ddns-token-wrap').prop('hidden', false);
    $('#q-ddns-zone-wrap').prop('hidden', p !== 'cloudflare');
    $('#q-ddns-user-wrap').prop('hidden', p !== 'noip');
    $('#q-ddns-custom-wrap').prop('hidden', !isCustom);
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
      syncDdnsProviderFields(cfg.provider || 'duckdns');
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

    var activeObj = installed.find(function (l) { return l.code === activeCode; }) || installed[0];
    var activeIsBuiltIn = Boolean(activeObj && (activeObj.built_in || activeObj.builtin || activeObj.code === 'en'));
    var activeLabel = (activeObj ? (activeObj.native_name || activeObj.name || activeCode) : activeCode) +
      (activeIsBuiltIn ? (' · ' + tr('i18n.builtin', 'Built-in')) : (activeObj && activeObj.version ? (' · v' + activeObj.version) : ''));
    state.$root.find('#q-lang-active-badge').text(activeLabel);

    // Missing pack recovery banner (e.g. after restoring .nbak backup)
    var $missing = state.$root.find('#q-lang-missing-banner');
    if (meta.missingPack && meta.requestedCode) {
      $missing.html(
        '<i data-lucide="download-cloud" class="q-icon q-icon-sm q-message-icon"></i>' +
        '<div class="q-message-body" style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;width:100%;">' +
        '  <span>' + esc(tr('i18n.missing_pack_notice', { code: meta.requestedCode }, 'Your restored configuration selected language "{code}", which is not installed on this device yet. Showing English until downloaded.')) + '</span>' +
        '  <button type="button" class="ui mini primary button q-lang-install-btn" data-code="' + esc(meta.requestedCode) + '"><i data-lucide="download" class="q-icon q-icon-xs"></i><span>' + esc(tr('i18n.download_apply', 'Download & Apply')) + '</span></button>' +
        '</div>'
      ).removeAttr('hidden');
    } else {
      $missing.attr('hidden', true).empty();
    }

    // Installed languages rows
    var instHtml = installed.map(function (lang) {
      var isAct = lang.code === activeCode;
      var isBuiltin = Boolean(lang.built_in || lang.builtin || lang.code === 'en');
      var subMeta = isBuiltin
        ? esc(tr('i18n.default_offline_sub', 'Default · Built-in · Always available offline'))
        : (esc(lang.name || lang.code) + (lang.version ? (' · v' + esc(lang.version)) : '') + (lang.bytes ? (' · ' + formatPackSize(lang.bytes)) : ''));
      var actionsHtml = isAct
        ? '<span class="ui mini label q-status-success"><span class="q-status-dot is-success"></span>' + esc(tr('common.active', 'Active')) + '</span>'
        : '<button type="button" class="ui mini secondary button q-lang-activate-btn" data-code="' + esc(lang.code) + '">' + esc(tr('i18n.activate', 'Use')) + '</button>';
      if (!isBuiltin) {
        actionsHtml += ' <button type="button" class="ui mini icon button q-btn-ghost q-lang-del-btn" data-code="' + esc(lang.code) + '" data-name="' + esc(lang.native_name || lang.name || lang.code) + '" title="' + esc(tr('i18n.delete_pack', 'Delete language pack')) + '" aria-label="' + esc(tr('i18n.delete_pack', 'Delete language pack')) + '"><i data-lucide="trash-2" class="q-icon q-icon-sm q-text-danger"></i></button>';
      }
      return (
        '<div style="display:flex;align-items:center;justify-content:space-between;gap:12px;padding:10px 12px;border-radius:var(--q-radius-sm);background:var(--q-elevated);border:1px solid var(--q-border-subtle);flex-wrap:wrap;">' +
        '  <div style="min-width:0;">' +
        '    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">' +
        '      <strong>' + esc(lang.native_name || lang.name || lang.code) + '</strong>' +
        '      <span class="ui mini label q-badge-square q-mono">' + esc(lang.code.toUpperCase()) + '</span>' +
        '    </div>' +
        '    <div class="q-text-muted" style="font-size:12px;margin-top:2px;">' + subMeta + '</div>' +
        '  </div>' +
        '  <div style="display:flex;align-items:center;gap:6px;">' + actionsHtml + '</div>' +
        '</div>'
      );
    }).join('');
    state.$root.find('#q-lang-installed-list').html(instHtml);

    // GitHub Catalog area
    var $catWrap = state.$root.find('#q-lang-catalog-wrap');
    if (state.i18nLoadingCatalog) {
      $catWrap.html('<div class="q-text-muted" style="padding:16px;text-align:center;font-size:13px;"><div class="ui active mini inline loader" style="margin-right:8px;"></div>' + esc(tr('i18n.fetching_catalog', 'Fetching available language packs from GitHub…')) + '</div>');
    } else if (!state.i18nCatalog) {
      $catWrap.html('<div class="q-text-muted" style="padding:12px 14px;border-radius:var(--q-radius-sm);background:var(--q-elevated);border:1px dashed var(--q-border-subtle);font-size:12.5px;">' + esc(tr('i18n.catalog_idle_hint', 'Click "Check for Languages / Updates" to fetch verified LTR language packs from GitHub. Downloaded packs are stored persistently on /data and survive firmware updates.')) + '</div>');
    } else if (state.i18nCatalog.offline) {
      $catWrap.html(
        '<div class="ui warning message" style="margin:0;font-size:12.5px;">' +
        '  <i data-lucide="wifi-off" class="q-icon q-icon-sm q-message-icon"></i>' +
        '  <div class="q-message-body"><strong>' + esc(tr('i18n.offline_title', 'GitHub Language Catalog Unavailable')) + '</strong> — ' + esc(tr('i18n.offline_desc', 'Internet connectivity is required to download new language packs. You can still switch freely between installed languages offline.')) + '</div>' +
        '</div>'
      );
    } else {
      var filterQ = String(state.i18nFilter || '').toLowerCase().trim();
      var catalogList = Array.isArray(state.i18nCatalog.available) ? state.i18nCatalog.available : (Array.isArray(state.i18nCatalog.languages) ? state.i18nCatalog.languages : []);
      var langs = catalogList.filter(function (l) {
        if (!filterQ) return true;
        return (String(l.code || '') + ' ' + String(l.name || '') + ' ' + String(l.native_name || '')).toLowerCase().indexOf(filterQ) !== -1;
      });
      if (!langs.length) {
        $catWrap.html('<div class="q-text-muted" style="padding:14px;text-align:center;font-size:12.5px;">' + esc(tr('i18n.catalog_empty', 'No matching language packs found.')) + '</div>');
      } else {
        var catHtml = langs.map(function (l) {
          var cov = Math.max(0, Math.min(100, Number(l.coverage || 0)));
          var covCls = cov >= 100 ? 'q-status-success' : (cov >= 80 ? 'q-status-warning' : 'q-status-info');
          var btnHtml = '';
          if (l.installed && !l.update_available) {
            btnHtml = l.active
              ? '<span class="ui mini label q-status-success">' + esc(tr('common.active', 'Active')) + '</span>'
              : '<button type="button" class="ui mini secondary button q-lang-activate-btn" data-code="' + esc(l.code) + '">' + esc(tr('i18n.activate', 'Use')) + '</button>';
          } else if (l.installed && l.update_available) {
            btnHtml = '<button type="button" class="ui mini primary button q-lang-install-btn" data-code="' + esc(l.code) + '"><i data-lucide="refresh-cw" class="q-icon q-icon-xs"></i><span>' + esc(tr('i18n.update_pack', 'Update')) + '</span></button>';
          } else {
            btnHtml = '<button type="button" class="ui mini primary button q-lang-install-btn" data-code="' + esc(l.code) + '"><i data-lucide="download" class="q-icon q-icon-xs"></i><span>' + esc(tr('i18n.download_apply', 'Download & Apply')) + '</span></button>';
          }
          var partialNote = cov < 100
            ? (' · ' + esc(tr('i18n.partial_fallback_note', 'Untranslated labels fall back to English')))
            : '';
          return (
            '<div style="display:flex;align-items:center;justify-content:space-between;gap:12px;padding:10px 12px;border-radius:var(--q-radius-sm);background:var(--q-elevated);border:1px solid var(--q-border-subtle);flex-wrap:wrap;">' +
            '  <div style="min-width:0;">' +
            '    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">' +
            '      <strong>' + esc(l.native_name || l.name) + '</strong>' +
            '      <span class="q-text-muted" style="font-size:12px;">' + esc(l.name) + '</span>' +
            '      <span class="ui mini label q-badge-square q-mono">' + esc(l.code.toUpperCase()) + '</span>' +
            '      <span class="ui mini label ' + covCls + ' q-mono">' + cov + '%</span>' +
            '    </div>' +
            '    <div class="q-text-muted" style="font-size:12px;margin-top:2px;">v' + esc(l.version || '1') + ' · ' + formatPackSize(l.bytes) + partialNote + '</div>' +
            '  </div>' +
            '  <div>' + btnHtml + '</div>' +
            '</div>'
          );
        }).join('');
        $catWrap.html('<div style="display:flex;flex-direction:column;gap:8px;">' + catHtml + '</div>');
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
    state.$root.find('[data-set-count="cron"]').text((d.cron && d.cron.jobs ? d.cron.jobs.length : 0));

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

    // Tab 3: Scheduled Tasks (crond)
    var cron = d.cron || { crondRunning: false, systemJobs: [], jobs: [] };
    state.$root.find('#q-cron-daemon-badge')
      .attr('class', 'ui label q-mono ' + (cron.crondRunning ? 'q-status-success' : 'q-status-warning'))
      .text(cron.crondRunning ? tr('settings.crond_running', 'crond Running') : tr('settings.crond_standby', 'crond Standby'));

    var cronRows = (cron.jobs || [])
      .map(function (j) {
        var isScript = j.action === 'custom_script';
        var actDesc = isScript ? tr('settings.cron_custom_script', 'Custom Script') : (j.action + (j.target ? ' (' + j.target + ')' : ''));
        var scriptLines = isScript && j.script ? j.script.trim().split('\n').length : 0;
        var actSub = isScript ? ('<span class="q-rule-desc q-mono">/bin/sh · ' + esc(tn('settings.cron_script_lines', scriptLines, null, '{count} line', '{count} lines')) + '</span>') : '';
        var humanSched = describeCronExpr(j.schedule);
        var canRunNow = j.action !== 'reboot';
        return (
          '<tr class="' + (j.enabled ? '' : 'q-rule-disabled') + '">' +
          '  <td><strong>' + esc(j.name) + '</strong><span class="q-rule-desc q-mono">' + esc(j.id) + '</span></td>' +
          '  <td><strong>' + esc(humanSched) + '</strong><span class="q-rule-desc q-mono">' + esc(j.schedule) + '</span></td>' +
          '  <td><span class="ui label q-badge-square q-mono' + (isScript ? ' q-status-info' : '') + '">' + esc(actDesc) + '</span>' + actSub + '</td>' +
          '  <td><span class="ui label ' + (j.enabled ? 'q-status-success' : '') + '">' + esc(j.enabled ? tr('common.enabled', 'Enabled') : tr('common.disabled', 'Disabled')) + '</span></td>' +
          '  <td><div class="q-row-actions">' +
          (canRunNow ? '    <button type="button" class="ui mini icon button q-btn-ghost q-cron-run-btn" data-id="' + esc(j.id) + '" data-name="' + esc(j.name) + '" title="' + esc(tr('settings.cron_run_tip', 'Run task now')) + '" aria-label="' + esc(tr('settings.cron_run_aria', { name: j.name }, 'Run scheduled task {name} now')) + '"><i data-lucide="play" class="q-icon q-icon-sm q-text-success"></i></button>' : '') +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-cron-edit-btn" data-id="' + esc(j.id) + '" title="' + esc(tr('settings.cron_edit_tip', 'Edit task')) + '" aria-label="' + esc(tr('settings.cron_edit_aria', { name: j.name }, 'Edit scheduled task {name}')) + '"><i data-lucide="pencil" class="q-icon q-icon-sm"></i></button>' +
          '    <button type="button" class="ui mini icon button q-btn-ghost q-cron-del-btn" data-id="' + esc(j.id) + '" data-name="' + esc(j.name) + '" title="' + esc(tr('settings.cron_del_tip', 'Delete task')) + '" aria-label="' + esc(tr('settings.cron_del_aria', { name: j.name }, 'Delete scheduled task {name}')) + '"><i data-lucide="trash-2" class="q-icon q-icon-sm q-text-danger"></i></button>' +
          '  </div></td>' +
          '</tr>'
        );
      })
      .join('');
    state.$root.find('#q-cron-tbody').html(
      cronRows ||
      '<tr><td colspan="5" style="text-align:center;padding:24px;color:var(--q-text-muted);">' +
      esc(tr('settings.cron_empty', { button: tr('settings.add_task', 'Add Task') }, 'No scheduled tasks yet. Click "{button}" to schedule built-in router actions or your own shell scripts.')) +
      '</td></tr>'
    );

    // Tab 4: Connectivity Watchdog (Watchcat)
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

    // Tab 6: Event Notifications

    // Tab 7: Kernel Sysctl & Packet Steering
    var sc = d.sysctl || {};
    state.$root.find('#q-sc-ctcur').text(
      tr('settings.sysctl_active_sessions', { count: fmt.number(sc.conntrackCount || 0) }, 'Active sessions: {count}')
    );
    var $scForm = state.$root.find('#q-sysctl-form');
    var scEditing = $scForm.length && $scForm[0].contains(document.activeElement);
    if (!scEditing) {
      $('#q-sc-ctmax').val(sc.conntrackMax || 131072);
      $('#q-sc-rpf-dd').dropdown('set selected', String(sc.rpFilter !== undefined ? sc.rpFilter : 2));
      $('#q-sc-psteer-dd').dropdown('set selected', sc.packetSteering || 'enabled');
      $('#q-sc-syncookies-chk').checkbox(sc.tcpSyncookies !== false ? 'set checked' : 'set unchecked');
      $('#q-sc-bcast-chk').checkbox(sc.icmpEchoIgnoreBroadcasts !== false ? 'set checked' : 'set unchecked');
      $('#q-sc-v4fwd-chk').checkbox('set checked');
      $('#q-sc-v6fwd-chk').checkbox(sc.ipv6Forwarding !== false ? 'set checked' : 'set unchecked');
    }

    if (Hive.icons) Hive.icons.render();
  }

  function cronDowName(d) {
    switch (String(d)) {
      case '0':
      case '7': return tr('common.day_sun', 'Sun');
      case '1': return tr('common.day_mon', 'Mon');
      case '2': return tr('common.day_tue', 'Tue');
      case '3': return tr('common.day_wed', 'Wed');
      case '4': return tr('common.day_thu', 'Thu');
      case '5': return tr('common.day_fri', 'Fri');
      case '6': return tr('common.day_sat', 'Sat');
      default: return String(d);
    }
  }

  function pad2(n) {
    var num = Math.max(0, Math.floor(Number(n) || 0));
    return num < 10 ? ('0' + num) : String(num);
  }

  function describeCronExpr(expr) {
    var parts = String(expr || '').trim().split(/\s+/);
    if (parts.length !== 5) return tr('settings.cron_desc_custom', 'Custom cron schedule');
    var m = parts[0], h = parts[1], dom = parts[2], mon = parts[3], dow = parts[4];
    var mInt = /^\d{1,2}$/.test(m) ? Number(m) : -1;
    var hInt = /^\d{1,2}$/.test(h) ? Number(h) : -1;
    if (/^\*\/\d+$/.test(m) && h === '*' && dom === '*' && mon === '*' && dow === '*') {
      var stepM = Number(m.slice(2));
      return tn('settings.cron_desc_every_min', stepM, null, 'Every minute', 'Every {count} minutes');
    }
    if (mInt >= 0 && h === '*' && dom === '*' && mon === '*' && dow === '*') {
      return tr('settings.cron_desc_hourly', { min: pad2(mInt) }, 'Hourly at :{min}');
    }
    if (mInt >= 0 && /^\*\/\d+$/.test(h) && dom === '*' && mon === '*' && dow === '*') {
      var stepH = Number(h.slice(2));
      return tn('settings.cron_desc_every_hours', stepH, { min: pad2(mInt) }, 'Every {count} hour at :{min}', 'Every {count} hours at :{min}');
    }
    if (mInt >= 0 && hInt >= 0 && dom === '*' && mon === '*' && dow === '*') {
      return tr('settings.cron_desc_daily', { time: pad2(hInt) + ':' + pad2(mInt) }, 'Every day at {time}');
    }
    if (mInt >= 0 && hInt >= 0 && dom === '*' && mon === '*' && /^[0-7](,[0-7])*$/.test(dow)) {
      var labels = dow.split(',').map(cronDowName);
      return tr('settings.cron_desc_weekly', { days: labels.join(', '), time: pad2(hInt) + ':' + pad2(mInt) }, 'Every {days} at {time}');
    }
    if (mInt >= 0 && hInt >= 0 && /^\d{1,2}$/.test(dom) && mon === '*' && dow === '*') {
      return tr('settings.cron_desc_monthly', { day: Number(dom), time: pad2(hInt) + ':' + pad2(mInt) }, 'Monthly on day {day} at {time}');
    }
    return tr('settings.cron_desc_custom', 'Custom cron schedule');
  }

  function setCronDowChips(dows) {
    var set = {};
    (dows || []).forEach(function (d) { set[String(d === '7' ? '0' : d)] = true; });
    $('#q-cron-weekdays .q-weekday-chip').each(function () {
      var $c = $(this);
      var on = Boolean(set[$c.attr('data-dow')]);
      $c.toggleClass('is-active', on).attr('aria-checked', String(on));
    });
  }

  function readCronDowChips() {
    var out = [];
    $('#q-cron-weekdays .q-weekday-chip.is-active').each(function () {
      out.push($(this).attr('data-dow'));
    });
    return out;
  }

  function syncCronBuilderVisibility(freq) {
    var f = String(freq || $('#q-cron-freq').val() || 'daily');
    $('#q-cron-time-wrap').prop('hidden', !(f === 'daily' || f === 'weekly' || f === 'monthly'));
    $('#q-cron-min-int-wrap').prop('hidden', f !== 'every_minutes');
    $('#q-cron-hr-int-wrap').prop('hidden', f !== 'every_hours');
    $('#q-cron-at-min-wrap').prop('hidden', f !== 'hourly');
    $('#q-cron-days-wrap').prop('hidden', f !== 'weekly');
    $('#q-cron-dom-wrap').prop('hidden', f !== 'monthly');
    $('#q-cron-sched-field').prop('hidden', f !== 'custom');
  }

  function updateCronFromBuilder() {
    var f = String($('#q-cron-freq').val() || 'daily');
    syncCronBuilderVisibility(f);
    var expr = '';
    if (f === 'custom') {
      expr = $.trim($('#q-cron-sched').val()).replace(/\s+/g, ' ');
    } else if (f === 'every_minutes') {
      var stepM = Math.max(1, Math.min(59, Math.round(Number($('#q-cron-min-int').val()) || 30)));
      expr = '*/' + stepM + ' * * * *';
    } else if (f === 'hourly') {
      var atM = Math.max(0, Math.min(59, Math.round(Number($('#q-cron-at-min').val()) || 0)));
      expr = atM + ' * * * *';
    } else if (f === 'every_hours') {
      var stepH = Math.max(1, Math.min(23, Math.round(Number($('#q-cron-hr-int').val()) || 6)));
      expr = '0 */' + stepH + ' * * *';
    } else {
      var tVal = String($('#q-cron-time').val() || '04:00');
      var tp = tVal.split(':');
      var hh = Math.max(0, Math.min(23, Number(tp[0]) || 0));
      var mm = Math.max(0, Math.min(59, Number(tp[1]) || 0));
      if (f === 'daily') {
        expr = mm + ' ' + hh + ' * * *';
      } else if (f === 'weekly') {
        var dows = readCronDowChips();
        if (!dows.length) {
          dows = ['0'];
          setCronDowChips(dows);
        }
        expr = mm + ' ' + hh + ' * * ' + dows.join(',');
      } else if (f === 'monthly') {
        var dom = Math.max(1, Math.min(28, Math.round(Number($('#q-cron-dom').val()) || 1)));
        expr = mm + ' ' + hh + ' ' + dom + ' * *';
      }
    }
    if (f !== 'custom') {
      $('#q-cron-sched').val(expr);
    }
    $('#q-cron-preview-text').text(describeCronExpr(expr));
    $('#q-cron-preview-expr').text(expr || '—');
  }

  function applyCronToBuilder(expr) {
    var clean = String(expr || '0 4 * * *').trim().replace(/\s+/g, ' ');
    var parts = clean.split(' ');
    var mode = 'custom';
    if (parts.length === 5) {
      var m = parts[0], h = parts[1], dom = parts[2], mon = parts[3], dow = parts[4];
      var mInt = /^\d{1,2}$/.test(m) ? Number(m) : -1;
      var hInt = /^\d{1,2}$/.test(h) ? Number(h) : -1;
      if (/^\*\/\d+$/.test(m) && h === '*' && dom === '*' && mon === '*' && dow === '*') {
        mode = 'every_minutes';
        $('#q-cron-min-int').val(Math.max(1, Math.min(59, Number(m.slice(2)) || 30)));
      } else if (mInt >= 0 && h === '*' && dom === '*' && mon === '*' && dow === '*') {
        mode = 'hourly';
        $('#q-cron-at-min').val(mInt);
      } else if (m === '0' && /^\*\/\d+$/.test(h) && dom === '*' && mon === '*' && dow === '*') {
        mode = 'every_hours';
        $('#q-cron-hr-int').val(Math.max(1, Math.min(23, Number(h.slice(2)) || 6)));
      } else if (mInt >= 0 && hInt >= 0 && dom === '*' && mon === '*' && dow === '*') {
        mode = 'daily';
        $('#q-cron-time').val(pad2(hInt) + ':' + pad2(mInt));
      } else if (mInt >= 0 && hInt >= 0 && dom === '*' && mon === '*' && /^[0-7](,[0-7])*$/.test(dow)) {
        mode = 'weekly';
        $('#q-cron-time').val(pad2(hInt) + ':' + pad2(mInt));
        setCronDowChips(dow.split(','));
      } else if (mInt >= 0 && hInt >= 0 && /^\d{1,2}$/.test(dom) && Number(dom) >= 1 && Number(dom) <= 28 && mon === '*' && dow === '*') {
        mode = 'monthly';
        $('#q-cron-time').val(pad2(hInt) + ':' + pad2(mInt));
        $('#q-cron-dom').val(Number(dom));
      }
    }
    $('#q-cron-sched').val(clean);
    $('#q-cron-freq-dd')
      .dropdown({ onChange: function () { updateCronFromBuilder(); } })
      .dropdown('set selected', mode);
    syncCronBuilderVisibility(mode);
    $('#q-cron-preview-text').text(describeCronExpr(clean));
    $('#q-cron-preview-expr').text(clean);
  }

  function syncCronTargetField(act) {
    var val = String(act || $('#q-cron-action').val() || '');
    var needsTarget = val === 'service_restart';
    var isCustom = val === 'custom_script';
    $('#q-cron-target-dd').toggleClass('disabled', !needsTarget);
    $('#q-cron-target-wrap').prop('hidden', isCustom);
    $('#q-cron-script-wrap').prop('hidden', !isCustom);
    if (isCustom && !$.trim($('#q-cron-script').val())) {
      $('#q-cron-script').val(CRON_SCRIPT_TEMPLATES.clean.script);
    }
  }

  function openCronModal(id) {
    state.editingCronId = id || null;
    var jobs = (state.data && state.data.cron && state.data.cron.jobs) || [];
    var j = id ? jobs.find(function (x) { return x.id === id; }) : null;

    $('#q-cron-heading').text(
      j
        ? tr('settings.cron_modal_edit_title', { name: j.name }, 'Edit Scheduled Task ({name})')
        : tr('settings.cron_modal_add_title', 'Add Scheduled Task')
    );
    $('#q-cron-name').val(j ? j.name : '');
    applyCronToBuilder(j ? j.schedule : '0 4 * * *');
    var act = j ? j.action : 'custom_script';
    $('#q-cron-script').val(j && j.script ? j.script : (act === 'custom_script' ? CRON_SCRIPT_TEMPLATES.clean.script : ''));
    $('#q-cron-action-dd')
      .dropdown({ onChange: syncCronTargetField })
      .dropdown('set selected', act);
    $('#q-cron-target-dd').dropdown('set selected', j && j.target ? j.target : 'netbee-dnsd');
    syncCronTargetField(act);
    $('#q-cron-enabled-chk').checkbox(!j || j.enabled ? 'set checked' : 'set unchecked');

    $('#q-cron-name-field, #q-cron-sched-field, #q-cron-script-wrap').removeClass('error');
    $('#q-cron-name-err, #q-cron-sched-err, #q-cron-script-err').attr('hidden', true);
    Hive.ui.openModal('#q-cron-modal');
    if (Hive.icons) Hive.icons.render($('#q-cron-modal')[0]);
  }

  function saveCronModal() {
    updateCronFromBuilder();
    var name = $.trim($('#q-cron-name').val());
    var schedule = $.trim($('#q-cron-sched').val()).replace(/\s+/g, ' ');
    var action = $('#q-cron-action').val() || 'wan_reconnect';
    var target = action === 'service_restart' ? ($('#q-cron-target').val() || 'netbee-dnsd') : '';
    var script = action === 'custom_script' ? ($('#q-cron-script').val() || '') : '';
    var enabled = $('#q-cron-enabled').is(':checked');

    var ok = true;
    $('#q-cron-name-field, #q-cron-sched-field, #q-cron-script-wrap').removeClass('error');
    $('#q-cron-name-err, #q-cron-sched-err, #q-cron-script-err').attr('hidden', true);

    if (!name || name.length > 64 || /[<>&"';`$]/.test(name)) {
      $('#q-cron-name-field').addClass('error');
      $('#q-cron-name-err').removeAttr('hidden');
      ok = false;
    }
    if (!validCronExpr(schedule)) {
      $('#q-cron-sched-field').addClass('error');
      $('#q-cron-sched-err').removeAttr('hidden');
      ok = false;
    }
    if (action === 'custom_script' && (!$.trim(script) || script.length > 16384)) {
      $('#q-cron-script-wrap').addClass('error');
      $('#q-cron-script-err').removeAttr('hidden');
      ok = false;
    }
    if (!ok) return;

    var $btn = $('#q-cron-save-btn');
    if ($btn.hasClass('loading')) return;
    $btn.addClass('loading disabled');

    var payload = { name: name, schedule: schedule, action: action, target: target, script: script, enabled: enabled };
    var req = state.editingCronId
      ? Hive.services.settings.updateCronJob(state.editingCronId, payload)
      : Hive.services.settings.addCronJob(payload);

    req
      .then(function () {
        $('#q-cron-modal').modal('hide');
        Hive.ui.notify({
          title: tr('settings.cron_saved_title', 'Scheduled Task Saved'),
          message: tr('settings.cron_saved_msg', 'Updated maintenance schedule and reloaded scheduler.'),
          type: 'success'
        });
        loadAndRender();
      })
      .catch(function (err) {
        Hive.ui.notify({
          title: tr('settings.cron_invalid_title', 'Invalid Schedule'),
          message: err.message || tr('settings.cron_save_err_msg', 'Failed to save cron job.'),
          type: 'error',
          displayTime: 4500
        });
      })
      .finally(function () {
        $btn.removeClass('loading disabled');
      });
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
        '    <p class="q-page-subtitle">' + esc(tr('settings.page_subtitle', 'Manage router identity, language, NTP time, system services, schedules, watchdog, and kernel tuning.')) + '</p>' +
        '  </div>' +
        '</div>' +

        '<div id="q-set-tabs-ctx">' +
        '  <div class="q-zone-tabs-bar">' +
        '    <div class="ui secondary pointing menu" data-tab-context="#q-set-tabs-ctx">' +
        '      <a class="item active" data-tab="general">' + esc(tr('settings.tab_general', 'Time & Identity')) + '</a>' +
        '      <a class="item" data-tab="daemons">' + esc(tr('settings.tab_daemons', 'System Daemons')) + ' <span class="ui label q-mono" data-set-count="daemons">0</span></a>' +
        '      <a class="item" data-tab="cron">' + esc(tr('settings.tab_cron', 'Scheduled Tasks')) + ' <span class="ui label q-mono" data-set-count="cron">0</span></a>' +
        '      <a class="item" data-tab="watchdog">' + esc(tr('settings.tab_watchdog', 'Connectivity Watchdog')) + '</a>' +
        '      <a class="item" data-tab="ddns">' + esc(tr('settings.tab_ddns', 'Dynamic DNS (DDNS)')) + '</a>' +
        '      <a class="item" data-tab="sysctl">' + esc(tr('settings.tab_sysctl', 'Kernel Tuning')) + '</a>' +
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

        // Interface Language & Region Card (On-Demand GitHub LTR Packs)
        '    <div class="q-card" id="q-lang-card" style="margin-bottom:var(--q-space-4);">' +
        '      <div class="q-card-header">' +
        '        <div><h2 class="q-card-title"><i data-lucide="globe" class="q-icon q-text-accent"></i><span>' + esc(tr('i18n.card_title', 'Interface Language')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('i18n.card_subtitle', 'English is built in for offline use. Download additional LTR language packs on demand from GitHub — saved persistently on /data across firmware updates.')) + '</p></div>' +
        '        <span class="ui small label q-status-info q-mono" id="q-lang-active-badge">English</span>' +
        '      </div>' +
        '      <div class="ui warning message" id="q-lang-missing-banner" hidden style="margin-top:0;margin-bottom:var(--q-space-3);font-size:12.5px;"></div>' +
        '      <div style="margin-bottom:var(--q-space-4);">' +
        '        <div class="q-text-muted" style="font-size:11.5px;font-weight:600;text-transform:uppercase;letter-spacing:0.05em;margin-bottom:8px;">' + esc(tr('i18n.installed_heading', 'Installed Languages')) + '</div>' +
        '        <div id="q-lang-installed-list" style="display:flex;flex-direction:column;gap:8px;"></div>' +
        '      </div>' +
        '      <div style="padding-top:var(--q-space-3);border-top:1px solid var(--q-border-subtle);">' +
        '        <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:10px;">' +
        '          <div class="q-text-muted" style="font-size:11.5px;font-weight:600;text-transform:uppercase;letter-spacing:0.05em;">' + esc(tr('i18n.catalog_heading', 'Available on GitHub (LTR)')) + '</div>' +
        '          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">' +
        '            <div class="ui mini icon input" style="width:190px;"><input type="search" id="q-lang-search" placeholder="' + esc(tr('i18n.filter_placeholder', 'Filter languages…')) + '" data-q-no-dirty><i class="search icon"></i></div>' +
        '            <button type="button" class="ui mini secondary button" id="q-lang-check-btn"><i data-lucide="refresh-cw" class="q-icon q-icon-xs"></i><span>' + esc(tr('i18n.check_catalog', 'Check for Languages / Updates')) + '</span></button>' +
        '          </div>' +
        '        </div>' +
        '        <div id="q-lang-catalog-wrap"></div>' +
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

        // Tab 3: Scheduled Tasks
        '  <div class="ui tab q-tab-plain" data-tab="cron">' +
        '    <div class="q-card">' +
        '      <div class="q-card-header">' +
        '        <div><h2 class="q-card-title">' + esc(tr('settings.cron_title', 'Automated Maintenance & Custom Scripts')) + '</h2><p class="q-card-subtitle">' + esc(tr('settings.cron_sub', 'Schedule built-in router actions or your own POSIX shell scripts with syntax validation and instant test execution.')) + '</p></div>' +
        '        <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">' +
        '          <span class="ui label q-mono" id="q-cron-daemon-badge">—</span>' +
        '          <button type="button" class="ui primary small button" id="q-cron-add-btn"><i data-lucide="plus" class="q-icon q-icon-sm"></i><span>' + esc(tr('settings.add_task', 'Add Task')) + '</span></button>' +
        '        </div>' +
        '      </div>' +
        '      <div class="q-table-wrap"><table class="ui selectable striped table"><thead><tr><th>' + esc(tr('settings.col_task_name', 'Task Name')) + '</th><th style="width:210px;">' + esc(tr('settings.col_schedule', 'Schedule')) + '</th><th>' + esc(tr('settings.col_action', 'Action')) + '</th><th style="width:100px;">' + esc(tr('common.status', 'Status')) + '</th><th style="width:118px;">' + esc(tr('common.actions', 'Actions')) + '</th></tr></thead><tbody id="q-cron-tbody"></tbody></table></div>' +
        '      <div id="q-cron-run-panel" style="margin-top:var(--q-space-4);padding-top:var(--q-space-3);border-top:1px solid var(--q-border-subtle);" hidden>' +
        '        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px;flex-wrap:wrap;">' +
        '          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;"><strong id="q-cron-run-title">' + esc(tr('settings.cron_run_last_output', 'Last Execution Output')) + '</strong><span class="ui mini label q-mono" id="q-cron-run-badge">—</span></div>' +
        '          <button type="button" class="ui mini icon button q-btn-ghost" id="q-cron-run-close" aria-label="' + esc(tr('settings.cron_run_hide_aria', 'Hide output')) + '"><i data-lucide="x" class="q-icon q-icon-sm"></i></button>' +
        '        </div>' +
        '        <pre class="q-code-block" id="q-cron-run-output" style="max-height:220px;margin:0;"></pre>' +
        '      </div>' +
        '    </div>' +
        '  </div>' +

        // Tab 4: Connectivity Watchdog (Watchcat)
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
        '        <div class="field" id="q-ddns-zone-wrap" hidden>' +
        '          <label for="q-ddns-zone-id">' + esc(tr('settings.ddns_zone_id_label', 'Cloudflare Zone ID')) + '</label>' +
        '          <input id="q-ddns-zone-id" type="text" class="q-mono" placeholder="' + esc(tr('settings.ddns_zone_id_placeholder', '32-character Cloudflare Zone ID')) + '">' +
        '        </div>' +
        '        <div class="field" id="q-ddns-user-wrap" hidden>' +
        '          <label for="q-ddns-username">' + esc(tr('settings.ddns_username_label', 'No-IP Username / Email')) + '</label>' +
        '          <input id="q-ddns-username" type="text" class="q-mono" placeholder="user@example.com">' +
        '        </div>' +
        '        <div class="field" id="q-ddns-custom-wrap" hidden>' +
        '          <label for="q-ddns-custom-url">' + esc(tr('settings.ddns_custom_url_label', 'Custom HTTPS Update URL (use {ip} placeholder)')) + '</label>' +
        '          <input id="q-ddns-custom-url" type="url" class="q-mono" placeholder="https://example.com/nic/update?myip={ip}&amp;token=SECRET">' +
        '        </div>' +
        '        <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:16px;">' +
        '          <div class="ui toggle checkbox" id="q-ddns-enabled-chk"><input type="checkbox" id="q-ddns-enabled"><label for="q-ddns-enabled">' + esc(tr('settings.ddns_enabled_label', 'Enable background Dynamic DNS updates')) + '</label></div>' +
        '          <button type="submit" class="ui primary small button" id="q-ddns-save-btn">' + esc(tr('settings.ddns_save', 'Save & Apply DDNS')) + '</button>' +
        '        </div>' +
        '      </form>' +
        '    </div>' +
        '  </div>' +


        // Tab 7: Kernel Tuning & Power
        '  <div class="ui tab q-tab-plain" data-tab="sysctl">' +
        '    <div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '      <div class="q-card-header"><div><h2 class="q-card-title"><i data-lucide="terminal" class="q-icon q-text-accent"></i><span>' + esc(tr('settings.sysctl_title', 'Router Kernel Parameters & Multi-Core Packet Steering')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('settings.sysctl_sub', 'Connection tracking table capacity, anti-spoofing reverse-path validation, and multi-core RPS/XPS packet steering applied immediately and persisted across reboots.')) + '</p></div></div>' +
        '      <form class="ui form" id="q-sysctl-form" novalidate>' +
        '        <div class="three fields">' +
        '          <div class="field">' +
        '            <label for="q-sc-ctmax">' + esc(tr('settings.sysctl_ctmax_label', 'Max Conntrack Entries (4096 – 1048576)')) + ' <button type="button" class="q-help-tip" data-q-popup data-content="' + esc(tr('settings.sysctl_ctmax_help', 'Maximum simultaneous stateful NAT/firewall connections tracked in RAM. 131072 is ideal for busy home gigabit networks.')) + '" aria-label="' + esc(tr('settings.sysctl_ctmax_help_aria', 'Help: Max Conntrack Entries')) + '">?</button></label>' +
        '            <input id="q-sc-ctmax" type="number" class="q-mono" min="4096" max="1048576" value="131072">' +
        '            <small class="q-text-muted q-mono" id="q-sc-ctcur"></small>' +
        '          </div>' +
        '          <div class="field">' +
        '            <label>' + esc(tr('settings.sysctl_rpf_label', 'Reverse Path Filtering (rp_filter)')) + '</label>' +
        '            <div class="ui fluid selection dropdown" id="q-sc-rpf-dd">' +
        '              <input type="hidden" id="q-sc-rpf" value="1"><i class="dropdown icon"></i><div class="text">' + esc(tr('settings.sysctl_rpf_strict_short', 'Strict (1)')) + '</div>' +
        '              <div class="menu">' +
        '                <div class="item" data-value="1">' + esc(tr('settings.sysctl_rpf_strict', '1 — Strict (Recommended anti-spoofing)')) + '</div>' +
        '                <div class="item" data-value="2">' + esc(tr('settings.sysctl_rpf_loose', '2 — Loose (Multi-WAN / asymmetric routes)')) + '</div>' +
        '                <div class="item" data-value="0">' + esc(tr('settings.sysctl_rpf_disabled', '0 — Disabled')) + '</div>' +
        '              </div>' +
        '            </div>' +
        '          </div>' +
        '          <div class="field">' +
        '            <label>' + esc(tr('settings.sysctl_psteer_label', 'Packet Steering (RPS / RFS / XPS)')) + ' <button type="button" class="q-help-tip" data-q-popup data-content="' + esc(tr('settings.sysctl_psteer_help', 'Spreads network packet processing across Raspberry Pi 5 CPU worker cores to keep throughput high and reduce latency spikes.')) + '" aria-label="' + esc(tr('settings.sysctl_psteer_help_aria', 'Help: Packet Steering')) + '">?</button></label>' +
        '            <div class="ui fluid selection dropdown" id="q-sc-psteer-dd">' +
        '              <input type="hidden" id="q-sc-psteer" value="enabled"><i class="dropdown icon"></i><div class="text">' + esc(tr('settings.sysctl_psteer_workers_short', 'Worker Cores (CPU1..3)')) + '</div>' +
        '              <div class="menu">' +
        '                <div class="item" data-value="enabled">' + esc(tr('settings.sysctl_psteer_enabled', 'Worker Cores CPU1..N-1 (Recommended RPi 5)')) + '</div>' +
        '                <div class="item" data-value="all_cpus">' + esc(tr('settings.sysctl_psteer_all', 'All CPU Cores CPU0..N-1 (Symmetric)')) + '</div>' +
        '                <div class="item" data-value="disabled">' + esc(tr('settings.sysctl_psteer_disabled', 'Disabled (Hardware IRQ Queue Only)')) + '</div>' +
        '              </div>' +
        '            </div>' +
        '          </div>' +
        '        </div>' +
        '        <div class="two fields">' +
        '          <div class="field"><div class="ui toggle checkbox" id="q-sc-syncookies-chk"><input type="checkbox" id="q-sc-syncookies"><label for="q-sc-syncookies">' + esc(tr('settings.sysctl_syncookies_label', 'TCP SYN Cookies (SYN flood protection)')) + '</label></div></div>' +
        '          <div class="field"><div class="ui toggle checkbox" id="q-sc-bcast-chk"><input type="checkbox" id="q-sc-bcast"><label for="q-sc-bcast">' + esc(tr('settings.sysctl_bcast_label', 'Ignore ICMP Broadcast Echoes (Smurf protection)')) + '</label></div></div>' +
        '        </div>' +
        '        <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:16px;">' +
        '          <div style="display:flex;gap:24px;flex-wrap:wrap;">' +
        '            <div class="ui toggle disabled checkbox" id="q-sc-v4fwd-chk" title="' + esc(tr('settings.sysctl_v4fwd_tip', 'Required for router LAN-to-WAN forwarding')) + '"><input type="checkbox" id="q-sc-v4fwd" checked disabled><label for="q-sc-v4fwd">' + esc(tr('settings.sysctl_v4fwd_label', 'IPv4 Packet Forwarding')) + ' <span class="q-text-muted">(' + esc(tr('settings.sysctl_required', 'Required')) + ')</span></label></div>' +
        '            <div class="ui toggle checkbox" id="q-sc-v6fwd-chk"><input type="checkbox" id="q-sc-v6fwd"><label for="q-sc-v6fwd">' + esc(tr('settings.sysctl_v6fwd_label', 'IPv6 Packet Forwarding')) + ' <span class="q-text-muted">(' + esc(tr('settings.sysctl_v6fwd_hint_prefix', 'requires IPv6 enabled in')) + ' <a href="#/network/interfaces" style="text-decoration:underline;">' + esc(tr('settings.sysctl_v6fwd_interfaces_link', 'Interfaces')) + '</a>)</span></label></div>' +
        '          </div>' +
        '          <button type="submit" class="ui primary small button" id="q-sc-save-btn">' + esc(tr('settings.sysctl_save', 'Apply Kernel Parameters')) + '</button>' +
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
      $('#q-ddns-provider-dd').dropdown({ onChange: syncDdnsProviderFields });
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
      fetchLanguageCatalog(true);
    });
    $container.on('input.qSettings', '#q-lang-search', function () {
      state.i18nFilter = $(this).val() || '';
      renderLanguageSection();
    });
    $container.on('click.qSettings', '.q-lang-install-btn', function () {
      var $btn = $(this);
      var code = $btn.attr('data-code');
      if (!code || $btn.hasClass('loading')) return;
      $btn.addClass('loading disabled');
      Hive.services.i18n.install(code, true).then(function () {
        Hive.ui.notify({
          title: tr('i18n.installed_title', 'Language Pack Installed'),
          message: tr('i18n.reloading_msg', 'Applying selected language and reloading Hive…'),
          type: 'success',
          displayTime: 2500
        });
        window.setTimeout(function () {
          Hive.i18n.reloadWithLanguage();
        }, 400);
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
    $container.on('click.qSettings', '.q-lang-activate-btn', function () {
      var $btn = $(this);
      var code = $btn.attr('data-code');
      if (!code || $btn.hasClass('loading')) return;
      $btn.addClass('loading disabled');
      Hive.services.i18n.setActive(code).then(function () {
        Hive.i18n.reloadWithLanguage();
      }).catch(function (err) {
        $btn.removeClass('loading disabled');
        Hive.ui.notify({
          title: tr('i18n.switch_failed_title', 'Language Switch Failed'),
          message: (err && err.message) || tr('i18n.switch_failed_msg', 'Could not switch interface language.'),
          type: 'error'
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

    // Tab 3 Cron
    $container.on('click.qSettings', '#q-cron-add-btn', function () { openCronModal(null); });
    $container.on('click.qSettings', '.q-cron-edit-btn', function () { openCronModal($(this).attr('data-id')); });
    $container.on('click.qSettings', '#q-cron-run-close', function () {
      state.$root.find('#q-cron-run-panel').attr('hidden', true);
    });
    $container.on('click.qSettings', '.q-cron-run-btn', function () {
      var $btn = $(this);
      if ($btn.hasClass('loading')) return;
      var id = $btn.attr('data-id');
      var taskName = $btn.attr('data-name') || id;
      $btn.addClass('loading disabled');
      Hive.services.settings
        .runCronJob(id)
        .then(function (res) {
          if (!state.$root) return;
          var ok = Boolean(res && res.ok);
          var exitCode = res && res.exit_code !== undefined ? res.exit_code : (ok ? 0 : 1);
          var durMs = res && res.duration_ms !== undefined ? res.duration_ms : 0;
          var out = (res && res.output) ? res.output : tr('settings.cron_run_no_output', '(Completed with no stdout/stderr output)');
          state.$root.find('#q-cron-run-title').text(tr('settings.cron_run_output_title', { name: taskName }, 'Execution Output — {name}'));
          state.$root.find('#q-cron-run-badge')
            .attr('class', 'ui mini label q-mono ' + (ok ? 'q-status-success' : 'q-status-danger'))
            .text(tr('settings.cron_run_exit_badge', { code: exitCode, ms: durMs }, 'Exit {code} · {ms} ms'));
          state.$root.find('#q-cron-run-output').text(out);
          state.$root.find('#q-cron-run-panel').removeAttr('hidden');
          Hive.ui.notify({
            title: ok ? tr('settings.cron_run_ok_title', 'Task Executed Successfully') : tr('settings.cron_run_warn_title', 'Task Returned Non-Zero Exit'),
            message: tr('settings.cron_run_done_msg', { name: taskName, code: exitCode, ms: durMs }, '{name} finished with exit code {code} ({ms} ms).'),
            type: ok ? 'success' : 'warning'
          });
        })
        .catch(function (err) {
          Hive.ui.notify({
            title: tr('settings.cron_run_err_title', 'Task Execution Failed'),
            message: (err && err.message) || tr('settings.cron_run_err_msg', 'Could not execute scheduled task.'),
            type: 'error',
            displayTime: 4500
          });
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });
    $container.on('click.qSettings', '.q-cron-del-btn', function () {
      var id = $(this).attr('data-id');
      var taskName = $(this).attr('data-name') || id;
      Hive.ui.confirm({
        title: tr('settings.cron_del_confirm_title', 'Delete Scheduled Task?'),
        message: tr('settings.cron_del_confirm_msg', { name: taskName }, 'Permanently remove scheduled task "{name}"?'),
        confirmText: tr('settings.cron_del_confirm_btn', 'Delete Task'),
        danger: true,
        onConfirm: function () {
          Hive.services.settings
            .deleteCronJob(id)
            .then(function () {
              Hive.ui.notify({
                title: tr('settings.cron_deleted_title', 'Scheduled Task Deleted'),
                message: tr('settings.cron_deleted_msg', { name: taskName }, 'Removed "{name}" from maintenance schedules.'),
                type: 'warning'
              });
              loadAndRender();
            })
            .catch(function (err) {
              Hive.ui.notify({
                title: tr('settings.cron_del_err_title', 'Delete Failed'),
                message: err.message || tr('settings.cron_del_err_msg', 'Could not remove task.'),
                type: 'error'
              });
            });
        }
      });
    });

    // Tab 4 Watchdog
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


    // Tab 7 Sysctl, Packet Steering & Power
    $container.on('submit.qSettings', '#q-sysctl-form', function (e) {
      e.preventDefault();
      var ctMax = Number($('#q-sc-ctmax').val() || 131072);
      if (!Number.isInteger(ctMax) || ctMax < 4096 || ctMax > 1048576) {
        Hive.ui.notify({
          title: tr('settings.sysctl_invalid_ct_title', 'Invalid Conntrack Max'),
          message: tr('settings.sysctl_invalid_ct_msg', 'Enter an integer between 4096 and 1048576.'),
          type: 'error'
        });
        return;
      }
      var payload = {
        conntrack_max: ctMax,
        rp_filter: Number($('#q-sc-rpf').val() || 1),
        packet_steering: $('#q-sc-psteer').val() || 'enabled',
        tcp_syncookies: $('#q-sc-syncookies').is(':checked'),
        icmp_echo_ignore_broadcasts: $('#q-sc-bcast').is(':checked'),
        ipv4_forwarding: $('#q-sc-v4fwd').is(':checked'),
        ipv6_forwarding: $('#q-sc-v6fwd').is(':checked')
      };

      function submitSysctl() {
        var $btn = $('#q-sc-save-btn');
        $btn.addClass('loading disabled');
        Hive.services.settings
          .saveSysctl(payload)
          .then(function () {
            Hive.ui.notify({
              title: tr('settings.sysctl_applied_title', 'Kernel & Steering Applied'),
              message: tr('settings.sysctl_applied_msg', 'Kernel networking and multi-core packet steering parameters updated.'),
              type: 'success'
            });
            loadAndRender();
          })
          .catch(function (err) {
            Hive.ui.notify({
              title: tr('settings.sysctl_err_title', 'Sysctl Error'),
              message: err.message || tr('settings.sysctl_err_msg', 'Failed to apply sysctl parameters.'),
              type: 'error'
            });
          })
          .finally(function () {
            if (state.$root) $btn.removeClass('loading disabled');
          });
      }

      if (!payload.ipv4_forwarding) {
        Hive.ui.confirm({
          title: tr('settings.sysctl_v4_confirm_title', 'Disable IPv4 Routing?'),
          message: tr('settings.sysctl_v4_confirm_msg', 'Turning off IPv4 Packet Forwarding immediately stops all home LAN devices from reaching the internet and persists across reboots. Are you sure?'),
          confirmText: tr('settings.sysctl_v4_confirm_btn', 'Disable IPv4 Forwarding'),
          danger: true,
          onConfirm: submitSysctl
        });
        return;
      }
      submitSysctl();
    });

    $container.on('click.qSettings', '#q-pwr-reboot-btn', function () {
      state.pendingPowerAction = 'reboot';
      $('#q-power-heading').text(tr('settings.power_reboot_title', 'Reboot NetBee OS Router'));
      $('#q-power-desc').text(tr('settings.power_reboot_desc', 'Active LAN/WAN sessions will pause briefly (~25 seconds) while the Raspberry Pi 5 restarts.'));
      $('#q-power-confirm-btn').text(tr('settings.power_reboot_btn', 'Reboot Now'));
      Hive.ui.openModal('#q-power-modal');
    });

    $container.on('click.qSettings', '#q-pwr-halt-btn', function () {
      state.pendingPowerAction = 'poweroff';
      $('#q-power-heading').text(tr('settings.power_halt_title', 'Power Off NetBee OS Router'));
      $('#q-power-desc').text(tr('settings.power_halt_desc', 'Warning: Halting the appliance shuts down all network routing and SSH/Web access until physical power is cycled.'));
      $('#q-power-confirm-btn').text(tr('settings.power_halt_btn', 'Power Off'));
      Hive.ui.openModal('#q-power-modal');
    });

    $(document).on('click.qSettingsModal', '.q-cron-preset', function () {
      applyCronToBuilder($(this).attr('data-expr'));
    });
    $(document).on('click.qSettingsModal', '.q-cron-tpl-btn', function () {
      var tplKey = $(this).attr('data-tpl');
      var tpl = CRON_SCRIPT_TEMPLATES[tplKey];
      if (!tpl) return;
      $('#q-cron-script').val(tpl.script);
      if (!$.trim($('#q-cron-name').val())) {
        $('#q-cron-name').val(cronTemplateName(tplKey) || tpl.name);
      }
      $('#q-cron-script-wrap').removeClass('error');
      $('#q-cron-script-err').attr('hidden', true);
    });
    $(document).on('input.qSettingsModal change.qSettingsModal', '#q-cron-time, #q-cron-min-int, #q-cron-hr-int, #q-cron-at-min, #q-cron-dom, #q-cron-sched', function () {
      updateCronFromBuilder();
    });
    $(document).on('click.qSettingsModal', '#q-cron-weekdays .q-weekday-chip', function () {
      var $c = $(this);
      var next = !$c.hasClass('is-active');
      $c.toggleClass('is-active', next).attr('aria-checked', String(next));
      updateCronFromBuilder();
    });
    $(document).on('keydown.qSettingsModal', '#q-cron-weekdays .q-weekday-chip', function (e) {
      if (e.key === ' ' || e.key === 'Enter') {
        e.preventDefault();
        $(this).trigger('click');
      }
    });
    $(document).on('click.qSettingsModal', '#q-cron-save-btn', saveCronModal);
    $(document).on('submit.qSettingsModal', '#q-cron-form', function (e) { e.preventDefault(); saveCronModal(); });

    $(document).on('click.qSettingsModal', '#q-power-confirm-btn', function () {
      var act = state.pendingPowerAction;
      $('#q-power-modal').modal('hide');
      if (act === 'reboot') {
        Hive.services.settings.reboot().then(function () {
          Hive.ui.showReconnectOverlay({
            title: tr('settings.power_rebooting_title', 'Router Is Rebooting'),
            message: tr('settings.power_rebooting_msg', 'NetBee OS is restarting (~25 seconds). This page will automatically reconnect once the router is back online.'),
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

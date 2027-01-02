/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2027 Y.A.C. (yalcer)
   Project: NetBeeRF (https://github.com/yalcer/NetBee)

   Hive — Dedicated First-Boot Setup Wizard (#/setup)
   4-Step Guided Onboarding: Security, Identity & Clock, WAN & Protection, Review
   ========================================================================== */
(function (window, $) {
  'use strict';

  var Hive = (window.Hive = window.Hive || {});

  function tr(k, params, fb) {
    return Hive.i18n ? Hive.i18n.t(k, params, fb) : (typeof params === 'string' ? params : (fb || k));
  }

  function getSteps() {
    return [
      { id: 0, kicker: tr('setup.step_1', 'Step 1'), label: tr('setup.step_security', 'Security'), icon: 'shield-check' },
      { id: 1, kicker: tr('setup.step_2', 'Step 2'), label: tr('setup.step_identity', 'Identity & Clock'), icon: 'clock' },
      { id: 2, kicker: tr('setup.step_3', 'Step 3'), label: tr('setup.step_wan', 'WAN & Protection'), icon: 'globe' },
      { id: 3, kicker: tr('setup.step_4', 'Step 4'), label: tr('setup.step_review', 'Review & Finish'), icon: 'sparkles' }
    ];
  }

  var state = {
    $root: null,
    mountToken: 0,
    redirectTimer: null,
    step: 0,
    maxVisited: 0,
    applying: false,
    completed: false,
    mustChangePassword: true,
    initial: {
      hostname: 'netbee',
      timezone: 'UTC',
      wan: null,
      ifaces: [],
      blockWanPing: false
    },
    form: {
      curPass: 'netbee',
      newPass: '',
      cfmPass: '',
      syncRootSsh: true,
      hostname: 'netbee',
      timezone: 'UTC',
      browserTzDetected: false,
      wanChoice: 'keep', // 'keep' | 'dhcp' | 'pppoe' | 'static'
      pppoeUser: '',
      pppoePass: '',
      staticIp: '',
      staticNetmask: '255.255.255.0',
      staticGateway: '',
      vlanEnabled: false,
      vlanId: 35,
      blockWanPing: false
    }
  };

  function esc(v) {
    return Hive.format && Hive.format.escapeHtml ? Hive.format.escapeHtml(v) : String(v || '');
  }

  function evaluatePasswordStrength(pw) {
    var s = String(pw || '');
    if (!s) return { pct: 0, cls: '', label: tr('setup.pw_not_set', 'Not set') };
    var score = 0;
    if (s.length >= 8) score += 1;
    if (s.length >= 12) score += 1;
    if (/[a-z]/.test(s) && /[A-Z]/.test(s)) score += 1;
    if (/\d/.test(s)) score += 1;
    if (/[^A-Za-z0-9]/.test(s)) score += 1;

    if (s.length < 8 || score <= 1) return { pct: 24, cls: '', label: tr('setup.pw_weak', 'Weak') };
    if (score === 2) return { pct: 50, cls: 'is-fair', label: tr('setup.pw_fair', 'Fair') };
    if (score === 3 || score === 4) return { pct: 78, cls: 'is-good', label: tr('setup.pw_strong', 'Strong') };
    return { pct: 100, cls: 'is-strong', label: tr('setup.pw_excellent', 'Excellent') };
  }

  function updatePasswordMeter() {
    var info = evaluatePasswordStrength($('#q-wiz-new-pass').val());
    $('#q-wiz-pw-fill')
      .attr('class', 'q-pw-meter-fill ' + info.cls)
      .css('width', info.pct + '%');
    $('#q-wiz-pw-label').text(info.label);
  }

  function showStepError(msg) {
    var $err = $('#q-wiz-error');
    if (!msg) {
      $err.attr('hidden', true).text('');
      return;
    }
    $err.text(msg).removeAttr('hidden');
  }

  function captureCurrentStepInputs() {
    if (state.step === 0) {
      state.form.curPass = $('#q-wiz-cur-pass').val() || '';
      state.form.newPass = $('#q-wiz-new-pass').val() || '';
      state.form.cfmPass = $('#q-wiz-cfm-pass').val() || '';
      state.form.syncRootSsh = $('#q-wiz-sync-root').is(':checked');
    } else if (state.step === 1) {
      state.form.hostname = $.trim($('#q-wiz-hostname').val() || 'netbee');
      state.form.timezone = $('#q-wiz-tz').val() || state.form.timezone || 'UTC';
    } else if (state.step === 2) {
      state.form.pppoeUser = $.trim($('#q-wiz-pppoe-user').val() || '');
      state.form.pppoePass = $('#q-wiz-pppoe-pass').val() || '';
      state.form.staticIp = $.trim($('#q-wiz-static-ip').val() || '');
      state.form.staticNetmask = $.trim($('#q-wiz-static-mask').val() || '255.255.255.0');
      state.form.staticGateway = $.trim($('#q-wiz-static-gw').val() || '');
      state.form.vlanEnabled = $('#q-wiz-vlan-en').is(':checked');
      state.form.vlanId = Number($('#q-wiz-vlan-id').val() || 35);
      state.form.blockWanPing = $('#q-wiz-wanping').is(':checked');
    }
  }

  function validateStep(stepIdx) {
    captureCurrentStepInputs();
    showStepError('');

    if (stepIdx === 0) {
      var changing = state.mustChangePassword || Boolean(state.form.newPass) || Boolean(state.form.cfmPass);
      if (changing) {
        if (!state.form.curPass) {
          showStepError(tr('setup.err_cur_pass', 'Enter your current administrator password (default: netbee).'));
          $('#q-wiz-cur-pass').trigger('focus');
          return false;
        }
        if (state.form.newPass.length < 8) {
          showStepError(tr('setup.err_new_pass_len', 'New administrator password must be at least 8 characters long.'));
          $('#q-wiz-new-pass').trigger('focus');
          return false;
        }
        if (state.form.newPass === 'netbee') {
          showStepError(tr('setup.err_default_pass', 'Please choose a new password different from the factory default.'));
          $('#q-wiz-new-pass').trigger('focus');
          return false;
        }
        if (state.form.newPass !== state.form.cfmPass) {
          showStepError(tr('setup.err_pass_mismatch', 'New password and confirmation do not match.'));
          $('#q-wiz-cfm-pass').trigger('focus');
          return false;
        }
      }
      return true;
    }

    if (stepIdx === 1) {
      var h = state.form.hostname;
      if (!h || h.indexOf('.') !== -1 || !(Hive.validators && Hive.validators.isHostname(h))) {
        showStepError(tr('setup.err_hostname', 'Enter a valid single-label RFC hostname (letters, digits, hyphens; e.g. netbee).'));
        $('#q-wiz-hostname').trigger('focus');
        return false;
      }
      return true;
    }

    if (stepIdx === 2) {
      if (state.form.wanChoice === 'pppoe') {
        if (!state.form.pppoeUser) {
          showStepError(tr('setup.err_pppoe_user', 'Enter your ISP PPPoE username, or switch back to DHCP / Keep Current.'));
          $('#q-wiz-pppoe-user').trigger('focus');
          return false;
        }
        if (!state.form.pppoePass && !(state.initial.wan && state.initial.wan.pppoe_user)) {
          showStepError(tr('setup.err_pppoe_pass', 'Enter your ISP PPPoE password.'));
          $('#q-wiz-pppoe-pass').trigger('focus');
          return false;
        }
      } else if (state.form.wanChoice === 'static') {
        var v = Hive.validators || {};
        if (!v.isIPv4 || !v.isIPv4(state.form.staticIp)) {
          showStepError(tr('setup.err_static_ip', 'Enter a valid Static WAN IPv4 address (e.g. 198.51.100.10).'));
          $('#q-wiz-static-ip').trigger('focus');
          return false;
        }
        if (!v.isIPv4(state.form.staticNetmask)) {
          showStepError(tr('setup.err_static_mask', 'Enter a valid IPv4 subnet mask (e.g. 255.255.255.0).'));
          $('#q-wiz-static-mask').trigger('focus');
          return false;
        }
        if (!v.isIPv4(state.form.staticGateway)) {
          showStepError(tr('setup.err_static_gw', 'Enter a valid Static WAN Gateway IPv4 address.'));
          $('#q-wiz-static-gw').trigger('focus');
          return false;
        }
      }
      if (state.form.wanChoice !== 'keep' && state.form.vlanEnabled && (!Number.isInteger(state.form.vlanId) || state.form.vlanId < 1 || state.form.vlanId > 4094)) {
        showStepError(tr('setup.err_vlan_id', '802.1Q VLAN ID must be an integer between 1 and 4094 (e.g. 35).'));
        $('#q-wiz-vlan-id').trigger('focus');
        return false;
      }
      return true;
    }

    return true;
  }

  function extractIPv4FromIface(ifc) {
    if (!ifc) return '';
    if (Array.isArray(ifc.addr_info)) {
      for (var i = 0; i < ifc.addr_info.length; i++) {
        var a = ifc.addr_info[i];
        if (a && a.family === 'inet' && a.local) {
          return a.prefixlen ? (a.local + '/' + a.prefixlen) : a.local;
        }
      }
    }
    if (Array.isArray(ifc.ipv4) && ifc.ipv4.length) return ifc.ipv4[0];
    return '';
  }

  function renderWanHardwareBanner() {
    var $box = $('#q-wiz-wan-status');
    if (!$box.length) return;
    var wanCfg = state.initial.wan || {};
    var wanDev = wanCfg.interface || 'eth1';
    var ifaces = state.initial.ifaces || [];
    var wanIf = ifaces.find(function (i) { return (i.ifname || i.name) === wanDev; });
    var lanIfObj = ifaces.find(function (i) { return i.role === 'lan'; }) || ifaces.find(function (i) { return (i.ifname || i.name) === 'eth0'; });
    var lanLabel = (lanIfObj && (lanIfObj.ifname || lanIfObj.name)) || 'eth0';
    var lanIpTxt = (extractIPv4FromIface(lanIfObj) || '192.168.10.1').split('/')[0];

    if (!wanIf) {
      $box.html(
        '<div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">' +
        '  <span class="ui mini label q-status-warning"><span class="q-status-dot is-warning"></span>' + esc(tr('setup.wan_no_adapter', 'No WAN Adapter')) + '</span>' +
        '  <span class="q-text-secondary" style="font-size:12.5px;">' + esc(tr('setup.wan_connect_nic', { dev: wanDev }, 'Connect a USB 3.0 or PCIe Ethernet NIC ({dev}) for internet uplink.')) + '</span>' +
        '</div>'
      );
      return;
    }

    var isUp = String(wanIf.operstate || '').toLowerCase() === 'up' || wanIf.link_detected === true || wanIf.carrier === true;
    var ipTxt = extractIPv4FromIface(wanIf) || tr('setup.wan_awaiting_lease', 'Awaiting lease');
    var speedTxt = wanIf.speed && wanIf.speed !== 'Unknown!' ? wanIf.speed : '';
    var curMode = String(wanCfg.mode || 'dhcp').toUpperCase();

    $box.html(
      '<div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">' +
      '  <span class="ui mini label ' + (isUp ? 'q-status-success' : 'q-status-warning') + '">' +
      '    <span class="q-status-dot ' + (isUp ? 'is-success' : 'is-warning') + '"></span>' +
      '    ' + esc(wanDev) + ' ' + esc(isUp ? tr('setup.wan_link_up', 'Link Up') : tr('setup.wan_link_down', 'Link Down')) +
      '  </span>' +
      '  <span class="q-mono" style="font-size:12.5px;color:var(--q-text);">' + esc(curMode) + ' · ' + esc(ipTxt) + (speedTxt ? (' · ' + esc(speedTxt)) : '') + '</span>' +
      '</div>' +
      '<span class="q-text-muted q-mono" style="font-size:11.5px;">LAN: ' + esc(lanLabel) + ' (' + esc(lanIpTxt) + ')</span>'
    );
  }

  function syncWanChoiceUI(immediate) {
    var choice = state.form.wanChoice || 'keep';
    state.$root.find('.q-setup-mode-card').each(function () {
      var val = $(this).attr('data-wan-choice');
      var sel = val === choice;
      $(this).toggleClass('is-selected', sel).attr('aria-pressed', String(sel));
    });
    Hive.ui.setCollapse('#q-wiz-pppoe-panel', choice === 'pppoe', immediate);
    Hive.ui.setCollapse('#q-wiz-static-panel', choice === 'static', immediate);
    Hive.ui.setCollapse('#q-wiz-vlan-panel', choice !== 'keep', immediate);
    Hive.ui.setCollapse('#q-wiz-vlan-id-wrap', $('#q-wiz-vlan-en').is(':checked'), immediate);
  }

  function renderReviewSummary() {
    var pwDescHtml = state.form.newPass
      ? (state.form.syncRootSsh
        ? esc(tr('setup.review_pw_synced', 'New Admin Password + root SSH Sync'))
        : (esc(tr('setup.review_pw_web_only', 'New Web Password')) + ' <span class="q-text-warning">(' + esc(tr('setup.review_pw_root_default_warn', 'root SSH remains default!')) + ')</span>'))
      : esc(tr('setup.review_pw_keep', 'Keep Existing Password'));

    var wanModeLabel = String((state.initial.wan && state.initial.wan.mode) || 'DHCP').toUpperCase();
    var vlanSuffix = state.form.vlanEnabled ? (' · ' + tr('setup.review_vlan_tag', { id: state.form.vlanId }, 'VLAN {id}')) : '';
    var wanDesc = tr('setup.review_wan_keep', { mode: wanModeLabel }, 'Keep Current ({mode})');
    if (state.form.wanChoice === 'dhcp') {
      wanDesc = ((state.initial.wan && state.initial.wan.ipv6_pd)
        ? tr('setup.review_wan_dhcp_v6', 'DHCP (Automatic IPv4 + IPv6-PD)')
        : tr('setup.review_wan_dhcp', 'DHCP (Automatic IPv4)')) + vlanSuffix;
    } else if (state.form.wanChoice === 'pppoe') {
      wanDesc = tr('setup.review_wan_pppoe', { user: state.form.pppoeUser }, 'PPPoE ({user})') + vlanSuffix;
    } else if (state.form.wanChoice === 'static') {
      wanDesc = tr('setup.review_wan_static', { ip: state.form.staticIp }, 'Static IPv4 ({ip})') + vlanSuffix;
    }

    var shieldDesc = state.form.blockWanPing
      ? tr('setup.review_shield_stealth', 'Stealth WAN Active (Drop WAN Ping)')
      : tr('setup.review_shield_standard', 'Standard ICMP Diagnostics Allowed');

    $('#q-wiz-summary').html(
      '<div class="q-setup-summary-item">' +
      '  <div class="q-setup-summary-k">' + esc(tr('setup.review_admin_access', 'Administrator Access')) + '</div>' +
      '  <div class="q-setup-summary-v">' + pwDescHtml + '</div>' +
      '</div>' +
      '<div class="q-setup-summary-item">' +
      '  <div class="q-setup-summary-k">' + esc(tr('setup.review_identity_clock', 'Appliance Identity & Clock')) + '</div>' +
      '  <div class="q-setup-summary-v"><span class="q-mono">' + esc(state.form.hostname) + '</span> · ' + esc(state.form.timezone) + '</div>' +
      '</div>' +
      '<div class="q-setup-summary-item">' +
      '  <div class="q-setup-summary-k">' + esc(tr('setup.review_wan_mode', 'WAN Uplink Mode')) + '</div>' +
      '  <div class="q-setup-summary-v">' + esc(wanDesc) + '</div>' +
      '</div>' +
      '<div class="q-setup-summary-item">' +
      '  <div class="q-setup-summary-k">' + esc(tr('setup.review_firewall', 'Perimeter Firewall')) + '</div>' +
      '  <div class="q-setup-summary-v">' + esc(shieldDesc) + '</div>' +
      '</div>'
    );
  }

  function goToStep(idx, animateDir) {
    var stepsLen = getSteps().length;
    var prevStep = state.step;
    state.step = Math.max(0, Math.min(stepsLen - 1, idx));
    if (state.step > state.maxVisited) state.maxVisited = state.step;
    showStepError('');

    var dirClass = '';
    if (animateDir !== false && state.step !== prevStep) {
      dirClass = state.step > prevStep ? 'is-enter-next' : 'is-enter-prev';
    }

    var pct = Math.round(((state.step + 1) / stepsLen) * 100);
    state.$root.find('#q-wiz-progress-fill').css('width', pct + '%');

    state.$root.find('.q-setup-step').each(function () {
      var sIdx = Number($(this).attr('data-step'));
      var isActive = sIdx === state.step;
      var isDone = sIdx < state.step;
      $(this)
        .toggleClass('is-active', isActive)
        .toggleClass('is-done', isDone)
        .prop('disabled', sIdx > state.maxVisited || state.applying)
        .attr('aria-current', isActive ? 'step' : 'false');
      var $num = $(this).find('.q-setup-step-num');
      $num.html(isDone ? '<i data-lucide="check" class="q-icon q-icon-xs"></i>' : String(sIdx + 1));
    });

    state.$root.find('.q-setup-pane').each(function () {
      var pIdx = Number($(this).attr('data-pane'));
      var $p = $(this);
      $p.removeClass('is-enter-next is-enter-prev');
      if (pIdx === state.step) {
        $p.prop('hidden', false);
        if (dirClass) {
          void this.offsetWidth;
          $p.addClass(dirClass);
        }
      } else {
        $p.prop('hidden', true);
      }
    });

    $('#q-wiz-back-btn').prop('hidden', state.step === 0 || state.completed);
    $('#q-wiz-next-btn').prop('hidden', state.step === stepsLen - 1 || state.completed);
    $('#q-wiz-finish-btn').prop('hidden', state.step !== stepsLen - 1 || state.completed);

    if (state.step === 2) {
      renderWanHardwareBanner();
      syncWanChoiceUI(true);
    } else if (state.step === 3) {
      renderReviewSummary();
    }

    if (Hive.icons) Hive.icons.render(state.$root[0]);
  }

  function redirectToDashboardAnimated(token) {
    if (!state.$root || token !== state.mountToken) return;
    $('#q-wiz-complete-banner').removeAttr('hidden');
    if (Hive.icons) Hive.icons.render($('#q-wiz-complete-banner')[0]);

    if (Hive.store && Hive.store.discardStaged) {
      Hive.store.discardStaged();
    }
    var refreshDone = (Hive.services && Hive.services.bootstrapAll)
      ? Hive.services.bootstrapAll().catch(function () {})
      : Promise.resolve();
    var minDelay = new Promise(function (resolve) {
      if (state.redirectTimer) window.clearTimeout(state.redirectTimer);
      state.redirectTimer = window.setTimeout(resolve, 950);
    });
    var maxWait = new Promise(function (resolve) {
      window.setTimeout(resolve, 4000);
    });

    Promise.all([minDelay, Promise.race([refreshDone, maxWait])]).then(function () {
      if (!state.$root || token !== state.mountToken) return;
      state.$root.find('.q-setup-shell').addClass('is-exiting');
      state.redirectTimer = window.setTimeout(function () {
        if (token !== state.mountToken) return;
        if (Hive.router) {
          Hive.router.navigate('/overview/system');
        }
      }, 320);
    });
  }

  function returnToDashboard() {
    if (state.mustChangePassword) return;
    if (Hive.router) {
      Hive.router.navigate('/overview/system');
    }
  }

  function setApplyTaskState(id, status, detail) {
    var $row = $('#q-wiz-task-' + id);
    if (!$row.length) return;
    $row.removeClass('is-running is-done is-error');
    var badge = '';
    if (status === 'running') {
      $row.addClass('is-running');
      badge = '<span class="ui mini label q-status-info">' + esc(tr('setup.task_applying', 'Applying...')) + '</span>';
    } else if (status === 'done') {
      $row.addClass('is-done');
      badge = '<span class="ui mini label q-status-success">' + esc(detail || tr('setup.task_done', 'Done')) + '</span>';
    } else if (status === 'error') {
      $row.addClass('is-error');
      badge = '<span class="ui mini label q-status-danger">' + esc(detail || tr('setup.task_failed', 'Failed')) + '</span>';
    } else {
      badge = '<span class="ui mini label">' + esc(tr('setup.task_queued', 'Queued')) + '</span>';
    }
    $row.find('.q-wiz-task-badge').html(badge);
  }

  function runApplyPipeline() {
    if (state.applying) return;
    captureCurrentStepInputs();
    showStepError('');
    if (state.mustChangePassword && (!state.form.newPass || state.form.newPass.length < 8 || state.form.newPass === 'netbee' || state.form.newPass !== state.form.cfmPass)) {
      goToStep(0);
      validateStep(0);
      return;
    }
    state.applying = true;
    var runToken = state.mountToken;

    var tasks = [];
    if (state.form.newPass) {
      tasks.push({
        id: 'password',
        label: state.form.syncRootSsh
          ? tr('setup.task_pw_sync', 'Update administrator password & sync root SSH')
          : tr('setup.task_pw_only', 'Update administrator password'),
        run: function () {
          return Hive.services.access.changeWebPassword({
            currentPassword: state.form.curPass,
            newPassword: state.form.newPass,
            syncRootSsh: state.form.syncRootSsh
          }).then(function (res) {
            state.mustChangePassword = false;
            state.form.curPass = state.form.newPass;
            state.form.newPass = '';
            state.form.cfmPass = '';
            if (state.$root) {
              state.$root.find('#q-wiz-cur-pass').val(state.form.curPass);
              state.$root.find('#q-wiz-new-pass, #q-wiz-cfm-pass').val('');
            }
            if (Hive.auth && typeof Hive.auth.clearMustChangePassword === 'function') {
              Hive.auth.clearMustChangePassword();
            }
            if (Hive.auth && typeof Hive.auth.setRootPasswordDefault === 'function') {
              var stillDef = (res && res.root_password_default !== undefined)
                ? Boolean(res.root_password_default)
                : (!state.form.syncRootSsh || Boolean(res && res.ssh_warning));
              Hive.auth.setRootPasswordDefault(stillDef);
            }
            if (Hive.shell && typeof Hive.shell.syncRouterHealthIndicators === 'function') {
              Hive.shell.syncRouterHealthIndicators();
            }
            if (res && res.ssh_warning) {
              Hive.ui.notify({
                title: tr('setup.ssh_sync_warn_title', 'SSH Sync Warning'),
                message: tr('setup.ssh_sync_warn_msg', { warning: res.ssh_warning }, 'Web password updated, but root SSH password sync reported: {warning}'),
                type: 'warning',
                displayTime: 6500
              });
            }
          });
        }
      });
    }

    if (state.form.hostname && state.form.hostname !== state.initial.hostname) {
      tasks.push({
        id: 'hostname',
        label: tr('setup.task_hostname', { hostname: state.form.hostname }, 'Set appliance hostname ({hostname})'),
        run: function () {
          return Hive.api.request('/system/hostname', {
            method: 'PUT',
            body: { hostname: state.form.hostname }
          });
        }
      });
    }

    if (state.form.timezone && state.form.timezone !== state.initial.timezone) {
      tasks.push({
        id: 'timezone',
        label: tr('setup.task_timezone', { tz: state.form.timezone }, 'Configure local timezone ({tz})'),
        run: function () {
          return Hive.api.request('/system/timezone', {
            method: 'PUT',
            body: { timezone: state.form.timezone }
          });
        }
      });
    }

    var armedRollback = false;
    if (state.form.blockWanPing !== state.initial.blockWanPing) {
      armedRollback = true;
      tasks.push({
        id: 'stealth',
        label: state.form.blockWanPing
          ? tr('setup.task_stealth_on', 'Enable Stealth WAN (drop WAN ping)')
          : tr('setup.task_stealth_off', 'Allow WAN ICMP ping'),
        run: function () {
          return Hive.api.request('/firewall/toggles', {
            method: 'PATCH',
            body: { block_wan_ping: state.form.blockWanPing }
          });
        }
      });
    }

    var currentWanMode = String((state.initial.wan && state.initial.wan.mode) || 'dhcp').toLowerCase();
    var initVlanOn = Boolean(state.initial.wan && (state.initial.wan.vlan_enabled || currentWanMode === 'ont_vlan'));
    var initVlanId = Number((state.initial.wan && state.initial.wan.vlan_id) || 0);
    var wanEdited = false;
    if (state.form.wanChoice === 'pppoe') {
      wanEdited = (currentWanMode !== 'pppoe' && currentWanMode !== 'ont_vlan') ||
        state.form.pppoeUser !== String((state.initial.wan && state.initial.wan.pppoe_user) || '') ||
        Boolean(state.form.pppoePass) ||
        Boolean(state.form.vlanEnabled) !== initVlanOn ||
        (state.form.vlanEnabled && Number(state.form.vlanId || 35) !== initVlanId);
    } else if (state.form.wanChoice === 'static') {
      wanEdited = true;
    } else if (state.form.wanChoice === 'dhcp') {
      wanEdited = currentWanMode !== 'dhcp' ||
        Boolean(state.form.vlanEnabled) !== initVlanOn ||
        (state.form.vlanEnabled && Number(state.form.vlanId || 35) !== initVlanId);
    }
    if (wanEdited) {
      armedRollback = true;
      var curWan = Object.assign({}, state.initial.wan || {});
      var wanPayload = {
        interface: curWan.interface || 'eth1',
        mode: state.form.wanChoice === 'pppoe' ? 'pppoe' : (state.form.wanChoice === 'static' ? 'static' : 'dhcp'),
        vlan_enabled: Boolean(state.form.vlanEnabled),
        vlan_id: state.form.vlanEnabled ? Number(state.form.vlanId || 35) : 0,
        pppoe_user: state.form.wanChoice === 'pppoe' ? state.form.pppoeUser : (curWan.pppoe_user || ''),
        pppoe_password: state.form.wanChoice === 'pppoe' ? state.form.pppoePass : '',
        static_ip: state.form.wanChoice === 'static' ? state.form.staticIp : (curWan.static_ip || ''),
        static_netmask: state.form.wanChoice === 'static' ? state.form.staticNetmask : (curWan.static_netmask || ''),
        static_gateway: state.form.wanChoice === 'static' ? state.form.staticGateway : (curWan.static_gateway || ''),
        mtu: state.form.wanChoice === 'pppoe' ? (Number(curWan.mtu) > 0 && Number(curWan.mtu) <= 1492 ? Number(curWan.mtu) : 1492) : (Number(curWan.mtu) || 1500),
        ipv6_pd: Boolean(curWan.ipv6_pd),
        peerdns: curWan.peerdns !== false,
        dns_servers: Array.isArray(curWan.dns_servers) ? curWan.dns_servers : [],
        mac_clone: curWan.mac_clone || '',
        pin_mac: curWan.pin_mac || ''
      };
      var wanTaskLabel = state.form.wanChoice === 'pppoe'
        ? (wanPayload.vlan_enabled
          ? tr('setup.task_wan_pppoe_vlan', { vlan: wanPayload.vlan_id }, 'Configure WAN PPPoE (VLAN {vlan})')
          : tr('setup.task_wan_pppoe', 'Configure WAN PPPoE'))
        : (state.form.wanChoice === 'static'
          ? (wanPayload.vlan_enabled
            ? tr('setup.task_wan_static_vlan', { ip: wanPayload.static_ip, vlan: wanPayload.vlan_id }, 'Configure Static WAN {ip} (VLAN {vlan})')
            : tr('setup.task_wan_static', { ip: wanPayload.static_ip }, 'Configure Static WAN {ip}'))
          : (wanPayload.vlan_enabled
            ? tr('setup.task_wan_dhcp_vlan', { vlan: wanPayload.vlan_id }, 'Configure WAN Automatic DHCP (VLAN {vlan})')
            : tr('setup.task_wan_dhcp', 'Configure WAN Automatic DHCP')));
      tasks.push({
        id: 'wan',
        label: wanTaskLabel,
        run: function () {
          return Hive.api.request('/network/wan', {
            method: 'PUT',
            body: wanPayload
          });
        }
      });
    }

    if (armedRollback) {
      tasks.push({
        id: 'confirm',
        label: tr('setup.task_confirm', 'Verify router connectivity & commit changes permanently'),
        run: function () {
          return Hive.api.request('/health', { method: 'GET' }).then(function () {
            return Hive.api.request('/system/confirm', { method: 'POST', body: {} });
          }).then(function () {
            if (window.dispatchEvent) {
              window.dispatchEvent(new CustomEvent('hive:pendingcommit', { detail: { active: false } }));
            }
          });
        }
      });
    }

    var $list = $('#q-wiz-apply-list');
    var runToken = state.mountToken;
    if (!tasks.length) {
      state.applying = false;
      state.completed = true;
      goToStep(3);
      redirectToDashboardAnimated(runToken);
      return;
    }

    $list.html(
      tasks.map(function (t, idx) {
        return (
          '<div class="q-setup-apply-row" id="q-wiz-task-' + esc(t.id) + '" style="animation-delay:' + (idx * 45) + 'ms;">' +
          '  <span>' + esc(t.label) + '</span>' +
          '  <span class="q-wiz-task-badge"><span class="ui mini label">' + esc(tr('setup.task_queued', 'Queued')) + '</span></span>' +
          '</div>'
        );
      }).join('')
    ).removeAttr('hidden');

    var $finishBtn = $('#q-wiz-finish-btn').addClass('loading disabled');
    $('#q-wiz-back-btn').prop('disabled', true);
    state.$root.find('.q-setup-step').prop('disabled', true);

    var chain = Promise.resolve();
    var hadError = false;
    tasks.forEach(function (t) {
      chain = chain.then(function () {
        if (hadError || !state.$root || runToken !== state.mountToken) return;
        setApplyTaskState(t.id, 'running');
        return t.run()
          .then(function () {
            if (!state.$root || runToken !== state.mountToken) return;
            setApplyTaskState(t.id, 'done', tr('setup.task_applied', 'Applied'));
          })
          .catch(function (err) {
            hadError = true;
            if (!state.$root || runToken !== state.mountToken) return;
            setApplyTaskState(t.id, 'error', tr('setup.task_error', 'Error'));
            showStepError((err && err.message) || tr('setup.task_failed_step', { label: t.label }, 'Failed step: {label}'));
          });
      });
    });

    chain.then(function () {
      state.applying = false;
      if (!state.$root || runToken !== state.mountToken) return;
      $finishBtn.removeClass('loading disabled');
      $('#q-wiz-back-btn').prop('disabled', false);
      if (hadError) {
        goToStep(state.step);
        return;
      }
      state.completed = true;
      goToStep(3);
      Hive.ui.notify({
        title: tr('setup.complete_toast_title', 'NetBeeRF Setup Complete'),
        message: tr('setup.complete_toast_msg', 'Your router is secured and ready. Opening Hive Dashboard...'),
        type: 'success',
        displayTime: 3500
      });
      redirectToDashboardAnimated(runToken);
    });
  }

  function renderSetupLangMenu(catalog) {
    var $menu = $('#q-wiz-lang-menu');
    if (!$menu.length) return;
    var meta = Hive.i18n && Hive.i18n.getMeta ? Hive.i18n.getMeta() : { code: 'en', installed: [{ code: 'en', name: 'English', native_name: 'English' }] };
    var cur = meta.code || 'en';
    var installed = Array.isArray(meta.installed) ? meta.installed : [{ code: 'en', name: 'English', native_name: 'English' }];
    var installedMap = {};
    var html = '<div class="header">' + esc(tr('shell.language_menu_title', 'Interface Language')) + '</div>';
    installed.forEach(function (l) {
      installedMap[l.code] = true;
      var active = l.code === cur;
      html += '<div class="item' + (active ? ' active selected' : '') + '" data-wiz-lang-use="' + esc(l.code) + '">' + esc(l.native_name || l.name || l.code) + (active ? ' ✓' : '') + '</div>';
    });
    html += '<div class="divider"></div>';
    var catEntries = catalog && !catalog.offline
      ? (Array.isArray(catalog.available) ? catalog.available : (Array.isArray(catalog.languages) ? catalog.languages : null))
      : null;
    if (catEntries) {
      var downloadable = catEntries.filter(function (l) { return !installedMap[l.code]; });
      if (downloadable.length) {
        html += '<div class="header">' + esc(tr('setup.lang_download_hdr', 'Download from GitHub')) + '</div>';
        downloadable.forEach(function (l) {
          html += '<div class="item" data-wiz-lang-install="' + esc(l.code) + '"><i data-lucide="download" class="q-icon q-icon-xs"></i><span>' + esc(l.native_name || l.name) + ' (' + Number(l.coverage || 0) + '%)</span></div>';
        });
      } else {
        html += '<div class="disabled item">' + esc(tr('setup.lang_all_installed', 'All catalog languages installed')) + '</div>';
      }
    } else if (catalog && catalog.offline) {
      html += '<div class="disabled item" style="white-space:normal;max-width:220px;font-size:12px;">' + esc(tr('setup.lang_offline_hint', 'More languages can be downloaded in Settings once WAN is connected.')) + '</div>';
    } else {
      html += '<div class="item" id="q-wiz-lang-browse"><i data-lucide="download-cloud" class="q-icon q-icon-xs"></i><span>' + esc(tr('setup.lang_browse', 'Download more languages…')) + '</span></div>';
    }
    $menu.html(html);
    if (Hive.icons) Hive.icons.render($menu[0]);
  }

  function renderWizardHtml() {
    var curLangCode = (Hive.i18n && Hive.i18n.getLang ? Hive.i18n.getLang() : 'en').toUpperCase();
    var st = Hive.store ? Hive.store.getState() : {};
    var lanIface = (st.lanConfig && st.lanConfig.interface) || 'eth0';
    var lanIp = (st.lanConfig && st.lanConfig.ip) || '192.168.10.1';
    var wanIface = (st.wanConfig && st.wanConfig.interface) || 'eth1';
    var stepButtons = getSteps().map(function (s, idx) {
      return (
        '<button type="button" class="q-setup-step' + (idx === 0 ? ' is-active' : '') + '" data-step="' + s.id + '"' + (idx > 0 ? ' disabled' : '') + '>' +
        '  <span class="q-setup-step-num">' + (idx + 1) + '</span>' +
        '  <span class="q-setup-step-meta">' +
        '    <span class="q-setup-step-kicker">' + esc(s.kicker) + '</span>' +
        '    <span class="q-setup-step-label">' + esc(s.label) + '</span>' +
        '  </span>' +
        '</button>'
      );
    }).join('');

    var pwHint = state.mustChangePassword
      ? esc(tr('setup.pw_hint_required', 'Set a strong administrator password to replace the factory default (netbee) before exposing your router to daily LAN traffic.'))
      : esc(tr('setup.pw_hint_optional', 'Your default password is already updated. You may optionally rotate it here, or click Next to continue.'));

    return (
      '<div class="q-setup-shell">' +
      '  <div class="q-setup-topbar">' +
      '    <div class="q-setup-brand">' +
      '      <svg viewBox="0 0 36 36" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">' +
      '        <rect x="0.75" y="0.75" width="34.5" height="34.5" rx="8.25" fill="var(--q-primary-soft)" stroke="var(--q-primary-border)" stroke-width="1.5"/>' +
      '        <polygon points="18,7.2 23.4,10.3 23.4,16.5 18,19.6 12.6,16.5 12.6,10.3" fill="var(--q-sidebar)" stroke="var(--q-primary)" stroke-width="1.8" stroke-linejoin="round"/>' +
      '        <polygon points="12.6,16.5 18,19.6 18,25.8 12.6,28.9 7.2,25.8 7.2,19.6" fill="var(--q-sidebar)" stroke="var(--q-accent)" stroke-width="1.6" stroke-linejoin="round" stroke-opacity="0.9"/>' +
      '        <polygon points="23.4,16.5 28.8,19.6 28.8,25.8 23.4,28.9 18,25.8 18,19.6" fill="var(--q-sidebar)" stroke="var(--q-primary)" stroke-width="1.6" stroke-linejoin="round" stroke-opacity="0.9"/>' +
      '        <circle cx="18" cy="13.4" r="2.1" fill="var(--q-primary)"/>' +
      '        <circle cx="18" cy="19.6" r="1.7" fill="var(--q-accent)"/>' +
      '      </svg>' +
      '      <div>' +
      '        <div class="q-setup-brand-title">' + esc(tr('setup.brand_title', 'NetBeeRF Setup')) + '</div>' +
      '        <div class="q-setup-brand-sub">' + esc(tr('setup.brand_sub', 'Raspberry Pi 5 Home Firewall & Router')) + '</div>' +
      '      </div>' +
      '    </div>' +
      '    <div class="q-setup-topbar-actions">' +
      '      <div class="ui top right pointing dropdown q-header-dropdown" id="q-wiz-lang-dd" data-q-manual-init>' +
      '        <button type="button" class="ui small button q-btn-ghost" aria-label="' + esc(tr('shell.switch_language_aria', 'Switch interface language')) + '" style="display:inline-flex;align-items:center;gap:6px;">' +
      '          <i data-lucide="globe" class="q-icon q-icon-sm"></i>' +
      '          <span class="q-mono" style="font-size:12px;">' + esc(curLangCode) + '</span>' +
      '        </button>' +
      '        <div class="menu" id="q-wiz-lang-menu"></div>' +
      '      </div>' +
      '      <button type="button" class="ui small icon button q-btn-ghost q-theme-toggle" data-q-theme-toggle aria-label="' + esc(tr('shell.switch_theme', 'Switch theme')) + '" title="' + esc(tr('shell.switch_theme_tip', 'Switch theme (Alt+T)')) + '">' +
      '        <i data-lucide="sun" class="q-icon q-icon-md q-theme-icon-light"></i>' +
      '        <i data-lucide="moon" class="q-icon q-icon-md q-theme-icon-dark"></i>' +
      '      </button>' +
      (state.mustChangePassword
        ? '      <span class="ui small label q-status-warning q-mono"><span class="q-status-dot is-warning"></span>' + esc(tr('setup.initial_required', 'Initial Setup Required')) + '</span>'
        : '      <button type="button" class="ui small secondary button" id="q-setup-back-dash-btn"><span>' + esc(tr('setup.back_to_dashboard', 'Back to Dashboard')) + '</span><i data-lucide="arrow-right" class="q-icon q-icon-sm"></i></button>') +
      '    </div>' +
      '  </div>' +

      '  <div class="q-setup-card">' +
      '    <nav class="q-setup-stepper" aria-label="' + esc(tr('setup.steps_aria', 'Setup steps')) + '">' + stepButtons + '</nav>' +
      '    <div class="q-setup-progress-track" aria-hidden="true"><div class="q-setup-progress-fill" id="q-wiz-progress-fill"></div></div>' +

      '    <div class="q-setup-body">' +
      '      <div class="ui negative message" id="q-wiz-error" hidden style="margin-top:0;margin-bottom:16px;"></div>' +

      // Step 1: Security & Password
      '      <div class="q-setup-pane" data-pane="0">' +
      '        <div class="q-setup-pane-head">' +
      '          <h1 class="q-setup-pane-title"><i data-lucide="shield-check" class="q-icon q-text-accent"></i><span>' + esc(tr('setup.pane1_title', 'Secure Administrator Access')) + '</span></h1>' +
      '          <p class="q-setup-pane-desc">' + pwHint + '</p>' +
      '        </div>' +
      '        <div class="ui form">' +
      '          <div class="field">' +
      '            <label for="q-wiz-cur-pass">' + esc(tr('setup.cur_pass_label', 'Current Password')) + '</label>' +
      '            <input id="q-wiz-cur-pass" type="password" autocomplete="current-password" placeholder="' + esc(tr('setup.cur_pass_placeholder', 'Default: netbee')) + '">' +
      '          </div>' +
      '          <div class="two fields">' +
      '            <div class="field">' +
      '              <label for="q-wiz-new-pass">' + esc(tr('setup.new_pass_label', 'New Administrator Password')) + '</label>' +
      '              <input id="q-wiz-new-pass" type="password" autocomplete="new-password" placeholder="' + esc(tr('setup.new_pass_placeholder', 'Minimum 8 characters')) + '">' +
      '              <div class="q-pw-meter"><div class="q-pw-meter-track"><div class="q-pw-meter-fill" id="q-wiz-pw-fill"></div></div><span class="q-pw-meter-label" id="q-wiz-pw-label">' + esc(tr('setup.pw_not_set', 'Not set')) + '</span></div>' +
      '            </div>' +
      '            <div class="field">' +
      '              <label for="q-wiz-cfm-pass">' + esc(tr('setup.cfm_pass_label', 'Confirm New Password')) + '</label>' +
      '              <input id="q-wiz-cfm-pass" type="password" autocomplete="new-password" placeholder="' + esc(tr('setup.cfm_pass_placeholder', 'Repeat new password')) + '">' +
      '            </div>' +
      '          </div>' +
      '          <div class="q-setup-subpanel" style="margin-bottom:0;">' +
      '            <div class="ui toggle checkbox" id="q-wiz-sync-root-chk">' +
      '              <input type="checkbox" id="q-wiz-sync-root" checked>' +
      '              <label for="q-wiz-sync-root">' + esc(tr('setup.sync_root_label', 'Also synchronize root SSH & console password (recommended)')) + '</label>' +
      '            </div>' +
      '            <div class="q-collapse q-collapse-mt-sm" id="q-wiz-root-warn" aria-hidden="true" inert><div class="q-collapse-inner">' +
      '              <div class="ui visible warning message" style="margin:0;font-size:12.5px;">' +
      '                <i data-lucide="alert-triangle" class="q-icon q-icon-sm q-message-icon"></i>' +
      '                <div class="q-message-body">' + esc(tr('setup.root_warn_msg', 'Leaving this unchecked keeps Linux root SSH & console on the factory password (netbee). Remember to update it or disable SSH in Users & Access.')) + '</div>' +
      '              </div>' +
      '            </div></div>' +
      '          </div>' +
      '        </div>' +
      '      </div>' +

      // Step 2: Identity & Local Clock
      '      <div class="q-setup-pane" data-pane="1" hidden>' +
      '        <div class="q-setup-pane-head">' +
      '          <h1 class="q-setup-pane-title"><i data-lucide="clock" class="q-icon q-text-accent"></i><span>' + esc(tr('setup.pane2_title', 'Router Identity & Local Clock')) + '</span></h1>' +
      '          <p class="q-setup-pane-desc">' + esc(tr('setup.pane2_desc', 'Name your appliance on the local network and align its clock for accurate firewall schedules, logs, and TLS verification.')) + '</p>' +
      '        </div>' +
      '        <div class="ui form">' +
      '          <div class="two fields">' +
      '            <div class="field">' +
      '              <label for="q-wiz-hostname">' + esc(tr('settings.hostname_label', 'Router Hostname')) + '</label>' +
      '              <input id="q-wiz-hostname" type="text" class="q-mono" value="' + esc(state.form.hostname) + '" placeholder="netbee">' +
      '              <small class="q-text-muted">' + esc(tr('setup.lan_accessible_as', 'Accessible on LAN as')) + ' <code class="q-mono" id="q-wiz-fqdn-preview">' + esc(state.form.hostname) + '.lan</code></small>' +
      '            </div>' +
      '            <div class="field">' +
      '              <label>' + esc(tr('setup.local_timezone', 'Local Timezone')) + '</label>' +
      '              <div class="ui fluid search selection dropdown" id="q-wiz-tz-dd" data-q-manual-init>' +
      '                <input type="hidden" id="q-wiz-tz" value="' + esc(state.form.timezone) + '">' +
      '                <i class="dropdown icon"></i>' +
      '                <div class="text">' + esc(state.form.timezone) + '</div>' +
      '                <div class="menu"><div class="item" data-value="UTC">UTC</div></div>' +
      '              </div>' +
      '              <small class="q-text-muted" id="q-wiz-tz-hint">' + esc(tr('setup.tz_loading', 'Loading installed timezones...')) + '</small>' +
      '            </div>' +
      '          </div>' +
      '          <div class="q-setup-info-box" style="margin-bottom:0;flex-direction:column;align-items:flex-start;gap:6px;">' +
      '            <div style="display:flex;align-items:center;gap:10px;">' +
      '              <i data-lucide="network" class="q-icon q-icon-sm q-text-accent"></i>' +
      '              <span style="font-size:12.5px;color:var(--q-text-secondary);"><strong>' + esc(tr('setup.lan_port_label', { iface: lanIface }, 'LAN ({iface} port):')) + '</strong> <strong class="q-mono" style="color:var(--q-text);">' + esc(lanIp) + '/24</strong> — ' + esc(tr('setup.lan_port_hint', 'connect your PC, Ethernet switch, or Wi-Fi Access Point.')) + '</span>' +
      '            </div>' +
      '            <div style="display:flex;align-items:center;gap:10px;">' +
      '              <i data-lucide="cable" class="q-icon q-icon-sm q-text-accent"></i>' +
      '              <span style="font-size:12.5px;color:var(--q-text-secondary);"><strong>' + esc(tr('setup.wan_port_label', { iface: wanIface }, 'WAN ({iface} uplink):')) + '</strong> ' + esc(tr('setup.wan_port_hint', 'connect your ISP cable modem or Fiber ONT.')) + '</span>' +
      '            </div>' +
      '          </div>' +
      '        </div>' +
      '      </div>' +

      // Step 3: WAN Uplink & Protection
      '      <div class="q-setup-pane" data-pane="2" hidden>' +
      '        <div class="q-setup-pane-head">' +
      '          <h1 class="q-setup-pane-title"><i data-lucide="globe" class="q-icon q-text-accent"></i><span>' + esc(tr('setup.pane3_title', 'WAN Uplink & Home Protection')) + '</span></h1>' +
      '          <p class="q-setup-pane-desc">' + esc(tr('setup.pane3_desc', 'Verify your physical WAN adapter and choose how NetBeeRF connects to your ISP modem or Fiber ONT.')) + '</p>' +
      '        </div>' +
      '        <div class="q-setup-info-box" id="q-wiz-wan-status">' + esc(tr('setup.checking_wan', 'Checking physical WAN link...')) + '</div>' +
      '        <div class="q-setup-mode-grid">' +
      '          <button type="button" class="q-setup-mode-card" id="q-wiz-keep-wan-card" data-wan-choice="keep" aria-pressed="false" hidden>' +
      '            <div class="q-setup-mode-title"><span>' + esc(tr('setup.wan_keep_title', 'Keep Current WAN')) + '</span><span class="ui mini label q-status-info" id="q-wiz-keep-wan-badge">' + esc(tr('common.static', 'Static')) + '</span></div>' +
      '            <div class="q-setup-mode-desc">' + esc(tr('setup.wan_keep_desc', 'Leave your existing Static / custom WAN configuration untouched.')) + '</div>' +
      '          </button>' +
      '          <button type="button" class="q-setup-mode-card is-selected" data-wan-choice="dhcp" aria-pressed="true">' +
      '            <div class="q-setup-mode-title"><span>' + esc(tr('setup.wan_dhcp_title', 'Automatic DHCP (Cable / Modem)')) + '</span><span class="ui mini label q-status-success">' + esc(tr('common.default', 'Default')) + '</span></div>' +
      '            <div class="q-setup-mode-desc">' + esc(tr('setup.wan_dhcp_desc', 'Best for cable modems, bridged ISP routers, or standard Ethernet WAN links.')) + '</div>' +
      '          </button>' +
      '          <button type="button" class="q-setup-mode-card" data-wan-choice="pppoe" aria-pressed="false">' +
      '            <div class="q-setup-mode-title"><span>' + esc(tr('setup.wan_pppoe_title', 'PPPoE / Fiber ONT')) + '</span><span class="ui mini label">' + esc(tr('setup.wan_fiber_dsl', 'Fiber / DSL')) + '</span></div>' +
      '            <div class="q-setup-mode-desc">' + esc(tr('setup.wan_pppoe_desc', 'Direct Fiber ONT or bridged DSL login with ISP username/password and optional VLAN tag.')) + '</div>' +
      '          </button>' +
      '          <button type="button" class="q-setup-mode-card" data-wan-choice="static" aria-pressed="false">' +
      '            <div class="q-setup-mode-title"><span>' + esc(tr('setup.wan_static_title', 'Static IPv4')) + '</span><span class="ui mini label">' + esc(tr('setup.wan_fixed_ip', 'Fixed IP')) + '</span></div>' +
      '            <div class="q-setup-mode-desc">' + esc(tr('setup.wan_static_desc', 'Manually assigned ISP static IPv4 address, subnet mask, and default gateway.')) + '</div>' +
      '          </button>' +
      '        </div>' +
      '        <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:12px;">' +
      '          <span class="q-text-muted" style="font-size:12px;">' + esc(tr('setup.isp_presets_label', 'Quick ISP presets:')) + '</span>' +
      '          <button type="button" class="ui mini basic button q-wiz-isp-preset" data-mode="dhcp" data-vlan="0">' + esc(tr('setup.preset_cable_dhcp', 'Cable / Standard DHCP')) + '</button>' +
      '          <button type="button" class="ui mini basic button q-wiz-isp-preset" data-mode="pppoe" data-vlan="35">' + esc(tr('setup.preset_fiber_pppoe_35', 'Fiber PPPoE (VLAN 35)')) + '</button>' +
      '          <button type="button" class="ui mini basic button q-wiz-isp-preset" data-mode="dhcp" data-vlan="201">' + esc(tr('setup.preset_fiber_ipoe_201', 'Fiber IPoE (VLAN 201)')) + '</button>' +
      '          <button type="button" class="ui mini basic button q-wiz-isp-preset" data-mode="pppoe" data-vlan="101">' + esc(tr('setup.preset_uk_openreach', 'UK Openreach (VLAN 101)')) + '</button>' +
      '          <button type="button" class="ui mini basic button q-wiz-isp-preset" data-mode="pppoe" data-vlan="7">' + esc(tr('setup.preset_de_telekom', 'DE Telekom (VLAN 7)')) + '</button>' +
      '        </div>' +
      '        <div class="q-collapse q-collapse-mb-lg" id="q-wiz-pppoe-panel" aria-hidden="true" inert><div class="q-collapse-inner"><div class="q-setup-subpanel ui form" style="margin-bottom:0;">' +
      '          <div class="two fields" style="margin-bottom:0;">' +
      '            <div class="field"><label for="q-wiz-pppoe-user">' + esc(tr('setup.pppoe_user_label', 'ISP PPPoE Username')) + '</label><input id="q-wiz-pppoe-user" type="text" class="q-mono" placeholder="' + esc(tr('setup.pppoe_user_placeholder', 'subscriber@isp.net')) + '"></div>' +
      '            <div class="field"><label for="q-wiz-pppoe-pass">' + esc(tr('setup.pppoe_pass_label', 'ISP PPPoE Password')) + '</label><input id="q-wiz-pppoe-pass" type="password" autocomplete="new-password" placeholder="' + esc(tr('setup.pppoe_pass_placeholder', 'ISP PPPoE password')) + '"></div>' +
      '          </div>' +
      '        </div></div></div>' +
      '        <div class="q-collapse q-collapse-mb-lg" id="q-wiz-static-panel" aria-hidden="true" inert><div class="q-collapse-inner"><div class="q-setup-subpanel ui form" style="margin-bottom:0;">' +
      '          <div class="three fields" style="margin-bottom:0;">' +
      '            <div class="field"><label for="q-wiz-static-ip">' + esc(tr('setup.static_ip_label', 'WAN IPv4 Address')) + '</label><input id="q-wiz-static-ip" type="text" class="q-mono" placeholder="198.51.100.10"></div>' +
      '            <div class="field"><label for="q-wiz-static-mask">' + esc(tr('setup.static_mask_label', 'Subnet Mask')) + '</label><input id="q-wiz-static-mask" type="text" class="q-mono" value="255.255.255.0"></div>' +
      '            <div class="field"><label for="q-wiz-static-gw">' + esc(tr('setup.static_gw_label', 'Default Gateway')) + '</label><input id="q-wiz-static-gw" type="text" class="q-mono" placeholder="198.51.100.1"></div>' +
      '          </div>' +
      '        </div></div></div>' +
      '        <div class="q-collapse q-collapse-mb-lg" id="q-wiz-vlan-panel" aria-hidden="true" inert><div class="q-collapse-inner"><div class="q-setup-subpanel ui form" style="margin-bottom:0;">' +
      '          <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;">' +
      '            <div class="ui toggle checkbox" id="q-wiz-vlan-en-chk"><input type="checkbox" id="q-wiz-vlan-en"><label for="q-wiz-vlan-en">' + esc(tr('setup.vlan_enable_label', 'Enable 802.1Q Fiber ONT VLAN Tagging (works with DHCP, PPPoE & Static)')) + '</label></div>' +
      '            <div class="field q-collapse q-collapse-mb-0" id="q-wiz-vlan-id-wrap" style="margin:0;max-width:160px;" aria-hidden="true" inert><div class="q-collapse-inner"><input id="q-wiz-vlan-id" type="number" class="q-mono" min="1" max="4094" value="35" placeholder="' + esc(tr('setup.vlan_id_placeholder', 'VLAN ID (e.g. 35)')) + '"></div></div>' +
      '          </div>' +
      '        </div></div></div>' +
      '        <div class="q-setup-subpanel" style="margin-bottom:12px;">' +
      '          <div class="ui toggle checkbox" id="q-wiz-wanping-chk">' +
      '            <input type="checkbox" id="q-wiz-wanping">' +
      '            <label for="q-wiz-wanping"><strong>' + esc(tr('setup.stealth_wan_title', 'Stealth WAN')) + '</strong> — ' + esc(tr('setup.stealth_wan_desc', 'Drop unsolicited external ICMP/ICMPv6 ping requests on WAN')) + '</label>' +
      '          </div>' +
      '        </div>' +
      '        <div class="q-setup-info-box" style="margin-bottom:0;align-items:flex-start;gap:10px;">' +
      '          <i data-lucide="wifi-off" class="q-icon q-icon-sm q-text-accent" style="margin-top:2px;flex-shrink:0;"></i>' +
      '          <span style="font-size:12.5px;color:var(--q-text-secondary);line-height:1.45;"><strong>' + esc(tr('setup.wifi_info_title', 'Need Home Wi-Fi?')) + '</strong> ' + esc(tr('setup.wifi_info_desc', { iface: lanIface }, 'Raspberry Pi 5 onboard Wi-Fi & Bluetooth are disabled by design for dedicated wired routing and security. Plug any dedicated Access Point or existing Wi-Fi router (set to AP / Bridge Mode) into the LAN port ({iface}) or a LAN switch.')) + '</span>' +
      '        </div>' +
      '      </div>' +

      // Step 4: Review & Finish
      '      <div class="q-setup-pane" data-pane="3" hidden>' +
      '        <div class="q-setup-pane-head">' +
      '          <h1 class="q-setup-pane-title"><i data-lucide="sparkles" class="q-icon q-text-accent"></i><span>' + esc(tr('setup.pane4_title', 'Review & Apply Configuration')) + '</span></h1>' +
      '          <p class="q-setup-pane-desc">' + esc(tr('setup.pane4_desc', 'Confirm your initial settings below. You can fine-tune Firewall, AdBlock, WireGuard VPN, DDNS, and SQM QoS anytime in Hive.')) + '</p>' +
      '        </div>' +
      '        <div class="q-setup-summary" id="q-wiz-summary"></div>' +
      '        <div class="q-setup-apply-list" id="q-wiz-apply-list" hidden></div>' +
      '        <div class="q-setup-complete-banner" id="q-wiz-complete-banner" hidden>' +
      '          <div class="q-setup-complete-head">' +
      '            <span class="q-setup-complete-icon"><i data-lucide="check" class="q-icon q-icon-md"></i></span>' +
      '            <div>' +
      '              <div style="font-weight:600;color:var(--q-success-text);font-size:14px;">' + esc(tr('setup.complete_title', 'All Settings Applied Successfully')) + '</div>' +
      '              <div style="font-size:12.5px;color:var(--q-text-secondary);">' + esc(tr('setup.complete_desc', 'Redirecting to Hive Dashboard… Tip: Install the router Local Root CA under System → Users & Access to remove browser HTTPS warnings permanently.')) + '</div>' +
      '            </div>' +
      '          </div>' +
      '          <div class="q-setup-redirect-track"><div class="q-setup-redirect-fill"></div></div>' +
      '        </div>' +
      '      </div>' +
      '    </div>' +

      '    <div class="q-setup-footer">' +
      '      <div>' +
      '        <button type="button" class="ui secondary button" id="q-wiz-back-btn" hidden><i data-lucide="arrow-left" class="q-icon q-icon-sm"></i><span>' + esc(tr('common.back', 'Back')) + '</span></button>' +
      '      </div>' +
      '      <div style="display:flex;align-items:center;gap:10px;">' +
      '        <button type="button" class="ui primary button" id="q-wiz-next-btn"><span>' + esc(tr('setup.next_step', 'Next Step')) + '</span><i data-lucide="arrow-right" class="q-icon q-icon-sm"></i></button>' +
      '        <button type="button" class="ui primary button" id="q-wiz-finish-btn" hidden><i data-lucide="check" class="q-icon q-icon-sm"></i><span>' + esc(tr('setup.apply_complete', 'Apply & Complete Setup')) + '</span></button>' +
      '      </div>' +
      '    </div>' +
      '  </div>' +

      '  <div class="q-setup-footer-note">' +
      '    <span class="q-mono">https://' + esc(lanIp) + ' · ' + esc(tr('setup.footer_lan_only', 'Local LAN-Only Web Interface')) + '</span>' +
      '    <span>' + esc(tr('setup.footer_advanced_hint', 'Need advanced port swap or static WAN? Configure anytime in Network → Interfaces.')) + '</span>' +
      '  </div>' +
      '</div>'
    );
  }

  function hydrateWizardData(token, restoredDraft) {
    var hasDraft = Boolean(restoredDraft && typeof restoredDraft === 'object');
    var reqs = [
      Hive.api.request('/system/timezones', { method: 'GET' }).catch(function () { return null; }),
      Hive.api.request('/system/overview', { method: 'GET' }).catch(function () { return null; }),
      Hive.api.request('/network/interfaces', { method: 'GET' }).catch(function () { return null; }),
      Hive.api.request('/network/wan', { method: 'GET' }).catch(function () { return null; }),
      Hive.api.request('/firewall/config', { method: 'GET' }).catch(function () { return null; })
    ];

    Promise.all(reqs).then(function (res) {
      if (!state.$root || token !== state.mountToken) return;
      var tzRes = res[0];
      var ovRes = res[1];
      var ifRes = res[2];
      var wanRes = res[3];
      var fwRes = res[4];

      if (ovRes && ovRes.system && ovRes.system.hostname) {
        state.initial.hostname = ovRes.system.hostname;
        if (!hasDraft || !restoredDraft.hostname) {
          state.form.hostname = ovRes.system.hostname;
          $('#q-wiz-hostname').val(state.form.hostname);
          $('#q-wiz-fqdn-preview').text(state.form.hostname + '.lan');
        }
      }

      if (tzRes) {
        var list = Array.isArray(tzRes.timezones) && tzRes.timezones.length
          ? tzRes.timezones
          : ['UTC', 'America/New_York', 'Europe/London', 'Europe/Berlin', 'Asia/Tokyo'];
        var current = tzRes.current || 'UTC';
        state.initial.timezone = current;
        var browserTz = '';
        try {
          browserTz = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
        } catch (e) {}
        var preferred = (browserTz && list.indexOf(browserTz) !== -1) ? browserTz : current;
        var selectedTz = (hasDraft && restoredDraft.timezone && list.indexOf(restoredDraft.timezone) !== -1)
          ? restoredDraft.timezone
          : preferred;
        state.form.timezone = selectedTz;
        state.form.browserTzDetected = Boolean(!hasDraft && browserTz && preferred === browserTz && browserTz !== current);

        var menuHtml = list.map(function (z) {
          return '<div class="item" data-value="' + esc(z) + '">' + esc(z) + '</div>';
        }).join('');
        $('#q-wiz-tz-dd .menu').html(menuHtml);
        $('#q-wiz-tz-dd').dropdown('refresh').dropdown('set selected', selectedTz);
        $('#q-wiz-tz-hint').text(
          state.form.browserTzDetected
            ? tr('setup.tz_browser_detected', { tz: browserTz }, 'Pre-selected from your browser ({tz}).')
            : tr('setup.tz_current_device', { tz: current }, 'Current device timezone: {tz}')
        );
      }

      if (ifRes && Array.isArray(ifRes.interfaces)) {
        state.initial.ifaces = ifRes.interfaces;
      }
      if (wanRes) {
        var wanCfg = (wanRes.config && typeof wanRes.config === 'object') ? wanRes.config : wanRes;
        state.initial.wan = wanCfg;
        if (wanCfg.mode === 'static') {
          $('#q-wiz-keep-wan-badge').text(tr('setup.wan_static_ip_badge', 'Static IP'));
          $('#q-wiz-keep-wan-card').removeAttr('hidden');
        } else {
          $('#q-wiz-keep-wan-card').attr('hidden', true);
        }
        if (!hasDraft || !restoredDraft.wanChoice) {
          if (wanCfg.mode === 'pppoe' || wanCfg.mode === 'ont_vlan') {
            state.form.wanChoice = 'pppoe';
          } else if (wanCfg.mode === 'static') {
            state.form.wanChoice = 'keep';
          } else {
            state.form.wanChoice = 'dhcp';
          }
        }
        if ((!hasDraft || !restoredDraft.pppoeUser) && wanCfg.pppoe_user) {
          state.form.pppoeUser = wanCfg.pppoe_user;
          $('#q-wiz-pppoe-user').val(wanCfg.pppoe_user);
        }
        if ((!hasDraft || !restoredDraft.vlanId) && wanCfg.vlan_id > 0) {
          state.form.vlanId = wanCfg.vlan_id;
          $('#q-wiz-vlan-id').val(wanCfg.vlan_id);
        }
        if ((!hasDraft || typeof restoredDraft.vlanEnabled !== 'boolean') && (wanCfg.vlan_enabled || wanCfg.mode === 'ont_vlan')) {
          state.form.vlanEnabled = true;
          $('#q-wiz-vlan-en-chk').checkbox('set checked');
        }
        syncWanChoiceUI(true);
      }
      if (fwRes) {
        var fwCfg = (fwRes.config && typeof fwRes.config === 'object') ? fwRes.config : fwRes;
        var bwp = Boolean(fwCfg.block_wan_ping);
        state.initial.blockWanPing = bwp;
        if (!hasDraft || typeof restoredDraft.blockWanPing !== 'boolean') {
          state.form.blockWanPing = bwp;
          $('#q-wiz-wanping-chk').checkbox(bwp ? 'set checked' : 'set unchecked');
        }
      }

      renderWanHardwareBanner();
      if (state.step === 3) renderReviewSummary();
    });
  }

  function consumeWizardDraft() {
    try {
      var raw = window.sessionStorage.getItem('hive.setup.draft');
      if (!raw) return null;
      window.sessionStorage.removeItem('hive.setup.draft');
      var parsed = JSON.parse(raw);
      return (parsed && typeof parsed === 'object') ? parsed : null;
    } catch (e) {
      return null;
    }
  }

  function clearWizardDraft() {
    try {
      window.sessionStorage.removeItem('hive.setup.draft');
    } catch (e) {}
  }

  function mount($container) {
    state.mountToken += 1;
    var token = state.mountToken;
    state.$root = $container;
    state.step = 0;
    state.maxVisited = 0;
    state.applying = false;
    state.completed = false;

    var sess = Hive.auth ? Hive.auth.getSession() : {};
    state.mustChangePassword = Boolean(sess.mustChangePassword);
    state.form = {
      curPass: state.mustChangePassword ? 'netbee' : '',
      newPass: '',
      cfmPass: '',
      syncRootSsh: true,
      hostname: (Hive.store && Hive.store.getState().system && Hive.store.getState().system.hostname) || 'netbee',
      timezone: 'UTC',
      browserTzDetected: false,
      wanChoice: 'dhcp',
      pppoeUser: '',
      pppoePass: '',
      staticIp: '',
      staticNetmask: '255.255.255.0',
      staticGateway: '',
      vlanEnabled: false,
      vlanId: 35,
      blockWanPing: false
    };

    var draft = consumeWizardDraft();
    var initialStep = 0;
    if (draft) {
      if (typeof draft.curPass === 'string' && draft.curPass) state.form.curPass = draft.curPass;
      if (typeof draft.newPass === 'string') state.form.newPass = draft.newPass;
      if (typeof draft.cfmPass === 'string') state.form.cfmPass = draft.cfmPass;
      if (typeof draft.syncRootSsh === 'boolean') state.form.syncRootSsh = draft.syncRootSsh;
      if (typeof draft.hostname === 'string' && draft.hostname) state.form.hostname = draft.hostname;
      if (typeof draft.timezone === 'string' && draft.timezone) state.form.timezone = draft.timezone;
      if (typeof draft.wanChoice === 'string' && draft.wanChoice) state.form.wanChoice = draft.wanChoice;
      if (typeof draft.pppoeUser === 'string') state.form.pppoeUser = draft.pppoeUser;
      if (typeof draft.pppoePass === 'string') state.form.pppoePass = draft.pppoePass;
      if (typeof draft.staticIp === 'string') state.form.staticIp = draft.staticIp;
      if (typeof draft.staticNetmask === 'string' && draft.staticNetmask) state.form.staticNetmask = draft.staticNetmask;
      if (typeof draft.staticGateway === 'string') state.form.staticGateway = draft.staticGateway;
      if (typeof draft.vlanEnabled === 'boolean') state.form.vlanEnabled = draft.vlanEnabled;
      if (Number(draft.vlanId) > 0) state.form.vlanId = Number(draft.vlanId);
      if (typeof draft.blockWanPing === 'boolean') state.form.blockWanPing = draft.blockWanPing;

      if (typeof draft.step === 'number' && draft.step >= 0 && draft.step <= 3) {
        var canRestorePastSecurity = !state.mustChangePassword || Boolean(state.form.newPass && state.form.newPass.length >= 8 && state.form.newPass === state.form.cfmPass);
        initialStep = canRestorePastSecurity ? draft.step : 0;
        if (canRestorePastSecurity && typeof draft.maxVisited === 'number') {
          state.maxVisited = Math.max(initialStep, Math.min(3, draft.maxVisited));
        }
      }
    }

    document.documentElement.classList.add('q-setup-mode');
    $container.html(renderWizardHtml());
    if (state.form.curPass) $('#q-wiz-cur-pass').val(state.form.curPass);
    if (state.form.newPass) $('#q-wiz-new-pass').val(state.form.newPass);
    if (state.form.cfmPass) $('#q-wiz-cfm-pass').val(state.form.cfmPass);
    $('#q-wiz-hostname').val(state.form.hostname);
    $('#q-wiz-fqdn-preview').text(state.form.hostname + '.lan');
    if (state.form.pppoeUser) $('#q-wiz-pppoe-user').val(state.form.pppoeUser);
    if (state.form.pppoePass) $('#q-wiz-pppoe-pass').val(state.form.pppoePass);
    if (state.form.staticIp) $('#q-wiz-static-ip').val(state.form.staticIp);
    if (state.form.staticNetmask) $('#q-wiz-static-mask').val(state.form.staticNetmask);
    if (state.form.staticGateway) $('#q-wiz-static-gw').val(state.form.staticGateway);
    if (state.form.vlanId) $('#q-wiz-vlan-id').val(state.form.vlanId);

    if (Hive.icons) Hive.icons.render($container[0]);
    if (Hive.ui) Hive.ui.init($container);
    $('#q-wiz-sync-root-chk').checkbox(state.form.syncRootSsh ? 'set checked' : 'set unchecked');
    Hive.ui.setCollapse('#q-wiz-root-warn', !state.form.syncRootSsh, true);
    $('#q-wiz-vlan-en-chk').checkbox(state.form.vlanEnabled ? 'set checked' : 'set unchecked');
    $('#q-wiz-wanping-chk').checkbox(state.form.blockWanPing ? 'set checked' : 'set unchecked');
    $('#q-wiz-tz-dd').dropdown({ fullTextSearch: true, match: 'text', direction: 'downward', duration: 150 });
    renderSetupLangMenu(null);
    $('#q-wiz-lang-dd').dropdown({ action: 'nothing', transition: 'fade down', duration: 140 });
    updatePasswordMeter();
    syncWanChoiceUI(true);
    goToStep(initialStep, false);
    hydrateWizardData(token, draft);

    if (state.step === 0) {
      window.setTimeout(function () {
        if (state.$root && token === state.mountToken && state.step === 0) {
          $('#q-wiz-new-pass').trigger('focus');
        }
      }, 60);
    }

    // Event bindings
    $container.on('click.qSetup', '#q-wiz-lang-browse', function (e) {
      e.stopPropagation();
      if (!Hive.services || !Hive.services.i18n) return;
      $('#q-wiz-lang-menu').html('<div class="disabled item">' + esc(tr('i18n.fetching_catalog', 'Fetching available language packs from GitHub…')) + '</div>');
      Hive.services.i18n.getCatalog(false).then(function (cat) {
        if (!state.$root || token !== state.mountToken) return;
        renderSetupLangMenu(cat);
      }).catch(function () {
        if (!state.$root || token !== state.mountToken) return;
        renderSetupLangMenu({ offline: true });
      });
    });

    function saveWizardDraftBeforeReload() {
      captureCurrentStepInputs();
      try {
        window.sessionStorage.setItem('hive.setup.draft', JSON.stringify({
          step: state.step || 0,
          maxVisited: state.maxVisited || 0,
          curPass: state.form.curPass || '',
          newPass: state.form.newPass || '',
          cfmPass: state.form.cfmPass || '',
          syncRootSsh: Boolean(state.form.syncRootSsh),
          hostname: state.form.hostname || '',
          timezone: $('#q-wiz-tz-dd').dropdown('get value') || state.form.timezone || '',
          wanChoice: state.form.wanChoice || '',
          pppoeUser: state.form.pppoeUser || '',
          pppoePass: state.form.pppoePass || '',
          staticIp: state.form.staticIp || '',
          staticNetmask: state.form.staticNetmask || '255.255.255.0',
          staticGateway: state.form.staticGateway || '',
          vlanEnabled: Boolean(state.form.vlanEnabled),
          vlanId: Number(state.form.vlanId || 35),
          blockWanPing: Boolean(state.form.blockWanPing)
        }));
      } catch (e) {}
    }

    $container.on('click.qSetup', '[data-wiz-lang-use]', function () {
      var code = $(this).attr('data-wiz-lang-use');
      if (!code || (Hive.i18n && Hive.i18n.getLang() === code)) return;
      $('#q-wiz-lang-dd').dropdown('hide');
      Hive.services.i18n.setActive(code).then(function () {
        saveWizardDraftBeforeReload();
        Hive.i18n.reloadWithLanguage();
      }).catch(function (err) {
        clearWizardDraft();
        Hive.ui.notify({ title: tr('i18n.switch_failed_title', 'Language Switch Failed'), message: (err && err.message) || '', type: 'error' });
      });
    });

    $container.on('click.qSetup', '[data-wiz-lang-install]', function () {
      var code = $(this).attr('data-wiz-lang-install');
      if (!code) return;
      $('#q-wiz-lang-dd').dropdown('hide');
      Hive.ui.notify({ title: tr('i18n.downloading_title', 'Downloading Language Pack'), message: tr('i18n.reloading_msg', 'Applying selected language and reloading Hive…'), type: 'info', displayTime: 4000 });
      Hive.services.i18n.install(code, true).then(function () {
        saveWizardDraftBeforeReload();
        Hive.i18n.reloadWithLanguage();
      }).catch(function (err) {
        clearWizardDraft();
        Hive.ui.notify({ title: tr('i18n.install_failed_title', 'Language Download Failed'), message: (err && err.message) || '', type: 'error', displayTime: 5000 });
      });
    });

    $container.on('click.qSetup', '#q-setup-back-dash-btn', function () {
      returnToDashboard();
    });

    $container.on('input.qSetup', '#q-wiz-new-pass', updatePasswordMeter);

    $container.on('input.qSetup', '#q-wiz-hostname', function () {
      var h = $.trim($(this).val()) || 'netbee';
      $('#q-wiz-fqdn-preview').text(h + '.lan');
    });

    $container.on('click.qSetup', '.q-setup-step', function () {
      if (state.applying || state.completed) return;
      var target = Number($(this).attr('data-step'));
      if (target < state.step) {
        captureCurrentStepInputs();
        goToStep(target);
      } else if (target <= state.maxVisited && validateStep(state.step)) {
        goToStep(target);
      }
    });

    $container.on('click.qSetup', '#q-wiz-back-btn', function () {
      if (state.applying || state.step <= 0) return;
      captureCurrentStepInputs();
      goToStep(state.step - 1);
    });

    $container.on('click.qSetup', '#q-wiz-next-btn', function () {
      if (state.applying) return;
      if (!validateStep(state.step)) return;
      goToStep(state.step + 1);
    });

    $container.on('click.qSetup', '.q-setup-mode-card', function () {
      state.form.wanChoice = $(this).attr('data-wan-choice') || 'keep';
      syncWanChoiceUI();
    });

    $container.on('click.qSetup', '.q-wiz-isp-preset', function () {
      var mode = $(this).attr('data-mode') || 'dhcp';
      var vid = Number($(this).attr('data-vlan') || 0);
      state.form.wanChoice = mode;
      state.form.vlanEnabled = vid > 0;
      if (vid > 0) {
        state.form.vlanId = vid;
        $('#q-wiz-vlan-id').val(vid);
        $('#q-wiz-vlan-en-chk').checkbox('set checked');
      } else {
        $('#q-wiz-vlan-en-chk').checkbox('set unchecked');
      }
      syncWanChoiceUI();
    });

    $container.on('change.qSetup', '#q-wiz-sync-root', function () {
      var syncOn = this.checked;
      Hive.ui.setCollapse('#q-wiz-root-warn', !syncOn);
      if (!syncOn && Hive.icons) Hive.icons.render($('#q-wiz-root-warn')[0]);
    });

    $container.on('change.qSetup', '#q-wiz-vlan-en', function () {
      Hive.ui.setCollapse('#q-wiz-vlan-id-wrap', this.checked);
    });

    $container.on('click.qSetup', '#q-wiz-finish-btn', function () {
      if (!validateStep(state.step)) return;
      runApplyPipeline();
    });

    $container.on('keydown.qSetup', 'input', function (e) {
      if (e.key === 'Enter' && !state.applying && !state.completed) {
        if ($(this).closest('.ui.dropdown').length) return;
        e.preventDefault();
        if (state.step < getSteps().length - 1) {
          if (validateStep(state.step)) goToStep(state.step + 1);
        } else {
          runApplyPipeline();
        }
      }
    });
  }

  function unmount() {
    state.mountToken += 1;
    if (state.redirectTimer) {
      window.clearTimeout(state.redirectTimer);
      state.redirectTimer = null;
    }
    document.documentElement.classList.remove('q-setup-mode');
    if (state.$root) {
      state.$root.off('.qSetup');
      state.$root = null;
    }
  }

  Hive.router.register('/setup', {
    title: 'First-Boot Setup',
    titleKey: 'setup.route_title',
    group: 'Setup',
    groupKey: 'setup.route_group',
    mount: mount,
    unmount: unmount
  });
})(window, window.jQuery);

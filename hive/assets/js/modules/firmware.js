/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2027 Y.A.C. (yalcer)
   Project: NetBeeRF (https://github.com/yalcer/NetBee)

   Hive — System Module: Backup & System Image (#/system/firmware)
   NetBeeRF Running Image / Storage Summary, Backup Inspector & Factory Reset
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
    system: null,
    ota: null,
    otaJob: null,
    otaUploadPct: 0,
    otaUploading: false,
    otaLogsOpen: false,
    otaLogsUserToggled: false,
    otaSelectedFile: null,
    otaInspectInfo: null,
    otaRelease: null,
    otaCheckingRelease: false,
    otaReleaseError: '',
    otaPollTimer: null,
    backupFiles: null,
    backupFilesOpen: false,
    pendingRestoreBuffer: null,
    pendingRestoreName: '',
    stateListener: null
  };

  function stopOtaPolling() {
    if (state.otaPollTimer) {
      window.clearInterval(state.otaPollTimer);
      state.otaPollTimer = null;
    }
  }

  function startOtaPolling() {
    stopOtaPolling();
    var token = state.mountToken;
    state.otaPollTimer = window.setInterval(function () {
      if (!state.$root || token !== state.mountToken) {
        stopOtaPolling();
        return;
      }
      Hive.services.firmware.getOtaProgress().then(function (job) {
        if (!state.$root || token !== state.mountToken) return;
        state.otaJob = job;
        renderOtaSection();
        if (!job || job.state !== 'installing') {
          stopOtaPolling();
          if (job && job.state === 'completed') {
            Hive.ui.notify({
              title: tr('firmware.ota_installed_title', 'OTA Update Installed'),
              message: job.message || tr('firmware.ota_installed_msg', 'Inactive slot flashed. Reboot to boot into the updated image.'),
              type: 'success',
              displayTime: 6000
            });
            refreshOtaStatus();
          } else if (job && job.state === 'failed') {
            Hive.ui.notify({
              title: tr('firmware.ota_failed_title', 'OTA Update Failed'),
              message: job.error || job.message || tr('firmware.ota_failed_msg', 'System update installation failed.'),
              type: 'error',
              displayTime: 6000
            });
          }
        }
      }).catch(function () {});
    }, 1200);
  }

  function refreshOtaStatus() {
    var token = state.mountToken;
    return Hive.services.firmware.getOtaStatus().then(function (ota) {
      if (!state.$root || token !== state.mountToken) return;
      state.ota = ota;
      if (ota && ota.job) {
        state.otaJob = ota.job;
        if (ota.job.state === 'installing') {
          startOtaPolling();
        }
      }
      renderOtaSection();
    }).catch(function () {});
  }

  function cleanupDetachedModals() {
    $('#q-restore-confirm-modal, #q-factory-reset-modal').modal('hide').remove();
  }

  function formatDiskMb(mbVal, bytesFallback) {
    var mb = mbVal !== undefined && mbVal !== null ? Number(mbVal) : Number(bytesFallback || 0) / 1048576;
    if (mb >= 1024) return (mb / 1024).toFixed(2) + ' GB';
    return mb.toFixed(1) + ' MB';
  }

  function formatBytesShort(bytes) {
    var b = Number(bytes || 0);
    if (b >= 1048576) return (b / 1048576).toFixed(2) + ' MB';
    if (b >= 1024) return (b / 1024).toFixed(1) + ' KB';
    return b + ' B';
  }

  function diskPartitionLabel(mount) {
    if (mount === '/var/log') return tr('firmware.disk_logs', 'Logs (RAM)');
    if (mount === '/data') return tr('firmware.disk_data', 'Persistent Data (/data)');
    if (mount === '/boot') return tr('firmware.disk_boot', 'Boot (/boot)');
    if (mount === '/') return tr('firmware.disk_system', 'System (/)');
    return mount;
  }

  function renderOtaSection() {
    if (!state.$root) return;
    var esc = Hive.format.escapeHtml;
    var ota = state.ota || {};
    var job = state.otaJob || ota.job || { state: 'idle', percent: 0, logs: [] };
    var slots = Array.isArray(ota.slots) ? ota.slots : [];
    var rootfsSlots = slots.filter(function (s) { return s.class === 'rootfs'; });
    var isInstalling = state.otaUploading || job.state === 'installing';
    var hasPendingReboot = Boolean(ota.pending_tryboot || job.reboot_required);
    var targetRebootSlot = ota.pending_tryboot || job.target_slot || '';
    var nextSlotLabel = targetRebootSlot || tr('firmware.slot_next', 'Next');

    var modeBadge = ota.ab_mode
      ? '<span class="ui mini label q-status-success q-mono">' + esc(tr('firmware.slot_active_badge', { slot: ota.booted_slot || 'A' }, 'Slot {slot} Active')) + '</span>'
      : ota.available
      ? '<span class="ui mini label q-status-info q-mono">' + esc(tr('firmware.single_disk', 'Single Disk')) + '</span>'
      : '<span class="ui mini label q-badge-square q-mono">' + esc(tr('firmware.unavailable', 'Unavailable')) + '</span>';
    state.$root.find('#q-ota-mode-badge').html(modeBadge);

    var notices = [];
    if (!ota.available) {
      notices.push('<div class="ui info message q-fw-notice"><div class="q-message-body"><p>' + esc(tr('firmware.ota_unavailable_msg', 'OTA service is not available in this image.')) + '</p></div></div>');
    } else if (!ota.ab_mode) {
      notices.push('<div class="ui info message q-fw-notice"><div class="q-message-body"><p>' + esc(tr('firmware.ota_single_disk_msg', 'Running in single-disk mode. A/B slot installation requires the dual-slot SD image; bundle verification remains available.')) + '</p></div></div>');
    }
    if (ota.available && !ota.keyring_present) {
      notices.push('<div class="ui warning message q-fw-notice"><div class="q-message-body"><p>' + esc(tr('firmware.ota_no_keyring_msg', 'OTA signing keyring is not configured. Signed bundle installation is disabled.')) + '</p></div></div>');
    }
    if (hasPendingReboot) {
      notices.push(
        '<div class="ui positive message q-fw-notice" style="align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;">' +
        '  <div class="q-message-body"><div class="header">' + esc(tr('firmware.update_ready_title', 'Update Ready')) + '</div><p>' + esc(tr('firmware.update_ready_msg', { slot: nextSlotLabel }, 'Slot {slot} is staged. Reboot to activate with automatic rollback protection.')) + '</p></div>' +
        '  <button type="button" class="ui small primary button" id="q-ota-reboot-btn"><i data-lucide="rotate-cw" class="q-icon q-icon-sm"></i><span>' + esc(tr('firmware.btn_reboot_to_slot', { slot: nextSlotLabel }, 'Reboot to Slot {slot}')) + '</span></button>' +
        '</div>'
      );
    }
    state.$root.find('#q-ota-notices').html(notices.join(''));

    var slotDisplay = (ota.ab_mode && rootfsSlots.length) ? rootfsSlots : [];

    var slotCardsHtml = slotDisplay
      .map(function (sl) {
        var isBooted = sl.state === 'booted' || (ota.booted_slot && sl.bootname === ota.booted_slot);
        var isPending = Boolean(ota.pending_tryboot && sl.bootname === ota.pending_tryboot);
        var stateLabel = isBooted
          ? '<span class="ui mini label q-status-success">' + esc(tr('common.active', 'Active')) + '</span>'
          : isPending
          ? '<span class="ui mini label q-status-warning">' + esc(tr('firmware.slot_staged', 'Staged')) + '</span>'
          : '<span class="ui mini label q-badge-square">' + esc(tr('firmware.slot_standby', 'Standby')) + '</span>';
        var healthCls = isPending
          ? 'q-status-info'
          : sl.boot_status === 'bad'
          ? 'q-status-danger'
          : sl.boot_status === 'good'
          ? 'q-status-success'
          : 'q-status-info';
        var healthText = isPending
          ? tr('firmware.health_pending_boot', 'Pending Boot')
          : sl.boot_status === 'good'
          ? tr('firmware.health_good', 'Good')
          : sl.boot_status === 'bad'
          ? tr('firmware.health_failed', 'Failed')
          : tr('common.unknown', 'Unknown');
        var verStr = sl.bundle_version || (isBooted && ota.os && ota.os.version ? ota.os.version : '—');
        var updatedStr = sl.installed_timestamp && sl.installed_timestamp.indexOf('1970-01-01') !== 0
          ? sl.installed_timestamp
          : (sl.installed_timestamp ? tr('firmware.installed_pre_ntp', 'Installed (pre-NTP)') : tr('firmware.factory_image', 'Factory Image'));
        return (
          '<div class="q-ota-slot-card' + (isBooted ? ' is-booted' : '') + '">' +
          '  <div class="q-ota-slot-head">' +
          '    <strong class="q-mono" style="font-size:13.5px;">' + esc(tr('firmware.slot_name', { slot: sl.bootname || sl.name }, 'Slot {slot}')) + '</strong>' +
          '    <div style="display:flex;gap:6px;flex-wrap:wrap;">' + stateLabel + '<span class="ui mini label ' + healthCls + '">' + esc(healthText) + '</span></div>' +
          '  </div>' +
          '  <div class="q-kv-list">' +
          '    <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('firmware.label_version', 'Version')) + '</span><span class="q-kv-value q-mono">' + esc(verStr) + '</span></div>' +
          '    <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('firmware.label_updated', 'Updated')) + '</span><span class="q-kv-value q-mono">' + esc(updatedStr) + '</span></div>' +
          '  </div>' +
          '</div>'
        );
      })
      .join('');
    state.$root.find('#q-ota-slots').html(slotCardsHtml);

    var $fileInfo = state.$root.find('#q-ota-file-summary');
    if (state.otaSelectedFile) {
      var f = state.otaSelectedFile;
      var inspectHtml = '';
      var compatMismatch = false;
      if (state.otaInspectInfo && state.otaInspectInfo.info) {
        var inf = state.otaInspectInfo.info;
        compatMismatch = Boolean(inf.compatible && ota.compatible && inf.compatible !== ota.compatible);
        inspectHtml =
          '<div class="q-kv-list" style="margin-top:8px;">' +
          '  <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('firmware.label_version', 'Version')) + '</span><span class="q-kv-value q-mono">' + esc(inf.version || '—') + (inf.build ? ' <span class="q-text-muted">(' + esc(inf.build) + ')</span>' : '') + '</span></div>' +
          '  <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('firmware.label_compatible', 'Compatible')) + '</span><span class="q-kv-value q-mono">' + esc(inf.compatible || '—') + (compatMismatch ? ' <span class="ui mini label q-status-danger">' + esc(tr('firmware.compat_mismatch', 'Mismatch')) + '</span>' : '') + '</span></div>' +
          '  <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('firmware.label_signature', 'Signature')) + '</span><span class="q-kv-value">' + (state.otaInspectInfo.verified ? '<span class="ui mini label q-status-success">' + esc(tr('firmware.sig_verified', 'Verified')) + '</span>' : '<span class="ui mini label q-status-warning">' + esc(tr('firmware.sig_unverified', 'Unverified')) + '</span>') + '</span></div>' +
          '</div>';
      }
      var canInstallFile = !isInstalling && !compatMismatch && Boolean(ota.available && ota.ab_mode && ota.keyring_present);
      var installDisabledTitle = compatMismatch
        ? tr('firmware.compat_mismatch_tip', 'Bundle hardware compatibility does not match this device')
        : tr('firmware.requires_ab_keyring_tip', 'Requires A/B SD image and verification keyring');
      $fileInfo
        .html(
          '<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;">' +
          '  <span class="q-mono" style="font-size:12px;"><strong>' + esc(f.name) + '</strong> (' + esc(formatBytesShort(f.size)) + ')</span>' +
          '  <div style="display:flex;gap:6px;flex-wrap:wrap;">' +
          '    <button type="button" class="ui mini secondary button" id="q-ota-inspect-btn"' + (isInstalling ? ' disabled' : '') + '><i data-lucide="shield-check" class="q-icon q-icon-sm"></i><span>' + esc(tr('firmware.btn_verify', 'Verify')) + '</span></button>' +
          '    <button type="button" class="ui mini primary button" id="q-ota-install-file-btn"' + (!canInstallFile ? ' disabled title="' + esc(installDisabledTitle) + '"' : '') + '><i data-lucide="rocket" class="q-icon q-icon-sm"></i><span>' + esc(tr('firmware.btn_install', 'Install')) + '</span></button>' +
          '  </div>' +
          '</div>' +
          inspectHtml
        )
        .removeAttr('hidden');
    } else {
      $fileInfo.attr('hidden', true).empty();
    }

    var $progWrap = state.$root.find('#q-ota-progress-wrap');
    if (state.otaUploading || (job && job.state && job.state !== 'idle')) {
      var pct = state.otaUploading ? state.otaUploadPct : Math.max(0, Math.min(100, Number(job.percent || 0)));
      var barCls = state.otaUploading ? 'info' : (job.state === 'failed' ? 'error' : job.state === 'completed' ? 'success' : 'info');
      var statusText = state.otaUploading
        ? tr('firmware.ota_phase_upload', { pct: pct }, 'Phase 1/2: Uploading bundle ({pct}%)...')
        : (job.state === 'installing'
            ? tr('firmware.ota_phase_flash', { msg: job.message || tr('firmware.ota_flashing_standby', 'Flashing standby slot...') }, 'Phase 2/2: {msg}')
            : (job.message || tr('firmware.ota_state_label', { state: job.state }, 'State: {state}')));
      var logLines = state.otaUploading
        ? statusText
        : (Array.isArray(job.logs) && job.logs.length ? job.logs.join('\n') : statusText);

      if (!state.otaUploading && job.state === 'failed' && !state.otaLogsUserToggled) {
        state.otaLogsOpen = true;
      }

      var $inner = $progWrap.find('#q-ota-progress-inner');
      if (!$inner.length) {
        $progWrap
          .html(
            '<div id="q-ota-progress-inner" class="q-ota-progress-panel">' +
            '  <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:6px;font-size:12.5px;">' +
            '    <span id="q-ota-prog-status"></span>' +
            '    <strong class="q-mono" id="q-ota-prog-pct"></strong>' +
            '  </div>' +
            '  <div class="ui small progress" id="q-ota-prog-bar-wrap" style="margin-bottom:10px;"><div class="bar" id="q-ota-prog-bar"></div></div>' +
            '  <div class="q-ota-log-toggle-row">' +
            '    <button type="button" class="ui mini secondary button" id="q-ota-logs-toggle-btn" aria-expanded="false">' +
            '      <i data-lucide="terminal" class="q-icon q-icon-sm"></i><span id="q-ota-logs-toggle-label">' + esc(tr('firmware.btn_show_logs', 'Show Logs')) + '</span>' +
            '    </button>' +
            '  </div>' +
            '  <pre class="q-code-block q-ota-log-term" id="q-ota-log-pre" hidden></pre>' +
            '</div>'
          )
          .removeAttr('hidden');
      } else {
        $progWrap.removeAttr('hidden');
      }

      $progWrap.find('#q-ota-prog-status').text(statusText);
      $progWrap.find('#q-ota-prog-pct').text(pct + '%');
      $progWrap.find('#q-ota-prog-bar-wrap')
        .removeClass('info success error warning')
        .addClass(barCls)
        .attr('data-percent', pct);
      $progWrap.find('#q-ota-prog-bar').css('width', pct + '%');

      var $toggleBtn = $progWrap.find('#q-ota-logs-toggle-btn');
      $toggleBtn.attr('aria-expanded', state.otaLogsOpen ? 'true' : 'false');
      $progWrap.find('#q-ota-logs-toggle-label').text(state.otaLogsOpen ? tr('firmware.btn_hide_logs', 'Hide Logs') : tr('firmware.btn_show_logs', 'Show Logs'));

      var $pre = $progWrap.find('#q-ota-log-pre');
      var preEl = $pre[0];
      var wasAtBottom = !preEl || (preEl.scrollHeight - preEl.scrollTop - preEl.clientHeight <= 24);
      $pre.text(logLines).prop('hidden', !state.otaLogsOpen);
      if (state.otaLogsOpen && preEl && wasAtBottom) {
        preEl.scrollTop = preEl.scrollHeight;
      }
    } else {
      state.otaLogsOpen = false;
      state.otaLogsUserToggled = false;
      $progWrap.attr('hidden', true).empty();
    }

    var bootedSlot = rootfsSlots.find(function (s) { return s.state === 'booted'; });
    var bootedAlreadyGood = Boolean(bootedSlot && String(bootedSlot.boot_status || '').toLowerCase() === 'good');
    var standbySlot = rootfsSlots.find(function (s) { return s.state !== 'booted'; });
    var canRollback = Boolean(ota.available && ota.ab_mode && !isInstalling && !hasPendingReboot && standbySlot && standbySlot.boot_status !== 'bad');
    var $rbBtn = state.$root.find('#q-ota-rollback-btn');
    $rbBtn.prop('disabled', !canRollback);
    if (standbySlot && standbySlot.bootname) {
      $rbBtn.find('span').text(tr('firmware.btn_switch_to_slot', { slot: standbySlot.bootname }, 'Switch to Slot {slot}'));
    }
    var $mgBtn = state.$root.find('#q-ota-mark-good-btn');
    $mgBtn
      .prop('disabled', !ota.available || !ota.ab_mode || isInstalling || bootedAlreadyGood)
      .attr('title', bootedAlreadyGood ? tr('firmware.slot_already_good_tip', 'Booted slot is already confirmed Good') : tr('firmware.mark_good_tip', 'Mark booted slot as Good'));
    $mgBtn.find('span').text(bootedAlreadyGood ? tr('firmware.btn_slot_confirmed', 'Slot Confirmed') : tr('firmware.btn_confirm_slot', 'Confirm Slot'));
    var canOtaUpload = Boolean(!isInstalling && ota.available && ota.ab_mode);
    state.$root.find('#q-ota-select-file-btn').prop('disabled', !canOtaUpload).toggleClass('disabled', !canOtaUpload);
    renderReleaseSection();
    if (Hive.icons) Hive.icons.render(state.$root[0]);
  }

  function renderReleaseSection() {
    if (!state.$root) return;
    var esc = Hive.format.escapeHtml;
    var ota = state.ota || {};
    var job = state.otaJob || ota.job || { state: 'idle' };
    var isInstalling = state.otaUploading || job.state === 'installing';
    var $btn = state.$root.find('#q-ota-check-updates-btn');
    var $box = state.$root.find('#q-ota-release-result');

    $btn
      .toggleClass('loading', Boolean(state.otaCheckingRelease))
      .prop('disabled', Boolean(state.otaCheckingRelease || isInstalling));

    if (state.otaReleaseError) {
      $box
        .html(
          '<div style="display:flex;align-items:flex-start;gap:8px;font-size:12px;">' +
          '  <i data-lucide="wifi-off" class="q-icon q-icon-sm q-text-warning" style="margin-top:1px;flex-shrink:0;"></i>' +
          '  <span class="q-text-secondary">' + esc(state.otaReleaseError) + '</span>' +
          '</div>'
        )
        .removeAttr('hidden');
      return;
    }

    var rel = state.otaRelease;
    if (!rel) {
      $box.attr('hidden', true).empty();
      return;
    }

    var relLink = rel.html_url || rel.releases_url || 'https://github.com/yalcer/NetBee/releases';
    var canInstallRel = !isInstalling && Boolean(ota.available && ota.ab_mode && ota.keyring_present && rel.bundle_found && rel.bundle_url);
    var installDisabledTip = !ota.ab_mode || !ota.keyring_present
      ? tr('firmware.requires_ab_keyring_tip', 'Requires A/B SD image and verification keyring')
      : '';

    if (rel.no_releases) {
      $box
        .html(
          '<div class="q-ota-rel-head">' +
          '  <span class="q-text-secondary" style="font-size:12px;">' + esc(tr('firmware.rel_none_found', 'No published releases found on GitHub yet.')) + '</span>' +
          '  <a class="ui mini basic button" href="' + esc(relLink) + '" target="_blank" rel="noopener noreferrer"><i data-lucide="external-link" class="q-icon q-icon-xs"></i><span>' + esc(tr('firmware.rel_open_github', 'GitHub Releases')) + '</span></a>' +
          '</div>'
        )
        .removeAttr('hidden');
      return;
    }

    var verTag = rel.tag_name || (rel.latest_version ? ('v' + rel.latest_version) : '—');
    var pubDate = '';
    if (rel.published_at) {
      try {
        pubDate = Hive.i18n && Hive.i18n.formatDate
          ? Hive.i18n.formatDate(rel.published_at, { dateStyle: 'medium' })
          : String(rel.published_at).slice(0, 10);
      } catch (e) {
        pubDate = String(rel.published_at).slice(0, 10);
      }
    }

    if (rel.update_available) {
      var actionHtml = rel.bundle_found
        ? '<button type="button" class="ui mini primary button" id="q-ota-install-release-btn"' + (!canInstallRel ? ' disabled title="' + esc(installDisabledTip) + '"' : '') + '><i data-lucide="download" class="q-icon q-icon-xs"></i><span>' + esc(tr('firmware.rel_btn_download_install', 'Download & Install')) + '</span></button>'
        : '<span class="ui mini label q-status-warning">' + esc(tr('firmware.rel_no_bundle_badge', 'No .raucb Asset')) + '</span>';

      var metaRows =
        '<div class="q-kv-list" style="margin-top:8px;">' +
        (rel.bundle_found
          ? '<div class="q-kv-row"><span class="q-kv-label">' + esc(tr('firmware.rel_label_package', 'Package')) + '</span><span class="q-kv-value q-mono">' + esc(rel.bundle_name || '—') + (rel.bundle_size ? (' <span class="q-text-muted">(' + esc(formatBytesShort(rel.bundle_size)) + ')</span>') : '') + '</span></div>'
          : '<div class="q-kv-row"><span class="q-kv-label">' + esc(tr('firmware.rel_label_package', 'Package')) + '</span><span class="q-kv-value q-text-warning">' + esc(tr('firmware.rel_no_bundle_msg', 'Release has no signed .raucb OTA bundle attached.')) + '</span></div>') +
        '<div class="q-kv-row"><span class="q-kv-label">' + esc(tr('firmware.rel_label_release', 'Release')) + '</span><span class="q-kv-value">' +
        (pubDate ? ('<span class="q-mono q-text-secondary" style="margin-right:8px;">' + esc(pubDate) + '</span>') : '') +
        '<a href="' + esc(relLink) + '" target="_blank" rel="noopener noreferrer" style="text-decoration:underline;font-size:12px;">' + esc(tr('firmware.rel_notes_link', 'Release Notes')) + ' ↗</a>' +
        '</span></div>' +
        '</div>';

      $box
        .html(
          '<div class="q-ota-rel-head">' +
          '  <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">' +
          '    <span class="ui mini label q-status-info">' + esc(tr('firmware.rel_new_badge', 'Update Available')) + '</span>' +
          '    <strong class="q-mono" style="font-size:12.5px;">' + esc(verTag) + '</strong>' +
          '  </div>' +
          actionHtml +
          '</div>' +
          metaRows
        )
        .removeAttr('hidden');
      return;
    }

    // Up to date
    $box
      .html(
        '<div class="q-ota-rel-head">' +
        '  <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">' +
        '    <span class="ui mini label q-status-success"><span class="q-status-dot is-success"></span>' + esc(tr('firmware.rel_up_to_date', 'Up to Date')) + '</span>' +
        '    <span class="q-mono q-text-secondary" style="font-size:12px;">' + esc(rel.current_version || '—') + (rel.latest_version ? (' · ' + esc(tr('firmware.rel_latest_short', { ver: verTag }, 'Latest {ver}'))) : '') + '</span>' +
        '  </div>' +
        '  <a class="ui mini basic button" href="' + esc(relLink) + '" target="_blank" rel="noopener noreferrer"><i data-lucide="external-link" class="q-icon q-icon-xs"></i><span>' + esc(tr('firmware.rel_notes_link', 'Release Notes')) + '</span></a>' +
        '</div>'
      )
      .removeAttr('hidden');
  }

  function renderBackupFilesList() {
    if (!state.$root) return;
    var esc = Hive.format.escapeHtml;
    var $wrap = state.$root.find('#q-fw-backup-files-wrap');
    var $inspectBtn = state.$root.find('#q-fw-backup-inspect-btn');
    var isOpen = Boolean(state.backupFilesOpen && state.backupFiles);
    if ($inspectBtn.length) {
      $inspectBtn
        .toggleClass('active', isOpen)
        .attr('aria-expanded', isOpen ? 'true' : 'false')
        .html(
          isOpen
            ? '<i data-lucide="eye-off" class="q-icon q-icon-sm"></i><span>' + esc(tr('firmware.btn_hide_files', 'Hide Files')) + '</span>'
            : '<i data-lucide="file-search" class="q-icon q-icon-sm"></i><span>' + esc(tr('firmware.btn_view_files', 'View Files')) + '</span>'
        );
      if (Hive.icons) Hive.icons.render($inspectBtn[0]);
    }
    if (!isOpen) {
      $wrap.attr('hidden', true);
      return;
    }
    var files = state.backupFiles.files || [];
    var rows = files.length
      ? files
          .map(function (f) {
            return (
              '<tr>' +
              '  <td class="q-mono" style="font-size:12px;">' + esc(f.path) + '</td>' +
              '  <td class="q-mono q-text-secondary" style="text-align:right;width:90px;">' + esc(formatBytesShort(f.size)) + '</td>' +
              '</tr>'
            );
          })
          .join('')
      : '<tr><td colspan="2" class="q-text-muted" style="text-align:center;padding:12px;">' + esc(tr('firmware.backup_files_empty', 'No configuration files found.')) + '</td></tr>';

    $wrap
      .html(
        '<div style="display:flex;justify-content:space-between;align-items:center;margin-top:var(--q-space-3);font-size:12px;">' +
        '  <span class="q-text-secondary"><strong class="q-mono">' + esc(tn('firmware.backup_files_count', files.length, null, '{count} file', '{count} files')) + '</strong> · <span class="q-mono">' + esc(formatBytesShort(state.backupFiles.total_bytes || 0)) + '</span></span>' +
        '  <button type="button" class="ui mini button q-btn-ghost" id="q-fw-backup-hide-btn">' + esc(tr('firmware.btn_hide', 'Hide')) + '</button>' +
        '</div>' +
        '<div class="q-backup-files-box">' +
        '  <table class="ui very compact striped table" style="border:0;margin:0;"><tbody>' + rows + '</tbody></table>' +
        '</div>'
      )
      .removeAttr('hidden');
  }

  function renderContent() {
    if (!state.$root || !state.system) return;
    var sys = state.system;
    var ota = state.ota || {};
    var fmt = Hive.format;
    var esc = fmt.escapeHtml;

    var slotVal = ota.ab_mode ? tr('firmware.slot_name', { slot: ota.booted_slot || 'A' }, 'Slot {slot}') : tr('firmware.single_disk', 'Single Disk');
    var slotSub = ota.pending_tryboot
      ? tr('firmware.slot_staged_sub', { slot: ota.pending_tryboot }, 'Slot {slot} staged')
      : (ota.ab_mode ? tr('firmware.ab_rollback_armed', 'A/B rollback armed') : tr('firmware.standard_layout', 'Standard layout'));

    state.$root.find('#q-fw-kpis').html(
      '<div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('firmware.kpi_os_version', 'OS Version')) + '</span><span class="ui mini label q-status-success">' + esc(tr('common.active', 'Active')) + '</span></div><div class="q-kpi-value" style="font-size:18px;">' + esc(sys.firmware || 'NetBeeRF') + '</div><div class="q-kpi-sub"><span class="q-mono">' + esc(sys.model || 'Raspberry Pi 5') + '</span></div></div>' +
      '<div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('firmware.kpi_boot_slot', 'Boot Slot')) + '</span></div><div class="q-kpi-value" style="font-size:18px;">' + esc(slotVal) + '</div><div class="q-kpi-sub"><span>' + esc(slotSub) + '</span></div></div>' +
      '<div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('firmware.kpi_kernel', 'Kernel')) + '</span></div><div class="q-kpi-value" style="font-size:18px;">' + esc(sys.kernel || 'Linux aarch64') + '</div><div class="q-kpi-sub"><span class="q-mono">' + esc(sys.arch || 'aarch64') + '</span></div></div>' +
      '<div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('firmware.kpi_uptime', 'Uptime')) + '</span></div><div class="q-kpi-value" style="font-size:18px;">' + esc(fmt.uptime(sys.uptimeSeconds || 0)) + '</div><div class="q-kpi-sub"><span class="q-mono">' + esc(sys.fqdn || 'netbee.lan') + '</span></div></div>'
    );

    var disks = Array.isArray(sys.disks) && sys.disks.length
      ? sys.disks
      : [{ mount: '/', total_mb: 0, used_mb: 0, used_pct: 0 }];

    var diskHtml = disks
      .map(function (d) {
        var rawPct = d.used_pct !== undefined ? d.used_pct : d.used_percent;
        var pct = Math.min(100, Math.max(0, Math.round(Number(rawPct || 0))));
        var sev = fmt.progressSeverityClass(pct);
        var label = diskPartitionLabel(d.mount || '/');
        return (
          '<div style="margin-bottom:var(--q-space-3);">' +
          '  <div style="display:flex;justify-content:space-between;margin-bottom:6px;font-size:12.5px;">' +
          '    <strong class="q-mono">' + esc(label) + '</strong>' +
          '    <span class="q-mono q-text-secondary">' + formatDiskMb(d.used_mb, d.used_bytes) + ' / ' + formatDiskMb(d.total_mb, d.total_bytes) + ' (' + pct + '%)</span>' +
          '  </div>' +
          '  <div class="ui tiny ' + sev + ' progress" data-percent="' + pct + '" style="margin:0;"><div class="bar" style="width:' + pct + '%;"></div></div>' +
          '</div>'
        );
      })
      .join('');
    state.$root.find('#q-fw-disks').html(diskHtml);
    renderOtaSection();
    renderBackupFilesList();
    if (Hive.icons) Hive.icons.render(state.$root[0]);
  }

  function loadAndRender() {
    var token = state.mountToken;
    Hive.services.firmware.getOverview().then(function (data) {
      if (!state.$root || token !== state.mountToken) return;
      state.system = data.system;
      state.ota = data.ota;
      if (data.ota && data.ota.job) {
        state.otaJob = data.ota.job;
        if (data.ota.job.state === 'installing') startOtaPolling();
      }
      renderContent();
    });
  }

  function mount($container) {
    state.mountToken += 1;
    var token = state.mountToken;
    state.$root = $container;
    state.pendingRestoreBuffer = null;
    state.otaSelectedFile = null;
    state.otaInspectInfo = null;
    state.otaRelease = null;
    state.otaCheckingRelease = false;
    state.otaReleaseError = '';
    state.otaUploading = false;
    state.otaUploadPct = 0;
    state.otaLogsOpen = false;
    state.otaLogsUserToggled = false;
    state.backupFiles = null;
    state.backupFilesOpen = false;
    stopOtaPolling();
    cleanupDetachedModals();

    Hive.services.firmware.getOverview().then(function (data) {
      if (!state.$root || token !== state.mountToken) return;
      state.system = data.system;
      state.ota = data.ota;
      state.otaJob = (data.ota && data.ota.job) || null;
      if (state.otaJob && state.otaJob.state === 'installing') startOtaPolling();
      var esc = Hive.format.escapeHtml;

      var html =
        '<div class="q-page-header">' +
        '  <div>' +
        '    <h1 class="q-page-title">' + esc(tr('firmware.title', 'Firmware & Backup')) + '</h1>' +
        '    <p class="q-page-subtitle">' + esc(tr('firmware.subtitle', 'Firmware updates, configuration backup, storage health, and appliance reset.')) + '</p>' +
        '  </div>' +
        '</div>' +

        '<div class="q-kpi-grid" id="q-fw-kpis"></div>' +

        '<div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '  <div class="q-card-header">' +
        '    <div>' +
        '      <h2 class="q-card-title"><i data-lucide="refresh-cw" class="q-icon q-text-accent"></i><span>' + esc(tr('firmware.ota_title', 'Firmware Update')) + '</span></h2>' +
        '      <p class="q-card-subtitle">' + esc(tr('firmware.ota_subtitle', 'Install signed .raucb updates to the standby slot with automatic rollback on failure.')) + '</p>' +
        '    </div>' +
        '    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">' +
        '      <span id="q-ota-mode-badge"></span>' +
        '      <button type="button" class="ui mini secondary button" id="q-ota-rollback-btn" title="' + esc(tr('firmware.switch_slot_tip', 'Switch to the standby system slot on next safe reboot')) + '"><i data-lucide="arrow-left-right" class="q-icon q-icon-sm"></i><span>' + esc(tr('firmware.btn_switch_slot', 'Switch Slot')) + '</span></button>' +
        '      <button type="button" class="ui mini secondary button" id="q-ota-mark-good-btn" title="' + esc(tr('firmware.confirm_slot_tip', 'Confirm active system slot as healthy')) + '"><i data-lucide="check-circle" class="q-icon q-icon-sm"></i><span>' + esc(tr('firmware.btn_confirm_slot', 'Confirm Slot')) + '</span></button>' +
        '      <button type="button" class="ui mini basic button" id="q-ota-refresh-btn" aria-label="' + esc(tr('firmware.refresh_ota_aria', 'Refresh OTA status')) + '"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>' + esc(tr('common.refresh', 'Refresh')) + '</span></button>' +
        '    </div>' +
        '  </div>' +
        '  <div id="q-ota-notices"></div>' +
        (!window.localStorage.getItem('netbee_last_backup_at')
          ? '<div class="ui info message q-fw-notice" id="q-ota-backup-nudge" style="margin-bottom:var(--q-space-3);"><i data-lucide="archive" class="q-icon q-message-icon"></i><div class="q-message-body"><p><strong>' + esc(tr('firmware.backup_nudge_lead', 'Tip before updating:')) + '</strong> ' + esc(tr('firmware.backup_nudge_msg', 'Download an encrypted .nbak configuration backup below before flashing a new firmware bundle.')) + '</p></div></div>'
          : '') +
        '  <div class="q-ota-slots-grid" id="q-ota-slots" style="margin-bottom:var(--q-space-4);"></div>' +
        '  <div class="q-fw-subgrid">' +
        '    <div class="q-fw-subpanel">' +
        '      <div class="q-fw-subpanel-title">' + esc(tr('firmware.upload_bundle_title', 'Upload Bundle (.raucb)')) + '</div>' +
        '      <p class="q-text-muted q-fw-subpanel-desc">' + esc(tr('firmware.upload_bundle_desc', 'Verify and install a local firmware update file.')) + '</p>' +
        '      <input type="file" id="q-ota-file-input" accept=".raucb,application/octet-stream" hidden>' +
        '      <div class="q-fw-subpanel-actions"><button type="button" class="ui small secondary button" id="q-ota-select-file-btn"><i data-lucide="upload" class="q-icon q-icon-sm"></i><span>' + esc(tr('firmware.btn_select_file', 'Select File')) + '</span></button></div>' +
        '      <div id="q-ota-file-summary" class="q-diag-result-box" style="margin-top:10px;" hidden></div>' +
        '    </div>' +
        '    <div class="q-fw-subpanel">' +
        '      <div class="q-fw-subpanel-title">' + esc(tr('firmware.rel_panel_title', 'Online Update (GitHub Releases)')) + '</div>' +
        '      <p class="q-text-muted q-fw-subpanel-desc">' + esc(tr('firmware.rel_panel_desc', 'Check official NetBeeRF releases on GitHub and install signed .raucb updates directly to the standby slot.')) + '</p>' +
        '      <div class="q-fw-subpanel-actions">' +
        '        <button type="button" class="ui small secondary button" id="q-ota-check-updates-btn"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>' + esc(tr('firmware.rel_btn_check', 'Check for Updates')) + '</span></button>' +
        '      </div>' +
        '      <div id="q-ota-release-result" class="q-diag-result-box" style="margin-top:10px;" hidden></div>' +
        '    </div>' +
        '  </div>' +
        '  <div id="q-ota-progress-wrap" style="margin-top:var(--q-space-4);" hidden></div>' +
        '</div>' +

        '<div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '  <div class="q-card-header">' +
        '    <div>' +
        '      <h2 class="q-card-title"><i data-lucide="archive" class="q-icon q-text-accent"></i><span>' + esc(tr('firmware.backup_title', 'Configuration Backup & Restore')) + '</span></h2>' +
        '      <p class="q-card-subtitle">' + esc(tr('firmware.backup_subtitle', 'Export or restore router, firewall, VPN, DNS, and access settings as a .tar.gz or AES-256-GCM encrypted .nbak archive.')) + '</p>' +
        '    </div>' +
        '  </div>' +
        '  <div class="ui warning message q-fw-notice" style="margin-bottom:var(--q-space-3);">' +
        '    <i data-lucide="shield-alert" class="q-icon q-message-icon"></i>' +
        '    <div class="q-message-body"><p>' + esc(tr('firmware.backup_secret_warn', 'Backups contain WireGuard private keys, PPPoE credentials, TLS keys, and admin hashes. Enter an encryption passphrase below before storing backups on shared drives or cloud storage.')) + '</p></div>' +
        '  </div>' +
        '  <div class="q-fw-subgrid">' +
        '    <div class="q-fw-subpanel">' +
        '      <div class="q-fw-subpanel-title">' + esc(tr('firmware.export_backup_title', 'Export Backup')) + '</div>' +
        '      <p class="q-text-muted q-fw-subpanel-desc">' + esc(tr('firmware.export_backup_desc', 'Leave blank for plain .tar.gz, or enter & confirm an 8+ character passphrase for AES-256-GCM .nbak.')) + '</p>' +
        '      <div class="ui fluid input" style="margin-bottom:8px;">' +
        '        <input type="password" id="q-fw-backup-pass" aria-label="' + esc(tr('firmware.backup_pass_aria', 'Optional backup encryption passphrase')) + '" autocomplete="new-password" placeholder="' + esc(tr('firmware.backup_pass_placeholder', 'Optional encryption passphrase (min 8 chars)')) + '">' +
        '      </div>' +
        '      <div class="ui fluid input" id="q-fw-backup-pass2-wrap" hidden style="margin-bottom:10px;"><input type="password" id="q-fw-backup-pass2" aria-label="' + esc(tr('firmware.backup_pass2_aria', 'Confirm backup encryption passphrase')) + '" autocomplete="new-password" placeholder="' + esc(tr('firmware.backup_pass2_placeholder', 'Confirm encryption passphrase')) + '"></div>' +
        '      <div class="q-fw-subpanel-actions">' +
        '        <button type="button" class="ui small primary button" id="q-fw-backup-dl-btn"><i data-lucide="download" class="q-icon q-icon-sm"></i><span>' + esc(tr('firmware.btn_download_backup', 'Download Backup')) + '</span></button>' +
        '        <button type="button" class="ui small basic button" id="q-fw-backup-inspect-btn" aria-expanded="false"><i data-lucide="file-search" class="q-icon q-icon-sm"></i><span>' + esc(tr('firmware.btn_view_files', 'View Files')) + '</span></button>' +
        '      </div>' +
        '    </div>' +
        '    <div class="q-fw-subpanel">' +
        '      <div class="q-fw-subpanel-title">' + esc(tr('firmware.restore_backup_title', 'Restore Backup')) + '</div>' +
        '      <p class="q-text-muted q-fw-subpanel-desc">' + esc(tr('firmware.restore_backup_desc', 'Upload a saved .tar.gz or encrypted .nbak archive to restore and reload services.')) + '</p>' +
        '      <div class="q-fw-restore-meta"><i data-lucide="file-archive" class="q-icon q-icon-sm"></i><span>' + esc(tr('firmware.restore_accepts_meta', 'Accepts .tar.gz & encrypted .nbak (max 16 MB)')) + '</span></div>' +
        '      <input type="file" id="q-fw-restore-input" accept=".tar.gz,.tgz,.nbak,application/gzip,application/x-gzip,application/octet-stream" hidden>' +
        '      <div class="q-fw-subpanel-actions">' +
        '        <button type="button" class="ui small secondary button" id="q-fw-restore-btn"><i data-lucide="upload" class="q-icon q-icon-sm"></i><span>' + esc(tr('firmware.btn_select_archive', 'Select Archive')) + '</span></button>' +
        '      </div>' +
        '    </div>' +
        '  </div>' +
        '  <div id="q-fw-backup-files-wrap" hidden></div>' +
        '</div>' +

        '<div class="q-backup-grid" style="margin-bottom:var(--q-space-4);">' +
        '  <div class="q-card">' +
        '    <div class="q-card-header">' +
        '      <div>' +
        '        <h2 class="q-card-title"><i data-lucide="hard-drive" class="q-icon q-text-accent"></i><span>' + esc(tr('firmware.storage_title', 'Storage')) + '</span></h2>' +
        '        <p class="q-card-subtitle">' + esc(tr('firmware.storage_subtitle', 'Active partition usage and RAM log volume.')) + '</p>' +
        '      </div>' +
        '    </div>' +
        '    <div id="q-fw-disks"></div>' +
        '  </div>' +

        '  <div class="q-card q-fw-license-card">' +
        '    <div class="q-card-header">' +
        '      <div>' +
        '        <h2 class="q-card-title"><i data-lucide="scale" class="q-icon q-text-accent"></i><span>NetBeeRF &amp; Hive</span></h2>' +
        '        <p class="q-card-subtitle">' + esc(tr('firmware.license_subtitle', 'Open-source license & third-party software notices.')) + '</p>' +
        '      </div>' +
        '      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">' +
        '        <span class="ui mini label q-mono">AGPL-3.0-only</span>' +
        '        <a class="ui mini secondary button" href="https://github.com/yalcer/NetBee" target="_blank" rel="noopener noreferrer"><i data-lucide="external-link" class="q-icon q-icon-sm"></i><span>' + esc(tr('firmware.btn_source_code', 'Source Code')) + '</span></a>' +
        '      </div>' +
        '    </div>' +
        '    <div class="q-fw-license-body">' +
        '      <div class="q-fw-license-heading">' + esc(tr('firmware.third_party_notices', 'Third-Party Open-Source Notices')) + '</div>' +
        '      <p class="q-text-secondary">' + esc(tr('firmware.license_body', 'Copyright © 2027 Y.A.C. (yalcer) — Licensed under GNU AGPL-3.0-only (provided WITHOUT WARRANTY; Section 13 source available via GitHub above). Includes NetBee DNS/DHCP & Flow daemons (AGPL-3.0-only), Blocked Service Icons (GPL-3.0-only), Linux Kernel & BusyBox (GPL-2.0-only), RAUC (LGPL-2.1-only), nftables / WireGuard (GPL-2.0), Dropbear / Fomantic-UI / jQuery (MIT), Lucide (ISC), and Inter / JetBrains Mono / Font Awesome Free (SIL OFL 1.1 / CC BY 4.0). Full texts: /usr/share/licenses/netbee/.')) + '</p>' +
        '    </div>' +
        '  </div>' +
        '</div>' +

        '<div class="q-card q-fw-power-bar">' +
        '  <div class="q-fw-power-row">' +
        '    <div>' +
        '      <h2 class="q-card-title"><i data-lucide="power" class="q-icon q-text-danger"></i><span>' + esc(tr('firmware.power_title', 'Device Power & Factory Reset')) + '</span></h2>' +
        '      <p class="q-card-subtitle">' + esc(tr('firmware.power_subtitle', 'Restart or shut down the router cleanly, or erase custom settings to restore factory defaults.')) + '</p>' +
        '    </div>' +
        '    <div class="q-fw-power-actions">' +
        '      <button type="button" class="ui small secondary button" id="q-fw-reboot-btn"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>' + esc(tr('firmware.btn_reboot_router', 'Reboot Router')) + '</span></button>' +
        '      <button type="button" class="ui small basic button" id="q-fw-poweroff-btn"><i data-lucide="power" class="q-icon q-icon-sm q-text-danger"></i><span>' + esc(tr('firmware.btn_power_off', 'Power Off')) + '</span></button>' +
        '      <button type="button" class="ui small basic negative button" id="q-fw-factory-reset-btn"><i data-lucide="alert-octagon" class="q-icon q-icon-sm"></i><span>' + esc(tr('firmware.btn_factory_reset', 'Factory Reset...')) + '</span></button>' +
        '    </div>' +
        '  </div>' +
        '</div>' +

        // Restore Confirmation Modal
        '<div class="ui mini modal" id="q-restore-confirm-modal" role="dialog" aria-modal="true" aria-labelledby="q-rest-title">' +
        '  <div class="header">' +
        '    <span class="q-modal-header-title" id="q-rest-title"><i data-lucide="alert-triangle" class="q-icon q-text-warning"></i><span>' + esc(tr('firmware.restore_modal_title', 'Restore Backup Archive?')) + '</span></span>' +
        '    <i class="close icon" aria-label="' + esc(tr('common.close', 'Close')) + '"></i>' +
        '  </div>' +
        '  <div class="content">' +
        '    <p>' + esc(tr('firmware.restore_modal_prefix', 'Overwrite active router configuration with')) + ' <strong class="q-mono" id="q-rest-filename"></strong>? ' + esc(tr('firmware.restore_modal_suffix', 'After restoring, sign back in and reboot the router so all restored network, firewall, and DNS/DHCP settings take effect.')) + '</p>' +
        '    <div class="ui form" id="q-rest-pass-wrap" style="margin-top:10px;" hidden>' +
        '      <div class="field" style="margin-bottom:8px;"><label for="q-rest-pass">' + esc(tr('firmware.decrypt_pass_label', 'Decryption Passphrase')) + '</label><input id="q-rest-pass" type="password" autocomplete="current-password" placeholder="' + esc(tr('firmware.decrypt_pass_placeholder', 'Enter passphrase used when exporting')) + '"></div>' +
        '    </div>' +
        '    <div class="ui toggle checkbox" id="q-rest-reboot-chk" style="margin-top:10px;"><input type="checkbox" id="q-rest-reboot" checked><label for="q-rest-reboot">' + esc(tr('firmware.restore_auto_reboot', 'Reboot router automatically after restore')) + '</label></div>' +
        '  </div>' +
        '  <div class="actions">' +
        '    <button type="button" class="ui secondary cancel button">' + esc(tr('common.cancel', 'Cancel')) + '</button>' +
        '    <button type="button" class="ui primary button" id="q-rest-confirm-btn">' + esc(tr('firmware.btn_restore_now', 'Restore Now')) + '</button>' +
        '  </div>' +
        '</div>' +

        // Factory Reset Confirmation Modal
        '<div class="ui small modal" id="q-factory-reset-modal" role="dialog" aria-labelledby="q-fr-title">' +
        '  <div class="header">' +
        '    <span class="q-modal-header-title" id="q-fr-title"><i data-lucide="alert-octagon" class="q-icon q-text-danger"></i><span>' + esc(tr('firmware.fr_modal_title', 'Confirm Factory Reset')) + '</span></span>' +
        '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="' + esc(tr('common.close', 'Close')) + '"><i data-lucide="x" class="q-icon"></i></button>' +
        '  </div>' +
        '  <div class="content">' +
        '    <p class="q-text-secondary" style="margin-bottom:var(--q-space-3);">' + esc(tr('firmware.fr_modal_warn', 'This permanently erases custom firewall rules, WireGuard keys/peers, PPPoE credentials, DHCP static leases, cron schedules, and custom TLS/SSH settings. Download a backup archive first if needed.')) + '</p>' +
        '    <form class="ui form" id="q-fr-form" novalidate>' +
        '      <div class="field required" id="q-fr-confirm-field">' +
        '        <label for="q-fr-confirm-input">' + esc(tr('firmware.fr_type_reset_label', 'Type RESET to confirm')) + '</label>' +
        '        <input id="q-fr-confirm-input" type="text" class="q-mono" autocomplete="off" placeholder="RESET">' +
        '        <span class="q-field-error" id="q-fr-confirm-err" hidden>' + esc(tr('firmware.fr_type_reset_err', 'Type RESET in uppercase to authorize factory reset.')) + '</span>' +
        '      </div>' +
        '      <div class="field" style="margin-bottom:0;">' +
        '        <div class="ui toggle checkbox" id="q-fr-reboot-chk"><input type="checkbox" id="q-fr-reboot" checked><label for="q-fr-reboot">' + esc(tr('firmware.fr_auto_reboot', 'Reboot appliance automatically after restoring factory defaults')) + '</label></div>' +
        '      </div>' +
        '    </form>' +
        '  </div>' +
        '  <div class="actions">' +
        '    <button type="button" class="ui secondary cancel button">' + esc(tr('common.cancel', 'Cancel')) + '</button>' +
        '    <button type="button" class="ui negative button" id="q-fr-exec-btn">' + esc(tr('firmware.btn_erase_factory_reset', 'Erase & Factory Reset')) + '</button>' +
        '  </div>' +
        '</div>';

      $container.html(html);
      if (Hive.icons) Hive.icons.render($container[0]);
      if (Hive.ui) Hive.ui.init($container);
      renderContent();
    }).catch(function (err) {
      if (!state.$root || token !== state.mountToken) return;
      Hive.ui.renderErrorState($container, {
        title: tr('firmware.load_err_title', 'Failed to Load Firmware & Backup'),
        message: (err && err.message) || tr('firmware.load_err_msg', 'Could not load system firmware and backup telemetry.'),
        onRetry: function () { mount($container); }
      });
    });

    $container.on('click.qFirmware', '#q-ota-logs-toggle-btn', function () {
      state.otaLogsOpen = !state.otaLogsOpen;
      state.otaLogsUserToggled = true;
      renderOtaSection();
    });

    $container.on('click.qFirmware', '#q-ota-refresh-btn', function () {
      var $btn = $(this).addClass('loading disabled');
      refreshOtaStatus().finally(function () {
        if (state.$root) $btn.removeClass('loading disabled');
      });
    });

    $container.on('click.qFirmware', '#q-ota-mark-good-btn', function () {
      var $btn = $(this).addClass('loading disabled');
      Hive.services.firmware
        .markOtaGood()
        .then(function () {
          Hive.ui.notify({ title: tr('firmware.slot_good_title', 'Slot Confirmed Good'), message: tr('firmware.slot_good_msg', 'Active system slot is permanently confirmed as primary.'), type: 'success' });
          return refreshOtaStatus();
        })
        .catch(function (err) {
          Hive.ui.notify({ title: tr('firmware.slot_good_err_title', 'Slot Confirmation Failed'), message: (err && err.message) || tr('firmware.slot_good_err_msg', 'Could not confirm active slot.'), type: 'error' });
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });

    $container.on('click.qFirmware', '#q-ota-rollback-btn', function () {
      var slots = (state.ota && Array.isArray(state.ota.slots)) ? state.ota.slots : [];
      var standby = slots.find(function (s) { return s.class === 'rootfs' && s.state !== 'booted'; });
      var targetName = (standby && standby.bootname) || tr('firmware.slot_standby_lower', 'standby');
      Hive.ui.confirm({
        title: tr('firmware.rollback_confirm_title', { slot: targetName }, 'Switch to Slot {slot}?'),
        message: tr('firmware.rollback_confirm_msg', { slot: targetName }, 'Switch to standby Slot {slot} on next reboot? Your current slot remains intact as an automatic fallback if boot fails.'),
        confirmText: tr('firmware.rollback_confirm_btn', { slot: targetName }, 'Stage Slot {slot}'),
        danger: false,
        onConfirm: function () {
          if (!state.$root) return;
          var $btn = state.$root.find('#q-ota-rollback-btn').addClass('loading disabled');
          Hive.services.firmware
            .rollbackOta()
            .then(function (res) {
              Hive.ui.notify({
                title: tr('firmware.rollback_staged_title', 'Standby Slot Staged'),
                message: (res && res.message) || tr('firmware.rollback_staged_msg', { slot: targetName }, 'Slot {slot} staged for next safe reboot.'),
                type: 'success'
              });
              return refreshOtaStatus();
            })
            .catch(function (err) {
              Hive.ui.notify({ title: tr('firmware.rollback_failed_title', 'Slot Switch Failed'), message: (err && err.message) || tr('firmware.rollback_failed_msg', 'Could not stage standby slot.'), type: 'error' });
            })
            .finally(function () {
              if (state.$root) $btn.removeClass('loading disabled');
            });
        }
      });
    });

    $container.on('click.qFirmware', '#q-ota-select-file-btn', function () {
      state.$root.find('#q-ota-file-input').val('').trigger('click');
    });

    $container.on('change.qFirmware', '#q-ota-file-input', function () {
      var file = this.files && this.files[0];
      if (!file) return;
      if (file.size > 350 * 1024 * 1024) {
        Hive.ui.notify({ title: tr('firmware.bundle_too_large_title', 'Bundle Too Large'), message: tr('firmware.bundle_too_large_msg', 'OTA bundle exceeds 350 MB limit.'), type: 'error' });
        return;
      }
      state.otaSelectedFile = file;
      state.otaInspectInfo = null;
      renderOtaSection();
    });

    $container.on('click.qFirmware', '#q-ota-inspect-btn', function () {
      if (!state.otaSelectedFile) return;
      var $btn = $(this).addClass('loading disabled');
      Hive.services.firmware
        .inspectOtaBundle(state.otaSelectedFile)
        .then(function (res) {
          if (!state.$root) return;
          state.otaInspectInfo = res;
          renderOtaSection();
          var inf = (res && res.info) || {};
          var devCompat = (state.ota && state.ota.compatible) || '';
          var isCompatMismatch = Boolean(inf.compatible && devCompat && inf.compatible !== devCompat);
          if (isCompatMismatch) {
            Hive.ui.notify({
              title: tr('firmware.incompat_bundle_title', 'Incompatible Hardware Bundle'),
              message: tr('firmware.incompat_bundle_msg', { target: inf.compatible, required: devCompat }, 'Bundle targets "{target}" but this router requires "{required}". Installation is blocked.'),
              type: 'error',
              displayTime: 7000
            });
          } else if (res && res.verified === false) {
            Hive.ui.notify({
              title: tr('firmware.manifest_unverified_title', 'Manifest Inspected (Unverified Signature)'),
              message: tr('firmware.manifest_unverified_msg', { name: inf.version || state.otaSelectedFile.name }, 'Read manifest for {name}, but no trusted keyring was present to verify its cryptographic signature.'),
              type: 'warning',
              displayTime: 6500
            });
          } else {
            Hive.ui.notify({ title: tr('firmware.bundle_verified_title', 'Bundle Verified'), message: tr('firmware.bundle_verified_msg', { name: inf.version || state.otaSelectedFile.name }, 'Verified signed update package for {name}.'), type: 'success' });
          }
        })
        .catch(function (err) {
          Hive.ui.notify({ title: tr('firmware.bundle_verify_err_title', 'Bundle Verification Failed'), message: (err && err.message) || tr('firmware.bundle_verify_err_msg', 'Invalid or untrusted update package.'), type: 'error', displayTime: 6500 });
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });

    $container.on('click.qFirmware', '#q-ota-install-file-btn', function () {
      if (!state.otaSelectedFile || state.otaUploading) return;
      var file = state.otaSelectedFile;
      Hive.ui.confirm({
        title: tr('firmware.install_bundle_confirm_title', 'Install System Update Bundle?'),
        message: tr('firmware.install_bundle_confirm_msg', { name: file.name }, 'Flash "{name}" to the inactive A/B slot? Your running router remains online during flashing and all persistent /data settings are preserved.'),
        confirmText: tr('firmware.btn_flash_inactive', 'Flash Inactive Slot'),
        danger: false,
        onConfirm: function () {
          state.otaUploading = true;
          state.otaUploadPct = 0;
          var onUnloadOta = function (ev) {
            if (!state.otaUploading) return;
            ev.preventDefault();
            ev.returnValue = '';
            return '';
          };
          window.addEventListener('beforeunload', onUnloadOta);
          var clearUnloadOta = function () { window.removeEventListener('beforeunload', onUnloadOta); };
          state.otaJob = null;
          renderOtaSection();
          var lastUploadRenderAt = 0;
          Hive.services.firmware
            .installOtaBundle(file, function (pct) {
              var now = Date.now();
              if (pct === state.otaUploadPct) return;
              if (pct < 100 && now - lastUploadRenderAt < 200) return;
              lastUploadRenderAt = now;
              state.otaUploadPct = pct;
              renderOtaSection();
            })
            .then(function (res) {
              clearUnloadOta();
              if (!state.$root) return;
              state.otaUploading = false;
              state.otaJob = (res && res.job) || { state: 'installing', percent: 5, logs: [] };
              renderOtaSection();
              startOtaPolling();
            })
            .catch(function (err) {
              clearUnloadOta();
              if (!state.$root) return;
              state.otaUploading = false;
              renderOtaSection();
              Hive.ui.notify({ title: tr('firmware.install_rejected_title', 'Update Install Rejected'), message: (err && err.message) || tr('firmware.install_rejected_msg', 'Failed to upload or start system update.'), type: 'error', displayTime: 6500 });
            });
        }
      });
    });

    $container.on('click.qFirmware', '#q-ota-check-updates-btn', function () {
      if (state.otaCheckingRelease) return;
      var tok = state.mountToken;
      state.otaCheckingRelease = true;
      state.otaReleaseError = '';
      renderReleaseSection();
      Hive.services.firmware
        .checkOtaRelease(true)
        .then(function (res) {
          if (!state.$root || tok !== state.mountToken) return;
          state.otaRelease = res || null;
          state.otaReleaseError = '';
          if (res && res.update_available) {
            Hive.ui.notify({
              title: tr('firmware.rel_new_badge', 'Update Available'),
              message: tr('firmware.rel_found_toast', { ver: res.tag_name || res.latest_version || '' }, 'NetBeeRF {ver} is available on GitHub Releases.'),
              type: 'info',
              displayTime: 4500
            });
          } else if (res && !res.no_releases) {
            Hive.ui.notify({
              title: tr('firmware.rel_up_to_date', 'Up to Date'),
              message: tr('firmware.rel_uptodate_toast', { ver: res.current_version || '' }, 'You are already running the latest NetBeeRF release ({ver}).'),
              type: 'success',
              displayTime: 3500
            });
          }
        })
        .catch(function (err) {
          if (!state.$root || tok !== state.mountToken) return;
          state.otaRelease = null;
          state.otaReleaseError = (err && err.message) || tr('firmware.rel_check_err', 'Unable to reach GitHub Releases — check internet connectivity.');
        })
        .finally(function () {
          state.otaCheckingRelease = false;
          if (state.$root && tok === state.mountToken) {
            renderReleaseSection();
            if (Hive.icons) Hive.icons.render(state.$root.find('#q-ota-release-result')[0]);
          }
        });
    });

    $container.on('click.qFirmware', '#q-ota-install-release-btn', function () {
      var rel = state.otaRelease;
      if (!rel || !rel.bundle_found || !rel.bundle_url) return;
      var verTag = rel.tag_name || rel.latest_version || '';
      Hive.ui.confirm({
        title: tr('firmware.rel_install_confirm_title', { ver: verTag }, 'Install NetBeeRF {ver}?'),
        message: tr('firmware.rel_install_confirm_msg', { ver: verTag, name: rel.bundle_name || '' }, 'Download "{name}" from official GitHub Releases, verify its cryptographic signature, and flash it to the inactive A/B slot?'),
        confirmText: tr('firmware.rel_btn_download_install', 'Download & Install'),
        danger: false,
        onConfirm: function () {
          if (!state.$root) return;
          var $btn = state.$root.find('#q-ota-install-release-btn').addClass('loading disabled');
          Hive.services.firmware
            .installOtaUrl(rel.bundle_url)
            .then(function (res) {
              if (!state.$root) return;
              state.otaJob = (res && res.job) || { state: 'installing', percent: 5, logs: [] };
              renderOtaSection();
              startOtaPolling();
            })
            .catch(function (err) {
              Hive.ui.notify({ title: tr('firmware.install_url_err_title', 'Update Install Failed'), message: (err && err.message) || tr('firmware.install_url_err_msg', 'Could not start remote update download.'), type: 'error', displayTime: 6500 });
            })
            .finally(function () {
              if (state.$root) $btn.removeClass('loading disabled');
            });
        }
      });
    });

    $container.on('click.qFirmware', '#q-ota-reboot-btn', function () {
      Hive.ui.confirm({
        title: tr('firmware.ota_reboot_confirm_title', 'Reboot Into Updated Slot?'),
        message: tr('firmware.ota_reboot_confirm_msg', 'Reboot NetBeeRF into the newly installed system slot? If the new version fails to start cleanly, the router automatically rolls back to the previous slot.'),
        confirmText: tr('firmware.btn_reboot_now', 'Reboot Now'),
        danger: false,
        onConfirm: function () {
          if (!state.$root) return;
          var $btn = state.$root.find('#q-ota-reboot-btn').addClass('loading disabled');
          Hive.services.firmware
            .rebootOta()
            .then(function (res) {
              Hive.ui.showReconnectOverlay({
                title: tr('firmware.ota_rebooting_title', { mode: (res && res.mode) || 'tryboot' }, 'Rebooting Into Updated Slot ({mode})'),
                message: (res && res.message) || tr('firmware.ota_rebooting_msg', 'NetBeeRF is booting into the updated A/B firmware slot. If startup fails, it automatically rolls back to the previous slot.'),
                targetUrl: window.location.origin + '/',
                waitBeforePollMs: 10000,
                maxWaitMs: 240000
              });
            })
            .catch(function (err) {
              if (state.$root) $btn.removeClass('loading disabled');
              Hive.ui.notify({ title: tr('firmware.reboot_failed_title', 'Reboot Failed'), message: (err && err.message) || tr('firmware.ota_reboot_err_msg', 'Could not trigger OTA reboot.'), type: 'error' });
            });
        }
      });
    });

    $container.on('input.qFirmware', '#q-fw-backup-pass', function () {
      var hasVal = String($(this).val() || '').length > 0;
      state.$root.find('#q-fw-backup-pass2-wrap').prop('hidden', !hasVal);
      if (!hasVal) state.$root.find('#q-fw-backup-pass2').val('');
    });

    $container.on('click.qFirmware', '#q-fw-backup-dl-btn', function () {
      var $btn = $(this);
      if ($btn.hasClass('loading')) return;
      var pass = String(state.$root.find('#q-fw-backup-pass').val() || '');
      var pass2 = String(state.$root.find('#q-fw-backup-pass2').val() || '');
      if (pass && pass.length < 8) {
        Hive.ui.notify({ title: tr('firmware.pass_short_title', 'Passphrase Too Short'), message: tr('firmware.pass_short_msg', 'Use at least 8 characters for backup encryption, or leave blank for plain .tar.gz.'), type: 'error' });
        return;
      }
      if (pass && pass !== pass2) {
        Hive.ui.notify({ title: tr('firmware.pass_mismatch_title', 'Passphrase Mismatch'), message: tr('firmware.pass_mismatch_msg', 'Confirm backup passphrase does not match. Re-enter both fields carefully.'), type: 'error' });
        return;
      }
      function executeDownload() {
        $btn.addClass('loading disabled');
        Hive.services.firmware
          .downloadBackup(pass)
          .then(function (res) {
            var fallbackName = pass ? 'netbee-backup.nbak' : 'netbee-backup.tar.gz';
            Hive.ui.downloadBlob(res.filename || fallbackName, res.blob);
            try { window.localStorage.setItem('netbee_last_backup_at', new Date().toISOString()); } catch (e) { }
            if (state.$root) {
              state.$root.find('#q-ota-backup-nudge').attr('hidden', true);
              state.$root.find('#q-fw-backup-pass, #q-fw-backup-pass2').val('');
              state.$root.find('#q-fw-backup-pass2-wrap').prop('hidden', true);
            }
            Hive.ui.notify({ title: pass ? tr('firmware.backup_enc_dl_title', 'Encrypted Backup Downloaded') : tr('firmware.backup_dl_title', 'Backup Downloaded'), message: tr('firmware.backup_saved_msg', { file: res.filename || fallbackName }, 'Saved {file}.'), type: 'success' });
          })
          .catch(function (err) {
            Hive.ui.notify({ title: tr('firmware.backup_export_err_title', 'Backup Export Failed'), message: (err && err.message) || tr('firmware.backup_export_err_msg', 'Could not generate configuration archive.'), type: 'error' });
          })
          .finally(function () {
            if (state.$root) $btn.removeClass('loading disabled');
          });
      }
      if (!pass) {
        Hive.ui.confirm({
          title: tr('firmware.unenc_confirm_title', 'Download Unencrypted Backup?'),
          message: tr('firmware.unenc_confirm_msg', 'No passphrase was entered. Plain .tar.gz archives contain WireGuard private keys, PPPoE passwords, and TLS keys in plaintext. Set an 8+ character passphrase for AES-256-GCM .nbak encryption before uploading to cloud storage.'),
          confirmText: tr('firmware.btn_dl_unencrypted', 'Download Unencrypted (.tar.gz)'),
          danger: true,
          onConfirm: executeDownload
        });
        return;
      }
      executeDownload();
    });

    $container.on('click.qFirmware', '#q-fw-backup-inspect-btn', function () {
      var $btn = $(this);
      if ($btn.hasClass('loading')) return;
      if (state.backupFilesOpen) {
        state.backupFilesOpen = false;
        renderBackupFilesList();
        return;
      }
      $btn.addClass('loading disabled');
      Hive.services.firmware
        .getBackupFiles()
        .then(function (res) {
          if (!state.$root) return;
          state.backupFiles = res || { files: [], total_bytes: 0 };
          state.backupFilesOpen = true;
          renderBackupFilesList();
        })
        .catch(function (err) {
          Hive.ui.notify({ title: tr('firmware.inspect_err_title', 'Inspection Failed'), message: err.message || tr('firmware.inspect_err_msg', 'Could not read backup file manifest.'), type: 'error' });
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });

    $container.on('click.qFirmware', '#q-fw-backup-hide-btn', function () {
      state.backupFilesOpen = false;
      renderBackupFilesList();
    });

    $container.on('click.qFirmware', '#q-fw-reboot-btn', function () {
      if (Hive.shell && Hive.shell.confirmReboot) Hive.shell.confirmReboot();
    });

    $container.on('click.qFirmware', '#q-fw-poweroff-btn', function () {
      if (Hive.shell && Hive.shell.confirmPoweroff) Hive.shell.confirmPoweroff();
    });

    $container.on('click.qFirmware', '#q-fw-factory-reset-btn', function () {
      $('#q-fr-confirm-input').val('');
      $('#q-fr-confirm-field').removeClass('error');
      $('#q-fr-confirm-err').attr('hidden', true);
      $('#q-fr-reboot-chk').checkbox('set checked');
      Hive.ui.openModal('#q-factory-reset-modal');
    });

    $container.on('click.qFirmware', '#q-fw-restore-btn', function () {
      $('#q-fw-restore-input').val('').trigger('click');
    });

    $container.on('change.qFirmware', '#q-fw-restore-input', function () {
      var file = this.files && this.files[0];
      if (!file) return;
      if (file.size > 16 * 1024 * 1024) {
        Hive.ui.notify({ title: tr('firmware.archive_too_large_title', 'Archive Too Large'), message: tr('firmware.archive_too_large_msg', 'Backup archive exceeds 16 MB limit.'), type: 'error' });
        return;
      }
      file.arrayBuffer().then(function (buf) {
        state.pendingRestoreBuffer = buf;
        state.pendingRestoreName = file.name;
        var head = new Uint8Array(buf.slice(0, 6));
        var isEnc = String.fromCharCode.apply(null, head) === 'NBBAK1' || /\.nbak$/i.test(file.name);
        $('#q-rest-filename').text(file.name);
        $('#q-rest-pass').val('');
        $('#q-rest-pass-wrap').prop('hidden', !isEnc);
        Hive.ui.openModal('#q-restore-confirm-modal');
      });
    });

    $(document).on('keydown.qFirmwareModal', '#q-rest-pass', function (e) {
      if (e.key === 'Enter') {
        e.preventDefault();
        $('#q-rest-confirm-btn').trigger('click');
      }
    });

    $(document).on('click.qFirmwareModal', '#q-rest-confirm-btn', function () {
      if (!state.pendingRestoreBuffer) return;
      var pass = String($('#q-rest-pass').val() || '');
      if (!$('#q-rest-pass-wrap').prop('hidden') && !pass) {
        Hive.ui.notify({ title: tr('firmware.pass_req_title', 'Passphrase Required'), message: tr('firmware.pass_req_msg', 'Enter the decryption passphrase for this encrypted .nbak archive.'), type: 'error' });
        return;
      }
      var $btn = $(this);
      $btn.addClass('loading disabled');
      Hive.services.firmware
        .restoreBackup(state.pendingRestoreBuffer, pass)
        .then(function (res) {
          var autoReboot = $('#q-rest-reboot').is(':checked');
          state.pendingRestoreBuffer = null;
          $('#q-rest-pass').val('');
          $('#q-restore-confirm-modal').modal('hide');
          if (autoReboot) {
            Hive.ui.notify({
              title: tr('firmware.restored_rebooting_title', 'Backup Restored — Rebooting'),
              message: tr('firmware.restored_rebooting_msg', 'Configuration archive restored. Rebooting router now so all restored network, firewall, and DNS settings take effect...'),
              type: 'success',
              displayTime: 6500
            });
            Hive.api.request('/system/reboot', { method: 'POST' }).catch(function () { });
            if (Hive.store && Hive.store.discardStaged) Hive.store.discardStaged();
            if (Hive.ui && typeof Hive.ui.showReconnectOverlay === 'function') {
              Hive.ui.showReconnectOverlay({
                title: tr('firmware.restored_rebooting_title', 'Backup Restored — Rebooting'),
                subtitle: tr('firmware.restored_rebooting_msg', 'Configuration archive restored. Rebooting router now so all restored network, firewall, and DNS settings take effect...'),
                initialDelayMs: 6000
              });
            } else {
              window.setTimeout(function () {
                if (Hive.auth && typeof Hive.auth.handleUnauthorized === 'function') Hive.auth.handleUnauthorized(true);
              }, 1200);
            }
            return;
          }
          Hive.ui.notify({
            title: tr('firmware.restored_title', 'Backup Restored'),
            message: tr('firmware.restored_msg', 'Configuration archive restored. Sign back in and reboot the router to activate all restored network and firewall settings.'),
            type: 'success',
            displayTime: 6500
          });
          if (res && res.reauth_required && Hive.auth && typeof Hive.auth.handleUnauthorized === 'function') {
            if (Hive.store && Hive.store.discardStaged) Hive.store.discardStaged();
            window.setTimeout(function () {
              Hive.auth.handleUnauthorized(true);
            }, 900);
          } else {
            if (Hive.store && Hive.store.discardStaged) Hive.store.discardStaged();
            var rehydrate = Hive.services && Hive.services.bootstrapAll ? Hive.services.bootstrapAll().catch(function () { }) : Promise.resolve();
            rehydrate.then(loadAndRender);
          }
        })
        .catch(function (err) {
          Hive.ui.notify({ title: tr('firmware.restore_rejected_title', 'Restore Rejected'), message: err.message || tr('firmware.restore_rejected_msg', 'Invalid backup archive or passphrase.'), type: 'error', displayTime: 6000 });
        })
        .finally(function () {
          $btn.removeClass('loading disabled');
        });
    });

    function runFactoryReset() {
      var tokenVal = $.trim($('#q-fr-confirm-input').val());
      var reboot = $('#q-fr-reboot').is(':checked');
      if (tokenVal !== 'RESET') {
        $('#q-fr-confirm-field').addClass('error');
        $('#q-fr-confirm-err').removeAttr('hidden');
        return;
      }
      $('#q-fr-confirm-field').removeClass('error');
      $('#q-fr-confirm-err').attr('hidden', true);

      var $btn = $('#q-fr-exec-btn');
      if ($btn.hasClass('loading')) return;
      $btn.addClass('loading disabled');

      Hive.services.firmware
        .factoryReset('RESET', reboot)
        .then(function (res) {
          $('#q-factory-reset-modal').modal('hide');
          if (Hive.store && Hive.store.discardStaged) Hive.store.discardStaged();
          Hive.ui.showReconnectOverlay({
            title: reboot ? tr('firmware.fr_rebooting_title', 'Factory Reset & Rebooting') : tr('firmware.fr_applied_title', 'Factory Reset Applied'),
            message: reboot
              ? ((res && res.message) || tr('firmware.fr_rebooting_msg', 'Restoring factory defaults and rebooting. Sign in at https://192.168.10.1 with admin / netbee once back online.'))
              : tr('firmware.fr_restarting_msg', 'Services and TLS certificate are restarting with factory defaults. Sign in at https://192.168.10.1 with admin / netbee once back online.'),
            targetUrl: 'https://192.168.10.1/',
            waitBeforePollMs: reboot ? 10000 : 4000,
            maxWaitMs: 180000
          });
        })
        .catch(function (err) {
          Hive.ui.notify({ title: tr('firmware.fr_failed_title', 'Factory Reset Failed'), message: err.message || tr('firmware.fr_failed_msg', 'Could not execute factory reset.'), type: 'error' });
        })
        .finally(function () {
          $btn.removeClass('loading disabled');
        });
    }

    $(document).on('click.qFirmwareModal', '#q-fr-exec-btn', runFactoryReset);
    $(document).on('submit.qFirmwareModal', '#q-fr-form', function (e) { e.preventDefault(); runFactoryReset(); });

    state.stateListener = function (e) {
      var reason = e && e.detail ? e.detail.reason : '';
      if (Hive.store.isRuntimeOnlyReason(reason)) return;
      loadAndRender();
    };
    window.addEventListener('hive:statechange', state.stateListener);
  }

  function unmount() {
    state.mountToken += 1;
    state.pendingRestoreBuffer = null;
    state.otaSelectedFile = null;
    state.otaInspectInfo = null;
    stopOtaPolling();
    $(document).off('.qFirmwareModal');
    cleanupDetachedModals();
    if (state.stateListener) {
      window.removeEventListener('hive:statechange', state.stateListener);
      state.stateListener = null;
    }
    if (state.$root) {
      state.$root.off('.qFirmware');
      state.$root = null;
    }
  }

  Hive.router.register('/system/firmware', {
    title: 'Firmware & Backup',
    group: 'System',
    mount: mount,
    unmount: unmount
  });
})(window, window.jQuery);

/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2026 yalcer and NetBee OS contributors
   Hive — System Module: Backup & System Image (#/system/firmware)
   NetBee OS Running Image / Storage Summary, Backup Inspector & Factory Reset
   ========================================================================== */
(function (window, $) {
  'use strict';

  var Hive = (window.Hive = window.Hive || {});

  var state = {
    $root: null,
    mountToken: 0,
    system: null,
    ota: null,
    otaJob: null,
    otaUploadPct: 0,
    otaUploading: false,
    otaSelectedFile: null,
    otaInspectInfo: null,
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
              title: 'OTA Update Installed',
              message: job.message || 'Inactive slot flashed. Reboot to boot into the updated image.',
              type: 'success',
              displayTime: 6000
            });
            refreshOtaStatus();
          } else if (job && job.state === 'failed') {
            Hive.ui.notify({
              title: 'OTA Update Failed',
              message: job.error || job.message || 'RAUC installation failed.',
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
    if (mount === '/var/log') return '/var/log (RAM tmpfs — SD wear protection)';
    if (mount === '/data') return '/data (Persistent A/B Configuration & Data)';
    if (mount === '/boot') return '/boot (FAT32 Boot Firmware Partition)';
    if (mount === '/') return '/ (Active Rootfs Slot)';
    return mount + ' (Mounted Partition)';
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

    // Status pills & notice banner
    var modeBadge = ota.ab_mode
      ? '<span class="ui label q-status-success q-mono">A/B Active · Slot ' + esc(ota.booted_slot || 'A') + '</span>'
      : ota.available
      ? '<span class="ui label q-status-info q-mono">RAUC Ready (Single-Disk Mode)</span>'
      : '<span class="ui label q-badge-square q-mono">RAUC Not Installed</span>';
    state.$root.find('#q-ota-mode-badge').html(modeBadge);

    var notices = [];
    if (!ota.available) {
      notices.push('<div class="ui info message" style="margin-bottom:var(--q-space-3);"><div class="q-message-body"><div class="header">RAUC OTA Pending Image Build</div><p>Rebuild the SD card image with <code>make build</code> to include the RAUC A/B update controller and GPT partition layout.</p></div></div>');
    } else if (!ota.ab_mode) {
      notices.push('<div class="ui info message" style="margin-bottom:var(--q-space-3);"><div class="q-message-body"><div class="header">Single-Disk / QEMU Environment Detected</div><p>A/B slot flashing activates on the Raspberry Pi 5 GPT microSD image (<code>p1..p6</code>). You can still inspect and verify signed <code>.raucb</code> bundles here.</p></div></div>');
    }
    if (ota.available && !ota.keyring_present) {
      notices.push('<div class="ui warning message" style="margin-bottom:var(--q-space-3);"><div class="q-message-body"><div class="header">Verification Keyring Not Embedded</div><p>Generate signing keys with <code>make ota-keys</code> and rebuild so <code>/etc/rauc/keyring.pem</code> can cryptographically verify incoming OTA bundles.</p></div></div>');
    }
    if (hasPendingReboot) {
      notices.push(
        '<div class="ui positive message" style="margin-bottom:var(--q-space-3);align-items:center;justify-content:space-between;flex-wrap:wrap;">' +
        '  <div class="q-message-body"><div class="header">Update Ready — Reboot Required (tryboot armed)</div><p>Slot <strong>' + esc(targetRebootSlot || 'Inactive') + '</strong> is flashed and staged for one-shot <code>tryboot</code>. All persistent settings on <code>/data</code> will be preserved; if boot fails, Raspberry Pi 5 automatically rolls back to the previous slot.</p></div>' +
        '  <button type="button" class="ui small primary button" id="q-ota-reboot-btn"><i data-lucide="rotate-cw" class="q-icon q-icon-sm"></i><span>Reboot into Slot ' + esc(targetRebootSlot || 'Next') + '</span></button>' +
        '</div>'
      );
    }
    state.$root.find('#q-ota-notices').html(notices.join(''));

    // A/B Slot Cards
    var slotDisplay = rootfsSlots.length
      ? rootfsSlots
      : [
          { name: 'rootfs.0', bootname: 'A', device: '/dev/mmcblk0p4', state: ota.booted_slot === 'A' ? 'booted' : 'inactive', boot_status: 'good', bundle_version: (ota.os && ota.os.version) || '' },
          { name: 'rootfs.1', bootname: 'B', device: '/dev/mmcblk0p5', state: ota.booted_slot === 'B' ? 'booted' : 'inactive', boot_status: 'good', bundle_version: '' }
        ];

    var slotCardsHtml = slotDisplay
      .map(function (sl) {
        var isBooted = sl.state === 'booted' || (ota.booted_slot && sl.bootname === ota.booted_slot);
        var isPending = Boolean(ota.pending_tryboot && sl.bootname === ota.pending_tryboot);
        var stateLabel = isBooted
          ? '<span class="ui mini label q-status-success">Active / Booted</span>'
          : isPending
          ? '<span class="ui mini label q-status-warning">Staged (tryboot)</span>'
          : '<span class="ui mini label q-badge-square">Inactive (Next Target)</span>';
        var healthCls = sl.boot_status === 'bad' ? 'q-status-danger' : sl.boot_status === 'good' ? 'q-status-success' : 'q-status-info';
        var healthText = sl.boot_status ? sl.boot_status : 'unknown';
        var childBoot = slots.find(function (c) { return c.parent === sl.name; });
        return (
          '<div class="q-ota-slot-card' + (isBooted ? ' is-booted' : '') + '">' +
          '  <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:8px;">' +
          '    <div><strong class="q-mono" style="font-size:14px;">Slot ' + esc(sl.bootname || sl.name) + '</strong> <span class="q-mono q-text-muted" style="font-size:11.5px;">(' + esc(sl.name) + ')</span></div>' +
          '    <div style="display:flex;gap:6px;flex-wrap:wrap;">' + stateLabel + '<span class="ui mini label ' + healthCls + ' q-mono">' + esc(healthText) + '</span></div>' +
          '  </div>' +
          '  <div class="q-kv-list">' +
          '    <div class="q-kv-row"><span class="q-kv-label">RootFS Device</span><span class="q-kv-value q-mono">' + esc(sl.device || '—') + (childBoot ? ' · Boot ' + esc(childBoot.device) : '') + '</span></div>' +
          '    <div class="q-kv-row"><span class="q-kv-label">Installed Version</span><span class="q-kv-value q-mono">' + esc(sl.bundle_version || (isBooted && ota.os && ota.os.version ? ota.os.version : '—')) + (sl.bundle_build ? ' (' + esc(sl.bundle_build) + ')' : '') + '</span></div>' +
          '    <div class="q-kv-row"><span class="q-kv-label">Last Updated</span><span class="q-kv-value q-mono">' + esc(sl.installed_timestamp || 'Factory Image') + '</span></div>' +
          '  </div>' +
          '</div>'
        );
      })
      .join('');
    state.$root.find('#q-ota-slots').html(slotCardsHtml);

    // Selected file & inspect summary
    var $fileInfo = state.$root.find('#q-ota-file-summary');
    if (state.otaSelectedFile) {
      var f = state.otaSelectedFile;
      var inspectHtml = '';
      if (state.otaInspectInfo && state.otaInspectInfo.info) {
        var inf = state.otaInspectInfo.info;
        inspectHtml =
          '<div class="q-kv-list" style="margin-top:8px;">' +
          '  <div class="q-kv-row"><span class="q-kv-label">Bundle Version</span><span class="q-kv-value q-mono">' + esc(inf.version || '—') + (inf.compatible ? ' · ' + esc(inf.compatible) : '') + '</span></div>' +
          '  <div class="q-kv-row"><span class="q-kv-label">Description</span><span class="q-kv-value">' + esc(inf.description || '—') + '</span></div>' +
          '  <div class="q-kv-row"><span class="q-kv-label">Signature</span><span class="q-kv-value">' + (state.otaInspectInfo.verified ? '<span class="ui mini label q-status-success">Verified against keyring</span>' : '<span class="ui mini label q-status-warning">Unverified (no keyring)</span>') + '</span></div>' +
          '</div>';
      }
      $fileInfo
        .html(
          '<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;">' +
          '  <span class="q-mono" style="font-size:12.5px;"><strong>' + esc(f.name) + '</strong> (' + esc(formatBytesShort(f.size)) + ')</span>' +
          '  <div style="display:flex;gap:6px;flex-wrap:wrap;">' +
          '    <button type="button" class="ui mini secondary button" id="q-ota-inspect-btn"' + (isInstalling ? ' disabled' : '') + '><i data-lucide="shield-check" class="q-icon q-icon-sm"></i><span>Verify &amp; Inspect</span></button>' +
          '    <button type="button" class="ui mini primary button" id="q-ota-install-file-btn"' + (isInstalling || !ota.available || !ota.keyring_present ? ' disabled' : '') + '><i data-lucide="rocket" class="q-icon q-icon-sm"></i><span>Install to Inactive Slot</span></button>' +
          '  </div>' +
          '</div>' +
          inspectHtml
        )
        .removeAttr('hidden');
    } else {
      $fileInfo.attr('hidden', true).empty();
    }

    // Progress & log viewer
    var $progWrap = state.$root.find('#q-ota-progress-wrap');
    if (state.otaUploading || (job && job.state && job.state !== 'idle')) {
      var pct = state.otaUploading ? state.otaUploadPct : Math.max(0, Math.min(100, Number(job.percent || 0)));
      var barCls = job.state === 'failed' ? 'error' : job.state === 'completed' ? 'success' : 'info';
      var statusText = state.otaUploading
        ? ('Uploading bundle to router (' + pct + '%)...')
        : (job.message || ('State: ' + job.state));
      var logLines = Array.isArray(job.logs) && job.logs.length ? job.logs.join('\n') : statusText;
      $progWrap
        .html(
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;font-size:12.5px;">' +
          '  <span>' + esc(statusText) + '</span>' +
          '  <strong class="q-mono">' + pct + '%</strong>' +
          '</div>' +
          '<div class="ui small ' + barCls + ' progress" data-percent="' + pct + '" style="margin-bottom:8px;"><div class="bar" style="width:' + pct + '%;"></div></div>' +
          '<details' + (job.state === 'failed' ? ' open' : '') + '>' +
          '  <summary class="q-text-muted" style="cursor:pointer;font-size:12px;">RAUC Installer Output</summary>' +
          '  <pre class="q-code-block q-ota-log-term">' + esc(logLines) + '</pre>' +
          '</details>'
        )
        .removeAttr('hidden');
    } else {
      $progWrap.attr('hidden', true).empty();
    }

    state.$root.find('#q-ota-mark-good-btn').prop('disabled', !ota.available || !ota.ab_mode || isInstalling);
    state.$root.find('#q-ota-install-url-btn').prop('disabled', isInstalling || !ota.available || !ota.keyring_present);
    if (Hive.icons) Hive.icons.render(state.$root[0]);
  }

  function renderBackupFilesList() {
    if (!state.$root) return;
    var $wrap = state.$root.find('#q-fw-backup-files-wrap');
    if (!state.backupFilesOpen || !state.backupFiles) {
      $wrap.attr('hidden', true);
      return;
    }
    var esc = Hive.format.escapeHtml;
    var files = state.backupFiles.files || [];
    var rows = files.length
      ? files
          .map(function (f) {
            return (
              '<tr>' +
              '  <td class="q-mono" style="font-size:12px;">' + esc(f.path) + '</td>' +
              '  <td class="q-mono q-text-secondary" style="text-align:right;width:96px;">' + esc(formatBytesShort(f.size)) + '</td>' +
              '</tr>'
            );
          })
          .join('')
      : '<tr><td colspan="2" class="q-text-muted" style="text-align:center;padding:12px;">No persisted configuration files found yet.</td></tr>';

    $wrap
      .html(
        '<div style="display:flex;justify-content:space-between;align-items:center;margin-top:var(--q-space-3);font-size:12px;">' +
        '  <span class="q-text-secondary">Whitelisted backup manifest (<strong class="q-mono">' + files.length + ' files</strong> · <span class="q-mono">' + esc(formatBytesShort(state.backupFiles.total_bytes || 0)) + '</span> uncompressed)</span>' +
        '  <button type="button" class="ui mini button q-btn-ghost" id="q-fw-backup-hide-btn">Hide List</button>' +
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
    var fmt = Hive.format;
    var esc = fmt.escapeHtml;

    state.$root.find('#q-fw-kpis').html(
      '<div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">Running OS Image</span><span class="ui label q-status-success q-mono">Active</span></div><div class="q-kpi-value" style="font-size:18px;">' + esc(sys.firmware || 'NetBee OS') + '</div><div class="q-kpi-sub"><span class="q-mono">' + esc(sys.model || 'Raspberry Pi 5') + '</span></div></div>' +
      '<div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">Linux Kernel</span></div><div class="q-kpi-value" style="font-size:18px;">' + esc(sys.kernel || 'Linux aarch64') + '</div><div class="q-kpi-sub"><span class="q-mono">' + esc(sys.arch || 'aarch64') + '</span><span>nftables + CAKE</span></div></div>' +
      '<div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">Root Partition</span></div><div class="q-kpi-value" style="font-size:18px;">' + (sys.rootfsExpanded ? '<span class="q-text-success">Expanded</span>' : '<span class="q-text-warning">Initial Size</span>') + '</div><div class="q-kpi-sub"><span>ext4 + RAM /var/log</span></div></div>' +
      '<div class="q-kpi-card"><div class="q-kpi-head"><span class="q-kpi-label">System Uptime</span></div><div class="q-kpi-value" style="font-size:18px;">' + esc(fmt.uptime(sys.uptimeSeconds || 0)) + '</div><div class="q-kpi-sub"><span class="q-mono">' + esc(sys.fqdn || 'netbee.lan') + '</span></div></div>'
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
    state.otaUploading = false;
    state.otaUploadPct = 0;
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

      var html =
        '<div class="q-page-header">' +
        '  <div>' +
        '    <h1 class="q-page-title">System, OTA &amp; Backup</h1>' +
        '    <p class="q-page-subtitle">Atomic RAUC A/B firmware updates with persistent settings, storage health, configuration archive backup &amp; restore, and factory reset.</p>' +
        '  </div>' +
        '</div>' +

        '<div class="q-kpi-grid" id="q-fw-kpis"></div>' +

        '<div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '  <div class="q-card-header">' +
        '    <div>' +
        '      <h2 class="q-card-title"><i data-lucide="refresh-cw" class="q-icon q-text-accent"></i><span>Atomic A/B OTA Firmware Update (RAUC)</span></h2>' +
        '      <p class="q-card-subtitle">Flash signed <code>.raucb</code> updates to the inactive slot while preserving all router settings on <code>/data</code>, with automatic Raspberry Pi 5 <code>tryboot</code> rollback on failure.</p>' +
        '    </div>' +
        '    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">' +
        '      <span id="q-ota-mode-badge"></span>' +
        '      <button type="button" class="ui mini secondary button" id="q-ota-mark-good-btn" title="Confirm active slot as healthy"><i data-lucide="check-circle" class="q-icon q-icon-sm"></i><span>Mark Active Good</span></button>' +
        '      <button type="button" class="ui mini basic button" id="q-ota-refresh-btn"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>Refresh</span></button>' +
        '    </div>' +
        '  </div>' +
        '  <div id="q-ota-notices"></div>' +
        '  <div class="q-ota-slots-grid" id="q-ota-slots" style="margin-bottom:var(--q-space-4);"></div>' +
        '  <div class="q-backup-grid">' +
        '    <div style="padding:var(--q-space-3);border-radius:var(--q-radius-md);border:1px solid var(--q-border-subtle);background:var(--q-elevated);">' +
        '      <div style="font-weight:600;margin-bottom:4px;">Upload Signed Bundle (<code>.raucb</code>)</div>' +
        '      <p class="q-text-muted" style="font-size:12px;margin-bottom:10px;">Select a signed NetBee OS RAUC bundle built with <code>make bundle</code> to verify and flash to the inactive slot.</p>' +
        '      <input type="file" id="q-ota-file-input" accept=".raucb,application/octet-stream" hidden>' +
        '      <button type="button" class="ui small secondary button" id="q-ota-select-file-btn"><i data-lucide="upload" class="q-icon q-icon-sm"></i><span>Select .raucb Bundle</span></button>' +
        '      <div id="q-ota-file-summary" class="q-diag-result-box" style="margin-top:10px;" hidden></div>' +
        '    </div>' +
        '    <div style="padding:var(--q-space-3);border-radius:var(--q-radius-md);border:1px solid var(--q-border-subtle);background:var(--q-elevated);">' +
        '      <div style="font-weight:600;margin-bottom:4px;">Install From HTTPS / HTTP URL</div>' +
        '      <p class="q-text-muted" style="font-size:12px;margin-bottom:10px;">Stream or download a signed <code>.raucb</code> release directly from a local server or release mirror.</p>' +
        '      <form class="ui form" id="q-ota-url-form" novalidate>' +
        '        <div class="ui action fluid input">' +
        '          <input type="url" id="q-ota-url-input" class="q-mono" placeholder="https://releases.example.com/netbee-os-0.2.0-rpi5.raucb">' +
        '          <button type="submit" class="ui small primary button" id="q-ota-install-url-btn">Install URL</button>' +
        '        </div>' +
        '      </form>' +
        '    </div>' +
        '  </div>' +
        '  <div id="q-ota-progress-wrap" style="margin-top:var(--q-space-4);" hidden></div>' +
        '</div>' +

        '<div class="q-backup-grid" style="margin-bottom:var(--q-space-4);">' +
        '  <div class="q-card">' +
        '    <div class="q-card-header">' +
        '      <div>' +
        '        <h2 class="q-card-title"><i data-lucide="download" class="q-icon q-text-accent"></i><span>Download Configuration Backup (<code>.tar.gz</code>)</span></h2>' +
        '        <p class="q-card-subtitle">Exports network topology, firewall policies, WireGuard keys, DNS/DHCP reservations, startup scripts, SSH keys, and TLS certificates into a verified archive.</p>' +
        '      </div>' +
        '    </div>' +
        '    <div style="display:flex;gap:8px;flex-wrap:wrap;">' +
        '      <button type="button" class="ui primary button" id="q-fw-backup-dl-btn"><i data-lucide="download" class="q-icon q-icon-sm"></i><span>Download .tar.gz Backup</span></button>' +
        '      <button type="button" class="ui basic button" id="q-fw-backup-inspect-btn"><i data-lucide="file-search" class="q-icon q-icon-sm"></i><span>Inspect Included Files</span></button>' +
        '    </div>' +
        '    <div id="q-fw-backup-files-wrap" hidden></div>' +
        '  </div>' +

        '  <div class="q-card">' +
        '    <div class="q-card-header">' +
        '      <div>' +
        '        <h2 class="q-card-title"><i data-lucide="upload" class="q-icon q-text-accent"></i><span>Restore Configuration Archive (<code>.tar.gz</code>)</span></h2>' +
        '        <p class="q-card-subtitle">Validates path safety against traversal/symlinks, restores whitelisted NetBee OS configuration files atomically, and reloads system services.</p>' +
        '      </div>' +
        '    </div>' +
        '    <input type="file" id="q-fw-restore-input" accept=".tar.gz,.tgz,application/gzip,application/x-gzip" hidden>' +
        '    <button type="button" class="ui secondary button" id="q-fw-restore-btn"><i data-lucide="upload" class="q-icon q-icon-sm"></i><span>Select .tar.gz Archive to Restore</span></button>' +
        '  </div>' +
        '</div>' +

        '<div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '  <div class="q-card-header"><div><h2 class="q-card-title"><i data-lucide="hard-drive" class="q-icon q-text-accent"></i><span>Storage &amp; SD Card Wear-Protection Layout</span></h2><p class="q-card-subtitle">High-frequency syslog and DHCP/DNS runtime logs live in RAM <code>tmpfs</code> to preserve microSD endurance.</p></div></div>' +
        '  <div id="q-fw-disks"></div>' +
        '</div>' +

        '<div class="q-card" style="margin-bottom:var(--q-space-4);">' +
        '  <div class="q-card-header">' +
        '    <div>' +
        '      <h2 class="q-card-title"><i data-lucide="rotate-ccw" class="q-icon q-text-danger"></i><span>Factory Reset Appliance</span></h2>' +
        '      <p class="q-card-subtitle">Wipes all custom router settings and restores NetBee OS factory defaults: LAN <code>eth0</code> = <code>192.168.10.1/24</code>, WAN <code>eth1</code> = DHCP, Web UI password <code>netbee</code>, default AdGuardHome &amp; firewall policy.</p>' +
        '    </div>' +
        '  </div>' +
        '  <button type="button" class="ui basic negative button" id="q-fw-factory-reset-btn"><i data-lucide="alert-octagon" class="q-icon q-icon-sm"></i><span>Reset Router to Factory Defaults...</span></button>' +
        '</div>' +

        '<div class="q-card">' +
        '  <div class="q-card-header">' +
        '    <div>' +
        '      <h2 class="q-card-title"><i data-lucide="scale" class="q-icon q-text-accent"></i><span>License &amp; Open-Source Attributions</span></h2>' +
        '      <p class="q-card-subtitle">NetBee OS, <code>netbeed</code>, and the Hive control plane are free software licensed under the <strong>GNU Affero General Public License v3.0 only (AGPL-3.0-only)</strong>.</p>' +
        '    </div>' +
        '    <a class="ui small secondary button" href="https://github.com/yalcer/NetBee" target="_blank" rel="noopener noreferrer"><i data-lucide="external-link" class="q-icon q-icon-sm"></i><span>Source Code (GitHub)</span></a>' +
        '  </div>' +
        '  <div class="q-text-secondary" style="font-size:12.5px;line-height:1.6;">' +
        '    <p style="margin:0 0 var(--q-space-2);">Under GNU AGPL-3.0 Section 13, anyone interacting with a modified network instance is entitled to the complete Corresponding Source from the repository linked above.</p>' +
        '    <p style="margin:0;">Includes third-party open-source components under their respective licenses: <strong>AdGuardHome</strong> (GPL-3.0-only), <strong>Linux Kernel</strong> &amp; <strong>BusyBox</strong> (GPL-2.0-only), <strong>RAUC</strong> (LGPL-2.1-only), <strong>nftables</strong> / <strong>WireGuard</strong> (GPL-2.0), <strong>Dropbear</strong> / <strong>Fomantic-UI</strong> / <strong>jQuery</strong> (MIT), <strong>Lucide</strong> (ISC), and <strong>Inter</strong> / <strong>JetBrains Mono</strong> (SIL OFL 1.1). Full license texts are stored on this device under <code class="q-mono">/usr/share/licenses/</code>.</p>' +
        '  </div>' +
        '</div>' +

        // Restore Confirmation Modal
        '<div class="ui mini modal" id="q-restore-confirm-modal" role="dialog" aria-labelledby="q-rest-title">' +
        '  <div class="header">' +
        '    <span class="q-modal-header-title" id="q-rest-title"><i data-lucide="alert-triangle" class="q-icon q-text-warning"></i><span>Restore Backup Archive?</span></span>' +
        '  </div>' +
        '  <div class="content">' +
        '    <p>Overwrite active router configuration with <strong class="q-mono" id="q-rest-filename"></strong> and reload firewall, network, and DNS/DHCP services?</p>' +
        '  </div>' +
        '  <div class="actions">' +
        '    <button type="button" class="ui secondary cancel button">Cancel</button>' +
        '    <button type="button" class="ui primary button" id="q-rest-confirm-btn">Restore Now</button>' +
        '  </div>' +
        '</div>' +

        // Factory Reset Confirmation Modal
        '<div class="ui small modal" id="q-factory-reset-modal" role="dialog" aria-labelledby="q-fr-title">' +
        '  <div class="header">' +
        '    <span class="q-modal-header-title" id="q-fr-title"><i data-lucide="alert-octagon" class="q-icon q-text-danger"></i><span>Confirm Factory Reset</span></span>' +
        '    <button type="button" class="ui mini icon button q-btn-ghost cancel" aria-label="Close"><i data-lucide="x" class="q-icon"></i></button>' +
        '  </div>' +
        '  <div class="content">' +
        '    <p class="q-text-secondary" style="margin-bottom:var(--q-space-3);">This permanently erases custom firewall rules, WireGuard keys/peers, PPPoE credentials, DHCP static leases, cron schedules, and custom TLS/SSH settings. Download a backup archive first if needed.</p>' +
        '    <form class="ui form" id="q-fr-form" novalidate>' +
        '      <div class="field required" id="q-fr-confirm-field">' +
        '        <label for="q-fr-confirm-input">Type <code class="q-mono">RESET</code> to confirm</label>' +
        '        <input id="q-fr-confirm-input" type="text" class="q-mono" autocomplete="off" placeholder="RESET">' +
        '        <span class="q-field-error" id="q-fr-confirm-err" hidden>Type RESET in uppercase to authorize factory reset.</span>' +
        '      </div>' +
        '      <div class="field" style="margin-bottom:0;">' +
        '        <div class="ui toggle checkbox" id="q-fr-reboot-chk"><input type="checkbox" id="q-fr-reboot" checked><label for="q-fr-reboot">Reboot appliance automatically after restoring factory defaults</label></div>' +
        '      </div>' +
        '    </form>' +
        '  </div>' +
        '  <div class="actions">' +
        '    <button type="button" class="ui secondary cancel button">Cancel</button>' +
        '    <button type="button" class="ui negative button" id="q-fr-exec-btn">Erase &amp; Factory Reset</button>' +
        '  </div>' +
        '</div>';

      $container.html(html);
      if (Hive.icons) Hive.icons.render();
      if (Hive.ui) Hive.ui.init($container);
      renderContent();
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
          Hive.ui.notify({ title: 'Slot Confirmed Good', message: 'Active RAUC slot is permanently committed as primary.', type: 'success' });
          return refreshOtaStatus();
        })
        .catch(function (err) {
          Hive.ui.notify({ title: 'Mark Good Failed', message: (err && err.message) || 'Could not confirm active slot.', type: 'error' });
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });

    $container.on('click.qFirmware', '#q-ota-select-file-btn', function () {
      state.$root.find('#q-ota-file-input').val('').trigger('click');
    });

    $container.on('change.qFirmware', '#q-ota-file-input', function () {
      var file = this.files && this.files[0];
      if (!file) return;
      if (file.size > 350 * 1024 * 1024) {
        Hive.ui.notify({ title: 'Bundle Too Large', message: 'OTA bundle exceeds 350 MB limit.', type: 'error' });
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
          Hive.ui.notify({ title: 'Bundle Verified', message: 'Parsed RAUC manifest for ' + ((res && res.info && res.info.version) || state.otaSelectedFile.name) + '.', type: 'success' });
        })
        .catch(function (err) {
          Hive.ui.notify({ title: 'Bundle Verification Failed', message: (err && err.message) || 'Invalid or untrusted RAUC bundle.', type: 'error', displayTime: 5500 });
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });

    $container.on('click.qFirmware', '#q-ota-install-file-btn', function () {
      if (!state.otaSelectedFile || state.otaUploading) return;
      var file = state.otaSelectedFile;
      Hive.ui.confirm({
        title: 'Install RAUC OTA Bundle?',
        message: 'Flash "' + file.name + '" to the inactive A/B slot? Your running router remains online during flashing and all persistent /data settings are preserved.',
        confirmText: 'Flash Inactive Slot',
        danger: false,
        onConfirm: function () {
          state.otaUploading = true;
          state.otaUploadPct = 0;
          renderOtaSection();
          Hive.services.firmware
            .installOtaBundle(file, function (pct) {
              state.otaUploadPct = pct;
              renderOtaSection();
            })
            .then(function (res) {
              if (!state.$root) return;
              state.otaUploading = false;
              state.otaJob = (res && res.job) || { state: 'installing', percent: 5, logs: [] };
              renderOtaSection();
              startOtaPolling();
            })
            .catch(function (err) {
              if (!state.$root) return;
              state.otaUploading = false;
              renderOtaSection();
              Hive.ui.notify({ title: 'OTA Install Rejected', message: (err && err.message) || 'Failed to upload or start RAUC install.', type: 'error', displayTime: 5500 });
            });
        }
      });
    });

    $container.on('submit.qFirmware', '#q-ota-url-form', function (e) {
      e.preventDefault();
      var url = $.trim(state.$root.find('#q-ota-url-input').val());
      if (!Hive.validators || !Hive.validators.isHttpUrl(url)) {
        Hive.ui.notify({ title: 'Invalid OTA URL', message: 'Enter a valid http:// or https:// URL to a signed .raucb bundle.', type: 'error' });
        return;
      }
      Hive.ui.confirm({
        title: 'Install OTA Update from URL?',
        message: 'Download, verify signature, and flash ' + url + ' into the inactive A/B slot?',
        confirmText: 'Start OTA Install',
        danger: false,
        onConfirm: function () {
          var $btn = state.$root.find('#q-ota-install-url-btn').addClass('loading disabled');
          Hive.services.firmware
            .installOtaUrl(url)
            .then(function (res) {
              if (!state.$root) return;
              state.otaJob = (res && res.job) || { state: 'installing', percent: 5, logs: [] };
              renderOtaSection();
              startOtaPolling();
            })
            .catch(function (err) {
              Hive.ui.notify({ title: 'OTA Install Failed', message: (err && err.message) || 'Could not start RAUC URL install.', type: 'error', displayTime: 5500 });
            })
            .finally(function () {
              if (state.$root) $btn.removeClass('loading disabled');
            });
        }
      });
    });

    $container.on('click.qFirmware', '#q-ota-reboot-btn', function () {
      Hive.ui.confirm({
        title: 'Reboot Into Updated Slot?',
        message: 'Reboot NetBee OS using Raspberry Pi 5 tryboot into the newly flashed slot? If the new image fails to come up healthy, the bootloader automatically rolls back to the previous slot.',
        confirmText: 'Reboot Now',
        danger: false,
        onConfirm: function () {
          var $btn = state.$root.find('#q-ota-reboot-btn').addClass('loading disabled');
          Hive.services.firmware
            .rebootOta()
            .then(function (res) {
              Hive.ui.notify({
                title: 'Rebooting (' + ((res && res.mode) || 'tryboot') + ')',
                message: (res && res.message) || 'Router is rebooting into the updated A/B slot...',
                type: 'warning',
                displayTime: 8000
              });
            })
            .catch(function (err) {
              if (state.$root) $btn.removeClass('loading disabled');
              Hive.ui.notify({ title: 'Reboot Failed', message: (err && err.message) || 'Could not trigger OTA reboot.', type: 'error' });
            });
        }
      });
    });

    $container.on('click.qFirmware', '#q-fw-backup-dl-btn', function () {
      var $btn = $(this);
      if ($btn.hasClass('loading')) return;
      $btn.addClass('loading disabled');
      Hive.services.firmware
        .downloadBackup()
        .then(function (res) {
          Hive.ui.downloadBlob(res.filename || 'netbee-backup.tar.gz', res.blob);
          Hive.ui.notify({ title: 'Backup Downloaded', message: 'Saved ' + (res.filename || 'netbee-backup.tar.gz') + '.', type: 'success' });
        })
        .catch(function (err) {
          Hive.ui.notify({ title: 'Backup Failed', message: err.message || 'Could not generate backup archive.', type: 'error' });
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });

    $container.on('click.qFirmware', '#q-fw-backup-inspect-btn', function () {
      var $btn = $(this);
      if ($btn.hasClass('loading')) return;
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
          Hive.ui.notify({ title: 'Inspection Failed', message: err.message || 'Could not read backup file manifest.', type: 'error' });
        })
        .finally(function () {
          if (state.$root) $btn.removeClass('loading disabled');
        });
    });

    $container.on('click.qFirmware', '#q-fw-backup-hide-btn', function () {
      state.backupFilesOpen = false;
      renderBackupFilesList();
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
        Hive.ui.notify({ title: 'Archive Too Large', message: 'Backup archive exceeds 16 MB limit.', type: 'error' });
        return;
      }
      file.arrayBuffer().then(function (buf) {
        state.pendingRestoreBuffer = buf;
        state.pendingRestoreName = file.name;
        $('#q-rest-filename').text(file.name);
        Hive.ui.openModal('#q-restore-confirm-modal');
      });
    });

    $(document).on('click.qFirmwareModal', '#q-rest-confirm-btn', function () {
      if (!state.pendingRestoreBuffer) return;
      var $btn = $(this);
      $btn.addClass('loading disabled');
      Hive.services.firmware
        .restoreBackup(state.pendingRestoreBuffer)
        .then(function () {
          state.pendingRestoreBuffer = null;
          $('#q-restore-confirm-modal').modal('hide');
          Hive.ui.notify({ title: 'Configuration Restored', message: 'Archive restored and services reloaded.', type: 'success', displayTime: 4500 });
          loadAndRender();
        })
        .catch(function (err) {
          Hive.ui.notify({ title: 'Restore Rejected', message: err.message || 'Invalid or corrupted .tar.gz backup archive.', type: 'error', displayTime: 5000 });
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
          Hive.ui.notify({
            title: 'Factory Reset Initiated',
            message: (res && res.message) || 'Restoring factory defaults (LAN 192.168.10.1, password netbee)...',
            type: 'warning',
            displayTime: 7000
          });
          if (!reboot) loadAndRender();
        })
        .catch(function (err) {
          Hive.ui.notify({ title: 'Factory Reset Failed', message: err.message || 'Could not execute factory reset.', type: 'error' });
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
    title: 'System & Backup',
    group: 'System',
    mount: mount,
    unmount: unmount
  });
})(window, window.jQuery);

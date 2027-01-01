/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2026 Y.A.C. (yalcer)
   Project: NetBeeRF (https://github.com/yalcer/NetBee)

   Hive — Application Configuration, Navigation Manifest, Auth & Live API Client
   Connected to NetBeeRF backend daemon (netbeed) over HTTPS + CSRF + SSE.
   ========================================================================== */
(function (window) {
  'use strict';

  var Hive = (window.Hive = window.Hive || {});
  var CSRF_SESSION_KEY = 'hive.csrfToken';

  Hive.config = {
    appName: 'Hive',
    slogan: 'NetBeeRF Firewall',
    version: '0.5.0',
    storageKeys: {
      theme: 'hive.theme',
      sidebarCollapsed: 'hive.sidebarCollapsed',
      activeRoute: 'hive.activeRoute'
    },
    host: {
      hostname: 'netbee',
      domain: 'lan',
      managementIp: '192.168.10.1',
      operator: 'admin',
      operatorInitials: 'AD',
      role: 'Administrator'
    },
    navigation: [
      {
        id: 'overview',
        label: 'Overview',
        items: [
          {
            id: 'overview-home',
            label: 'System Overview',
            icon: 'layout-dashboard',
            route: '/overview/system',
            group: 'Overview',
            status: 'active',
            description: 'Raspberry Pi 5 hardware health, WAN/LAN throughput, gateways, and storage telemetry.'
          },
          {
            id: 'overview-devices',
            label: 'Connected Devices',
            icon: 'monitor-smartphone',
            route: '/overview/devices',
            group: 'Overview',
            status: 'active',
            description: 'Unified home network devices: online status, traffic activity, 1-click internet pause, bedtime schedule, static IP, and parental controls.'
          },
          {
            id: 'overview-flows',
            label: 'Active Connections',
            icon: 'waves',
            route: '/overview/flows',
            group: 'Overview',
            status: 'active',
            description: 'Live network sessions, protocol breakdown, hostname lookup, and selective connection termination.'
          },
          {
            id: 'overview-statistics',
            label: 'Statistics',
            icon: 'bar-chart-3',
            route: '/overview/statistics',
            group: 'Overview',
            status: 'active',
            description: 'Daily, weekly, and monthly traffic usage, peak download/upload speed records, DNS analytics, and live hardware telemetry.'
          }
        ]
      },
      {
        id: 'network',
        label: 'Network',
        items: [
          {
            id: 'network-interfaces',
            label: 'Interfaces',
            icon: 'network',
            route: '/network/interfaces',
            group: 'Network',
            status: 'active',
            description: 'Configure LAN (eth0), WAN (DHCP / PPPoE / ONT VLAN), IPv6 SLAAC/PD, and ethtool NIC offloads.'
          },
          {
            id: 'network-routing',
            label: 'Routing & Gateways',
            icon: 'git-fork',
            route: '/network/routing',
            group: 'Network',
            status: 'active',
            description: 'WAN upstream gateway status, persisted static IPv4/IPv6 routes, LPM lookup, and ARP/NDP neighbors.'
          },
          {
            id: 'network-dhcp-dns',
            label: 'DHCP & DNS',
            icon: 'globe',
            route: '/network/services',
            group: 'Network',
            status: 'active',
            description: 'NetBee LAN DHCP pool, active leases, static MAC reservations, upstream DNS, and rewrites.'
          },
          {
            id: 'network-sqm',
            label: 'Smart Queue (QoS)',
            icon: 'gauge',
            route: '/network/sqm',
            group: 'Network',
            status: 'active',
            description: 'Anti-bufferbloat bandwidth shaping for low-latency gaming, calls, and fair sharing across devices.'
          },
          {
            id: 'network-diagnostics',
            label: 'Diagnostics',
            icon: 'terminal',
            route: '/network/diagnostics',
            group: 'Network',
            status: 'active',
            description: 'Live Ping, MTR traceroute, nslookup, bounded tcpdump packet capture, and iperf3 benchmark.'
          }
        ]
      },
      {
        id: 'security',
        label: 'Security',
        items: [
          {
            id: 'security-firewall',
            label: 'Firewall Rules',
            icon: 'shield',
            route: '/security/firewall',
            group: 'Security',
            status: 'active',
            description: 'nftables input/forward filter rules, flow offload, custom raw .nft snippets, and ruleset viewer.'
          },
          {
            id: 'security-nat',
            label: 'NAT & Port Forward',
            icon: 'arrow-left-right',
            route: '/security/nat',
            group: 'Security',
            status: 'active',
            description: 'Inbound WAN port forwarding (DNAT) rules with optional source CIDR restriction and WAN masquerade.'
          },
          {
            id: 'security-vpn',
            label: 'WireGuard VPN',
            icon: 'lock-keyhole',
            route: '/security/vpn',
            group: 'Security',
            status: 'active',
            description: 'Kernel WireGuard server configuration, Curve25519/PSK peer provisioning, and .conf export.'
          },
          {
            id: 'security-adblock',
            label: 'Ad/Tracker Block',
            icon: 'shield-ban',
            route: '/security/adblock',
            group: 'Security',
            status: 'active',
            description: 'NetBee DNS filter lists, custom block/allowlist domains, one-click blocked services, and query log.'
          }
        ]
      },
      {
        id: 'system',
        label: 'System',
        items: [
          {
            id: 'system-settings',
            label: 'General & Services',
            icon: 'sliders-horizontal',
            route: '/system/settings',
            group: 'System',
            status: 'active',
            description: 'Hostname, timezone, Chrony NTP, system daemons, watchdog, and DDNS.'
          },
          {
            id: 'system-waggle',
            label: 'Waggle Actions',
            icon: 'zap',
            route: '/system/waggle',
            group: 'System',
            status: 'active',
            description: 'Shortcuts-style router automation engine: time schedules, live network/device/VPN triggers, conditions, and multi-step actions.'
          },
          {
            id: 'system-access',
            label: 'Users & Access',
            icon: 'users',
            route: '/system/access',
            group: 'System',
            status: 'active',
            description: 'Web & OS administrator password (root), SSH policy & authorized keys, and HTTPS certificates.'
          },
          {
            id: 'system-firmware',
            label: 'Firmware & Backup',
            icon: 'hard-drive',
            route: '/system/firmware',
            group: 'System',
            status: 'active',
            description: 'RAUC A/B OTA firmware updates, encrypted .nbak / .tar.gz configuration backup & restore, and factory reset.'
          },
          {
            id: 'system-logs',
            label: 'System Logs',
            icon: 'scroll-text',
            route: '/system/logs',
            group: 'System',
            status: 'active',
            description: 'Unified RAM syslog (/var/log/messages) and Linux kernel ring buffer (dmesg) with live terminal and structured views.'
          }
        ]
      }
    ],
    moduleScripts: {
      '/setup': 'assets/js/modules/setup.js',
      '/overview/system': 'assets/js/modules/overview.js',
      '/overview/devices': 'assets/js/modules/devices.js',
      '/overview/flows': 'assets/js/modules/flows.js',
      '/overview/statistics': 'assets/js/modules/statistics.js',
      '/network/interfaces': 'assets/js/modules/interfaces.js',
      '/network/routing': 'assets/js/modules/routing.js',
      '/network/services': 'assets/js/modules/network-services.js',
      '/network/sqm': 'assets/js/modules/sqm.js',
      '/network/diagnostics': 'assets/js/modules/diagnostics.js',
      '/security/firewall': 'assets/js/modules/firewall.js',
      '/security/nat': 'assets/js/modules/nat.js',
      '/security/vpn': 'assets/js/modules/vpn.js',
      '/security/adblock': 'assets/js/modules/adblock.js',
      '/system/waggle': 'assets/js/modules/waggle.js',
      '/system/settings': 'assets/js/modules/settings.js',
      '/system/access': 'assets/js/modules/access.js',
      '/system/firmware': 'assets/js/modules/firmware.js',
      '/system/logs': 'assets/js/modules/logs.js',
      '/system/service-logs': 'assets/js/modules/logs.js',
      '/system/kernel-logs': 'assets/js/modules/logs.js'
    }
  };

  /* ---- Session & CSRF Manager ---- */
  var sessionState = {
    authenticated: false,
    username: 'admin',
    csrfToken: '',
    expiresAt: '',
    mustChangePassword: false,
    rootPasswordDefault: false
  };

  try {
    sessionState.csrfToken = window.sessionStorage.getItem(CSRF_SESSION_KEY) || '';
  } catch (err) {
    // Ignore storage restriction
  }

  function saveCsrf(token) {
    sessionState.csrfToken = token || '';
    try {
      if (token) window.sessionStorage.setItem(CSRF_SESSION_KEY, token);
      else window.sessionStorage.removeItem(CSRF_SESSION_KEY);
    } catch (err) {
      // Ignore
    }
  }

  function applySessionPayload(data) {
    sessionState.authenticated = true;
    sessionState.username = (data && data.username) || 'admin';
    sessionState.expiresAt = (data && data.expires_at) || '';
    sessionState.mustChangePassword = Boolean(data && data.must_change_password);
    sessionState.rootPasswordDefault = Boolean(data && data.root_password_default);
    if (data && data.csrf_token) {
      saveCsrf(data.csrf_token);
    }
    return Object.assign({}, sessionState);
  }

  function clearSessionState() {
    sessionState.authenticated = false;
    sessionState.expiresAt = '';
    sessionState.mustChangePassword = false;
    sessionState.rootPasswordDefault = false;
    saveCsrf('');
  }

  Hive.auth = {
    getSession: function () {
      return Object.assign({}, sessionState);
    },
    getCsrfToken: function () {
      return sessionState.csrfToken;
    },
    isAuthenticated: function () {
      return sessionState.authenticated;
    },
    clearMustChangePassword: function () {
      sessionState.mustChangePassword = false;
    },
    setRootPasswordDefault: function (val) {
      sessionState.rootPasswordDefault = Boolean(val);
    },
    checkSession: function (opts) {
      var reqOpts = Object.assign({ method: 'GET', skipAuthRedirect: true }, opts || {});
      return Hive.api
        .request('/auth/me', reqOpts)
        .then(function (data) {
          return applySessionPayload(data);
        })
        .catch(function (err) {
          if (err && err.status === 401) {
            clearSessionState();
            return null;
          }
          throw err;
        });
    },
    login: function (username, password) {
      return Hive.api
        .request('/auth/login', {
          method: 'POST',
          skipAuthRedirect: true,
          body: { username: String(username || 'admin').trim(), password: String(password || '') }
        })
        .then(function (data) {
          var s = applySessionPayload(data);
          window.dispatchEvent(new CustomEvent('hive:authenticated', { detail: s }));
          return s;
        });
    },
    logout: function () {
      return Hive.api
        .request('/auth/logout', { method: 'POST', skipAuthRedirect: true })
        .catch(function () {})
        .then(function () {
          clearSessionState();
          window.dispatchEvent(new CustomEvent('hive:unauthorized', { detail: { manual: true } }));
        });
    },
    handleUnauthorized: function (force) {
      var wasAuth = sessionState.authenticated;
      clearSessionState();
      if (wasAuth || force) {
        window.dispatchEvent(new CustomEvent('hive:unauthorized'));
      }
    }
  };

  /* ---- Live HTTPS REST + Binary API Client ---- */
  Hive.api = {
    baseUrl: '/api/v1',
    mode: 'live',
    request: function (endpoint, options) {
      var opts = options || {};
      var method = String(opts.method || 'GET').toUpperCase();
      var url = endpoint.indexOf('/api/') === 0 ? endpoint : Hive.api.baseUrl + (endpoint.charAt(0) === '/' ? endpoint : '/' + endpoint);

      var headers = Object.assign({}, opts.headers || {});
      if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
        var csrf = Hive.auth.getCsrfToken();
        if (csrf) {
          headers['X-CSRF-Token'] = csrf;
        }
      }

      var fetchOpts = {
        method: method,
        credentials: 'same-origin',
        headers: headers
      };

      if (opts.body !== undefined && opts.body !== null && method !== 'GET' && method !== 'HEAD') {
        if (opts.rawBody) {
          fetchOpts.body = opts.body;
          if (opts.contentType) {
            headers['Content-Type'] = opts.contentType;
          }
        } else {
          headers['Content-Type'] = 'application/json';
          fetchOpts.body = JSON.stringify(opts.body);
        }
      }

      var timeoutMs = opts.timeoutMs !== undefined
        ? Number(opts.timeoutMs)
        : (opts.rawBody ? 0 : 25000);
      var controller = (timeoutMs > 0 && typeof window.AbortController === 'function')
        ? new window.AbortController()
        : null;
      var timeoutId = null;
      if (controller) {
        fetchOpts.signal = controller.signal;
        timeoutId = window.setTimeout(function () {
          try { controller.abort(); } catch (e) {}
        }, timeoutMs);
      }

      return window.fetch(url, fetchOpts)
        .catch(function (err) {
          if (timeoutId) { window.clearTimeout(timeoutId); timeoutId = null; }
          var isTimeout = Boolean(err && err.name === 'AbortError');
          if (!opts.suppressOfflineSignal && typeof window.dispatchEvent === 'function') {
            try {
              window.dispatchEvent(new CustomEvent('hive:networkerror', {
                detail: { endpoint: endpoint, timeout: isTimeout }
              }));
            } catch (e) {}
          }
          if (isTimeout) {
            var _t = Hive.i18n ? Hive.i18n.t : function (_k, _p, fb) { return fb || _k; };
            var timeoutErr = new Error(_t('api.timeout', { sec: Math.round(timeoutMs / 1000) }, 'Request timed out after {sec}s — router may be reloading.'));
            timeoutErr.isNetworkError = true;
            timeoutErr.isTimeout = true;
            throw timeoutErr;
          }
          if (err && typeof err === 'object') {
            err.isNetworkError = true;
          }
          throw err;
        })
        .then(function (resp) {
          if (timeoutId) { window.clearTimeout(timeoutId); timeoutId = null; }
        if (resp.status === 401 && !opts.skipAuthRedirect) {
          Hive.auth.handleUnauthorized();
          var _tAuth = Hive.i18n ? Hive.i18n.t : function (_k, fb) { return fb || _k; };
          throw new Error(_tAuth('api.auth_required', 'Authentication required — please sign in.'));
        }

        if (opts.responseType === 'blob') {
          if (!resp.ok) {
            return resp.text().then(function (txt) {
              var msg = 'HTTP ' + resp.status;
              try {
                var parsed = JSON.parse(txt);
                if (parsed && parsed.error) msg = parsed.error;
              } catch (e) {
                if (txt) msg = txt;
              }
              throw new Error(msg);
            });
          }
          var disp = resp.headers.get('Content-Disposition') || '';
          var match = disp.match(/filename="?([^";]+)"?/i);
          return resp.blob().then(function (blob) {
            return {
              blob: blob,
              filename: match ? match[1] : ''
            };
          });
        }

        return resp.text().then(function (rawText) {
          var data = null;
          if (rawText) {
            try {
              data = JSON.parse(rawText);
            } catch (e) {
              data = { raw: rawText };
            }
          }
          if (!resp.ok) {
            var rawErr = data && typeof data.raw === 'string' ? data.raw.trim() : '';
            if (rawErr && rawErr.charAt(0) === '<') rawErr = '';
            var errMsg =
              (data && (data.error || data.message)) ||
              (rawErr ? rawErr.slice(0, 240) : '') ||
              (Hive.i18n ? Hive.i18n.t('api.request_failed', { status: resp.status }, 'Request failed (HTTP {status})') : ('Request failed (HTTP ' + resp.status + ')'));
            var err = new Error(errMsg);
            err.status = resp.status;
            err.data = data;
            throw err;
          }
          if (
            data &&
            data.pending_commit &&
            (typeof data.pending_commit.active === 'boolean' || typeof data.pending_commit.pending === 'boolean')
          ) {
            window.dispatchEvent(new CustomEvent('hive:pendingcommit', { detail: data.pending_commit }));
          }
          return data;
        });
      });
    }
  };
})(window);

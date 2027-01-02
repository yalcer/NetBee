/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2027 Y.A.C. (yalcer)
   Project: NetBeeRF (https://github.com/yalcer/NetBee)

   Hive — Live Domain Services Layer (netbeed HTTPS API Integration)
   Bridges all 17 UI modules and Hive.store staged-diff commits to netbeed.
   ========================================================================== */
(function (window) {
  'use strict';

  var Hive = (window.Hive = window.Hive || {});

  function clone(v) {
    return JSON.parse(JSON.stringify(v));
  }

  var DAY_MS = 24 * 60 * 60 * 1000;


  function intervalDaysToMs(value, fallbackDays) {
    var days = Number(value);
    if (!Number.isFinite(days) || days <= 0) days = fallbackDays;
    return Math.round(days) * DAY_MS;
  }

  var idSeq = 0;
  function nextId(prefix) {
    idSeq += 1;
    return prefix + String(Date.now() % 1000000) + String(idSeq);
  }

  function safeGet(endpoint) {
    return Hive.api.request(endpoint, { method: 'GET' }).catch(function () {
      return null;
    });
  }

  function formatLocalQueryTime(raw) {
    if (!raw) return '—';
    var d = new Date(raw);
    if (!isNaN(d.getTime())) {
      var pad = function (n) { return n < 10 ? '0' + n : String(n); };
      return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' +
        pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
    }
    return String(raw).replace('T', ' ').slice(0, 19);
  }

  function mapQueryLogRows(response) {
    var rows = Array.isArray(response && response.data) ? response.data : (Array.isArray(response) ? response : []);
    return rows.map(function (q, idx) {
      var reason = String(q.reason || 'NotFilteredNotFound');
      var isBlocked = reason.indexOf('Filtered') === 0 || reason.indexOf('Blocked') !== -1;
      var isAllowed = reason.indexOf('NotFilteredWhiteList') === 0;
      var isRewritten = reason.indexOf('Rewrite') === 0;
      var question = q.question || {};
      var timeRaw = q.time || q.timestamp || '';
      var rules = Array.isArray(q.rules) ? q.rules.map(function (rule) {
        return {
          text: String((rule && rule.text) || ''),
          filterListId: rule && rule.filter_list_id !== undefined ? Number(rule.filter_list_id) : null
        };
      }).filter(function (rule) { return rule.text || rule.filterListId !== null; }) : [];
      var answers = Array.isArray(q.answer) ? q.answer.map(function (a) {
        return {
          type: String((a && a.type) || ''),
          value: String((a && a.value) || ''),
          ttl: a && a.ttl !== undefined ? Number(a.ttl) : null
        };
      }) : [];
      var origAnswers = Array.isArray(q.original_answer) ? q.original_answer.map(function (a) {
        return {
          type: String((a && a.type) || ''),
          value: String((a && a.value) || '')
        };
      }) : [];
      return {
        id: String(q.id || ('ql-' + idx + '-' + timeRaw)),
        time: formatLocalQueryTime(timeRaw),
        timeRaw: String(timeRaw || ''),
        clientIp: q.client || q.client_ip || '—',
        clientName: (q.client_info && q.client_info.name) || q.client_name || q.client || 'LAN Client',
        clientProto: String(q.client_proto || ''),
        clientId: String(q.client_id || ''),
        domain: String(question.unicode_name || question.name || q.domain || '—').replace(/\.$/, ''),
        type: question.type || q.type || 'A',
        action: isBlocked ? 'blocked' : (isAllowed ? 'allowlisted' : (isRewritten ? 'rewritten' : 'allowed')),
        reason: reason,
        source: reason || 'Upstream',
        rules: rules,
        serviceName: String(q.service_name || ''),
        upstream: String(q.upstream || ''),
        cached: Boolean(q.cached),
        dnssec: Boolean(q.answer_dnssec),
        rcode: String(q.status || ''),
        answers: answers,
        originalAnswers: origAnswers,
        latencyMs: Number(Number(q.elapsedMs || q.elapsed_ms || q.latency_ms || 0).toFixed(2))
      };
    });
  }

  function applyDNSSummaryMetrics(st, dnsMetrics) {
    if (!st || !st.adblock || !dnsMetrics) return;
    st.adblock.statistics = clone(dnsMetrics);
    var totalQ = Number(dnsMetrics.num_dns_queries || 0);
    var blkQ = Number(dnsMetrics.num_blocked_filtering || 0);
    var avgRaw = Number(dnsMetrics.avg_processing_time || 0);
    st.adblock.queriesToday = totalQ;
    st.adblock.blockedToday = blkQ;
    st.adblock.blockedPercent = totalQ > 0 ? Number(((blkQ / totalQ) * 100).toFixed(1)) : 0;
    st.adblock.avgLatencyMs = Number((avgRaw * 1000).toFixed(1));
  }

  function mapDhcpLeases(dhcpRes, lanIf) {
    return ((dhcpRes && dhcpRes.leases) || []).map(function (l, i) {
      return {
        id: 'lease-' + i + '-' + (l.mac || ''),
        hostname: l.hostname || 'unknown-host',
        ip: l.ip || '—',
        mac: l.mac || '—',
        iface: (dhcpRes && dhcpRes.interface_name) || lanIf,
        expires: l.expires ? String(l.expires).replace('T', ' ').slice(0, 19) : 'Active'
      };
    });
  }

  function syncStaticIpState(cleanMac, cleanIp, cleanHost) {
    var id = 'res-' + cleanMac.replace(/[^a-f0-9]/gi, '').toUpperCase();
    Hive.store.updateRuntimeState(function (st) {
      var list = (st.dhcp && Array.isArray(st.dhcp.reservations)) ? st.dhcp.reservations : [];
      var entry = {
        id: id,
        ip: cleanIp,
        mac: cleanMac.toUpperCase(),
        hostname: cleanHost || 'client',
        iface: (st.lanConfig && st.lanConfig.interface) || 'eth0',
        description: 'Pinned static lease'
      };
      var idx = list.findIndex(function (x) { return x.id === id || String(x.mac || '').toLowerCase() === cleanMac; });
      if (idx !== -1) list[idx] = entry;
      else list.push(entry);
      st.dhcp.reservations = list;
    }, 'devices-sync');
    domainHydrated.dhcpDns = false;
  }

  function updateRuntime(mutator, reason) {
    if (Hive.store && Hive.store.updateRuntimeState) Hive.store.updateRuntimeState(mutator, reason || 'service-refresh');
  }

  function netmaskToPrefix(mask) {
    if (!mask) return 24;
    var parts = String(mask).trim().split('.');
    if (parts.length !== 4) return 24;
    var bits = 0;
    for (var i = 0; i < 4; i++) {
      var n = Number(parts[i]) & 255;
      while (n > 0) {
        bits += n & 1;
        n >>= 1;
      }
    }
    return bits || 24;
  }

  function prefixToNetmask(prefix) {
    var p = Math.max(8, Math.min(30, Number(prefix) || 24));
    var mask = [];
    for (var i = 0; i < 4; i++) {
      var n = Math.min(8, Math.max(0, p - i * 8));
      mask.push(n === 0 ? 0 : 256 - Math.pow(2, 8 - n));
    }
    return mask.join('.');
  }

  function parseCidrOrIpMask(cidrStr, fallbackMask) {
    var raw = String(cidrStr || '').trim();
    if (raw.indexOf('/') !== -1) {
      var sp = raw.split('/');
      return {
        ip: sp[0].trim(),
        netmask: prefixToNetmask(Number(sp[1]))
      };
    }
    return {
      ip: raw || '192.168.10.1',
      netmask: fallbackMask || '255.255.255.0'
    };
  }

  function parseDNSUserRules(rulesArr) {
    var blocked = [];
    var allowlist = [];
    var passthrough = [];
    var seenIds = {};
    // Matches standard domains, leading wildcards (*.example.com), trailing/TLD wildcards (redlib.*), inline wildcards, and underscore labels
    var ruleDomainRe = /^(?:\*\.)?(?:[a-z0-9_*][a-z0-9_*-]*\.)+(?:\*|[a-z0-9*-]{2,}|[a-z0-9-]*\*[a-z0-9-]*)$/i;

    function stableRuleId(prefix, host, rawLine) {
      var base = prefix + '-' + String(host || '').toLowerCase().replace(/[^a-zA-Z0-9.-]/g, '_');
      if (!seenIds[base]) {
        seenIds[base] = 1;
        return base;
      }
      // Deterministic content hash for additional rules sharing the same host (position-independent)
      var h = 2166136261;
      var s = String(rawLine || '');
      for (var i = 0; i < s.length; i++) {
        h ^= s.charCodeAt(i);
        h = (h + (h << 1) + (h << 4) + (h << 7) + (h << 8) + (h << 24)) >>> 0;
      }
      var candidate = base + '-' + h.toString(36);
      while (seenIds[candidate]) {
        seenIds[base] += 1;
        candidate = base + '-' + h.toString(36) + '-' + seenIds[base];
      }
      seenIds[candidate] = 1;
      return candidate;
    }

    function splitHostAndMods(rawPart) {
      var s = String(rawPart || '').trim();
      var caretIdx = s.indexOf('^');
      var dollarIdx = s.indexOf('$');
      var cutIdx = -1;
      if (caretIdx !== -1 && dollarIdx !== -1) cutIdx = Math.min(caretIdx, dollarIdx);
      else if (caretIdx !== -1) cutIdx = caretIdx;
      else if (dollarIdx !== -1) cutIdx = dollarIdx;
      var host = (cutIdx !== -1 ? s.slice(0, cutIdx) : s).trim().replace(/\.$/, '');
      var mods = '';
      if (cutIdx !== -1) {
        mods = s.slice(cutIdx);
        if (mods.charAt(0) === '^') mods = mods.slice(1);
        mods = mods.trim();
      }
      return { host: host, mods: mods };
    }

    function isNonDomainModifier(mods) {
      return /\$(?:.*,)?(?:dnsrewrite|badfilter)\b/i.test(String(mods || ''));
    }

    (rulesArr || []).forEach(function (raw) {
      var line = String(raw || '').trim();
      if (!line) return;
      if (line.charAt(0) === '!' || line.charAt(0) === '#') {
        passthrough.push(line);
        return;
      }
      // Allowlist / exception rules: @@||domain^[$mods], @@||*.domain^[$mods], @@domain^[$mods]
      if (line.indexOf('@@') === 0) {
        var restA = line.indexOf('@@||') === 0 ? line.slice(4) : line.slice(2);
        if (restA && restA.charAt(0) !== '/' && !/\s/.test(restA)) {
          var parsedA = splitHostAndMods(restA);
          if (parsedA.host && ruleDomainRe.test(parsedA.host) && !isNonDomainModifier(parsedA.mods)) {
            allowlist.push({
              id: stableRuleId('alw', parsedA.host, line),
              domain: parsedA.host.toLowerCase(),
              rawRule: line,
              reason: parsedA.mods ? ('DNS exception · ' + parsedA.mods) : 'DNS exception rule',
              addedAt: 'Active'
            });
            return;
          }
        }
        passthrough.push(line);
        return;
      }
      // Domain block rules: ||domain^[$mods], ||*.domain^[$mods]
      if (line.indexOf('||') === 0) {
        var restB = line.slice(2);
        if (restB && restB.charAt(0) !== '/' && !/\s/.test(restB)) {
          var parsedB = splitHostAndMods(restB);
          if (parsedB.host && ruleDomainRe.test(parsedB.host) && !isNonDomainModifier(parsedB.mods)) {
            blocked.push({
              id: stableRuleId('blk', parsedB.host, line),
              domain: parsedB.host.toLowerCase(),
              rawRule: line,
              reason: parsedB.mods ? ('Custom block · ' + parsedB.mods) : 'Custom block rule',
              addedAt: 'Active'
            });
            return;
          }
        }
        passthrough.push(line);
        return;
      }
      // Hosts-style block rules: 0.0.0.0 domain, 127.0.0.1 domain, :: domain
      var hostsMatch = line.match(/^(?:0\.0\.0\.0|127\.0\.0\.1|::)\s+(\S+)(?:\s+#.*)?$/);
      if (hostsMatch) {
        var hDom = hostsMatch[1].trim().replace(/\.$/, '');
        if (ruleDomainRe.test(hDom)) {
          blocked.push({
            id: stableRuleId('blk', hDom, line),
            domain: hDom.toLowerCase(),
            rawRule: line,
            reason: 'Hosts block rule',
            addedAt: 'Active'
          });
          return;
        }
      }
      // Bare domain / wildcard block rules: example.com, *.example.com, example.com^$important
      if (line.charAt(0) !== '/' && line.charAt(0) !== '|' && !/\s/.test(line)) {
        var parsedC = splitHostAndMods(line);
        if (parsedC.host && ruleDomainRe.test(parsedC.host) && !isNonDomainModifier(parsedC.mods)) {
          blocked.push({
            id: stableRuleId('blk', parsedC.host, line),
            domain: parsedC.host.toLowerCase(),
            rawRule: line,
            reason: parsedC.mods ? ('Domain block · ' + parsedC.mods) : 'Domain block',
            addedAt: 'Active'
          });
          return;
        }
      }
      // Keep non-domain rules (regex, $dnsrewrite, $badfilter, etc.) intact in Advanced Rules
      passthrough.push(line);
    });
    return { blocked: blocked, allowlist: allowlist, passthrough: passthrough };
  }

  function buildDNSUserRules(blockedList, allowList, passthroughList) {
    var out = Array.isArray(passthroughList) ? passthroughList.slice() : [];
    (blockedList || []).forEach(function (item) {
      var d = String(item.domain || '').trim();
      if (!d) return;
      if (item.rawRule && item.rawRule.toLowerCase().indexOf(d.toLowerCase()) !== -1) {
        out.push(item.rawRule);
      } else if (d.indexOf('||') === 0 || d.indexOf('@@') === 0 || d.indexOf('/') !== -1) {
        out.push(d);
      } else {
        out.push('||' + d.replace(/^\*\./, '') + '^');
      }
    });
    (allowList || []).forEach(function (item) {
      var d = String(item.domain || '').trim();
      if (!d) return;
      if (item.rawRule && item.rawRule.toLowerCase().indexOf(d.toLowerCase()) !== -1) {
        out.push(item.rawRule);
      } else if (d.indexOf('@@') === 0) {
        out.push(d);
      } else {
        out.push('@@||' + d.replace(/^\*\./, '') + '^');
      }
    });
    return out;
  }

  function isIgnoredTrafficIface(name) {
    var s = String(name || '');
    if (!s || s === 'lo') return true;
    return /^(ifb|sit|ip6tnl|ip6gre|gre|teql|dummy|veth|docker)/i.test(s);
  }

  function convertVnstatSeries(vnstatJson, wanCandidates, lanIf) {
    var fallback = {
      '1h': [{ label: 'Now', rx: 0, tx: 0 }],
      '24h': [{ label: 'Now', rx: 0, tx: 0 }]
    };
    if (!vnstatJson || !Array.isArray(vnstatJson.interfaces) || !vnstatJson.interfaces.length) {
      return fallback;
    }
    var candidates = Array.isArray(wanCandidates) ? wanCandidates : [wanCandidates];
    var ifaceObj = null;
    for (var ci = 0; ci < candidates.length; ci++) {
      var cand = candidates[ci];
      if (!cand || isIgnoredTrafficIface(cand)) continue;
      var hit = vnstatJson.interfaces.find(function (x) { return x && x.name === cand; });
      if (hit) {
        ifaceObj = hit;
        break;
      }
    }
    if (!ifaceObj) {
      // Never silently fall back to LAN or virtual IFB interfaces for WAN throughput charts
      ifaceObj = vnstatJson.interfaces.find(function (x) {
        return x && x.name && !isIgnoredTrafficIface(x.name) && x.name !== lanIf;
      }) || null;
    }
    if (!ifaceObj || !ifaceObj.traffic) return fallback;

    function pad2(n) { return n < 10 ? '0' + n : String(n); }

    var fiveMin = ifaceObj.traffic.fiveminute || [];
    if (fiveMin.length) {
      var slice1h = fiveMin.slice(-12);
      fallback['1h'] = slice1h.map(function (pt) {
        var t = pt.time || {};
        return {
          label: pad2(t.hour || 0) + ':' + pad2(t.minute || 0),
          rx: Number((((Number(pt.rx) || 0) * 8) / (300 * 1e6)).toFixed(2)),
          tx: Number((((Number(pt.tx) || 0) * 8) / (300 * 1e6)).toFixed(2))
        };
      });
    }

    var hourly = ifaceObj.traffic.hour || [];
    if (hourly.length) {
      var slice24 = hourly.slice(-24);
      fallback['24h'] = slice24.map(function (pt) {
        var t = pt.time || {};
        return {
          label: pad2(t.hour || 0) + ':00',
          rx: Number((((Number(pt.rx) || 0) * 8) / (3600 * 1e6)).toFixed(2)),
          tx: Number((((Number(pt.tx) || 0) * 8) / (3600 * 1e6)).toFixed(2))
        };
      });
    }

    return fallback;
  }

  function mapSyslogLine(line, idx) {
    var raw = String(line || '');
    // BusyBox syslog format: "Nov 26 15:20:01 netbee daemon.info netbeed[123]: msg"
    var m = raw.match(/^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(?:([a-z0-9]+)\.([a-z0-9]+)\s+)?([^:\s]+?)(?:\[(\d+)\])?:\s*(.*)$/i);
    var sev = 'info';
    var ts = m ? m[1] : '—';
    var lvl = m && m[4] ? m[4].toLowerCase() : '';
    var proc = m ? m[5] : 'syslog';
    var msg = m ? m[7] : raw;

    if (lvl === 'err' || lvl === 'crit' || lvl === 'alert' || lvl === 'emerg') {
      sev = 'error';
    } else if (lvl === 'warn' || lvl === 'warning') {
      sev = 'warning';
    } else if (!lvl) {
      if (/\b(?:fatal|panic|error:|failed)\b/i.test(msg) && !/\bno error\b|\bfailed=0\b/i.test(msg)) {
        sev = 'error';
      } else if (/\b(?:warn|warning|reject|drop|invalid)\b/i.test(msg)) {
        sev = 'warning';
      } else if (/\b(?:started|confirmed|active|reloaded|listening)\b/i.test(msg)) {
        sev = 'success';
      }
    } else if (/\b(?:started|confirmed|active|reloaded|listening)\b/i.test(msg)) {
      sev = 'success';
    }

    return {
      id: 'log-' + idx,
      timestamp: ts,
      severity: sev,
      actor: m && m[6] ? 'PID ' + m[6] : 'system',
      sourceIp: m ? m[2] : 'netbee',
      module: proc,
      summary: msg,
      raw: raw,
      details: { raw: raw, facility: (m && m[3]) || 'daemon', level: lvl || 'info' }
    };
  }

  function mapDmesgLine(line, idx) {
    var raw = String(line || '');
    var bootTime = String(idx);
    var body = raw;
    var bm = raw.match(/^\[\s*([0-9.]+)\]\s*(.*)$/);
    if (bm) {
      bootTime = bm[1];
      body = bm[2];
    }
    var subsys = 'kernel';
    var msg = body;
    var sm = body.match(/^([a-zA-Z0-9_.-]+)(?:\s+([0-9a-f:.]+))?:\s*(.*)$/);
    if (sm) {
      subsys = sm[1];
      msg = sm[3];
    }
    var devMatch = body.match(/\b(eth\d+(?:\.\d+)?|wg\d+|ppp\d+|ifb\d+|lo)\b/);
    var level = 'info';
    if (/error|fail|panic|oops|bug|under-?voltage/i.test(body)) level = 'err';
    else if (/warn|drop|throttl|timeout/i.test(body)) level = 'warn';
    else if (/link becomes ready|up|initialized|registered/i.test(body)) level = 'notice';

    return {
      id: 'kern-' + idx,
      bootTime: bootTime,
      timestamp: '+' + bootTime + 's',
      level: level,
      subsystem: subsys,
      device: devMatch ? devMatch[1] : '—',
      message: msg,
      raw: raw
    };
  }

  function reverseMatchAlias(spec, expectedType, aliases) {
    var raw = String(spec || '').trim();
    if (!raw || !aliases) return raw || 'any';
    var norm = raw.split(',').map(function (s) { return s.trim(); }).filter(Boolean).join(',');
    var keys = Object.keys(aliases);
    for (var i = 0; i < keys.length; i++) {
      var name = keys[i];
      var a = aliases[name];
      if (!a || !Array.isArray(a.members) || !a.members.length) continue;
      if (expectedType === 'port' && a.type !== 'port') continue;
      if (expectedType !== 'port' && a.type === 'port') continue;
      var joined = a.members.map(function (m) { return String(m).trim(); }).filter(Boolean).join(',');
      if (joined === norm) return name;
    }
    return norm || 'any';
  }

  function mapRuleFromBackend(r, lanIf, wanIf, wgIf, aliases) {
    var actionMap = { accept: 'pass', drop: 'block', reject: 'reject' };
    var zone = 'wan';
    if (r.in_iface === lanIf) zone = 'lan';
    else if (r.in_iface === wgIf) zone = 'vpn';
    else if (r.chain === 'forward' && !r.in_iface) zone = 'lan';

    var rawProto = String(r.protocol || 'any').toLowerCase();
    var protoLabel = rawProto === 'tcp_udp' || rawProto === 'both' ? 'TCP+UDP' : rawProto.toUpperCase();

    return {
      id: r.id,
      chain: r.chain || 'input',
      inIface: r.in_iface || '',
      outIface: r.out_iface || '',
      zone: zone,
      direction: r.chain || 'input',
      action: actionMap[r.action] || 'block',
      protocol: protoLabel,
      srcMac: r.src_mac || '',
      source: r.src_addr ? reverseMatchAlias(r.src_addr, 'addr', aliases) : 'any',
      srcPort: r.src_port ? reverseMatchAlias(r.src_port, 'port', aliases) : 'any',
      destination: r.dst_addr ? reverseMatchAlias(r.dst_addr, 'addr', aliases) : 'any',
      port: r.dst_port ? reverseMatchAlias(r.dst_port, 'port', aliases) : 'any',
      icmpType: r.icmp_type || '',
      setDscp: r.set_dscp || '',
      weekdays: Array.isArray(r.weekdays) ? r.weekdays.slice() : [],
      startTime: r.start_time || '',
      stopTime: r.stop_time || '',
      log: Boolean(r.log),
      enabled: Boolean(r.enabled),
      hits: 0,
      description: r.name || r.id
    };
  }

  function resolveAliasSpec(val, aliases) {
    var s = String(val || '').trim();
    if (!s || s.toLowerCase() === 'any' || s === '*') return '';
    if (aliases && aliases[s] && Array.isArray(aliases[s].members) && aliases[s].members.length) {
      return aliases[s].members.map(function (m) { return String(m).trim(); }).filter(Boolean).join(',');
    }
    return s.split(',').map(function (p) { return p.trim(); }).filter(Boolean).join(',');
  }

  function mapRuleToBackend(r, aliases) {
    var actionMap = { pass: 'accept', accept: 'accept', block: 'drop', drop: 'drop', reject: 'reject' };
    var rawProto = String(r.protocol || 'any').toLowerCase();
    var proto = rawProto === 'tcp+udp' || rawProto === 'both' ? 'tcp_udp' : rawProto;
    var rawChain = String(r.chain || r.direction || 'input').toLowerCase();
    var chain = (rawChain === 'forward' || rawChain === 'output' || rawChain === 'outbound' || rawChain === 'input') ? rawChain : 'input';
    var hasPorts = proto === 'tcp' || proto === 'udp' || proto === 'tcp_udp';
    var dstPort = hasPorts ? resolveAliasSpec(r.port, aliases) : '';
    var srcPort = hasPorts ? resolveAliasSpec(r.srcPort, aliases) : '';
    var srcMac = (chain === 'input' || chain === 'forward') ? String(r.srcMac || '').trim() : '';
    if (srcMac.toLowerCase() === 'any') srcMac = '';
    var isIcmp = proto === 'icmp' || proto === 'icmpv6';
    var hasTime = Boolean(r.startTime && r.stopTime);

    return {
      id: String(r.id || nextId('r')).replace(/[^a-zA-Z0-9_-]/g, ''),
      name: String(r.description || r.name || 'Rule').slice(0, 64),
      enabled: Boolean(r.enabled),
      chain: chain,
      action: actionMap[String(r.action || 'drop').toLowerCase()] || 'drop',
      protocol: proto,
      in_iface: (chain === 'input' || chain === 'forward') ? String(r.inIface || '').trim() : '',
      out_iface: (chain === 'forward' || chain === 'output' || chain === 'outbound') ? String(r.outIface || '').trim() : '',
      src_mac: srcMac,
      src_addr: resolveAliasSpec(r.source, aliases),
      src_port: srcPort,
      dst_addr: resolveAliasSpec(r.destination, aliases),
      dst_port: dstPort,
      icmp_type: isIcmp ? String(r.icmpType || '').trim().toLowerCase() : '',
      set_dscp: String(r.setDscp || '').trim().toLowerCase(),
      weekdays: Array.isArray(r.weekdays) ? r.weekdays.slice() : [],
      start_time: hasTime ? String(r.startTime).trim() : '',
      stop_time: hasTime ? String(r.stopTime).trim() : '',
      log: Boolean(r.log)
    };
  }

  function mapPortForwardFromBackend(pf, wanIf) {
    var protoLabel = pf.protocol === 'both' ? 'TCP+UDP' : String(pf.protocol || 'tcp').toUpperCase();
    return {
      id: pf.id,
      iface: wanIf || 'eth1',
      protocol: protoLabel,
      extPort: String(pf.ext_port || ''),
      targetIp: pf.int_ip || '',
      targetPort: pf.int_port ? String(pf.int_port) : String(pf.ext_port || ''),
      intPortRaw: Number(pf.int_port || 0),
      sourceCidr: pf.source_cidr || '',
      natLoopback: Boolean(pf.nat_loopback),
      enabled: Boolean(pf.enabled),
      description: pf.name || pf.id
    };
  }

  function mapPortForwardToBackend(pf) {
    var p = String(pf.protocol || 'TCP').toUpperCase();
    var proto = p === 'TCP+UDP' || p === 'BOTH' ? 'both' : p.toLowerCase();
    var extPort = String(pf.extPort || '').trim();
    var intPort = 0;
    if (extPort.indexOf('-') === -1) {
      if (pf.intPortRaw !== undefined && pf.intPortRaw !== null) {
        intPort = Number(pf.intPortRaw) || 0;
      } else if (pf.targetPort && String(pf.targetPort).trim() !== '' && String(pf.targetPort).indexOf('-') === -1 && String(pf.targetPort).trim() !== extPort) {
        intPort = Number(pf.targetPort) || 0;
      }
    }
    return {
      id: String(pf.id || nextId('pf')).replace(/[^a-zA-Z0-9_-]/g, ''),
      name: String(pf.description || ('DNAT ' + extPort)).slice(0, 64),
      enabled: Boolean(pf.enabled),
      protocol: proto,
      ext_port: extPort,
      int_ip: String(pf.targetIp || '').trim(),
      int_port: intPort,
      source_cidr: String(pf.sourceCidr || '').trim(),
      nat_loopback: Boolean(pf.natLoopback)
    };
  }

  function mapDNSClientFromBackend(c, idx) {
    var i = idx !== undefined ? idx : 0;
    return {
      id: 'cli-' + i + '-' + String((c && c.name) || '').replace(/[^a-zA-Z0-9_-]/g, '_'),
      name: (c && c.name) || 'Client',
      ids: c && Array.isArray(c.ids) ? c.ids.slice() : [],
      useGlobalSettings: !c || c.use_global_settings !== false,
      filteringEnabled: !c || c.filtering_enabled !== false,
      safebrowsingEnabled: Boolean(c && c.safebrowsing_enabled),
      parentalEnabled: Boolean(c && c.parental_enabled),
      safesearchEnabled: Boolean(c && c.safe_search && c.safe_search.enabled),
      safeSearch: c && c.safe_search && typeof c.safe_search === 'object' ? clone(c.safe_search) : null,
      useGlobalBlockedServices: !c || c.use_global_blocked_services !== false,
      blockedServices: c && Array.isArray(c.blocked_services) ? c.blocked_services.slice() : [],
      blockedServicesSchedule: c && c.blocked_services_schedule && typeof c.blocked_services_schedule === 'object' ? clone(c.blocked_services_schedule) : { time_zone: 'Local' },
      upstreams: c && Array.isArray(c.upstreams) ? c.upstreams.slice() : [],
      tags: c && Array.isArray(c.tags) ? c.tags.slice() : [],
      ignoreQueryLog: Boolean(c && c.ignore_querylog),
      ignoreStatistics: Boolean(c && c.ignore_statistics),
      upstreamsCacheEnabled: Boolean(c && c.upstreams_cache_enabled),
      upstreamsCacheSize: Number((c && c.upstreams_cache_size) || 0)
    };
  }

  function mapDNSClientToBackend(c) {
    var body = {
      name: String(c.name || '').trim(),
      ids: Array.isArray(c.ids) ? c.ids.map(function (x) { return String(x).trim(); }).filter(Boolean) : [],
      use_global_settings: Boolean(c.useGlobalSettings),
      filtering_enabled: Boolean(c.filteringEnabled),
      safebrowsing_enabled: Boolean(c.safebrowsingEnabled),
      parental_enabled: Boolean(c.parentalEnabled),
      use_global_blocked_services: Boolean(c.useGlobalBlockedServices),
      blocked_services: Array.isArray(c.blockedServices) ? c.blockedServices : [],
      blocked_services_schedule: c.blockedServicesSchedule && typeof c.blockedServicesSchedule === 'object' ? clone(c.blockedServicesSchedule) : { time_zone: 'Local' },
      upstreams: Array.isArray(c.upstreams) ? c.upstreams : [],
      tags: Array.isArray(c.tags) ? c.tags : [],
      ignore_querylog: Boolean(c.ignoreQueryLog),
      ignore_statistics: Boolean(c.ignoreStatistics),
      upstreams_cache_enabled: Boolean(c.upstreamsCacheEnabled),
      upstreams_cache_size: Math.max(0, Number(c.upstreamsCacheSize || 0))
    };
    if (c.safeSearch && typeof c.safeSearch === 'object') {
      body.safe_search = clone(c.safeSearch);
    } else {
      body.safe_search = Object.assign({
        enabled: Boolean(c.safesearchEnabled),
        google: true,
        youtube: true,
        bing: true,
        duckduckgo: true,
        yandex: true,
        pixabay: true,
        ecosia: true
      }, { enabled: Boolean(c.safesearchEnabled) });
    }
    return body;
  }

  // Per-domain hydration flags and in-flight promises deduplicate concurrent
  // module requests and avoid re-fetching heavy backend slices on route switches.
  var domainHydrated = {};
  var domainInFlight = {};
  var ALL_DOMAINS = ['core', 'interfaces', 'dhcpDns', 'adblock', 'sqm', 'vpn', 'settings', 'access'];

  function mapServiceDaemon(svc) {
    var kind = svc.kind || 'daemon';
    var isActive = Boolean(svc.running);
    var statusLabel = isActive ? 'running' : 'stopped';
    var pidVal = svc.pid ? svc.pid : '—';
    if (kind === 'kernel') {
      statusLabel = isActive ? 'active' : 'inactive';
      pidVal = 'Kernel';
    } else if (kind === 'oneshot') {
      statusLabel = isActive ? 'enabled' : 'disabled';
      pidVal = 'Boot Hook';
    }
    return {
      id: svc.name,
      name: svc.name,
      kind: kind,
      description: svc.description || '',
      initScript: svc.init_script || '',
      autostart: svc.autostart !== false,
      canToggleAutostart: Boolean(svc.can_toggle_autostart),
      status: statusLabel,
      running: isActive,
      pid: pidVal,
      actions: Array.isArray(svc.actions) ? svc.actions : ['restart']
    };
  }

  function hydrateSlices(payload, reason) {
    var sysOv = payload.sysOv;
    var netIfs = payload.netIfs;
    var lanRes = payload.lanRes;
    var wanRes = payload.wanRes;
    var ipv6Res = payload.ipv6Res;
    var routesRes = payload.routesRes;
    var neighRes = payload.neighRes;
    var fwRes = payload.fwRes;
    var sqmRes = payload.sqmRes;
    var vnstatRes = payload.vnstatRes;
    var wgRes = payload.wgRes;
    var ntpRes = payload.ntpRes;
    var sshRes = payload.sshRes;
    var sysctlRes = payload.sysctlRes;
    var tlsRes = payload.tlsRes;
    var usersRes = payload.usersRes;
    var tzRes = payload.tzRes;
    var dhcpRes = payload.dhcpRes;
    var dnsCfgRes = payload.dnsCfgRes;
    var dnsRewRes = payload.dnsRewRes;
    var dnsStatRes = payload.dnsStatRes;
    var dnsMetrics = payload.dnsMetrics;
    var dnsFiltRes = payload.dnsFiltRes;
    var blkCurRes = payload.blkCurRes;
    var blkAllRes = payload.blkAllRes;
    var dhcpOptRes = payload.dhcpOptRes;
    var dnsRewSettingsRes = payload.dnsRewSettingsRes;
    var dnsEncryptionRes = payload.dnsEncryptionRes;
    var dnsAccessRes = payload.dnsAccessRes;
    var dnsQuerylogConfigRes = payload.dnsQuerylogConfigRes;
    var dnsStatsConfigRes = payload.dnsStatsConfigRes;
    var safeSearchRes = payload.safeSearchRes;
    var safeBrowsingRes = payload.safeBrowsingRes;
    var parentalRes = payload.parentalRes;
    var dnsClientsRes = payload.dnsClientsRes;
    var rcLocalRes = payload.rcLocalRes;
    var watchdogRes = payload.watchdogRes;

    if (sysOv && sysOv.pending_commit) {
      window.dispatchEvent(new CustomEvent('hive:pendingcommit', { detail: sysOv.pending_commit }));
    }

    Hive.store.hydrateFromBackend(function (st) {
      var lanIf = (lanRes && lanRes.interface) || (st.lanConfig && st.lanConfig.interface) || 'eth0';
      var wanCfg = (wanRes && wanRes.config) || {};
      var wanIf = wanCfg.interface || (st.wanConfig && st.wanConfig.interface) || 'eth1';
      var wgCfg = (wgRes && wgRes.config) || {};
      var wgIf = wgCfg.interface || (st.vpn && st.vpn.wireguard && st.vpn.wireguard.iface) || 'wg0';

      // 1. LAN / WAN / IPv6 Config
      if (lanRes) {
        st.lanConfig = {
          interface: lanIf,
          ip: lanRes.ip || '192.168.10.1',
          netmask: lanRes.netmask || '255.255.255.0',
          mtu: Number(lanRes.mtu || 1500),
          pinMac: lanRes.pin_mac || ''
        };
      }
      if (wanRes && wanRes.config) {
        var wanMode = wanCfg.mode || 'dhcp';
        var isPppMode = wanMode === 'pppoe' || wanMode === 'ont_vlan';
        st.wanConfig = {
          mode: wanMode,
          interface: wanIf,
          vlanEnabled: Boolean(wanCfg.vlan_enabled || wanMode === 'ont_vlan'),
          vlanId: Number(wanCfg.vlan_id || 35),
          staticIp: wanCfg.static_ip || '',
          staticNetmask: wanCfg.static_netmask || '255.255.255.0',
          staticGateway: wanCfg.static_gateway || '',
          pppoeUser: wanCfg.pppoe_user || '',
          pppoePassword: '',
          peerDns: wanCfg.peerdns === undefined || wanCfg.peerdns === null ? true : Boolean(wanCfg.peerdns),
          dnsServers: Array.isArray(wanCfg.dns_servers) ? wanCfg.dns_servers.slice() : [],
          macClone: wanCfg.mac_clone || '',
          pinMac: wanCfg.pin_mac || '',
          mtu: Number(wanCfg.mtu || (isPppMode ? 1492 : 1500)),
          ipv6Pd: Boolean(wanCfg.ipv6_pd),
          pppdRunning: Boolean(wanRes.pppd_running)
        };
      }
      if (ipv6Res) {
        st.ipv6Config = {
          enabled: Boolean(ipv6Res.enabled !== undefined ? ipv6Res.enabled : (ipv6Res.radvd_enabled || ipv6Res.ipv6_pd)),
          radvdEnabled: Boolean(ipv6Res.radvd_enabled),
          radvdRunning: Boolean(ipv6Res.radvd_running),
          ipv6Pd: Boolean(ipv6Res.ipv6_pd),
          detected: Boolean(ipv6Res.detected),
          wanIpv6: ipv6Res.wan_ipv6 || '',
          wanGatewayV6: ipv6Res.wan_gateway_v6 || '',
          wanIfaceV6: ipv6Res.wan_iface_v6 || '',
          lanIpv6: ipv6Res.lan_ipv6 || '',
          lanPrefixV6: ipv6Res.lan_prefix_v6 || '',
          lanLinkLocal: ipv6Res.lan_link_local || '',
          rdnss: Array.isArray(ipv6Res.rdnss) ? ipv6Res.rdnss.slice() : [],
          security: (ipv6Res.security && typeof ipv6Res.security === 'object') ? clone(ipv6Res.security) : null
        };
      }

      // 2. System Overview & Daemons
      if (sysOv && sysOv.watchdog_enabled !== undefined) {
        if (!st.watchdog) st.watchdog = { config: {}, status: {} };
        if (!st.watchdog.config) st.watchdog.config = {};
        if (!st.watchdog.status) st.watchdog.status = {};
        st.watchdog.config.enabled = Boolean(sysOv.watchdog_enabled);
        st.watchdog.status.running = Boolean(sysOv.watchdog_enabled);
      }
      if (sysOv && sysOv.system) {
        var s = sysOv.system;
        var os = s.os || {};
        st.system.hostname = s.hostname || 'netbee';
        st.system.fqdn = (s.hostname || 'netbee') + '.lan';
        st.system.model = s.board_model || 'Raspberry Pi 5';
        st.system.firmware = os.pretty_name || ((os.name || 'NetBeeRF') + ' ' + (os.version || '')).trim();
        st.system.kernel = os.kernel ? 'Linux ' + os.kernel : 'Linux aarch64';
        st.system.arch = os.arch || 'aarch64';
        st.system.board = os.board || 'rpi5';
        st.system.uptimeSeconds = Number(s.uptime_seconds || 0);
        st.system.cpuCores = Number(s.cpu_cores || 4);
        st.system.cpuFreqMhz = s.cpu_freq_mhz !== undefined ? s.cpu_freq_mhz : null;
        st.system.cpuGovernor = s.cpu_governor || '';
        st.system.cpuTempC = s.cpu_temp_c !== undefined ? s.cpu_temp_c : null;
        st.system.fanRpm = s.fan_rpm !== undefined ? s.fan_rpm : null;
        st.system.coolingState = s.cooling_state !== undefined ? s.cooling_state : null;
        st.system.undervoltage = Boolean(s.undervoltage);
        st.system.powerWatts = s.power_watts !== undefined ? s.power_watts : null;
        st.system.ext5v = s.ext_5v !== undefined ? s.ext_5v : null;
        st.system.rootfsExpanded = s.rootfs_expanded !== false;
        st.system.memTotalMb = Number(s.mem_total_mb || 4096);
        st.system.memUsedMb = Number(s.mem_used_mb || 0);
        st.system.memTotalGb = Number((st.system.memTotalMb / 1024).toFixed(2));
        st.system.memUsedGb = Number((st.system.memUsedMb / 1024).toFixed(2));
        st.system.loadAvg = Array.isArray(s.load_avg) ? s.load_avg : [0, 0, 0];
        st.system.statesActive = Number(s.conntrack_count || 0);
        st.system.statesMax = Number(s.conntrack_max || 131072);
        st.system.disks = Array.isArray(s.disks) ? s.disks : [];
        st.general.timezone = s.timezone || st.general.timezone || 'UTC';
      }

      if (sysOv && Array.isArray(sysOv.services)) {
        st.daemons = sysOv.services.map(mapServiceDaemon);
      }

      // 3. Routes & Upstream Gateway Detection (supports both gatewayed DHCP/Static and Point-to-Point PPPoE default routes)
      var existingGw = (st.system.gateways && st.system.gateways[0]) || null;
      var defaultGw = existingGw && existingGw.address && existingGw.address.indexOf('Awaiting') === -1 ? existingGw.address : '';
      var defaultGwDev = (existingGw && existingGw.iface) || wanIf;
      var defaultGwMetric = (existingGw && existingGw.metric !== undefined) ? existingGw.metric : 100;
      var peerRouteByDev = {};
      if (routesRes) {
        defaultGw = '';
        defaultGwDev = (st.wanConfig.mode === 'pppoe' || st.wanConfig.mode === 'ont_vlan') ? 'ppp0' : wanIf;
        defaultGwMetric = 100;
        var v4List = Array.isArray(routesRes.ipv4) ? routesRes.ipv4 : [];
        var v6List = Array.isArray(routesRes.ipv6) ? routesRes.ipv6 : [];
        var conn = [];
        var bestDefault = null;
        v4List.forEach(function (r, idx) {
          if (r.dst === 'default' && (r.gateway || r.dev)) {
            var m = Number(r.metric !== undefined ? r.metric : 0);
            var isPpp = r.dev === 'ppp0';
            var preferPpp = st.wanConfig.mode === 'pppoe' || st.wanConfig.mode === 'ont_vlan';
            if (
              !bestDefault ||
              (preferPpp && isPpp && bestDefault.dev !== 'ppp0') ||
              ((!preferPpp || isPpp === (bestDefault.dev === 'ppp0')) && m < bestDefault.metric)
            ) {
              bestDefault = { gateway: r.gateway || '', dev: r.dev || wanIf, metric: m };
            }
          } else if (r.dst && r.dst !== 'default' && (!r.gateway || r.protocol === 'kernel')) {
            if (r.dev && r.protocol === 'kernel' && String(r.dst).indexOf('/') === -1 && !peerRouteByDev[r.dev]) {
              peerRouteByDev[r.dev] = String(r.dst);
            }
            conn.push({
              id: 'conn-v4-' + idx,
              destination: r.dst,
              gateway: r.gateway || 'Direct (Kernel)',
              iface: r.dev || '—',
              metric: Number(r.metric || 0),
              type: 'connected',
              enabled: true,
              description: r.protocol || 'Connected subnet'
            });
          }
        });
        if (bestDefault) {
          defaultGwDev = bestDefault.dev;
          defaultGwMetric = bestDefault.metric;
          defaultGw = bestDefault.gateway || peerRouteByDev[bestDefault.dev] || '';
        }
        var defaultGwV6 = '';
        var defaultGwV6Dev = '';
        v6List.forEach(function (r, idx) {
          if (r.dst === 'default' && (r.gateway || r.dev)) {
            if (!defaultGwV6) {
              defaultGwV6 = r.gateway || 'Direct (On-Link)';
              defaultGwV6Dev = r.dev || wanIf;
            }
          } else if (r.dst && r.dst !== 'default' && String(r.dst).indexOf('ff') !== 0 && String(r.dst).indexOf('fe80') !== 0) {
            conn.push({
              id: 'conn-v6-' + idx,
              destination: r.dst,
              gateway: r.gateway || 'Direct (Kernel IPv6)',
              iface: r.dev || '—',
              metric: Number(r.metric || 0),
              type: 'connected',
              enabled: true,
              description: r.protocol || 'Connected IPv6'
            });
          }
        });
        st.connectedRoutes = conn;
        st.system.defaultGwV6 = defaultGwV6;
        st.system.defaultGwV6Dev = defaultGwV6Dev;
        st.staticRoutes = (routesRes.static_routes || []).map(function (rt) {
          return {
            id: rt.id,
            destination: rt.destination,
            gateway: rt.gateway || '',
            iface: rt.device || wanIf,
            metric: rt.metric !== undefined && rt.metric !== null ? Number(rt.metric) : 100,
            enabled: Boolean(rt.enabled),
            description: rt.name || 'Persisted static route'
          };
        });
      }

      if (Array.isArray(neighRes)) {
        st.neighbors = neighRes.map(function (n, idx) {
          return {
            id: 'nb-' + idx,
            ip: n.dst || '—',
            mac: n.lladdr || '—',
            iface: n.dev || '—',
            state: Array.isArray(n.state) ? n.state.join(', ') : String(n.state || 'REACHABLE')
          };
        });
      }

      // 4. Interfaces
      if (netIfs && Array.isArray(netIfs.interfaces)) {
        var mappedIfs = [];
        netIfs.interfaces.forEach(function (raw) {
          var dev = raw.ifname;
          if (!dev || dev === 'lo' || dev.indexOf('ifb') === 0) return;
          var addrInfo = Array.isArray(raw.addr_info) ? raw.addr_info : [];
          var v4 = addrInfo.find(function (a) { return a.family === 'inet'; });
          var v6 = addrInfo.find(function (a) { return a.family === 'inet6' && a.scope !== 'link'; }) ||
            addrInfo.find(function (a) { return a.family === 'inet6'; });

          var isLan = dev === lanIf;
          var isWan = dev === wanIf || dev === 'ppp0' || dev.indexOf(wanIf + '.') === 0;
          var isWg = dev === wgIf || dev.indexOf('wg') === 0;
          var zone = isLan ? 'lan' : isWan ? 'wan' : isWg ? 'vpn' : 'unassigned';
          var type = isWg ? 'wireguard' : dev === 'ppp0' ? 'pppoe' : dev.indexOf('.') !== -1 ? 'vlan' : 'physical';

          var ipv4Str = v4 ? (v4.local + '/' + v4.prefixlen) : (isLan ? st.lanConfig.ip + '/' + netmaskToPrefix(st.lanConfig.netmask) : '—');
          if (!defaultGw && dev === defaultGwDev && v4 && v4.address && v4.address !== v4.local) {
            defaultGw = String(v4.address);
          }
          var ipv6Str = v6 ? (v6.local + '/' + v6.prefixlen) : '—';
          var hasUpFlag = Array.isArray(raw.flags) && raw.flags.indexOf('UP') !== -1;
          var operUp = String(raw.operstate || '').toUpperCase() === 'UP' || raw.link_detected === true || (hasUpFlag && Boolean(v4));

          var stats = raw.stats64 || {};
          var rxB = (stats.rx && stats.rx.bytes) || 0;
          var txB = (stats.tx && stats.tx.bytes) || 0;

          var prev = (st.interfaces || []).find(function (p) { return p.device === dev; });

          var wanHasVlan = Boolean(st.wanConfig.vlanEnabled || st.wanConfig.mode === 'ont_vlan');
          var modeLabel = isLan ? 'Static' : 'Unassigned';
          if (dev === wanIf) {
            if (st.wanConfig.mode === 'pppoe' || st.wanConfig.mode === 'ont_vlan') {
              modeLabel = wanHasVlan ? ('VLAN ' + st.wanConfig.vlanId + ' + PPPoE') : 'PPPoE';
            } else if (st.wanConfig.mode === 'static') {
              modeLabel = wanHasVlan ? ('VLAN ' + st.wanConfig.vlanId + ' + Static') : 'Static WAN';
            } else {
              modeLabel = wanHasVlan ? ('VLAN ' + st.wanConfig.vlanId + ' + DHCP') : 'DHCP';
            }
          } else if (dev === 'ppp0') {
            modeLabel = 'PPPoE Session';
          } else if (type === 'vlan' && isWan) {
            modeLabel = '802.1Q VLAN ' + st.wanConfig.vlanId;
          } else if (isWg) {
            modeLabel = 'WireGuard';
          }

          var defaultLabel = isLan
            ? 'LAN Interface'
            : dev === wanIf
              ? 'WAN Interface'
              : dev === 'ppp0'
                ? 'WAN PPPoE Tunnel'
                : type === 'vlan' && isWan
                  ? 'WAN 802.1Q Subinterface'
                  : isWg
                    ? 'WireGuard VPN'
                    : 'Spare NIC';

          var cleanSpeed = raw.speed && !/unknown/i.test(raw.speed) ? raw.speed : '';
          var cleanDuplex = raw.duplex && !/unknown/i.test(raw.duplex) ? raw.duplex : '';
          var speedLabel = cleanSpeed
            ? (cleanSpeed + (cleanDuplex ? ' ' + cleanDuplex : ''))
            : (isWg ? ('UDP/' + (wgCfg.listen_port || 51820)) : (raw.driver === 'virtio_net' ? 'Virtual' : 'Auto'));

          mappedIfs.push({
            id: 'if-' + dev,
            device: dev,
            type: type,
            role: raw.role || (isLan ? 'lan' : isWan ? 'wan' : isWg ? 'vpn' : 'unassigned'),
            driver: raw.driver || '',
            customLabel: raw.custom_label || '',
            removable: false,
            label: raw.custom_label || defaultLabel,
            zone: zone,
            mode: modeLabel,
            ipv4: ipv4Str,
            ipv6: ipv6Str,
            gateway: isWan && defaultGw ? defaultGw : '—',
            mac: raw.address || '—',
            mtu: Number(raw.mtu || 1500),
            speed: speedLabel,
            duplex: cleanDuplex,
            linkDetected: Boolean(raw.link_detected),
            adminUp: hasUpFlag,
            enabled: hasUpFlag,
            status: operUp ? 'up' : 'down',
            rxMbps: prev ? prev.rxMbps : 0,
            txMbps: prev ? prev.txMbps : 0,
            rxTotalGb: Number((rxB / 1073741824).toFixed(2)),
            txTotalGb: Number((txB / 1073741824).toFixed(2))
          });
        });
        if (mappedIfs.length) {
          var zoneRank = { lan: 0, wan: 1, vpn: 2, unassigned: 3 };
          mappedIfs.sort(function (a, b) {
            var za = zoneRank[a.zone] !== undefined ? zoneRank[a.zone] : 9;
            var zb = zoneRank[b.zone] !== undefined ? zoneRank[b.zone] : 9;
            if (za !== zb) return za - zb;
            return String(a.device).localeCompare(String(b.device));
          });
          st.interfaces = mappedIfs;
        }
      }

      if (routesRes || netIfs || wanRes) {
        var wanIfaceEntry = st.interfaces.find(function (i) { return i.device === defaultGwDev; }) ||
          st.interfaces.find(function (i) { return i.device === wanIf; });
        var gwList = [
          {
            id: 'gw-wan',
            name: 'WAN_UPLINK (' + st.wanConfig.mode.toUpperCase() + ')',
            iface: defaultGwDev || wanIf,
            address: defaultGw || 'Awaiting lease / session',
            monitorIp: defaultGw || '1.1.1.1',
            rttMs: 0,
            lossPercent: 0,
            metric: defaultGwMetric,
            tier: 1,
            weight: 1,
            family: 'ipv4',
            status: defaultGw || (wanIfaceEntry && wanIfaceEntry.status === 'up' && wanIfaceEntry.ipv4 !== '—') ? 'online' : 'offline',
            role: 'Primary WAN'
          }
        ];
        var v6GwAddr = st.system.defaultGwV6 || (st.ipv6Config && st.ipv6Config.wanGatewayV6) || '';
        var v6GwDev = st.system.defaultGwV6Dev || (st.ipv6Config && st.ipv6Config.wanIfaceV6) || defaultGwDev || wanIf;
        if (v6GwAddr) {
          gwList.push({
            id: 'gw-wan-v6',
            name: 'WAN_UPLINK (IPv6)',
            iface: v6GwDev,
            address: v6GwAddr,
            monitorIp: v6GwAddr,
            rttMs: 0,
            lossPercent: 0,
            metric: 100,
            tier: 1,
            weight: 1,
            family: 'ipv6',
            status: 'online',
            role: 'Primary IPv6 WAN'
          });
        }
        st.system.gateways = gwList;
      }

      // 5. Historical Throughput (vnStat)
      if (vnstatRes !== undefined) {
        var wanLogical = (st.wanConfig && (st.wanConfig.vlanEnabled || st.wanConfig.mode === 'ont_vlan'))
          ? (wanIf + '.' + (st.wanConfig.vlanId || 35))
          : '';
        var wanPref = (st.wanConfig && (st.wanConfig.mode === 'pppoe' || st.wanConfig.mode === 'ont_vlan'))
          ? [defaultGwDev, 'ppp0', wanLogical, wanIf]
          : [defaultGwDev, wanLogical, wanIf];
        var hist = convertVnstatSeries(vnstatRes, wanPref, lanIf);
        st.system.throughput['1h'] = hist['1h'];
        st.system.throughput['24h'] = hist['24h'];
      }

        // 6. Firewall & NAT Port Forwards
        if (fwRes && fwRes.config) {
          var fc = fwRes.config;
          st.firewallConfig = {
            transparentDns: Boolean(fc.transparent_dns),
            exposeWireguard: Boolean(fc.expose_wireguard),
            wireguardPort: Number(fc.wireguard_port || 51820),
            flowOffload: Boolean(fc.flow_offload),
            blockWanPing: Boolean(fc.block_wan_ping),
            offloadActive: Boolean(fwRes.offload_active)
          };
          st.firewallCounters = (fwRes.counters && typeof fwRes.counters === 'object') ? clone(fwRes.counters) : {};
          if (fc.aliases && typeof fc.aliases === 'object' && Object.keys(fc.aliases).length > 0) {
            st.aliases = clone(fc.aliases);
          }
          st.adblock.forceDns = Boolean(fc.transparent_dns);
          st.firewallRules = (fc.custom_rules || []).map(function (r) {
            return mapRuleFromBackend(r, lanIf, wanIf, wgIf, st.aliases);
          });
          st.nat.wanIface = wanIf;
          st.nat.portForwards = (fc.port_forwards || []).map(function (pf) {
            return mapPortForwardFromBackend(pf, wanIf);
          });
        }

        // 7. SQM CAKE QoS
        if (sqmRes && sqmRes.config) {
          st.sqm = {
            enabled: Boolean(sqmRes.config.enabled),
            iface: sqmRes.config.wan_interface || wanIf,
            downloadKbps: Number(sqmRes.config.download_kbit || 100000),
            uploadKbps: Number(sqmRes.config.upload_kbit || 50000),
            qdisc: 'cake',
            script: 'netbee-sqm (sch_cake + ifb0)',
            linkLayer: 'ethernet',
            overheadBytes: Number(sqmRes.config.overhead !== undefined ? sqmRes.config.overhead : 22),
            diffserv: sqmRes.config.diffserv || 'diffserv4',
            isolation: sqmRes.config.isolation || 'dual_host',
            ackFilter: Boolean(sqmRes.config.ack_filter),
            ingressEcn: sqmRes.config.ingress_ecn !== false,
            washDscp: sqmRes.config.wash_dscp !== false,
            mpu: Number(sqmRes.config.mpu || 0),
            rttMs: Number(sqmRes.config.rtt_ms || 50),
            statusOutput: sqmRes.status || ''
          };
        }

        // 8. WireGuard VPN
        if (wgRes && wgRes.config) {
          var livePeers = wgRes.live_peers || {};
          st.vpn.wireguard = {
            enabled: Boolean(wgCfg.enabled),
            active: Boolean(wgRes.active),
            iface: wgIf,
            listenPort: Number(wgCfg.listen_port || 51820),
            tunnelSubnet: wgCfg.address || '10.66.66.1/24',
            publicKey: wgCfg.public_key || '',
            endpointHost: wgCfg.endpoint || '',
            dns: wgCfg.dns || st.lanConfig.ip,
            peers: (wgCfg.peers || []).map(function (p) {
              var lp = livePeers[p.public_key] || null;
              var hsSec = lp ? Number(lp.latest_handshake || 0) : 0;
              var nowSec = Math.floor(Date.now() / 1000);
              var hsLabel = 'Never';
              var isRecent = false;
              if (hsSec > 0) {
                var ago = Math.max(0, nowSec - hsSec);
                isRecent = ago < 180;
                hsLabel = ago < 60 ? (ago + 's ago') : ago < 3600 ? (Math.floor(ago / 60) + 'm ago') : (Math.floor(ago / 3600) + 'h ago');
              }
              return {
                id: p.id,
                name: p.name,
                publicKey: p.public_key,
                hasPsk: Boolean(p.has_psk),
                endpoint: (lp && lp.endpoint && lp.endpoint !== '(none)') ? lp.endpoint : 'Roaming',
                allowedIps: p.allowed_ips,
                lastHandshake: hsLabel,
                rxGb: lp ? Number(((Number(lp.rx_bytes) || 0) / 1073741824).toFixed(3)) : 0,
                txGb: lp ? Number(((Number(lp.tx_bytes) || 0) / 1073741824).toFixed(3)) : 0,
                enabled: Boolean(p.enabled),
                status: !p.enabled ? 'disabled' : isRecent ? 'connected' : 'idle'
              };
            })
          };
        }

        // 9. NTP, Timezones, Cron & Sysctl
        if (ntpRes) {
          st.general.ntpServers = Array.isArray(ntpRes.servers) && ntpRes.servers.length ? ntpRes.servers : ['0.pool.ntp.org'];
          st.general.ntpServeLan = Boolean(ntpRes.serve_lan);
          st.general.ntpTracking = ntpRes.tracking || '';
          st.general.ntpSources = ntpRes.sources || '';
        }
        if (tzRes) {
          if (tzRes.current) st.general.timezone = tzRes.current;
          if (tzRes.now) st.general.routerTime = tzRes.now;
          if (Array.isArray(tzRes.timezones) && tzRes.timezones.length) {
            st.general.availableTimezones = tzRes.timezones;
          }
        }
        if (sysctlRes && sysctlRes.config) {
          var sc = sysctlRes.config;
          st.sysctl = {
            conntrackMax: Number(sc.conntrack_max || 131072),
            conntrackCount: Number(sysctlRes.conntrack_count || st.system.statesActive || 0),
            tcpSyncookies: Boolean(sc.tcp_syncookies),
            rpFilter: Number(sc.rp_filter !== undefined ? sc.rp_filter : 1),
            icmpEchoIgnoreBroadcasts: Boolean(sc.icmp_echo_ignore_broadcasts),
            ipv4Forwarding: Boolean(sc.ipv4_forwarding),
            ipv6Forwarding: Boolean(sc.ipv6_forwarding),
            packetSteering: sc.packet_steering || 'enabled'
          };
        }
        if (rcLocalRes && typeof rcLocalRes.content === 'string') {
          st.rcLocal = rcLocalRes.content;
        }
        if (watchdogRes && watchdogRes.config) {
          var wdc = watchdogRes.config;
          var wds = watchdogRes.status || {};
          st.watchdog = {
            config: {
              enabled: Boolean(wdc.enabled),
              targets: Array.isArray(wdc.targets) && wdc.targets.length ? wdc.targets.slice() : ['1.1.1.1', '8.8.8.8'],
              intervalSec: Number(wdc.interval_sec || 30),
              failThreshold: Number(wdc.fail_threshold || 6),
              action: wdc.action || 'wan_reconnect',
              rebootAfterChecks: Number(wdc.reboot_after_checks || 20)
            },
            status: {
              running: Boolean(wds.running),
              online: wds.online !== false,
              lastCheckAt: wds.last_check_at || '',
              lastOkAt: wds.last_ok_at || '',
              lastTarget: wds.last_target || '',
              lastRttMs: Number(wds.last_rtt_ms || 0),
              consecutiveFailures: Number(wds.consecutive_failures || 0),
              recoveriesCount: Number(wds.recoveries_count || 0),
              lastAction: wds.last_action || ''
            }
          };
        }

        // 10. Users, SSH & TLS
        if (usersRes && Array.isArray(usersRes.users)) {
          st.access.osUsers = usersRes.users;
        }
        if (sshRes) {
          var uKeys = sshRes.users_keys || { root: [], netbee: [] };
          var flatKeys = [];
          ['root', 'netbee'].forEach(function (owner) {
            (uKeys[owner] || []).forEach(function (rawKey, idx) {
              var parts = String(rawKey).trim().split(/\s+/);
              flatKeys.push({
                id: owner + '-' + idx,
                index: idx,
                owner: owner,
                type: parts[0] || 'ssh-ed25519',
                keyBody: parts[1] || '',
                label: parts.slice(2).join(' ') || (owner + ' key #' + (idx + 1)),
                publicKey: rawKey
              });
            });
          });
          st.access.ssh = {
            passwordAuth: Boolean(sshRes.password_auth),
            allowRootLogin: Boolean(sshRes.allow_root_login),
            idleTimeout: Number(sshRes.idle_timeout || 0),
            usersKeys: uKeys,
            sshKeys: flatKeys
          };
        }
        if (tlsRes) {
          st.access.tls = {
            present: Boolean(tlsRes.present),
            subject: tlsRes.subject || '—',
            issuer: tlsRes.issuer || '—',
            notBefore: tlsRes.not_before || '—',
            notAfter: tlsRes.not_after || '—',
            dnsNames: Array.isArray(tlsRes.dns_names) ? tlsRes.dns_names : [],
            ipAddresses: Array.isArray(tlsRes.ip_addresses) ? tlsRes.ip_addresses : [],
            autoSelfSigned: Boolean(tlsRes.auto_self_signed),
            caPresent: Boolean(tlsRes.ca_present),
            caSubject: tlsRes.ca_subject || '',
            caFingerprint: tlsRes.ca_fingerprint_sha256 || '',
            caNotAfter: tlsRes.ca_not_after || ''
          };
        }

        // 11. NetBee DHCP & DNS & AdBlock
        if (dhcpRes) {
          var v4d = dhcpRes.v4 || {};
          var rStart = v4d.range_start || '192.168.10.100';
          var rEnd = v4d.range_end || '192.168.10.200';
          var pSize = 101;
          if (Hive.validators && Hive.validators.isIPv4(rStart) && Hive.validators.isIPv4(rEnd)) {
            pSize = Math.max(1, Hive.validators.ipv4ToInt(rEnd) - Hive.validators.ipv4ToInt(rStart) + 1);
          }
          var leaseSec = Number(v4d.lease_duration || 86400);
          var gwIp = v4d.gateway_ip || st.lanConfig.ip;
          var sMask = v4d.subnet_mask || st.lanConfig.netmask;

          st.dhcp.scopes = [
            {
              id: 'scope-lan',
              iface: dhcpRes.interface_name || lanIf,
              zone: 'lan',
              subnet: gwIp.split('.').slice(0, 3).join('.') + '.0/' + netmaskToPrefix(sMask),
              gatewayIp: gwIp,
              subnetMask: sMask,
              rangeStart: rStart,
              rangeEnd: rEnd,
              poolSize: pSize,
              leaseHours: Math.max(1, Math.round(leaseSec / 3600)),
              dnsServer: st.lanConfig.ip,
              enabled: Boolean(dhcpRes.enabled)
            }
          ];
          st.dhcp.leases = (dhcpRes.leases || []).map(function (l, i) {
            return {
              id: 'lease-' + i + '-' + (l.mac || ''),
              hostname: l.hostname || 'unknown-host',
              ip: l.ip || '',
              mac: (l.mac || '').toUpperCase(),
              iface: dhcpRes.interface_name || lanIf,
              expires: l.expires || 'Active',
              type: 'dynamic'
            };
          });
          var dhcpV6 = dhcpRes.v6 || {};
          st.dhcp.v6 = {
            rangeStart: dhcpV6.range_start || '',
            leaseHours: Math.max(1, Math.round(Number(dhcpV6.lease_duration || 86400) / 3600))
          };
          st.dhcp.reservations = (dhcpRes.static_leases || []).map(function (sl) {
            var macUp = String(sl.mac || '').toUpperCase();
            return {
              id: 'res-' + macUp.replace(/[^A-F0-9]/g, ''),
              hostname: sl.hostname || 'static-host',
              ip: sl.ip || '',
              mac: macUp,
              iface: dhcpRes.interface_name || lanIf,
              description: 'NetBee Static Lease'
            };
          });
        }

        if (dhcpOptRes && Array.isArray(dhcpOptRes.options)) {
          st.dhcp.options = dhcpOptRes.options.slice();
        } else if (dhcpRes && dhcpRes.v4 && Array.isArray(dhcpRes.v4.options)) {
          st.dhcp.options = dhcpRes.v4.options.slice();
        }

        if (dnsCfgRes) {
          var upstreams = (Array.isArray(dnsCfgRes.upstream_dns) ? dnsCfgRes.upstream_dns : []).filter(function (u) {
            return u !== undefined && u !== null && String(u).trim() !== '';
          });
          st.dns.resolvers = upstreams.length ? upstreams : ['1.1.1.1', '9.9.9.9'];
          st.dns.fallbackDns = (Array.isArray(dnsCfgRes.fallback_dns) ? dnsCfgRes.fallback_dns : []).filter(function (u) { return u !== undefined && u !== null && String(u).trim() !== ''; });
          st.dns.upstreamMode = dnsCfgRes.upstream_mode || 'load_balance';
          st.dns.bootstrapDns = Array.isArray(dnsCfgRes.bootstrap_dns)
            ? dnsCfgRes.bootstrap_dns.slice()
            : ['1.1.1.1', '9.9.9.9'];
          st.dns.blockingMode = dnsCfgRes.blocking_mode || 'default';
          st.dns.blockingIpv4 = dnsCfgRes.blocking_ipv4 || '';
          st.dns.blockingIpv6 = dnsCfgRes.blocking_ipv6 || '';
          st.dns.ratelimit = Number(dnsCfgRes.ratelimit || 0);
          st.dns.ratelimitSubnetLenIpv4 = Number(dnsCfgRes.ratelimit_subnet_len_ipv4 !== undefined ? dnsCfgRes.ratelimit_subnet_len_ipv4 : 24);
          st.dns.ratelimitSubnetLenIpv6 = Number(dnsCfgRes.ratelimit_subnet_len_ipv6 !== undefined ? dnsCfgRes.ratelimit_subnet_len_ipv6 : 56);
          st.dns.ratelimitWhitelist = Array.isArray(dnsCfgRes.ratelimit_whitelist) ? dnsCfgRes.ratelimit_whitelist.slice() : [];
          st.dns.blockedResponseTtl = Number(dnsCfgRes.blocked_response_ttl || 0);
          st.dns.cacheOptimistic = Boolean(dnsCfgRes.cache_optimistic);
          st.dns.cacheEnabled = dnsCfgRes.cache_enabled !== false;
          st.dns.cacheTtlMin = Number(dnsCfgRes.cache_ttl_min || 0);
          st.dns.cacheTtlMax = Number(dnsCfgRes.cache_ttl_max || 0);
          st.dns.ednsCsEnabled = Boolean(dnsCfgRes.edns_cs_enabled);
          st.dns.ednsCsUseCustom = Boolean(dnsCfgRes.edns_cs_use_custom);
          st.dns.ednsCsCustomIp = dnsCfgRes.edns_cs_custom_ip || '';
          st.dns.disableIpv6 = Boolean(dnsCfgRes.disable_ipv6);
          st.dns.dotEnabled = upstreams.some(function (u) { return /^tls:\/\/|^https:\/\//i.test(u); });
          st.dns.dnssecEnabled = Boolean(dnsCfgRes.dnssec_enabled);
          st.dns.cacheSize = Number(dnsCfgRes.cache_size !== undefined ? dnsCfgRes.cache_size : 4194304);
          st.dns.usePrivatePtrResolvers = Boolean(dnsCfgRes.use_private_ptr_resolvers);
          st.dns.resolveClients = dnsCfgRes.resolve_clients !== false;
          st.dns.localPtrUpstreams = Array.isArray(dnsCfgRes.local_ptr_upstreams) ? dnsCfgRes.local_ptr_upstreams.slice() : [];
          st.dns.upstreamTimeout = Number(dnsCfgRes.upstream_timeout || 10);
          st.dns.upstreamDnsFile = dnsCfgRes.upstream_dns_file || '';
          st.dns.defaultLocalPtrUpstreams = Array.isArray(dnsCfgRes.default_local_ptr_upstreams) ? dnsCfgRes.default_local_ptr_upstreams.slice() : [];
        }

        if (Array.isArray(dnsRewRes)) {
          var vRef = Hive.validators;
          st.dns.overrides = dnsRewRes.map(function (rw) {
            var dom = String(rw.domain || '').trim().replace(/\.$/, '');
            var ans = String(rw.answer || '').trim().replace(/\.$/, '');
            var key = dom + '|' + ans;
            var recType = vRef && vRef.isIPv6(ans) ? 'AAAA' : (vRef && vRef.isIPv4(ans) ? 'A' : 'CNAME');
            return {
              id: 'rw-' + key,
              hostname: dom,
              type: recType,
              value: ans,
              ttl: 300,
              description: 'DNS Rewrite'
            };
          });
        }
        if (dnsRewSettingsRes) {
          var rewriteCfg = dnsRewSettingsRes.settings || dnsRewSettingsRes;
          if (typeof rewriteCfg.enabled === 'boolean') st.dns.rewritesEnabled = rewriteCfg.enabled;
        }
        if (dnsEncryptionRes) {
          st.dns.encryption = clone(dnsEncryptionRes.config || dnsEncryptionRes);
          delete st.dns.encryption.private_key;
        }
        if (dnsAccessRes) st.dns.access = clone(dnsAccessRes.config || dnsAccessRes);
        if (dnsQuerylogConfigRes) st.adblock.queryLogConfig = clone(dnsQuerylogConfigRes.config || dnsQuerylogConfigRes);
        if (dnsStatsConfigRes) st.adblock.statsConfig = clone(dnsStatsConfigRes.config || dnsStatsConfigRes);

        if (dnsStatRes) {
          st.adblock.enabled = Boolean(dnsStatRes.protection_enabled);
          st.adblock.protectionPauseDuration = Number(dnsStatRes.protection_disabled_duration || 0);
          st.adblock.running = Boolean(dnsStatRes.running);
        }

        if (dnsMetrics) {
          st.adblock.statistics = clone(dnsMetrics);
          var totalQ = Number(dnsMetrics.num_dns_queries || 0);
          var blkQ = Number(dnsMetrics.num_blocked_filtering || 0);
          var avgRaw = Number(dnsMetrics.avg_processing_time || 0);
          st.adblock.queriesToday = totalQ;
          st.adblock.blockedToday = blkQ;
          st.adblock.blockedPercent = totalQ > 0 ? Number(((blkQ / totalQ) * 100).toFixed(1)) : 0;
          st.adblock.avgLatencyMs = Number((avgRaw * 1000).toFixed(1));
        }

        if (dnsFiltRes) {
          var filtEn = dnsFiltRes.enabled !== false;
          st.adblock.filteringEnabled = filtEn;
          st.adblock.filteringInterval = Number(dnsFiltRes.interval || 24);
          if (dnsStatRes) {
            st.adblock.enabled = Boolean(dnsStatRes.protection_enabled);
          }
          var regularFeeds = Array.isArray(dnsFiltRes.filters) ? dnsFiltRes.filters : [];
          var whitelistFeeds = Array.isArray(dnsFiltRes.whitelist_filters) ? dnsFiltRes.whitelist_filters : [];
          st.adblock.feeds = regularFeeds.map(function (f) {
            return {
              id: 'feed-' + f.id,
              numericId: f.id,
              name: f.name || f.url,
              category: 'DNSBL',
              url: f.url,
              domains: Number(f.rules_count || 0),
              lastUpdated: f.last_updated ? String(f.last_updated).replace('T', ' ').slice(0, 16) : 'Synced',
              builtin: false,
              whitelist: false,
              enabled: Boolean(f.enabled)
            };
          }).concat(whitelistFeeds.map(function (f) {
            return {
              id: 'whitelist-feed-' + f.id,
              numericId: f.id,
              name: f.name || f.url,
              category: 'Whitelist',
              url: f.url,
              domains: Number(f.rules_count || 0),
              lastUpdated: f.last_updated ? String(f.last_updated).replace('T', ' ').slice(0, 16) : 'Synced',
              builtin: false,
              whitelist: true,
              enabled: Boolean(f.enabled)
            };
          }));
          var parsedRules = parseDNSUserRules(dnsFiltRes.user_rules || []);
          st.adblock.customBlocked = parsedRules.blocked;
          st.adblock.allowlist = parsedRules.allowlist;
          st.adblock.passthroughRules = parsedRules.passthrough || [];
        }

        if (blkCurRes) {
          if (Array.isArray(blkCurRes)) {
            st.adblock.blockedServices = blkCurRes.slice().sort();
          } else if (Array.isArray(blkCurRes.ids)) {
            st.adblock.blockedServices = blkCurRes.ids.slice().sort();
            if (blkCurRes.schedule && typeof blkCurRes.schedule === 'object') {
              st.adblock.blockedServicesSchedule = clone(blkCurRes.schedule);
            }
          }
        }
        if (blkAllRes && Array.isArray(blkAllRes.blocked_services)) {
          st.adblock.availableServices = blkAllRes.blocked_services.map(function (sv) {
            return {
              id: sv.id,
              name: sv.name || sv.id,
              group: sv.group_id || '',
              iconSvg: sv.icon_svg || ''
            };
          });
        }
        if (safeBrowsingRes && typeof safeBrowsingRes.enabled === 'boolean') {
          st.adblock.safeBrowsing = Boolean(safeBrowsingRes.enabled);
        }
        if (parentalRes && typeof parentalRes.enabled === 'boolean') {
          st.adblock.parental = Boolean(parentalRes.enabled);
        }
        if (safeSearchRes && typeof safeSearchRes.enabled === 'boolean') {
          st.adblock.safeSearch = {
            enabled: Boolean(safeSearchRes.enabled),
            google: safeSearchRes.google !== false,
            youtube: safeSearchRes.youtube !== false,
            bing: safeSearchRes.bing !== false,
            duckduckgo: safeSearchRes.duckduckgo !== false,
            yandex: safeSearchRes.yandex !== false,
            pixabay: safeSearchRes.pixabay !== false,
            ecosia: safeSearchRes.ecosia !== false
          };
        }
        if (dnsClientsRes) {
          if (Array.isArray(dnsClientsRes.clients)) {
            st.adblock.clients = dnsClientsRes.clients.map(function (c, i) {
              return mapDNSClientFromBackend(c, i);
            });
          }
          if (Array.isArray(dnsClientsRes.auto_clients)) {
            st.adblock.autoClients = dnsClientsRes.auto_clients;
          }
        }
      }, reason || 'bootstrap');

    return Hive.store.getState();
  }

  var coreRefreshInFlight = null;

  /**
   * Lightweight live refresh of core router slices (interfaces, WAN, routes,
   * IPv6, gateways, system overview) without clobbering staged edits.
   */
  function refreshCore() {
    if (coreRefreshInFlight) {
      return coreRefreshInFlight;
    }
    coreRefreshInFlight = Hive.api
      .request('/bootstrap', { method: 'GET', timeoutMs: 8000 })
      .then(function (bundle) {
        if (bundle && (bundle.overview || bundle.interfaces || bundle.lan || bundle.wan)) {
          return [
            bundle.overview || null,
            bundle.interfaces || null,
            bundle.lan || null,
            bundle.wan || null,
            bundle.routes || null,
            bundle.firewall || null,
            bundle.ipv6 || null
          ];
        }
        return null;
      })
      .catch(function (err) {
        // Fallback to individual endpoints only if /bootstrap is missing on an older netbeed
        if (err && (err.status === 404 || err.status === 501)) {
          return Promise.all([
            safeGet('/system/overview'),
            safeGet('/network/interfaces'),
            safeGet('/network/lan'),
            safeGet('/network/wan'),
            safeGet('/network/routes'),
            safeGet('/firewall/config'),
            safeGet('/services/ipv6')
          ]);
        }
        throw err;
      })
      .then(function (res) {
        if (!res) return Hive.store.getState();
        var st = hydrateSlices(
          {
            sysOv: res[0],
            netIfs: res[1],
            lanRes: res[2],
            wanRes: res[3],
            routesRes: res[4],
            fwRes: res[5],
            ipv6Res: res[6]
          },
          'core-refresh'
        );
        domainHydrated.core = domainHydrated.core || res.some(Boolean);
        return st;
      })
      .finally(function () {
        coreRefreshInFlight = null;
      });
    return coreRefreshInFlight;
  }

  /**
   * Fast initial login bootstrap: fetches ONLY 6 lightweight local endpoints
   * so post-login renders immediately, warming vnStat asynchronously.
   */
  function bootstrapCore() {
    if (domainHydrated.core) {
      return Promise.resolve(Hive.store.getState());
    }
    if (domainInFlight.core) {
      return domainInFlight.core;
    }
    domainInFlight.core = safeGet('/bootstrap')
      .then(function (bundle) {
        if (bundle && (bundle.overview || bundle.interfaces || bundle.lan || bundle.wan)) {
          return [
            bundle.overview || null,
            bundle.interfaces || null,
            bundle.lan || null,
            bundle.wan || null,
            bundle.routes || null,
            bundle.firewall || null,
            bundle.ipv6 || null
          ];
        }
        return Promise.all([
          safeGet('/system/overview'),
          safeGet('/network/interfaces'),
          safeGet('/network/lan'),
          safeGet('/network/wan'),
          safeGet('/network/routes'),
          safeGet('/firewall/config'),
          safeGet('/services/ipv6')
        ]);
      })
      .then(function (res) {
        var st = hydrateSlices(
          {
            sysOv: res[0],
            netIfs: res[1],
            lanRes: res[2],
            wanRes: res[3],
            routesRes: res[4],
            fwRes: res[5],
            ipv6Res: res[6]
          },
          'bootstrap-core'
        );
        domainHydrated.core = res.some(Boolean);
        delete domainInFlight.core;

        // Warm historical vnStat graphs asynchronously without blocking login
        safeGet('/traffic/vnstat').then(function (vnstatRes) {
          if (vnstatRes) {
            hydrateSlices({ vnstatRes: vnstatRes }, 'vnstat-warm');
          }
        });

        return st;
      })
      .catch(function (err) {
        delete domainInFlight.core;
        throw err;
      });
    return domainInFlight.core;
  }

  /**
   * Lazy per-module domain hydrator with in-flight deduplication.
   */
  function ensureDomain(domain) {
    if (!domain || domain === 'core') {
      return bootstrapCore();
    }
    if (domainHydrated[domain]) {
      return Promise.resolve(Hive.store.getState());
    }
    if (domainInFlight[domain]) {
      return domainInFlight[domain];
    }

    domainInFlight[domain] = bootstrapCore()
      .then(function () {
        if (domain === 'interfaces') {
          return safeGet('/dhcp/status').then(function (dhcpRes) {
            return { ok: Boolean(dhcpRes), st: hydrateSlices({ dhcpRes: dhcpRes }, 'domain-interfaces') };
          });
        }
        if (domain === 'dhcpDns') {
          return Promise.all([
            safeGet('/dhcp/status'),
            safeGet('/dhcp/options'),
            safeGet('/dns/config'),
            safeGet('/dns/rewrites'),
            safeGet('/dns/rewrites/settings'),
            safeGet('/dns/encryption'),
            safeGet('/dns/access')
          ]).then(function (r) {
            return {
              ok: r.some(Boolean),
              st: hydrateSlices(
                {
                  dhcpRes: r[0], dhcpOptRes: r[1], dnsCfgRes: r[2], dnsRewRes: r[3],
                  dnsRewSettingsRes: r[4], dnsEncryptionRes: r[5], dnsAccessRes: r[6]
                },
                'domain-dhcp-dns'
              )
            };
          });
        }
        if (domain === 'adblock') {
          return Promise.all([
            safeGet('/dns/status'),
            safeGet('/dns/stats'),
            safeGet('/dns/filters'),
            safeGet('/dns/blocked-services'),
            safeGet('/dns/blocked-services/all'),
            safeGet('/dns/safesearch'),
            safeGet('/dns/safebrowsing'),
            safeGet('/dns/parental'),
            safeGet('/dns/clients'),
            safeGet('/dns/querylog/config'),
            safeGet('/dns/stats/config')
          ]).then(function (r) {
            return {
              ok: r.some(Boolean),
              st: hydrateSlices(
                {
                  dnsStatRes: r[0], dnsMetrics: r[1], dnsFiltRes: r[2], blkCurRes: r[3], blkAllRes: r[4],
                  safeSearchRes: r[5], safeBrowsingRes: r[6], parentalRes: r[7], dnsClientsRes: r[8],
                  dnsQuerylogConfigRes: r[9], dnsStatsConfigRes: r[10]
                },
                'domain-adblock'
              )
            };
          });
        }
        if (domain === 'sqm') {
          return safeGet('/qos/sqm').then(function (r) {
            return { ok: Boolean(r), st: hydrateSlices({ sqmRes: r }, 'domain-sqm') };
          });
        }
        if (domain === 'vpn') {
          return safeGet('/vpn/wireguard').then(function (r) {
            return { ok: Boolean(r), st: hydrateSlices({ wgRes: r }, 'domain-vpn') };
          });
        }
        if (domain === 'settings') {
          return Promise.all([
            safeGet('/services/ntp'),
            safeGet('/system/timezones'),
            safeGet('/system/sysctl'),
            safeGet('/system/rclocal'),
            safeGet('/system/watchdog')
          ]).then(function (r) {
            return {
              ok: r.some(Boolean),
              st: hydrateSlices(
                {
                  ntpRes: r[0],
                  tzRes: r[1],
                  sysctlRes: r[2],
                  rcLocalRes: r[3],
                  watchdogRes: r[4]
                },
                'domain-settings'
              )
            };
          });
        }
        if (domain === 'access') {
          return Promise.all([safeGet('/system/users'), safeGet('/services/ssh'), safeGet('/system/tls')]).then(function (r) {
            return { ok: r.some(Boolean), st: hydrateSlices({ usersRes: r[0], sshRes: r[1], tlsRes: r[2] }, 'domain-access') };
          });
        }
        return { ok: true, st: Hive.store.getState() };
      })
      .then(function (res) {
        if (res && res.ok) domainHydrated[domain] = true;
        delete domainInFlight[domain];
        return (res && res.st) || Hive.store.getState();
      })
      .catch(function (err) {
        delete domainInFlight[domain];
        throw err;
      });

    return domainInFlight[domain];
  }

  function refreshDomain(domain) {
    domainHydrated[domain] = false;
    return ensureDomain(domain);
  }

  /**
   * Fetch full router state from netbeed and hydrate Hive.store.
   */
  function bootstrapAll() {
    return Promise.all([
      safeGet('/system/overview'),
      safeGet('/network/interfaces'),
      safeGet('/network/lan'),
      safeGet('/network/wan'),
      safeGet('/services/ipv6'),
      safeGet('/network/routes'),
      safeGet('/network/neighbors'),
      safeGet('/firewall/config'),
      safeGet('/qos/sqm'),
      safeGet('/traffic/vnstat'),
      safeGet('/vpn/wireguard'),
      safeGet('/services/ntp'),
      safeGet('/services/ssh'),
      Promise.resolve(null),
      safeGet('/system/sysctl'),
      safeGet('/system/tls'),
      safeGet('/system/users'),
      safeGet('/system/timezones'),
      safeGet('/dhcp/status'),
      safeGet('/dns/config'),
      safeGet('/dns/rewrites'),
      safeGet('/dns/status'),
      safeGet('/dns/stats'),
      safeGet('/dns/filters'),
      safeGet('/dns/blocked-services'),
      safeGet('/dns/blocked-services/all'),
      safeGet('/dhcp/options'),
      safeGet('/dns/safesearch'),
      safeGet('/dns/safebrowsing'),
      safeGet('/dns/parental'),
      safeGet('/dns/clients'),
      safeGet('/system/rclocal'),
      safeGet('/system/watchdog'),
      safeGet('/dns/rewrites/settings'),
      safeGet('/dns/encryption'),
      safeGet('/dns/access'),
      safeGet('/dns/querylog/config'),
      safeGet('/dns/stats/config')
    ]).then(function (res) {
      var st = hydrateSlices(
        {
          sysOv: res[0],
          netIfs: res[1],
          lanRes: res[2],
          wanRes: res[3],
          ipv6Res: res[4],
          routesRes: res[5],
          neighRes: res[6],
          fwRes: res[7],
          sqmRes: res[8],
          vnstatRes: res[9],
          wgRes: res[10],
          ntpRes: res[11],
          sshRes: res[12],
          sysctlRes: res[14],
          tlsRes: res[15],
          usersRes: res[16],
          tzRes: res[17],
          dhcpRes: res[18],
          dnsCfgRes: res[19],
          dnsRewRes: res[20],
          dnsStatRes: res[21],
          dnsMetrics: res[22],
          dnsFiltRes: res[23],
          blkCurRes: res[24],
          blkAllRes: res[25],
          dhcpOptRes: res[26],
          safeSearchRes: res[27],
          safeBrowsingRes: res[28],
          parentalRes: res[29],
          dnsClientsRes: res[30],
          rcLocalRes: res[31],
          watchdogRes: res[32],
          dnsRewSettingsRes: res[33],
          dnsEncryptionRes: res[34],
          dnsAccessRes: res[35],
          dnsQuerylogConfigRes: res[36],
          dnsStatsConfigRes: res[37]
        },
        'bootstrap'
      );
      ALL_DOMAINS.forEach(function (d) { domainHydrated[d] = true; });
      return st;
    });
  }

  /**
   * Apply all staged diffs in workingState against live netbeed API endpoints.
   */
  function applyStagedToBackend() {
    var base = Hive.store.getCommittedState();
    var next = Hive.store.getState();
    var changes = Hive.store.getStagedChanges();
    if (!changes.length) {
      return Promise.resolve({ count: 0 });
    }

    var tasks = [];
    var newLanUrl = '';
    var latestPendingCommit = null;

    function enqueue(fn) {
      tasks.push(fn);
    }

    function capturePending(resp) {
      if (resp && resp.pending_commit && (resp.pending_commit.active || resp.pending_commit.pending)) {
        latestPendingCommit = resp.pending_commit;
      }
      if (resp && resp.new_url) {
        newLanUrl = resp.new_url;
      }
      return resp;
    }

    function buildWanPayload(wc) {
      var isPpp = wc.mode === 'pppoe' || wc.mode === 'ont_vlan';
      var payload = {
        mode: wc.mode,
        interface: wc.interface || 'eth1',
        vlan_enabled: Boolean(wc.vlanEnabled || wc.mode === 'ont_vlan'),
        vlan_id: Number(wc.vlanId || 35),
        static_ip: wc.staticIp || '',
        static_netmask: wc.staticNetmask || '',
        static_gateway: wc.staticGateway || '',
        pppoe_user: wc.pppoeUser || '',
        peerdns: wc.peerDns !== false,
        dns_servers: Array.isArray(wc.dnsServers) ? wc.dnsServers : [],
        mac_clone: wc.macClone || '',
        pin_mac: wc.pinMac || '',
        mtu: Number(wc.mtu || (isPpp ? 1492 : 1500)),
        ipv6_pd: Boolean(wc.ipv6Pd)
      };
      if (wc.pppoePassword) {
        payload.pppoe_password = wc.pppoePassword;
      }
      return payload;
    }

    function buildLanPayload(lc) {
      return {
        interface: lc.interface || 'eth0',
        ip: lc.ip,
        netmask: lc.netmask,
        mtu: Number(lc.mtu || 1500),
        pin_mac: lc.pinMac || ''
      };
    }

    // 1. Hostname, Timezone, NTP
    if (base.system.hostname !== next.system.hostname) {
      enqueue(function () {
        return Hive.api.request('/system/hostname', {
          method: 'PUT',
          body: { hostname: next.system.hostname }
        });
      });
    }
    if (base.general.timezone !== next.general.timezone) {
      enqueue(function () {
        return Hive.api.request('/system/timezone', {
          method: 'PUT',
          body: { timezone: next.general.timezone }
        });
      });
    }
    if (JSON.stringify(base.general.ntpServers) !== JSON.stringify(next.general.ntpServers) || base.general.ntpServeLan !== next.general.ntpServeLan) {
      enqueue(function () {
        return Hive.api.request('/services/ntp', {
          method: 'PUT',
          body: { servers: next.general.ntpServers, serve_lan: Boolean(next.general.ntpServeLan) }
        });
      });
    }

    // 2. WAN & IPv6 (LAN / Role Swap runs last so DHCP/DNS & firewall mutations commit before LAN IP moves!)
    var wanCoreFields = [
      'mode', 'interface', 'vlanEnabled', 'vlanId',
      'staticIp', 'staticNetmask', 'staticGateway',
      'pppoeUser', 'pppoePassword', 'peerDns', 'dnsServers',
      'macClone', 'pinMac', 'mtu'
    ];
    var wanChanged = wanCoreFields.some(function (k) {
      return JSON.stringify(base.wanConfig[k]) !== JSON.stringify(next.wanConfig[k]);
    });
    var lanChanged = JSON.stringify(base.lanConfig) !== JSON.stringify(next.lanConfig);
    var portsCrossed =
      (lanChanged || wanChanged) &&
      (next.lanConfig.interface === base.wanConfig.interface || next.wanConfig.interface === base.lanConfig.interface);

    if (!portsCrossed && wanChanged) {
      enqueue(function () {
        return Hive.api.request('/network/wan', {
          method: 'PUT',
          body: buildWanPayload(next.wanConfig)
        }).then(capturePending);
      });
    }

    // 3. Static Routes
    var baseRtMap = {};
    var nextRtMap = {};
    (base.staticRoutes || []).forEach(function (r) { baseRtMap[r.id] = r; });
    (next.staticRoutes || []).forEach(function (r) { nextRtMap[r.id] = r; });

    (base.staticRoutes || []).forEach(function (r) {
      if (!nextRtMap[r.id]) {
        enqueue(function () {
          return Hive.api.request('/network/routes/' + encodeURIComponent(r.id), { method: 'DELETE' });
        });
      }
    });
    (next.staticRoutes || []).forEach(function (r) {
      var prev = baseRtMap[r.id];
      if (!prev || JSON.stringify(prev) !== JSON.stringify(r)) {
        enqueue(function () {
          return Hive.api.request('/network/routes', {
            method: 'POST',
            body: {
              id: String(r.id || '').replace(/[^a-zA-Z0-9_-]/g, ''),
              name: String(r.description || '').slice(0, 64),
              destination: r.destination,
              gateway: r.gateway || '',
              device: r.iface || '',
              metric: r.metric !== undefined && r.metric !== null ? Number(r.metric) : 100,
              enabled: Boolean(r.enabled)
            }
          });
        });
      }
    });

    // 4. Firewall Rules, Global Toggles & Port Forwards (atomic PUT /firewall/config)
    var wantTransparentDns = Boolean(next.firewallConfig.transparentDns);
    if (base.adblock.forceDns !== next.adblock.forceDns) {
      wantTransparentDns = Boolean(next.adblock.forceDns);
    }
    var fwDirty =
      JSON.stringify(base.firewallRules) !== JSON.stringify(next.firewallRules) ||
      JSON.stringify(base.nat.portForwards) !== JSON.stringify(next.nat.portForwards) ||
      base.firewallConfig.transparentDns !== wantTransparentDns ||
      base.firewallConfig.exposeWireguard !== next.firewallConfig.exposeWireguard ||
      base.firewallConfig.wireguardPort !== next.firewallConfig.wireguardPort ||
      base.firewallConfig.flowOffload !== next.firewallConfig.flowOffload ||
      Boolean(base.firewallConfig.blockWanPing) !== Boolean(next.firewallConfig.blockWanPing);

    if (fwDirty) {
      enqueue(function () {
        var fwPayload = {
          transparent_dns: wantTransparentDns,
          expose_wireguard: Boolean(next.firewallConfig.exposeWireguard),
          wireguard_port: Number(next.firewallConfig.wireguardPort || next.vpn.wireguard.listenPort || 51820),
          flow_offload: Boolean(next.firewallConfig.flowOffload),
          block_wan_ping: Boolean(next.firewallConfig.blockWanPing),
          custom_rules: (next.firewallRules || []).map(function (r) {
            return mapRuleToBackend(r, next.aliases);
          }),
          port_forwards: (next.nat.portForwards || []).map(mapPortForwardToBackend)
        };
        return Hive.api.request('/firewall/config', { method: 'PUT', body: fwPayload }).then(function (resp) {
          capturePending(resp);
          if (base.firewallConfig.flowOffload !== next.firewallConfig.flowOffload) {
            if (!(next.firewallConfig.flowOffload && next.sqm && next.sqm.enabled)) {
              return Hive.api.request('/firewall/offload', {
                method: 'PUT',
                body: { enabled: Boolean(next.firewallConfig.flowOffload) }
              });
            }
          }
          return resp;
        });
      });
    }

    // 5. SQM CAKE QoS
    if (JSON.stringify(base.sqm) !== JSON.stringify(next.sqm)) {
      enqueue(function () {
        return Hive.api.request('/qos/sqm', {
          method: 'PUT',
          body: {
            enabled: Boolean(next.sqm.enabled),
            wan_interface: next.sqm.iface || next.wanConfig.interface || 'eth1',
            download_kbit: Math.max(500, Math.round(Number(next.sqm.downloadKbps) || 95000)),
            upload_kbit: Math.max(250, Math.round(Number(next.sqm.uploadKbps) || 19000)),
            overhead: Math.max(0, Math.min(128, Math.round(next.sqm.overheadBytes !== undefined && next.sqm.overheadBytes !== null ? Number(next.sqm.overheadBytes) : 44))),
            diffserv: next.sqm.diffserv || 'diffserv4',
            isolation: next.sqm.isolation || 'dual_host',
            ack_filter: Boolean(next.sqm.ackFilter),
            ingress_ecn: next.sqm.ingressEcn !== false,
            wash_dscp: next.sqm.washDscp !== false,
            mpu: Math.max(0, Math.min(256, Math.round(Number(next.sqm.mpu) || 0))),
            rtt_ms: Math.max(1, Math.min(1000, Math.round(Number(next.sqm.rttMs) || 50)))
          }
        });
      });
    }

    // 6. DHCP Scope, Custom DHCPv4 Options & Static Reservations
    // Only skip PUT /dhcp/config when LAN IP/netmask/port actually moved (Step 12 PUT /network/lan or /network/swap
    // rewrites netbee-dhcpd gateway/subnet/interface/range). If only LAN MTU or MAC pinning changed, still apply DHCP edits.
    var lanIpOrPortChanged =
      base.lanConfig.ip !== next.lanConfig.ip ||
      base.lanConfig.netmask !== next.lanConfig.netmask ||
      base.lanConfig.interface !== next.lanConfig.interface;
    var baseSc = (base.dhcp.scopes && base.dhcp.scopes[0]) || {};
    var nextSc = (next.dhcp.scopes && next.dhcp.scopes[0]) || {};
    var dhcpScopeExplicitlyChanged =
      baseSc.rangeStart !== nextSc.rangeStart ||
      baseSc.rangeEnd !== nextSc.rangeEnd ||
      baseSc.leaseHours !== nextSc.leaseHours ||
      Boolean(baseSc.enabled) !== Boolean(nextSc.enabled) ||
      JSON.stringify(base.dhcp.v6 || {}) !== JSON.stringify(next.dhcp.v6 || {});
    if (dhcpScopeExplicitlyChanged && !(lanIpOrPortChanged || portsCrossed)) {
      enqueue(function () {
        var sc = next.dhcp.scopes[0];
        return Hive.api.request('/dhcp/config', {
          method: 'PUT',
          body: {
            enabled: Boolean(sc.enabled),
            interface_name: sc.iface || next.lanConfig.interface || 'eth0',
            v4: {
              gateway_ip: next.lanConfig.ip || sc.gatewayIp || '192.168.10.1',
              subnet_mask: next.lanConfig.netmask || sc.subnetMask || '255.255.255.0',
              range_start: sc.rangeStart,
              range_end: sc.rangeEnd,
              lease_duration: Math.max(3600, Math.round(Number(sc.leaseHours || 24) * 3600))
            },
            v6: {
              range_start: String((next.dhcp.v6 && next.dhcp.v6.rangeStart) || ''),
              lease_duration: Math.max(3600, Math.round(Number((next.dhcp.v6 && next.dhcp.v6.leaseHours) || 24) * 3600))
            }
          }
        });
      });
    }

    if (JSON.stringify(base.dhcp.options || []) !== JSON.stringify(next.dhcp.options || [])) {
      enqueue(function () {
        return Hive.api.request('/dhcp/options', {
          method: 'PUT',
          body: { options: next.dhcp.options || [] }
        });
      });
    }

    var baseResMap = {};
    var nextResMap = {};
    (base.dhcp.reservations || []).forEach(function (r) { baseResMap[r.id] = r; });
    (next.dhcp.reservations || []).forEach(function (r) { nextResMap[r.id] = r; });

    (base.dhcp.reservations || []).forEach(function (r) {
      var nxt = nextResMap[r.id];
      if (!nxt || String(nxt.mac || '').toLowerCase() !== String(r.mac || '').toLowerCase()) {
        enqueue(function () {
          return Hive.api.request('/dhcp/leases/static', {
            method: 'DELETE',
            body: { mac: r.mac.toLowerCase(), ip: r.ip, hostname: r.hostname }
          });
        });
      }
    });
    (next.dhcp.reservations || []).forEach(function (r) {
      var prev = baseResMap[r.id];
      if (!prev || String(prev.mac || '').toLowerCase() !== String(r.mac || '').toLowerCase()) {
        enqueue(function () {
          return Hive.api.request('/dhcp/leases/static', {
            method: 'POST',
            body: { mac: r.mac.toLowerCase(), ip: r.ip, hostname: r.hostname }
          });
        });
      } else if (JSON.stringify(prev) !== JSON.stringify(r)) {
        enqueue(function () {
          return Hive.api.request('/dhcp/leases/static', {
            method: 'PUT',
            body: { mac: r.mac.toLowerCase(), ip: r.ip, hostname: r.hostname }
          });
        });
      }
    });

    // 7. DNS Resolver Settings & Rewrites
    if (
      JSON.stringify(base.dns.resolvers) !== JSON.stringify(next.dns.resolvers) ||
      JSON.stringify(base.dns.fallbackDns || []) !== JSON.stringify(next.dns.fallbackDns || []) ||
      base.dns.upstreamMode !== next.dns.upstreamMode ||
      JSON.stringify(base.dns.bootstrapDns) !== JSON.stringify(next.dns.bootstrapDns) ||
      base.dns.blockingMode !== next.dns.blockingMode ||
      base.dns.blockingIpv4 !== next.dns.blockingIpv4 ||
      base.dns.blockingIpv6 !== next.dns.blockingIpv6 ||
      base.dns.ratelimit !== next.dns.ratelimit ||
      base.dns.ratelimitSubnetLenIpv4 !== next.dns.ratelimitSubnetLenIpv4 ||
      base.dns.ratelimitSubnetLenIpv6 !== next.dns.ratelimitSubnetLenIpv6 ||
      JSON.stringify(base.dns.ratelimitWhitelist || []) !== JSON.stringify(next.dns.ratelimitWhitelist || []) ||
      base.dns.blockedResponseTtl !== next.dns.blockedResponseTtl ||
      base.dns.cacheOptimistic !== next.dns.cacheOptimistic ||
      base.dns.cacheEnabled !== next.dns.cacheEnabled ||
      base.dns.cacheTtlMin !== next.dns.cacheTtlMin ||
      base.dns.cacheTtlMax !== next.dns.cacheTtlMax ||
      base.dns.ednsCsEnabled !== next.dns.ednsCsEnabled ||
      base.dns.ednsCsUseCustom !== next.dns.ednsCsUseCustom ||
      base.dns.ednsCsCustomIp !== next.dns.ednsCsCustomIp ||
      base.dns.disableIpv6 !== next.dns.disableIpv6 ||
      base.dns.dnssecEnabled !== next.dns.dnssecEnabled ||
      base.dns.cacheSize !== next.dns.cacheSize ||
      base.dns.usePrivatePtrResolvers !== next.dns.usePrivatePtrResolvers ||
      base.dns.resolveClients !== next.dns.resolveClients ||
      JSON.stringify(base.dns.localPtrUpstreams || []) !== JSON.stringify(next.dns.localPtrUpstreams || []) ||
      base.dns.upstreamTimeout !== next.dns.upstreamTimeout ||
      base.dns.upstreamDnsFile !== next.dns.upstreamDnsFile
    ) {
      enqueue(function () {
        return Hive.api.request('/dns/config', {
          method: 'PUT',
          body: {
            upstream_dns: next.dns.resolvers,
            fallback_dns: Array.isArray(next.dns.fallbackDns) ? next.dns.fallbackDns : [],
            upstream_mode: next.dns.upstreamMode || 'load_balance',
            bootstrap_dns: Array.isArray(next.dns.bootstrapDns) ? next.dns.bootstrapDns : [],
            blocking_mode: next.dns.blockingMode || 'default',
            blocking_ipv4: next.dns.blockingIpv4 || '',
            blocking_ipv6: next.dns.blockingIpv6 || '',
            ratelimit: Math.max(0, Number(next.dns.ratelimit || 0)),
            ratelimit_subnet_len_ipv4: Number(next.dns.ratelimitSubnetLenIpv4),
            ratelimit_subnet_len_ipv6: Number(next.dns.ratelimitSubnetLenIpv6),
            ratelimit_whitelist: Array.isArray(next.dns.ratelimitWhitelist) ? next.dns.ratelimitWhitelist : [],
            blocked_response_ttl: Math.max(0, Number(next.dns.blockedResponseTtl || 0)),
            cache_optimistic: Boolean(next.dns.cacheOptimistic),
            cache_enabled: Boolean(next.dns.cacheEnabled),
            cache_ttl_min: Math.max(0, Number(next.dns.cacheTtlMin || 0)),
            cache_ttl_max: Math.max(0, Number(next.dns.cacheTtlMax || 0)),
            edns_cs_enabled: Boolean(next.dns.ednsCsEnabled),
            edns_cs_use_custom: Boolean(next.dns.ednsCsUseCustom),
            edns_cs_custom_ip: String(next.dns.ednsCsCustomIp || ''),
            disable_ipv6: Boolean(next.dns.disableIpv6),
            dnssec_enabled: Boolean(next.dns.dnssecEnabled),
            cache_size: Number(next.dns.cacheSize),
            use_private_ptr_resolvers: Boolean(next.dns.usePrivatePtrResolvers),
            resolve_clients: Boolean(next.dns.resolveClients),
            local_ptr_upstreams: Array.isArray(next.dns.localPtrUpstreams) ? next.dns.localPtrUpstreams : [],
            upstream_timeout: Number(next.dns.upstreamTimeout || 10),
            upstream_dns_file: String(next.dns.upstreamDnsFile || '')
          }
        });
      });
    }

    var baseOvMap = {};
    var nextOvMap = {};
    (base.dns.overrides || []).forEach(function (o) { baseOvMap[o.id] = o; });
    (next.dns.overrides || []).forEach(function (o) { nextOvMap[o.id] = o; });

    (base.dns.overrides || []).forEach(function (o) {
      if (!nextOvMap[o.id] || JSON.stringify(nextOvMap[o.id]) !== JSON.stringify(o)) {
        enqueue(function () {
          return Hive.api.request('/dns/rewrites', {
            method: 'DELETE',
            body: { domain: o.hostname, answer: o.value }
          });
        });
      }
    });
    (next.dns.overrides || []).forEach(function (o) {
      if (!baseOvMap[o.id] || JSON.stringify(baseOvMap[o.id]) !== JSON.stringify(o)) {
        enqueue(function () {
          return Hive.api.request('/dns/rewrites', {
            method: 'POST',
            body: { domain: o.hostname, answer: o.value }
          });
        });
      }
    });

    // 8. Ad/Tracker Block (Protection, Filtering Engine, Feeds, Rules, Blocked Services)
    if (
      base.adblock.enabled !== next.adblock.enabled ||
      (!next.adblock.enabled && base.adblock.protectionPauseDuration !== next.adblock.protectionPauseDuration)
    ) {
      enqueue(function () {
        var protectionPayload = { enabled: Boolean(next.adblock.enabled) };
        if (!next.adblock.enabled) protectionPayload.duration = Math.max(0, Number(next.adblock.protectionPauseDuration || 0));
        return Hive.api.request('/dns/protection', {
          method: 'POST',
          body: protectionPayload
        });
      });
    }
    if (
      base.adblock.filteringEnabled !== next.adblock.filteringEnabled ||
      base.adblock.filteringInterval !== next.adblock.filteringInterval
    ) {
      enqueue(function () {
        return Hive.api.request('/dns/filtering/config', {
          method: 'POST',
          body: {
            enabled: Boolean(next.adblock.filteringEnabled),
            interval: Number(next.adblock.filteringInterval || 24)
          }
        });
      });
    }

    var baseFeedById = {};
    var nextFeedById = {};
    (base.adblock.feeds || []).forEach(function (f) { baseFeedById[f.id] = f; });
    (next.adblock.feeds || []).forEach(function (f) { nextFeedById[f.id] = f; });

    (base.adblock.feeds || []).forEach(function (f) {
      if (!nextFeedById[f.id]) {
        enqueue(function () {
          return Hive.api.request('/dns/filters', {
            method: 'DELETE',
            body: { url: f.url, whitelist: Boolean(f.whitelist) }
          });
        });
      }
    });
    (next.adblock.feeds || []).forEach(function (f) {
      var prevF = baseFeedById[f.id];
      if (!prevF) {
        enqueue(function () {
          return Hive.api
            .request('/dns/filters', {
              method: 'POST',
              body: { name: f.name, url: f.url, whitelist: Boolean(f.whitelist) }
            })
            .then(function (addRes) {
              if (!f.enabled) {
                return Hive.api.request('/dns/filters', {
                  method: 'PUT',
                  body: { url: f.url, data: { name: f.name, url: f.url, enabled: false }, whitelist: Boolean(f.whitelist) }
                });
              }
              return addRes;
            });
        });
      } else if (prevF.whitelist !== f.whitelist) {
        enqueue(function () {
          return Hive.api.request('/dns/filters', {
            method: 'DELETE',
            body: { url: prevF.url, whitelist: Boolean(prevF.whitelist) }
          }).then(function () {
            return Hive.api.request('/dns/filters', {
              method: 'POST',
              body: { name: f.name, url: f.url, whitelist: Boolean(f.whitelist) }
            });
          }).then(function () {
            if (!f.enabled) {
              return Hive.api.request('/dns/filters', {
                method: 'PUT',
                body: { url: f.url, data: { name: f.name, url: f.url, enabled: false }, whitelist: Boolean(f.whitelist) }
              });
            }
          });
        });
      } else if (prevF.enabled !== f.enabled || prevF.name !== f.name || prevF.url !== f.url) {
        enqueue(function () {
          return Hive.api.request('/dns/filters', {
            method: 'PUT',
            body: { url: prevF.url, data: { name: f.name, url: f.url, enabled: Boolean(f.enabled) }, whitelist: Boolean(f.whitelist) }
          });
        });
      }
    });

    if (
      JSON.stringify(base.adblock.customBlocked) !== JSON.stringify(next.adblock.customBlocked) ||
      JSON.stringify(base.adblock.allowlist) !== JSON.stringify(next.adblock.allowlist) ||
      JSON.stringify(base.adblock.passthroughRules || []) !== JSON.stringify(next.adblock.passthroughRules || [])
    ) {
      enqueue(function () {
        return Hive.api.request('/dns/rules', {
          method: 'PUT',
          body: { rules: buildDNSUserRules(next.adblock.customBlocked, next.adblock.allowlist, next.adblock.passthroughRules) }
        }).then(function (res) {
          // netbee-dnsd rebuilds its URL filter engine asynchronously after set_rules;
          // pause briefly so immediate bootstrap/check_host sees the updated ruleset.
          return new Promise(function (resolve) {
            window.setTimeout(function () { resolve(res); }, 250);
          });
        });
      });
    }

    if (
      JSON.stringify(base.adblock.blockedServices) !== JSON.stringify(next.adblock.blockedServices) ||
      JSON.stringify(base.adblock.blockedServicesSchedule || {}) !== JSON.stringify(next.adblock.blockedServicesSchedule || {})
    ) {
      enqueue(function () {
        return Hive.api.request('/dns/blocked-services', {
          method: 'PUT',
          body: {
            ids: next.adblock.blockedServices || [],
            schedule: next.adblock.blockedServicesSchedule || { time_zone: 'Local' }
          }
        });
      });
    }

    if (base.adblock.safeBrowsing !== next.adblock.safeBrowsing) {
      enqueue(function () {
        return Hive.api.request('/dns/safebrowsing', {
          method: 'POST',
          body: { enabled: Boolean(next.adblock.safeBrowsing) }
        });
      });
    }

    if (base.adblock.parental !== next.adblock.parental) {
      enqueue(function () {
        return Hive.api.request('/dns/parental', {
          method: 'POST',
          body: { enabled: Boolean(next.adblock.parental) }
        });
      });
    }

    if (JSON.stringify(base.adblock.safeSearch) !== JSON.stringify(next.adblock.safeSearch) && next.adblock.safeSearch) {
      enqueue(function () {
        return Hive.api.request('/dns/safesearch', {
          method: 'PUT',
          body: next.adblock.safeSearch
        });
      });
    }

    var baseCliById = {};
    var nextCliById = {};
    (base.adblock.clients || []).forEach(function (c) { baseCliById[c.id] = c; });
    (next.adblock.clients || []).forEach(function (c) { nextCliById[c.id] = c; });

    (base.adblock.clients || []).forEach(function (c) {
      if (!nextCliById[c.id]) {
        enqueue(function () {
          return Hive.api.request('/dns/clients', {
            method: 'DELETE',
            body: { name: c.name }
          });
        });
      }
    });
    (next.adblock.clients || []).forEach(function (c) {
      var prevC = baseCliById[c.id];
      if (!prevC) {
        enqueue(function () {
          return Hive.api.request('/dns/clients', {
            method: 'POST',
            body: mapDNSClientToBackend(c)
          });
        });
      } else if (JSON.stringify(prevC) !== JSON.stringify(c)) {
        enqueue(function () {
          return Hive.api.request('/dns/clients', {
            method: 'PUT',
            body: { name: prevC.name, data: mapDNSClientToBackend(c) }
          });
        });
      }
    });

    // 9. WireGuard Server & Peer Edits
    if (
      base.vpn.wireguard.enabled !== next.vpn.wireguard.enabled ||
      base.vpn.wireguard.tunnelSubnet !== next.vpn.wireguard.tunnelSubnet ||
      base.vpn.wireguard.listenPort !== next.vpn.wireguard.listenPort ||
      base.vpn.wireguard.endpointHost !== next.vpn.wireguard.endpointHost ||
      base.vpn.wireguard.dns !== next.vpn.wireguard.dns
    ) {
      enqueue(function () {
        return Hive.api.request('/vpn/wireguard', {
          method: 'PUT',
          body: {
            enabled: Boolean(next.vpn.wireguard.enabled),
            address: next.vpn.wireguard.tunnelSubnet,
            listen_port: Number(next.vpn.wireguard.listenPort || 51820),
            endpoint: next.vpn.wireguard.endpointHost || '',
            dns: next.vpn.wireguard.dns || next.lanConfig.ip
          }
        });
      });
    }

    var basePeerMap = {};
    var nextPeerMap = {};
    (base.vpn.wireguard.peers || []).forEach(function (p) { basePeerMap[p.id] = p; });
    (next.vpn.wireguard.peers || []).forEach(function (p) { nextPeerMap[p.id] = p; });

    (base.vpn.wireguard.peers || []).forEach(function (p) {
      if (!nextPeerMap[p.id]) {
        enqueue(function () {
          return Hive.api.request('/vpn/wireguard/peers/' + encodeURIComponent(p.id), { method: 'DELETE' });
        });
      }
    });
    (next.vpn.wireguard.peers || []).forEach(function (p) {
      var prevP = basePeerMap[p.id];
      if (prevP && (prevP.name !== p.name || prevP.enabled !== p.enabled || prevP.allowedIps !== p.allowedIps)) {
        enqueue(function () {
          return Hive.api.request('/vpn/wireguard/peers/' + encodeURIComponent(p.id), {
            method: 'PATCH',
            body: { name: p.name, enabled: Boolean(p.enabled), allowed_ips: p.allowedIps }
          });
        });
      }
    });

    // 10. Dropbear SSH Policy
    if (
      base.access.ssh.passwordAuth !== next.access.ssh.passwordAuth ||
      base.access.ssh.allowRootLogin !== next.access.ssh.allowRootLogin ||
      base.access.ssh.idleTimeout !== next.access.ssh.idleTimeout
    ) {
      enqueue(function () {
        return Hive.api.request('/services/ssh', {
          method: 'PUT',
          body: {
            password_auth: Boolean(next.access.ssh.passwordAuth),
            allow_root_login: Boolean(next.access.ssh.allowRootLogin),
            idle_timeout: Number(next.access.ssh.idleTimeout || 0)
          }
        });
      });
    }

    // 11. IPv6 SLAAC / DHCPv6-PD (runs BEFORE LAN IP move/swap; compare only user-editable flags)
    if (
      Boolean(base.ipv6Config && base.ipv6Config.radvdEnabled) !== Boolean(next.ipv6Config && next.ipv6Config.radvdEnabled) ||
      Boolean(base.ipv6Config && base.ipv6Config.ipv6Pd) !== Boolean(next.ipv6Config && next.ipv6Config.ipv6Pd)
    ) {
      enqueue(function () {
        return Hive.api.request('/services/ipv6', {
          method: 'PUT',
          body: {
            radvd_enabled: Boolean(next.ipv6Config.radvdEnabled),
            ipv6_pd: Boolean(next.ipv6Config.ipv6Pd)
          }
        });
      });
    }

    // 12. LAN IP / Port Assignment or Atomic LAN <-> WAN Swap (runs strictly last so all API calls finish before LAN IP moves)
    if (portsCrossed) {
      enqueue(function () {
        return Hive.api.request('/network/swap', {
          method: 'POST',
          body: {
            lan: buildLanPayload(next.lanConfig),
            wan: buildWanPayload(next.wanConfig)
          }
        }).then(capturePending);
      });
    } else if (lanChanged) {
      enqueue(function () {
        return Hive.api.request('/network/lan', {
          method: 'PUT',
          body: buildLanPayload(next.lanConfig)
        }).then(capturePending);
      });
    }

    // Run queued API calls sequentially in dependency order
    var chain = Promise.resolve();
    tasks.forEach(function (task) {
      chain = chain.then(function () {
        return task();
      });
    });

    return chain.then(function () {
      Hive.store.commitWorkingAsClean();
      Hive.store.recordAudit({
        severity: 'success',
        module: changes.length === 1 ? changes[0].module : 'System',
        summary: 'Committed ' + changes.length + ' configuration ' + (changes.length === 1 ? 'change' : 'changes') + ' to netbeed'
      });
      return bootstrapAll()
        .catch(function () { })
        .then(function () {
          return {
            count: changes.length,
            newUrl: newLanUrl,
            pendingCommit: latestPendingCommit
          };
        });
    }, function (err) {
      return bootstrapAll()
        .catch(function () { })
        .then(function () { throw err; });
    });
  }

  Hive.services = {
    bootstrapAll: bootstrapAll,
    bootstrapCore: bootstrapCore,
    refreshCore: refreshCore,
    ensureDomain: ensureDomain,

    system: {
      getSnapshot: function () {
        if (!domainHydrated.core) {
          return bootstrapCore().then(function (st) {
            return {
              system: clone(st.system),
              interfaces: clone(st.interfaces),
              daemons: clone(st.daemons || []),
              firewallConfig: clone(st.firewallConfig),
              firewallCount: st.firewallRules.length,
              firewallEnabledCount: st.firewallRules.filter(function (r) { return r.enabled; }).length
            };
          });
        }
        return safeGet('/system/overview').then(function (ov) {
          if (ov && ov.system) {
            Hive.store.updateTelemetry(function (sys, st) {
              var s = ov.system;
              sys.hostname = s.hostname || sys.hostname;
              sys.fqdn = (s.hostname || 'netbee') + '.lan';
              sys.model = s.board_model || sys.model;
              if (s.os) {
                sys.firmware = s.os.pretty_name || sys.firmware;
                sys.kernel = s.os.kernel ? 'Linux ' + s.os.kernel : sys.kernel;
              }
              sys.uptimeSeconds = Number(s.uptime_seconds || 0);
              sys.cpuCores = Number(s.cpu_cores || 4);
              sys.cpuFreqMhz = s.cpu_freq_mhz !== undefined ? s.cpu_freq_mhz : null;
              sys.cpuGovernor = s.cpu_governor || '';
              sys.cpuTempC = s.cpu_temp_c !== undefined ? s.cpu_temp_c : null;
              sys.fanRpm = s.fan_rpm !== undefined ? s.fan_rpm : null;
              sys.undervoltage = Boolean(s.undervoltage);
              sys.powerWatts = s.power_watts !== undefined ? s.power_watts : null;
              sys.ext5v = s.ext_5v !== undefined ? s.ext_5v : null;
              sys.rootfsExpanded = s.rootfs_expanded !== false;
              sys.memTotalMb = Number(s.mem_total_mb || sys.memTotalMb);
              sys.memUsedMb = Number(s.mem_used_mb || sys.memUsedMb);
              sys.memTotalGb = Number((sys.memTotalMb / 1024).toFixed(2));
              sys.memUsedGb = Number((sys.memUsedMb / 1024).toFixed(2));
              sys.loadAvg = Array.isArray(s.load_avg) ? s.load_avg : sys.loadAvg;
              sys.statesActive = Number(s.conntrack_count || 0);
              sys.statesMax = Number(s.conntrack_max || 131072);
              sys.disks = Array.isArray(s.disks) ? s.disks : [];
              if (Array.isArray(ov.services)) {
                st.daemons = ov.services.map(mapServiceDaemon);
              }
              if (ov.watchdog_enabled !== undefined) {
                if (!st.watchdog) st.watchdog = { config: {}, status: {} };
                if (!st.watchdog.config) st.watchdog.config = {};
                if (!st.watchdog.status) st.watchdog.status = {};
                st.watchdog.config.enabled = Boolean(ov.watchdog_enabled);
                st.watchdog.status.running = Boolean(ov.watchdog_enabled);
              }
            });
          }
          var st = Hive.store.getState();
          return {
            system: clone(st.system),
            interfaces: clone(st.interfaces),
            daemons: clone(st.daemons || []),
            firewallConfig: clone(st.firewallConfig),
            firewallCount: st.firewallRules.length,
            firewallEnabledCount: st.firewallRules.filter(function (r) { return r.enabled; }).length
          };
        });
      },

      confirmCommit: function () {
        return Hive.api.request('/system/confirm', { method: 'POST' });
      },

      rollbackNow: function () {
        return Hive.api.request('/system/rollback', { method: 'POST' }).then(function (res) {
          return bootstrapAll().then(function () { return res; });
        });
      }
    },

    interfaces: {
      getOverview: function () {
        return ensureDomain('interfaces').then(function (st) {
          return {
            interfaces: clone(st.interfaces),
            lanConfig: clone(st.lanConfig),
            wanConfig: clone(st.wanConfig),
            ipv6Config: clone(st.ipv6Config)
          };
        });
      },

      list: function () {
        return Promise.resolve(clone(Hive.store.getState().interfaces));
      },

      stageLan: function (patch) {
        var parsed = parseCidrOrIpMask(patch.ipv4 || patch.ip, patch.netmask);
        Hive.store.stageMutation({ module: 'Interfaces' }, function (st) {
          var prevLanIf = st.lanConfig.interface || 'eth0';
          var nextLanIf = patch.interface || prevLanIf;
          var swappedWithWan = nextLanIf === st.wanConfig.interface && prevLanIf !== nextLanIf;
          if (swappedWithWan) {
            st.wanConfig.interface = prevLanIf;
            st.wanConfig.pinMac = '';
          }
          st.lanConfig.interface = nextLanIf;
          st.lanConfig.ip = parsed.ip;
          st.lanConfig.netmask = patch.netmask || parsed.netmask;
          st.lanConfig.mtu = Number(patch.mtu || st.lanConfig.mtu || 1500);
          st.lanConfig.pinMac = patch.pinMac !== undefined ? patch.pinMac : (st.lanConfig.pinMac || '');
          if (st.dhcp && st.dhcp.scopes && st.dhcp.scopes[0]) {
            var sc = st.dhcp.scopes[0];
            sc.iface = st.lanConfig.interface;
            sc.gatewayIp = st.lanConfig.ip;
            sc.subnetMask = st.lanConfig.netmask;
            sc.dnsServer = st.lanConfig.ip;
            sc.subnet = st.lanConfig.ip.split('.').slice(0, 3).join('.') + '.0/' + netmaskToPrefix(st.lanConfig.netmask);
          }
          st.interfaces.forEach(function (i) {
            if (i.device === st.lanConfig.interface) {
              i.zone = 'lan';
              i.ipv4 = st.lanConfig.ip + '/' + netmaskToPrefix(st.lanConfig.netmask);
              i.mtu = st.lanConfig.mtu;
            } else if (swappedWithWan && i.device === st.wanConfig.interface) {
              i.zone = 'wan';
            } else if (i.zone === 'lan') {
              i.zone = 'unassigned';
            }
          });
        });
        return Promise.resolve(true);
      },

      stageWan: function (patch) {
        Hive.store.stageMutation({ module: 'Interfaces' }, function (st) {
          var prevWanIf = st.wanConfig.interface || 'eth1';
          var nextWanIf = patch.interface || prevWanIf;
          var swappedWithLan = nextWanIf === st.lanConfig.interface && prevWanIf !== nextWanIf;
          if (swappedWithLan) {
            st.lanConfig.interface = prevWanIf;
            st.lanConfig.pinMac = '';
          }
          st.wanConfig.mode = patch.mode || 'dhcp';
          st.wanConfig.interface = nextWanIf;
          st.wanConfig.vlanEnabled = Boolean(patch.vlanEnabled || st.wanConfig.mode === 'ont_vlan');
          st.wanConfig.vlanId = Number(patch.vlanId || 35);
          st.wanConfig.staticIp = patch.staticIp || '';
          st.wanConfig.staticNetmask = patch.staticNetmask || '255.255.255.0';
          st.wanConfig.staticGateway = patch.staticGateway || '';
          st.wanConfig.pppoeUser = patch.pppoeUser || '';
          if (patch.pppoePassword !== undefined) {
            st.wanConfig.pppoePassword = patch.pppoePassword;
          }
          st.wanConfig.peerDns = patch.peerDns !== false;
          st.wanConfig.dnsServers = Array.isArray(patch.dnsServers) ? patch.dnsServers : [];
          st.wanConfig.macClone = patch.macClone || '';
          st.wanConfig.pinMac = patch.pinMac !== undefined ? patch.pinMac : (st.wanConfig.pinMac || '');
          var isPpp = st.wanConfig.mode === 'pppoe' || st.wanConfig.mode === 'ont_vlan';
          st.wanConfig.mtu = Number(patch.mtu || (isPpp ? 1492 : 1500));
          st.wanConfig.ipv6Pd = Boolean(patch.ipv6Pd);
          st.ipv6Config.ipv6Pd = Boolean(patch.ipv6Pd);
          if (patch.radvdEnabled !== undefined) {
            st.ipv6Config.radvdEnabled = Boolean(patch.radvdEnabled);
          }
          st.ipv6Config.enabled = Boolean(st.ipv6Config.ipv6Pd || st.ipv6Config.radvdEnabled);
          st.interfaces.forEach(function (i) {
            if (i.device === st.wanConfig.interface) {
              i.zone = 'wan';
              i.mtu = st.wanConfig.mtu;
            } else if (swappedWithLan && i.device === st.lanConfig.interface) {
              i.zone = 'lan';
            } else if (i.zone === 'wan') {
              i.zone = 'unassigned';
            }
          });
        });
        return Promise.resolve(true);
      },

      swapRoles: function () {
        return Hive.api.request('/network/swap', { method: 'POST', body: {} }).then(function (res) {
          if (res && res.pending_commit && (res.pending_commit.active || res.pending_commit.pending)) {
            window.dispatchEvent(new CustomEvent('hive:pendingcommit', { detail: res.pending_commit }));
          }
          if (Hive.store && Hive.store.discardStaged) Hive.store.discardStaged();
          return bootstrapAll().then(function () { return res; });
        });
      },

      setLinkState: function (iface, up) {
        return Hive.api
          .request('/network/interfaces/' + encodeURIComponent(iface) + '/state', {
            method: 'POST',
            body: { up: Boolean(up) }
          })
          .then(function (res) {
            return refreshDomain('core').then(function () { return res; });
          });
      },

      setLabel: function (iface, label) {
        return Hive.api
          .request('/network/interfaces/' + encodeURIComponent(iface) + '/label', {
            method: 'PUT',
            body: { label: String(label || '').trim() }
          })
          .then(function (res) {
            return refreshDomain('core').then(function () { return res; });
          });
      },

      stageIpv6: function (patch) {
        Hive.store.stageMutation({ module: 'Interfaces' }, function (st) {
          st.ipv6Config.radvdEnabled = Boolean(patch.radvdEnabled);
          st.ipv6Config.ipv6Pd = Boolean(patch.ipv6Pd);
          st.ipv6Config.enabled = Boolean(patch.radvdEnabled || patch.ipv6Pd);
          st.wanConfig.ipv6Pd = Boolean(patch.ipv6Pd);
        });
        return Promise.resolve(true);
      },

      reconnectWan: function () {
        return Hive.api.request('/network/wan/reconnect', { method: 'POST' }).then(function (res) {
          return refreshDomain('core').then(function () { return res; });
        });
      },

      getEthtool: function (iface) {
        return Hive.api.request('/network/ethtool/' + encodeURIComponent(iface), { method: 'GET' });
      },

      saveEthtool: function (iface, payload) {
        return Hive.api
          .request('/network/ethtool/' + encodeURIComponent(iface), { method: 'PUT', body: payload })
          .then(function (res) {
            return refreshDomain('core').then(function () {
              if (res && res.pending_commit && window.dispatchEvent) {
                window.dispatchEvent(new CustomEvent('hive:pendingcommit', { detail: res.pending_commit }));
              }
              return res;
            });
          });
      }
    },

    routing: {
      getOverview: function () {
        return ensureDomain('core').then(function () {
          return Promise.all([safeGet('/network/routes'), safeGet('/network/neighbors')]);
        }).then(function (arr) {
          var routesRes = arr[0];
          var neighRes = arr[1];
          Hive.store.updateRuntimeState(function (st) {
            if (routesRes && (Array.isArray(routesRes.ipv4) || Array.isArray(routesRes.ipv6))) {
              var conn = [];
              (Array.isArray(routesRes.ipv4) ? routesRes.ipv4 : []).forEach(function (r, idx) {
                if (r.dst && r.dst !== 'default' && (!r.gateway || r.protocol === 'kernel')) {
                  conn.push({
                    id: 'conn-v4-' + idx,
                    destination: r.dst,
                    gateway: r.gateway || 'Direct (Kernel)',
                    iface: r.dev || '—',
                    metric: Number(r.metric || 0),
                    type: 'connected',
                    enabled: true,
                    description: r.protocol || 'Connected subnet'
                  });
                }
              });
              (Array.isArray(routesRes.ipv6) ? routesRes.ipv6 : []).forEach(function (r, idx) {
                if (r.dst && r.dst !== 'default' && String(r.dst).indexOf('ff') !== 0 && String(r.dst).indexOf('fe80') !== 0) {
                  conn.push({
                    id: 'conn-v6-' + idx,
                    destination: r.dst,
                    gateway: r.gateway || 'Direct (Kernel IPv6)',
                    iface: r.dev || '—',
                    metric: Number(r.metric || 0),
                    type: 'connected',
                    enabled: true,
                    description: r.protocol || 'Connected IPv6'
                  });
                }
              });
              st.connectedRoutes = conn;
            }
            if (Array.isArray(neighRes)) {
              st.neighbors = neighRes.map(function (n, idx) {
                return {
                  id: 'nb-' + idx,
                  ip: n.dst || '—',
                  mac: n.lladdr || '—',
                  iface: n.dev || '—',
                  state: Array.isArray(n.state) ? n.state.join(', ') : String(n.state || 'REACHABLE')
                };
              });
            }
          }, 'routing-refresh');

          var st = Hive.store.getState();
          return {
            gateways: clone(st.system.gateways),
            staticRoutes: clone(st.staticRoutes),
            connectedRoutes: clone(st.connectedRoutes),
            neighbors: clone(st.neighbors),
            interfaces: clone(st.interfaces)
          };
        });
      },

      saveRoute: function (route) {
        var isEdit = Boolean(route.id);
        var id = route.id || nextId('rt');
        Hive.store.stageMutation({ module: 'Routing' }, function (state) {
          if (isEdit) {
            var idx = state.staticRoutes.findIndex(function (r) { return r.id === id; });
            if (idx !== -1) state.staticRoutes[idx] = Object.assign({}, state.staticRoutes[idx], route, { id: id });
          } else {
            state.staticRoutes.push(Object.assign({}, route, { id: id }));
          }
        });
        return Promise.resolve({ id: id });
      },

      toggleRoute: function (id, enabled) {
        Hive.store.stageMutation(
          { module: 'Routing' },
          function (state) {
            var r = state.staticRoutes.find(function (x) { return x.id === id; });
            if (r) r.enabled = Boolean(enabled);
          },
          { reason: 'inline-toggle' }
        );
        return Promise.resolve({ id: id });
      },

      deleteRoute: function (id) {
        Hive.store.stageMutation({ module: 'Routing' }, function (state) {
          state.staticRoutes = state.staticRoutes.filter(function (x) { return x.id !== id; });
        });
        return Promise.resolve({ id: id });
      },

      lookupRoute: function (destIp) {
        var st = Hive.store.getState();
        var v = Hive.validators;
        var isV6 = v.isIPv6(destIp) && destIp.indexOf('/') === -1;
        var candidates = [];
        (st.connectedRoutes || []).forEach(function (c) {
          if (v.isCIDR(c.destination) || v.isIPv4(c.destination) || v.isIPv6(c.destination)) {
            candidates.push(Object.assign({}, c, { sourceType: 'Connected Kernel Route', enabled: true }));
          }
        });
        (st.staticRoutes || []).forEach(function (r) {
          if (v.isCIDR(r.destination) || v.isIPv4(r.destination) || v.isIPv6(r.destination)) {
            candidates.push(Object.assign({}, r, { sourceType: 'Static Route' }));
          }
        });
        var gw = st.system.gateways && st.system.gateways[0];
        if (!isV6 && gw && gw.address && gw.address.indexOf('Awaiting') === -1) {
          candidates.push({
            id: gw.id,
            destination: '0.0.0.0/0',
            gateway: gw.address,
            iface: gw.iface,
            metric: gw.metric !== undefined ? gw.metric : 100,
            sourceType: 'Default WAN Gateway',
            enabled: true
          });
        }
        return Promise.resolve(v.findLongestPrefixRoute(destIp, candidates));
      }
    },

    dhcpDns: {
      getOverview: function () {
        var alreadyHydrated = Boolean(domainHydrated.dhcpDns);
        return ensureDomain('dhcpDns').then(function () {
          if (!alreadyHydrated) {
            var stInit = Hive.store.getState();
            return {
              dhcp: clone(stInit.dhcp),
              dns: clone(stInit.dns),
              interfaces: clone(stInit.interfaces)
            };
          }
          return safeGet('/dhcp/status').then(function (dhcpRes) {
            if (dhcpRes) {
              updateRuntime(function (st) {
                var lanIf = (st.dhcp.scopes[0] && st.dhcp.scopes[0].iface) || st.lanConfig.interface || 'eth0';
                st.dhcp.leases = mapDhcpLeases(dhcpRes, lanIf);
              }, 'dhcp-refresh');
            }
            var st = Hive.store.getState();
            return {
              dhcp: clone(st.dhcp),
              dns: clone(st.dns),
              interfaces: clone(st.interfaces)
            };
          });
        });
      },

      refreshLeases: function () {
        return Hive.api.request('/dhcp/status', { method: 'GET' }).then(function (dhcpRes) {
          updateRuntime(function (st) {
            var lanIf = (st.dhcp.scopes[0] && st.dhcp.scopes[0].iface) || st.lanConfig.interface || 'eth0';
            st.dhcp.leases = mapDhcpLeases(dhcpRes, lanIf);
          }, 'dhcp-refresh');
          return clone(Hive.store.getState().dhcp);
        });
      },

      updateScope: function (id, patch) {
        Hive.store.stageMutation({ module: 'DHCP' }, function (state) {
          var sc = state.dhcp.scopes[0];
          if (sc) {
            sc.rangeStart = patch.rangeStart;
            sc.rangeEnd = patch.rangeEnd;
            if (Hive.validators && Hive.validators.isIPv4(patch.rangeStart) && Hive.validators.isIPv4(patch.rangeEnd)) {
              sc.poolSize = Math.max(1, Hive.validators.ipv4ToInt(patch.rangeEnd) - Hive.validators.ipv4ToInt(patch.rangeStart) + 1);
            }
            sc.leaseHours = Number(patch.leaseHours || 24);
            sc.enabled = Boolean(patch.enabled);
          }
          if (patch.v6RangeStart !== undefined || patch.v6LeaseHours !== undefined) {
            state.dhcp.v6 = state.dhcp.v6 || { rangeStart: '', leaseHours: 24 };
            if (patch.v6RangeStart !== undefined) state.dhcp.v6.rangeStart = String(patch.v6RangeStart || '');
            if (patch.v6LeaseHours !== undefined) state.dhcp.v6.leaseHours = Number(patch.v6LeaseHours || 24);
          }
          if (Array.isArray(patch.options)) {
            state.dhcp.options = patch.options.slice();
          }
        });
        return Promise.resolve({ id: id });
      },

      promoteLease: function (leaseId) {
        var st = Hive.store.getState();
        var lease = st.dhcp.leases.find(function (l) { return l.id === leaseId; });
        if (!lease) return Promise.resolve({ ok: false, reason: 'Lease not found' });
        var exists = st.dhcp.reservations.some(function (r) {
          return r.mac.toLowerCase() === lease.mac.toLowerCase() || r.ip === lease.ip;
        });
        if (exists) return Promise.resolve({ ok: false, reason: 'Already reserved' });

        Hive.store.stageMutation({ module: 'DHCP' }, function (state) {
          state.dhcp.reservations.push({
            id: 'res-' + lease.mac.replace(/[^A-F0-9]/gi, '').toUpperCase(),
            ip: lease.ip,
            mac: lease.mac.toUpperCase(),
            hostname: lease.hostname || 'client',
            iface: state.lanConfig.interface || 'eth0',
            description: 'Pinned static lease'
          });
        });
        return Promise.resolve({ ok: true, hostname: lease.hostname, ip: lease.ip });
      },

      saveReservation: function (res) {
        var isEdit = Boolean(res.id);
        var id = res.id || ('res-' + String(res.mac || '').replace(/[^A-F0-9]/gi, '').toUpperCase());
        Hive.store.stageMutation({ module: 'DHCP' }, function (state) {
          var norm = Object.assign({}, res, {
            id: id,
            mac: String(res.mac || '').toUpperCase(),
            iface: state.lanConfig.interface || 'eth0'
          });
          if (isEdit) {
            var idx = state.dhcp.reservations.findIndex(function (x) { return x.id === id; });
            if (idx !== -1) state.dhcp.reservations[idx] = norm;
          } else {
            state.dhcp.reservations.push(norm);
          }
        });
        return Promise.resolve({ id: id });
      },

      deleteReservation: function (id) {
        Hive.store.stageMutation({ module: 'DHCP' }, function (state) {
          state.dhcp.reservations = state.dhcp.reservations.filter(function (x) { return x.id !== id; });
        });
        return Promise.resolve({ id: id });
      },

      updateDnsSettings: function (patch) {
        Hive.store.stageMutation({ module: 'DNS' }, function (state) {
          state.dns.resolvers = patch.resolvers;
          state.dns.dotEnabled = patch.resolvers.some(function (u) { return /^tls:\/\/|^https:\/\//i.test(u); });
          if (Array.isArray(patch.fallbackDns)) state.dns.fallbackDns = patch.fallbackDns.slice();
          if (patch.upstreamMode) state.dns.upstreamMode = patch.upstreamMode;
          if (Array.isArray(patch.bootstrapDns)) state.dns.bootstrapDns = patch.bootstrapDns.slice();
          if (patch.blockingMode) state.dns.blockingMode = patch.blockingMode;
          if (patch.blockingIpv4 !== undefined) state.dns.blockingIpv4 = patch.blockingIpv4;
          if (patch.blockingIpv6 !== undefined) state.dns.blockingIpv6 = patch.blockingIpv6;
          if (patch.ratelimit !== undefined) state.dns.ratelimit = Math.max(0, Number(patch.ratelimit || 0));
          if (patch.ratelimitSubnetLenIpv4 !== undefined) state.dns.ratelimitSubnetLenIpv4 = Number(patch.ratelimitSubnetLenIpv4);
          if (patch.ratelimitSubnetLenIpv6 !== undefined) state.dns.ratelimitSubnetLenIpv6 = Number(patch.ratelimitSubnetLenIpv6);
          if (Array.isArray(patch.ratelimitWhitelist)) state.dns.ratelimitWhitelist = patch.ratelimitWhitelist.slice();
          if (patch.blockedResponseTtl !== undefined) state.dns.blockedResponseTtl = Number(patch.blockedResponseTtl);
          if (patch.cacheOptimistic !== undefined) state.dns.cacheOptimistic = Boolean(patch.cacheOptimistic);
          if (patch.cacheEnabled !== undefined) state.dns.cacheEnabled = Boolean(patch.cacheEnabled);
          if (patch.cacheTtlMin !== undefined) state.dns.cacheTtlMin = Number(patch.cacheTtlMin);
          if (patch.cacheTtlMax !== undefined) state.dns.cacheTtlMax = Number(patch.cacheTtlMax);
          if (patch.ednsCsEnabled !== undefined) state.dns.ednsCsEnabled = Boolean(patch.ednsCsEnabled);
          if (patch.ednsCsUseCustom !== undefined) state.dns.ednsCsUseCustom = Boolean(patch.ednsCsUseCustom);
          if (patch.ednsCsCustomIp !== undefined) state.dns.ednsCsCustomIp = String(patch.ednsCsCustomIp || '');
          if (patch.disableIpv6 !== undefined) state.dns.disableIpv6 = Boolean(patch.disableIpv6);
          if (patch.usePrivatePtrResolvers !== undefined) state.dns.usePrivatePtrResolvers = Boolean(patch.usePrivatePtrResolvers);
          if (patch.resolveClients !== undefined) state.dns.resolveClients = Boolean(patch.resolveClients);
          if (Array.isArray(patch.localPtrUpstreams)) state.dns.localPtrUpstreams = patch.localPtrUpstreams.slice();
          if (patch.upstreamTimeout !== undefined) state.dns.upstreamTimeout = Number(patch.upstreamTimeout);
          if (patch.upstreamDnsFile !== undefined) state.dns.upstreamDnsFile = String(patch.upstreamDnsFile || '');
          state.dns.dnssecEnabled = Boolean(patch.dnssecEnabled);
          state.dns.cacheSize = Number(patch.cacheSize);
        });
        return Promise.resolve(true);
      },

      saveDnsOverride: function (ov) {
        var isEdit = Boolean(ov.id);
        var id = ov.id || nextId('rw');
        var vRef = Hive.validators;
        var cleanHost = String(ov.hostname || '').trim().replace(/\.$/, '');
        var cleanVal = String(ov.value || '').trim().replace(/\.$/, '');
        var recType = vRef && vRef.isIPv6(cleanVal) ? 'AAAA' : (vRef && vRef.isIPv4(cleanVal) ? 'A' : 'CNAME');
        Hive.store.stageMutation({ module: 'DNS' }, function (state) {
          var item = {
            id: id,
            hostname: cleanHost,
            type: recType,
            value: cleanVal,
            ttl: 300,
            description: ov.description || 'DNS Rewrite'
          };
          if (isEdit) {
            var idx = state.dns.overrides.findIndex(function (x) { return x.id === id; });
            if (idx !== -1) state.dns.overrides[idx] = item;
          } else {
            state.dns.overrides.push(item);
          }
        });
        return Promise.resolve({ id: id });
      },

      deleteDnsOverride: function (id) {
        Hive.store.stageMutation({ module: 'DNS' }, function (state) {
          state.dns.overrides = state.dns.overrides.filter(function (x) { return x.id !== id; });
        });
        return Promise.resolve({ id: id });
      },

      clearCache: function () {
        return Hive.api.request('/dns/cache/clear', { method: 'POST' });
      },

      getDhcpInterfaces: function () {
        return Hive.api.request('/dhcp/interfaces', { method: 'GET' }).then(function (resp) {
          var entries = [];
          if (Array.isArray(resp)) {
            entries = resp.map(function (item) {
              return item && typeof item === 'object' ? item : { name: String(item || '') };
            });
          } else if (resp && typeof resp === 'object') {
            var source = (resp.interfaces && typeof resp.interfaces === 'object' && !Array.isArray(resp.interfaces))
              ? resp.interfaces
              : resp;
            Object.keys(source).forEach(function (key) {
              var val = source[key];
              if (val && typeof val === 'object') {
                entries.push(Object.assign({ name: key }, val));
              }
            });
          }
          return entries
            .map(function (entry) {
              var name = String(entry.name || entry.interface || '').trim();
              if (!name) return null;
              var flagsStr = Array.isArray(entry.flags) ? entry.flags.join('|') : String(entry.flags || '');
              var ipv4 = Array.isArray(entry.ipv4_addresses)
                ? entry.ipv4_addresses.slice()
                : (Array.isArray(entry.ipv4) ? entry.ipv4.slice() : []);
              var ipv6 = Array.isArray(entry.ipv6_addresses)
                ? entry.ipv6_addresses.slice()
                : (Array.isArray(entry.ipv6) ? entry.ipv6.slice() : []);
              var isUp = typeof entry.up === 'boolean'
                ? entry.up
                : /\bup\b/i.test(flagsStr) || ipv4.length > 0 || ipv6.length > 0;
              return {
                name: name,
                mac: String(entry.hardware_address || entry.mac || ''),
                mtu: Number(entry.mtu || 0),
                ipv4: ipv4,
                ipv6: ipv6,
                gateway: String(entry.gateway_ip || entry.gateway || ''),
                flags: flagsStr,
                up: isUp
              };
            })
            .filter(Boolean);
        });
      },

      findActiveDhcp: function (interfaceName) {
        var iface = String(interfaceName || '').trim();
        if (!iface) {
          return Promise.reject(new Error('Select an interface first.'));
        }
        return Hive.api.request('/dhcp/find-active', { method: 'POST', body: { interface: iface } });
      },

      resetDhcp: function () {
        return Hive.api.request('/dhcp/reset', { method: 'POST' }).then(function (response) {
          domainHydrated.dhcpDns = false;
          Hive.store.updateRuntimeState(function (st) {
            st.dhcp.options = [];
            st.dhcp.v6 = { rangeStart: '', leaseHours: 24 };
          }, 'dhcp-refresh');
          return ensureDomain('dhcpDns').catch(function () { }).then(function () { return response; });
        });
      },

      resetDhcpLeases: function () {
        return Hive.api.request('/dhcp/leases/reset', { method: 'POST' }).then(function (response) {
          domainHydrated.dhcpDns = false;
          Hive.store.updateRuntimeState(function (st) {
            st.dhcp.leases = [];
          }, 'dhcp-refresh');
          return ensureDomain('dhcpDns').catch(function () { }).then(function () { return response; });
        });
      },

      testUpstreams: function (config) {
        var payload = config && typeof config === 'object' && !Array.isArray(config)
          ? config
          : { upstream_dns: Array.isArray(config) ? config : [] };
        return Hive.api.request('/dns/upstreams/test', { method: 'POST', body: payload });
      },

      saveEncryption: function (config) {
        return Hive.api.request('/dns/encryption', { method: 'PUT', body: config }).then(function (response) {
          var current = response && response.config;
          if (!current && response && typeof response.enabled === 'boolean') current = response;
          var sanitized = clone(current || config);
          delete sanitized.private_key;
          updateRuntime(function (st) { st.dns.encryption = sanitized; }, 'dns-encryption');
          return response;
        });
      },

      validateEncryption: function (config) {
        return Hive.api.request('/dns/encryption/validate', { method: 'POST', body: config });
      },

      saveDnsAccess: function (config) {
        return Hive.api.request('/dns/access', { method: 'PUT', body: config }).then(function (response) {
          var current = response && response.config;
          if (!current && response && (Array.isArray(response.allowed_clients) || Array.isArray(response.disallowed_clients) || Array.isArray(response.blocked_hosts))) current = response;
          updateRuntime(function (st) { st.dns.access = clone(current || config); }, 'dns-access');
          return response;
        });
      },

      saveRewriteSettings: function (enabled) {
        var config = { enabled: Boolean(enabled) };
        return Hive.api.request('/dns/rewrites/settings', { method: 'PUT', body: config }).then(function (response) {
          updateRuntime(function (st) { st.dns.rewritesEnabled = response && typeof response.enabled === 'boolean' ? response.enabled : config.enabled; }, 'dns-rewrite-settings');
          return response;
        });
      },

      downloadMobileConfig: function (protocol, host, clientId) {
        var kind = protocol === 'dot' ? 'dot' : 'doh';
        var query = '?host=' + encodeURIComponent(String(host || '').trim());
        if (clientId) query += '&client_id=' + encodeURIComponent(String(clientId).trim());
        return Hive.api.request('/dns/mobileconfig/' + kind + query, { method: 'GET', responseType: 'blob' }).then(function (file) {
          var filename = file.filename || (kind + '.mobileconfig');
          Hive.ui.downloadBlob(filename, file.blob, file.blob && file.blob.type ? file.blob.type : 'application/x-apple-aspen-config');
          return filename;
        });
      }
    },

    sqm: {
      getOverview: function () {
        var alreadyHydrated = Boolean(domainHydrated.sqm);
        return ensureDomain('sqm').then(function () {
          if (!alreadyHydrated) {
            var stInit = Hive.store.getState();
            return {
              sqm: clone(stInit.sqm),
              firewallConfig: clone(stInit.firewallConfig),
              interfaces: clone(stInit.interfaces)
            };
          }
          return safeGet('/qos/sqm').then(function (sqmRes) {
            if (sqmRes && sqmRes.config) {
              Hive.store.updateRuntimeState(function (st) {
                st.sqm.statusOutput = sqmRes.status || '';
              }, 'sqm-status');
            }
            var st = Hive.store.getState();
            return {
              sqm: clone(st.sqm),
              firewallConfig: clone(st.firewallConfig),
              interfaces: clone(st.interfaces)
            };
          });
        });
      },

      toggleEnabled: function (enabled) {
        Hive.store.stageMutation(
          { module: 'SQM' },
          function (state) {
            if (state.sqm) state.sqm.enabled = Boolean(enabled);
          },
          { reason: 'inline-toggle' }
        );
        return Promise.resolve({ enabled: Boolean(enabled) });
      },

      update: function (patch, opts) {
        Hive.store.stageMutation({ module: 'SQM' }, function (state) {
          state.sqm = Object.assign({}, state.sqm, {
            enabled: Boolean(patch.enabled),
            iface: String(patch.iface || state.wanConfig.interface || 'eth1'),
            downloadKbps: Math.max(500, Math.round(Number(patch.downloadKbps) || 95000)),
            uploadKbps: Math.max(250, Math.round(Number(patch.uploadKbps) || 19000)),
            qdisc: 'cake',
            script: 'netbee-sqm (sch_cake + ifb0)',
            linkLayer: String(patch.linkLayer || 'ethernet'),
            overheadBytes: Math.max(0, Math.min(128, Math.round(Number(patch.overheadBytes) || 0))),
            diffserv: patch.diffserv || state.sqm.diffserv || 'diffserv4',
            isolation: patch.isolation || state.sqm.isolation || 'dual_host',
            ackFilter: patch.ackFilter !== undefined ? Boolean(patch.ackFilter) : Boolean(state.sqm.ackFilter),
            ingressEcn: patch.ingressEcn !== undefined ? Boolean(patch.ingressEcn) : (state.sqm.ingressEcn !== false),
            washDscp: patch.washDscp !== undefined ? Boolean(patch.washDscp) : (state.sqm.washDscp !== false),
            mpu: patch.mpu !== undefined ? Math.max(0, Math.min(256, Math.round(Number(patch.mpu) || 0))) : Number(state.sqm.mpu || 0),
            rttMs: patch.rttMs !== undefined ? Math.max(1, Math.min(1000, Math.round(Number(patch.rttMs) || 50))) : Number(state.sqm.rttMs || 50)
          });
        }, opts);
        return Promise.resolve(true);
      },

      getSmart: function () {
        return Hive.api.request('/qos/smart');
      },

      saveSmart: function (payload) {
        return Hive.api.request('/qos/smart', {
          method: 'PUT',
          body: payload || {}
        });
      },

      setDevicePolicy: function (mac, policy) {
        return Hive.api.request('/qos/smart/device', {
          method: 'PUT',
          body: {
            mac: String(mac || '').trim(),
            policy: String(policy || 'auto').trim()
          }
        });
      }
    },

    diagnostics: {
      wakeOnLan: function (mac, iface, port) {
        return Hive.api.request('/diag/wol', {
          method: 'POST',
          body: {
            mac: String(mac || '').trim(),
            interface: String(iface || '').trim(),
            port: Number(port || 9)
          }
        });
      },

      resolveRdns: function (ips) {
        return Hive.api.request('/diag/rdns', {
          method: 'POST',
          body: { ips: Array.isArray(ips) ? ips : [] }
        });
      },
      ping: function (host, count) {
        return Hive.api.request('/diag/ping', {
          method: 'POST',
          body: { host: String(host || '').trim(), count: Number(count || 4) }
        });
      },

      mtr: function (host, cycles) {
        return Hive.api.request('/diag/mtr', {
          method: 'POST',
          body: { host: String(host || '').trim(), cycles: Number(cycles || 4) }
        });
      },

      dnsLookup: function (host, server) {
        return Hive.api.request('/diag/dns', {
          method: 'POST',
          body: { host: String(host || '').trim(), server: String(server || '').trim() }
        });
      },

      capture: function (opts) {
        return Hive.api.request('/diag/capture', {
          method: 'POST',
          body: {
            interface: opts.interface || 'eth0',
            count: Number(opts.count || 20),
            proto: opts.proto ? String(opts.proto).toLowerCase() : '',
            port: opts.port ? Number(opts.port) : 0
          }
        });
      },

      iperfClient: function (opts) {
        return Hive.api.request('/diag/iperf3', {
          method: 'POST',
          body: {
            host: String(opts.host || '').trim(),
            port: Number(opts.port || 5201),
            duration: Number(opts.duration || 5),
            reverse: Boolean(opts.reverse)
          }
        });
      },

      getIperfServer: function () {
        return Hive.api.request('/diag/iperf3/server', { method: 'GET' });
      },

      startIperfServer: function (opts) {
        return Hive.api.request('/diag/iperf3/server', {
          method: 'POST',
          body: {
            bind_ip: opts.bindIp || '',
            port: Number(opts.port || 5201),
            duration_seconds: Number(opts.durationSeconds || 300)
          }
        });
      },

      stopIperfServer: function () {
        return Hive.api.request('/diag/iperf3/server', { method: 'DELETE' });
      }
    },

    firewall: {
      getOverview: function () {
        return ensureDomain('core').then(function (st) {
          return {
            rules: clone(st.firewallRules),
            config: clone(st.firewallConfig),
            counters: clone(st.firewallCounters || {}),
            aliases: clone(st.aliases),
            interfaces: clone(st.interfaces),
            zonePolicies: clone(st.zonePolicies)
          };
        });
      },

      refreshCounters: function () {
        return safeGet('/firewall/config').then(function (fwRes) {
          var counters = (fwRes && fwRes.counters && typeof fwRes.counters === 'object') ? clone(fwRes.counters) : {};
          Hive.store.updateRuntimeState(function (st) {
            st.firewallCounters = counters;
          }, 'firewall-counters');
          return counters;
        });
      },

      stageToggles: function (patch, options) {
        Hive.store.stageMutation(
          { module: 'Firewall' },
          function (st) {
            if (patch.flowOffload !== undefined) st.firewallConfig.flowOffload = Boolean(patch.flowOffload);
            if (patch.transparentDns !== undefined) {
              st.firewallConfig.transparentDns = Boolean(patch.transparentDns);
              st.adblock.forceDns = Boolean(patch.transparentDns);
            }
            if (patch.exposeWireguard !== undefined) st.firewallConfig.exposeWireguard = Boolean(patch.exposeWireguard);
            if (patch.wireguardPort !== undefined) {
              var nextWgPort = Number(patch.wireguardPort || 51820);
              st.firewallConfig.wireguardPort = nextWgPort;
              if (domainHydrated.vpn && st.vpn && st.vpn.wireguard) {
                st.vpn.wireguard.listenPort = nextWgPort;
              }
            }
            if (patch.blockWanPing !== undefined) st.firewallConfig.blockWanPing = Boolean(patch.blockWanPing);
          },
          options
        );
        return Promise.resolve(true);
      },

      saveRule: function (rule) {
        var isEdit = Boolean(rule.id);
        var id = rule.id || nextId('r');
        Hive.store.stageMutation({ module: 'Firewall' }, function (state) {
          var normalized = Object.assign({}, rule, {
            id: id,
            chain: rule.chain || 'input',
            direction: rule.chain || 'input'
          });
          if (isEdit) {
            var idx = state.firewallRules.findIndex(function (r) { return r.id === id; });
            if (idx !== -1) state.firewallRules[idx] = Object.assign({}, state.firewallRules[idx], normalized);
          } else {
            state.firewallRules.unshift(Object.assign({}, normalized, { hits: 0 }));
          }
        });
        return Promise.resolve({ id: id });
      },

      toggleRule: function (id, enabled) {
        Hive.store.stageMutation(
          { module: 'Firewall' },
          function (state) {
            var r = state.firewallRules.find(function (x) { return x.id === id; });
            if (r) r.enabled = Boolean(enabled);
          },
          { reason: 'inline-toggle' }
        );
        return Promise.resolve({ id: id, enabled: enabled });
      },

      deleteRule: function (id) {
        Hive.store.stageMutation({ module: 'Firewall' }, function (state) {
          state.firewallRules = state.firewallRules.filter(function (x) { return x.id !== id; });
        });
        return Promise.resolve({ id: id });
      },

      reorderRule: function (id, direction, chainFilter) {
        var cur = Hive.store.getState().firewallRules;
        var slots = [];
        for (var k = 0; k < cur.length; k++) {
          if (!chainFilter || chainFilter === 'all' || cur[k].chain === chainFilter) slots.push(k);
        }
        var curPos = slots.findIndex(function (idx) { return cur[idx].id === id; });
        var nextPos = direction === 'up' ? curPos - 1 : curPos + 1;
        if (curPos === -1 || nextPos < 0 || nextPos >= slots.length) {
          return Promise.resolve({ moved: false });
        }
        Hive.store.stageMutation({ module: 'Firewall' }, function (state) {
          var rules = state.firewallRules;
          var a = slots[curPos];
          var b = slots[nextPos];
          var tmp = rules[a];
          rules[a] = rules[b];
          rules[b] = tmp;
        });
        return Promise.resolve({ moved: true, id: id, fromIndex: curPos + 1, toIndex: nextPos + 1 });
      },

      moveRule: function (sourceId, targetId, position, chainFilter) {
        if (!sourceId || !targetId || sourceId === targetId) return Promise.resolve({ moved: false });
        var currentRules = Hive.store.getState().firewallRules;
        var matchingSlots = [];
        for (var i = 0; i < currentRules.length; i++) {
          if (!chainFilter || chainFilter === 'all' || currentRules[i].chain === chainFilter) matchingSlots.push(i);
        }
        var subset = matchingSlots.map(function (idx) { return currentRules[idx]; });
        var fromIdx = subset.findIndex(function (r) { return r.id === sourceId; });
        if (fromIdx === -1) return Promise.resolve({ moved: false });

        var sim = subset.slice();
        var item = sim.splice(fromIdx, 1)[0];
        var adjIdx = sim.findIndex(function (r) { return r.id === targetId; });
        if (adjIdx === -1) return Promise.resolve({ moved: false });
        var insertIdx = position === 'after' ? adjIdx + 1 : adjIdx;
        if (insertIdx === fromIdx) return Promise.resolve({ moved: false });

        Hive.store.stageMutation({ module: 'Firewall' }, function (state) {
          var rules = state.firewallRules;
          var list = matchingSlots.map(function (idx) { return rules[idx]; });
          var mv = list.splice(fromIdx, 1)[0];
          list.splice(insertIdx, 0, mv);
          for (var j = 0; j < matchingSlots.length; j++) {
            rules[matchingSlots[j]] = list[j];
          }
        });
        return Promise.resolve({ moved: true, id: sourceId, fromIndex: fromIdx + 1, toIndex: insertIdx + 1 });
      },

      simulatePacket: function (packet) {
        var st = Hive.store.getState();
        var v = Hive.validators;
        var chain = packet.chain || 'input';
        var proto = String(packet.protocol || 'TCP').toUpperCase();
        var srcMac = String(packet.srcMac || '').trim();
        var src = String(packet.source || '').trim();
        var srcPort = String(packet.srcPort || '').trim();
        var dst = String(packet.destination || '').trim();
        var port = String(packet.port || '').trim();
        var icmpType = String(packet.icmpType || '').trim().toLowerCase();
        var simDay = String(packet.weekday || '').trim();
        var simTime = String(packet.time || '').trim();
        var inIface = String(packet.inIface || '').trim();
        var outIface = String(packet.outIface || '').trim();

        var chainRules = st.firewallRules.filter(function (r) {
          var rc = r.chain || 'input';
          if (rc === chain) return true;
          if (rc === 'outbound' && (chain === 'forward' || chain === 'output')) return true;
          return false;
        });
        for (var i = 0; i < chainRules.length; i++) {
          var r = chainRules[i];
          if (!r.enabled) continue;
          if ((chain === 'input' || chain === 'forward') && r.inIface && inIface && r.inIface !== inIface) continue;
          if ((chain === 'forward' || chain === 'output') && r.outIface && outIface && r.outIface !== outIface) continue;
          var rProto = String(r.protocol || 'ANY').toUpperCase();
          var protoMatch =
            rProto === 'ANY' ||
            rProto === proto ||
            (rProto === 'TCP+UDP' && (proto === 'TCP' || proto === 'UDP'));
          var macMatch = v.macMatchesRuleTarget(srcMac, r.srcMac);
          var srcMatch = v.ipMatchesRuleTarget(src, r.source, st.aliases);
          var dstMatch = v.ipMatchesRuleTarget(dst, r.destination, st.aliases);
          var isIcmp = proto === 'ICMP' || proto === 'ICMPV6';
          var sportMatch = isIcmp || !r.srcPort || r.srcPort === 'any' || (srcPort ? v.portMatchesRuleTarget(srcPort, r.srcPort, st.aliases) : true);
          if (!isIcmp && r.srcPort && r.srcPort !== 'any' && !srcPort) sportMatch = false;
          var portMatch = isIcmp || v.portMatchesRuleTarget(port, r.port, st.aliases);
          var icmpMatch = !isIcmp || !r.icmpType || !icmpType || r.icmpType.toLowerCase() === icmpType;
          if (isIcmp && r.icmpType && !icmpType) icmpMatch = false;
          var schedMatch = v.timeScheduleMatches(simDay, simTime, r.weekdays, r.startTime, r.stopTime);

          if (protoMatch && macMatch && srcMatch && sportMatch && dstMatch && portMatch && icmpMatch && schedMatch) {
            return Promise.resolve({
              matched: true,
              rule: clone(r),
              ruleIndex: i + 1,
              action: r.action,
              setDscp: r.setDscp || ''
            });
          }
        }
        if (chain === 'output') {
          return Promise.resolve({
            matched: false,
            rule: null,
            action: 'pass',
            defaultPolicy: 'allow (router output default)'
          });
        }
        var wgIf = (st.vpn && st.vpn.wireguard && st.vpn.wireguard.iface) || 'wg0';
        if (chain === 'input' && inIface === wgIf) {
          var pNum = Number(port) || 0;
          var wgAllowed =
            (proto === 'ICMP' || proto === 'ICMPV6') ||
            (proto === 'UDP' && (pNum === 53 || pNum === 123)) ||
            (proto === 'TCP' && (pNum === 22 || pNum === 53 || pNum === 80 || pNum === 443));
          return Promise.resolve({
            matched: false,
            rule: null,
            action: wgAllowed ? 'pass' : 'block',
            defaultPolicy: wgAllowed
              ? 'allow (WireGuard input_wg router services)'
              : 'drop (WireGuard input_wg default)'
          });
        }
        var isTrustedIn = inIface === st.lanConfig.interface || (chain === 'forward' && inIface === wgIf);
        return Promise.resolve({
          matched: false,
          rule: null,
          action: isTrustedIn ? 'pass' : 'block',
          defaultPolicy: isTrustedIn ? 'allow (LAN / VPN default)' : 'drop (WAN hardened default)'
        });
      },

      saveAlias: function (payload) {
        var name = String(payload.name || '').trim();
        var orig = payload.originalName ? String(payload.originalName).trim() : null;
        var nextAliases = clone((Hive.store.getState && Hive.store.getState().aliases) || {});
        if (orig && orig !== name && nextAliases[orig]) delete nextAliases[orig];
        nextAliases[name] = {
          type: payload.type,
          description: payload.description || 'Router firewall alias',
          members: (payload.members || []).slice()
        };
        return Hive.api.request('/firewall/aliases', {
          method: 'PUT',
          body: { aliases: nextAliases }
        }).then(function (res) {
          var saved = (res && res.aliases) ? res.aliases : nextAliases;
          Hive.store.updateRuntimeState(function (st) {
            st.aliases = clone(saved);
          }, 'aliases-sync');
          return { ok: true, name: name };
        });
      },

      deleteAlias: function (name) {
        var nextAliases = clone((Hive.store.getState && Hive.store.getState().aliases) || {});
        delete nextAliases[name];
        return Hive.api.request('/firewall/aliases', {
          method: 'PUT',
          body: { aliases: nextAliases }
        }).then(function (res) {
          var saved = (res && res.aliases) ? res.aliases : nextAliases;
          Hive.store.updateRuntimeState(function (st) {
            st.aliases = clone(saved);
          }, 'aliases-sync');
          return { ok: true };
        });
      },

      getRaw: function () {
        return Hive.api.request('/firewall/raw', { method: 'GET' });
      },

      saveRaw: function (content) {
        return Hive.api.request('/firewall/raw', { method: 'PUT', body: { content: content } }).then(function (res) {
          if (res && res.pending_commit && (res.pending_commit.active || res.pending_commit.pending)) {
            window.dispatchEvent(new CustomEvent('hive:pendingcommit', { detail: res.pending_commit }));
          }
          return res;
        });
      },

      getRuleset: function (format) {
        var qs = format === 'text' ? '?format=text' : '';
        return Hive.api.request('/firewall/ruleset' + qs, { method: 'GET' });
      },

      reload: function () {
        return Hive.api.request('/firewall/reload', { method: 'POST' });
      }
    },

    nat: {
      getOverview: function () {
        return ensureDomain('core').then(function (st) {
          return {
            nat: clone(st.nat),
            wanConfig: clone(st.wanConfig),
            interfaces: clone(st.interfaces)
          };
        });
      },

      savePortForward: function (rule) {
        var isEdit = Boolean(rule.id);
        var id = rule.id || nextId('pf');
        Hive.store.stageMutation({ module: 'NAT' }, function (state) {
          var entry = Object.assign({}, rule, { id: id, iface: state.wanConfig.interface || 'eth1' });
          if (isEdit) {
            var idx = state.nat.portForwards.findIndex(function (x) { return x.id === id; });
            if (idx !== -1) state.nat.portForwards[idx] = entry;
          } else {
            state.nat.portForwards.unshift(entry);
          }
        });
        return Promise.resolve({ id: id });
      },

      togglePortForward: function (id, enabled) {
        Hive.store.stageMutation(
          { module: 'NAT' },
          function (state) {
            var r = state.nat.portForwards.find(function (x) { return x.id === id; });
            if (r) r.enabled = Boolean(enabled);
          },
          { reason: 'inline-toggle' }
        );
        return Promise.resolve({ id: id });
      },

      deletePortForward: function (id) {
        Hive.store.stageMutation({ module: 'NAT' }, function (state) {
          state.nat.portForwards = state.nat.portForwards.filter(function (x) { return x.id !== id; });
        });
        return Promise.resolve({ id: id });
      }
    },

    vpn: {
      getClient: function () {
        return Hive.api.request('/vpn/wireguard-client', { method: 'GET' });
      },

      getClients: function () {
        return Hive.api.request('/vpn/wireguard-clients', { method: 'GET' });
      },

      createClient: function (cfg) {
        return Hive.api.request('/vpn/wireguard-clients', { method: 'POST', body: cfg }).then(function (res) {
          if (res && res.pending_commit && (res.pending_commit.active || res.pending_commit.pending)) {
            window.dispatchEvent(new CustomEvent('hive:pendingcommit', { detail: res.pending_commit }));
          }
          return res;
        });
      },

      updateClient: function (iface, cfg) {
        return Hive.api.request('/vpn/wireguard-clients/' + encodeURIComponent(iface), { method: 'PUT', body: cfg }).then(function (res) {
          if (res && res.pending_commit && (res.pending_commit.active || res.pending_commit.pending)) {
            window.dispatchEvent(new CustomEvent('hive:pendingcommit', { detail: res.pending_commit }));
          }
          return res;
        });
      },

      deleteClient: function (iface) {
        return Hive.api.request('/vpn/wireguard-clients/' + encodeURIComponent(iface), { method: 'DELETE' });
      },

      saveClient: function (cfg) {
        return Hive.api.request('/vpn/wireguard-client', { method: 'PUT', body: cfg }).then(function (res) {
          if (res && res.pending_commit && (res.pending_commit.active || res.pending_commit.pending)) {
            window.dispatchEvent(new CustomEvent('hive:pendingcommit', { detail: res.pending_commit }));
          }
          return res;
        });
      },

      importClientConf: function (configText) {
        return Hive.api.request('/vpn/wireguard-client/import', {
          method: 'POST',
          body: { config_text: String(configText || '') }
        });
      },

      getOverview: function () {
        var alreadyHydrated = Boolean(domainHydrated.vpn);
        return ensureDomain('vpn').then(function () {
          if (!alreadyHydrated) {
            var stInit = Hive.store.getState();
            return {
              wireguard: clone(stInit.vpn.wireguard),
              firewallConfig: clone(stInit.firewallConfig)
            };
          }
          return safeGet('/vpn/wireguard').then(function (wgRes) {
            if (wgRes && wgRes.config) {
              Hive.store.updateRuntimeState(function (st) {
                var wgCfg = wgRes.config;
                var livePeers = wgRes.live_peers || {};
                st.vpn.wireguard.active = Boolean(wgRes.active);
                st.vpn.wireguard.publicKey = wgCfg.public_key || st.vpn.wireguard.publicKey;
                (st.vpn.wireguard.peers || []).forEach(function (p) {
                  var lp = livePeers[p.publicKey];
                  if (lp) {
                    var hs = Number(lp.latest_handshake || 0);
                    var nowSec = Math.floor(Date.now() / 1000);
                    if (hs > 0) {
                      var ago = Math.max(0, nowSec - hs);
                      p.lastHandshake = ago < 60 ? (ago + 's ago') : ago < 3600 ? (Math.floor(ago / 60) + 'm ago') : (Math.floor(ago / 3600) + 'h ago');
                      p.status = !p.enabled ? 'disabled' : ago < 180 ? 'connected' : 'idle';
                    }
                    p.rxGb = Number(((Number(lp.rx_bytes) || 0) / 1073741824).toFixed(3));
                    p.txGb = Number(((Number(lp.tx_bytes) || 0) / 1073741824).toFixed(3));
                    if (lp.endpoint && lp.endpoint !== '(none)') p.endpoint = lp.endpoint;
                  }
                });
              }, 'vpn-refresh');
            }
            var st = Hive.store.getState();
            return {
              wireguard: clone(st.vpn.wireguard),
              firewallConfig: clone(st.firewallConfig)
            };
          });
        });
      },

      stageServer: function (patch) {
        Hive.store.stageMutation({ module: 'VPN' }, function (st) {
          st.vpn.wireguard.enabled = Boolean(patch.enabled);
          st.vpn.wireguard.tunnelSubnet = patch.tunnelSubnet || '10.66.66.1/24';
          st.vpn.wireguard.listenPort = Number(patch.listenPort || 51820);
          st.vpn.wireguard.endpointHost = patch.endpointHost || '';
          st.vpn.wireguard.dns = patch.dns || st.lanConfig.ip;
          if (patch.exposeWireguard !== undefined) {
            st.firewallConfig.exposeWireguard = Boolean(patch.exposeWireguard);
            st.firewallConfig.wireguardPort = st.vpn.wireguard.listenPort;
          }
        });
        return Promise.resolve(true);
      },

      createPeerLive: function (payload) {
        var baseWg = Hive.store.getCommittedState().vpn.wireguard;
        var nextWg = Hive.store.getState().vpn.wireguard;
        var baseFw = Hive.store.getCommittedState().firewallConfig;
        var nextFw = Hive.store.getState().firewallConfig;
        var wgDirty =
          baseWg.enabled !== nextWg.enabled ||
          baseWg.tunnelSubnet !== nextWg.tunnelSubnet ||
          baseWg.listenPort !== nextWg.listenPort ||
          baseWg.endpointHost !== nextWg.endpointHost ||
          baseWg.dns !== nextWg.dns;
        var fwWgDirty =
          baseFw.exposeWireguard !== nextFw.exposeWireguard ||
          Number(baseFw.wireguardPort || 51820) !== Number(nextFw.wireguardPort || nextWg.listenPort || 51820);
        var syncSrv = Promise.resolve();
        if (wgDirty) {
          syncSrv = Hive.api.request('/vpn/wireguard', {
            method: 'PUT',
            body: {
              enabled: Boolean(nextWg.enabled),
              address: nextWg.tunnelSubnet,
              listen_port: Number(nextWg.listenPort || 51820),
              endpoint: nextWg.endpointHost || '',
              dns: nextWg.dns || Hive.store.getState().lanConfig.ip
            }
          });
        }
        if (fwWgDirty) {
          syncSrv = syncSrv.then(function () {
            return Hive.api.request('/firewall/toggles', {
              method: 'PATCH',
              body: {
                expose_wireguard: Boolean(nextFw.exposeWireguard),
                wireguard_port: Number(nextWg.listenPort || nextFw.wireguardPort || 51820)
              }
            }).then(function (fwResp) {
              if (fwResp && fwResp.pending_commit && (fwResp.pending_commit.active || fwResp.pending_commit.pending)) {
                window.dispatchEvent(new CustomEvent('hive:pendingcommit', { detail: fwResp.pending_commit }));
              }
              return fwResp;
            });
          });
        }
        return syncSrv
          .then(function () {
            return Hive.api.request('/vpn/wireguard/peers', {
              method: 'POST',
              body: {
                name: payload.name,
                allowed_ips: payload.allowedIps,
                public_key: payload.publicKey || '',
                use_psk: Boolean(payload.usePsk)
              }
            });
          })
          .then(function (res) {
            return Promise.all([refreshDomain('vpn'), refreshDomain('firewall')]).then(function () {
              return {
                peer: res.peer,
                clientConfig: res.client_config || ''
              };
            });
          });
      },

      saveWgPeer: function (peer) {
        Hive.store.stageMutation({ module: 'VPN' }, function (st) {
          var idx = st.vpn.wireguard.peers.findIndex(function (p) { return p.id === peer.id; });
          if (idx !== -1) {
            st.vpn.wireguard.peers[idx] = Object.assign({}, st.vpn.wireguard.peers[idx], {
              name: peer.name,
              allowedIps: peer.allowedIps,
              enabled: Boolean(peer.enabled),
              status: peer.enabled ? 'idle' : 'disabled'
            });
          }
        });
        return Promise.resolve({ id: peer.id });
      },

      toggleWgPeer: function (id, enabled) {
        Hive.store.stageMutation(
          { module: 'VPN' },
          function (st) {
            var p = st.vpn.wireguard.peers.find(function (x) { return x.id === id; });
            if (p) {
              p.enabled = Boolean(enabled);
              p.status = enabled ? 'idle' : 'disabled';
            }
          },
          { reason: 'inline-toggle' }
        );
        return Promise.resolve({ id: id });
      },

      deleteWgPeer: function (id) {
        Hive.store.stageMutation({ module: 'VPN' }, function (st) {
          st.vpn.wireguard.peers = st.vpn.wireguard.peers.filter(function (p) { return p.id !== id; });
        });
        return Promise.resolve({ id: id });
      },

      buildWgClientConfig: function (peerId) {
        var wg = Hive.store.getState().vpn.wireguard;
        var peer = wg.peers.find(function (p) { return p.id === peerId; });
        if (!peer) return '';
        var rawEp = String(wg.endpointHost || '').trim();
        var epHost = rawEp
          ? (rawEp.indexOf(':') !== -1 && rawEp.charAt(0) !== '[' ? ('[' + rawEp + ']') : rawEp)
          : '<YOUR_PUBLIC_IP_OR_DDNS>';
        var ep = epHost + ':' + wg.listenPort;
        return [
          '# NetBeeRF WireGuard Client Profile — ' + peer.name,
          '[Interface]',
          'PrivateKey = <CLIENT_PRIVATE_KEY>',
          'Address = ' + peer.allowedIps,
          'DNS = ' + wg.dns,
          '',
          '[Peer]',
          'PublicKey = ' + (wg.publicKey || '<ENABLE_SERVER_FIRST>'),
          peer.hasPsk ? 'PresharedKey = <CONFIGURED_AT_CREATION>' : '# No PresharedKey',
          'Endpoint = ' + ep,
          'AllowedIPs = 0.0.0.0/0, ::/0',
          'PersistentKeepalive = 25'
        ].join('\n');
      }
    },

    flows: {
      list: function () {
        return ensureDomain('core').then(function () {
          return safeGet('/firewall/conntrack');
        }).then(function (res) {
          if (res && Array.isArray(res.flows)) {
            var stRef = Hive.store.getState();
            var v = Hive.validators;
            var lanIp = (stRef.lanConfig && stRef.lanConfig.ip) || '192.168.10.1';
            var lanMask = (stRef.lanConfig && stRef.lanConfig.netmask) || '255.255.255.0';
            var lanCidr = lanIp + '/' + netmaskToPrefix(lanMask);
            var wgCidr = (stRef.vpn && stRef.vpn.wireguard && stRef.vpn.wireguard.tunnelSubnet) || '10.66.66.1/24';
            var lanIfaceEntry = (stRef.interfaces || []).find(function (i) { return i.device === stRef.lanConfig.interface; });
            var lanV6Cidr = lanIfaceEntry && lanIfaceEntry.ipv6 && lanIfaceEntry.ipv6 !== '—' ? lanIfaceEntry.ipv6 : '';
            var idCounts = {};
            var mapped = res.flows.map(function (f) {
              var proto = String(f.proto || 'tcp').toUpperCase();
              var src = f.src || '0.0.0.0';
              var dst = f.dst || '0.0.0.0';
              var sport = f.sport || '—';
              var dport = f.dport || '—';
              var baseKey = proto + '|' + src + ':' + sport + '>' + dst + ':' + dport;
              idCounts[baseKey] = (idCounts[baseKey] || 0) + 1;
              var stableId = idCounts[baseKey] > 1 ? (baseKey + '#' + idCounts[baseKey]) : baseKey;
              var bytesTotal = (Number(f.bytes) || 0) + (Number(f.reply_bytes) || 0);
              var pktsTotal = (Number(f.packets) || 0) + (Number(f.reply_packets) || 0);
              var zone = 'wan';
              if (v && v.ipMatchesCidr(src, wgCidr)) zone = 'vpn';
              else if (v && (v.ipMatchesCidr(src, lanCidr) || (lanV6Cidr && v.ipMatchesCidr(src, lanV6Cidr)))) zone = 'lan';
              return {
                id: stableId,
                protocol: proto,
                rawProto: String(f.proto || 'tcp').toLowerCase(),
                family: f.family || ((String(f.src || '').indexOf(':') !== -1 || String(f.dst || '').indexOf(':') !== -1) ? 'ipv6' : 'ipv4'),
                zone: zone,
                srcIp: src,
                srcPort: sport,
                dstIp: dst,
                dstPort: dport,
                state: f.state || (f.flags || 'ACTIVE').replace(/[\[\]]/g, ''),
                bytesMb: Number((bytesTotal / 1048576).toFixed(2)),
                packets: pktsTotal,
                timeoutSec: Number(f.timeout || 0),
                raw: f.raw || ''
              };
            });
            Hive.store.updateRuntimeState(function (st) {
              st.flows = mapped;
              if (res.kernel_count !== undefined) st.system.statesActive = Number(res.kernel_count);
              if (res.conntrack_max !== undefined) st.system.statesMax = Number(res.conntrack_max);
            }, 'flows-refresh');
          }
          return clone(Hive.store.getState().flows || []);
        });
      },

      terminate: function (flow) {
        if (!flow) return Promise.resolve(null);
        var q =
          '?proto=' + encodeURIComponent(flow.rawProto || flow.protocol.toLowerCase()) +
          '&src=' + encodeURIComponent(flow.srcIp) +
          '&dst=' + encodeURIComponent(flow.dstIp);
        if (flow.srcPort && flow.srcPort !== '—' && flow.dstPort && flow.dstPort !== '—') {
          q += '&sport=' + encodeURIComponent(flow.srcPort) + '&dport=' + encodeURIComponent(flow.dstPort);
        }
        return Hive.api.request('/firewall/conntrack' + q, { method: 'DELETE' }).then(function (res) {
          return Hive.services.flows.list().then(function () {
            return Object.assign({ flow: flow }, res || {});
          });
        });
      },

      flushAll: function () {
        return Hive.api.request('/firewall/conntrack', { method: 'DELETE' }).then(function (res) {
          return new Promise(function (resolve) { window.setTimeout(resolve, 350); }).then(function () {
            return Hive.services.flows.list().then(function (list) {
              return { flows: list, meta: res || {} };
            });
          });
        });
      }
    },

    adblock: {
      syncMetrics: function (dnsMetrics, dnsStatRes, opts) {
        if (!dnsMetrics && !dnsStatRes) return;
        var customWindow = Boolean(opts && opts.customWindow);
        updateRuntime(function (st) {
          if (dnsMetrics) {
            st.adblock.statistics = clone(dnsMetrics);
            if (!customWindow) {
              var totalQ = Number(dnsMetrics.num_dns_queries || 0);
              var blkQ = Number(dnsMetrics.num_blocked_filtering || 0);
              var avgRaw = Number(dnsMetrics.avg_processing_time || 0);
              st.adblock.queriesToday = totalQ;
              st.adblock.blockedToday = blkQ;
              st.adblock.blockedPercent = totalQ > 0 ? Number(((blkQ / totalQ) * 100).toFixed(1)) : 0;
              st.adblock.avgLatencyMs = Number((avgRaw * 1000).toFixed(1));
            }
          }
          if (dnsStatRes) {
            st.adblock.running = Boolean(dnsStatRes.running);
            var abCommitted = Hive.store.getCommittedState().adblock;
            var abWorking = Hive.store.getState().adblock;
            if (abCommitted && abWorking && abCommitted.enabled === abWorking.enabled) {
              st.adblock.enabled = dnsStatRes.protection_enabled !== false;
              st.adblock.protectionPauseDuration = Number(dnsStatRes.protection_disabled_duration || 0);
            }
          }
        }, 'stats-refresh');
      },

      getOverview: function () {
        var alreadyHydrated = Boolean(domainHydrated.adblock);
        return ensureDomain('adblock').then(function () {
          return Promise.all([
            safeGet('/dns/querylog?limit=20'),
            alreadyHydrated ? safeGet('/dns/stats') : Promise.resolve(null),
            alreadyHydrated ? safeGet('/dns/status') : Promise.resolve(null)
          ]);
        }).then(function (arr) {
          var qlRes = arr[0];
          var dnsMetrics = arr[1];
          var dnsStatRes = arr[2];
          if (qlRes || dnsMetrics || dnsStatRes) {
            updateRuntime(function (st) {
              if (qlRes) {
                var rows = mapQueryLogRows(qlRes);
                st.adblock.queryLog = rows;
                st.adblock.queryLogOldest = (qlRes && qlRes.oldest) ? String(qlRes.oldest) : (rows.length ? rows[rows.length - 1].timeRaw : '');
                st.adblock.queryLogHasMore = rows.length >= 20 && Boolean(st.adblock.queryLogOldest);
              }
              if (dnsMetrics) {
                applyDNSSummaryMetrics(st, dnsMetrics);
              }
              if (dnsStatRes) {
                st.adblock.running = Boolean(dnsStatRes.running);
                var abCommitted = Hive.store.getCommittedState().adblock;
                var abWorking = Hive.store.getState().adblock;
                if (abCommitted && abWorking && abCommitted.enabled === abWorking.enabled) {
                  st.adblock.enabled = dnsStatRes.protection_enabled !== false;
                  st.adblock.protectionPauseDuration = Number(dnsStatRes.protection_disabled_duration || 0);
                }
              }
            }, 'querylog-refresh');
          }
          return clone(Hive.store.getState().adblock);
        });
      },

      refreshQueryLog: function (filters) {
        var opts = Object.assign({ limit: 20 }, filters || {});
        var appendMode = Boolean(opts.append);
        delete opts.append;
        var reqLimit = Number(opts.limit || 20);
        var statsRecent = Number(opts.recent || 0);
        delete opts.recent;
        var queryParts = [];
        Object.keys(opts).forEach(function (key) {
          var value = opts[key];
          if (value === undefined || value === null || value === '') return;
          (Array.isArray(value) ? value : [value]).forEach(function (item) {
            if (item === undefined || item === null || item === '') return;
            queryParts.push(encodeURIComponent(key) + '=' + encodeURIComponent(item));
          });
        });
        var queryString = queryParts.join('&');
        var curStatsInterval = Number((Hive.store.getState().adblock.statsConfig && Hive.store.getState().adblock.statsConfig.interval) || 86400000);
        var safeRecent = statsRecent > 0 && statsRecent <= curStatsInterval ? statsRecent : 0;
        var statsUrl = '/dns/stats' + (safeRecent > 0 ? '?recent=' + encodeURIComponent(safeRecent) : '');
        return Promise.all([
          Hive.api.request('/dns/querylog' + (queryString ? '?' + queryString : ''), { method: 'GET' }),
          appendMode ? Promise.resolve(null) : safeGet(statsUrl),
          appendMode ? Promise.resolve(null) : safeGet('/dns/status')
        ]).then(function (arr) {
          var qlRes = arr[0];
          var dnsMetrics = arr[1];
          var dnsStatRes = arr[2];
          Hive.store.updateRuntimeState(function (st) {
            var incoming = mapQueryLogRows(qlRes);
            if (appendMode && Array.isArray(st.adblock.queryLog) && st.adblock.queryLog.length) {
              var seen = {};
              st.adblock.queryLog.forEach(function (r) {
                seen[(r.timeRaw || r.time) + '|' + r.clientIp + '|' + r.domain + '|' + r.type] = true;
              });
              var merged = st.adblock.queryLog.slice();
              var added = 0;
              incoming.forEach(function (r) {
                var k = (r.timeRaw || r.time) + '|' + r.clientIp + '|' + r.domain + '|' + r.type;
                if (!seen[k]) {
                  seen[k] = true;
                  merged.push(r);
                  added += 1;
                }
              });
              st.adblock.queryLog = merged;
              st.adblock.queryLogOldest = (qlRes && qlRes.oldest) ? String(qlRes.oldest) : (incoming.length ? incoming[incoming.length - 1].timeRaw : '');
              st.adblock.queryLogHasMore = added > 0 && incoming.length >= reqLimit && Boolean(st.adblock.queryLogOldest);
            } else {
              st.adblock.queryLog = incoming;
              st.adblock.queryLogOldest = (qlRes && qlRes.oldest) ? String(qlRes.oldest) : (incoming.length ? incoming[incoming.length - 1].timeRaw : '');
              st.adblock.queryLogHasMore = incoming.length >= reqLimit && Boolean(st.adblock.queryLogOldest);
            }
            if (dnsMetrics) {
              if (safeRecent === 0) applyDNSSummaryMetrics(st, dnsMetrics);
              else st.adblock.statistics = clone(dnsMetrics);
            }
            if (dnsStatRes) {
              st.adblock.running = Boolean(dnsStatRes.running);
              var abCommitted = Hive.store.getCommittedState().adblock;
              var abWorking = Hive.store.getState().adblock;
              if (abCommitted && abWorking && abCommitted.enabled === abWorking.enabled) {
                st.adblock.enabled = dnsStatRes.protection_enabled !== false;
                st.adblock.protectionPauseDuration = Number(dnsStatRes.protection_disabled_duration || 0);
              }
            }
          }, 'querylog-refresh');
          return clone(Hive.store.getState().adblock);
        });
      },

      refreshStats: function (recent) {
        var reqRecent = Number(recent) || 0;
        var curStatsInterval = Number((Hive.store.getState().adblock.statsConfig && Hive.store.getState().adblock.statsConfig.interval) || 86400000);
        if (reqRecent > curStatsInterval) reqRecent = 0;
        var url = '/dns/stats' + (reqRecent > 0 ? '?recent=' + encodeURIComponent(reqRecent) : '');
        return Hive.api.request(url, { method: 'GET' }).then(function (metrics) {
          updateRuntime(function (st) {
            if (!metrics || reqRecent > 0) {
              st.adblock.statistics = clone(metrics || {});
              return;
            }
            applyDNSSummaryMetrics(st, metrics);
          }, 'stats-refresh');
          return clone(metrics || {});
        });
      },

      toggleForceDns: function (enabled) {
        Hive.store.stageMutation(
          { module: 'AdBlock' },
          function (state) {
            state.adblock.forceDns = Boolean(enabled);
            state.firewallConfig.transparentDns = Boolean(enabled);
          },
          { reason: 'inline-toggle' }
        );
        return Promise.resolve({ forceDns: Boolean(enabled) });
      },

      toggleFeed: function (id, enabled) {
        Hive.store.stageMutation(
          { module: 'AdBlock' },
          function (state) {
            var f = state.adblock.feeds.find(function (x) { return x.id === id; });
            if (f) f.enabled = Boolean(enabled);
          },
          { reason: 'inline-toggle' }
        );
        return Promise.resolve({ id: id, enabled: Boolean(enabled) });
      },

      saveFeed: function (payload) {
        var isEdit = Boolean(payload.id);
        var id = payload.id || nextId('feed');
        var cleanName = String(payload.name || '').trim();
        var cleanUrl = String(payload.url || '').trim();
        var curFeeds = Hive.store.getState().adblock.feeds || [];
        var dup = curFeeds.some(function (f) {
          return f.id !== id && f.url.toLowerCase() === cleanUrl.toLowerCase();
        });
        if (dup) {
          return Promise.resolve({ ok: false, reason: 'A filter list with this URL is already configured.' });
        }
        Hive.store.stageMutation({ module: 'AdBlock' }, function (state) {
          if (isEdit) {
            var idx = state.adblock.feeds.findIndex(function (x) { return x.id === id; });
            if (idx !== -1) {
              state.adblock.feeds[idx] = Object.assign({}, state.adblock.feeds[idx], {
                name: cleanName,
                url: cleanUrl,
                whitelist: Boolean(payload.whitelist)
              });
            }
          } else {
            state.adblock.feeds.push({
              id: id,
              name: cleanName,
              category: payload.whitelist ? 'Whitelist' : 'Custom',
              url: cleanUrl,
              domains: 0,
              lastUpdated: 'Pending Apply',
              builtin: false,
              whitelist: Boolean(payload.whitelist),
              enabled: true
            });
          }
        });
        return Promise.resolve({ ok: true, id: id });
      },

      deleteFeed: function (id) {
        Hive.store.stageMutation({ module: 'AdBlock' }, function (state) {
          state.adblock.feeds = state.adblock.feeds.filter(function (f) { return f.id !== id; });
        });
        return Promise.resolve({ ok: true, id: id });
      },

      refreshFeeds: function (whitelist) {
        var refreshTypes = whitelist === undefined ? [false, true] : [Boolean(whitelist)];
        var results = [];
        var chain = Promise.resolve();
        refreshTypes.forEach(function (isWhitelist) {
          chain = chain.then(function () {
            return Hive.api.request('/dns/filters/refresh', { method: 'POST', body: { whitelist: isWhitelist } }).then(function (r) {
              results.push(r);
            });
          });
        });
        return chain.then(function () {
          return refreshDomain('adblock').then(function () { return results; });
        });
      },

      addRule: function (listType, payload) {
        var domain = String(payload.domain || '').trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
        if (!domain || domain === '—') {
          return Promise.resolve({ ok: false, reason: 'Enter a valid domain name.' });
        }
        var isAllow = listType === 'allow';
        var st = Hive.store.getState().adblock;
        var arr = isAllow ? st.allowlist : st.customBlocked;
        if (arr.some(function (r) { return r.domain.toLowerCase().replace(/^\*\./, '') === domain; })) {
          return Promise.resolve({ ok: false, reason: '"' + domain + '" already exists in this list.' });
        }
        var id = (isAllow ? 'alw-' : 'blk-') + domain.replace(/[^a-zA-Z0-9.-]/g, '_');
        Hive.store.stageMutation({ module: 'AdBlock' }, function (state) {
          // Enforce mutual exclusion: remove conflicting entry from the opposite list so the new rule always takes effect
          if (isAllow) {
            state.adblock.customBlocked = (state.adblock.customBlocked || []).filter(function (x) {
              return x.domain.toLowerCase().replace(/^\*\./, '') !== domain;
            });
          } else {
            state.adblock.allowlist = (state.adblock.allowlist || []).filter(function (x) {
              return x.domain.toLowerCase().replace(/^\*\./, '') !== domain;
            });
          }
          var target = isAllow ? state.adblock.allowlist : state.adblock.customBlocked;
          target.unshift({
            id: id,
            domain: domain,
            rawRule: isAllow ? ('@@||' + domain + '^') : ('||' + domain + '^'),
            reason: payload.reason || (isAllow ? 'Exception rule' : 'Custom block'),
            addedAt: 'Staged'
          });
        });
        return Promise.resolve({ ok: true, id: id, domain: domain });
      },

      deleteRule: function (listType, id) {
        var isAllow = listType === 'allow';
        Hive.store.stageMutation({ module: 'AdBlock' }, function (state) {
          if (isAllow) {
            state.adblock.allowlist = state.adblock.allowlist.filter(function (x) { return x.id !== id; });
          } else {
            state.adblock.customBlocked = state.adblock.customBlocked.filter(function (x) { return x.id !== id; });
          }
        });
        return Promise.resolve({ ok: true, id: id });
      },

      getCombinedUserRules: function (adblockState) {
        var ab = adblockState || (Hive.store && Hive.store.getState().adblock) || {};
        return buildDNSUserRules(ab.customBlocked || [], ab.allowlist || [], ab.passthroughRules || []);
      },

      saveCombinedUserRules: function (rules) {
        var lines = Array.isArray(rules) ? rules.map(function (rule) { return String(rule).trim(); }).filter(Boolean) : [];
        var parsed = parseDNSUserRules(lines);
        Hive.store.stageMutation({ module: 'AdBlock' }, function (state) {
          state.adblock.customBlocked = parsed.blocked;
          state.adblock.allowlist = parsed.allowlist;
          state.adblock.passthroughRules = parsed.passthrough;
        });
        return Promise.resolve({ ok: true, count: lines.length });
      },

      toggleBlockedService: function (serviceId, blocked) {
        Hive.store.stageMutation(
          { module: 'AdBlock' },
          function (state) {
            var cur = (state.adblock.blockedServices || []).slice();
            var idx = cur.indexOf(serviceId);
            if (blocked && idx === -1) cur.push(serviceId);
            if (!blocked && idx !== -1) cur.splice(idx, 1);
            cur.sort();
            state.adblock.blockedServices = cur;
          },
          { reason: 'inline-toggle' }
        );
        return Promise.resolve(true);
      },

      toggleSafeBrowsing: function (enabled) {
        Hive.store.stageMutation(
          { module: 'AdBlock' },
          function (state) {
            state.adblock.safeBrowsing = Boolean(enabled);
          },
          { reason: 'inline-toggle' }
        );
        return Promise.resolve({ enabled: Boolean(enabled) });
      },

      toggleParental: function (enabled) {
        Hive.store.stageMutation(
          { module: 'AdBlock' },
          function (state) {
            state.adblock.parental = Boolean(enabled);
          },
          { reason: 'inline-toggle' }
        );
        return Promise.resolve({ enabled: Boolean(enabled) });
      },

      updateSafeSearch: function (patch) {
        Hive.store.stageMutation(
          { module: 'AdBlock' },
          function (state) {
            state.adblock.safeSearch = Object.assign({}, state.adblock.safeSearch || {}, patch);
          },
          { reason: 'inline-toggle' }
        );
        return Promise.resolve(true);
      },

      saveClient: function (payload) {
        var isEdit = Boolean(payload.id);
        var cleanName = String(payload.name || '').trim();
        var id = payload.id || ('cli-' + Date.now() + '-' + cleanName.replace(/[^a-zA-Z0-9_-]/g, '_'));
        var curClients = Hive.store.getState().adblock.clients || [];
        var dup = curClients.some(function (c) {
          return c.id !== id && c.name.toLowerCase() === cleanName.toLowerCase();
        });
        if (dup) {
          return Promise.resolve({ ok: false, reason: 'A client policy named "' + cleanName + '" already exists.' });
        }
        Hive.store.stageMutation({ module: 'AdBlock' }, function (state) {
          if (!Array.isArray(state.adblock.clients)) state.adblock.clients = [];
          var entry = {
            id: id,
            name: cleanName,
            ids: (payload.ids || []).slice(),
            useGlobalSettings: Boolean(payload.useGlobalSettings),
            filteringEnabled: Boolean(payload.filteringEnabled),
            safebrowsingEnabled: Boolean(payload.safebrowsingEnabled),
            parentalEnabled: Boolean(payload.parentalEnabled),
            safesearchEnabled: Boolean(payload.safesearchEnabled),
            useGlobalBlockedServices: Boolean(payload.useGlobalBlockedServices),
            blockedServices: (payload.blockedServices || []).slice(),
            blockedServicesSchedule: payload.blockedServicesSchedule && typeof payload.blockedServicesSchedule === 'object' ? clone(payload.blockedServicesSchedule) : { time_zone: 'Local' },
            upstreams: (payload.upstreams || []).slice(),
            safeSearch: payload.safeSearch && typeof payload.safeSearch === 'object' ? clone(payload.safeSearch) : null,
            tags: (payload.tags || []).slice(),
            ignoreQueryLog: Boolean(payload.ignoreQueryLog),
            ignoreStatistics: Boolean(payload.ignoreStatistics),
            upstreamsCacheEnabled: Boolean(payload.upstreamsCacheEnabled),
            upstreamsCacheSize: Math.max(0, Number(payload.upstreamsCacheSize || 0))
          };
          if (isEdit) {
            var idx = state.adblock.clients.findIndex(function (x) { return x.id === id; });
            if (idx !== -1) state.adblock.clients[idx] = entry;
          } else {
            state.adblock.clients.push(entry);
          }
        });
        return Promise.resolve({ ok: true, id: id });
      },

      deleteClient: function (id) {
        Hive.store.stageMutation({ module: 'AdBlock' }, function (state) {
          state.adblock.clients = (state.adblock.clients || []).filter(function (c) { return c.id !== id; });
        });
        return Promise.resolve({ ok: true, id: id });
      },

      clearQueryLog: function (filters) {
        return Hive.api.request('/dns/querylog/clear', { method: 'POST' }).then(function () {
          return Hive.services.adblock.refreshQueryLog(filters);
        });
      },

      resetStats: function (filters) {
        return Hive.api.request('/dns/stats/reset', { method: 'POST' }).then(function () {
          return Hive.services.adblock.refreshQueryLog(filters);
        });
      },

      checkHost: function (name, client, qtype) {
        var params = ['name=' + encodeURIComponent(name || '')];
        if (client) params.push('client=' + encodeURIComponent(client));
        if (qtype) params.push('qtype=' + encodeURIComponent(qtype));
        return Hive.api.request('/dns/filtering/check-host?' + params.join('&'), { method: 'GET' });
      },

      searchClients: function (query) {
        var payload = typeof query === 'string'
          ? { clients: [{ id: query }] }
          : (query || {});
        return Hive.api.request('/dns/clients/search', { method: 'POST', body: payload });
      },

      saveQueryLogConfig: function (config) {
        var payload = clone(config || {});
        if (payload.intervalDays !== undefined) {
          payload.interval = intervalDaysToMs(payload.intervalDays, 90);
          delete payload.intervalDays;
        }
        return Hive.api.request('/dns/querylog/config', { method: 'PUT', body: payload }).then(function (response) {
          var current = response && response.config;
          if (!current && response && typeof response.enabled === 'boolean') current = response;
          updateRuntime(function (st) { st.adblock.queryLogConfig = clone(current || payload); }, 'querylog-config');
          return response;
        });
      },

      saveStatsConfig: function (config) {
        var payload = clone(config || {});
        if (payload.intervalDays !== undefined) {
          payload.interval = intervalDaysToMs(payload.intervalDays, 1);
          delete payload.intervalDays;
        }
        return Hive.api.request('/dns/stats/config', { method: 'PUT', body: payload }).then(function (response) {
          var current = response && response.config;
          if (!current && response && typeof response.enabled === 'boolean') current = response;
          updateRuntime(function (st) { st.adblock.statsConfig = clone(current || payload); }, 'stats-config');
          return response;
        });
      },

      saveBlockedServicesSchedule: function (schedule) {
        Hive.store.stageMutation({ module: 'AdBlock' }, function (st) {
          st.adblock.blockedServicesSchedule = clone(schedule || { time_zone: 'Local' });
        });
        return Promise.resolve(true);
      },

      setFilteringConfig: function (enabled, interval) {
        Hive.store.stageMutation({ module: 'AdBlock' }, function (st) {
          st.adblock.filteringEnabled = Boolean(enabled);
          st.adblock.filteringInterval = Number(interval || 24);
        });
        return Promise.resolve(true);
      }
    },

    settings: {
      getOverview: function () {
        return ensureDomain('settings').then(function (st) {
          return {
            hostname: st.system.hostname,
            fqdn: st.system.fqdn,
            general: clone(st.general),
            daemons: clone(st.daemons),
            rcLocal: st.rcLocal || '',
            watchdog: clone(st.watchdog || {}),
            sysctl: clone(st.sysctl)
          };
        });
      },

      updateGeneral: function (patch) {
        var host = String(patch.hostname || 'netbee').trim();
        Hive.store.stageMutation({ module: 'Settings' }, function (state) {
          state.system.hostname = host;
          state.system.fqdn = host + '.lan';
          state.general.timezone = patch.timezone || 'UTC';
          state.general.ntpServers = Array.isArray(patch.ntpServers) ? patch.ntpServers.slice() : ['0.pool.ntp.org'];
          state.general.ntpServeLan = Boolean(patch.ntpServeLan);
        });
        return Promise.resolve({ hostname: host });
      },

      serviceAction: function (name, action) {
        return Hive.api
          .request('/system/services/' + encodeURIComponent(name) + '/' + encodeURIComponent(action), { method: 'POST' })
          .then(function (res) {
            var svc = String(name || '').toLowerCase();
            var followups = [Hive.services.system.getSnapshot()];
            if (svc.indexOf('nft') !== -1) {
              followups.push(safeGet('/firewall/config').then(function (fwRes) {
                if (fwRes) {
                  Hive.store.updateRuntimeState(function (st) {
                    st.firewallConfig.offloadActive = Boolean(fwRes.offload_active);
                  }, 'service-refresh');
                }
              }));
            } else if (svc.indexOf('dnsd') !== -1) {
              followups.push(safeGet('/dns/status').then(function (dnsRes) {
                if (dnsRes) {
                  Hive.store.updateRuntimeState(function (st) {
                    st.adblock.running = Boolean(dnsRes.running);
                    st.adblock.enabled = dnsRes.protection_enabled !== false;
                  }, 'service-refresh');
                }
              }));
            } else if (svc.indexOf('sqm') !== -1) {
              followups.push(safeGet('/qos/sqm').then(function (sqmRes) {
                if (sqmRes) {
                  Hive.store.updateRuntimeState(function (st) {
                    st.sqm.statusOutput = sqmRes.status || '';
                  }, 'service-refresh');
                }
              }));
            } else if (svc.indexOf('radvd') !== -1) {
              followups.push(safeGet('/services/ipv6').then(function (v6Res) {
                if (v6Res) {
                  Hive.store.updateRuntimeState(function (st) {
                    st.ipv6Config.radvdRunning = Boolean(v6Res.radvd_running);
                  }, 'service-refresh');
                }
              }));
            } else if (svc.indexOf('wireguard') !== -1) {
              followups.push(safeGet('/vpn/wireguard').then(function (wgRes) {
                if (wgRes) {
                  Hive.store.updateRuntimeState(function (st) {
                    st.vpn.wireguard.active = Boolean(wgRes.active);
                  }, 'service-refresh');
                }
              }));
            }
            return Promise.all(followups).catch(function () { }).then(function () { return res; });
          });
      },

      toggleServiceAutostart: function (name, enable) {
        var act = enable ? 'enable' : 'disable';
        return Hive.api
          .request('/system/services/' + encodeURIComponent(name) + '/' + act, { method: 'POST' })
          .then(function (res) {
            return Hive.services.system.getSnapshot().then(function () { return res; });
          });
      },

      saveRcLocal: function (content, runNow) {
        return Hive.api
          .request('/system/rclocal', {
            method: 'PUT',
            body: { content: String(content || ''), run_now: Boolean(runNow) }
          })
          .then(function (res) {
            return refreshDomain('settings').then(function () { return res; });
          });
      },

      saveWatchdog: function (cfg) {
        return Hive.api
          .request('/system/watchdog', { method: 'PUT', body: cfg })
          .then(function (res) {
            return refreshDomain('settings').then(function () { return res; });
          });
      },

      probeWatchdog: function () {
        return Hive.api.request('/system/watchdog/probe', { method: 'POST' }).then(function (res) {
          if (res && res.status) {
            Hive.store.updateRuntimeState(function (st) {
              var wds = res.status;
              if (!st.watchdog) st.watchdog = { config: {}, status: {} };
              st.watchdog.status = {
                running: Boolean(wds.running),
                online: wds.online !== false,
                lastCheckAt: wds.last_check_at || '',
                lastOkAt: wds.last_ok_at || '',
                lastTarget: wds.last_target || '',
                lastRttMs: Number(wds.last_rtt_ms || 0),
                consecutiveFailures: Number(wds.consecutive_failures || 0),
                recoveriesCount: Number(wds.recoveries_count || 0),
                lastAction: wds.last_action || ''
              };
            }, 'watchdog-refresh');
          }
          return res;
        });
      },

      saveSysctl: function (cfg) {
        return Hive.api.request('/system/sysctl', { method: 'PUT', body: cfg }).then(function (res) {
          return refreshDomain('settings').then(function () { return res; });
        });
      },

      reboot: function () {
        return Hive.api.request('/system/reboot', { method: 'POST' });
      },

      poweroff: function () {
        return Hive.api.request('/system/poweroff', { method: 'POST' });
      }
    },

    access: {
      getOverview: function () {
        var alreadyHydrated = Boolean(domainHydrated.access);
        return Promise.all([ensureDomain('core'), ensureDomain('access')]).then(function () {
          if (!alreadyHydrated) {
            return clone(Hive.store.getState().access);
          }
          return Promise.all([safeGet('/system/users'), safeGet('/services/ssh'), safeGet('/system/tls')]).then(function (arr) {
            Hive.store.updateRuntimeState(function (st) {
              if (arr[0] && Array.isArray(arr[0].users)) st.access.osUsers = arr[0].users;
              if (arr[1]) {
                var uKeys = arr[1].users_keys || { root: [], netbee: [] };
                var flat = [];
                ['root', 'netbee'].forEach(function (owner) {
                  (uKeys[owner] || []).forEach(function (rawKey, idx) {
                    var parts = String(rawKey).trim().split(/\s+/);
                    flat.push({
                      id: owner + '-' + idx,
                      index: idx,
                      owner: owner,
                      type: parts[0] || 'ssh-ed25519',
                      keyBody: parts[1] || '',
                      label: parts.slice(2).join(' ') || (owner + ' key #' + (idx + 1)),
                      publicKey: rawKey
                    });
                  });
                });
                st.access.ssh.usersKeys = uKeys;
                st.access.ssh.sshKeys = flat;
              }
              if (arr[2]) {
                st.access.tls = {
                  present: Boolean(arr[2].present),
                  subject: arr[2].subject || '—',
                  issuer: arr[2].issuer || '—',
                  notBefore: arr[2].not_before || '—',
                  notAfter: arr[2].not_after || '—',
                  dnsNames: Array.isArray(arr[2].dns_names) ? arr[2].dns_names : [],
                  ipAddresses: Array.isArray(arr[2].ip_addresses) ? arr[2].ip_addresses : [],
                  autoSelfSigned: Boolean(arr[2].auto_self_signed),
                  caPresent: Boolean(arr[2].ca_present),
                  caSubject: arr[2].ca_subject || '',
                  caFingerprint: arr[2].ca_fingerprint_sha256 || '',
                  caNotAfter: arr[2].ca_not_after || ''
                };
              }
            }, 'access-refresh');
            return clone(Hive.store.getState().access);
          });
        });
      },

      stageSshPolicy: function (patch) {
        Hive.store.stageMutation({ module: 'Access' }, function (st) {
          st.access.ssh.passwordAuth = Boolean(patch.passwordAuth);
          st.access.ssh.allowRootLogin = Boolean(patch.allowRootLogin);
          st.access.ssh.idleTimeout = Number(patch.idleTimeout || 0);
        });
        return Promise.resolve(true);
      },

      changeWebPassword: function (payload) {
        return Hive.api.request('/auth/password', {
          method: 'POST',
          body: {
            current_password: payload.currentPassword,
            new_password: payload.newPassword,
            sync_root_ssh: Boolean(payload.syncRootSsh)
          }
        });
      },

      setOsUserPassword: function (username, password) {
        return Hive.api.request('/system/users/' + encodeURIComponent(username) + '/password', {
          method: 'PUT',
          body: { password: password }
        });
      },

      addSshKey: function (user, publicKey) {
        return Hive.api
          .request('/services/ssh/keys', {
            method: 'POST',
            body: { user: user, public_key: String(publicKey || '').trim() }
          })
          .then(function (res) {
            return Hive.services.access.getOverview().then(function () { return res; });
          });
      },

      deleteSshKey: function (user, index) {
        return Hive.api
          .request('/services/ssh/keys/' + encodeURIComponent(index) + '?user=' + encodeURIComponent(user), {
            method: 'DELETE'
          })
          .then(function (res) {
            return Hive.services.access.getOverview().then(function () { return res; });
          });
      },

      downloadLocalCa: function () {
        return Hive.api.request('/system/tls/ca.crt', { method: 'GET', responseType: 'blob' });
      },

      saveTls: function (payload) {
        return Hive.api.request('/system/tls', {
          method: 'PUT',
          body: {
            cert_pem: payload.certPem,
            key_pem: payload.keyPem,
            reload: Boolean(payload.reload)
          }
        });
      },

      deleteTls: function () {
        return Hive.api.request('/system/tls', { method: 'DELETE' }).then(function (res) {
          return Hive.services.access.getOverview().then(function () { return res; });
        });
      }
    },

    firmware: {
      getOverview: function () {
        return Promise.all([
          Hive.services.system.getSnapshot(),
          safeGet('/system/ota/status')
        ]).then(function (arr) {
          return {
            system: arr[0].system,
            ota: arr[1] || null
          };
        });
      },

      getOtaStatus: function () {
        return Hive.api.request('/system/ota/status', { method: 'GET' });
      },

      checkOtaRelease: function (forceRefresh) {
        var qs = forceRefresh ? '?refresh=1' : '';
        return Hive.api.request('/system/ota/check' + qs, { method: 'GET' });
      },

      getOtaProgress: function () {
        return Hive.api.request('/system/ota/progress', { method: 'GET' });
      },

      inspectOtaBundle: function (file) {
        return Hive.api.request('/system/ota/inspect', {
          method: 'POST',
          rawBody: true,
          contentType: 'application/octet-stream',
          body: file
        });
      },

      installOtaBundle: function (file, onUploadProgress) {
        return new Promise(function (resolve, reject) {
          var xhr = new window.XMLHttpRequest();
          xhr.open('POST', Hive.api.baseUrl + '/system/ota/install', true);
          xhr.withCredentials = true;
          xhr.setRequestHeader('Content-Type', 'application/octet-stream');
          var csrf = Hive.auth && Hive.auth.getCsrfToken ? Hive.auth.getCsrfToken() : '';
          if (csrf) {
            xhr.setRequestHeader('X-CSRF-Token', csrf);
          }
          if (xhr.upload && typeof onUploadProgress === 'function') {
            xhr.upload.onprogress = function (ev) {
              if (ev.lengthComputable && ev.total > 0) {
                onUploadProgress(Math.min(100, Math.round((ev.loaded / ev.total) * 100)));
              }
            };
          }
          xhr.onload = function () {
            var data = null;
            try {
              data = xhr.responseText ? JSON.parse(xhr.responseText) : null;
            } catch (e) {
              data = { raw: xhr.responseText };
            }
            if (xhr.status === 401) {
              if (Hive.auth) Hive.auth.handleUnauthorized();
              reject(new Error('Authentication required — please sign in.'));
              return;
            }
            if (xhr.status >= 200 && xhr.status < 300) {
              resolve(data);
            } else {
              reject(new Error((data && (data.error || data.message)) || ('Upload failed (HTTP ' + xhr.status + ')')));
            }
          };
          xhr.onerror = function () {
            reject(new Error('Network error while uploading OTA bundle.'));
          };
          xhr.send(file);
        });
      },

      installOtaUrl: function (url) {
        return Hive.api.request('/system/ota/install', {
          method: 'POST',
          body: { url: String(url || '').trim() }
        });
      },

      markOtaGood: function () {
        return Hive.api.request('/system/ota/mark-good', { method: 'POST' });
      },

      rollbackOta: function () {
        return Hive.api.request('/system/ota/rollback', { method: 'POST' });
      },

      rebootOta: function () {
        return Hive.api.request('/system/ota/reboot', { method: 'POST' });
      },

      downloadBackup: function (passphrase) {
        return Hive.api.request('/system/backup', {
          method: 'POST',
          body: { passphrase: passphrase ? String(passphrase) : '' },
          responseType: 'blob'
        });
      },

      getBackupFiles: function () {
        return Hive.api.request('/system/backup/files', { method: 'GET' });
      },

      downloadSupportBundle: function () {
        return Hive.api.request('/system/support-bundle', {
          method: 'GET',
          responseType: 'blob'
        });
      },

      factoryReset: function (confirmToken, reboot) {
        return Hive.api
          .request('/system/factory-reset', {
            method: 'POST',
            body: { confirm: String(confirmToken || ''), reboot: Boolean(reboot) }
          });
      },

      restoreBackup: function (arrayBuffer, passphrase) {
        var hdrs = {};
        if (passphrase) {
          var bytes = typeof TextEncoder === 'function' ? new TextEncoder().encode(String(passphrase)) : null;
          if (bytes && typeof window.btoa === 'function') {
            var bin = '';
            for (var bi = 0; bi < bytes.length; bi++) bin += String.fromCharCode(bytes[bi]);
            hdrs['X-Backup-Passphrase-B64'] = window.btoa(bin);
          } else {
            hdrs['X-Backup-Passphrase'] = String(passphrase);
          }
        }
        return Hive.api
          .request('/system/restore', {
            method: 'POST',
            rawBody: true,
            contentType: passphrase ? 'application/octet-stream' : 'application/gzip',
            headers: hdrs,
            body: arrayBuffer
          });
      }
    },

    ddns: {
      getConfig: function () {
        return Hive.api.request('/services/ddns', { method: 'GET' });
      },
      saveConfig: function (cfg) {
        return Hive.api.request('/services/ddns', { method: 'PUT', body: cfg });
      },
      triggerUpdate: function () {
        return Hive.api.request('/services/ddns/update', { method: 'POST', body: {} });
      }
    },


    devices: {
      _lastDhcpRes: null,

      getOverview: function () {
        var self = this;
        return ensureDomain('adblock').catch(function () {}).then(function () {
          return Promise.all([
            safeGet('/network/neighbors'),
            safeGet('/dhcp/status'),
            safeGet('/firewall/conntrack'),
            safeGet('/firewall/config'),
            safeGet('/dns/clients'),
            safeGet('/vpn/wireguard')
          ]);
        }).then(function (arr) {
          var neighRes = arr[0] || {};
          if (arr[1] && (Array.isArray(arr[1].leases) || Array.isArray(arr[1].static_leases))) {
            self._lastDhcpRes = arr[1];
          }
          var dhcpRes = arr[1] || self._lastDhcpRes || {};
          var ctRes = arr[2] || {};
          var fwRes = arr[3] || {};
          var cliRes = arr[4] || {};
          var wgRes = arr[5] || {};

          var st = Hive.store ? Hive.store.getState() : {};
          var lanIf = (st.lanConfig && st.lanConfig.interface) || dhcpRes.interface_name || 'eth0';
          var lanIp = (st.lanConfig && st.lanConfig.ip) || '192.168.10.1';
          var lanPrefix = lanIp.split('.').slice(0, 3).join('.') + '.';

          var byKey = {};
          var ipToKey = {};

          function normMac(m) {
            var s = String(m || '').trim().toUpperCase();
            return /^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(s) ? s : '';
          }

          function ensureDev(macRaw, ipRaw, kind) {
            var mac = normMac(macRaw);
            var ip = String(ipRaw || '').trim();
            if (ip === lanIp) return null;
            var key = mac || (ip ? (ipToKey[ip] || ('IP:' + ip)) : '');
            if (!key) return null;
            if (mac && ip && ipToKey[ip] && ipToKey[ip] !== mac && byKey[ipToKey[ip]]) {
              var old = byKey[ipToKey[ip]];
              delete byKey[ipToKey[ip]];
              old.mac = mac;
              old.key = mac;
              byKey[mac] = old;
            }
            if (!byKey[key]) {
              byKey[key] = {
                key: key,
                mac: mac,
                ip: ip,
                ipv6: '',
                hostname: '',
                profileName: '',
                vendorClass: '',
                deviceHint: '',
                iface: kind === 'vpn' ? 'wg0' : lanIf,
                kind: kind || 'lan',
                online: false,
                idle: false,
                arpState: '',
                staticLease: false,
                dhcpLease: false,
                leaseExpires: '',
                connectedAt: 0,
                connectedSource: '',
                flows: 0,
                bytesRx: 0,
                bytesTx: 0,
                paused: false,
                pauseRule: null,
                profile: null
              };
            }
            var d = byKey[key];
            if (mac && !d.mac) d.mac = mac;
            if (ip) {
              if (ip.indexOf(':') !== -1) {
                if (!d.ipv6 && ip.toLowerCase().indexOf('fe80:') !== 0) d.ipv6 = ip;
                if (!d.ip) d.ip = ip;
              } else {
                if (!d.ip || d.ip.indexOf(':') !== -1) d.ip = ip;
              }
              ipToKey[ip] = d.key;
            }
            return d;
          }

          // 1. Static DHCP reservations
          (dhcpRes.static_leases || []).forEach(function (sl) {
            var d = ensureDev(sl.mac, sl.ip, 'lan');
            if (!d) return;
            d.staticLease = true;
            if (sl.hostname && !d.hostname) d.hostname = sl.hostname;
          });

          // 2. Dynamic DHCP leases
          var leaseDurSec = Number((dhcpRes.v4 && dhcpRes.v4.lease_duration) || (dhcpRes.dhcpv4 && dhcpRes.dhcpv4.lease_duration) || 43200);
          if (!Number.isFinite(leaseDurSec) || leaseDurSec < 60) leaseDurSec = 43200;
          var nowMs = Date.now();
          (dhcpRes.leases || []).forEach(function (l) {
            var d = ensureDev(l.mac, l.ip, 'lan');
            if (!d) return;
            d.dhcpLease = true;
            if (l.vendor_class && !d.vendorClass) d.vendorClass = String(l.vendor_class);
            if (l.device_hint && !d.deviceHint) d.deviceHint = String(l.device_hint);
            if (l.expires) {
              d.leaseExpires = l.expires;
              var expMs = Date.parse(l.expires);
              if (!isNaN(expMs)) {
                var issuedMs = expMs - leaseDurSec * 1000;
                if (issuedMs > 0 && issuedMs <= nowMs + 60000) {
                  d.connectedAt = issuedMs;
                  d.connectedSource = 'DHCP lease';
                }
              }
            }
            if (l.hostname && !d.hostname) d.hostname = l.hostname;
          });

          // 3. Live ARP / NDP neighbors on LAN (backend returns raw JSON array from `ip -j neigh`)
          var neighList = Array.isArray(neighRes) ? neighRes : (neighRes && Array.isArray(neighRes.neighbors) ? neighRes.neighbors : []);
          neighList.forEach(function (n) {
            var devName = String(n.dev || n.device || '');
            if (devName && devName !== lanIf) return;
            var ip = String(n.ip || n.dst || '').trim();
            if (!ip || ip.indexOf('fe80:') === 0 || ip.indexOf('ff') === 0 || ip === lanIp) return;
            var rawState = Array.isArray(n.state) ? n.state.join(' ') : String(n.state || '');
            var stateUp = rawState.toUpperCase();
            if (stateUp.indexOf('FAILED') !== -1 || stateUp.indexOf('INCOMPLETE') !== -1) return;
            var d = ensureDev(n.mac || n.lladdr, ip, 'lan');
            if (!d) return;
            d.arpState = stateUp;
            var seenMs = 0;
            if (n.first_seen_unix && Number(n.first_seen_unix) > 0) {
              seenMs = Number(n.first_seen_unix) * 1000;
            } else if (n.connected_since) {
              var parsedSeen = Date.parse(n.connected_since);
              if (!isNaN(parsedSeen)) seenMs = parsedSeen;
            }
            if (seenMs > 0 && (!d.connectedAt || seenMs < d.connectedAt)) {
              d.connectedAt = seenMs;
              d.connectedSource = d.connectedSource || 'LAN presence';
            }
            if (stateUp.indexOf('REACHABLE') !== -1 || stateUp.indexOf('PERMANENT') !== -1) {
              d.online = true;
            } else if (stateUp.indexOf('STALE') !== -1 || stateUp.indexOf('DELAY') !== -1 || stateUp.indexOf('PROBE') !== -1) {
              d.idle = true;
            }
          });

          // 4. WireGuard VPN peers (backend returns { config: { peers, interface }, live_peers: { pubkey: { latest_handshake, rx_bytes, tx_bytes } } })
          var wgCfgObj = (wgRes && wgRes.config && typeof wgRes.config === 'object') ? wgRes.config : (wgRes || {});
          var wgLiveMap = {};
          if (wgRes && wgRes.live_peers) {
            if (Array.isArray(wgRes.live_peers)) {
              wgRes.live_peers.forEach(function (lp) {
                if (lp && lp.public_key) wgLiveMap[lp.public_key] = lp;
              });
            } else if (typeof wgRes.live_peers === 'object') {
              wgLiveMap = wgRes.live_peers;
            }
          }
          (Array.isArray(wgCfgObj.peers) ? wgCfgObj.peers : []).forEach(function (p) {
            var peerIp = String(p.allowed_ips || '').split(',')[0].split('/')[0].trim();
            if (!peerIp) return;
            var d = ensureDev('', peerIp, 'vpn');
            if (!d) return;
            d.kind = 'vpn';
            d.iface = wgCfgObj.interface || 'wg0';
            if (p.name) d.hostname = p.name;
            var live = (p.public_key && wgLiveMap[p.public_key]) || p;
            var hs = Number(live.latest_handshake || 0);
            if (hs > 0) {
              d.connectedAt = hs * 1000;
              d.connectedSource = 'WireGuard handshake';
              if ((Date.now() / 1000 - hs) < 300) {
                d.online = true;
              }
            }
            d.bytesRx += Number(live.rx_bytes !== undefined ? live.rx_bytes : (live.transfer_rx || 0));
            d.bytesTx += Number(live.tx_bytes !== undefined ? live.tx_bytes : (live.transfer_tx || 0));
          });

          // 5. Active conntrack flows (per-IP fallback count when eBPF flowd is off).
          // Do NOT force d.online = true from conntrack: zombie TCP ESTABLISHED tuples
          // persist in nf_conntrack long after a Wi-Fi client disconnects without FIN/RST.
          (ctRes.flows || []).forEach(function (f) {
            var src = String(f.src || '').trim();
            if (!src || src === lanIp) return;
            var key = ipToKey[src];
            var d = key ? byKey[key] : null;
            if (!d || (!d.online && !d.idle)) return;
            d.flows += 1;
            d.bytesTx += Number(f.bytes_orig || f.bytes || 0);
            d.bytesRx += Number(f.reply_bytes || f.bytes_reply || 0);
          });

          // 6. Persistent & auto-discovered DNS client profiles (friendly names & parental controls)
          var autoClients = (cliRes && Array.isArray(cliRes.auto_clients)) ? cliRes.auto_clients : [];
          autoClients.forEach(function (ac) {
            if (!ac || !ac.name) return;
            var acIp = String(ac.ip || '').trim();
            var key = acIp ? ipToKey[acIp] : '';
            if (key && byKey[key] && !byKey[key].hostname) {
              byKey[key].hostname = String(ac.name).trim();
            }
          });
          var persistentClients = (cliRes && Array.isArray(cliRes.clients)) ? cliRes.clients : [];
          persistentClients.forEach(function (c) {
            var ids = Array.isArray(c.ids) ? c.ids : [];
            var matched = null;
            for (var i = 0; i < ids.length; i++) {
              var idNormMac = normMac(ids[i]);
              if (idNormMac && byKey[idNormMac]) {
                matched = byKey[idNormMac];
                break;
              }
              var ipKey = ipToKey[String(ids[i]).trim()];
              if (ipKey && byKey[ipKey]) {
                matched = byKey[ipKey];
                break;
              }
            }
            if (matched) {
              matched.profile = c;
              if (c.name) matched.profileName = c.name;
            }
          });

          function isPauseScheduleActiveNow(rule) {
            if (!rule) return false;
            var hasTimes = Boolean(rule.start_time && rule.stop_time);
            var hasDays = Array.isArray(rule.weekdays) && rule.weekdays.length > 0;
            if (!hasTimes && !hasDays) return true;
            var now = new Date();
            var dayNames = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
            if (hasDays && rule.weekdays.indexOf(dayNames[now.getDay()]) === -1) return false;
            if (!hasTimes) return true;
            var toMins = function (hhmm) {
              var p = String(hhmm || '').split(':');
              return (Number(p[0]) || 0) * 60 + (Number(p[1]) || 0);
            };
            var curM = now.getHours() * 60 + now.getMinutes();
            var startM = toMins(rule.start_time);
            var stopM = toMins(rule.stop_time);
            if (startM < stopM) return curM >= startM && curM < stopM;
            return curM >= startM || curM < stopM;
          }

          // 7. Active Firewall Device Pause rules (strictly dev_pause_* managed rules)
          var fwCfgObj = (fwRes && fwRes.config && typeof fwRes.config === 'object') ? fwRes.config : (fwRes || {});
          var customRules = Array.isArray(fwCfgObj.custom_rules) ? fwCfgObj.custom_rules : [];
          customRules.forEach(function (r) {
            if (!r || !r.enabled || r.action !== 'drop' || r.chain !== 'forward') return;
            if (String(r.id || '').indexOf('dev_pause_') !== 0) return;
            var rMac = normMac(r.src_mac);
            var rIp = String(r.src_addr || '').trim();
            var matched = null;
            if (rMac && byKey[rMac]) matched = byKey[rMac];
            else if (rIp && ipToKey[rIp] && byKey[ipToKey[rIp]]) matched = byKey[ipToKey[rIp]];
            else matched = ensureDev(rMac, rIp, 'lan');
            if (matched) {
              matched.pauseRule = r;
              matched.paused = isPauseScheduleActiveNow(r);
            }
          });

          var list = Object.keys(byKey).map(function (k) {
            var d = byKey[k];
            d.displayName = d.profileName || d.hostname || (d.kind === 'vpn' ? 'WireGuard Peer' : 'LAN Device');
            d.hasSchedule = Boolean(d.pauseRule && ((d.pauseRule.start_time && d.pauseRule.stop_time) || (Array.isArray(d.pauseRule.weekdays) && d.pauseRule.weekdays.length)));
            return d;
          });

          list.sort(function (a, b) {
            if (a.paused !== b.paused) return a.paused ? -1 : 1;
            if (a.online !== b.online) return a.online ? -1 : 1;
            if (a.flows !== b.flows) return b.flows - a.flows;
            return String(a.displayName).localeCompare(String(b.displayName));
          });

          var summary = {
            total: list.length,
            online: list.filter(function (d) { return d.online; }).length,
            paused: list.filter(function (d) { return d.paused || d.hasSchedule; }).length,
            vpn: list.filter(function (d) { return d.kind === 'vpn'; }).length
          };
          if (Hive.store) {
            updateRuntime(function (cur) {
              cur.devicesSummary = summary;
            }, 'devices-summary');
          }

          return {
            devices: list,
            summary: summary,
            lanIf: lanIf,
            lanIp: lanIp
          };
        });
      },

      getSummary: function () {
        return Promise.all([
          safeGet('/network/neighbors'),
          safeGet('/dhcp/status'),
          safeGet('/firewall/conntrack'),
          safeGet('/firewall/config'),
          safeGet('/vpn/wireguard')
        ]).then(function (arr) {
          var neighRes = arr[0] || {};
          var dhcpRes = arr[1] || {};
          var ctRes = arr[2] || {};
          var fwRes = arr[3] || {};
          var wgRes = arr[4] || {};

          var st = Hive.store ? Hive.store.getState() : {};
          var lanIf = (st.lanConfig && st.lanConfig.interface) || dhcpRes.interface_name || 'eth0';
          var lanIp = (st.lanConfig && st.lanConfig.ip) || '192.168.10.1';
          var lanPrefix = lanIp.split('.').slice(0, 3).join('.') + '.';
          var byKey = {};
          var ipToKey = {};

          function normMac(m) {
            var s = String(m || '').trim().toUpperCase();
            return /^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(s) ? s : '';
          }
          function ensureEntry(macRaw, ipRaw, kind) {
            var mac = normMac(macRaw);
            var ip = String(ipRaw || '').trim();
            if (ip === lanIp) return null;
            var key = mac || (ip ? (ipToKey[ip] || ('IP:' + ip)) : '');
            if (!key) return null;
            if (mac && ip && ipToKey[ip] && ipToKey[ip] !== mac && byKey[ipToKey[ip]]) {
              var old = byKey[ipToKey[ip]];
              delete byKey[ipToKey[ip]];
              old.key = mac;
              byKey[mac] = old;
            }
            if (!byKey[key]) {
              byKey[key] = { key: key, kind: kind || 'lan', online: false, paused: false };
            }
            if (ip) ipToKey[ip] = byKey[key].key;
            return byKey[key];
          }

          (dhcpRes.static_leases || []).forEach(function (sl) { ensureEntry(sl.mac, sl.ip, 'lan'); });
          (dhcpRes.leases || []).forEach(function (l) { ensureEntry(l.mac, l.ip, 'lan'); });

          var neighList = Array.isArray(neighRes) ? neighRes : (neighRes && Array.isArray(neighRes.neighbors) ? neighRes.neighbors : []);
          neighList.forEach(function (n) {
            var devName = String(n.dev || n.device || '');
            if (devName && devName !== lanIf) return;
            var ip = String(n.ip || n.dst || '').trim();
            if (!ip || ip.indexOf('fe80:') === 0 || ip.indexOf('ff') === 0 || ip === lanIp) return;
            var rawState = Array.isArray(n.state) ? n.state.join(' ') : String(n.state || '');
            var stateUp = rawState.toUpperCase();
            if (stateUp.indexOf('FAILED') !== -1 || stateUp.indexOf('INCOMPLETE') !== -1) return;
            var d = ensureEntry(n.mac || n.lladdr, ip, 'lan');
            if (!d) return;
            if (stateUp.indexOf('REACHABLE') !== -1 || stateUp.indexOf('PERMANENT') !== -1) {
              d.online = true;
            }
          });

          var wgCfgObj = (wgRes && wgRes.config && typeof wgRes.config === 'object') ? wgRes.config : (wgRes || {});
          var wgLiveMap = {};
          if (wgRes && wgRes.live_peers) {
            if (Array.isArray(wgRes.live_peers)) {
              wgRes.live_peers.forEach(function (lp) { if (lp && lp.public_key) wgLiveMap[lp.public_key] = lp; });
            } else if (typeof wgRes.live_peers === 'object') {
              wgLiveMap = wgRes.live_peers;
            }
          }
          (Array.isArray(wgCfgObj.peers) ? wgCfgObj.peers : []).forEach(function (p) {
            var peerIp = String(p.allowed_ips || '').split(',')[0].split('/')[0].trim();
            if (!peerIp) return;
            var d = ensureEntry('', peerIp, 'vpn');
            if (!d) return;
            d.kind = 'vpn';
            var live = (p.public_key && wgLiveMap[p.public_key]) || p;
            var hs = Number(live.latest_handshake || 0);
            if (hs > 0 && (Date.now() / 1000 - hs) < 300) d.online = true;
          });

          var fwCfgObj = (fwRes && fwRes.config && typeof fwRes.config === 'object') ? fwRes.config : (fwRes || {});
          (Array.isArray(fwCfgObj.custom_rules) ? fwCfgObj.custom_rules : []).forEach(function (r) {
            if (!r || !r.enabled || r.action !== 'drop' || r.chain !== 'forward') return;
            if (String(r.id || '').indexOf('dev_pause_') !== 0) return;
            var rMac = normMac(r.src_mac);
            var rIp = String(r.src_addr || '').trim();
            var matched = (rMac && byKey[rMac]) || (rIp && ipToKey[rIp] && byKey[ipToKey[rIp]]) || ensureEntry(rMac, rIp, 'lan');
            if (matched) matched.paused = true;
          });

          var items = Object.keys(byKey).map(function (k) { return byKey[k]; });
          var summary = {
            total: items.length,
            online: items.filter(function (d) { return d.online; }).length,
            paused: items.filter(function (d) { return d.paused; }).length,
            vpn: items.filter(function (d) { return d.kind === 'vpn'; }).length
          };
          if (Hive.store) {
            updateRuntime(function (cur) { cur.devicesSummary = summary; }, 'devices-summary');
          }
          return summary;
        });
      },

      setPause: function (payload) {
        return Hive.api.request('/network/devices/pause', {
          method: 'POST',
          body: payload
        }).then(function (res) {
          if (res && res.rule_id && Hive.store) {
            Hive.store.updateRuntimeState(function (st) {
              var lanIf = (st.lanConfig && st.lanConfig.interface) || 'eth0';
              var wanIf = (st.wanConfig && st.wanConfig.interface) || 'eth1';
              var wgIf = (st.vpn && st.vpn.wireguard && st.vpn.wireguard.iface) || 'wg0';
              var nextRules = (st.firewallRules || []).filter(function (r) { return r.id !== res.rule_id; });
              if (res.paused && res.rule) {
                nextRules.unshift(mapRuleFromBackend(res.rule, lanIf, wanIf, wgIf, st.aliases || {}));
              }
              st.firewallRules = nextRules;
            }, 'devices-sync');
          }
          return res;
        });
      },

      listLanHints: function () {
        var st = Hive.store.getState();
        var lanIf = (st.lanConfig && st.lanConfig.interface) || 'eth0';
        var build = function (dhcpRes, neighRes) {
          var byIp = {};
          var add = function (ip, name, mac) {
            var clean = String(ip || '').trim();
            if (!clean || clean.indexOf(':') !== -1) return;
            if (!byIp[clean]) {
              byIp[clean] = { ip: clean, displayName: name || mac || clean, mac: String(mac || '').toUpperCase(), kind: 'lan' };
            } else if (name && byIp[clean].displayName === clean) {
              byIp[clean].displayName = name;
            }
          };
          ((dhcpRes && dhcpRes.static_leases) || (st.dhcp && st.dhcp.reservations) || []).forEach(function (r) {
            add(r.ip, r.hostname, r.mac);
          });
          ((dhcpRes && dhcpRes.leases) || (st.dhcp && st.dhcp.leases) || []).forEach(function (l) {
            add(l.ip, l.hostname, l.mac);
          });
          var neighList = (neighRes && Array.isArray(neighRes.neighbors)) ? neighRes.neighbors : (st.neighbors || []);
          neighList.forEach(function (n) {
            var dev = n.dev || n.iface || '';
            if (dev && dev !== lanIf) return;
            add(n.dst || n.ip, n.hostname, n.lladdr || n.mac);
          });
          return Object.keys(byIp).map(function (k) { return byIp[k]; });
        };
        if (domainHydrated.dhcpDns && Array.isArray(st.neighbors) && st.neighbors.length) {
          return Promise.resolve(build(null, null));
        }
        return Promise.all([safeGet('/dhcp/status'), safeGet('/network/neighbors')]).then(function (arr) {
          return build(arr[0], arr[1]);
        });
      },

      pinStaticIp: function (mac, ip, hostname) {
        var cleanMac = String(mac || '').trim().toLowerCase();
        var cleanIp = String(ip || '').trim();
        var cleanHost = String(hostname || '').trim();
        return Hive.api.request('/dhcp/leases/static', {
          method: 'POST',
          body: { mac: cleanMac, ip: cleanIp, hostname: cleanHost }
        }).then(function (res) {
          syncStaticIpState(cleanMac, cleanIp, cleanHost);
          return res;
        });
      },

      updateStaticIp: function (mac, ip, hostname) {
        var cleanMac = String(mac || '').trim().toLowerCase();
        var cleanIp = String(ip || '').trim();
        var cleanHost = String(hostname || '').trim();
        return Hive.api.request('/dhcp/leases/static', {
          method: 'PUT',
          body: { mac: cleanMac, ip: cleanIp, hostname: cleanHost }
        }).then(function (res) {
          syncStaticIpState(cleanMac, cleanIp, cleanHost);
          return res;
        });
      },

      unpinStaticIp: function (mac, ip, hostname) {
        var cleanMac = String(mac || '').trim().toLowerCase();
        var cleanIp = String(ip || '').trim();
        var cleanHost = String(hostname || '').trim();
        return Hive.api.request('/dhcp/leases/static', {
          method: 'DELETE',
          body: {
            mac: cleanMac,
            ip: cleanIp,
            hostname: cleanHost
          }
        }).then(function (res) {
          Hive.store.updateRuntimeState(function (st) {
            if (st.dhcp && Array.isArray(st.dhcp.reservations)) {
              st.dhcp.reservations = st.dhcp.reservations.filter(function (x) {
                return String(x.mac || '').toLowerCase() !== cleanMac && x.ip !== cleanIp;
              });
            }
          }, 'devices-sync');
          domainHydrated.dhcpDns = false;
          return res;
        });
      },

      saveDeviceProfile: function (existingName, clientObj) {
        var mapped = mapDNSClientToBackend(clientObj);
        var req = existingName
          ? Hive.api.request('/dns/clients', { method: 'PUT', body: { name: existingName, data: mapped } })
          : Hive.api.request('/dns/clients', { method: 'POST', body: mapped });
        return req.then(function (res) {
          Hive.store.updateRuntimeState(function (st) {
            var list = (st.adblock && Array.isArray(st.adblock.clients)) ? st.adblock.clients : [];
            var nextItem = mapDNSClientFromBackend(mapped);
            var matchName = existingName || nextItem.name;
            var idx = list.findIndex(function (c) { return c.name === matchName; });
            if (idx !== -1) list[idx] = nextItem;
            else list.push(nextItem);
            st.adblock.clients = list;
          }, 'devices-sync');
          domainHydrated.adblock = false;
          return res;
        });
      },

      wakeOnLan: function (mac, iface) {
        return Hive.services.diagnostics.wakeOnLan(mac, iface, 9);
      }
    },

    logs: {
      listService: function (lines, filter) {
        var q = '?lines=' + encodeURIComponent(lines || 300);
        if (filter) q += '&filter=' + encodeURIComponent(filter);
        return Hive.api.request('/logs/system' + q, { method: 'GET' }).then(function (res) {
          var rawLines = (res && Array.isArray(res.lines)) ? res.lines : [];
          var mapped = rawLines.map(mapSyslogLine).reverse();
          Hive.store.updateRuntimeState(function (st) {
            st.auditLogs = mapped;
          }, 'syslog-refresh');
          return mapped;
        });
      },

      rotate: function () {
        return Hive.api.request('/logs/rotate', { method: 'POST' });
      },

      getTelemetryEvents: function (limit) {
        var q = '?limit=' + encodeURIComponent(limit || 100);
        return Hive.api.request('/system/telemetry/events' + q, { method: 'GET' });
      },

      clearTelemetryEvents: function () {
        return Hive.api.request('/system/telemetry/events', { method: 'DELETE' });
      },

      clear: function () {
        return Hive.api.request('/logs/clear', { method: 'POST' });
      },

      toServiceCsv: function (rows) {
        function escCsv(v) {
          var s = String(v === undefined || v === null ? '' : v);
          if (/^[=+\-@\t\r]/.test(s)) {
            s = "'" + s;
          }
          return '"' + s.replace(/"/g, '""') + '"';
        }
        var header = ['Timestamp', 'Severity', 'Process', 'Host', 'PID', 'Message'].join(',');
        var lines = (rows || []).map(function (r) {
          return [r.timestamp, r.severity, r.module, r.sourceIp, r.actor, r.summary].map(escCsv).join(',');
        });
        return [header].concat(lines).join('\n');
      },

      listKernel: function (lines) {
        var q = '?lines=' + encodeURIComponent(lines || 400);
        return Hive.api.request('/logs/kernel' + q, { method: 'GET' }).then(function (res) {
          var rawLines = (res && Array.isArray(res.lines)) ? res.lines : [];
          var mapped = rawLines.map(mapDmesgLine).reverse();
          Hive.store.updateRuntimeState(function (st) {
            st.kernelLogs = mapped;
          }, 'dmesg-refresh');
          return mapped;
        });
      },

      toDmesgText: function (rows) {
        return (rows || [])
          .map(function (r) {
            return r.raw || ('[' + r.bootTime + '] ' + r.subsystem + ': ' + r.message);
          })
          .join('\n');
      }
    },

    statistics: {
      getSnapshot: function () {
        return Promise.all([
          safeGet('/traffic/vnstat'),
          safeGet('/traffic/peaks'),
          safeGet('/system/overview'),
          safeGet('/dns/stats'),
          safeGet('/firewall/conntrack')
        ]).then(function (arr) {
          if (arr[3] && Hive.services && Hive.services.adblock && Hive.services.adblock.syncMetrics) {
            Hive.services.adblock.syncMetrics(arr[3], null);
          }
          var st = Hive.store.getState();
          return {
            vnstat: arr[0] || { interfaces: [] },
            peaks: arr[1] || { since: '', wan_iface: '', interfaces: {} },
            overview: arr[2] || {},
            dnsStats: arr[3] || {},
            connections: arr[4] || { flows: [] },
            state: clone({
              system: st.system || {},
              wanConfig: st.wanConfig || {},
              lanConfig: st.lanConfig || {},
              interfaces: st.interfaces || []
            })
          };
        });
      },

      getLivePeaks: function () {
        return Promise.all([
          safeGet('/traffic/peaks'),
          safeGet('/system/overview')
        ]).then(function (arr) {
          return {
            peaks: arr[0] || { since: '', wan_iface: '', interfaces: {} },
            overview: arr[1] || {}
          };
        });
      },

      resetPeaks: function (iface) {
        var qs = iface ? ('?iface=' + encodeURIComponent(iface)) : '';
        return Hive.api.request('/traffic/peaks/reset' + qs, { method: 'POST' });
      }
    },

    i18n: {
      getActive: function () {
        return Hive.api.request('/i18n/active', { method: 'GET', skipAuthRedirect: true });
      },
      getInstalled: function () {
        return Hive.api.request('/i18n/installed', { method: 'GET' });
      },
      getCatalog: function (forceRefresh) {
        var qs = forceRefresh ? '?refresh=1' : '';
        return Hive.api.request('/i18n/catalog' + qs, { method: 'GET', timeoutMs: 20000 });
      },
      install: function (code, activate) {
        return Hive.api.request('/i18n/install', {
          method: 'POST',
          timeoutMs: 30000,
          body: { code: code, activate: activate !== false }
        });
      },
      setActive: function (code) {
        return Hive.api.request('/i18n/active', {
          method: 'PUT',
          body: { code: code }
        });
      },
      deletePack: function (code) {
        return Hive.api.request('/i18n/pack/' + encodeURIComponent(code), {
          method: 'DELETE'
        });
      }
    },

    waggle: {
      getCatalog: function () {
        return Hive.api.request('/waggle/catalog');
      },
      getRules: function () {
        return Hive.api.request('/waggle/rules');
      },
      createRule: function (rule) {
        return Hive.api.request('/waggle/rules', { method: 'POST', body: rule });
      },
      updateRule: function (id, rule) {
        return Hive.api.request('/waggle/rules/' + encodeURIComponent(id), { method: 'PUT', body: rule });
      },
      toggleRule: function (id, enabled) {
        return Hive.api.request('/waggle/rules/' + encodeURIComponent(id) + '/toggle', {
          method: 'PATCH',
          body: { enabled: Boolean(enabled) }
        });
      },
      deleteRule: function (id) {
        return Hive.api.request('/waggle/rules/' + encodeURIComponent(id), { method: 'DELETE' });
      },
      runRule: function (id, dryRun) {
        var qs = dryRun ? '?dry_run=true' : '';
        return Hive.api.request('/waggle/rules/' + encodeURIComponent(id) + '/run' + qs, {
          method: 'POST',
          timeoutMs: 35000
        });
      },
      getRuns: function (opts) {
        var parts = [];
        if (opts && opts.ruleId) parts.push('rule_id=' + encodeURIComponent(opts.ruleId));
        if (opts && opts.status) parts.push('status=' + encodeURIComponent(opts.status));
        if (opts && opts.limit) parts.push('limit=' + encodeURIComponent(opts.limit));
        var qs = parts.length ? ('?' + parts.join('&')) : '';
        return Hive.api.request('/waggle/runs' + qs);
      },
      clearRuns: function () {
        return Hive.api.request('/waggle/runs', { method: 'DELETE' });
      },
      testWebhook: function (payload) {
        return Hive.api.request('/waggle/webhook-test', {
          method: 'POST',
          timeoutMs: 18000,
          body: payload
        });
      }
    },

    staging: {
      list: function () {
        return Hive.store.getStagedChanges();
      },
      apply: function () {
        return applyStagedToBackend();
      },
      discard: function () {
        return Promise.resolve(Hive.store.discardStaged());
      }
    }
  };
})(window);

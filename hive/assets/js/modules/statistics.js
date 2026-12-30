/* ==========================================================================
   SPDX-License-Identifier: AGPL-3.0-only
   Copyright (C) 2026 Y.A.C. (yalcer)
   Project: NetBee OS (https://github.com/yalcer/NetBee)

   Hive — Live Network & System Statistics Module (/overview/statistics)
   Multi-chart traffic accounting (vnStat), peak download/upload speed gauges,
   protocol & RX/TX donut breakdowns, DNS trend area chart, ranked top days &
   clients, and written period summary ledger.
   ========================================================================== */
(function (window, $) {
  'use strict';

  var Hive = (window.Hive = window.Hive || {});
  var esc = function (v) { return Hive.format.escapeHtml(v); };

  function tr(k, params, fb) {
    return Hive.i18n ? Hive.i18n.t(k, params, fb) : (typeof params === 'string' ? params : (fb || k));
  }
  function tn(k, count, params, fbOne, fbOther) {
    return Hive.i18n ? Hive.i18n.tn(k, count, params, fbOne, fbOther) : (count === 1 ? fbOne : fbOther);
  }

  var state = {
    $root: null,
    data: null,
    domReady: false,
    mountSeq: 0,
    selectedIface: '',
    range: '7d',
    liveEnabled: true,
    pollTimer: null,
    pollTickCount: 0,
    refreshInFlight: false,
    stateListener: null
  };

  function isIgnoredIface(name) {
    var s = String(name || '');
    if (!s || s === 'lo') return true;
    return /^(ifb|sit|ip6tnl|ip6gre|gre|teql|dummy|veth|docker)/i.test(s);
  }

  function resolvePreferredWanIface(snap) {
    var peaksObj = (snap && snap.peaks) || {};
    var st = (snap && snap.state) || {};
    var wanCfg = st.wanConfig || {};
    var wanPhys = wanCfg.interface || '';
    var wanMode = String(wanCfg.mode || '').toLowerCase();
    var wanLogical = (wanCfg.vlanEnabled || wanMode === 'ont_vlan') && wanPhys
      ? (wanPhys + '.' + (wanCfg.vlanId || 35))
      : '';
    var gwIface = (st.system && st.system.gateways && st.system.gateways[0] && st.system.gateways[0].iface) || '';

    if (peaksObj.wan_iface && !isIgnoredIface(peaksObj.wan_iface)) return peaksObj.wan_iface;
    if (gwIface && !isIgnoredIface(gwIface)) return gwIface;
    if (wanMode === 'pppoe' || wanMode === 'ont_vlan') return 'ppp0';
    if (wanLogical && !isIgnoredIface(wanLogical)) return wanLogical;
    if (wanPhys && !isIgnoredIface(wanPhys)) return wanPhys;
    return 'eth1';
  }

  function fmtBytes(bytes) {
    var b = Math.max(0, Number(bytes || 0));
    if (b >= 1099511627776) return (b / 1099511627776).toFixed(2) + ' TB';
    if (b >= 1073741824) return (b / 1073741824).toFixed(b >= 107374182400 ? 1 : 2) + ' GB';
    if (b >= 1048576) return (b / 1048576).toFixed(b >= 104857600 ? 0 : 1) + ' MB';
    if (b >= 1024) return (b / 1024).toFixed(1) + ' KB';
    return Math.round(b) + ' B';
  }

  function fmtSpeed(mbps) {
    if (Hive.format && Hive.format.mbps) return Hive.format.mbps(mbps);
    return Number(mbps || 0).toFixed(1) + ' Mbps';
  }

  function fmtCount(n) {
    if (Hive.format && Hive.format.number) return Hive.format.number(n);
    return Number(n || 0).toLocaleString('en-US');
  }

  function fmtIsoShort(iso) {
    if (!iso) return '';
    var d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso).slice(0, 16).replace('T', ' ');
    var pad = function (n) { return n < 10 ? '0' + n : String(n); };
    return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
  }

  function pad2(n) {
    return n < 10 ? '0' + n : String(n);
  }

  function getMonthShortNames() {
    return [
      tr('stats.month_jan', 'Jan'),
      tr('stats.month_feb', 'Feb'),
      tr('stats.month_mar', 'Mar'),
      tr('stats.month_apr', 'Apr'),
      tr('stats.month_may', 'May'),
      tr('stats.month_jun', 'Jun'),
      tr('stats.month_jul', 'Jul'),
      tr('stats.month_aug', 'Aug'),
      tr('stats.month_sep', 'Sep'),
      tr('stats.month_oct', 'Oct'),
      tr('stats.month_nov', 'Nov'),
      tr('stats.month_dec', 'Dec')
    ];
  }

  function dateKey(d) {
    if (!d) return '';
    return d.year + '-' + pad2(d.month) + '-' + pad2(d.day);
  }

  function monthKey(d) {
    if (!d) return '';
    return d.year + '-' + pad2(d.month);
  }

  function avgMbpsForBytes(bytes, seconds) {
    if (!seconds || seconds <= 0 || !bytes || bytes <= 0) return 0;
    return (Number(bytes) * 8) / (seconds * 1000000);
  }

  function getAvailableInterfaces(snap) {
    var map = {};
    var order = [];
    function add(name, labelHint) {
      if (isIgnoredIface(name)) return;
      if (!map[name]) {
        map[name] = { name: name, label: labelHint || name };
        order.push(name);
      } else if (labelHint && map[name].label === name) {
        map[name].label = labelHint;
      }
    }

    var peaksObj = (snap && snap.peaks) || {};
    var st = (snap && snap.state) || {};
    var wanCfg = st.wanConfig || {};
    var wanPhys = wanCfg.interface || '';
    var wanIface = resolvePreferredWanIface(snap);
    var lanIface = (st.lanConfig && st.lanConfig.interface) || 'eth0';

    function tagFor(name) {
      if (name === wanIface) return ' (WAN)';
      if (name === lanIface) return ' (LAN)';
      if (name === 'ppp0') return ' (WAN PPPoE)';
      if (wanPhys && name === wanPhys) return ' (' + tr('stats.iface_wan_port', 'WAN Port') + ')';
      if (wanPhys && name.indexOf(wanPhys + '.') === 0) return ' (WAN VLAN)';
      if (name.indexOf('wg') === 0) return ' (VPN)';
      return '';
    }

    if (wanIface) add(wanIface, wanIface + tagFor(wanIface));
    if (lanIface) add(lanIface, lanIface + tagFor(lanIface));

    var vnIfs = (snap && snap.vnstat && Array.isArray(snap.vnstat.interfaces)) ? snap.vnstat.interfaces : [];
    vnIfs.forEach(function (entry) {
      if (!entry || !entry.name) return;
      add(entry.name, entry.name + tagFor(entry.name));
    });

    var peakIfs = peaksObj.interfaces || {};
    Object.keys(peakIfs).forEach(function (k) {
      add(k, k + tagFor(k));
    });

    return order.map(function (k) { return map[k]; });
  }

  function pickDefaultIface(snap) {
    var list = getAvailableInterfaces(snap);
    var vnIfs = (snap && snap.vnstat && Array.isArray(snap.vnstat.interfaces)) ? snap.vnstat.interfaces : [];
    var st = (snap && snap.state) || {};
    var wanCfg = st.wanConfig || {};
    var wanPhys = wanCfg.interface || '';
    var wanLogical = (wanCfg.vlanEnabled || wanCfg.mode === 'ont_vlan') && wanPhys
      ? (wanPhys + '.' + (wanCfg.vlanId || 35))
      : '';
    var wanIface = resolvePreferredWanIface(snap);

    var hasVnData = {};
    var inVn = {};
    vnIfs.forEach(function (e) {
      if (!e || !e.name || isIgnoredIface(e.name)) return;
      inVn[e.name] = true;
      if (e.traffic && e.traffic.total && (e.traffic.total.rx > 0 || e.traffic.total.tx > 0)) {
        hasVnData[e.name] = true;
      }
    });

    // Always prefer the active WAN uplink (ppp0 / eth1.35 / eth1 / swapped WAN) when present
    var wanPriority = [wanIface, wanLogical, wanPhys];
    for (var w = 0; w < wanPriority.length; w++) {
      var cand = wanPriority[w];
      if (cand && hasVnData[cand]) return cand;
    }
    for (var w2 = 0; w2 < wanPriority.length; w2++) {
      var cand2 = wanPriority[w2];
      if (cand2 && (inVn[cand2] || list.some(function (x) { return x.name === cand2; }))) return cand2;
    }
    for (var i = 0; i < list.length; i++) {
      if (hasVnData[list[i].name]) return list[i].name;
    }
    return (list[0] && list[0].name) || wanIface || 'eth0';
  }

  function getVnStatInterface(snap, ifaceName) {
    var vnIfs = (snap && snap.vnstat && Array.isArray(snap.vnstat.interfaces)) ? snap.vnstat.interfaces : [];
    for (var i = 0; i < vnIfs.length; i++) {
      if (vnIfs[i] && vnIfs[i].name === ifaceName) return vnIfs[i];
    }
    return null;
  }

  function computeTrafficSummary(vnEntry, peakSinceMs) {
    var now = new Date();
    var todayStr = now.getFullYear() + '-' + pad2(now.getMonth() + 1) + '-' + pad2(now.getDate());
    var curMonthStr = now.getFullYear() + '-' + pad2(now.getMonth() + 1);
    var curYear = now.getFullYear();

    var empty = { rx: 0, tx: 0, total: 0 };
    var out = {
      today: Object.assign({}, empty),
      week: Object.assign({}, empty),
      month: Object.assign({}, empty),
      year: Object.assign({}, empty),
      allTime: Object.assign({}, empty),
      weekDaysCount: 0,
      monthDaysElapsed: Math.max(1, now.getDate()),
      daysInMonth: new Date(now.getFullYear(), now.getMonth() + 1, 0).getDate(),
      monthProjectedBytes: 0,
      fiveMinPeakRxMbps: 0,
      fiveMinPeakTxMbps: 0,
      hours: [],
      days: [],
      months: [],
      topDays: []
    };

    if (!vnEntry || !vnEntry.traffic) return out;
    var tr = vnEntry.traffic;

    if (tr.total) {
      out.allTime.rx = Number(tr.total.rx || 0);
      out.allTime.tx = Number(tr.total.tx || 0);
      out.allTime.total = out.allTime.rx + out.allTime.tx;
    }

    var hours = Array.isArray(tr.hour) ? tr.hour.slice() : [];
    var days = Array.isArray(tr.day) ? tr.day.slice() : [];
    var months = Array.isArray(tr.month) ? tr.month.slice() : [];
    var years = Array.isArray(tr.year) ? tr.year.slice() : [];
    var topDays = Array.isArray(tr.top) ? tr.top.slice() : [];
    var fiveMins = Array.isArray(tr.fiveminute) ? tr.fiveminute : [];
    var cutoffMs = Number(peakSinceMs || 0);

    fiveMins.forEach(function (f) {
      if (cutoffMs > 0 && f && f.timestamp && (Number(f.timestamp) * 1000) < cutoffMs) {
        return;
      }
      var rxM = avgMbpsForBytes(f.rx, 300);
      var txM = avgMbpsForBytes(f.tx, 300);
      if (rxM > out.fiveMinPeakRxMbps) out.fiveMinPeakRxMbps = rxM;
      if (txM > out.fiveMinPeakTxMbps) out.fiveMinPeakTxMbps = txM;
    });

    days.sort(function (a, b) { return (a.timestamp || 0) - (b.timestamp || 0); });
    hours.sort(function (a, b) { return (a.timestamp || 0) - (b.timestamp || 0); });
    months.sort(function (a, b) { return (a.timestamp || 0) - (b.timestamp || 0); });

    // Today & Last 7 Days
    var sevenDaysAgo = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 6).getTime() / 1000;
    days.forEach(function (d) {
      var rx = Number(d.rx || 0);
      var tx = Number(d.tx || 0);
      var dk = dateKey(d.date);
      if (dk === todayStr) {
        out.today.rx += rx;
        out.today.tx += tx;
        out.today.total = out.today.rx + out.today.tx;
      }
      var ts = d.timestamp || (d.date ? new Date(d.date.year, d.date.month - 1, d.date.day).getTime() / 1000 : 0);
      if (ts >= sevenDaysAgo - 3600) {
        out.week.rx += rx;
        out.week.tx += tx;
        out.week.total = out.week.rx + out.week.tx;
        out.weekDaysCount += 1;
      }
    });

    // If today isn't in days[] yet (fresh boot), fall back to latest day if matching or sum today's hours
    if (out.today.total === 0 && hours.length) {
      hours.forEach(function (h) {
        if (dateKey(h.date) === todayStr) {
          out.today.rx += Number(h.rx || 0);
          out.today.tx += Number(h.tx || 0);
          out.today.total = out.today.rx + out.today.tx;
        }
      });
    }

    months.forEach(function (m) {
      if (monthKey(m.date) === curMonthStr) {
        out.month.rx = Number(m.rx || 0);
        out.month.tx = Number(m.tx || 0);
        out.month.total = out.month.rx + out.month.tx;
      }
    });
    if (out.month.total === 0 && out.week.total > 0) {
      out.month = Object.assign({}, out.week);
    }

    years.forEach(function (y) {
      if (y.date && y.date.year === curYear) {
        out.year.rx = Number(y.rx || 0);
        out.year.tx = Number(y.tx || 0);
        out.year.total = out.year.rx + out.year.tx;
      }
    });
    if (out.year.total === 0 && out.month.total > 0) {
      out.year = Object.assign({}, out.month);
    }

    var fracMonth = Math.max(1 / out.daysInMonth, (now.getDate() - 1 + now.getHours() / 24) / out.daysInMonth);
    out.monthProjectedBytes = out.month.total > 0 ? (out.month.total / fracMonth) : 0;

    out.hours = hours.slice(-24);
    out.days = days;
    out.months = months.slice(-12);
    out.topDays = topDays.slice(0, 6);

    return out;
  }

  function buildBarSeries(summary, range) {
    var now = new Date();
    var monthShort = getMonthShortNames();

    if (range === '24h') {
      var hourMap = {};
      (summary.hours || []).forEach(function (h) {
        if (!h || !h.date || !h.time) return;
        hourMap[dateKey(h.date) + ' ' + pad2(h.time.hour)] = h;
      });
      var hasAnyHour = Object.keys(hourMap).length > 0;
      if (!hasAnyHour) return [];
      var curHour = new Date(now.getFullYear(), now.getMonth(), now.getDate(), now.getHours(), 0, 0);
      var outH = [];
      for (var hi = 23; hi >= 0; hi--) {
        var dh = new Date(curHour.getTime() - hi * 3600000);
        var dStr = dh.getFullYear() + '-' + pad2(dh.getMonth() + 1) + '-' + pad2(dh.getDate());
        var hLbl = pad2(dh.getHours()) + ':00';
        var recH = hourMap[dStr + ' ' + pad2(dh.getHours())];
        var rxH = recH ? Number(recH.rx || 0) : 0;
        var txH = recH ? Number(recH.tx || 0) : 0;
        var totH = rxH + txH;
        outH.push({
          label: hLbl,
          fullLabel: dStr + ' ' + hLbl,
          a: rxH,
          b: txH,
          empty: !recH,
          meta: totH > 0 ? fmtSpeed(avgMbpsForBytes(totH, 3600)) : ''
        });
      }
      return outH;
    }

    if (range === '7d' || range === '30d') {
      var dayMap = {};
      (summary.days || []).forEach(function (d) {
        if (!d || !d.date) return;
        dayMap[dateKey(d.date)] = d;
      });
      if (!Object.keys(dayMap).length) return [];
      var span = range === '7d' ? 7 : 30;
      var todayMid = new Date(now.getFullYear(), now.getMonth(), now.getDate());
      var outD = [];
      for (var di = span - 1; di >= 0; di--) {
        var dd = new Date(todayMid.getFullYear(), todayMid.getMonth(), todayMid.getDate() - di);
        var keyD = dd.getFullYear() + '-' + pad2(dd.getMonth() + 1) + '-' + pad2(dd.getDate());
        var lblD = monthShort[dd.getMonth()] + ' ' + dd.getDate();
        var recD = dayMap[keyD];
        var rxD = recD ? Number(recD.rx || 0) : 0;
        var txD = recD ? Number(recD.tx || 0) : 0;
        var totD = rxD + txD;
        outD.push({
          label: lblD,
          fullLabel: keyD,
          a: rxD,
          b: txD,
          empty: !recD,
          meta: totD > 0 ? fmtSpeed(avgMbpsForBytes(totD, 86400)) : ''
        });
      }
      return outD;
    }

    var monthMap = {};
    (summary.months || []).forEach(function (m) {
      if (!m || !m.date) return;
      monthMap[monthKey(m.date)] = m;
    });
    if (!Object.keys(monthMap).length) return [];
    var outM = [];
    for (var mi = 11; mi >= 0; mi--) {
      var dm = new Date(now.getFullYear(), now.getMonth() - mi, 1);
      var keyM = dm.getFullYear() + '-' + pad2(dm.getMonth() + 1);
      var lblM = monthShort[dm.getMonth()] + ' ' + String(dm.getFullYear()).slice(-2);
      var fullM = monthShort[dm.getMonth()] + ' ' + dm.getFullYear();
      var recM = monthMap[keyM];
      var rxM = recM ? Number(recM.rx || 0) : 0;
      var txM = recM ? Number(recM.tx || 0) : 0;
      var totM = rxM + txM;
      var daysInM = new Date(dm.getFullYear(), dm.getMonth() + 1, 0).getDate();
      outM.push({
        label: lblM,
        fullLabel: fullM,
        a: rxM,
        b: txM,
        empty: !recM,
        meta: totM > 0 ? fmtSpeed(avgMbpsForBytes(totM, 86400 * daysInM)) : ''
      });
    }
    return outM;
  }

  function extractProtocolCounts(connsRes) {
    var flows = [];
    if (Array.isArray(connsRes)) flows = connsRes;
    else if (connsRes && Array.isArray(connsRes.flows)) flows = connsRes.flows;
    else if (connsRes && Array.isArray(connsRes.connections)) flows = connsRes.connections;

    var counts = { tcp: 0, udp: 0, icmp: 0, other: 0 };
    var bySrc = {};
    flows.forEach(function (f) {
      var p = String((f && (f.protocol || f.proto)) || '').toLowerCase();
      if (p === 'tcp') counts.tcp += 1;
      else if (p === 'udp') counts.udp += 1;
      else if (p.indexOf('icmp') === 0) counts.icmp += 1;
      else counts.other += 1;

      var src = (f && (f.src || f.source || f.src_ip)) || '';
      if (src && src.indexOf('127.') !== 0) {
        bySrc[src] = (bySrc[src] || 0) + 1;
      }
    });
    return { counts: counts, total: flows.length, bySrc: bySrc };
  }

  function extractDnsTrend(dnsStats) {
    var qArr = (dnsStats && Array.isArray(dnsStats.dns_queries)) ? dnsStats.dns_queries : [];
    var bArr = (dnsStats && Array.isArray(dnsStats.blocked_filtering)) ? dnsStats.blocked_filtering : [];
    var len = Math.max(qArr.length, bArr.length);
    if (!len) return [];

    var unit = String((dnsStats && dnsStats.time_units) || 'hours');
    var now = new Date();
    var monthShort = getMonthShortNames();
    var pts = [];
    for (var i = 0; i < len; i++) {
      var ago = len - 1 - i;
      var lbl = '';
      if (unit === 'days') {
        var dd = new Date(now.getTime() - ago * 86400000);
        lbl = monthShort[dd.getMonth()] + ' ' + dd.getDate();
      } else {
        var dh = new Date(now.getTime() - ago * 3600000);
        lbl = pad2(dh.getHours()) + ':00';
      }
      pts.push({
        label: lbl,
        a: Number(qArr[i] || 0),
        b: Number(bArr[i] || 0)
      });
    }
    return pts;
  }

  function extractTopClients(dnsStats, flowSummary) {
    var topClients = (dnsStats && Array.isArray(dnsStats.top_clients)) ? dnsStats.top_clients : [];
    var rows = [];
    if (topClients.length) {
      topClients.slice(0, 6).forEach(function (entry) {
        if (!entry || typeof entry !== 'object') return;
        var keys = Object.keys(entry);
        if (!keys.length) return;
        var client = keys[0];
        var cnt = Number(entry[client] || 0);
        var activeFlows = (flowSummary && flowSummary.bySrc && flowSummary.bySrc[client]) || 0;
        rows.push({
          label: client,
          sub: activeFlows > 0 ? tn('stats.flows_count', activeFlows, null, '{count} flow', '{count} flows') : '',
          value: cnt,
          formatted: tn('stats.queries_count', cnt, { count: fmtCount(cnt) }, '{count} query', '{count} queries'),
          color: 'var(--q-lan)'
        });
      });
    } else if (flowSummary && flowSummary.bySrc) {
      Object.keys(flowSummary.bySrc)
        .map(function (ip) { return { ip: ip, cnt: flowSummary.bySrc[ip] }; })
        .sort(function (a, b) { return b.cnt - a.cnt; })
        .slice(0, 6)
        .forEach(function (item) {
          rows.push({
            label: item.ip,
            value: item.cnt,
            formatted: tn('stats.flows_count', item.cnt, { count: fmtCount(item.cnt) }, '{count} flow', '{count} flows'),
            color: 'var(--q-lan)'
          });
        });
    }
    return rows;
  }

  function getPeakResetCutoffMs(snap, ifaceName) {
    var recs = (snap && snap.peaks && snap.peaks.interfaces) || {};
    var rec = recs[ifaceName] || {};
    var raw = rec.reset_at || (snap && snap.peaks && snap.peaks.since) || '';
    if (!raw) return 0;
    var ms = Date.parse(raw);
    return isNaN(ms) ? 0 : ms;
  }

  function getPeakEntry(snap, ifaceName, summary) {
    var recs = (snap && snap.peaks && snap.peaks.interfaces) || {};
    var rec = recs[ifaceName] || {};
    var wasReset = Boolean(rec.reset_at);
    var recPeakRx = Number(rec.peak_rx_mbps || 0);
    var recPeakTx = Number(rec.peak_tx_mbps || 0);
    var vnPeakRx = wasReset ? 0 : Number(summary && summary.fiveMinPeakRxMbps || 0);
    var vnPeakTx = wasReset ? 0 : Number(summary && summary.fiveMinPeakTxMbps || 0);
    var peakRx = Math.max(recPeakRx, vnPeakRx);
    var peakTx = Math.max(recPeakTx, vnPeakTx);
    return {
      liveRx: Number(rec.live_rx_mbps || 0),
      liveTx: Number(rec.live_tx_mbps || 0),
      peakRx: peakRx,
      peakTx: peakTx,
      peakRxAt: rec.peak_rx_at ? fmtIsoShort(rec.peak_rx_at) : (peakRx > 0 && vnPeakRx >= recPeakRx ? tr('stats.vnstat_5m_peak', 'vnStat 5m peak') : ''),
      peakTxAt: rec.peak_tx_at ? fmtIsoShort(rec.peak_tx_at) : (peakTx > 0 && vnPeakTx >= recPeakTx ? tr('stats.vnstat_5m_peak', 'vnStat 5m peak') : ''),
      rxBytes: Number(rec.rx_bytes || 0),
      txBytes: Number(rec.tx_bytes || 0),
      rxPackets: Number(rec.rx_packets || 0),
      txPackets: Number(rec.tx_packets || 0),
      since: rec.reset_at ? fmtIsoShort(rec.reset_at) : ((snap && snap.peaks && snap.peaks.since) ? fmtIsoShort(snap.peaks.since) : '')
    };
  }

  function renderLiveTelemetry() {
    if (!state.$root || !state.domReady || !state.data) return;
    var snap = state.data;
    var ifaces = getAvailableInterfaces(snap);
    var activeObj = ifaces.find(function (x) { return x.name === state.selectedIface; }) || { name: state.selectedIface, label: state.selectedIface };
    var vnEntry = getVnStatInterface(snap, state.selectedIface);
    var resetCutoff = getPeakResetCutoffMs(snap, state.selectedIface);
    var summary;
    if (state._summaryCache && state._summaryCache.vn === vnEntry && state._summaryCache.cutoff === resetCutoff) {
      summary = state._summaryCache.val;
    } else {
      summary = computeTrafficSummary(vnEntry, resetCutoff);
      state._summaryCache = { vn: vnEntry, cutoff: resetCutoff, val: summary };
    }
    var peak = getPeakEntry(snap, state.selectedIface, summary);
    var ov = snap.overview || {};
    var ovSys = (ov && ov.system) || {};
    var liveSys = (Hive.store && Hive.store.getState().system) || {};

    // Update Peak KPI Card in-place
    state.$root.find('#q-stat-kpi-peak').text(fmtSpeed(peak.peakRx));
    state.$root.find('#q-stat-kpi-peak-sub').text(tr('stats.peak_live_sub', { tx: fmtSpeed(peak.peakTx), rx: fmtSpeed(peak.liveRx) }, 'Peak ↑ {tx} · Live ↓ {rx}'));
    state.$root.find('#q-stat-kpi-peak-badge').text(peak.since ? tr('stats.since_date', { date: peak.since.slice(5, 10) }, 'Since {date}') : tr('stats.all_time', 'All-time'));

    // Update Dual Speedometer Gauges smoothly in-place (CSS arc + needle transitions)
    var linkMax = 1000;
    var ifaceObjs = (Hive.store && Hive.store.getState().interfaces) || (snap.state && snap.state.interfaces) || [];
    var wanPhys = (snap.state && snap.state.wanConfig && snap.state.wanConfig.interface) || '';
    var matchedIf = ifaceObjs.find(function (x) { return x && x.device === state.selectedIface; });
    if ((!matchedIf || !matchedIf.speed || !/\d/.test(String(matchedIf.speed))) && wanPhys && (state.selectedIface === 'ppp0' || state.selectedIface.indexOf(wanPhys + '.') === 0)) {
      matchedIf = ifaceObjs.find(function (x) { return x && x.device === wanPhys; }) || matchedIf;
    }
    if (matchedIf && matchedIf.speed) {
      var spM = String(matchedIf.speed).match(/(\d+(?:\.\d+)?)\s*(Gbps|Mbps)/i);
      if (spM) {
        var spNum = Number(spM[1]) * (spM[2].toLowerCase() === 'gbps' ? 1000 : 1);
        if (spNum >= 100) linkMax = spNum;
      }
    }

    Hive.charts.renderSpeedGauge(state.$root.find('#q-stat-gauge-rx'), {
      label: tr('stats.download', 'Download'),
      liveMbps: peak.liveRx,
      peakMbps: peak.peakRx,
      maxMbps: linkMax,
      peakAt: peak.peakRxAt,
      color: 'var(--q-primary)'
    });
    Hive.charts.renderSpeedGauge(state.$root.find('#q-stat-gauge-tx'), {
      label: tr('stats.upload', 'Upload'),
      liveMbps: peak.liveTx,
      peakMbps: peak.peakTx,
      maxMbps: linkMax,
      peakAt: peak.peakTxAt,
      color: 'var(--q-lan)'
    });

    // Update Hardware & Link Counters smoothly in-place using live SSE store + /system/overview
    var hasSseCpu = Boolean(liveSys.cpuSampled) && liveSys.cpuPercent !== undefined && liveSys.cpuPercent !== null;
    var loadFallbackCpu = (ovSys.load_avg && ovSys.cpu_cores)
      ? (Number(ovSys.load_avg[0] || 0) / Math.max(1, Number(ovSys.cpu_cores))) * 100
      : (Array.isArray(liveSys.loadAvg) && liveSys.cpuCores ? (Number(liveSys.loadAvg[0] || 0) / Math.max(1, Number(liveSys.cpuCores))) * 100 : 0);
    var cpuPct = Math.min(100, Math.max(0, Number(hasSseCpu ? liveSys.cpuPercent : loadFallbackCpu)));

    var memTotalMb = Number(ovSys.mem_total_mb || liveSys.memTotalMb || 0);
    var memUsedMb = Number(ovSys.mem_used_mb || liveSys.memUsedMb || 0);
    var memPct = memTotalMb > 0 ? Math.min(100, Math.max(0, (memUsedMb / memTotalMb) * 100)) : 0;
    var tempC = (ovSys.cpu_temp_c !== undefined && ovSys.cpu_temp_c !== null)
      ? Number(ovSys.cpu_temp_c)
      : ((liveSys.cpuTempC !== undefined && liveSys.cpuTempC !== null) ? Number(liveSys.cpuTempC) : null);
    var tempPct = tempC !== null ? Math.min(100, Math.max(0, (tempC / 85) * 100)) : 0;
    var uptimeSec = Number(ovSys.uptime_seconds || liveSys.uptimeSeconds || 0);
    var cpuColor = cpuPct >= 80 ? 'var(--q-danger)' : 'var(--q-primary)';
    var memColor = memPct >= 85 ? 'var(--q-warning)' : 'var(--q-lan)';
    var tempColor = tempC >= 70 ? 'var(--q-danger)' : tempC >= 55 ? 'var(--q-warning)' : 'var(--q-success)';
    var cpuBarW = cpuPct > 0 ? Math.max(2, cpuPct) : 0;
    var memBarW = memPct > 0 ? Math.max(2, memPct) : 0;
    var memLabel = memTotalMb > 0 ? (memPct.toFixed(1) + '% (' + Math.round(memUsedMb) + ' / ' + Math.round(memTotalMb) + ' MB)') : '0.0%';

    var $hw = state.$root.find('#q-stat-hw-panel');
    if (!$hw.find('[data-q-hw-cpu-val]').length) {
      $hw.html(
        '<div class="q-stat-meter-row">' +
        '  <div class="q-stat-meter-head"><span>' + esc(tr('stats.hw_cpu_util', 'CPU Utilization')) + '</span><strong class="q-mono" data-q-hw-cpu-val></strong></div>' +
        '  <div class="q-hbar-track"><div class="q-hbar-fill" data-q-hw-cpu-bar></div></div>' +
        '</div>' +
        '<div class="q-stat-meter-row">' +
        '  <div class="q-stat-meter-head"><span>' + esc(tr('stats.hw_mem_usage', 'Memory Usage')) + '</span><strong class="q-mono" data-q-hw-mem-val></strong></div>' +
        '  <div class="q-hbar-track"><div class="q-hbar-fill" data-q-hw-mem-bar></div></div>' +
        '</div>' +
        '<div class="q-stat-meter-row">' +
        '  <div class="q-stat-meter-head"><span>' + esc(tr('stats.hw_soc_thermal', 'SoC Thermal')) + '</span><strong class="q-mono" data-q-hw-temp-val></strong></div>' +
        '  <div class="q-hbar-track"><div class="q-hbar-fill" data-q-hw-temp-bar></div></div>' +
        '</div>' +
        '<div class="q-kv-list" style="margin-top:var(--q-space-4);padding-top:var(--q-space-3);border-top:1px solid var(--q-border-subtle);">' +
        '  <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('stats.hw_uptime', 'System Uptime')) + '</span><span class="q-kv-value q-mono" data-q-hw-uptime></span></div>' +
        '  <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('stats.hw_active_iface', 'Active Interface')) + '</span><span class="q-kv-value q-mono" data-q-hw-iface></span></div>' +
        '  <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('stats.hw_boot_rxtx', 'Boot RX / TX')) + '</span><span class="q-kv-value q-mono" data-q-hw-bytes></span></div>' +
        '  <div class="q-kv-row"><span class="q-kv-label">' + esc(tr('stats.hw_pkts_rxtx', 'Packets RX / TX')) + '</span><span class="q-kv-value q-mono" data-q-hw-pkts></span></div>' +
        '</div>'
      );
    }
    $hw.find('[data-q-hw-cpu-val]').text(cpuPct.toFixed(1) + '%');
    $hw.find('[data-q-hw-cpu-bar]').css({ width: cpuBarW.toFixed(1) + '%', background: cpuColor });
    $hw.find('[data-q-hw-mem-val]').text(memLabel);
    $hw.find('[data-q-hw-mem-bar]').css({ width: memBarW.toFixed(1) + '%', background: memColor });
    $hw.find('[data-q-hw-temp-val]').text(tempC !== null && tempC !== undefined ? (Number(tempC).toFixed(1) + ' °C') : 'N/A');
    $hw.find('[data-q-hw-temp-bar]').css({ width: tempPct.toFixed(1) + '%', background: tempColor });
    $hw.find('[data-q-hw-uptime]').text(Hive.format.uptime(uptimeSec));
    $hw.find('[data-q-hw-iface]').text(activeObj.label);
    $hw.find('[data-q-hw-bytes]').text('↓ ' + fmtBytes(peak.rxBytes) + ' · ↑ ' + fmtBytes(peak.txBytes));
    $hw.find('[data-q-hw-pkts]').text(fmtCount(peak.rxPackets) + ' / ' + fmtCount(peak.txPackets));
  }

  function renderAll() {
    if (!state.$root || !state.domReady || !state.data || !Hive.charts) return;
    var snap = state.data;
    var ifaces = getAvailableInterfaces(snap);
    if (!state.selectedIface || !ifaces.some(function (x) { return x.name === state.selectedIface; })) {
      state.selectedIface = pickDefaultIface(snap);
    }

    // Sync interface dropdown menu only when interface list changes
    var $dd = state.$root.find('#q-stat-iface-dd');
    var ifaceSig = ifaces.map(function (it) { return it.name + ':' + it.label; }).join('|');
    if ($dd.attr('data-iface-sig') !== ifaceSig) {
      $dd.attr('data-iface-sig', ifaceSig);
      var menuHtml = ifaces.map(function (it) {
        return '<div class="item' + (it.name === state.selectedIface ? ' active selected' : '') + '" data-value="' + esc(it.name) + '">' + esc(it.label) + '</div>';
      }).join('');
      $dd.find('.menu').html(menuHtml || '<div class="item active selected" data-value="eth0">eth0</div>');
      if (typeof $dd.dropdown === 'function') $dd.dropdown('refresh');
    }
    var activeObj = ifaces.find(function (x) { return x.name === state.selectedIface; }) || { name: state.selectedIface, label: state.selectedIface };
    $dd.find('.text').text(activeObj.label);
    $dd.find('input[type="hidden"]').val(activeObj.name);

    var vnEntry = getVnStatInterface(snap, state.selectedIface);
    var resetCutoff = getPeakResetCutoffMs(snap, state.selectedIface);
    var summary;
    if (state._summaryCache && state._summaryCache.vn === vnEntry && state._summaryCache.cutoff === resetCutoff) {
      summary = state._summaryCache.val;
    } else {
      summary = computeTrafficSummary(vnEntry, resetCutoff);
      state._summaryCache = { vn: vnEntry, cutoff: resetCutoff, val: summary };
    }
    var dns = snap.dnsStats || {};
    var flowSum = extractProtocolCounts(snap.connections);

    // 1. Top KPI Cards (Today / Weekly / Monthly)
    var avgDailyWeek = summary.weekDaysCount > 0 ? (summary.week.total / summary.weekDaysCount) : 0;
    var todayDiff = avgDailyWeek > 0 ? (((summary.today.total - avgDailyWeek) / avgDailyWeek) * 100) : 0;
    var todayTrendTxt = avgDailyWeek > 0
      ? tr('stats.vs_7d_avg', { pct: (todayDiff >= 0 ? '+' : '') + todayDiff.toFixed(0) }, '{pct}% vs 7d avg')
      : tr('stats.collecting_baseline', 'Collecting baseline');

    state.$root.find('#q-stat-kpi-today').text(fmtBytes(summary.today.total));
    state.$root.find('#q-stat-kpi-today-sub').html('↓ ' + esc(fmtBytes(summary.today.rx)) + ' · ↑ ' + esc(fmtBytes(summary.today.tx)));
    state.$root.find('#q-stat-kpi-today-badge').text(todayTrendTxt);

    state.$root.find('#q-stat-kpi-week').text(fmtBytes(summary.week.total));
    state.$root.find('#q-stat-kpi-week-sub').html('↓ ' + esc(fmtBytes(summary.week.rx)) + ' · ↑ ' + esc(fmtBytes(summary.week.tx)));
    state.$root.find('#q-stat-kpi-week-badge').text(tr('stats.per_day_avg', { rate: fmtBytes(avgDailyWeek) }, '{rate}/day avg'));

    state.$root.find('#q-stat-kpi-month').text(fmtBytes(summary.month.total));
    state.$root.find('#q-stat-kpi-month-sub').html('↓ ' + esc(fmtBytes(summary.month.rx)) + ' · ↑ ' + esc(fmtBytes(summary.month.tx)));
    state.$root.find('#q-stat-kpi-month-badge').text(summary.monthProjectedBytes > 0 ? tr('stats.est_volume', { val: fmtBytes(summary.monthProjectedBytes) }, 'Est. {val}') : tr('stats.this_month', 'This month'));

    // 2. Grouped Bar Chart (24h / 7 Days / 30 Days / 12 Months) — smooth in-place morph
    var bars = buildBarSeries(summary, state.range);
    var periodRx = 0;
    var periodTx = 0;
    var recordedSlots = 0;
    bars.forEach(function (b) {
      periodRx += b.a;
      periodTx += b.b;
      if (!b.empty) recordedSlots += 1;
    });
    var rangeSubtitleMap = {
      '24h': tn('stats.range_sub_24h', recordedSlots, null, 'Last 24 hours · {count} of 24 hourly slot recorded', 'Last 24 hours · {count} of 24 hourly slots recorded'),
      '7d': tn('stats.range_sub_7d', recordedSlots, null, 'Last 7 days · {count} of 7 day recorded', 'Last 7 days · {count} of 7 days recorded'),
      '30d': tn('stats.range_sub_30d', recordedSlots, null, 'Last 30 days · {count} of 30 day recorded', 'Last 30 days · {count} of 30 days recorded'),
      '12m': tn('stats.range_sub_12m', recordedSlots, null, 'Last 12 months · {count} of 12 month recorded', 'Last 12 months · {count} of 12 months recorded')
    };
    state.$root.find('#q-stat-usage-subtitle').text(rangeSubtitleMap[state.range] || tr('stats.usage_fallback_sub', 'Persistent vnStat download vs. upload usage.'));

    Hive.charts.renderGroupedBars(state.$root.find('#q-stat-usage-chart'), bars, {
      labelA: tr('stats.download_rx', 'Download (RX)'),
      labelB: tr('stats.upload_tx', 'Upload (TX)'),
      colorA: 'var(--q-primary)',
      colorB: 'var(--q-lan)',
      unit: 'bytes',
      ariaLabel: tr('stats.usage_chart_aria', 'Download and upload traffic usage history'),
      emptyText: tr('stats.vnstat_collecting', { iface: state.selectedIface }, 'vnStat is collecting initial samples for {iface}. Check back in a few minutes.')
    });

    state.$root.find('#q-stat-period-rx').text(fmtBytes(periodRx));
    state.$root.find('#q-stat-period-tx').text(fmtBytes(periodTx));
    state.$root.find('#q-stat-period-tot').text(fmtBytes(periodRx + periodTx));
    state.$root.find('#q-stat-iface-tag').text(activeObj.label);

    // 3. Live Peak Gauges & Hardware Counters (smooth in-place updates)
    renderLiveTelemetry();

    // 4. Donut Charts (RX vs TX Split + Active Connection Protocols) — smooth in-place arc transitions
    var splitRx = periodRx > 0 ? periodRx : summary.allTime.rx;
    var splitTx = periodTx > 0 ? periodTx : summary.allTime.tx;
    var rangeLblMap = {
      '24h': tr('stats.donut_24h_total', '24H TOTAL'),
      '7d': tr('stats.donut_7d_total', '7D TOTAL'),
      '30d': tr('stats.donut_30d_total', '30D TOTAL'),
      '12m': tr('stats.donut_12m_total', '12M TOTAL')
    };
    Hive.charts.renderDonut(state.$root.find('#q-stat-donut-ratio'), [
      { label: tr('stats.download_rx', 'Download (RX)'), value: splitRx, color: 'var(--q-primary)', formatted: fmtBytes(splitRx) },
      { label: tr('stats.upload_tx', 'Upload (TX)'), value: splitTx, color: 'var(--q-lan)', formatted: fmtBytes(splitTx) }
    ], {
      centerValue: fmtBytes(splitRx + splitTx),
      centerLabel: rangeLblMap[state.range] || tr('stats.donut_total', 'TOTAL'),
      formatValue: fmtBytes,
      ariaLabel: tr('stats.donut_ratio_aria', 'Download versus upload share')
    });

    Hive.charts.renderDonut(state.$root.find('#q-stat-donut-proto'), [
      { label: 'TCP', value: flowSum.counts.tcp, color: 'var(--q-primary)', formatted: fmtCount(flowSum.counts.tcp) },
      { label: 'UDP', value: flowSum.counts.udp, color: 'var(--q-lan)', formatted: fmtCount(flowSum.counts.udp) },
      { label: 'ICMP', value: flowSum.counts.icmp, color: 'var(--q-success)', formatted: fmtCount(flowSum.counts.icmp) },
      { label: tr('stats.proto_other', 'Other'), value: flowSum.counts.other, color: 'var(--q-vpn)', formatted: fmtCount(flowSum.counts.other) }
    ], {
      centerValue: fmtCount(flowSum.total),
      centerLabel: tr('stats.donut_active_flows', 'ACTIVE FLOWS'),
      ariaLabel: tr('stats.donut_proto_aria', 'Active connections protocol breakdown'),
      emptyText: tr('stats.donut_proto_empty', 'No active tracked network sessions.')
    });

    // 5. Dual-Series Area Chart (DNS Queries vs Blocked Ads/Trackers) — smooth rAF path morph
    var totalQ = Number(dns.num_dns_queries || 0);
    var blockedQ = Number(dns.num_blocked_filtering || 0);
    var blkPct = totalQ > 0 ? ((blockedQ / totalQ) * 100).toFixed(1) : '0.0';
    var avgMs = (Number(dns.avg_processing_time || 0) * 1000).toFixed(1);

    state.$root.find('#q-stat-dns-total').text(fmtCount(totalQ));
    state.$root.find('#q-stat-dns-blocked').text(fmtCount(blockedQ) + ' (' + blkPct + '%)');
    state.$root.find('#q-stat-dns-latency').text(avgMs + ' ms');

    var dnsPts = extractDnsTrend(dns);
    Hive.charts.renderDualArea(state.$root.find('#q-stat-dns-chart'), dnsPts, {
      labelA: tr('stats.dns_total_queries', 'Total DNS Queries'),
      labelB: tr('stats.dns_blocked_ads', 'Blocked Ads & Trackers'),
      colorA: 'var(--q-lan)',
      colorB: 'var(--q-danger)',
      showRatio: true,
      ariaLabel: tr('stats.dns_chart_aria', 'DNS queries versus blocked ads trend'),
      emptyText: tr('stats.dns_chart_empty', 'NetBee DNS query history is empty or disabled.')
    });

    // 6. Ranked Horizontal Comparison Bars (Top Busiest Days & Top Clients) — smooth in-place width updates
    var topDayItems = summary.topDays.map(function (d, idx) {
      var tot = Number(d.rx || 0) + Number(d.tx || 0);
      return {
        label: d.date ? dateKey(d.date) : tr('stats.day_rank', { n: idx + 1 }, 'Day #{n}'),
        sub: '↓ ' + fmtBytes(d.rx) + ' · ↑ ' + fmtBytes(d.tx),
        value: tot,
        formatted: fmtBytes(tot),
        color: idx === 0 ? 'var(--q-primary)' : 'var(--q-accent)'
      };
    });
    Hive.charts.renderHorizontalBars(state.$root.find('#q-stat-top-days'), topDayItems, {
      emptyText: tr('stats.top_days_empty', 'No completed traffic days recorded in vnStat yet.')
    });

    var topClientItems = extractTopClients(dns, flowSum);
    Hive.charts.renderHorizontalBars(state.$root.find('#q-stat-top-clients'), topClientItems, {
      defaultColor: 'var(--q-lan)',
      emptyText: tr('stats.top_clients_empty', 'No client activity recorded yet.')
    });

    // 7. Written Traffic Accounting Ledger Table
    var now = new Date();
    var monthShort = getMonthShortNames();
    var elapsedTodaySec = Math.max(60, now.getHours() * 3600 + now.getMinutes() * 60 + now.getSeconds());
    var ledgerRows = [
      { label: tr('stats.period_today', 'Today'), sub: tr('stats.since_midnight', 'Since 00:00'), bucket: summary.today, secs: elapsedTodaySec },
      { label: tr('stats.period_7d', 'Last 7 Days'), sub: tn('stats.active_days_count', summary.weekDaysCount || 1, null, '{count} active day', '{count} active days'), bucket: summary.week, secs: Math.max(1, summary.weekDaysCount) * 86400 },
      { label: tr('stats.period_month', 'This Month'), sub: monthShort[now.getMonth()] + ' ' + now.getFullYear(), bucket: summary.month, secs: Math.max(1, summary.monthDaysElapsed) * 86400 },
      { label: tr('stats.period_year', 'This Year'), sub: String(now.getFullYear()), bucket: summary.year, secs: Math.max(1, Math.floor((now - new Date(now.getFullYear(), 0, 1)) / 1000)) },
      { label: tr('stats.period_all_time', 'All-Time Total'), sub: vnEntry && vnEntry.created && vnEntry.created.date ? tr('stats.since_date', { date: dateKey(vnEntry.created.date) }, 'Since {date}') : tr('stats.persistent_vnstat_db', 'Persistent vnStat DB'), bucket: summary.allTime, secs: 0 }
    ];

    var ledgerHtml = ledgerRows.map(function (r) {
      var rxPct = r.bucket.total > 0 ? ((r.bucket.rx / r.bucket.total) * 100).toFixed(0) : '0';
      var avgStr = r.secs > 0 ? fmtSpeed(avgMbpsForBytes(r.bucket.total, r.secs)) : '—';
      return (
        '<tr>' +
        '  <td><strong>' + esc(r.label) + '</strong><span class="q-rule-desc">' + esc(r.sub) + '</span></td>' +
        '  <td class="q-mono">' + esc(fmtBytes(r.bucket.rx)) + '</td>' +
        '  <td class="q-mono">' + esc(fmtBytes(r.bucket.tx)) + '</td>' +
        '  <td class="q-mono"><strong>' + esc(fmtBytes(r.bucket.total)) + '</strong></td>' +
        '  <td class="q-mono q-text-secondary">' + esc(avgStr) + '</td>' +
        '  <td class="q-mono q-text-muted">' + rxPct + '% ↓ / ' + (100 - Number(rxPct)) + '% ↑</td>' +
        '</tr>'
      );
    }).join('');
    state.$root.find('#q-stat-ledger-tbody').html(ledgerHtml);
  }

  function refreshSnapshot(silent) {
    if (!state.$root || state.refreshInFlight) return Promise.resolve();
    state.refreshInFlight = true;
    var seq = state.mountSeq;
    var $btn = state.domReady ? state.$root.find('#q-stat-refresh-btn') : $();
    if (!silent && $btn.length) $btn.addClass('loading disabled');
    return Hive.services.statistics
      .getSnapshot()
      .then(function (snap) {
        if (!state.$root || state.mountSeq !== seq) return;
        state.data = snap;
        if (Hive.charts) {
          if (!state.domReady) initializeDom(state.$root);
          renderAll();
        }
      })
      .catch(function (err) {
        if (!state.$root || state.mountSeq !== seq) return;
        if (!state.domReady && !state.data) {
          Hive.ui.renderErrorState(state.$root, {
            title: tr('stats.load_error_title', 'Failed to Load Statistics'),
            message: (err && err.message) || tr('stats.load_error_msg', 'Could not load vnStat traffic and speed telemetry.'),
            onRetry: function () { mount(state.$root); }
          });
          return;
        }
        if (!silent) {
          Hive.ui.notify({ title: tr('stats.refresh_error_title', 'Statistics Refresh Failed'), message: (err && err.message) || tr('stats.refresh_error_msg', 'Could not load telemetry.'), type: 'error' });
        }
      })
      .then(function () {
        state.refreshInFlight = false;
        if (state.$root && state.domReady && !silent) {
          state.$root.find('#q-stat-refresh-btn').removeClass('loading disabled');
        }
      });
  }

  function pollLiveTick() {
    if (document.hidden || !state.$root || !state.domReady || !state.liveEnabled || !state.data || state.refreshInFlight) return;
    var seq = state.mountSeq;
    state.pollTickCount += 1;
    // Every 15 ticks (~60s), smoothly refresh full vnStat/DNS/flow snapshot in background
    if (state.pollTickCount % 15 === 0) {
      refreshSnapshot(true);
      return;
    }
    // Every 4s, update ONLY live speed gauges, peak KPI & hardware meters smoothly in-place
    Hive.services.statistics.getLivePeaks().then(function (res) {
      if (!state.$root || !state.domReady || state.mountSeq !== seq || !state.data || !res) return;
      state.data.peaks = res.peaks || state.data.peaks;
      state.data.overview = res.overview || state.data.overview;
      renderLiveTelemetry();
    }).catch(function () {
      // Ignore transient poll errors
    });
  }

  function startPolling() {
    stopPolling();
    state.pollTimer = window.setInterval(pollLiveTick, 4000);
  }

  function stopPolling() {
    if (state.pollTimer) {
      window.clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
  }

  function buildSkeletonHtml() {
    return (
      '<div class="q-page-header">' +
      '  <div>' +
      '    <h1 class="q-page-title">' + esc(tr('stats.title', 'Statistics')) + '</h1>' +
      '    <p class="q-page-subtitle">' + esc(tr('stats.subtitle', 'Track daily, weekly, and monthly bandwidth usage, peak speeds, DNS activity, and hardware load.')) + '</p>' +
      '  </div>' +
      '  <div class="q-page-actions">' +
      '    <div class="ui selection dropdown" id="q-stat-iface-dd" data-q-manual-init style="min-width:160px;">' +
      '      <input type="hidden" value="">' +
      '      <i class="dropdown icon"></i>' +
      '      <div class="text">WAN</div>' +
      '      <div class="menu"></div>' +
      '    </div>' +
      '    <button type="button" class="ui small secondary button" id="q-stat-live-btn" aria-pressed="' + String(state.liveEnabled) + '"><span class="q-status-dot ' + (state.liveEnabled ? 'is-success' : '') + '" id="q-stat-live-dot" style="margin-right:2px;"></span><span>' + esc(state.liveEnabled ? tr('stats.live_on', 'Live: On') : tr('stats.live_off', 'Live: Off')) + '</span></button>' +
      '    <button type="button" class="ui small secondary button" id="q-stat-refresh-btn"><i data-lucide="refresh-cw" class="q-icon q-icon-sm"></i><span>' + esc(tr('common.refresh', 'Refresh')) + '</span></button>' +
      '  </div>' +
      '</div>' +

      // Row 1: 4 Written + Visual KPI Summary Cards
      '<div class="q-kpi-grid">' +
      '  <div class="q-kpi-card">' +
      '    <div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('stats.kpi_today', "Today's Traffic")) + '</span><span class="q-kpi-icon"><i data-lucide="calendar" class="q-icon q-icon-sm"></i></span></div>' +
      '    <div class="q-kpi-value" id="q-stat-kpi-today">0 B</div>' +
      '    <div class="q-kpi-sub"><span class="q-mono" id="q-stat-kpi-today-sub">↓ 0 B · ↑ 0 B</span><span class="ui mini label q-mono" id="q-stat-kpi-today-badge">—</span></div>' +
      '  </div>' +
      '  <div class="q-kpi-card">' +
      '    <div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('stats.kpi_week', 'Last 7 Days (Weekly)')) + '</span><span class="q-kpi-icon"><i data-lucide="bar-chart-3" class="q-icon q-icon-sm"></i></span></div>' +
      '    <div class="q-kpi-value" id="q-stat-kpi-week">0 B</div>' +
      '    <div class="q-kpi-sub"><span class="q-mono" id="q-stat-kpi-week-sub">↓ 0 B · ↑ 0 B</span><span class="ui mini label q-mono" id="q-stat-kpi-week-badge">—</span></div>' +
      '  </div>' +
      '  <div class="q-kpi-card">' +
      '    <div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('stats.kpi_month', 'This Month (Monthly)')) + '</span><span class="q-kpi-icon"><i data-lucide="trending-up" class="q-icon q-icon-sm"></i></span></div>' +
      '    <div class="q-kpi-value" id="q-stat-kpi-month">0 B</div>' +
      '    <div class="q-kpi-sub"><span class="q-mono" id="q-stat-kpi-month-sub">↓ 0 B · ↑ 0 B</span><span class="ui mini label q-mono" id="q-stat-kpi-month-badge">—</span></div>' +
      '  </div>' +
      '  <div class="q-kpi-card">' +
      '    <div class="q-kpi-head"><span class="q-kpi-label">' + esc(tr('stats.kpi_peak', 'Peak Download Speed')) + '</span><span class="q-kpi-icon"><i data-lucide="trophy" class="q-icon q-icon-sm"></i></span></div>' +
      '    <div class="q-kpi-value" id="q-stat-kpi-peak">0 Mbps</div>' +
      '    <div class="q-kpi-sub"><span class="q-mono" id="q-stat-kpi-peak-sub">' + esc(tr('stats.kpi_peak_init', 'Peak ↑ 0 Mbps')) + '</span><span class="ui mini label q-mono" id="q-stat-kpi-peak-badge">—</span></div>' +
      '  </div>' +
      '</div>' +

      // Row 2: Grouped Vertical Bar Chart + Semi-Circular Radial Speedometer Gauges
      '<div class="q-overview-grid">' +
      '  <div class="q-span-8">' +
      '    <div class="q-card q-stat-fill-card">' +
      '      <div class="q-card-header">' +
      '        <div>' +
      '          <h2 class="q-card-title"><i data-lucide="bar-chart-2" class="q-icon q-text-accent"></i><span>' + esc(tr('stats.usage_title', 'Bandwidth Usage History')) + '</span> <span class="ui mini label q-mono" id="q-stat-iface-tag">WAN</span></h2>' +
      '          <p class="q-card-subtitle" id="q-stat-usage-subtitle">' + esc(tr('stats.usage_subtitle', 'Persistent vnStat download vs. upload usage grouped across hourly, daily, and monthly intervals.')) + '</p>' +
      '        </div>' +
      '        <div class="ui small buttons" id="q-stat-range-group" role="group" aria-label="' + esc(tr('stats.range_group_aria', 'Usage history timeframe')) + '">' +
      '          <button type="button" class="ui button' + (state.range === '24h' ? ' active' : '') + '" data-range="24h">' + esc(tr('stats.range_24h', '24h')) + '</button>' +
      '          <button type="button" class="ui button' + (state.range === '7d' ? ' active' : '') + '" data-range="7d">' + esc(tr('stats.range_7d', '7 Days')) + '</button>' +
      '          <button type="button" class="ui button' + (state.range === '30d' ? ' active' : '') + '" data-range="30d">' + esc(tr('stats.range_30d', '30 Days')) + '</button>' +
      '          <button type="button" class="ui button' + (state.range === '12m' ? ' active' : '') + '" data-range="12m">' + esc(tr('stats.range_12m', '12 Months')) + '</button>' +
      '        </div>' +
      '      </div>' +
      '      <div id="q-stat-usage-chart" class="q-stat-chart-grow"></div>' +
      '      <div class="q-chart-legend">' +
      '        <span class="q-legend-item"><span class="q-legend-dot is-rx"></span> ' + esc(tr('stats.download', 'Download')) + ': <strong class="q-mono" id="q-stat-period-rx">0 B</strong></span>' +
      '        <span class="q-legend-item"><span class="q-legend-dot is-tx"></span> ' + esc(tr('stats.upload', 'Upload')) + ': <strong class="q-mono" id="q-stat-period-tx">0 B</strong></span>' +
      '        <span class="q-legend-item q-text-muted">' + esc(tr('stats.period_total', 'Period Total')) + ': <strong class="q-mono" id="q-stat-period-tot">0 B</strong></span>' +
      '      </div>' +
      '    </div>' +
      '  </div>' +

      '  <div class="q-span-4">' +
      '    <div class="q-card q-stat-fill-card">' +
      '      <div class="q-card-header">' +
      '        <div>' +
      '          <h2 class="q-card-title"><i data-lucide="gauge" class="q-icon q-text-accent"></i><span>' + esc(tr('stats.peaks_title', 'Peak & Live Speeds')) + '</span></h2>' +
      '          <p class="q-card-subtitle">' + esc(tr('stats.peaks_subtitle', 'All-time maximum download & upload throughput')) + '</p>' +
      '        </div>' +
      '        <button type="button" class="ui mini basic button" id="q-stat-reset-peaks-btn" title="' + esc(tr('stats.reset_peaks_title', 'Reset recorded speed peaks')) + '"><i data-lucide="rotate-ccw" class="q-icon q-icon-sm"></i><span>' + esc(tr('stats.reset', 'Reset')) + '</span></button>' +
      '      </div>' +
      '      <div class="q-stat-gauges-stack">' +
      '        <div id="q-stat-gauge-rx" class="q-stat-gauge-box"></div>' +
      '        <div id="q-stat-gauge-tx" class="q-stat-gauge-box"></div>' +
      '      </div>' +
      '    </div>' +
      '  </div>' +

      // Row 3: Donut Charts (Traffic Split + Protocol Mix) + Dual-Series Area Chart (DNS & AdBlock Trend)
      '  <div class="q-span-4 q-overview-stack">' +
      '    <div class="q-card">' +
      '      <div class="q-card-header" style="margin-bottom:var(--q-space-3);">' +
      '        <div><h2 class="q-card-title"><i data-lucide="pie-chart" class="q-icon q-text-accent"></i><span>' + esc(tr('stats.ratio_title', 'Download vs. Upload Split')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('stats.ratio_subtitle', 'Directional bandwidth share for selected window')) + '</p></div>' +
      '      </div>' +
      '      <div id="q-stat-donut-ratio"></div>' +
      '    </div>' +
      '    <div class="q-card">' +
      '      <div class="q-card-header" style="margin-bottom:var(--q-space-3);">' +
      '        <div><h2 class="q-card-title"><i data-lucide="layers" class="q-icon q-text-accent"></i><span>' + esc(tr('stats.proto_title', 'Live Protocol Distribution')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('stats.proto_subtitle', 'Current conntrack sessions by transport protocol')) + '</p></div>' +
      '      </div>' +
      '      <div id="q-stat-donut-proto"></div>' +
      '    </div>' +
      '  </div>' +

      '  <div class="q-span-8">' +
      '    <div class="q-card q-stat-fill-card">' +
      '      <div class="q-card-header">' +
      '        <div>' +
      '          <h2 class="q-card-title"><i data-lucide="shield-ban" class="q-icon q-text-accent"></i><span>' + esc(tr('stats.dns_title', 'DNS Queries & Ad-Blocking Trend')) + '</span></h2>' +
      '          <p class="q-card-subtitle">' + esc(tr('stats.dns_subtitle', 'NetBee DNS query volume vs. blocked trackers and advertisements over time.')) + '</p>' +
      '        </div>' +
      '        <div class="q-stat-inline-chips">' +
      '          <span class="ui mini label q-mono">' + esc(tr('stats.dns_chip_queries', 'Queries:')) + ' <strong id="q-stat-dns-total">0</strong></span>' +
      '          <span class="ui mini label q-mono q-status-danger">' + esc(tr('stats.dns_chip_blocked', 'Blocked:')) + ' <strong id="q-stat-dns-blocked">0</strong></span>' +
      '          <span class="ui mini label q-mono">' + esc(tr('stats.dns_chip_avg', 'Avg:')) + ' <strong id="q-stat-dns-latency">0 ms</strong></span>' +
      '        </div>' +
      '      </div>' +
      '      <div id="q-stat-dns-chart" class="q-stat-chart-grow"></div>' +
      '      <div class="q-chart-legend">' +
      '        <span class="q-legend-item"><span class="q-legend-dot is-tx"></span> ' + esc(tr('stats.dns_total_queries', 'Total DNS Queries')) + '</span>' +
      '        <span class="q-legend-item"><span class="q-legend-dot" style="background:var(--q-danger);"></span> ' + esc(tr('stats.dns_blocked_ads', 'Blocked Ads & Trackers')) + '</span>' +
      '      </div>' +
      '    </div>' +
      '  </div>' +

      // Row 4: Horizontal Ranked Comparison Bars (Busiest Days + Top Active Clients)
      '  <div class="q-span-6">' +
      '    <div class="q-card q-stat-fill-card">' +
      '      <div class="q-card-header">' +
      '        <div><h2 class="q-card-title"><i data-lucide="flame" class="q-icon q-text-accent"></i><span>' + esc(tr('stats.busiest_days_title', 'Busiest Traffic Days')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('stats.busiest_days_subtitle', 'Highest-volume days recorded on the selected interface')) + '</p></div>' +
      '      </div>' +
      '      <div id="q-stat-top-days"></div>' +
      '    </div>' +
      '  </div>' +

      '  <div class="q-span-6">' +
      '    <div class="q-card q-stat-fill-card">' +
      '      <div class="q-card-header">' +
      '        <div><h2 class="q-card-title"><i data-lucide="globe" class="q-icon q-text-accent"></i><span>' + esc(tr('stats.top_clients_title', 'Most Active Clients')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('stats.top_clients_subtitle', 'Top LAN devices ranked by DNS queries and active sessions')) + '</p></div>' +
      '      </div>' +
      '      <div id="q-stat-top-clients"></div>' +
      '    </div>' +
      '  </div>' +

      // Row 5: Written Accounting Ledger Table + Live Hardware & Packet Telemetry
      '  <div class="q-span-7">' +
      '    <div class="q-card q-stat-fill-card">' +
      '      <div class="q-card-header">' +
      '        <div><h2 class="q-card-title"><i data-lucide="clock" class="q-icon q-text-accent"></i><span>' + esc(tr('stats.ledger_title', 'Traffic Accounting Summary')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('stats.ledger_subtitle', 'Written cumulative breakdown across daily, weekly, monthly, yearly, and all-time windows.')) + '</p></div>' +
      '      </div>' +
      '      <div class="q-table-wrap">' +
      '        <table class="ui striped table">' +
      '          <thead><tr><th>' + esc(tr('stats.col_period', 'Period')) + '</th><th>' + esc(tr('stats.download', 'Download')) + '</th><th>' + esc(tr('stats.upload', 'Upload')) + '</th><th>' + esc(tr('stats.col_total', 'Total')) + '</th><th>' + esc(tr('stats.col_avg_rate', 'Avg Rate')) + '</th><th>' + esc(tr('stats.col_rx_tx_share', 'RX / TX Share')) + '</th></tr></thead>' +
      '          <tbody id="q-stat-ledger-tbody"></tbody>' +
      '        </table>' +
      '      </div>' +
      '    </div>' +
      '  </div>' +

      '  <div class="q-span-5">' +
      '    <div class="q-card q-stat-fill-card">' +
      '      <div class="q-card-header">' +
      '        <div><h2 class="q-card-title"><i data-lucide="cpu" class="q-icon q-text-accent"></i><span>' + esc(tr('stats.hw_title', 'Hardware & Link Counters')) + '</span></h2><p class="q-card-subtitle">' + esc(tr('stats.hw_subtitle', 'Live Raspberry Pi 5 resource meters and interface packet totals')) + '</p></div>' +
      '      </div>' +
      '      <div id="q-stat-hw-panel"></div>' +
      '    </div>' +
      '  </div>' +
      '</div>'
    );
  }

  function initializeDom($container) {
    if (!$container || !$container.length) return;
    $container.off('.qStats');
    $container.html(buildSkeletonHtml());
    state.domReady = true;
    if (Hive.icons) Hive.icons.render($container[0]);
    if (Hive.ui) Hive.ui.init($container);

    $container.find('#q-stat-iface-dd').dropdown({
      onChange: function (val) {
        if (!val || val === state.selectedIface) return;
        state.selectedIface = val;
        renderAll();
      }
    });

    $container.on('click.qStats', '#q-stat-range-group .button', function () {
      var nextRange = $(this).attr('data-range');
      if (!nextRange || nextRange === state.range) return;
      state.range = nextRange;
      $container.find('#q-stat-range-group .button').removeClass('active');
      $(this).addClass('active');
      renderAll();
    });

    $container.on('click.qStats', '#q-stat-refresh-btn', function () {
      refreshSnapshot(false);
    });

    $container.on('click.qStats', '#q-stat-live-btn', function () {
      state.liveEnabled = !state.liveEnabled;
      var $btn = $(this);
      $btn.attr('aria-pressed', String(state.liveEnabled));
      $btn.find('#q-stat-live-dot').toggleClass('is-success', state.liveEnabled);
      $btn.find('span:last').text(state.liveEnabled ? tr('stats.live_on', 'Live: On') : tr('stats.live_off', 'Live: Off'));
      if (state.liveEnabled) startPolling();
      else stopPolling();
    });

    $container.on('click.qStats', '#q-stat-reset-peaks-btn', function () {
      Hive.ui.confirm({
        title: tr('stats.reset_confirm_title', 'Reset Peak Speed Records'),
        message: tr('stats.reset_confirm_msg', { iface: state.selectedIface || tr('stats.all_interfaces', 'all interfaces') }, 'Clear recorded all-time peak download and upload speeds for {iface}? Historical vnStat byte totals will not be affected.'),
        confirmText: tr('stats.reset_peaks_btn', 'Reset Peaks'),
        danger: true,
        onConfirm: function () {
          Hive.services.statistics.resetPeaks(state.selectedIface).then(function (updated) {
            if (state.data && updated) state.data.peaks = updated;
            renderLiveTelemetry();
            Hive.ui.notify({ title: tr('stats.reset_done_title', 'Peak Records Reset'), message: tr('stats.reset_done_msg', { iface: state.selectedIface }, 'Speed peak counters cleared for {iface}.'), type: 'info', displayTime: 2200 });
          }).catch(function (err) {
            Hive.ui.notify({ title: tr('stats.reset_fail_title', 'Reset Failed'), message: (err && err.message) || tr('stats.reset_fail_msg', 'Could not reset peaks.'), type: 'error' });
          });
        }
      });
    });
  }

  function mount($container) {
    state.mountSeq += 1;
    state.$root = $container;
    state.domReady = false;
    state.pollTickCount = 0;

    if (state.stateListener) {
      window.removeEventListener('hive:statechange', state.stateListener);
    }
    state.stateListener = function (e) {
      var reason = e && e.detail ? e.detail.reason : '';
      if (reason === 'telemetry' && state.domReady && state.data) {
        renderLiveTelemetry();
      }
    };
    window.addEventListener('hive:statechange', state.stateListener);

    // If we already have a recent snapshot, render immediately and refresh silently in background;
    // otherwise preserve router/lazy.js shimmer skeleton until live data resolves (no 0-value flash).
    var chartsReady = Hive.lazy && Hive.lazy.ensureCharts ? Hive.lazy.ensureCharts().catch(function () {}) : Promise.resolve();
    var mountSeq = state.mountSeq;

    if (state.data) {
      chartsReady.then(function () {
        if (!state.$root || mountSeq !== state.mountSeq) return;
        initializeDom($container);
        renderAll();
        if (state.liveEnabled) startPolling();
        refreshSnapshot(true);
      });
      return;
    }

    Promise.all([refreshSnapshot(true), chartsReady]).then(function () {
      if (!state.$root || mountSeq !== state.mountSeq) return;
      if (state.data) {
        if (!state.domReady) initializeDom($container);
        renderAll();
        if (state.liveEnabled) startPolling();
      }
    });
  }

  function unmount() {
    stopPolling();
    if (state.stateListener) {
      window.removeEventListener('hive:statechange', state.stateListener);
      state.stateListener = null;
    }
    state.mountSeq += 1;
    state.domReady = false;
    if (state.$root) {
      state.$root.off('.qStats');
      state.$root = null;
    }
  }

  Hive.router.register('/overview/statistics', {
    title: 'Statistics',
    group: 'Overview',
    mount: mount,
    unmount: unmount
  });
})(window, window.jQuery);

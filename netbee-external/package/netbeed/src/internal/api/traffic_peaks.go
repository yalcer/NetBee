// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2027 Y.A.C. (yalcer)
// Project: NetBeeRF (https://github.com/yalcer/NetBee)

package api

import (
	"encoding/json"
	"math"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/yalcer/netbee/netbeed/internal/config"
	"github.com/yalcer/netbee/netbeed/internal/sys"
)

// isIgnoredStatsIface returns true for kernel-internal / virtual shaping devices
// (loopback, SQM IFB mirror interfaces, tunnel helpers) that should never appear as traffic ports.
func isIgnoredStatsIface(iface string) bool {
	if iface == "" || iface == "lo" {
		return true
	}
	for _, pfx := range []string{"ifb", "sit", "ip6tnl", "ip6gre", "gre", "teql", "dummy", "veth", "docker"} {
		if strings.HasPrefix(iface, pfx) {
			return true
		}
	}
	return false
}

// TrafficPeakEntry tracks live throughput plus persisted all-time and session peak speeds for an interface.
type TrafficPeakEntry struct {
	Interface       string  `json:"interface"`
	LiveRxMbps      float64 `json:"live_rx_mbps"`
	LiveTxMbps      float64 `json:"live_tx_mbps"`
	PeakRxMbps      float64 `json:"peak_rx_mbps"`
	PeakRxAt        string  `json:"peak_rx_at,omitempty"`
	PeakTxMbps      float64 `json:"peak_tx_mbps"`
	PeakTxAt        string  `json:"peak_tx_at,omitempty"`
	SessionPeakRx   float64 `json:"session_peak_rx_mbps"`
	SessionPeakRxAt string  `json:"session_peak_rx_at,omitempty"`
	SessionPeakTx   float64 `json:"session_peak_tx_mbps"`
	SessionPeakTxAt string  `json:"session_peak_tx_at,omitempty"`
	ResetAt         string  `json:"reset_at,omitempty"`
	RxBytes         uint64  `json:"rx_bytes"`
	TxBytes         uint64  `json:"tx_bytes"`
	RxPackets       uint64  `json:"rx_packets"`
	TxPackets       uint64  `json:"tx_packets"`
	UpdatedAt       string  `json:"updated_at,omitempty"`
}

type persistedPeaksFile struct {
	Since      string                       `json:"since"`
	Interfaces map[string]*TrafficPeakEntry `json:"interfaces"`
}

type trafficPeakTracker struct {
	mu        sync.RWMutex
	path      string
	since     string
	records   map[string]*TrafficPeakEntry
	prev      map[string]sys.NetCounters
	prevTime  time.Time
	dirty     bool
	lastFlush time.Time
	stopCh    chan struct{}
	stopOnce  sync.Once
}

func roundMbps(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return math.Round(v*100) / 100
}

func newTrafficPeakTracker(storePath string) *trafficPeakTracker {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	t := &trafficPeakTracker{
		path:    storePath,
		since:   nowStr,
		records: make(map[string]*TrafficPeakEntry),
		prev:    make(map[string]sys.NetCounters),
		stopCh:  make(chan struct{}),
	}
	t.loadFromDisk()
	t.sampleOnce(time.Now(), sys.ReadAllNetCounters())
	return t
}

func (t *trafficPeakTracker) Stop() {
	if t == nil {
		return
	}
	t.stopOnce.Do(func() {
		close(t.stopCh)
		t.mu.Lock()
		if t.dirty {
			t.flushLocked()
		}
		t.mu.Unlock()
	})
}

func (t *trafficPeakTracker) sampleOnce(now time.Time, counters map[string]sys.NetCounters) {
	t.mu.Lock()
	defer t.mu.Unlock()

	dt := now.Sub(t.prevTime).Seconds()
	hasPrev := !t.prevTime.IsZero() && dt >= 0.4 && dt <= 30.0
	nowISO := now.UTC().Format(time.RFC3339)

	for iface, cur := range counters {
		if isIgnoredStatsIface(iface) {
			continue
		}
		rec, ok := t.records[iface]
		if !ok {
			rec = &TrafficPeakEntry{Interface: iface}
			t.records[iface] = rec
		}
		rec.RxBytes = cur.RxBytes
		rec.TxBytes = cur.TxBytes
		rec.RxPackets = cur.RxPackets
		rec.TxPackets = cur.TxPackets
		rec.UpdatedAt = nowISO

		if hasPrev {
			if old, existed := t.prev[iface]; existed {
				var dRx, dTx uint64
				if cur.RxBytes >= old.RxBytes {
					dRx = cur.RxBytes - old.RxBytes
				}
				if cur.TxBytes >= old.TxBytes {
					dTx = cur.TxBytes - old.TxBytes
				}
				rxMbps := roundMbps((float64(dRx) * 8.0) / (dt * 1_000_000.0))
				txMbps := roundMbps((float64(dTx) * 8.0) / (dt * 1_000_000.0))
				// Filter impossible counter-reset spikes (> 25 Gbps on Raspberry Pi 5)
				if rxMbps <= 25000 {
					rec.LiveRxMbps = rxMbps
					if rxMbps > rec.SessionPeakRx {
						rec.SessionPeakRx = rxMbps
						rec.SessionPeakRxAt = nowISO
					}
					if rxMbps > rec.PeakRxMbps {
						rec.PeakRxMbps = rxMbps
						rec.PeakRxAt = nowISO
						t.dirty = true
					}
				}
				if txMbps <= 25000 {
					rec.LiveTxMbps = txMbps
					if txMbps > rec.SessionPeakTx {
						rec.SessionPeakTx = txMbps
						rec.SessionPeakTxAt = nowISO
					}
					if txMbps > rec.PeakTxMbps {
						rec.PeakTxMbps = txMbps
						rec.PeakTxAt = nowISO
						t.dirty = true
					}
				}
			}
		}
	}

	t.prev = counters
	t.prevTime = now

	if t.dirty && (t.lastFlush.IsZero() || now.Sub(t.lastFlush) >= 30*time.Second) {
		t.flushLocked()
		t.lastFlush = now
	}
}

func (t *trafficPeakTracker) Snapshot() (string, map[string]TrafficPeakEntry) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make(map[string]TrafficPeakEntry, len(t.records))
	for k, v := range t.records {
		if v != nil {
			out[k] = *v
		}
	}
	return t.since, out
}

func (t *trafficPeakTracker) Reset(iface string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	nowISO := time.Now().UTC().Format(time.RFC3339)
	if iface != "" {
		rec, ok := t.records[iface]
		if !ok || rec == nil {
			rec = &TrafficPeakEntry{Interface: iface}
			t.records[iface] = rec
		}
		rec.PeakRxMbps = 0
		rec.PeakRxAt = ""
		rec.PeakTxMbps = 0
		rec.PeakTxAt = ""
		rec.SessionPeakRx = 0
		rec.SessionPeakRxAt = ""
		rec.SessionPeakTx = 0
		rec.SessionPeakTxAt = ""
		rec.ResetAt = nowISO
	} else {
		t.since = nowISO
		for _, rec := range t.records {
			if rec == nil {
				continue
			}
			rec.PeakRxMbps = 0
			rec.PeakRxAt = ""
			rec.PeakTxMbps = 0
			rec.PeakTxAt = ""
			rec.SessionPeakRx = 0
			rec.SessionPeakRxAt = ""
			rec.SessionPeakTx = 0
			rec.SessionPeakTxAt = ""
			rec.ResetAt = nowISO
		}
	}
	t.dirty = true
	t.flushLocked()
	t.lastFlush = time.Now()
}

func (t *trafficPeakTracker) loadFromDisk() {
	if t.path == "" {
		return
	}
	raw, err := os.ReadFile(t.path)
	if err != nil || len(raw) == 0 {
		return
	}
	var pf persistedPeaksFile
	if err := json.Unmarshal(raw, &pf); err != nil {
		return
	}
	if pf.Since != "" {
		t.since = pf.Since
	}
	for name, rec := range pf.Interfaces {
		if isIgnoredStatsIface(name) || rec == nil {
			continue
		}
		cp := *rec
		cp.Interface = name
		cp.LiveRxMbps = 0
		cp.LiveTxMbps = 0
		cp.SessionPeakRx = 0
		cp.SessionPeakRxAt = ""
		cp.SessionPeakTx = 0
		cp.SessionPeakTxAt = ""
		t.records[name] = &cp
	}
}

func (t *trafficPeakTracker) flushLocked() {
	if t.path == "" {
		return
	}
	pf := persistedPeaksFile{
		Since:      t.since,
		Interfaces: make(map[string]*TrafficPeakEntry, len(t.records)),
	}
	for k, v := range t.records {
		if isIgnoredStatsIface(k) || v == nil || (v.PeakRxMbps == 0 && v.PeakTxMbps == 0 && v.ResetAt == "") {
			continue
		}
		cp := *v
		cp.LiveRxMbps = 0
		cp.LiveTxMbps = 0
		cp.SessionPeakRx = 0
		cp.SessionPeakRxAt = ""
		cp.SessionPeakTx = 0
		cp.SessionPeakTxAt = ""
		pf.Interfaces[k] = &cp
	}
	if err := config.AtomicWriteJSON(t.path, pf, 0600); err == nil {
		t.dirty = false
	}
}

func (s *Server) handleGetTrafficPeaks(w http.ResponseWriter, r *http.Request) {
	if s.peaks == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"since":      time.Now().UTC().Format(time.RFC3339),
			"wan_iface":  "",
			"interfaces": map[string]TrafficPeakEntry{},
		})
		return
	}
	since, rawRecs := s.peaks.Snapshot()
	recs := make(map[string]TrafficPeakEntry, len(rawRecs))
	for k, v := range rawRecs {
		if !isIgnoredStatsIface(k) {
			recs[k] = v
		}
	}
	st := s.Store.Get()
	wanIface := EffectiveSQMInterface("", st.WAN)
	if isIgnoredStatsIface(wanIface) {
		wanIface = ""
	}
	if _, ok := recs[wanIface]; !ok {
		if wanIface == "ppp0" {
			if _, statErr := os.Stat("/sys/class/net/ppp0"); statErr == nil {
				// ppp0 is live even if no peak sample has been recorded yet; keep ppp0 as active WAN
			} else if logDev := wanLogicalDev(st.WAN); logDev != "" && !isIgnoredStatsIface(logDev) {
				wanIface = logDev
			}
		} else if logDev := wanLogicalDev(st.WAN); logDev != "" && !isIgnoredStatsIface(logDev) {
			if _, okLog := recs[logDev]; okLog {
				wanIface = logDev
			}
		}
	}
	if wanIface == "" {
		if logDev := wanLogicalDev(st.WAN); logDev != "" && !isIgnoredStatsIface(logDev) {
			wanIface = logDev
		} else if st.WAN.Interface != "" && !isIgnoredStatsIface(st.WAN.Interface) {
			wanIface = st.WAN.Interface
		}
	}
	if _, ok := recs[wanIface]; !ok && wanIface != "ppp0" && st.WAN.Interface != "" && !isIgnoredStatsIface(st.WAN.Interface) {
		if _, okPhys := recs[st.WAN.Interface]; okPhys {
			wanIface = st.WAN.Interface
		}
	}
	resp := map[string]any{
		"since":      since,
		"wan_iface":  wanIface,
		"interfaces": recs,
	}
	if wanRec, ok := recs[wanIface]; ok {
		resp["active_wan"] = wanRec
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleResetTrafficPeaks(w http.ResponseWriter, r *http.Request) {
	iface := r.URL.Query().Get("iface")
	if iface != "" && !sys.ValidIface(iface) {
		writeErr(w, http.StatusBadRequest, "invalid iface")
		return
	}
	if s.peaks != nil {
		s.peaks.Reset(iface)
	}
	s.handleGetTrafficPeaks(w, r)
}

// LiveRates returns the most recently sampled RX/TX Mbps for an interface.
func (t *trafficPeakTracker) LiveRates(iface string) (float64, float64) {
	if t == nil {
		return 0, 0
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if rec, ok := t.records[iface]; ok && rec != nil {
		return rec.LiveRxMbps, rec.LiveTxMbps
	}
	return 0, 0
}

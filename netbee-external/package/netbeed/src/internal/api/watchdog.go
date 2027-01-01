// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBeeRF (https://github.com/yalcer/NetBee)

package api

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yalcer/netbee/netbeed/internal/config"
	"github.com/yalcer/netbee/netbeed/internal/sys"
)

var rePingRTT = regexp.MustCompile(`time[=<]([0-9]+(?:\.[0-9]+)?)\s*ms`)

type WatchdogRuntimeStatus struct {
	Running             bool    `json:"running"`
	Online              bool    `json:"online"`
	LastCheckAt         string  `json:"last_check_at,omitempty"`
	LastOKAt            string  `json:"last_ok_at,omitempty"`
	LastTarget          string  `json:"last_target,omitempty"`
	LastRTTMs           float64 `json:"last_rtt_ms"`
	ConsecutiveFailures int     `json:"consecutive_failures"`
	RecoveriesCount     int     `json:"recoveries_count"`
	LastAction          string  `json:"last_action,omitempty"`
}

type connectivityWatchdog struct {
	mu     sync.Mutex
	status WatchdogRuntimeStatus
	wakeCh chan struct{}
}

func newConnectivityWatchdog() *connectivityWatchdog {
	return &connectivityWatchdog{
		status: WatchdogRuntimeStatus{Online: true},
		wakeCh: make(chan struct{}, 1),
	}
}

func (w *connectivityWatchdog) Snapshot() WatchdogRuntimeStatus {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.status
}

// Wake nudges the background watchdog loop immediately after config changes
// without blocking if a wake signal is already queued.
func (w *connectivityWatchdog) Wake() {
	select {
	case w.wakeCh <- struct{}{}:
	default:
	}
}

func probePingTarget(target string) (bool, float64) {
	if !sys.ValidHost(target) {
		return false, 0
	}
	res, err := sys.Run(4*time.Second, "ping", "-c", "1", "-W", "2", target)
	if err != nil {
		return false, 0
	}
	var rtt float64
	if m := rePingRTT.FindStringSubmatch(res.Stdout); len(m) == 2 {
		rtt, _ = strconv.ParseFloat(m[1], 64)
	}
	return true, rtt
}

func (s *Server) runWatchdogCheck(triggerRecovery bool) WatchdogRuntimeStatus {
	cfg := s.Store.Get().Watchdog
	targets := cfg.Targets
	if len(targets) == 0 {
		targets = []string{"1.1.1.1", "8.8.8.8"}
	}

	nowStr := time.Now().Format(time.RFC3339)
	okAny := false
	var hitTarget string
	var rtt float64

	for _, t := range targets {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		if ok, ms := probePingTarget(t); ok {
			okAny = true
			hitTarget = t
			rtt = ms
			break
		}
	}

	s.watchdog.mu.Lock()
	s.watchdog.status.Running = cfg.Enabled
	s.watchdog.status.LastCheckAt = nowStr
	if okAny {
		s.watchdog.status.Online = true
		wasOffline := !s.watchdog.status.Online
		s.watchdog.status.Online = true
		s.watchdog.status.LastOKAt = nowStr
		s.watchdog.status.LastTarget = hitTarget
		s.watchdog.status.LastRTTMs = rtt
		s.watchdog.status.ConsecutiveFailures = 0
		snap := s.watchdog.status
		s.watchdog.mu.Unlock()
		if wasOffline {
			s.emitWaggleEvent("wan.up", "watchdog", map[string]string{"wan.target": hitTarget}, map[string]float64{"wan.latency_ms": rtt})
		}
		return snap
	}

	wasOnline := s.watchdog.status.Online
	s.watchdog.status.Online = false
	s.watchdog.status.LastRTTMs = 0
	if triggerRecovery && cfg.Enabled {
		s.watchdog.status.ConsecutiveFailures++
	}
	fails := s.watchdog.status.ConsecutiveFailures
	s.watchdog.mu.Unlock()
	if wasOnline {
		s.emitWaggleEvent("wan.down", "watchdog", map[string]string{"wan.fails": strconv.Itoa(fails)}, nil)
	}

	if triggerRecovery && cfg.Enabled {
		if cfg.Action == "wan_and_reboot" && cfg.RebootAfterChecks > cfg.FailThreshold && fails >= cfg.RebootAfterChecks {
			// Enforce 10-minute minimum system uptime guard so an ISP outage never causes a boot-loop
			ov := sys.ReadOverview()
			if ov.UptimeSec >= 600 && os.Geteuid() == 0 {
				log.Printf("watchdog: %d consecutive probe failures (uptime=%ds); rebooting appliance", fails, ov.UptimeSec)
				if s.telemetry != nil {
					s.telemetry.Record("critical", "watchdog", "watchdog_reboot", fmt.Sprintf("WAN unreachable for %d checks; triggering watchdog reboot", fails), map[string]string{"fails": strconv.Itoa(fails)})
				}
				s.watchdog.mu.Lock()
				s.watchdog.status.RecoveriesCount++
				s.watchdog.status.LastAction = "reboot (" + nowStr + ")"
				s.watchdog.mu.Unlock()
				_, _ = sys.Run(5*time.Second, "/sbin/reboot")
				return s.watchdog.Snapshot()
			}
		}
		if fails > 0 && fails%cfg.FailThreshold == 0 {
			log.Printf("watchdog: %d consecutive probe failures; triggering WAN reconnect", fails)
			if s.telemetry != nil {
				s.telemetry.Record("warn", "watchdog", "watchdog_wan_reconnect", fmt.Sprintf("WAN unreachable for %d checks; reconnecting WAN", fails), map[string]string{"fails": strconv.Itoa(fails)})
			}
			_ = s.reconnectWANInternal()
			s.watchdog.mu.Lock()
			s.watchdog.status.RecoveriesCount++
			s.watchdog.status.LastAction = "wan_reconnect (" + nowStr + ")"
			s.watchdog.mu.Unlock()
		}
	}

	return s.watchdog.Snapshot()
}

func (s *Server) reconnectWANInternal() error {
	wan := s.Store.Get().WAN
	wanIf := wan.Interface
	if wanIf == "" {
		wanIf = "eth1"
	}
	switch {
	case wanUsesPPPoE(wan):
		stopPPPDAndWait()
		_, err := sys.Run(10*time.Second, "ifup", "-f", wanIf)
		return err
	case wan.Mode == "static":
		_, _ = sys.Run(5*time.Second, "ifdown", "-f", wanIf)
		_, err := sys.Run(10*time.Second, "ifup", "-f", wanIf)
		return err
	default:
		if wanUsesVLAN(wan) {
			_, _ = sys.Run(10*time.Second, "ifup", "-f", wanIf)
		}
		_, err := sys.RunInitScript(10*time.Second, "/etc/init.d/S41dhcpcd", "restart")
		return err
	}
}

// StartWatchdog runs the periodic connectivity watchdog loop when enabled in state.json.
func (s *Server) StartWatchdog(ctx context.Context) {
	for {
		cfg := s.Store.Get().Watchdog
		s.watchdog.mu.Lock()
		s.watchdog.status.Running = cfg.Enabled
		s.watchdog.mu.Unlock()

		wait := 30 * time.Second
		if cfg.IntervalSec >= 10 && cfg.IntervalSec <= 600 {
			wait = time.Duration(cfg.IntervalSec) * time.Second
		}

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-s.watchdog.wakeCh:
			timer.Stop()
			if s.Store.Get().Watchdog.Enabled {
				s.runWatchdogCheck(false)
			}
		case <-timer.C:
			if s.Store.Get().Watchdog.Enabled {
				s.runWatchdogCheck(true)
			}
		}
	}
}

func validateWatchdogConfig(cfg *config.WatchdogState) error {
	var cleaned []string
	for _, t := range cfg.Targets {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		if !sys.ValidHost(t) {
			return fmt.Errorf("invalid probe target host/IP: %s", t)
		}
		cleaned = append(cleaned, t)
	}
	if len(cleaned) == 0 || len(cleaned) > 8 {
		return fmt.Errorf("provide between 1 and 8 valid probe target hosts/IPs")
	}
	cfg.Targets = cleaned
	if cfg.IntervalSec < 10 || cfg.IntervalSec > 600 {
		return fmt.Errorf("interval_sec must be between 10 and 600 seconds")
	}
	if cfg.FailThreshold < 1 || cfg.FailThreshold > 60 {
		return fmt.Errorf("fail_threshold must be between 1 and 60 checks")
	}
	if cfg.Action != "wan_reconnect" && cfg.Action != "wan_and_reboot" {
		return fmt.Errorf("action must be wan_reconnect or wan_and_reboot")
	}
	if cfg.RebootAfterChecks == 0 {
		cfg.RebootAfterChecks = cfg.FailThreshold + 14
	}
	if cfg.Action == "wan_and_reboot" && (cfg.RebootAfterChecks <= cfg.FailThreshold || cfg.RebootAfterChecks > 240) {
		return fmt.Errorf("reboot_after_checks must be greater than fail_threshold (up to 240)")
	}
	return nil
}

func (s *Server) handleGetWatchdog(w http.ResponseWriter, r *http.Request) {
	cfg := s.Store.Get().Watchdog
	st := s.watchdog.Snapshot()
	st.Running = cfg.Enabled
	writeJSON(w, http.StatusOK, map[string]any{
		"config": cfg,
		"status": st,
	})
}

func (s *Server) handleSetWatchdog(w http.ResponseWriter, r *http.Request) {
	var req config.WatchdogState
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if err := validateWatchdogConfig(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.Store.Update(func(st *config.State) error {
		st.Watchdog = req
		return nil
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.watchdog.mu.Lock()
	s.watchdog.status.Running = req.Enabled
	if !req.Enabled {
		s.watchdog.status.ConsecutiveFailures = 0
	}
	s.watchdog.mu.Unlock()
	s.watchdog.Wake()

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"config": req,
		"status": s.watchdog.Snapshot(),
	})
}

func (s *Server) handleProbeWatchdog(w http.ResponseWriter, r *http.Request) {
	release, ok := s.acquireDiagSlot()
	if !ok {
		writeErr(w, http.StatusTooManyRequests, "too many diagnostic tasks running; please wait")
		return
	}
	defer release()

	snap := s.runWatchdogCheck(false)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     snap.Online,
		"config": s.Store.Get().Watchdog,
		"status": snap,
	})
}

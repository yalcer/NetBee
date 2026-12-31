// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

package api

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/yalcer/netbee/netbeed/internal/auth"
	"github.com/yalcer/netbee/netbeed/internal/config"
	"github.com/yalcer/netbee/netbeed/internal/sys"
)

const (
	maxBackupUploadBytes       = 16 << 20 // 16 MB compressed max
	maxBackupUncompressedBytes = 32 << 20 // 32 MB uncompressed max (gzip-bomb guard)
	maxBackupEntries           = 256
	sysctlRouterConfPath       = "/etc/sysctl.d/99-netbee-router.conf"
)

var allowedBackupExactFiles = map[string]bool{
	"etc/hostname":                       true,
	"etc/hosts":                          true,
	"etc/timezone":                       true,
	"etc/nftables.conf":                  true,
	"etc/nftables.vars":                  true,
	"etc/sysctl.d/99-netbee-router.conf": true,
	"etc/dhcpcd.conf":                    true,
	"etc/chrony.conf":                    true,
	"etc/radvd.conf":                     true,
	"etc/ppp/pap-secrets":                true,
	"etc/ppp/chap-secrets":               true,
	"etc/netbee/state.json":              true,
	"etc/netbee/auth.json":               true,
	"etc/netbee/dns.json":                true,
	"etc/netbee/dhcp.json":               true,
	"etc/netbee/sqm.conf":                true,
	"etc/netbee/packet-steering.conf":    true,
	"etc/netbee/traffic-peaks.json":      true,
	"var/lib/netbee-dhcp/leases.json":    true,
	"root/.ssh/authorized_keys":          true,
	"home/netbee/.ssh/authorized_keys":   true,
}

var allowedBackupDirs = map[string]bool{
	"etc":                 true,
	"etc/sysctl.d":        true,
	"etc/ppp":             true,
	"etc/netbee":          true,
	"var":                 true,
	"var/lib":             true,
	"var/lib/netbee-dhcp": true,
	"var/lib/netbee-dns":  true,
	"root":                true,
	"root/.ssh":           true,
	"home":                true,
	"home/netbee":         true,
	"home/netbee/.ssh":    true,
}

var allowedBackupTreePrefixes = []string{
	"etc/nftables.d",
	"etc/netbee/tls",
	"etc/wireguard",
	"etc/dropbear",
}

var safeShellKVLineRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]*=("?[A-Za-z0-9_.:/-]*"?)?$`)

// validateShellKVContent ensures sourced key=value config files (sqm.conf,
// packet-steering.conf) cannot inject arbitrary shell syntax on restore.
func validateShellKVContent(name string, data []byte) error {
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !safeShellKVLineRe.MatchString(line) {
			return fmt.Errorf("unsafe shell config line %d in %s", i+1, name)
		}
	}
	return nil
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"service": "netbeed",
		"version": s.Version,
		"time":    time.Now().Format(time.RFC3339),
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		if errors.Is(err, errPayloadTooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, err.Error())
			return
		}
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	sess, err := s.Auth.Login(r, req.Username, req.Password)
	if err != nil {
		status := http.StatusUnauthorized
		if strings.Contains(err.Error(), "too many") || strings.Contains(err.Error(), "busy") {
			status = http.StatusTooManyRequests
		}
		writeErr(w, status, err.Error())
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    sess.Token,
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int((12 * time.Hour).Seconds()),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"username":              sess.Username,
		"token":                 sess.Token,
		"csrf_token":            sess.CSRFToken,
		"expires_at":            sess.ExpiresAt,
		"must_change_password":  s.Auth.MustChangePassword(),
		"root_password_default": s.Auth.RootPasswordDefault(),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if sess, ok := s.currentSession(r); ok {
		s.Auth.Logout(sess.Token)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.currentSession(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"username":              sess.Username,
		"csrf_token":            sess.CSRFToken,
		"expires_at":            sess.ExpiresAt,
		"must_change_password":  s.Auth.MustChangePassword(),
		"root_password_default": s.Auth.RootPasswordDefault(),
	})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
		SyncRootSSH     bool   `json:"sync_root_ssh"`
		SyncNetbeeSSH   *bool  `json:"sync_netbee_ssh"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	sess, _ := s.currentSession(r)
	if err := s.Auth.ChangePassword(req.CurrentPassword, req.NewPassword, sess.Token); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	syncedUsers := []string{}
	if req.SyncRootSSH {
		if err := setOSUserPassword("root", req.NewPassword); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":                    true,
				"ssh_synced":            false,
				"synced_users":          syncedUsers,
				"ssh_warning":           err.Error(),
				"root_password_default": s.Auth.RootPasswordDefault(),
			})
			return
		}
		_ = s.Auth.SetRootPasswordDefault(false)
		syncedUsers = append(syncedUsers, "root")
		syncNetbee := true
		if req.SyncNetbeeSSH != nil {
			syncNetbee = *req.SyncNetbeeSSH
		}
		if syncNetbee {
			if _, ok := lookupPasswdUser("netbee"); ok {
				if err := setOSUserPassword("netbee", req.NewPassword); err == nil {
					syncedUsers = append(syncedUsers, "netbee")
				}
			}
		}
	} else if req.SyncNetbeeSSH != nil && *req.SyncNetbeeSSH {
		if _, ok := lookupPasswdUser("netbee"); ok {
			if err := setOSUserPassword("netbee", req.NewPassword); err == nil {
				syncedUsers = append(syncedUsers, "netbee")
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                    true,
		"ssh_synced":            len(syncedUsers) > 0,
		"synced_users":          syncedUsers,
		"root_password_default": s.Auth.RootPasswordDefault(),
	})
}

type jsonCaptureWriter struct {
	hdr  http.Header
	code int
	buf  bytes.Buffer
}

func (c *jsonCaptureWriter) Header() http.Header {
	if c.hdr == nil {
		c.hdr = make(http.Header)
	}
	return c.hdr
}

func (c *jsonCaptureWriter) WriteHeader(statusCode int) {
	c.code = statusCode
}

func (c *jsonCaptureWriter) Write(p []byte) (int, error) {
	if c.code == 0 {
		c.code = http.StatusOK
	}
	return c.buf.Write(p)
}

func captureRawJSON(fn http.HandlerFunc, r *http.Request) json.RawMessage {
	cw := &jsonCaptureWriter{}
	fn(cw, r)
	if cw.code != 0 && cw.code >= 400 {
		return nil
	}
	raw := bytes.TrimSpace(cw.buf.Bytes())
	if len(raw) == 0 || !json.Valid(raw) {
		return nil
	}
	return json.RawMessage(raw)
}

// handleBootstrap coalesces the 7 initial Hive startup reads into a single concurrent
// response so login/reload completes in 1 HTTP round-trip instead of 7.
func (s *Server) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	type sliceJob struct {
		key string
		fn  http.HandlerFunc
	}
	jobs := []sliceJob{
		{key: "overview", fn: s.handleSystemOverview},
		{key: "interfaces", fn: s.handleInterfaces},
		{key: "lan", fn: s.handleGetLAN},
		{key: "wan", fn: s.handleGetWAN},
		{key: "routes", fn: s.handleRoutes},
		{key: "firewall", fn: s.handleGetFirewallConfig},
		{key: "ipv6", fn: s.handleGetIPv6},
	}

	results := make(map[string]json.RawMessage, len(jobs))
	var mu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(len(jobs))
	for _, job := range jobs {
		job := job
		go func() {
			defer wg.Done()
			subReq := r.Clone(r.Context())
			if raw := captureRawJSON(job.fn, subReq); raw != nil {
				mu.Lock()
				results[job.key] = raw
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, results)
}

func (s *Server) handleSystemOverview(w http.ResponseWriter, r *http.Request) {
	st := s.Store.Get()
	writeJSON(w, http.StatusOK, map[string]any{
		"system":           sys.ReadOverview(),
		"services":         sys.ListServicesWithDisabled(st.DisabledServices),
		"watchdog_enabled": st.Watchdog.Enabled,
		"pending_commit":   s.Rollback.Status(),
	})
}

// handleSystemStream sends Server-Sent Events (SSE) every 2 seconds with live CPU %, RAM, temp, fan RPM, conntrack & per-iface bps.
// telemetryHub runs a single shared 2-second sampling ticker for both trafficPeakTracker
// and all active /api/v1/system/stream SSE subscribers. When no browser tabs are connected,
// it skips CPU/thermal/meminfo reads and JSON marshaling completely to minimize idle overhead.
type telemetryHub struct {
	mu       sync.Mutex
	subs     map[chan []byte]struct{}
	peaks    *trafficPeakTracker
	stopCh   chan struct{}
	stopOnce sync.Once
}

func newTelemetryHub(peaks *trafficPeakTracker) *telemetryHub {
	h := &telemetryHub{
		subs:   make(map[chan []byte]struct{}),
		peaks:  peaks,
		stopCh: make(chan struct{}),
	}
	go h.loop()
	return h
}

func (h *telemetryHub) Stop() {
	if h == nil {
		return
	}
	h.stopOnce.Do(func() {
		close(h.stopCh)
	})
}

func (h *telemetryHub) Subscribe() (chan []byte, func()) {
	ch := make(chan []byte, 4)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		delete(h.subs, ch)
		h.mu.Unlock()
	}
}

func (h *telemetryHub) subscriberCount() int {
	h.mu.Lock()
	n := len(h.subs)
	h.mu.Unlock()
	return n
}

func (h *telemetryHub) broadcast(payload []byte) {
	h.mu.Lock()
	for ch := range h.subs {
		select {
		case ch <- payload:
		default:
			// Drop stale frame for slow clients rather than blocking other subscribers
		}
	}
	h.mu.Unlock()
}

func (h *telemetryHub) loop() {
	prevCPU := sys.ReadCPUTimes()
	prevNet := sys.ReadAllNetCounters()
	prevAt := time.Now()
	hadSubs := false

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-h.stopCh:
			return
		case now := <-ticker.C:
			curNet := sys.ReadAllNetCounters()
			if h.peaks != nil {
				h.peaks.sampleOnce(now, curNet)
			}

			if h.subscriberCount() == 0 {
				hadSubs = false
				prevNet = curNet
				prevAt = now
				continue
			}

			curCPU := sys.ReadCPUTimes()
			if !hadSubs {
				// First tick after idle period: refresh baseline CPU delta cleanly
				prevCPU = curCPU
				hadSubs = true
			}

			dt := now.Sub(prevAt).Seconds()
			if dt <= 0 {
				dt = 1
			}

			cpuPct := 0.0
			if curCPU.Total > prevCPU.Total {
				dTotal := float64(curCPU.Total - prevCPU.Total)
				dIdle := float64(curCPU.Idle - prevCPU.Idle)
				cpuPct = (1.0 - dIdle/dTotal) * 100.0
				if cpuPct < 0 {
					cpuPct = 0
				}
			}

			rates := make(map[string]map[string]uint64, len(curNet))
			for name, cur := range curNet {
				p := prevNet[name]
				var rxBps, txBps uint64
				if cur.RxBytes >= p.RxBytes {
					rxBps = uint64(float64(cur.RxBytes-p.RxBytes) / dt)
				}
				if cur.TxBytes >= p.TxBytes {
					txBps = uint64(float64(cur.TxBytes-p.TxBytes) / dt)
				}
				rates[name] = map[string]uint64{
					"rx_bps":   rxBps,
					"tx_bps":   txBps,
					"rx_bytes": cur.RxBytes,
					"tx_bytes": cur.TxBytes,
				}
			}

			lt := sys.ReadLiveTelemetry()
			frame := map[string]any{
				"time":            now.Format(time.RFC3339),
				"cpu_pct":         float64(int(cpuPct*10+0.5)) / 10.0,
				"cpu_freq_mhz":    lt.CPUFreqMHz,
				"mem_used_mb":     lt.MemUsedMB,
				"mem_total_mb":    lt.MemTotalMB,
				"load_avg":        lt.LoadAvg,
				"uptime_seconds":  lt.UptimeSec,
				"cpu_temp_c":      lt.CPUTempC,
				"fan_rpm":         lt.FanRPM,
				"undervoltage":    lt.Undervoltage,
				"power_watts":     lt.PowerWatts,
				"ext_5v":          lt.Ext5V,
				"conntrack_count": lt.ConntrackCount,
				"net_sig":         sys.ReadNetworkStateFingerprint(),
				"interfaces":      rates,
			}
			if b, err := json.Marshal(frame); err == nil {
				payload := make([]byte, 0, len(b)+8)
				payload = append(payload, "data: "...)
				payload = append(payload, b...)
				payload = append(payload, '\n', '\n')
				h.broadcast(payload)
			}

			prevCPU = curCPU
			prevNet = curNet
			prevAt = now
		}
	}
}

func (s *Server) handleSystemStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	select {
	case s.sseSem <- struct{}{}:
		defer func() { <-s.sseSem }()
	default:
		writeErr(w, http.StatusTooManyRequests, "too many concurrent telemetry streams")
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	_, _ = fmt.Fprint(w, ": connected\n\n")
	flusher.Flush()

	ch, unsub := s.hub.Subscribe()
	defer unsub()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.hub.stopCh:
			return
		case payload := <-ch:
			if _, ok := s.Auth.Authenticate(r); !ok {
				return
			}
			_ = rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, wErr := w.Write(payload); wErr != nil {
				return
			}
			flusher.Flush()
			_ = rc.SetWriteDeadline(time.Time{})
		}
	}
}

func syncInitScriptAutostarts(disabled []string) {
	disSet := make(map[string]bool, len(disabled))
	for _, n := range disabled {
		disSet[n] = true
	}
	for _, svc := range sys.ManagedServices {
		if svc.InitScript == "" || svc.CriticalBoot {
			continue
		}
		sPath := svc.InitScript
		kPath := sys.DisabledInitPath(sPath)
		if kPath == sPath {
			continue
		}
		if disSet[svc.Name] {
			if _, err := os.Stat(sPath); err == nil {
				_ = os.Rename(sPath, kPath)
			}
		} else {
			if _, err := os.Stat(kPath); err == nil {
				_ = os.Rename(kPath, sPath)
			}
		}
	}
}

func isServiceDisabled(disabled []string, name string) bool {
	for _, item := range disabled {
		if item == name {
			return true
		}
	}
	return false
}

// reconcileDropbearOnBoot ensures Dropbear SSH is running when enabled in state.json,
// covering the first boot after an OTA upgrade from an older slot whose post-install
// hook did not rename K50dropbear -> S50dropbear.
func reconcileDropbearOnBoot(disabled []string) {
	if isServiceDisabled(disabled, "dropbear") {
		return
	}
	if _, err := os.Stat("/etc/init.d/S50dropbear"); err != nil {
		return
	}
	if !sys.ServiceRunning("dropbear") {
		_, _ = sys.RunInitScript(5*time.Second, "/etc/init.d/S50dropbear", "start")
	}
}

func (s *Server) handleListServices(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"services": sys.ListServicesWithDisabled(s.Store.Get().DisabledServices),
	})
}

func (s *Server) handleServiceAction(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	action := r.PathValue("action")
	if action != "start" && action != "stop" && action != "restart" && action != "reload" && action != "enable" && action != "disable" {
		writeErr(w, http.StatusBadRequest, "invalid action (use start, stop, restart, reload, enable, disable)")
		return
	}

	if action == "enable" || action == "disable" {
		var matched *sys.ManagedServiceDef
		for i := range sys.ManagedServices {
			if sys.ManagedServices[i].Name == name {
				matched = &sys.ManagedServices[i]
				break
			}
		}
		if matched == nil || matched.InitScript == "" {
			writeErr(w, http.StatusNotFound, "unknown or non-controllable service")
			return
		}
		if matched.CriticalBoot && action == "disable" {
			writeErr(w, http.StatusBadRequest, "disabling boot autostart on core service "+name+" is blocked to prevent router lockout")
			return
		}
		enableBoot := action == "enable"
		var nextDisabled []string
		if err := s.Store.Update(func(st *config.State) error {
			filtered := make([]string, 0, len(st.DisabledServices))
			for _, item := range st.DisabledServices {
				if item != name {
					filtered = append(filtered, item)
				}
			}
			if !enableBoot {
				filtered = append(filtered, name)
				sort.Strings(filtered)
			}
			st.DisabledServices = filtered
			nextDisabled = append([]string{}, filtered...)
			return nil
		}); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		syncInitScriptAutostarts(nextDisabled)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":        true,
			"name":      name,
			"autostart": enableBoot,
		})
		return
	}

	// Special handling for netbeed itself (prevent accidental UI lockout via stop)
	if name == "netbeed" {
		if action == "stop" {
			writeErr(w, http.StatusBadRequest, "stopping netbeed over the API would lock out the Web UI; use restart or reload")
			return
		}
		targetAction := "restart"
		if action == "reload" {
			targetAction = "reload"
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": targetAction + "ing netbeed in 400ms"})
		go func(act string) {
			time.Sleep(400 * time.Millisecond)
			_, _ = sys.RunInitScript(10*time.Second, "/etc/init.d/S90netbeed", act)
		}(targetAction)
		return
	}

	// Special handling for pppd (managed dynamically when WAN mode is pppoe or ont_vlan)
	if name == "pppd" {
		wan := s.Store.Get().WAN
		if action == "stop" {
			stopPPPDAndWait()
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": "pppd stopped"})
			return
		}
		if wan.Mode != "pppoe" && wan.Mode != "ont_vlan" {
			writeErr(w, http.StatusBadRequest, "WAN mode is not pppoe or ont_vlan")
			return
		}
		stopPPPDAndWait()
		wanIf := wan.Interface
		if wanIf == "" {
			wanIf = "eth1"
		}
		res, err := sys.Run(10*time.Second, "ifup", "-f", wanIf)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": strings.TrimSpace(res.Stdout)})
		return
	}

	var matched *sys.ManagedServiceDef
	for i := range sys.ManagedServices {
		if sys.ManagedServices[i].Name == name {
			matched = &sys.ManagedServices[i]
			break
		}
	}
	if matched == nil || matched.InitScript == "" {
		writeErr(w, http.StatusNotFound, "unknown or non-controllable service")
		return
	}
	if (name == "udevd" || name == "nftables") && action == "stop" {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("stopping %s is disallowed; use reload or restart", name))
		return
	}
	execAction := action
	if action == "reload" && !matched.SupportsReload {
		execAction = "restart"
	}
	var dropbearMasterPID int
	if name == "dropbear" && execAction == "stop" {
		dropbearMasterPID = sys.ReadPIDFile("/var/run/dropbear.pid")
	}
	scriptPath, _, _ := sys.ResolveServiceInitScript(matched.InitScript)
	res, err := sys.Run(15*time.Second, scriptPath, execAction)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if name == "dropbear" {
		switch execAction {
		case "stop":
			// Immediately terminate both the Dropbear master listener and any active forked
			// SSH session processes so disabling SSH disconnects all open sessions at once.
			selfPID := os.Getpid()
			targets := make(map[int]bool)
			if dropbearMasterPID > 1 && dropbearMasterPID != selfPID {
				targets[dropbearMasterPID] = true
			}
			for _, pid := range sys.FindPIDsByName("dropbear") {
				if pid > 1 && pid != selfPID {
					targets[pid] = true
				}
			}
			for pid := range targets {
				_ = syscall.Kill(pid, syscall.SIGTERM)
			}
			deadline := time.Now().Add(1000 * time.Millisecond)
			for time.Now().Before(deadline) {
				anyAlive := false
				for pid := range targets {
					if sys.PIDAlive(pid) {
						anyAlive = true
						break
					}
				}
				if !anyAlive {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			killedAny := false
			for pid := range targets {
				if sys.PIDAlive(pid) {
					_ = syscall.Kill(pid, syscall.SIGKILL)
					killedAny = true
				}
			}
			if killedAny {
				killDeadline := time.Now().Add(500 * time.Millisecond)
				for time.Now().Before(killDeadline) {
					anyAlive := false
					for pid := range targets {
						if sys.PIDAlive(pid) {
							anyAlive = true
							break
						}
					}
					if !anyAlive {
						break
					}
					time.Sleep(50 * time.Millisecond)
				}
			}
			_ = os.Remove("/var/run/dropbear.pid")
		case "start", "restart":
			deadline := time.Now().Add(1500 * time.Millisecond)
			for time.Now().Before(deadline) && !sys.ServiceRunning("dropbear") {
				time.Sleep(50 * time.Millisecond)
			}
		}
	}
	if name == "nftables" && (action == "reload" || action == "restart" || action == "start") {
		s.reapplyFirewallAux(s.Store.Get())
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": strings.TrimSpace(res.Stdout)})
}

func renderHostsFile(lanIP, hostname string) string {
	if lanIP == "" {
		lanIP = "192.168.10.1"
	}
	if hostname == "" || !sys.ValidHostname(hostname) {
		hostname = "netbee"
	}
	names := "netbee.lan netbee hive.lan"
	if !strings.EqualFold(hostname, "netbee") {
		names = fmt.Sprintf("%s.lan %s netbee.lan netbee hive.lan", hostname, hostname)
	}
	return fmt.Sprintf("127.0.0.1       localhost\n%s    %s\n::1             localhost ip6-localhost ip6-loopback\n", lanIP, names)
}

func (s *Server) handleSetHostname(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Hostname string `json:"hostname"`
	}
	if err := decodeJSON(r, &req); err != nil || !sys.ValidHostname(req.Hostname) {
		writeErr(w, http.StatusBadRequest, "invalid hostname")
		return
	}
	if err := config.AtomicWriteFile("/etc/hostname", []byte(req.Hostname+"\n"), 0644); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = config.AtomicWriteFile("/etc/hosts", []byte(renderHostsFile(s.Store.Get().LAN.IP, req.Hostname)), 0644)
	_, _ = sys.Run(5*time.Second, "hostname", req.Hostname)
	certRefreshed := false
	if s.Cfg.TLSDIR != "" && IsAutoManagedTLSCert(filepath.Join(s.Cfg.TLSDIR, "server.crt")) {
		if _, _, err := GenerateSelfSignedTLSForHost(s.Cfg.TLSDIR, s.Store.Get().LAN.IP, req.Hostname); err == nil {
			certRefreshed = true
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "hostname": req.Hostname, "tls_refreshed": certRefreshed})
}

func listInstalledTimezones(root string) []string {
	var zones []string
	skipTop := map[string]bool{
		"posix": true, "right": true, "zone.tab": true, "zone1970.tab": true,
		"iso3166.tab": true, "tzdata.zi": true, "leapseconds": true, "leap-seconds.list": true,
	}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == root {
			return nil
		}
		rel, relErr := filepath.Rel(root, p)
		if relErr != nil {
			return nil
		}
		top := strings.SplitN(rel, string(os.PathSeparator), 2)[0]
		if skipTop[top] {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.IsDir() && sys.ValidTimezone(rel) {
			zones = append(zones, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(zones)
	if zones == nil {
		zones = []string{"UTC"}
	}
	return zones
}

var (
	installedZonesOnce sync.Once
	installedZonesList []string
)

func cachedInstalledTimezones() []string {
	installedZonesOnce.Do(func() {
		installedZonesList = listInstalledTimezones("/usr/share/zoneinfo")
	})
	return installedZonesList
}

func (s *Server) handleGetTimezones(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"current":   sys.ReadTimezone(),
		"now":       time.Now().Format("2006-01-02 15:04:05 MST"),
		"timezones": cachedInstalledTimezones(),
	})
}

func (s *Server) handleSetTimezone(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Timezone string `json:"timezone"`
	}
	if err := decodeJSON(r, &req); err != nil || !sys.ValidTimezone(req.Timezone) {
		writeErr(w, http.StatusBadRequest, "invalid timezone")
		return
	}
	zoneFile := filepath.Join("/usr/share/zoneinfo", req.Timezone)
	if info, err := os.Stat(zoneFile); err != nil || info.IsDir() {
		if req.Timezone == "UTC" {
			alt := "/usr/share/zoneinfo/Etc/UTC"
			if altInfo, altErr := os.Stat(alt); altErr == nil && !altInfo.IsDir() {
				zoneFile = alt
			} else {
				writeErr(w, http.StatusBadRequest, "timezone not installed on device")
				return
			}
		} else {
			writeErr(w, http.StatusBadRequest, "timezone not installed on device")
			return
		}
	}
	tmpLink := "/etc/.localtime.tmp." + strconv.Itoa(os.Getpid())
	_ = os.Remove(tmpLink)
	if err := os.Symlink(zoneFile, tmpLink); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := os.Rename(tmpLink, "/etc/localtime"); err != nil {
		_ = os.Remove(tmpLink)
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = config.AtomicWriteFile("/etc/timezone", []byte(req.Timezone+"\n"), 0644)
	_ = os.Setenv("TZ", req.Timezone)
	if loc, lErr := time.LoadLocation(req.Timezone); lErr == nil && loc != nil {
		time.Local = loc
	}
	if os.Geteuid() == 0 {
		if initCron, _, ok := sys.ResolveServiceInitScript("/etc/init.d/S50crond"); ok {
			_, _ = sys.Run(5*time.Second, initCron, "restart")
		}
		if initSyslog, _, ok := sys.ResolveServiceInitScript("/etc/init.d/S01syslogd"); ok {
			_, _ = sys.Run(5*time.Second, initSyslog, "restart")
		}
		// Reload nftables so time-scheduled firewall rules/bedtime pauses immediately use the new timezone
		_ = s.reloadFirewallAndAux(s.Store.Get())
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "timezone": req.Timezone})
}

// --- Kernel Router Sysctl Tuning (/etc/sysctl.d/99-netbee-router.conf) ---

type RouterSysctlConfig struct {
	ConntrackMax    int    `json:"conntrack_max"`
	TCPSynCookies   bool   `json:"tcp_syncookies"`
	RPFilter        int    `json:"rp_filter"` // 0=off, 1=strict, 2=loose
	IgnoreBroadcast bool   `json:"icmp_echo_ignore_broadcasts"`
	IPv4Forwarding  bool   `json:"ipv4_forwarding"`
	IPv6Forwarding  bool   `json:"ipv6_forwarding"`
	PacketSteering  string `json:"packet_steering,omitempty"` // "enabled", "all_cpus", "disabled"
}

func (s *Server) packetSteeringConfPath() string {
	if s.Cfg.PacketSteeringConfPath != "" {
		return s.Cfg.PacketSteeringConfPath
	}
	return "/etc/netbee/packet-steering.conf"
}

func (s *Server) rcLocalPath() string {
	if s.Cfg.RCLocalPath != "" {
		return s.Cfg.RCLocalPath
	}
	return "/etc/rc.local"
}

func ReadPacketSteeringMode(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return "enabled"
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(k) == "MODE" {
			val := strings.Trim(strings.TrimSpace(v), `"'`)
			switch val {
			case "enabled", "all_cpus", "disabled":
				return val
			}
		}
	}
	return "enabled"
}

func RenderPacketSteeringConf(mode string) string {
	if mode != "enabled" && mode != "all_cpus" && mode != "disabled" {
		mode = "enabled"
	}
	return fmt.Sprintf("# Managed by NetBee OS (netbeed)\nMODE=%q\nFLOW_ENTRIES=32768\n", mode)
}

func readProcInt(path string, def int) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return def
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return def
	}
	return v
}

func ReadRouterSysctl() RouterSysctlConfig {
	return RouterSysctlConfig{
		ConntrackMax:    readProcInt("/proc/sys/net/netfilter/nf_conntrack_max", 131072),
		TCPSynCookies:   readProcInt("/proc/sys/net/ipv4/tcp_syncookies", 1) == 1,
		RPFilter:        readProcInt("/proc/sys/net/ipv4/conf/all/rp_filter", 1),
		IgnoreBroadcast: readProcInt("/proc/sys/net/ipv4/icmp_echo_ignore_broadcasts", 1) == 1,
		IPv4Forwarding:  readProcInt("/proc/sys/net/ipv4/ip_forward", 1) == 1,
		IPv6Forwarding:  readProcInt("/proc/sys/net/ipv6/conf/all/forwarding", 1) == 1,
	}
}

func RenderRouterSysctlConf(c RouterSysctlConfig) string {
	b2i := func(v bool) int {
		if v {
			return 1
		}
		return 0
	}
	return fmt.Sprintf(
		"# Managed by NetBee OS (netbeed) - Router & Firewall Kernel Parameters\n"+
			"kernel.panic = 3\n"+
			"kernel.printk = 7 4 1 7\n"+
			"kernel.kptr_restrict = 2\n"+
			"kernel.dmesg_restrict = 1\n"+
			"fs.protected_hardlinks = 1\n"+
			"fs.protected_symlinks = 1\n"+
			"fs.suid_dumpable = 0\n"+
			"net.core.bpf_jit_enable = 1\n"+
			"net.core.bpf_jit_harden = 2\n"+
			"net.core.default_qdisc = fq_codel\n"+
			"net.ipv4.tcp_congestion_control = bbr\n"+
			"net.core.netdev_max_backlog = 4096\n"+
			"net.core.netdev_budget = 600\n"+
			"net.core.netdev_budget_usecs = 8000\n"+
			"net.ipv4.ip_forward = %d\n"+
			"net.ipv4.ip_nonlocal_bind = 1\n"+
			"net.ipv6.conf.all.forwarding = %d\n"+
			"net.ipv6.conf.default.forwarding = %d\n"+
			"net.ipv4.conf.all.rp_filter = %d\n"+
			"net.ipv4.conf.default.rp_filter = %d\n"+
			"net.ipv4.tcp_syncookies = %d\n"+
			"net.ipv4.tcp_mtu_probing = 1\n"+
			"net.ipv4.tcp_fin_timeout = 30\n"+
			"net.ipv4.tcp_keepalive_time = 120\n"+
			"net.ipv4.conf.all.accept_redirects = 0\n"+
			"net.ipv4.conf.default.accept_redirects = 0\n"+
			"net.ipv4.conf.all.send_redirects = 0\n"+
			"net.ipv4.conf.default.send_redirects = 0\n"+
			"net.ipv4.conf.all.accept_source_route = 0\n"+
			"net.ipv4.conf.default.accept_source_route = 0\n"+
			"net.ipv6.conf.all.accept_redirects = 0\n"+
			"net.ipv6.conf.default.accept_redirects = 0\n"+
			"net.ipv6.conf.all.accept_source_route = 0\n"+
			"net.ipv6.conf.default.accept_source_route = 0\n"+
			"net.ipv6.conf.all.accept_ra = 0\n"+
			"net.ipv6.conf.default.accept_ra = 0\n"+
			"net.ipv6.conf.all.autoconf = 0\n"+
			"net.ipv6.conf.default.autoconf = 0\n"+
			"net.ipv6.conf.all.use_tempaddr = 0\n"+
			"net.ipv6.conf.all.drop_unicast_in_l2_multicast = 1\n"+
			"net.ipv4.icmp_echo_ignore_broadcasts = %d\n"+
			"net.ipv4.icmp_ignore_bogus_error_responses = 1\n"+
			"net.netfilter.nf_conntrack_max = %d\n"+
			"net.netfilter.nf_conntrack_acct = 1\n"+
			"net.netfilter.nf_conntrack_tcp_loose = 0\n"+
			"net.netfilter.nf_conntrack_tcp_timeout_established = 7440\n"+
			"net.netfilter.nf_conntrack_udp_timeout = 60\n"+
			"net.netfilter.nf_conntrack_udp_timeout_stream = 180\n"+
			"net.core.rmem_max = 16777216\n"+
			"net.core.wmem_max = 16777216\n",
		b2i(c.IPv4Forwarding), b2i(c.IPv6Forwarding), b2i(c.IPv6Forwarding), c.RPFilter, c.RPFilter,
		b2i(c.TCPSynCookies), b2i(c.IgnoreBroadcast), c.ConntrackMax,
	)
}

func (s *Server) handleGetSysctl(w http.ResponseWriter, r *http.Request) {
	ctCount, _ := sys.ReadConntrackCounts()
	cfg := ReadRouterSysctl()
	cfg.PacketSteering = ReadPacketSteeringMode(s.packetSteeringConfPath())
	writeJSON(w, http.StatusOK, map[string]any{
		"config":          cfg,
		"conntrack_count": ctCount,
	})
}

func (s *Server) handleSetSysctl(w http.ResponseWriter, r *http.Request) {
	var req RouterSysctlConfig
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.ConntrackMax < 4096 || req.ConntrackMax > 1048576 {
		writeErr(w, http.StatusBadRequest, "conntrack_max must be between 4096 and 1048576")
		return
	}
	if req.RPFilter < 0 || req.RPFilter > 2 {
		writeErr(w, http.StatusBadRequest, "rp_filter must be 0, 1, or 2")
		return
	}
	psMode := ReadPacketSteeringMode(s.packetSteeringConfPath())
	if req.PacketSteering != "" {
		if req.PacketSteering != "enabled" && req.PacketSteering != "all_cpus" && req.PacketSteering != "disabled" {
			writeErr(w, http.StatusBadRequest, "packet_steering must be enabled, all_cpus, or disabled")
			return
		}
		psMode = req.PacketSteering
	}
	req.PacketSteering = psMode
	if err := config.AtomicWriteFile(s.packetSteeringConfPath(), []byte(RenderPacketSteeringConf(psMode)), 0644); err != nil && os.Geteuid() == 0 {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if _, err := os.Stat("/usr/sbin/netbee-packet-steering"); err == nil {
		act := "restart"
		if psMode == "disabled" {
			act = "stop"
		}
		_, _ = sys.Run(5*time.Second, "/usr/sbin/netbee-packet-steering", act)
	}
	if s.Cfg.PacketSteeringConfPath != "/etc/netbee/packet-steering.conf" && os.Geteuid() != 0 {
		// In non-root local test mode, skip writing /etc/sysctl.d if read-only while still persisting packet steering config
		_ = config.AtomicWriteFile(sysctlRouterConfPath, []byte(RenderRouterSysctlConf(req)), 0644)
	} else {
		if err := config.AtomicWriteFile(sysctlRouterConfPath, []byte(RenderRouterSysctlConf(req)), 0644); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		_, _ = sys.Run(5*time.Second, "sysctl", "-p", sysctlRouterConfPath)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": req})
}

const defaultRCLocalContent = "#!/bin/sh\n# NetBee OS - Local Startup Script (/etc/rc.local)\n# Commands placed here run at the end of system boot via /etc/init.d/S99local.\n\nexit 0\n"

func (s *Server) handleGetRCLocal(w http.ResponseWriter, r *http.Request) {
	p := s.rcLocalPath()
	b, err := os.ReadFile(p)
	content := defaultRCLocalContent
	if err == nil {
		content = string(b)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"path":    p,
		"content": content,
	})
}

func (s *Server) handleSetRCLocal(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Content string `json:"content"`
		RunNow  bool   `json:"run_now"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if len(req.Content) > 16384 || strings.ContainsRune(req.Content, '\x00') {
		writeErr(w, http.StatusBadRequest, "rc.local script exceeds 16 KB or contains invalid null bytes")
		return
	}
	content := strings.ReplaceAll(req.Content, "\r\n", "\n")
	if strings.TrimSpace(content) == "" {
		content = defaultRCLocalContent
	} else if !strings.HasSuffix(content, "\n") {
		content += "\n"
	}

	tmpFile, err := os.CreateTemp("", "netbee-rclocal-*.sh")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)
	if _, err := tmpFile.WriteString(content); err != nil {
		_ = tmpFile.Close()
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := tmpFile.Close(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	if _, shErr := os.Stat("/bin/sh"); shErr == nil {
		if res, synErr := sys.Run(3*time.Second, "/bin/sh", "-n", tmpPath); synErr != nil {
			msg := strings.TrimSpace(res.Stderr)
			if msg == "" {
				msg = synErr.Error()
			}
			writeErr(w, http.StatusBadRequest, "shell syntax check failed: "+msg)
			return
		}
	}

	targetPath := s.rcLocalPath()
	if err := config.AtomicWriteFile(targetPath, []byte(content), 0755); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	runOutput := ""
	if req.RunNow {
		res, runErr := sys.Run(10*time.Second, "/bin/sh", targetPath)
		runOutput = strings.TrimSpace(res.Stdout + "\n" + res.Stderr)
		if runErr != nil {
			writeErr(w, http.StatusBadRequest, "rc.local saved, but execution failed: "+runOutput)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"path":    targetPath,
		"ran_now": req.RunNow,
		"output":  runOutput,
	})
}

// --- HTTPS TLS Certificate Inspection & Upload ---

func readLocalCAMetadata(tlsDir string) (present bool, subject, fingerprint, notAfter string) {
	caBytes, err := os.ReadFile(filepath.Join(tlsDir, "ca.crt"))
	if err != nil {
		return false, "", "", ""
	}
	block, _ := pem.Decode(caBytes)
	if block == nil {
		return false, "", "", ""
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !caCert.IsCA {
		return false, "", "", ""
	}
	sum := sha256.Sum256(caCert.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return true, caCert.Subject.String(), strings.Join(parts, ":"), caCert.NotAfter.Format(time.RFC3339)
}

func (s *Server) handleGetTLS(w http.ResponseWriter, r *http.Request) {
	certPath := filepath.Join(s.Cfg.TLSDIR, "server.crt")
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"present": false})
		return
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		writeJSON(w, http.StatusOK, map[string]any{"present": false})
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	ips := []string{}
	for _, ip := range cert.IPAddresses {
		ips = append(ips, ip.String())
	}
	dnsNames := cert.DNSNames
	if dnsNames == nil {
		dnsNames = []string{}
	}
	isAuto := len(cert.Issuer.Organization) == 1 && cert.Issuer.Organization[0] == "NetBee OS" && cert.Subject.CommonName == "netbee.lan"
	caPresent, caSubject, caFp, caNotAfter := readLocalCAMetadata(s.Cfg.TLSDIR)
	writeJSON(w, http.StatusOK, map[string]any{
		"present":               true,
		"subject":               cert.Subject.String(),
		"issuer":                cert.Issuer.String(),
		"not_before":            cert.NotBefore.Format(time.RFC3339),
		"not_after":             cert.NotAfter.Format(time.RFC3339),
		"dns_names":             dnsNames,
		"ip_addresses":          ips,
		"auto_self_signed":      isAuto,
		"ca_present":            caPresent,
		"ca_subject":            caSubject,
		"ca_fingerprint_sha256": caFp,
		"ca_not_after":          caNotAfter,
	})
}

func (s *Server) handleDownloadLocalCA(w http.ResponseWriter, r *http.Request) {
	caPath := filepath.Join(s.Cfg.TLSDIR, "ca.crt")
	pemBytes, err := os.ReadFile(caPath)
	if err != nil {
		writeErr(w, http.StatusNotFound, "local root CA certificate not found")
		return
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		writeErr(w, http.StatusInternalServerError, "invalid local CA PEM")
		return
	}
	if caCert, err := x509.ParseCertificate(block.Bytes); err != nil || !caCert.IsCA {
		writeErr(w, http.StatusInternalServerError, "invalid local CA certificate")
		return
	}
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="netbee-local-ca.crt"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pemBytes)
}

func (s *Server) handleSetTLS(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
		Reload  bool   `json:"reload"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	kp, err := tls.X509KeyPair([]byte(req.CertPEM), []byte(req.KeyPEM))
	if err != nil || len(kp.Certificate) == 0 {
		writeErr(w, http.StatusBadRequest, "invalid TLS certificate/private key pair")
		return
	}
	if _, err := x509.ParseCertificate(kp.Certificate[0]); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid X.509 leaf certificate")
		return
	}
	if err := os.MkdirAll(s.Cfg.TLSDIR, 0700); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = os.Chmod(s.Cfg.TLSDIR, 0700)
	certPath := filepath.Join(s.Cfg.TLSDIR, "server.crt")
	keyPath := filepath.Join(s.Cfg.TLSDIR, "server.key")
	prevCert, prevCertErr := os.ReadFile(certPath)
	if err := config.AtomicWriteFile(certPath, []byte(req.CertPEM), 0644); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := config.AtomicWriteFile(keyPath, []byte(req.KeyPEM), 0600); err != nil {
		// Restore previous certificate so server.crt and server.key never stay mismatched.
		restoreFileSnapshot(certPath, prevCert, prevCertErr, 0644)
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.Reload {
		go func() {
			time.Sleep(400 * time.Millisecond)
			_, _ = sys.RunInitScript(10*time.Second, "/etc/init.d/S90netbeed", "restart")
		}()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "reloading": req.Reload})
}

// refreshAutoTLSForLANIP regenerates the auto-managed TLS leaf certificate when
// the router LAN IP changes so clients trusting NetBee's Local CA connect cleanly
// during the 60s anti-lockout confirmation window. Custom user certs are untouched.
func (s *Server) refreshAutoTLSForLANIP(lanIP string) {
	if s.Cfg.TLSDIR == "" {
		return
	}
	parsedIP := net.ParseIP(strings.TrimSpace(lanIP))
	if parsedIP == nil {
		return
	}
	certPath := filepath.Join(s.Cfg.TLSDIR, "server.crt")
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return
	}
	isNetBeeManaged := len(cert.Subject.Organization) > 0 && cert.Subject.Organization[0] == "NetBee OS"
	if !isNetBeeManaged {
		return
	}
	for _, existing := range cert.IPAddresses {
		if existing.Equal(parsedIP) {
			return
		}
	}
	_, _, _ = GenerateSelfSignedTLS(s.Cfg.TLSDIR, parsedIP.String())
}

func ensureLocalRootCA(tlsDir string) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	caCertPath := filepath.Join(tlsDir, "ca.crt")
	caKeyPath := filepath.Join(tlsDir, "ca.key")

	if certBytes, err1 := os.ReadFile(caCertPath); err1 == nil {
		if keyBytes, err2 := os.ReadFile(caKeyPath); err2 == nil {
			cb, _ := pem.Decode(certBytes)
			kb, _ := pem.Decode(keyBytes)
			if cb != nil && kb != nil {
				caCert, errC := x509.ParseCertificate(cb.Bytes)
				caKey, errK := x509.ParseECPrivateKey(kb.Bytes)
				if errC == nil && errK == nil && caCert.IsCA && time.Now().Before(caCert.NotAfter.AddDate(0, -1, 0)) {
					return caCert, caKey, certBytes, nil
				}
			}
		}
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&caKey.PublicKey)
	if err != nil {
		return nil, nil, nil, err
	}
	pubHash := sha256.Sum256(pubDER)
	ski := pubHash[:20]
	shortID := fmt.Sprintf("%02X%02X%02X%02X", pubHash[0], pubHash[1], pubHash[2], pubHash[3])

	now := time.Now().UTC()
	if now.Year() < 2025 {
		now = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	notBefore := now.Add(-24 * time.Hour)
	notAfter := notBefore.AddDate(10, 0, 0)

	caTpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "NetBee OS Local Root CA (" + shortID + ")",
			Organization: []string{"NetBee OS"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SubjectKeyId:          ski,
	}

	caDER, err := x509.CreateCertificate(rand.Reader, &caTpl, &caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, nil, nil, err
	}
	caKeyDER, err := x509.MarshalECPrivateKey(caKey)
	if err != nil {
		return nil, nil, nil, err
	}

	caCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: caKeyDER})
	if err := config.AtomicWriteFile(caCertPath, caCertPEM, 0644); err != nil {
		return nil, nil, nil, err
	}
	if err := config.AtomicWriteFile(caKeyPath, caKeyPEM, 0600); err != nil {
		return nil, nil, nil, err
	}
	return caCert, caKey, caCertPEM, nil
}

// GenerateSelfSignedTLS generates a per-device Local Root CA (if absent) and signs an
// ECDSA P-256 SAN server leaf certificate (820-day validity) + full PEM chain.
// IsAutoManagedTLSCert reports whether certPath holds a NetBee auto-managed leaf certificate.
func IsAutoManagedTLSCert(certPath string) bool {
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		return false
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	return len(cert.Issuer.Organization) == 1 && cert.Issuer.Organization[0] == "NetBee OS" && cert.Subject.CommonName == "netbee.lan"
}

func GenerateSelfSignedTLS(tlsDir, lanIP string) (string, string, error) {
	return GenerateSelfSignedTLSForHost(tlsDir, lanIP, "")
}

func GenerateSelfSignedTLSForHost(tlsDir, lanIP, extraHost string) (string, string, error) {
	if err := os.MkdirAll(tlsDir, 0700); err != nil {
		return "", "", err
	}
	_ = os.Chmod(tlsDir, 0700)
	certPath := filepath.Join(tlsDir, "server.crt")
	keyPath := filepath.Join(tlsDir, "server.key")

	caCert, caKey, caCertPEM, err := ensureLocalRootCA(tlsDir)
	if err != nil {
		return "", "", err
	}

	parsedLAN := net.ParseIP(lanIP)
	if parsedLAN == nil {
		parsedLAN = net.ParseIP("192.168.10.1")
	}
	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1"), parsedLAN}

	dnsSet := map[string]bool{"netbee": true, "netbee.lan": true, "hive.lan": true, "localhost": true}
	dnsNames := []string{"netbee", "netbee.lan", "hive.lan", "localhost"}
	addHost := func(raw string) {
		hn := strings.ToLower(strings.TrimSpace(raw))
		if hn == "" || !sys.ValidHost(hn) {
			return
		}
		for _, candidate := range []string{hn, hn + ".lan"} {
			if !dnsSet[candidate] {
				dnsSet[candidate] = true
				dnsNames = append(dnsNames, candidate)
			}
		}
	}
	if hn, err := os.Hostname(); err == nil {
		addHost(hn)
	}
	addHost(extraHost)

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return "", "", err
	}
	pubHash := sha256.Sum256(pubDER)

	now := time.Now().UTC()
	if now.Year() < 2025 {
		now = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	notBefore := now.Add(-24 * time.Hour)
	notAfter := notBefore.AddDate(0, 0, 820) // <= 825 days for Chrome/Safari/Firefox compliance

	tpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "netbee.lan",
			Organization: []string{"NetBee OS"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          pubHash[:20],
		AuthorityKeyId:        caCert.SubjectKeyId,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tpl, caCert, &priv.PublicKey, caKey)
	if err != nil {
		return "", "", err
	}
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", err
	}

	// Write full chain (leaf + local Root CA) so clients see issuer metadata cleanly
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	chainPEM := append(leafPEM, caCertPEM...)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})

	if err := config.AtomicWriteFile(certPath, chainPEM, 0644); err != nil {
		return "", "", err
	}
	if err := config.AtomicWriteFile(keyPath, keyPEM, 0600); err != nil {
		return "", "", err
	}
	return certPath, keyPath, nil
}

func (s *Server) handleDeleteTLS(w http.ResponseWriter, r *http.Request) {
	// Regenerate atomically in place so a failure never leaves TLS cert/key missing on disk
	if _, _, err := GenerateSelfSignedTLS(s.Cfg.TLSDIR, s.Store.Get().LAN.IP); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if _, err := os.Stat("/etc/init.d/S90netbeed"); err == nil {
		go func() {
			time.Sleep(400 * time.Millisecond)
			_, _ = sys.RunInitScript(10*time.Second, "/etc/init.d/S90netbeed", "restart")
		}()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"auto_self_signed": true,
		"message":          "reverted to NetBee OS automatic self-signed ECDSA certificate",
	})
}

func (s *Server) handleReboot(w http.ResponseWriter, r *http.Request) {
	// If an OTA update is staged in PENDING_TRYBOOT, use TrybootReboot so a standard
	// reboot activates the newly flashed slot instead of cancelling it and marking it bad.
	pendingTryboot := readRAUCBootEnv(raucBootEnvPath).PendingTryboot != ""
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"tryboot": pendingTryboot,
		"message": "rebooting in 1 second",
	})
	go func() {
		time.Sleep(1 * time.Second)
		if s.peaks != nil {
			s.peaks.Stop()
		}
		if pendingTryboot {
			_ = TrybootReboot()
			return
		}
		_, _ = sys.Run(5*time.Second, "/sbin/reboot")
	}()
}

func (s *Server) handlePoweroff(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "powering off in 1 second"})
	go func() {
		time.Sleep(1 * time.Second)
		if s.peaks != nil {
			s.peaks.Stop()
		}
		_, _ = sys.Run(5*time.Second, "/sbin/poweroff")
	}()
}

func (s *Server) handlePendingCommit(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.Rollback.Status())
}

func (s *Server) handleConfirmCommit(w http.ResponseWriter, r *http.Request) {
	ok := s.Rollback.Confirm()
	writeJSON(w, http.StatusOK, map[string]any{"confirmed": ok})
}

func (s *Server) handleRollbackNow(w http.ResponseWriter, r *http.Request) {
	ok := s.Rollback.RevertNow()
	writeJSON(w, http.StatusOK, map[string]any{"reverted": ok})
}

var (
	encryptedBackupMagicV1 = []byte{'N', 'B', 'B', 'A', 'K', '1', 0, 0}
	encryptedBackupMagic   = []byte{'N', 'B', 'B', 'A', 'K', '2', 0, 0}
)

func isEncryptedBackupArchive(data []byte) bool {
	return bytes.HasPrefix(data, encryptedBackupMagic) || bytes.HasPrefix(data, encryptedBackupMagicV1)
}

func deriveBackupKey(passphrase string, salt []byte, iterations int) []byte {
	prf := hmac.New(sha256.New, []byte(passphrase))
	buf := make([]byte, len(salt)+4)
	copy(buf, salt)
	buf[len(salt)+3] = 1
	prf.Write(buf)
	u := prf.Sum(make([]byte, 0, sha256.Size))
	dk := make([]byte, len(u))
	copy(dk, u)
	for i := 1; i < iterations; i++ {
		prf.Reset()
		prf.Write(u)
		u = prf.Sum(u[:0])
		for j := range dk {
			dk[j] ^= u[j]
		}
	}
	return dk
}

// EncryptBackupArchive encrypts a backup tar.gz payload using PBKDF2-HMAC-SHA256 (600k iters) + AES-256-GCM.
func EncryptBackupArchive(plain []byte, passphrase string) ([]byte, error) {
	if len(passphrase) < 8 || len(passphrase) > 128 {
		return nil, errors.New("backup passphrase must be between 8 and 128 characters")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	key := deriveBackupKey(passphrase, salt, 600000)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plain, encryptedBackupMagic)
	out := make([]byte, 0, len(encryptedBackupMagic)+len(salt)+len(nonce)+len(ct))
	out = append(out, encryptedBackupMagic...)
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

// DecryptBackupArchive decrypts an AES-256-GCM encrypted .nbak archive (supporting both NBBAK2 600k and legacy NBBAK1 100k).
func DecryptBackupArchive(enc []byte, passphrase string) ([]byte, error) {
	var magic []byte
	var iters int
	switch {
	case bytes.HasPrefix(enc, encryptedBackupMagic):
		magic = encryptedBackupMagic
		iters = 600000
	case bytes.HasPrefix(enc, encryptedBackupMagicV1):
		magic = encryptedBackupMagicV1
		iters = 100000
	default:
		return enc, nil
	}
	if strings.TrimSpace(passphrase) == "" {
		return nil, errors.New("encrypted backup requires a passphrase")
	}
	if len(passphrase) > 128 {
		return nil, errors.New("backup passphrase exceeds maximum length")
	}
	headerLen := len(magic) + 16 + 12
	if len(enc) <= headerLen+16 {
		return nil, errors.New("corrupted encrypted backup archive")
	}
	salt := enc[len(magic) : len(magic)+16]
	nonce := enc[len(magic)+16 : headerLen]
	ct := enc[headerLen:]
	key := deriveBackupKey(passphrase, salt, iters)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, ct, magic)
	if err != nil {
		return nil, errors.New("incorrect backup passphrase or corrupted archive")
	}
	return plain, nil
}

func (s *Server) handleBackupDownload(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Passphrase string `json:"passphrase"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	passphrase := req.Passphrase
	if passphrase != "" && (strings.TrimSpace(passphrase) == "" || len(passphrase) < 8 || len(passphrase) > 128) {
		writeErr(w, http.StatusBadRequest, "backup passphrase must be 8–128 non-whitespace characters")
		return
	}

	tmpDir, err := os.MkdirTemp("", "netbee-backup-*")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = os.Chmod(tmpDir, 0700)
	defer os.RemoveAll(tmpDir)
	tmp := filepath.Join(tmpDir, "backup.tar.gz")
	if _, err := sys.Run(15*time.Second, "/usr/sbin/netbee-backup", "create", tmp); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	data, err := os.ReadFile(tmp)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	ts := time.Now().Format("20060102-150405")
	if passphrase != "" {
		enc, err := EncryptBackupArchive(data, passphrase)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="netbee-backup-%s.nbak"`, ts))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(enc)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="netbee-backup-%s.tar.gz"`, ts))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

type BackupFileItem struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

func (s *Server) handleGetBackupFiles(w http.ResponseWriter, r *http.Request) {
	seen := map[string]bool{}
	var items []BackupFileItem
	var totalBytes int64

	addIfRegular := func(absPath string) {
		cleanAbs := filepath.Clean(absPath)
		if seen[cleanAbs] {
			return
		}
		info, err := os.Lstat(cleanAbs)
		if err != nil || !info.Mode().IsRegular() {
			return
		}
		seen[cleanAbs] = true
		items = append(items, BackupFileItem{Path: cleanAbs, Size: info.Size()})
		totalBytes += info.Size()
	}

	for rel := range allowedBackupExactFiles {
		// Keep legacy restore paths out of the active "View Files" inventory when netbee-backup does not archive them.
		if rel == "etc/nftables.conf" || rel == "home/netbee/.ssh/authorized_keys" {
			continue
		}
		addIfRegular("/" + rel)
	}
	for _, prefix := range allowedBackupTreePrefixes {
		root := "/" + prefix
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			addIfRegular(p)
			return nil
		})
	}
	if s.Cfg.StatePath != "" {
		addIfRegular(s.Cfg.StatePath)
	}
	if s.Cfg.RCLocalPath != "" {
		addIfRegular(s.Cfg.RCLocalPath)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Path < items[j].Path })
	if items == nil {
		items = []BackupFileItem{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"files":       items,
		"count":       len(items),
		"total_bytes": totalBytes,
	})
}

func (s *Server) handleFactoryReset(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Confirm string `json:"confirm"`
		Reboot  *bool  `json:"reboot"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if strings.TrimSpace(req.Confirm) != "RESET" {
		writeErr(w, http.StatusBadRequest, "confirmation token must be 'RESET'")
		return
	}
	wantReboot := true
	if req.Reboot != nil {
		wantReboot = *req.Reboot
	}

	s.Rollback.Confirm()
	if err := s.Store.ResetToDefaults(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = config.AtomicWriteFile(s.rcLocalPath(), []byte(defaultRCLocalContent), 0755)
	_ = config.AtomicWriteFile(s.packetSteeringConfPath(), []byte(RenderPacketSteeringConf("enabled")), 0644)
	_ = config.AtomicWriteFile(s.sqmConfPath(), []byte(RenderSQMConf(DefaultSQMConfig())), 0644)

	if os.Geteuid() == 0 {
		if _, err := os.Stat("/usr/sbin/netbee-factory-reset"); err == nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":        true,
				"rebooting": wantReboot,
				"message":   "factory reset initiated; router is restoring defaults (192.168.10.1, password 'netbee')",
			})
			go func(doReboot bool) {
				time.Sleep(500 * time.Millisecond)
				args := []string{"--yes"}
				if !doReboot {
					args = append(args, "--no-reboot")
				}
				if err := sys.StartDetached("/usr/sbin/netbee-factory-reset", args...); err != nil {
					log.Printf("factory reset detached start failed: %v", err)
				}
			}(wantReboot)
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"rebooting": false,
		"message":   "router configuration state reset to factory defaults",
	})
}

func isAllowedBackupEntry(raw string, isDir bool) error {
	if raw == "" || strings.ContainsAny(raw, "\x00\r\n") {
		return errors.New("empty or malformed archive entry name")
	}
	trimmed := strings.TrimPrefix(raw, "./")
	trimmed = strings.TrimSuffix(trimmed, "/")
	if trimmed == "" || trimmed == "." {
		if isDir {
			return nil
		}
		return errors.New("invalid root archive entry")
	}
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(trimmed, "/") || strings.Contains(raw, "..") || strings.Contains(raw, `\`) {
		return fmt.Errorf("unsafe archive path rejected: %s", raw)
	}
	clean := filepath.Clean(trimmed)
	if strings.HasPrefix(clean, "/") || clean == ".." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("unsafe archive path rejected: %s", raw)
	}

	if isDir {
		if allowedBackupDirs[clean] {
			return nil
		}
		for _, prefix := range allowedBackupTreePrefixes {
			if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
				return nil
			}
		}
		return fmt.Errorf("disallowed backup directory rejected: %s", raw)
	}

	if allowedBackupExactFiles[clean] {
		return nil
	}
	for _, prefix := range allowedBackupTreePrefixes {
		if strings.HasPrefix(clean, prefix+"/") {
			return nil
		}
	}
	return fmt.Errorf("disallowed backup file path rejected: %s", raw)
}

// ValidateBackupArchiveEntries validates newline-separated relative paths against the strict NetBee backup allowlist.
func ValidateBackupArchiveEntries(listing string) error {
	for _, line := range strings.Split(listing, "\n") {
		entry := strings.TrimSpace(line)
		if entry == "" {
			continue
		}
		isDir := strings.HasSuffix(entry, "/")
		if err := isAllowedBackupEntry(entry, isDir); err != nil {
			return err
		}
	}
	return nil
}

// ValidateBackupTarGz inspects the .tar.gz archive in-memory using Go's stdlib compress/gzip + archive/tar,
// blocking tar-slip, symlinks, hardlinks, device nodes, gzip decompression bombs, and /etc/shadow or hook overwrites.
func ValidateBackupTarGz(data []byte) error {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("invalid gzip archive: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	var totalBytes int64
	entries := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("invalid tar header: %w", err)
		}
		entries++
		if entries > maxBackupEntries {
			return fmt.Errorf("backup archive contains too many entries (max %d)", maxBackupEntries)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := isAllowedBackupEntry(hdr.Name, true); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := isAllowedBackupEntry(hdr.Name, false); err != nil {
				return err
			}
			if hdr.Size < 0 || hdr.Size > 8<<20 {
				return fmt.Errorf("archive file too large: %s", hdr.Name)
			}
			cleanName := filepath.Clean(strings.TrimPrefix(hdr.Name, "./"))
			if cleanName == "etc/netbee/sqm.conf" || cleanName == "etc/netbee/packet-steering.conf" {
				if hdr.Size > 64<<10 {
					return fmt.Errorf("shell config file too large: %s", hdr.Name)
				}
				buf, readErr := io.ReadAll(io.LimitReader(tr, (maxBackupUncompressedBytes-totalBytes)+1))
				if readErr != nil {
					return fmt.Errorf("corrupt archive stream in %s: %w", hdr.Name, readErr)
				}
				totalBytes += int64(len(buf))
				if totalBytes > maxBackupUncompressedBytes {
					return errors.New("backup archive exceeds maximum uncompressed size (32 MB)")
				}
				if err := validateShellKVContent(cleanName, buf); err != nil {
					return err
				}
				continue
			}
			n, copyErr := io.Copy(io.Discard, io.LimitReader(tr, (maxBackupUncompressedBytes-totalBytes)+1))
			if copyErr != nil {
				return fmt.Errorf("corrupt archive stream in %s: %w", hdr.Name, copyErr)
			}
			totalBytes += n
			if totalBytes > maxBackupUncompressedBytes {
				return errors.New("backup archive exceeds maximum uncompressed size (32 MB)")
			}
		case tar.TypeXHeader, tar.TypeXGlobalHeader:
			continue
		default:
			return fmt.Errorf("unsupported or unsafe tar entry type (%c) for %s", hdr.Typeflag, hdr.Name)
		}
	}
	if entries == 0 {
		return errors.New("backup archive contains no files")
	}
	return nil
}

func (s *Server) handleBackupRestore(w http.ResponseWriter, r *http.Request) {
	data, err := readBoundedBody(r, maxBackupUploadBytes)
	if err != nil {
		if errors.Is(err, errPayloadTooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "backup archive exceeds 16 MB limit")
			return
		}
		writeErr(w, http.StatusBadRequest, "unreadable backup archive")
		return
	}
	if len(data) == 0 {
		writeErr(w, http.StatusBadRequest, "empty backup archive")
		return
	}
	if isEncryptedBackupArchive(data) {
		passphrase := r.Header.Get("X-Backup-Passphrase")
		if b64 := strings.TrimSpace(r.Header.Get("X-Backup-Passphrase-B64")); b64 != "" {
			rawPass, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				writeErr(w, http.StatusBadRequest, "invalid base64 backup passphrase header")
				return
			}
			passphrase = string(rawPass)
		}
		dec, decErr := DecryptBackupArchive(data, passphrase)
		if decErr != nil {
			writeErr(w, http.StatusBadRequest, decErr.Error())
			return
		}
		data = dec
	}
	if err := ValidateBackupTarGz(data); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	f, err := os.CreateTemp("/tmp", "netbee-restore-*.tar.gz")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	_ = f.Chmod(0600)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = f.Close()

	// Disarm any pending 60s rollback timer before restoring so it cannot overwrite restored files
	s.Rollback.Confirm()
	res, err := sys.Run(20*time.Second, "/usr/sbin/netbee-backup", "restore", tmp)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.Store.Reload(); err != nil {
		writeErr(w, http.StatusBadRequest, "restored state.json is invalid: "+err.Error())
		return
	}
	if err := s.Auth.Reload(); err != nil {
		writeErr(w, http.StatusBadRequest, "restored auth.json is invalid: "+err.Error())
		return
	}
	st := s.Store.Get()
	syncInitScriptAutostarts(st.DisabledServices)
	_ = s.syncRootCrontab(st.CronJobs)
	// Regenerate derived OS configuration files from validated state.json instead
	// of extracting raw root-executed files (interfaces, ppp peers, udev rules, netif.env).
	if os.Geteuid() == 0 {
		_ = syncNetIfConfigs(st)
		_ = config.AtomicWriteFile("/etc/network/interfaces", []byte(RenderInterfacesFile(st.LAN, st.WAN)), 0644)
		_ = config.AtomicWriteFile("/etc/dhcpcd.conf", []byte(RenderDHCPCDConf(st.LAN, st.WAN)), 0644)
		if wanUsesPPPoE(st.WAN) {
			_ = os.MkdirAll("/etc/ppp/peers", 0755)
			_ = config.AtomicWriteFile("/etc/ppp/peers/wan-pppoe", []byte(RenderPPPoEPeer(st.WAN)), 0600)
		}
		if rawDropbear, err := os.ReadFile("/etc/default/dropbear"); err == nil {
			pwAuth, allowRoot, idle := ParseDropbearConfEx(string(rawDropbear))
			_ = config.AtomicWriteFile("/etc/default/dropbear", []byte(RenderDropbearConfEx(st.LAN.IP, pwAuth, allowRoot, idle)), 0644)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"reauth_required":    true,
		"reboot_recommended": true,
		"output":             strings.TrimSpace(res.Stdout),
	})
}

func (s *Server) handleSystemLogs(w http.ResponseWriter, r *http.Request) {
	lines := 200
	if q := r.URL.Query().Get("lines"); q != "" {
		if n, err := strconv.Atoi(q); err == nil && n > 0 && n <= 2000 {
			lines = n
		}
	}
	filter := strings.ToLower(r.URL.Query().Get("filter"))
	const maxSyslogReadBytes = 2 << 20 // 2 MiB bounded tail read
	f, err := os.Open("/var/log/messages")
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"lines": []string{}, "count": 0})
		return
	}
	defer f.Close()
	if st, statErr := f.Stat(); statErr == nil && st.Size() > maxSyslogReadBytes {
		_, _ = f.Seek(-maxSyslogReadBytes, io.SeekEnd)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSyslogReadBytes))
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"lines": []string{}, "count": 0})
		return
	}
	trimmed := strings.TrimRight(string(data), "\n")
	out := []string{}
	if trimmed != "" {
		for _, line := range strings.Split(trimmed, "\n") {
			if filter != "" && !strings.Contains(strings.ToLower(line), filter) {
				continue
			}
			out = append(out, line)
		}
	}
	if len(out) > lines {
		out = out[len(out)-lines:]
	}
	writeJSON(w, http.StatusOK, map[string]any{"lines": out, "count": len(out)})
}

func (s *Server) handleKernelLogs(w http.ResponseWriter, r *http.Request) {
	lines := 200
	if q := r.URL.Query().Get("lines"); q != "" {
		if n, err := strconv.Atoi(q); err == nil && n > 0 && n <= 2000 {
			lines = n
		}
	}
	res, err := sys.Run(5*time.Second, "dmesg")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	trimmed := strings.TrimRight(res.Stdout, "\n")
	out := []string{}
	if trimmed != "" {
		out = strings.Split(trimmed, "\n")
	}
	if len(out) > lines {
		out = out[len(out)-lines:]
	}
	writeJSON(w, http.StatusOK, map[string]any{"lines": out, "count": len(out)})
}

func (s *Server) handleLogsRotate(w http.ResponseWriter, r *http.Request) {
	if _, err := sys.Run(10*time.Second, "/usr/sbin/logrotate", "-f", "-s", "/run/logrotate.status", "/etc/logrotate.conf"); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleLogsClear(w http.ResponseWriter, r *http.Request) {
	// Truncate in-place so syslogd's open file descriptor continues writing cleanly
	if err := os.Truncate("/var/log/messages", 0); err != nil && !os.IsNotExist(err) {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

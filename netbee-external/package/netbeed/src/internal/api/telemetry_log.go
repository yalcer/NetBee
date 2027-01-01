// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2027 Y.A.C. (yalcer)
// Project: NetBeeRF (https://github.com/yalcer/NetBee)

package api

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yalcer/netbee/netbeed/internal/config"
	"github.com/yalcer/netbee/netbeed/internal/sys"
)

const (
	telemetryMaxBytes  = 512 * 1024 // 512 KiB ring-buffered cap for microSD wear safety
	telemetryKeepLines = 300
)

// TelemetryEvent represents a single structured local diagnostic record stored in JSONL.
type TelemetryEvent struct {
	Timestamp string            `json:"ts"`
	Level     string            `json:"level"`    // info | warn | error | critical
	Category  string            `json:"category"` // ota | boot | service | network | watchdog | kernel | system
	Code      string            `json:"code"`
	Slot      string            `json:"slot,omitempty"`
	Version   string            `json:"version,omitempty"`
	Message   string            `json:"message"`
	Meta      map[string]string `json:"meta,omitempty"`
}

type localTelemetry struct {
	mu       sync.Mutex
	path     string
	version  string
	slot     string
	cooldown map[string]time.Time
}

func resolveTelemetryPath(statePath string) string {
	// Keep isolated temp paths in unit tests; on live appliance prefer persistent /data/telemetry
	if statePath != "" && !strings.HasPrefix(statePath, "/etc/netbee") {
		return filepath.Join(filepath.Dir(statePath), "telemetry", "events.jsonl")
	}
	if st, err := os.Stat("/data"); err == nil && st.IsDir() {
		return "/data/telemetry/events.jsonl"
	}
	return "/var/lib/netbee/telemetry/events.jsonl"
}

func newLocalTelemetry(statePath, version string) *localTelemetry {
	cmdline, _ := os.ReadFile("/proc/cmdline")
	return &localTelemetry{
		path:     resolveTelemetryPath(statePath),
		version:  version,
		slot:     bootedRAUCSlotFromCmdline(string(cmdline)),
		cooldown: make(map[string]time.Time),
	}
}

func (lt *localTelemetry) Record(level, category, code, message string, meta map[string]string) {
	if lt == nil || lt.path == "" {
		return
	}
	switch level {
	case "info", "warn", "error", "critical":
	default:
		level = "info"
	}
	ev := TelemetryEvent{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Level:     level,
		Category:  strings.TrimSpace(category),
		Code:      strings.TrimSpace(code),
		Slot:      lt.slot,
		Version:   lt.version,
		Message:   strings.TrimSpace(message),
		Meta:      meta,
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return
	}

	lt.mu.Lock()
	defer lt.mu.Unlock()

	dir := filepath.Dir(lt.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return
	}
	f, err := os.OpenFile(lt.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return
	}
	_, _ = f.Write(append(raw, '\n'))
	_ = f.Close()

	lt.trimLocked()
}

// RecordThrottled suppresses duplicate fault records within cooldown so
// recurring hardware/service alerts (e.g. undervoltage) do not wear out flash.
func (lt *localTelemetry) RecordThrottled(key string, cooldown time.Duration, level, category, code, message string, meta map[string]string) {
	if lt == nil {
		return
	}
	lt.mu.Lock()
	if last, ok := lt.cooldown[key]; ok && time.Since(last) < cooldown {
		lt.mu.Unlock()
		return
	}
	lt.cooldown[key] = time.Now()
	lt.mu.Unlock()
	lt.Record(level, category, code, message, meta)
}

func (lt *localTelemetry) trimLocked() {
	info, err := os.Stat(lt.path)
	if err != nil || info.Size() <= telemetryMaxBytes {
		return
	}
	data, err := os.ReadFile(lt.path)
	if err != nil {
		return
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) <= telemetryKeepLines {
		return
	}
	kept := strings.Join(lines[len(lines)-telemetryKeepLines:], "\n") + "\n"
	_ = config.AtomicWriteFile(lt.path, []byte(kept), 0600)
}

func (lt *localTelemetry) ReadEvents(limit int, category, level string) ([]TelemetryEvent, map[string]int, map[string]int) {
	byLevel := map[string]int{"info": 0, "warn": 0, "error": 0, "critical": 0}
	byCategory := map[string]int{}
	if lt == nil || lt.path == "" {
		return []TelemetryEvent{}, byLevel, byCategory
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}

	lt.mu.Lock()
	defer lt.mu.Unlock()

	f, err := os.Open(lt.path)
	if err != nil {
		return []TelemetryEvent{}, byLevel, byCategory
	}
	defer f.Close()

	matched := make([]TelemetryEvent, 0)
	reader := bufio.NewReaderSize(f, 8192)
	for {
		rawLine, err := reader.ReadString('\n')
		if len(rawLine) > 0 {
			line := strings.TrimSpace(rawLine)
			if line != "" {
				var ev TelemetryEvent
				if json.Unmarshal([]byte(line), &ev) == nil {
					byLevel[ev.Level]++
					if ev.Category != "" {
						byCategory[ev.Category]++
					}
					if (category == "" || strings.EqualFold(ev.Category, category)) &&
						(level == "" || strings.EqualFold(ev.Level, level)) {
						matched = append(matched, ev)
					}
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			break
		}
	}

	// Return newest first, capped at limit
	if len(matched) > limit {
		matched = matched[len(matched)-limit:]
	}
	for i, j := 0, len(matched)-1; i < j; i, j = i+1, j-1 {
		matched[i], matched[j] = matched[j], matched[i]
	}
	return matched, byLevel, byCategory
}

var raucLastFailLogPath = "/data/rauc-last-fail.log"

func (lt *localTelemetry) hasRecordedEvent(category, code, metaKey, metaVal string) bool {
	if lt == nil {
		return false
	}
	events, _, _ := lt.ReadEvents(200, category, "")
	for _, ev := range events {
		if ev.Code == code && ev.Meta[metaKey] == metaVal {
			return true
		}
	}
	return false
}

func (lt *localTelemetry) recordLastFailLogIfNew(failPath string) {
	if lt == nil || failPath == "" {
		return
	}
	rawFail, err := os.ReadFile(failPath)
	if err != nil || len(rawFail) == 0 {
		return
	}
	firstLine := strings.TrimSpace(strings.SplitN(string(rawFail), "\n", 2)[0])
	if lt.hasRecordedEvent("ota", "last_fail_log_present", "header", firstLine) {
		return
	}
	lt.RecordThrottled("rauc_last_fail:"+firstLine, 24*time.Hour, "warn", "ota", "last_fail_log_present", "Previous RAUC boot health failure diagnostic exists on /data", map[string]string{
		"header": firstLine,
		"path":   failPath,
	})
}

func (lt *localTelemetry) Clear() error {
	if lt == nil || lt.path == "" {
		return nil
	}
	lt.mu.Lock()
	defer lt.mu.Unlock()
	if err := os.Remove(lt.path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// StartTelemetryMonitor runs a low-overhead background observer that records
// startup anomalies (e.g. previous RAUC slot boot failure) and only writes to disk
// when a new critical fault occurs (zero periodic disk writes during normal operation).
func (s *Server) StartTelemetryMonitor(ctx context.Context) {
	if s.telemetry == nil {
		return
	}
	go func() {
		// 1. One-time boot diagnostic check
		ov := sys.ReadOverview()
		s.telemetry.Record("info", "boot", "daemon_started", "netbeed control plane initialized", map[string]string{
			"kernel": ov.OS.Kernel,
			"uptime": strconv.FormatInt(ov.UptimeSec, 10) + "s",
		})

		s.telemetry.recordLastFailLogIfNew(raucLastFailLogPath)

		// Seed in-memory neighbor presence tracker at boot and sample every 60s (RAM only)
		s.sampleNeighborPresence()
		presenceTicker := time.NewTicker(20 * time.Second)
		defer presenceTicker.Stop()

		// 2. Low-frequency anomaly poll (every 5 minutes; writes ONLY on fault with 30m cooldown)
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-presenceTicker.C:
				s.sampleNeighborPresence()
			case <-ticker.C:
				cur := sys.ReadOverview()
				if cur.CPUTempC != nil && *cur.CPUTempC >= 80.0 {
					s.telemetry.RecordThrottled("thermal_high", 30*time.Minute, "warn", "kernel", "thermal_high",
						fmt.Sprintf("SoC temperature elevated (%.1f C)", *cur.CPUTempC),
						map[string]string{"temp_c": fmt.Sprintf("%.1f", *cur.CPUTempC)})
				}
				if cur.Undervoltage {
					s.telemetry.RecordThrottled("undervoltage", 30*time.Minute, "warn", "kernel", "psu_undervoltage",
						"Power supply undervoltage flag reported by firmware", nil)
				}
				disabled := s.Store.Get().DisabledServices
				svcs := sys.ListServicesWithDisabled(disabled)
				for _, svc := range svcs {
					if (svc.Name == "netbee-dnsd" || svc.Name == "netbee-dhcpd" || svc.Name == "nftables") && svc.Autostart && !svc.Running {
						s.telemetry.RecordThrottled("svc_down:"+svc.Name, 30*time.Minute, "error", "service", "critical_service_down",
							fmt.Sprintf("Critical service %s is not running", svc.Name),
							map[string]string{"service": svc.Name})
						s.emitWaggleEvent("service.crashed", "telemetry", map[string]string{"service.name": svc.Name}, nil)
					}
				}
			}
		}
	}()
}

func (s *Server) handleGetTelemetryEvents(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	category := strings.TrimSpace(r.URL.Query().Get("category"))
	level := strings.TrimSpace(r.URL.Query().Get("level"))

	events, byLevel, byCategory := s.telemetry.ReadEvents(limit, category, level)
	lastFailPreview := ""
	if rawFail, err := os.ReadFile(raucLastFailLogPath); err == nil && len(rawFail) > 0 {
		if len(rawFail) > 4096 {
			lastFailPreview = string(rawFail[:4096]) + "\n... (truncated)"
		} else {
			lastFailPreview = string(rawFail)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"store_path":      s.telemetry.path,
		"slot":            s.telemetry.slot,
		"version":         s.Version,
		"counts_by_level": byLevel,
		"counts_by_cat":   byCategory,
		"events":          events,
		"rauc_last_fail":  lastFailPreview,
	})
}

func (s *Server) handleClearTelemetryEvents(w http.ResponseWriter, r *http.Request) {
	if err := s.telemetry.Clear(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = os.Remove(raucLastFailLogPath)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}


func redactStateForSupport(cp config.State) config.State {
	if cp.WAN.PPPoEPassword != "" {
		cp.WAN.PPPoEPassword = "[REDACTED]"
	}
	if cp.WAN.PPPoEUser != "" {
		cp.WAN.PPPoEUser = "[REDACTED]"
	}
	if cp.WireGuard.PrivateKey != "" {
		cp.WireGuard.PrivateKey = "[REDACTED]"
	}
	for i := range cp.WireGuard.Peers {
		if cp.WireGuard.Peers[i].PresharedKey != "" {
			cp.WireGuard.Peers[i].PresharedKey = "[REDACTED]"
		}
	}
	if cp.WireGuardClient.PrivateKey != "" {
		cp.WireGuardClient.PrivateKey = "[REDACTED]"
	}
	if cp.WireGuardClient.PresharedKey != "" {
		cp.WireGuardClient.PresharedKey = "[REDACTED]"
	}
	for i := range cp.WireGuardClients {
		if cp.WireGuardClients[i].PrivateKey != "" {
			cp.WireGuardClients[i].PrivateKey = "[REDACTED]"
		}
		if cp.WireGuardClients[i].PresharedKey != "" {
			cp.WireGuardClients[i].PresharedKey = "[REDACTED]"
		}
	}
	if cp.DDNS.Token != "" {
		cp.DDNS.Token = "[REDACTED]"
	}
	if cp.DDNS.Username != "" {
		cp.DDNS.Username = "[REDACTED]"
	}
	if cp.DDNS.CustomURL != "" {
		if u, err := url.Parse(cp.DDNS.CustomURL); err == nil && u.Host != "" {
			u.User = nil
			if u.RawQuery != "" {
				u.RawQuery = "redacted=1"
			}
			cp.DDNS.CustomURL = u.String()
		} else {
			cp.DDNS.CustomURL = "[REDACTED]"
		}
	}
	for i := range cp.CronJobs {
		if cp.CronJobs[i].Script != "" {
			cp.CronJobs[i].Script = "[REDACTED_CUSTOM_SCRIPT]"
		}
	}
	cp.WaggleRules = redactWaggleRules(cp.WaggleRules)
	return cp
}

func tailLines(raw string, maxLines int) string {
	lines := strings.Split(strings.TrimRight(raw, "\n"), "\n")
	if len(lines) <= maxLines {
		return raw
	}
	return strings.Join(lines[len(lines)-maxLines:], "\n") + "\n"
}

// handleDownloadSupportBundle produces a sanitized .tar.gz diagnostic archive
// with all router credentials/private keys redacted for safe GitHub bug reports.
func (s *Server) handleDownloadSupportBundle(w http.ResponseWriter, r *http.Request) {
	if s.diagSem != nil {
		select {
		case s.diagSem <- struct{}{}:
			defer func() { <-s.diagSem }()
		default:
			writeErr(w, http.StatusTooManyRequests, "another diagnostic operation is already running")
			return
		}
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	now := time.Now().UTC()

	addFile := func(name string, data []byte) {
		hdr := &tar.Header{
			Name:    "netbee-support/" + name,
			Mode:    0644,
			Size:    int64(len(data)),
			ModTime: now,
		}
		if err := tw.WriteHeader(hdr); err == nil {
			_, _ = tw.Write(data)
		}
	}

	hn, _ := os.Hostname()
	raucOut, _ := sys.Run(4*time.Second, "rauc", "status")
	unameOut, _ := sys.Run(3*time.Second, "uname", "-a")
	summary := fmt.Sprintf("NetBeeRF Support Bundle (Sanitized)\nGenerated UTC: %s\nVersion: %s\nSlot: %s\nHostname: %s\nKernel: %s\n\n=== RAUC Status ===\n%s\n",
		now.Format(time.RFC3339), s.Version, s.telemetry.slot, hn, strings.TrimSpace(unameOut.Stdout), strings.TrimSpace(raucOut.Stdout))
	addFile("summary.txt", []byte(summary))

	redacted := redactStateForSupport(s.Store.Get())
	if stateJSON, err := json.MarshalIndent(redacted, "", "  "); err == nil {
		addFile("state-redacted.json", append(stateJSON, '\n'))
	}

	if rawTel, err := os.ReadFile(s.telemetry.path); err == nil && len(rawTel) > 0 {
		addFile("telemetry-events.jsonl", rawTel)
	}
	if rawFail, err := os.ReadFile("/data/rauc-last-fail.log"); err == nil && len(rawFail) > 0 {
		addFile("rauc-last-fail.log", rawFail)
	}

	ipAddr, _ := sys.Run(3*time.Second, "ip", "-br", "addr")
	ipRoute4, _ := sys.Run(3*time.Second, "ip", "-4", "route")
	ipRoute6, _ := sys.Run(3*time.Second, "ip", "-6", "route")
	netTxt := fmt.Sprintf("=== ip -br addr ===\n%s\n=== ip -4 route ===\n%s\n=== ip -6 route ===\n%s\n", ipAddr.Stdout, ipRoute4.Stdout, ipRoute6.Stdout)
	addFile("network.txt", []byte(netTxt))

	if dmesgOut, err := sys.Run(4*time.Second, "dmesg"); err == nil && strings.TrimSpace(dmesgOut.Stdout) != "" {
		addFile("dmesg-tail.txt", []byte(tailLines(dmesgOut.Stdout, 200)))
	}
	if rawSyslog, err := os.ReadFile("/var/log/messages"); err == nil && len(rawSyslog) > 0 {
		addFile("syslog-tail.txt", []byte(tailLines(string(rawSyslog), 200)))
	}

	_ = tw.Close()
	_ = gz.Close()

	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="netbee-support-bundle.tar.gz"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

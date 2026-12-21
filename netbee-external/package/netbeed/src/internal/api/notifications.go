// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/yalcer/netbee/netbeed/internal/config"
	"github.com/yalcer/netbee/netbeed/internal/sys"
)

// notificationsFeatureEnabled keeps the real-time alert notification engine dormant
// while preserved in the codebase for future activation.
const notificationsFeatureEnabled = false

type NotificationEvent struct {
	Timestamp string `json:"timestamp"`
	Event     string `json:"event"`    // "wan", "thermal", "new_device", "security", "test"
	Severity  string `json:"severity"` // "info", "warning", "critical"
	Title     string `json:"title"`
	Message   string `json:"message"`
	Delivered bool   `json:"delivered"`
	Error     string `json:"error,omitempty"`
}

type notificationManager struct {
	mu       sync.RWMutex
	history  []NotificationEvent
	cooldown map[string]time.Time
	seenMACs map[string]bool
	seeded   bool
	client   *http.Client
}

func newNotificationManager() *notificationManager {
	return &notificationManager{
		history:  make([]NotificationEvent, 0, 25),
		cooldown: make(map[string]time.Time),
		seenMACs: make(map[string]bool),
		client: &http.Client{
			Timeout: 8 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (m *notificationManager) History() []NotificationEvent {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]NotificationEvent, len(m.history))
	copy(out, m.history)
	return out
}

func (m *notificationManager) record(ev NotificationEvent) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.history = append([]NotificationEvent{ev}, m.history...)
	if len(m.history) > 25 {
		m.history = m.history[:25]
	}
}

func redactNotificationState(n config.NotificationState) config.NotificationState {
	out := n
	out.HasBotToken = strings.TrimSpace(n.TelegramBotToken) != ""
	out.TelegramBotToken = ""
	out.HasNtfyToken = strings.TrimSpace(n.NtfyToken) != ""
	out.NtfyToken = ""
	return out
}

func validNotificationURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return errors.New("invalid URL")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" {
		host := u.Hostname()
		if ip := net.ParseIP(host); ip != nil && ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
			return nil
		}
		return errors.New("plain http:// URLs are only allowed for private LAN hosts; use https:// for remote endpoints")
	}
	return errors.New("URL scheme must be https:// (or local LAN http://)")
}

func validateNotificationConfig(n *config.NotificationState) error {
	n.Provider = strings.ToLower(strings.TrimSpace(n.Provider))
	if n.Provider == "" {
		n.Provider = "telegram"
	}
	switch n.Provider {
	case "telegram", "ntfy", "discord", "webhook":
	default:
		return errors.New("provider must be telegram, ntfy, discord, or webhook")
	}
	n.WebhookURL = strings.TrimSpace(n.WebhookURL)
	n.TelegramBotToken = strings.TrimSpace(n.TelegramBotToken)
	n.TelegramChatID = strings.TrimSpace(n.TelegramChatID)
	n.NtfyTopicURL = strings.TrimSpace(n.NtfyTopicURL)
	n.NtfyToken = strings.TrimSpace(n.NtfyToken)

	if n.ThermalLimitC == 0 {
		n.ThermalLimitC = 80
	}
	if n.ThermalLimitC < 60 || n.ThermalLimitC > 95 {
		return errors.New("thermal_limit_c must be between 60 and 95 C")
	}

	if n.Enabled {
		switch n.Provider {
		case "telegram":
			if n.TelegramBotToken == "" || strings.ContainsAny(n.TelegramBotToken, " \t\r\n") {
				return errors.New("valid Telegram bot token is required")
			}
			if n.TelegramChatID == "" || !sys.ValidSafeString(n.TelegramChatID) {
				return errors.New("valid Telegram chat_id is required")
			}
		case "ntfy":
			if err := validNotificationURL(n.NtfyTopicURL); err != nil {
				return fmt.Errorf("ntfy_topic_url: %w", err)
			}
		case "discord", "webhook":
			if err := validNotificationURL(n.WebhookURL); err != nil {
				return fmt.Errorf("webhook_url: %w", err)
			}
		}
	}
	return nil
}

func (s *Server) dispatchNotification(ctx context.Context, cfg config.NotificationState, event, severity, title, message string) error {
	host, _ := os.Hostname()
	if host == "" {
		host = "netbee"
	}
	ts := time.Now().UTC().Format(time.RFC3339)

	var req *http.Request
	var err error
	fullText := fmt.Sprintf("[%s] %s — %s\n%s", strings.ToUpper(severity), host, title, message)

	switch cfg.Provider {
	case "telegram":
		endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", url.PathEscape(cfg.TelegramBotToken))
		payload, _ := json.Marshal(map[string]any{
			"chat_id":                  cfg.TelegramChatID,
			"text":                     fullText,
			"disable_web_page_preview": true,
		})
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}

	case "ntfy":
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, cfg.NtfyTopicURL, strings.NewReader(message))
		if err == nil {
			req.Header.Set("Title", fmt.Sprintf("NetBee (%s): %s", host, title))
			prio := "default"
			if severity == "critical" {
				prio = "high"
			} else if severity == "warning" {
				prio = "default"
			}
			req.Header.Set("Priority", prio)
			req.Header.Set("Tags", "shield,router")
			if cfg.NtfyToken != "" {
				req.Header.Set("Authorization", "Bearer "+cfg.NtfyToken)
			}
		}

	case "discord":
		payload, _ := json.Marshal(map[string]any{
			"content": fmt.Sprintf("**[%s] %s — %s**\n%s", strings.ToUpper(severity), host, title, message),
		})
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, cfg.WebhookURL, bytes.NewReader(payload))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}

	default: // generic JSON webhook
		payload, _ := json.Marshal(map[string]any{
			"event":     event,
			"severity":  severity,
			"hostname":  host,
			"title":     title,
			"message":   message,
			"timestamp": ts,
		})
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, cfg.WebhookURL, bytes.NewReader(payload))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
	}

	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "NetBee-OS/"+s.Version)
	cli := &http.Client{
		Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if s.notifier != nil && s.notifier.client != nil {
		cli = s.notifier.client
	}
	resp, err := cli.Do(req)
	if err != nil {
		return sanitizeNetErr(err)
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("provider returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(bodyBytes)))
	}
	return nil
}

// EmitNotification dispatches an asynchronous alert if enabled and not suppressed by cooldown.
func (s *Server) EmitNotification(event, severity, title, message, cooldownKey string, cooldown time.Duration) {
	if !notificationsFeatureEnabled || s.notifier == nil {
		return
	}
	cfg := s.Store.Get().Notifications
	if !cfg.Enabled {
		return
	}
	switch event {
	case "wan":
		if !cfg.NotifyWAN {
			return
		}
	case "thermal":
		if !cfg.NotifyThermal {
			return
		}
	case "new_device":
		if !cfg.NotifyNewDevice {
			return
		}
	case "security":
		if !cfg.NotifySecurity {
			return
		}
	}

	if cooldownKey != "" && cooldown > 0 {
		s.notifier.mu.Lock()
		if last, ok := s.notifier.cooldown[cooldownKey]; ok && time.Since(last) < cooldown {
			s.notifier.mu.Unlock()
			return
		}
		s.notifier.cooldown[cooldownKey] = time.Now()
		s.notifier.mu.Unlock()
	}

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := s.dispatchNotification(ctx, cfg, event, severity, title, message)
		ev := NotificationEvent{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Event:     event,
			Severity:  severity,
			Title:     title,
			Message:   message,
			Delivered: err == nil,
		}
		if err != nil {
			ev.Error = err.Error()
			log.Printf("notifications: dispatch (%s/%s) failed: %v", cfg.Provider, event, err)
		}
		s.notifier.record(ev)
	}()
}

// StartNotificationMonitor periodically watches RPi 5 thermal/undervoltage and new LAN MACs.
func (s *Server) StartNotificationMonitor(ctx context.Context) {
	if !notificationsFeatureEnabled {
		return
	}
	// Warm-seed known MACs on startup so existing devices never trigger false new-device alerts
	s.pollNewLANDevices(false)

	select {
	case <-ctx.Done():
		return
	case <-time.After(15 * time.Second):
	}
	s.EmitNotification("security", "info", "Router Booted", "NetBee OS control plane is online and protecting your network.", "boot", time.Hour)

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cfg := s.Store.Get().Notifications
			if !cfg.Enabled {
				continue
			}
			if cfg.NotifyThermal {
				ov := sys.ReadOverview()
				limit := float64(cfg.ThermalLimitC)
				if limit < 60 {
					limit = 80
				}
				if ov.CPUTempC != nil && *ov.CPUTempC >= limit {
					s.EmitNotification(
						"thermal",
						"critical",
						fmt.Sprintf("High SoC Temperature (%.1f°C)", *ov.CPUTempC),
						fmt.Sprintf("Raspberry Pi 5 temperature reached %.1f°C (threshold: %.0f°C). Check airflow and Active Cooler fan.", *ov.CPUTempC, limit),
						"thermal_high",
						10*time.Minute,
					)
				}
				if ov.Undervoltage {
					s.EmitNotification(
						"thermal",
						"warning",
						"Power Supply Undervoltage Detected",
						"Raspberry Pi 5 reported a PSU undervoltage flag. Use an official 27W USB-C power adapter.",
						"psu_undervoltage",
						15*time.Minute,
					)
				}
			}
			if cfg.NotifyNewDevice {
				s.pollNewLANDevices(true)
			}
		}
	}
}

func (s *Server) pollNewLANDevices(emit bool) {
	if s.notifier == nil {
		return
	}
	lanIf := s.Store.Get().LAN.Interface
	if lanIf == "" {
		lanIf = "eth0"
	}
	res, err := sys.Run(3*time.Second, "ip", "-j", "neigh", "show", "dev", lanIf)
	if err != nil {
		return
	}
	var entries []struct {
		Dst    string   `json:"dst"`
		LLAddr string   `json:"lladdr"`
		State  []string `json:"state"`
	}
	if err := json.Unmarshal([]byte(res.Stdout), &entries); err != nil {
		return
	}

	s.notifier.mu.Lock()
	var newlyDiscovered []struct{ mac, ip string }
	for _, e := range entries {
		mac := strings.ToUpper(strings.TrimSpace(e.LLAddr))
		if !sys.ValidMAC(strings.ToLower(mac)) {
			continue
		}
		if !s.notifier.seenMACs[mac] {
			s.notifier.seenMACs[mac] = true
			if emit && s.notifier.seeded {
				newlyDiscovered = append(newlyDiscovered, struct{ mac, ip string }{mac: mac, ip: e.Dst})
			}
		}
	}
	s.notifier.seeded = true
	s.notifier.mu.Unlock()

	for _, d := range newlyDiscovered {
		s.EmitNotification(
			"new_device",
			"info",
			"New Device Joined Home Network",
			fmt.Sprintf("New MAC %s appeared on %s (IP: %s). Manage or pause it in Hive → Connected Devices.", d.mac, lanIf, d.ip),
			"new_mac_"+d.mac,
			30*time.Minute,
		)
	}
}

func (s *Server) handleGetNotifications(w http.ResponseWriter, r *http.Request) {
	cfg := redactNotificationState(s.Store.Get().Notifications)
	writeJSON(w, http.StatusOK, map[string]any{
		"config":  cfg,
		"history": s.notifier.History(),
	})
}

func (s *Server) handleSetNotifications(w http.ResponseWriter, r *http.Request) {
	var req config.NotificationState
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	cur := s.Store.Get().Notifications
	if strings.TrimSpace(req.TelegramBotToken) == "" {
		req.TelegramBotToken = cur.TelegramBotToken
	}
	if strings.TrimSpace(req.NtfyToken) == "" {
		req.NtfyToken = cur.NtfyToken
	}
	if err := validateNotificationConfig(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	var saved config.NotificationState
	if err := s.Store.Update(func(st *config.State) error {
		st.Notifications = req
		saved = st.Notifications
		return nil
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"config":  redactNotificationState(saved),
		"history": s.notifier.History(),
	})
}

func (s *Server) handleTestNotification(w http.ResponseWriter, r *http.Request) {
	cfg := s.Store.Get().Notifications
	// Allow testing unsaved or saved config by enforcing validation on saved config
	testCfg := cfg
	testCfg.Enabled = true
	if err := validateNotificationConfig(&testCfg); err != nil {
		writeErr(w, http.StatusBadRequest, "Save valid notification credentials first: "+err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	err := s.dispatchNotification(ctx, testCfg, "test", "info", "Test Notification", "NetBee OS alert channel is configured and working properly.")
	ev := NotificationEvent{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Event:     "test",
		Severity:  "info",
		Title:     "Test Notification",
		Message:   "NetBee OS alert channel is configured and working properly.",
		Delivered: err == nil,
	}
	if err != nil {
		ev.Error = err.Error()
		s.notifier.record(ev)
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	s.notifier.record(ev)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"event":   ev,
		"history": s.notifier.History(),
	})
}

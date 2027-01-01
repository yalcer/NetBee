// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2027 Y.A.C. (yalcer)
// Project: NetBeeRF (https://github.com/yalcer/NetBee)

package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/yalcer/netbee/netbeed/internal/config"
	"github.com/yalcer/netbee/netbeed/internal/sys"
)

type DDNSStatus struct {
	LastIP        string `json:"last_ip,omitempty"`
	LastUpdatedAt string `json:"last_updated_at,omitempty"`
	LastCheckedAt string `json:"last_checked_at,omitempty"`
	LastResult    string `json:"last_result,omitempty"` // "ok", "unchanged", "error", "idle"
	LastMessage   string `json:"last_message,omitempty"`
}

type ddnsManager struct {
	mu     sync.RWMutex // protects status snapshots only; never held across network I/O
	syncMu sync.Mutex   // serializes outbound DDNS updates between periodic ticks and manual triggers
	status DDNSStatus
	client *http.Client
}

func isForbiddenDDNSIP(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
		return true // CGNAT 100.64.0.0/10
	}
	return false
}

func newDDNSManager() *ddnsManager {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("ddns: failed to resolve %s", host)
			}
			var v4s, v6s []net.IP
			for _, ipAddr := range ips {
				ip := ipAddr.IP
				if isForbiddenDDNSIP(ip) {
					return nil, fmt.Errorf("ddns: refused connection to non-public IP %s", ip.String())
				}
				if ip.To4() != nil {
					v4s = append(v4s, ip)
				} else {
					v6s = append(v6s, ip)
				}
			}
			// Prefer IPv4 first so routers with opt-in IPv6 disabled never stall on AAAA records
			ordered := append(v4s, v6s...)
			var lastErr error
			for _, ip := range ordered {
				conn, dErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dErr == nil {
					return conn, nil
				}
				lastErr = dErr
			}
			return nil, lastErr
		},
	}
	return &ddnsManager{
		status: DDNSStatus{LastResult: "idle"},
		client: &http.Client{
			Timeout:   10 * time.Second,
			Transport: tr,
			// Refuse HTTP redirects to prevent SSRF pivots and credential leakage.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (m *ddnsManager) Status() DDNSStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.status
}

func redactDDNSState(d config.DDNSState) config.DDNSState {
	out := d
	out.HasToken = strings.TrimSpace(d.Token) != ""
	out.Token = ""
	return out
}

func validateDDNSConfig(d *config.DDNSState) error {
	d.Provider = strings.ToLower(strings.TrimSpace(d.Provider))
	if d.Provider == "" {
		d.Provider = "duckdns"
	}
	switch d.Provider {
	case "duckdns", "cloudflare", "noip", "custom":
	default:
		return errors.New("provider must be duckdns, cloudflare, noip, or custom")
	}
	d.Hostname = strings.TrimSpace(d.Hostname)
	d.Username = strings.TrimSpace(d.Username)
	d.Token = strings.TrimSpace(d.Token)
	d.ZoneID = strings.TrimSpace(d.ZoneID)
	d.CustomURL = strings.TrimSpace(d.CustomURL)

	if d.IntervalMin == 0 {
		d.IntervalMin = 15
	}
	if d.IntervalMin < 5 || d.IntervalMin > 1440 {
		return errors.New("interval_min must be between 5 and 1440 minutes")
	}
	if d.CustomURL != "" {
		u, err := url.Parse(d.CustomURL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return errors.New("custom_url must be a valid https:// URL")
		}
		if ip := net.ParseIP(u.Hostname()); ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified()) {
			return errors.New("custom_url must target a public HTTPS host")
		}
	}
	if d.Enabled {
		if d.Provider != "custom" && (d.Hostname == "" || !sys.ValidHost(d.Hostname)) {
			return errors.New("valid hostname is required when DDNS is enabled")
		}
		if d.Provider != "custom" && d.Token == "" {
			return errors.New("API token or password is required when DDNS is enabled")
		}
		if d.Provider == "cloudflare" && (d.ZoneID == "" || !sys.ValidID(d.ZoneID)) {
			return errors.New("valid Cloudflare zone_id is required")
		}
		if d.Provider == "noip" && (d.Username == "" || !sys.ValidSafeString(d.Username)) {
			return errors.New("valid No-IP username is required")
		}
		if d.Provider == "custom" && d.CustomURL == "" {
			return errors.New("custom_url must be a valid https:// URL")
		}
	}
	return nil
}

func isPublicIPv4(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil || ip4.IsLoopback() || ip4.IsPrivate() || ip4.IsLinkLocalUnicast() || ip4.IsMulticast() || ip4.IsUnspecified() {
		return false
	}
	// Exclude CGNAT 100.64.0.0/10
	if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
		return false
	}
	return true
}

func (s *Server) detectWANPublicIP(ctx context.Context) (string, error) {
	// 1. Fast path: check active WAN interface IPv4 if it's already a public address
	wan := s.Store.Get().WAN
	wanIf := EffectiveSQMInterface("", wan)
	if iface, err := net.InterfaceByName(wanIf); err == nil {
		if addrs, err := iface.Addrs(); err == nil {
			for _, a := range addrs {
				if ipNet, ok := a.(*net.IPNet); ok && isPublicIPv4(ipNet.IP) {
					return ipNet.IP.To4().String(), nil
				}
			}
		}
	}
	// 2. Fallback (behind ISP NAT/CGNAT): query lightweight plain-text IP echo endpoints over HTTPS
	for _, probeURL := range []string{"https://api.ipify.org", "https://icanhazip.com"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "NetBee-OS-DDNS/"+s.Version)
		resp, err := s.ddns.client.Do(req)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			cand := strings.TrimSpace(string(b))
			if ip := net.ParseIP(cand); ip != nil && ip.To4() != nil {
				return ip.To4().String(), nil
			}
		}
	}
	return "", errors.New("could not determine public WAN IPv4 address")
}

func (s *Server) pushDDNSUpdate(ctx context.Context, cfg config.DDNSState, ip string) (string, error) {
	switch cfg.Provider {
	case "duckdns":
		sub := strings.TrimSuffix(cfg.Hostname, ".duckdns.org")
		u := fmt.Sprintf("https://www.duckdns.org/update?domains=%s&token=%s&ip=%s",
			url.QueryEscape(sub), url.QueryEscape(cfg.Token), url.QueryEscape(ip))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return "", err
		}
		resp, err := s.ddns.client.Do(req)
		if err != nil {
			return "", sanitizeNetErr(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		txt := strings.TrimSpace(string(body))
		if resp.StatusCode != http.StatusOK || !strings.HasPrefix(txt, "OK") {
			return "", fmt.Errorf("duckdns rejected update (HTTP %d: %s)", resp.StatusCode, txt)
		}
		return "DuckDNS updated to " + ip, nil

	case "noip":
		u := fmt.Sprintf("https://dynupdate.no-ip.com/nic/update?hostname=%s&myip=%s",
			url.QueryEscape(cfg.Hostname), url.QueryEscape(ip))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(cfg.Username+":"+cfg.Token)))
		req.Header.Set("User-Agent", "NetBee-OS-DDNS/"+s.Version)
		resp, err := s.ddns.client.Do(req)
		if err != nil {
			return "", sanitizeNetErr(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		txt := strings.TrimSpace(string(body))
		if resp.StatusCode != http.StatusOK || (!strings.HasPrefix(txt, "good") && !strings.HasPrefix(txt, "nochg")) {
			return "", fmt.Errorf("no-ip rejected update (HTTP %d: %s)", resp.StatusCode, txt)
		}
		return "No-IP response: " + txt, nil

	case "cloudflare":
		listURL := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records?type=A&name=%s",
			url.PathEscape(cfg.ZoneID), url.QueryEscape(cfg.Hostname))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, listURL, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
		resp, err := s.ddns.client.Do(req)
		if err != nil {
			return "", sanitizeNetErr(err)
		}
		var listRes struct {
			Success bool `json:"success"`
			Result  []struct {
				ID      string `json:"id"`
				Content string `json:"content"`
				Proxied bool   `json:"proxied"`
				TTL     int    `json:"ttl"`
			} `json:"result"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&listRes)
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return "", fmt.Errorf("cloudflare API error (HTTP %d)", resp.StatusCode)
		}
		if !listRes.Success || len(listRes.Result) == 0 {
			return "", errors.New("cloudflare A record not found for hostname in zone")
		}
		rec := listRes.Result[0]
		if rec.Content == ip {
			return "Cloudflare A record already matches " + ip, nil
		}
		updPayload, _ := json.Marshal(map[string]any{
			"type":    "A",
			"name":    cfg.Hostname,
			"content": ip,
			"ttl":     rec.TTL,
			"proxied": rec.Proxied,
		})
		updURL := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records/%s",
			url.PathEscape(cfg.ZoneID), url.PathEscape(rec.ID))
		uReq, err := http.NewRequestWithContext(ctx, http.MethodPut, updURL, bytes.NewReader(updPayload))
		if err != nil {
			return "", err
		}
		uReq.Header.Set("Authorization", "Bearer "+cfg.Token)
		uReq.Header.Set("Content-Type", "application/json")
		uResp, err := s.ddns.client.Do(uReq)
		if err != nil {
			return "", sanitizeNetErr(err)
		}
		defer uResp.Body.Close()
		if uResp.StatusCode < 200 || uResp.StatusCode >= 300 {
			return "", fmt.Errorf("cloudflare update failed (HTTP %d)", uResp.StatusCode)
		}
		return "Cloudflare A record updated to " + ip, nil

	case "custom":
		target := strings.ReplaceAll(cfg.CustomURL, "{ip}", url.QueryEscape(ip))
		target = strings.ReplaceAll(target, "{hostname}", url.QueryEscape(cfg.Hostname))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return "", err
		}
		if cfg.Token != "" {
			req.Header.Set("Authorization", "Bearer "+cfg.Token)
		}
		req.Header.Set("User-Agent", "NetBee-OS-DDNS/"+s.Version)
		resp, err := s.ddns.client.Do(req)
		if err != nil {
			return "", sanitizeNetErr(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return "", fmt.Errorf("custom DDNS endpoint returned HTTP %d", resp.StatusCode)
		}
		return fmt.Sprintf("Custom webhook HTTP %d (%s)", resp.StatusCode, ip), nil
	}
	return "", errors.New("unsupported DDNS provider")
}

// sanitizeNetErr strips URLs (which may contain DuckDNS/custom query tokens) from *url.Error values.
func sanitizeNetErr(err error) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if errors.As(err, &ue) && ue != nil && ue.Err != nil {
		return fmt.Errorf("%s failed: %v", ue.Op, ue.Err)
	}
	return err
}

func (s *Server) runDDNSSync(ctx context.Context, force bool) DDNSStatus {
	s.ddns.syncMu.Lock()
	defer s.ddns.syncMu.Unlock()
	cfg := s.Store.Get().DDNS
	nowStr := time.Now().Format(time.RFC3339)
	if !cfg.Enabled && !force {
		return s.ddns.Status()
	}
	// Always enforce full enabled-mode validation before making any outbound DDNS request (even on manual trigger).
	checkCfg := cfg
	checkCfg.Enabled = true
	if err := validateDDNSConfig(&checkCfg); err != nil {
		st := DDNSStatus{LastCheckedAt: nowStr, LastResult: "error", LastMessage: err.Error()}
		s.ddns.mu.Lock()
		s.ddns.status = st
		s.ddns.mu.Unlock()
		return st
	}
	cfg = checkCfg
	ip, err := s.detectWANPublicIP(ctx)
	if err != nil {
		s.ddns.mu.Lock()
		s.ddns.status.LastCheckedAt = nowStr
		s.ddns.status.LastResult = "error"
		s.ddns.status.LastMessage = err.Error()
		st := s.ddns.status
		s.ddns.mu.Unlock()
		return st
	}

	s.ddns.mu.RLock()
	prevIP := s.ddns.status.LastIP
	s.ddns.mu.RUnlock()
	if !force && prevIP == ip {
		s.ddns.mu.Lock()
		s.ddns.status.LastCheckedAt = nowStr
		s.ddns.status.LastResult = "unchanged"
		s.ddns.status.LastMessage = "WAN IP unchanged (" + ip + ")"
		st := s.ddns.status
		s.ddns.mu.Unlock()
		return st
	}

	msg, err := s.pushDDNSUpdate(ctx, cfg, ip)
	s.ddns.mu.Lock()
	s.ddns.status.LastCheckedAt = nowStr
	if err != nil {
		s.ddns.status.LastResult = "error"
		s.ddns.status.LastMessage = err.Error()
	} else {
		s.ddns.status.LastIP = ip
		s.ddns.status.LastUpdatedAt = nowStr
		s.ddns.status.LastResult = "ok"
		s.ddns.status.LastMessage = msg
	}
	st := s.ddns.status
	s.ddns.mu.Unlock()
	if err == nil && prevIP != "" && prevIP != ip {
		s.emitWaggleEvent("wan.ip_changed", "ddns", map[string]string{
			"wan.ip": ip, "wan.prev_ip": prevIP,
		}, nil)
	}
	return st
}

// StartDDNS runs the background Dynamic DNS updater loop whenever DDNS is enabled.
func (s *Server) StartDDNS(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	var lastRun time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cfg := s.Store.Get().DDNS
			if !cfg.Enabled {
				continue
			}
			interval := time.Duration(cfg.IntervalMin) * time.Minute
			if interval < 5*time.Minute {
				interval = 5 * time.Minute
			}
			if !lastRun.IsZero() && time.Since(lastRun) < interval {
				continue
			}
			lastRun = time.Now()
			st := s.runDDNSSync(ctx, false)
			if st.LastResult == "error" {
				log.Printf("ddns sync error: %s", st.LastMessage)
			}
		}
	}
}

func (s *Server) handleGetDDNS(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"config": redactDDNSState(s.Store.Get().DDNS),
		"status": s.ddns.Status(),
	})
}

func (s *Server) handleSetDDNS(w http.ResponseWriter, r *http.Request) {
	var req config.DDNSState
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	// Preserve previously stored token ONLY when keeping the same provider (prevents credential leak on provider switch)
	prev := s.Store.Get().DDNS
	if strings.TrimSpace(req.Token) == "" && strings.EqualFold(strings.TrimSpace(req.Provider), strings.TrimSpace(prev.Provider)) {
		req.Token = prev.Token
	}
	if err := validateDDNSConfig(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.Store.Update(func(st *config.State) error {
		st.DDNS = req
		return nil
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"config": redactDDNSState(s.Store.Get().DDNS),
		"status": s.ddns.Status(),
	})
}

func (s *Server) handleTriggerDDNS(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	st := s.runDDNSSync(ctx, true)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     st.LastResult == "ok" || st.LastResult == "unchanged",
		"config": redactDDNSState(s.Store.Get().DDNS),
		"status": st,
	})
}

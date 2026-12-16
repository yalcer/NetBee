// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/yalcer/netbee/netbeed/internal/config"
	"github.com/yalcer/netbee/netbeed/internal/sys"
)

var (
	adguardDefaultTimeout = 20 * time.Second
	adguardLongTimeout    = 120 * time.Second
)

func adguardTimeout(subPath string) time.Duration {
	clean := strings.TrimPrefix(path.Clean("/"+strings.TrimLeft(subPath, "/")), "/")
	switch clean {
	case "filtering/refresh",
		"filtering/add_url",
		"filtering/set_url",
		"test_upstream_dns",
		"tls/configure",
		"tls/validate",
		"dhcp/find_active_dhcp":
		return adguardLongTimeout
	default:
		return adguardDefaultTimeout
	}
}

func adguardBodyLimit(subPath string) int64 {
	clean := strings.TrimPrefix(path.Clean("/"+strings.TrimLeft(subPath, "/")), "/")
	switch clean {
	case "filtering/set_rules", "access/set":
		return 4 << 20 // 4 MiB, matching AdGuardHome v1.0.0 limit
	default:
		return 262144 // 256 KB
	}
}

func (s *Server) waitForAdGuardReady(maxWait time.Duration) {
	baseURL, err := url.Parse(s.Cfg.AdGuardURL)
	if err != nil || baseURL.Host == "" {
		return
	}
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		conn, dErr := net.DialTimeout("tcp", baseURL.Host, 250*time.Millisecond)
		if dErr == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func (s *Server) proxyAdGuard(w http.ResponseWriter, r *http.Request, method, subPath, rawQuery, contentType string, body io.Reader) {
	baseURL, err := url.Parse(s.Cfg.AdGuardURL)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "invalid configured adguard_url")
		return
	}
	cleanSub := path.Clean("/" + strings.TrimLeft(subPath, "/"))
	if cleanSub == "/" || strings.HasPrefix(cleanSub, "/..") {
		writeErr(w, http.StatusBadRequest, "invalid adguard path")
		return
	}
	if strings.HasPrefix(cleanSub, "/apple/") {
		baseURL.Path = path.Join(baseURL.Path, cleanSub)
	} else {
		baseURL.Path = path.Join(baseURL.Path, "control", cleanSub)
	}
	baseURL.RawQuery = rawQuery

	timeout := adguardTimeout(cleanSub)
	if timeout > adguardDefaultTimeout {
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Now().Add(timeout + 10*time.Second))
	}

	parentCtx := context.Background()
	if r != nil {
		parentCtx = r.Context()
	}
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, method, baseURL.String(), body)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.Cfg.AdGuardUser != "" {
		creds := base64.StdEncoding.EncodeToString([]byte(s.Cfg.AdGuardUser + ":" + s.Cfg.AdGuardPass))
		req.Header.Set("Authorization", "Basic "+creds)
	}
	if body != nil {
		if contentType == "" {
			contentType = "application/json"
		}
		req.Header.Set("Content-Type", contentType)
	}

	resp, err := s.HTTPCli.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			secs := int(timeout / time.Second)
			if secs < 1 {
				secs = 1
			}
			writeErr(
				w,
				http.StatusGatewayTimeout,
				fmt.Sprintf("AdGuardHome did not finish %s within %ds (filter downloads may be slow or WAN is offline); try again", strings.TrimPrefix(cleanSub, "/"), secs),
			)
			return
		}
		var opErr *net.OpError
		if errors.Is(err, syscall.ECONNREFUSED) || (errors.As(err, &opErr) && opErr.Op == "dial") {
			hostLabel := baseURL.Host
			if hostLabel == "" {
				hostLabel = "127.0.0.1:3000"
			}
			writeErr(w, http.StatusServiceUnavailable, fmt.Sprintf("AdGuardHome service is not running (%s); restart it from General & Services", hostLabel))
			return
		}
		writeErr(w, http.StatusBadGateway, "AdGuardHome unreachable: "+err.Error())
		return
	}
	defer resp.Body.Close()

	const maxUpstreamResp = 4 << 20
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamResp+1))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			writeErr(w, http.StatusGatewayTimeout, "AdGuardHome timed out while streaming response")
			return
		}
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	if len(respBody) > maxUpstreamResp {
		writeErr(w, http.StatusBadGateway, "AdGuardHome response exceeded 4 MiB limit; narrow query limit or filter")
		return
	}
	if strings.HasPrefix(cleanSub, "/tls/") {
		respBody = redactAdGuardPrivateKey(respBody)
	}
	ct := resp.Header.Get("Content-Type")
	if ct == "" && len(respBody) > 0 {
		ct = "application/json; charset=utf-8"
	}
	if ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	if disposition := resp.Header.Get("Content-Disposition"); disposition != "" {
		w.Header().Set("Content-Disposition", disposition)
	}
	w.WriteHeader(resp.StatusCode)
	if len(respBody) > 0 {
		_, _ = w.Write(respBody)
	}
}

func redactAdGuardPrivateKey(body []byte) []byte {
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(body, &payload); err != nil {
		return body
	}
	delete(payload, "private_key")
	if rawConfig, ok := payload["config"]; ok {
		var config map[string]json.RawMessage
		if err := json.Unmarshal(rawConfig, &config); err == nil {
			delete(config, "private_key")
			if sanitized, err := json.Marshal(config); err == nil {
				payload["config"] = sanitized
			}
		}
	}
	sanitized, err := json.Marshal(payload)
	if err != nil {
		return body
	}
	return sanitized
}

func (s *Server) proxyAdGuardJSON(w http.ResponseWriter, r *http.Request, method, subPath string) {
	b, err := readBoundedBody(r, adguardBodyLimit(subPath))
	if err != nil {
		if errors.Is(err, errPayloadTooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, err.Error())
			return
		}
		writeErr(w, http.StatusBadRequest, "failed to read request body")
		return
	}
	s.proxyAdGuard(w, r, method, subPath, r.URL.RawQuery, "application/json", bytes.NewReader(b))
}

func (s *Server) proxyAdGuardJSONPost(w http.ResponseWriter, r *http.Request, subPath string) {
	s.proxyAdGuardJSON(w, r, http.MethodPost, subPath)
}

func (s *Server) adguardEndpoint(method, subPath string, withBody bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if withBody {
			s.proxyAdGuardJSON(w, r, method, subPath)
			return
		}
		s.proxyAdGuard(w, r, method, subPath, r.URL.RawQuery, "", nil)
	}
}

var safeAdGuardProxyMethods = map[string]map[string]bool{
	"status":                   {http.MethodGet: true},
	"dns_info":                 {http.MethodGet: true},
	"dns_config":               {http.MethodPost: true},
	"protection":               {http.MethodPost: true},
	"cache_clear":              {http.MethodPost: true},
	"test_upstream_dns":        {http.MethodPost: true},
	"querylog":                 {http.MethodGet: true},
	"querylog_clear":           {http.MethodPost: true},
	"querylog/config":          {http.MethodGet: true},
	"querylog/config/update":   {http.MethodPut: true},
	"stats":                    {http.MethodGet: true},
	"stats_reset":              {http.MethodPost: true},
	"stats/config":             {http.MethodGet: true},
	"stats/config/update":      {http.MethodPut: true},
	"tls/status":               {http.MethodGet: true},
	"tls/configure":            {http.MethodPost: true},
	"tls/validate":             {http.MethodPost: true},
	"dhcp/status":              {http.MethodGet: true},
	"dhcp/interfaces":          {http.MethodGet: true},
	"dhcp/set_config":          {http.MethodPost: true},
	"dhcp/find_active_dhcp":    {http.MethodPost: true},
	"dhcp/add_static_lease":    {http.MethodPost: true},
	"dhcp/remove_static_lease": {http.MethodPost: true},
	"dhcp/update_static_lease": {http.MethodPost: true},
	"dhcp/reset":               {http.MethodPost: true},
	"dhcp/reset_leases":        {http.MethodPost: true},
	"filtering/status":         {http.MethodGet: true},
	"filtering/config":         {http.MethodPost: true},
	"filtering/add_url":        {http.MethodPost: true},
	"filtering/remove_url":     {http.MethodPost: true},
	"filtering/set_url":        {http.MethodPost: true},
	"filtering/refresh":        {http.MethodPost: true},
	"filtering/set_rules":      {http.MethodPost: true},
	"filtering/check_host":     {http.MethodGet: true},
	"safebrowsing/status":      {http.MethodGet: true},
	"safebrowsing/enable":      {http.MethodPost: true},
	"safebrowsing/disable":     {http.MethodPost: true},
	"parental/status":          {http.MethodGet: true},
	"parental/enable":          {http.MethodPost: true},
	"parental/disable":         {http.MethodPost: true},
	"safesearch/status":        {http.MethodGet: true},
	"safesearch/settings":      {http.MethodPut: true},
	"clients":                  {http.MethodGet: true},
	"clients/add":              {http.MethodPost: true},
	"clients/update":           {http.MethodPost: true},
	"clients/delete":           {http.MethodPost: true},
	"clients/search":           {http.MethodPost: true},
	"access/list":              {http.MethodGet: true},
	"access/set":               {http.MethodPost: true},
	"blocked_services/all":     {http.MethodGet: true},
	"blocked_services/get":     {http.MethodGet: true},
	"blocked_services/update":  {http.MethodPut: true},
	"rewrite/list":             {http.MethodGet: true},
	"rewrite/add":              {http.MethodPost: true},
	"rewrite/delete":           {http.MethodPost: true},
	"rewrite/settings":         {http.MethodGet: true},
	"rewrite/settings/update":  {http.MethodPut: true},
	"rewrite/update":           {http.MethodPut: true},
	"apple/doh.mobileconfig":   {http.MethodGet: true},
	"apple/dot.mobileconfig":   {http.MethodGet: true},
}

// handleAdGuardProxy forwards only documented feature APIs, never AGH install,
// authentication/profile, self-update, or UI configuration endpoints.
func (s *Server) handleAdGuardProxy(w http.ResponseWriter, r *http.Request) {
	sub := strings.TrimPrefix(r.URL.Path, "/api/v1/adguard/")
	if sub == "" || strings.Contains(sub, "..") || strings.Contains(sub, `\`) {
		writeErr(w, http.StatusBadRequest, "invalid adguard path")
		return
	}
	if methods := safeAdGuardProxyMethods[sub]; methods == nil || !methods[r.Method] {
		writeErr(w, http.StatusNotFound, "AdGuardHome endpoint is not exposed by NetBee")
		return
	}
	var body io.Reader
	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		limit := adguardBodyLimit(sub)
		if limit < 1<<20 {
			limit = 1 << 20
		}
		b, err := readBoundedBody(r, limit)
		if err != nil {
			if errors.Is(err, errPayloadTooLarge) {
				writeErr(w, http.StatusRequestEntityTooLarge, err.Error())
				return
			}
			writeErr(w, http.StatusBadRequest, "failed to read request body")
			return
		}
		body = bytes.NewReader(b)
	}
	s.proxyAdGuard(w, r, r.Method, sub, r.URL.RawQuery, r.Header.Get("Content-Type"), body)
}

func (s *Server) handleDNSStatus(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuard(w, r, http.MethodGet, "status", "", "", nil)
}

func (s *Server) handleDNSGetConfig(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuard(w, r, http.MethodGet, "dns_info", "", "", nil)
}

func (s *Server) handleDNSSetConfig(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuardJSONPost(w, r, "dns_config")
}

func (s *Server) handleDNSStats(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuard(w, r, http.MethodGet, "stats", r.URL.RawQuery, "", nil)
}

func (s *Server) handleDNSStatsReset(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuard(w, r, http.MethodPost, "stats_reset", "", "", nil)
}

func (s *Server) handleDNSQueryLog(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuard(w, r, http.MethodGet, "querylog", r.URL.RawQuery, "", nil)
}

func (s *Server) handleDNSQueryLogClear(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuard(w, r, http.MethodPost, "querylog_clear", "", "", nil)
}

func (s *Server) handleDNSFilters(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuard(w, r, http.MethodGet, "filtering/status", "", "", nil)
}

func (s *Server) handleDNSFilterAdd(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuardJSONPost(w, r, "filtering/add_url")
}

func (s *Server) handleDNSFilterSet(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuardJSONPost(w, r, "filtering/set_url")
}

func (s *Server) handleDNSFilterDel(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuardJSONPost(w, r, "filtering/remove_url")
}

func (s *Server) handleDNSFiltersRefresh(w http.ResponseWriter, r *http.Request) {
	b, err := readBoundedBody(r, 4096)
	if err != nil {
		if errors.Is(err, errPayloadTooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, err.Error())
			return
		}
		writeErr(w, http.StatusBadRequest, "failed to read request body")
		return
	}
	if len(bytes.TrimSpace(b)) == 0 {
		b = []byte(`{"whitelist":false}`)
	}
	s.proxyAdGuard(w, r, http.MethodPost, "filtering/refresh", "", "application/json", bytes.NewReader(b))
}

func (s *Server) handleDNSFilteringConfig(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuardJSONPost(w, r, "filtering/config")
}

func (s *Server) handleDNSSetUserRules(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuardJSONPost(w, r, "filtering/set_rules")
}

func (s *Server) handleDNSBlockedServicesGet(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuard(w, r, http.MethodGet, "blocked_services/get", "", "", nil)
}

func (s *Server) handleDNSBlockedServicesAll(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuard(w, r, http.MethodGet, "blocked_services/all", "", "", nil)
}

func (s *Server) handleDNSBlockedServicesSet(w http.ResponseWriter, r *http.Request) {
	b, err := readBoundedBody(r, 65536)
	if err != nil {
		if errors.Is(err, errPayloadTooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, err.Error())
			return
		}
		writeErr(w, http.StatusBadRequest, "failed to read request body")
		return
	}
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 {
		writeErr(w, http.StatusBadRequest, "empty request body")
		return
	}

	// AdGuardHome v0.107.36+ / v1.0.0 uses PUT /control/blocked_services/update
	// with {"ids":[...], "schedule":{"time_zone":"Local"}} instead of legacy POST /blocked_services/set.
	var normalized []byte
	if trimmed[0] == '[' {
		var ids []string
		if err := json.Unmarshal(trimmed, &ids); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid blocked services array")
			return
		}
		if ids == nil {
			ids = []string{}
		}
		normalized, _ = json.Marshal(map[string]any{
			"ids":      ids,
			"schedule": map[string]any{"time_zone": "Local"},
		})
	} else {
		var obj map[string]any
		if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
			writeErr(w, http.StatusBadRequest, "invalid json body")
			return
		}
		if _, ok := obj["ids"]; !ok || obj["ids"] == nil {
			obj["ids"] = []string{}
		}
		if _, ok := obj["schedule"]; !ok || obj["schedule"] == nil {
			obj["schedule"] = map[string]any{"time_zone": "Local"}
		}
		normalized, _ = json.Marshal(obj)
	}

	s.proxyAdGuard(w, r, http.MethodPut, "blocked_services/update", "", "application/json", bytes.NewReader(normalized))
}

func (s *Server) handleDNSCacheClear(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuard(w, r, http.MethodPost, "cache_clear", "", "", nil)
}

func (s *Server) handleDNSProtection(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuardJSONPost(w, r, "protection")
}

func (s *Server) handleDNSRewritesList(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuard(w, r, http.MethodGet, "rewrite/list", "", "", nil)
}

func (s *Server) handleDNSRewriteAdd(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuardJSONPost(w, r, "rewrite/add")
}

func (s *Server) handleDNSRewriteDel(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuardJSONPost(w, r, "rewrite/delete")
}

func (s *Server) handleDNSRewriteUpdate(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuardJSON(w, r, http.MethodPut, "rewrite/update")
}

// --- AdGuardHome v1.0.0 SafeSearch, SafeBrowsing, Parental Control & Per-Client Profiles ---

func (s *Server) handleDNSSafeSearchGet(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuard(w, r, http.MethodGet, "safesearch/status", "", "", nil)
}

func (s *Server) handleDNSSafeSearchSet(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuardJSON(w, r, http.MethodPut, "safesearch/settings")
}

func (s *Server) handleDNSSafeBrowsingGet(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuard(w, r, http.MethodGet, "safebrowsing/status", "", "", nil)
}

func (s *Server) handleDNSSafeBrowsingSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	sub := "safebrowsing/disable"
	if req.Enabled {
		sub = "safebrowsing/enable"
	}
	s.proxyAdGuard(w, r, http.MethodPost, sub, "", "", nil)
}

func (s *Server) handleDNSParentalGet(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuard(w, r, http.MethodGet, "parental/status", "", "", nil)
}

func (s *Server) handleDNSParentalSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	sub := "parental/disable"
	if req.Enabled {
		sub = "parental/enable"
	}
	s.proxyAdGuard(w, r, http.MethodPost, sub, "", "", nil)
}

func (s *Server) handleDNSClientsGet(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuard(w, r, http.MethodGet, "clients", "", "", nil)
}

func (s *Server) handleDNSClientsAdd(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuardJSONPost(w, r, "clients/add")
}

func (s *Server) handleDNSClientsUpdate(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuardJSONPost(w, r, "clients/update")
}

func (s *Server) handleDNSClientsDel(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuardJSONPost(w, r, "clients/delete")
}

// --- DHCP Pool, Static Leases & Custom DHCPv4 Options ---

func (s *Server) handleDHCPStatus(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuard(w, r, http.MethodGet, "dhcp/status", "", "", nil)
}

func (s *Server) handleDHCPSetConfig(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuardJSONPost(w, r, "dhcp/set_config")
}

// handleDHCPReset restores NetBee OS's safe default LAN DHCPv4 pool (matching active LAN subnet)
// instead of calling AdGuardHome's raw /control/dhcp/reset which disables LAN DHCP completely.
func (s *Server) handleDHCPReset(w http.ResponseWriter, r *http.Request) {
	st := s.Store.Get()
	lan := st.LAN
	if lan.Interface == "" {
		lan.Interface = "eth0"
	}
	if lan.IP == "" {
		lan.IP = "192.168.10.1"
	}
	if lan.Netmask == "" {
		lan.Netmask = "255.255.255.0"
	}
	startIP, endIP := deriveDHCPRange(lan.IP, lan.Netmask)
	payload := map[string]any{
		"enabled":        true,
		"interface_name": lan.Interface,
		"v4": map[string]any{
			"gateway_ip":     lan.IP,
			"subnet_mask":    lan.Netmask,
			"range_start":    startIP,
			"range_end":      endIP,
			"lease_duration": 43200,
		},
		"v6": map[string]any{
			"range_start":    "",
			"lease_duration": 86400,
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	baseURL, err := url.Parse(s.Cfg.AdGuardURL)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "invalid configured adguard_url")
		return
	}
	baseURL.Path = path.Join(baseURL.Path, "control", "dhcp/set_config")
	ctx, cancel := context.WithTimeout(r.Context(), adguardDefaultTimeout)
	defer cancel()
	aghReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL.String(), bytes.NewReader(body))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.Cfg.AdGuardUser != "" {
		creds := base64.StdEncoding.EncodeToString([]byte(s.Cfg.AdGuardUser + ":" + s.Cfg.AdGuardPass))
		aghReq.Header.Set("Authorization", "Basic "+creds)
	}
	aghReq.Header.Set("Content-Type", "application/json")
	resp, err := s.HTTPCli.Do(aghReq)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "AdGuardHome unreachable: "+err.Error())
		return
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(respBody))
		if msg == "" {
			msg = fmt.Sprintf("AdGuardHome rejected DHCP reset (HTTP %d)", resp.StatusCode)
		}
		writeErr(w, resp.StatusCode, msg)
		return
	}
	_ = s.Store.Update(func(cur *config.State) error {
		cur.DHCPOptions = []string{}
		return nil
	})
	// Clear any custom dhcp.dhcpv4.options from AdGuardHome.yaml (AdGuardHome's /control/dhcp/set_config does not clear them)
	s.aghMu.Lock()
	if rawAG, rErr := os.ReadFile(adguardYAMLPath); rErr == nil {
		if UpdateAdGuardDHCPOptionsYAML(string(rawAG), nil) != string(rawAG) {
			aghInit, _, _ := sys.ResolveServiceInitScript("/etc/init.d/S85adguardhome")
			_, _ = sys.Run(8*time.Second, aghInit, "stop")
			if freshAG, fErr := os.ReadFile(adguardYAMLPath); fErr == nil {
				updatedAG := UpdateAdGuardDHCPOptionsYAML(string(freshAG), nil)
				_ = config.AtomicWriteFile(adguardYAMLPath, []byte(updatedAG), 0600)
			}
			_, _ = sys.Run(8*time.Second, aghInit, "start")
			s.waitForAdGuardReady(8 * time.Second)
		}
	}
	s.aghMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"interface_name": lan.Interface,
		"gateway_ip":     lan.IP,
		"subnet_mask":    lan.Netmask,
		"range_start":    startIP,
		"range_end":      endIP,
		"lease_duration": 43200,
	})
}

func (s *Server) handleDHCPStaticAdd(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuardJSONPost(w, r, "dhcp/add_static_lease")
}

func (s *Server) handleDHCPStaticUpdate(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuardJSONPost(w, r, "dhcp/update_static_lease")
}

func (s *Server) handleDHCPStaticDel(w http.ResponseWriter, r *http.Request) {
	s.proxyAdGuardJSONPost(w, r, "dhcp/remove_static_lease")
}

// ValidateDHCPOptionLine validates an AdGuardHome DHCPv4 option string:
// "<code 1..254> <ip|ips|text|hex|bool|dur|u8|u16> <value>" or "<code 1..254> del".
func ValidateDHCPOptionLine(raw string) (string, error) {
	line := strings.TrimSpace(raw)
	if line == "" || len(line) > 256 || !sys.ValidSafeString(line) {
		return "", fmt.Errorf("invalid DHCP option %q (expected '<code 1-254> <type> <value>')", raw)
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return "", fmt.Errorf("invalid DHCP option %q (expected '<code 1-254> <type> <value>')", raw)
	}
	code, err := strconv.Atoi(fields[0])
	if err != nil || code < 1 || code > 254 {
		return "", fmt.Errorf("DHCP option code must be between 1 and 254 (got %q)", fields[0])
	}
	typ := strings.ToLower(fields[1])
	if typ == "del" {
		if len(fields) != 2 {
			return "", fmt.Errorf("DHCP option %d del does not take a value", code)
		}
		return fmt.Sprintf("%d del", code), nil
	}
	if len(fields) < 3 {
		return "", fmt.Errorf("invalid DHCP option %q (missing value for %s)", raw, typ)
	}
	val := strings.TrimSpace(strings.Join(fields[2:], " "))
	if val == "" || !sys.ValidSafeString(val) {
		return "", fmt.Errorf("invalid DHCP option value for code %d", code)
	}

	switch typ {
	case "ip":
		if !sys.ValidIPv4(val) {
			return "", fmt.Errorf("DHCP option %d ip value must be a valid IPv4 address", code)
		}
	case "ips":
		ips := strings.Split(val, ",")
		if len(ips) == 0 || len(ips) > 8 {
			return "", fmt.Errorf("DHCP option %d ips list must contain 1..8 IPv4 addresses", code)
		}
		var normIPs []string
		for _, item := range ips {
			item = strings.TrimSpace(item)
			if !sys.ValidIPv4(item) {
				return "", fmt.Errorf("DHCP option %d ips contains invalid IPv4 %q", code, item)
			}
			normIPs = append(normIPs, item)
		}
		val = strings.Join(normIPs, ",")
	case "hex":
		cleanHex := strings.ReplaceAll(strings.ReplaceAll(val, ":", ""), " ", "")
		if len(cleanHex) == 0 || len(cleanHex)%2 != 0 {
			return "", fmt.Errorf("DHCP option %d hex payload must have an even number of hex digits", code)
		}
		if _, err := hex.DecodeString(cleanHex); err != nil {
			return "", fmt.Errorf("DHCP option %d hex payload is invalid", code)
		}
		val = strings.ToLower(cleanHex)
	case "text":
		if len(val) > 128 || strings.ContainsAny(val, "\n\r\x00\"") {
			return "", fmt.Errorf("DHCP option %d text value is invalid", code)
		}
	case "bool":
		lv := strings.ToLower(val)
		if lv != "true" && lv != "false" && lv != "1" && lv != "0" {
			return "", fmt.Errorf("DHCP option %d bool value must be true or false", code)
		}
		val = lv
	case "dur":
		if _, err := time.ParseDuration(val); err != nil {
			return "", fmt.Errorf("DHCP option %d dur value must be a valid duration (e.g. 12h)", code)
		}
	case "u8":
		n, err := strconv.ParseUint(val, 10, 8)
		if err != nil {
			return "", fmt.Errorf("DHCP option %d u8 value must be 0..255", code)
		}
		val = strconv.FormatUint(n, 10)
	case "u16":
		n, err := strconv.ParseUint(val, 10, 16)
		if err != nil {
			return "", fmt.Errorf("DHCP option %d u16 value must be 0..65535", code)
		}
		val = strconv.FormatUint(n, 10)
	default:
		return "", fmt.Errorf("DHCP option %d type must be ip, ips, text, hex, bool, dur, u8, u16, or del", code)
	}
	return fmt.Sprintf("%d %s %s", code, typ, val), nil
}

// UpdateAdGuardDHCPOptionsYAML updates or inserts dhcp.dhcpv4.options inside AdGuardHome.yaml.
// Handles both indented ("      - ...") and yaml/v4 SetIndent(2) aligned ("    - ...") sequences.
func UpdateAdGuardDHCPOptionsYAML(raw string, opts []string) string {
	lines := strings.Split(raw, "\n")
	var out []string
	inDHCP := false
	inDHCPv4 := false
	skippingOptions := false
	inserted := false
	v4Indent := "  "

	emitOptions := func(indent string) {
		if inserted {
			return
		}
		inserted = true
		if len(opts) == 0 {
			out = append(out, indent+"options: []")
			return
		}
		out = append(out, indent+"options:")
		for _, o := range opts {
			out = append(out, fmt.Sprintf("%s  - %q", indent, o))
		}
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		leading := len(line) - len(strings.TrimLeft(line, " "))

		if trimmed != "" && !strings.HasPrefix(trimmed, "#") && leading == 0 {
			if inDHCPv4 && !inserted {
				emitOptions(v4Indent + "  ")
			}
			inDHCP = trimmed == "dhcp:"
			inDHCPv4 = false
			skippingOptions = false
		} else if inDHCP && trimmed != "" && !strings.HasPrefix(trimmed, "#") && leading == 2 {
			if inDHCPv4 && !inserted {
				emitOptions(v4Indent + "  ")
			}
			inDHCPv4 = trimmed == "dhcpv4:"
			if inDHCPv4 {
				v4Indent = line[:leading]
			}
			skippingOptions = false
		} else if skippingOptions && (trimmed == "" || leading > len(v4Indent)+2 || (leading == len(v4Indent)+2 && strings.HasPrefix(trimmed, "-"))) {
			continue
		} else if inDHCPv4 && trimmed != "" && !strings.HasPrefix(trimmed, "#") && leading == len(v4Indent)+2 {
			if strings.HasPrefix(trimmed, "options:") {
				skippingOptions = true
				emitOptions(v4Indent + "  ")
				continue
			}
			skippingOptions = false
		}

		out = append(out, line)
	}
	if inDHCPv4 && !inserted {
		emitOptions(v4Indent + "  ")
	}
	return strings.Join(out, "\n")
}

func (s *Server) handleDHCPOptionsGet(w http.ResponseWriter, r *http.Request) {
	opts := s.Store.Get().DHCPOptions
	if opts == nil {
		opts = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"options": opts,
	})
}

func (s *Server) handleDHCPOptionsSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Options []string `json:"options"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if len(req.Options) > 32 {
		writeErr(w, http.StatusBadRequest, "at most 32 custom DHCPv4 options are supported")
		return
	}
	cleaned := make([]string, 0, len(req.Options))
	for _, raw := range req.Options {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		norm, err := ValidateDHCPOptionLine(raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		cleaned = append(cleaned, norm)
	}

	if err := s.Store.Update(func(st *config.State) error {
		st.DHCPOptions = cleaned
		return nil
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Sync into /etc/adguardhome/AdGuardHome.yaml on live NetBee OS when present
	if os.Geteuid() == 0 {
		s.aghMu.Lock()
		defer s.aghMu.Unlock()
		if rawYAML, err := os.ReadFile(adguardYAMLPath); err == nil {
			aghScript, _, hasAGHInit := sys.ResolveServiceInitScript("/etc/init.d/S85adguardhome")
			if hasAGHInit {
				_, _ = sys.Run(10*time.Second, aghScript, "stop")
				// Re-read after stop so AdGuardHome's shutdown flush is preserved
				if freshYAML, rErr := os.ReadFile(adguardYAMLPath); rErr == nil {
					rawYAML = freshYAML
				}
			}
			updated := UpdateAdGuardDHCPOptionsYAML(string(rawYAML), cleaned)
			if wErr := config.AtomicWriteFile(adguardYAMLPath, []byte(updated), 0600); wErr != nil {
				if hasAGHInit {
					_, _ = sys.Run(10*time.Second, aghScript, "start")
					s.waitForAdGuardReady(8 * time.Second)
				}
				writeErr(w, http.StatusInternalServerError, "failed to write AdGuardHome.yaml: "+wErr.Error())
				return
			}
			if hasAGHInit {
				if _, sErr := sys.Run(10*time.Second, aghScript, "start"); sErr != nil {
					writeErr(w, http.StatusInternalServerError, "failed to restart AdGuardHome after DHCP option update: "+sErr.Error())
					return
				}
				s.waitForAdGuardReady(8 * time.Second)
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"options": cleaned,
	})
}

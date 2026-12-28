// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

package api

import (
	"bytes"
	"context"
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

// newUnixHTTPClient constructs an HTTP/1.1 client dialing a root-only (0600)
// Unix Domain Socket. No TCP loopback ports or Basic Auth credentials exist.
func newUnixHTTPClient(socketPath string) *http.Client {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", socketPath)
			},
			MaxIdleConns:        16,
			MaxIdleConnsPerHost: 16,
			IdleConnTimeout:     60 * time.Second,
			ForceAttemptHTTP2:   false,
		},
	}
}

// adguardTimeout grants extended deadlines to DNS/DHCP control operations that
// perform upstream network fetches (filter downloads, DNS upstream probes, TLS
// checks, or LAN DHCP scans) while keeping standard control queries fast-failing.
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
		return 4 << 20 // 4 MiB for large AdBlock rule & access lists
	default:
		return 262144 // 256 KB
	}
}

func isDHCPControlPath(cleanSub string) bool {
	return cleanSub == "/dhcp" || strings.HasPrefix(cleanSub, "/dhcp/")
}

// selectBackend routes `/dhcp/*` requests to `netbee-dhcpd` (/run/netbee-dhcpd.sock)
// and all DNS/AdBlock/QueryLog/Stats/TLS/Clients/Rewrites requests to `netbee-dnsd`
// (/run/netbee-dnsd.sock).
func (s *Server) selectBackend(cleanSub string) (cli *http.Client, serviceName, sockPath string) {
	if isDHCPControlPath(cleanSub) {
		return s.DHCPCli, "netbee-dhcpd", s.Cfg.DHCPSocketPath
	}
	return s.DNSCli, "netbee-dnsd", s.Cfg.DNSSocketPath
}

func (s *Server) proxyControl(w http.ResponseWriter, r *http.Request, method, subPath, rawQuery, contentType string, body io.Reader) {
	cleanSub := path.Clean("/" + strings.TrimLeft(subPath, "/"))
	if cleanSub == "/" || strings.HasPrefix(cleanSub, "/..") {
		writeErr(w, http.StatusBadRequest, "invalid control path")
		return
	}

	cli, svcName, sockPath := s.selectBackend(cleanSub)
	if cli == nil || sockPath == "" {
		writeErr(w, http.StatusServiceUnavailable, fmt.Sprintf("%s socket is not configured", svcName))
		return
	}

	reqPath := path.Join("/control", cleanSub)
	if strings.HasPrefix(cleanSub, "/apple/") {
		reqPath = cleanSub
	}
	targetURL := url.URL{
		Scheme:   "http",
		Host:     svcName,
		Path:     reqPath,
		RawQuery: rawQuery,
	}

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

	req, err := http.NewRequestWithContext(ctx, method, targetURL.String(), body)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if body != nil {
		if contentType == "" {
			contentType = "application/json"
		}
		req.Header.Set("Content-Type", contentType)
	}

	resp, err := cli.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			secs := int(timeout / time.Second)
			if secs < 1 {
				secs = 1
			}
			writeErr(
				w,
				http.StatusGatewayTimeout,
				fmt.Sprintf("%s did not finish %s within %ds (filter downloads may be slow or WAN is offline); try again", svcName, strings.TrimPrefix(cleanSub, "/"), secs),
			)
			return
		}
		var opErr *net.OpError
		if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, os.ErrNotExist) || (errors.As(err, &opErr) && opErr.Op == "dial") {
			writeErr(w, http.StatusServiceUnavailable, fmt.Sprintf("%s service is not running (%s); restart it from General & Services", svcName, sockPath))
			return
		}
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("%s unreachable: %v", svcName, err))
		return
	}
	defer resp.Body.Close()

	const maxUpstreamResp = 4 << 20
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamResp+1))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			writeErr(w, http.StatusGatewayTimeout, fmt.Sprintf("%s timed out while streaming response", svcName))
			return
		}
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	if len(respBody) > maxUpstreamResp {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("%s response exceeded 4 MiB limit; narrow query limit or filter", svcName))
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

// redactAdGuardPrivateKey strips PEM private keys from /tls/* responses so keys
// stored on disk are never exposed back to the browser.
func redactAdGuardPrivateKey(body []byte) []byte {
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(body, &payload); err != nil {
		return body
	}
	delete(payload, "private_key")
	if rawConfig, ok := payload["config"]; ok {
		var cfg map[string]json.RawMessage
		if err := json.Unmarshal(rawConfig, &cfg); err == nil {
			delete(cfg, "private_key")
			if sanitized, err := json.Marshal(cfg); err == nil {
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

func (s *Server) proxyControlJSON(w http.ResponseWriter, r *http.Request, method, subPath string) {
	b, err := readBoundedBody(r, adguardBodyLimit(subPath))
	if err != nil {
		if errors.Is(err, errPayloadTooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, err.Error())
			return
		}
		writeErr(w, http.StatusBadRequest, "failed to read request body")
		return
	}
	s.proxyControl(w, r, method, subPath, r.URL.RawQuery, "application/json", bytes.NewReader(b))
}

func (s *Server) adguardEndpoint(method, subPath string, withBody bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if withBody {
			s.proxyControlJSON(w, r, method, subPath)
			return
		}
		s.proxyControl(w, r, method, subPath, r.URL.RawQuery, "", nil)
	}
}

func (s *Server) adguardToggleEndpoint(prefix string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid json body")
			return
		}
		sub := prefix + "/disable"
		if req.Enabled {
			sub = prefix + "/enable"
		}
		s.proxyControl(w, r, http.MethodPost, sub, "", "", nil)
	}
}

// doBackendJSON sends an internal JSON RPC to netbee-dnsd or netbee-dhcpd over
// its root-only Unix socket.
func (s *Server) doBackendJSON(ctx context.Context, cli *http.Client, host, method, controlPath string, payload any) (int, []byte, error) {
	if cli == nil {
		return 0, nil, fmt.Errorf("%s client unavailable", host)
	}
	var bodyReader io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+host+controlPath, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := cli.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	return resp.StatusCode, respBody, err
}

// computeDNSBindHosts derives the exact DNS listener bind_hosts list for the
// active LAN, WireGuard, and opt-in IPv6 states.
func computeDNSBindHosts(lanIP, wgIP string, wgEnabled, ipv6Enabled bool) []string {
	if lanIP == "" {
		lanIP = "192.168.10.1"
	}
	if ipv6Enabled {
		return []string{"0.0.0.0", "::"}
	}
	hosts := []string{"127.0.0.1", lanIP}
	if wgEnabled && wgIP != "" && wgIP != "127.0.0.1" && wgIP != lanIP && net.ParseIP(wgIP) != nil {
		hosts = append(hosts, wgIP)
	}
	return hosts
}

// syncDNSBindHosts updates netbee-dnsd bind_hosts (and optional LAN IP rewrites)
// live via PUT /control/runtime/bind_hosts without restarting the DNS daemon.
func (s *Server) syncDNSBindHosts(hosts []string, lanIP string) error {
	s.dnsMu.Lock()
	defer s.dnsMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	payload := map[string]any{"bind_hosts": hosts}
	if lanIP != "" {
		payload["lan_ip"] = lanIP
	}
	code, body, err := s.doBackendJSON(ctx, s.DNSCli, "netbee-dnsd", http.MethodPut, "/control/runtime/bind_hosts", payload)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("netbee-dnsd rejected bind_hosts update (HTTP %d): %s", code, strings.TrimSpace(string(body)))
	}
	return nil
}

// syncDHCPLANConfig updates netbee-dhcpd's active LAN interface, gateway, netmask,
// and derived dynamic range live via POST /control/dhcp/set_config without restarting.
func (s *Server) syncDHCPLANConfig(lan config.LANState) error {
	s.dnsMu.Lock()
	defer s.dnsMu.Unlock()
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
		"interface_name": lan.Interface,
		"v4": map[string]any{
			"gateway_ip":  lan.IP,
			"subnet_mask": lan.Netmask,
			"range_start": startIP,
			"range_end":   endIP,
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	code, body, err := s.doBackendJSON(ctx, s.DHCPCli, "netbee-dhcpd", http.MethodPost, "/control/dhcp/set_config", payload)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("netbee-dhcpd rejected LAN sync (HTTP %d): %s", code, strings.TrimSpace(string(body)))
	}
	return nil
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

// handleAdGuardProxy preserves backwards-compatible /api/v1/adguard/* allowlisted
// paths while dispatching cleanly to the headless Rust Unix-socket daemons.
func (s *Server) handleAdGuardProxy(w http.ResponseWriter, r *http.Request) {
	sub := strings.TrimPrefix(r.URL.Path, "/api/v1/adguard/")
	cleanSub := strings.TrimPrefix(path.Clean("/"+sub), "/")
	allowedMethods, ok := safeAdGuardProxyMethods[cleanSub]
	if !ok {
		writeErr(w, http.StatusNotFound, "control endpoint is not exposed by NetBee OS")
		return
	}
	if !allowedMethods[r.Method] {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed for control endpoint")
		return
	}
	var body io.Reader
	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		b, err := readBoundedBody(r, adguardBodyLimit(cleanSub))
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
	s.proxyControl(w, r, r.Method, cleanSub, r.URL.RawQuery, r.Header.Get("Content-Type"), body)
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
	s.proxyControl(w, r, http.MethodPost, "filtering/refresh", "", "application/json", bytes.NewReader(b))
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

	s.proxyControl(w, r, http.MethodPut, "blocked_services/update", "", "application/json", bytes.NewReader(normalized))
}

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
		"interface_name": lan.Interface,
		"gateway_ip":     lan.IP,
		"subnet_mask":    lan.Netmask,
	}
	ctx, cancel := context.WithTimeout(r.Context(), adguardDefaultTimeout)
	defer cancel()
	code, respBody, err := s.doBackendJSON(ctx, s.DHCPCli, "netbee-dhcpd", http.MethodPost, "/control/dhcp/reset", payload)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "netbee-dhcpd unreachable: "+err.Error())
		return
	}
	if code < 200 || code >= 300 {
		msg := strings.TrimSpace(string(respBody))
		if msg == "" {
			msg = fmt.Sprintf("netbee-dhcpd rejected DHCP reset (HTTP %d)", code)
		}
		writeErr(w, code, msg)
		return
	}
	_ = s.Store.Update(func(cur *config.State) error {
		cur.DHCPOptions = []string{}
		return nil
	})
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

// ValidateDHCPOptionLine validates and normalizes a single custom RFC 2132
// DHCPv4 option line (`<code 1-254> <ip|ips|text|hex|bool|dur|u8|u16|del> [val]`).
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

func (s *Server) handleDHCPOptionsGet(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if code, body, err := s.doBackendJSON(ctx, s.DHCPCli, "netbee-dhcpd", http.MethodGet, "/control/dhcp/options", nil); err == nil && code == http.StatusOK {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
		return
	}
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

	// Apply live via netbee-dhcpd Unix socket without any daemon restart.
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if code, body, err := s.doBackendJSON(ctx, s.DHCPCli, "netbee-dhcpd", http.MethodPut, "/control/dhcp/options", map[string]any{
		"options": cleaned,
	}); err == nil && (code < 200 || code >= 300) {
		msg := strings.TrimSpace(string(body))
		if msg == "" {
			msg = fmt.Sprintf("netbee-dhcpd rejected DHCP options (HTTP %d)", code)
		}
		writeErr(w, code, msg)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"options": cleaned,
	})
}

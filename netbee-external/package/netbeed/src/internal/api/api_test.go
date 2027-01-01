// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2027 Y.A.C. (yalcer)
// Project: NetBeeRF (https://github.com/yalcer/NetBee)

package api

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yalcer/netbee/netbeed/internal/auth"
	"github.com/yalcer/netbee/netbeed/internal/config"
	"github.com/yalcer/netbee/netbeed/internal/sys"
)

func newTestUnixBackend(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "ctl.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return sockPath
}

func newTestServer(t *testing.T, backendSock string, corsOrigins ...string) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	webDir := filepath.Join(dir, "web")
	_ = os.MkdirAll(webDir, 0755)
	_ = os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<html>netbee-spa</html>"), 0644)

	dnsSock, dhcpSock := backendSock, backendSock
	if backendSock == "" {
		dnsSock = filepath.Join(dir, "missing-dns.sock")
		dhcpSock = filepath.Join(dir, "missing-dhcp.sock")
	}

	if len(corsOrigins) == 0 {
		corsOrigins = []string{"http://localhost:5173"}
	}
	cfg := config.RuntimeConfig{
		TLSDIR:                 filepath.Join(dir, "tls"),
		WebDir:                 webDir,
		StatePath:              filepath.Join(dir, "state.json"),
		AuthPath:               filepath.Join(dir, "auth.json"),
		CrontabPath:            filepath.Join(dir, "crontabs", "root"),
		RCLocalPath:            filepath.Join(dir, "rc.local"),
		PacketSteeringConfPath: filepath.Join(dir, "packet-steering.conf"),
		SQMConfPath:            filepath.Join(dir, "sqm.conf"),
		DNSSocketPath:          dnsSock,
		DHCPSocketPath:         dhcpSock,
		RollbackSeconds:        2,
		CORSOrigins:            corsOrigins,
	}
	store, err := config.NewStore(cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	authMgr, err := auth.NewManager(cfg.AuthPath)
	if err != nil {
		t.Fatal(err)
	}
	// Existing API suite tests assume first-boot password setup already completed;
	// TestFirstBootPasswordChangeGate exercises the raw must_change_password=true lock.
	if rawAuth, rErr := os.ReadFile(cfg.AuthPath); rErr == nil {
		updated := strings.Replace(string(rawAuth), `"must_change_password": true`, `"must_change_password": false`, 1)
		_ = os.WriteFile(cfg.AuthPath, []byte(updated), 0600)
		_ = authMgr.Reload()
	}
	return NewServer(cfg, store, authMgr, "test"), dir
}

func buildTarGz(t *testing.T, entries []tar.Header, bodies []string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for i, hdr := range entries {
		body := ""
		if i < len(bodies) {
			body = bodies[i]
		}
		if hdr.Typeflag == tar.TypeReg || hdr.Typeflag == 0 {
			hdr.Typeflag = tar.TypeReg
			hdr.Size = int64(len(body))
		}
		if hdr.Mode == 0 {
			hdr.Mode = 0600
		}
		if err := tw.WriteHeader(&hdr); err != nil {
			t.Fatal(err)
		}
		if hdr.Typeflag == tar.TypeReg && len(body) > 0 {
			if _, err := tw.Write([]byte(body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestAuthCORSOriginAndCSRFProtection(t *testing.T) {
	srv, _ := newTestServer(t, "", "*", "http://localhost:5173")
	h := srv.Handler()

	// Wildcard CORS must NEVER echo arbitrary evil origin with credentials
	req := httptest.NewRequest(http.MethodOptions, "/api/v1/system/overview", nil)
	req.Host = "192.168.10.1"
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("wildcard CORS allowed untrusted origin: code=%d allow=%q", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}

	// Explicit whitelisted origin succeeds preflight
	req = httptest.NewRequest(http.MethodOptions, "/api/v1/system/overview", nil)
	req.Host = "192.168.10.1"
	req.Header.Set("Origin", "http://localhost:5173")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Fatalf("expected 204 for explicit CORS origin, got %d", rec.Code)
	}

	login := func() (string, string, *http.Cookie) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"admin","password":"netbee"}`)))
		if rec.Code != http.StatusOK {
			t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
		}
		var resp struct {
			Token     string `json:"token"`
			CSRFToken string `json:"csrf_token"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		var ck *http.Cookie
		for _, c := range rec.Result().Cookies() {
			if c.Name == auth.SessionCookieName {
				ck = c
			}
		}
		return resp.Token, resp.CSRFToken, ck
	}
	tok1, csrf1, ck1 := login()
	tok2, _, _ := login()

	// Cookie POST without X-CSRF-Token -> 403
	req = httptest.NewRequest(http.MethodPost, "/api/v1/system/confirm", nil)
	req.AddCookie(ck1)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when CSRF header missing, got %d", rec.Code)
	}

	// Cookie POST with valid CSRF token BUT untrusted cross-origin Origin header -> 403
	req = httptest.NewRequest(http.MethodPost, "/api/v1/system/confirm", nil)
	req.Host = "192.168.10.1"
	req.Header.Set("Origin", "https://attacker.invalid")
	req.Header.Set("X-CSRF-Token", csrf1)
	req.AddCookie(ck1)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin cookie POST, got %d", rec.Code)
	}

	// Cookie POST with same-origin + valid X-CSRF-Token -> 200
	req = httptest.NewRequest(http.MethodPost, "/api/v1/system/confirm", nil)
	req.Host = "192.168.10.1"
	req.Header.Set("Origin", "http://192.168.10.1")
	req.Header.Set("X-CSRF-Token", csrf1)
	req.AddCookie(ck1)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on same-origin cookie POST, got %d %s", rec.Code, rec.Body.String())
	}

	// Trailing garbage JSON must be rejected
	req = httptest.NewRequest(http.MethodPut, "/api/v1/system/hostname", bytes.NewBufferString(`{"hostname":"netbee"}{"extra":1}`))
	req.Header.Set("Authorization", "Bearer "+tok1)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on trailing JSON garbage, got %d", rec.Code)
	}

	// Password change revokes tok2 while keeping tok1 valid
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/password", bytes.NewBufferString(`{"current_password":"netbee","new_password":"StrongPassword123"}`))
	req.Header.Set("Authorization", "Bearer "+tok1)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("password change failed: %d", rec.Code)
	}
	// Changing web password without sync_root_ssh must keep root_password_default=true until root is updated
	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+tok1)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"must_change_password":false`) || !strings.Contains(rec.Body.String(), `"root_password_default":true`) {
		t.Fatalf("expected root_password_default=true after web-only password change: %d %s", rec.Code, rec.Body.String())
	}
	if err := srv.Auth.SetRootPasswordDefault(false); err != nil {
		t.Fatalf("SetRootPasswordDefault(false) failed: %v", err)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+tok1)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"root_password_default":false`) {
		t.Fatalf("expected root_password_default=false after clearing flag: %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+tok2)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked session, got %d", rec.Code)
	}

	if err := srv.Auth.Reload(); err != nil {
		t.Fatalf("Auth.Reload failed: %v", err)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+tok1)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after Auth.Reload(), got %d", rec.Code)
	}
}

func TestLocalRootCAAndLeafChainVerification(t *testing.T) {
	tlsDir := t.TempDir()
	certPath, keyPath, err := GenerateSelfSignedTLS(tlsDir, "192.168.10.1")
	if err != nil {
		t.Fatalf("GenerateSelfSignedTLS failed: %v", err)
	}
	if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
		t.Fatalf("LoadX509KeyPair failed: %v", err)
	}
	caPEM, err := os.ReadFile(filepath.Join(tlsDir, "ca.crt"))
	if err != nil {
		t.Fatalf("ca.crt missing: %v", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		t.Fatalf("failed to parse ca.crt")
	}
	chainPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read server.crt: %v", err)
	}
	leafBlk, _ := pem.Decode(chainPEM)
	leaf, err := x509.ParseCertificate(leafBlk.Bytes)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	if leaf.IsCA {
		t.Fatalf("leaf cert must not have IsCA=true")
	}
	if leaf.NotAfter.Sub(leaf.NotBefore) > 825*24*time.Hour {
		t.Fatalf("leaf validity exceeds 825 days: %v", leaf.NotAfter.Sub(leaf.NotBefore))
	}
	for _, host := range []string{"netbee.lan", "192.168.10.1", "127.0.0.1"} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: caPool, DNSName: host}); err != nil {
			t.Fatalf("leaf verify against local CA failed for %s: %v", host, err)
		}
	}
	// Re-issuing for a new LAN IP must reuse the exact same Local Root CA
	if _, _, err := GenerateSelfSignedTLS(tlsDir, "192.168.50.1"); err != nil {
		t.Fatalf("re-issue GenerateSelfSignedTLS failed: %v", err)
	}
	caPEM2, _ := os.ReadFile(filepath.Join(tlsDir, "ca.crt"))
	if !bytes.Equal(caPEM, caPEM2) {
		t.Fatalf("expected Local Root CA to be preserved across leaf re-issuance")
	}
	chainPEM2, _ := os.ReadFile(certPath)
	leafBlk2, _ := pem.Decode(chainPEM2)
	leaf2, _ := x509.ParseCertificate(leafBlk2.Bytes)
	if _, err := leaf2.Verify(x509.VerifyOptions{Roots: caPool, DNSName: "192.168.50.1"}); err != nil {
		t.Fatalf("re-issued leaf failed verification for new LAN IP 192.168.50.1: %v", err)
	}
}

func TestValidatorsBackupTarGzAndSymlinkProtection(t *testing.T) {
	for _, okHost := range []string{"1.1.1.1", "2606:4700:4700::1111", "netbee", "dns.cloudflare.com"} {
		if !sys.ValidHost(okHost) {
			t.Fatalf("ValidHost rejected valid host %q", okHost)
		}
	}
	for _, badHost := range []string{"", "-v", "..:..", "example.com:8080", "bad..domain", "evil.com/path"} {
		if sys.ValidHost(badHost) {
			t.Fatalf("ValidHost accepted invalid host %q", badHost)
		}
	}

	if !sys.ValidIPv4Netmask("255.255.255.0") || sys.ValidIPv4Netmask("192.168.10.1") || sys.ValidIPv4Netmask("255.255.255.255") {
		t.Fatal("ValidIPv4Netmask check failed")
	}
	if !sys.ValidUnicastIPv4Host("192.168.10.1", "255.255.255.0") ||
		sys.ValidUnicastIPv4Host("192.168.10.0", "255.255.255.0") ||
		sys.ValidUnicastIPv4Host("192.168.10.255", "255.255.255.0") ||
		sys.ValidUnicastIPv4Host("127.0.0.1", "255.0.0.0") {
		t.Fatal("ValidUnicastIPv4Host check failed")
	}

	validKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	if !sys.ValidWGKey(validKey) || sys.ValidWGKey("shortkey====") || sys.ValidWGKey(strings.Repeat("A", 43)) {
		t.Fatal("ValidWGKey check failed")
	}
	if !sys.ValidIPList("192.168.10.1, 1.1.1.1") || sys.ValidIPList("1.1.1.1\nPostUp = id") {
		t.Fatal("ValidIPList check failed")
	}

	// Valid NetBee backup tar.gz (including safe sqm.conf, nftables.vars and 99-netbee-router.conf) passes
	goodTar := buildTarGz(t, []tar.Header{
		{Name: "etc/netbee", Typeflag: tar.TypeDir, Mode: 0755},
		{Name: "etc/netbee/state.json", Typeflag: tar.TypeReg},
		{Name: "etc/netbee/sqm.conf", Typeflag: tar.TypeReg},
		{Name: "etc/nftables.vars", Typeflag: tar.TypeReg},
		{Name: "etc/sysctl.d/99-netbee-router.conf", Typeflag: tar.TypeReg},
		{Name: "etc/ppp/chap-secrets", Typeflag: tar.TypeReg},
		{Name: "root/.ssh/authorized_keys", Typeflag: tar.TypeReg},
	}, []string{"", `{"lan":{"ip":"192.168.10.1"}}`, "ENABLED=1\nWAN_IF=\"eth1\"\n", `define LAN_IF = "eth0"`, `net.ipv4.ip_forward = 1`, `"u" * "p" *`, "ssh-ed25519 AAAA..."})
	if err := ValidateBackupTarGz(goodTar); err != nil {
		t.Fatalf("expected valid backup tar.gz to pass, got: %v", err)
	}

	evilSQMTar := buildTarGz(t, []tar.Header{
		{Name: "etc/netbee/sqm.conf", Typeflag: tar.TypeReg},
	}, []string{"ENABLED=1\n$(reboot)\n"})
	if err := ValidateBackupTarGz(evilSQMTar); err == nil {
		t.Fatal("shell injection inside sqm.conf backup archive was NOT rejected")
	}

	symlinkTar := buildTarGz(t, []tar.Header{
		{Name: "etc/netbee/evil", Typeflag: tar.TypeSymlink, Linkname: "/usr/sbin"},
	}, nil)
	if err := ValidateBackupTarGz(symlinkTar); err == nil {
		t.Fatal("symlink inside backup archive was NOT rejected")
	}

	for _, forbidden := range []string{"etc/shadow", "etc/passwd", "etc/init.d/S90netbeed", "etc/ppp/ip-up", "etc/ppp/peers/wan-pppoe", "etc/cron/crontabs/root", "etc/netbee/netbeed.json", "etc/netbee/netif.env", "etc/rc.local", "etc/network/interfaces", "../etc/hostname"} {
		badTar := buildTarGz(t, []tar.Header{{Name: forbidden, Typeflag: tar.TypeReg}}, []string{"pwn"})
		if err := ValidateBackupTarGz(badTar); err == nil {
			t.Fatalf("forbidden backup path %q was NOT rejected", forbidden)
		}
	}
}

func TestSubsystemIntegrationsWireGuardTLSAndServices(t *testing.T) {
	srv, _ := newTestServer(t, "")
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"admin","password":"netbee"}`)))
	var lr struct{ Token string }
	_ = json.Unmarshal(rec.Body.Bytes(), &lr)
	authHdr := "Bearer " + lr.Token

	// Stopping netbeed over the API MUST be blocked (prevents UI self-lockout)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/system/services/netbeed/stop", nil)
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when trying to stop netbeed via API, got %d", rec.Code)
	}

	// Dynamic nftables.vars & netif.env rendering for ONT VLAN + custom NICs
	st := config.DefaultState()
	st.LAN.Interface = "eth0"
	st.WAN.Interface = "eth2"
	st.WAN.Mode = "ont_vlan"
	st.WAN.VLANID = 35
	nftVars := RenderNftablesVars(st)
	if !strings.Contains(nftVars, `define WAN_IFS = { "eth2", "eth2.35", "ppp0" }`) {
		t.Fatalf("unexpected nftables.vars:\n%s", nftVars)
	}
	netEnv := RenderNetifEnv(st)
	if !strings.Contains(netEnv, `WAN_IF="eth2"`) || !strings.Contains(netEnv, `WAN_MODE="ont_vlan"`) {
		t.Fatalf("unexpected netif.env:\n%s", netEnv)
	}

	// Custom TLS upload + inspection + delete lifecycle
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := x509.Certificate{
		SerialNumber: big.NewInt(99),
		Subject:      pkix.Name{CommonName: "router.home.arpa", Organization: []string{"Home Lab CA"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"router.home.arpa"},
	}
	der, _ := x509.CreateCertificate(rand.Reader, &tpl, &tpl, &priv.PublicKey, priv)
	keyDER, _ := x509.MarshalECPrivateKey(priv)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))

	tlsPayload, _ := json.Marshal(map[string]any{"cert_pem": certPEM, "key_pem": keyPEM, "reload": false})
	req = httptest.NewRequest(http.MethodPut, "/api/v1/system/tls", bytes.NewReader(tlsPayload))
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/v1/system/tls failed: %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/system/tls", nil)
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"auto_self_signed":false`) || !strings.Contains(rec.Body.String(), "router.home.arpa") {
		t.Fatalf("unexpected GET /api/v1/system/tls: %s", rec.Body.String())
	}

	// WireGuard peer PSK redaction & PATCH peer lifecycle
	pubKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x21}, 32))
	pskKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x33}, 32))
	_ = srv.Store.Update(func(s *config.State) error {
		s.WireGuard.Peers = append(s.WireGuard.Peers, config.WireGuardPeer{
			ID: "peer1", Name: "Phone", PublicKey: pubKey, PresharedKey: pskKey, AllowedIPs: "10.66.66.2/32", Enabled: true,
		})
		return nil
	})

	req = httptest.NewRequest(http.MethodGet, "/api/v1/vpn/wireguard", nil)
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), pskKey) || !strings.Contains(rec.Body.String(), `"has_psk":true`) {
		t.Fatalf("WireGuard PSK was not redacted properly: %s", rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPatch, "/api/v1/vpn/wireguard/peers/peer1", bytes.NewBufferString(`{"name":"Laptop","enabled":false,"allowed_ips":"10.66.66.9"}`))
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"10.66.66.9/32"`) || !strings.Contains(rec.Body.String(), `"enabled":false`) {
		t.Fatalf("PATCH WireGuard peer failed: %d %s", rec.Code, rec.Body.String())
	}

	// Installed timezones & sysctl GET endpoints
	for _, ep := range []string{"/api/v1/system/timezones", "/api/v1/system/sysctl"} {
		req = httptest.NewRequest(http.MethodGet, ep, nil)
		req.Header.Set("Authorization", authHdr)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s failed: %d %s", ep, rec.Code, rec.Body.String())
		}
	}

	// Ethtool parser & validator checks
	sampleEthtool := "Settings for eth0:\n\tSupported link modes:   100baseT/Full\n\t                        1000baseT/Full 2500baseT/Full\n\tSpeed: 2500Mb/s\n\tDuplex: Full\n\tAuto-negotiation: on\n\tSupports Wake-on: pumbg\n\tWake-on: g\n\tLink detected: yes\n"
	parsedLink := ParseEthtoolSettings(sampleEthtool)
	if parsedLink["speed"] != "2500Mb/s" || parsedLink["wake_on"] != "g" || parsedLink["link_detected"] != true {
		t.Fatalf("unexpected ParseEthtoolSettings: %+v", parsedLink)
	}
	sampleFeatures := "Features for eth0:\nrx-checksumming: on\ntcp-segmentation-offload: off\nrx-vlan-offload: off [fixed]\n"
	parsedFeat := ParseEthtoolFeatures(sampleFeatures)
	if !parsedFeat["rx"].Active || parsedFeat["tso"].Active || !parsedFeat["rxvlan"].Fixed {
		t.Fatalf("unexpected ParseEthtoolFeatures: %+v", parsedFeat)
	}
	if err := ValidateEthtoolConfig(config.EthtoolConfig{Autoneg: false, Speed: 0}); err == nil {
		t.Fatal("expected error when autoneg=false without speed/duplex")
	}
	if err := ValidateEthtoolConfig(config.EthtoolConfig{Autoneg: true, Offloads: map[string]bool{"evil": true}}); err == nil {
		t.Fatal("expected error for unknown offload key")
	}

	// Waggle Actions (replaces crond): full CRUD + catalog + validation + SSRF rejection
	req = httptest.NewRequest(http.MethodGet, "/api/v1/waggle/catalog", nil)
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "schedule.cron") || !strings.Contains(rec.Body.String(), "vpn.client_assign_device") || strings.Contains(rec.Body.String(), `"recipes"`) {
		t.Fatalf("GET /api/v1/waggle/catalog failed: %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/waggle/rules", bytes.NewBufferString(`{"id":"nightly_wan","name":"Nightly WAN Renew","enabled":true,"trigger":{"type":"schedule.cron","params":{"cron":"0 4 * * *"}},"actions":[{"type":"wan.reconnect","params":{}}]}`))
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/waggle/rules failed: %d %s", rec.Code, rec.Body.String())
	}

	// Reject invalid cron, unknown action, loopback webhook SSRF & unapproved private LAN webhook
	for _, badRule := range []string{
		`{"name":"Bad1","enabled":true,"trigger":{"type":"schedule.cron","params":{"cron":"99 4 * * *"}},"actions":[{"type":"logs.rotate"}]}`,
		`{"name":"Bad2","enabled":true,"trigger":{"type":"manual"},"actions":[{"type":"rm_rf"}]}`,
		`{"name":"Bad3","enabled":true,"trigger":{"type":"manual"},"actions":[{"type":"webhook.http","params":{"url":"http://127.0.0.1:443/api/v1/system/reboot"}}]}`,
		`{"name":"Bad4","enabled":true,"trigger":{"type":"manual"},"actions":[{"type":"webhook.http","params":{"url":"http://192.168.10.50:8123/api/webhook","allow_lan":false}}]}`,
	} {
		req = httptest.NewRequest(http.MethodPost, "/api/v1/waggle/rules", bytes.NewBufferString(badRule))
		req.Header.Set("Authorization", authHdr)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid waggle payload %s, got %d %s", badRule, rec.Code, rec.Body.String())
		}
	}

	// Toggle, Update & Delete Waggle rule
	req = httptest.NewRequest(http.MethodPatch, "/api/v1/waggle/rules/nightly_wan/toggle", bytes.NewBufferString(`{"enabled":false}`))
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH /api/v1/waggle/rules/nightly_wan/toggle failed: %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPut, "/api/v1/waggle/rules/nightly_wan", bytes.NewBufferString(`{"name":"Weekly Reboot","enabled":false,"trigger":{"type":"schedule.cron","params":{"cron":"30 3 * * 0"}},"actions":[{"type":"system.reboot"}]}`))
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/v1/waggle/rules/nightly_wan failed: %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodDelete, "/api/v1/waggle/rules/nightly_wan", nil)
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/v1/waggle/rules/nightly_wan failed: %d", rec.Code)
	}

	// iperf3 server status & port validation guard (<1024 and >65535 rejected)
	req = httptest.NewRequest(http.MethodGet, "/api/v1/diag/iperf3/server", nil)
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"running":false`) {
		t.Fatalf("GET /api/v1/diag/iperf3/server unexpected: %d %s", rec.Code, rec.Body.String())
	}
	for _, badPort := range []string{`{"port":80}`, `{"port":70000}`} {
		req = httptest.NewRequest(http.MethodPost, "/api/v1/diag/iperf3/server", bytes.NewBufferString(badPort))
		req.Header.Set("Authorization", authHdr)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for reserved iperf3 server port %s, got %d", badPort, rec.Code)
		}
	}
}

func TestFirewallDropbearAndDNSExtendedEndpoints(t *testing.T) {
	if err := validateFirewallRule(&config.FirewallRule{
		ID: "badport", Chain: "forward", Action: "drop", Protocol: "any", DstPort: "443",
	}); err == nil {
		t.Fatal("expected error when dst_port is set with protocol=any")
	}
	if err := validateFirewallRule(&config.FirewallRule{
		ID: "badout", Chain: "input", Action: "drop", Protocol: "tcp", OutIface: "eth1",
	}); err == nil {
		t.Fatal("expected error when out_iface is set on input chain")
	}
	if err := validatePortForward(config.PortForward{
		ID: "badpf", Protocol: "tcp", ExtPort: "8000-8010", IntIP: "192.168.10.50", IntPort: 8000,
	}); err == nil {
		t.Fatal("expected error when int_port != 0 with ext_port range")
	}

	wg := config.WireGuardState{
		PublicKey:  base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 32)),
		Endpoint:   "2001:db8::1",
		ListenPort: 51820,
		DNS:        "192.168.10.1",
	}
	psk := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x55}, 32))
	conf := BuildWGClientConfig("privkey", "10.66.66.2/32", psk, wg)
	if !strings.Contains(conf, "Endpoint = [2001:db8::1]:51820") || !strings.Contains(conf, "PresharedKey = "+psk) {
		t.Fatalf("unexpected WG client config:\n%s", conf)
	}

	// Extended DNS endpoints (dns_info, filtering/refresh, blocked_services, cache_clear)
	seen := map[string]bool{}
	mockSock := newTestUnixBackend(t, func(w http.ResponseWriter, r *http.Request) {
		seen[r.Method+" "+r.URL.Path] = true
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	srv, _ := newTestServer(t, mockSock)
	h := srv.Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"admin","password":"netbee"}`)))
	var lr struct{ Token string }
	_ = json.Unmarshal(rec.Body.Bytes(), &lr)

	calls := []struct{ method, path, body string }{
		{http.MethodGet, "/api/v1/dns/config", ""},
		{http.MethodPost, "/api/v1/dns/filters/refresh", ""},
		{http.MethodGet, "/api/v1/dns/blocked-services", ""},
		{http.MethodPost, "/api/v1/dns/cache/clear", ""},
	}
	for _, c := range calls {
		req := httptest.NewRequest(c.method, c.path, bytes.NewBufferString(c.body))
		req.Header.Set("Authorization", "Bearer "+lr.Token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s failed: %d", c.method, c.path, rec.Code)
		}
	}
	for _, wantUpstream := range []string{
		"GET /control/dns_info",
		"POST /control/filtering/refresh",
		"GET /control/blocked_services/get",
		"POST /control/cache_clear",
	} {
		if !seen[wantUpstream] {
			t.Fatalf("missing upstream DNS/DHCP call %q (seen=%v)", wantUpstream, seen)
		}
	}
}

func TestDNSDHCPParityRoutesAndAuth(t *testing.T) {
	type upstreamCall struct {
		method string
		path   string
		query  string
		body   string
	}
	var calls []upstreamCall
	mockSock := newTestUnixBackend(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		calls = append(calls, upstreamCall{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, body: string(body)})
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(r.URL.Path, "/apple/") {
			w.Header().Set("Content-Type", "application/xml")
			w.Header().Set("Content-Disposition", `attachment; filename="doh.mobileconfig"`)
			_, _ = w.Write([]byte(`<plist/>`))
			return
		}
		if r.URL.Path == "/control/tls/status" {
			_, _ = w.Write([]byte(`{"private_key":"should-not-leak","private_key_saved":true,"config":{"private_key":"nested-should-not-leak"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"enabled":true}`))
	})

	srv, _ := newTestServer(t, mockSock)
	defer srv.Close()
	h := srv.Handler()
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"netbee"}`)))
	var loginBody struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginBody); err != nil || loginBody.Token == "" {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}

	requests := []struct {
		method, path, body, wantMethod, wantPath, wantQuery string
	}{
		{http.MethodGet, "/api/v1/dns/querylog/config", "", http.MethodGet, "/control/querylog/config", ""},
		{http.MethodGet, "/api/v1/dns/querylog?limit=100&offset=0&search=ads&reason=FilteredBlackList&reason=FilteredParental", "", http.MethodGet, "/control/querylog", "limit=100&offset=0&search=ads&reason=FilteredBlackList&reason=FilteredParental"},
		{http.MethodPut, "/api/v1/dns/querylog/config", `{"enabled":true}`, http.MethodPut, "/control/querylog/config/update", ""},
		{http.MethodGet, "/api/v1/dns/stats/config", "", http.MethodGet, "/control/stats/config", ""},
		{http.MethodPut, "/api/v1/dns/stats/config", `{"enabled":true}`, http.MethodPut, "/control/stats/config/update", ""},
		{http.MethodGet, "/api/v1/dns/encryption", "", http.MethodGet, "/control/tls/status", ""},
		{http.MethodPut, "/api/v1/dns/encryption", `{"enabled":false}`, http.MethodPost, "/control/tls/configure", ""},
		{http.MethodPost, "/api/v1/dns/encryption/validate", `{"enabled":false}`, http.MethodPost, "/control/tls/validate", ""},
		{http.MethodGet, "/api/v1/dns/access", "", http.MethodGet, "/control/access/list", ""},
		{http.MethodPut, "/api/v1/dns/access", `{"allowed_clients":[]}`, http.MethodPost, "/control/access/set", ""},
		{http.MethodPost, "/api/v1/dns/upstreams/test", `{"upstream_dns":["1.1.1.1"],"bootstrap_dns":["1.1.1.1"]}`, http.MethodPost, "/control/test_upstream_dns", ""},
		{http.MethodGet, "/api/v1/dns/filtering/check-host?name=ads.example&client=192.168.10.2&qtype=A", "", http.MethodGet, "/control/filtering/check_host", "name=ads.example&client=192.168.10.2&qtype=A"},
		{http.MethodPost, "/api/v1/dns/clients/search", `{"clients":[{"id":"192.168.10.2"}]}`, http.MethodPost, "/control/clients/search", ""},
		{http.MethodPut, "/api/v1/dns/safebrowsing", `{"enabled":false}`, http.MethodPost, "/control/safebrowsing/disable", ""},
		{http.MethodPut, "/api/v1/dns/parental", `{"enabled":true}`, http.MethodPost, "/control/parental/enable", ""},
		{http.MethodGet, "/api/v1/dns/rewrites/settings", "", http.MethodGet, "/control/rewrite/settings", ""},
		{http.MethodPut, "/api/v1/dns/rewrites/settings", `{"enabled":true}`, http.MethodPut, "/control/rewrite/settings/update", ""},
		{http.MethodGet, "/api/v1/dhcp/interfaces", "", http.MethodGet, "/control/dhcp/interfaces", ""},
		{http.MethodGet, "/api/v1/dns/mobileconfig/doh?host=dns.example.net&client_id=lan-client", "", http.MethodGet, "/apple/doh.mobileconfig", "host=dns.example.net&client_id=lan-client"},
		{http.MethodGet, "/api/v1/dns/mobileconfig/dot?host=dns.example.net", "", http.MethodGet, "/apple/dot.mobileconfig", "host=dns.example.net"},
		{http.MethodPost, "/api/v1/dhcp/find-active", `{"interface":"eth0"}`, http.MethodPost, "/control/dhcp/find_active_dhcp", ""},
		{http.MethodPost, "/api/v1/dhcp/reset", "", http.MethodPost, "/control/dhcp/reset", ""},
		{http.MethodPost, "/api/v1/dhcp/leases/reset", "", http.MethodPost, "/control/dhcp/reset_leases", ""},
	}

	for _, tc := range requests {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer "+loginBody.Token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s returned %d: %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
		got := calls[len(calls)-1]
		if got.method != tc.wantMethod || got.path != tc.wantPath || got.query != tc.wantQuery {
			t.Fatalf("%s %s proxied as %s %s?%s; want %s %s?%s", tc.method, tc.path, got.method, got.path, got.query, tc.wantMethod, tc.wantPath, tc.wantQuery)
		}
	}

	tlsStatus := httptest.NewRecorder()
	tlsReq := httptest.NewRequest(http.MethodGet, "/api/v1/dns/encryption", nil)
	tlsReq.Header.Set("Authorization", "Bearer "+loginBody.Token)
	h.ServeHTTP(tlsStatus, tlsReq)
	if strings.Contains(tlsStatus.Body.String(), "should-not-leak") || strings.Contains(tlsStatus.Body.String(), `"private_key"`) {
		t.Fatalf("TLS status leaked a private key: %s", tlsStatus.Body.String())
	}

	mobileConfig := httptest.NewRecorder()
	mobileReq := httptest.NewRequest(http.MethodGet, "/api/v1/dns/mobileconfig/doh?host=dns.example.net", nil)
	mobileReq.Header.Set("Authorization", "Bearer "+loginBody.Token)
	h.ServeHTTP(mobileConfig, mobileReq)
	if mobileConfig.Code != http.StatusOK || mobileConfig.Header().Get("Content-Type") != "application/xml" || mobileConfig.Header().Get("Content-Disposition") != `attachment; filename="doh.mobileconfig"` {
		t.Fatalf("mobile configuration response headers/body incorrect: %d %v %s", mobileConfig.Code, mobileConfig.Header(), mobileConfig.Body.String())
	}
	if mobileConfig.Body.String() != `<plist/>` {
		t.Fatalf("unexpected mobile configuration body: %s", mobileConfig.Body.String())
	}

	// Legacy /api/v1/adguard/* proxy route is completely removed
	lastCount := len(calls)
	reqLegacy := httptest.NewRequest(http.MethodGet, "/api/v1/adguard/status", nil)
	reqLegacy.Header.Set("Authorization", "Bearer "+loginBody.Token)
	recLegacy := httptest.NewRecorder()
	h.ServeHTTP(recLegacy, reqLegacy)
	if recLegacy.Code != http.StatusNotFound {
		t.Fatalf("expected legacy /api/v1/adguard/status to return 404, got %d", recLegacy.Code)
	}
	if len(calls) != lastCount {
		t.Fatalf("removed legacy route reached upstream: before=%d after=%d", lastCount, len(calls))
	}

	unauth := httptest.NewRecorder()
	h.ServeHTTP(unauth, httptest.NewRequest(http.MethodGet, "/api/v1/dhcp/interfaces", nil))
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected DHCP interface API to require NetBee auth, got %d", unauth.Code)
	}
}

func TestDiagnosticsConcurrencySemaphoreAndRollback(t *testing.T) {
	srv, _ := newTestServer(t, "")
	rel1, ok1 := srv.acquireDiagSlot()
	rel2, ok2 := srv.acquireDiagSlot()
	_, ok3 := srv.acquireDiagSlot()
	if !ok1 || !ok2 || ok3 {
		t.Fatalf("expected 2 diag slots max: ok1=%v ok2=%v ok3=%v", ok1, ok2, ok3)
	}
	rel1()
	rel2()

	dir := t.TempDir()
	secretFile := filepath.Join(dir, "chap-secrets")
	stateFile := filepath.Join(dir, "state.json")
	_ = os.WriteFile(secretFile, []byte("orig"), 0600)
	store, _ := config.NewStore(stateFile)
	rm := sys.NewRollbackManager()
	done := make(chan struct{}, 1)
	rm.Begin("test", 100*time.Millisecond, []string{secretFile, stateFile}, func() {
		_ = store.Reload()
		done <- struct{}{}
	})
	_ = os.WriteFile(secretFile, []byte("bad"), 0644)
	_ = store.Update(func(st *config.State) error {
		st.LAN.IP = "10.10.10.1"
		return nil
	})
	<-done
	info, _ := os.Stat(secretFile)
	if info.Mode().Perm() != 0600 || store.Get().LAN.IP != "192.168.10.1" {
		t.Fatalf("rollback failed: mode=%o ip=%s", info.Mode().Perm(), store.Get().LAN.IP)
	}
}

func TestPreCreatedOSUsersDropbearRootFlagAndBackupAllowlist(t *testing.T) {
	pw, allowRoot, idle := ParseDropbearConfEx("# comment -s -w\nDROPBEAR_ARGS=\"-p 192.168.10.1:22 -I 900 -s -w\"\n")
	if pw || allowRoot || idle != 900 {
		t.Fatalf("unexpected ParseDropbearConfEx result: pw=%v allowRoot=%v idle=%d", pw, allowRoot, idle)
	}
	pw2, allowRoot2, idle2 := ParseDropbearConfEx("DROPBEAR_ARGS=\"-p 192.168.10.1:22 -sw -I300\"")
	if pw2 || allowRoot2 || idle2 != 300 {
		t.Fatalf("unexpected combined flag parse: pw=%v allowRoot=%v idle=%d", pw2, allowRoot2, idle2)
	}
	rendered := RenderDropbearConfEx("192.168.20.1", false, false, 600)
	if !strings.Contains(rendered, "-p 192.168.20.1:22 -I 600 -s -w") {
		t.Fatalf("unexpected RenderDropbearConfEx output: %s", rendered)
	}

	// Backup allowlist allows home/netbee/.ssh/authorized_keys, rejects home/netbee/.profile
	if err := ValidateBackupArchiveEntries("home/\nhome/netbee/\nhome/netbee/.ssh/\nhome/netbee/.ssh/authorized_keys\n"); err != nil {
		t.Fatalf("expected netbee authorized_keys to be allowed in backup: %v", err)
	}
	if err := ValidateBackupArchiveEntries("home/netbee/.profile\n"); err == nil {
		t.Fatal("expected home/netbee/.profile to be rejected by backup allowlist")
	}

	// Mock /etc/passwd & /etc/group to test OS user discovery and SSH user resolution
	tmp := t.TempDir()
	nbHome := filepath.Join(tmp, "home-netbee")
	_ = os.MkdirAll(filepath.Join(nbHome, ".ssh"), 0700)
	_ = os.WriteFile(filepath.Join(nbHome, ".ssh", "authorized_keys"), []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl nb@test\n"), 0600)

	origPasswd, origGroup := passwdFilePath, groupFilePath
	passwdFilePath = filepath.Join(tmp, "passwd")
	groupFilePath = filepath.Join(tmp, "group")
	defer func() {
		passwdFilePath = origPasswd
		groupFilePath = origGroup
	}()

	_ = os.WriteFile(passwdFilePath, []byte(
		"root:x:0:0:root:/root:/bin/sh\n"+
			"daemon:x:1:1:daemon:/usr/sbin:/bin/false\n"+
			"iperf:x:110:110:NetBee iperf3 Benchmark Daemon:/:/bin/false\n"+
			"netbee:x:1000:1000:NetBee Administrator:"+nbHome+":/bin/sh\n"+
			"nobody:x:65534:65534:nobody:/home:/bin/false\n",
	), 0644)
	_ = os.WriteFile(groupFilePath, []byte(
		"root:x:0:\n"+
			"adm:x:4:netbee\n"+
			"wheel:x:10:root,netbee\n"+
			"netdev:x:82:netbee\n"+
			"iperf:x:110:\n"+
			"netbee:x:1000:\n",
	), 0644)

	srv, _ := newTestServer(t, "")
	h := srv.Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"admin","password":"netbee"}`)))
	var lr struct{ Token string }
	_ = json.Unmarshal(rec.Body.Bytes(), &lr)

	// GET /api/v1/system/users
	req := httptest.NewRequest(http.MethodGet, "/api/v1/system/users", nil)
	req.Header.Set("Authorization", "Bearer "+lr.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"netbee"`) || !strings.Contains(rec.Body.String(), `"iperf"`) {
		t.Fatalf("GET /api/v1/system/users failed: %d %s", rec.Code, rec.Body.String())
	}

	// Reject password update on locked service user 'iperf'
	req = httptest.NewRequest(http.MethodPut, "/api/v1/system/users/iperf/password", bytes.NewBufferString(`{"password":"StrongPassword123"}`))
	req.Header.Set("Authorization", "Bearer "+lr.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for service account password change, got %d", rec.Code)
	}

	// GET /api/v1/services/ssh?user=netbee returns netbee's authorized_keys
	req = httptest.NewRequest(http.MethodGet, "/api/v1/services/ssh?user=netbee", nil)
	req.Header.Set("Authorization", "Bearer "+lr.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "nb@test") {
		t.Fatalf("GET /api/v1/services/ssh?user=netbee failed: %d %s", rec.Code, rec.Body.String())
	}

	// SetPasswordDirect revokes existing tokens and allows new login
	if err := srv.Auth.SetPasswordDirect("DirectCLIReset#99"); err != nil {
		t.Fatalf("SetPasswordDirect failed: %v", err)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+lr.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected old session revoked after SetPasswordDirect, got %d", rec.Code)
	}
	if !srv.Auth.VerifyPassword("admin", "DirectCLIReset#99") {
		t.Fatal("expected new password set via SetPasswordDirect to verify")
	}
}

func TestHiveStaticWebCachingAndSingleFlowConntrackValidation(t *testing.T) {
	srv, dir := newTestServer(t, "")
	vendorDir := filepath.Join(dir, "web", "assets", "vendor")
	if err := os.MkdirAll(vendorDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vendorDir, "jquery.min.js"), []byte("/*jquery*/"), 0644); err != nil {
		t.Fatal(err)
	}
	jsDir := filepath.Join(dir, "web", "assets", "js", "core")
	if err := os.MkdirAll(jsDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(jsDir, "config.js"), []byte("/*hive*/"), 0644); err != nil {
		t.Fatal(err)
	}

	h := srv.Handler()

	// Root index.html uses no-cache
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("expected 200 + Cache-Control: no-cache on /, got %d (%q)", rec.Code, rec.Header().Get("Cache-Control"))
	}

	// Bundled offline vendor asset uses public max-age caching
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/assets/vendor/jquery.min.js", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "public, max-age=604800, immutable" {
		t.Fatalf("expected 200 + vendor Cache-Control on /assets/vendor/jquery.min.js, got %d (%q)", rec.Code, rec.Header().Get("Cache-Control"))
	}

	// Non-vendor Hive JS/CSS assets always revalidate via Cache-Control: no-cache (prevents stale UI after OTA)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/assets/js/core/config.js", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("expected 200 + Cache-Control: no-cache on /assets/js/core/config.js, got %d (%q)", rec.Code, rec.Header().Get("Cache-Control"))
	}

	// Authenticate and verify single-flow conntrack query parameter validation
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"admin","password":"netbee"}`)))
	var lr struct{ Token string }
	_ = json.Unmarshal(rec.Body.Bytes(), &lr)

	badQueries := []string{
		"/api/v1/firewall/conntrack?proto=gre&src=192.168.10.50&dst=1.1.1.1",
		"/api/v1/firewall/conntrack?proto=tcp&src=192.168.10.50",
		"/api/v1/firewall/conntrack?proto=tcp&src=192.168.10.50&dst=1.1.1.1&sport=99999&dport=443",
		"/api/v1/firewall/conntrack?proto=tcp&src=not-an-ip&dst=1.1.1.1",
	}
	for _, q := range badQueries {
		req := httptest.NewRequest(http.MethodDelete, q, nil)
		req.Header.Set("Authorization", "Bearer "+lr.Token)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid conntrack query %q, got %d", q, rec.Code)
		}
	}
}

func TestApplianceHardeningRejectSyntaxVirtualEthtoolAndRollbackIsolation(t *testing.T) {
	srv, _ := newTestServer(t, "")
	h := srv.Handler()

	// Session cookie must use relative MaxAge (43200s) rather than wall-clock Expires for cold-boot 1970-01-01 safety
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"admin","password":"netbee"}`)))
	var sessCk *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			sessCk = c
		}
	}
	if sessCk == nil || sessCk.MaxAge != 43200 {
		t.Fatalf("expected session cookie MaxAge=43200, got %+v", sessCk)
	}
	var lr struct{ Token string }
	_ = json.Unmarshal(rec.Body.Bytes(), &lr)

	// RenderCustomNFT emits protocol-aware reject statements inside inet table
	nft := RenderCustomNFT(config.FirewallState{
		CustomRules: []config.FirewallRule{
			{ID: "r_tcp", Enabled: true, Chain: "input", Action: "reject", Protocol: "tcp", DstPort: "25"},
			{ID: "r_v4", Enabled: true, Chain: "forward", Action: "reject", Protocol: "udp", SrcAddr: "192.168.10.0/24", DstPort: "1900"},
			{ID: "r_v6", Enabled: true, Chain: "forward", Action: "reject", Protocol: "udp", SrcAddr: "2001:db8::/64", DstPort: "1900"},
		},
	}, "192.168.10.1")
	for _, want := range []string{
		"tcp dport 25 counter reject with tcp reset",
		"ip saddr 192.168.10.0/24 udp dport 1900 counter reject with icmp type port-unreachable",
		"ip6 saddr 2001:db8::/64 udp dport 1900 counter reject with icmpv6 type port-unreachable",
	} {
		if !strings.Contains(nft, want) {
			t.Fatalf("RenderCustomNFT missing %q in:\n%s", want, nft)
		}
	}

	// Virtual NIC ("Supported link modes: Not reported") must report empty supported_link_modes and supports_autoneg=false
	virtLink := ParseEthtoolSettings("Settings for eth0:\n\tSupported link modes:   Not reported\n\tSupports auto-negotiation: No\n\tAuto-negotiation: off\n\tLink detected: yes\n")
	modes, _ := virtLink["supported_link_modes"].([]string)
	if len(modes) != 0 || virtLink["supports_autoneg"] != false {
		t.Fatalf("unexpected virtual NIC ethtool parse: %+v", virtLink)
	}

	// Duplicate/missing firewall rule errors must NOT revert an already-active pending rollback session
	if err := srv.Store.Update(func(st *config.State) error {
		st.Firewall.CustomRules = []config.FirewallRule{{
			ID: "block_smtp", Name: "Block SMTP", Enabled: true, Chain: "input", Action: "reject", Protocol: "tcp", DstPort: "25",
		}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	srv.Rollback.Begin("Pending firewall edit", 10*time.Second, []string{srv.Cfg.StatePath}, func() {
		_ = srv.Store.Reload()
	})
	defer srv.Rollback.Confirm()

	// Duplicate POST -> 409 Conflict without wiping block_smtp or cancelling active rollback
	req := httptest.NewRequest(http.MethodPost, "/api/v1/firewall/rules", bytes.NewBufferString(`{"id":"block_smtp","name":"Dup","enabled":true,"chain":"input","action":"drop","protocol":"tcp","dst_port":"25"}`))
	req.Header.Set("Authorization", "Bearer "+lr.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate firewall rule id, got %d %s", rec.Code, rec.Body.String())
	}
	if !srv.Rollback.Status().Active || len(srv.Store.Get().Firewall.CustomRules) != 1 {
		t.Fatalf("duplicate rule error unexpectedly reverted active rollback or wiped rules: active=%v rules=%+v",
			srv.Rollback.Status().Active, srv.Store.Get().Firewall.CustomRules)
	}

	// Non-existent DELETE -> 404 Not Found without wiping block_smtp or cancelling active rollback
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/firewall/rules/nonexistent", nil)
	req.Header.Set("Authorization", "Bearer "+lr.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound || !srv.Rollback.Status().Active || len(srv.Store.Get().Firewall.CustomRules) != 1 {
		t.Fatalf("404 delete unexpectedly affected rollback or rules: code=%d active=%v", rec.Code, srv.Rollback.Status().Active)
	}

	// EffectiveSQMInterface auto-maps between eth1 (DHCP) and ppp0 (PPPoE / ONT VLAN)
	if got := EffectiveSQMInterface("eth1", config.WANState{Mode: "ont_vlan", Interface: "eth1", VLANID: 35}); got != "ppp0" {
		t.Fatalf("expected EffectiveSQMInterface to map eth1 -> ppp0 in ont_vlan mode, got %q", got)
	}
	if got := EffectiveSQMInterface("ppp0", config.WANState{Mode: "dhcp", Interface: "eth1"}); got != "eth1" {
		t.Fatalf("expected EffectiveSQMInterface to map ppp0 -> eth1 in dhcp mode, got %q", got)
	}

	// RenderPPPoEPeer includes pppd 2.5.5 pppoe.so, defaultroute-metric, fast LCP echo (5s x 3 + lcp-echo-adaptive), and header compression disables
	pppConf := RenderPPPoEPeer(config.WANState{Mode: "ont_vlan", Interface: "eth1", VLANID: 35, PPPoEUser: "u@isp", MTU: 1492})
	for _, want := range []string{"plugin pppoe.so eth1.35", "defaultroute-metric 10", "noaccomp", "nopcomp", "lcp-echo-interval 5", "lcp-echo-adaptive"} {
		if !strings.Contains(pppConf, want) {
			t.Fatalf("RenderPPPoEPeer missing %q in:\n%s", want, pppConf)
		}
	}
	if strings.Contains(pppConf, "replacedefaultroute") {
		t.Fatalf("RenderPPPoEPeer should not emit deprecated replacedefaultroute:\n%s", pppConf)
	}

	// RenderRouterSysctlConf preserves fq_codel default qdisc, backlog, conntrack timeouts, and kernel.panic
	sysConf := RenderRouterSysctlConf(RouterSysctlConfig{
		ConntrackMax: 131072, TCPSynCookies: true, RPFilter: 1, IgnoreBroadcast: true, IPv4Forwarding: true, IPv6Forwarding: true,
	})
	for _, want := range []string{
		"kernel.panic = 3",
		"net.core.default_qdisc = fq_codel",
		"net.ipv4.tcp_congestion_control = bbr",
		"net.core.netdev_max_backlog = 4096",
		"net.core.netdev_budget = 600",
		"net.core.netdev_budget_usecs = 8000",
		"net.netfilter.nf_conntrack_tcp_timeout_established = 7440",
	} {
		if !strings.Contains(sysConf, want) {
			t.Fatalf("RenderRouterSysctlConf missing %q in:\n%s", want, sysConf)
		}
	}
}

func TestDynamicInterfacesRoleSwapOrthogonalVLANAndStaticWAN(t *testing.T) {
	srv, _ := newTestServer(t, "")
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"admin","password":"netbee"}`)))
	var lr struct{ Token string }
	_ = json.Unmarshal(rec.Body.Bytes(), &lr)
	authHdr := "Bearer " + lr.Token

	// 1. Orthogonal 802.1Q VLAN + DHCP (IPoE) + custom WAN DNS (peerdns=false) + LAN Jumbo MTU 9000
	peerDNSFalse := false
	lanJumbo := config.LANState{Interface: "eth1", IP: "192.168.10.1", Netmask: "255.255.255.0", MTU: 9000, PinMAC: "02:00:5E:20:00:02"}
	wanVlanDHCP := config.WANState{
		Mode: "dhcp", Interface: "eth0", VLANEnabled: true, VLANID: 35,
		PeerDNS: &peerDNSFalse, DNSServers: []string{"1.1.1.1", "9.9.9.9"},
		PinMAC: "02:00:5E:10:00:01", MTU: 1500, IPv6PD: true,
	}
	ifFile := RenderInterfacesFile(lanJumbo, wanVlanDHCP)
	for _, want := range []string{
		"iface eth1 inet static",
		"up ip link set dev eth1 mtu 9000",
		"up ip link add link eth0 name eth0.35 type vlan id 35",
	} {
		if !strings.Contains(ifFile, want) {
			t.Fatalf("RenderInterfacesFile (VLAN DHCP + LAN Jumbo) missing %q in:\n%s", want, ifFile)
		}
	}
	dhcpConf := RenderDHCPCDConf(lanJumbo, wanVlanDHCP)
	for _, want := range []string{"denyinterfaces eth1 eth0", "allowinterfaces eth0.35", "noipv4ll", "nohook resolv.conf", "interface eth0.35", "ia_pd 2 eth1/0"} {
		if !strings.Contains(dhcpConf, want) {
			t.Fatalf("RenderDHCPCDConf (VLAN DHCP + peerdns=false) missing %q in:\n%s", want, dhcpConf)
		}
	}
	dhcpPPPoE := RenderDHCPCDConf(config.DefaultState().LAN, config.WANState{Mode: "pppoe", Interface: "eth1"})
	for _, want := range []string{"denyinterfaces eth0 eth1", "denyinterfaces *", "noipv4ll"} {
		if !strings.Contains(dhcpPPPoE, want) {
			t.Fatalf("RenderDHCPCDConf (PPPoE without IPv6-PD) missing %q in:\n%s", want, dhcpPPPoE)
		}
	}
	udevRules := RenderNetUdevRules(lanJumbo, wanVlanDHCP)
	if !strings.Contains(udevRules, `ATTR{address}=="02:00:5e:20:00:02", NAME="eth1"`) ||
		!strings.Contains(udevRules, `ATTR{address}=="02:00:5e:10:00:01", NAME="eth0"`) {
		t.Fatalf("unexpected RenderNetUdevRules:\n%s", udevRules)
	}
	if got := EffectiveSQMInterface("", wanVlanDHCP); got != "eth0.35" {
		t.Fatalf("expected EffectiveSQMInterface to target eth0.35 for VLAN DHCP WAN, got %q", got)
	}

	// 2. Orthogonal 802.1Q VLAN + Static IPv4 WAN + RFC 4638 Baby Jumbo 1500 PPPoE check
	wanStaticVLAN := config.WANState{
		Mode: "static", Interface: "eth1", VLANEnabled: true, VLANID: 100,
		StaticIP: "198.51.100.10", StaticNetmask: "255.255.255.0", StaticGateway: "198.51.100.1", MTU: 1500,
	}
	staticIf := RenderInterfacesFile(config.DefaultState().LAN, wanStaticVLAN)
	for _, want := range []string{
		"up ip link add link eth1 name eth1.100 type vlan id 100",
		"up ip addr add 198.51.100.10/24 dev eth1.100",
		"up ip route replace default via 198.51.100.1 dev eth1.100",
	} {
		if !strings.Contains(staticIf, want) {
			t.Fatalf("RenderInterfacesFile (VLAN Static WAN) missing %q in:\n%s", want, staticIf)
		}
	}
	babyJumboIf := RenderInterfacesFile(config.DefaultState().LAN, config.WANState{
		Mode: "ont_vlan", Interface: "eth1", VLANID: 35, PPPoEUser: "u@isp", PPPoEPassword: "p", MTU: 1500,
	})
	if !strings.Contains(babyJumboIf, "mtu 1508") || !strings.Contains(babyJumboIf, "ip -4 addr flush dev eth1") {
		t.Fatalf("expected RFC 4638 carrier mtu 1508 and IPv4 flush for PPPoE, got:\n%s", babyJumboIf)
	}

	// 3. Interface label persistence & active-LAN link-down lockout guard
	req := httptest.NewRequest(http.MethodPut, "/api/v1/network/interfaces/eth1/label", bytes.NewBufferString(`{"label":"Fiber 2.5G ONT"}`))
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || srv.Store.Get().InterfaceLabels["eth1"] != "Fiber 2.5G ONT" {
		t.Fatalf("PUT /network/interfaces/eth1/label failed: %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/network/interfaces/eth0/state", bytes.NewBufferString(`{"up":false}`))
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 lockout guard when bringing down active LAN eth0, got %d", rec.Code)
	}

	// 4. Atomic LAN <-> WAN role swap endpoint (eth0 <-> eth1) with rollback safety & disk output verification
	tmpEtc := t.TempDir()
	origVars, origEnv, origIfs, origDhcp := nftVarsPath, netifEnvPath, interfacesConfPath, dhcpcdConfPath
	origDrop, origHosts, origUINft, origSqm, origUdev := dropbearDefaultPath, hostsConfPath, uiNftDropInPath, sqmConfPath, customUdevNetRules
	nftVarsPath = filepath.Join(tmpEtc, "nftables.vars")
	netifEnvPath = filepath.Join(tmpEtc, "netif.env")
	interfacesConfPath = filepath.Join(tmpEtc, "interfaces")
	dhcpcdConfPath = filepath.Join(tmpEtc, "dhcpcd.conf")
	dropbearDefaultPath = filepath.Join(tmpEtc, "dropbear")
	hostsConfPath = filepath.Join(tmpEtc, "hosts")
	uiNftDropInPath = filepath.Join(tmpEtc, "10-ui-rules.nft")
	sqmConfPath = filepath.Join(tmpEtc, "sqm.conf")
	customUdevNetRules = filepath.Join(tmpEtc, "11-netbee-custom-net.rules")
	defer func() {
		nftVarsPath, netifEnvPath, interfacesConfPath, dhcpcdConfPath = origVars, origEnv, origIfs, origDhcp
		dropbearDefaultPath, hostsConfPath, uiNftDropInPath, sqmConfPath, customUdevNetRules = origDrop, origHosts, origUINft, origSqm, origUdev
	}()

	req = httptest.NewRequest(http.MethodPost, "/api/v1/network/swap", bytes.NewBufferString(`{}`))
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/network/swap failed: %d %s", rec.Code, rec.Body.String())
	}
	defer srv.Rollback.Confirm()
	swapped := srv.Store.Get()
	if swapped.LAN.Interface != "eth1" || swapped.WAN.Interface != "eth0" || !srv.Rollback.Status().Active {
		t.Fatalf("unexpected state after role swap: lan=%s wan=%s active=%v",
			swapped.LAN.Interface, swapped.WAN.Interface, srv.Rollback.Status().Active)
	}
	varsData, _ := os.ReadFile(nftVarsPath)
	dhcpData, _ := os.ReadFile(dhcpcdConfPath)
	if !strings.Contains(string(varsData), `define LAN_IF = "eth1"`) || !strings.Contains(string(dhcpData), "denyinterfaces eth1") {
		t.Fatalf("swapped disk configs did not update LAN_IF/denyinterfaces to eth1:\nvars=%s\ndhcpcd=%s", string(varsData), string(dhcpData))
	}
}

func TestFirewallMultiMemberSetsAndCSPHeader(t *testing.T) {
	srv, _ := newTestServer(t, "")
	h := srv.Handler()

	// 1. Verify strict Content-Security-Policy header on responses
	req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "object-src 'none'") {
		t.Fatalf("expected hardened Content-Security-Policy header, got %q", csp)
	}

	// 2. Validate multi-member anonymous set firewall rule & reject mixed IPv4/IPv6 families
	validRule := config.FirewallRule{
		ID:       "r_multi_alias",
		Name:     "Block private subnets to web ports",
		Enabled:  true,
		Chain:    "forward",
		Action:   "drop",
		Protocol: "tcp",
		InIface:  "eth0",
		OutIface: "eth1",
		SrcAddr:  "192.168.10.0/24, 10.0.0.0/8, 172.16.0.0/12",
		DstPort:  "80, 443, 8000-8080",
	}
	if err := validateFirewallRule(&validRule); err != nil {
		t.Fatalf("expected multi-member firewall rule to validate cleanly, got %v", err)
	}

	mixedRule := validRule
	mixedRule.SrcAddr = "192.168.10.0/24, 2001:db8::/32"
	if err := validateFirewallRule(&mixedRule); err == nil {
		t.Fatalf("expected mixed IPv4/IPv6 src_addr set to be rejected")
	}

	rendered := RenderCustomNFT(config.FirewallState{CustomRules: []config.FirewallRule{validRule}}, "192.168.10.1")
	expected := `add rule inet netbee_fw custom_forward iifname "eth0" oifname "eth1" ip saddr { 192.168.10.0/24, 10.0.0.0/8, 172.16.0.0/12 } tcp dport { 80, 443, 8000-8080 } counter drop comment "nb-rule:r_multi_alias"`
	if !strings.Contains(rendered, expected) {
		t.Fatalf("expected rendered nftables anonymous set:\nwant: %s\ngot:\n%s", expected, rendered)
	}
}

func TestDNSBlockedServicesAndTLSReset(t *testing.T) {
	var lastMethod, lastPath string
	var lastBody map[string]any
	mockSock := newTestUnixBackend(t, func(w http.ResponseWriter, r *http.Request) {
		lastMethod = r.Method
		lastPath = r.URL.Path
		lastBody = nil
		_ = json.NewDecoder(r.Body).Decode(&lastBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	srv, _ := newTestServer(t, mockSock)
	defer srv.Close()
	h := srv.Handler()

	loginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"netbee"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	var loginBody struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginBody); err != nil || loginBody.Token == "" {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	authHeader := "Bearer " + loginBody.Token

	// 1. Bare array to PUT /api/v1/dns/blocked-services must normalize to PUT /control/blocked_services/update with {ids, schedule}
	req1 := httptest.NewRequest(http.MethodPut, "/api/v1/dns/blocked-services", strings.NewReader(`["youtube","tiktok"]`))
	req1.Header.Set("Authorization", authHeader)
	req1.Header.Set("Content-Type", "application/json")
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK || lastMethod != http.MethodPut || lastPath != "/control/blocked_services/update" {
		t.Fatalf("expected PUT /control/blocked_services/update (200), got code=%d method=%s path=%s", rec1.Code, lastMethod, lastPath)
	}
	idsSlice, _ := lastBody["ids"].([]any)
	schedMap, _ := lastBody["schedule"].(map[string]any)
	if len(idsSlice) != 2 || schedMap == nil || schedMap["time_zone"] != "Local" {
		t.Fatalf("unexpected normalized blocked_services payload: %+v", lastBody)
	}

	// 2. POST /api/v1/dns/filtering/config forwards to POST /control/filtering/config
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/dns/filtering/config", strings.NewReader(`{"enabled":true,"interval":24}`))
	req2.Header.Set("Authorization", authHeader)
	req2.Header.Set("Content-Type", "application/json")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || lastMethod != http.MethodPost || lastPath != "/control/filtering/config" {
		t.Fatalf("expected POST /control/filtering/config (200), got code=%d method=%s path=%s", rec2.Code, lastMethod, lastPath)
	}

	// 3. DELETE /api/v1/system/tls regenerates self-signed ECDSA cert immediately so GET /api/v1/system/tls reports auto_self_signed=true
	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/system/tls", nil)
	delReq.Header.Set("Authorization", authHeader)
	delRec := httptest.NewRecorder()
	h.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("expected DELETE /api/v1/system/tls 200, got %d: %s", delRec.Code, delRec.Body.String())
	}

	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/system/tls", nil)
	getReq.Header.Set("Authorization", authHeader)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK || !strings.Contains(getRec.Body.String(), `"present":true`) || !strings.Contains(getRec.Body.String(), `"auto_self_signed":true`) {
		t.Fatalf("expected regenerated auto_self_signed TLS cert, got %d: %s", getRec.Code, getRec.Body.String())
	}
}

func TestPhase1All13BackendFeatures(t *testing.T) {
	seenAGH := map[string]bool{}
	mockSock := newTestUnixBackend(t, func(w http.ResponseWriter, r *http.Request) {
		seenAGH[r.Method+" "+r.URL.Path] = true
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/control/dhcp/status" {
			_, _ = w.Write([]byte(`{"enabled":true,"interface_name":"eth0","v4":{"gateway_ip":"192.168.10.1","subnet_mask":"255.255.255.0","range_start":"192.168.10.100","range_end":"192.168.10.200","lease_duration":43200,"options":[]}}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"enabled":true}`))
	})

	srv, _ := newTestServer(t, mockSock)
	defer srv.Close()
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"admin","password":"netbee"}`)))
	var lr struct{ Token string }
	_ = json.Unmarshal(rec.Body.Bytes(), &lr)
	authHdr := "Bearer " + lr.Token

	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Authorization", authHdr)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	// #1: Service boot autostart enable/disable + critical service protection + /etc/rc.local syntax-validated editor
	if r := doReq(http.MethodPost, "/api/v1/system/services/netbeed/disable", ""); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 disabling critical boot service netbeed, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/api/v1/system/services/vnstatd/disable", ""); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"autostart":false`) {
		t.Fatalf("disable vnstatd autostart failed: %d %s", r.Code, r.Body.String())
	}
	if r := doReq(http.MethodPost, "/api/v1/system/services/vnstatd/enable", ""); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"autostart":true`) {
		t.Fatalf("enable vnstatd autostart failed: %d %s", r.Code, r.Body.String())
	}
	if r := doReq(http.MethodPut, "/api/v1/system/rclocal", `{"content":"#!/bin/sh\nif [\n","run_now":false}`); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid /bin/sh syntax in rc.local, got %d", r.Code)
	}
	if r := doReq(http.MethodPut, "/api/v1/system/rclocal", `{"content":"#!/bin/sh\necho phase1-ok\nexit 0\n","run_now":true}`); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "phase1-ok") {
		t.Fatalf("valid rc.local save+run failed: %d %s", r.Code, r.Body.String())
	}

	// #8: Backup file list inspector + Factory Reset confirmation guard
	if r := doReq(http.MethodGet, "/api/v1/system/backup/files", ""); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "rc.local") {
		t.Fatalf("GET /system/backup/files failed: %d %s", r.Code, r.Body.String())
	}
	if r := doReq(http.MethodPost, "/api/v1/system/factory-reset", `{"confirm":"nope"}`); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 without RESET token, got %d", r.Code)
	}

	// #18: Packet steering mode selector
	ps := RenderPacketSteeringConf("all_cpus")
	if err := os.WriteFile(srv.Cfg.PacketSteeringConfPath, []byte(ps), 0644); err != nil {
		t.Fatal(err)
	}
	if got := ReadPacketSteeringMode(srv.Cfg.PacketSteeringConfPath); got != "all_cpus" {
		t.Fatalf("expected packet steering mode all_cpus, got %q", got)
	}

	// #32: Custom DHCPv4 Options validation + live Unix socket persistence
	optNorm, err := ValidateDHCPOptionLine("42 ip 192.168.10.1")
	if err != nil || optNorm != "42 ip 192.168.10.1" {
		t.Fatalf("ValidateDHCPOptionLine failed: %v %q", err, optNorm)
	}
	if _, err := ValidateDHCPOptionLine("999 ip 192.168.10.1"); err == nil {
		t.Fatal("expected invalid DHCP option code 999 to fail")
	}
	if r := doReq(http.MethodPut, "/api/v1/dhcp/options", `{"options":["42 ip 192.168.10.1","6 ips 192.168.10.1,1.1.1.1"]}`); r.Code != http.StatusOK {
		t.Fatalf("PUT /api/v1/dhcp/options failed: %d %s", r.Code, r.Body.String())
	}

	// #37 & #38: DNS SafeSearch, SafeBrowsing, Parental Control & Per-Client Profiles
	for _, c := range []struct{ m, p, b string }{
		{http.MethodGet, "/api/v1/dns/safesearch", ""},
		{http.MethodPut, "/api/v1/dns/safesearch", `{"enabled":true,"google":true,"youtube":true,"bing":true,"duckduckgo":true,"yandex":true,"pixabay":true,"ecosia":true}`},
		{http.MethodGet, "/api/v1/dns/safebrowsing", ""},
		{http.MethodPost, "/api/v1/dns/safebrowsing", `{"enabled":true}`},
		{http.MethodGet, "/api/v1/dns/parental", ""},
		{http.MethodPost, "/api/v1/dns/parental", `{"enabled":true}`},
		{http.MethodGet, "/api/v1/dns/clients", ""},
		{http.MethodPost, "/api/v1/dns/clients", `{"name":"Kids Tablet","ids":["192.168.10.88"],"use_global_settings":false,"filtering_enabled":true,"parental_enabled":true}`},
		{http.MethodPut, "/api/v1/dns/clients", `{"name":"Kids Tablet","data":{"name":"Kids Tablet","ids":["192.168.10.88"],"use_global_settings":false,"parental_enabled":true}}`},
		{http.MethodDelete, "/api/v1/dns/clients", `{"name":"Kids Tablet"}`},
	} {
		if r := doReq(c.m, c.p, c.b); r.Code != http.StatusOK {
			t.Fatalf("%s %s failed: %d %s", c.m, c.p, r.Code, r.Body.String())
		}
	}
	for _, want := range []string{
		"GET /control/safesearch/status",
		"PUT /control/safesearch/settings",
		"POST /control/safebrowsing/enable",
		"POST /control/parental/enable",
		"GET /control/clients",
		"POST /control/clients/add",
		"POST /control/clients/update",
		"POST /control/clients/delete",
	} {
		if !seenAGH[want] {
			t.Fatalf("missing expected DNS upstream request %q (seen=%v)", want, seenAGH)
		}
	}

	// #40, #42, #43: NAT Loopback (Hairpin NAT), Time-Scheduled Rules, MAC/Sport/ICMPType/DSCP QoS
	schedRule := config.FirewallRule{
		ID:        "kids_bedtime",
		Name:      "Kids Bedtime",
		Enabled:   true,
		Chain:     "forward",
		Action:    "reject",
		Protocol:  "tcp_udp",
		SrcMAC:    "AA:BB:CC:DD:EE:01, aa:bb:cc:dd:ee:02",
		SrcPort:   "1024-65535",
		DstPort:   "443",
		Weekdays:  []string{"Mon", "Tue", "Wed", "Thu", "Sun"},
		StartTime: "22:00",
		StopTime:  "07:00",
	}
	if err := validateFirewallRule(&schedRule); err != nil {
		t.Fatalf("validateFirewallRule scheduled+MAC failed: %v", err)
	}
	dscpRule := config.FirewallRule{
		ID:       "voip_ef",
		Name:     "VoIP Priority",
		Enabled:  true,
		Chain:    "forward",
		Action:   "accept",
		Protocol: "udp",
		SrcAddr:  "192.168.10.0/24",
		DstPort:  "5060",
		SetDSCP:  "EF",
	}
	if err := validateFirewallRule(&dscpRule); err != nil {
		t.Fatalf("validateFirewallRule DSCP failed: %v", err)
	}
	icmpRule := config.FirewallRule{
		ID:       "allow_ping",
		Enabled:  true,
		Chain:    "input",
		Action:   "accept",
		Protocol: "icmp",
		ICMPType: "echo-request",
	}
	if err := validateFirewallRule(&icmpRule); err != nil {
		t.Fatalf("validateFirewallRule icmp_type failed: %v", err)
	}
	nftOut := RenderCustomNFTForLAN(config.FirewallState{
		CustomRules: []config.FirewallRule{schedRule, dscpRule, icmpRule},
		PortForwards: []config.PortForward{{
			ID: "pf_plex", Name: "Plex", Enabled: true, Protocol: "tcp", ExtPort: "32400", IntIP: "192.168.10.50", IntPort: 32400, NATLoopback: true,
		}},
	}, config.LANState{IP: "192.168.10.1", Netmask: "255.255.255.0"})
	for _, want := range []string{
		`ether saddr { aa:bb:cc:dd:ee:01, aa:bb:cc:dd:ee:02 }`,
		`meta l4proto { tcp, udp } th sport 1024-65535 th dport 443`,
		`meta day { "Monday", "Tuesday", "Wednesday", "Thursday", "Sunday" }`,
		`meta hour "22:00"-"07:00"`,
		`ip dscp set ef counter accept`,
		`icmp type echo-request counter accept`,
		`fib daddr type local ip daddr != 192.168.10.1 ip daddr != 127.0.0.0/8 tcp dport 32400 dnat to 192.168.10.50:32400`,
		`oifname $LAN_IF ip saddr 192.168.10.0/24 ip daddr 192.168.10.50 tcp dport 32400 masquerade`,
	} {
		if !strings.Contains(nftOut, want) {
			t.Fatalf("RenderCustomNFTForLAN missing %q in:\n%s", want, nftOut)
		}
	}

	// #51: Advanced SQM CAKE config parsing & rendering
	sqmIn := SQMConfig{
		Enabled: true, WANInterface: "eth1", DownloadKbit: 200000, UploadKbit: 50000, Overhead: 44,
		Diffserv: "diffserv4", Isolation: "triple_isolate", AckFilter: true, IngressECN: true, WashDSCP: false, MPU: 84, RTTMs: 50,
	}
	parsedSQM := ParseSQMConf(RenderSQMConf(sqmIn))
	if parsedSQM.Isolation != "triple_isolate" || !parsedSQM.AckFilter || parsedSQM.WashDSCP || parsedSQM.MPU != 84 || parsedSQM.RTTMs != 50 {
		t.Fatalf("unexpected ParseSQMConf roundtrip: %+v", parsedSQM)
	}

	// #54 & #57: Magic Packet WoL builder + rDNS endpoint
	pkt, err := BuildMagicPacket("AA-BB-CC-DD-EE-FF")
	if err != nil || len(pkt) != 102 || pkt[0] != 0xff || pkt[6] != 0xaa || pkt[101] != 0xff {
		t.Fatalf("BuildMagicPacket failed: err=%v len=%d", err, len(pkt))
	}
	if r := doReq(http.MethodPost, "/api/v1/diag/rdns", `{"ips":["127.0.0.1"]}`); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"names"`) {
		t.Fatalf("POST /api/v1/diag/rdns failed: %d %s", r.Code, r.Body.String())
	}

	// #58: Connectivity Watchdog config + manual probe
	if r := doReq(http.MethodPut, "/api/v1/system/watchdog", `{"enabled":true,"targets":["127.0.0.1"],"interval_sec":30,"fail_threshold":3,"action":"wan_reconnect","reboot_after_checks":10}`); r.Code != http.StatusOK {
		t.Fatalf("PUT /api/v1/system/watchdog failed: %d %s", r.Code, r.Body.String())
	}
	if r := doReq(http.MethodGet, "/api/v1/system/watchdog", ""); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"enabled":true`) {
		t.Fatalf("GET /api/v1/system/watchdog failed: %d %s", r.Code, r.Body.String())
	}

	// Factory reset with valid RESET token resets state cleanly
	if r := doReq(http.MethodPost, "/api/v1/system/factory-reset", `{"confirm":"RESET","reboot":false}`); r.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/system/factory-reset failed: %d %s", r.Code, r.Body.String())
	}
	if len(srv.Store.Get().DHCPOptions) != 0 || srv.Store.Get().Watchdog.Enabled {
		t.Fatalf("expected factory reset to restore default state, got %+v", srv.Store.Get())
	}
}

func TestControlPerEndpointTimeoutsAndErrors(t *testing.T) {
	// 1. Table test for controlTimeout classification
	origDefault, origLong := controlDefaultTimeout, controlLongTimeout
	defer func() {
		controlDefaultTimeout = origDefault
		controlLongTimeout = origLong
	}()

	for _, tc := range []struct {
		subPath string
		want    time.Duration
	}{
		{"filtering/refresh", origLong},
		{"/filtering/add_url", origLong},
		{"filtering/set_url", origLong},
		{"test_upstream_dns", origLong},
		{"tls/configure", origLong},
		{"tls/validate", origLong},
		{"dhcp/find_active_dhcp", origLong},
		{"status", origDefault},
		{"blocked_services/update", origDefault},
		{"dns_info", origDefault},
	} {
		if got := controlTimeout(tc.subPath); got != tc.want {
			t.Fatalf("controlTimeout(%q) = %v, want %v", tc.subPath, got, tc.want)
		}
	}

	// Shrink package timeout vars for fast deterministic integration testing
	controlDefaultTimeout = 120 * time.Millisecond
	controlLongTimeout = 500 * time.Millisecond

	slowSock := newTestUnixBackend(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/control/filtering/refresh":
			// Exceeds controlDefaultTimeout (120ms) but finishes within controlLongTimeout (500ms)
			time.Sleep(220 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"updated":1}`))
		case "/control/status":
			// Exceeds controlDefaultTimeout (120ms) -> 504 Gateway Timeout
			time.Sleep(260 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"running":true}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	})

	loginToken := func(h http.Handler) string {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"netbee"}`)))
		var body struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Token == "" {
			t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
		}
		return body.Token
	}

	srv, _ := newTestServer(t, slowSock)
	defer srv.Close()
	h := srv.Handler()
	token := loginToken(h)

	// 2. Long-running filtering/refresh succeeds past the default timeout
	reqRefresh := httptest.NewRequest(http.MethodPost, "/api/v1/dns/filters/refresh", strings.NewReader(`{"whitelist":false}`))
	reqRefresh.Header.Set("Authorization", "Bearer "+token)
	reqRefresh.Header.Set("Content-Type", "application/json")
	recRefresh := httptest.NewRecorder()
	h.ServeHTTP(recRefresh, reqRefresh)
	if recRefresh.Code != http.StatusOK {
		t.Fatalf("expected 200 for slow filtering/refresh, got %d: %s", recRefresh.Code, recRefresh.Body.String())
	}

	// 3. Default endpoint exceeding controlDefaultTimeout maps to 504 with helpful message
	reqTimeout := httptest.NewRequest(http.MethodGet, "/api/v1/dns/status", nil)
	reqTimeout.Header.Set("Authorization", "Bearer "+token)
	recTimeout := httptest.NewRecorder()
	h.ServeHTTP(recTimeout, reqTimeout)
	if recTimeout.Code != http.StatusGatewayTimeout || !strings.Contains(recTimeout.Body.String(), "netbee-dnsd did not finish status") {
		t.Fatalf("expected 504 timeout error, got %d: %s", recTimeout.Code, recTimeout.Body.String())
	}

	// 4. Missing/stopped Unix socket maps to 503 Service Unavailable
	srvDead, _ := newTestServer(t, filepath.Join(t.TempDir(), "dead-dns.sock"))
	defer srvDead.Close()
	hDead := srvDead.Handler()
	tokenDead := loginToken(hDead)
	reqRefused := httptest.NewRequest(http.MethodGet, "/api/v1/dns/status", nil)
	reqRefused.Header.Set("Authorization", "Bearer "+tokenDead)
	recRefused := httptest.NewRecorder()
	hDead.ServeHTTP(recRefused, reqRefused)
	if recRefused.Code != http.StatusServiceUnavailable || !strings.Contains(recRefused.Body.String(), "netbee-dnsd service is not running") {
		t.Fatalf("expected 503 refused error, got %d: %s", recRefused.Code, recRefused.Body.String())
	}
}

func TestRAUCOTAHelpersAndEndpoints(t *testing.T) {
	// 1. ValidateOTAURL allows HTTPS public URLs and rejects plaintext HTTP, private/CGNAT/loopback IPs, file://, flags, and whitespace
	for _, good := range []string{
		"https://releases.example.com/netbee-os-0.2.0-rpi5.raucb",
		"https://1.1.1.1/netbee-os-0.4.5-rpi5.raucb",
	} {
		if _, err := ValidateOTAURL(good); err != nil {
			t.Fatalf("expected valid OTA URL %q, got err=%v", good, err)
		}
	}
	for _, bad := range []string{
		"",
		"http://releases.example.com/netbee.raucb",
		"http://192.168.10.50:8080/update.raucb",
		"https://192.168.10.50:8443/update.raucb",
		"https://10.0.0.5/update.raucb",
		"https://100.64.0.1/update.raucb",
		"https://user:pass@releases.example.com/update.raucb",
		"file:///etc/passwd",
		"--no-verify",
		"https://example.com/a b.raucb",
		"ftp://example.com/update.raucb",
	} {
		if _, err := ValidateOTAURL(bad); err == nil {
			t.Fatalf("expected invalid OTA URL %q to be rejected", bad)
		}
	}
	// Fail-closed DialContext must refuse loopback/private targets even if invoked directly
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("fake-raucb"))
	}))
	defer ts.Close()
	if _, _, err := downloadOTABundleToTemp(context.Background(), ts.URL, nil); err == nil {
		t.Fatal("expected downloadOTABundleToTemp to reject loopback TLS server")
	}

	// 2. Parse RAUC status JSON cleanly
	sampleJSON := `{
		"compatible": "netbee-rpi5",
		"booted": "A",
		"boot_primary": "A",
		"slots": [
			{"rootfs.0": {"class": "rootfs", "device": "/dev/mmcblk0p4", "type": "ext4", "bootname": "A", "state": "booted", "boot_status": "good", "slot_status": {"bundle": {"version": "0.1.0", "build": "20261204"}, "status": "ok"}}},
			{"rootfs.1": {"class": "rootfs", "device": "/dev/mmcblk0p5", "type": "ext4", "bootname": "B", "state": "inactive", "boot_status": "good"}}
		]
	}`
	compat, _, booted, primary, slots, err := parseRAUCStatusJSON([]byte(sampleJSON))
	if err != nil || compat != "netbee-rpi5" || booted != "A" || primary != "A" || len(slots) != 2 {
		t.Fatalf("unexpected parseRAUCStatusJSON result: compat=%q booted=%q primary=%q slots=%d err=%v", compat, booted, primary, len(slots), err)
	}
	if slots[0].Name != "rootfs.0" || slots[0].BundleVersion != "0.1.0" || slots[1].Bootname != "B" {
		t.Fatalf("unexpected parsed slot details: %+v", slots)
	}

	// 3. Parse rauc.slot from /proc/cmdline and boot env file
	if got := bootedRAUCSlotFromCmdline("root=/dev/mmcblk0p5 rootwait rauc.slot=B console=ttyAMA0,115200"); got != "B" {
		t.Fatalf("bootedRAUCSlotFromCmdline = %q, want B", got)
	}
	envPath := filepath.Join(t.TempDir(), "rauc-boot.env")
	_ = os.WriteFile(envPath, []byte("PRIMARY=\"A\"\nPENDING_TRYBOOT=\"B\"\nSTATE_A=\"good\"\nSTATE_B=\"good\"\n"), 0600)
	env := readRAUCBootEnv(envPath)
	if env.Primary != "A" || env.PendingTryboot != "B" || env.StateA != "good" {
		t.Fatalf("unexpected readRAUCBootEnv: %+v", env)
	}

	// 4. OTA Manager state & progress parsing
	mgr := newOTAManager()
	if !mgr.start("https://example.com/netbee.raucb") {
		t.Fatal("expected first start() to succeed")
	}
	if mgr.start("duplicate") {
		t.Fatal("expected concurrent start() to fail while installing")
	}
	mgr.appendLog("Installing rootfs.1: 42%")
	snap := mgr.snapshot()
	if snap.State != "installing" || snap.Percent != 42 {
		t.Fatalf("unexpected installing snapshot: %+v", snap)
	}
	mgr.finish(nil, "B")
	snap = mgr.snapshot()
	if snap.State != "completed" || snap.Percent != 100 || !snap.RebootRequired || snap.TargetSlot != "B" {
		t.Fatalf("unexpected completed snapshot: %+v", snap)
	}

	// 5. Authenticated GET /api/v1/system/ota/status & /progress respond 200 cleanly
	srv, _ := newTestServer(t, "")
	defer srv.Close()
	h := srv.Handler()
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"netbee"}`)))
	var lb struct{ Token string `json:"token"` }
	_ = json.Unmarshal(loginRec.Body.Bytes(), &lb)

	reqSt := httptest.NewRequest(http.MethodGet, "/api/v1/system/ota/status", nil)
	reqSt.Header.Set("Authorization", "Bearer "+lb.Token)
	recSt := httptest.NewRecorder()
	h.ServeHTTP(recSt, reqSt)
	if recSt.Code != http.StatusOK || !strings.Contains(recSt.Body.String(), `"compatible":"netbee-rpi5"`) {
		t.Fatalf("GET /api/v1/system/ota/status failed: %d %s", recSt.Code, recSt.Body.String())
	}

	reqPr := httptest.NewRequest(http.MethodGet, "/api/v1/system/ota/progress", nil)
	reqPr.Header.Set("Authorization", "Bearer "+lb.Token)
	recPr := httptest.NewRecorder()
	h.ServeHTTP(recPr, reqPr)
	if recPr.Code != http.StatusOK || !strings.Contains(recPr.Body.String(), `"state":"idle"`) {
		t.Fatalf("GET /api/v1/system/ota/progress failed: %d %s", recPr.Code, recPr.Body.String())
	}
}

func TestOTAGitHubReleaseCheckAndSemver(t *testing.T) {
	// 1. Semver comparison edge cases
	cases := []struct {
		a, b string
		want int
	}{
		{"0.5.1", "0.5.0", 1},
		{"v0.5.10", "0.5.9", 1},
		{"0.5.0", "v0.5.0", 0},
		{"0.5.1", "0.5.1-rc1", 1},
		{"0.4.9", "0.5.0", -1},
		{"1.0.0", "0.9.99", 1},
	}
	for _, tc := range cases {
		if got := CompareSemver(tc.a, tc.b); got != tc.want {
			t.Fatalf("CompareSemver(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}

	// 2. Mock GitHub Releases API server
	callCount := 0
	mode := "update"
	ghSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		w.Header().Set("Content-Type", "application/json")
		switch mode {
		case "404":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Not Found"}`))
		case "same":
			_, _ = w.Write([]byte(`{
				"tag_name": "v0.5.0",
				"name": "NetBeeRF 0.5.0",
				"html_url": "https://github.com/yalcer/NetBee/releases/tag/v0.5.0",
				"published_at": "2027-01-01T10:00:00Z",
				"assets": [
					{"name":"netbeerf-0.5.0-rpi5.raucb","size":75000000,"browser_download_url":"https://github.com/yalcer/NetBee/releases/download/v0.5.0/netbeerf-0.5.0-rpi5.raucb"}
				]
			}`))
		default:
			_, _ = w.Write([]byte(`{
				"tag_name": "v0.5.1",
				"name": "NetBeeRF 0.5.1",
				"body": "Security fixes and performance improvements.",
				"html_url": "https://github.com/yalcer/NetBee/releases/tag/v0.5.1",
				"published_at": "2027-01-02T12:00:00Z",
				"assets": [
					{"name":"netbeerf-0.5.1-rpi5.img.xz","size":120000000,"browser_download_url":"https://github.com/yalcer/NetBee/releases/download/v0.5.1/netbeerf-0.5.1-rpi5.img.xz"},
					{"name":"netbeerf-0.5.1-other.raucb","size":71000000,"browser_download_url":"https://github.com/yalcer/NetBee/releases/download/v0.5.1/netbeerf-0.5.1-other.raucb"},
					{"name":"netbeerf-0.5.1-rpi5.raucb","size":78643200,"digest":"sha256:abcdef0123456789","browser_download_url":"https://github.com/yalcer/NetBee/releases/download/v0.5.1/netbeerf-0.5.1-rpi5.raucb"}
				]
			}`))
		}
	}))
	defer ghSrv.Close()

	origURL := otaReleaseAPIURL
	origClient := otaCheckClient
	otaReleaseAPIURL = ghSrv.URL
	otaCheckClient = func() *http.Client { return ghSrv.Client() }
	defer func() {
		otaReleaseAPIURL = origURL
		otaCheckClient = origClient
	}()

	srv, _ := newTestServer(t, "")
	defer srv.Close()
	srv.Version = "0.5.0"
	h := srv.Handler()
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"netbee"}`)))
	var lb struct{ Token string `json:"token"` }
	_ = json.Unmarshal(loginRec.Body.Bytes(), &lb)

	doCheck := func(q string) OTAReleaseInfo {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/system/ota/check"+q, nil)
		req.Header.Set("Authorization", "Bearer "+lb.Token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/system/ota/check%s returned %d: %s", q, rec.Code, rec.Body.String())
		}
		var out OTAReleaseInfo
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal OTAReleaseInfo failed: %v", err)
		}
		return out
	}

	// Update available + picks rpi5 .raucb asset specifically
	rel := doCheck("?refresh=1")
	if !rel.UpdateAvailable || rel.LatestVersion != "0.5.1" || !rel.BundleFound || rel.BundleName != "netbeerf-0.5.1-rpi5.raucb" || rel.BundleSHA256 != "abcdef0123456789" {
		t.Fatalf("unexpected release info: %+v", rel)
	}
	if callCount != 1 {
		t.Fatalf("expected 1 GitHub API call, got %d", callCount)
	}

	// Second call without refresh=1 uses cache
	_ = doCheck("")
	if callCount != 1 {
		t.Fatalf("expected cached response (1 call), got %d", callCount)
	}

	// Same version reports up-to-date
	mode = "same"
	relSame := doCheck("?refresh=1")
	if relSame.UpdateAvailable || relSame.LatestVersion != "0.5.0" || !relSame.BundleFound {
		t.Fatalf("expected up-to-date release info, got %+v", relSame)
	}

	// 404 (no published releases yet) returns clean 200 with no_releases=true
	mode = "404"
	relNone := doCheck("?refresh=1")
	if !relNone.NoReleases || relNone.UpdateAvailable || relNone.BundleFound {
		t.Fatalf("expected no_releases=true, got %+v", relNone)
	}
}

func TestMultiWireGuardClientTunnels(t *testing.T) {
	priv1 := "4G7g3h5J8k2L9m1N6p4Q7r8S2t5U9v1W3x6Y8z0A1bM="
	pub1 := "8H9i0j1K2l3M4n5O6p7Q8r9S0t1U2v3W4x5Y6z7A8bE="
	priv2 := "5H8h4i6K9l3M0n2O7q5R8s9T3u6V0w2X4y7Z9a1B2cQ="
	pub2 := "9I0j1k2L3m4N5o6P7q8R9s0T1u2V3w4X5y6Z7a8B9cI="

	// 1. Per-slot FwMark & routing table isolation
	c1 := config.WireGuardClientState{
		Enabled: true, Interface: "wg1", Name: "Germany",
		PrivateKey: priv1, PeerPublicKey: pub1, Address: "10.64.0.2/32",
		DNS: "10.64.0.1", Endpoint: "198.51.100.10:51820", AllowedIPs: "0.0.0.0/0, ::/0",
		MTU: 1420, PersistentKeepalive: 25, RouteMode: "selected_devices",
		RoutedDevices: []string{"192.168.10.101"}, KillSwitch: true,
	}
	c2 := config.WireGuardClientState{
		Enabled: true, Interface: "wg2", Name: "USA",
		PrivateKey: priv2, PeerPublicKey: pub2, Address: "10.65.0.2/32, fd00:65::2/128",
		DNS: "10.65.0.1", Endpoint: "203.0.113.20:51820", AllowedIPs: "0.0.0.0/0, ::/0",
		MTU: 1420, PersistentKeepalive: 25, RouteMode: "selected_devices",
		RoutedDevices: []string{"192.168.10.105", "192.168.10.106"}, KillSwitch: true,
	}

	if conf1 := RenderWireGuardClientConf(c1); !strings.Contains(conf1, "FwMark = 0x00010000") {
		t.Fatalf("expected wg1 FwMark 0x00010000, got:\n%s", conf1)
	}
	if conf2 := RenderWireGuardClientConf(c2); !strings.Contains(conf2, "FwMark = 0x00020000") {
		t.Fatalf("expected wg2 FwMark 0x00020000, got:\n%s", conf2)
	}

	// 2. Consolidated multi-tunnel nftables rendering: distinct masquerade, DNS DNAT, MSS & MAC Kill Switch
	nft := RenderWireGuardClientsNFT([]config.WireGuardClientState{c1, c2}, map[string][]string{
		"wg1": {"02:00:5e:00:00:01"},
		"wg2": {"02:00:5e:00:00:05"},
	})
	for _, want := range []string{
		`oifname "wg1" masquerade`,
		`oifname "wg2" masquerade`,
		`table ip6 netbee_wg_nat`,
		`ip saddr 192.168.10.101 meta l4proto { tcp, udp } th dport 53 dnat to 10.64.0.1:53`,
		`ip saddr { 192.168.10.105, 192.168.10.106 } meta l4proto { tcp, udp } th dport 53 dnat to 10.65.0.1:53`,
		`oifname "wg1" accept`,
		`oifname "wg2" accept`,
		`ip saddr 192.168.10.101 counter drop comment "nb-wg-killswitch"`,
		`ip saddr { 192.168.10.105, 192.168.10.106 } counter drop comment "nb-wg-killswitch"`,
		`ether saddr 02:00:5e:00:00:01 counter drop comment "nb-wg-killswitch-v6"`,
	} {
		if !strings.Contains(nft, want) {
			t.Fatalf("multi-tunnel nft missing %q:\n%s", want, nft)
		}
	}

	// 3. Conflict validation: reject duplicate device IP across two enabled tunnels & duplicate all_lan
	dupDev := c2
	dupDev.RoutedDevices = []string{"192.168.10.101"}
	if err := validateWireGuardClientSet([]config.WireGuardClientState{c1, dupDev}); err == nil || !strings.Contains(err.Error(), "192.168.10.101") {
		t.Fatalf("expected duplicate device conflict error, got %v", err)
	}
	allA := c1
	allA.RouteMode = "all_lan"
	allB := c2
	allB.RouteMode = "all_lan"
	if err := validateWireGuardClientSet([]config.WireGuardClientState{allA, allB}); err == nil || !strings.Contains(err.Error(), "all_lan") {
		t.Fatalf("expected duplicate all_lan conflict error, got %v", err)
	}
	// Allowed: 1 all_lan + 1 selected_devices override!
	if err := validateWireGuardClientSet([]config.WireGuardClientState{allA, c2}); err != nil {
		t.Fatalf("expected all_lan + selected_devices override to be valid, got %v", err)
	}

	// 4. CRUD API: POST auto-assigns wg1 & wg2 (disabled so host ip/wg commands are skipped), GET lists both, DELETE removes wg2
	srv, tmpDir := newTestServer(t, "")
	defer srv.Close()
	origNft := wgClientNftPath
	wgClientNftPath = filepath.Join(tmpDir, "15-wg-client.nft")
	defer func() { wgClientNftPath = origNft }()

	h := srv.Handler()
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"netbee"}`)))
	var lb struct{ Token string `json:"token"` }
	_ = json.Unmarshal(loginRec.Body.Bytes(), &lb)

	doReq := func(method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+lb.Token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	rec1 := doReq(http.MethodPost, "/api/v1/vpn/wireguard-clients", `{"enabled":false,"name":"Germany","private_key":"`+priv1+`","peer_public_key":"`+pub1+`","address":"10.64.0.2/32","endpoint":"198.51.100.10:51820","route_mode":"selected_devices","routed_devices":["192.168.10.101"]}`)
	if rec1.Code != http.StatusCreated || !strings.Contains(rec1.Body.String(), `"interface":"wg1"`) {
		t.Fatalf("POST wg1 failed: %d %s", rec1.Code, rec1.Body.String())
	}
	rec2 := doReq(http.MethodPost, "/api/v1/vpn/wireguard-clients", `{"enabled":false,"name":"USA","private_key":"`+priv2+`","peer_public_key":"`+pub2+`","address":"10.65.0.2/32","endpoint":"203.0.113.20:51820","route_mode":"selected_devices","routed_devices":["192.168.10.105"]}`)
	if rec2.Code != http.StatusCreated || !strings.Contains(rec2.Body.String(), `"interface":"wg2"`) {
		t.Fatalf("POST wg2 failed: %d %s", rec2.Code, rec2.Body.String())
	}
	// Verify private key is redacted in GET list
	recList := doReq(http.MethodGet, "/api/v1/vpn/wireguard-clients", "")
	if recList.Code != http.StatusOK || !strings.Contains(recList.Body.String(), `"wg1"`) || !strings.Contains(recList.Body.String(), `"wg2"`) || strings.Contains(recList.Body.String(), priv1) {
		t.Fatalf("GET list failed or leaked key: %d %s", recList.Code, recList.Body.String())
	}
	// Update wg2 name while preserving private key
	recUpd := doReq(http.MethodPut, "/api/v1/vpn/wireguard-clients/wg2", `{"enabled":false,"name":"USA-East","peer_public_key":"`+pub2+`","address":"10.65.0.2/32","endpoint":"203.0.113.20:51820","route_mode":"selected_devices","routed_devices":["192.168.10.105"]}`)
	if recUpd.Code != http.StatusOK || !strings.Contains(recUpd.Body.String(), `"USA-East"`) || !strings.Contains(recUpd.Body.String(), `"has_private_key":true`) {
		t.Fatalf("PUT wg2 failed: %d %s", recUpd.Code, recUpd.Body.String())
	}
	// Delete wg2
	recDel := doReq(http.MethodDelete, "/api/v1/vpn/wireguard-clients/wg2", "")
	if recDel.Code != http.StatusOK || !strings.Contains(recDel.Body.String(), `"deleted":"wg2"`) {
		t.Fatalf("DELETE wg2 failed: %d %s", recDel.Code, recDel.Body.String())
	}
	if len(srv.Store.Get().EffectiveWireGuardClients()) != 1 {
		t.Fatalf("expected 1 remaining client after delete")
	}
	// Delete last remaining tunnel (wg1) and verify it does NOT resurrect from legacy mirror across reload
	recDelLast := doReq(http.MethodDelete, "/api/v1/vpn/wireguard-clients/wg1", "")
	if recDelLast.Code != http.StatusOK || !strings.Contains(recDelLast.Body.String(), `"deleted":"wg1"`) {
		t.Fatalf("DELETE wg1 failed: %d %s", recDelLast.Code, recDelLast.Body.String())
	}
	if err := srv.Store.Reload(); err != nil {
		t.Fatalf("Store.Reload after deleting last tunnel failed: %v", err)
	}
	if got := srv.Store.Get().EffectiveWireGuardClients(); len(got) != 0 {
		t.Fatalf("expected 0 clients after deleting last tunnel & reload, got %d (%+v)", len(got), got)
	}
	if srv.Store.Get().AnyWireGuardClientEnabled() {
		t.Fatalf("expected AnyWireGuardClientEnabled=false after deleting last tunnel")
	}

	// 5. Verify legacy single-wg1 state.json (without wireguard_clients key) auto-migrates cleanly
	legacyPath := filepath.Join(tmpDir, "legacy_state.json")
	legacyJSON := `{"wireguard_client":{"enabled":false,"interface":"wg1","name":"LegacyMullvad","address":"10.64.0.9/32","endpoint":"198.51.100.9:51820","private_key":"` + priv1 + `","peer_public_key":"` + pub1 + `","route_mode":"all_lan"}}`
	if err := os.WriteFile(legacyPath, []byte(legacyJSON), 0600); err != nil {
		t.Fatalf("write legacy_state.json: %v", err)
	}
	legacyStore, err := config.NewStore(legacyPath)
	if err != nil {
		t.Fatalf("NewStore(legacy): %v", err)
	}
	migrated := legacyStore.Get().EffectiveWireGuardClients()
	if len(migrated) != 1 || migrated[0].Interface != "wg1" || migrated[0].Name != "LegacyMullvad" {
		t.Fatalf("expected legacy wg1 auto-migration, got %+v", migrated)
	}
}

func TestDHCPOptionValidationAndNullSafety(t *testing.T) {
	// 1. ValidateDHCPOptionLine accepts all RFC 2132 typed formats (u16, del, bool, dur)
	for _, good := range []string{"26 u16 1500", "6 del", "42   ip   192.168.10.1", "51 dur 12h"} {
		if _, err := ValidateDHCPOptionLine(good); err != nil {
			t.Fatalf("expected valid DHCP option %q, got err=%v", good, err)
		}
	}

	// 4. PUT /api/v1/dns/blocked-services with JSON null must return 400 (never panic)
	srv, _ := newTestServer(t, "")
	defer srv.Close()
	h := srv.Handler()
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"netbee"}`)))
	var lb struct{ Token string `json:"token"` }
	_ = json.Unmarshal(loginRec.Body.Bytes(), &lb)

	reqNull := httptest.NewRequest(http.MethodPut, "/api/v1/dns/blocked-services", strings.NewReader("null"))
	reqNull.Header.Set("Authorization", "Bearer "+lb.Token)
	recNull := httptest.NewRecorder()
	h.ServeHTTP(recNull, reqNull)
	if recNull.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for null blocked-services body, got %d: %s", recNull.Code, recNull.Body.String())
	}
}

func TestOTAManagerAndHelpers(t *testing.T) {
	// 1. otaManager snapshot always emits non-nil logs slice and tracks progress
	mgr := newOTAManager()
	snap := mgr.snapshot()
	if snap.Logs == nil || len(snap.Logs) != 0 || snap.State != "idle" {
		t.Fatalf("unexpected initial OTA snapshot: %+v", snap)
	}
	if !mgr.start("test.raucb") || !mgr.isInstalling() {
		t.Fatal("expected OTA manager to enter installing state")
	}
	if mgr.start("duplicate.raucb") {
		t.Fatal("expected concurrent OTA start to be rejected")
	}
	mgr.appendLog("45% Copying image to rootfs.1")
	if s := mgr.snapshot(); s.Percent != 45 {
		t.Fatalf("expected percent 45, got %d", s.Percent)
	}
	mgr.finish(nil, "B")
	if s := mgr.snapshot(); s.State != "completed" || s.Percent != 100 || !s.RebootRequired || s.TargetSlot != "B" {
		t.Fatalf("unexpected completed OTA snapshot: %+v", s)
	}

	// 2. ValidateOTAURL security checks
	if _, err := ValidateOTAURL("https://releases.netbee.dev/netbee-0.2.0.raucb"); err != nil {
		t.Fatalf("expected valid HTTPS OTA URL, got %v", err)
	}
	for _, bad := range []string{"", "file:///etc/passwd", "--help", "https://example.com/a b.raucb", "ftp://example.com/a.raucb"} {
		if _, err := ValidateOTAURL(bad); err == nil {
			t.Fatalf("expected invalid OTA URL %q to be rejected", bad)
		}
	}

	// 3. readRAUCBootEnv & bootedRAUCSlotFromCmdline
	envPath := filepath.Join(t.TempDir(), "rauc-boot.env")
	_ = os.WriteFile(envPath, []byte("PRIMARY=\"A\"\nPENDING_TRYBOOT=\"B\"\nSTATE_A=\"good\"\nSTATE_B=\"good\"\n"), 0600)
	env := readRAUCBootEnv(envPath)
	if env.Primary != "A" || env.PendingTryboot != "B" || env.StateA != "good" || env.StateB != "good" {
		t.Fatalf("unexpected parsed rauc-boot.env: %+v", env)
	}
	if got := bootedRAUCSlotFromCmdline("root=/dev/mmcblk0p5 rootwait rauc.slot=B"); got != "B" {
		t.Fatalf("expected booted slot B, got %q", got)
	}

	// 4. otaTempDir selects writable temp directory and CleanupStaleOTAFiles cleans temp bundles
	dir, err := otaTempDir(1024)
	if err != nil || dir == "" {
		t.Fatalf("otaTempDir failed: dir=%q err=%v", dir, err)
	}
	stale := filepath.Join(os.TempDir(), "install-stale-unit-test.raucb")
	_ = os.WriteFile(stale, []byte("stale"), 0600)
	CleanupStaleOTAFiles()
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("expected stale OTA temp file %q to be removed", stale)
	}
}

func TestFirewallOutboundAndOutputChains(t *testing.T) {
	// 1. outbound rule renders into BOTH custom_forward and custom_output
	outboundRule := config.FirewallRule{
		ID:       "r-blk-ip",
		Name:     "Block target IP everywhere",
		Enabled:  true,
		Chain:    "outbound",
		Action:   "drop",
		Protocol: "any",
		DstAddr:  "203.0.113.50",
	}
	if err := validateFirewallRule(&outboundRule); err != nil {
		t.Fatalf("expected valid outbound rule, got %v", err)
	}
	rendered := RenderCustomNFT(config.FirewallState{CustomRules: []config.FirewallRule{outboundRule}}, "192.168.10.1")
	if !strings.Contains(rendered, `add rule inet netbee_fw custom_forward ip daddr 203.0.113.50 counter drop comment "nb-rule:r-blk-ip"`) {
		t.Fatalf("missing custom_forward rule in rendered nft:\n%s", rendered)
	}
	if !strings.Contains(rendered, `add rule inet netbee_fw custom_output ip daddr 203.0.113.50 counter drop comment "nb-rule:r-blk-ip"`) {
		t.Fatalf("missing custom_output rule in rendered nft:\n%s", rendered)
	}

	// 2. output rule with out_iface renders into custom_output only, and rejects in_iface/src_mac
	outRule := config.FirewallRule{
		ID:       "r-out-wan",
		Enabled:  true,
		Chain:    "output",
		OutIface: "eth1",
		Action:   "drop",
		Protocol: "icmp",
		DstAddr:  "1.1.1.1",
	}
	if err := validateFirewallRule(&outRule); err != nil {
		t.Fatalf("expected valid output rule, got %v", err)
	}
	outRendered := RenderCustomNFT(config.FirewallState{CustomRules: []config.FirewallRule{outRule}}, "192.168.10.1")
	if !strings.Contains(outRendered, `add rule inet netbee_fw custom_output oifname "eth1" ip daddr 1.1.1.1 ip protocol icmp counter drop comment "nb-rule:r-out-wan"`) {
		t.Fatalf("unexpected output rule rendering:\n%s", outRendered)
	}
	badOut := outRule
	badOut.InIface = "eth0"
	if err := validateFirewallRule(&badOut); err == nil {
		t.Fatal("expected output rule with in_iface to be rejected")
	}
	badMac := outboundRule
	badMac.SrcMAC = "AA:BB:CC:DD:EE:FF"
	if err := validateFirewallRule(&badMac); err == nil {
		t.Fatal("expected outbound rule with src_mac to be rejected")
	}
}

func TestBlockWANPingNFTRender(t *testing.T) {
	lan := config.LANState{Interface: "eth0", IP: "192.168.10.1", Netmask: "255.255.255.0"}
	rendered := RenderCustomNFTForLAN(config.FirewallState{
		BlockWANPing: true,
	}, lan)
	for _, want := range []string{
		"iifname $WAN_IFS icmp type echo-request drop",
		"iifname $WAN_IFS icmpv6 type echo-request drop",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("expected Stealth WAN rule %q in rendered nft:\n%s", want, rendered)
		}
	}

	renderedOff := RenderCustomNFTForLAN(config.FirewallState{
		BlockWANPing: false,
	}, lan)
	if strings.Contains(renderedOff, "icmp type echo-request drop") {
		t.Fatalf("did not expect Stealth WAN rule when disabled:\n%s", renderedOff)
	}
}

func TestDDNSConfigValidationRedactionAndEndpoints(t *testing.T) {
	srv, _ := newTestServer(t, "")
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"admin","password":"netbee"}`)))
	var lr struct{ Token string }
	_ = json.Unmarshal(rec.Body.Bytes(), &lr)

	// Invalid provider rejected
	req := httptest.NewRequest(http.MethodPut, "/api/v1/services/ddns", bytes.NewBufferString(`{"enabled":true,"provider":"bogus","hostname":"home.duckdns.org","token":"secret123","interval_min":15}`))
	req.Header.Set("Authorization", "Bearer "+lr.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid DDNS provider, got %d: %s", rec.Code, rec.Body.String())
	}

	// Custom provider rejects plain http:// URL
	req = httptest.NewRequest(http.MethodPut, "/api/v1/services/ddns", bytes.NewBufferString(`{"enabled":true,"provider":"custom","custom_url":"http://insecure.example.com/?ip={ip}","interval_min":15}`))
	req.Header.Set("Authorization", "Bearer "+lr.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-HTTPS custom DDNS URL, got %d: %s", rec.Code, rec.Body.String())
	}

	// Valid DuckDNS config persists and redacts token in response
	req = httptest.NewRequest(http.MethodPut, "/api/v1/services/ddns", bytes.NewBufferString(`{"enabled":true,"provider":"duckdns","hostname":"myhome.duckdns.org","token":"super-secret-token","interval_min":10}`))
	req.Header.Set("Authorization", "Bearer "+lr.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 saving valid DuckDNS config, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "super-secret-token") {
		t.Fatalf("DDNS response leaked plaintext token: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"has_token":true`) {
		t.Fatalf("expected has_token:true in DDNS response: %s", rec.Body.String())
	}

	// Updating interval with empty token preserves existing secret token
	req = httptest.NewRequest(http.MethodPut, "/api/v1/services/ddns", bytes.NewBufferString(`{"enabled":true,"provider":"duckdns","hostname":"myhome.duckdns.org","token":"","interval_min":30}`))
	req.Header.Set("Authorization", "Bearer "+lr.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 preserving DDNS token, got %d: %s", rec.Code, rec.Body.String())
	}
	if srv.Store.Get().DDNS.Token != "super-secret-token" || srv.Store.Get().DDNS.IntervalMin != 30 {
		t.Fatalf("expected preserved token and interval=30, got %+v", srv.Store.Get().DDNS)
	}

	// GET /api/v1/services/ddns returns redacted config and status
	req = httptest.NewRequest(http.MethodGet, "/api/v1/services/ddns", nil)
	req.Header.Set("Authorization", "Bearer "+lr.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "super-secret-token") || !strings.Contains(rec.Body.String(), `"has_token":true`) {
		t.Fatalf("unexpected GET /api/v1/services/ddns response: %d %s", rec.Code, rec.Body.String())
	}
}

func TestComputeDNSBindHosts(t *testing.T) {
	withWG := computeDNSBindHosts("192.168.10.1", "10.99.0.1", true, false)
	if strings.Join(withWG, ",") != "127.0.0.1,192.168.10.1,10.99.0.1" {
		t.Fatalf("unexpected IPv4+WG bind_hosts: %v", withWG)
	}
	withoutWG := computeDNSBindHosts("192.168.10.1", "10.99.0.1", false, false)
	if strings.Join(withoutWG, ",") != "127.0.0.1,192.168.10.1" {
		t.Fatalf("unexpected IPv4-only bind_hosts: %v", withoutWG)
	}
	dual := computeDNSBindHosts("192.168.10.1", "10.99.0.1", true, true)
	if strings.Join(dual, ",") != "0.0.0.0,::" {
		t.Fatalf("unexpected IPv6 dual-stack bind_hosts: %v", dual)
	}
}

func TestEncryptedBackupArchiveAndAllowlist(t *testing.T) {
	plain := []byte("netbee-backup-tar-gz-payload-1234567890")
	enc, err := EncryptBackupArchive(plain, "StrongPass#2026")
	if err != nil {
		t.Fatalf("EncryptBackupArchive failed: %v", err)
	}
	if !bytes.HasPrefix(enc, encryptedBackupMagic) {
		t.Fatalf("expected NBBAK1 header prefix")
	}
	if bytes.Contains(enc, plain) {
		t.Fatalf("ciphertext must not contain plaintext payload")
	}

	dec, err := DecryptBackupArchive(enc, "StrongPass#2026")
	if err != nil || !bytes.Equal(dec, plain) {
		t.Fatalf("DecryptBackupArchive round-trip failed: err=%v len=%d", err, len(dec))
	}
	if _, err := DecryptBackupArchive(enc, "WrongPass#2026"); err == nil {
		t.Fatal("expected error when decrypting with wrong passphrase")
	}
	if _, err := DecryptBackupArchive(enc, ""); err == nil {
		t.Fatal("expected error when decrypting with empty passphrase")
	}
	// Plaintext gzip archive passes through DecryptBackupArchive untouched
	passthrough, err := DecryptBackupArchive(plain, "")
	if err != nil || !bytes.Equal(passthrough, plain) {
		t.Fatalf("expected plaintext archive passthrough, got err=%v", err)
	}

	// Backup allowlist accepts safe data files (timezone, state/auth/dns/dhcp, TLS),
	// while rejecting root-executed configs and daemon startup configs (netbeed.json, rc.local, udev, ppp/peers, interfaces, scripts).
	if err := ValidateBackupArchiveEntries("etc/timezone\netc/netbee/\netc/netbee/state.json\netc/netbee/tls/server.crt\n"); err != nil {
		t.Fatalf("expected safe data paths in backup allowlist: %v", err)
	}
	for _, blocked := range []string{
		"etc/cron/crontabs/root",
		"etc/netbee/netbeed.json",
		"etc/netbee/cmdline-extra",
		"etc/netbee/netif.env",
		"etc/netbee/scripts/evil.sh",
		"etc/rc.local",
		"etc/default/dropbear",
		"etc/network/interfaces",
		"etc/ppp/peers/wan-pppoe",
		"etc/udev/rules.d/11-netbee-custom-net.rules",
	} {
		if err := ValidateBackupArchiveEntries(blocked + "\n"); err == nil {
			t.Fatalf("expected %s to be rejected by hardened backup allowlist", blocked)
		}
	}
	if err := validateShellKVContent("etc/netbee/sqm.conf", []byte("# ok\nENABLED=1\nWAN_IF=\"eth1\"\n")); err != nil {
		t.Fatalf("expected valid sqm.conf content to pass: %v", err)
	}
	if err := validateShellKVContent("etc/netbee/sqm.conf", []byte("ENABLED=1\n$(id)\n")); err == nil {
		t.Fatal("expected shell command injection in sqm.conf to be rejected")
	}
}

func TestLANOnlyGuardMiddleware(t *testing.T) {
	srv, _ := newTestServer(t, "")
	_ = srv.Store.Update(func(st *config.State) error {
		st.LAN.IP = "192.168.10.1"
		st.WireGuard.Enabled = true
		st.WireGuard.Address = "10.99.0.1/24"
		return nil
	})
	h := srv.Handler()

	cases := []struct {
		name      string
		localAddr string
		wantCode  int
	}{
		{"loopback allowed", "127.0.0.1:443", http.StatusOK},
		{"LAN IP allowed", "192.168.10.1:443", http.StatusOK},
		{"WireGuard IP allowed", "10.99.0.1:443", http.StatusOK},
		{"WAN IP blocked", "203.0.113.10:443", http.StatusForbidden},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
			addr, err := net.ResolveTCPAddr("tcp", tc.localAddr)
			if err != nil {
				t.Fatal(err)
			}
			req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, addr))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("localAddr=%s: want HTTP %d, got %d (%s)", tc.localAddr, tc.wantCode, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestDevicePauseRuleBuilderAndRendering(t *testing.T) {
	id, rule, err := buildDevicePauseRule("AA:BB:CC:DD:EE:FF", "192.168.10.120", "Kids Tablet", "22:00", "07:00", []string{"Monday", "Tuesday"})
	if err != nil {
		t.Fatalf("buildDevicePauseRule failed: %v", err)
	}
	if id != "dev_pause_aabbccddeeff" || rule.Chain != "forward" || rule.Action != "drop" || rule.SrcMAC != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("unexpected pause rule: id=%s rule=%+v", id, rule)
	}
	lan := config.LANState{Interface: "eth0", IP: "192.168.10.1", Netmask: "255.255.255.0"}
	rendered := RenderCustomNFTForLAN(config.FirewallState{CustomRules: []config.FirewallRule{rule}}, lan)
	if !strings.Contains(rendered, "ether saddr aa:bb:cc:dd:ee:ff") || !strings.Contains(rendered, "custom_forward") || !strings.Contains(rendered, "drop") {
		t.Fatalf("expected MAC forward drop rule in rendered nft:\n%s", rendered)
	}

	// Fallback to IP when MAC is empty
	id2, rule2, err := buildDevicePauseRule("", "192.168.10.150", "Guest Phone", "", "", nil)
	if err != nil || id2 != "dev_pause_ip_192_168_10_150" || rule2.SrcAddr != "192.168.10.150" {
		t.Fatalf("unexpected IP fallback pause rule: id=%s rule=%+v err=%v", id2, rule2, err)
	}

	// Reject empty MAC + empty IP
	if _, _, err := buildDevicePauseRule("", "", "Bad", "", "", nil); err == nil {
		t.Fatal("expected error when both MAC and IP are empty")
	}

	// Reject pausing LAN gateway via HTTP endpoint
	srv, _ := newTestServer(t, "")
	h := srv.Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"admin","password":"netbee"}`)))
	var lr struct{ Token string }
	_ = json.Unmarshal(rec.Body.Bytes(), &lr)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/network/devices/pause", bytes.NewBufferString(`{"ip":"192.168.10.1","paused":true}`))
	req.Header.Set("Authorization", "Bearer "+lr.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when attempting to pause router LAN gateway IP, got %d", rec.Code)
	}
}

func TestFirewallRuleHitCounterParsing(t *testing.T) {
	sampleJSON := []byte(`{
		"nftables": [
			{"metainfo": {"version": "1.1.0"}},
			{"rule": {"family": "inet", "table": "netbee_fw", "chain": "custom_forward", "comment": "nb-rule:r-blk-ip", "expr": [{"match": {}}, {"counter": {"packets": 12, "bytes": 1008}}, {"drop": null}]}},
			{"rule": {"family": "inet", "table": "netbee_fw", "chain": "custom_output", "comment": "nb-rule:r-blk-ip", "expr": [{"match": {}}, {"counter": {"packets": 5, "bytes": 420}}, {"drop": null}]}},
			{"rule": {"family": "inet", "table": "netbee_fw", "chain": "custom_input", "comment": "unrelated", "expr": [{"counter": {"packets": 99, "bytes": 9999}}]}}
		]
	}`)
	parsed := ParseFirewallRuleCounters(sampleJSON)
	c, ok := parsed["r-blk-ip"]
	if !ok || c.Packets != 17 || c.Bytes != 1428 {
		t.Fatalf("expected aggregated counter 17 pkts / 1428 bytes for r-blk-ip, got %+v", parsed)
	}
	if _, exists := parsed["unrelated"]; exists {
		t.Fatal("unrelated comment rule must not appear in nb-rule counters map")
	}
}

func TestWireGuardClientConfParseRenderAndKillSwitch(t *testing.T) {
	sampleConf := strings.Join([]string{
		"[Interface]",
		"PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"Address = 10.64.12.34/32, fc00:bbbb::1/128",
		"DNS = 10.64.0.1",
		"MTU = 1420",
		"",
		"[Peer]",
		"PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
		"PresharedKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
		"Endpoint = 198.51.100.10:51820",
		"AllowedIPs = 0.0.0.0/0, ::/0",
		"PersistentKeepalive = 25",
	}, "\n")

	parsed, err := ParseWireGuardClientConf(sampleConf)
	if err != nil {
		t.Fatalf("ParseWireGuardClientConf failed: %v", err)
	}
	if err := validateWireGuardClient(&parsed); err != nil {
		t.Fatalf("validateWireGuardClient failed: %v", err)
	}
	if parsed.Endpoint != "198.51.100.10:51820" || parsed.MTU != 1420 || parsed.PresharedKey == "" {
		t.Fatalf("unexpected parsed client config: %+v", parsed)
	}

	wgConf := RenderWireGuardClientConf(parsed)
	for _, want := range []string{"FwMark = 0x00010000", "PrivateKey = AAAA", "PublicKey = BBBB", "PresharedKey = CCCC", "Endpoint = 198.51.100.10:51820"} {
		if !strings.Contains(wgConf, want) {
			t.Fatalf("RenderWireGuardClientConf missing %q:\n%s", want, wgConf)
		}
	}

	// Render NFT with Split Tunneling + Kill Switch (IPv4 + MAC-scoped IPv6 leak drop + bidirectional MSS clamping before accept)
	parsed.Enabled = true
	parsed.RouteMode = "selected_devices"
	parsed.RoutedDevices = []string{"192.168.10.120", "192.168.10.135"}
	parsed.KillSwitch = true
	nft := RenderWireGuardClientNFT(parsed, []string{"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"})
	for _, want := range []string{
		`oifname "wg1" masquerade`,
		`table ip6 netbee_wg_nat`,
		`oifname "wg1" masquerade comment "nb-wg-client-nat6"`,
		`dnat to 10.64.0.1:53 comment "nb-wg-client-dns"`,
		`oifname "wg1" tcp flags & (fin | syn | rst) == syn tcp option maxseg size set rt mtu comment "nb-wg-client-mss"`,
		`iifname "wg1" tcp flags & (fin | syn | rst) == syn tcp option maxseg size set rt mtu comment "nb-wg-client-mss-in"`,
		`iifname $LAN_IF oifname "wg1" accept`,
		`iifname $LAN_IF oifname $WAN_IFS ip saddr { 192.168.10.120, 192.168.10.135 } counter drop comment "nb-wg-killswitch"`,
		`iifname $LAN_IF oifname $WAN_IFS meta nfproto ipv6 ether saddr { aa:bb:cc:dd:ee:01, aa:bb:cc:dd:ee:02 } counter drop comment "nb-wg-killswitch-v6"`,
	} {
		if !strings.Contains(nft, want) {
			t.Fatalf("RenderWireGuardClientNFT missing %q:\n%s", want, nft)
		}
	}
	if strings.Index(nft, `comment "nb-wg-client-mss"`) > strings.Index(nft, `comment "nb-wg-client-fwd"`) {
		t.Fatalf("nb-wg-client-mss must precede terminating nb-wg-client-fwd rule:\n%s", nft)
	}

	// HTTP /api/v1/vpn/wireguard-client/import & GET redaction
	srv, _ := newTestServer(t, "")
	h := srv.Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"admin","password":"netbee"}`)))
	var lr struct{ Token string }
	_ = json.Unmarshal(rec.Body.Bytes(), &lr)

	body, _ := json.Marshal(map[string]string{"config_text": sampleConf})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/vpn/wireguard-client/import", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+lr.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "198.51.100.10:51820") {
		t.Fatalf("POST /api/v1/vpn/wireguard-client/import failed: %d %s", rec.Code, rec.Body.String())
	}

	// GET /api/v1/vpn/wireguard-client redacts private key and PSK
	_ = srv.Store.Update(func(st *config.State) error {
		st.WireGuardClient = parsed
		return nil
	})
	req = httptest.NewRequest(http.MethodGet, "/api/v1/vpn/wireguard-client", nil)
	req.Header.Set("Authorization", "Bearer "+lr.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "AAAAA") || strings.Contains(rec.Body.String(), "CCCCC") || !strings.Contains(rec.Body.String(), `"has_private_key":true`) {
		t.Fatalf("GET /api/v1/vpn/wireguard-client leaked secrets or missing flags: %d %s", rec.Code, rec.Body.String())
	}
}


func TestAuditSecurityHardeningFixes(t *testing.T) {
	srv, _ := newTestServer(t, "")
	defer srv.Close()
	h := srv.Handler()

	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"admin","password":"netbee"}`)))
	var lr struct{ Token string }
	_ = json.Unmarshal(loginRec.Body.Bytes(), &lr)
	authHdr := "Bearer " + lr.Token

	// 1. WireGuard client AllowedIPs rejects newline / INI injection
	badWG := config.WireGuardClientState{
		Interface:  "wg1",
		AllowedIPs: "0.0.0.0/0\n[Peer]\nPublicKey = evil",
	}
	if err := validateWireGuardClient(&badWG); err == nil {
		t.Fatal("expected newline/INI injection in WireGuard client allowed_ips to be rejected")
	}

	// 2. DDNS rejects plain http:// custom_url even when disabled, and drops old token on provider switch
	req := httptest.NewRequest(http.MethodPut, "/api/v1/services/ddns", bytes.NewBufferString(`{"enabled":false,"provider":"custom","custom_url":"http://127.0.0.1:3000/control/status"}`))
	req.Header.Set("Authorization", authHdr)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for plain http://127.0.0.1 custom_url even when disabled, got %d %s", rec.Code, rec.Body.String())
	}
	// Save Cloudflare token, then switch provider to custom with empty token -> must NOT leak old token
	req = httptest.NewRequest(http.MethodPut, "/api/v1/services/ddns", bytes.NewBufferString(`{"enabled":false,"provider":"cloudflare","hostname":"vpn.example.com","zone_id":"abc123zone","token":"CF_SECRET_TOKEN"}`))
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || srv.Store.Get().DDNS.Token != "CF_SECRET_TOKEN" {
		t.Fatalf("failed to store cloudflare DDNS token: %d %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodPut, "/api/v1/services/ddns", bytes.NewBufferString(`{"enabled":false,"provider":"custom","custom_url":"https://ddns.example.com/update?ip={ip}","token":""}`))
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || srv.Store.Get().DDNS.Token != "" {
		t.Fatalf("expected old cloudflare token to be cleared on provider switch, got code=%d token=%q", rec.Code, srv.Store.Get().DDNS.Token)
	}

	// 3. handleDelRoute rejects invalid destination even when non-empty ID is supplied
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/network/routes", bytes.NewBufferString(`{"id":"rt_missing","destination":"default"}`))
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid destination with non-empty id, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. ValidateOTAURL rejects loopback and link-local SSRF targets
	for _, bad := range []string{"http://127.0.0.1:3000/a.raucb", "http://localhost:3000/a.raucb", "http://[::1]:3000/a.raucb", "http://169.254.169.254/latest/meta-data"} {
		if _, err := ValidateOTAURL(bad); err == nil {
			t.Fatalf("expected ValidateOTAURL(%q) to reject loopback/link-local SSRF URL", bad)
		}
	}

	// 5. validSSHPublicKey rejects non-base64 garbage
	if validSSHPublicKey("ssh-ed25519 !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!! bad@host") {
		t.Fatal("expected validSSHPublicKey to reject invalid base64 key material")
	}

	// 6. API responses include Cache-Control: no-store
	req = httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on /api/ responses, got %q", rec.Header().Get("Cache-Control"))
	}

	// 7. isSameOrigin rejects HTTP -> HTTPS scheme downgrade mismatch
	httpsReq := httptest.NewRequest(http.MethodPost, "https://192.168.10.1/api/v1/system/reboot", nil)
	httpsReq.Host = "192.168.10.1"
	if isSameOrigin(httpsReq, "http://192.168.10.1") {
		t.Fatal("expected isSameOrigin to reject http origin against https request")
	}

	// 8. lanOnlyGuard rejects IPv6 link-local connections arriving on WAN interface zone (eth1)
	wanLLReq := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	wanLLReq = wanLLReq.WithContext(context.WithValue(wanLLReq.Context(), http.LocalAddrContextKey, &net.TCPAddr{
		IP:   net.ParseIP("fe80::1"),
		Port: 443,
		Zone: "eth1",
	}))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, wanLLReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected lanOnlyGuard to reject WAN IPv6 link-local zone eth1 (403), got %d %s", rec.Code, rec.Body.String())
	}
}

func TestTrafficPeaksAPIAndPersistence(t *testing.T) {
	srv, dir := newTestServer(t, "")
	defer srv.Close()

	// Feed two deterministic samples 2 seconds apart (25 MB RX = 100 Mbps, 5 MB TX = 20 Mbps)
	t0 := time.Now().Add(-4 * time.Second)
	t1 := t0.Add(2 * time.Second)
	srv.peaks.sampleOnce(t0, map[string]sys.NetCounters{
		"eth1": {RxBytes: 1_000_000, TxBytes: 500_000, RxPackets: 100, TxPackets: 50},
	})
	srv.peaks.sampleOnce(t1, map[string]sys.NetCounters{
		"eth1": {RxBytes: 26_000_000, TxBytes: 5_500_000, RxPackets: 20000, TxPackets: 5000},
	})

	h := srv.Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"admin","password":"netbee"}`)))
	var lr struct {
		Token string `json:"token"`
		CSRF  string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &lr); err != nil || lr.Token == "" {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/traffic/peaks", nil)
	req.Header.Set("Authorization", "Bearer "+lr.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/traffic/peaks failed: %d %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Interfaces map[string]TrafficPeakEntry `json:"interfaces"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode peaks: %v", err)
	}
	eth1 := got.Interfaces["eth1"]
	if eth1.PeakRxMbps < 99.5 || eth1.PeakRxMbps > 100.5 || eth1.PeakTxMbps < 19.5 || eth1.PeakTxMbps > 20.5 {
		t.Fatalf("unexpected computed peaks for eth1: %+v", eth1)
	}

	// Verify persistence file written to disk
	peaksFile := filepath.Join(dir, "traffic-peaks.json")
	if _, err := os.Stat(peaksFile); err != nil {
		t.Fatalf("expected persisted traffic-peaks.json at %s: %v", peaksFile, err)
	}

	// Reset peaks via API and confirm zeroed
	req = httptest.NewRequest(http.MethodPost, "/api/v1/traffic/peaks/reset", nil)
	req.Header.Set("Authorization", "Bearer "+lr.Token)
	req.Header.Set("X-CSRF-Token", lr.CSRF)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/traffic/peaks/reset failed: %d %s", rec.Code, rec.Body.String())
	}
	got.Interfaces = nil
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if got.Interfaces["eth1"].PeakRxMbps != 0 || got.Interfaces["eth1"].PeakTxMbps != 0 || got.Interfaces["eth1"].ResetAt == "" {
		t.Fatalf("expected zeroed peaks and reset_at timestamp after reset, got %+v", got.Interfaces["eth1"])
	}
}

func TestPhase3And4HardeningRegressions(t *testing.T) {
	// 1. sanitizeNetErr strips URL tokens/paths from *url.Error
	rawErr := &url.Error{
		Op:  "Get",
		URL: "https://www.duckdns.org/update?domains=myhome&token=SUPER_SECRET_TOKEN&ip=",
		Err: errors.New("dial tcp: i/o timeout"),
	}
	sanitized := sanitizeNetErr(rawErr)
	if strings.Contains(sanitized.Error(), "SUPER_SECRET_TOKEN") || strings.Contains(sanitized.Error(), "duckdns.org") {
		t.Fatalf("sanitizeNetErr leaked URL/secret: %v", sanitized)
	}
	if !strings.Contains(sanitized.Error(), "i/o timeout") {
		t.Fatalf("sanitizeNetErr dropped underlying error: %v", sanitized)
	}

	// 2. ValidateOTAURL rejects numeric/hex/octal loopback SSRF bypass hosts
	for _, badURL := range []string{
		"https://2130706433/update.raucb",
		"https://0x7f000001/update.raucb",
		"https://0177.0.0.1/update.raucb",
		"https://127.1/update.raucb",
	} {
		if _, err := ValidateOTAURL(badURL); err == nil {
			t.Fatalf("expected ValidateOTAURL(%q) to reject obfuscated numeric/loopback host", badURL)
		}
	}

	// 3. GET /api/v1/system/backup disabled (405) & whitespace-only passphrase rejected (400)
	srv, _ := newTestServer(t, "")
	defer srv.Close()
	h := srv.Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"admin","password":"netbee"}`)))
	var lr struct {
		Token string `json:"token"`
		CSRF  string `json:"csrf_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &lr)

	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/system/backup", nil)
	getReq.Header.Set("Authorization", "Bearer "+lr.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, getReq)
	if rec.Code != http.StatusMethodNotAllowed && rec.Code != http.StatusNotFound {
		t.Fatalf("expected GET /api/v1/system/backup to be unrouted (404/405), got %d %s", rec.Code, rec.Body.String())
	}

	wsReq := httptest.NewRequest(http.MethodPost, "/api/v1/system/backup", bytes.NewBufferString(`{"passphrase":"        "}`))
	wsReq.Header.Set("Authorization", "Bearer "+lr.Token)
	wsReq.Header.Set("X-CSRF-Token", lr.CSRF)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, wsReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected whitespace-only backup passphrase to return 400, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. TransparentDNS emits IPv6 direct-DNS drop rules alongside IPv4 redirects
	lan := config.LANState{Interface: "eth0", IP: "192.168.10.1", Netmask: "255.255.255.0"}
	tdns := RenderCustomNFTForLAN(config.FirewallState{TransparentDNS: true}, lan)
	for _, want := range []string{
		`ip daddr != 192.168.10.1 udp dport 53 redirect to :53`,
		`meta nfproto ipv6 udp dport 53 drop comment "nb-transparent-dns-v6"`,
		`meta nfproto ipv6 tcp dport 53 drop comment "nb-transparent-dns-v6"`,
		`tcp dport 853 drop comment "nb-transparent-dns-dot"`,
		`udp dport 853 drop comment "nb-transparent-dns-dot"`,
	} {
		if !strings.Contains(tdns, want) {
			t.Fatalf("TransparentDNS missing %q in:\n%s", want, tdns)
		}
	}

	// 5. WireGuard client all_lan IPv4-only tunnel blocks IPv6 DNS & WAN leaks
	wgAll := RenderWireGuardClientNFT(config.WireGuardClientState{
		Enabled:   true,
		Interface: "wg1",
		Address:   "10.66.12.34/32",
		DNS:       "10.64.0.1",
		RouteMode: "all_lan",
	})
	for _, want := range []string{
		`comment "nb-wg-client-dns6"`,
		`meta nfproto ipv6 counter drop comment "nb-wg-client-v6leak"`,
	} {
		if !strings.Contains(wgAll, want) {
			t.Fatalf("RenderWireGuardClientNFT all_lan IPv4-only missing %q in:\n%s", want, wgAll)
		}
	}

	// 6. Hive sysctl save keeps HDMI live dmesg printk level
	if conf := RenderRouterSysctlConf(RouterSysctlConfig{ConntrackMax: 131072}); !strings.Contains(conf, "kernel.printk = 7 4 1 7") {
		t.Fatalf("RenderRouterSysctlConf dropped kernel.printk:\n%s", conf)
	}
}

func TestWaggleScriptLifecycleDryRunAndSupportRedaction(t *testing.T) {
	srv, dir := newTestServer(t, "")
	defer srv.Close()
	srv.Cfg.CronScriptsDir = filepath.Join(dir, "scripts")
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"admin","password":"netbee"}`)))
	var lr struct {
		Token string `json:"token"`
		CSRF  string `json:"csrf_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &lr)

	doAuthed := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+lr.Token)
		if method != http.MethodGet {
			req.Header.Set("X-CSRF-Token", lr.CSRF)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// 1. Reject invalid POSIX shell syntax
	bad := doAuthed(http.MethodPost, "/api/v1/waggle/rules", `{"id":"badsh","name":"Broken","enabled":true,"trigger":{"type":"schedule.cron","params":{"cron":"0 4 * * *"}},"actions":[{"type":"script.shell","params":{"script":"if [ 1 -eq 1 ]; then echo oops"}}]}`)
	if bad.Code != http.StatusBadRequest || !strings.Contains(bad.Body.String(), "syntax") {
		t.Fatalf("expected 400 syntax error for broken shell script, got %d %s", bad.Code, bad.Body.String())
	}

	// 2. Create valid script.shell + log.record Waggle rule
	okRes := doAuthed(http.MethodPost, "/api/v1/waggle/rules", `{"id":"hello1","name":"Hello Waggle","enabled":true,"trigger":{"type":"schedule.cron","params":{"cron":"*/15 * * * *"}},"actions":[{"type":"script.shell","params":{"script":"echo netbee-waggle-ok"}},{"type":"log.record","params":{"level":"info","message":"Ran {{rule.name}}"}}]}`)
	if okRes.Code != http.StatusCreated {
		t.Fatalf("expected 201 for valid script.shell waggle rule, got %d %s", okRes.Code, okRes.Body.String())
	}
	scriptFile := filepath.Join(srv.Cfg.CronScriptsDir, "hello1.sh")
	rawScript, err := os.ReadFile(scriptFile)
	if err != nil || !strings.HasPrefix(string(rawScript), "#!/bin/sh\n") {
		t.Fatalf("expected executable script with shebang at %s, err=%v content=%q", scriptFile, err, string(rawScript))
	}

	// 3. Dry run evaluates cleanly without running shell script
	dryRes := doAuthed(http.MethodPost, "/api/v1/waggle/rules/hello1/run?dry_run=true", "")
	if dryRes.Code != http.StatusOK || !strings.Contains(dryRes.Body.String(), `"dry_run"`) {
		t.Fatalf("expected dry_run result, got %d %s", dryRes.Code, dryRes.Body.String())
	}

	// 4. Execute immediately via POST /api/v1/waggle/rules/{id}/run and verify run history
	runRes := doAuthed(http.MethodPost, "/api/v1/waggle/rules/hello1/run", "")
	if runRes.Code != http.StatusOK || !strings.Contains(runRes.Body.String(), "netbee-waggle-ok") {
		t.Fatalf("expected Run Now output 'netbee-waggle-ok', got %d %s", runRes.Code, runRes.Body.String())
	}
	runsRes := doAuthed(http.MethodGet, "/api/v1/waggle/runs?rule_id=hello1", "")
	if runsRes.Code != http.StatusOK || !strings.Contains(runsRes.Body.String(), "netbee-waggle-ok") {
		t.Fatalf("expected run record in history, got %d %s", runsRes.Code, runsRes.Body.String())
	}

	// 5. Support bundle redacts custom scripts and webhook headers
	redacted := redactStateForSupport(srv.Store.Get())
	if len(redacted.WaggleRules) != 1 || redacted.WaggleRules[0].Actions[0].Params["script"] != "[REDACTED_CUSTOM_SCRIPT]" {
		t.Fatalf("expected script redacted in support bundle, got %+v", redacted.WaggleRules)
	}

	// 6. Delete rule and confirm script file is cleaned up
	delRes := doAuthed(http.MethodDelete, "/api/v1/waggle/rules/hello1", "")
	if delRes.Code != http.StatusOK {
		t.Fatalf("delete waggle rule failed: %d %s", delRes.Code, delRes.Body.String())
	}
	if _, err := os.Stat(scriptFile); !os.IsNotExist(err) {
		t.Fatalf("expected deleted waggle script file %s to be removed", scriptFile)
	}
}

func TestLocalTelemetryStoreAndEndpoints(t *testing.T) {
	srv, _ := newTestServer(t, "")
	defer srv.Close()
	h := srv.Handler()

	// Record events including an OTA slot failure & throttled duplicate
	srv.telemetry.Record("critical", "ota", "tryboot_fallback_detected", "Slot B failed to boot; fell back to Slot A", map[string]string{"failed_slot": "B"})
	srv.telemetry.RecordThrottled("k1", time.Hour, "warn", "kernel", "thermal_high", "SoC reached 82C", nil)
	srv.telemetry.RecordThrottled("k1", time.Hour, "warn", "kernel", "thermal_high", "duplicate should be skipped", nil)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"admin","password":"netbee"}`)))
	var lr struct {
		Token string `json:"token"`
		CSRF  string `json:"csrf_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &lr)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/system/telemetry/events?category=ota", nil)
	req.Header.Set("Authorization", "Bearer "+lr.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET telemetry events failed: %d %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Events        []TelemetryEvent `json:"events"`
		CountsByLevel map[string]int   `json:"counts_by_level"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode telemetry response: %v", err)
	}
	if len(got.Events) != 1 || got.Events[0].Code != "tryboot_fallback_detected" {
		t.Fatalf("expected 1 ota event, got %+v", got.Events)
	}
	if got.CountsByLevel["critical"] != 1 || got.CountsByLevel["warn"] != 1 {
		t.Fatalf("unexpected level counts (throttle should suppress dup): %+v", got.CountsByLevel)
	}

	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/system/telemetry/events", nil)
	delReq.Header.Set("Authorization", "Bearer "+lr.Token)
	delReq.Header.Set("X-CSRF-Token", lr.CSRF)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, delReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE telemetry events failed: %d %s", rec.Code, rec.Body.String())
	}
	evs, _, _ := srv.telemetry.ReadEvents(50, "", "")
	if len(evs) != 0 {
		t.Fatalf("expected empty telemetry after clear, got %d", len(evs))
	}
}

func TestIPv6HardeningRadvdPPPoEAndConntrack(t *testing.T) {
	// 1. RenderRadvdConfWithDNS emits RDNSS, DNSSL, DeprecatePrefix & DecrementLifetimes
	radvd := RenderRadvdConfWithDNS("eth0", []string{"2001:db8:abcd::1", "fe80::1"})
	for _, want := range []string{
		"interface eth0",
		"AdvDefaultLifetime 300;",
		"DeprecatePrefix on;",
		"DecrementLifetimes on;",
		"RDNSS 2001:db8:abcd::1 fe80::1",
		"DNSSL lan",
	} {
		if !strings.Contains(radvd, want) {
			t.Fatalf("RenderRadvdConfWithDNS missing %q in:\n%s", want, radvd)
		}
	}

	// 2. RenderPPPoEPeer disables IPv6CP by default (noipv6) and enables +ipv6/ipv6cp-use-ipaddr only when IPv6PD is true
	pppOff := RenderPPPoEPeer(config.WANState{Mode: "pppoe", Interface: "eth1", PPPoEUser: "u@isp", MTU: 1492, IPv6PD: false})
	if !strings.Contains(pppOff, "noipv6") || strings.Contains(pppOff, "+ipv6") {
		t.Fatalf("RenderPPPoEPeer (IPv6PD=false) should emit noipv6 and omit +ipv6, got:\n%s", pppOff)
	}
	pppOn := RenderPPPoEPeer(config.WANState{Mode: "pppoe", Interface: "eth1", PPPoEUser: "u@isp", MTU: 1492, IPv6PD: true})
	for _, want := range []string{"+ipv6", "ipv6cp-use-ipaddr"} {
		if !strings.Contains(pppOn, want) {
			t.Fatalf("RenderPPPoEPeer (IPv6PD=true) missing %q in:\n%s", want, pppOn)
		}
	}

	// 2b. RenderDHCPCDConf disables IPv6/RS when off, and requests ia_pd-only (no ia_na) + noipv4 on PPPoE when enabled
	dhcpOff := RenderDHCPCDConf(config.DefaultState().LAN, config.WANState{Mode: "dhcp", Interface: "eth1", IPv6PD: false})
	if !strings.Contains(dhcpOff, "noipv6\n") || !strings.Contains(dhcpOff, "noipv6rs\n") {
		t.Fatalf("RenderDHCPCDConf (IPv6PD=false) should emit noipv6 + noipv6rs, got:\n%s", dhcpOff)
	}
	dhcpPppV6 := RenderDHCPCDConf(config.DefaultState().LAN, config.WANState{Mode: "ont_vlan", Interface: "eth1", VLANEnabled: true, VLANID: 35, IPv6PD: true})
	for _, want := range []string{"allowinterfaces ppp0", "interface ppp0", "noipv4", "ipv6rs", "ia_pd 1 eth0/0"} {
		if !strings.Contains(dhcpPppV6, want) {
			t.Fatalf("RenderDHCPCDConf (PPPoE IPv6PD=true) missing %q in:\n%s", want, dhcpPppV6)
		}
	}
	if strings.Contains(dhcpPppV6, "ia_na") {
		t.Fatalf("RenderDHCPCDConf (PPPoE IPv6PD=true) must omit ia_na to avoid ISP NoAddrsAvail, got:\n%s", dhcpPppV6)
	}

	// 2c. RenderIPv6GateNFT blocks IPv6 by default when disabled, and clears the gate when enabled
	gateOff := RenderIPv6GateNFT(false)
	for _, want := range []string{"custom_input iifname $WAN_IFS meta nfproto ipv6 counter drop", "custom_forward meta nfproto ipv6 counter drop", "custom_output oifname $WAN_IFS meta nfproto ipv6 counter drop", "nb-ipv6-disabled"} {
		if !strings.Contains(gateOff, want) {
			t.Fatalf("RenderIPv6GateNFT(false) missing %q in:\n%s", want, gateOff)
		}
	}
	gateOn := RenderIPv6GateNFT(true)
	if strings.Contains(gateOn, "drop") {
		t.Fatalf("RenderIPv6GateNFT(true) should not drop IPv6, got:\n%s", gateOn)
	}

	// 2d. computeDNSBindHosts toggles dual-stack vs strict IPv4-only bind_hosts cleanly
	if got := strings.Join(computeDNSBindHosts("192.168.10.1", "10.66.66.1", true, true), ","); got != "0.0.0.0,::" {
		t.Fatalf("computeDNSBindHosts(ipv6=true) = %q, want 0.0.0.0,::", got)
	}
	if got := strings.Join(computeDNSBindHosts("192.168.10.1", "10.66.66.1", true, false), ","); got != "127.0.0.1,192.168.10.1,10.66.66.1" {
		t.Fatalf("computeDNSBindHosts(ipv6=false) = %q, want IPv4-only list", got)
	}

	// 3. RenderRouterSysctlConf enforces IPv6 router hardening (accept_ra=0, autoconf=0, drop_unicast_in_l2_multicast=1)
	sc := RenderRouterSysctlConf(RouterSysctlConfig{IPv4Forwarding: true, IPv6Forwarding: true, ConntrackMax: 131072})
	for _, want := range []string{
		"net.ipv6.conf.all.accept_ra = 0",
		"net.ipv6.conf.default.accept_ra = 0",
		"net.ipv6.conf.all.autoconf = 0",
		"net.ipv6.conf.all.drop_unicast_in_l2_multicast = 1",
	} {
		if !strings.Contains(sc, want) {
			t.Fatalf("RenderRouterSysctlConf missing %q in:\n%s", want, sc)
		}
	}

	// 4. parseConntrackOutput labels IPv6 flows cleanly
	sampleV6 := "tcp      6 431999 ESTABLISHED src=2001:db8:1::10 dst=2606:4700:4700::1111 sport=51234 dport=443 packets=12 bytes=1500 src=2606:4700:4700::1111 dst=2001:db8:1::10 sport=443 dport=51234 packets=10 bytes=4200 [ASSURED]\n"
	parsed := parseConntrackOutput(sampleV6, "ipv6")
	if len(parsed) != 1 || parsed[0]["family"] != "ipv6" || parsed[0]["src"] != "2001:db8:1::10" || parsed[0]["dst"] != "2606:4700:4700::1111" {
		t.Fatalf("unexpected parsed IPv6 conntrack flow: %+v", parsed)
	}

	// 5. GET /api/v1/services/ipv6 returns structured dual-stack + security posture fields
	srv, _ := newTestServer(t, "")
	defer srv.Close()
	h := srv.Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"admin","password":"netbee"}`)))
	var lr struct{ Token string }
	_ = json.Unmarshal(rec.Body.Bytes(), &lr)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/services/ipv6", nil)
	req.Header.Set("Authorization", "Bearer "+lr.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"security"`) ||
		!strings.Contains(rec.Body.String(), `"ndp_hoplimit_255":true`) ||
		!strings.Contains(rec.Body.String(), `"enabled":false`) ||
		!strings.Contains(rec.Body.String(), `"ipv6_gate_blocked":true`) {
		t.Fatalf("GET /api/v1/services/ipv6 missing expected opt-in dual-stack fields: %d %s", rec.Code, rec.Body.String())
	}
}

func TestStaticGzipPrecompressedAndETag(t *testing.T) {
	webDir := t.TempDir()
	vendorDir := filepath.Join(webDir, "assets", "vendor")
	if err := os.MkdirAll(vendorDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<!doctype html><html><body>Hive</body></html>"), 0644); err != nil {
		t.Fatal(err)
	}
	rawJS := strings.Repeat("console.log('netbee-hive-payload');\n", 120)
	jsPath := filepath.Join(vendorDir, "app.js")
	if err := os.WriteFile(jsPath, []byte(rawJS), 0644); err != nil {
		t.Fatal(err)
	}
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte(rawJS))
	_ = gw.Close()
	if err := os.WriteFile(jsPath+".gz", gzBuf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}

	srv, _ := newTestServer(t, "")
	defer srv.Close()
	srv.Cfg.WebDir = webDir
	h := srv.Handler()

	// 1. Pre-compressed .gz served directly with original JS Content-Type, immutable vendor cache, and strong ETag
	req := httptest.NewRequest(http.MethodGet, "/assets/vendor/app.js", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for precompressed asset, got %d", rec.Code)
	}
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected Content-Encoding: gzip, got %q", rec.Header().Get("Content-Encoding"))
	}
	if !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("expected immutable Cache-Control on vendor asset, got %q", rec.Header().Get("Cache-Control"))
	}
	etag := rec.Header().Get("ETag")
	if etag == "" {
		t.Fatalf("expected non-empty ETag")
	}
	gr, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("response is not valid gzip: %v", err)
	}
	decoded, _ := io.ReadAll(gr)
	_ = gr.Close()
	if string(decoded) != rawJS {
		t.Fatalf("decoded gzip mismatch: got %d bytes, want %d bytes", len(decoded), len(rawJS))
	}

	// 2. If-None-Match returns instant 304 Not Modified with 0-byte body
	req304 := httptest.NewRequest(http.MethodGet, "/assets/vendor/app.js", nil)
	req304.Header.Set("Accept-Encoding", "gzip")
	req304.Header.Set("If-None-Match", etag)
	rec304 := httptest.NewRecorder()
	h.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified || rec304.Body.Len() != 0 {
		t.Fatalf("expected 304 with empty body, got %d (%d bytes)", rec304.Code, rec304.Body.Len())
	}

	// 3. Dynamic JSON API (/api/v1/health) compresses cleanly when Accept-Encoding: gzip is set
	reqAPI := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	reqAPI.Header.Set("Accept-Encoding", "gzip")
	recAPI := httptest.NewRecorder()
	h.ServeHTTP(recAPI, reqAPI)
	if recAPI.Code != http.StatusOK || recAPI.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzipped /api/v1/health, got %d enc=%q", recAPI.Code, recAPI.Header().Get("Content-Encoding"))
	}
	gr2, err := gzip.NewReader(bytes.NewReader(recAPI.Body.Bytes()))
	if err != nil {
		t.Fatalf("api response is not valid gzip: %v", err)
	}
	apiDecoded, _ := io.ReadAll(gr2)
	_ = gr2.Close()
	if !strings.Contains(string(apiDecoded), `"ok"`) {
		t.Fatalf("unexpected decoded health JSON: %s", string(apiDecoded))
	}
}

func TestTelemetryHubFanOutAndIdleStop(t *testing.T) {
	peaks := newTrafficPeakTracker("")
	defer peaks.Stop()
	hub := newTelemetryHub(peaks)
	defer hub.Stop()

	if hub.subscriberCount() != 0 {
		t.Fatalf("expected 0 initial subscribers, got %d", hub.subscriberCount())
	}

	ch1, unsub1 := hub.Subscribe()
	ch2, unsub2 := hub.Subscribe()
	if hub.subscriberCount() != 2 {
		t.Fatalf("expected 2 subscribers, got %d", hub.subscriberCount())
	}

	sample := []byte(`data: {"cpu_pct":12.5}` + "\n\n")
	hub.broadcast(sample)

	for idx, ch := range []chan []byte{ch1, ch2} {
		select {
		case got := <-ch:
			if !bytes.Equal(got, sample) {
				t.Fatalf("subscriber %d got %q, want %q", idx+1, got, sample)
			}
		case <-time.After(time.Second):
			t.Fatalf("subscriber %d timed out waiting for broadcast", idx+1)
		}
	}

	unsub1()
	unsub2()
	if hub.subscriberCount() != 0 {
		t.Fatalf("expected 0 subscribers after unsubscribe, got %d", hub.subscriberCount())
	}
	hub.Stop()
	hub.Stop() // idempotent
}

func TestBootstrapUnifiedEndpoint(t *testing.T) {
	srv, _ := newTestServer(t, "")
	defer srv.Close()
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"admin","password":"netbee"}`)))
	var lr struct{ Token string }
	_ = json.Unmarshal(rec.Body.Bytes(), &lr)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/bootstrap", nil)
	req.Header.Set("Authorization", "Bearer "+lr.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/bootstrap returned %d: %s", rec.Code, rec.Body.String())
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid JSON from /api/v1/bootstrap: %v", err)
	}
	for _, key := range []string{"overview", "lan", "wan", "firewall", "ipv6"} {
		if len(payload[key]) == 0 {
			t.Fatalf("/api/v1/bootstrap missing key %q in keys=%v", key, payload)
		}
	}
}


func TestFirstBootPasswordChangeGate(t *testing.T) {
	dir := t.TempDir()
	webDir := filepath.Join(dir, "web")
	_ = os.MkdirAll(webDir, 0755)
	_ = os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<html>netbee</html>"), 0644)
	cfg := config.RuntimeConfig{
		TLSDIR:      filepath.Join(dir, "tls"),
		WebDir:      webDir,
		StatePath:   filepath.Join(dir, "state.json"),
		AuthPath:    filepath.Join(dir, "auth.json"),
		CrontabPath: filepath.Join(dir, "crontabs", "root"),
		RCLocalPath: filepath.Join(dir, "rc.local"),
	}
	store, err := config.NewStore(cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	authMgr, err := auth.NewManager(cfg.AuthPath)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(cfg, store, authMgr, "test")
	h := srv.Handler()

	// Login with factory default password (must_change_password == true)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"netbee"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
	}
	var lr struct{ Token string }
	_ = json.Unmarshal(rec.Body.Bytes(), &lr)
	authHdr := "Bearer " + lr.Token

	// 1. Non-setup mutating route MUST be rejected with 403 while default password is active
	req := httptest.NewRequest(http.MethodPut, "/api/v1/system/rclocal", strings.NewReader(`{"content":"#!/bin/sh\nexit 0\n"}`))
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on rclocal while must_change_password=true, got %d %s", rec.Code, rec.Body.String())
	}

	// 2. GET reads MUST still succeed so Setup Wizard can load state
	req = httptest.NewRequest(http.MethodGet, "/api/v1/system/overview", nil)
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET overview during first boot, got %d", rec.Code)
	}

	// 3. Setup Wizard password rotation MUST succeed and unlock mutations
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/password", strings.NewReader(`{"current_password":"netbee","new_password":"StrongHomeRouter#2026","sync_root_ssh":false}`))
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("password change failed during setup: %d %s", rec.Code, rec.Body.String())
	}
	if srv.Auth.MustChangePassword() {
		t.Fatalf("expected MustChangePassword=false after setup password change")
	}
}

func TestSplitUnixSocketRoutingDNSvsDHCP(t *testing.T) {
	var dnsCalls, dhcpCalls []string
	dnsSock := newTestUnixBackend(t, func(w http.ResponseWriter, r *http.Request) {
		dnsCalls = append(dnsCalls, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"running":true,"backend":"dns"}`))
	})
	dhcpSock := newTestUnixBackend(t, func(w http.ResponseWriter, r *http.Request) {
		dhcpCalls = append(dhcpCalls, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"enabled":true,"interface_name":"eth0","v4":{"gateway_ip":"192.168.10.1","subnet_mask":"255.255.255.0","range_start":"192.168.10.100","range_end":"192.168.10.200","lease_duration":43200,"options":["42 ip 192.168.10.1"]}}`))
	})

	dir := t.TempDir()
	webDir := filepath.Join(dir, "web")
	_ = os.MkdirAll(webDir, 0755)
	_ = os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<html>netbee</html>"), 0644)
	cfg := config.RuntimeConfig{
		TLSDIR:          filepath.Join(dir, "tls"),
		WebDir:          webDir,
		StatePath:       filepath.Join(dir, "state.json"),
		AuthPath:        filepath.Join(dir, "auth.json"),
		DNSSocketPath:   dnsSock,
		DHCPSocketPath:  dhcpSock,
		RollbackSeconds: 2,
	}
	store, err := config.NewStore(cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	authMgr, err := auth.NewManager(cfg.AuthPath)
	if err != nil {
		t.Fatal(err)
	}
	if rawAuth, rErr := os.ReadFile(cfg.AuthPath); rErr == nil {
		_ = os.WriteFile(cfg.AuthPath, []byte(strings.Replace(string(rawAuth), `"must_change_password": true`, `"must_change_password": false`, 1)), 0600)
		_ = authMgr.Reload()
	}
	srv := NewServer(cfg, store, authMgr, "test")
	defer srv.Close()
	h := srv.Handler()

	recLogin := httptest.NewRecorder()
	h.ServeHTTP(recLogin, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"netbee"}`)))
	var lb struct{ Token string `json:"token"` }
	_ = json.Unmarshal(recLogin.Body.Bytes(), &lb)

	for _, tc := range []struct{ m, p string }{
		{http.MethodGet, "/api/v1/dns/status"},
		{http.MethodGet, "/api/v1/dhcp/status"},
		{http.MethodGet, "/api/v1/dhcp/options"},
		{http.MethodPost, "/api/v1/dhcp/reset"},
	} {
		req := httptest.NewRequest(tc.m, tc.p, nil)
		req.Header.Set("Authorization", "Bearer "+lb.Token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s returned %d: %s", tc.m, tc.p, rec.Code, rec.Body.String())
		}
	}
	if len(dnsCalls) != 1 || dnsCalls[0] != "GET /control/status" {
		t.Fatalf("unexpected DNS socket calls: %v", dnsCalls)
	}
	if len(dhcpCalls) != 3 {
		t.Fatalf("expected 3 DHCP socket calls, got %v", dhcpCalls)
	}
}

func TestTLSHostnameSANRegeneration(t *testing.T) {
	tlsDir := t.TempDir()
	certPath, _, err := GenerateSelfSignedTLSForHost(tlsDir, "192.168.10.1", "myhome")
	if err != nil {
		t.Fatalf("GenerateSelfSignedTLSForHost failed: %v", err)
	}
	if !IsAutoManagedTLSCert(certPath) {
		t.Fatalf("expected IsAutoManagedTLSCert=true")
	}
	raw, _ := os.ReadFile(certPath)
	blk, _ := pem.Decode(raw)
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	hasShort, hasLan := false, false
	for _, d := range cert.DNSNames {
		if d == "myhome" {
			hasShort = true
		}
		if d == "myhome.lan" {
			hasLan = true
		}
	}
	if !hasShort || !hasLan {
		t.Fatalf("expected myhome and myhome.lan in DNSNames, got %v", cert.DNSNames)
	}
}


func TestSupportBundleRedactionAndFirewallAliases(t *testing.T) {
	srv, _ := newTestServer(t, "")
	defer srv.Close()
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"netbee"}`)))
	var lr struct{ Token string }
	_ = json.Unmarshal(rec.Body.Bytes(), &lr)
	authHdr := "Bearer " + lr.Token

	_ = srv.Store.Update(func(st *config.State) error {
		st.WAN.PPPoEUser = "secret_user@isp"
		st.WAN.PPPoEPassword = "SUPER_SECRET_PPPOE_PW"
		st.WireGuard.PrivateKey = "WG_PRIVATE_KEY_SECRET"
		st.DDNS.Token = "DDNS_SECRET_TOKEN_XYZ"
		return nil
	})

	req := httptest.NewRequest(http.MethodPut, "/api/v1/firewall/aliases", strings.NewReader(`{"aliases":{"NAS_HOST":{"type":"host","description":"Home NAS","members":["192.168.10.20"]}}}`))
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /firewall/aliases failed: %d %s", rec.Code, rec.Body.String())
	}
	if got := srv.Store.Get().Firewall.Aliases["NAS_HOST"]; len(got.Members) != 1 || got.Members[0] != "192.168.10.20" {
		t.Fatalf("expected persisted NAS_HOST alias, got %+v", got)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/system/support-bundle", nil)
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/gzip" {
		t.Fatalf("GET /system/support-bundle failed: %d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	gz, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("invalid gzip in support bundle: %v", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	files := map[string]string{}
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		b, _ := io.ReadAll(tr)
		files[hdr.Name] = string(b)
	}
	stateRaw, ok := files["netbee-support/state-redacted.json"]
	if !ok {
		t.Fatalf("support bundle missing state-redacted.json; got %v", files)
	}
	for _, secret := range []string{"SUPER_SECRET_PPPOE_PW", "WG_PRIVATE_KEY_SECRET", "DDNS_SECRET_TOKEN_XYZ", "secret_user@isp"} {
		if strings.Contains(stateRaw, secret) {
			t.Fatalf("support bundle leaked secret %q!", secret)
		}
	}
	if !strings.Contains(stateRaw, "NAS_HOST") {
		t.Fatalf("expected persisted firewall alias NAS_HOST in support bundle state")
	}
}


func TestNeighborPresenceTracker(t *testing.T) {
	tr := newNeighborPresenceTracker()
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	raw := []byte(`[{"dst":"192.168.10.105","dev":"eth0","lladdr":"02:00:5e:10:00:05","state":["REACHABLE"]},{"dst":"192.168.10.106","dev":"eth0","state":["FAILED"]}]`)

	out1 := tr.Enrich(raw, t0)
	var list1 []map[string]any
	if err := json.Unmarshal(out1, &list1); err != nil || len(list1) != 2 {
		t.Fatalf("unexpected enrich output: %v %s", err, string(out1))
	}
	if list1[0]["connected_since"] != "2026-12-26T12:00:00Z" {
		t.Fatalf("expected connected_since at t0, got %v", list1[0]["connected_since"])
	}
	if _, ok := list1[1]["connected_since"]; ok {
		t.Fatalf("expected FAILED neighbor not to get connected_since")
	}

	out2 := tr.Enrich(raw, t0.Add(5*time.Minute))
	var list2 []map[string]any
	_ = json.Unmarshal(out2, &list2)
	if list2[0]["connected_since"] != "2026-12-26T12:00:00Z" {
		t.Fatalf("expected preserved connected_since after 5m, got %v", list2[0]["connected_since"])
	}

	out3 := tr.Enrich(raw, t0.Add(25*time.Minute))
	var list3 []map[string]any
	_ = json.Unmarshal(out3, &list3)
	if list3[0]["connected_since"] != "2026-12-26T12:25:00Z" {
		t.Fatalf("expected reset connected_since after 20m offline gap, got %v", list3[0]["connected_since"])
	}

	// Verify STALE neighbors do NOT receive connected_since and trigger rate-limited probe
	probedCh := make(chan []string, 2)
	tr.probeFn = func(ips []string) { probedCh <- ips }
	staleRaw := []byte(`[{"dst":"192.168.10.110","dev":"eth0","lladdr":"02:00:5e:10:00:10","state":["STALE"]},{"dst":"10.0.2.2","dev":"eth1","lladdr":"52:54:00:12:34:02","state":["STALE"]}]`)
	outStale := tr.enrichForIface(staleRaw, t0.Add(30*time.Minute), "eth0")
	var listStale []map[string]any
	_ = json.Unmarshal(outStale, &listStale)
	if _, ok := listStale[0]["connected_since"]; ok {
		t.Fatalf("expected STALE neighbor not to refresh connected_since")
	}
	select {
	case got := <-probedCh:
		if len(got) != 1 || got[0] != "192.168.10.110" {
			t.Fatalf("expected only LAN eth0 STALE IPv4 to be probed, got %v", got)
		}
	case <-time.After(time.Second):
		t.Fatalf("expected STALE neighbor probe to fire")
	}
}

func TestSmartQoSFlowdEndpoints(t *testing.T) {
	srv, dir := newTestServer(t, "")
	defer srv.Close()
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"netbee"}`)))
	var lr struct{ Token string }
	_ = json.Unmarshal(rec.Body.Bytes(), &lr)
	authHdr := "Bearer " + lr.Token

	// 1. Offline fallback when flowd socket does not exist
	sockPath := filepath.Join(dir, "flowd.sock")
	srv.Cfg.FlowdSocketPath = sockPath
	req := httptest.NewRequest(http.MethodGet, "/api/v1/qos/smart", nil)
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /qos/smart offline failed: %d %s", rec.Code, rec.Body.String())
	}
	var offline map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &offline); err != nil {
		t.Fatal(err)
	}
	if offline["running"] != false || offline["ebpf_attached"] != false {
		t.Fatalf("expected running=false when socket missing, got %+v", offline)
	}

	// 2. Start mock netbee-flowd NDJSON Unix socket server
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	var lastSetConfig map[string]any
	var lastPolicies []map[string]any
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			var msg map[string]any
			if err := json.NewDecoder(c).Decode(&msg); err == nil {
				switch msg["op"] {
				case "snapshot":
					_ = json.NewEncoder(c).Encode(map[string]any{
						"ok": true, "iface": "eth0", "ebpf_attached": true, "dscp_enabled": true,
						"bulk_threshold_mb": 250, "game_max_avg_pkt": 450, "game_min_pps": 15,
						"tins": map[string]any{"voice_bytes": 12000, "video_bytes": 45000, "best_effort_bytes": 90000, "bulk_bytes": 300000},
						"devices": []map[string]any{{
							"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.10.108",
							"rx_bytes": 120000, "tx_bytes": 48000, "rx_bps": 24000000, "tx_bps": 4000000,
							"active_flows": 4, "policy": "gaming", "dominant_tin": "voice",
						}},
						"flows": []map[string]any{{
							"lan_ip": "192.168.10.108", "rem_ip": "1.1.1.1", "lan_port": 51000, "rem_port": 27015,
							"proto": "UDP", "lan_mac": "aa:bb:cc:dd:ee:01", "rx_bytes": 8000, "tx_bytes": 6000,
							"rx_bps": 320000, "tx_bps": 240000, "pps": 64, "avg_pkt_len": 140,
							"dscp": 46, "dscp_name": "EF", "tin": "voice", "reason": "device-gaming",
						}},
					})
				case "set_config":
					lastSetConfig = msg
					_ = json.NewEncoder(c).Encode(map[string]any{"ok": true})
				case "set_device_policy":
					lastPolicies = append(lastPolicies, msg)
					_ = json.NewEncoder(c).Encode(map[string]any{"ok": true})
				case "clear_policies":
					_ = json.NewEncoder(c).Encode(map[string]any{"ok": true})
				}
			}
			_ = c.Close()
		}
	}()

	// 3. Live GET /api/v1/qos/smart returns telemetry from mock flowd
	req = httptest.NewRequest(http.MethodGet, "/api/v1/qos/smart", nil)
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /qos/smart live failed: %d %s", rec.Code, rec.Body.String())
	}
	var live map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &live)
	if live["running"] != true || live["ebpf_attached"] != true || live["dscp_active"] != true {
		t.Fatalf("expected live ebpf_attached+dscp_active, got %+v", live)
	}
	if devs, ok := live["devices"].([]any); !ok || len(devs) != 1 {
		t.Fatalf("expected 1 device in snapshot, got %+v", live["devices"])
	}

	// 4. PUT /api/v1/qos/smart with SQM disabled keeps dscp_enabled=false on flowd
	_ = os.WriteFile(srv.sqmConfPath(), []byte("ENABLED=0\n"), 0644)
	req = httptest.NewRequest(http.MethodPut, "/api/v1/qos/smart", strings.NewReader(`{"auto_dscp":true,"bulk_threshold_mb":300,"device_policies":{"AA:BB:CC:DD:EE:01":"gaming"}}`))
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /qos/smart failed: %d %s", rec.Code, rec.Body.String())
	}
	if lastSetConfig["dscp_enabled"] != false {
		t.Fatalf("expected dscp_enabled=false when SQM disabled, got %+v", lastSetConfig)
	}
	if got := srv.Store.Get().SmartQoS.DevicePolicies["aa:bb:cc:dd:ee:01"]; got != "gaming" {
		t.Fatalf("expected lowercase normalized gaming policy, got %q", got)
	}

	// 5. Enable SQM on disk -> PUT /api/v1/qos/smart enables dscp_enabled=true on flowd
	_ = os.WriteFile(srv.sqmConfPath(), []byte("ENABLED=1\n"), 0644)
	req = httptest.NewRequest(http.MethodPut, "/api/v1/qos/smart", strings.NewReader(`{"auto_dscp":true}`))
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || lastSetConfig["dscp_enabled"] != true {
		t.Fatalf("expected dscp_enabled=true when SQM enabled, code=%d cfg=%+v", rec.Code, lastSetConfig)
	}

	// 6. PUT /api/v1/qos/smart/device sets and clears per-device override
	req = httptest.NewRequest(http.MethodPut, "/api/v1/qos/smart/device", strings.NewReader(`{"mac":"AA:BB:CC:DD:EE:02","policy":"bulk"}`))
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || srv.Store.Get().SmartQoS.DevicePolicies["aa:bb:cc:dd:ee:02"] != "bulk" {
		t.Fatalf("PUT /qos/smart/device bulk failed: %d %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodPut, "/api/v1/qos/smart/device", strings.NewReader(`{"mac":"aa:bb:cc:dd:ee:02","policy":"auto"}`))
	req.Header.Set("Authorization", authHdr)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /qos/smart/device auto failed: %d %s", rec.Code, rec.Body.String())
	}
	if _, exists := srv.Store.Get().SmartQoS.DevicePolicies["aa:bb:cc:dd:ee:02"]; exists {
		t.Fatalf("expected auto policy to remove map override")
	}

	// 7. Validation errors
	for _, tc := range []struct {
		path string
		body string
	}{
		{"/api/v1/qos/smart", `{"bulk_threshold_mb":1}`},
		{"/api/v1/qos/smart/device", `{"mac":"not-a-mac","policy":"gaming"}`},
		{"/api/v1/qos/smart/device", `{"mac":"aa:bb:cc:dd:ee:02","policy":"turbo"}`},
	} {
		req = httptest.NewRequest(http.MethodPut, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", authHdr)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s %s, got %d", tc.path, tc.body, rec.Code)
		}
	}

	_ = ln.Close()
	<-done
}

func TestTelemetryLastFailLogDedupAcrossReboots(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "events.jsonl")
	failPath := filepath.Join(dir, "rauc-last-fail.log")
	if err := os.WriteFile(failPath, []byte("=== DIAG Sat Dec 19 20:06:51 +03 2026 ===\nboot failed\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// Simulate boot #1: records warning once
	lt1 := &localTelemetry{path: storePath, slot: "A", version: "0.4.0", cooldown: map[string]time.Time{}}
	lt1.recordLastFailLogIfNew(failPath)

	// Simulate boot #2 with fresh in-memory lastSent map: must NOT duplicate same header
	lt2 := &localTelemetry{path: storePath, slot: "B", version: "0.4.0", cooldown: map[string]time.Time{}}
	lt2.recordLastFailLogIfNew(failPath)

	events, _, _ := lt2.ReadEvents(50, "ota", "warn")
	if len(events) != 1 || events[0].Code != "last_fail_log_present" {
		t.Fatalf("expected exactly 1 deduplicated last_fail_log_present warn across reboots, got %d: %+v", len(events), events)
	}

	// New failure header must be recorded cleanly
	if err := os.WriteFile(failPath, []byte("=== DIAG Mon Dec 28 14:00:00 +03 2026 ===\nnew failure\n"), 0600); err != nil {
		t.Fatal(err)
	}
	lt2.recordLastFailLogIfNew(failPath)
	events2, _, _ := lt2.ReadEvents(50, "ota", "warn")
	if len(events2) != 2 {
		t.Fatalf("expected 2 warn events after new failure header, got %d", len(events2))
	}
}

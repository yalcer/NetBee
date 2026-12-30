// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yalcer/netbee/netbeed/internal/config"
)

func TestBuildHTTPSRedirectURL(t *testing.T) {
	// Valid LAN IPv4 host
	req := httptest.NewRequest("GET", "http://192.168.10.1/dashboard?tab=wan", nil)
	req.Host = "192.168.10.1:80"
	if got := buildHTTPSRedirectURL(req, ":443", "192.168.10.1"); got != "https://192.168.10.1/dashboard?tab=wan" {
		t.Fatalf("unexpected redirect URL: %q", got)
	}

	// Non-443 HTTPS port preserved
	if got := buildHTTPSRedirectURL(req, ":8443", "192.168.10.1"); got != "https://192.168.10.1:8443/dashboard?tab=wan" {
		t.Fatalf("expected :8443 preserved, got %q", got)
	}

	// IPv6 literal properly bracketed
	reqV6 := httptest.NewRequest("GET", "http://[::1]/login", nil)
	reqV6.Host = "[::1]:80"
	if got := buildHTTPSRedirectURL(reqV6, ":443", "192.168.10.1"); got != "https://[::1]/login" {
		t.Fatalf("expected bracketed IPv6 redirect, got %q", got)
	}

	// Host-header open redirect poisoning (@evil.com, slash injection, external hosts) falls back to safe LAN IP
	for _, poisoned := range []string{"@evil.com", "evil.com/pwn", "..:..", "-badhost", "evil.example.com", "phish.attacker.net:80"} {
		r := httptest.NewRequest("GET", "http://192.168.10.1/app", nil)
		r.Host = poisoned
		if got := buildHTTPSRedirectURL(r, ":443", "192.168.50.1"); got != "https://192.168.50.1/app" {
			t.Fatalf("poisoned Host %q was not sanitized: %q", poisoned, got)
		}
	}

	// Protocol-relative URI open redirect (//evil.com) sanitized to /
	reqSlash := httptest.NewRequest("GET", "http://netbee.lan/", nil)
	reqSlash.URL.Opaque = "//evil.com/phish"
	if got := buildHTTPSRedirectURL(reqSlash, ":443", "192.168.10.1"); got != "https://netbee.lan/" {
		t.Fatalf("protocol-relative URI was not sanitized: %q", got)
	}
}

func TestEnsureSelfSignedTLSRegeneratesOnLANIPChangeOnlyForAutoCert(t *testing.T) {
	dir := t.TempDir()
	certPath, _, err := ensureSelfSignedTLS(dir, "192.168.10.1")
	if err != nil {
		t.Fatalf("ensureSelfSignedTLS initial failed: %v", err)
	}
	if !certCoversAutoLANIP(certPath, net.ParseIP("192.168.10.1")) {
		t.Fatal("initial cert should cover 192.168.10.1")
	}
	if certCoversAutoLANIP(certPath, net.ParseIP("192.168.50.1")) {
		t.Fatal("initial cert should NOT cover 192.168.50.1 yet")
	}

	// Regenerates automatically when LAN IP changes to 192.168.50.1
	if _, _, err := ensureSelfSignedTLS(dir, "192.168.50.1"); err != nil {
		t.Fatalf("ensureSelfSignedTLS regen failed: %v", err)
	}
	if !certCoversAutoLANIP(certPath, net.ParseIP("192.168.50.1")) {
		t.Fatal("regenerated cert must cover 192.168.50.1")
	}

	// Custom user-supplied cert (different Organization) must NEVER be overwritten
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "custom.user.lan", Organization: []string{"User Custom CA"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, &tpl, &tpl, &priv.PublicKey, priv)
	customPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	_ = os.WriteFile(certPath, customPEM, 0644)

	if _, _, err := ensureSelfSignedTLS(dir, "10.0.0.1"); err != nil {
		t.Fatalf("ensureSelfSignedTLS with custom cert failed: %v", err)
	}
	after, _ := os.ReadFile(certPath)
	if string(after) != string(customPEM) {
		t.Fatal("custom user TLS certificate was unexpectedly overwritten")
	}
}

func TestComputeLocalBindHostsAndLegacyConfigScrub(t *testing.T) {
	st := config.DefaultState()
	st.LAN.IP = "192.168.10.1"
	st.WireGuard.Enabled = false
	hosts := computeLocalBindHosts(st)
	if len(hosts) != 2 || hosts[0] != "127.0.0.1" || hosts[1] != "192.168.10.1" {
		t.Fatalf("unexpected LAN-only bind hosts: %v", hosts)
	}

	st.WireGuard.Enabled = true
	st.WireGuard.Address = "10.66.66.1/24"
	hostsWG := computeLocalBindHosts(st)
	if len(hostsWG) != 3 || hostsWG[2] != "10.66.66.1" {
		t.Fatalf("expected WireGuard server IP in bind hosts, got %v", hostsWG)
	}

	// Verify LoadRuntimeConfig strips retired adguard_pass/url/user from persisted netbeed.json
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "netbeed.json")
	legacy := `{"https_addr":":443","http_addr":":80","web_dir":"/usr/share/netbee/web","adguard_pass":"oldsecret","adguard_url":"http://127.0.0.1:3000","adguard_user":"admin"}`
	if err := os.WriteFile(cfgFile, []byte(legacy), 0600); err != nil {
		t.Fatalf("write legacy cfg: %v", err)
	}
	if _, err := config.LoadRuntimeConfig(cfgFile); err != nil {
		t.Fatalf("LoadRuntimeConfig failed: %v", err)
	}
	cleaned, err := os.ReadFile(cfgFile)
	if err != nil {
		t.Fatalf("read scrubbed cfg: %v", err)
	}
	if strings.Contains(string(cleaned), "adguard_pass") || strings.Contains(string(cleaned), "oldsecret") {
		t.Fatalf("expected legacy adguard_* keys to be scrubbed, got: %s", string(cleaned))
	}
}


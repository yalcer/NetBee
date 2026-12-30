// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

package auth

import (
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuthManagerBootstrapLoginRateLimitAndSessions(t *testing.T) {
	dir := t.TempDir()
	authPath := filepath.Join(dir, "auth.json")

	mgr, err := NewManager(authPath)
	if err != nil {
		t.Fatalf("NewManager bootstrap failed: %v", err)
	}
	if !mgr.MustChangePassword() {
		t.Fatalf("expected MustChangePassword=true on initial bootstrap")
	}
	st, err := os.Stat(authPath)
	if err != nil {
		t.Fatalf("auth.json not persisted: %v", err)
	}
	if st.Mode().Perm() != 0600 {
		t.Fatalf("auth.json mode = %o, want 0600", st.Mode().Perm())
	}

	// Input length / bounds checks
	if mgr.VerifyPassword("", "netbee") || mgr.VerifyPassword("admin", "") {
		t.Fatalf("empty username/password must fail")
	}
	if mgr.VerifyPassword(strings.Repeat("a", 65), "netbee") {
		t.Fatalf("oversized username must fail")
	}
	if mgr.VerifyPassword("admin", strings.Repeat("p", 129)) {
		t.Fatalf("oversized password must fail")
	}
	if !mgr.VerifyPassword("admin", "netbee") {
		t.Fatalf("default admin/netbee credentials failed verification")
	}

	// Successful login issues Bearer + Cookie authenticatable session with CSRF token
	req1 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
	req1.RemoteAddr = "192.168.10.20:51234"
	sess1, err := mgr.Login(req1, "admin", "netbee")
	if err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	if sess1.Token == "" || sess1.CSRFToken == "" || sess1.Username != "admin" {
		t.Fatalf("invalid session payload: %+v", sess1)
	}

	// Authenticate via Bearer
	bearerReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	bearerReq.Header.Set("Authorization", "Bearer "+sess1.Token)
	got, src, ok := mgr.AuthenticateWithSource(bearerReq)
	if !ok || src != SourceBearer || got.Token != sess1.Token {
		t.Fatalf("Bearer auth failed: ok=%v src=%v", ok, src)
	}

	// Authenticate via Cookie
	cookieReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	cookieReq.AddCookie(&http.Cookie{Name: SessionCookieName, Value: sess1.Token})
	got, src, ok = mgr.AuthenticateWithSource(cookieReq)
	if !ok || src != SourceCookie || got.CSRFToken != sess1.CSRFToken {
		t.Fatalf("Cookie auth failed: ok=%v src=%v", ok, src)
	}

	// Reject malformed Authorization header
	badAuthReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	badAuthReq.Header.Set("Authorization", "Basic YWRtaW46bmV0YmVl")
	if _, _, ok := mgr.AuthenticateWithSource(badAuthReq); ok {
		t.Fatalf("Basic auth header must be rejected")
	}

	// Parallel session + password change revokes other sessions while preserving active session
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
	req2.RemoteAddr = "192.168.10.21:51235"
	sess2, err := mgr.Login(req2, "admin", "netbee")
	if err != nil {
		t.Fatalf("second Login failed: %v", err)
	}

	// Reject short or control-char passwords
	if err := mgr.ChangePassword("netbee", "short", sess1.Token); err == nil {
		t.Fatalf("expected short password rejection")
	}
	if err := mgr.ChangePassword("netbee", "validpass\n123", sess1.Token); err == nil {
		t.Fatalf("expected control-character password rejection")
	}
	if err := mgr.ChangePassword("wrongcur", "StrongPass!2026", sess1.Token); err == nil {
		t.Fatalf("expected wrong current password rejection")
	}

	if err := mgr.ChangePassword("netbee", "StrongPass!2026", sess1.Token); err != nil {
		t.Fatalf("ChangePassword failed: %v", err)
	}
	if mgr.MustChangePassword() {
		t.Fatalf("expected MustChangePassword=false after password change")
	}

	// sess1 stays valid; sess2 must be revoked
	if _, ok := mgr.Authenticate(bearerReq); !ok {
		t.Fatalf("keepSessionToken (sess1) was unexpectedly revoked")
	}
	revokedReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	revokedReq.Header.Set("Authorization", "Bearer "+sess2.Token)
	if _, ok := mgr.Authenticate(revokedReq); ok {
		t.Fatalf("parallel session (sess2) was NOT revoked on password change")
	}

	// Rate limit triggers after 10 attempts from the same IP within 1 minute
	bruteReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
	bruteReq.RemoteAddr = "192.168.10.99:40000"
	for i := 0; i < 10; i++ {
		if _, err := mgr.Login(bruteReq, "admin", "badpass"); err == nil {
			t.Fatalf("expected login failure on attempt %d", i+1)
		}
	}
	if _, err := mgr.Login(bruteReq, "admin", "StrongPass!2026"); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatalf("expected rate-limit error on 11th attempt, got: %v", err)
	}

	// SetPasswordDirect resets password, revokes ALL sessions, and clears rate limits
	if err := mgr.SetPasswordDirect("DirectReset#2026"); err != nil {
		t.Fatalf("SetPasswordDirect failed: %v", err)
	}
	if _, ok := mgr.Authenticate(bearerReq); ok {
		t.Fatalf("sess1 should be revoked after SetPasswordDirect")
	}
	if _, err := mgr.Login(bruteReq, "admin", "DirectReset#2026"); err != nil {
		t.Fatalf("expected rate-limit cleared after SetPasswordDirect, got: %v", err)
	}

	// Reload from disk invalidates sessions and preserves stored credentials
	if err := mgr.Reload(); err != nil {
		t.Fatalf("Reload failed: %v", err)
	}
	if !mgr.VerifyPassword("admin", "DirectReset#2026") {
		t.Fatalf("reloaded credentials failed verification")
	}
}

func TestAuthSessionExpirationAndLogout(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(filepath.Join(dir, "auth.json"))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
	req.RemoteAddr = "192.168.10.50:1234"
	sess, err := mgr.Login(req, "admin", "netbee")
	if err != nil {
		t.Fatalf("Login failed: %v", err)
	}

	// Force-expire session and ensure Authenticate rejects and evicts it
	mgr.mu.Lock()
	expired := mgr.sessions[sess.Token]
	expired.ExpiresAt = time.Now().Add(-1 * time.Second)
	mgr.sessions[sess.Token] = expired
	mgr.mu.Unlock()

	checkReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	checkReq.Header.Set("Authorization", "Bearer "+sess.Token)
	if _, ok := mgr.Authenticate(checkReq); ok {
		t.Fatalf("expired session must be rejected")
	}

	// Explicit logout revokes active session
	sess2, err := mgr.Login(req, "admin", "netbee")
	if err != nil {
		t.Fatalf("second Login failed: %v", err)
	}
	mgr.Logout(sess2.Token)
	checkReq2 := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	checkReq2.Header.Set("Authorization", "Bearer "+sess2.Token)
	if _, ok := mgr.Authenticate(checkReq2); ok {
		t.Fatalf("logged-out session must be rejected")
	}
}

func TestLoginUpgradesLegacyPBKDF2Iterations(t *testing.T) {
	dir := t.TempDir()
	authPath := filepath.Join(dir, "auth.json")
	mgr, err := NewManager(authPath)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	// Simulate pre-0.4.9 legacy 100,000-iteration auth.json on disk
	salt := []byte("0123456789abcdef")
	dk := pbkdf2SHA256([]byte("netbee"), salt, 100000, 32)
	legacy := Credentials{
		Username:           "admin",
		SaltHex:            "30313233343536373839616263646566",
		HashHex:            hex.EncodeToString(dk),
		Iterations:         100000,
		MustChangePassword: false,
	}
	mgr.mu.Lock()
	mgr.creds = legacy
	mgr.mu.Unlock()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
	req.RemoteAddr = "192.168.10.99:55555"
	if _, err := mgr.Login(req, "admin", "netbee"); err != nil {
		t.Fatalf("Login with legacy 100k hash failed: %v", err)
	}
	mgr.mu.RLock()
	gotIter := mgr.creds.Iterations
	mgr.mu.RUnlock()
	if gotIter != pbkdf2Iterations {
		t.Fatalf("expected transparent upgrade to %d iterations, got %d", pbkdf2Iterations, gotIter)
	}
}

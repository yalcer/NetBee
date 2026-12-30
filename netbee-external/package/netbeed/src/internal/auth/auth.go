// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/yalcer/netbee/netbeed/internal/config"
)

const (
	SessionCookieName = "netbee_session"
	sessionTTL        = 12 * time.Hour
	pbkdf2Iterations  = 210000
	maxActiveSessions = 64
	maxRateEntries    = 1024
)

type Source int

const (
	SourceNone Source = iota
	SourceBearer
	SourceCookie
)

type Credentials struct {
	Username            string `json:"username"`
	SaltHex             string `json:"salt_hex"`
	HashHex             string `json:"hash_hex"`
	Iterations          int    `json:"iterations"`
	MustChangePassword  bool   `json:"must_change_password"`
	RootPasswordDefault bool   `json:"root_password_default"`
}

type Session struct {
	Token     string
	Username  string
	CSRFToken string
	CreatedAt time.Time
	ExpiresAt time.Time
}

type rateEntry struct {
	attempts int
	windowAt time.Time
}

type Manager struct {
	mu        sync.RWMutex
	path      string
	creds     Credentials
	dummySalt [16]byte
	sessions  map[string]Session
	rates     map[string]rateEntry
	// authSem bounds concurrent PBKDF2 verifications to 4 so pre-auth login floods
	// cannot saturate all Cortex-A76 cores on Raspberry Pi 5.
	authSem chan struct{}
}

func NewManager(path string) (*Manager, error) {
	m := &Manager{
		path:     path,
		sessions: make(map[string]Session),
		rates:    make(map[string]rateEntry),
		authSem:  make(chan struct{}, 4),
	}
	_, _ = rand.Read(m.dummySalt[:])
	data, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		// Bootstrap default credentials (admin / netbee) on first boot
		creds, err := hashPassword("admin", "netbee", true)
		if err != nil {
			return nil, err
		}
		creds.RootPasswordDefault = true
		m.creds = creds
		if err := config.AtomicWriteJSON(path, creds, 0600); err != nil {
			return nil, fmt.Errorf("persist bootstrap auth credentials: %w", err)
		}
		return m, nil
	}
	if err := json.Unmarshal(data, &m.creds); err != nil {
		return nil, err
	}
	return m, nil
}

// Reload re-reads credentials from disk and unconditionally invalidates active
// in-memory sessions (e.g. after backup restore), while preserving rate-limit windows.
func (m *Manager) Reload() error {
	return m.reload(true)
}

// ReloadIfChanged re-reads credentials from disk (e.g. on SIGHUP) and invalidates
// active sessions only if the stored username or password hash actually changed.
func (m *Manager) ReloadIfChanged() error {
	return m.reload(false)
}

func (m *Manager) reload(forceInvalidate bool) error {
	data, err := os.ReadFile(m.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var next Credentials
	if err := json.Unmarshal(data, &next); err != nil {
		return err
	}
	m.mu.Lock()
	changed := m.creds.Username != next.Username ||
		m.creds.SaltHex != next.SaltHex ||
		m.creds.HashHex != next.HashHex ||
		m.creds.Iterations != next.Iterations
	m.creds = next
	if forceInvalidate || changed {
		m.sessions = make(map[string]Session)
	}
	m.mu.Unlock()
	return nil
}

// pbkdf2SHA256 implements RFC 2898 PBKDF2-HMAC-SHA256 using only Go stdlib,
// reusing a single HMAC instance and scratch buffer across all iterations.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := sha256.Size
	numBlocks := (keyLen + hashLen - 1) / hashLen
	dk := make([]byte, 0, numBlocks*hashLen)
	buf := make([]byte, len(salt)+4)
	copy(buf, salt)
	u := make([]byte, hashLen)
	t := make([]byte, hashLen)
	for block := 1; block <= numBlocks; block++ {
		buf[len(salt)] = byte(block >> 24)
		buf[len(salt)+1] = byte(block >> 16)
		buf[len(salt)+2] = byte(block >> 8)
		buf[len(salt)+3] = byte(block)
		prf.Reset()
		prf.Write(buf)
		u = prf.Sum(u[:0])
		copy(t, u)
		for i := 1; i < iter; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

func hashPassword(username, password string, mustChange bool) (Credentials, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return Credentials{}, err
	}
	dk := pbkdf2SHA256([]byte(password), salt, pbkdf2Iterations, 32)
	return Credentials{
		Username:           username,
		SaltHex:            hex.EncodeToString(salt),
		HashHex:            hex.EncodeToString(dk),
		Iterations:         pbkdf2Iterations,
		MustChangePassword: mustChange,
	}, nil
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	// Bucket IPv6 addresses by /64 prefix so SLAAC /128 address rotation cannot
	// bypass login brute-force rate limits or evict legitimate lockout entries.
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil && ip.To4() == nil {
		return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
	}
	return host
}

func (m *Manager) checkRateLimitLocked(ip string) bool {
	now := time.Now()
	ent, ok := m.rates[ip]
	if ok && now.Sub(ent.windowAt) <= time.Minute {
		if ent.attempts >= 10 {
			return false
		}
		ent.attempts++
		m.rates[ip] = ent
		return true
	}

	// Prune stale entries first, then enforce hard ceiling against IPv6/spoofed-IP memory exhaustion
	if len(m.rates) >= maxRateEntries {
		var oldestKey string
		var oldestAt time.Time
		for k, v := range m.rates {
			if now.Sub(v.windowAt) > time.Minute {
				delete(m.rates, k)
				continue
			}
			if oldestKey == "" || v.windowAt.Before(oldestAt) {
				oldestKey = k
				oldestAt = v.windowAt
			}
		}
		if len(m.rates) >= maxRateEntries && oldestKey != "" {
			delete(m.rates, oldestKey)
		}
	}
	m.rates[ip] = rateEntry{attempts: 1, windowAt: now}
	return true
}

func (m *Manager) VerifyPassword(username, password string) bool {
	// Bound input size BEFORE PBKDF2 to defeat pre-auth CPU exhaustion
	if len(username) == 0 || len(username) > 64 || len(password) == 0 || len(password) > 128 {
		return false
	}

	m.mu.RLock()
	creds := m.creds
	dummySalt := m.dummySalt
	m.mu.RUnlock()

	salt, errSalt := hex.DecodeString(creds.SaltHex)
	expected, errHash := hex.DecodeString(creds.HashHex)
	if errSalt != nil || len(salt) == 0 {
		salt = dummySalt[:]
	}
	if errHash != nil || len(expected) == 0 {
		expected = make([]byte, 32)
	}
	const maxPBKDF2Iterations = 1_000_000
	iter := creds.Iterations
	if iter <= 0 {
		iter = pbkdf2Iterations
	} else if iter > maxPBKDF2Iterations {
		iter = maxPBKDF2Iterations
	}

	// Always run PBKDF2 regardless of username match to eliminate username timing side-channels
	actual := pbkdf2SHA256([]byte(password), salt, iter, len(expected))
	userOK := hmac.Equal([]byte(username), []byte(creds.Username))
	passOK := errSalt == nil && errHash == nil && hmac.Equal(actual, expected)
	return userOK && passOK
}

func (m *Manager) Login(r *http.Request, username, password string) (Session, error) {
	ip := clientIP(r)
	m.mu.Lock()
	allowed := m.checkRateLimitLocked(ip)
	m.mu.Unlock()
	if !allowed {
		return Session{}, errors.New("too many login attempts, wait 1 minute")
	}

	if m.authSem != nil {
		timer := time.NewTimer(500 * time.Millisecond)
		select {
		case m.authSem <- struct{}{}:
			timer.Stop()
			defer func() { <-m.authSem }()
		case <-timer.C:
			return Session{}, errors.New("authentication busy, retry shortly")
		}
	}

	if !m.VerifyPassword(username, password) {
		return Session{}, errors.New("invalid username or password")
	}

	// Transparently upgrade legacy lower-iteration PBKDF2 hashes (e.g. 100k -> 210k)
	// on successful login without invalidating sessions or changing the user's password.
	m.mu.RLock()
	needsRehash := m.creds.Iterations < pbkdf2Iterations
	mustChange := m.creds.MustChangePassword
	rootDefault := m.creds.RootPasswordDefault
	curUser := m.creds.Username
	m.mu.RUnlock()
	if needsRehash {
		if upgraded, uErr := hashPassword(curUser, password, mustChange); uErr == nil {
			upgraded.RootPasswordDefault = rootDefault
			m.mu.Lock()
			if m.creds.Iterations < pbkdf2Iterations {
				if wErr := config.AtomicWriteJSON(m.path, upgraded, 0600); wErr == nil {
					m.creds = upgraded
				}
			}
			m.mu.Unlock()
		}
	}

	tok, err := randomToken(32)
	if err != nil {
		return Session{}, err
	}
	csrf, err := randomToken(24)
	if err != nil {
		return Session{}, err
	}
	now := time.Now()
	sess := Session{
		Token:     tok,
		Username:  username,
		CSRFToken: csrf,
		CreatedAt: now,
		ExpiresAt: now.Add(sessionTTL),
	}

	// Evict expired sessions and cap total entries so long-lived appliances cannot
	// accumulate unbounded session memory.
	m.mu.Lock()
	var oldestTok string
	var oldestAt time.Time
	for k, v := range m.sessions {
		if now.After(v.ExpiresAt) {
			delete(m.sessions, k)
			continue
		}
		if oldestTok == "" || v.CreatedAt.Before(oldestAt) {
			oldestTok = k
			oldestAt = v.CreatedAt
		}
	}
	if len(m.sessions) >= maxActiveSessions && oldestTok != "" {
		delete(m.sessions, oldestTok)
	}
	m.sessions[tok] = sess
	delete(m.rates, ip)
	m.mu.Unlock()
	return sess, nil
}

func (m *Manager) Logout(token string) {
	m.mu.Lock()
	delete(m.sessions, token)
	m.mu.Unlock()
}

func validatePasswordPolicy(pw string) error {
	if len(pw) < 8 || len(pw) > 128 {
		return errors.New("new password must be between 8 and 128 characters")
	}
	if strings.ContainsAny(pw, "\n\r\x00") {
		return errors.New("new password contains forbidden control characters")
	}
	return nil
}

func (m *Manager) ChangePassword(currentPassword, newPassword, keepSessionToken string) error {
	if err := validatePasswordPolicy(newPassword); err != nil {
		return err
	}
	m.mu.RLock()
	username := m.creds.Username
	m.mu.RUnlock()

	if !m.VerifyPassword(username, currentPassword) {
		return errors.New("current password is incorrect")
	}
	next, err := hashPassword(username, newPassword, false)
	if err != nil {
		return err
	}
	m.mu.Lock()
	next.RootPasswordDefault = m.creds.RootPasswordDefault
	if err := config.AtomicWriteJSON(m.path, next, 0600); err != nil {
		m.mu.Unlock()
		return err
	}
	m.creds = next
	// Invalidate all other active sessions on password change
	for tok := range m.sessions {
		if tok != keepSessionToken {
			delete(m.sessions, tok)
		}
	}
	m.mu.Unlock()
	return nil
}

// SetPasswordDirect updates the Web API password directly from the local root CLI (netbee-passwd)
// without requiring the previous password, clearing all active sessions and rate-limit lockouts.
func (m *Manager) SetPasswordDirect(newPassword string) error {
	if err := validatePasswordPolicy(newPassword); err != nil {
		return err
	}
	m.mu.RLock()
	username := m.creds.Username
	m.mu.RUnlock()
	if username == "" {
		username = "admin"
	}
	next, err := hashPassword(username, newPassword, false)
	if err != nil {
		return err
	}
	m.mu.Lock()
	next.RootPasswordDefault = m.creds.RootPasswordDefault
	if err := config.AtomicWriteJSON(m.path, next, 0600); err != nil {
		m.mu.Unlock()
		return err
	}
	m.creds = next
	m.sessions = make(map[string]Session)
	m.rates = make(map[string]rateEntry)
	m.mu.Unlock()
	return nil
}

func (m *Manager) MustChangePassword() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.creds.MustChangePassword
}

func (m *Manager) RootPasswordDefault() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.creds.RootPasswordDefault
}

func (m *Manager) SetRootPasswordDefault(val bool) error {
	m.mu.Lock()
	next := m.creds
	if next.RootPasswordDefault == val {
		m.mu.Unlock()
		return nil
	}
	next.RootPasswordDefault = val
	if err := config.AtomicWriteJSON(m.path, next, 0600); err != nil {
		m.mu.Unlock()
		return err
	}
	m.creds = next
	m.mu.Unlock()
	return nil
}

func (m *Manager) Authenticate(r *http.Request) (Session, bool) {
	sess, _, ok := m.AuthenticateWithSource(r)
	return sess, ok
}

// AuthenticateWithSource validates either an Authorization Bearer token or the
// HttpOnly session cookie and reports the credential source so middleware can
// enforce CSRF tokens specifically on ambient cookie-authenticated mutations.
func (m *Manager) AuthenticateWithSource(r *http.Request) (Session, Source, bool) {
	var token string
	src := SourceNone
	if authHdr := r.Header.Get("Authorization"); authHdr != "" {
		if len(authHdr) > 7 && strings.EqualFold(authHdr[:7], "Bearer ") {
			token = strings.TrimSpace(authHdr[7:])
			src = SourceBearer
		} else {
			return Session{}, SourceNone, false
		}
	} else if c, err := r.Cookie(SessionCookieName); err == nil {
		token = c.Value
		src = SourceCookie
	}
	if token == "" {
		return Session{}, SourceNone, false
	}

	m.mu.RLock()
	sess, ok := m.sessions[token]
	m.mu.RUnlock()
	if !ok || time.Now().After(sess.ExpiresAt) {
		if ok {
			m.Logout(token)
		}
		return Session{}, SourceNone, false
	}
	return sess, src, true
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestI18nLifecycleSecurityAndFallback(t *testing.T) {
	trPack := `{"_meta":{"code":"tr","name":"Turkish","native_name":"Türkçe","dir":"ltr","version":"0.5.0-r1","schema_version":1},"strings":{"login.sign_in":"Giriş Yap","common.save":"Kaydet"}}`
	trSum := sha256.Sum256([]byte(trPack))
	trHash := hex.EncodeToString(trSum[:])

	badXSSPack := `{"_meta":{"code":"de","name":"German","native_name":"Deutsch","dir":"ltr","version":"0.5.0-r1","schema_version":1},"strings":{"login.title":"<script>alert(1)</script>"}}`
	badXSSSum := sha256.Sum256([]byte(badXSSPack))
	badXSSHash := hex.EncodeToString(badXSSSum[:])

	manifest := map[string]any{
		"schema_version": 1,
		"generated_at":   "2026-12-30T15:00:00Z",
		"source_version": "0.5.0",
		"total_keys":     2,
		"languages": []map[string]any{
			{
				"code":            "tr",
				"name":            "Turkish",
				"native_name":     "Türkçe",
				"dir":             "ltr",
				"version":         "0.5.0-r1",
				"translated_keys": 2,
				"coverage":        100,
				"bytes":           len(trPack),
				"sha256":          trHash,
				"file":            "tr.json",
			},
			{
				"code":            "fr",
				"name":            "French",
				"native_name":     "Français",
				"dir":             "ltr",
				"version":         "0.5.0-r1",
				"translated_keys": 2,
				"coverage":        100,
				"bytes":           len(trPack),
				"sha256":          strings.Repeat("0", 64), // deliberate SHA-256 mismatch
				"file":            "fr.json",
			},
			{
				"code":            "de",
				"name":            "German",
				"native_name":     "Deutsch",
				"dir":             "ltr",
				"version":         "0.5.0-r1",
				"translated_keys": 1,
				"coverage":        50,
				"bytes":           len(badXSSPack),
				"sha256":          badXSSHash,
				"file":            "de.json",
			},
			{
				"code":            "ar",
				"name":            "Arabic",
				"native_name":     "العربية",
				"dir":             "rtl",
				"version":         "0.5.0-r1",
				"translated_keys": 2,
				"coverage":        100,
				"bytes":           100,
				"sha256":          trHash,
				"file":            "ar.json",
			},
		},
	}
	manifestBytes, _ := json.Marshal(manifest)

	gh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			w.Write(manifestBytes)
		case "/tr.json":
			w.Write([]byte(trPack))
		case "/fr.json":
			w.Write([]byte(trPack))
		case "/de.json":
			w.Write([]byte(badXSSPack))
		default:
			http.NotFound(w, r)
		}
	}))
	defer gh.Close()

	oldBase, oldDir, oldCli := i18nBaseURL, i18nDirOverride, i18nHTTPClient
	i18nBaseURL = gh.URL
	i18nDirOverride = t.TempDir()
	i18nHTTPClient = func() *http.Client { return gh.Client() }
	defer func() {
		i18nBaseURL, i18nDirOverride, i18nHTTPClient = oldBase, oldDir, oldCli
	}()

	srv, _ := newTestServer(t, "")
	h := srv.Handler()
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"netbee"}`)))
	var lr struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &lr); err != nil || lr.Token == "" {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	// Change default password so all authenticated mutations (including DELETE) are allowed
	pwReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/password", strings.NewReader(`{"current_password":"netbee","new_password":"NewStrongPassword!23"}`))
	pwReq.Header.Set("Authorization", "Bearer "+lr.Token)
	pwRec := httptest.NewRecorder()
	h.ServeHTTP(pwRec, pwReq)
	if pwRec.Code != http.StatusOK {
		t.Fatalf("password change failed: %d %s", pwRec.Code, pwRec.Body.String())
	}
	loginRec2 := httptest.NewRecorder()
	h.ServeHTTP(loginRec2, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"NewStrongPassword!23"}`)))
	_ = json.Unmarshal(loginRec2.Body.Bytes(), &lr)
	token := lr.Token

	// 1. Public GET /api/v1/i18n/active works WITHOUT auth and returns built-in English + ETag
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/i18n/active", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for public i18n/active, got %d", rec.Code)
	}
	etag := rec.Header().Get("ETag")
	if etag == "" || !strings.Contains(rec.Body.String(), `"code":"en"`) {
		t.Fatalf("unexpected default i18n/active: etag=%q body=%s", etag, rec.Body.String())
	}
	// Conditional 304 check
	req304 := httptest.NewRequest(http.MethodGet, "/api/v1/i18n/active", nil)
	req304.Header.Set("If-None-Match", etag)
	rec304 := httptest.NewRecorder()
	h.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified for matching ETag, got %d", rec304.Code)
	}

	// 2. Catalog filters out RTL "ar" and lists valid LTR entries
	catReq := httptest.NewRequest(http.MethodGet, "/api/v1/i18n/catalog", nil)
	catReq.Header.Set("Authorization", "Bearer "+token)
	catRec := httptest.NewRecorder()
	h.ServeHTTP(catRec, catReq)
	if catRec.Code != http.StatusOK || strings.Contains(catRec.Body.String(), `"code":"ar"`) || !strings.Contains(catRec.Body.String(), `"code":"tr"`) {
		t.Fatalf("unexpected catalog response: %d %s", catRec.Code, catRec.Body.String())
	}

	// 3. Reject RTL code & path traversal on install
	for _, badCode := range []string{"ar", "he", "../etc", "en", "english"} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/i18n/install", bytes.NewBufferString(`{"code":"`+badCode+`"}`))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid lang code %q, got %d", badCode, w.Code)
		}
	}

	// 4. Reject SHA-256 mismatch ("fr") and XSS payload ("de")
	reqFR := httptest.NewRequest(http.MethodPost, "/api/v1/i18n/install", bytes.NewBufferString(`{"code":"fr"}`))
	reqFR.Header.Set("Authorization", "Bearer "+token)
	reqFR.Header.Set("Content-Type", "application/json")
	wFR := httptest.NewRecorder()
	h.ServeHTTP(wFR, reqFR)
	if wFR.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on SHA-256 mismatch, got %d %s", wFR.Code, wFR.Body.String())
	}

	reqDE := httptest.NewRequest(http.MethodPost, "/api/v1/i18n/install", bytes.NewBufferString(`{"code":"de"}`))
	reqDE.Header.Set("Authorization", "Bearer "+token)
	reqDE.Header.Set("Content-Type", "application/json")
	wDE := httptest.NewRecorder()
	h.ServeHTTP(wDE, reqDE)
	if wDE.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on XSS payload in pack, got %d %s", wDE.Code, wDE.Body.String())
	}

	// 5. Install valid Turkish ("tr") pack & activate -> public /i18n/active serves Turkish strings
	reqTR := httptest.NewRequest(http.MethodPost, "/api/v1/i18n/install", bytes.NewBufferString(`{"code":"tr","activate":true}`))
	reqTR.Header.Set("Authorization", "Bearer "+token)
	reqTR.Header.Set("Content-Type", "application/json")
	wTR := httptest.NewRecorder()
	h.ServeHTTP(wTR, reqTR)
	if wTR.Code != http.StatusOK || !strings.Contains(wTR.Body.String(), `"activated":true`) {
		t.Fatalf("expected 200 installing tr, got %d %s", wTR.Code, wTR.Body.String())
	}

	actTR := httptest.NewRecorder()
	h.ServeHTTP(actTR, httptest.NewRequest(http.MethodGet, "/api/v1/i18n/active", nil))
	if actTR.Code != http.StatusOK || !strings.Contains(actTR.Body.String(), `"Giriş Yap"`) {
		t.Fatalf("expected Turkish active strings, got %d %s", actTR.Code, actTR.Body.String())
	}

	// 6. Delete active pack -> cleanly reverts router language to built-in English
	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/i18n/pack/tr", nil)
	delReq.Header.Set("Authorization", "Bearer "+token)
	delRec := httptest.NewRecorder()
	h.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK || !strings.Contains(delRec.Body.String(), `"reverted_to_english":true`) {
		t.Fatalf("expected clean revert to English on delete, got %d %s", delRec.Code, delRec.Body.String())
	}

	// 7. Built-in English cannot be deleted
	delEN := httptest.NewRequest(http.MethodDelete, "/api/v1/i18n/pack/en", nil)
	delEN.Header.Set("Authorization", "Bearer "+token)
	delENRec := httptest.NewRecorder()
	h.ServeHTTP(delENRec, delEN)
	if delENRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 deleting built-in en, got %d", delENRec.Code)
	}
}

func TestI18nRealRepoPacks(t *testing.T) {
	// Locate repository root i18n/ directory relative to internal/api
	repoI18nDir := filepath.Join("..", "..", "..", "..", "..", "..", "i18n")
	manPath := filepath.Join(repoI18nDir, "manifest.json")
	manBytes, err := os.ReadFile(manPath)
	if err != nil {
		if os.IsNotExist(err) {
			t.Skip("repo i18n/manifest.json not present in isolated build context")
		}
		t.Fatalf("read manifest: %v", err)
	}
	var man I18nManifest
	if err := json.Unmarshal(manBytes, &man); err != nil {
		t.Fatalf("parse manifest: %v", err)
	}
	if man.SchemaVersion != 1 || len(man.Languages) == 0 {
		t.Fatalf("unexpected manifest schema=%d langs=%d", man.SchemaVersion, len(man.Languages))
	}
	for _, entry := range man.Languages {
		if !ValidLangCode(entry.Code) {
			t.Fatalf("invalid lang code in manifest: %q", entry.Code)
		}
		if entry.Dir != "ltr" {
			t.Fatalf("non-LTR dir in manifest for %s: %q", entry.Code, entry.Dir)
		}
		raw, err := os.ReadFile(filepath.Join(repoI18nDir, entry.File))
		if err != nil {
			t.Fatalf("read pack %s: %v", entry.File, err)
		}
		sum := sha256.Sum256(raw)
		if got := hex.EncodeToString(sum[:]); !strings.EqualFold(got, entry.SHA256) {
			t.Fatalf("sha256 mismatch for %s: got %s want %s", entry.File, got, entry.SHA256)
		}
		pack, err := ValidateI18nPack(raw, entry.Code)
		if err != nil {
			t.Fatalf("ValidateI18nPack(%s) failed: %v", entry.File, err)
		}
		if len(pack.Strings) < 2000 {
			t.Fatalf("expected full catalog in %s, got only %d strings", entry.File, len(pack.Strings))
		}
	}
}

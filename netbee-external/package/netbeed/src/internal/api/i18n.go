// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)
//
// On-demand LTR language pack manager for Hive Web UI.
// Built-in English ("en") requires zero disk space or internet access; optional
// LTR language packs are fetched from GitHub over verified HTTPS (reusing the
// IP-pinned anti-SSRF OTA transport), SHA-256 verified, schema-checked, and
// persisted under /data/i18n/ so they survive RAUC A/B OTA updates.

package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/yalcer/netbee/netbeed/internal/config"
)

const (
	defaultI18nBaseURL   = "https://raw.githubusercontent.com/yalcer/NetBee/main/i18n"
	defaultI18nDataDir   = "/data/i18n"
	fallbackI18nDataDir  = "/var/lib/netbee/i18n"
	maxI18nManifestBytes = 256 << 10 // 256 KiB
	maxI18nPackBytes     = 512 << 10 // 512 KiB per language pack
	maxI18nTotalBytes    = 16 << 20  // 16 MiB total quota across all installed packs
	maxI18nKeys          = 5000
	maxI18nKeyLen        = 128
	maxI18nValBytes      = 1024
	i18nCatalogCacheTTL  = 10 * time.Minute
	i18nHTTPTimeout      = 15 * time.Second
)

var (
	i18nBaseURL    = defaultI18nBaseURL
	i18nDirOverride = "" // non-empty in tests
	i18nHTTPClient func() *http.Client

	reLangCode = regexp.MustCompile(`^[a-z]{2}(-[A-Z]{2})?$`)
	reI18nKey  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	reI18nXSS  = regexp.MustCompile(`(?i)<\s*script|javascript:|<\s*iframe|\bon[a-z]+\s*=`)

	// NetBee Hive supports LTR languages only; reject RTL language codes at the API boundary.
	disallowedRTLLangs = map[string]bool{
		"ar": true, "he": true, "fa": true, "ur": true,
		"ps": true, "sd": true, "ug": true, "yi": true, "dv": true,
	}
)

type I18nMeta struct {
	Code          string `json:"code"`
	Name          string `json:"name"`
	NativeName    string `json:"native_name"`
	Dir           string `json:"dir,omitempty"`
	Version       string `json:"version"`
	SchemaVersion int    `json:"schema_version"`
}

type I18nPack struct {
	Meta    I18nMeta          `json:"_meta"`
	Strings map[string]string `json:"strings"`
}

type I18nManifestEntry struct {
	Code           string   `json:"code"`
	Name           string   `json:"name"`
	NativeName     string   `json:"native_name"`
	Dir            string   `json:"dir"`
	Version        string   `json:"version"`
	MinOSVersion   string   `json:"min_os_version,omitempty"`
	TranslatedKeys int      `json:"translated_keys"`
	Coverage       int      `json:"coverage"`
	Bytes          int64    `json:"bytes"`
	SHA256         string   `json:"sha256"`
	File           string   `json:"file"`
	Authors        []string `json:"authors,omitempty"`
}

type I18nManifest struct {
	SchemaVersion int                 `json:"schema_version"`
	GeneratedAt   string              `json:"generated_at"`
	SourceVersion string              `json:"source_version"`
	TotalKeys     int                 `json:"total_keys"`
	Languages     []I18nManifestEntry `json:"languages"`
}

type I18nInstalledInfo struct {
	Code       string `json:"code"`
	Name       string `json:"name"`
	NativeName string `json:"native_name"`
	Version    string `json:"version"`
	BuiltIn    bool   `json:"built_in"`
	Active     bool   `json:"active"`
	Bytes      int64  `json:"bytes"`
	KeyCount   int    `json:"key_count"`
	SHA256     string `json:"sha256,omitempty"`
	UpdatedAt  string `json:"updated_at,omitempty"`
}

type i18nManager struct {
	mu           sync.Mutex
	cachedMan    *I18nManifest
	cachedManAt  time.Time
}

func newI18nManager() *i18nManager {
	return &i18nManager{}
}

// ValidLangCode enforces canonical BCP-47 LTR language codes (e.g. "en", "tr", "pt-BR")
// and blocks path traversal or unsupported RTL scripts.
func ValidLangCode(code string) bool {
	if !reLangCode.MatchString(code) {
		return false
	}
	base := code
	if idx := strings.IndexByte(code, '-'); idx != -1 {
		base = code[:idx]
	}
	return !disallowedRTLLangs[base]
}

func resolveI18nDir() string {
	if i18nDirOverride != "" {
		return i18nDirOverride
	}
	if fi, err := os.Stat("/data"); err == nil && fi.IsDir() {
		return defaultI18nDataDir
	}
	return fallbackI18nDataDir
}

func i18nPackPath(dir, code string) (string, error) {
	if !ValidLangCode(code) || code == "en" {
		return "", fmt.Errorf("invalid language pack code %q", code)
	}
	return filepath.Join(dir, code+".json"), nil
}

func getI18nClient() *http.Client {
	if i18nHTTPClient != nil {
		return i18nHTTPClient()
	}
	return newOTADownloadClient()
}

// ValidateI18nPack enforces strict schema, size, key/value bounds, UTF-8 validity,
// LTR-only direction, and XSS-pattern rejection on downloaded language packs.
func ValidateI18nPack(raw []byte, expectedCode string) (*I18nPack, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("language pack is empty")
	}
	if len(raw) > maxI18nPackBytes {
		return nil, fmt.Errorf("language pack exceeds %d KiB limit", maxI18nPackBytes>>10)
	}
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("language pack is not valid UTF-8")
	}
	var pack I18nPack
	if err := json.Unmarshal(raw, &pack); err != nil {
		return nil, fmt.Errorf("malformed language pack JSON: %w", err)
	}
	if pack.Meta.SchemaVersion != 1 {
		return nil, fmt.Errorf("unsupported language pack schema_version %d", pack.Meta.SchemaVersion)
	}
	if !ValidLangCode(pack.Meta.Code) || (expectedCode != "" && pack.Meta.Code != expectedCode) {
		return nil, fmt.Errorf("language pack code mismatch (%q != %q)", pack.Meta.Code, expectedCode)
	}
	if pack.Meta.Dir != "" && !strings.EqualFold(pack.Meta.Dir, "ltr") {
		return nil, fmt.Errorf("unsupported text direction %q (only LTR is supported)", pack.Meta.Dir)
	}
	if strings.TrimSpace(pack.Meta.Name) == "" || strings.TrimSpace(pack.Meta.NativeName) == "" {
		return nil, fmt.Errorf("language pack missing name or native_name metadata")
	}
	if len(pack.Strings) == 0 {
		return nil, fmt.Errorf("language pack contains no translation strings")
	}
	if len(pack.Strings) > maxI18nKeys {
		return nil, fmt.Errorf("language pack exceeds %d key limit", maxI18nKeys)
	}
	for k, v := range pack.Strings {
		if len(k) == 0 || len(k) > maxI18nKeyLen || !reI18nKey.MatchString(k) {
			return nil, fmt.Errorf("invalid translation key %q", k)
		}
		if len(v) > maxI18nValBytes {
			return nil, fmt.Errorf("translation value for %q exceeds %d bytes", k, maxI18nValBytes)
		}
		if strings.ContainsRune(v, '\x00') || reI18nXSS.MatchString(v) {
			return nil, fmt.Errorf("translation value for %q contains disallowed content", k)
		}
		for _, r := range v {
			if r < 0x20 && r != '\n' && r != '\t' {
				return nil, fmt.Errorf("translation value for %q contains control characters", k)
			}
		}
	}
	return &pack, nil
}

func fetchI18nBytes(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	// Skip public-IP check only when tests inject a custom loopback HTTP client
	if i18nHTTPClient == nil {
		if _, err := ValidateOTAURL(rawURL); err != nil {
			return nil, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "NetBee-Hive-i18n/1.0")
	req.Header.Set("Accept", "application/json")

	resp, err := getI18nClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("remote catalog returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("remote payload exceeds %d KiB limit", maxBytes>>10)
	}
	return body, nil
}

func (m *i18nManager) getManifest(ctx context.Context, forceRefresh bool) (*I18nManifest, error) {
	m.mu.Lock()
	if !forceRefresh && m.cachedMan != nil && time.Since(m.cachedManAt) < i18nCatalogCacheTTL {
		cp := *m.cachedMan
		cp.Languages = append([]I18nManifestEntry(nil), m.cachedMan.Languages...)
		m.mu.Unlock()
		return &cp, nil
	}
	m.mu.Unlock()

	manURL := strings.TrimRight(i18nBaseURL, "/") + "/manifest.json"
	raw, err := fetchI18nBytes(ctx, manURL, maxI18nManifestBytes)
	if err != nil {
		return nil, err
	}
	var man I18nManifest
	if err := json.Unmarshal(raw, &man); err != nil {
		return nil, fmt.Errorf("invalid manifest JSON: %w", err)
	}
	if man.SchemaVersion != 1 {
		return nil, fmt.Errorf("unsupported manifest schema_version %d", man.SchemaVersion)
	}

	// Filter strictly to valid LTR entries with valid SHA-256 and safe filenames
	clean := make([]I18nManifestEntry, 0, len(man.Languages))
	for _, entry := range man.Languages {
		if !ValidLangCode(entry.Code) || entry.Code == "en" {
			continue
		}
		if entry.Dir != "" && !strings.EqualFold(entry.Dir, "ltr") {
			continue
		}
		if entry.File != entry.Code+".json" {
			continue
		}
		if len(entry.SHA256) != 64 {
			continue
		}
		if _, err := hex.DecodeString(entry.SHA256); err != nil {
			continue
		}
		clean = append(clean, entry)
	}
	man.Languages = clean

	m.mu.Lock()
	m.cachedMan = &man
	m.cachedManAt = time.Now()
	cp := man
	cp.Languages = append([]I18nManifestEntry(nil), man.Languages...)
	m.mu.Unlock()
	return &cp, nil
}

func listInstalledI18nPacks(dir, activeCode, osVersion string) []I18nInstalledInfo {
	out := []I18nInstalledInfo{
		{
			Code:       "en",
			Name:       "English",
			NativeName: "English",
			Version:    osVersion,
			BuiltIn:    true,
			Active:     activeCode == "" || activeCode == "en",
		},
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	var extra []I18nInstalledInfo
	for _, de := range entries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		code := strings.TrimSuffix(de.Name(), ".json")
		if !ValidLangCode(code) || code == "en" {
			continue
		}
		fullPath := filepath.Join(dir, de.Name())
		raw, rErr := os.ReadFile(fullPath)
		if rErr != nil {
			continue
		}
		pack, vErr := ValidateI18nPack(raw, code)
		if vErr != nil {
			continue
		}
		sum := sha256.Sum256(raw)
		modTime := ""
		if fi, sErr := de.Info(); sErr == nil {
			modTime = fi.ModTime().UTC().Format(time.RFC3339)
		}
		extra = append(extra, I18nInstalledInfo{
			Code:       code,
			Name:       pack.Meta.Name,
			NativeName: pack.Meta.NativeName,
			Version:    pack.Meta.Version,
			BuiltIn:    false,
			Active:     activeCode == code,
			Bytes:      int64(len(raw)),
			KeyCount:   len(pack.Strings),
			SHA256:     hex.EncodeToString(sum[:]),
			UpdatedAt:  modTime,
		})
	}
	sort.Slice(extra, func(i, j int) bool { return extra[i].Code < extra[j].Code })
	return append(out, extra...)
}

func totalI18nDirBytes(dir, excludeFile string) int64 {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	var total int64
	for _, de := range entries {
		if de.IsDir() || de.Name() == excludeFile {
			continue
		}
		if fi, err := de.Info(); err == nil {
			total += fi.Size()
		}
	}
	return total
}

func (s *Server) activeLanguageCode() string {
	code := strings.TrimSpace(s.Store.Get().UI.Language)
	if code == "" || code == "en" || !ValidLangCode(code) {
		return "en"
	}
	return code
}

// handleI18nActive is intentionally public (unauthenticated) so the Hive Login
// screen and first-boot Setup Wizard render in the router's selected language.
func (s *Server) handleI18nActive(w http.ResponseWriter, r *http.Request) {
	code := s.activeLanguageCode()
	dir := resolveI18nDir()
	installed := listInstalledI18nPacks(dir, code, s.Version)
	installedCodes := make([]map[string]string, 0, len(installed))
	for _, p := range installed {
		installedCodes = append(installedCodes, map[string]string{
			"code":        p.Code,
			"name":        p.Name,
			"native_name": p.NativeName,
		})
	}

	if code == "en" {
		etag := fmt.Sprintf(`"en-%s-%d"`, s.Version, len(installed))
		w.Header().Set("ETag", etag)
		w.Header().Set("Cache-Control", "no-cache")
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"code":       "en",
			"name":       "English",
			"native_name": "English",
			"dir":        "ltr",
			"version":    s.Version,
			"etag":       etag,
			"installed":  installedCodes,
			"strings":    map[string]string{},
		})
		return
	}

	packPath, err := i18nPackPath(dir, code)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"code":        "en",
			"name":        "English",
			"native_name": "English",
			"dir":         "ltr",
			"version":     s.Version,
			"installed":   installedCodes,
			"strings":     map[string]string{},
		})
		return
	}

	raw, err := os.ReadFile(packPath)
	if err != nil {
		// Graceful fallback to English if a language pack was deleted or restored from backup without file
		writeJSON(w, http.StatusOK, map[string]any{
			"code":           "en",
			"requested_code": code,
			"missing_pack":   true,
			"name":           "English",
			"native_name":    "English",
			"dir":            "ltr",
			"version":        s.Version,
			"installed":      installedCodes,
			"strings":        map[string]string{},
		})
		return
	}
	pack, err := ValidateI18nPack(raw, code)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"code":        "en",
			"name":        "English",
			"native_name": "English",
			"dir":         "ltr",
			"version":     s.Version,
			"installed":   installedCodes,
			"strings":     map[string]string{},
		})
		return
	}

	sum := sha256.Sum256(raw)
	etag := fmt.Sprintf(`"%s-%s-%d"`, code, hex.EncodeToString(sum[:8]), len(installed))
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "no-cache")
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code":        pack.Meta.Code,
		"name":        pack.Meta.Name,
		"native_name": pack.Meta.NativeName,
		"dir":         "ltr",
		"version":     pack.Meta.Version,
		"etag":        etag,
		"installed":   installedCodes,
		"strings":     pack.Strings,
	})
}

func (s *Server) handleI18nInstalled(w http.ResponseWriter, r *http.Request) {
	active := s.activeLanguageCode()
	dir := resolveI18nDir()
	installed := listInstalledI18nPacks(dir, active, s.Version)
	writeJSON(w, http.StatusOK, map[string]any{
		"active":    active,
		"installed": installed,
		"languages": installed,
	})
}

func (s *Server) handleI18nCatalog(w http.ResponseWriter, r *http.Request) {
	active := s.activeLanguageCode()
	dir := resolveI18nDir()
	installed := listInstalledI18nPacks(dir, active, s.Version)
	instMap := make(map[string]I18nInstalledInfo, len(installed))
	for _, p := range installed {
		instMap[p.Code] = p
	}

	forceRefresh := r.URL.Query().Get("refresh") == "1" || r.URL.Query().Get("refresh") == "true"
	ctx, cancel := context.WithTimeout(r.Context(), i18nHTTPTimeout)
	defer cancel()

	man, err := s.i18n.getManifest(ctx, forceRefresh)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"active":    active,
			"offline":   true,
			"error":     sanitizeNetErr(err).Error(),
			"installed": installed,
			"available": []any{},
		})
		return
	}

	available := make([]map[string]any, 0, len(man.Languages))
	for _, entry := range man.Languages {
		inst, isInstalled := instMap[entry.Code]
		updateAvail := isInstalled && (inst.SHA256 != strings.ToLower(entry.SHA256))
		available = append(available, map[string]any{
			"code":              entry.Code,
			"name":              entry.Name,
			"native_name":       entry.NativeName,
			"dir":               "ltr",
			"version":           entry.Version,
			"min_os_version":    entry.MinOSVersion,
			"translated_keys":   entry.TranslatedKeys,
			"total_keys":        man.TotalKeys,
			"coverage":          entry.Coverage,
			"bytes":             entry.Bytes,
			"sha256":            strings.ToLower(entry.SHA256),
			"authors":           entry.Authors,
			"installed":         isInstalled,
			"active":            active == entry.Code,
			"installed_version": inst.Version,
			"update_available":  updateAvail,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"active":         active,
		"offline":        false,
		"source_version": man.SourceVersion,
		"generated_at":   man.GeneratedAt,
		"total_keys":     man.TotalKeys,
		"installed":      installed,
		"available":      available,
	})
}

func (s *Server) handleI18nInstall(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code     string `json:"code"`
		Activate *bool  `json:"activate"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	code := strings.TrimSpace(req.Code)
	if !ValidLangCode(code) || code == "en" {
		writeErr(w, http.StatusBadRequest, "unsupported or invalid LTR language code")
		return
	}
	activate := req.Activate == nil || *req.Activate

	ctx, cancel := context.WithTimeout(r.Context(), i18nHTTPTimeout)
	defer cancel()

	// Refresh manifest on install so we verify against the latest canonical SHA-256
	man, err := s.i18n.getManifest(ctx, true)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "failed to fetch GitHub language catalog: "+sanitizeNetErr(err).Error())
		return
	}
	var target *I18nManifestEntry
	for i := range man.Languages {
		if man.Languages[i].Code == code {
			target = &man.Languages[i]
			break
		}
	}
	if target == nil {
		writeErr(w, http.StatusNotFound, fmt.Sprintf("language %q is not available in the catalog", code))
		return
	}

	packURL := strings.TrimRight(i18nBaseURL, "/") + "/" + target.File
	raw, err := fetchI18nBytes(ctx, packURL, maxI18nPackBytes)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "failed to download language pack: "+sanitizeNetErr(err).Error())
		return
	}

	// Verify cryptographic SHA-256 digest against manifest before parsing or persisting
	sum := sha256.Sum256(raw)
	gotHash := hex.EncodeToString(sum[:])
	if !strings.EqualFold(gotHash, target.SHA256) {
		writeErr(w, http.StatusBadGateway, "language pack SHA-256 integrity verification failed")
		return
	}

	pack, err := ValidateI18nPack(raw, code)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	s.i18n.mu.Lock()
	defer s.i18n.mu.Unlock()

	dir := resolveI18nDir()
	if err := os.MkdirAll(dir, 0755); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to prepare i18n storage directory")
		return
	}
	if totalI18nDirBytes(dir, code+".json")+int64(len(raw)) > maxI18nTotalBytes {
		writeErr(w, http.StatusInsufficientStorage, "language pack storage quota (16 MiB) exceeded")
		return
	}
	dest, err := i18nPackPath(dir, code)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := config.AtomicWriteFile(dest, raw, 0644); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to save language pack: "+err.Error())
		return
	}

	if activate {
		if err := s.Store.Update(func(st *config.State) error {
			st.UI.Language = code
			return nil
		}); err != nil {
			writeErr(w, http.StatusInternalServerError, "language pack saved, but failed activating in state: "+err.Error())
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"code":        pack.Meta.Code,
		"name":        pack.Meta.Name,
		"native_name": pack.Meta.NativeName,
		"version":     pack.Meta.Version,
		"bytes":       len(raw),
		"key_count":   len(pack.Strings),
		"activated":   activate,
	})
}

func (s *Server) handleI18nSetActive(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	code := strings.TrimSpace(req.Code)
	if !ValidLangCode(code) {
		writeErr(w, http.StatusBadRequest, "invalid LTR language code")
		return
	}
	if code != "en" {
		dir := resolveI18nDir()
		packPath, err := i18nPackPath(dir, code)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		raw, err := os.ReadFile(packPath)
		if err != nil {
			writeErr(w, http.StatusNotFound, fmt.Sprintf("language pack %q is not installed; download it first", code))
			return
		}
		if _, err := ValidateI18nPack(raw, code); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, "installed language pack is invalid: "+err.Error())
			return
		}
	}

	if err := s.Store.Update(func(st *config.State) error {
		st.UI.Language = code
		return nil
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "active": code})
}

func (s *Server) handleI18nDeletePack(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimSpace(r.PathValue("code"))
	if code == "en" {
		writeErr(w, http.StatusBadRequest, "built-in English language cannot be removed")
		return
	}
	if !ValidLangCode(code) {
		writeErr(w, http.StatusBadRequest, "invalid language code")
		return
	}

	s.i18n.mu.Lock()
	defer s.i18n.mu.Unlock()

	dir := resolveI18nDir()
	packPath, err := i18nPackPath(dir, code)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := os.Remove(packPath); err != nil && !os.IsNotExist(err) {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	reverted := false
	if s.activeLanguageCode() == code {
		reverted = true
		_ = s.Store.Update(func(st *config.State) error {
			st.UI.Language = "en"
			return nil
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                  true,
		"removed":             code,
		"reverted_to_english": reverted,
		"active":              s.activeLanguageCode(),
	})
}

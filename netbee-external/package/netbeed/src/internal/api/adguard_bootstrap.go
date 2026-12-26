// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

package api

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"

	"github.com/yalcer/netbee/netbeed/internal/auth"
	"github.com/yalcer/netbee/netbeed/internal/config"
)

// EnsureAdGuardInternalAuth replaces the factory-default loopback AdGuardHome
// API password ("netbee") with a unique cryptographically random per-device
// secret on first boot, updating both AdGuardHome.yaml (bcrypt $2b$10$) and
// netbeed.json (0600). Custom user-configured credentials are never overwritten.
func EnsureAdGuardInternalAuth(cfgPath string, cfg *config.RuntimeConfig, agYAMLPath string) (bool, error) {
	if cfg == nil || (cfg.AdGuardPass != "" && cfg.AdGuardPass != "netbee") {
		return false, nil
	}
	rawYAML, err := os.ReadFile(agYAMLPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}

	lines := strings.Split(string(rawYAML), "\n")
	inUsers := false
	pwLineIdx := -1
	existingHash := ""
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !inUsers {
			if trimmed == "users:" {
				inUsers = true
			}
			continue
		}
		// Exit users block on next top-level YAML key
		if line != "" && line[0] != ' ' && line[0] != '\t' && line[0] != '-' && line[0] != '#' {
			break
		}
		if strings.HasPrefix(trimmed, "password:") {
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, "password:"))
			val = strings.Trim(val, `"'`)
			pwLineIdx = i
			existingHash = val
			break
		}
	}
	if pwLineIdx < 0 || !auth.BcryptVerify(existingHash, "netbee") {
		return false, nil
	}

	var rnd [24]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return false, err
	}
	secret := base64.RawURLEncoding.EncodeToString(rnd[:])
	newHash, err := auth.BcryptHash(secret, 10)
	if err != nil {
		return false, err
	}

	indent := lines[pwLineIdx][:len(lines[pwLineIdx])-len(strings.TrimLeft(lines[pwLineIdx], " \t"))]
	lines[pwLineIdx] = indent + "password: " + newHash
	if err := config.AtomicWriteFile(agYAMLPath, []byte(strings.Join(lines, "\n")), 0600); err != nil {
		return false, err
	}

	// Persist rotated password into netbeed.json while preserving any existing keys.
	cfgMap := map[string]any{}
	if rawCfg, rErr := os.ReadFile(cfgPath); rErr == nil {
		_ = json.Unmarshal(rawCfg, &cfgMap)
	}
	cfgMap["adguard_pass"] = secret
	if err := config.AtomicWriteJSON(cfgPath, cfgMap, 0600); err != nil {
		return false, err
	}
	cfg.AdGuardPass = secret
	return true, nil
}

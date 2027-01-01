// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2027 Y.A.C. (yalcer)
// Project: NetBeeRF (https://github.com/yalcer/NetBee)

package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadRuntimeConfigDefaultsAndOverrides(t *testing.T) {
	dir := t.TempDir()

	// Missing config falls back cleanly to defaults
	cfg, err := LoadRuntimeConfig(filepath.Join(dir, "nonexistent.json"))
	if err != nil {
		t.Fatalf("missing config returned error: %v", err)
	}
	if cfg.HTTPSAddr != ":443" || cfg.DNSSocketPath != "/run/netbee-dnsd.sock" || cfg.DHCPSocketPath != "/run/netbee-dhcpd.sock" || cfg.RollbackSeconds != 60 {
		t.Fatalf("unexpected default runtime config: %+v", cfg)
	}

	// Partial JSON normalizes empty paths and non-positive rollback seconds
	customPath := filepath.Join(dir, "netbeed.json")
	if err := os.WriteFile(customPath, []byte(`{"https_addr":":8443","rollback_seconds":0}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg2, err := LoadRuntimeConfig(customPath)
	if err != nil {
		t.Fatalf("LoadRuntimeConfig failed: %v", err)
	}
	if cfg2.HTTPSAddr != ":8443" || cfg2.RollbackSeconds != 60 || cfg2.SQMConfPath != "/etc/netbee/sqm.conf" {
		t.Fatalf("unexpected normalized runtime config: %+v", cfg2)
	}

	// Invalid JSON returns error
	badPath := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(badPath, []byte(`{invalid`), 0600)
	if _, err := LoadRuntimeConfig(badPath); err == nil {
		t.Fatalf("expected error on invalid JSON")
	}

	// Sensitive web_dir overrides must be rejected to prevent exposing /etc/netbee or /data
	for _, badDir := range []string{"/", "/etc", "/etc/netbee", "/data/etc/netbee", "/root", "/var/lib", "relative/web"} {
		evilPath := filepath.Join(dir, "evil-webdir.json")
		_ = os.WriteFile(evilPath, []byte(`{"web_dir":"`+badDir+`"}`), 0600)
		if _, err := LoadRuntimeConfig(evilPath); err == nil {
			t.Fatalf("expected LoadRuntimeConfig to reject dangerous web_dir %q", badDir)
		}
	}
	if err := ValidateWebDir("/usr/share/netbee/web"); err != nil {
		t.Fatalf("expected /usr/share/netbee/web to be valid: %v", err)
	}
}

func TestStoreCRUDDeepCopyIsolationAndReload(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")

	st, err := NewStore(statePath)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	def := st.Get()
	if def.LAN.IP != "192.168.10.1" || def.WAN.Interface != "eth1" || !def.Firewall.FlowOffload {
		t.Fatalf("unexpected default state: %+v", def)
	}

	// Mutating returned snapshot must NOT mutate internal store
	def.LAN.IP = "10.0.0.1"
	def.InterfaceLabels["eth0"] = "MUTATED"
	if st.Get().LAN.IP != "192.168.10.1" || st.Get().InterfaceLabels["eth0"] != "" {
		t.Fatalf("Get() snapshot leaked internal store reference")
	}

	// Update persists atomically with 0600 mode and clears transient HasPSK flag
	err = st.Update(func(s *State) error {
		s.WAN.Mode = "ont_vlan"
		s.WAN.MTU = 0 // should normalize to 1492
		s.Firewall.CustomRules = append(s.Firewall.CustomRules, FirewallRule{
			ID:       "r1",
			Name:     "Block Test",
			Enabled:  true,
			Chain:    "output",
			Action:   "drop",
			Protocol: "any",
			DstAddr:  "198.51.100.77",
			Weekdays: []string{"Monday"},
		})
		s.WireGuard.Peers = append(s.WireGuard.Peers, WireGuardPeer{
			ID:           "p1",
			Name:         "Phone",
			PublicKey:    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			PresharedKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
			HasPSK:       true,
			AllowedIPs:   "10.66.66.2/32",
			Enabled:      true,
		})
		return nil
	})
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	info, err := os.Stat(statePath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("state.json permissions = %v (err=%v), want 0600", info.Mode().Perm(), err)
	}

	cur := st.Get()
	if !cur.WAN.VLANEnabled || cur.WAN.MTU != 1492 {
		t.Fatalf("expected ont_vlan normalization (VLANEnabled=true, MTU=1492), got %+v", cur.WAN)
	}
	if len(cur.WireGuard.Peers) != 1 || cur.WireGuard.Peers[0].HasPSK {
		t.Fatalf("expected HasPSK normalized to false in stored state")
	}

	// Failed Update callback must leave state untouched
	err = st.Update(func(s *State) error {
		s.LAN.IP = "192.168.99.1"
		return errors.New("abort update")
	})
	if err == nil {
		t.Fatalf("expected error from failing Update")
	}
	if st.Get().LAN.IP != "192.168.10.1" {
		t.Fatalf("failed Update mutated store state")
	}

	// External revert on disk + Reload() restores reverted state
	if err := st.ResetToDefaults(); err != nil {
		t.Fatalf("ResetToDefaults failed: %v", err)
	}
	if len(st.Get().Firewall.CustomRules) != 0 {
		t.Fatalf("ResetToDefaults did not clear custom rules")
	}
	if err := AtomicWriteJSON(statePath, cur, 0600); err != nil {
		t.Fatalf("AtomicWriteJSON failed: %v", err)
	}
	if err := st.Reload(); err != nil {
		t.Fatalf("Reload failed: %v", err)
	}
	if len(st.Get().Firewall.CustomRules) != 1 || st.Get().Firewall.CustomRules[0].DstAddr != "198.51.100.77" {
		t.Fatalf("Reload did not pick up on-disk state")
	}
}

func TestDisabledServicesPersistsEmptyAcrossReloadAndLegacyMigration(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")

	// 1. Fresh store defaults to dropbear disabled
	st, err := NewStore(statePath)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	if got := st.Get().DisabledServices; len(got) != 1 || got[0] != "dropbear" {
		t.Fatalf("expected default DisabledServices=[dropbear], got %v", got)
	}

	// 2. Enabling dropbear clears DisabledServices to [] and MUST persist as explicit empty array
	if err := st.Update(func(s *State) error {
		s.DisabledServices = []string{}
		return nil
	}); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	reloaded, err := NewStore(statePath)
	if err != nil {
		t.Fatalf("reloaded NewStore failed: %v", err)
	}
	if got := reloaded.Get().DisabledServices; len(got) != 0 {
		t.Fatalf("enabled dropbear reverted after reload: DisabledServices=%v", got)
	}

	// 3. Re-disabling dropbear persists ["dropbear"] cleanly
	if err := reloaded.Update(func(s *State) error {
		s.DisabledServices = []string{"dropbear"}
		return nil
	}); err != nil {
		t.Fatalf("Update disable failed: %v", err)
	}
	reloaded2, err := NewStore(statePath)
	if err != nil {
		t.Fatalf("reloaded2 NewStore failed: %v", err)
	}
	if got := reloaded2.Get().DisabledServices; len(got) != 1 || got[0] != "dropbear" {
		t.Fatalf("expected DisabledServices=[dropbear], got %v", got)
	}

	// 4. Legacy state.json omitting disabled_services preserves enabled dropbear if S50dropbear exists
	legacyPath := filepath.Join(dir, "legacy-state.json")
	if err := os.WriteFile(legacyPath, []byte(`{"lan":{"ip":"192.168.10.1"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	fakeInit := filepath.Join(dir, "S50dropbear")
	if err := os.WriteFile(fakeInit, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	origInit := dropbearEnabledInitPath
	dropbearEnabledInitPath = fakeInit
	defer func() { dropbearEnabledInitPath = origInit }()

	legacyStore, err := NewStore(legacyPath)
	if err != nil {
		t.Fatalf("legacy NewStore failed: %v", err)
	}
	if got := legacyStore.Get().DisabledServices; len(got) != 0 {
		t.Fatalf("expected legacy migration with S50dropbear to keep dropbear enabled, got %v", got)
	}
}

func TestLegacyCronMigrationToWaggleRules(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	raw := `{
  "cron_jobs": [
    {"id":"c1","name":"Nightly Reboot","schedule":"0 4 * * *","action":"reboot","enabled":true},
    {"id":"c2","name":"Restart DNS","schedule":"30 3 * * *","action":"service_restart","target":"netbee-dnsd","enabled":true},
    {"id":"c3","name":"My Hook","schedule":"*/15 * * * *","action":"custom_script","script":"#!/bin/sh\necho ok\n","enabled":false}
  ]
}`
	if err := os.WriteFile(statePath, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	st, err := NewStore(statePath)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	snap := st.Get()
	if len(snap.CronJobs) != 0 {
		t.Fatalf("expected legacy CronJobs cleared after migration, got %d", len(snap.CronJobs))
	}
	if len(snap.WaggleRules) != 3 {
		t.Fatalf("expected 3 migrated WaggleRules, got %d", len(snap.WaggleRules))
	}
	if snap.WaggleRules[0].Trigger.Type != "schedule.cron" || snap.WaggleRules[0].Trigger.Params["cron"] != "0 4 * * *" || snap.WaggleRules[0].Actions[0].Type != "system.reboot" {
		t.Fatalf("unexpected migrated rule[0]: %+v", snap.WaggleRules[0])
	}
	if snap.WaggleRules[1].Actions[0].Type != "service.action" || snap.WaggleRules[1].Actions[0].Params["service"] != "netbee-dnsd" {
		t.Fatalf("unexpected migrated rule[1]: %+v", snap.WaggleRules[1])
	}
	if snap.WaggleRules[2].Enabled || snap.WaggleRules[2].Actions[0].Type != "script.shell" || snap.WaggleRules[2].Actions[0].Params["script"] == "" {
		t.Fatalf("unexpected migrated rule[2]: %+v", snap.WaggleRules[2])
	}
}

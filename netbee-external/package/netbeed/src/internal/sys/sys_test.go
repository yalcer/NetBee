// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

package sys

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidatorsStrictSecurityGuards(t *testing.T) {
	// Interfaces
	for _, good := range []string{"eth0", "eth1.35", "wg0", "ppp0", "ifb4eth1"} {
		if !ValidIface(good) {
			t.Errorf("ValidIface(%q) = false, want true", good)
		}
	}
	for _, bad := range []string{"", "-eth0", "eth0;id", "../eth0", "verylonginterfacename"} {
		if ValidIface(bad) {
			t.Errorf("ValidIface(%q) = true, want false", bad)
		}
	}

	// Hosts & Hostnames
	for _, good := range []string{"1.1.1.1", "2606:4700:4700::1111", "netbee.local", "dns.cloudflare.com"} {
		if !ValidHost(good) {
			t.Errorf("ValidHost(%q) = false, want true", good)
		}
	}
	for _, bad := range []string{"", "-bad.com", "host:443", "a..b", "foo;whoami", "bad host"} {
		if ValidHost(bad) {
			t.Errorf("ValidHost(%q) = true, want false", bad)
		}
	}

	// MAC specs
	macs, ok := ValidMACSpec("AA-BB-CC-DD-EE-FF, 00:11:22:33:44:55")
	if !ok || len(macs) != 2 || macs[0] != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("ValidMACSpec failed: ok=%v macs=%v", ok, macs)
	}
	if _, ok := ValidMACSpec("not-a-mac"); ok {
		t.Fatalf("expected invalid MAC rejection")
	}

	// Time HH:MM
	if !ValidTimeHHMM("00:00") || !ValidTimeHHMM("23:59") {
		t.Fatalf("ValidTimeHHMM rejected valid times")
	}
	for _, bad := range []string{"24:00", "12:60", "9:00", "ab:cd", ""} {
		if ValidTimeHHMM(bad) {
			t.Errorf("ValidTimeHHMM(%q) = true, want false", bad)
		}
	}

	// WireGuard keys (strict 32-byte base64, 44 chars ending with '=')
	if !ValidWGKey("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=") {
		t.Fatalf("ValidWGKey rejected valid 32-byte base64 key")
	}
	if ValidWGKey("short") || ValidWGKey("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==") {
		t.Fatalf("ValidWGKey accepted invalid key")
	}

	// Unicast IPv4 host validation (rejects network, broadcast, loopback, multicast)
	if !ValidUnicastIPv4Host("192.168.10.1", "255.255.255.0") {
		t.Fatalf("expected 192.168.10.1/24 valid")
	}
	for _, bad := range []string{"192.168.10.0", "192.168.10.255", "127.0.0.1", "224.0.0.1", "0.0.0.0"} {
		if ValidUnicastIPv4Host(bad, "255.255.255.0") {
			t.Errorf("ValidUnicastIPv4Host(%q) = true, want false", bad)
		}
	}

	// Port specs & safe strings
	if !ValidPortSpec("443") || !ValidPortSpec("8000-8100") {
		t.Fatalf("ValidPortSpec rejected valid ports")
	}
	for _, bad := range []string{"0", "65536", "9000-8000", "80,443", "http"} {
		if ValidPortSpec(bad) {
			t.Errorf("ValidPortSpec(%q) = true, want false", bad)
		}
	}
	if !ValidSafeString("NetBee-Router_01") || ValidSafeString("foo;rm -rf /") || ValidSafeString("bad$(id)") {
		t.Fatalf("ValidSafeString behavior invalid")
	}
	if err := ValidateVLAN(35); err != nil {
		t.Fatalf("ValidateVLAN(35) failed: %v", err)
	}
	if err := ValidateVLAN(0); err == nil {
		t.Fatalf("ValidateVLAN(0) should fail")
	}
	if err := ValidateVLAN(4095); err == nil {
		t.Fatalf("ValidateVLAN(4095) should fail")
	}
}

func TestRollbackManagerConfirmManualRevertAndAutoExpiry(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "config.conf")
	created := filepath.Join(dir, "new.conf")
	if err := os.WriteFile(existing, []byte("original-v1\n"), 0600); err != nil {
		t.Fatal(err)
	}

	rm := NewRollbackManager()
	if rm.Status().Active {
		t.Fatalf("new RollbackManager should be inactive")
	}

	// 1) Begin -> mutate -> RevertNow restores original content, mode, deletes newly created file, and runs LIFO hooks
	var hookOrder []int
	rm.Begin("test-1", 5*time.Second, []string{existing, created}, func() { hookOrder = append(hookOrder, 1) })
	if err := os.WriteFile(existing, []byte("broken-v2\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(created, []byte("temp-new\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// Second Begin while active preserves the ORIGINAL snapshot of existing!
	rm.Begin("test-2", 5*time.Second, []string{existing}, func() { hookOrder = append(hookOrder, 2) })
	if err := os.WriteFile(existing, []byte("broken-v3\n"), 0644); err != nil {
		t.Fatal(err)
	}

	st := rm.Status()
	if !st.Active || st.Reason != "test-2" {
		t.Fatalf("unexpected pending status: %+v", st)
	}
	if !rm.RevertNow() {
		t.Fatalf("RevertNow returned false")
	}
	if rm.Status().Active {
		t.Fatalf("expected inactive after RevertNow")
	}

	got, err := os.ReadFile(existing)
	if err != nil || string(got) != "original-v1\n" {
		t.Fatalf("existing file not restored to original-v1: got=%q err=%v", string(got), err)
	}
	info, err := os.Stat(existing)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("restored file mode = %o, want 0600", info.Mode().Perm())
	}
	if _, err := os.Stat(created); !os.IsNotExist(err) {
		t.Fatalf("newly created file should have been removed on revert")
	}
	if len(hookOrder) != 2 || hookOrder[0] != 2 || hookOrder[1] != 1 {
		t.Fatalf("revert hooks did not execute in LIFO order: %v", hookOrder)
	}

	// 2) Confirm cancels timer and keeps mutated file permanently
	var reverted atomic.Bool
	rm.Begin("confirm-test", 150*time.Millisecond, []string{existing}, func() { reverted.Store(true) })
	if err := os.WriteFile(existing, []byte("confirmed-v2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if !rm.Confirm() {
		t.Fatalf("Confirm returned false")
	}
	time.Sleep(250 * time.Millisecond)
	if reverted.Load() {
		t.Fatalf("confirmed transaction should NOT auto-revert")
	}
	got, _ = os.ReadFile(existing)
	if string(got) != "confirmed-v2\n" {
		t.Fatalf("confirmed file changed: %q", string(got))
	}

	// 3) Auto-expiration triggers rollback automatically without manual RevertNow()
	var autoReverted atomic.Bool
	rm.Begin("auto-expire", 120*time.Millisecond, []string{existing}, func() { autoReverted.Store(true) })
	if err := os.WriteFile(existing, []byte("unconfirmed-bad\n"), 0600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !autoReverted.Load() {
		time.Sleep(20 * time.Millisecond)
	}
	if !autoReverted.Load() {
		t.Fatalf("auto-rollback timer did not fire")
	}
	got, _ = os.ReadFile(existing)
	if string(got) != "confirmed-v2\n" {
		t.Fatalf("auto-rollback did not restore file: %q", string(got))
	}
}

func TestRollbackPersistentJournalAndActiveRevertSerialization(t *testing.T) {
	dir := t.TempDir()
	journal := filepath.Join(dir, ".rollback", "pending.json")
	cfgFile := filepath.Join(dir, "state.json")
	extraFile := filepath.Join(dir, "new-dropin.nft")
	if err := os.WriteFile(cfgFile, []byte("confirmed-good"), 0600); err != nil {
		t.Fatal(err)
	}

	// 1) Simulate power loss / crash before Confirm() by creating a fresh RollbackManager
	// pointed at the same journal path and invoking RecoverPendingFromDisk().
	rm1 := NewRollbackManagerWithJournal(journal)
	rm1.Begin("power-cut-test", 30*time.Second, []string{cfgFile, extraFile}, nil)
	if err := os.WriteFile(cfgFile, []byte("broken-unconfirmed"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(extraFile, []byte("bad-rule"), 0644); err != nil {
		t.Fatal(err)
	}
	// Verify journal file exists on disk with restrictive 0600 mode
	ji, err := os.Stat(journal)
	if err != nil {
		t.Fatalf("expected rollback journal at %s: %v", journal, err)
	}
	if ji.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 journal perms, got %o", ji.Mode().Perm())
	}

	rmBoot := NewRollbackManagerWithJournal(journal)
	recovered, reason, err := rmBoot.RecoverPendingFromDisk()
	if err != nil || !recovered || reason != "power-cut-test" {
		t.Fatalf("RecoverPendingFromDisk failed: recovered=%v reason=%q err=%v", recovered, reason, err)
	}
	got, _ := os.ReadFile(cfgFile)
	if string(got) != "confirmed-good" {
		t.Fatalf("expected confirmed-good after crash recovery, got %q", string(got))
	}
	if _, err := os.Stat(extraFile); !os.IsNotExist(err) {
		t.Fatalf("expected newly created unconfirmed file to be removed on crash recovery")
	}
	if _, err := os.Stat(journal); !os.IsNotExist(err) {
		t.Fatalf("expected journal to be deleted after recovery")
	}
	// Clean up timer from rm1 without mutating recovered file
	rm1.Confirm()

	// 2) Verify Begin() blocks until an active RevertNow() finishes its onRevert hook
	// so a concurrent edit can never snapshot half-reverted files.
	rm2 := NewRollbackManagerWithJournal(journal)
	hookEntered := make(chan struct{})
	releaseHook := make(chan struct{})
	beginDone := make(chan struct{})
	rm2.Begin("slow-revert", 30*time.Second, []string{cfgFile}, func() {
		close(hookEntered)
		<-releaseHook
		_ = os.WriteFile(cfgFile, []byte("hook-finished-good"), 0600)
	})
	_ = os.WriteFile(cfgFile, []byte("mutated"), 0600)

	go func() {
		rm2.RevertNow()
	}()
	<-hookEntered

	go func() {
		rm2.Begin("chained-after-revert", 30*time.Second, []string{cfgFile}, nil)
		close(beginDone)
	}()
	select {
	case <-beginDone:
		t.Fatalf("Begin() returned while RevertNow() hook was still running")
	case <-time.After(60 * time.Millisecond):
	}
	close(releaseHook)
	select {
	case <-beginDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("Begin() did not complete after RevertNow() hook finished")
	}
	// The second Begin must have snapshotted "hook-finished-good", NOT "mutated".
	_ = os.WriteFile(cfgFile, []byte("edit-2"), 0600)
	rm2.RevertNow()
	got, _ = os.ReadFile(cfgFile)
	if string(got) != "hook-finished-good" {
		t.Fatalf("expected Begin() to snapshot post-revert state, got %q", string(got))
	}
}

func TestStartDetached(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "detached-ran")
	if err := StartDetached("/bin/sh", "-c", "printf ok > '"+marker+"'"); err != nil {
		t.Fatalf("StartDetached failed: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(marker); err == nil && string(b) == "ok" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("detached command did not produce marker file")
}

func TestRunCommandAndTimeout(t *testing.T) {
	res, err := RunWithInput(2*time.Second, "hello-netbee", "cat")
	if err != nil || res.Stdout != "hello-netbee" || res.ExitCode != 0 {
		t.Fatalf("RunWithInput cat failed: res=%+v err=%v", res, err)
	}
	_, err = Run(150*time.Millisecond, "sleep", "5")
	if err == nil {
		t.Fatalf("expected timeout error from sleep 5")
	}
}

func TestProcessRunningAndWatchLinkEvents(t *testing.T) {
	selfName := filepath.Base(os.Args[0])
	if !ProcessRunning(selfName) {
		t.Fatalf("expected ProcessRunning(%q) to be true for current test binary", selfName)
	}
	if pids := FindPIDsByName(selfName); len(pids) == 0 || !containsInt(pids, os.Getpid()) {
		t.Fatalf("expected FindPIDsByName(%q) to include current pid %d, got %v", selfName, os.Getpid(), pids)
	}
	if ProcessRunning("") || ProcessRunning("netbee-nonexistent-daemon-xyz-99999") {
		t.Fatalf("expected ProcessRunning to return false for empty/nonexistent process")
	}

	ctx, cancel := context.WithCancel(context.Background())
	ch, ok := WatchLinkEvents(ctx)
	cancel()
	if ok {
		select {
		case _, open := <-ch:
			if open {
				// Drain one buffered notification if kernel emitted a link event before cancel
				select {
				case <-ch:
				case <-time.After(2 * time.Second):
					t.Fatalf("WatchLinkEvents channel did not close after cancel")
				}
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("WatchLinkEvents goroutine did not exit cleanly after context cancel")
		}
	}
}

func TestParseListeningSocketInodesAndDropbearResolve(t *testing.T) {
	sample := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 010AA8C0:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 55123 1 00000000 100 0 0 10 0",
		"   1: 010AA8C0:0016 640AA8C0:C123 01 00000000:00000000 02:00000000 00000000     0        0 55999 1 00000000 20 4 30 10 -1",
	}, "\n")
	inodes := parseListeningSocketInodes(sample)
	if !inodes["55123"] || inodes["55999"] {
		t.Fatalf("unexpected listen inodes: %+v", inodes)
	}

	tmpPidFile := filepath.Join(t.TempDir(), "dropbear.pid")
	dropbearSvc := ManagedServiceDef{
		Name:     "dropbear",
		Kind:     "daemon",
		ProcName: "dropbear",
		PIDFiles: []string{tmpPidFile},
	}

	// Forked SSH client session remains alive (PID 42000) after master stopped and pidfile is gone.
	snapOnlySession := procSnapshot{
		alive:  map[int]bool{42000: true},
		byName: map[string][]int{"dropbear": {42000}},
	}
	if pid, ok := resolveDaemonPID(dropbearSvc, snapOnlySession); ok || pid != 0 {
		t.Fatalf("expected stopped dropbear with active child session to report not running, got pid=%d ok=%v", pid, ok)
	}

	// Master PID written in pidfile and matching dropbear process name should report running.
	if err := os.WriteFile(tmpPidFile, []byte("41000\n"), 0644); err != nil {
		t.Fatal(err)
	}
	snapMaster := procSnapshot{
		alive:  map[int]bool{41000: true, 42000: true},
		byName: map[string][]int{"dropbear": {41000, 42000}},
	}
	if pid, ok := resolveDaemonPID(dropbearSvc, snapMaster); !ok || pid != 41000 {
		t.Fatalf("expected master dropbear pid 41000, got pid=%d ok=%v", pid, ok)
	}

	// Recycled PID belonging to a different process must not match dropbear.
	snapRecycled := procSnapshot{
		alive:  map[int]bool{41000: true},
		byName: map[string][]int{"chronyd": {41000}},
	}
	if pid, ok := resolveDaemonPID(dropbearSvc, snapRecycled); ok || pid != 0 {
		t.Fatalf("expected recycled PID to be rejected, got pid=%d ok=%v", pid, ok)
	}
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

package sys

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type PendingCommit struct {
	Active       bool      `json:"active"`
	Reason       string    `json:"reason,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
	RemainingSec int       `json:"remaining_seconds"`
}

type fileSnapshot struct {
	exists bool
	// skip prevents a transient non-ENOENT read failure from deleting an existing
	// file during rollback.
	skip bool
	data []byte
	mode os.FileMode
}

type rollbackJournalEntry struct {
	Exists bool   `json:"exists"`
	Skip   bool   `json:"skip,omitempty"`
	Data   []byte `json:"data,omitempty"`
	Mode   uint32 `json:"mode,omitempty"`
}

type rollbackJournalRecord struct {
	Version   int                             `json:"version"`
	Reason    string                          `json:"reason"`
	CreatedAt time.Time                       `json:"created_at"`
	Files     map[string]rollbackJournalEntry `json:"files"`
}

// RollbackManager guards risky network and firewall mutations with an automatic
// countdown timer and an optional on-disk crash-recovery journal that restores
// pre-change file snapshots if the operator loses connectivity or the appliance
// restarts/power-cycles before confirming.
type RollbackManager struct {
	// applyMu serializes Begin(), Confirm(), RevertNow(), timer reverts, and
	// boot recovery so a new Begin() can never snapshot half-reverted files while
	// an active revert is writing files or running onRevs hooks.
	// Lock ordering invariant: ALWAYS acquire applyMu before mu.
	applyMu sync.Mutex

	mu sync.Mutex
	// gen increments on every state transition so a stale AfterFunc callback that
	// fires concurrently with a newer Begin/Confirm becomes a no-op.
	gen         uint64
	active      bool
	reason      string
	expires     time.Time
	timer       *time.Timer
	backups     map[string]fileSnapshot
	onRevs      []func()
	journalPath string
}

func NewRollbackManager() *RollbackManager {
	return &RollbackManager{}
}

// NewRollbackManagerWithJournal creates a RollbackManager that persists
// unconfirmed file snapshots atomically to journalPath (mode 0600 inside a
// 0700 directory) so unexpected power cuts or daemon crashes revert cleanly
// on the next boot via RecoverPendingFromDisk.
func NewRollbackManagerWithJournal(journalPath string) *RollbackManager {
	return &RollbackManager{journalPath: journalPath}
}

func snapshotFile(path string) fileSnapshot {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return fileSnapshot{exists: false}
		}
		return fileSnapshot{skip: true}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return fileSnapshot{exists: false}
		}
		return fileSnapshot{skip: true}
	}
	return fileSnapshot{exists: true, data: data, mode: info.Mode().Perm()}
}

func (rm *RollbackManager) writeJournalLocked() {
	if rm.journalPath == "" {
		return
	}
	rec := rollbackJournalRecord{
		Version:   1,
		Reason:    rm.reason,
		CreatedAt: time.Now().UTC(),
		Files:     make(map[string]rollbackJournalEntry, len(rm.backups)),
	}
	for p, snap := range rm.backups {
		rec.Files[p] = rollbackJournalEntry{
			Exists: snap.exists,
			Skip:   snap.skip,
			Data:   snap.data,
			Mode:   uint32(snap.mode.Perm()),
		}
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return
	}
	dir := filepath.Dir(rm.journalPath)
	_ = os.MkdirAll(dir, 0700)
	_ = os.Chmod(dir, 0700)
	atomicRestoreFile(rm.journalPath, raw, 0600)
}

func (rm *RollbackManager) clearJournal() {
	if rm.journalPath == "" {
		return
	}
	_ = os.Remove(rm.journalPath)
}

// RecoverPendingFromDisk checks for an unconfirmed rollback journal left behind
// by a power cut, crash, or hard reboot during a 60-second anti-lockout window,
// atomically restores every snapshotted file, and removes the journal.
func (rm *RollbackManager) RecoverPendingFromDisk() (bool, string, error) {
	rm.applyMu.Lock()
	defer rm.applyMu.Unlock()

	if rm.journalPath == "" {
		return false, "", nil
	}
	raw, err := os.ReadFile(rm.journalPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, "", nil
		}
		return false, "", err
	}
	var rec rollbackJournalRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		_ = os.Remove(rm.journalPath)
		return false, "", err
	}
	for path, entry := range rec.Files {
		if entry.Skip {
			continue
		}
		if !entry.Exists {
			_ = os.Remove(path)
		} else {
			atomicRestoreFile(path, entry.Data, os.FileMode(entry.Mode))
		}
	}
	_ = os.Remove(rm.journalPath)
	return true, rec.Reason, nil
}

// Begin snapshots the listed files (including exact permissions) BEFORE they are modified
// and schedules automatic rollback if Confirm() is not called within timeout.
func (rm *RollbackManager) Begin(reason string, timeout time.Duration, files []string, onRevert func()) {
	rm.applyMu.Lock()
	defer rm.applyMu.Unlock()

	rm.mu.Lock()
	defer rm.mu.Unlock()

	if rm.timer != nil {
		rm.timer.Stop()
	}
	if !rm.active {
		rm.backups = make(map[string]fileSnapshot, len(files))
		rm.onRevs = nil
		for _, f := range files {
			rm.backups[f] = snapshotFile(f)
		}
	} else {
		// Preserve earlier snapshots for already-tracked files so chained edits
		// before Confirm still revert all the way back to the last confirmed state.
		for _, f := range files {
			if _, ok := rm.backups[f]; !ok {
				rm.backups[f] = snapshotFile(f)
			}
		}
	}
	if onRevert != nil {
		rm.onRevs = append(rm.onRevs, onRevert)
	}
	rm.gen++
	gen := rm.gen
	rm.active = true
	rm.reason = reason
	rm.expires = time.Now().Add(timeout)
	rm.writeJournalLocked()
	rm.timer = time.AfterFunc(timeout, func() {
		rm.revertIfGen(gen)
	})
}

func (rm *RollbackManager) Status() PendingCommit {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	if !rm.active {
		return PendingCommit{Active: false}
	}
	rem := int(time.Until(rm.expires).Seconds())
	if rem < 0 {
		rem = 0
	}
	return PendingCommit{
		Active:       true,
		Reason:       rm.reason,
		ExpiresAt:    rm.expires,
		RemainingSec: rem,
	}
}

func (rm *RollbackManager) Confirm() bool {
	rm.applyMu.Lock()
	defer rm.applyMu.Unlock()

	rm.mu.Lock()
	defer rm.mu.Unlock()
	if !rm.active {
		return false
	}
	if rm.timer != nil {
		rm.timer.Stop()
		rm.timer = nil
	}
	rm.gen++
	rm.active = false
	rm.backups = nil
	rm.onRevs = nil
	rm.clearJournal()
	return true
}

func atomicRestoreFile(path string, data []byte, mode os.FileMode) {
	if mode == 0 {
		mode = 0644
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil && resolved != "" {
		path = resolved
	}
	dir := filepath.Dir(path)
	_ = os.MkdirAll(dir, 0755)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".rb-*")
	if err != nil {
		_ = os.WriteFile(path, data, mode)
		_ = os.Chmod(path, mode)
		return
	}
	tmp := f.Name()
	_ = f.Chmod(mode)
	_, wErr := f.Write(data)
	_ = f.Sync()
	cErr := f.Close()
	if wErr != nil || cErr != nil {
		_ = os.Remove(tmp)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return
	}
	if df, dErr := os.Open(dir); dErr == nil {
		_ = df.Sync()
		_ = df.Close()
	}
}

func (rm *RollbackManager) revertIfGen(expectedGen uint64) bool {
	rm.applyMu.Lock()
	defer rm.applyMu.Unlock()

	rm.mu.Lock()
	if !rm.active || rm.gen != expectedGen {
		rm.mu.Unlock()
		return false
	}
	return rm.revertUnderApplyLock()
}

func (rm *RollbackManager) RevertNow() bool {
	rm.applyMu.Lock()
	defer rm.applyMu.Unlock()

	rm.mu.Lock()
	if !rm.active {
		rm.mu.Unlock()
		return false
	}
	return rm.revertUnderApplyLock()
}

// revertUnderApplyLock requires rm.applyMu and rm.mu both held on entry; it
// releases rm.mu before performing disk I/O and revert hooks while keeping
// rm.applyMu held so concurrent Begin/Confirm calls cannot interleave.
func (rm *RollbackManager) revertUnderApplyLock() bool {
	rm.gen++
	if rm.timer != nil {
		rm.timer.Stop()
		rm.timer = nil
	}
	backups := rm.backups
	onRevs := rm.onRevs
	rm.active = false
	rm.backups = nil
	rm.onRevs = nil
	rm.mu.Unlock()

	for path, snap := range backups {
		if snap.skip {
			continue
		}
		if !snap.exists {
			_ = os.Remove(path)
		} else {
			atomicRestoreFile(path, snap.data, snap.mode)
		}
	}
	// Run revert hooks in reverse order (LIFO)
	for i := len(onRevs) - 1; i >= 0; i-- {
		onRevs[i]()
	}
	rm.clearJournal()
	return true
}

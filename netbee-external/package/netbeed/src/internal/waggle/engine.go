// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBeeRF (https://github.com/yalcer/NetBee)

package waggle

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/yalcer/netbee/netbeed/internal/config"
)

type queuedJob struct {
	rule   config.WaggleRule
	event  Event
	reason string
}

// Engine runs the Waggle Actions event bus, cron/interval/boot scheduler,
// threshold evaluator, worker pool, and RAM-backed run history.
type Engine struct {
	bridge  HostBridge
	nowFn   func() time.Time
	events  chan Event
	jobs    chan queuedJob
	wg      sync.WaitGroup
	stopCh  chan struct{}
	stopOne sync.Once

	mu            sync.RWMutex
	history       []RunRecord
	stats         map[string]*RuleRuntimeStats
	cooldownUntil map[string]time.Time
	inFlight      map[string]bool
	lastInterval  map[string]time.Time
	lastCronMin   map[string]int64
	sustainSince  map[string]time.Time
	lastLogrotate time.Time
	runSeq        uint64
}

func NewEngine(bridge HostBridge) *Engine {
	return &Engine{
		bridge:        bridge,
		nowFn:         time.Now,
		events:        make(chan Event, 128),
		jobs:          make(chan queuedJob, 64),
		stopCh:        make(chan struct{}),
		history:       make([]RunRecord, 0, MaxRunHistory),
		stats:         make(map[string]*RuleRuntimeStats),
		cooldownUntil: make(map[string]time.Time),
		inFlight:      make(map[string]bool),
		lastInterval:  make(map[string]time.Time),
		lastCronMin:   make(map[string]int64),
		sustainSince:  make(map[string]time.Time),
	}
}

// Start launches the worker pool, event dispatcher, minute-aligned scheduler,
// metric evaluator, and one-shot system.boot triggers.
func (e *Engine) Start(ctx context.Context) {
	// Worker pool
	for i := 0; i < WorkerPoolSize; i++ {
		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case <-e.stopCh:
					return
				case job := <-e.jobs:
					e.executeRule(ctx, job.rule, job.event, job.reason, false)
				}
			}
		}()
	}

	// Event bus consumer
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case <-e.stopCh:
				return
			case ev := <-e.events:
				e.handleEvent(ev)
			}
		}
	}()

	// Scheduler (minute-aligned cron + interval + built-in hourly logrotate)
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.runScheduler(ctx)
	}()

	// Metric threshold evaluator (15s tick; zero sampling work if no metric rules enabled)
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.runMetricLoop(ctx)
	}()

	// One-shot system.boot rules
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.dispatchBootRules(ctx)
	}()
}

// Stop gracefully terminates engine goroutines.
func (e *Engine) Stop() {
	e.stopOne.Do(func() {
		close(e.stopCh)
	})
	e.wg.Wait()
}

// Emit publishes an event onto the WaggleBus without blocking the caller.
func (e *Engine) Emit(ev Event) {
	if ev.FromWaggle || ev.Type == "" {
		return
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = e.nowFn()
	}
	select {
	case e.events <- ev:
	default:
		// Never block router hot paths if event queue saturates
	}
}

func (e *Engine) dispatchBootRules(ctx context.Context) {
	rules := e.bridge.ListRules()
	for _, r := range rules {
		if !r.Enabled || r.Trigger.Type != "system.boot" {
			continue
		}
		delay := ParamInt(r.Trigger.Params, "delay_sec", 0)
		ruleCopy := r
		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			if delay > 0 {
				t := time.NewTimer(time.Duration(delay) * time.Second)
				defer t.Stop()
				select {
				case <-ctx.Done():
					return
				case <-e.stopCh:
					return
				case <-t.C:
				}
			}
			e.enqueue(ruleCopy, Event{
				Type:      "system.boot",
				Source:    "boot",
				Timestamp: e.nowFn(),
			}, "Router boot completed")
		}()
	}
}

func (e *Engine) runScheduler(ctx context.Context) {
	for {
		now := e.nowFn()
		nextMin := now.Truncate(time.Minute).Add(time.Minute)
		wait := nextMin.Sub(now)
		if wait < 50*time.Millisecond {
			wait = 50 * time.Millisecond
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-e.stopCh:
			timer.Stop()
			return
		case <-timer.C:
			tick := e.nowFn().Truncate(time.Minute)
			e.EvaluateScheduleTick(ctx, tick)
		}
	}
}

// EvaluateScheduleTick evaluates cron rules, interval rules, and hourly RAM logrotate for a given minute.
func (e *Engine) EvaluateScheduleTick(ctx context.Context, tick time.Time) {
	// Built-in hourly RAM syslog rotation (replaces crond "0 * * * * logrotate")
	if tick.Minute() == 0 {
		e.mu.Lock()
		shouldRotate := tick.Sub(e.lastLogrotate) >= 50*time.Minute
		if shouldRotate {
			e.lastLogrotate = tick
		}
		e.mu.Unlock()
		if shouldRotate {
			go e.bridge.RunHousekeepingLogrotate(ctx)
		}
	}

	rules := e.bridge.ListRules()
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		switch r.Trigger.Type {
		case "schedule.cron":
			expr := ParamString(r.Trigger.Params, "cron")
			sched, err := ParseCron(expr)
			if err == nil && sched.Matches(tick) {
				minKey := tick.Unix() / 60
				e.mu.Lock()
				alreadyRan := e.lastCronMin[r.ID] == minKey
				if !alreadyRan {
					e.lastCronMin[r.ID] = minKey
				}
				e.mu.Unlock()
				if !alreadyRan {
					e.enqueue(r, Event{
						Type:      "schedule.cron",
						Source:    "scheduler",
						Timestamp: tick,
						Data:      map[string]string{"schedule.cron": expr},
					}, fmt.Sprintf("Scheduled cron (%s)", expr))
				}
			}
		case "schedule.interval":
			mins := ParamInt(r.Trigger.Params, "every_minutes", 0)
			if mins <= 0 {
				continue
			}
			e.mu.Lock()
			last := e.lastInterval[r.ID]
			due := last.IsZero() || tick.Sub(last) >= time.Duration(mins)*time.Minute
			if due {
				e.lastInterval[r.ID] = tick
			}
			e.mu.Unlock()
			if due {
				e.enqueue(r, Event{
					Type:      "schedule.interval",
					Source:    "scheduler",
					Timestamp: tick,
					Data:      map[string]string{"schedule.every_minutes": fmt.Sprintf("%d", mins)},
				}, fmt.Sprintf("Interval every %dm", mins))
			}
		}
	}
}

func (e *Engine) runMetricLoop(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-e.stopCh:
			return
		case <-ticker.C:
			e.EvaluateMetricsTick(ctx)
		}
	}
}

// EvaluateMetricsTick checks all enabled metric/threshold rules against a single fresh MetricsSnapshot.
func (e *Engine) EvaluateMetricsTick(ctx context.Context) {
	rules := e.bridge.ListRules()
	var metricRules []config.WaggleRule
	for _, r := range rules {
		if r.Enabled && isMetricTrigger(r.Trigger.Type) {
			metricRules = append(metricRules, r)
		}
	}
	if len(metricRules) == 0 {
		return
	}
	snap := e.bridge.SampleMetrics(ctx)
	now := e.nowFn()

	for _, r := range metricRules {
		matched, ev, reason := matchMetricTrigger(r, snap, now)
		forSec := ParamInt(r.Trigger.Params, "for_sec", 0)
		e.mu.Lock()
		if !matched {
			delete(e.sustainSince, r.ID)
			e.mu.Unlock()
			continue
		}
		since, exists := e.sustainSince[r.ID]
		if !exists {
			since = now
			e.sustainSince[r.ID] = since
		}
		sustained := forSec <= 0 || now.Sub(since) >= time.Duration(forSec)*time.Second
		if sustained {
			delete(e.sustainSince, r.ID)
		}
		e.mu.Unlock()
		if sustained {
			e.enqueue(r, ev, reason)
		}
	}
}

func matchMetricTrigger(r config.WaggleRule, snap MetricsSnapshot, now time.Time) (bool, Event, string) {
	p := r.Trigger.Params
	switch r.Trigger.Type {
	case "system.temp_high":
		thr := ParamFloat(p, "threshold_c", 78)
		if snap.TempC >= thr && snap.TempC > 0 {
			return true, Event{
				Type: r.Trigger.Type, Source: "metrics", Timestamp: now,
				Numeric: map[string]float64{"system.temp_c": snap.TempC},
			}, fmt.Sprintf("SoC temperature %.1f°C >= %.1f°C", snap.TempC, thr)
		}
	case "system.resource_high":
		metric := ParamString(p, "metric")
		if metric == "" {
			metric = "cpu"
		}
		thr := ParamFloat(p, "threshold_pct", 85)
		val := snap.CPUPct
		key := "system.cpu_pct"
		if metric == "ram" {
			val = snap.RAMPct
			key = "system.ram_pct"
		}
		if val >= thr {
			return true, Event{
				Type: r.Trigger.Type, Source: "metrics", Timestamp: now,
				Numeric: map[string]float64{key: val},
			}, fmt.Sprintf("%s %.1f%% >= %.1f%%", strings.ToUpper(metric), val, thr)
		}
	case "wan.latency_high":
		thr := ParamFloat(p, "threshold_ms", 120)
		if snap.WANOnline && snap.WANLatencyMs >= thr && snap.WANLatencyMs > 0 {
			return true, Event{
				Type: r.Trigger.Type, Source: "metrics", Timestamp: now,
				Numeric: map[string]float64{"wan.latency_ms": snap.WANLatencyMs},
			}, fmt.Sprintf("WAN latency %.1f ms >= %.1f ms", snap.WANLatencyMs, thr)
		}
	case "wan.throughput_high":
		dir := ParamString(p, "direction")
		thr := ParamFloat(p, "threshold_mbps", 100)
		val := snap.WANRxMbps
		if dir == "tx" {
			val = snap.WANTxMbps
		}
		if val >= thr && val > 0 {
			return true, Event{
				Type: r.Trigger.Type, Source: "metrics", Timestamp: now,
				Numeric: map[string]float64{"wan.mbps": val, "wan.rx_mbps": snap.WANRxMbps, "wan.tx_mbps": snap.WANTxMbps},
			}, fmt.Sprintf("WAN %s %.1f Mbps >= %.1f Mbps", strings.ToUpper(dir), val, thr)
		}
	case "dns.block_spike":
		thr := ParamFloat(p, "threshold_per_min", 50)
		if snap.DNSBlockedPerMn >= thr && snap.DNSBlockedPerMn > 0 {
			return true, Event{
				Type: r.Trigger.Type, Source: "metrics", Timestamp: now,
				Numeric: map[string]float64{"dns.blocked_per_min": snap.DNSBlockedPerMn},
			}, fmt.Sprintf("DNS blocks %.0f/min >= %.0f/min", snap.DNSBlockedPerMn, thr)
		}
	case "traffic.category_active":
		cat := strings.ToLower(ParamString(p, "category"))
		if cat == "" {
			cat = "game"
		}
		targetMac := strings.ToLower(ParamString(p, "mac"))
		if targetMac != "" {
			if info, ok := snap.DeviceTraffic[targetMac]; ok && strings.EqualFold(info.Category, cat) {
				return true, Event{
					Type: r.Trigger.Type, Source: "flowd", Timestamp: now,
					Data: map[string]string{"device.mac": info.MAC, "device.ip": info.IP, "device.name": info.Name, "traffic.category": cat},
				}, fmt.Sprintf("%s active in %s traffic", info.Name, cat)
			}
		} else if snap.ActiveCategories[cat] {
			return true, Event{
				Type: r.Trigger.Type, Source: "flowd", Timestamp: now,
				Data: map[string]string{"traffic.category": cat},
			}, fmt.Sprintf("Active %s traffic detected", cat)
		}
	case "device.traffic_high":
		target := strings.ToLower(ParamString(p, "ip_or_mac"))
		thr := ParamFloat(p, "threshold_mbps", 50)
		for _, info := range snap.DeviceTraffic {
			if target != "" && !strings.EqualFold(info.MAC, target) && info.IP != target {
				continue
			}
			if info.Mbps >= thr {
				return true, Event{
					Type: r.Trigger.Type, Source: "flowd", Timestamp: now,
					Data:    map[string]string{"device.mac": info.MAC, "device.ip": info.IP, "device.name": info.Name},
					Numeric: map[string]float64{"device.mbps": info.Mbps},
				}, fmt.Sprintf("%s bandwidth %.1f Mbps >= %.1f Mbps", info.Name, info.Mbps, thr)
			}
		}
	}
	return false, Event{}, ""
}

func (e *Engine) handleEvent(ev Event) {
	rules := e.bridge.ListRules()
	for _, r := range rules {
		if !r.Enabled || r.Trigger.Type != ev.Type {
			continue
		}
		if !eventMatchesTriggerFilter(r.Trigger, ev) {
			continue
		}
		reason := ev.Type
		if n := ev.Data["device.name"]; n != "" {
			reason = fmt.Sprintf("%s (%s)", ev.Type, n)
		} else if iface := ev.Data["vpn.iface"]; iface != "" {
			reason = fmt.Sprintf("%s (%s)", ev.Type, iface)
		} else if svc := ev.Data["service.name"]; svc != "" {
			reason = fmt.Sprintf("%s (%s)", ev.Type, svc)
		}
		e.enqueue(r, ev, reason)
	}
}

func eventMatchesTriggerFilter(tr config.WaggleTrigger, ev Event) bool {
	switch tr.Type {
	case "device.connected", "device.disconnected":
		want := strings.ToLower(ParamString(tr.Params, "mac"))
		if want != "" && want != "any" && !strings.EqualFold(ev.Data["device.mac"], want) && ev.Data["device.ip"] != want {
			return false
		}
	case "vpn.client_down", "vpn.client_up":
		want := strings.ToLower(ParamString(tr.Params, "iface"))
		if want != "" && want != "any" && !strings.EqualFold(ev.Data["vpn.iface"], want) {
			return false
		}
	case "vpn.peer_connected", "vpn.peer_disconnected":
		want := ParamString(tr.Params, "peer_id")
		if want != "" && want != "any" && ev.Data["vpn.peer_id"] != want && !strings.EqualFold(ev.Data["vpn.peer_name"], want) {
			return false
		}
	case "service.crashed":
		want := strings.ToLower(ParamString(tr.Params, "service"))
		if want != "" && want != "any" && !strings.EqualFold(ev.Data["service.name"], want) {
			return false
		}
	}
	return true
}

func (e *Engine) enqueue(rule config.WaggleRule, ev Event, reason string) {
	select {
	case e.jobs <- queuedJob{rule: rule, event: ev, reason: reason}:
	default:
		log.Printf("[waggle] worker queue full; dropping run for rule %s", rule.ID)
	}
}

// RunRuleNow executes a rule synchronously (used by "Run Now" & "Dry Run" API endpoints).
func (e *Engine) RunRuleNow(ctx context.Context, ruleID string, dryRun bool, reason string) (RunRecord, error) {
	var target *config.WaggleRule
	for _, r := range e.bridge.ListRules() {
		if r.ID == ruleID {
			cp := r
			target = &cp
			break
		}
	}
	if target == nil {
		return RunRecord{}, fmt.Errorf("waggle rule %q not found", ruleID)
	}
	if reason == "" {
		if dryRun {
			reason = "Manual dry-run simulation"
		} else {
			reason = "Manual trigger"
		}
	}
	ev := Event{
		Type:      "manual",
		Source:    "api",
		Timestamp: e.nowFn(),
	}
	rec := e.executeRule(ctx, *target, ev, reason, dryRun)
	return rec, nil
}

func (e *Engine) executeRule(ctx context.Context, rule config.WaggleRule, ev Event, reason string, dryRun bool) RunRecord {
	started := e.nowFn()
	rec := RunRecord{
		RuleID:        rule.ID,
		RuleName:      rule.Name,
		TriggerType:   ev.Type,
		TriggerReason: reason,
		DryRun:        dryRun,
		StartedAt:     started.Format(time.RFC3339),
		Steps:         make([]StepResult, 0, len(rule.Actions)),
	}

	// Single-flight + cooldown guard (bypassed on explicit manual run / dry-run)
	isManual := ev.Type == "manual"
	e.mu.Lock()
	e.runSeq++
	rec.ID = fmt.Sprintf("run_%d_%d", started.UnixMilli(), e.runSeq)
	if !dryRun && !isManual {
		if until, ok := e.cooldownUntil[rule.ID]; ok && started.Before(until) {
			rec.Status = "skipped_cooldown"
			rec.DurationMs = e.nowFn().Sub(started).Milliseconds()
			e.recordLocked(rec, false)
			e.mu.Unlock()
			return rec
		}
	}
	if !dryRun && e.inFlight[rule.ID] {
		rec.Status = "skipped_cooldown"
		rec.Error = "rule already running"
		rec.DurationMs = e.nowFn().Sub(started).Milliseconds()
		e.recordLocked(rec, false)
		e.mu.Unlock()
		return rec
	}
	if !dryRun {
		e.inFlight[rule.ID] = true
	}
	e.mu.Unlock()

	if !dryRun {
		defer func() {
			e.mu.Lock()
			delete(e.inFlight, rule.ID)
			e.mu.Unlock()
		}()
	}

	// Evaluate Conditions (IF)
	if len(rule.Conditions) > 0 {
		matchAll := rule.ConditionMode != "any"
		condPassed := matchAll
		var failedNote string
		for _, cond := range rule.Conditions {
			ok, note, err := e.bridge.EvalCondition(ctx, cond, ev, started)
			if err != nil {
				ok = false
				note = err.Error()
			}
			if cond.Negate {
				ok = !ok
			}
			if matchAll && !ok {
				condPassed = false
				failedNote = fmt.Sprintf("condition %s failed (%s)", cond.Type, note)
				break
			}
			if !matchAll && ok {
				condPassed = true
				break
			}
			if !ok && failedNote == "" {
				failedNote = fmt.Sprintf("condition %s failed (%s)", cond.Type, note)
			}
		}
		if !condPassed {
			rec.Status = "skipped_condition"
			rec.Error = failedNote
			rec.DurationMs = e.nowFn().Sub(started).Milliseconds()
			e.mu.Lock()
			e.recordLocked(rec, false)
			e.mu.Unlock()
			return rec
		}
	}

	// Arm cooldown immediately before action execution so rapid triggers can't race
	if !dryRun && !isManual && rule.CooldownSec > 0 {
		e.mu.Lock()
		e.cooldownUntil[rule.ID] = started.Add(time.Duration(rule.CooldownSec) * time.Second)
		e.mu.Unlock()
	}

	// Execute ordered Actions (DO)
	vars := BuildTemplateVars(ev, rule, started)
	hadErr := false
	okCount := 0
	for i, act := range rule.Actions {
		stepStart := e.nowFn()
		sr := StepResult{
			Index: i,
			Type:  act.Type,
		}
		if act.Type == "flow.delay" {
			sec := ParamInt(act.Params, "seconds", 1)
			if dryRun {
				sr.Status = "dry_run"
				sr.Output = fmt.Sprintf("Would wait %ds", sec)
			} else {
				t := time.NewTimer(time.Duration(sec) * time.Second)
				select {
				case <-ctx.Done():
					t.Stop()
					sr.Status = "error"
					sr.Error = "cancelled"
					hadErr = true
				case <-e.stopCh:
					t.Stop()
					sr.Status = "error"
					sr.Error = "engine stopped"
					hadErr = true
				case <-t.C:
					sr.Status = "ok"
					sr.Output = fmt.Sprintf("Waited %ds", sec)
					okCount++
				}
			}
			sr.DurationMs = e.nowFn().Sub(stepStart).Milliseconds()
			rec.Steps = append(rec.Steps, sr)
			if sr.Status == "error" && !act.ContinueOnError {
				break
			}
			continue
		}

		actCtx, cancel := context.WithTimeout(ctx, DefaultActionTimeout)
		out, err := e.bridge.ExecAction(actCtx, act, rule, vars, dryRun)
		cancel()
		sr.DurationMs = e.nowFn().Sub(stepStart).Milliseconds()
		if err != nil {
			sr.Status = "error"
			sr.Error = err.Error()
			hadErr = true
			if rec.Error == "" {
				rec.Error = err.Error()
			}
		} else if dryRun {
			sr.Status = "dry_run"
			sr.Output = out
			okCount++
		} else {
			sr.Status = "ok"
			sr.Output = out
			okCount++
		}
		rec.Steps = append(rec.Steps, sr)
		if err != nil && !act.ContinueOnError {
			break
		}
	}

	rec.DurationMs = e.nowFn().Sub(started).Milliseconds()
	switch {
	case dryRun && !hadErr:
		rec.Status = "dry_run"
	case !hadErr:
		rec.Status = "ok"
	case okCount > 0:
		rec.Status = "partial"
	default:
		rec.Status = "error"
	}

	e.mu.Lock()
	e.recordLocked(rec, !dryRun)
	e.mu.Unlock()
	return rec
}

func (e *Engine) recordLocked(rec RunRecord, countAsRun bool) {
	if len(e.history) >= MaxRunHistory {
		copy(e.history, e.history[1:])
		e.history[len(e.history)-1] = rec
	} else {
		e.history = append(e.history, rec)
	}
	st := e.stats[rec.RuleID]
	if st == nil {
		st = &RuleRuntimeStats{}
		e.stats[rec.RuleID] = st
	}
	if countAsRun {
		st.RunCount++
	}
	if !rec.DryRun {
		st.LastRunAt = rec.StartedAt
		st.LastStatus = rec.Status
		st.LastError = rec.Error
	}
}

// History returns recent run records newest-first, optionally filtered by ruleID and status.
func (e *Engine) History(ruleID, status string, limit int) []RunRecord {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if limit <= 0 || limit > MaxRunHistory {
		limit = MaxRunHistory
	}
	out := make([]RunRecord, 0, len(e.history))
	for i := len(e.history) - 1; i >= 0 && len(out) < limit; i-- {
		r := e.history[i]
		if ruleID != "" && r.RuleID != ruleID {
			continue
		}
		if status != "" && r.Status != status {
			continue
		}
		out = append(out, r)
	}
	return out
}

// ClearHistory wipes the in-memory run ring buffer.
func (e *Engine) ClearHistory() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.history = e.history[:0]
}

// RuntimeStats computes per-rule live stats including NextRunAt for scheduled rules.
func (e *Engine) RuntimeStats() map[string]RuleRuntimeStats {
	rules := e.bridge.ListRules()
	now := e.nowFn()
	e.mu.RLock()
	defer e.mu.RUnlock()

	out := make(map[string]RuleRuntimeStats, len(rules))
	for _, r := range rules {
		var rs RuleRuntimeStats
		if cur, ok := e.stats[r.ID]; ok {
			rs = *cur
		}
		if until, ok := e.cooldownUntil[r.ID]; ok && until.After(now) {
			rs.CooldownUntil = until.Format(time.RFC3339)
		}
		if r.Enabled {
			if next, ok := e.computeNextRunLocked(r, now); ok {
				rs.NextRunAt = next.Format(time.RFC3339)
			}
		}
		out[r.ID] = rs
	}
	return out
}

func (e *Engine) computeNextRunLocked(r config.WaggleRule, now time.Time) (time.Time, bool) {
	switch r.Trigger.Type {
	case "schedule.cron":
		sched, err := ParseCron(ParamString(r.Trigger.Params, "cron"))
		if err != nil {
			return time.Time{}, false
		}
		return sched.NextFire(now)
	case "schedule.interval":
		mins := ParamInt(r.Trigger.Params, "every_minutes", 0)
		if mins <= 0 {
			return time.Time{}, false
		}
		last := e.lastInterval[r.ID]
		if last.IsZero() {
			return now.Truncate(time.Minute).Add(time.Minute), true
		}
		next := last.Add(time.Duration(mins) * time.Minute)
		if next.Before(now) {
			return now.Truncate(time.Minute).Add(time.Minute), true
		}
		return next, true
	}
	return time.Time{}, false
}

// Summary aggregates top-level KPI metrics across all rules & the last 24 hours of runs.
func (e *Engine) Summary() EngineSummary {
	rules := e.bridge.ListRules()
	now := e.nowFn()
	cutoff := now.Add(-24 * time.Hour)

	e.mu.RLock()
	defer e.mu.RUnlock()

	sum := EngineSummary{TotalRules: len(rules)}
	var earliest time.Time
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		sum.EnabledRules++
		if next, ok := e.computeNextRunLocked(r, now); ok {
			if earliest.IsZero() || next.Before(earliest) {
				earliest = next
				sum.NextScheduledAt = next.Format(time.RFC3339)
				sum.NextScheduledRule = r.Name
			}
		}
	}
	for _, rec := range e.history {
		if rec.DryRun {
			continue
		}
		if t, err := time.Parse(time.RFC3339, rec.StartedAt); err == nil && !t.Before(cutoff) {
			if rec.Status == "ok" || rec.Status == "partial" || rec.Status == "error" {
				sum.RunsLast24h++
			}
			if rec.Status == "error" || rec.Status == "partial" {
				sum.ErrorsLast24h++
			}
		}
	}
	return sum
}

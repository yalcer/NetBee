// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBeeRF (https://github.com/yalcer/NetBee)

package waggle

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/yalcer/netbee/netbeed/internal/config"
)

type mockBridge struct {
	mu            sync.Mutex
	rules         []config.WaggleRule
	metrics       MetricsSnapshot
	condResult    bool
	executed      []string
	logrotateRuns int
}

func (m *mockBridge) ListRules() []config.WaggleRule {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]config.WaggleRule{}, m.rules...)
}

func (m *mockBridge) EvalCondition(ctx context.Context, cond config.WaggleCondition, ev Event, now time.Time) (bool, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.condResult, "mock", nil
}

func (m *mockBridge) ExecAction(ctx context.Context, act config.WaggleAction, rule config.WaggleRule, vars map[string]string, dryRun bool) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !dryRun {
		m.executed = append(m.executed, rule.ID+":"+act.Type+":"+RenderTemplate(ParamString(act.Params, "msg"), vars))
	}
	return "done:" + act.Type, nil
}

func (m *mockBridge) SampleMetrics(ctx context.Context) MetricsSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.metrics
}

func (m *mockBridge) RunHousekeepingLogrotate(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.logrotateRuns++
}

func TestCronParseAndNextFire(t *testing.T) {
	sched, err := ParseCron("30 22 * * 1-5")
	if err != nil {
		t.Fatalf("ParseCron failed: %v", err)
	}
	// Friday 2027-01-01 22:29 -> next fire 22:30 same day
	base := time.Date(2027, 1, 1, 22, 29, 0, 0, time.UTC)
	next, ok := sched.NextFire(base)
	if !ok || next.Hour() != 22 || next.Minute() != 30 || next.Day() != 1 {
		t.Fatalf("unexpected NextFire: ok=%v next=%v", ok, next)
	}
	// Friday 22:30 -> next weekday is Monday Jan 4 22:30
	next2, ok := sched.NextFire(next)
	if !ok || next2.Weekday() != time.Monday || next2.Day() != 4 || next2.Hour() != 22 || next2.Minute() != 30 {
		t.Fatalf("expected Monday Jan 4 22:30, got ok=%v next=%v", ok, next2)
	}
	if err := ValidateCron("61 * * * *"); err == nil {
		t.Fatalf("expected invalid minute 61 to fail")
	}
}

func TestTemplateRenderAndValidation(t *testing.T) {
	out := RenderTemplate("Alert: {{device.name}} ({{device.ip}}) unknown {{missing}}", map[string]string{
		"device.name": "iPhone",
		"device.ip":   "192.168.10.50",
	})
	if out != "Alert: iPhone (192.168.10.50) unknown {{missing}}" {
		t.Fatalf("unexpected rendered template: %q", out)
	}

	r := config.WaggleRule{
		ID:      "r1",
		Name:    "Bad Cron",
		Enabled: true,
		Trigger: config.WaggleTrigger{Type: "schedule.cron", Params: map[string]any{"cron": "bad"}},
		Actions: []config.WaggleAction{{Type: "logs.rotate"}},
	}
	if err := ValidateRule(&r); err == nil {
		t.Fatalf("expected invalid cron rule to fail validation")
	}
}

func TestEngineEventCooldownAntiLoopAndDryRun(t *testing.T) {
	mb := &mockBridge{
		condResult: true,
		rules: []config.WaggleRule{
			{
				ID:            "rule_unknown",
				Name:          "Unknown Device Alert",
				Enabled:       true,
				Trigger:       config.WaggleTrigger{Type: "device.unknown_joined"},
				ConditionMode: "all",
				Conditions:    []config.WaggleCondition{{Type: "wan.status"}},
				Actions: []config.WaggleAction{
					{Type: "log.record", Params: map[string]any{"msg": "Joined {{device.mac}}"}},
				},
				CooldownSec: 60,
			},
		},
	}
	eng := NewEngine(mb)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng.Start(ctx)
	defer eng.Stop()

	// Anti-loop: FromWaggle event must be ignored completely
	eng.Emit(Event{Type: "device.unknown_joined", FromWaggle: true, Data: map[string]string{"device.mac": "aa:bb:cc:dd:ee:01"}})
	time.Sleep(60 * time.Millisecond)
	mb.mu.Lock()
	if len(mb.executed) != 0 {
		t.Fatalf("expected FromWaggle event to be ignored, got %v", mb.executed)
	}
	mb.mu.Unlock()

	// Real event fires once; immediate duplicate hits cooldown
	eng.Emit(Event{Type: "device.unknown_joined", Data: map[string]string{"device.mac": "aa:bb:cc:dd:ee:01"}})
	time.Sleep(80 * time.Millisecond)
	eng.Emit(Event{Type: "device.unknown_joined", Data: map[string]string{"device.mac": "aa:bb:cc:dd:ee:02"}})
	time.Sleep(80 * time.Millisecond)

	mb.mu.Lock()
	if len(mb.executed) != 1 || mb.executed[0] != "rule_unknown:log.record:Joined aa:bb:cc:dd:ee:01" {
		t.Fatalf("expected exactly 1 execution due to cooldown, got %v", mb.executed)
	}
	mb.mu.Unlock()

	// Dry run evaluates without executing side effects
	rec, err := eng.RunRuleNow(ctx, "rule_unknown", true, "dry test")
	if err != nil || rec.Status != "dry_run" || len(rec.Steps) != 1 || rec.Steps[0].Status != "dry_run" {
		t.Fatalf("unexpected dry_run result: err=%v rec=%+v", err, rec)
	}
	mb.mu.Lock()
	if len(mb.executed) != 1 {
		t.Fatalf("dry_run must not mutate/execute side effects, got %v", mb.executed)
	}
	mb.mu.Unlock()

	// Condition negate fails -> skipped_condition
	mb.rules[0].Conditions[0].Negate = true
	recSkip, err := eng.RunRuleNow(ctx, "rule_unknown", false, "manual neg")
	if err != nil || recSkip.Status != "skipped_condition" {
		t.Fatalf("expected skipped_condition with negated true condition, got err=%v rec=%+v", err, recSkip)
	}
}

func TestEngineScheduleLogrotateAndSustainedMetric(t *testing.T) {
	var nowMu sync.Mutex
	now := time.Date(2027, 1, 1, 4, 0, 0, 0, time.UTC)
	mb := &mockBridge{
		condResult: true,
		metrics:    MetricsSnapshot{TempC: 82.5},
		rules: []config.WaggleRule{
			{
				ID:      "r_cron",
				Name:    "4AM Maint",
				Enabled: true,
				Trigger: config.WaggleTrigger{Type: "schedule.cron", Params: map[string]any{"cron": "0 4 * * *"}},
				Actions: []config.WaggleAction{{Type: "logs.rotate"}},
			},
			{
				ID:      "r_temp",
				Name:    "High Temp",
				Enabled: true,
				Trigger: config.WaggleTrigger{Type: "system.temp_high", Params: map[string]any{"threshold_c": 80, "for_sec": 30}},
				Actions: []config.WaggleAction{{Type: "log.record", Params: map[string]any{"msg": "Hot {{system.temp_c}}"}}},
			},
		},
	}
	eng := NewEngine(mb)
	eng.nowFn = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng.Start(ctx)
	defer eng.Stop()

	// Evaluate 04:00 tick -> fires r_cron AND built-in hourly logrotate
	eng.EvaluateScheduleTick(ctx, now)
	// First metric tick records sustainSince; should NOT fire yet (for_sec=30)
	eng.EvaluateMetricsTick(ctx)
	time.Sleep(80 * time.Millisecond)

	mb.mu.Lock()
	if mb.logrotateRuns != 1 || len(mb.executed) != 1 {
		t.Fatalf("expected logrotate=1 and 1 cron execution, got logrotate=%d exec=%v", mb.logrotateRuns, mb.executed)
	}
	mb.mu.Unlock()

	// Advance 35 seconds -> sustained threshold triggers r_temp!
	nowMu.Lock()
	now = now.Add(35 * time.Second)
	nowMu.Unlock()
	eng.EvaluateMetricsTick(ctx)
	time.Sleep(80 * time.Millisecond)

	mb.mu.Lock()
	if len(mb.executed) != 2 || mb.executed[1] != "r_temp:log.record:Hot 82.5" {
		t.Fatalf("expected sustained temp trigger execution, got %v", mb.executed)
	}
	mb.mu.Unlock()
}

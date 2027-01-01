// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2027 Y.A.C. (yalcer)
// Project: NetBeeRF (https://github.com/yalcer/NetBee)

package waggle

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/yalcer/netbee/netbeed/internal/config"
)

const (
	MaxRules             = 48
	MaxConditions        = 8
	MaxActions           = 10
	MaxRunHistory        = 100
	MaxDelaySec          = 300
	MaxScriptBytes       = 16384
	DefaultActionTimeout = 30 * time.Second
	WorkerPoolSize       = 4
)

var validRuleIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{2,64}$`)

// Event represents an internal router event published onto the WaggleBus.
type Event struct {
	Type       string             `json:"type"`
	Source     string             `json:"source,omitempty"`
	Timestamp  time.Time          `json:"timestamp"`
	Data       map[string]string  `json:"data,omitempty"`
	Numeric    map[string]float64 `json:"numeric,omitempty"`
	FromWaggle bool               `json:"-"` // Anti-loop marker: never re-triggers other rules
}

// MetricsSnapshot carries router hardware, WAN, DNS, and traffic metrics for threshold triggers & conditions.
type MetricsSnapshot struct {
	CPUPct          float64
	RAMPct          float64
	TempC           float64
	WANOnline       bool
	WANRxMbps       float64
	WANTxMbps       float64
	WANLatencyMs    float64
	DNSBlockedPerMn float64
	ActiveCategories map[string]bool            // "game", "voice", "video", "bulk"
	DeviceTraffic   map[string]DeviceMetricInfo // keyed by lowercase MAC or IP
}

type DeviceMetricInfo struct {
	IP       string
	MAC      string
	Name     string
	Mbps     float64
	Category string
}

// StepResult records the outcome of a single action step inside a rule execution.
type StepResult struct {
	Index      int    `json:"index"`
	Type       string `json:"type"`
	Status     string `json:"status"` // "ok" | "error" | "dry_run" | "skipped"
	DurationMs int64  `json:"duration_ms"`
	Output     string `json:"output,omitempty"`
	Error      string `json:"error,omitempty"`
}

// RunRecord captures one rule execution in the in-memory ring buffer.
type RunRecord struct {
	ID            string       `json:"id"`
	RuleID        string       `json:"rule_id"`
	RuleName      string       `json:"rule_name"`
	TriggerType   string       `json:"trigger_type"`
	TriggerReason string       `json:"trigger_reason"`
	DryRun        bool         `json:"dry_run,omitempty"`
	StartedAt     string       `json:"started_at"`
	DurationMs    int64        `json:"duration_ms"`
	Status        string       `json:"status"` // "ok" | "partial" | "error" | "skipped_condition" | "skipped_cooldown" | "dry_run"
	Error         string       `json:"error,omitempty"`
	Steps         []StepResult `json:"steps"`
}

// RuleRuntimeStats exposes live schedule & last-run metadata per rule without mutating state.json.
type RuleRuntimeStats struct {
	NextRunAt     string `json:"next_run_at,omitempty"`
	LastRunAt     string `json:"last_run_at,omitempty"`
	LastStatus    string `json:"last_status,omitempty"`
	LastError     string `json:"last_error,omitempty"`
	RunCount      int    `json:"run_count"`
	CooldownUntil string `json:"cooldown_until,omitempty"`
}

// EngineSummary holds top-level KPI metrics for the Hive Waggle Actions dashboard.
type EngineSummary struct {
	TotalRules        int    `json:"total_rules"`
	EnabledRules      int    `json:"enabled_rules"`
	RunsLast24h       int    `json:"runs_last_24h"`
	ErrorsLast24h     int    `json:"errors_last_24h"`
	NextScheduledAt   string `json:"next_scheduled_at,omitempty"`
	NextScheduledRule string `json:"next_scheduled_rule,omitempty"`
}

// HostBridge connects the pure waggle engine to live netbeed subsystems.
type HostBridge interface {
	ListRules() []config.WaggleRule
	EvalCondition(ctx context.Context, cond config.WaggleCondition, ev Event, now time.Time) (bool, string, error)
	ExecAction(ctx context.Context, act config.WaggleAction, rule config.WaggleRule, vars map[string]string, dryRun bool) (string, error)
	SampleMetrics(ctx context.Context) MetricsSnapshot
	RunHousekeepingLogrotate(ctx context.Context)
}

// SupportedTriggerTypes enumerates every valid trigger ID.
var SupportedTriggerTypes = map[string]bool{
	"schedule.cron":           true,
	"schedule.interval":       true,
	"system.boot":             true,
	"manual":                  true,
	"wan.down":                true,
	"wan.up":                  true,
	"wan.ip_changed":          true,
	"wan.latency_high":        true,
	"wan.throughput_high":     true,
	"device.connected":        true,
	"device.disconnected":     true,
	"device.unknown_joined":   true,
	"device.traffic_high":     true,
	"traffic.category_active": true,
	"vpn.client_down":         true,
	"vpn.client_up":           true,
	"vpn.peer_connected":      true,
	"vpn.peer_disconnected":   true,
	"dns.block_spike":         true,
	"system.temp_high":        true,
	"system.resource_high":    true,
	"service.crashed":         true,
}

// SupportedConditionTypes enumerates every valid condition ID.
var SupportedConditionTypes = map[string]bool{
	"time.between":          true,
	"wan.status":            true,
	"device.online":         true,
	"vpn.client_active":     true,
	"adblock.enabled":       true,
	"sqm.enabled":           true,
	"traffic.category_busy": true,
	"metric.compare":        true,
}

// SupportedActionTypes enumerates every valid action ID.
var SupportedActionTypes = map[string]bool{
	"device.pause":                true,
	"device.unpause":              true,
	"device.wol":                  true,
	"device.qos_tier":             true,
	"vpn.client_toggle":           true,
	"vpn.client_assign_device":    true,
	"vpn.server_toggle":           true,
	"vpn.peer_toggle":             true,
	"adblock.toggle":              true,
	"adblock.service_set":         true,
	"dns.flush_cache":             true,
	"dns.update_blocklists":       true,
	"firewall.rule_toggle":        true,
	"firewall.port_forward_toggle": true,
	"firewall.reload":             true,
	"wan.reconnect":               true,
	"conntrack.flush":             true,
	"ddns.update":                 true,
	"sqm.toggle":                  true,
	"sqm.set_bandwidth":           true,
	"webhook.http":                true,
	"log.record":                  true,
	"service.action":              true,
	"logs.rotate":                 true,
	"system.reboot":               true,
	"script.shell":                true,
	"flow.delay":                  true,
}

// ParamString extracts a trimmed string parameter from a Params map.
func ParamString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch tv := v.(type) {
	case string:
		return strings.TrimSpace(tv)
	case float64:
		if tv == float64(int64(tv)) {
			return fmt.Sprintf("%d", int64(tv))
		}
		return fmt.Sprintf("%g", tv)
	case int:
		return fmt.Sprintf("%d", tv)
	case bool:
		if tv {
			return "true"
		}
		return "false"
	default:
		return strings.TrimSpace(fmt.Sprintf("%v", v))
	}
}

// ParamFloat extracts a numeric parameter with a fallback default.
func ParamFloat(m map[string]any, key string, def float64) float64 {
	if m == nil {
		return def
	}
	v, ok := m[key]
	if !ok || v == nil {
		return def
	}
	switch tv := v.(type) {
	case float64:
		return tv
	case int:
		return float64(tv)
	case int64:
		return float64(tv)
	case string:
		var f float64
		if _, err := fmt.Sscanf(strings.TrimSpace(tv), "%f", &f); err == nil {
			return f
		}
	}
	return def
}

// ParamInt extracts an integer parameter with a fallback default.
func ParamInt(m map[string]any, key string, def int) int {
	return int(ParamFloat(m, key, float64(def)))
}

// ParamBool extracts a boolean parameter with a fallback default.
func ParamBool(m map[string]any, key string, def bool) bool {
	if m == nil {
		return def
	}
	v, ok := m[key]
	if !ok || v == nil {
		return def
	}
	switch tv := v.(type) {
	case bool:
		return tv
	case string:
		s := strings.ToLower(strings.TrimSpace(tv))
		if s == "true" || s == "1" || s == "yes" {
			return true
		}
		if s == "false" || s == "0" || s == "no" {
			return false
		}
	case float64:
		return tv != 0
	}
	return def
}

// ParamStringSlice extracts a []string parameter from []string, []any, or comma-separated string.
func ParamStringSlice(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	var out []string
	switch tv := v.(type) {
	case []string:
		for _, s := range tv {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
	case []any:
		for _, item := range tv {
			if s := strings.TrimSpace(fmt.Sprintf("%v", item)); s != "" {
				out = append(out, s)
			}
		}
	case string:
		for _, part := range strings.Split(tv, ",") {
			if s := strings.TrimSpace(part); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// ValidateRule enforces structural, bounds, and schedule correctness on a WaggleRule.
func ValidateRule(r *config.WaggleRule) error {
	r.ID = strings.TrimSpace(r.ID)
	r.Name = strings.TrimSpace(r.Name)
	r.Description = strings.TrimSpace(r.Description)
	if r.ID == "" || !validRuleIDRe.MatchString(r.ID) {
		return fmt.Errorf("invalid rule id %q", r.ID)
	}
	if r.Name == "" || len(r.Name) > 80 || strings.ContainsAny(r.Name, "\r\n\x00") {
		return fmt.Errorf("rule name must be 1..80 printable characters")
	}
	if len(r.Description) > 240 {
		r.Description = r.Description[:240]
	}
	if r.ConditionMode == "" {
		r.ConditionMode = "all"
	}
	if r.ConditionMode != "all" && r.ConditionMode != "any" {
		return fmt.Errorf("condition_mode must be 'all' or 'any'")
	}
	if r.CooldownSec < 0 || r.CooldownSec > 86400 {
		return fmt.Errorf("cooldown_sec must be between 0 and 86400")
	}
	if r.Trigger.Params == nil {
		r.Trigger.Params = map[string]any{}
	}
	if !SupportedTriggerTypes[r.Trigger.Type] {
		return fmt.Errorf("unsupported trigger type %q", r.Trigger.Type)
	}
	switch r.Trigger.Type {
	case "schedule.cron":
		expr := ParamString(r.Trigger.Params, "cron")
		if err := ValidateCron(expr); err != nil {
			return err
		}
		r.Trigger.Params["cron"] = strings.Join(strings.Fields(expr), " ")
	case "schedule.interval":
		mins := ParamInt(r.Trigger.Params, "every_minutes", 0)
		if mins < 1 || mins > 10080 {
			return fmt.Errorf("schedule.interval every_minutes must be between 1 and 10080")
		}
	case "system.boot":
		d := ParamInt(r.Trigger.Params, "delay_sec", 0)
		if d < 0 || d > 300 {
			return fmt.Errorf("system.boot delay_sec must be between 0 and 300")
		}
	}

	if len(r.Conditions) > MaxConditions {
		return fmt.Errorf("maximum of %d conditions allowed per rule", MaxConditions)
	}
	for i := range r.Conditions {
		c := &r.Conditions[i]
		if c.Params == nil {
			c.Params = map[string]any{}
		}
		if !SupportedConditionTypes[c.Type] {
			return fmt.Errorf("unsupported condition type %q at index %d", c.Type, i)
		}
	}

	if len(r.Actions) == 0 {
		return fmt.Errorf("at least one action is required")
	}
	if len(r.Actions) > MaxActions {
		return fmt.Errorf("maximum of %d actions allowed per rule", MaxActions)
	}
	for i := range r.Actions {
		a := &r.Actions[i]
		if a.Params == nil {
			a.Params = map[string]any{}
		}
		if !SupportedActionTypes[a.Type] {
			return fmt.Errorf("unsupported action type %q at index %d", a.Type, i)
		}
		switch a.Type {
		case "flow.delay":
			sec := ParamInt(a.Params, "seconds", 0)
			if sec < 1 || sec > MaxDelaySec {
				return fmt.Errorf("flow.delay seconds must be between 1 and %d", MaxDelaySec)
			}
		case "webhook.http":
			u := ParamString(a.Params, "url")
			if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
				return fmt.Errorf("webhook.http url must start with http:// or https://")
			}
		case "script.shell":
			body := ParamString(a.Params, "script")
			if body == "" {
				return fmt.Errorf("script.shell requires non-empty script body")
			}
			if len(body) > MaxScriptBytes {
				return fmt.Errorf("script.shell exceeds %d byte limit", MaxScriptBytes)
			}
		}
	}
	return nil
}

// isMetricTrigger reports whether a trigger requires periodic metric sampling.
func isMetricTrigger(t string) bool {
	switch t {
	case "wan.latency_high", "wan.throughput_high", "device.traffic_high",
		"traffic.category_active", "dns.block_spike", "system.temp_high", "system.resource_high":
		return true
	default:
		return false
	}
}

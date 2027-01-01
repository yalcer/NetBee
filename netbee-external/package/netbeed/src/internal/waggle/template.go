// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2027 Y.A.C. (yalcer)
// Project: NetBeeRF (https://github.com/yalcer/NetBee)

package waggle

import (
	"fmt"
	"strings"
	"time"

	"github.com/yalcer/netbee/netbeed/internal/config"
)

// RenderTemplate substitutes {{key}} tokens in text using vars.
// Unknown placeholders are left untouched so static braces or JSON payloads remain intact.
func RenderTemplate(raw string, vars map[string]string) string {
	if raw == "" || !strings.Contains(raw, "{{") {
		return raw
	}
	var b strings.Builder
	b.Grow(len(raw))
	i := 0
	for i < len(raw) {
		start := strings.Index(raw[i:], "{{")
		if start < 0 {
			b.WriteString(raw[i:])
			break
		}
		b.WriteString(raw[i : i+start])
		end := strings.Index(raw[i+start+2:], "}}")
		if end < 0 {
			b.WriteString(raw[i+start:])
			break
		}
		key := strings.TrimSpace(raw[i+start+2 : i+start+2+end])
		if val, ok := vars[key]; ok {
			b.WriteString(val)
		} else {
			b.WriteString(raw[i+start : i+start+2+end+2])
		}
		i += start + 2 + end + 2
	}
	return b.String()
}

// BuildTemplateVars constructs the template variable map available to webhook/log actions.
func BuildTemplateVars(ev Event, rule config.WaggleRule, now time.Time) map[string]string {
	vars := map[string]string{
		"rule.id":      rule.ID,
		"rule.name":    rule.Name,
		"trigger.type": ev.Type,
		"timestamp":    now.Format(time.RFC3339),
		"time":         now.Format("15:04:05"),
		"date":         now.Format("2006-01-02"),
	}
	for k, v := range ev.Data {
		vars[k] = v
	}
	for k, v := range ev.Numeric {
		vars[k] = fmt.Sprintf("%.1f", v)
	}
	return vars
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBeeRF (https://github.com/yalcer/NetBee)

package waggle

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// CronSchedule represents a parsed 5-field standard cron expression:
// minute (0-59), hour (0-23), day-of-month (1-31), month (1-12), day-of-week (0-6, Sun=0).
type CronSchedule struct {
	Expr      string
	Minutes   [60]bool
	Hours     [24]bool
	Days      [32]bool // 1..31
	Months    [13]bool // 1..12
	Weekdays  [7]bool  // 0..6 (Sunday=0)
	DomWild   bool
	DowWild   bool
}

// ValidateCron strictly validates a standard 5-field cron expression ("min hour dom month dow").
func ValidateCron(expr string) error {
	_, err := ParseCron(expr)
	return err
}

func parseCronField(tok string, minVal, maxVal int, dst []bool, mapSevenToZero bool) error {
	for _, part := range strings.Split(tok, ",") {
		if part == "" {
			return fmt.Errorf("empty cron list element")
		}
		base, stepStr, hasStep := strings.Cut(part, "/")
		step := 1
		if hasStep {
			var err error
			step, err = strconv.Atoi(stepStr)
			if err != nil || step < 1 || step > maxVal {
				return fmt.Errorf("invalid cron step %q", stepStr)
			}
		}
		var lo, hi int
		if base == "*" {
			lo, hi = minVal, maxVal
		} else if startStr, endStr, isRange := strings.Cut(base, "-"); isRange {
			var errA, errB error
			lo, errA = strconv.Atoi(startStr)
			hi, errB = strconv.Atoi(endStr)
			if errA != nil || errB != nil || lo < minVal || hi > maxVal || lo > hi {
				return fmt.Errorf("invalid cron range %q", base)
			}
		} else {
			n, err := strconv.Atoi(base)
			if err != nil || n < minVal || n > maxVal {
				return fmt.Errorf("cron value %q out of bounds (%d..%d)", base, minVal, maxVal)
			}
			if hasStep {
				lo, hi = n, maxVal
			} else {
				lo, hi = n, n
			}
		}
		for v := lo; v <= hi; v += step {
			idx := v
			if mapSevenToZero && idx == 7 {
				idx = 0
			}
			if idx >= 0 && idx < len(dst) {
				dst[idx] = true
			}
		}
	}
	return nil
}

// ParseCron parses a 5-field cron expression into bitmaps for fast matching and NextFire lookup.
func ParseCron(expr string) (*CronSchedule, error) {
	if strings.ContainsAny(expr, "\n\r\x00#;") {
		return nil, fmt.Errorf("cron schedule contains forbidden characters")
	}
	fields := strings.Fields(expr)
	if len(fields) != 5 {
		return nil, fmt.Errorf("cron schedule must have exactly 5 fields (minute hour day month weekday)")
	}
	s := &CronSchedule{
		Expr:    strings.Join(fields, " "),
		DomWild: fields[2] == "*",
		DowWild: fields[4] == "*",
	}
	if err := parseCronField(fields[0], 0, 59, s.Minutes[:], false); err != nil {
		return nil, err
	}
	if err := parseCronField(fields[1], 0, 23, s.Hours[:], false); err != nil {
		return nil, err
	}
	if err := parseCronField(fields[2], 1, 31, s.Days[:], false); err != nil {
		return nil, err
	}
	if err := parseCronField(fields[3], 1, 12, s.Months[:], false); err != nil {
		return nil, err
	}
	if err := parseCronField(fields[4], 0, 7, s.Weekdays[:], true); err != nil {
		return nil, err
	}
	return s, nil
}

// Matches reports whether timestamp t (evaluated at minute granularity in t's Location) matches the schedule.
func (s *CronSchedule) Matches(t time.Time) bool {
	if !s.Months[int(t.Month())] || !s.Hours[t.Hour()] || !s.Minutes[t.Minute()] {
		return false
	}
	domMatch := s.Days[t.Day()]
	dowMatch := s.Weekdays[int(t.Weekday())]
	// Standard Vixie/BusyBox cron semantics: if both DOM and DOW are restricted, either matches (OR);
	// otherwise both must match (AND).
	if !s.DomWild && !s.DowWild {
		return domMatch || dowMatch
	}
	return domMatch && dowMatch
}

// NextFire computes the next wall-clock minute strictly after `after` matching this schedule.
func (s *CronSchedule) NextFire(after time.Time) (time.Time, bool) {
	t := after.Truncate(time.Minute).Add(time.Minute)
	limit := t.Add(366 * 24 * time.Hour)
	for t.Before(limit) {
		if !s.Months[int(t.Month())] {
			// Jump to 1st of next month 00:00
			t = time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, t.Location())
			continue
		}
		domMatch := s.Days[t.Day()]
		dowMatch := s.Weekdays[int(t.Weekday())]
		dayOK := (domMatch && dowMatch)
		if !s.DomWild && !s.DowWild {
			dayOK = domMatch || dowMatch
		}
		if !dayOK {
			t = time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, t.Location())
			continue
		}
		if !s.Hours[t.Hour()] {
			t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour()+1, 0, 0, 0, t.Location())
			continue
		}
		if !s.Minutes[t.Minute()] {
			t = t.Add(time.Minute)
			continue
		}
		return t, true
	}
	return time.Time{}, false
}

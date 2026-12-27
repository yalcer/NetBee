// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

package sys

import (
	"math"
	"testing"
)

func TestParsePMICReadADC(t *testing.T) {
	sample := `
 3V7_WL_SW_A current(0)=0.05074836A
   3V3_SYS_A current(1)=0.12000000A
   1V8_SYS_A current(2)=0.20000000A
  VDD_CORE_A current(7)=1.80000000A
 3V7_WL_SW_V volt(8)=3.70000000V
   3V3_SYS_V volt(9)=3.30000000V
   1V8_SYS_V volt(10)=1.80000000V
  VDD_CORE_V volt(15)=0.85000000V
     EXT5V_V volt(24)=5.14020000V
`
	w, v5 := ParsePMICReadADC(sample)
	if w == nil || v5 == nil {
		t.Fatalf("expected non-nil watts & ext5V, got w=%v v5=%v", w, v5)
	}
	// Expected: 0.05074836*3.7 + 0.12*3.3 + 0.20*1.8 + 1.80*0.85 = 0.18777 + 0.396 + 0.36 + 1.53 = 2.47377 -> 2.5 W
	if math.Abs(*w-2.5) > 0.05 {
		t.Fatalf("expected ~2.5W, got %.2fW", *w)
	}
	if math.Abs(*v5-5.14) > 0.01 {
		t.Fatalf("expected 5.14V, got %.2fV", *v5)
	}

	if wEmpty, vEmpty := ParsePMICReadADC(""); wEmpty != nil || vEmpty != nil {
		t.Fatalf("expected nil on empty input, got %v %v", wEmpty, vEmpty)
	}
}

func TestReadPMICPowerLive(t *testing.T) {
	raw, err := queryVcioGencmd("pmic_read_adc")
	if err != nil {
		t.Skipf("non-RPi host (no /dev/vcio): %v", err)
	}
	w, v5 := ParsePMICReadADC(raw)
	t.Logf("raw pmic_read_adc (%d bytes):\n%s", len(raw), raw)
	if w == nil || *w <= 0 {
		t.Fatalf("expected positive power watts from live RPi PMIC, got %v", w)
	}
	t.Logf("parsed live RPi power: %.1f W, ext5V=%v", *w, v5)
}

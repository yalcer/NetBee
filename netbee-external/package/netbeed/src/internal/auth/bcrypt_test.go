// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

package auth

import (
	"strings"
	"testing"
)

func TestBcryptKnownVectorsAndRoundTrip(t *testing.T) {
	// Exact hash shipped in AdGuardHome.yaml for "netbee"
	aghDefaultHash := "$2b$12$UiGQSiUDfSYIXgWeaPk2LuFqAf.LRqms6o9ojTaQkp5lDErMvSPly"
	if !BcryptVerify(aghDefaultHash, "netbee") {
		t.Fatalf("BcryptVerify failed on known AdGuardHome $2b$12$ hash")
	}
	if BcryptVerify(aghDefaultHash, "wrong-password") {
		t.Fatalf("BcryptVerify unexpectedly accepted wrong password")
	}

	// OpenBSD standard $2a$ test vector for password "a"
	vec := "$2a$06$m0CrhHm10qJ3lXRY.5zDGO3rS2KdeeWLuGmsfGlMfOxih58VYVfxe"
	if !BcryptVerify(vec, "a") {
		t.Fatalf("BcryptVerify failed on OpenBSD standard vector")
	}

	// Round-trip generation
	h, err := BcryptHash("RandomPerDeviceSecret_2026!", 10)
	if err != nil {
		t.Fatalf("BcryptHash failed: %v", err)
	}
	if !strings.HasPrefix(h, "$2b$10$") || len(h) != 60 {
		t.Fatalf("unexpected bcrypt hash format: %q (len=%d)", h, len(h))
	}
	if !BcryptVerify(h, "RandomPerDeviceSecret_2026!") {
		t.Fatalf("BcryptVerify failed on freshly generated hash")
	}
	if BcryptVerify(h, "RandomPerDeviceSecret_2026?") {
		t.Fatalf("BcryptVerify matched modified password")
	}
}

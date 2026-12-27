// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

package sys

import (
	"bytes"
	"math"
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

const (
	vcioDevicePath        = "/dev/vcio"
	rpiTagGetGencmdResult = 0x00030080
	rpiMboxStatusSuccess  = 0x80000000
	gencmdMaxString       = 2048
)

// vcioIoctlMboxProperty returns _IOWR(100, 0, char *) for the current pointer width.
func vcioIoctlMboxProperty() uintptr {
	ptrSize := unsafe.Sizeof(uintptr(0))
	return (3 << 30) | (ptrSize << 16) | (100 << 8) | 0
}

// ReadPMICPower queries the Raspberry Pi 5 PMIC ADC via /dev/vcio ("pmic_read_adc")
// without spawning external binaries, returning total board rail power in Watts and
// the 5V input rail voltage when supported. On non-RPi hosts (e.g. QEMU) it returns nil, nil.
func ReadPMICPower() (watts *float64, ext5V *float64) {
	raw, err := queryVcioGencmd("pmic_read_adc")
	if err != nil || raw == "" {
		return nil, nil
	}
	return ParsePMICReadADC(raw)
}

func queryVcioGencmd(cmd string) (string, error) {
	if len(cmd)+1 >= gencmdMaxString {
		return "", syscall.EINVAL
	}
	f, err := os.OpenFile(vcioDevicePath, os.O_RDWR, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()

	// Layout mirrors official Raspberry Pi vcgencmd mailbox property buffer:
	// [0] total_bytes, [1] req/resp code, [2] tag (0x30080), [3] value_buf_len,
	// [4] req_len, [5] err_code, [6..] NUL-terminated command / response, [end] 0.
	buf := make([]uint32, 6+(gencmdMaxString/4)+1)
	buf[0] = uint32(len(buf) * 4)
	buf[1] = 0
	buf[2] = rpiTagGetGencmdResult
	buf[3] = gencmdMaxString
	buf[4] = 0
	buf[5] = 0

	payload := unsafe.Slice((*byte)(unsafe.Pointer(&buf[6])), gencmdMaxString)
	copy(payload, cmd)
	payload[len(cmd)] = 0
	buf[len(buf)-1] = 0

	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		vcioIoctlMboxProperty(),
		uintptr(unsafe.Pointer(&buf[0])),
	)
	if errno != 0 {
		return "", errno
	}
	if buf[1] != rpiMboxStatusSuccess || buf[5] != 0 {
		return "", syscall.EIO
	}

	if idx := bytes.IndexByte(payload, 0); idx >= 0 {
		return string(payload[:idx]), nil
	}
	return string(payload), nil
}

// ParsePMICReadADC sums V*I across all matched PMIC rail pairs from a Raspberry Pi 5
// `pmic_read_adc` text dump and extracts EXT5V_V when present.
func ParsePMICReadADC(raw string) (watts *float64, ext5V *float64) {
	amps := make(map[string]float64, 16)
	volts := make(map[string]float64, 16)

	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := fields[0]
		eq := strings.IndexByte(fields[1], '=')
		if eq < 0 || eq+1 >= len(fields[1]) {
			continue
		}
		valStr := fields[1][eq+1:]
		switch {
		case strings.HasSuffix(name, "_A") && strings.HasSuffix(valStr, "A"):
			if v, err := strconv.ParseFloat(strings.TrimSuffix(valStr, "A"), 64); err == nil && v >= 0 {
				amps[strings.TrimSuffix(name, "_A")] = v
			}
		case strings.HasSuffix(name, "_V") && strings.HasSuffix(valStr, "V"):
			if v, err := strconv.ParseFloat(strings.TrimSuffix(valStr, "V"), 64); err == nil && v >= 0 {
				base := strings.TrimSuffix(name, "_V")
				volts[base] = v
				if base == "EXT5V" {
					v5 := math.Round(v*100) / 100
					ext5V = &v5
				}
			}
		}
	}

	totalW := 0.0
	matched := 0
	for rail, a := range amps {
		if v, ok := volts[rail]; ok {
			totalW += a * v
			matched++
		}
	}
	if matched > 0 {
		w := math.Round(totalW*10) / 10
		watts = &w
	}
	return watts, ext5V
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

package sys

import (
	"bytes"
	"fmt"
	"hash/fnv"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type OSInfo struct {
	Name       string `json:"name"`
	Version    string `json:"version"`
	PrettyName string `json:"pretty_name"`
	Board      string `json:"board"`
	Arch       string `json:"arch"`
	Kernel     string `json:"kernel"`
}

type DiskUsage struct {
	Mount   string `json:"mount"`
	TotalMB uint64 `json:"total_mb"`
	UsedMB  uint64 `json:"used_mb"`
	FreeMB  uint64 `json:"free_mb"`
	UsedPct int    `json:"used_pct"`
}

type SystemOverview struct {
	Hostname       string      `json:"hostname"`
	BoardModel     string      `json:"board_model,omitempty"`
	OS             OSInfo      `json:"os"`
	Time           string      `json:"time"`
	Timezone       string      `json:"timezone"`
	UptimeSec      int64       `json:"uptime_seconds"`
	LoadAvg        [3]float64  `json:"load_avg"`
	CPUCores       int         `json:"cpu_cores"`
	CPUFreqMHz     *int        `json:"cpu_freq_mhz"`
	CPUGovernor    string      `json:"cpu_governor,omitempty"`
	CPUTempC       *float64    `json:"cpu_temp_c"`
	FanRPM         *int        `json:"fan_rpm"`
	CoolingState   *int        `json:"cooling_state"`
	Undervoltage   bool        `json:"undervoltage"`
	PowerWatts     *float64    `json:"power_watts"`
	Ext5V          *float64    `json:"ext_5v"`
	MemTotalMB     uint64      `json:"mem_total_mb"`
	MemUsedMB      uint64      `json:"mem_used_mb"`
	MemAvailMB     uint64      `json:"mem_avail_mb"`
	ConntrackCount int         `json:"conntrack_count"`
	ConntrackMax   int         `json:"conntrack_max"`
	RootfsExpanded bool        `json:"rootfs_expanded"`
	Disks          []DiskUsage `json:"disks"`
}

type ServiceStatus struct {
	Name               string   `json:"name"`
	Kind               string   `json:"kind,omitempty"`
	Description        string   `json:"description"`
	InitScript         string   `json:"init_script,omitempty"`
	Running            bool     `json:"running"`
	Autostart          bool     `json:"autostart"`
	CanToggleAutostart bool     `json:"can_toggle_autostart"`
	PID                string   `json:"pid,omitempty"`
	Actions            []string `json:"actions"`
}

type ManagedServiceDef struct {
	Name           string
	Kind           string
	Description    string
	ProcName       string
	PIDFiles       []string
	InitScript     string
	SupportsReload bool
	CriticalBoot   bool
	Actions        []string
}

var ManagedServices = []ManagedServiceDef{
	{"netbeed", "daemon", "Hive HTTPS Control Plane & Telemetry API", "netbeed", []string{"/var/run/netbeed.pid"}, "/etc/init.d/S90netbeed", true, true, []string{"restart", "reload"}},
	{"netbee-dnsd", "daemon", "Headless DNS Resolver, AdBlock & DoT/DoH Engine", "netbee-dnsd", []string{"/var/run/netbee-dnsd.pid"}, "/etc/init.d/S85netbee-dnsd", true, true, []string{"start", "stop", "restart", "reload"}},
	{"netbee-dhcpd", "daemon", "Independent LAN DHCPv4 Server", "netbee-dhcpd", []string{"/var/run/netbee-dhcpd.pid"}, "/etc/init.d/S84netbee-dhcpd", true, true, []string{"start", "stop", "restart", "reload"}},
	{"dropbear", "daemon", "Secure Shell (SSH) Access Server", "dropbear", []string{"/var/run/dropbear.pid"}, "/etc/init.d/S50dropbear", true, false, []string{"start", "stop", "restart", "reload"}},
	{"chronyd", "daemon", "Network Time Protocol (NTP) Client & Server", "chronyd", []string{"/var/run/chrony/chronyd.pid", "/var/run/chronyd.pid"}, "/etc/init.d/S49chronyd", false, false, []string{"start", "stop", "restart"}},
	{"dhcpcd", "daemon", "WAN DHCPv4 & IPv6 Prefix Delegation Client", "dhcpcd", []string{"/var/run/dhcpcd/pid", "/var/run/dhcpcd.pid"}, "/etc/init.d/S41dhcpcd", true, true, []string{"start", "stop", "restart", "reload"}},
	{"pppd", "daemon", "PPPoE / Fiber ONT Session Daemon", "pppd", []string{"/var/run/pppd/ppp0.pid", "/var/run/ppp0.pid"}, "", false, true, []string{"start", "stop", "restart"}},
	{"radvd", "daemon", "IPv6 Router Advertisement Daemon (SLAAC)", "radvd", []string{"/var/run/radvd.pid"}, "/etc/init.d/S50radvd", true, false, []string{"start", "stop", "restart", "reload"}},
	{"netbee-flowd", "daemon", "Smart QoS & Live eBPF Flow Engine", "netbee-flowd", []string{"/var/run/netbee-flowd.pid"}, "/etc/init.d/S44netbee-flowd", true, false, []string{"start", "stop", "restart", "reload"}},
	{"vnstatd", "daemon", "Persistent Interface Traffic Accounting", "vnstatd", []string{"/var/run/vnstatd.pid", "/var/run/vnstat/vnstat.pid"}, "/etc/init.d/S86vnstatd", true, false, []string{"start", "stop", "restart", "reload"}},
	{"watchdog", "daemon", "Hardware Watchdog Keepalive Daemon", "watchdog", []string{"/var/run/watchdog.pid"}, "/etc/init.d/S15watchdog", true, false, []string{"start", "stop", "restart", "reload"}},
	{"triggerhappy", "daemon", "Hardware Power Button Event Daemon", "thd", []string{"/var/run/thd.pid"}, "/etc/init.d/S10triggerhappy", false, false, []string{"start", "stop", "restart"}},
	{"crond", "daemon", "Scheduled Maintenance & Log Rotation Daemon", "crond", []string{"/var/run/crond.pid"}, "/etc/init.d/S50crond", true, false, []string{"start", "stop", "restart", "reload"}},
	{"syslogd", "daemon", "In-Memory System Ring-Buffer Logger", "syslogd", []string{"/var/run/syslogd.pid"}, "/etc/init.d/S01syslogd", true, false, []string{"start", "stop", "restart", "reload"}},
	{"klogd", "daemon", "Kernel Ring-Buffer Log Collector", "klogd", []string{"/var/run/klogd.pid"}, "/etc/init.d/S02klogd", true, false, []string{"start", "stop", "restart", "reload"}},
	{"udevd", "daemon", "Dynamic Device & NIC Hotplug Manager", "udevd", []string{"/var/run/udevd.pid"}, "/etc/init.d/S10udevd", false, true, []string{"restart"}},
	{"nftables", "kernel", "Stateful Packet Filter & NAT Engine", "", nil, "/etc/init.d/S35nftables", true, true, []string{"start", "restart", "reload"}},
	{"nft-offload", "kernel", "Fastpath Connection Flowtable Offload", "", nil, "/etc/init.d/S42nft-offload", true, false, []string{"start", "stop", "restart", "reload"}},
	{"packet-steering", "kernel", "Multi-Core RPS/RFS Queue Steering", "", nil, "/etc/init.d/S18packet-steering", true, false, []string{"start", "stop", "restart", "reload"}},
	{"sqm", "kernel", "CAKE Smart Queue Management Traffic Shaper", "", nil, "/etc/init.d/S45sqm", true, false, []string{"start", "stop", "restart", "reload"}},
	{"local", "oneshot", "Custom Post-Boot Startup Script", "", nil, "/etc/init.d/S99local", false, false, []string{"start", "restart"}},
}

// DisabledInitPath converts /etc/init.d/S85netbee-dnsd -> /etc/init.d/K85netbee-dnsd.
func DisabledInitPath(sPath string) string {
	dir, base := filepath.Split(sPath)
	if strings.HasPrefix(base, "S") && len(base) > 1 {
		return filepath.Join(dir, "K"+base[1:])
	}
	return sPath
}

// ResolveServiceInitScript locates either the active S??* or boot-disabled K??* script on disk.
func ResolveServiceInitScript(sPath string) (actualPath string, enabledOnDisk bool, foundOnDisk bool) {
	if sPath == "" {
		return "", false, false
	}
	if _, err := os.Stat(sPath); err == nil {
		return sPath, true, true
	}
	kPath := DisabledInitPath(sPath)
	if kPath != sPath {
		if _, err := os.Stat(kPath); err == nil {
			return kPath, false, true
		}
	}
	return sPath, true, false
}

// RunInitScript resolves S??* vs boot-disabled K??* before invoking the init script.
func RunInitScript(timeout time.Duration, canonicalPath string, args ...string) (CmdResult, error) {
	resolved, _, _ := ResolveServiceInitScript(canonicalPath)
	return Run(timeout, resolved, args...)
}

func ReadOSInfo() OSInfo {
	info := OSInfo{Name: "NetBee OS", Arch: "aarch64", Board: "rpi5"}
	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			v = strings.Trim(v, `"`)
			switch k {
			case "NAME":
				info.Name = v
			case "VERSION":
				info.Version = v
			case "PRETTY_NAME":
				info.PrettyName = v
			case "BOARD":
				info.Board = v
			case "ARCH":
				info.Arch = v
			}
		}
	}
	if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		info.Kernel = strings.TrimSpace(string(data))
	}
	return info
}

func ReadDiskUsage(mount string) DiskUsage {
	var st syscall.Statfs_t
	du := DiskUsage{Mount: mount}
	if err := syscall.Statfs(mount, &st); err != nil {
		return du
	}
	total := st.Blocks * uint64(st.Bsize)
	free := st.Bavail * uint64(st.Bsize)
	used := total - (st.Bfree * uint64(st.Bsize))
	du.TotalMB = total / (1024 * 1024)
	du.UsedMB = used / (1024 * 1024)
	du.FreeMB = free / (1024 * 1024)
	if total > 0 {
		du.UsedPct = int((used * 100) / total)
	}
	return du
}

// ReadFanRPMAndPower reads Raspberry Pi 5 Active Cooler PWM fan RPM and PMIC under-voltage alarm if present.
func ReadFanRPMAndPower() (fanRPM *int, undervoltage bool) {
	matches, _ := filepath.Glob("/sys/class/hwmon/hwmon*")
	for _, dir := range matches {
		if fanRPM == nil {
			if b, err := os.ReadFile(filepath.Join(dir, "fan1_input")); err == nil {
				if v, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && v >= 0 {
					rpm := v
					fanRPM = &rpm
				}
			}
		}
		if b, err := os.ReadFile(filepath.Join(dir, "in0_lcrit_alarm")); err == nil {
			if strings.TrimSpace(string(b)) == "1" {
				undervoltage = true
			}
		}
	}
	return fanRPM, undervoltage
}

// ReadConntrackCounts reads live kernel conntrack active entries and configured maximum.
func ReadConntrackCounts() (count, max int) {
	if b, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_count"); err == nil {
		count, _ = strconv.Atoi(strings.TrimSpace(string(b)))
	}
	if b, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_max"); err == nil {
		max, _ = strconv.Atoi(strings.TrimSpace(string(b)))
	}
	return count, max
}

// LiveTelemetry holds only the dynamic metrics streamed every 2s over SSE,
// avoiding expensive static reads (os-release, devicetree, mounts, Statfs) per tick.
type LiveTelemetry struct {
	UptimeSec      int64
	LoadAvg        [3]float64
	CPUFreqMHz     *int
	CPUTempC       *float64
	FanRPM         *int
	Undervoltage   bool
	PowerWatts     *float64
	Ext5V          *float64
	MemTotalMB     uint64
	MemUsedMB      uint64
	ConntrackCount int
}

func readMemInfoMB() (totalMB, availMB, usedMB uint64) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0, 0
	}
	var totalKB, availKB uint64
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		val, _ := strconv.ParseUint(fields[1], 10, 64)
		switch fields[0] {
		case "MemTotal:":
			totalKB = val
		case "MemAvailable:":
			availKB = val
		}
	}
	totalMB = totalKB / 1024
	availMB = availKB / 1024
	if totalKB >= availKB {
		usedMB = (totalKB - availKB) / 1024
	}
	return totalMB, availMB, usedMB
}

func ReadLiveTelemetry() LiveTelemetry {
	ctCount, _ := ReadConntrackCounts()
	fanRPM, undervolt := ReadFanRPMAndPower()
	powerW, ext5V := ReadPMICPower()
	totalMB, _, usedMB := readMemInfoMB()
	lt := LiveTelemetry{
		FanRPM:         fanRPM,
		Undervoltage:   undervolt,
		PowerWatts:     powerW,
		Ext5V:          ext5V,
		MemTotalMB:     totalMB,
		MemUsedMB:      usedMB,
		ConntrackCount: ctCount,
	}
	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		if fields := strings.Fields(string(data)); len(fields) > 0 {
			if f, err := strconv.ParseFloat(fields[0], 64); err == nil {
				lt.UptimeSec = int64(f)
			}
		}
	}
	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(data))
		for i := 0; i < 3 && i < len(fields); i++ {
			lt.LoadAvg[i], _ = strconv.ParseFloat(fields[i], 64)
		}
	}
	if b, err := os.ReadFile("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq"); err == nil {
		if khz, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && khz > 0 {
			mhz := khz / 1000
			lt.CPUFreqMHz = &mhz
		}
	}
	if data, err := os.ReadFile("/sys/class/thermal/thermal_zone0/temp"); err == nil {
		if mili, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil {
			t := float64(mili) / 1000.0
			lt.CPUTempC = &t
		}
	}
	return lt
}

func ReadOverview() SystemOverview {
	host, _ := os.Hostname()
	ctCount, ctMax := ReadConntrackCounts()
	fanRPM, undervolt := ReadFanRPMAndPower()
	powerW, ext5V := ReadPMICPower()
	_, expandedErr := os.Stat("/etc/netbee/.rootfs-expanded")

	disks := []DiskUsage{ReadDiskUsage("/"), ReadDiskUsage("/var/log")}
	if mounts, err := os.ReadFile("/proc/mounts"); err == nil && strings.Contains(string(mounts), " /data ") {
		disks = append(disks, ReadDiskUsage("/data"))
	}
	if _, err := os.Stat("/boot/config.txt"); err == nil {
		disks = append(disks, ReadDiskUsage("/boot"))
	}

	ov := SystemOverview{
		Hostname:       host,
		OS:             ReadOSInfo(),
		Time:           time.Now().Format(time.RFC3339),
		Timezone:       ReadTimezone(),
		CPUCores:       runtime.NumCPU(),
		FanRPM:         fanRPM,
		Undervoltage:   undervolt,
		PowerWatts:     powerW,
		Ext5V:          ext5V,
		ConntrackCount: ctCount,
		ConntrackMax:   ctMax,
		RootfsExpanded: expandedErr == nil,
		Disks:          disks,
	}

	if b, err := os.ReadFile("/sys/firmware/devicetree/base/model"); err == nil {
		ov.BoardModel = strings.TrimSpace(strings.TrimRight(string(b), "\x00"))
	}

	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) > 0 {
			if f, err := strconv.ParseFloat(fields[0], 64); err == nil {
				ov.UptimeSec = int64(f)
			}
		}
	}

	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(data))
		for i := 0; i < 3 && i < len(fields); i++ {
			ov.LoadAvg[i], _ = strconv.ParseFloat(fields[i], 64)
		}
	}

	if b, err := os.ReadFile("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq"); err == nil {
		if khz, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && khz > 0 {
			mhz := khz / 1000
			ov.CPUFreqMHz = &mhz
		}
	}
	if b, err := os.ReadFile("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"); err == nil {
		ov.CPUGovernor = strings.TrimSpace(string(b))
	}

	if data, err := os.ReadFile("/sys/class/thermal/thermal_zone0/temp"); err == nil {
		if mili, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil {
			t := float64(mili) / 1000.0
			ov.CPUTempC = &t
		}
	}
	if b, err := os.ReadFile("/sys/class/thermal/cooling_device0/cur_state"); err == nil {
		if st, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && st >= 0 {
			cs := st
			ov.CoolingState = &cs
		}
	}

	ov.MemTotalMB, ov.MemAvailMB, ov.MemUsedMB = readMemInfoMB()
	return ov
}

func ReadTimezone() string {
	if target, err := os.Readlink("/etc/localtime"); err == nil {
		const prefix = "/usr/share/zoneinfo/"
		if idx := strings.Index(target, prefix); idx >= 0 {
			return target[idx+len(prefix):]
		}
	}
	if data, err := os.ReadFile("/etc/TZ"); err == nil {
		return strings.TrimSpace(string(data))
	}
	return "UTC"
}

// procSnapshot indexes active userland processes in /proc once (zero fork/exec overhead)
// and resolves PIDs reliably even when daemons mutate /proc/<pid>/comm (e.g. dhcpcd, BusyBox applets, eudev workers).
type procSnapshot struct {
	alive  map[int]bool
	byName map[string][]int
}

func scanUserlandProcs() procSnapshot {
	snap := procSnapshot{
		alive:  make(map[int]bool, 64),
		byName: make(map[string][]int, 32),
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return snap
	}
	addName := func(key string, pid int) {
		k := strings.ToLower(strings.TrimSpace(key))
		if k == "" {
			return
		}
		list := snap.byName[k]
		for _, existing := range list {
			if existing == pid {
				return
			}
		}
		snap.byName[k] = append(list, pid)
	}

	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		pidDir := filepath.Join("/proc", e.Name())

		// Skip kernel threads (empty /proc/<pid>/cmdline) unless zombie check needed
		cmdBytes, err := os.ReadFile(filepath.Join(pidDir, "cmdline"))
		if err != nil || len(bytes.TrimSpace(cmdBytes)) == 0 {
			continue
		}
		// Skip zombie processes
		if statBytes, sErr := os.ReadFile(filepath.Join(pidDir, "stat")); sErr == nil {
			if rparen := bytes.LastIndexByte(statBytes, ')'); rparen != -1 && rparen+2 < len(statBytes) {
				stateChar := statBytes[rparen+2]
				if stateChar == 'Z' || stateChar == 'X' {
					continue
				}
			}
		}

		snap.alive[pid] = true

		// 1. /proc/<pid>/comm (handles standard binaries & BusyBox applet names)
		if commBytes, cErr := os.ReadFile(filepath.Join(pidDir, "comm")); cErr == nil {
			comm := strings.TrimSpace(string(commBytes))
			addName(comm, pid)
			// Handle setproctitle prefixes such as "dhcpcd: [launcher]" -> "dhcpcd"
			if colon := strings.IndexByte(comm, ':'); colon > 0 {
				addName(comm[:colon], pid)
			}
		}

		// 2. argv[0] from /proc/<pid>/cmdline (handles BusyBox symlinks & modified proctitles)
		arg0 := string(cmdBytes)
		if nul := strings.IndexByte(arg0, 0); nul >= 0 {
			arg0 = arg0[:nul]
		}
		arg0 = strings.TrimSpace(arg0)
		if colon := strings.IndexByte(arg0, ':'); colon > 0 && !strings.Contains(arg0[:colon], "/") {
			addName(arg0[:colon], pid)
		}
		if fields := strings.Fields(arg0); len(fields) > 0 {
			base := filepath.Base(strings.TrimPrefix(fields[0], "-"))
			addName(base, pid)
		}

		// 3. /proc/<pid>/exe target basename (handles dhcpcd / dropbear / netbee-dnsd / netbee-dhcpd even when argv[0] changes)
		if exeTarget, lErr := os.Readlink(filepath.Join(pidDir, "exe")); lErr == nil && exeTarget != "" {
			exeBase := filepath.Base(strings.TrimSuffix(exeTarget, " (deleted)"))
			if exeBase != "busybox" {
				addName(exeBase, pid)
			}
		}
	}

	for k := range snap.byName {
		sort.Ints(snap.byName[k])
	}
	return snap
}

func containsInt(list []int, target int) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}

// parseListeningSocketInodes extracts socket inodes in TCP_LISTEN (0x0A) state
// from /proc/net/tcp or /proc/net/tcp6 content.
func parseListeningSocketInodes(raw string) map[string]bool {
	inodes := make(map[string]bool)
	for idx, line := range strings.Split(raw, "\n") {
		if idx == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		if fields[3] == "0A" && fields[9] != "" && fields[9] != "0" {
			inodes[fields[9]] = true
		}
	}
	return inodes
}

func readListeningSocketInodes() map[string]bool {
	inodes := make(map[string]bool)
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for inode := range parseListeningSocketInodes(string(b)) {
			inodes[inode] = true
		}
	}
	return inodes
}

func pidOwnsSocketInode(pid int, inodes map[string]bool) bool {
	if len(inodes) == 0 || pid <= 0 {
		return false
	}
	fdDir := filepath.Join("/proc", strconv.Itoa(pid), "fd")
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join(fdDir, entry.Name()))
		if err != nil || !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
			continue
		}
		inode := target[len("socket:[") : len(target)-1]
		if inodes[inode] {
			return true
		}
	}
	return false
}

// ReadPIDFile parses the leading positive PID from a daemon pidfile, or returns 0.
func ReadPIDFile(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return 0
	}
	pid, err := strconv.Atoi(fields[0])
	if err != nil || pid <= 0 {
		return 0
	}
	return pid
}

// PIDAlive reports whether a userland process with pid is currently alive and not a zombie.
func PIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	pidDir := filepath.Join("/proc", strconv.Itoa(pid))
	cmdBytes, err := os.ReadFile(filepath.Join(pidDir, "cmdline"))
	if err != nil || len(bytes.TrimSpace(cmdBytes)) == 0 {
		return false
	}
	if statBytes, sErr := os.ReadFile(filepath.Join(pidDir, "stat")); sErr == nil {
		if rparen := bytes.LastIndexByte(statBytes, ')'); rparen != -1 && rparen+2 < len(statBytes) {
			stateChar := statBytes[rparen+2]
			if stateChar == 'Z' || stateChar == 'X' {
				return false
			}
		}
	}
	return true
}

// ServiceRunning reports whether a managed daemon service is currently running.
func ServiceRunning(name string) bool {
	for _, svc := range ManagedServices {
		if svc.Name == name && svc.Kind == "daemon" {
			_, ok := resolveDaemonPID(svc, scanUserlandProcs())
			return ok
		}
	}
	return false
}

func resolveDaemonPID(svc ManagedServiceDef, snap procSnapshot) (int, bool) {
	// Fast-path: netbeed is the current process when running in production
	if svc.Name == "netbeed" && strings.EqualFold(filepath.Base(os.Args[0]), "netbeed") {
		return os.Getpid(), true
	}

	procKey := strings.ToLower(svc.ProcName)
	nameKey := strings.ToLower(svc.Name)

	// 1. Authoritative PID file check (ensures master PID rather than forked worker PID,
	// and verifies the PID still belongs to the expected daemon binary to ignore recycled PIDs)
	for _, pf := range svc.PIDFiles {
		pid := ReadPIDFile(pf)
		if pid <= 0 || !snap.alive[pid] {
			continue
		}
		if procKey != "" && !containsInt(snap.byName[procKey], pid) && !containsInt(snap.byName[nameKey], pid) {
			continue
		}
		return pid, true
	}

	// 2. /proc process name / exe / argv[0] lookup
	var candidates []int
	if procKey != "" {
		candidates = snap.byName[procKey]
	}
	if len(candidates) == 0 {
		candidates = snap.byName[nameKey]
	}
	if len(candidates) == 0 {
		return 0, false
	}

	// Forking SSH daemons keep per-session child processes named "dropbear" alive after
	// the master listener stops; only treat a fallback candidate as running if it holds
	// an active TCP LISTEN socket so stopping SSH updates UI status immediately.
	if svc.Name == "dropbear" {
		listenInodes := readListeningSocketInodes()
		for _, pid := range candidates {
			if pidOwnsSocketInode(pid, listenInodes) {
				return pid, true
			}
		}
		return 0, false
	}

	return candidates[0], true
}

// FindPIDsByName returns sorted live userland PIDs matching name (comm, argv[0], or
// exe basename) from /proc without spawning a pidof subprocess.
func FindPIDsByName(name string) []int {
	key := strings.ToLower(strings.TrimSpace(name))
	if key == "" {
		return nil
	}
	snap := scanUserlandProcs()
	pids := snap.byName[key]
	if len(pids) == 0 {
		return nil
	}
	out := make([]int, len(pids))
	copy(out, pids)
	return out
}

// ProcessRunning reports whether any userland process matching name (comm, argv[0], or
// exe basename) is currently running in /proc without spawning a pidof subprocess.
func ProcessRunning(name string) bool {
	return len(FindPIDsByName(name)) > 0
}

func ListServicesWithDisabled(disabled []string) []ServiceStatus {
	disSet := make(map[string]bool, len(disabled))
	for _, n := range disabled {
		disSet[n] = true
	}
	snap := scanUserlandProcs()

	var qdiscOut string
	qdiscChecked := false

	out := make([]ServiceStatus, 0, len(ManagedServices))
	for _, svc := range ManagedServices {
		canToggle := svc.InitScript != "" && !svc.CriticalBoot
		autostart := svc.InitScript != ""
		if svc.InitScript != "" {
			if _, enDisk, found := ResolveServiceInitScript(svc.InitScript); found {
				autostart = enDisk && !disSet[svc.Name]
			} else if disSet[svc.Name] {
				autostart = false
			}
		}
		st := ServiceStatus{
			Name:               svc.Name,
			Kind:               svc.Kind,
			Description:        svc.Description,
			InitScript:         svc.InitScript,
			Autostart:          autostart,
			CanToggleAutostart: canToggle,
			Actions:            svc.Actions,
		}
		if svc.Kind == "daemon" {
			if pid, ok := resolveDaemonPID(svc, snap); ok {
				st.Running = true
				st.PID = strconv.Itoa(pid)
			}
		} else if svc.Name == "nftables" {
			if _, err := Run(2*time.Second, "nft", "list", "table", "inet", "netbee_fw"); err == nil {
				st.Running = true
				st.PID = "kernel"
			}
		} else if svc.Name == "nft-offload" {
			if _, err := Run(2*time.Second, "nft", "list", "flowtable", "inet", "netbee_fw", "fastpath"); err == nil {
				st.Running = true
				st.PID = "kernel"
			}
		} else if svc.Name == "sqm" {
			if !qdiscChecked {
				qdiscChecked = true
				if res, err := Run(2*time.Second, "tc", "qdisc", "show"); err == nil {
					qdiscOut = res.Stdout
				}
			}
			if strings.Contains(qdiscOut, "qdisc cake") {
				st.Running = true
				st.PID = "kernel"
			}
		} else if svc.Name == "packet-steering" {
			if b, err := os.ReadFile("/proc/sys/net/core/rps_sock_flow_entries"); err == nil {
				if v, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && v > 0 {
					st.Running = true
					st.PID = "kernel"
				}
			}
		} else if svc.Name == "local" {
			st.Running = autostart
			if autostart {
				st.PID = "oneshot"
			}
		}
		out = append(out, st)
	}
	return out
}

type NetCounters struct {
	RxBytes   uint64 `json:"rx_bytes"`
	TxBytes   uint64 `json:"tx_bytes"`
	RxPackets uint64 `json:"rx_packets"`
	TxPackets uint64 `json:"tx_packets"`
}

// ReadAllNetCounters returns per-interface RX/TX byte and packet counters.
// Prefers a single /proc/net/dev read (columns 0/1 = RX, 8/9 = TX) over 4*N
// sysfs file opens on every 2-second SSE tick, falling back to /sys/class/net.
func ReadAllNetCounters() map[string]NetCounters {
	res := make(map[string]NetCounters)
	if data, err := os.ReadFile("/proc/net/dev"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			colon := strings.IndexByte(line, ':')
			if colon <= 0 {
				continue
			}
			name := strings.TrimSpace(line[:colon])
			if name == "" {
				continue
			}
			fields := strings.Fields(line[colon+1:])
			if len(fields) < 10 {
				continue
			}
			rxBytes, _ := strconv.ParseUint(fields[0], 10, 64)
			rxPkts, _ := strconv.ParseUint(fields[1], 10, 64)
			txBytes, _ := strconv.ParseUint(fields[8], 10, 64)
			txPkts, _ := strconv.ParseUint(fields[9], 10, 64)
			res[name] = NetCounters{
				RxBytes:   rxBytes,
				TxBytes:   txBytes,
				RxPackets: rxPkts,
				TxPackets: txPkts,
			}
		}
		if len(res) > 0 {
			return res
		}
	}
	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return res
	}
	readUint := func(p string) uint64 {
		b, err := os.ReadFile(p)
		if err != nil {
			return 0
		}
		v, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		return v
	}
	for _, e := range entries {
		name := e.Name()
		base := filepath.Join("/sys/class/net", name, "statistics")
		res[name] = NetCounters{
			RxBytes:   readUint(filepath.Join(base, "rx_bytes")),
			TxBytes:   readUint(filepath.Join(base, "tx_bytes")),
			RxPackets: readUint(filepath.Join(base, "rx_packets")),
			TxPackets: readUint(filepath.Join(base, "tx_packets")),
		}
	}
	return res
}

// ReadNetworkStateFingerprint computes a fast, zero-subprocess fingerprint of
// interface operational state, IPv4/global-IPv6 addresses, and default IPv4
// routes so SSE subscribers immediately detect WAN link/IP/PPPoE transitions.
func ReadNetworkStateFingerprint() string {
	h := fnv.New64a()
	ifaces, err := net.Interfaces()
	if err == nil {
		sort.Slice(ifaces, func(i, j int) bool { return ifaces[i].Name < ifaces[j].Name })
		for _, ifc := range ifaces {
			if ifc.Flags&net.FlagLoopback != 0 || strings.HasPrefix(ifc.Name, "ifb") {
				continue
			}
			up := 0
			if ifc.Flags&net.FlagUp != 0 {
				up = 1
			}
			running := 0
			if ifc.Flags&net.FlagRunning != 0 {
				running = 1
			}
			_, _ = fmt.Fprintf(h, "if:%s:%d:%d", ifc.Name, up, running)
			if addrs, aErr := ifc.Addrs(); aErr == nil && len(addrs) > 0 {
				strs := make([]string, 0, len(addrs))
				for _, a := range addrs {
					var ip net.IP
					switch v := a.(type) {
					case *net.IPNet:
						ip = v.IP
					case *net.IPAddr:
						ip = v.IP
					}
					if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
						continue
					}
					strs = append(strs, a.String())
				}
				sort.Strings(strs)
				for _, s := range strs {
					_, _ = fmt.Fprintf(h, ",%s", s)
				}
			}
			_, _ = h.Write([]byte{'\n'})
		}
	}
	if data, rErr := os.ReadFile("/proc/net/route"); rErr == nil {
		var defRoutes []string
		for idx, line := range strings.Split(string(data), "\n") {
			if idx == 0 {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 4 && fields[1] == "00000000" {
				defRoutes = append(defRoutes, fields[0]+":"+fields[2]+":"+fields[3])
			}
		}
		sort.Strings(defRoutes)
		for _, dr := range defRoutes {
			_, _ = fmt.Fprintf(h, "gw:%s\n", dr)
		}
	}
	return fmt.Sprintf("%016x", h.Sum64())
}

type CPUTimes struct {
	Idle  uint64
	Total uint64
}

// ReadCPUTimes samples aggregate kernel jiffies from /proc/stat, grouping
// idle and iowait (columns 3 and 4) as non-busy time for utilization deltas.
func ReadCPUTimes() CPUTimes {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return CPUTimes{}
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "cpu ") {
			fields := strings.Fields(line)[1:]
			var total, idle uint64
			for i, f := range fields {
				v, _ := strconv.ParseUint(f, 10, 64)
				total += v
				if i == 3 || i == 4 { // idle + iowait
					idle += v
				}
			}
			return CPUTimes{Idle: idle, Total: total}
		}
	}
	return CPUTimes{}
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBeeRF (https://github.com/yalcer/NetBee)

package api

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/yalcer/netbee/netbeed/internal/sys"
)

const (
	maxOTABundleBytes       int64 = 350 << 20 // 350 MB max .raucb upload
	raucSystemConfPath            = "/etc/rauc/system.conf"
	raucKeyringPath               = "/etc/rauc/keyring.pem"
	raucBootEnvPath               = "/data/rauc-boot.env"
	defaultOTAReleaseAPIURL       = "https://api.github.com/repos/yalcer/NetBee/releases/latest"
	defaultOTAReleasesPage        = "https://github.com/yalcer/NetBee/releases"
	maxOTAReleaseJSONBytes  int64 = 512 << 10 // 512 KiB max GitHub API payload
	otaReleaseCacheTTL            = 5 * time.Minute

	// Linux SYS_REBOOT constants used to invoke LINUX_REBOOT_CMD_RESTART2 with
	// "0 tryboot", instructing Raspberry Pi 5 firmware to boot the inactive slot
	// once and automatically fall back if the new image fails health verification.
	linuxRebootMagic1      = 0xfee1dead
	linuxRebootMagic2      = 672274793
	linuxRebootCmdRestart2 = 0xa1b2c3d4
)

var (
	raucPctRe        = regexp.MustCompile(`\b(\d{1,3})%`)
	otaReleaseAPIURL = defaultOTAReleaseAPIURL
	otaCheckClient   func() *http.Client // optional unit-test override
)

type OTASlotInfo struct {
	Name               string `json:"name"`
	Class              string `json:"class"`
	Device             string `json:"device"`
	Type               string `json:"type"`
	Bootname           string `json:"bootname,omitempty"`
	State              string `json:"state"`
	BootStatus         string `json:"boot_status,omitempty"`
	Parent             string `json:"parent,omitempty"`
	BundleVersion      string `json:"bundle_version,omitempty"`
	BundleBuild        string `json:"bundle_build,omitempty"`
	BundleDescription  string `json:"bundle_description,omitempty"`
	InstalledTimestamp string `json:"installed_timestamp,omitempty"`
	ActivatedTimestamp string `json:"activated_timestamp,omitempty"`
	Status             string `json:"status,omitempty"`
}

type OTAJobStatus struct {
	State          string   `json:"state"` // idle | installing | completed | failed
	Percent        int      `json:"percent"`
	Source         string   `json:"source,omitempty"`
	Message        string   `json:"message,omitempty"`
	Error          string   `json:"error,omitempty"`
	TargetSlot     string   `json:"target_slot,omitempty"`
	RebootRequired bool     `json:"reboot_required"`
	StartedAt      string   `json:"started_at,omitempty"`
	FinishedAt     string   `json:"finished_at,omitempty"`
	Logs           []string `json:"logs"`
}

type OTAReleaseInfo struct {
	OK              bool   `json:"ok"`
	CurrentVersion  string `json:"current_version"`
	LatestVersion   string `json:"latest_version,omitempty"`
	TagName         string `json:"tag_name,omitempty"`
	ReleaseName     string `json:"release_name,omitempty"`
	PublishedAt     string `json:"published_at,omitempty"`
	HTMLURL         string `json:"html_url,omitempty"`
	ReleasesURL     string `json:"releases_url"`
	Notes           string `json:"notes,omitempty"`
	UpdateAvailable bool   `json:"update_available"`
	NoReleases      bool   `json:"no_releases,omitempty"`
	BundleFound     bool   `json:"bundle_found"`
	BundleName      string `json:"bundle_name,omitempty"`
	BundleSize      int64  `json:"bundle_size,omitempty"`
	BundleURL       string `json:"bundle_url,omitempty"`
	BundleSHA256    string `json:"bundle_sha256,omitempty"`
	CheckedAt       string `json:"checked_at"`
}

type otaManager struct {
	mu sync.Mutex
	// uploading is tracked separately from job.State so concurrent bundle uploads
	// are rejected before the streaming upload hands off to rauc install.
	uploading      bool
	job            OTAJobStatus
	cachedRelease  *OTAReleaseInfo
	cachedRelAt    time.Time
}

func (m *otaManager) beginUpload() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.uploading || m.job.State == "installing" {
		return false
	}
	m.uploading = true
	return true
}

func (m *otaManager) endUpload() {
	m.mu.Lock()
	m.uploading = false
	m.mu.Unlock()
}

func newOTAManager() *otaManager {
	return &otaManager{
		job: OTAJobStatus{
			State: "idle",
			Logs:  []string{},
		},
	}
}

func (m *otaManager) snapshot() OTAJobStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := m.job
	logs := make([]string, len(m.job.Logs))
	copy(logs, m.job.Logs)
	cp.Logs = logs
	return cp
}

func (m *otaManager) isInstalling() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.job.State == "installing"
}

func (m *otaManager) start(source string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.job.State == "installing" {
		return false
	}
	m.job = OTAJobStatus{
		State:          "installing",
		Percent:        2,
		Source:         source,
		Message:        "Verifying signature and flashing inactive A/B slot...",
		StartedAt:      time.Now().UTC().Format(time.RFC3339),
		RebootRequired: false,
		Logs:           []string{"Starting RAUC install from " + source},
	}
	return true
}

func (m *otaManager) appendLog(line string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.job.Logs) == 0 || m.job.Logs[len(m.job.Logs)-1] != line {
		m.job.Logs = append(m.job.Logs, line)
		if len(m.job.Logs) > 120 {
			m.job.Logs = m.job.Logs[len(m.job.Logs)-120:]
		}
	}
	if match := raucPctRe.FindStringSubmatch(line); len(match) == 2 {
		if p, err := strconv.Atoi(match[1]); err == nil && p >= 0 && p <= 100 && p > m.job.Percent {
			m.job.Percent = p
		}
	} else {
		// Standalone RAUC CLI (non-D-Bus) prints phase messages rather than % lines
		lower := strings.ToLower(line)
		stepPct := 0
		switch {
		case strings.Contains(lower, "verifying bundle"):
			stepPct = 15
		case strings.Contains(lower, "determining target") || strings.Contains(lower, "checking slot"):
			stepPct = 25
		case strings.Contains(lower, "updating slot rootfs"):
			stepPct = 40
		case strings.Contains(lower, "running slot hook") && m.job.Percent < 70:
			stepPct = 65
		case strings.Contains(lower, "updating slot boot"):
			stepPct = 78
		case strings.Contains(lower, "activating") || strings.Contains(lower, "marked primary") || strings.Contains(lower, "installing") && strings.Contains(lower, "succeeded"):
			stepPct = 95
		}
		if stepPct > m.job.Percent {
			m.job.Percent = stepPct
		}
	}
	m.job.Message = line
}

func (m *otaManager) setDownloadProgress(pct int, msg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.job.State != "installing" {
		return
	}
	if pct > m.job.Percent && pct <= 100 {
		m.job.Percent = pct
	}
	if msg != "" {
		m.job.Message = msg
	}
}

func (m *otaManager) finish(err error, targetSlot string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.job.FinishedAt = time.Now().UTC().Format(time.RFC3339)
	if err != nil {
		m.job.State = "failed"
		m.job.Error = err.Error()
		m.job.Message = "OTA installation failed: " + err.Error()
		m.job.RebootRequired = false
		return
	}
	m.job.State = "completed"
	m.job.Percent = 100
	m.job.TargetSlot = targetSlot
	m.job.RebootRequired = true
	if targetSlot != "" {
		m.job.Message = fmt.Sprintf("Installed to Slot %s. Reboot to boot into the updated image (tryboot rollback armed).", targetSlot)
	} else {
		m.job.Message = "OTA bundle installed successfully. Reboot to activate the new slot."
	}
}

type raucBootEnv struct {
	Primary        string
	PendingTryboot string
	StateA         string
	StateB         string
}

func readRAUCBootEnv(path string) raucBootEnv {
	env := raucBootEnv{}
	b, err := os.ReadFile(path)
	if err != nil {
		return env
	}
	for _, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch strings.TrimSpace(k) {
		case "PRIMARY":
			env.Primary = v
		case "PENDING_TRYBOOT":
			env.PendingTryboot = v
		case "STATE_A":
			env.StateA = v
		case "STATE_B":
			env.StateB = v
		}
	}
	return env
}

func bootedRAUCSlotFromCmdline(cmdline string) string {
	for _, tok := range strings.Fields(cmdline) {
		if strings.HasPrefix(tok, "rauc.slot=") {
			return strings.TrimPrefix(tok, "rauc.slot=")
		}
	}
	return ""
}

func parseRAUCStatusJSON(raw []byte) (compatible, variant, booted, primary string, slots []OTASlotInfo, err error) {
	var parsed struct {
		Compatible  string `json:"compatible"`
		Variant     string `json:"variant"`
		Booted      string `json:"booted"`
		BootPrimary string `json:"boot_primary"`
		Slots       []map[string]struct {
			Class      string `json:"class"`
			Device     string `json:"device"`
			Type       string `json:"type"`
			Bootname   string `json:"bootname"`
			State      string `json:"state"`
			BootStatus string `json:"boot_status"`
			Parent     string `json:"parent"`
			SlotStatus struct {
				Bundle struct {
					Version     string `json:"version"`
					Build       string `json:"build"`
					Description string `json:"description"`
				} `json:"bundle"`
				Installed struct {
					Timestamp string `json:"timestamp"`
				} `json:"installed"`
				Activated struct {
					Timestamp string `json:"timestamp"`
				} `json:"activated"`
				Status string `json:"status"`
			} `json:"slot_status"`
		} `json:"slots"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", "", "", "", nil, err
	}
	slots = make([]OTASlotInfo, 0, len(parsed.Slots))
	for _, entry := range parsed.Slots {
		for name, s := range entry {
			slots = append(slots, OTASlotInfo{
				Name:               name,
				Class:              s.Class,
				Device:             s.Device,
				Type:               s.Type,
				Bootname:           s.Bootname,
				State:              s.State,
				BootStatus:         s.BootStatus,
				Parent:             s.Parent,
				BundleVersion:      s.SlotStatus.Bundle.Version,
				BundleBuild:        s.SlotStatus.Bundle.Build,
				BundleDescription:  s.SlotStatus.Bundle.Description,
				InstalledTimestamp: s.SlotStatus.Installed.Timestamp,
				ActivatedTimestamp: s.SlotStatus.Activated.Timestamp,
				Status:             s.SlotStatus.Status,
			})
		}
	}
	sort.Slice(slots, func(i, j int) bool {
		return slots[i].Name < slots[j].Name
	})
	return parsed.Compatible, parsed.Variant, parsed.Booted, parsed.BootPrimary, slots, nil
}

// ValidateOTAURL strictly permits only HTTPS URLs targeting public hosts without
// whitespace, control characters, embedded credentials, or leading dashes.
// Runtime DNS resolution and IP-pinning are enforced fail-closed by downloadOTABundleToTemp.
func ValidateOTAURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 1024 || strings.HasPrefix(s, "-") {
		return "", fmt.Errorf("invalid OTA bundle URL")
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return "", fmt.Errorf("OTA bundle URL contains invalid whitespace or control characters")
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", fmt.Errorf("OTA bundle URL must use https://")
	}
	if u.User != nil {
		return "", fmt.Errorf("OTA bundle URL cannot contain embedded credentials")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return "", fmt.Errorf("OTA bundle URL cannot target loopback host")
	}
	// Reject single-token or dotted octal/hex/short-form numeric IPv4 obfuscations
	// (e.g. 2130706433, 0x7f000001, 0177.0.0.1, 0x7f.0.0.1, 127.1) when not a canonical IP literal.
	if ip := net.ParseIP(host); ip != nil {
		if isForbiddenDDNSIP(ip) || ip.Equal(net.IPv4bcast) {
			return "", fmt.Errorf("OTA bundle URL cannot target private, loopback, CGNAT, or link-local addresses")
		}
	} else {
		if !strings.Contains(host, ":") {
			labels := strings.Split(strings.TrimSuffix(host, "."), ".")
			allNumericLike := len(labels) > 0
			for _, lbl := range labels {
				if lbl == "" {
					allNumericLike = false
					break
				}
				for _, r := range lbl {
					if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || r == 'x') {
						allNumericLike = false
						break
					}
				}
				if !allNumericLike {
					break
				}
			}
			if allNumericLike {
				return "", fmt.Errorf("OTA bundle URL cannot use obfuscated numeric host notation")
			}
		}
		if !sys.ValidHost(host) {
			return "", fmt.Errorf("OTA bundle URL contains invalid host")
		}
	}
	return u.String(), nil
}

const maxOTARedirects = 5

// newOTADownloadClient returns an HTTPS client with fail-closed DNS resolution,
// direct IP-pinned dialing (preventing DNS rebinding / TOCTOU), and strict HTTPS
// redirect validation so RAUC never invokes libcurl over the network.
func newOTADownloadClient() *http.Client {
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("ota download: failed to resolve %s", host)
			}
			var v4s, v6s []net.IP
			for _, ipAddr := range ips {
				ip := ipAddr.IP
				if isForbiddenDDNSIP(ip) || ip.Equal(net.IPv4bcast) {
					return nil, fmt.Errorf("ota download: refused connection to non-public IP %s", ip.String())
				}
				if ip.To4() != nil {
					v4s = append(v4s, ip)
				} else {
					v6s = append(v6s, ip)
				}
			}
			ordered := append(v4s, v6s...)
			var lastErr error
			for _, ip := range ordered {
				conn, dErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dErr == nil {
					return conn, nil
				}
				lastErr = dErr
			}
			return nil, lastErr
		},
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxOTARedirects {
				return fmt.Errorf("ota download: exceeded maximum redirects (%d)", maxOTARedirects)
			}
			if _, err := ValidateOTAURL(req.URL.String()); err != nil {
				return fmt.Errorf("ota download: blocked redirect target: %w", err)
			}
			return nil
		},
	}
}

type progressReader struct {
	r          io.Reader
	total      int64
	read       int64
	lastReport time.Time
	onProgress func(written, total int64)
}

func (pr *progressReader) Read(p []byte) (int, error) {
	n, err := pr.r.Read(p)
	if n > 0 {
		pr.read += int64(n)
		if pr.onProgress != nil && (time.Since(pr.lastReport) >= 350*time.Millisecond || err == io.EOF) {
			pr.lastReport = time.Now()
			pr.onProgress(pr.read, pr.total)
		}
	}
	return n, err
}

// downloadOTABundleToTemp fetches an HTTPS OTA bundle safely inside Go with IP
// pinning and strict size enforcement, returning a 0600 local file for RAUC.
func downloadOTABundleToTemp(ctx context.Context, rawURL string, onProgress func(written, total int64)) (string, int64, error) {
	validURL, err := ValidateOTAURL(rawURL)
	if err != nil {
		return "", 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, validURL, nil)
	if err != nil {
		return "", 0, fmt.Errorf("ota download request failed: %w", err)
	}
	req.Header.Set("User-Agent", "NetBeeRF-OTA/1.0")

	resp, err := newOTADownloadClient().Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("ota download failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("ota download returned HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > maxOTABundleBytes {
		return "", 0, fmt.Errorf("OTA bundle exceeds %d MB limit", maxOTABundleBytes>>20)
	}

	dir, err := otaTempDir(maxOTABundleBytes)
	if err != nil {
		return "", 0, err
	}
	f, err := os.CreateTemp(dir, "install-url-*.raucb")
	if err != nil {
		return "", 0, fmt.Errorf("create OTA temp file failed: %w", err)
	}
	tmpPath := f.Name()
	_ = f.Chmod(0600)

	var src io.Reader = io.LimitReader(resp.Body, maxOTABundleBytes+1)
	if onProgress != nil {
		src = &progressReader{
			r:          src,
			total:      resp.ContentLength,
			onProgress: onProgress,
		}
	}
	written, copyErr := io.Copy(f, src)
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		return "", 0, fmt.Errorf("ota bundle download interrupted: %w", copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return "", 0, fmt.Errorf("ota bundle flush failed: %w", closeErr)
	}
	if written == 0 {
		_ = os.Remove(tmpPath)
		return "", 0, fmt.Errorf("downloaded OTA bundle is empty")
	}
	if written > maxOTABundleBytes {
		_ = os.Remove(tmpPath)
		return "", 0, fmt.Errorf("OTA bundle exceeds %d MB limit", maxOTABundleBytes>>20)
	}
	return tmpPath, written, nil
}

func availableDiskBytes(dir string) uint64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0
	}
	return st.Bavail * uint64(st.Bsize)
}

// otaTempDir picks a staging directory for uploaded .raucb files with sufficient
// free space. It prefers RAM tmpfs (/tmp) when ample RAM is available to avoid
// microSD flash wear, falling back to persistent /data/ota when needed.
func otaTempDir(requiredBytes int64) (string, error) {
	tmpDir := os.TempDir()
	tmpAvail := availableDiskBytes(tmpDir)

	var dataDir string
	var dataAvail uint64
	if fi, err := os.Stat("/data"); err == nil && fi.IsDir() {
		if b, err := os.ReadFile("/proc/mounts"); err == nil && strings.Contains(string(b), " /data ") {
			cand := "/data/ota"
			if mkErr := os.MkdirAll(cand, 0700); mkErr == nil {
				dataDir = cand
				dataAvail = availableDiskBytes(cand)
			}
		}
	}

	var tmpNeed, dataNeed uint64
	effReq := requiredBytes
	if effReq <= 0 {
		// Unknown/chunked upload size: reserve full maxOTABundleBytes so we never
		// attempt a 350 MiB write onto a smaller RAM tmpfs (/tmp) and trigger ENOSPC/OOM.
		effReq = maxOTABundleBytes
	}
	tmpNeed = uint64(effReq) + (96 << 20)  // keep >= 96 MiB RAM headroom
	dataNeed = uint64(effReq) + (32 << 20) // keep >= 32 MiB /data headroom

	if tmpAvail >= tmpNeed {
		return tmpDir, nil
	}
	if dataDir != "" && dataAvail >= dataNeed {
		return dataDir, nil
	}
	if dataDir != "" && dataAvail >= tmpAvail && dataAvail >= (64<<20) {
		return dataDir, nil
	}
	if tmpAvail >= (64 << 20) {
		return tmpDir, nil
	}
	return "", fmt.Errorf("insufficient free space for OTA bundle (/tmp: %d MB, /data: %d MB)", tmpAvail>>20, dataAvail>>20)
}

// cleanupStaleRAUCMounts unmounts any leftover /run/rauc/* slot or bundle mounts
// (upstream standalone RAUC can leave a target boot slot mounted when dm-verity
// aborts tar extraction mid-install, which would otherwise block subsequent installs).
func cleanupStaleRAUCMounts() {
	raw, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		mp := fields[1]
		if strings.HasPrefix(mp, "/run/rauc/") {
			if _, uErr := sys.Run(5*time.Second, "umount", mp); uErr != nil {
				time.Sleep(250 * time.Millisecond)
				_, _ = sys.Run(5*time.Second, "umount", mp)
			}
		}
	}
}

// CleanupStaleOTAFiles removes leftover temporary .raucb files from prior
// interrupted uploads in /data/ota and /tmp, and clears stale /run/rauc mounts.
func CleanupStaleOTAFiles() {
	cleanupStaleRAUCMounts()
	dirs := []string{os.TempDir(), "/data/ota"}
	for _, dir := range dirs {
		for _, pattern := range []string{"install-*.raucb", "inspect-*.raucb"} {
			matches, _ := filepath.Glob(filepath.Join(dir, pattern))
			for _, p := range matches {
				_ = os.Remove(p)
			}
		}
	}
}

// gracefulShutdownBeforeTryboot stops stateful daemons (sending PPPoE PADT to ISP,
// flushing netbee-dnsd stats, netbee-dhcpd leases, vnStat DBs, saving clock floor)
// and remounts /data read-only before invoking LINUX_REBOOT_CMD_RESTART2("0 tryboot").
func gracefulShutdownBeforeTryboot() {
	// Send clean PPPoE PADT so ISP BRAS releases session immediately
	stopPPPDAndWait()
	for _, script := range []string{
		"/etc/init.d/S85netbee-dnsd",
		"/etc/init.d/S84netbee-dhcpd",
		"/etc/init.d/S86vnstatd",
		"/etc/init.d/S50crond",
		"/etc/init.d/S50radvd",
		"/etc/init.d/S50dropbear",
		"/etc/init.d/S49chronyd",
		"/etc/init.d/S41dhcpcd",
		"/etc/init.d/S15watchdog",
		"/etc/init.d/S10udevd",
		"/etc/init.d/S02klogd",
		"/etc/init.d/S01syslogd",
		"/etc/init.d/S00netbee-data",
	} {
		resolved, _, _ := sys.ResolveServiceInitScript(script)
		if _, err := os.Stat(resolved); err == nil {
			_, _ = sys.Run(5*time.Second, resolved, "stop")
		}
	}
	syscall.Sync()
	// Cleanly unmount or remount all filesystems (/data, bind mounts, /) read-only so ext4 journals stay clean
	_, _ = sys.Run(5*time.Second, "umount", "-a", "-r")
	_, _ = sys.Run(3*time.Second, "mount", "-o", "remount,ro", "/data")
	_, _ = sys.Run(3*time.Second, "mount", "-o", "remount,ro", "/")
	syscall.Sync()
}

// TrybootReboot performs a Raspberry Pi 5 native one-shot tryboot reboot via
// LINUX_REBOOT_CMD_RESTART2("0 tryboot"), falling back to standard reboot if
// the kernel does not support RESTART2 parameters (e.g. QEMU).
func TrybootReboot() error {
	gracefulShutdownBeforeTryboot()
	arg := append([]byte("0 tryboot"), 0)
	_, _, errno := syscall.Syscall6(
		syscall.SYS_REBOOT,
		uintptr(linuxRebootMagic1),
		uintptr(linuxRebootMagic2),
		uintptr(linuxRebootCmdRestart2),
		uintptr(unsafe.Pointer(&arg[0])),
		0,
		0,
	)
	if errno == 0 {
		return nil
	}
	_, err := sys.Run(5*time.Second, "/sbin/reboot")
	return err
}

func (s *Server) handleOTAStatus(w http.ResponseWriter, r *http.Request) {
	raucPath, lookupErr := exec.LookPath("rauc")
	raucAvailable := lookupErr == nil && raucPath != ""
	_, confErr := os.Stat(raucSystemConfPath)
	_, keyringErr := os.Stat(raucKeyringPath)
	cmdlineBytes, _ := os.ReadFile("/proc/cmdline")
	bootedFromCmd := bootedRAUCSlotFromCmdline(string(cmdlineBytes))
	abMode := confErr == nil && bootedFromCmd != ""
	bootEnv := readRAUCBootEnv(raucBootEnvPath)

	resp := map[string]any{
		"available":        raucAvailable,
		"ab_mode":          abMode,
		"keyring_present":  keyringErr == nil,
		"compatible":       "netbee-rpi5",
		"booted_slot":      bootedFromCmd,
		"primary_slot":     bootEnv.Primary,
		"primary_bootname": bootEnv.Primary,
		"pending_tryboot":  bootEnv.PendingTryboot,
		"os":               sys.ReadOSInfo(),
		"slots":            []OTASlotInfo{},
		"job":              s.ota.snapshot(),
	}

	if raucAvailable && confErr == nil {
		res, err := sys.Run(10*time.Second, "rauc", "status", "--detailed", "--output-format=json")
		if err == nil {
			compat, variant, booted, primary, slots, pErr := parseRAUCStatusJSON([]byte(res.Stdout))
			if pErr == nil {
				if compat != "" {
					resp["compatible"] = compat
				}
				if variant != "" {
					resp["variant"] = variant
				}
				if booted != "" {
					resp["booted_slot"] = booted
				}
				if primary != "" {
					resp["primary_slot"] = primary
					for _, sl := range slots {
						if sl.Name == primary && sl.Bootname != "" {
							resp["primary_bootname"] = sl.Bootname
							break
						}
					}
				}
				resp["slots"] = slots
			} else {
				resp["status_error"] = pErr.Error()
			}
		} else {
			resp["status_error"] = err.Error()
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

type githubReleaseAsset struct {
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Digest             string `json:"digest"`
}

type githubReleasePayload struct {
	TagName     string               `json:"tag_name"`
	Name        string               `json:"name"`
	Body        string               `json:"body"`
	HTMLURL     string               `json:"html_url"`
	PublishedAt string               `json:"published_at"`
	Draft       bool                 `json:"draft"`
	Prerelease  bool                 `json:"prerelease"`
	Assets      []githubReleaseAsset `json:"assets"`
}

func normalizeSemverString(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimLeft(s, "vV")
	return strings.TrimSpace(s)
}

func parseSemverParts(raw string) (major, minor, patch int, pre string, ok bool) {
	s := normalizeSemverString(raw)
	if s == "" {
		return 0, 0, 0, "", false
	}
	if idx := strings.IndexByte(s, '+'); idx != -1 {
		s = s[:idx]
	}
	if idx := strings.IndexByte(s, '-'); idx != -1 {
		pre = s[idx+1:]
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, 0, 0, "", false
	}
	var nums [3]int
	for i := 0; i < len(parts); i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 {
			return 0, 0, 0, "", false
		}
		nums[i] = n
	}
	return nums[0], nums[1], nums[2], pre, true
}

// CompareSemver compares two semantic versions (e.g. "v0.5.1" vs "0.5.0").
// Returns 1 if a > b, -1 if a < b, 0 if equal or unparseable.
func CompareSemver(a, b string) int {
	aMaj, aMin, aPat, aPre, aOk := parseSemverParts(a)
	bMaj, bMin, bPat, bPre, bOk := parseSemverParts(b)
	if !aOk || !bOk {
		na := normalizeSemverString(a)
		nb := normalizeSemverString(b)
		if na == nb {
			return 0
		}
		if na > nb {
			return 1
		}
		return -1
	}
	if aMaj != bMaj {
		if aMaj > bMaj {
			return 1
		}
		return -1
	}
	if aMin != bMin {
		if aMin > bMin {
			return 1
		}
		return -1
	}
	if aPat != bPat {
		if aPat > bPat {
			return 1
		}
		return -1
	}
	// Stable release (no pre-release suffix) is newer than pre-release of same version
	if aPre == "" && bPre != "" {
		return 1
	}
	if aPre != "" && bPre == "" {
		return -1
	}
	if aPre > bPre {
		return 1
	}
	if aPre < bPre {
		return -1
	}
	return 0
}

func pickOTAReleaseAsset(assets []githubReleaseAsset, boardHint string) *githubReleaseAsset {
	hint := strings.ToLower(strings.TrimSpace(boardHint))
	var fallback *githubReleaseAsset
	for i := range assets {
		a := &assets[i]
		low := strings.ToLower(strings.TrimSpace(a.Name))
		if !strings.HasSuffix(low, ".raucb") || strings.TrimSpace(a.BrowserDownloadURL) == "" {
			continue
		}
		if hint != "" && strings.Contains(low, hint) {
			return a
		}
		if fallback == nil {
			fallback = a
		}
	}
	return fallback
}

func isTrustedGitHubDownloadHost(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "github.com" ||
		host == "objects.githubusercontent.com" ||
		host == "release-assets.githubusercontent.com" ||
		strings.HasSuffix(host, ".githubusercontent.com")
}

func (s *Server) handleOTACheck(w http.ResponseWriter, r *http.Request) {
	refresh := r.URL.Query().Get("refresh") == "1" || strings.EqualFold(r.URL.Query().Get("refresh"), "true")

	if !refresh {
		s.ota.mu.Lock()
		if s.ota.cachedRelease != nil && time.Since(s.ota.cachedRelAt) < otaReleaseCacheTTL {
			cp := *s.ota.cachedRelease
			s.ota.mu.Unlock()
			writeJSON(w, http.StatusOK, cp)
			return
		}
		s.ota.mu.Unlock()
	}

	osInfo := sys.ReadOSInfo()
	currentVer := normalizeSemverString(s.Version)
	if currentVer == "" || strings.EqualFold(currentVer, "dev") {
		currentVer = normalizeSemverString(osInfo.Version)
	}
	boardHint := strings.TrimSpace(osInfo.Board)
	if boardHint == "" {
		boardHint = "rpi5"
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, otaReleaseAPIURL, nil)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to prepare GitHub release request")
		return
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "NetBeeRF-OTA/"+currentVer)

	client := newOTADownloadClient()
	if otaCheckClient != nil {
		client = otaCheckClient()
	}

	resp, err := client.Do(req)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "Unable to reach GitHub Releases — check internet connectivity.")
		return
	}
	defer resp.Body.Close()

	nowISO := time.Now().UTC().Format(time.RFC3339)

	if resp.StatusCode == http.StatusNotFound {
		info := OTAReleaseInfo{
			OK:              true,
			CurrentVersion:  currentVer,
			ReleasesURL:     defaultOTAReleasesPage,
			UpdateAvailable: false,
			NoReleases:      true,
			BundleFound:     false,
			CheckedAt:       nowISO,
		}
		s.ota.mu.Lock()
		cp := info
		s.ota.cachedRelease = &cp
		s.ota.cachedRelAt = time.Now()
		s.ota.mu.Unlock()
		writeJSON(w, http.StatusOK, info)
		return
	}

	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		writeErr(w, http.StatusBadGateway, "GitHub API rate limit reached — please try again in a few minutes.")
		return
	}
	if resp.StatusCode != http.StatusOK {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("GitHub Releases returned HTTP %d", resp.StatusCode))
		return
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxOTAReleaseJSONBytes+1))
	if err != nil || int64(len(bodyBytes)) > maxOTAReleaseJSONBytes {
		writeErr(w, http.StatusBadGateway, "failed to read GitHub release metadata")
		return
	}

	var rel githubReleasePayload
	if err := json.Unmarshal(bodyBytes, &rel); err != nil {
		writeErr(w, http.StatusBadGateway, "failed to parse GitHub release metadata")
		return
	}

	latestVer := normalizeSemverString(rel.TagName)
	if latestVer == "" {
		latestVer = normalizeSemverString(rel.Name)
	}
	notes := strings.TrimSpace(strings.ReplaceAll(rel.Body, "\r\n", "\n"))
	if len(notes) > 1200 {
		notes = strings.TrimSpace(notes[:1200]) + "…"
	}

	info := OTAReleaseInfo{
		OK:              true,
		CurrentVersion:  currentVer,
		LatestVersion:   latestVer,
		TagName:         strings.TrimSpace(rel.TagName),
		ReleaseName:     strings.TrimSpace(rel.Name),
		PublishedAt:     strings.TrimSpace(rel.PublishedAt),
		HTMLURL:         strings.TrimSpace(rel.HTMLURL),
		ReleasesURL:     defaultOTAReleasesPage,
		Notes:           notes,
		UpdateAvailable: latestVer != "" && currentVer != "" && CompareSemver(latestVer, currentVer) > 0,
		CheckedAt:       nowISO,
	}
	if info.HTMLURL == "" {
		info.HTMLURL = defaultOTAReleasesPage
	}

	if asset := pickOTAReleaseAsset(rel.Assets, boardHint); asset != nil {
		dlURL := strings.TrimSpace(asset.BrowserDownloadURL)
		urlValid := false
		if otaReleaseAPIURL == defaultOTAReleaseAPIURL {
			if valid, vErr := ValidateOTAURL(dlURL); vErr == nil && isTrustedGitHubDownloadHost(valid) {
				dlURL = valid
				urlValid = true
			}
		} else if dlURL != "" {
			urlValid = true
		}
		if urlValid {
			info.BundleFound = true
			info.BundleName = strings.TrimSpace(asset.Name)
			info.BundleSize = asset.Size
			info.BundleURL = dlURL
			if strings.HasPrefix(strings.ToLower(asset.Digest), "sha256:") {
				info.BundleSHA256 = strings.TrimPrefix(strings.ToLower(asset.Digest), "sha256:")
			}
		}
	}

	s.ota.mu.Lock()
	cp := info
	s.ota.cachedRelease = &cp
	s.ota.cachedRelAt = time.Now()
	s.ota.mu.Unlock()

	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleOTAProgress(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.ota.snapshot())
}

func streamBodyToTempFile(r *http.Request, prefix string, maxBytes int64) (string, int64, error) {
	if r.Body == nil {
		return "", 0, fmt.Errorf("empty request body")
	}
	defer r.Body.Close()

	dir, err := otaTempDir(r.ContentLength)
	if err != nil {
		return "", 0, err
	}
	f, err := os.CreateTemp(dir, prefix+"-*.raucb")
	if err != nil {
		return "", 0, err
	}
	tmpPath := f.Name()
	_ = f.Chmod(0600)

	n, copyErr := io.Copy(f, io.LimitReader(r.Body, maxBytes+1))
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		return "", 0, copyErr
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return "", 0, closeErr
	}
	if n == 0 {
		_ = os.Remove(tmpPath)
		return "", 0, fmt.Errorf("uploaded bundle file is empty")
	}
	if n > maxBytes {
		_ = os.Remove(tmpPath)
		return "", 0, errPayloadTooLarge
	}
	return tmpPath, n, nil
}

func (s *Server) handleOTAInspect(w http.ResponseWriter, r *http.Request) {
	if _, err := exec.LookPath("rauc"); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "rauc binary is not installed in this image")
		return
	}
	if !s.ota.beginUpload() {
		writeErr(w, http.StatusConflict, "another OTA upload or install is already in progress")
		return
	}
	defer s.ota.endUpload()

	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(5 * time.Minute))
	_ = rc.SetWriteDeadline(time.Now().Add(5 * time.Minute))

	tmpPath, sizeBytes, err := streamBodyToTempFile(r, "inspect", maxOTABundleBytes)
	if err != nil {
		if err == errPayloadTooLarge {
			writeErr(w, http.StatusRequestEntityTooLarge, "OTA bundle exceeds 350 MB limit")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	defer os.Remove(tmpPath)

	args := []string{"info", "--output-format=json"}
	if _, kErr := os.Stat(raucKeyringPath); kErr != nil {
		args = append(args, "--no-verify")
	}
	args = append(args, tmpPath)

	res, err := sys.Run(30*time.Second, "rauc", args...)
	if err != nil {
		msg := strings.TrimSpace(res.Stderr)
		if msg == "" {
			msg = err.Error()
		}
		writeErr(w, http.StatusBadRequest, "bundle verification failed: "+msg)
		return
	}

	var manifest map[string]any
	if err := json.Unmarshal([]byte(res.Stdout), &manifest); err != nil {
		writeErr(w, http.StatusBadGateway, "failed to parse rauc info JSON output")
		return
	}
	_, keyringPresent := os.Stat(raucKeyringPath)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"verified":   keyringPresent == nil,
		"size_bytes": sizeBytes,
		"info":       manifest,
	})
}

func (s *Server) handleOTAInstall(w http.ResponseWriter, r *http.Request) {
	if _, err := exec.LookPath("rauc"); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "rauc binary is not installed in this image")
		return
	}
	if _, err := os.Stat(raucSystemConfPath); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "RAUC A/B system configuration is not present")
		return
	}
	if _, err := os.Stat(raucKeyringPath); err != nil {
		writeErr(w, http.StatusPreconditionFailed, "This custom or development build does not include a release OTA verification certificate (/etc/rauc/keyring.pem).")
		return
	}
	cmdlineBytes, _ := os.ReadFile("/proc/cmdline")
	if bootedRAUCSlotFromCmdline(string(cmdlineBytes)) == "" {
		writeErr(w, http.StatusPreconditionFailed, "A/B OTA installation requires booting from the dual-slot SD image (rauc.slot=A|B)")
		return
	}
	if !s.ota.beginUpload() {
		writeErr(w, http.StatusConflict, "another OTA upload or installation is already in progress")
		return
	}
	defer s.ota.endUpload()

	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(10 * time.Minute))
	_ = rc.SetWriteDeadline(time.Now().Add(10 * time.Minute))

	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	var sourceArg string
	var displaySource string
	var cleanupPath string

	if strings.HasPrefix(ct, "application/json") {
		var req struct {
			URL string `json:"url"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid json body")
			return
		}
		validURL, err := ValidateOTAURL(req.URL)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		sourceArg = validURL
		displaySource = validURL
	} else {
		tmpPath, sizeBytes, err := streamBodyToTempFile(r, "install", maxOTABundleBytes)
		if err != nil {
			if err == errPayloadTooLarge {
				writeErr(w, http.StatusRequestEntityTooLarge, "OTA bundle exceeds 350 MB limit")
				return
			}
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		sourceArg = tmpPath
		cleanupPath = tmpPath
		displaySource = fmt.Sprintf("uploaded bundle (%s, %.1f MB)", filepath.Base(tmpPath), float64(sizeBytes)/(1024*1024))
	}

	if !s.ota.start(displaySource) {
		if cleanupPath != "" {
			_ = os.Remove(cleanupPath)
		}
		writeErr(w, http.StatusConflict, "another OTA installation is already in progress")
		return
	}

	go s.runRAUCInstall(sourceArg, cleanupPath)

	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok":  true,
		"job": s.ota.snapshot(),
	})
}

func (s *Server) runRAUCInstall(sourceArg, cleanupPath string) {
	if cleanupPath != "" {
		defer os.Remove(cleanupPath)
	}
	cleanupStaleRAUCMounts()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	// Download remote HTTPS OTA bundles inside Go using IP-pinned, fail-closed DNS
	// validation so RAUC only ever installs a verified local file.
	installPath := sourceArg
	if strings.HasPrefix(sourceArg, "https://") {
		s.ota.appendLog("Downloading OTA bundle over verified HTTPS...")
		localPath, nBytes, err := downloadOTABundleToTemp(ctx, sourceArg, func(written, total int64) {
			if total > 0 {
				dlPct := 5 + int((written*30)/total)
				if dlPct > 35 {
					dlPct = 35
				}
				s.ota.setDownloadProgress(dlPct, fmt.Sprintf("Downloading OTA bundle (%.1f / %.1f MB)...", float64(written)/(1024*1024), float64(total)/(1024*1024)))
			} else {
				s.ota.setDownloadProgress(15, fmt.Sprintf("Downloading OTA bundle (%.1f MB)...", float64(written)/(1024*1024)))
			}
		})
		if err != nil {
			s.ota.finish(err, "")
			return
		}
		defer os.Remove(localPath)
		s.ota.appendLog(fmt.Sprintf("Downloaded %.1f MB bundle, starting RAUC verification & install...", float64(nBytes)/(1024*1024)))
		installPath = localPath
	}

	// Standalone (non-D-Bus) RAUC does not support --progress; stream stdout/stderr directly.
	// Use a dedicated process group so timeout cancellation kills child helpers cleanly.
	cmd := exec.CommandContext(ctx, "rauc", "install", installPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 2 * time.Second
	var tailLines []string
	pr, pw, err := os.Pipe()
	if err != nil {
		s.ota.finish(err, "")
		return
	}
	cmd.Stdout = pw
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		s.ota.finish(err, "")
		return
	}
	_ = pw.Close()

	// Drain stdout/stderr completely to EOF using bufio.Reader so arbitrarily long
	// lines or carriage-return progress output never cause ErrTooLong + premature
	// pipe close (which would deliver SIGPIPE to an active `rauc install`).
	reader := bufio.NewReaderSize(pr, 4096)
	const maxLogLine = 4096
	for {
		var lineBuf []byte
		var readErr error
		for {
			chunk, isPrefix, err := reader.ReadLine()
			if len(chunk) > 0 && len(lineBuf) < maxLogLine {
				rem := maxLogLine - len(lineBuf)
				if len(chunk) > rem {
					chunk = chunk[:rem]
				}
				lineBuf = append(lineBuf, chunk...)
			}
			if err != nil {
				readErr = err
				break
			}
			if !isPrefix {
				break
			}
		}
		if len(lineBuf) > 0 {
			line := strings.TrimSpace(string(lineBuf))
			s.ota.appendLog(line)
			if line != "" {
				tailLines = append(tailLines, line)
				if len(tailLines) > 12 {
					tailLines = tailLines[len(tailLines)-12:]
				}
			}
		}
		if readErr != nil {
			break
		}
	}
	_ = pr.Close()

	waitErr := cmd.Wait()
	if waitErr != nil {
		cleanupStaleRAUCMounts()
		detail := ""
		for i := len(tailLines) - 1; i >= 0; i-- {
			l := tailLines[i]
			low := strings.ToLower(l)
			if strings.Contains(low, "failed") || strings.Contains(low, "error") || strings.Contains(low, "invalid") || strings.Contains(low, "incompatible") {
				detail = l
				break
			}
		}
		if detail == "" && len(tailLines) > 0 {
			detail = tailLines[len(tailLines)-1]
		}
		if detail != "" {
			if s.telemetry != nil {
				s.telemetry.Record("error", "ota", "ota_install_failed", detail, map[string]string{"err": waitErr.Error()})
			}
			s.ota.finish(fmt.Errorf("%s (%v)", detail, waitErr), "")
		} else {
			if s.telemetry != nil {
				s.telemetry.Record("error", "ota", "ota_install_failed", waitErr.Error(), nil)
			}
			s.ota.finish(waitErr, "")
		}
		return
	}

	env := readRAUCBootEnv(raucBootEnvPath)
	target := env.PendingTryboot
	if target == "" {
		target = env.Primary
	}
	if s.telemetry != nil {
		s.telemetry.Record("info", "ota", "ota_install_ok", "RAUC bundle installed cleanly", map[string]string{"target_slot": target})
	}
	s.ota.finish(nil, target)
}

func (s *Server) handleOTAMarkGood(w http.ResponseWriter, r *http.Request) {
	if _, err := exec.LookPath("rauc"); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "rauc binary is not installed in this image")
		return
	}
	res, err := sys.Run(15*time.Second, "rauc", "status", "mark-good")
	if err != nil {
		msg := strings.TrimSpace(res.Stderr)
		if msg == "" {
			msg = err.Error()
		}
		writeErr(w, http.StatusInternalServerError, "rauc mark-good failed: "+msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": strings.TrimSpace(res.Stdout),
	})
}

func (s *Server) handleOTARollback(w http.ResponseWriter, r *http.Request) {
	if _, err := exec.LookPath("rauc"); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "rauc binary is not installed in this image")
		return
	}
	if _, err := os.Stat(raucSystemConfPath); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "RAUC A/B system configuration is not present")
		return
	}
	cmdlineBytes, _ := os.ReadFile("/proc/cmdline")
	booted := bootedRAUCSlotFromCmdline(string(cmdlineBytes))
	if booted == "" {
		writeErr(w, http.StatusPreconditionFailed, "A/B slot rollback requires booting from the dual-slot SD image")
		return
	}
	if s.ota.isInstalling() {
		writeErr(w, http.StatusConflict, "cannot switch slots while an OTA installation is in progress")
		return
	}

	stRes, err := sys.Run(10*time.Second, "rauc", "status", "--detailed", "--output-format=json")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to inspect RAUC slots: "+err.Error())
		return
	}
	_, _, _, _, slots, pErr := parseRAUCStatusJSON([]byte(stRes.Stdout))
	if pErr != nil {
		writeErr(w, http.StatusBadGateway, "failed to parse RAUC slot status: "+pErr.Error())
		return
	}
	var standby *OTASlotInfo
	for i := range slots {
		if slots[i].Class == "rootfs" && slots[i].State != "booted" {
			standby = &slots[i]
			break
		}
	}
	if standby == nil {
		writeErr(w, http.StatusPreconditionFailed, "no standby rootfs slot found")
		return
	}
	if strings.EqualFold(standby.BootStatus, "bad") {
		writeErr(w, http.StatusPreconditionFailed, fmt.Sprintf("standby Slot %s is marked bad/unbootable; flash a fresh bundle instead", standby.Bootname))
		return
	}

	res, err := sys.Run(15*time.Second, "rauc", "status", "mark-active", "other")
	if err != nil {
		msg := strings.TrimSpace(res.Stderr)
		if msg == "" {
			msg = err.Error()
		}
		writeErr(w, http.StatusInternalServerError, "rauc mark-active other failed: "+msg)
		return
	}
	target := standby.Bootname
	if target == "" {
		env := readRAUCBootEnv(raucBootEnvPath)
		target = env.PendingTryboot
	}
	if s.telemetry != nil {
		s.telemetry.Record("warn", "ota", "ota_manual_rollback", "Manual rollback staged to standby slot", map[string]string{"target_slot": target})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"target_slot": target,
		"message":     fmt.Sprintf("Standby Slot %s staged for tryboot rollback. Reboot to switch slots.", target),
	})
}

func (s *Server) handleOTAReboot(w http.ResponseWriter, r *http.Request) {
	if s.ota.isInstalling() {
		writeErr(w, http.StatusConflict, "cannot reboot while an OTA firmware flash is in progress")
		return
	}
	env := readRAUCBootEnv(raucBootEnvPath)
	useTryboot := env.PendingTryboot != ""
	mode := "standard"
	if useTryboot {
		mode = "tryboot"
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok":          true,
		"mode":        mode,
		"target_slot": env.PendingTryboot,
		"message":     "Rebooting appliance into " + mode + " mode...",
	})
	go func() {
		time.Sleep(1500 * time.Millisecond)
		if s.peaks != nil {
			s.peaks.Stop()
		}
		if useTryboot {
			_ = TrybootReboot()
		} else {
			_, _ = sys.Run(5*time.Second, "/sbin/reboot")
		}
	}()
}

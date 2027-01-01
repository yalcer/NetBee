// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2027 Y.A.C. (yalcer)
// Project: NetBeeRF (https://github.com/yalcer/NetBee)

package api

import (
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/yalcer/netbee/netbeed/internal/config"
	"github.com/yalcer/netbee/netbeed/internal/sys"
)

var sqmConfPath = "/etc/netbee/sqm.conf"

type SQMConfig struct {
	Enabled      bool   `json:"enabled"`
	WANInterface string `json:"wan_interface"`
	DownloadKbit int    `json:"download_kbit"`
	UploadKbit   int    `json:"upload_kbit"`
	Overhead     int    `json:"overhead"`
	Diffserv     string `json:"diffserv"`
	Isolation    string `json:"isolation"`
	AckFilter    bool   `json:"ack_filter"`
	IngressECN   bool   `json:"ingress_ecn"`
	WashDSCP     bool   `json:"wash_dscp"`
	MPU          int    `json:"mpu"`
	RTTMs        int    `json:"rtt_ms"`
}

func DefaultSQMConfig() SQMConfig {
	return SQMConfig{
		Enabled:      false,
		WANInterface: "eth1",
		DownloadKbit: 100000,
		UploadKbit:   50000,
		Overhead:     22,
		Diffserv:     "diffserv4",
		Isolation:    "dual_host",
		AckFilter:    false,
		IngressECN:   true,
		WashDSCP:     true,
		MPU:          0,
		RTTMs:        100,
	}
}

func (s *Server) sqmConfPath() string {
	if s.Cfg.SQMConfPath != "" {
		return s.Cfg.SQMConfPath
	}
	return sqmConfPath
}

func ParseSQMConf(data string) SQMConfig {
	cfg := DefaultSQMConfig()
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch strings.TrimSpace(k) {
		case "ENABLED":
			cfg.Enabled = v == "1" || strings.EqualFold(v, "true")
		case "WAN_IF":
			cfg.WANInterface = v
		case "DOWNLOAD_KBIT":
			if n, err := strconv.Atoi(v); err == nil {
				cfg.DownloadKbit = n
			}
		case "UPLOAD_KBIT":
			if n, err := strconv.Atoi(v); err == nil {
				cfg.UploadKbit = n
			}
		case "OVERHEAD":
			if n, err := strconv.Atoi(v); err == nil {
				cfg.Overhead = n
			}
		case "DIFFSERV":
			switch v {
			case "diffserv3", "diffserv4", "diffserv8", "besteffort":
				cfg.Diffserv = v
			}
		case "ISOLATION":
			switch v {
			case "dual_host", "triple_isolate", "flows", "hosts":
				cfg.Isolation = v
			}
		case "ACK_FILTER":
			cfg.AckFilter = v == "1" || strings.EqualFold(v, "true")
		case "INGRESS_ECN":
			cfg.IngressECN = v != "0" && !strings.EqualFold(v, "false")
		case "WASH_DSCP":
			cfg.WashDSCP = v != "0" && !strings.EqualFold(v, "false")
		case "MPU":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 256 {
				cfg.MPU = n
			}
		case "RTT_MS":
			if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 1000 {
				cfg.RTTMs = n
			}
		}
	}
	return cfg
}

func RenderSQMConf(cfg SQMConfig) string {
	b2i := func(v bool) int {
		if v {
			return 1
		}
		return 0
	}
	diffserv := cfg.Diffserv
	switch diffserv {
	case "diffserv3", "diffserv4", "diffserv8", "besteffort":
	default:
		diffserv = "diffserv4"
	}
	isolation := cfg.Isolation
	switch isolation {
	case "dual_host", "triple_isolate", "flows", "hosts":
	default:
		isolation = "dual_host"
	}
	rtt := cfg.RTTMs
	if rtt < 1 || rtt > 1000 {
		rtt = 100
	}
	mpu := cfg.MPU
	if mpu < 0 || mpu > 256 {
		mpu = 0
	}
	return fmt.Sprintf(
		"# Managed by NetBeeRF (netbeed)\n"+
			"ENABLED=%d\nWAN_IF=%q\nDOWNLOAD_KBIT=%d\nUPLOAD_KBIT=%d\nOVERHEAD=%d\n"+
			"DIFFSERV=%q\nISOLATION=%q\nACK_FILTER=%d\nINGRESS_ECN=%d\nWASH_DSCP=%d\nMPU=%d\nRTT_MS=%d\n",
		b2i(cfg.Enabled), cfg.WANInterface, cfg.DownloadKbit, cfg.UploadKbit, cfg.Overhead,
		diffserv, isolation, b2i(cfg.AckFilter), b2i(cfg.IngressECN), b2i(cfg.WashDSCP), mpu, rtt,
	)
}

// EffectiveSQMInterface maps SQM shaping automatically to "ppp0" in PPPoE/ONT-VLAN WAN modes,
// to "<wan>.<vid>" in VLAN DHCP/Static modes, and to the physical WAN NIC otherwise.
func EffectiveSQMInterface(configured string, wan config.WANState) string {
	return EffectiveSQMInterfaceForLAN(configured, wan, "")
}

// EffectiveSQMInterfaceForLAN resolves the effective WAN SQM interface while ensuring
// swapped LAN interfaces or stale VLAN subinterfaces are automatically migrated to the active WAN device.
func EffectiveSQMInterfaceForLAN(configured string, wan config.WANState, lanIface string) string {
	phys := wan.Interface
	if phys == "" || !sys.ValidIface(phys) {
		phys = "eth1"
	}
	logDev := wanLogicalDev(wan)
	isStaleOrAuto := configured == "" || configured == "auto" || (lanIface != "" && configured == lanIface)
	if wanUsesPPPoE(wan) {
		if isStaleOrAuto || configured == phys || configured == logDev || strings.HasPrefix(configured, phys+".") {
			return "ppp0"
		}
		return configured
	}
	if wanUsesVLAN(wan) {
		if isStaleOrAuto || configured == phys || configured == "ppp0" || strings.HasPrefix(configured, phys+".") {
			return logDev
		}
		return configured
	}
	if isStaleOrAuto || configured == "ppp0" || strings.HasPrefix(configured, phys+".") {
		return phys
	}
	return configured
}

func (s *Server) handleGetSQM(w http.ResponseWriter, r *http.Request) {
	data, _ := os.ReadFile(s.sqmConfPath())
	cfg := ParseSQMConf(string(data))
	stCur := s.Store.Get()
	cfg.WANInterface = EffectiveSQMInterfaceForLAN(cfg.WANInterface, stCur.WAN, stCur.LAN.Interface)
	var statusOut string
	if _, err := os.Stat("/usr/sbin/netbee-sqm"); err == nil {
		statusRes, _ := sys.Run(3*time.Second, "/usr/sbin/netbee-sqm", "status")
		statusOut = statusRes.Stdout
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config": cfg,
		"status": statusOut,
	})
}

func (s *Server) handleSetSQM(w http.ResponseWriter, r *http.Request) {
	var raw struct {
		Enabled      bool   `json:"enabled"`
		WANInterface string `json:"wan_interface"`
		DownloadKbit int    `json:"download_kbit"`
		UploadKbit   int    `json:"upload_kbit"`
		Overhead     int    `json:"overhead"`
		Diffserv     string `json:"diffserv"`
		Isolation    string `json:"isolation"`
		AckFilter    bool   `json:"ack_filter"`
		IngressECN   *bool  `json:"ingress_ecn"`
		WashDSCP     *bool  `json:"wash_dscp"`
		MPU          int    `json:"mpu"`
		RTTMs        int    `json:"rtt_ms"`
	}
	if err := decodeJSON(r, &raw); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	req := DefaultSQMConfig()
	req.Enabled = raw.Enabled
	stNet := s.Store.Get()
	req.WANInterface = EffectiveSQMInterfaceForLAN(raw.WANInterface, stNet.WAN, stNet.LAN.Interface)
	req.DownloadKbit = raw.DownloadKbit
	req.UploadKbit = raw.UploadKbit
	req.Overhead = raw.Overhead
	if raw.Diffserv != "" {
		if raw.Diffserv != "diffserv3" && raw.Diffserv != "diffserv4" && raw.Diffserv != "diffserv8" && raw.Diffserv != "besteffort" {
			writeErr(w, http.StatusBadRequest, "diffserv must be diffserv3, diffserv4, diffserv8, or besteffort")
			return
		}
		req.Diffserv = raw.Diffserv
	}
	if raw.Isolation != "" {
		if raw.Isolation != "dual_host" && raw.Isolation != "triple_isolate" && raw.Isolation != "flows" && raw.Isolation != "hosts" {
			writeErr(w, http.StatusBadRequest, "isolation must be dual_host, triple_isolate, flows, or hosts")
			return
		}
		req.Isolation = raw.Isolation
	}
	req.AckFilter = raw.AckFilter
	if raw.IngressECN != nil {
		req.IngressECN = *raw.IngressECN
	}
	if raw.WashDSCP != nil {
		req.WashDSCP = *raw.WashDSCP
	}
	if raw.MPU < 0 || raw.MPU > 256 {
		writeErr(w, http.StatusBadRequest, "mpu must be between 0 and 256")
		return
	}
	req.MPU = raw.MPU
	if raw.RTTMs != 0 {
		if raw.RTTMs < 1 || raw.RTTMs > 1000 {
			writeErr(w, http.StatusBadRequest, "rtt_ms must be between 1 and 1000")
			return
		}
		req.RTTMs = raw.RTTMs
	}

	if !sys.ValidIface(req.WANInterface) {
		writeErr(w, http.StatusBadRequest, "invalid wan_interface")
		return
	}
	if req.DownloadKbit < 500 || req.DownloadKbit > 10000000 || req.UploadKbit < 250 || req.UploadKbit > 10000000 {
		writeErr(w, http.StatusBadRequest, "download/upload kbit out of range")
		return
	}
	if req.Overhead < 0 || req.Overhead > 128 {
		writeErr(w, http.StatusBadRequest, "overhead must be between 0 and 128")
		return
	}

	confPath := s.sqmConfPath()
	// Tear down qdiscs on the previous interface BEFORE writing new WAN_IF so CAKE is never orphaned
	if prevBytes, err := os.ReadFile(confPath); err == nil {
		prev := ParseSQMConf(string(prevBytes))
		if prev.WANInterface != "" && prev.WANInterface != req.WANInterface {
			if _, statErr := os.Stat("/usr/sbin/netbee-sqm"); statErr == nil {
				_, _ = sys.Run(5*time.Second, "/usr/sbin/netbee-sqm", "stop")
			}
		}
	}

	if err := config.AtomicWriteFile(confPath, []byte(RenderSQMConf(req)), 0644); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var stdout string
	if _, statErr := os.Stat("/usr/sbin/netbee-sqm"); statErr == nil {
		act := "stop"
		if req.Enabled {
			act = "restart"
		}
		res, err := sys.Run(10*time.Second, "/usr/sbin/netbee-sqm", act)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		stdout = strings.TrimSpace(res.Stdout)
		stCur := s.Store.Get()
		if !req.Enabled && stCur.Firewall.FlowOffload && !stCur.AnyWireGuardClientEnabled() {
			_, _ = sys.RunInitScript(5*time.Second, "/etc/init.d/S42nft-offload", "start")
		}
		s.iperfSrv.ReapplyFirewallRules()
	}
	_ = s.syncSmartQoSToFlowd()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": req, "output": stdout})
}

func (s *Server) handleGetVnStat(w http.ResponseWriter, r *http.Request) {
	args := []string{"--json"}
	if iface := r.URL.Query().Get("iface"); iface != "" {
		if !sys.ValidIface(iface) {
			writeErr(w, http.StatusBadRequest, "invalid iface")
			return
		}
		args = append(args, "-i", iface)
	}
	res, err := sys.Run(5*time.Second, "vnstat", args...)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeValidatedRawJSON(w, http.StatusOK, []byte(res.Stdout), "{}")
}

func (s *Server) handleVnStatIface(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Interface string `json:"interface"`
		Action    string `json:"action"` // "add" or "remove"
	}
	if err := decodeJSON(r, &req); err != nil || !sys.ValidIface(req.Interface) {
		writeErr(w, http.StatusBadRequest, "invalid interface")
		return
	}
	var args []string
	switch req.Action {
	case "add":
		args = []string{"--add", "-i", req.Interface}
	case "remove":
		args = []string{"--remove", "--force", "-i", req.Interface}
	default:
		writeErr(w, http.StatusBadRequest, "action must be add or remove")
		return
	}
	res, err := sys.Run(5*time.Second, "vnstat", args...)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": strings.TrimSpace(res.Stdout)})
}

func (s *Server) handleLiveTraffic(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"time":       time.Now().Format(time.RFC3339),
		"interfaces": sys.ReadAllNetCounters(),
	})
}

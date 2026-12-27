// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

package api

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/yalcer/netbee/netbeed/internal/config"
	"github.com/yalcer/netbee/netbeed/internal/sys"
)

const defaultFlowdSocketPath = "/run/netbee-flowd.sock"

// FlowdTins holds aggregate byte totals across the four CAKE diffserv4 tins.
type FlowdTins struct {
	VoiceBytes      uint64 `json:"voice_bytes"`
	VideoBytes      uint64 `json:"video_bytes"`
	BestEffortBytes uint64 `json:"best_effort_bytes"`
	BulkBytes       uint64 `json:"bulk_bytes"`
}

// FlowdDevice mirrors a per-device snapshot returned by netbee-flowd.
type FlowdDevice struct {
	MAC           string `json:"mac"`
	IP            string `json:"ip"`
	RxBytes       uint64 `json:"rx_bytes"`
	TxBytes       uint64 `json:"tx_bytes"`
	RxPackets     uint64 `json:"rx_packets"`
	TxPackets     uint64 `json:"tx_packets"`
	RxBps         uint64 `json:"rx_bps"`
	TxBps         uint64 `json:"tx_bps"`
	ActiveFlows   uint32 `json:"active_flows"`
	Policy        string `json:"policy"`
	DominantTin   string `json:"dominant_tin"`
	TinVoiceBytes uint64 `json:"tin_voice_bytes"`
	TinVideoBytes uint64 `json:"tin_video_bytes"`
	TinBEBytes    uint64 `json:"tin_be_bytes"`
	TinBulkBytes  uint64 `json:"tin_bulk_bytes"`
}

// FlowdFlow mirrors a top active flow entry returned by netbee-flowd.
type FlowdFlow struct {
	LanIP     string `json:"lan_ip"`
	RemIP     string `json:"rem_ip"`
	LanPort   uint16 `json:"lan_port"`
	RemPort   uint16 `json:"rem_port"`
	Proto     string `json:"proto"`
	LanMAC    string `json:"lan_mac"`
	RxBytes   uint64 `json:"rx_bytes"`
	TxBytes   uint64 `json:"tx_bytes"`
	RxBps     uint64 `json:"rx_bps"`
	TxBps     uint64 `json:"tx_bps"`
	PPS       uint32 `json:"pps"`
	AvgPktLen uint16 `json:"avg_pkt_len"`
	DSCP      uint8  `json:"dscp"`
	DSCPName  string `json:"dscp_name"`
	Tin       string `json:"tin"`
	Reason    string `json:"reason"`
}

// FlowdSnapshot is the NDJSON response from {"op":"snapshot"} on /run/netbee-flowd.sock.
type FlowdSnapshot struct {
	OK              bool          `json:"ok"`
	Error           string        `json:"error,omitempty"`
	Iface           string        `json:"iface"`
	EBPFAttached    bool          `json:"ebpf_attached"`
	DSCPEnabled     bool          `json:"dscp_enabled"`
	BulkThresholdMB uint64        `json:"bulk_threshold_mb"`
	GameMaxAvgPkt   uint32        `json:"game_max_avg_pkt"`
	GameMinPPS      uint32        `json:"game_min_pps"`
	Tins            FlowdTins     `json:"tins"`
	Devices         []FlowdDevice `json:"devices"`
	Flows           []FlowdFlow   `json:"flows"`
}

func (s *Server) flowdSocketPath() string {
	if s.Cfg.FlowdSocketPath != "" {
		return s.Cfg.FlowdSocketPath
	}
	return defaultFlowdSocketPath
}

func (s *Server) flowdRequest(payload any, out any) error {
	sock := s.flowdSocketPath()
	conn, err := net.DialTimeout("unix", sock, 250*time.Millisecond)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))

	line, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if _, err := conn.Write(line); err != nil {
		return err
	}
	respLine, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return err
	}
	if out != nil {
		return json.Unmarshal(respLine, out)
	}
	return nil
}

func (s *Server) fetchFlowdSnapshot() (*FlowdSnapshot, bool) {
	var snap FlowdSnapshot
	if err := s.flowdRequest(map[string]string{"op": "snapshot"}, &snap); err != nil || !snap.OK {
		return nil, false
	}
	if snap.Devices == nil {
		snap.Devices = []FlowdDevice{}
	}
	if snap.Flows == nil {
		snap.Flows = []FlowdFlow{}
	}
	return &snap, true
}

func (s *Server) isSQMEnabledOnDisk() bool {
	data, err := os.ReadFile(s.sqmConfPath())
	if err != nil {
		return false
	}
	return ParseSQMConf(string(data)).Enabled
}

// syncSmartQoSToFlowd pushes persisted Smart QoS thresholds and per-device policies
// into the running netbee-flowd eBPF maps. When SQM CAKE is disabled, dscp_enabled
// stays false so netbee-flowd operates in passive monitor-only mode without altering DSCP.
func (s *Server) syncSmartQoSToFlowd() error {
	st := s.Store.Get().SmartQoS
	sqmOn := s.isSQMEnabledOnDisk()
	effectiveDSCP := st.AutoDSCP && sqmOn

	var ack struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := s.flowdRequest(map[string]any{
		"op":                "set_config",
		"dscp_enabled":      effectiveDSCP,
		"bulk_threshold_mb": st.BulkThresholdMB,
		"game_max_avg_pkt":  st.GameMaxAvgPkt,
		"game_min_pps":      st.GameMinPPS,
	}, &ack); err != nil {
		return err
	}
	if !ack.OK {
		return fmt.Errorf("flowd set_config: %s", ack.Error)
	}

	_ = s.flowdRequest(map[string]string{"op": "clear_policies"}, nil)
	for mac, pol := range st.DevicePolicies {
		if pol == "" || pol == "auto" {
			continue
		}
		_ = s.flowdRequest(map[string]string{
			"op":     "set_device_policy",
			"mac":    mac,
			"policy": pol,
		}, nil)
	}
	return nil
}

// StartSmartQoSSync pushes persisted Smart QoS policies into netbee-flowd once
// its socket comes up at boot and reconciles periodically if flowd restarts.
func (s *Server) StartSmartQoSSync(ctx context.Context) {
	// Initial boot convergence window while S44netbee-flowd opens /run/netbee-flowd.sock
	for i := 0; i < 12; i++ {
		if s.syncSmartQoSToFlowd() == nil {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(1 * time.Second):
		}
	}
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = s.syncSmartQoSToFlowd()
		}
	}
}

func isValidSmartQoSProfile(p string) bool {
	switch p {
	case "auto", "gaming", "streaming", "normal", "bulk":
		return true
	default:
		return false
	}
}

func (s *Server) handleGetSmartQoS(w http.ResponseWriter, r *http.Request) {
	cfg := s.Store.Get().SmartQoS
	sqmOn := s.isSQMEnabledOnDisk()
	snap, running := s.fetchFlowdSnapshot()

	resp := map[string]any{
		"config":        cfg,
		"sqm_enabled":   sqmOn,
		"running":       running,
		"ebpf_attached": false,
		"dscp_active":   false,
		"iface":         s.Store.Get().LAN.Interface,
		"tins":          FlowdTins{},
		"devices":       []FlowdDevice{},
		"flows":         []FlowdFlow{},
	}
	if running && snap != nil {
		resp["ebpf_attached"] = snap.EBPFAttached
		resp["dscp_active"] = snap.DSCPEnabled
		resp["iface"] = snap.Iface
		resp["tins"] = snap.Tins
		resp["devices"] = snap.Devices
		resp["flows"] = snap.Flows
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleSetSmartQoS(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AutoDSCP        *bool             `json:"auto_dscp"`
		BulkThresholdMB *int              `json:"bulk_threshold_mb"`
		GameMaxAvgPkt   *int              `json:"game_max_avg_pkt"`
		GameMinPPS      *int              `json:"game_min_pps"`
		DevicePolicies  map[string]string `json:"device_policies"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.BulkThresholdMB != nil && (*req.BulkThresholdMB < 10 || *req.BulkThresholdMB > 10240) {
		writeErr(w, http.StatusBadRequest, "bulk_threshold_mb must be between 10 and 10240")
		return
	}
	if req.GameMaxAvgPkt != nil && (*req.GameMaxAvgPkt < 128 || *req.GameMaxAvgPkt > 900) {
		writeErr(w, http.StatusBadRequest, "game_max_avg_pkt must be between 128 and 900")
		return
	}
	if req.GameMinPPS != nil && (*req.GameMinPPS < 4 || *req.GameMinPPS > 200) {
		writeErr(w, http.StatusBadRequest, "game_min_pps must be between 4 and 200")
		return
	}

	var cleanPolicies map[string]string
	if req.DevicePolicies != nil {
		cleanPolicies = make(map[string]string, len(req.DevicePolicies))
		for rawMac, rawPol := range req.DevicePolicies {
			mac := strings.ToLower(strings.TrimSpace(rawMac))
			pol := strings.ToLower(strings.TrimSpace(rawPol))
			if !sys.ValidMAC(mac) {
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid MAC address: %q", rawMac))
				return
			}
			if !isValidSmartQoSProfile(pol) {
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid QoS profile %q (use auto, gaming, streaming, normal, or bulk)", rawPol))
				return
			}
			if pol != "auto" {
				cleanPolicies[mac] = pol
			}
		}
	}

	var saved config.SmartQoSState
	if err := s.Store.Update(func(st *config.State) error {
		if req.AutoDSCP != nil {
			st.SmartQoS.AutoDSCP = *req.AutoDSCP
		}
		if req.BulkThresholdMB != nil {
			st.SmartQoS.BulkThresholdMB = *req.BulkThresholdMB
		}
		if req.GameMaxAvgPkt != nil {
			st.SmartQoS.GameMaxAvgPkt = *req.GameMaxAvgPkt
		}
		if req.GameMinPPS != nil {
			st.SmartQoS.GameMinPPS = *req.GameMinPPS
		}
		if cleanPolicies != nil {
			st.SmartQoS.DevicePolicies = cleanPolicies
		}
		saved = st.SmartQoS
		return nil
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	synced := s.syncSmartQoSToFlowd() == nil
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"config":  saved,
		"synced":  synced,
		"sqm_on":  s.isSQMEnabledOnDisk(),
	})
}

func (s *Server) handleSetSmartQoSDevice(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MAC    string `json:"mac"`
		Policy string `json:"policy"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	mac := strings.ToLower(strings.TrimSpace(req.MAC))
	pol := strings.ToLower(strings.TrimSpace(req.Policy))
	if pol == "" {
		pol = "auto"
	}
	if !sys.ValidMAC(mac) {
		writeErr(w, http.StatusBadRequest, "invalid MAC address")
		return
	}
	if !isValidSmartQoSProfile(pol) {
		writeErr(w, http.StatusBadRequest, "invalid QoS profile (use auto, gaming, streaming, normal, or bulk)")
		return
	}

	if err := s.Store.Update(func(st *config.State) error {
		if st.SmartQoS.DevicePolicies == nil {
			st.SmartQoS.DevicePolicies = map[string]string{}
		}
		if pol == "auto" {
			delete(st.SmartQoS.DevicePolicies, mac)
		} else {
			st.SmartQoS.DevicePolicies[mac] = pol
		}
		return nil
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	var ack struct {
		OK bool `json:"ok"`
	}
	synced := s.flowdRequest(map[string]string{
		"op":     "set_device_policy",
		"mac":    mac,
		"policy": pol,
	}, &ack) == nil && ack.OK

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"mac":    mac,
		"policy": pol,
		"synced": synced,
	})
}

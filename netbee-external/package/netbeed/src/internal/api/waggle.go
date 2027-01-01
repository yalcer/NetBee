// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBeeRF (https://github.com/yalcer/NetBee)

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yalcer/netbee/netbeed/internal/config"
	"github.com/yalcer/netbee/netbeed/internal/sys"
	"github.com/yalcer/netbee/netbeed/internal/waggle"
)

var waggleControllableServices = map[string]string{
	"netbee-dnsd":  "/etc/init.d/S85netbee-dnsd",
	"netbee-dhcpd": "/etc/init.d/S84netbee-dhcpd",
	"netbee-flowd": "/etc/init.d/S44netbee-flowd",
	"chronyd":      "/etc/init.d/S49chronyd",
	"dhcpcd":       "/etc/init.d/S41dhcpcd",
	"dropbear":     "/etc/init.d/S50dropbear",
	"radvd":        "/etc/init.d/S50radvd",
	"vnstatd":      "/etc/init.d/S86vnstatd",
	"sqm":          "/etc/init.d/S45sqm",
	"nftables":     "/etc/init.d/S35nftables",
	"nft-offload":  "/etc/init.d/S42nft-offload",
}

// serverWaggleBridge adapts Server subsystems to the decoupled internal/waggle engine.
type serverWaggleBridge struct {
	s             *Server
	mu            sync.Mutex
	seenMACs      map[string]bool
	onlineMACs    map[string]string // mac -> ip
	lastWGClients map[string]bool
	lastWGPeers   map[string]bool
	lastWANOnline *bool
}

func newServerWaggleBridge(s *Server) *serverWaggleBridge {
	return &serverWaggleBridge{
		s:             s,
		seenMACs:      make(map[string]bool),
		onlineMACs:    make(map[string]string),
		lastWGClients: make(map[string]bool),
		lastWGPeers:   make(map[string]bool),
	}
}

func (s *Server) StartWaggle(ctx context.Context) {
	if s.waggle == nil {
		return
	}
	s.waggle.Start(ctx)
	// Sync any migrated custom shell scripts onto disk once at startup
	_ = s.syncWaggleScripts(s.Store.Get().WaggleRules)
}

func (s *Server) emitWaggleEvent(evType, source string, data map[string]string, num map[string]float64) {
	if s.waggle == nil {
		return
	}
	s.waggle.Emit(waggle.Event{
		Type:      evType,
		Source:    source,
		Timestamp: time.Now(),
		Data:      data,
		Numeric:   num,
	})
}

// observeWaggleTransitions diffs live LAN device presence, VPN tunnel handshakes,
// and WAN link state without extra OS polling (piggybacks on existing 20s presence cycle).
func (s *Server) observeWaggleTransitions(activeNeighbors map[string]string) {
	if s.waggle == nil || s.waggleBridge == nil {
		return
	}
	b := s.waggleBridge
	b.mu.Lock()
	firstRun := len(b.seenMACs) == 0 && len(b.onlineMACs) == 0

	var joined, left, unknown []struct{ mac, ip string }
	for mac, ip := range activeNeighbors {
		m := strings.ToLower(strings.TrimSpace(mac))
		if m == "" {
			continue
		}
		if _, wasOnline := b.onlineMACs[m]; !wasOnline && !firstRun {
			joined = append(joined, struct{ mac, ip string }{m, ip})
			if !b.seenMACs[m] {
				unknown = append(unknown, struct{ mac, ip string }{m, ip})
			}
		}
		b.seenMACs[m] = true
	}
	if !firstRun {
		for mac, ip := range b.onlineMACs {
			if _, stillOnline := activeNeighbors[mac]; !stillOnline {
				left = append(left, struct{ mac, ip string }{mac, ip})
			}
		}
	}
	nextOnline := make(map[string]string, len(activeNeighbors))
	for mac, ip := range activeNeighbors {
		nextOnline[strings.ToLower(strings.TrimSpace(mac))] = ip
	}
	b.onlineMACs = nextOnline
	b.mu.Unlock()

	for _, d := range joined {
		s.emitWaggleEvent("device.connected", "presence", map[string]string{
			"device.mac": d.mac, "device.ip": d.ip, "device.name": d.ip,
		}, nil)
	}
	for _, d := range unknown {
		s.emitWaggleEvent("device.unknown_joined", "presence", map[string]string{
			"device.mac": d.mac, "device.ip": d.ip, "device.name": d.ip,
		}, nil)
	}
	for _, d := range left {
		s.emitWaggleEvent("device.disconnected", "presence", map[string]string{
			"device.mac": d.mac, "device.ip": d.ip, "device.name": d.ip,
		}, nil)
	}

	// Check outbound WireGuard client tunnel up/down transitions (only if any VPN rules exist)
	rules := s.Store.Get().WaggleRules
	watchVPNClient := false
	watchVPNPeer := false
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if r.Trigger.Type == "vpn.client_down" || r.Trigger.Type == "vpn.client_up" {
			watchVPNClient = true
		}
		if r.Trigger.Type == "vpn.peer_connected" || r.Trigger.Type == "vpn.peer_disconnected" {
			watchVPNPeer = true
		}
	}
	if watchVPNClient {
		nowUnix := time.Now().Unix()
		for _, c := range s.Store.Get().EffectiveWireGuardClients() {
			if !c.Enabled {
				continue
			}
			peers := readLiveWGPeers(c.Interface)
			var hs int64
			for _, lp := range peers {
				if v, ok := lp["latest_handshake"].(int64); ok && v > hs {
					hs = v
				}
			}
			up := hs > 0 && (nowUnix-hs) < 240
			b.mu.Lock()
			prev, had := b.lastWGClients[c.Interface]
			b.lastWGClients[c.Interface] = up
			b.mu.Unlock()
			if had && prev != up {
				evType := "vpn.client_down"
				if up {
					evType = "vpn.client_up"
				}
				s.emitWaggleEvent(evType, "wireguard", map[string]string{
					"vpn.iface": c.Interface, "vpn.name": c.Name,
				}, nil)
			}
		}
	}
	if watchVPNPeer {
		st := s.Store.Get()
		if st.WireGuard.Enabled {
			livePeers := readLiveWGPeers(st.WireGuard.Interface)
			nowUnix := time.Now().Unix()
			for _, p := range st.WireGuard.Peers {
				var hs int64
				if lp, ok := livePeers[p.PublicKey]; ok {
					hs, _ = lp["latest_handshake"].(int64)
				}
				up := hs > 0 && (nowUnix-hs) < 240
				b.mu.Lock()
				prev, had := b.lastWGPeers[p.ID]
				b.lastWGPeers[p.ID] = up
				b.mu.Unlock()
				if had && prev != up {
					evType := "vpn.peer_disconnected"
					if up {
						evType = "vpn.peer_connected"
					}
					s.emitWaggleEvent(evType, "wireguard", map[string]string{
						"vpn.peer_id": p.ID, "vpn.peer_name": p.Name,
					}, nil)
				}
			}
		}
	}
}

func (b *serverWaggleBridge) ListRules() []config.WaggleRule {
	return b.s.Store.Get().WaggleRules
}

func (b *serverWaggleBridge) RunHousekeepingLogrotate(ctx context.Context) {
	if _, err := os.Stat("/usr/sbin/logrotate"); err != nil {
		return
	}
	_, _ = sys.Run(15*time.Second, "/usr/sbin/logrotate", "-s", "/run/logrotate.status", "/etc/logrotate.conf")
}

func (b *serverWaggleBridge) SampleMetrics(ctx context.Context) waggle.MetricsSnapshot {
	snap := waggle.MetricsSnapshot{
		ActiveCategories: make(map[string]bool),
		DeviceTraffic:    make(map[string]waggle.DeviceMetricInfo),
	}
	ov := sys.ReadOverview()
	cores := ov.CPUCores
	if cores <= 0 {
		cores = 1
	}
	cpuPct := ov.LoadAvg[0] * 100.0 / float64(cores)
	if cpuPct > 100.0 {
		cpuPct = 100.0
	}
	snap.CPUPct = cpuPct
	if ov.MemTotalMB > 0 {
		snap.RAMPct = float64(ov.MemUsedMB) * 100.0 / float64(ov.MemTotalMB)
	}
	if ov.CPUTempC != nil {
		snap.TempC = *ov.CPUTempC
	}
	st := b.s.Store.Get()
	wanIf := wanLogicalDev(st.WAN)
	if c, ok := readSysfsCarrier(wanIf); ok {
		snap.WANOnline = c == 1
	}
	if b.s.watchdog != nil {
		ws := b.s.watchdog.Snapshot()
		if ws.LastRTTMs > 0 {
			snap.WANLatencyMs = ws.LastRTTMs
		}
		if ws.Running {
			snap.WANOnline = ws.Online
		}
	}
	if b.s.peaks != nil {
		rxMbps, txMbps := b.s.peaks.LiveRates(wanIf)
		snap.WANRxMbps = rxMbps
		snap.WANTxMbps = txMbps
	}
	if fsnap, ok := b.s.fetchFlowdSnapshot(); ok && fsnap != nil {
		for _, dev := range fsnap.Devices {
			mbps := float64(dev.RxBps+dev.TxBps) * 8.0 / 1_000_000.0
			cat := normalizeFlowdTinToCategory(dev.DominantTin)
			if cat != "" && dev.ActiveFlows > 0 && mbps > 0.05 {
				snap.ActiveCategories[cat] = true
			}
			key := strings.ToLower(strings.TrimSpace(dev.MAC))
			if key == "" {
				key = dev.IP
			}
			if key != "" {
				snap.DeviceTraffic[key] = waggle.DeviceMetricInfo{
					IP:       dev.IP,
					MAC:      strings.ToLower(dev.MAC),
					Name:     dev.IP,
					Mbps:     mbps,
					Category: cat,
				}
			}
		}
	}
	// Quick DNS stats check via UDS (best-effort)
	if code, raw, err := b.s.doBackendJSON(ctx, b.s.DNSCli, "dns.local", http.MethodGet, "/control/stats", nil); err == nil && code == 200 {
		var ds struct {
			NumBlockedFiltering int64   `json:"num_blocked_filtering"`
			BlockedPerMin       float64 `json:"blocked_per_min"`
		}
		if json.Unmarshal(raw, &ds) == nil {
			if ds.BlockedPerMin > 0 {
				snap.DNSBlockedPerMn = ds.BlockedPerMin
			}
		}
	}
	return snap
}

func normalizeFlowdTinToCategory(tin string) string {
	switch strings.ToLower(strings.TrimSpace(tin)) {
	case "voice", "voice/game", "game":
		return "game"
	case "video", "video/calls":
		return "video"
	case "bulk":
		return "bulk"
	default:
		return ""
	}
}

// --- Condition Evaluators (IF) ---

func (b *serverWaggleBridge) EvalCondition(ctx context.Context, cond config.WaggleCondition, ev waggle.Event, now time.Time) (bool, string, error) {
	p := cond.Params
	switch cond.Type {
	case "time.between":
		startStr := waggle.ParamString(p, "start")
		endStr := waggle.ParamString(p, "end")
		days := waggle.ParamStringSlice(p, "weekdays")
		sMin, okS := parseClockMinutes(startStr)
		eMin, okE := parseClockMinutes(endStr)
		if !okS || !okE {
			return false, "invalid start/end clock format (HH:MM)", nil
		}
		if len(days) > 0 {
			dayNames := []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}
			today := dayNames[int(now.Weekday())]
			matchedDay := false
			for _, d := range days {
				if strings.EqualFold(strings.TrimSpace(d), today) {
					matchedDay = true
					break
				}
			}
			if !matchedDay {
				return false, "weekday " + today + " outside allowed days", nil
			}
		}
		curMin := now.Hour()*60 + now.Minute()
		inWin := false
		if sMin <= eMin {
			inWin = curMin >= sMin && curMin < eMin
		} else {
			// Overnight window (e.g. 22:00 -> 07:00)
			inWin = curMin >= sMin || curMin < eMin
		}
		return inWin, fmt.Sprintf("%02d:%02d vs %s-%s", now.Hour(), now.Minute(), startStr, endStr), nil

	case "wan.status":
		want := strings.ToLower(waggle.ParamString(p, "status"))
		if want == "" {
			want = "online"
		}
		snap := b.SampleMetrics(ctx)
		if want == "offline" {
			return !snap.WANOnline, fmt.Sprintf("wan_online=%v", snap.WANOnline), nil
		}
		return snap.WANOnline, fmt.Sprintf("wan_online=%v", snap.WANOnline), nil

	case "device.online":
		target := strings.ToLower(waggle.ParamString(p, "mac_or_ip"))
		if target == "" {
			return false, "missing mac_or_ip", nil
		}
		b.mu.Lock()
		online := false
		for m, ip := range b.onlineMACs {
			if m == target || ip == target {
				online = true
				break
			}
		}
		b.mu.Unlock()
		return online, fmt.Sprintf("%s online=%v", target, online), nil

	case "vpn.client_active":
		iface := waggle.ParamString(p, "iface")
		if iface == "" || iface == "any" {
			anyActive := false
			for _, c := range b.s.Store.Get().EffectiveWireGuardClients() {
				if c.Enabled {
					if _, err := os.Stat("/sys/class/net/" + c.Interface); err == nil {
						anyActive = true
						break
					}
				}
			}
			return anyActive, fmt.Sprintf("any_vpn_client_active=%v", anyActive), nil
		}
		_, statErr := os.Stat("/sys/class/net/" + iface)
		active := statErr == nil
		return active, fmt.Sprintf("%s active=%v", iface, active), nil

	case "adblock.enabled":
		want := waggle.ParamBool(p, "enabled", true)
		code, raw, err := b.s.doBackendJSON(ctx, b.s.DNSCli, "dns.local", http.MethodGet, "/control/status", nil)
		if err != nil || code != 200 {
			return false, "netbee-dnsd unreachable", nil
		}
		var ds struct {
			ProtectionEnabled bool `json:"protection_enabled"`
		}
		_ = json.Unmarshal(raw, &ds)
		return ds.ProtectionEnabled == want, fmt.Sprintf("adblock=%v", ds.ProtectionEnabled), nil

	case "sqm.enabled":
		want := waggle.ParamBool(p, "enabled", true)
		en := b.s.isSQMEnabledOnDisk()
		return en == want, fmt.Sprintf("sqm=%v", en), nil

	case "traffic.category_busy":
		cat := strings.ToLower(waggle.ParamString(p, "category"))
		if cat == "" {
			cat = "game"
		}
		snap := b.SampleMetrics(ctx)
		busy := snap.ActiveCategories[cat]
		return busy, fmt.Sprintf("category %s busy=%v", cat, busy), nil

	case "metric.compare":
		metric := strings.ToLower(waggle.ParamString(p, "metric"))
		op := waggle.ParamString(p, "op")
		thr := waggle.ParamFloat(p, "value", 0)
		snap := b.SampleMetrics(ctx)
		var actual float64
		switch metric {
		case "cpu_pct":
			actual = snap.CPUPct
		case "ram_pct":
			actual = snap.RAMPct
		case "temp_c":
			actual = snap.TempC
		case "wan_rx_mbps":
			actual = snap.WANRxMbps
		case "wan_tx_mbps":
			actual = snap.WANTxMbps
		case "wan_latency_ms":
			actual = snap.WANLatencyMs
		default:
			return false, "unknown metric " + metric, nil
		}
		ok := compareFloat(actual, op, thr)
		return ok, fmt.Sprintf("%s=%.1f %s %.1f", metric, actual, op, thr), nil
	}
	return false, "unsupported condition " + cond.Type, nil
}

func compareFloat(actual float64, op string, target float64) bool {
	switch op {
	case ">":
		return actual > target
	case ">=":
		return actual >= target
	case "<":
		return actual < target
	case "<=":
		return actual <= target
	case "==":
		return actual == target
	default:
		return actual >= target
	}
}

// --- Action Executors (DO) ---

func (b *serverWaggleBridge) ExecAction(ctx context.Context, act config.WaggleAction, rule config.WaggleRule, vars map[string]string, dryRun bool) (string, error) {
	s := b.s
	p := act.Params

	switch act.Type {
	case "device.pause", "device.unpause":
		mac := strings.ToLower(waggle.ParamString(p, "mac"))
		ip := waggle.ParamString(p, "ip")
		name := waggle.ParamString(p, "name")
		if mac == "" && ip == "" {
			return "", fmt.Errorf("device.pause/unpause requires mac or ip")
		}
		pause := act.Type == "device.pause"
		if dryRun {
			return fmt.Sprintf("Would set device pause=%v for %s %s", pause, mac, ip), nil
		}
		ruleID, fwRule, err := buildDevicePauseRule(mac, ip, name, "", "", nil)
		if err != nil {
			return "", err
		}
		if err := s.mutateAndApplyFirewallNoRollback("Waggle Action: "+act.Type, func(fw *config.FirewallState) error {
			next := make([]config.FirewallRule, 0, len(fw.CustomRules)+1)
			for _, r := range fw.CustomRules {
				if r.ID == ruleID {
					continue
				}
				next = append(next, r)
			}
			if pause {
				next = append([]config.FirewallRule{fwRule}, next...)
			}
			fw.CustomRules = next
			return nil
		}); err != nil {
			return "", err
		}
		if pause {
			flushBlockedConntrack(s.Store.Get().Firewall)
		}
		return fmt.Sprintf("Device %s pause=%v applied", ruleID, pause), nil

	case "device.wol":
		mac := waggle.ParamString(p, "mac")
		pkt, err := BuildMagicPacket(mac)
		if err != nil {
			return "", err
		}
		if dryRun {
			return fmt.Sprintf("Would send Wake-on-LAN magic packet to %s", mac), nil
		}
		st := s.Store.Get()
		bcast := subnetBroadcastIPv4(st.LAN.IP, st.LAN.Netmask)
		conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP(bcast), Port: 9})
		if err != nil {
			return "", err
		}
		defer conn.Close()
		if _, err := conn.Write(pkt); err != nil {
			return "", err
		}
		return fmt.Sprintf("Sent WoL magic packet to %s (%s:9)", mac, bcast), nil

	case "device.qos_tier":
		mac := strings.ToLower(waggle.ParamString(p, "mac"))
		tier := strings.ToLower(waggle.ParamString(p, "tier"))
		if !sys.ValidMAC(mac) {
			return "", fmt.Errorf("invalid device MAC %q", mac)
		}
		if tier != "auto" && tier != "realtime" && tier != "normal" && tier != "bulk" {
			return "", fmt.Errorf("tier must be auto, realtime, normal, or bulk")
		}
		if dryRun {
			return fmt.Sprintf("Would set Smart QoS policy for %s -> %s", mac, tier), nil
		}
		if err := s.Store.Update(func(st *config.State) error {
			if st.SmartQoS.DevicePolicies == nil {
				st.SmartQoS.DevicePolicies = map[string]string{}
			}
			if tier == "auto" {
				delete(st.SmartQoS.DevicePolicies, mac)
			} else {
				st.SmartQoS.DevicePolicies[mac] = tier
			}
			return nil
		}); err != nil {
			return "", err
		}
		_ = s.syncSmartQoSToFlowd()
		return fmt.Sprintf("Set Smart QoS tier %s for %s", tier, mac), nil

	case "vpn.client_toggle":
		iface := waggle.ParamString(p, "iface")
		enabled := waggle.ParamBool(p, "enabled", true)
		if _, err := wgClientSlot(iface); err != nil {
			return "", err
		}
		if dryRun {
			return fmt.Sprintf("Would set outbound tunnel %s enabled=%v", iface, enabled), nil
		}
		clients := s.Store.Get().EffectiveWireGuardClients()
		found := false
		for i := range clients {
			if clients[i].Interface == iface {
				clients[i].Enabled = enabled
				found = true
				break
			}
		}
		if !found {
			return "", fmt.Errorf("outbound VPN tunnel %s not configured", iface)
		}
		if _, err := s.commitWireGuardClients(clients, "Waggle Action: toggle "+iface, false); err != nil {
			return "", err
		}
		return fmt.Sprintf("Tunnel %s enabled=%v", iface, enabled), nil

	case "vpn.client_assign_device":
		ip := waggle.ParamString(p, "ip")
		iface := waggle.ParamString(p, "iface") // "direct" or "wg1".."wg6"
		if net.ParseIP(ip) == nil {
			return "", fmt.Errorf("invalid LAN IPv4 %q", ip)
		}
		if iface != "" && iface != "direct" {
			if _, err := wgClientSlot(iface); err != nil {
				return "", err
			}
		}
		if dryRun {
			return fmt.Sprintf("Would route %s via %s", ip, iface), nil
		}
		clients := s.Store.Get().EffectiveWireGuardClients()
		targetIdx := -1
		for i := range clients {
			filtered := make([]string, 0, len(clients[i].RoutedDevices))
			for _, d := range clients[i].RoutedDevices {
				if d != ip {
					filtered = append(filtered, d)
				}
			}
			clients[i].RoutedDevices = filtered
			if clients[i].Interface == iface {
				targetIdx = i
			}
		}
		if iface != "" && iface != "direct" {
			if targetIdx < 0 {
				return "", fmt.Errorf("outbound VPN tunnel %s not configured", iface)
			}
			clients[targetIdx].RouteMode = "selected_devices"
			clients[targetIdx].RoutedDevices = append(clients[targetIdx].RoutedDevices, ip)
		}
		if _, err := s.commitWireGuardClients(clients, "Waggle Action: assign "+ip+" -> "+iface, false); err != nil {
			return "", err
		}
		return fmt.Sprintf("Routed %s via %s", ip, iface), nil

	case "vpn.server_toggle":
		enabled := waggle.ParamBool(p, "enabled", true)
		if dryRun {
			return fmt.Sprintf("Would set WireGuard server wg0 enabled=%v", enabled), nil
		}
		var wgSnap config.WireGuardState
		if err := s.Store.Update(func(st *config.State) error {
			st.WireGuard.Enabled = enabled
			wgSnap = st.WireGuard
			return nil
		}); err != nil {
			return "", err
		}
		if err := applyWireGuard(wgSnap); err != nil {
			return "", err
		}
		return fmt.Sprintf("WireGuard server wg0 enabled=%v", enabled), nil

	case "vpn.peer_toggle":
		peerID := waggle.ParamString(p, "peer_id")
		enabled := waggle.ParamBool(p, "enabled", true)
		if peerID == "" {
			return "", fmt.Errorf("peer_id is required")
		}
		if dryRun {
			return fmt.Sprintf("Would set wg0 peer %s enabled=%v", peerID, enabled), nil
		}
		var wgSnap config.WireGuardState
		found := false
		if err := s.Store.Update(func(st *config.State) error {
			for i := range st.WireGuard.Peers {
				if st.WireGuard.Peers[i].ID == peerID || strings.EqualFold(st.WireGuard.Peers[i].Name, peerID) {
					st.WireGuard.Peers[i].Enabled = enabled
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("wg0 peer %q not found", peerID)
			}
			wgSnap = st.WireGuard
			return nil
		}); err != nil {
			return "", err
		}
		if err := applyWireGuard(wgSnap); err != nil {
			return "", err
		}
		return fmt.Sprintf("wg0 peer %s enabled=%v", peerID, enabled), nil

	case "adblock.toggle":
		enabled := waggle.ParamBool(p, "enabled", true)
		pauseMin := waggle.ParamInt(p, "pause_minutes", 0)
		if dryRun {
			return fmt.Sprintf("Would set AdBlock enabled=%v (pause=%dm)", enabled, pauseMin), nil
		}
		payload := map[string]any{"enabled": enabled}
		if !enabled && pauseMin > 0 {
			payload["duration"] = int64(pauseMin) * 60 * 1000
		}
		code, raw, err := s.doBackendJSON(ctx, s.DNSCli, "dns.local", http.MethodPost, "/control/protection", payload)
		if err != nil || code >= 400 {
			return "", fmt.Errorf("adblock protection failed (%d): %v %s", code, err, strings.TrimSpace(string(raw)))
		}
		return fmt.Sprintf("AdBlock protection enabled=%v", enabled), nil

	case "adblock.service_set":
		services := waggle.ParamStringSlice(p, "services")
		block := waggle.ParamBool(p, "block", true)
		if len(services) == 0 {
			return "", fmt.Errorf("at least one service id is required")
		}
		if dryRun {
			return fmt.Sprintf("Would set block=%v for services: %s", block, strings.Join(services, ", ")), nil
		}
		code, raw, err := s.doBackendJSON(ctx, s.DNSCli, "dns.local", http.MethodGet, "/control/blocked_services/get", nil)
		if err != nil || code >= 400 {
			return "", fmt.Errorf("failed to read blocked services: %v", err)
		}
		var cur struct {
			IDs []string `json:"ids"`
		}
		_ = json.Unmarshal(raw, &cur)
		set := make(map[string]bool, len(cur.IDs)+len(services))
		for _, id := range cur.IDs {
			set[id] = true
		}
		for _, id := range services {
			if block {
				set[id] = true
			} else {
				delete(set, id)
			}
		}
		merged := make([]string, 0, len(set))
		for id := range set {
			merged = append(merged, id)
		}
		sort.Strings(merged)
		code, raw, err = s.doBackendJSON(ctx, s.DNSCli, "dns.local", http.MethodPut, "/control/blocked_services/update", map[string]any{"ids": merged})
		if err != nil || code >= 400 {
			return "", fmt.Errorf("blocked_services update failed (%d): %v %s", code, err, strings.TrimSpace(string(raw)))
		}
		return fmt.Sprintf("Updated blocked services (block=%v: %s)", block, strings.Join(services, ", ")), nil

	case "dns.flush_cache":
		if dryRun {
			return "Would flush NetBee DNS resolver cache", nil
		}
		code, _, err := s.doBackendJSON(ctx, s.DNSCli, "dns.local", http.MethodPost, "/control/cache_clear", nil)
		if err != nil || code >= 400 {
			return "", fmt.Errorf("DNS cache flush failed (%d): %v", code, err)
		}
		return "DNS cache flushed", nil

	case "dns.update_blocklists":
		if dryRun {
			return "Would refresh all DNS AdBlock filter lists", nil
		}
		code, _, err := s.doBackendJSON(ctx, s.DNSCli, "dns.local", http.MethodPost, "/control/filtering/refresh", map[string]any{"whitelist": false})
		if err != nil || code >= 400 {
			return "", fmt.Errorf("DNS blocklist refresh failed (%d): %v", code, err)
		}
		return "DNS blocklists refreshed", nil

	case "firewall.rule_toggle":
		ruleID := waggle.ParamString(p, "rule_id")
		enabled := waggle.ParamBool(p, "enabled", true)
		if ruleID == "" {
			return "", fmt.Errorf("rule_id is required")
		}
		if dryRun {
			return fmt.Sprintf("Would set firewall rule %s enabled=%v", ruleID, enabled), nil
		}
		if err := s.mutateAndApplyFirewallNoRollback("Waggle Action: rule toggle "+ruleID, func(fw *config.FirewallState) error {
			for i := range fw.CustomRules {
				if fw.CustomRules[i].ID == ruleID {
					fw.CustomRules[i].Enabled = enabled
					return nil
				}
			}
			return fmt.Errorf("firewall rule %q not found", ruleID)
		}); err != nil {
			return "", err
		}
		return fmt.Sprintf("Firewall rule %s enabled=%v", ruleID, enabled), nil

	case "firewall.port_forward_toggle":
		pfID := waggle.ParamString(p, "forward_id")
		enabled := waggle.ParamBool(p, "enabled", true)
		if pfID == "" {
			return "", fmt.Errorf("forward_id is required")
		}
		if dryRun {
			return fmt.Sprintf("Would set port forward %s enabled=%v", pfID, enabled), nil
		}
		if err := s.mutateAndApplyFirewallNoRollback("Waggle Action: port forward toggle "+pfID, func(fw *config.FirewallState) error {
			for i := range fw.PortForwards {
				if fw.PortForwards[i].ID == pfID {
					fw.PortForwards[i].Enabled = enabled
					return nil
				}
			}
			return fmt.Errorf("port forward %q not found", pfID)
		}); err != nil {
			return "", err
		}
		return fmt.Sprintf("Port forward %s enabled=%v", pfID, enabled), nil

	case "firewall.reload":
		if dryRun {
			return "Would reload nftables firewall ruleset", nil
		}
		if err := s.reloadFirewallAndAux(s.Store.Get()); err != nil {
			return "", err
		}
		return "Firewall ruleset reloaded", nil

	case "wan.reconnect":
		if dryRun {
			return "Would reconnect WAN uplink", nil
		}
		cmd := `. /etc/netbee/netif.env 2>/dev/null; if [ "$WAN_MODE" = "pppoe" ] || [ "$WAN_MODE" = "ont_vlan" ]; then killall pppd 2>/dev/null; sleep 1; ifup -f "${WAN_IF:-eth1}"; elif [ "$WAN_MODE" = "static" ]; then ifdown -f "${WAN_IF:-eth1}" 2>/dev/null; ifup -f "${WAN_IF:-eth1}"; else /etc/init.d/S41dhcpcd restart; fi`
		res, err := sys.Run(20*time.Second, "/bin/sh", "-c", cmd)
		if err != nil {
			return "", fmt.Errorf("wan reconnect failed: %v (%s)", err, strings.TrimSpace(res.Stderr+res.Stdout))
		}
		return "WAN reconnect triggered", nil

	case "conntrack.flush":
		if dryRun {
			return "Would flush conntrack NAT session table", nil
		}
		if _, err := sys.Run(10*time.Second, "/usr/sbin/conntrack", "-F"); err != nil {
			return "", err
		}
		return "Conntrack table flushed", nil

	case "ddns.update":
		if dryRun {
			return "Would trigger Dynamic DNS IP update", nil
		}
		st := s.runDDNSSync(ctx, true)
		if st.LastResult == "error" {
			return "", fmt.Errorf("DDNS update error: %s", st.LastMessage)
		}
		return fmt.Sprintf("DDNS update: %s (%s)", st.LastResult, st.LastIP), nil

	case "sqm.toggle":
		enabled := waggle.ParamBool(p, "enabled", true)
		if dryRun {
			return fmt.Sprintf("Would set SQM CAKE enabled=%v", enabled), nil
		}
		raw, _ := os.ReadFile(s.sqmConfPath())
		cfg := ParseSQMConf(string(raw))
		cfg.Enabled = enabled
		if err := config.AtomicWriteFile(s.sqmConfPath(), []byte(RenderSQMConf(cfg)), 0644); err != nil {
			return "", err
		}
		if enabled {
			_, _ = sys.Run(15*time.Second, "/usr/sbin/netbee-sqm", "restart", "--force")
		} else {
			_, _ = sys.Run(10*time.Second, "/usr/sbin/netbee-sqm", "stop")
			stCur := s.Store.Get()
			if stCur.Firewall.FlowOffload && !stCur.AnyWireGuardClientEnabled() {
				_, _ = sys.RunInitScript(5*time.Second, "/etc/init.d/S42nft-offload", "start")
			}
		}
		return fmt.Sprintf("SQM CAKE enabled=%v", enabled), nil

	case "sqm.set_bandwidth":
		down := waggle.ParamInt(p, "download_kbit", 0)
		up := waggle.ParamInt(p, "upload_kbit", 0)
		if down < 1000 || up < 500 || down > 2500000 || up > 2500000 {
			return "", fmt.Errorf("bandwidth limits out of range (down: 1000..2500000, up: 500..2500000 kbit/s)")
		}
		if dryRun {
			return fmt.Sprintf("Would set SQM CAKE bandwidth ↓%d / ↑%d kbit/s", down, up), nil
		}
		raw, _ := os.ReadFile(s.sqmConfPath())
		cfg := ParseSQMConf(string(raw))
		cfg.Enabled = true
		cfg.DownloadKbit = down
		cfg.UploadKbit = up
		if err := config.AtomicWriteFile(s.sqmConfPath(), []byte(RenderSQMConf(cfg)), 0644); err != nil {
			return "", err
		}
		_, _ = sys.Run(15*time.Second, "/usr/sbin/netbee-sqm", "restart", "--force")
		return fmt.Sprintf("SQM bandwidth set to ↓%d / ↑%d kbit/s", down, up), nil

	case "webhook.http":
		rawURL := waggle.RenderTemplate(waggle.ParamString(p, "url"), vars)
		method := strings.ToUpper(waggle.ParamString(p, "method"))
		if method == "" {
			method = http.MethodPost
		}
		if method != http.MethodPost && method != http.MethodGet && method != http.MethodPut {
			return "", fmt.Errorf("webhook method must be GET, POST, or PUT")
		}
		bodyText := waggle.RenderTemplate(waggle.ParamString(p, "body"), vars)
		contentType := waggle.ParamString(p, "content_type")
		if contentType == "" {
			contentType = "application/json"
		}
		allowLAN := waggle.ParamBool(p, "allow_lan", false)
		headers := extractStringMap(p["headers"])
		for k, v := range headers {
			headers[k] = waggle.RenderTemplate(v, vars)
		}
		if dryRun {
			if err := s.validateWebhookURL(rawURL, allowLAN); err != nil {
				return "", err
			}
			return fmt.Sprintf("Would send %s %s (%d bytes)", method, rawURL, len(bodyText)), nil
		}
		statusCode, latencyMs, err := s.executeWebhook(ctx, method, rawURL, contentType, bodyText, headers, allowLAN)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("HTTP %d in %dms", statusCode, latencyMs), nil

	case "log.record":
		level := strings.ToLower(waggle.ParamString(p, "level"))
		if level != "info" && level != "warn" && level != "error" {
			level = "info"
		}
		msg := waggle.RenderTemplate(waggle.ParamString(p, "message"), vars)
		if msg == "" {
			msg = fmt.Sprintf("Waggle rule %q triggered", rule.Name)
		}
		if dryRun {
			return fmt.Sprintf("Would record [%s] log: %s", level, msg), nil
		}
		if s.telemetry != nil {
			s.telemetry.Record(level, "waggle", "waggle_action", msg, map[string]string{"rule_id": rule.ID, "rule_name": rule.Name})
		}
		log.Printf("[waggle:%s] [%s] %s", rule.ID, level, msg)
		return "Recorded: " + msg, nil

	case "service.action":
		svcName := waggle.ParamString(p, "service")
		svcAct := strings.ToLower(waggle.ParamString(p, "action"))
		script, ok := waggleControllableServices[svcName]
		if !ok {
			return "", fmt.Errorf("unsupported service %q", svcName)
		}
		if svcAct != "start" && svcAct != "stop" && svcAct != "restart" {
			return "", fmt.Errorf("service action must be start, stop, or restart")
		}
		if dryRun {
			return fmt.Sprintf("Would run %s %s", svcName, svcAct), nil
		}
		initPath, _, found := sys.ResolveServiceInitScript(script)
		if !found {
			initPath = script
		}
		if _, err := sys.Run(15*time.Second, initPath, svcAct); err != nil {
			return "", err
		}
		return fmt.Sprintf("Service %s %s OK", svcName, svcAct), nil

	case "logs.rotate":
		if dryRun {
			return "Would rotate RAM syslog", nil
		}
		_, err := sys.Run(15*time.Second, "/usr/sbin/logrotate", "-f", "-s", "/run/logrotate.status", "/etc/logrotate.conf")
		if err != nil {
			return "", err
		}
		return "Syslog rotated", nil

	case "system.reboot":
		if dryRun {
			return "Would schedule clean router reboot", nil
		}
		go func() {
			time.Sleep(1500 * time.Millisecond)
			if _, err := os.Stat("/data/rauc-boot.env"); err == nil {
				raw, _ := os.ReadFile("/data/rauc-boot.env")
				if strings.Contains(string(raw), `PENDING_TRYBOOT="A"`) || strings.Contains(string(raw), `PENDING_TRYBOOT="B"`) {
					_, _ = sys.Run(5*time.Second, "/usr/bin/netbeed", "--reboot-tryboot")
					return
				}
			}
			_, _ = sys.Run(5*time.Second, "/sbin/reboot")
		}()
		return "Clean router reboot scheduled (1.5s)", nil

	case "script.shell":
		scriptBody := waggle.ParamString(p, "script")
		norm, err := normalizeAndValidateShellScript(scriptBody)
		if err != nil {
			return "", err
		}
		if dryRun {
			return fmt.Sprintf("Validated POSIX shell script (%d bytes, sh -n OK)", len(norm)), nil
		}
		scriptPath := filepath.Join(s.waggleScriptsDir(), rule.ID+".sh")
		if err := config.AtomicWriteFile(scriptPath, []byte(norm), 0700); err != nil {
			return "", err
		}
		cmd := exec.CommandContext(ctx, "/bin/sh", scriptPath)
		out, err := cmd.CombinedOutput()
		trimmed := strings.TrimSpace(string(out))
		if len(trimmed) > 512 {
			trimmed = trimmed[:512] + "..."
		}
		if err != nil {
			return trimmed, fmt.Errorf("script failed: %v (%s)", err, trimmed)
		}
		if trimmed == "" {
			trimmed = "exit 0"
		}
		return trimmed, nil
	}
	return "", fmt.Errorf("unsupported action %q", act.Type)
}

func (s *Server) waggleScriptsDir() string {
	if s.Cfg.CronScriptsDir != "" {
		return s.Cfg.CronScriptsDir
	}
	return "/etc/netbee/scripts"
}

func (s *Server) syncWaggleScripts(rules []config.WaggleRule) error {
	dir := s.waggleScriptsDir()
	keep := make(map[string]bool)
	for _, r := range rules {
		for _, a := range r.Actions {
			if a.Type == "script.shell" {
				body := waggle.ParamString(a.Params, "script")
				if body == "" {
					continue
				}
				if norm, err := normalizeAndValidateShellScript(body); err == nil {
					_ = os.MkdirAll(dir, 0700)
					p := filepath.Join(dir, r.ID+".sh")
					_ = config.AtomicWriteFile(p, []byte(norm), 0700)
					keep[filepath.Base(p)] = true
				}
			}
		}
	}
	if entries, err := os.ReadDir(dir); err == nil {
		for _, ent := range entries {
			if !ent.IsDir() && strings.HasSuffix(ent.Name(), ".sh") && !keep[ent.Name()] {
				_ = os.Remove(filepath.Join(dir, ent.Name()))
			}
		}
	}
	return nil
}

func normalizeAndValidateShellScript(raw string) (string, error) {
	if strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("script contains invalid NUL bytes")
	}
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	norm = strings.ReplaceAll(norm, "\r", "\n")
	if strings.TrimSpace(norm) == "" {
		return "", fmt.Errorf("script cannot be empty")
	}
	if len(norm) > waggle.MaxScriptBytes {
		return "", fmt.Errorf("script exceeds %d byte limit", waggle.MaxScriptBytes)
	}
	if !strings.HasPrefix(norm, "#!") {
		norm = "#!/bin/sh\n" + norm
	}
	if !strings.HasSuffix(norm, "\n") {
		norm += "\n"
	}
	tmp, err := os.CreateTemp("", "netbee-waggle-sh-*.sh")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	_, _ = tmp.WriteString(norm)
	_ = tmp.Close()
	if res, err := sys.Run(5*time.Second, "/bin/sh", "-n", tmpPath); err != nil {
		return "", fmt.Errorf("POSIX shell syntax error: %s", strings.TrimSpace(res.Stderr+res.Stdout))
	}
	return norm, nil
}

func extractStringMap(v any) map[string]string {
	out := map[string]string{}
	if v == nil {
		return out
	}
	switch tv := v.(type) {
	case map[string]string:
		for k, val := range tv {
			out[k] = val
		}
	case map[string]any:
		for k, val := range tv {
			out[k] = fmt.Sprintf("%v", val)
		}
	}
	return out
}

// validateWebhookURL enforces SSRF protections: blocks loopback, link-local,
// router self-management IP, and (unless allowLAN is explicitly true) private RFC1918 subnets.
func (s *Server) validateWebhookURL(rawURL string, allowLAN bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return fmt.Errorf("invalid webhook URL (must be http:// or https://)")
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "netbee" || host == "netbee.lan" || host == "hive.lan" {
		return fmt.Errorf("webhook target %q is blocked by loopback/self SSRF guard", host)
	}
	lanIP := strings.TrimSpace(s.Store.Get().LAN.IP)
	checkIP := func(ip net.IP) error {
		if ip == nil {
			return nil
		}
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
			return fmt.Errorf("webhook IP %s is blocked (loopback/link-local)", ip.String())
		}
		if lanIP != "" && ip.String() == lanIP {
			return fmt.Errorf("webhook cannot target router management IP %s", lanIP)
		}
		if !allowLAN && ip.IsPrivate() {
			return fmt.Errorf("private LAN webhook IP %s requires 'Allow Local LAN Target'", ip.String())
		}
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		return checkIP(ip)
	}
	ips, err := net.LookupIP(host)
	if err == nil {
		for _, ip := range ips {
			if err := checkIP(ip); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Server) executeWebhook(ctx context.Context, method, rawURL, contentType, body string, headers map[string]string, allowLAN bool) (int, int64, error) {
	if err := s.validateWebhookURL(rawURL, allowLAN); err != nil {
		return 0, 0, err
	}
	var bodyReader io.Reader
	if method != http.MethodGet && body != "" {
		bodyReader = bytes.NewBufferString(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("User-Agent", "NetBeeRF-Waggle/"+s.Version)
	if method != http.MethodGet && contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range headers {
		k = strings.TrimSpace(k)
		if k != "" && !strings.ContainsAny(k, "\r\n") && !strings.ContainsAny(v, "\r\n") {
			req.Header.Set(k, v)
		}
	}
	cli := &http.Client{
		Timeout: 12 * time.Second,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("too many webhook redirects")
			}
			return s.validateWebhookURL(r.URL.String(), allowLAN)
		},
	}
	start := time.Now()
	resp, err := cli.Do(req)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		return 0, elapsed, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 400 {
		return resp.StatusCode, elapsed, fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, elapsed, nil
}

// --- REST API Handlers (/api/v1/waggle/*) ---

func (s *Server) handleWaggleCatalog(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, buildWaggleCatalog())
}

func (s *Server) handleWaggleListRules(w http.ResponseWriter, r *http.Request) {
	rules := s.Store.Get().WaggleRules
	stats := map[string]waggle.RuleRuntimeStats{}
	var summary waggle.EngineSummary
	if s.waggle != nil {
		stats = s.waggle.RuntimeStats()
		summary = s.waggle.Summary()
	} else {
		summary.TotalRules = len(rules)
		for _, rl := range rules {
			if rl.Enabled {
				summary.EnabledRules++
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"max_rules": waggle.MaxRules,
		"rules":     rules,
		"stats":     stats,
		"summary":   summary,
	})
}

func (s *Server) handleWaggleCreateRule(w http.ResponseWriter, r *http.Request) {
	var rule config.WaggleRule
	if err := decodeJSON(r, &rule); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if strings.TrimSpace(rule.ID) == "" {
		rule.ID = fmt.Sprintf("wg_%d", time.Now().UnixMilli())
	}
	if rule.CreatedAt == "" {
		rule.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if err := s.validateWaggleRuleFull(&rule); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var all []config.WaggleRule
	if err := s.Store.Update(func(st *config.State) error {
		if len(st.WaggleRules) >= waggle.MaxRules {
			return fmt.Errorf("maximum of %d Waggle rules reached", waggle.MaxRules)
		}
		for _, existing := range st.WaggleRules {
			if existing.ID == rule.ID {
				return fmt.Errorf("duplicate rule id %q", rule.ID)
			}
		}
		st.WaggleRules = append(st.WaggleRules, rule)
		all = append([]config.WaggleRule{}, st.WaggleRules...)
		return nil
	}); err != nil {
		code := http.StatusInternalServerError
		if strings.Contains(err.Error(), "maximum") || strings.Contains(err.Error(), "duplicate") {
			code = http.StatusConflict
		}
		writeErr(w, code, err.Error())
		return
	}
	_ = s.syncWaggleScripts(all)
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "rule": rule})
}

func (s *Server) handleWaggleUpdateRule(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var rule config.WaggleRule
	if err := decodeJSON(r, &rule); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	rule.ID = id
	if err := s.validateWaggleRuleFull(&rule); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var all []config.WaggleRule
	if err := s.Store.Update(func(st *config.State) error {
		for i, existing := range st.WaggleRules {
			if existing.ID == id {
				if rule.CreatedAt == "" {
					rule.CreatedAt = existing.CreatedAt
				}
				st.WaggleRules[i] = rule
				all = append([]config.WaggleRule{}, st.WaggleRules...)
				return nil
			}
		}
		return fmt.Errorf("rule not found")
	}); err != nil {
		if strings.Contains(err.Error(), "not found") {
			writeErr(w, http.StatusNotFound, "waggle rule not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.syncWaggleScripts(all)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rule": rule})
}

func (s *Server) handleWaggleToggleRule(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	var updated config.WaggleRule
	if err := s.Store.Update(func(st *config.State) error {
		for i := range st.WaggleRules {
			if st.WaggleRules[i].ID == id {
				st.WaggleRules[i].Enabled = req.Enabled
				updated = st.WaggleRules[i]
				return nil
			}
		}
		return fmt.Errorf("rule not found")
	}); err != nil {
		writeErr(w, http.StatusNotFound, "waggle rule not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rule": updated})
}

func (s *Server) handleWaggleDeleteRule(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var all []config.WaggleRule
	if err := s.Store.Update(func(st *config.State) error {
		next := make([]config.WaggleRule, 0, len(st.WaggleRules))
		found := false
		for _, item := range st.WaggleRules {
			if item.ID == id {
				found = true
				continue
			}
			next = append(next, item)
		}
		if !found {
			return fmt.Errorf("rule not found")
		}
		st.WaggleRules = next
		all = append([]config.WaggleRule{}, st.WaggleRules...)
		return nil
	}); err != nil {
		writeErr(w, http.StatusNotFound, "waggle rule not found")
		return
	}
	_ = s.syncWaggleScripts(all)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": id})
}

func (s *Server) handleWaggleRunRule(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	dryRun := strings.EqualFold(r.URL.Query().Get("dry_run"), "true") || r.URL.Query().Get("dry_run") == "1"
	if s.waggle == nil {
		writeErr(w, http.StatusServiceUnavailable, "waggle engine not initialized")
		return
	}
	rec, err := s.waggle.RunRuleNow(r.Context(), id, dryRun, "")
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": rec.Status != "error", "run": rec})
}

func (s *Server) handleWaggleListRuns(w http.ResponseWriter, r *http.Request) {
	ruleID := strings.TrimSpace(r.URL.Query().Get("rule_id"))
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	limit := 100
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= waggle.MaxRunHistory {
			limit = n
		}
	}
	runs := []waggle.RunRecord{}
	if s.waggle != nil {
		runs = s.waggle.History(ruleID, status, limit)
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": runs, "count": len(runs)})
}

func (s *Server) handleWaggleClearRuns(w http.ResponseWriter, r *http.Request) {
	if s.waggle != nil {
		s.waggle.ClearHistory()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleWaggleWebhookTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL         string            `json:"url"`
		Method      string            `json:"method"`
		ContentType string            `json:"content_type"`
		Body        string            `json:"body"`
		Headers     map[string]string `json:"headers"`
		AllowLAN    bool              `json:"allow_lan"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.Method == "" {
		req.Method = http.MethodPost
	}
	if req.ContentType == "" {
		req.ContentType = "application/json"
	}
	if req.Body == "" && req.Method != http.MethodGet {
		req.Body = `{"source":"NetBeeRF Waggle Actions","event":"webhook_test","message":"Test notification from NetBeeRF"}`
	}
	code, latencyMs, err := s.executeWebhook(r.Context(), strings.ToUpper(req.Method), req.URL, req.ContentType, req.Body, req.Headers, req.AllowLAN)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":          false,
			"http_status": code,
			"latency_ms":  latencyMs,
			"error":       err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"http_status": code,
		"latency_ms":  latencyMs,
	})
}

func (s *Server) validateWaggleRuleFull(rule *config.WaggleRule) error {
	if err := waggle.ValidateRule(rule); err != nil {
		return err
	}
	for i := range rule.Actions {
		a := &rule.Actions[i]
		if a.Type == "script.shell" {
			norm, err := normalizeAndValidateShellScript(waggle.ParamString(a.Params, "script"))
			if err != nil {
				return err
			}
			a.Params["script"] = norm
		}
		if a.Type == "webhook.http" {
			rawURL := waggle.ParamString(a.Params, "url")
			if !strings.Contains(rawURL, "{{") {
				if err := s.validateWebhookURL(rawURL, waggle.ParamBool(a.Params, "allow_lan", false)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// redactWaggleRules scrubs webhook auth headers and custom scripts for support bundles.
func redactWaggleRules(rules []config.WaggleRule) []config.WaggleRule {
	out := make([]config.WaggleRule, len(rules))
	for i, r := range rules {
		cp := r
		cp.Actions = make([]config.WaggleAction, len(r.Actions))
		for j, a := range r.Actions {
			ac := a
			if ac.Params != nil {
				np := make(map[string]any, len(ac.Params))
				for k, v := range ac.Params {
					np[k] = v
				}
				if ac.Type == "script.shell" && np["script"] != nil {
					np["script"] = "[REDACTED_CUSTOM_SCRIPT]"
				}
				if ac.Type == "webhook.http" {
					if _, hasH := np["headers"]; hasH {
						np["headers"] = "[REDACTED_HEADERS]"
					}
					if rawU, ok := np["url"].(string); ok {
						if u, err := url.Parse(rawU); err == nil && u.Host != "" {
							u.User = nil
							if u.RawQuery != "" {
								u.RawQuery = "redacted=1"
							}
							np["url"] = u.String()
						}
					}
				}
				ac.Params = np
			}
			cp.Actions[j] = ac
		}
		out[i] = cp
	}
	return out
}

// buildWaggleCatalog returns the canonical trigger, condition, action, template variable,
// and ready-to-use recipe gallery consumed by the Hive Waggle Actions builder.
func buildWaggleCatalog() map[string]any {
	return map[string]any{
		"triggers": []map[string]any{
			{"type": "schedule.cron", "category": "schedule", "label": "Cron Schedule", "desc": "Run on a 5-field calendar schedule (daily, weekly, monthly)"},
			{"type": "schedule.interval", "category": "schedule", "label": "Repeating Interval", "desc": "Run automatically every N minutes or hours"},
			{"type": "system.boot", "category": "schedule", "label": "On Router Boot", "desc": "Run once after NetBeeRF finishes booting"},
			{"type": "manual", "category": "schedule", "label": "Manual Quick Shortcut", "desc": "Run on demand from Waggle Actions or Ctrl+K Command Palette"},
			{"type": "wan.down", "category": "network", "label": "WAN Link Down", "desc": "Trigger when WAN internet connectivity drops"},
			{"type": "wan.up", "category": "network", "label": "WAN Link Restored", "desc": "Trigger when WAN connectivity recovers"},
			{"type": "wan.ip_changed", "category": "network", "label": "Public WAN IP Changed", "desc": "Trigger when ISP assigns a new external IP"},
			{"type": "wan.latency_high", "category": "network", "label": "High WAN Latency", "desc": "Trigger when WAN ping exceeds threshold (ms)"},
			{"type": "wan.throughput_high", "category": "network", "label": "High WAN Throughput", "desc": "Trigger when download or upload exceeds Mbps threshold"},
			{"type": "device.connected", "category": "devices", "label": "Device Connected", "desc": "Trigger when a specific or any LAN device comes online"},
			{"type": "device.disconnected", "category": "devices", "label": "Device Disconnected", "desc": "Trigger when a LAN device leaves the network"},
			{"type": "device.unknown_joined", "category": "devices", "label": "Unknown New Device Joined", "desc": "Security alert when a never-seen MAC joins the LAN"},
			{"type": "device.traffic_high", "category": "devices", "label": "Device Bandwidth Spike", "desc": "Trigger when a device exceeds Mbps usage threshold"},
			{"type": "traffic.category_active", "category": "traffic", "label": "Traffic Category Active (eBPF)", "desc": "Trigger when gaming, video/calls, or bulk downloads begin"},
			{"type": "vpn.client_down", "category": "vpn", "label": "VPN Client Tunnel Down", "desc": "Trigger when an outbound wg1–wg6 tunnel handshake stalls"},
			{"type": "vpn.client_up", "category": "vpn", "label": "VPN Client Tunnel Up", "desc": "Trigger when an outbound wg1–wg6 tunnel becomes active"},
			{"type": "vpn.peer_connected", "category": "vpn", "label": "Remote VPN Peer Connected", "desc": "Trigger when a wg0 remote-access peer connects"},
			{"type": "vpn.peer_disconnected", "category": "vpn", "label": "Remote VPN Peer Disconnected", "desc": "Trigger when a wg0 remote-access peer disconnects"},
			{"type": "dns.block_spike", "category": "security", "label": "DNS Block Spike", "desc": "Trigger when blocked DNS queries per minute spike"},
			{"type": "system.temp_high", "category": "system", "label": "High SoC Temperature", "desc": "Trigger when Raspberry Pi 5 temperature exceeds °C threshold"},
			{"type": "system.resource_high", "category": "system", "label": "High CPU / RAM Usage", "desc": "Trigger when CPU or memory exceeds percentage threshold"},
			{"type": "service.crashed", "category": "system", "label": "Critical Service Down", "desc": "Trigger when a monitored router daemon stops unexpectedly"},
		},
		"conditions": []map[string]any{
			{"type": "time.between", "label": "Time Window & Weekdays", "desc": "Only run between start/end clock hours on selected days"},
			{"type": "wan.status", "label": "WAN Online / Offline", "desc": "Check current WAN internet state"},
			{"type": "device.online", "label": "Specific Device Online", "desc": "Check if a specific LAN MAC or IP is currently connected"},
			{"type": "vpn.client_active", "label": "VPN Client Tunnel Active", "desc": "Check if wg1–wg6 (or any tunnel) is active"},
			{"type": "adblock.enabled", "label": "AdBlock Protection State", "desc": "Check if DNS Ad/Tracker blocking is enabled"},
			{"type": "sqm.enabled", "label": "SQM CAKE State", "desc": "Check if Smart Queue Management is enabled"},
			{"type": "traffic.category_busy", "label": "Traffic Category Busy", "desc": "Check if gaming, video, or bulk traffic is currently active"},
			{"type": "metric.compare", "label": "System / WAN Metric Check", "desc": "Compare CPU %, RAM %, Temp °C, WAN Mbps, or Latency ms"},
		},
		"actions": []map[string]any{
			{"type": "device.pause", "category": "devices", "label": "Pause Device Internet", "desc": "Block WAN internet access for a LAN device"},
			{"type": "device.unpause", "category": "devices", "label": "Resume Device Internet", "desc": "Restore WAN internet access for a paused device"},
			{"type": "device.wol", "category": "devices", "label": "Send Wake-on-LAN (WoL)", "desc": "Wake a LAN PC/server via UDP magic packet"},
			{"type": "device.qos_tier", "category": "devices", "label": "Set Device Smart QoS Tier", "desc": "Assign realtime, normal, bulk, or auto eBPF priority"},
			{"type": "vpn.client_toggle", "category": "vpn", "label": "Toggle VPN Client Tunnel (wg1–wg6)", "desc": "Enable or disable an outbound WireGuard tunnel"},
			{"type": "vpn.client_assign_device", "category": "vpn", "label": "Route Device via VPN Tunnel", "desc": "Assign a LAN IP to wg1–wg6 or direct WAN"},
			{"type": "vpn.server_toggle", "category": "vpn", "label": "Toggle VPN Server (wg0)", "desc": "Enable or disable remote-access WireGuard server"},
			{"type": "vpn.peer_toggle", "category": "vpn", "label": "Toggle VPN Server Peer", "desc": "Enable or revoke a specific wg0 peer"},
			{"type": "adblock.toggle", "category": "dns", "label": "Toggle Ad/Tracker Block", "desc": "Enable, disable, or pause DNS filtering for N minutes"},
			{"type": "adblock.service_set", "category": "dns", "label": "Block / Unblock App Services", "desc": "Block or allow YouTube, TikTok, Instagram, Gaming, etc."},
			{"type": "dns.flush_cache", "category": "dns", "label": "Flush DNS Cache", "desc": "Clear NetBee DNS resolver cache immediately"},
			{"type": "dns.update_blocklists", "category": "dns", "label": "Update DNS Blocklists", "desc": "Download latest Ad/Tracker filter lists"},
			{"type": "firewall.rule_toggle", "category": "network", "label": "Toggle Firewall Rule", "desc": "Enable or disable a custom nftables rule by ID"},
			{"type": "firewall.port_forward_toggle", "category": "network", "label": "Toggle Port Forward", "desc": "Enable or disable a NAT port forward by ID"},
			{"type": "firewall.reload", "category": "network", "label": "Reload Firewall Ruleset", "desc": "Atomically reload nftables rules"},
			{"type": "wan.reconnect", "category": "network", "label": "Reconnect WAN Uplink", "desc": "Renew WAN DHCP lease or redial PPPoE/ONT"},
			{"type": "conntrack.flush", "category": "network", "label": "Flush Conntrack Table", "desc": "Clear active NAT connection tracking sessions"},
			{"type": "ddns.update", "category": "network", "label": "Force DDNS Update", "desc": "Push current public IP to Dynamic DNS provider"},
			{"type": "sqm.toggle", "category": "qos", "label": "Toggle Smart Queue (SQM)", "desc": "Enable or disable CAKE traffic shaping"},
			{"type": "sqm.set_bandwidth", "category": "qos", "label": "Set SQM Bandwidth Limits", "desc": "Switch download/upload kbit/s profile dynamically"},
			{"type": "webhook.http", "category": "notify", "label": "Send Webhook Notification", "desc": "POST/GET to Telegram, Discord, Slack, ntfy, or Home Assistant"},
			{"type": "log.record", "category": "notify", "label": "Write Telemetry & Syslog Entry", "desc": "Record a custom message to NetBee system logs"},
			{"type": "service.action", "category": "system", "label": "Control System Service", "desc": "Start, stop, or restart a router daemon (e.g. dropbear SSH)"},
			{"type": "logs.rotate", "category": "system", "label": "Rotate RAM Syslog", "desc": "Force immediate syslog rotation"},
			{"type": "system.reboot", "category": "system", "label": "Reboot Router", "desc": "Cleanly reboot NetBeeRF (RAUC tryboot aware)"},
			{"type": "script.shell", "category": "system", "label": "Run Custom Shell Script", "desc": "Execute a validated POSIX /bin/sh script (30s timeout)"},
			{"type": "flow.delay", "category": "flow", "label": "Wait / Delay", "desc": "Pause between action steps (1–300 seconds)"},
		},
		"services": []string{
			"netbee-dnsd", "netbee-dhcpd", "netbee-flowd", "dropbear",
			"chronyd", "dhcpcd", "radvd", "vnstatd", "sqm", "nftables", "nft-offload",
		},
		"variables": []string{
			"{{rule.name}}", "{{trigger.type}}", "{{timestamp}}", "{{time}}", "{{date}}",
			"{{device.name}}", "{{device.ip}}", "{{device.mac}}", "{{device.mbps}}",
			"{{wan.ip}}", "{{wan.iface}}", "{{wan.latency_ms}}", "{{vpn.iface}}", "{{vpn.name}}",
			"{{system.temp_c}}", "{{system.cpu_pct}}", "{{system.ram_pct}}", "{{service.name}}",
		},
		"recipes": []map[string]any{
			{
				"id": "bedtime_kids", "name": "Bedtime Kids Control", "icon": "moon", "color": "purple",
				"description": "Block distracting video/social apps every school night at 22:00.",
				"rule": config.WaggleRule{
					Name: "Bedtime Kids Control", Description: "Block TikTok, YouTube & Gaming at 22:00 Mon–Fri",
					Icon: "moon", Color: "purple", Enabled: true, ConditionMode: "all", CooldownSec: 0,
					Trigger: config.WaggleTrigger{Type: "schedule.cron", Params: map[string]any{"cron": "0 22 * * 1-5"}},
					Actions: []config.WaggleAction{
						{Type: "adblock.service_set", Params: map[string]any{"services": []string{"tiktok", "youtube", "roblox"}, "block": true}},
						{Type: "log.record", Params: map[string]any{"level": "info", "message": "Bedtime app restrictions enabled"}},
					},
				},
			},
			{
				"id": "unknown_device_alert", "name": "Unknown Device Security Alert", "icon": "shield-alert", "color": "red",
				"description": "Send an instant webhook alert whenever a new unknown MAC joins your LAN.",
				"rule": config.WaggleRule{
					Name: "Unknown Device Security Alert", Description: "Notify on any never-seen LAN MAC address",
					Icon: "shield-alert", Color: "red", Enabled: true, ConditionMode: "all", CooldownSec: 30,
					Trigger: config.WaggleTrigger{Type: "device.unknown_joined", Params: map[string]any{}},
					Actions: []config.WaggleAction{
						{Type: "log.record", Params: map[string]any{"level": "warn", "message": "Unknown device joined LAN: {{device.ip}} ({{device.mac}})"}},
						{Type: "webhook.http", Params: map[string]any{"url": "https://ntfy.sh/netbee-alerts", "method": "POST", "content_type": "text/plain", "body": "NetBeeRF Alert: Unknown device {{device.ip}} ({{device.mac}}) joined at {{time}}"}},
					},
				},
			},
			{
				"id": "nightly_maintenance", "name": "Nightly Smart Maintenance", "icon": "sparkles", "color": "amber",
				"description": "Refresh AdBlock filter lists and rotate RAM logs every night at 04:00.",
				"rule": config.WaggleRule{
					Name: "Nightly Smart Maintenance", Description: "Update DNS blocklists and rotate logs at 04:00",
					Icon: "sparkles", Color: "amber", Enabled: true, ConditionMode: "all", CooldownSec: 0,
					Trigger: config.WaggleTrigger{Type: "schedule.cron", Params: map[string]any{"cron": "0 4 * * *"}},
					Actions: []config.WaggleAction{
						{Type: "dns.update_blocklists", Params: map[string]any{}},
						{Type: "logs.rotate", Params: map[string]any{}},
					},
				},
			},
			{
				"id": "gaming_boost", "name": "Auto Gaming Boost (eBPF)", "icon": "gamepad-2", "color": "green",
				"description": "Automatically enable CAKE SQM shaping whenever gaming traffic is detected.",
				"rule": config.WaggleRule{
					Name: "Auto Gaming Boost", Description: "Enable SQM CAKE when eBPF detects active gaming traffic",
					Icon: "gamepad-2", Color: "green", Enabled: true, ConditionMode: "all", CooldownSec: 300,
					Trigger:    config.WaggleTrigger{Type: "traffic.category_active", Params: map[string]any{"category": "game", "for_sec": 15}},
					Conditions: []config.WaggleCondition{{Type: "sqm.enabled", Params: map[string]any{"enabled": false}}},
					Actions: []config.WaggleAction{
						{Type: "sqm.toggle", Params: map[string]any{"enabled": true}},
						{Type: "log.record", Params: map[string]any{"level": "info", "message": "Gaming traffic detected — SQM CAKE enabled"}},
					},
				},
			},
			{
				"id": "vpn_drop_alert", "name": "VPN Tunnel Drop Alert", "icon": "globe-lock", "color": "blue",
				"description": "Record a warning and notify you if any outbound wg1–wg6 VPN tunnel drops.",
				"rule": config.WaggleRule{
					Name: "VPN Tunnel Drop Alert", Description: "Alert when an outbound WireGuard client tunnel stalls",
					Icon: "globe-lock", Color: "blue", Enabled: true, ConditionMode: "all", CooldownSec: 120,
					Trigger: config.WaggleTrigger{Type: "vpn.client_down", Params: map[string]any{"iface": "any"}},
					Actions: []config.WaggleAction{
						{Type: "log.record", Params: map[string]any{"level": "warn", "message": "VPN client tunnel {{vpn.iface}} ({{vpn.name}}) handshake stalled"}},
					},
				},
			},
			{
				"id": "high_temp_guard", "name": "High Temperature Guard", "icon": "thermometer", "color": "red",
				"description": "Alert when Raspberry Pi 5 SoC temperature stays above 80°C for 60 seconds.",
				"rule": config.WaggleRule{
					Name: "High Temperature Guard", Description: "Monitor RPi 5 thermal envelope (> 80°C)",
					Icon: "thermometer", Color: "red", Enabled: true, ConditionMode: "all", CooldownSec: 600,
					Trigger: config.WaggleTrigger{Type: "system.temp_high", Params: map[string]any{"threshold_c": 80, "for_sec": 60}},
					Actions: []config.WaggleAction{
						{Type: "log.record", Params: map[string]any{"level": "warn", "message": "RPi 5 SoC temperature reached {{system.temp_c}}°C"}},
					},
				},
			},
			{
				"id": "wan_auto_heal", "name": "WAN Outage Auto-Heal", "icon": "wifi-off", "color": "amber",
				"description": "Automatically reconnect WAN uplink whenever internet drops.",
				"rule": config.WaggleRule{
					Name: "WAN Outage Auto-Heal", Description: "Reconnect WAN DHCP/PPPoE on link loss",
					Icon: "wifi-off", Color: "amber", Enabled: true, ConditionMode: "all", CooldownSec: 180,
					Trigger: config.WaggleTrigger{Type: "wan.down", Params: map[string]any{}},
					Actions: []config.WaggleAction{
						{Type: "wan.reconnect", Params: map[string]any{}},
						{Type: "log.record", Params: map[string]any{"level": "warn", "message": "WAN outage detected — auto-reconnect triggered"}},
					},
				},
			},
			{
				"id": "quick_flush_dns", "name": "Quick Network Refresh", "icon": "refresh-cw", "color": "blue",
				"description": "One-click manual shortcut to flush DNS cache and reload firewall rules.",
				"rule": config.WaggleRule{
					Name: "Quick Network Refresh", Description: "Manual shortcut: flush DNS cache + reload nftables",
					Icon: "refresh-cw", Color: "blue", Enabled: true, ConditionMode: "all", CooldownSec: 0,
					Trigger: config.WaggleTrigger{Type: "manual", Params: map[string]any{}},
					Actions: []config.WaggleAction{
						{Type: "dns.flush_cache", Params: map[string]any{}},
						{Type: "firewall.reload", Params: map[string]any{}},
					},
				},
			},
		},
	}
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBeeRF (https://github.com/yalcer/NetBee)

package api

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yalcer/netbee/netbeed/internal/config"
	"github.com/yalcer/netbee/netbeed/internal/sys"
)

const wgConfPath = "/etc/wireguard/wg0.conf"

func RenderWireGuardConf(wg config.WireGuardState) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", wg.PrivateKey)
	fmt.Fprintf(&b, "ListenPort = %d\n", wg.ListenPort)
	for _, p := range wg.Peers {
		if !p.Enabled {
			continue
		}
		fmt.Fprintf(&b, "\n# %s (%s)\n[Peer]\n", p.Name, p.ID)
		fmt.Fprintf(&b, "PublicKey = %s\n", p.PublicKey)
		if p.PresharedKey != "" {
			fmt.Fprintf(&b, "PresharedKey = %s\n", p.PresharedKey)
		}
		fmt.Fprintf(&b, "AllowedIPs = %s\n", p.AllowedIPs)
	}
	return b.String()
}

func applyWireGuard(wg config.WireGuardState) error {
	iface := wg.Interface
	if iface == "" {
		iface = "wg0"
	}
	if !wg.Enabled {
		_, _ = sys.Run(5*time.Second, "ip", "link", "del", iface)
		return nil
	}
	if err := config.AtomicWriteFile(wgConfPath, []byte(RenderWireGuardConf(wg)), 0600); err != nil {
		return err
	}
	_, _ = sys.Run(3*time.Second, "modprobe", "wireguard")
	_, _ = sys.Run(3*time.Second, "ip", "link", "add", iface, "type", "wireguard")
	_, _ = sys.Run(3*time.Second, "ip", "address", "flush", "dev", iface)
	if _, err := sys.Run(3*time.Second, "ip", "address", "add", wg.Address, "dev", iface); err != nil {
		return err
	}
	if _, err := sys.Run(5*time.Second, "wg", "setconf", iface, wgConfPath); err != nil {
		return err
	}
	_, err := sys.Run(3*time.Second, "ip", "link", "set", "up", "dev", iface)
	return err
}

func readLiveWGPeers(iface string) map[string]map[string]any {
	out := make(map[string]map[string]any)
	res, err := sys.Run(3*time.Second, "wg", "show", iface, "dump")
	if err != nil {
		return out
	}
	lines := strings.Split(strings.TrimSpace(res.Stdout), "\n")
	for i, line := range lines {
		if i == 0 || line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < 7 {
			continue
		}
		hs, _ := strconv.ParseInt(f[4], 10, 64)
		rx, _ := strconv.ParseUint(f[5], 10, 64)
		tx, _ := strconv.ParseUint(f[6], 10, 64)
		out[f[0]] = map[string]any{
			"endpoint":         f[2],
			"allowed_ips":      f[3],
			"latest_handshake": hs,
			"rx_bytes":         rx,
			"tx_bytes":         tx,
		}
	}
	return out
}

func redactWGState(wg config.WireGuardState) config.WireGuardState {
	wg.PrivateKey = ""
	for i := range wg.Peers {
		wg.Peers[i].HasPSK = wg.Peers[i].PresharedKey != ""
		wg.Peers[i].PresharedKey = ""
	}
	return wg
}

func (s *Server) handleGetWireGuard(w http.ResponseWriter, r *http.Request) {
	wg := redactWGState(s.Store.Get().WireGuard)
	iface := wg.Interface
	if iface == "" {
		iface = "wg0"
	}
	_, err := os.Stat("/sys/class/net/" + iface)
	active := err == nil
	live := map[string]map[string]any{}
	if active {
		live = readLiveWGPeers(iface)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config":     wg,
		"active":     active,
		"live_peers": live,
	})
}

func normalizePeerAllowedIPs(raw string) (string, net.IP, error) {
	raw = strings.TrimSpace(raw)
	if ip := net.ParseIP(raw); ip != nil {
		if ip.To4() != nil {
			return ip.String() + "/32", ip, nil
		}
		return ip.String() + "/128", ip, nil
	}
	ip, ipNet, err := net.ParseCIDR(raw)
	if err != nil {
		return "", nil, err
	}
	ones, bits := ipNet.Mask.Size()
	if bits == 0 {
		return "", nil, fmt.Errorf("invalid prefix")
	}
	return fmt.Sprintf("%s/%d", ip.String(), ones), ip, nil
}

func (s *Server) handleSetWireGuard(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled    bool   `json:"enabled"`
		Address    string `json:"address"`
		ListenPort int    `json:"listen_port"`
		Endpoint   string `json:"endpoint"`
		DNS        string `json:"dns"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.Address == "" {
		req.Address = "10.66.66.1/24"
	}
	srvIP, srvNet, err := net.ParseCIDR(req.Address)
	if err != nil || srvIP == nil || srvNet == nil {
		writeErr(w, http.StatusBadRequest, "invalid WireGuard CIDR address (expected e.g. 10.66.66.1/24)")
		return
	}
	ones, bits := srvNet.Mask.Size()
	if (srvIP.To4() != nil && ones >= 32) || (srvIP.To4() == nil && ones >= bits) {
		writeErr(w, http.StatusBadRequest, "WireGuard interface address must include a subnet prefix (e.g. /24, not /32)")
		return
	}
	if req.ListenPort == 0 {
		req.ListenPort = 51820
	}
	if !sys.ValidPort(req.ListenPort) {
		writeErr(w, http.StatusBadRequest, "invalid listen_port")
		return
	}
	req.Endpoint = strings.TrimSpace(req.Endpoint)
	if req.Endpoint != "" {
		if h, _, splitErr := net.SplitHostPort(req.Endpoint); splitErr == nil && net.ParseIP(req.Endpoint) == nil {
			req.Endpoint = h
		}
		if !sys.ValidHost(req.Endpoint) {
			writeErr(w, http.StatusBadRequest, "invalid endpoint host or IP")
			return
		}
	}
	if req.DNS == "" {
		req.DNS = s.Store.Get().LAN.IP
	}
	if !sys.ValidIPList(req.DNS) {
		writeErr(w, http.StatusBadRequest, "invalid DNS address list (expected comma-separated IPs)")
		return
	}

	var next config.WireGuardState
	var syncFW bool
	var fullState config.State
	if err := s.Store.Update(func(st *config.State) error {
		wg := st.WireGuard
		if wg.Interface == "" {
			wg.Interface = "wg0"
		}
		if wg.PrivateKey == "" {
			privRes, err := sys.Run(3*time.Second, "wg", "genkey")
			if err != nil {
				return fmt.Errorf("failed to generate server key: %w", err)
			}
			priv := strings.TrimSpace(privRes.Stdout)
			pubRes, err := sys.RunWithInput(3*time.Second, priv+"\n", "wg", "pubkey")
			if err != nil {
				return fmt.Errorf("failed to derive public key: %w", err)
			}
			wg.PrivateKey = priv
			wg.PublicKey = strings.TrimSpace(pubRes.Stdout)
		}
		wasEnabled := wg.Enabled
		wg.Enabled = req.Enabled
		wg.Address = req.Address
		wg.ListenPort = req.ListenPort
		wg.Endpoint = req.Endpoint
		wg.DNS = req.DNS
		st.WireGuard = wg
		if wasEnabled != req.Enabled {
			st.Firewall.ExposeWireGuard = req.Enabled
			st.Firewall.WireGuardPort = req.ListenPort
			syncFW = true
		} else if st.Firewall.WireGuardPort != req.ListenPort {
			st.Firewall.WireGuardPort = req.ListenPort
			syncFW = st.Firewall.ExposeWireGuard
		}
		next = wg
		fullState = *st
		return nil
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	if err := applyWireGuard(next); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Sync netbee-dnsd bind_hosts live over Unix socket so WireGuard peers can resolve DNS
	wgIPStr := ""
	if parsedIP, _, pErr := net.ParseCIDR(next.Address); pErr == nil && parsedIP != nil {
		wgIPStr = parsedIP.String()
	}
	ipv6On := fullState.WAN.IPv6PD || radvdConfExists()
	_ = s.syncDNSBindHosts(computeDNSBindHosts(fullState.LAN.IP, wgIPStr, next.Enabled, ipv6On), "")
	if _, err := os.Stat(nftVarsPath); err == nil {
		_ = syncNetIfConfigs(fullState)
	}
	// Sync chrony.conf WireGuard allow subnet so VPN clients on custom subnets can query NTP
	if rawChrony, cErr := os.ReadFile("/etc/chrony.conf"); cErr == nil && next.Address != "" {
		if _, wgNet, pErr := net.ParseCIDR(strings.TrimSpace(next.Address)); pErr == nil && wgNet != nil {
			lanSub := lanCIDR(fullState.LAN)
			lines := strings.Split(string(rawChrony), "\n")
			changed := false
			for idx, line := range lines {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "allow ") {
					arg := strings.TrimSpace(strings.TrimPrefix(trimmed, "allow "))
					if arg != lanSub && arg != wgNet.String() {
						lines[idx] = "allow " + wgNet.String()
						changed = true
					}
				}
			}
			if changed {
				_ = config.AtomicWriteFile("/etc/chrony.conf", []byte(strings.Join(lines, "\n")), 0644)
				chronyInit, _, _ := sys.ResolveServiceInitScript("/etc/init.d/S49chronyd")
				_, _ = sys.Run(5*time.Second, chronyInit, "restart")
			}
		}
	}
	if syncFW {
		_ = config.AtomicWriteFile(uiNftDropInPath, []byte(RenderCustomNFTForLAN(fullState.Firewall, fullState.LAN)), 0644)
		_ = s.reloadFirewallAndAux(fullState)
	}
	s.notifyBindTargetsChanged()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": redactWGState(next)})
}

func BuildWGClientConfig(clientPriv, peerAllowedIPs, presharedKey string, wg config.WireGuardState) string {
	endpointHost := wg.Endpoint
	endpointStr := "<YOUR_PUBLIC_IP_OR_DDNS>:" + strconv.Itoa(wg.ListenPort)
	if endpointHost != "" {
		endpointStr = net.JoinHostPort(endpointHost, strconv.Itoa(wg.ListenPort))
	}
	dns := wg.DNS
	if !sys.ValidIPList(dns) {
		dns = "192.168.10.1"
	}
	pskLine := ""
	if presharedKey != "" && sys.ValidWGKey(presharedKey) {
		pskLine = fmt.Sprintf("PresharedKey = %s\n", strings.TrimSpace(presharedKey))
	}
	return fmt.Sprintf(
		"[Interface]\nPrivateKey = %s\nAddress = %s\nDNS = %s\n\n[Peer]\nPublicKey = %s\n%sEndpoint = %s\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n",
		clientPriv, peerAllowedIPs, dns, wg.PublicKey, pskLine, endpointStr,
	)
}

func (s *Server) handleAddWireGuardPeer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name         string `json:"name"`
		AllowedIPs   string `json:"allowed_ips"`   // e.g. "10.66.66.2/32"
		PublicKey    string `json:"public_key"`    // optional; auto-generated if omitted
		PresharedKey string `json:"preshared_key"` // optional
		UsePSK       bool   `json:"use_psk"`       // auto-generate PresharedKey via wg genpsk
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.Name == "" || !sys.ValidSafeString(req.Name) {
		writeErr(w, http.StatusBadRequest, "invalid peer name")
		return
	}
	normalizedAllowed, peerIP, err := normalizePeerAllowedIPs(req.AllowedIPs)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid allowed_ips (expected e.g. 10.66.66.2/32)")
		return
	}

	clientPriv := ""
	clientPub := strings.TrimSpace(req.PublicKey)
	if clientPub == "" {
		privRes, err := sys.Run(3*time.Second, "wg", "genkey")
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		clientPriv = strings.TrimSpace(privRes.Stdout)
		pubRes, err := sys.RunWithInput(3*time.Second, clientPriv+"\n", "wg", "pubkey")
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		clientPub = strings.TrimSpace(pubRes.Stdout)
	} else if !sys.ValidWGKey(clientPub) {
		writeErr(w, http.StatusBadRequest, "invalid WireGuard public_key")
		return
	}

	psk := strings.TrimSpace(req.PresharedKey)
	if psk != "" && !sys.ValidWGKey(psk) {
		writeErr(w, http.StatusBadRequest, "invalid WireGuard preshared_key")
		return
	}
	if psk == "" && req.UsePSK {
		pskRes, err := sys.Run(3*time.Second, "wg", "genpsk")
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		psk = strings.TrimSpace(pskRes.Stdout)
	}

	peer := config.WireGuardPeer{
		ID:           fmt.Sprintf("peer%d", time.Now().UnixMilli()),
		Name:         req.Name,
		PublicKey:    clientPub,
		PresharedKey: psk,
		AllowedIPs:   normalizedAllowed,
		Enabled:      true,
	}

	var wg config.WireGuardState
	if err := s.Store.Update(func(st *config.State) error {
		if srvIP, _, parseErr := net.ParseCIDR(st.WireGuard.Address); parseErr == nil && srvIP.Equal(peerIP) {
			return fmt.Errorf("conflict: peer allowed_ips cannot match server tunnel IP (%s)", srvIP.String())
		}
		if st.WireGuard.PrivateKey == "" {
			privRes, err := sys.Run(3*time.Second, "wg", "genkey")
			if err != nil {
				return fmt.Errorf("failed to generate server key: %w", err)
			}
			priv := strings.TrimSpace(privRes.Stdout)
			pubRes, err := sys.RunWithInput(3*time.Second, priv+"\n", "wg", "pubkey")
			if err != nil {
				return fmt.Errorf("failed to derive server public key: %w", err)
			}
			st.WireGuard.PrivateKey = priv
			st.WireGuard.PublicKey = strings.TrimSpace(pubRes.Stdout)
		}
		if peer.PublicKey == st.WireGuard.PublicKey {
			return fmt.Errorf("conflict: peer public_key cannot equal server public_key")
		}
		for _, existing := range st.WireGuard.Peers {
			if existing.PublicKey == peer.PublicKey {
				return fmt.Errorf("duplicate peer public_key")
			}
			if existing.AllowedIPs == peer.AllowedIPs {
				return fmt.Errorf("duplicate peer allowed_ips: %s", peer.AllowedIPs)
			}
		}
		st.WireGuard.Peers = append(st.WireGuard.Peers, peer)
		wg = st.WireGuard
		return nil
	}); err != nil {
		status := http.StatusInternalServerError
		if strings.Contains(err.Error(), "duplicate") || strings.Contains(err.Error(), "conflict") {
			status = http.StatusConflict
		}
		writeErr(w, status, err.Error())
		return
	}
	if wg.Enabled {
		if err := applyWireGuard(wg); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	clientConf := ""
	if clientPriv != "" {
		clientConf = BuildWGClientConfig(clientPriv, peer.AllowedIPs, psk, wg)
	}
	peer.HasPSK = peer.PresharedKey != ""
	peer.PresharedKey = ""

	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":            true,
		"peer":          peer,
		"client_config": clientConf,
	})
}

func (s *Server) handlePatchWireGuardPeer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Name       *string `json:"name"`
		Enabled    *bool   `json:"enabled"`
		AllowedIPs *string `json:"allowed_ips"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.Name != nil && (*req.Name == "" || !sys.ValidSafeString(*req.Name)) {
		writeErr(w, http.StatusBadRequest, "invalid peer name")
		return
	}

	var normAllowed string
	var peerIP net.IP
	if req.AllowedIPs != nil {
		var err error
		normAllowed, peerIP, err = normalizePeerAllowedIPs(*req.AllowedIPs)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid allowed_ips")
			return
		}
	}

	found := false
	var updatedPeer config.WireGuardPeer
	var wg config.WireGuardState
	if err := s.Store.Update(func(st *config.State) error {
		if peerIP != nil {
			if srvIP, _, parseErr := net.ParseCIDR(st.WireGuard.Address); parseErr == nil && srvIP.Equal(peerIP) {
				return fmt.Errorf("conflict: peer allowed_ips cannot match server tunnel IP")
			}
			for _, existing := range st.WireGuard.Peers {
				if existing.ID != id && existing.AllowedIPs == normAllowed {
					return fmt.Errorf("duplicate peer allowed_ips: %s", normAllowed)
				}
			}
		}
		for i, p := range st.WireGuard.Peers {
			if p.ID == id {
				if req.Name != nil {
					p.Name = *req.Name
				}
				if req.Enabled != nil {
					p.Enabled = *req.Enabled
				}
				if req.AllowedIPs != nil {
					p.AllowedIPs = normAllowed
				}
				st.WireGuard.Peers[i] = p
				updatedPeer = p
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("peer not found")
		}
		wg = st.WireGuard
		return nil
	}); err != nil {
		status := http.StatusBadRequest
		if !found {
			status = http.StatusNotFound
		} else if strings.Contains(err.Error(), "duplicate") || strings.Contains(err.Error(), "conflict") {
			status = http.StatusConflict
		}
		writeErr(w, status, err.Error())
		return
	}

	if wg.Enabled {
		if err := applyWireGuard(wg); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	updatedPeer.HasPSK = updatedPeer.PresharedKey != ""
	updatedPeer.PresharedKey = ""
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "peer": updatedPeer})
}

func (s *Server) handleDelWireGuardPeer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	found := false
	var wg config.WireGuardState
	if err := s.Store.Update(func(st *config.State) error {
		next := make([]config.WireGuardPeer, 0, len(st.WireGuard.Peers))
		for _, p := range st.WireGuard.Peers {
			if p.ID == id {
				found = true
				continue
			}
			next = append(next, p)
		}
		if !found {
			return fmt.Errorf("peer not found")
		}
		st.WireGuard.Peers = next
		wg = st.WireGuard
		return nil
	}); err != nil {
		if !found {
			writeErr(w, http.StatusNotFound, "peer not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if wg.Enabled {
		if err := applyWireGuard(wg); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// =============================================================================
// WireGuard VPN Client Mode (wg1..wg6) — Multi-Tunnel Outbound VPN,
// Per-Device Split Tunneling & Isolated Kill Switch
// =============================================================================

const (
	maxWGClients        = 6
	wgClientTableBase   = 51820 // wg1 -> 51821, wg2 -> 51822, ..., wg6 -> 51826
	wgClientConfDir     = "/etc/wireguard"
)

var (
	wgClientConfPath = "/etc/wireguard/wg1.conf"
	wgClientNftPath  = "/etc/nftables.d/15-wg-client.nft"
	// Legacy single-tunnel defaults retained for unit tests & backward compatibility.
	wgClientTableID   = "51821"
	wgClientFwMarkHex = "0x00010000"
)

// wgClientSlot validates a WireGuard outbound client interface name ("wg1".."wg6")
// and returns its 1-based slot index.
func wgClientSlot(iface string) (int, error) {
	iface = strings.TrimSpace(iface)
	if !strings.HasPrefix(iface, "wg") || len(iface) != 3 {
		return 0, fmt.Errorf("invalid client interface name %q (expected wg1..wg%d)", iface, maxWGClients)
	}
	slot, err := strconv.Atoi(iface[2:])
	if err != nil || slot < 1 || slot > maxWGClients {
		return 0, fmt.Errorf("invalid client interface name %q (expected wg1..wg%d)", iface, maxWGClients)
	}
	return slot, nil
}

func wgClientTableForSlot(slot int) string {
	return strconv.Itoa(wgClientTableBase + slot)
}

// wgClientFwMarkForSlot places the slot index in bits 16..19 so low 8 bits remain 0
// and never collide with Smart QoS DSCP marks (0x00..0x7f).
func wgClientFwMarkForSlot(slot int) string {
	return fmt.Sprintf("0x%04x0000", slot)
}

func wgClientConfPathFor(iface string) string {
	if iface == "wg1" && wgClientConfPath != "/etc/wireguard/wg1.conf" {
		return wgClientConfPath
	}
	return filepath.Join(wgClientConfDir, iface+".conf")
}

func nextFreeWGClientInterface(clients []config.WireGuardClientState) (string, error) {
	used := make(map[string]bool, len(clients))
	for _, c := range clients {
		used[strings.TrimSpace(c.Interface)] = true
	}
	for slot := 1; slot <= maxWGClients; slot++ {
		cand := fmt.Sprintf("wg%d", slot)
		if !used[cand] {
			return cand, nil
		}
	}
	return "", fmt.Errorf("maximum of %d outbound WireGuard client tunnels reached", maxWGClients)
}

func sortWGClientsBySlot(clients []config.WireGuardClientState) {
	sort.Slice(clients, func(i, j int) bool {
		si, _ := wgClientSlot(clients[i].Interface)
		sj, _ := wgClientSlot(clients[j].Interface)
		if si != sj {
			return si < sj
		}
		return clients[i].Interface < clients[j].Interface
	})
}

func redactWGClientState(wgc config.WireGuardClientState) config.WireGuardClientState {
	out := wgc
	out.HasPrivateKey = strings.TrimSpace(wgc.PrivateKey) != ""
	out.PrivateKey = ""
	out.HasPSK = strings.TrimSpace(wgc.PresharedKey) != ""
	out.PresharedKey = ""
	if out.RoutedDevices == nil {
		out.RoutedDevices = []string{}
	}
	return out
}

// ParseWireGuardClientConf parses a standard WireGuard .conf file (Mullvad, ProtonVPN, Surfshark, etc.).
func ParseWireGuardClientConf(raw string) (config.WireGuardClientState, error) {
	if len(raw) > 32768 {
		return config.WireGuardClientState{}, fmt.Errorf("configuration text too large")
	}
	out := config.WireGuardClientState{
		Interface:           "wg1",
		MTU:                 1420,
		AllowedIPs:          "0.0.0.0/0, ::/0",
		PersistentKeepalive: 25,
		RouteMode:           "all_lan",
		RoutedDevices:       []string{},
	}
	section := ""
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(parts[0]))
		v := strings.TrimSpace(parts[1])
		switch section {
		case "interface":
			switch k {
			case "privatekey":
				out.PrivateKey = v
			case "address":
				out.Address = v
			case "dns":
				out.DNS = v
			case "mtu":
				if m, err := strconv.Atoi(v); err == nil && m >= 1280 && m <= 1500 {
					out.MTU = m
				}
			}
		case "peer":
			switch k {
			case "publickey":
				out.PeerPublicKey = v
			case "presharedkey":
				out.PresharedKey = v
			case "endpoint":
				out.Endpoint = v
			case "allowedips":
				if v != "" {
					out.AllowedIPs = v
				}
			case "persistentkeepalive":
				if ka, err := strconv.Atoi(v); err == nil && ka >= 0 && ka <= 65535 {
					out.PersistentKeepalive = ka
				}
			}
		}
	}
	if out.PrivateKey == "" || out.PeerPublicKey == "" || out.Endpoint == "" || out.Address == "" {
		return out, fmt.Errorf("config must include [Interface] PrivateKey, Address and [Peer] PublicKey, Endpoint")
	}
	return out, nil
}

func validateWireGuardClient(wgc *config.WireGuardClientState) error {
	if wgc.Interface == "" {
		wgc.Interface = "wg1"
	}
	if _, err := wgClientSlot(wgc.Interface); err != nil {
		return err
	}
	wgc.Name = strings.TrimSpace(wgc.Name)
	if wgc.Name != "" && !sys.ValidSafeString(wgc.Name) {
		return fmt.Errorf("invalid profile name")
	}
	wgc.PrivateKey = strings.TrimSpace(wgc.PrivateKey)
	wgc.PeerPublicKey = strings.TrimSpace(wgc.PeerPublicKey)
	wgc.PresharedKey = strings.TrimSpace(wgc.PresharedKey)
	wgc.Address = strings.TrimSpace(wgc.Address)
	wgc.DNS = strings.TrimSpace(wgc.DNS)
	wgc.Endpoint = strings.TrimSpace(wgc.Endpoint)
	wgc.AllowedIPs = strings.TrimSpace(wgc.AllowedIPs)
	if wgc.AllowedIPs == "" {
		wgc.AllowedIPs = "0.0.0.0/0, ::/0"
	} else {
		rawParts := strings.Split(wgc.AllowedIPs, ",")
		if len(rawParts) > 64 {
			return fmt.Errorf("allowed_ips supports at most 64 CIDRs")
		}
		normAllowed := make([]string, 0, len(rawParts))
		for _, part := range rawParts {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if strings.ContainsAny(part, "\r\n\t ") {
				return fmt.Errorf("invalid allowed_ips entry %q", part)
			}
			norm, _, err := normalizePeerAllowedIPs(part)
			if err != nil {
				return fmt.Errorf("invalid allowed_ips CIDR %q", part)
			}
			normAllowed = append(normAllowed, norm)
		}
		if len(normAllowed) == 0 {
			return fmt.Errorf("allowed_ips must contain at least one valid CIDR")
		}
		wgc.AllowedIPs = strings.Join(normAllowed, ", ")
	}
	if wgc.MTU == 0 {
		wgc.MTU = 1420
	}
	if wgc.MTU < 1280 || wgc.MTU > 1500 {
		return fmt.Errorf("MTU must be between 1280 and 1500")
	}
	if wgc.PersistentKeepalive < 0 || wgc.PersistentKeepalive > 65535 {
		return fmt.Errorf("persistent_keepalive must be between 0 and 65535")
	}
	if wgc.RouteMode == "" {
		wgc.RouteMode = "all_lan"
	}
	if wgc.RouteMode != "all_lan" && wgc.RouteMode != "selected_devices" {
		return fmt.Errorf("route_mode must be all_lan or selected_devices")
	}

	cleanedDevs := make([]string, 0, len(wgc.RoutedDevices))
	seenDev := map[string]bool{}
	for _, d := range wgc.RoutedDevices {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		if !sys.ValidIPOrCIDR(d) || isIPv6Addr(d) {
			return fmt.Errorf("invalid routed device IPv4/CIDR: %s", d)
		}
		if !seenDev[d] {
			seenDev[d] = true
			cleanedDevs = append(cleanedDevs, d)
		}
	}
	wgc.RoutedDevices = cleanedDevs

	if wgc.PrivateKey != "" && !sys.ValidWGKey(wgc.PrivateKey) {
		return fmt.Errorf("invalid WireGuard private_key")
	}
	if wgc.PeerPublicKey != "" && !sys.ValidWGKey(wgc.PeerPublicKey) {
		return fmt.Errorf("invalid WireGuard peer_public_key")
	}
	if wgc.PresharedKey != "" && !sys.ValidWGKey(wgc.PresharedKey) {
		return fmt.Errorf("invalid WireGuard preshared_key")
	}
	if wgc.DNS != "" && !sys.ValidIPList(wgc.DNS) {
		return fmt.Errorf("invalid DNS IP list")
	}
	if wgc.Address != "" {
		for _, a := range strings.Split(wgc.Address, ",") {
			a = strings.TrimSpace(a)
			if a == "" {
				continue
			}
			if _, _, err := normalizePeerAllowedIPs(a); err != nil {
				return fmt.Errorf("invalid tunnel address %q", a)
			}
		}
	}
	if wgc.Endpoint != "" {
		host, portStr, err := net.SplitHostPort(wgc.Endpoint)
		if err != nil {
			return fmt.Errorf("endpoint must be host:port (e.g. 198.51.100.10:51820)")
		}
		p, pErr := strconv.Atoi(portStr)
		if pErr != nil || !sys.ValidPort(p) || !sys.ValidHost(host) {
			return fmt.Errorf("invalid endpoint host or port")
		}
	}

	if wgc.Enabled {
		if wgc.PrivateKey == "" {
			return fmt.Errorf("private_key is required when WireGuard Client is enabled")
		}
		if wgc.PeerPublicKey == "" {
			return fmt.Errorf("peer_public_key is required when WireGuard Client is enabled")
		}
		if wgc.Address == "" {
			return fmt.Errorf("tunnel address is required when WireGuard Client is enabled")
		}
		if wgc.Endpoint == "" {
			return fmt.Errorf("endpoint host:port is required when WireGuard Client is enabled")
		}
		if wgc.RouteMode == "selected_devices" && len(wgc.RoutedDevices) == 0 {
			return fmt.Errorf("selected_devices route mode requires at least one LAN IPv4/CIDR")
		}
	}
	return nil
}

// validateWireGuardClientSet ensures tunnel interface uniqueness, at most one active
// all_lan tunnel, and zero overlapping device IP assignments across active split-tunnel profiles.
func validateWireGuardClientSet(clients []config.WireGuardClientState) error {
	if len(clients) > maxWGClients {
		return fmt.Errorf("at most %d outbound WireGuard client tunnels are supported", maxWGClients)
	}
	seenIface := make(map[string]bool, len(clients))
	allLanIface := ""
	devOwner := make(map[string]string)

	for i := range clients {
		c := &clients[i]
		if err := validateWireGuardClient(c); err != nil {
			return err
		}
		if seenIface[c.Interface] {
			return fmt.Errorf("duplicate WireGuard client interface %s", c.Interface)
		}
		seenIface[c.Interface] = true

		if !c.Enabled {
			continue
		}
		if c.RouteMode != "selected_devices" {
			if allLanIface != "" {
				return fmt.Errorf("only one active tunnel may use 'all_lan' routing at a time (%s is already active; use 'selected_devices' for %s)", allLanIface, c.Interface)
			}
			allLanIface = c.Interface
		} else {
			for _, dev := range c.RoutedDevices {
				if owner, dup := devOwner[dev]; dup {
					return fmt.Errorf("device %s is already assigned to active tunnel %s (cannot also assign to %s)", dev, owner, c.Interface)
				}
				devOwner[dev] = c.Interface
			}
		}
	}
	return nil
}

// RenderWireGuardClientConf renders /etc/wireguard/wgN.conf with per-slot FwMark to prevent WAN routing loops.
func RenderWireGuardClientConf(wgc config.WireGuardClientState) string {
	slot, err := wgClientSlot(wgc.Interface)
	fwMark := wgClientFwMarkHex
	if err == nil {
		fwMark = wgClientFwMarkForSlot(slot)
	}
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", wgc.PrivateKey)
	fmt.Fprintf(&b, "FwMark = %s\n", fwMark)
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", wgc.PeerPublicKey)
	if wgc.PresharedKey != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", wgc.PresharedKey)
	}
	fmt.Fprintf(&b, "Endpoint = %s\n", wgc.Endpoint)
	allowedParts := make([]string, 0, 4)
	for _, part := range strings.Split(wgc.AllowedIPs, ",") {
		part = strings.TrimSpace(part)
		if part == "" || strings.ContainsAny(part, "\r\n\t ") {
			continue
		}
		if norm, _, err := normalizePeerAllowedIPs(part); err == nil {
			allowedParts = append(allowedParts, norm)
		}
	}
	allowed := strings.Join(allowedParts, ", ")
	if allowed == "" {
		allowed = "0.0.0.0/0, ::/0"
	}
	fmt.Fprintf(&b, "AllowedIPs = %s\n", allowed)
	if wgc.PersistentKeepalive > 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", wgc.PersistentKeepalive)
	}
	return b.String()
}

func wgClientAddressFamilies(rawAddr string) (hasV4 bool, hasV6 bool) {
	for _, part := range strings.Split(rawAddr, ",") {
		_, parsedIP, err := normalizePeerAllowedIPs(part)
		if err != nil {
			continue
		}
		if parsedIP.To4() != nil {
			hasV4 = true
		} else {
			hasV6 = true
		}
	}
	return hasV4, hasV6
}

func wgClientDNSAddresses(rawDNS string) (v4 []string, v6 []string) {
	for _, part := range strings.Split(rawDNS, ",") {
		ip := net.ParseIP(strings.TrimSpace(part))
		if ip == nil {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			v4 = append(v4, ip4.String())
		} else {
			v6 = append(v6, ip.String())
		}
	}
	return v4, v6
}

// resolveRoutedDeviceMACs maps selected IPv4 addresses to canonical lowercase MACs
// using /proc/net/arp and DHCP leases so selected_devices IPv6 Kill Switch rules
// can block ISP-assigned IPv6 WAN leaks at Layer 2.
func resolveRoutedDeviceMACs(ips []string) []string {
	if len(ips) == 0 {
		return nil
	}
	want := make(map[string]bool, len(ips))
	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip != "" {
			want[ip] = true
		}
	}
	seen := make(map[string]bool, len(want))
	addMAC := func(raw string) {
		m := strings.ToLower(strings.TrimSpace(raw))
		if len(m) == 17 && m != "00:00:00:00:00:00" && sys.ValidMAC(m) {
			seen[m] = true
		}
	}
	if raw, err := os.ReadFile("/proc/net/arp"); err == nil {
		for i, line := range strings.Split(string(raw), "\n") {
			if i == 0 {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 4 && want[fields[0]] {
				addMAC(fields[3])
			}
		}
	}
	if raw, err := os.ReadFile("/var/lib/netbee-dhcp/leases.json"); err == nil {
		var doc struct {
			Leases       []struct{ IP, MAC string } `json:"leases"`
			StaticLeases []struct{ IP, MAC string } `json:"static_leases"`
		}
		if json.Unmarshal(raw, &doc) == nil {
			for _, l := range doc.Leases {
				if want[strings.TrimSpace(l.IP)] {
					addMAC(l.MAC)
				}
			}
			for _, l := range doc.StaticLeases {
				if want[strings.TrimSpace(l.IP)] {
					addMAC(l.MAC)
				}
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for m := range seen {
		out = append(out, m)
	}
	sort.Strings(out)
	return out
}

// RenderWireGuardClientNFT renders nftables rules for a single WireGuard client tunnel (legacy wrapper).
func RenderWireGuardClientNFT(wgc config.WireGuardClientState, selectedMACs ...[]string) string {
	macsByIface := map[string][]string{}
	if len(selectedMACs) > 0 && len(selectedMACs[0]) > 0 {
		iface := wgc.Interface
		if iface == "" {
			iface = "wg1"
		}
		macsByIface[iface] = selectedMACs[0]
	}
	return RenderWireGuardClientsNFT([]config.WireGuardClientState{wgc}, macsByIface)
}

// RenderWireGuardClientsNFT generates consolidated /etc/nftables.d/15-wg-client.nft for all
// enabled outbound WireGuard client tunnels (wg1..wg6): per-tunnel NAT, isolated DNS DNAT,
// bidirectional MSS clamping, forwarding, and per-tunnel IPv4/IPv6 Kill Switch rules.
func RenderWireGuardClientsNFT(clients []config.WireGuardClientState, macsByIface map[string][]string) string {
	var b strings.Builder
	b.WriteString("# Managed by NetBeeRF (netbeed) - WireGuard Client Tunnels (wg1..wg6) NAT, DNS & Kill Switch\n")

	enabled := make([]config.WireGuardClientState, 0, len(clients))
	for _, c := range clients {
		if c.Enabled {
			if c.Interface == "" {
				c.Interface = "wg1"
			}
			enabled = append(enabled, c)
		}
	}
	if len(enabled) == 0 {
		return b.String()
	}
	sortWGClientsBySlot(enabled)

	// 1. Per-tunnel IPv4 masquerade + collect IPv6-capable tunnels for a single ip6 nat table.
	var v6Ifaces []string
	for _, wgc := range enabled {
		fmt.Fprintf(&b, "add rule ip netbee_nat postrouting oifname %q masquerade comment \"nb-wg-client-nat\"\n", wgc.Interface)
		if _, hasV6 := wgClientAddressFamilies(wgc.Address); hasV6 {
			v6Ifaces = append(v6Ifaces, wgc.Interface)
		}
	}
	if len(v6Ifaces) > 0 {
		b.WriteString("table ip6 netbee_wg_nat {\n\tchain postrouting {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n")
		for _, iface := range v6Ifaces {
			fmt.Fprintf(&b, "\t\toifname %q masquerade comment \"nb-wg-client-nat6\"\n", iface)
		}
		b.WriteString("\t}\n}\n")
	}

	// 2. DNS DNAT: insert all_lan FIRST, then selected_devices AFTER so `insert rule`
	// places per-device overrides at the very top of netbee_nat prerouting ahead of all_lan.
	for _, wgc := range enabled {
		if wgc.RouteMode == "selected_devices" {
			continue
		}
		dnsV4, _ := wgClientDNSAddresses(wgc.DNS)
		if len(dnsV4) > 0 {
			fmt.Fprintf(&b, "insert rule ip netbee_nat prerouting iifname $LAN_IF meta l4proto { tcp, udp } th dport 53 dnat to %s:53 comment \"nb-wg-client-dns\"\n", dnsV4[0])
			b.WriteString("add rule inet netbee_fw custom_forward iifname $LAN_IF oifname $WAN_IFS meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 drop comment \"nb-wg-client-dns6\"\n")
		}
	}
	for _, wgc := range enabled {
		if wgc.RouteMode != "selected_devices" || len(wgc.RoutedDevices) == 0 {
			continue
		}
		dnsV4, _ := wgClientDNSAddresses(wgc.DNS)
		if len(dnsV4) > 0 {
			fmt.Fprintf(&b, "insert rule ip netbee_nat prerouting iifname $LAN_IF ip saddr %s meta l4proto { tcp, udp } th dport 53 dnat to %s:53 comment \"nb-wg-client-dns\"\n",
				formatNftSetOrSingle(wgc.RoutedDevices), dnsV4[0])
		}
	}

	// 3. Per-tunnel bidirectional TCP MSS clamping & LAN->tunnel forwarding accept.
	for _, wgc := range enabled {
		iface := wgc.Interface
		fmt.Fprintf(&b, "add rule inet netbee_fw custom_forward oifname %q tcp flags & (fin | syn | rst) == syn tcp option maxseg size set rt mtu comment \"nb-wg-client-mss\"\n", iface)
		fmt.Fprintf(&b, "add rule inet netbee_fw custom_forward iifname %q tcp flags & (fin | syn | rst) == syn tcp option maxseg size set rt mtu comment \"nb-wg-client-mss-in\"\n", iface)
		fmt.Fprintf(&b, "add rule inet netbee_fw custom_forward iifname $LAN_IF oifname %q accept comment \"nb-wg-client-fwd\"\n", iface)
	}

	// 4. Per-tunnel Kill Switch & IPv6 leak prevention (evaluated after all tunnel accepts).
	for _, wgc := range enabled {
		_, hasV6 := wgClientAddressFamilies(wgc.Address)
		var devMACs []string
		if macsByIface != nil {
			devMACs = macsByIface[wgc.Interface]
		}
		if wgc.RouteMode != "selected_devices" && !hasV6 {
			b.WriteString("add rule inet netbee_fw custom_forward iifname $LAN_IF oifname $WAN_IFS meta nfproto ipv6 counter drop comment \"nb-wg-client-v6leak\"\n")
		}
		if wgc.KillSwitch {
			if wgc.RouteMode == "selected_devices" {
				if len(wgc.RoutedDevices) > 0 {
					fmt.Fprintf(&b, "add rule inet netbee_fw custom_forward iifname $LAN_IF oifname $WAN_IFS ip saddr %s counter drop comment \"nb-wg-killswitch\"\n",
						formatNftSetOrSingle(wgc.RoutedDevices))
					if len(devMACs) > 0 {
						fmt.Fprintf(&b, "add rule inet netbee_fw custom_forward iifname $LAN_IF oifname $WAN_IFS meta nfproto ipv6 ether saddr %s counter drop comment \"nb-wg-killswitch-v6\"\n",
							formatNftSetOrSingle(devMACs))
					}
				}
			} else {
				b.WriteString("add rule inet netbee_fw custom_forward iifname $LAN_IF oifname $WAN_IFS counter drop comment \"nb-wg-killswitch\"\n")
			}
		} else if wgc.RouteMode == "selected_devices" && !hasV6 && len(devMACs) > 0 {
			fmt.Fprintf(&b, "add rule inet netbee_fw custom_forward iifname $LAN_IF oifname $WAN_IFS meta nfproto ipv6 ether saddr %s counter drop comment \"nb-wg-client-v6leak\"\n",
				formatNftSetOrSingle(devMACs))
		}
	}
	return b.String()
}

func clearAllWireGuardClientRoutingRules() {
	for i := 0; i < 64; i++ {
		if _, err := sys.Run(2*time.Second, "ip", "-4", "rule", "del", "priority", "5000"); err != nil {
			break
		}
	}
	for slot := 1; slot <= maxWGClients; slot++ {
		tbl := wgClientTableForSlot(slot)
		iface := fmt.Sprintf("wg%d", slot)
		for i := 0; i < 64; i++ {
			if _, err := sys.Run(2*time.Second, "ip", "-4", "rule", "del", "lookup", tbl); err != nil {
				break
			}
		}
		for i := 0; i < 64; i++ {
			if _, err := sys.Run(2*time.Second, "ip", "-6", "rule", "del", "lookup", tbl); err != nil {
				break
			}
		}
		_, _ = sys.Run(2*time.Second, "ip", "-4", "route", "flush", "table", tbl)
		_, _ = sys.Run(2*time.Second, "ip", "-6", "route", "flush", "table", tbl)
		_, _ = sys.Run(2*time.Second, "ip", "-4", "route", "flush", "dev", iface, "proto", "151")
		_, _ = sys.Run(2*time.Second, "ip", "-6", "route", "flush", "dev", iface, "proto", "151")
	}
}

var wgClientApplyMu sync.Mutex

func applyWireGuardClient(wgc config.WireGuardClientState, lan config.LANState, extra ...config.State) error {
	return applyWireGuardClients([]config.WireGuardClientState{wgc}, lan, extra...)
}

func applyWireGuardClients(clients []config.WireGuardClientState, lan config.LANState, extra ...config.State) error {
	wgClientApplyMu.Lock()
	defer wgClientApplyMu.Unlock()

	clearAllWireGuardClientRoutingRules()

	enabledByIface := make(map[string]config.WireGuardClientState, len(clients))
	macsByIface := make(map[string][]string)
	for _, c := range clients {
		if !c.Enabled {
			continue
		}
		iface := c.Interface
		if iface == "" {
			iface = "wg1"
		}
		c.Interface = iface
		enabledByIface[iface] = c
		if c.RouteMode == "selected_devices" {
			if macs := resolveRoutedDeviceMACs(c.RoutedDevices); len(macs) > 0 {
				macsByIface[iface] = macs
			}
		}
	}

	if err := config.AtomicWriteFile(wgClientNftPath, []byte(RenderWireGuardClientsNFT(clients, macsByIface)), 0644); err != nil {
		return err
	}

	// Tear down any inactive/removed wg1..wg6 interfaces cleanly.
	for slot := 1; slot <= maxWGClients; slot++ {
		iface := fmt.Sprintf("wg%d", slot)
		if _, active := enabledByIface[iface]; !active {
			if _, statErr := os.Stat("/sys/class/net/" + iface); statErr == nil {
				_, _ = sys.Run(5*time.Second, "ip", "link", "del", iface)
			}
		}
	}

	nftInit, _, _ := sys.ResolveServiceInitScript("/etc/init.d/S35nftables")
	if len(enabledByIface) == 0 {
		_, _ = sys.Run(10*time.Second, nftInit, "reload")
		return nil
	}

	_, _ = sys.Run(3*time.Second, "modprobe", "wireguard")

	// Shared priority-5000 local LAN / wg0 / static-route bypass rules (once for all active tunnels).
	lanSub := lanCIDR(lan)
	addedMainBypass := false
	ensureMainBypass := func() {
		if addedMainBypass {
			return
		}
		addedMainBypass = true
		_, _ = sys.Run(2*time.Second, "sysctl", "-w", "net.ipv4.conf.all.rp_filter=2")
		_, _ = sys.Run(2*time.Second, "ip", "-4", "rule", "add", "priority", "5000", "to", lanSub, "lookup", "main")
		if len(extra) > 0 {
			st := extra[0]
			if st.WireGuard.Enabled && strings.TrimSpace(st.WireGuard.Address) != "" {
				if _, wgNet, pErr := net.ParseCIDR(strings.TrimSpace(st.WireGuard.Address)); pErr == nil && wgNet != nil && wgNet.IP.To4() != nil {
					_, _ = sys.Run(2*time.Second, "ip", "-4", "rule", "add", "priority", "5000", "to", wgNet.String(), "lookup", "main")
				}
			}
			for _, sr := range st.StaticRoutes {
				if !sr.Enabled {
					continue
				}
				dest := strings.TrimSpace(sr.Destination)
				if dest == "" || dest == "default" || dest == "0.0.0.0/0" {
					continue
				}
				if _, ipNet, pErr := net.ParseCIDR(dest); pErr == nil && ipNet != nil && ipNet.IP.To4() != nil {
					_, _ = sys.Run(2*time.Second, "ip", "-4", "rule", "add", "priority", "5000", "to", ipNet.String(), "lookup", "main")
				} else if ip4 := net.ParseIP(dest); ip4 != nil && ip4.To4() != nil {
					_, _ = sys.Run(2*time.Second, "ip", "-4", "rule", "add", "priority", "5000", "to", ip4.String()+"/32", "lookup", "main")
				}
			}
		}
	}

	for slot := 1; slot <= maxWGClients; slot++ {
		iface := fmt.Sprintf("wg%d", slot)
		wgc, ok := enabledByIface[iface]
		if !ok {
			continue
		}
		tbl := wgClientTableForSlot(slot)
		confPath := wgClientConfPathFor(iface)

		if err := config.AtomicWriteFile(confPath, []byte(RenderWireGuardClientConf(wgc)), 0600); err != nil {
			return err
		}
		_, _ = sys.Run(3*time.Second, "ip", "link", "add", iface, "type", "wireguard")
		_, _ = sys.Run(3*time.Second, "ip", "address", "flush", "dev", iface)

		hasV4 := false
		hasV6 := false
		for _, rawAddr := range strings.Split(wgc.Address, ",") {
			addr, parsedIP, err := normalizePeerAllowedIPs(rawAddr)
			if err != nil {
				continue
			}
			if _, err := sys.Run(3*time.Second, "ip", "address", "add", addr, "dev", iface); err != nil {
				return err
			}
			if parsedIP.To4() != nil {
				hasV4 = true
			} else {
				hasV6 = true
			}
		}
		if wgc.MTU >= 1280 && wgc.MTU <= 1500 {
			_, _ = sys.Run(3*time.Second, "ip", "link", "set", "dev", iface, "mtu", strconv.Itoa(wgc.MTU))
		}
		if _, err := sys.Run(5*time.Second, "wg", "setconf", iface, confPath); err != nil {
			return err
		}
		if _, err := sys.Run(3*time.Second, "ip", "link", "set", "up", "dev", iface); err != nil {
			return err
		}

		if hasV4 {
			ensureMainBypass()
			_, _ = sys.Run(2*time.Second, "sysctl", "-w", "net.ipv4.conf."+iface+".rp_filter=2")
			if _, err := sys.Run(3*time.Second, "ip", "-4", "route", "replace", "default", "dev", iface, "table", tbl); err != nil {
				return err
			}
			if wgc.RouteMode == "selected_devices" {
				for _, devIP := range wgc.RoutedDevices {
					_, _ = sys.Run(2*time.Second, "ip", "-4", "rule", "add", "priority", "5100", "from", devIP, "lookup", tbl)
				}
			} else {
				// Priority 5200 lets any selected_devices tunnel (5100) cleanly override an all_lan default tunnel.
				_, _ = sys.Run(2*time.Second, "ip", "-4", "rule", "add", "priority", "5200", "from", lanSub, "lookup", tbl)
			}
		}
		if hasV6 {
			_, _ = sys.Run(3*time.Second, "ip", "-6", "route", "replace", "default", "dev", iface, "table", tbl)
			if wgc.RouteMode != "selected_devices" && lan.Interface != "" {
				_, _ = sys.Run(2*time.Second, "ip", "-6", "rule", "add", "priority", "5200", "iif", lan.Interface, "lookup", tbl)
			}
		}

		// Route provider tunnel-internal DNS servers directly through this tunnel (tagged proto 151).
		dnsV4, dnsV6 := wgClientDNSAddresses(wgc.DNS)
		for _, d4 := range dnsV4 {
			_, _ = sys.Run(2*time.Second, "ip", "-4", "route", "replace", d4+"/32", "dev", iface, "proto", "151")
		}
		for _, d6 := range dnsV6 {
			_, _ = sys.Run(2*time.Second, "ip", "-6", "route", "replace", d6+"/128", "dev", iface, "proto", "151")
		}
	}

	_, _ = sys.Run(10*time.Second, nftInit, "reload")
	return nil
}

func buildWGClientStatusPayload(wgc config.WireGuardClientState) map[string]any {
	redacted := redactWGClientState(wgc)
	iface := redacted.Interface
	if iface == "" {
		iface = "wg1"
	}
	_, err := os.Stat("/sys/class/net/" + iface)
	active := err == nil
	var live map[string]any
	if active {
		peers := readLiveWGPeers(iface)
		if p, ok := peers[redacted.PeerPublicKey]; ok {
			live = p
		} else {
			for _, p := range peers {
				live = p
				break
			}
		}
	}
	return map[string]any{
		"config": redacted,
		"active": active,
		"live":   live,
	}
}

func (s *Server) handleListWireGuardClients(w http.ResponseWriter, r *http.Request) {
	clients := s.Store.Get().EffectiveWireGuardClients()
	sortWGClientsBySlot(clients)
	items := make([]map[string]any, 0, len(clients))
	activeCount := 0
	for _, c := range clients {
		item := buildWGClientStatusPayload(c)
		if active, _ := item["active"].(bool); active {
			activeCount++
		}
		items = append(items, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"clients":      items,
		"active_count": activeCount,
		"max_clients":  maxWGClients,
	})
}

func (s *Server) commitWireGuardClients(nextClients []config.WireGuardClientState, reason string, armRollback bool) (config.State, error) {
	sortWGClientsBySlot(nextClients)
	if err := validateWireGuardClientSet(nextClients); err != nil {
		return config.State{}, err
	}

	cur := s.Store.Get()
	prevClients := cur.EffectiveWireGuardClients()
	wasRollbackActive := s.Rollback.Status().Active

	watchFiles := []string{s.Cfg.StatePath, wgClientNftPath}
	for slot := 1; slot <= maxWGClients; slot++ {
		watchFiles = append(watchFiles, wgClientConfPathFor(fmt.Sprintf("wg%d", slot)))
	}

	if armRollback {
		s.Rollback.Begin(
			reason,
			time.Duration(s.Cfg.RollbackSeconds)*time.Second,
			watchFiles,
			func() {
				_ = s.Store.Reload()
				stRev := s.Store.Get()
				_ = applyWireGuardClients(stRev.EffectiveWireGuardClients(), stRev.LAN, stRev)
				if s.iperfSrv != nil {
					s.iperfSrv.ReapplyFirewallRules()
				}
				if stRev.Firewall.FlowOffload && !stRev.AnyWireGuardClientEnabled() {
					_, _ = sys.RunInitScript(5*time.Second, "/etc/init.d/S42nft-offload", "start")
				}
			},
		)
	}

	var fullSnap config.State
	if err := s.Store.Update(func(st *config.State) error {
		st.WireGuardClients = nextClients
		fullSnap = *st
		return nil
	}); err != nil {
		if armRollback && !wasRollbackActive {
			s.Rollback.Confirm()
		}
		return config.State{}, err
	}

	if err := applyWireGuardClients(fullSnap.EffectiveWireGuardClients(), fullSnap.LAN, fullSnap); err != nil {
		var revSnap config.State
		_ = s.Store.Update(func(st *config.State) error {
			st.WireGuardClients = prevClients
			revSnap = *st
			return nil
		})
		_ = applyWireGuardClients(revSnap.EffectiveWireGuardClients(), revSnap.LAN, revSnap)
		if armRollback && !wasRollbackActive {
			s.Rollback.Confirm()
		}
		if s.iperfSrv != nil {
			s.iperfSrv.ReapplyFirewallRules()
		}
		return config.State{}, err
	}

	if s.iperfSrv != nil {
		s.iperfSrv.ReapplyFirewallRules()
	}
	if cur.Firewall.FlowOffload && !fullSnap.AnyWireGuardClientEnabled() {
		_, _ = sys.RunInitScript(5*time.Second, "/etc/init.d/S42nft-offload", "start")
	}
	return fullSnap, nil
}

func (s *Server) handleCreateWireGuardClient(w http.ResponseWriter, r *http.Request) {
	var req config.WireGuardClientState
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	curClients := s.Store.Get().EffectiveWireGuardClients()
	if strings.TrimSpace(req.Interface) == "" {
		iface, err := nextFreeWGClientInterface(curClients)
		if err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		req.Interface = iface
	} else {
		if _, err := wgClientSlot(req.Interface); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		for _, c := range curClients {
			if c.Interface == req.Interface {
				writeErr(w, http.StatusConflict, fmt.Sprintf("tunnel %s already exists", req.Interface))
				return
			}
		}
	}

	next := append(curClients, req)
	if err := validateWireGuardClientSet(next); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	fullSnap, err := s.commitWireGuardClients(next, "WireGuard VPN Client ("+req.Interface+") created", req.Enabled)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	var saved config.WireGuardClientState
	for _, c := range fullSnap.EffectiveWireGuardClients() {
		if c.Interface == req.Interface {
			saved = c
			break
		}
	}
	resp := map[string]any{
		"ok":     true,
		"client": buildWGClientStatusPayload(saved),
		"config": redactWGClientState(saved),
	}
	if saved.Enabled {
		resp["pending_commit"] = s.Rollback.Status()
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleUpdateWireGuardClient(w http.ResponseWriter, r *http.Request) {
	iface := strings.TrimSpace(r.PathValue("iface"))
	if _, err := wgClientSlot(iface); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req config.WireGuardClientState
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	req.Interface = iface

	curClients := s.Store.Get().EffectiveWireGuardClients()
	idx := -1
	for i := range curClients {
		if curClients[i].Interface == iface {
			idx = i
			break
		}
	}
	if idx >= 0 {
		if strings.TrimSpace(req.PrivateKey) == "" {
			req.PrivateKey = curClients[idx].PrivateKey
		}
		if strings.TrimSpace(req.PresharedKey) == "" && req.HasPSK {
			req.PresharedKey = curClients[idx].PresharedKey
		}
		curClients[idx] = req
	} else {
		curClients = append(curClients, req)
	}

	if err := validateWireGuardClientSet(curClients); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	fullSnap, err := s.commitWireGuardClients(curClients, "WireGuard VPN Client ("+iface+") updated", req.Enabled)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	var saved config.WireGuardClientState
	for _, c := range fullSnap.EffectiveWireGuardClients() {
		if c.Interface == iface {
			saved = c
			break
		}
	}
	resp := map[string]any{
		"ok":     true,
		"client": buildWGClientStatusPayload(saved),
		"config": redactWGClientState(saved),
	}
	if saved.Enabled {
		resp["pending_commit"] = s.Rollback.Status()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDeleteWireGuardClient(w http.ResponseWriter, r *http.Request) {
	iface := strings.TrimSpace(r.PathValue("iface"))
	if _, err := wgClientSlot(iface); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	curClients := s.Store.Get().EffectiveWireGuardClients()
	next := make([]config.WireGuardClientState, 0, len(curClients))
	found := false
	for _, c := range curClients {
		if c.Interface == iface {
			found = true
			continue
		}
		next = append(next, c)
	}
	if !found {
		writeErr(w, http.StatusNotFound, fmt.Sprintf("tunnel %s not found", iface))
		return
	}

	if _, err := s.commitWireGuardClients(next, "WireGuard VPN Client ("+iface+") deleted", false); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = os.Remove(wgClientConfPathFor(iface))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": iface})
}

func (s *Server) handleGetWireGuardClient(w http.ResponseWriter, r *http.Request) {
	clients := s.Store.Get().EffectiveWireGuardClients()
	var wgc config.WireGuardClientState
	found := false
	for _, c := range clients {
		if c.Interface == "wg1" {
			wgc = c
			found = true
			break
		}
	}
	if !found && len(clients) > 0 {
		wgc = clients[0]
		found = true
	}
	if !found {
		wgc = s.Store.Get().WireGuardClient
	}
	writeJSON(w, http.StatusOK, buildWGClientStatusPayload(wgc))
}

func (s *Server) handleImportWireGuardClientConf(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ConfigText string `json:"config_text"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	parsed, err := ParseWireGuardClientConf(req.ConfigText)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := validateWireGuardClient(&parsed); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"parsed": parsed,
	})
}

func (s *Server) handleSetWireGuardClient(w http.ResponseWriter, r *http.Request) {
	var req config.WireGuardClientState
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if strings.TrimSpace(req.Interface) == "" {
		req.Interface = "wg1"
	}
	if _, err := wgClientSlot(req.Interface); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	curClients := s.Store.Get().EffectiveWireGuardClients()
	idx := -1
	for i := range curClients {
		if curClients[i].Interface == req.Interface {
			idx = i
			break
		}
	}
	if idx >= 0 {
		if strings.TrimSpace(req.PrivateKey) == "" {
			req.PrivateKey = curClients[idx].PrivateKey
		}
		if strings.TrimSpace(req.PresharedKey) == "" && req.HasPSK {
			req.PresharedKey = curClients[idx].PresharedKey
		}
		curClients[idx] = req
	} else {
		curClients = append(curClients, req)
	}

	if err := validateWireGuardClientSet(curClients); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	fullSnap, err := s.commitWireGuardClients(curClients, "WireGuard VPN Client ("+req.Interface+") update", req.Enabled)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var saved config.WireGuardClientState
	for _, c := range fullSnap.EffectiveWireGuardClients() {
		if c.Interface == req.Interface {
			saved = c
			break
		}
	}
	resp := map[string]any{
		"ok":     true,
		"config": redactWGClientState(saved),
	}
	if saved.Enabled {
		resp["pending_commit"] = s.Rollback.Status()
	}
	writeJSON(w, http.StatusOK, resp)
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

package api

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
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
// WireGuard VPN Client Mode (wg1) — Outbound VPN, Split Tunneling & Kill Switch
// =============================================================================

var (
	wgClientConfPath = "/etc/wireguard/wg1.conf"
	wgClientNftPath  = "/etc/nftables.d/15-wg-client.nft"
	// Dedicated policy routing table and fwmark isolate outbound wg1 client traffic
	// from the main routing table so WireGuard's own encrypted UDP packets and local
	// LAN/wg0 management traffic never route back into the tunnel.
	// Use 0x00010000 (low 8 bits zero) so wg1's FwMark never collides with Smart QoS
	// DSCP conntrack/skb marks (0x00..0x7f).
	wgClientTableID   = "51821"
	wgClientFwMarkHex = "0x00010000"
)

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
	if !sys.ValidIface(wgc.Interface) || wgc.Interface == "wg0" {
		return fmt.Errorf("invalid client interface name (expected wg1)")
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
	}
	return nil
}

// RenderWireGuardClientConf renders /etc/wireguard/wg1.conf with FwMark to prevent WAN routing loops.
func RenderWireGuardClientConf(wgc config.WireGuardClientState) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", wgc.PrivateKey)
	fmt.Fprintf(&b, "FwMark = %s\n", wgClientFwMarkHex)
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

// RenderWireGuardClientNFT generates /etc/nftables.d/15-wg-client.nft for wg1 NAT (IPv4/IPv6), DNS leak prevention, forwarding, MSS clamping, and Kill Switch.
func RenderWireGuardClientNFT(wgc config.WireGuardClientState, selectedMACs ...[]string) string {
	var b strings.Builder
	b.WriteString("# Managed by NetBee OS (netbeed) - WireGuard Client (wg1) NAT, DNS & Kill Switch\n")
	if !wgc.Enabled {
		return b.String()
	}
	iface := wgc.Interface
	if iface == "" {
		iface = "wg1"
	}
	_, hasV6 := wgClientAddressFamilies(wgc.Address)
	dnsV4, _ := wgClientDNSAddresses(wgc.DNS)

	fmt.Fprintf(&b, "add rule ip netbee_nat postrouting oifname %q masquerade comment \"nb-wg-client-nat\"\n", iface)
	if hasV6 {
		fmt.Fprintf(&b, "table ip6 netbee_wg_nat {\n\tchain postrouting {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\t\toifname %q masquerade comment \"nb-wg-client-nat6\"\n\t}\n}\n", iface)
	}
	if len(dnsV4) > 0 {
		if wgc.RouteMode == "selected_devices" {
			if len(wgc.RoutedDevices) > 0 {
				fmt.Fprintf(&b, "insert rule ip netbee_nat prerouting iifname $LAN_IF ip saddr %s meta l4proto { tcp, udp } th dport 53 dnat to %s:53 comment \"nb-wg-client-dns\"\n",
					formatNftSetOrSingle(wgc.RoutedDevices), dnsV4[0])
			}
		} else {
			fmt.Fprintf(&b, "insert rule ip netbee_nat prerouting iifname $LAN_IF meta l4proto { tcp, udp } th dport 53 dnat to %s:53 comment \"nb-wg-client-dns\"\n", dnsV4[0])
			b.WriteString("add rule inet netbee_fw custom_forward iifname $LAN_IF oifname $WAN_IFS meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 drop comment \"nb-wg-client-dns6\"\n")
		}
	}
	// Bidirectional TCP MSS clamping MUST precede the terminating wg1 accept rule so
	// SYN/SYN-ACK packets entering or leaving the tunnel are clamped to tunnel MTU.
	fmt.Fprintf(&b, "add rule inet netbee_fw custom_forward oifname %q tcp flags & (fin | syn | rst) == syn tcp option maxseg size set rt mtu comment \"nb-wg-client-mss\"\n", iface)
	fmt.Fprintf(&b, "add rule inet netbee_fw custom_forward iifname %q tcp flags & (fin | syn | rst) == syn tcp option maxseg size set rt mtu comment \"nb-wg-client-mss-in\"\n", iface)
	fmt.Fprintf(&b, "add rule inet netbee_fw custom_forward iifname $LAN_IF oifname %q accept comment \"nb-wg-client-fwd\"\n", iface)

	var devMACs []string
	if len(selectedMACs) > 0 {
		devMACs = selectedMACs[0]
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
	return b.String()
}

func clearWireGuardClientRoutingRules(iface string) {
	if iface == "" {
		iface = "wg1"
	}
	// Remove previous NetBee WireGuard Client IPv4 & IPv6 ip rules cleanly (bounded iterations)
	for i := 0; i < 64; i++ {
		if _, err := sys.Run(2*time.Second, "ip", "-4", "rule", "del", "lookup", wgClientTableID); err != nil {
			break
		}
	}
	for i := 0; i < 64; i++ {
		if _, err := sys.Run(2*time.Second, "ip", "-6", "rule", "del", "lookup", wgClientTableID); err != nil {
			break
		}
	}
	for i := 0; i < 64; i++ {
		if _, err := sys.Run(2*time.Second, "ip", "-4", "rule", "del", "priority", "5000"); err != nil {
			break
		}
	}
	_, _ = sys.Run(2*time.Second, "ip", "-4", "route", "flush", "table", wgClientTableID)
	_, _ = sys.Run(2*time.Second, "ip", "-6", "route", "flush", "table", wgClientTableID)
	// Clean previously tagged provider DNS /32 and /128 host routes in main table (rtproto 151)
	_, _ = sys.Run(2*time.Second, "ip", "-4", "route", "flush", "dev", iface, "proto", "151")
	_, _ = sys.Run(2*time.Second, "ip", "-6", "route", "flush", "dev", iface, "proto", "151")
}

var wgClientApplyMu sync.Mutex

func applyWireGuardClient(wgc config.WireGuardClientState, lan config.LANState, extra ...config.State) error {
	wgClientApplyMu.Lock()
	defer wgClientApplyMu.Unlock()

	iface := wgc.Interface
	if iface == "" {
		iface = "wg1"
	}

	clearWireGuardClientRoutingRules(iface)
	var selectedMACs []string
	if wgc.Enabled && wgc.RouteMode == "selected_devices" {
		selectedMACs = resolveRoutedDeviceMACs(wgc.RoutedDevices)
	}
	if err := config.AtomicWriteFile(wgClientNftPath, []byte(RenderWireGuardClientNFT(wgc, selectedMACs)), 0644); err != nil {
		return err
	}

	nftInit, _, _ := sys.ResolveServiceInitScript("/etc/init.d/S35nftables")
	if !wgc.Enabled {
		_, _ = sys.Run(5*time.Second, "ip", "link", "del", iface)
		_, _ = sys.Run(10*time.Second, nftInit, "reload")
		return nil
	}

	if err := config.AtomicWriteFile(wgClientConfPath, []byte(RenderWireGuardClientConf(wgc)), 0600); err != nil {
		return err
	}
	_, _ = sys.Run(3*time.Second, "modprobe", "wireguard")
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
	if _, err := sys.Run(5*time.Second, "wg", "setconf", iface, wgClientConfPath); err != nil {
		return err
	}
	if _, err := sys.Run(3*time.Second, "ip", "link", "set", "up", "dev", iface); err != nil {
		return err
	}

	// Policy-based routing in dedicated table 51821 while preserving direct LAN, wg0, and static route reachability
	lanSub := lanCIDR(lan)
	if hasV4 {
		// Ensure loose RPF so return traffic on wg1 policy routing table 51821 is never dropped
		_, _ = sys.Run(2*time.Second, "sysctl", "-w", "net.ipv4.conf.all.rp_filter=2")
		_, _ = sys.Run(2*time.Second, "sysctl", "-w", "net.ipv4.conf."+iface+".rp_filter=2")
		if _, err := sys.Run(3*time.Second, "ip", "-4", "route", "replace", "default", "dev", iface, "table", wgClientTableID); err != nil {
			return err
		}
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
		if wgc.RouteMode == "selected_devices" {
			for _, devIP := range wgc.RoutedDevices {
				_, _ = sys.Run(2*time.Second, "ip", "-4", "rule", "add", "priority", "5100", "from", devIP, "lookup", wgClientTableID)
			}
		} else {
			_, _ = sys.Run(2*time.Second, "ip", "-4", "rule", "add", "priority", "5100", "from", lanSub, "lookup", wgClientTableID)
		}
	}
	if hasV6 {
		_, _ = sys.Run(3*time.Second, "ip", "-6", "route", "replace", "default", "dev", iface, "table", wgClientTableID)
		if wgc.RouteMode != "selected_devices" && lan.Interface != "" {
			_, _ = sys.Run(2*time.Second, "ip", "-6", "rule", "add", "priority", "5100", "iif", lan.Interface, "lookup", wgClientTableID)
		}
	}

	// Route provider tunnel-internal DNS servers directly through wg1 (tagged proto 151 for clean teardown)
	dnsV4, dnsV6 := wgClientDNSAddresses(wgc.DNS)
	for _, d4 := range dnsV4 {
		_, _ = sys.Run(2*time.Second, "ip", "-4", "route", "replace", d4+"/32", "dev", iface, "proto", "151")
	}
	for _, d6 := range dnsV6 {
		_, _ = sys.Run(2*time.Second, "ip", "-6", "route", "replace", d6+"/128", "dev", iface, "proto", "151")
	}

	_, _ = sys.Run(10*time.Second, nftInit, "reload")
	return nil
}

func (s *Server) handleGetWireGuardClient(w http.ResponseWriter, r *http.Request) {
	wgc := redactWGClientState(s.Store.Get().WireGuardClient)
	iface := wgc.Interface
	if iface == "" {
		iface = "wg1"
	}
	_, err := os.Stat("/sys/class/net/" + iface)
	active := err == nil
	var live map[string]any
	if active {
		peers := readLiveWGPeers(iface)
		if p, ok := peers[wgc.PeerPublicKey]; ok {
			live = p
		} else {
			for _, p := range peers {
				live = p
				break
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config": wgc,
		"active": active,
		"live":   live,
	})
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
	cur := s.Store.Get()
	if strings.TrimSpace(req.PrivateKey) == "" {
		req.PrivateKey = cur.WireGuardClient.PrivateKey
	}
	if strings.TrimSpace(req.PresharedKey) == "" && req.HasPSK {
		req.PresharedKey = cur.WireGuardClient.PresharedKey
	}
	if err := validateWireGuardClient(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	prevWGC := cur.WireGuardClient
	wasRollbackActive := s.Rollback.Status().Active
	if req.Enabled {
		s.Rollback.Begin(
			"WireGuard VPN Client (wg1) update",
			time.Duration(s.Cfg.RollbackSeconds)*time.Second,
			[]string{s.Cfg.StatePath, wgClientConfPath, wgClientNftPath},
			func() {
				_ = s.Store.Reload()
				stRev := s.Store.Get()
				_ = applyWireGuardClient(stRev.WireGuardClient, stRev.LAN, stRev)
				if s.iperfSrv != nil {
					s.iperfSrv.ReapplyFirewallRules()
				}
				if stRev.Firewall.FlowOffload && !stRev.WireGuardClient.Enabled {
					_, _ = sys.RunInitScript(5*time.Second, "/etc/init.d/S42nft-offload", "start")
				}
			},
		)
	}
	var saved config.WireGuardClientState
	var fullSnap config.State
	if err := s.Store.Update(func(st *config.State) error {
		st.WireGuardClient = req
		saved = st.WireGuardClient
		fullSnap = *st
		return nil
	}); err != nil {
		if req.Enabled && !wasRollbackActive {
			s.Rollback.Confirm()
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	if err := applyWireGuardClient(saved, fullSnap.LAN, fullSnap); err != nil {
		// Roll back state, disarm rollback timer only if we started it, & tear down partial kill-switch so LAN is never blackholed on error
		var revSnap config.State
		_ = s.Store.Update(func(st *config.State) error {
			st.WireGuardClient = prevWGC
			revSnap = *st
			return nil
		})
		_ = applyWireGuardClient(prevWGC, revSnap.LAN, revSnap)
		if req.Enabled && !wasRollbackActive {
			s.Rollback.Confirm()
		}
		if s.iperfSrv != nil {
			s.iperfSrv.ReapplyFirewallRules()
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.iperfSrv != nil {
		s.iperfSrv.ReapplyFirewallRules()
	}
	if cur.Firewall.FlowOffload && !saved.Enabled {
		_, _ = sys.RunInitScript(5*time.Second, "/etc/init.d/S42nft-offload", "start")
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

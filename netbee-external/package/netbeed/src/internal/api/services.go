// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

package api

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/yalcer/netbee/netbeed/internal/config"
	"github.com/yalcer/netbee/netbeed/internal/sys"
)

func lanCIDR(lan config.LANState) string {
	ip := net.ParseIP(lan.IP).To4()
	maskIP := net.ParseIP(lan.Netmask).To4()
	if ip == nil || maskIP == nil {
		return "192.168.10.0/24"
	}
	mask := net.IPv4Mask(maskIP[0], maskIP[1], maskIP[2], maskIP[3])
	ones, bits := mask.Size()
	if bits != 32 || ones < 8 {
		return "192.168.10.0/24"
	}
	return fmt.Sprintf("%s/%d", ip.Mask(mask).String(), ones)
}

// --- NTP (Chrony) ---

func (s *Server) handleGetNTP(w http.ResponseWriter, r *http.Request) {
	tracking, _ := sys.Run(3*time.Second, "chronyc", "tracking")
	sources, _ := sys.Run(3*time.Second, "chronyc", "sources")
	conf, _ := os.ReadFile("/etc/chrony.conf")
	servers := []string{}
	serveLAN := false
	for _, line := range strings.Split(string(conf), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 2 && (f[0] == "server" || f[0] == "pool") {
			servers = append(servers, f[1])
		}
		if len(f) >= 2 && f[0] == "allow" {
			serveLAN = true
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"servers":   servers,
		"serve_lan": serveLAN,
		"tracking":  tracking.Stdout,
		"sources":   sources.Stdout,
	})
}

func RenderChronyConf(servers []string, serveLAN bool, lan config.LANState, wgSubnet ...string) (string, error) {
	if len(servers) == 0 || len(servers) > 16 {
		return "", fmt.Errorf("provide between 1 and 16 NTP servers")
	}
	var b strings.Builder
	b.WriteString("# Managed by NetBee OS (netbeed)\n")
	for _, srv := range servers {
		srv = strings.TrimSpace(srv)
		if !sys.ValidHost(srv) {
			return "", fmt.Errorf("invalid NTP server: %s", srv)
		}
		if net.ParseIP(srv) != nil {
			fmt.Fprintf(&b, "server %s iburst\n", srv)
		} else {
			fmt.Fprintf(&b, "pool %s iburst\n", srv)
		}
	}
	b.WriteString("driftfile /var/lib/chrony/drift\nmakestep 1.0 -1\nrtcsync\n")
	if serveLAN {
		wgAllow := "10.66.66.0/24"
		if len(wgSubnet) > 0 && strings.TrimSpace(wgSubnet[0]) != "" {
			if _, ipNet, err := net.ParseCIDR(strings.TrimSpace(wgSubnet[0])); err == nil && ipNet != nil {
				wgAllow = ipNet.String()
			}
		}
		fmt.Fprintf(&b, "allow %s\nallow %s\nlocal stratum 10\n", lanCIDR(lan), wgAllow)
	}
	return b.String(), nil
}

func (s *Server) handleSetNTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Servers  []string `json:"servers"`
		ServeLAN bool     `json:"serve_lan"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	st := s.Store.Get()
	rendered, err := RenderChronyConf(req.Servers, req.ServeLAN, st.LAN, st.WireGuard.Address)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := config.AtomicWriteFile("/etc/chrony.conf", []byte(rendered), 0644); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = sys.RunInitScript(10*time.Second, "/etc/init.d/S49chronyd", "restart")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- IPv6 (radvd SLAAC + RDNSS + dhcpcd PD + Opt-In Security Gate + Live Dual-Stack Detection) ---

const ipv6GateNftPath = "/etc/nftables.d/05-ipv6-gate.nft"

func radvdConfExists() bool {
	_, err := os.Stat("/etc/radvd.conf")
	return err == nil
}

// RenderIPv6GateNFT generates the opt-in IPv6 firewall gate drop-in (/etc/nftables.d/05-ipv6-gate.nft).
// When IPv6 is disabled (default), all WAN and forwarded IPv6 traffic is dropped by nftables.
func RenderIPv6GateNFT(ipv6Enabled bool) string {
	if ipv6Enabled {
		return "# Managed by NetBee OS (netbeed) - Opt-in IPv6 enabled (RFC 4890/6092/5095 rules active)\n"
	}
	return "# Managed by NetBee OS (netbeed) - Opt-in IPv6 Security Gate (disabled by default)\n" +
		"add rule inet netbee_fw custom_input iifname $WAN_IFS meta nfproto ipv6 counter drop comment \"nb-ipv6-disabled\"\n" +
		"add rule inet netbee_fw custom_forward meta nfproto ipv6 counter drop comment \"nb-ipv6-disabled\"\n" +
		"add rule inet netbee_fw custom_output oifname $WAN_IFS meta nfproto ipv6 counter drop comment \"nb-ipv6-disabled\"\n"
}

func flushGlobalIPv6Addresses(st config.State) {
	seen := map[string]bool{}
	devs := []string{st.LAN.Interface, st.WAN.Interface, wanLogicalDev(st.WAN)}
	if wanUsesPPPoE(st.WAN) {
		devs = append(devs, "ppp0")
	}
	for _, dev := range devs {
		if dev == "" || seen[dev] || !sys.ValidIface(dev) {
			continue
		}
		seen[dev] = true
		_, _ = sys.Run(3*time.Second, "ip", "-6", "addr", "flush", "dev", dev, "scope", "global")
	}
}

func (s *Server) syncIPv6AdGuardBindHosts(st config.State, ipv6Enabled bool) {
	wgIPStr := ""
	if st.WireGuard.Enabled && st.WireGuard.Address != "" {
		if parsedIP, _, pErr := net.ParseCIDR(st.WireGuard.Address); pErr == nil && parsedIP != nil {
			wgIPStr = parsedIP.String()
		}
	}
	s.aghMu.Lock()
	defer s.aghMu.Unlock()
	rawAG, err := os.ReadFile(adguardYAMLPath)
	if err != nil {
		return
	}
	updatedAG := UpdateAdGuardIPv6BindHosts(string(rawAG), st.LAN.IP, wgIPStr, st.WireGuard.Enabled, ipv6Enabled)
	if updatedAG == string(rawAG) {
		return
	}
	aghInit, _, _ := sys.ResolveServiceInitScript("/etc/init.d/S85adguardhome")
	_, _ = sys.Run(8*time.Second, aghInit, "stop")
	if freshAG, fErr := os.ReadFile(adguardYAMLPath); fErr == nil {
		updatedAG = UpdateAdGuardIPv6BindHosts(string(freshAG), st.LAN.IP, wgIPStr, st.WireGuard.Enabled, ipv6Enabled)
	}
	_ = config.AtomicWriteFile(adguardYAMLPath, []byte(updatedAG), 0600)
	_, _ = sys.Run(8*time.Second, aghInit, "start")
}

func (s *Server) syncIPv6SecurityGate(st config.State, ipv6Enabled bool, forceReload bool) {
	if _, err := os.Stat(filepath.Dir(ipv6GateNftPath)); err == nil {
		want := RenderIPv6GateNFT(ipv6Enabled)
		cur, readErr := os.ReadFile(ipv6GateNftPath)
		if forceReload || readErr != nil || string(cur) != want {
			_ = config.AtomicWriteFile(ipv6GateNftPath, []byte(want), 0644)
			if _, sErr := os.Stat("/etc/init.d/S35nftables"); sErr == nil {
				_, _ = sys.RunInitScript(10*time.Second, "/etc/init.d/S35nftables", "reload")
				if st.WireGuardClient.Enabled {
					_ = applyWireGuardClient(st.WireGuardClient, st.LAN, st)
				} else if st.Firewall.FlowOffload {
					if sqmRaw, err := os.ReadFile(sqmConfPath); err != nil || !ParseSQMConf(string(sqmRaw)).Enabled {
						_, _ = sys.RunInitScript(5*time.Second, "/etc/init.d/S42nft-offload", "start")
					}
				}
				s.iperfSrv.ReapplyFirewallRules()
			}
		}
	}
	if !ipv6Enabled {
		flushGlobalIPv6Addresses(st)
	}
	s.syncIPv6AdGuardBindHosts(st, ipv6Enabled)
}

func lanIPv6Addresses(lanIface string) (globalCIDR, prefixCIDR, linkLocal string, rdnss []string) {
	if lanIface == "" {
		lanIface = "eth0"
	}
	ifi, err := net.InterfaceByName(lanIface)
	if err != nil {
		return "", "", "", nil
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return "", "", "", nil
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet == nil || ipNet.IP == nil || ipNet.IP.To4() != nil {
			continue
		}
		ip := ipNet.IP
		if ip.IsLoopback() || ip.IsMulticast() {
			continue
		}
		if ip.IsLinkLocalUnicast() {
			if linkLocal == "" {
				linkLocal = ip.String()
			}
			continue
		}
		// Global unicast or ULA (fc00::/7)
		if globalCIDR == "" {
			globalCIDR = ipNet.String()
			ones, bits := ipNet.Mask.Size()
			if bits == 128 && ones > 0 {
				prefixCIDR = fmt.Sprintf("%s/%d", ip.Mask(ipNet.Mask).String(), ones)
			}
		}
		rdnss = append(rdnss, ip.String())
	}
	if len(rdnss) == 0 && linkLocal != "" {
		rdnss = []string{linkLocal}
	}
	return globalCIDR, prefixCIDR, linkLocal, rdnss
}

func RenderRadvdConfWithDNS(lanIface string, rdnss []string) string {
	if lanIface == "" || !sys.ValidIface(lanIface) {
		lanIface = "eth0"
	}
	var b strings.Builder
	fmt.Fprintf(&b,
		"# Managed by NetBee OS (netbeed)\n"+
			"interface %s\n{\n"+
			"    AdvSendAdvert on;\n"+
			"    IgnoreIfMissing on;\n"+
			"    MinRtrAdvInterval 30;\n"+
			"    MaxRtrAdvInterval 100;\n"+
			"    AdvDefaultLifetime 300;\n\n"+
			"    prefix ::/64\n    {\n"+
			"        AdvOnLink on;\n"+
			"        AdvAutonomous on;\n"+
			"        AdvRouterAddr off;\n"+
			"        DeprecatePrefix on;\n"+
			"        DecrementLifetimes on;\n"+
			"    };\n",
		lanIface,
	)
	var validDNS []string
	for _, raw := range rdnss {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip != nil && ip.To4() == nil && !ip.IsLoopback() && !ip.IsMulticast() {
			validDNS = append(validDNS, ip.String())
			if len(validDNS) >= 2 {
				break
			}
		}
	}
	if len(validDNS) > 0 {
		fmt.Fprintf(&b, "\n    RDNSS %s\n    {\n        AdvRDNSSLifetime 300;\n    };\n", strings.Join(validDNS, " "))
	}
	b.WriteString("\n    DNSSL lan\n    {\n        AdvDNSSLLifetime 300;\n    };\n};\n")
	return b.String()
}

func RenderRadvdConf(lanIface string) string {
	_, _, _, rdnss := lanIPv6Addresses(lanIface)
	return RenderRadvdConfWithDNS(lanIface, rdnss)
}

func inspectLiveIPv6(st config.State) map[string]any {
	lanIf := st.LAN.Interface
	if lanIf == "" {
		lanIf = "eth0"
	}
	lanV6, lanPrefix, lanLL, rdnss := lanIPv6Addresses(lanIf)

	wanCands := []string{}
	if wanUsesPPPoE(st.WAN) {
		wanCands = append(wanCands, "ppp0")
	}
	if logDev := wanLogicalDev(st.WAN); logDev != "" {
		wanCands = append(wanCands, logDev)
	}
	if st.WAN.Interface != "" {
		wanCands = append(wanCands, st.WAN.Interface)
	}

	wanV6 := ""
	wanV6Iface := ""
	seenCand := map[string]bool{}
	for _, dev := range wanCands {
		if dev == "" || seenCand[dev] {
			continue
		}
		seenCand[dev] = true
		ifi, err := net.InterfaceByName(dev)
		if err != nil {
			continue
		}
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet == nil || ipNet.IP == nil || ipNet.IP.To4() != nil {
				continue
			}
			if ipNet.IP.IsLinkLocalUnicast() || ipNet.IP.IsLoopback() || ipNet.IP.IsMulticast() {
				continue
			}
			wanV6 = ipNet.String()
			wanV6Iface = dev
			break
		}
		if wanV6 != "" {
			break
		}
	}

	wanGwV6 := ""
	if res, err := sys.Run(2*time.Second, "ip", "-6", "route", "show", "default"); err == nil {
		for _, line := range strings.Split(res.Stdout, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 3 || fields[0] != "default" {
				continue
			}
			for i := 1; i < len(fields)-1; i++ {
				if fields[i] == "via" && wanGwV6 == "" {
					wanGwV6 = fields[i+1]
				}
				if fields[i] == "dev" && wanV6Iface == "" {
					wanV6Iface = fields[i+1]
				}
			}
			if wanGwV6 != "" || wanV6Iface != "" {
				break
			}
		}
	}

	detected := wanV6 != "" || wanGwV6 != "" || lanV6 != ""
	acceptRAHardened := true
	if rawRA, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/accept_ra"); err == nil {
		acceptRAHardened = strings.TrimSpace(string(rawRA)) == "0"
	}

	return map[string]any{
		"detected":       detected,
		"wan_ipv6":       wanV6,
		"wan_gateway_v6": wanGwV6,
		"wan_iface_v6":   wanV6Iface,
		"lan_ipv6":       lanV6,
		"lan_prefix_v6":  lanPrefix,
		"lan_link_local": lanLL,
		"rdnss":          rdnss,
		"security": map[string]bool{
			"stateful_wan_drop":  true,
			"rh0_drop":           true,
			"ndp_hoplimit_255":   true,
			"bogon_filter":       true,
			"transparent_dns_v6": st.Firewall.TransparentDNS,
			"accept_ra_hardened": acceptRAHardened,
		},
	}
}

func (s *Server) handleGetIPv6(w http.ResponseWriter, r *http.Request) {
	radvdEnabled := radvdConfExists()
	radvdRunning := false
	if _, err := sys.Run(2*time.Second, "pidof", "radvd"); err == nil {
		radvdRunning = true
	}
	st := s.Store.Get()
	ipv6Enabled := radvdEnabled || st.WAN.IPv6PD
	resp := inspectLiveIPv6(st)
	resp["enabled"] = ipv6Enabled
	resp["radvd_enabled"] = radvdEnabled
	resp["radvd_running"] = radvdRunning
	resp["ipv6_pd"] = st.WAN.IPv6PD
	if sec, ok := resp["security"].(map[string]bool); ok {
		sec["ipv6_gate_blocked"] = !ipv6Enabled
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleSetIPv6(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RadvdEnabled bool `json:"radvd_enabled"`
		IPv6PD       bool `json:"ipv6_pd"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	prevIPv6PD := s.Store.Get().WAN.IPv6PD
	if err := s.Store.Update(func(st *config.State) error {
		st.WAN.IPv6PD = req.IPv6PD
		return nil
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	st := s.Store.Get()
	ipv6Enabled := req.IPv6PD || req.RadvdEnabled

	if err := config.AtomicWriteFile("/etc/dhcpcd.conf", []byte(RenderDHCPCDConf(st.LAN, st.WAN)), 0644); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if wanUsesPPPoE(st.WAN) && prevIPv6PD != req.IPv6PD {
		if err := config.AtomicWriteFile("/etc/ppp/peers/wan-pppoe", []byte(RenderPPPoEPeer(st.WAN)), 0644); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		stopPPPDAndWait()
		wanIf := st.WAN.Interface
		if wanIf == "" {
			wanIf = "eth1"
		}
		_, _ = sys.Run(10*time.Second, "ifup", "-f", wanIf)
	}
	if wanNeedsDHCPCD(st.WAN) {
		_, _ = sys.RunInitScript(10*time.Second, "/etc/init.d/S41dhcpcd", "restart")
	} else {
		_, _ = sys.RunInitScript(5*time.Second, "/etc/init.d/S41dhcpcd", "stop")
	}

	if req.RadvdEnabled {
		if err := config.AtomicWriteFile("/etc/radvd.conf", []byte(RenderRadvdConf(st.LAN.Interface)), 0644); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		_, _ = sys.RunInitScript(10*time.Second, "/etc/init.d/S50radvd", "restart")
	} else {
		_, _ = sys.RunInitScript(5*time.Second, "/etc/init.d/S50radvd", "stop")
		_ = os.Remove("/etc/radvd.conf")
	}

	s.syncIPv6SecurityGate(st, ipv6Enabled, true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": ipv6Enabled})
}

// --- SSH (Dropbear & Multi-User Authorized Keys: root + netbee) ---

const authorizedKeysPath = "/root/.ssh/authorized_keys"

// ParseDropbearConfEx extracts password_auth, allow_root_login, and idle_timeout solely from DROPBEAR_ARGS tokens.
func ParseDropbearConfEx(raw string) (passwordAuth bool, allowRootLogin bool, idleTimeout int) {
	passwordAuth = true
	allowRootLogin = true
	idleTimeout = 600
	foundLine := false
	var argsStr string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == "DROPBEAR_ARGS" {
			foundLine = true
			argsStr = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	if !foundLine {
		return true, true, 600
	}
	idleTimeout = 0
	fields := strings.Fields(argsStr)
	for i := 0; i < len(fields); i++ {
		tok := fields[i]
		if tok == "-I" && i+1 < len(fields) {
			if n, err := strconv.Atoi(fields[i+1]); err == nil && n >= 0 {
				idleTimeout = n
			}
			i++
			continue
		} else if strings.HasPrefix(tok, "-I") && len(tok) > 2 {
			if n, err := strconv.Atoi(tok[2:]); err == nil && n >= 0 {
				idleTimeout = n
			}
			continue
		}
		if tok == "-p" || tok == "-b" || tok == "-r" || tok == "-P" || tok == "-K" || tok == "-W" {
			i++
			continue
		}
		if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") && len(tok) >= 2 {
			flags := tok[1:]
			onlyShort := true
			for _, ch := range flags {
				if ch != 's' && ch != 'w' && ch != 'g' && ch != 'k' && ch != 'R' && ch != 'E' && ch != 'F' && ch != 'm' {
					onlyShort = false
					break
				}
			}
			if onlyShort {
				if strings.ContainsRune(flags, 's') {
					passwordAuth = false
				}
				if strings.ContainsRune(flags, 'w') {
					allowRootLogin = false
				}
			}
		}
	}
	return passwordAuth, allowRootLogin, idleTimeout
}

func RenderDropbearConfEx(lanIP string, passwordAuth bool, allowRootLogin bool, idleTimeout int) string {
	if lanIP == "" {
		lanIP = "192.168.10.1"
	}
	args := fmt.Sprintf("-p %s:22", lanIP)
	if idleTimeout > 0 {
		args += fmt.Sprintf(" -I %d", idleTimeout)
	}
	if !passwordAuth {
		args += " -s"
	}
	if !allowRootLogin {
		args += " -w"
	}
	args += " -k -b /etc/issue.net"
	return fmt.Sprintf("# Managed by NetBee OS (netbeed)\nDROPBEAR_ARGS=%q\n", args)
}

func readAuthorizedKeysFromPath(p string) []string {
	data, err := os.ReadFile(p)
	if err != nil {
		return []string{}
	}
	keys := []string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			keys = append(keys, line)
		}
	}
	return keys
}

func resolveSSHAccount(rawUser string) (acct string, sshDir string, akPath string, uid int, gid int, err error) {
	u := strings.TrimSpace(rawUser)
	if u == "" || u == "root" {
		return "root", "/root/.ssh", authorizedKeysPath, 0, 0, nil
	}
	if u != "netbee" {
		return "", "", "", -1, -1, fmt.Errorf("unsupported SSH user %q (expected 'root' or 'netbee')", u)
	}
	if info, ok := lookupPasswdUser("netbee"); ok && info.Home != "" && info.Home != "/" {
		dir := strings.TrimRight(info.Home, "/") + "/.ssh"
		return "netbee", dir, dir + "/authorized_keys", info.UID, info.GID, nil
	}
	return "", "", "", -1, -1, fmt.Errorf("SSH user %q does not exist on this system", u)
}

func readAuthorizedKeysFor(acct string) []string {
	_, _, akPath, _, _, err := resolveSSHAccount(acct)
	if err != nil {
		return []string{}
	}
	return readAuthorizedKeysFromPath(akPath)
}

func writeAuthorizedKeysFor(acct string, keys []string) error {
	_, sshDir, akPath, uid, gid, err := resolveSSHAccount(acct)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		return err
	}
	_ = os.Chmod(sshDir, 0700)
	content := ""
	if len(keys) > 0 {
		content = strings.Join(keys, "\n") + "\n"
	}
	if err := config.AtomicWriteFile(akPath, []byte(content), 0600); err != nil {
		return err
	}
	if uid >= 0 && gid >= 0 && os.Geteuid() == 0 {
		_ = os.Chown(sshDir, uid, gid)
		_ = os.Chown(akPath, uid, gid)
	}
	return nil
}

func validSSHPublicKey(key string) bool {
	if key == "" || len(key) > 4096 || strings.ContainsAny(key, "\n\r\x00") {
		return false
	}
	prefixes := []string{
		"ssh-ed25519 ",
		"ssh-rsa ",
		"ecdsa-sha2-nistp256 ",
		"ecdsa-sha2-nistp384 ",
		"ecdsa-sha2-nistp521 ",
		"sk-ssh-ed25519@openssh.com ",
		"sk-ecdsa-sha2-nistp256@openssh.com ",
	}
	hasPrefix := false
	for _, p := range prefixes {
		if strings.HasPrefix(key, p) {
			hasPrefix = true
			break
		}
	}
	if !hasPrefix {
		return false
	}
	fields := strings.Fields(key)
	if len(fields) < 2 || len(fields[1]) < 32 {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(fields[1])
	return err == nil && len(decoded) >= 24
}

func (s *Server) handleGetSSH(w http.ResponseWriter, r *http.Request) {
	acct, _, _, _, _, err := resolveSSHAccount(r.URL.Query().Get("user"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	def, _ := os.ReadFile("/etc/default/dropbear")
	raw := string(def)
	pwAuth, allowRoot, idleTimeout := ParseDropbearConfEx(raw)
	rootKeys := readAuthorizedKeysFor("root")
	netbeeKeys := readAuthorizedKeysFor("netbee")
	selectedKeys := rootKeys
	if acct == "netbee" {
		selectedKeys = netbeeKeys
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"dropbear_default": strings.TrimSpace(raw),
		"password_auth":    pwAuth,
		"allow_root_login": allowRoot,
		"idle_timeout":     idleTimeout,
		"user":             acct,
		"authorized_keys":  selectedKeys,
		"users_keys": map[string][]string{
			"root":   rootKeys,
			"netbee": netbeeKeys,
		},
	})
}

func (s *Server) handleSetSSH(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PasswordAuth   bool  `json:"password_auth"`
		AllowRootLogin *bool `json:"allow_root_login"`
		IdleTimeout    int   `json:"idle_timeout"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	curDef, _ := os.ReadFile("/etc/default/dropbear")
	_, curAllowRoot, _ := ParseDropbearConfEx(string(curDef))
	allowRoot := curAllowRoot
	if req.AllowRootLogin != nil {
		allowRoot = *req.AllowRootLogin
	}
	if !allowRoot {
		if _, ok := lookupPasswdUser("netbee"); !ok {
			writeErr(w, http.StatusBadRequest, "cannot disable root SSH login when 'netbee' administrator account is missing")
			return
		}
	}
	rootKeys := readAuthorizedKeysFor("root")
	netbeeKeys := readAuthorizedKeysFor("netbee")
	if !req.PasswordAuth {
		if !allowRoot && len(netbeeKeys) == 0 {
			writeErr(w, http.StatusBadRequest, "add at least one SSH public key for 'netbee' before disabling both password auth and root SSH login")
			return
		}
		if allowRoot && len(rootKeys) == 0 && len(netbeeKeys) == 0 {
			writeErr(w, http.StatusBadRequest, "add at least one SSH public key before disabling password auth")
			return
		}
	}
	if req.IdleTimeout < 0 || req.IdleTimeout > 86400 {
		writeErr(w, http.StatusBadRequest, "idle_timeout must be 0..86400")
		return
	}
	content := RenderDropbearConfEx(s.Store.Get().LAN.IP, req.PasswordAuth, allowRoot, req.IdleTimeout)
	if err := config.AtomicWriteFile("/etc/default/dropbear", []byte(content), 0644); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = sys.RunInitScript(5*time.Second, "/etc/init.d/S50dropbear", "restart")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"password_auth":    req.PasswordAuth,
		"allow_root_login": allowRoot,
		"idle_timeout":     req.IdleTimeout,
	})
}

func (s *Server) handleAddSSHKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		User      string `json:"user"`
		PublicKey string `json:"public_key"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	userParam := req.User
	if userParam == "" {
		userParam = r.URL.Query().Get("user")
	}
	acct, _, _, _, _, err := resolveSSHAccount(userParam)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	key := strings.TrimSpace(req.PublicKey)
	if !validSSHPublicKey(key) {
		writeErr(w, http.StatusBadRequest, "invalid SSH public key format")
		return
	}
	existing := readAuthorizedKeysFor(acct)
	newFields := strings.Fields(key)
	for _, k := range existing {
		kf := strings.Fields(k)
		if len(kf) >= 2 && kf[0] == newFields[0] && kf[1] == newFields[1] {
			writeErr(w, http.StatusConflict, "SSH public key already exists")
			return
		}
	}
	keys := append(existing, key)
	if err := writeAuthorizedKeysFor(acct, keys); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "user": acct, "count": len(keys)})
}

func (s *Server) handleDelSSHKey(w http.ResponseWriter, r *http.Request) {
	acct, _, _, _, _, err := resolveSSHAccount(r.URL.Query().Get("user"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	idx, err := strconv.Atoi(r.PathValue("index"))
	keys := readAuthorizedKeysFor(acct)
	if err != nil || idx < 0 || idx >= len(keys) {
		writeErr(w, http.StatusBadRequest, "invalid key index")
		return
	}
	// Prevent total SSH lockout if password auth (-s) is disabled and no usable key would remain
	if len(keys) == 1 {
		def, _ := os.ReadFile("/etc/default/dropbear")
		pwAuth, allowRoot, _ := ParseDropbearConfEx(string(def))
		if !pwAuth {
			otherHasKey := acct == "root" && len(readAuthorizedKeysFor("netbee")) > 0
			if acct == "netbee" && allowRoot && len(readAuthorizedKeysFor("root")) > 0 {
				otherHasKey = true
			}
			if !otherHasKey {
				writeErr(w, http.StatusBadRequest, "cannot remove last usable SSH key while password authentication is disabled")
				return
			}
		}
	}
	next := make([]string, 0, len(keys)-1)
	next = append(next, keys[:idx]...)
	next = append(next, keys[idx+1:]...)
	if err := writeAuthorizedKeysFor(acct, next); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": acct, "count": len(next)})
}

// --- Scheduled Tasks (BusyBox crond: /etc/cron/crontabs/root) ---

const (
	rootCrontabPath    = "/etc/cron/crontabs/root"
	defaultScriptsDir  = "/etc/netbee/scripts"
	maxCronScriptBytes = 16384
	systemLogrotateJob = "0 * * * * /usr/sbin/logrotate -s /run/logrotate.status /etc/logrotate.conf >/dev/null 2>&1"
)

type CronActionSpec struct {
	Action      string `json:"action"`
	Description string `json:"description"`
	NeedsTarget bool   `json:"needs_target"`
}

var SupportedCronActions = []CronActionSpec{
	{"custom_script", "Run a custom POSIX shell script", false},
	{"wan_reconnect", "Reconnect WAN (renew DHCP or redial PPPoE/ONT)", false},
	{"firewall_reload", "Reload nftables firewall ruleset", false},
	{"sqm_start", "Enable/restart SQM CAKE traffic shaping", false},
	{"sqm_stop", "Stop SQM CAKE and re-enable gigabit flow offload", false},
	{"logs_rotate", "Force immediate RAM syslog rotation", false},
	{"conntrack_flush", "Flush active NAT/conntrack session table", false},
	{"service_restart", "Restart a specific managed service (set target)", true},
	{"reboot", "Reboot the router cleanly", false},
}

var cronControllableServices = map[string]string{
	"adguardhome": "/etc/init.d/S85adguardhome",
	"chronyd":     "/etc/init.d/S49chronyd",
	"dhcpcd":      "/etc/init.d/S41dhcpcd",
	"dropbear":    "/etc/init.d/S50dropbear",
	"radvd":       "/etc/init.d/S50radvd",
	"vnstatd":     "/etc/init.d/S86vnstatd",
	"sqm":         "/etc/init.d/S45sqm",
	"nftables":    "/etc/init.d/S35nftables",
	"nft-offload": "/etc/init.d/S42nft-offload",
}

func validateCronField(tok string, minVal, maxVal int) error {
	for _, part := range strings.Split(tok, ",") {
		if part == "" {
			return fmt.Errorf("empty cron list element")
		}
		base, stepStr, hasStep := strings.Cut(part, "/")
		if hasStep {
			step, err := strconv.Atoi(stepStr)
			if err != nil || step < 1 || step > maxVal {
				return fmt.Errorf("invalid cron step %q", stepStr)
			}
		}
		if base == "*" {
			continue
		}
		if startStr, endStr, isRange := strings.Cut(base, "-"); isRange {
			a, errA := strconv.Atoi(startStr)
			b, errB := strconv.Atoi(endStr)
			if errA != nil || errB != nil || a < minVal || b > maxVal || a > b {
				return fmt.Errorf("invalid cron range %q", base)
			}
			continue
		}
		n, err := strconv.Atoi(base)
		if err != nil || n < minVal || n > maxVal {
			return fmt.Errorf("cron value %q out of bounds (%d..%d)", base, minVal, maxVal)
		}
	}
	return nil
}

// ValidateCronSchedule strictly validates a standard 5-field cron expression ("min hour dom month dow").
func ValidateCronSchedule(expr string) error {
	if strings.ContainsAny(expr, "\n\r\x00#;") {
		return fmt.Errorf("cron schedule contains forbidden characters")
	}
	fields := strings.Fields(expr)
	if len(fields) != 5 {
		return fmt.Errorf("cron schedule must have exactly 5 fields (minute hour day month weekday)")
	}
	bounds := [5][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}}
	for i, f := range fields {
		if err := validateCronField(f, bounds[i][0], bounds[i][1]); err != nil {
			return err
		}
	}
	return nil
}

// ResolveCronActionCommand maps a whitelisted router action to a fixed, injection-free command string.
func ResolveCronActionCommand(action, target string) (string, error) {
	switch action {
	case "reboot":
		return "/sbin/reboot", nil
	case "wan_reconnect":
		return `/bin/sh -c '. /etc/netbee/netif.env 2>/dev/null; if [ "$WAN_MODE" = "pppoe" ] || [ "$WAN_MODE" = "ont_vlan" ]; then killall pppd 2>/dev/null; sleep 1; ifup -f "${WAN_IF:-eth1}"; elif [ "$WAN_MODE" = "static" ]; then ifdown -f "${WAN_IF:-eth1}" 2>/dev/null; ifup -f "${WAN_IF:-eth1}"; else /etc/init.d/S41dhcpcd restart; fi'`, nil
	case "firewall_reload":
		return "/bin/sh -c '([ -x /etc/init.d/S35nftables ] && /etc/init.d/S35nftables reload || /etc/init.d/K35nftables reload) && if [ -x /etc/init.d/S42nft-offload ] && ! grep -q \"^ENABLED=1\" /etc/netbee/sqm.conf 2>/dev/null && [ ! -d /sys/class/net/wg1 ]; then /etc/init.d/S42nft-offload start; fi'", nil
	case "sqm_start":
		return "/usr/sbin/netbee-sqm restart --force", nil
	case "sqm_stop":
		return "/bin/sh -c '/usr/sbin/netbee-sqm stop && if [ -x /etc/init.d/S42nft-offload ] && [ ! -d /sys/class/net/wg1 ]; then /etc/init.d/S42nft-offload start; fi'", nil
	case "logs_rotate":
		return "/usr/sbin/logrotate -f -s /run/logrotate.status /etc/logrotate.conf", nil
	case "conntrack_flush":
		return "/usr/sbin/conntrack -F", nil
	case "service_restart":
		script, ok := cronControllableServices[target]
		if !ok {
			return "", fmt.Errorf("unsupported service target %q for service_restart", target)
		}
		kScript := sys.DisabledInitPath(script)
		return fmt.Sprintf("/bin/sh -c '[ -x %s ] && %s restart || %s restart'", script, script, kScript), nil
	default:
		return "", fmt.Errorf("unsupported cron action %q", action)
	}
}

func normalizeAndValidateCronScript(raw string) (string, error) {
	if strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("custom script contains invalid NUL bytes")
	}
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	norm = strings.ReplaceAll(norm, "\r", "\n")
	if strings.TrimSpace(norm) == "" {
		return "", fmt.Errorf("custom script cannot be empty")
	}
	if len(norm) > maxCronScriptBytes {
		return "", fmt.Errorf("custom script exceeds %d byte limit", maxCronScriptBytes)
	}
	if !strings.HasPrefix(norm, "#!") {
		norm = "#!/bin/sh\n" + norm
	}
	if !strings.HasSuffix(norm, "\n") {
		norm += "\n"
	}
	tmp, err := os.CreateTemp("", "netbee-cron-check-*.sh")
	if err != nil {
		return "", fmt.Errorf("failed to stage script syntax check: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.WriteString(norm); err != nil {
		_ = tmp.Close()
		return "", err
	}
	_ = tmp.Close()
	if res, err := sys.Run(5*time.Second, "/bin/sh", "-n", tmpPath); err != nil {
		msg := strings.TrimSpace(res.Stderr)
		if msg == "" {
			msg = err.Error()
		}
		msg = strings.ReplaceAll(msg, tmpPath, "script.sh")
		return "", fmt.Errorf("shell syntax error: %s", msg)
	}
	return norm, nil
}

func cronScriptPath(scriptsDir, id string) string {
	if scriptsDir == "" {
		scriptsDir = defaultScriptsDir
	}
	return filepath.Join(scriptsDir, id+".sh")
}

func ResolveCronJobCommand(job config.CronJob, scriptsDir string) (string, error) {
	if job.Action == "custom_script" {
		if job.ID == "" || !sys.ValidID(job.ID) {
			return "", fmt.Errorf("invalid cron job id")
		}
		return "/bin/sh " + cronScriptPath(scriptsDir, job.ID), nil
	}
	return ResolveCronActionCommand(job.Action, job.Target)
}

func validateCronJob(job *config.CronJob) error {
	if job.ID == "" || !sys.ValidID(job.ID) {
		return fmt.Errorf("invalid cron job id")
	}
	job.Name = strings.TrimSpace(job.Name)
	if job.Name == "" || len(job.Name) > 64 || !sys.ValidSafeString(job.Name) {
		return fmt.Errorf("invalid cron job name")
	}
	job.Schedule = strings.Join(strings.Fields(job.Schedule), " ")
	if err := ValidateCronSchedule(job.Schedule); err != nil {
		return err
	}
	if job.Action == "custom_script" {
		normScript, err := normalizeAndValidateCronScript(job.Script)
		if err != nil {
			return err
		}
		job.Script = normScript
		job.Target = ""
		return nil
	}
	job.Script = ""
	if _, err := ResolveCronActionCommand(job.Action, job.Target); err != nil {
		return err
	}
	if job.Action != "service_restart" {
		job.Target = ""
	}
	return nil
}

// RenderRootCrontab generates /etc/cron/crontabs/root preserving the mandatory hourly RAM logrotate safeguard.
func RenderRootCrontab(jobs []config.CronJob) (string, error) {
	return RenderRootCrontabWithScriptsDir(jobs, defaultScriptsDir)
}

// RenderRootCrontabWithScriptsDir renders crontab entries pointing custom_script jobs to scriptsDir.
func RenderRootCrontabWithScriptsDir(jobs []config.CronJob, scriptsDir string) (string, error) {
	var b strings.Builder
	b.WriteString("# Managed by NetBee OS (netbeed) - Periodic maintenance & user schedules\n")
	b.WriteString(systemLogrotateJob + "\n")
	for _, j := range jobs {
		if err := validateCronJob(&j); err != nil {
			return "", err
		}
		if !j.Enabled {
			continue
		}
		cmd, err := ResolveCronJobCommand(j, scriptsDir)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "# [%s] %s\n%s %s >/dev/null 2>&1\n", j.ID, j.Name, j.Schedule, cmd)
	}
	return b.String(), nil
}

func (s *Server) crontabPath() string {
	if s.Cfg.CrontabPath != "" {
		return s.Cfg.CrontabPath
	}
	return rootCrontabPath
}

func (s *Server) cronScriptsDir() string {
	if s.Cfg.CronScriptsDir != "" {
		return s.Cfg.CronScriptsDir
	}
	if s.Cfg.CrontabPath != "" && s.Cfg.CrontabPath != rootCrontabPath {
		return filepath.Join(filepath.Dir(s.Cfg.CrontabPath), "scripts")
	}
	return defaultScriptsDir
}

func (s *Server) syncCronScripts(jobs []config.CronJob) error {
	dir := s.cronScriptsDir()
	keep := make(map[string]bool)
	hasCustom := false
	for _, j := range jobs {
		if j.Action == "custom_script" && sys.ValidID(j.ID) {
			hasCustom = true
			keep[j.ID+".sh"] = true
		}
	}
	if hasCustom {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		for _, j := range jobs {
			if j.Action != "custom_script" || !sys.ValidID(j.ID) {
				continue
			}
			if err := config.AtomicWriteFile(cronScriptPath(dir, j.ID), []byte(j.Script), 0700); err != nil {
				return err
			}
		}
	}
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".sh") && !keep[e.Name()] {
				_ = os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
	return nil
}

func (s *Server) syncRootCrontab(jobs []config.CronJob) error {
	if err := s.syncCronScripts(jobs); err != nil {
		return err
	}
	rendered, err := RenderRootCrontabWithScriptsDir(jobs, s.cronScriptsDir())
	if err != nil {
		return err
	}
	if err := config.AtomicWriteFile(s.crontabPath(), []byte(rendered), 0600); err != nil {
		return err
	}
	if crondInit, _, found := sys.ResolveServiceInitScript("/etc/init.d/S50crond"); found {
		_, _ = sys.Run(5*time.Second, crondInit, "reload")
	}
	return nil
}

func (s *Server) handleGetCron(w http.ResponseWriter, r *http.Request) {
	crondRunning := false
	if _, err := sys.Run(2*time.Second, "pidof", "crond"); err == nil {
		crondRunning = true
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"crond_running":     crondRunning,
		"system_jobs":       []string{systemLogrotateJob},
		"jobs":              s.Store.Get().CronJobs,
		"supported_actions": SupportedCronActions,
	})
}

func (s *Server) handleAddCron(w http.ResponseWriter, r *http.Request) {
	var job config.CronJob
	if err := decodeJSON(r, &job); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if job.ID == "" {
		job.ID = fmt.Sprintf("cron%d", time.Now().UnixMilli())
	}
	if err := validateCronJob(&job); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var allJobs []config.CronJob
	if err := s.Store.Update(func(st *config.State) error {
		if len(st.CronJobs) >= 32 {
			return fmt.Errorf("maximum of 32 scheduled jobs reached")
		}
		for _, existing := range st.CronJobs {
			if existing.ID == job.ID {
				return fmt.Errorf("duplicate cron job id: %s", job.ID)
			}
		}
		st.CronJobs = append(st.CronJobs, job)
		allJobs = append([]config.CronJob{}, st.CronJobs...)
		return nil
	}); err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "duplicate") {
			status = http.StatusConflict
		}
		writeErr(w, status, err.Error())
		return
	}
	if err := s.syncRootCrontab(allJobs); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "job": job})
}

func (s *Server) handleUpdateCron(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var job config.CronJob
	if err := decodeJSON(r, &job); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	job.ID = id
	if err := validateCronJob(&job); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	found := false
	var allJobs []config.CronJob
	if err := s.Store.Update(func(st *config.State) error {
		for i, existing := range st.CronJobs {
			if existing.ID == id {
				st.CronJobs[i] = job
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("cron job not found")
		}
		allJobs = append([]config.CronJob{}, st.CronJobs...)
		return nil
	}); err != nil {
		if !found {
			writeErr(w, http.StatusNotFound, "cron job not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.syncRootCrontab(allJobs); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": job})
}

func (s *Server) handleDelCron(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	found := false
	var allJobs []config.CronJob
	if err := s.Store.Update(func(st *config.State) error {
		next := make([]config.CronJob, 0, len(st.CronJobs))
		for _, item := range st.CronJobs {
			if item.ID == id {
				found = true
				continue
			}
			next = append(next, item)
		}
		if !found {
			return fmt.Errorf("cron job not found")
		}
		st.CronJobs = next
		allJobs = append([]config.CronJob{}, st.CronJobs...)
		return nil
	}); err != nil {
		if !found {
			writeErr(w, http.StatusNotFound, "cron job not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.syncRootCrontab(allJobs); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleRunCron(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" || !sys.ValidID(id) {
		writeErr(w, http.StatusBadRequest, "invalid cron job id")
		return
	}
	var targetJob *config.CronJob
	for _, item := range s.Store.Get().CronJobs {
		if item.ID == id {
			cp := item
			targetJob = &cp
			break
		}
	}
	if targetJob == nil {
		writeErr(w, http.StatusNotFound, "cron job not found")
		return
	}
	if targetJob.Action == "reboot" {
		writeErr(w, http.StatusBadRequest, "reboot tasks cannot be test-run here; use Device Power to reboot")
		return
	}
	if targetJob.Action == "custom_script" {
		if err := s.syncCronScripts(s.Store.Get().CronJobs); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	cmd, err := ResolveCronJobCommand(*targetJob, s.cronScriptsDir())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	start := time.Now()
	var res sys.CmdResult
	var runErr error
	if targetJob.Action == "custom_script" {
		res, runErr = sys.Run(30*time.Second, "/bin/sh", cronScriptPath(s.cronScriptsDir(), targetJob.ID))
	} else {
		res, runErr = sys.Run(30*time.Second, "/bin/sh", "-c", cmd)
	}
	durMs := time.Since(start).Milliseconds()

	combined := strings.TrimSpace(res.Stdout)
	if se := strings.TrimSpace(res.Stderr); se != "" {
		if combined != "" {
			combined += "\n"
		}
		combined += se
	}
	if len(combined) > 8192 {
		combined = combined[:8192] + "\n... (output truncated)"
	}

	exitCode := res.ExitCode
	if runErr != nil && exitCode == 0 {
		exitCode = 1
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          runErr == nil,
		"job_id":      targetJob.ID,
		"job_name":    targetJob.Name,
		"exit_code":   exitCode,
		"duration_ms": durMs,
		"output":      combined,
	})
}

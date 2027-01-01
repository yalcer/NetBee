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
	"strconv"
	"strings"
	"time"

	"github.com/yalcer/netbee/netbeed/internal/config"
	"github.com/yalcer/netbee/netbeed/internal/sys"
)

var (
	uiNftDropInPath     = "/etc/nftables.d/10-ui-rules.nft"
	customNftDropInPath = "/etc/nftables.d/00-custom.nft"
)

var allowedICMPTypesV4 = map[string]bool{
	"echo-request":            true,
	"echo-reply":              true,
	"destination-unreachable": true,
	"time-exceeded":           true,
	"parameter-problem":       true,
}

var allowedICMPTypesV6 = map[string]bool{
	"echo-request":            true,
	"echo-reply":              true,
	"destination-unreachable": true,
	"packet-too-big":          true,
	"time-exceeded":           true,
	"parameter-problem":       true,
	"nd-router-solicit":       true,
	"nd-router-advert":        true,
	"nd-neighbor-solicit":     true,
	"nd-neighbor-advert":      true,
}

var allowedDSCPValues = map[string]bool{
	"cs0": true, "cs1": true, "cs2": true, "cs3": true,
	"cs4": true, "cs5": true, "cs6": true, "cs7": true,
	"ef": true, "va": true,
	"af11": true, "af12": true, "af13": true,
	"af21": true, "af22": true, "af23": true,
	"af31": true, "af32": true, "af33": true,
	"af41": true, "af42": true, "af43": true,
}

var canonicalWeekdays = map[string]string{
	"mon": "Monday", "monday": "Monday",
	"tue": "Tuesday", "tuesday": "Tuesday",
	"wed": "Wednesday", "wednesday": "Wednesday",
	"thu": "Thursday", "thursday": "Thursday",
	"fri": "Friday", "friday": "Friday",
	"sat": "Saturday", "saturday": "Saturday",
	"sun": "Sunday", "sunday": "Sunday",
}

func normalizeWeekdays(days []string) ([]string, bool) {
	if len(days) == 0 {
		return nil, true
	}
	seen := map[string]bool{}
	var out []string
	for _, d := range days {
		canon, ok := canonicalWeekdays[strings.ToLower(strings.TrimSpace(d))]
		if !ok {
			return nil, false
		}
		if !seen[canon] {
			seen[canon] = true
			out = append(out, canon)
		}
	}
	return out, len(out) > 0
}

func isIPv6Addr(s string) bool {
	if ip := net.ParseIP(s); ip != nil {
		return ip.To4() == nil
	}
	if ip, _, err := net.ParseCIDR(s); err == nil {
		return ip.To4() == nil
	}
	return false
}

func parseFirewallAddrSpec(raw string) ([]string, bool, bool) {
	parts := strings.Split(raw, ",")
	var items []string
	v4Count := 0
	v6Count := 0
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !sys.ValidIPOrCIDR(p) {
			return nil, false, false
		}
		if isIPv6Addr(p) {
			v6Count++
		} else {
			v4Count++
		}
		items = append(items, p)
	}
	if len(items) == 0 || len(items) > 32 || (v4Count > 0 && v6Count > 0) {
		return nil, false, false
	}
	return items, v6Count > 0, true
}

func parseFirewallPortSpec(raw string) ([]string, bool) {
	parts := strings.Split(raw, ",")
	var items []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !sys.ValidPortSpec(p) {
			return nil, false
		}
		items = append(items, p)
	}
	if len(items) == 0 || len(items) > 32 {
		return nil, false
	}
	return items, true
}

func formatNftSetOrSingle(items []string) string {
	if len(items) == 1 {
		return items[0]
	}
	return "{ " + strings.Join(items, ", ") + " }"
}

func formatNftQuotedSetOrSingle(items []string) string {
	quoted := make([]string, len(items))
	for i, it := range items {
		quoted[i] = fmt.Sprintf("%q", it)
	}
	if len(quoted) == 1 {
		return quoted[0]
	}
	return "{ " + strings.Join(quoted, ", ") + " }"
}

// RenderCustomNFT preserves backward compatibility for callers passing a LAN IP string.
func RenderCustomNFT(fw config.FirewallState, lanIP string) string {
	if lanIP == "" {
		lanIP = "192.168.10.1"
	}
	return RenderCustomNFTForLAN(fw, config.LANState{
		Interface: "eth0",
		IP:        lanIP,
		Netmask:   "255.255.255.0",
	})
}

// RenderCustomNFTForLAN generates /etc/nftables.d/10-ui-rules.nft targeting custom_input, custom_forward,
// and netbee_nat (including optional NAT Loopback / Hairpin NAT, time schedules, MAC/source-port matchers, and DSCP tagging).
func RenderCustomNFTForLAN(fw config.FirewallState, lan config.LANState) string {
	lanIP := lan.IP
	if lanIP == "" || !sys.ValidIPv4(lanIP) {
		lanIP = "192.168.10.1"
	}
	lanMask := lan.Netmask
	if lanMask == "" || !sys.ValidIPv4Netmask(lanMask) {
		lanMask = "255.255.255.0"
	}
	lanSubnet := lanCIDR(config.LANState{IP: lanIP, Netmask: lanMask})

	var b strings.Builder
	b.WriteString("# Managed by NetBeeRF (netbeed) - Custom Rules, DNAT & Toggles\n")

	if fw.ExposeWireGuard && sys.ValidPort(fw.WireGuardPort) {
		fmt.Fprintf(&b, "add rule inet netbee_fw custom_input iifname $WAN_IFS udp dport %d accept comment \"Allow-WireGuard-WAN\"\n", fw.WireGuardPort)
	}

	if fw.BlockWANPing {
		b.WriteString("add rule inet netbee_fw custom_input iifname $WAN_IFS icmp type echo-request drop\n")
		b.WriteString("add rule inet netbee_fw custom_input iifname $WAN_IFS icmpv6 type echo-request drop\n")
	}

	if fw.TransparentDNS {
		fmt.Fprintf(&b, "add rule ip netbee_nat prerouting iifname $LAN_IF ip daddr != %s udp dport 53 redirect to :53\n", lanIP)
		fmt.Fprintf(&b, "add rule ip netbee_nat prerouting iifname $LAN_IF ip daddr != %s tcp dport 53 redirect to :53\n", lanIP)
		b.WriteString("add rule inet netbee_fw custom_forward iifname $LAN_IF oifname $WAN_IFS meta nfproto ipv6 udp dport 53 drop comment \"nb-transparent-dns-v6\"\n")
		b.WriteString("add rule inet netbee_fw custom_forward iifname $LAN_IF oifname $WAN_IFS meta nfproto ipv6 tcp dport 53 drop comment \"nb-transparent-dns-v6\"\n")
		b.WriteString("add rule inet netbee_fw custom_forward iifname $LAN_IF oifname $WAN_IFS tcp dport 853 drop comment \"nb-transparent-dns-dot\"\n")
		b.WriteString("add rule inet netbee_fw custom_forward iifname $LAN_IF oifname $WAN_IFS udp dport 853 drop comment \"nb-transparent-dns-dot\"\n")
	}

	for _, pf := range fw.PortForwards {
		if !pf.Enabled {
			continue
		}
		protos := []string{pf.Protocol}
		if pf.Protocol == "both" {
			protos = []string{"tcp", "udp"}
		}
		for _, proto := range protos {
			src := ""
			if pf.SourceCIDR != "" {
				src = fmt.Sprintf("ip saddr %s ", pf.SourceCIDR)
			}
			targetPortSpec := pf.ExtPort
			dnatTarget := pf.IntIP
			if pf.IntPort > 0 {
				targetPortSpec = fmt.Sprintf("%d", pf.IntPort)
				dnatTarget = fmt.Sprintf("%s:%d", pf.IntIP, pf.IntPort)
			}
			fmt.Fprintf(&b, "add rule ip netbee_nat prerouting iifname $WAN_IFS %s%s dport %s dnat to %s\n",
				src, proto, pf.ExtPort, dnatTarget)
			fmt.Fprintf(&b, "add rule inet netbee_fw custom_forward iifname $WAN_IFS %sip daddr %s %s dport %s accept\n",
				src, pf.IntIP, proto, targetPortSpec)

			if pf.NATLoopback {
				fmt.Fprintf(&b, "add rule ip netbee_nat prerouting iifname $LAN_IF fib daddr type local ip daddr != %s ip daddr != 127.0.0.0/8 %s dport %s dnat to %s\n",
					lanIP, proto, pf.ExtPort, dnatTarget)
				fmt.Fprintf(&b, "add rule inet netbee_fw custom_forward iifname $LAN_IF oifname $LAN_IF ip daddr %s %s dport %s accept\n",
					pf.IntIP, proto, targetPortSpec)
				fmt.Fprintf(&b, "add rule ip netbee_nat postrouting oifname $LAN_IF ip saddr %s ip daddr %s %s dport %s masquerade\n",
					lanSubnet, pf.IntIP, proto, targetPortSpec)
			}
		}
	}

	for _, rule := range fw.CustomRules {
		if !rule.Enabled {
			continue
		}
		var targetChains []string
		switch rule.Chain {
		case "forward":
			targetChains = []string{"custom_forward"}
		case "output":
			targetChains = []string{"custom_output"}
		case "outbound":
			targetChains = []string{"custom_forward", "custom_output"}
		default:
			targetChains = []string{"custom_input"}
		}
		var parts []string
		if rule.InIface != "" && (rule.Chain == "input" || rule.Chain == "forward") {
			parts = append(parts, fmt.Sprintf("iifname %q", rule.InIface))
		}
		if rule.OutIface != "" && (rule.Chain == "forward" || rule.Chain == "output" || rule.Chain == "outbound") {
			parts = append(parts, fmt.Sprintf("oifname %q", rule.OutIface))
		}
		if rule.SrcMAC != "" && (rule.Chain == "input" || rule.Chain == "forward") {
			if macs, ok := sys.ValidMACSpec(rule.SrcMAC); ok {
				parts = append(parts, fmt.Sprintf("ether saddr %s", formatNftSetOrSingle(macs)))
			}
		}
		v4 := false
		v6 := false
		if rule.SrcAddr != "" {
			if srcItems, isV6, ok := parseFirewallAddrSpec(rule.SrcAddr); ok {
				if isV6 {
					v6 = true
					parts = append(parts, fmt.Sprintf("ip6 saddr %s", formatNftSetOrSingle(srcItems)))
				} else {
					v4 = true
					parts = append(parts, fmt.Sprintf("ip saddr %s", formatNftSetOrSingle(srcItems)))
				}
			}
		}
		if rule.DstAddr != "" {
			if dstItems, isV6, ok := parseFirewallAddrSpec(rule.DstAddr); ok {
				if isV6 {
					v6 = true
					parts = append(parts, fmt.Sprintf("ip6 daddr %s", formatNftSetOrSingle(dstItems)))
				} else {
					v4 = true
					parts = append(parts, fmt.Sprintf("ip daddr %s", formatNftSetOrSingle(dstItems)))
				}
			}
		}
		switch rule.Protocol {
		case "tcp", "udp":
			hasPortExpr := false
			if rule.SrcPort != "" {
				if sportItems, ok := parseFirewallPortSpec(rule.SrcPort); ok {
					parts = append(parts, fmt.Sprintf("%s sport %s", rule.Protocol, formatNftSetOrSingle(sportItems)))
					hasPortExpr = true
				}
			}
			if rule.DstPort != "" {
				if dportItems, ok := parseFirewallPortSpec(rule.DstPort); ok {
					parts = append(parts, fmt.Sprintf("%s dport %s", rule.Protocol, formatNftSetOrSingle(dportItems)))
					hasPortExpr = true
				}
			}
			if !hasPortExpr {
				parts = append(parts, fmt.Sprintf("meta l4proto %s", rule.Protocol))
			}
		case "tcp_udp":
			parts = append(parts, "meta l4proto { tcp, udp }")
			if rule.SrcPort != "" {
				if sportItems, ok := parseFirewallPortSpec(rule.SrcPort); ok {
					parts = append(parts, fmt.Sprintf("th sport %s", formatNftSetOrSingle(sportItems)))
				}
			}
			if rule.DstPort != "" {
				if dportItems, ok := parseFirewallPortSpec(rule.DstPort); ok {
					parts = append(parts, fmt.Sprintf("th dport %s", formatNftSetOrSingle(dportItems)))
				}
			}
		case "icmpv6":
			v6 = true
			parts = append(parts, "ip6 nexthdr icmpv6")
			if rule.ICMPType != "" && allowedICMPTypesV6[rule.ICMPType] {
				parts = append(parts, fmt.Sprintf("icmpv6 type %s", rule.ICMPType))
			}
		case "icmp":
			if v6 {
				parts = append(parts, "ip6 nexthdr icmpv6")
				if rule.ICMPType != "" && allowedICMPTypesV6[rule.ICMPType] {
					parts = append(parts, fmt.Sprintf("icmpv6 type %s", rule.ICMPType))
				}
			} else {
				v4 = true
				parts = append(parts, "ip protocol icmp")
				if rule.ICMPType != "" && allowedICMPTypesV4[rule.ICMPType] {
					parts = append(parts, fmt.Sprintf("icmp type %s", rule.ICMPType))
				}
			}
		}

		hasSchedule := false
		if len(rule.Weekdays) > 0 {
			if days, ok := normalizeWeekdays(rule.Weekdays); ok && len(days) < 7 {
				parts = append(parts, fmt.Sprintf("meta day %s", formatNftQuotedSetOrSingle(days)))
				hasSchedule = true
			}
		}
		if rule.StartTime != "" && rule.StopTime != "" && sys.ValidTimeHHMM(rule.StartTime) && sys.ValidTimeHHMM(rule.StopTime) {
			parts = append(parts, fmt.Sprintf("meta hour %q-%q", rule.StartTime, rule.StopTime))
			hasSchedule = true
		}
		// Keep flows of devices subject to scheduled forward rules out of @fastpath
		// so bedtime/schedule transitions take effect immediately on established sessions.
		if hasSchedule && (rule.Chain == "forward" || rule.Chain == "outbound") && (rule.Action == "drop" || rule.Action == "reject") {
			if macs, ok := sys.ValidMACSpec(rule.SrcMAC); ok {
				fmt.Fprintf(&b, "add rule inet netbee_fw custom_forward ether saddr %s meta mark set meta mark | 0x80 comment \"nb-no-offload:%s\"\n",
					formatNftSetOrSingle(macs), rule.ID)
			} else if srcItems, isV6Src, ok := parseFirewallAddrSpec(rule.SrcAddr); ok {
				fam := "ip"
				if isV6Src {
					fam = "ip6"
				}
				fmt.Fprintf(&b, "add rule inet netbee_fw custom_forward %s saddr %s meta mark set meta mark | 0x80 comment \"nb-no-offload:%s\"\n",
					fam, formatNftSetOrSingle(srcItems), rule.ID)
			}
		}

		suffix := []string{"counter"}
		if rule.Log {
			suffix = append(suffix, fmt.Sprintf(`limit rate 10/minute log prefix "netbee-%s: "`, rule.ID))
		}
		ruleComment := ""
		if rule.ID != "" {
			ruleComment = fmt.Sprintf(` comment "nb-rule:%s"`, rule.ID)
		}
		verdictFor := func(isV6Family bool) string {
			if rule.Action != "reject" {
				return rule.Action
			}
			switch {
			case rule.Protocol == "tcp":
				return "reject with tcp reset"
			case isV6Family:
				return "reject with icmpv6 type port-unreachable"
			case v4:
				return "reject with icmp type port-unreachable"
			default:
				return "reject"
			}
		}

		dscp := strings.ToLower(strings.TrimSpace(rule.SetDSCP))
		if dscp != "" && allowedDSCPValues[dscp] {
			for _, chain := range targetChains {
				if v6 {
					line := append(append([]string{}, parts...), fmt.Sprintf("ip6 dscp set %s", dscp))
					line = append(line, suffix...)
					line = append(line, verdictFor(true))
					fmt.Fprintf(&b, "add rule inet netbee_fw %s %s%s\n", chain, strings.Join(line, " "), ruleComment)
				} else if v4 {
					line := append(append([]string{}, parts...), fmt.Sprintf("ip dscp set %s", dscp))
					line = append(line, suffix...)
					line = append(line, verdictFor(false))
					fmt.Fprintf(&b, "add rule inet netbee_fw %s %s%s\n", chain, strings.Join(line, " "), ruleComment)
				} else {
					line4 := append(append([]string{}, parts...), fmt.Sprintf("ip dscp set %s", dscp))
					line4 = append(line4, suffix...)
					line4 = append(line4, verdictFor(false))
					fmt.Fprintf(&b, "add rule inet netbee_fw %s %s%s\n", chain, strings.Join(line4, " "), ruleComment)

					line6 := append(append([]string{}, parts...), fmt.Sprintf("ip6 dscp set %s", dscp))
					line6 = append(line6, suffix...)
					line6 = append(line6, verdictFor(true))
					fmt.Fprintf(&b, "add rule inet netbee_fw %s %s%s\n", chain, strings.Join(line6, " "), ruleComment)
				}
			}
			continue
		}

		parts = append(parts, suffix...)
		parts = append(parts, verdictFor(v6))
		renderedLine := strings.Join(parts, " ")
		for _, chain := range targetChains {
			fmt.Fprintf(&b, "add rule inet netbee_fw %s %s%s\n", chain, renderedLine, ruleComment)
		}
	}

	return b.String()
}

func validateFirewallRule(r *config.FirewallRule) error {
	if r.ID == "" || !sys.ValidID(r.ID) {
		return fmt.Errorf("invalid rule id")
	}
	switch r.Chain {
	case "input", "forward", "output", "outbound":
	default:
		return fmt.Errorf("chain must be input, forward, output, or outbound")
	}
	if r.Chain == "input" && r.OutIface != "" {
		return fmt.Errorf("out_iface is only valid on forward, output, or outbound chains")
	}
	if (r.Chain == "output" || r.Chain == "outbound") && r.InIface != "" {
		return fmt.Errorf("in_iface is not valid on output/outbound chains; use forward for LAN ingress interface rules")
	}
	if (r.Chain == "output" || r.Chain == "outbound") && r.SrcMAC != "" {
		return fmt.Errorf("src_mac is not valid on output/outbound chains; use forward for LAN client MAC rules")
	}
	if r.Action != "accept" && r.Action != "drop" && r.Action != "reject" {
		return fmt.Errorf("action must be accept, drop, or reject")
	}
	if r.Protocol == "both" || r.Protocol == "tcp+udp" {
		r.Protocol = "tcp_udp"
	}
	if r.Protocol != "tcp" && r.Protocol != "udp" && r.Protocol != "tcp_udp" && r.Protocol != "icmp" && r.Protocol != "icmpv6" && r.Protocol != "any" {
		return fmt.Errorf("protocol must be tcp, udp, tcp_udp, icmp, icmpv6, or any")
	}
	if r.InIface != "" && !sys.ValidIface(r.InIface) {
		return fmt.Errorf("invalid in_iface")
	}
	if r.OutIface != "" && !sys.ValidIface(r.OutIface) {
		return fmt.Errorf("invalid out_iface")
	}
	if r.SrcMAC != "" {
		macs, ok := sys.ValidMACSpec(r.SrcMAC)
		if !ok {
			return fmt.Errorf("invalid src_mac (expected 1..32 MAC addresses AA:BB:CC:DD:EE:FF)")
		}
		r.SrcMAC = strings.Join(macs, ",")
	}
	var srcV6, dstV6 bool
	if r.SrcAddr != "" {
		_, isV6, ok := parseFirewallAddrSpec(r.SrcAddr)
		if !ok {
			return fmt.Errorf("invalid src_addr")
		}
		srcV6 = isV6
	}
	if r.DstAddr != "" {
		_, isV6, ok := parseFirewallAddrSpec(r.DstAddr)
		if !ok {
			return fmt.Errorf("invalid dst_addr")
		}
		dstV6 = isV6
	}
	if r.SrcAddr != "" && r.DstAddr != "" && srcV6 != dstV6 {
		return fmt.Errorf("src_addr and dst_addr must use the same IP family")
	}
	if r.Protocol == "icmpv6" && ((r.SrcAddr != "" && !srcV6) || (r.DstAddr != "" && !dstV6)) {
		return fmt.Errorf("icmpv6 protocol cannot be combined with IPv4 addresses")
	}
	if r.SrcPort != "" {
		if r.Protocol != "tcp" && r.Protocol != "udp" && r.Protocol != "tcp_udp" {
			return fmt.Errorf("src_port requires protocol tcp, udp, or tcp_udp")
		}
		if _, ok := parseFirewallPortSpec(r.SrcPort); !ok {
			return fmt.Errorf("invalid src_port")
		}
	}
	if r.DstPort != "" {
		if r.Protocol != "tcp" && r.Protocol != "udp" && r.Protocol != "tcp_udp" {
			return fmt.Errorf("dst_port requires protocol tcp, udp, or tcp_udp")
		}
		if _, ok := parseFirewallPortSpec(r.DstPort); !ok {
			return fmt.Errorf("invalid dst_port")
		}
	}
	r.ICMPType = strings.ToLower(strings.TrimSpace(r.ICMPType))
	if r.ICMPType != "" {
		switch r.Protocol {
		case "icmp":
			if !allowedICMPTypesV4[r.ICMPType] {
				return fmt.Errorf("unsupported icmp_type: %s", r.ICMPType)
			}
		case "icmpv6":
			if !allowedICMPTypesV6[r.ICMPType] {
				return fmt.Errorf("unsupported icmpv6 icmp_type: %s", r.ICMPType)
			}
		default:
			return fmt.Errorf("icmp_type requires protocol icmp or icmpv6")
		}
	}
	r.SetDSCP = strings.ToLower(strings.TrimSpace(r.SetDSCP))
	if r.SetDSCP != "" && !allowedDSCPValues[r.SetDSCP] {
		return fmt.Errorf("unsupported set_dscp value: %s", r.SetDSCP)
	}
	if len(r.Weekdays) > 0 {
		canon, ok := normalizeWeekdays(r.Weekdays)
		if !ok {
			return fmt.Errorf("invalid weekdays value")
		}
		r.Weekdays = canon
	}
	r.StartTime = strings.TrimSpace(r.StartTime)
	r.StopTime = strings.TrimSpace(r.StopTime)
	if (r.StartTime != "") != (r.StopTime != "") {
		return fmt.Errorf("both start_time and stop_time must be provided together")
	}
	if r.StartTime != "" {
		if !sys.ValidTimeHHMM(r.StartTime) || !sys.ValidTimeHHMM(r.StopTime) || r.StartTime == r.StopTime {
			return fmt.Errorf("invalid time schedule (expected distinct HH:MM values in 24h format)")
		}
	}
	return nil
}

func validatePortForward(pf config.PortForward) error {
	if pf.ID == "" || !sys.ValidID(pf.ID) {
		return fmt.Errorf("invalid port-forward id")
	}
	if pf.Protocol != "tcp" && pf.Protocol != "udp" && pf.Protocol != "both" {
		return fmt.Errorf("protocol must be tcp, udp, or both")
	}
	if !sys.ValidPortSpec(pf.ExtPort) {
		return fmt.Errorf("invalid ext_port")
	}
	if !sys.ValidIPv4(pf.IntIP) {
		return fmt.Errorf("invalid int_ip (IPv4 required)")
	}
	if pf.IntPort != 0 && !sys.ValidPort(pf.IntPort) {
		return fmt.Errorf("invalid int_port (use 0 to preserve external port/range, or 1..65535)")
	}
	if strings.Contains(pf.ExtPort, "-") && pf.IntPort != 0 {
		return fmt.Errorf("int_port must be 0 when ext_port is a port range")
	}
	if pf.SourceCIDR != "" && (!sys.ValidIPOrCIDR(pf.SourceCIDR) || isIPv6Addr(pf.SourceCIDR)) {
		return fmt.Errorf("invalid source_cidr (IPv4 CIDR required)")
	}
	return nil
}

func restoreFileSnapshot(path string, data []byte, readErr error, perm os.FileMode) {
	if readErr != nil {
		if os.IsNotExist(readErr) {
			_ = os.Remove(path)
		}
		return
	}
	_ = config.AtomicWriteFile(path, data, perm)
}

// reapplyFirewallAux restores auxiliary nftables hooks that an S35nftables reload
// wipes out (WireGuard client wg1 kill-switch, flowtable fastpath when SQM is off, and iperf3).
func (s *Server) reapplyFirewallAux(st config.State) {
	sqmOn := false
	if sqmRaw, err := os.ReadFile(s.sqmConfPath()); err == nil && ParseSQMConf(string(sqmRaw)).Enabled {
		sqmOn = true
	}
	if st.AnyWireGuardClientEnabled() {
		_ = applyWireGuardClients(st.EffectiveWireGuardClients(), st.LAN, st)
	} else if !sqmOn && st.Firewall.FlowOffload {
		_, _ = sys.RunInitScript(5*time.Second, "/etc/init.d/S42nft-offload", "start")
	}
	if s.iperfSrv != nil {
		s.iperfSrv.ReapplyFirewallRules()
	}
}

// reloadFirewallAndAuxLocked reloads /etc/nftables.conf and restores auxiliary rules.
// Caller must already hold s.fwMu.
func (s *Server) reloadFirewallAndAuxLocked(st config.State) error {
	if _, err := sys.RunInitScript(10*time.Second, "/etc/init.d/S35nftables", "reload"); err != nil {
		return err
	}
	s.reapplyFirewallAux(st)
	return nil
}

// reloadFirewallAndAux serializes /etc/nftables.conf reload and auxiliary rule reapplication under s.fwMu.
func (s *Server) reloadFirewallAndAux(st config.State) error {
	s.fwMu.Lock()
	defer s.fwMu.Unlock()
	return s.reloadFirewallAndAuxLocked(st)
}

// mutateAndApplyFirewall snapshots state & nft drop-in BEFORE mutating Store, validates via nft -c, and reloads.
func (s *Server) mutateAndApplyFirewall(reason string, mutate func(*config.FirewallState) error) error {
	return s.mutateAndApplyFirewallOpts(reason, true, mutate)
}

// mutateAndApplyFirewallNoRollback applies a validated atomic firewall mutation without arming
// the interactive UI confirmation rollback timer (used by unattended Waggle Actions).
func (s *Server) mutateAndApplyFirewallNoRollback(reason string, mutate func(*config.FirewallState) error) error {
	return s.mutateAndApplyFirewallOpts(reason, false, mutate)
}

func (s *Server) mutateAndApplyFirewallOpts(reason string, armRollback bool, mutate func(*config.FirewallState) error) error {
	s.fwMu.Lock()
	defer s.fwMu.Unlock()

	probe := s.Store.Get().Firewall
	if err := mutate(&probe); err != nil {
		return err
	}

	wasActive := s.Rollback.Status().Active
	prevStateData, prevStateErr := os.ReadFile(s.Cfg.StatePath)
	prevNftData, prevNftErr := os.ReadFile(uiNftDropInPath)

	abortAttempt := func() {
		restoreFileSnapshot(uiNftDropInPath, prevNftData, prevNftErr, 0644)
		restoreFileSnapshot(s.Cfg.StatePath, prevStateData, prevStateErr, 0600)
		_ = s.Store.Reload()
		if armRollback && !wasActive {
			// Disarm pending rollback cleanly without invoking onRevert synchronously under s.fwMu.
			s.Rollback.Confirm()
		}
	}

	if armRollback {
		files := []string{uiNftDropInPath, s.Cfg.StatePath}
		s.Rollback.Begin(reason, time.Duration(s.Cfg.RollbackSeconds)*time.Second, files, func() {
			_ = s.Store.Reload()
			_ = s.reloadFirewallAndAux(s.Store.Get())
		})
	}

	var fw config.FirewallState
	var lan config.LANState
	if err := s.Store.Update(func(st *config.State) error {
		if err := mutate(&st.Firewall); err != nil {
			return err
		}
		fw = st.Firewall
		lan = st.LAN
		return nil
	}); err != nil {
		abortAttempt()
		return err
	}

	rendered := RenderCustomNFTForLAN(fw, lan)
	if err := config.AtomicWriteFile(uiNftDropInPath, []byte(rendered), 0644); err != nil {
		abortAttempt()
		return err
	}
	if _, err := sys.Run(5*time.Second, "nft", "-c", "-f", "/etc/nftables.conf"); err != nil {
		abortAttempt()
		return fmt.Errorf("nftables validation failed: %w", err)
	}
	if err := s.reloadFirewallAndAuxLocked(s.Store.Get()); err != nil {
		abortAttempt()
		return err
	}
	flushBlockedConntrack(fw)
	return nil
}

// flushBlockedConntrack terminates active conntrack flows matching newly active
// drop/reject rules so established pings or TCP/UDP sessions stop immediately
// instead of bypassing custom chains via ct state established.
func flushBlockedConntrack(fw config.FirewallState) {
	seenDst := map[string]bool{}
	seenSrc := map[string]bool{}
	for _, rule := range fw.CustomRules {
		if !rule.Enabled || (rule.Action != "drop" && rule.Action != "reject") {
			continue
		}
		if rule.DstAddr != "" {
			if items, isV6, ok := parseFirewallAddrSpec(rule.DstAddr); ok {
				for _, addr := range items {
					if strings.Contains(addr, "/") || seenDst[addr] {
						continue
					}
					seenDst[addr] = true
					args := []string{"-D", "-d", addr}
					if isV6 {
						args = append([]string{"-f", "ipv6"}, args...)
					}
					_, _ = sys.Run(2*time.Second, "conntrack", args...)
				}
			}
		}
		if rule.SrcAddr != "" {
			if items, isV6, ok := parseFirewallAddrSpec(rule.SrcAddr); ok {
				for _, addr := range items {
					if strings.Contains(addr, "/") || seenSrc[addr] {
						continue
					}
					seenSrc[addr] = true
					args := []string{"-D", "-s", addr}
					if isV6 {
						args = append([]string{"-f", "ipv6"}, args...)
					}
					_, _ = sys.Run(2*time.Second, "conntrack", args...)
				}
			}
		}
	}
}

func isFlowOffloadActive() bool {
	_, err := sys.Run(2*time.Second, "nft", "list", "flowtable", "inet", "netbee_fw", "fastpath")
	return err == nil
}

func (s *Server) handleFirewallRuleset(w http.ResponseWriter, r *http.Request) {
	if strings.EqualFold(r.URL.Query().Get("format"), "text") {
		res, err := sys.Run(5*time.Second, "nft", "list", "ruleset")
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"format":  "text",
			"ruleset": res.Stdout,
		})
		return
	}
	res, err := sys.Run(5*time.Second, "nft", "-j", "list", "ruleset")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeValidatedRawJSON(w, http.StatusOK, []byte(res.Stdout), "{}")
}

type RuleHitCounter struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// ParseFirewallRuleCounters extracts per-rule packet/byte hit counts from `nft -j list table inet netbee_fw`.
// Rules tagged with comment "nb-rule:<id>" are aggregated across chains (e.g. outbound rules in custom_forward + custom_output).
func ParseFirewallRuleCounters(raw []byte) map[string]RuleHitCounter {
	out := make(map[string]RuleHitCounter)
	var doc struct {
		Nftables []struct {
			Rule *struct {
				Comment string            `json:"comment"`
				Expr    []json.RawMessage `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return out
	}
	for _, entry := range doc.Nftables {
		if entry.Rule == nil || !strings.HasPrefix(entry.Rule.Comment, "nb-rule:") {
			continue
		}
		ruleID := strings.TrimPrefix(entry.Rule.Comment, "nb-rule:")
		if ruleID == "" {
			continue
		}
		for _, rawExpr := range entry.Rule.Expr {
			var exprObj struct {
				Counter *struct {
					Packets uint64 `json:"packets"`
					Bytes   uint64 `json:"bytes"`
				} `json:"counter"`
			}
			if err := json.Unmarshal(rawExpr, &exprObj); err == nil && exprObj.Counter != nil {
				cur := out[ruleID]
				cur.Packets += exprObj.Counter.Packets
				cur.Bytes += exprObj.Counter.Bytes
				out[ruleID] = cur
				break
			}
		}
	}
	return out
}

func readLiveFirewallCounters() map[string]RuleHitCounter {
	res, err := sys.Run(3*time.Second, "nft", "-j", "list", "table", "inet", "netbee_fw")
	if err != nil {
		return map[string]RuleHitCounter{}
	}
	return ParseFirewallRuleCounters([]byte(res.Stdout))
}

func (s *Server) handleGetFirewallConfig(w http.ResponseWriter, r *http.Request) {
	fw := s.Store.Get().Firewall
	writeJSON(w, http.StatusOK, map[string]any{
		"config":         fw,
		"offload_active": isFlowOffloadActive(),
		"counters":       readLiveFirewallCounters(),
	})
}

func (s *Server) handleSetFirewallConfig(w http.ResponseWriter, r *http.Request) {
	var req config.FirewallState
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.WireGuardPort == 0 {
		req.WireGuardPort = 51820
	}
	if !sys.ValidPort(req.WireGuardPort) {
		writeErr(w, http.StatusBadRequest, "invalid wireguard_port")
		return
	}
	seenRules := map[string]bool{}
	for i := range req.CustomRules {
		if err := validateFirewallRule(&req.CustomRules[i]); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if seenRules[req.CustomRules[i].ID] {
			writeErr(w, http.StatusConflict, "duplicate rule id: "+req.CustomRules[i].ID)
			return
		}
		seenRules[req.CustomRules[i].ID] = true
	}
	seenPF := map[string]bool{}
	for _, pf := range req.PortForwards {
		if err := validatePortForward(pf); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if seenPF[pf.ID] {
			writeErr(w, http.StatusConflict, "duplicate port-forward id: "+pf.ID)
			return
		}
		seenPF[pf.ID] = true
	}

	if err := s.mutateAndApplyFirewall("Firewall configuration update", func(fw *config.FirewallState) error {
		if req.Aliases == nil {
			req.Aliases = fw.Aliases
		}
		*fw = req
		return nil
	}); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if cur := s.Store.Get(); cur.WireGuard.ListenPort != req.WireGuardPort {
		var updatedWG config.WireGuardState
		_ = s.Store.Update(func(st *config.State) error {
			st.WireGuard.ListenPort = req.WireGuardPort
			updatedWG = st.WireGuard
			return nil
		})
		if updatedWG.Enabled {
			_ = applyWireGuard(updatedWG)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pending_commit": s.Rollback.Status()})
}

func (s *Server) handlePatchFirewallToggles(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TransparentDNS  *bool `json:"transparent_dns"`
		ExposeWireGuard *bool `json:"expose_wireguard"`
		WireGuardPort   *int  `json:"wireguard_port"`
		FlowOffload     *bool `json:"flow_offload"`
		BlockWANPing    *bool `json:"block_wan_ping"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.WireGuardPort != nil && !sys.ValidPort(*req.WireGuardPort) {
		writeErr(w, http.StatusBadRequest, "invalid wireguard_port")
		return
	}
	if err := s.mutateAndApplyFirewall("Firewall toggle update", func(fw *config.FirewallState) error {
		if req.TransparentDNS != nil {
			fw.TransparentDNS = *req.TransparentDNS
		}
		if req.ExposeWireGuard != nil {
			fw.ExposeWireGuard = *req.ExposeWireGuard
		}
		if req.WireGuardPort != nil {
			fw.WireGuardPort = *req.WireGuardPort
		}
		if req.FlowOffload != nil {
			fw.FlowOffload = *req.FlowOffload
		}
		if req.BlockWANPing != nil {
			fw.BlockWANPing = *req.BlockWANPing
		}
		return nil
	}); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.WireGuardPort != nil {
		if cur := s.Store.Get(); cur.WireGuard.ListenPort != *req.WireGuardPort {
			var updatedWG config.WireGuardState
			_ = s.Store.Update(func(st *config.State) error {
				st.WireGuard.ListenPort = *req.WireGuardPort
				updatedWG = st.WireGuard
				return nil
			})
			if updatedWG.Enabled {
				_ = applyWireGuard(updatedWG)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": s.Store.Get().Firewall, "pending_commit": s.Rollback.Status()})
}

func (s *Server) handleAddFirewallRule(w http.ResponseWriter, r *http.Request) {
	var rule config.FirewallRule
	if err := decodeJSON(r, &rule); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if rule.ID == "" {
		rule.ID = fmt.Sprintf("r%d", time.Now().UnixMilli())
	}
	if err := validateFirewallRule(&rule); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	err := s.mutateAndApplyFirewall("Add firewall rule", func(fw *config.FirewallState) error {
		for _, existing := range fw.CustomRules {
			if existing.ID == rule.ID {
				return fmt.Errorf("duplicate rule id: %s", rule.ID)
			}
		}
		fw.CustomRules = append(fw.CustomRules, rule)
		return nil
	})
	if err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "duplicate") {
			status = http.StatusConflict
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "rule": rule, "pending_commit": s.Rollback.Status()})
}

func (s *Server) handleUpdateFirewallRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var rule config.FirewallRule
	if err := decodeJSON(r, &rule); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	rule.ID = id
	if err := validateFirewallRule(&rule); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	found := false
	err := s.mutateAndApplyFirewall("Update firewall rule", func(fw *config.FirewallState) error {
		found = false
		for i, existing := range fw.CustomRules {
			if existing.ID == id {
				fw.CustomRules[i] = rule
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("rule not found")
		}
		return nil
	})
	if err != nil {
		status := http.StatusBadRequest
		if !found {
			status = http.StatusNotFound
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rule": rule, "pending_commit": s.Rollback.Status()})
}

func (s *Server) handleDelFirewallRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	found := false
	err := s.mutateAndApplyFirewall("Delete firewall rule", func(fw *config.FirewallState) error {
		found = false
		next := make([]config.FirewallRule, 0, len(fw.CustomRules))
		for _, item := range fw.CustomRules {
			if item.ID == id {
				found = true
				continue
			}
			next = append(next, item)
		}
		if !found {
			return fmt.Errorf("rule not found")
		}
		fw.CustomRules = next
		return nil
	})
	if err != nil {
		status := http.StatusBadRequest
		if !found {
			status = http.StatusNotFound
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pending_commit": s.Rollback.Status()})
}

func (s *Server) handleAddPortForward(w http.ResponseWriter, r *http.Request) {
	var pf config.PortForward
	if err := decodeJSON(r, &pf); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if pf.ID == "" {
		pf.ID = fmt.Sprintf("pf%d", time.Now().UnixMilli())
	}
	if err := validatePortForward(pf); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	err := s.mutateAndApplyFirewall("Add port forward", func(fw *config.FirewallState) error {
		for _, existing := range fw.PortForwards {
			if existing.ID == pf.ID {
				return fmt.Errorf("duplicate port-forward id: %s", pf.ID)
			}
		}
		fw.PortForwards = append(fw.PortForwards, pf)
		return nil
	})
	if err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "duplicate") {
			status = http.StatusConflict
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "port_forward": pf, "pending_commit": s.Rollback.Status()})
}

func (s *Server) handleUpdatePortForward(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var pf config.PortForward
	if err := decodeJSON(r, &pf); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	pf.ID = id
	if err := validatePortForward(pf); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	found := false
	err := s.mutateAndApplyFirewall("Update port forward", func(fw *config.FirewallState) error {
		found = false
		for i, existing := range fw.PortForwards {
			if existing.ID == id {
				fw.PortForwards[i] = pf
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("port forward not found")
		}
		return nil
	})
	if err != nil {
		status := http.StatusBadRequest
		if !found {
			status = http.StatusNotFound
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "port_forward": pf, "pending_commit": s.Rollback.Status()})
}

func (s *Server) handleDelPortForward(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	found := false
	err := s.mutateAndApplyFirewall("Delete port forward", func(fw *config.FirewallState) error {
		found = false
		next := make([]config.PortForward, 0, len(fw.PortForwards))
		for _, item := range fw.PortForwards {
			if item.ID == id {
				found = true
				continue
			}
			next = append(next, item)
		}
		if !found {
			return fmt.Errorf("port forward not found")
		}
		fw.PortForwards = next
		return nil
	})
	if err != nil {
		status := http.StatusBadRequest
		if !found {
			status = http.StatusNotFound
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pending_commit": s.Rollback.Status()})
}

func (s *Server) handleGetFirewallRaw(w http.ResponseWriter, r *http.Request) {
	data, _ := os.ReadFile(customNftDropInPath)
	writeJSON(w, http.StatusOK, map[string]any{
		"path":    customNftDropInPath,
		"content": string(data),
	})
}

func (s *Server) handleSetFirewallRaw(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Content string `json:"content"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if len(req.Content) > 65536 || strings.ContainsRune(req.Content, '\x00') {
		writeErr(w, http.StatusBadRequest, "raw nftables snippet invalid or exceeds 64 KB")
		return
	}
	s.fwMu.Lock()
	defer s.fwMu.Unlock()

	wasActive := s.Rollback.Status().Active
	prevRawData, prevRawErr := os.ReadFile(customNftDropInPath)
	abortRaw := func() {
		restoreFileSnapshot(customNftDropInPath, prevRawData, prevRawErr, 0644)
		if !wasActive {
			s.Rollback.Confirm()
		}
	}

	s.Rollback.Begin("Custom raw nftables update", time.Duration(s.Cfg.RollbackSeconds)*time.Second, []string{customNftDropInPath}, func() {
		_ = s.reloadFirewallAndAux(s.Store.Get())
	})
	if err := config.AtomicWriteFile(customNftDropInPath, []byte(req.Content), 0644); err != nil {
		abortRaw()
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if _, err := sys.Run(5*time.Second, "nft", "-c", "-f", "/etc/nftables.conf"); err != nil {
		abortRaw()
		writeErr(w, http.StatusBadRequest, "nftables syntax check failed: "+err.Error())
		return
	}
	if err := s.reloadFirewallAndAuxLocked(s.Store.Get()); err != nil {
		abortRaw()
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pending_commit": s.Rollback.Status()})
}

func (s *Server) handleSetFlowOffload(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	s.fwMu.Lock()
	defer s.fwMu.Unlock()

	if err := s.Store.Update(func(st *config.State) error {
		st.Firewall.FlowOffload = req.Enabled
		return nil
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	st := s.Store.Get()
	sqmOn := false
	if sqmRaw, err := os.ReadFile(s.sqmConfPath()); err == nil && ParseSQMConf(string(sqmRaw)).Enabled {
		sqmOn = true
	}
	act := "stop"
	if req.Enabled && !sqmOn && !st.AnyWireGuardClientEnabled() {
		act = "start"
	}
	res, err := sys.RunInitScript(10*time.Second, "/etc/init.d/S42nft-offload", act)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"offload_active": isFlowOffloadActive(),
		"output":         strings.TrimSpace(res.Stdout),
	})
}

func (s *Server) handleReloadFirewall(w http.ResponseWriter, r *http.Request) {
	if err := s.reloadFirewallAndAux(s.Store.Get()); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func parseConntrackOutput(raw, family string) []map[string]string {
	out := []map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		entry := map[string]string{"proto": fields[0], "timeout": fields[2], "family": family, "raw": line}
		for _, tok := range fields[3:] {
			if k, v, ok := strings.Cut(tok, "="); ok {
				if _, exists := entry[k]; !exists {
					entry[k] = v
				} else {
					entry["reply_"+k] = v
				}
			} else if strings.HasPrefix(tok, "[") && strings.HasSuffix(tok, "]") {
				entry["flags"] = strings.TrimSpace(entry["flags"] + " " + tok)
			} else if entry["state"] == "" {
				entry["state"] = tok
			}
		}
		if entry["family"] == "" && (strings.Contains(entry["src"], ":") || strings.Contains(entry["dst"], ":")) {
			entry["family"] = "ipv6"
		}
		out = append(out, entry)
	}
	return out
}

func (s *Server) handleGetConntrack(w http.ResponseWriter, r *http.Request) {
	if s.diagSem != nil {
		select {
		case s.diagSem <- struct{}{}:
			defer func() { <-s.diagSem }()
		default:
			writeErr(w, http.StatusTooManyRequests, "another diagnostic operation is already running")
			return
		}
	}
	res4, err4 := sys.Run(5*time.Second, "conntrack", "-L", "-f", "ipv4")
	res6, err6 := sys.Run(5*time.Second, "conntrack", "-L", "-f", "ipv6")
	if err4 != nil && err6 != nil && res4.Stdout == "" && res6.Stdout == "" {
		writeErr(w, http.StatusInternalServerError, err4.Error())
		return
	}
	flows := append(parseConntrackOutput(res4.Stdout, "ipv4"), parseConntrackOutput(res6.Stdout, "ipv6")...)
	if len(flows) > 2000 {
		flows = flows[:2000]
	}
	ipv6Flows := 0
	for _, f := range flows {
		if f["family"] == "ipv6" {
			ipv6Flows++
		}
	}
	count, max := sys.ReadConntrackCounts()
	if count == 0 && len(flows) > 0 {
		count = len(flows)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"flows":         flows,
		"count":         len(flows),
		"ipv6_count":    ipv6Flows,
		"kernel_count":  count,
		"conntrack_max": max,
	})
}

func parseConntrackDeletedCount(out string) int {
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "flow entries have been deleted") {
			fields := strings.Fields(line)
			for i := 0; i < len(fields)-1; i++ {
				if fields[i+1] == "flow" {
					if n, err := strconv.Atoi(fields[i]); err == nil {
						return n
					}
				}
			}
		}
	}
	return 0
}

func (s *Server) handleFlushConntrack(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	proto := strings.ToLower(strings.TrimSpace(q.Get("proto")))
	src := strings.TrimSpace(q.Get("src"))
	dst := strings.TrimSpace(q.Get("dst"))
	sport := strings.TrimSpace(q.Get("sport"))
	dport := strings.TrimSpace(q.Get("dport"))

	if proto != "" || src != "" || dst != "" {
		if (proto != "tcp" && proto != "udp" && proto != "icmp" && proto != "icmpv6") || net.ParseIP(src) == nil || net.ParseIP(dst) == nil {
			writeErr(w, http.StatusBadRequest, "invalid conntrack flow selector")
			return
		}
		args := []string{"-D", "-p", proto, "-s", src, "-d", dst}
		if proto == "icmpv6" || strings.Contains(src, ":") || strings.Contains(dst, ":") {
			args = append([]string{"-f", "ipv6"}, args...)
		}
		if sport != "" && dport != "" {
			if !sys.ValidPortSpec(sport) || !sys.ValidPortSpec(dport) || strings.Contains(sport, "-") || strings.Contains(dport, "-") {
				writeErr(w, http.StatusBadRequest, "invalid sport/dport")
				return
			}
			args = append(args, "--sport", sport, "--dport", dport)
		}
		res, err := sys.Run(5*time.Second, "conntrack", args...)
		combined := res.Stdout + "\n" + res.Stderr
		deleted := parseConntrackDeletedCount(combined)
		if err != nil {
			// Treat already-expired conntrack flows cleanly instead of returning an error
			if strings.Contains(combined, "0 flow entries") {
				writeJSON(w, http.StatusOK, map[string]any{
					"ok":        true,
					"mode":      "single",
					"proto":     proto,
					"deleted":   0,
					"stateless": proto == "icmp" || proto == "icmpv6" || proto == "udp",
				})
				return
			}
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if deleted == 0 {
			deleted = 1
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":        true,
			"mode":      "single",
			"proto":     proto,
			"deleted":   deleted,
			"stateless": proto == "icmp" || proto == "icmpv6" || proto == "udp",
		})
		return
	}

	beforeCount, _ := sys.ReadConntrackCounts()
	// Close the HTTP keep-alive socket and flush 200 OK before clearing nf_conntrack so
	// strict TCP tracking (nf_conntrack_tcp_loose=0) never stalls the browser's next request.
	w.Header().Set("Connection", "close")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"mode":           "flush_all",
		"flushed_before": beforeCount,
	})
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	go func() {
		time.Sleep(150 * time.Millisecond)
		_, _ = sys.Run(5*time.Second, "conntrack", "-F")
	}()
}

func devicePauseRuleID(mac, ip string) (string, error) {
	mac = strings.ToLower(strings.TrimSpace(mac))
	ip = strings.TrimSpace(ip)
	if mac != "" {
		if !sys.ValidMAC(mac) {
			return "", fmt.Errorf("invalid mac address")
		}
		return "dev_pause_" + strings.ReplaceAll(mac, ":", ""), nil
	}
	if ip != "" {
		parsed := net.ParseIP(ip)
		if parsed == nil {
			return "", fmt.Errorf("invalid ip address")
		}
		clean := strings.NewReplacer(".", "_", ":", "_").Replace(parsed.String())
		return "dev_pause_ip_" + clean, nil
	}
	return "", fmt.Errorf("either mac or ip address is required")
}

func parseClockMinutes(hhmm string) (int, bool) {
	parts := strings.Split(strings.TrimSpace(hhmm), ":")
	if len(parts) != 2 {
		return 0, false
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

func isPauseRuleCurrentlyActive(rule config.FirewallRule, now time.Time) bool {
	if strings.TrimSpace(rule.StartTime) == "" || strings.TrimSpace(rule.StopTime) == "" {
		return true
	}
	startMin, ok1 := parseClockMinutes(rule.StartTime)
	stopMin, ok2 := parseClockMinutes(rule.StopTime)
	if !ok1 || !ok2 {
		return true
	}
	if len(rule.Weekdays) > 0 {
		today := strings.ToLower(now.Weekday().String())
		dayMatched := false
		for _, wd := range rule.Weekdays {
			if strings.ToLower(strings.TrimSpace(wd)) == today {
				dayMatched = true
				break
			}
		}
		if !dayMatched {
			return false
		}
	}
	curMin := now.Hour()*60 + now.Minute()
	if startMin < stopMin {
		return curMin >= startMin && curMin < stopMin
	}
	// Overnight window (e.g. 22:00 - 07:00)
	return curMin >= startMin || curMin < stopMin
}

func buildDevicePauseRule(mac, ip, name, startTime, stopTime string, weekdays []string) (string, config.FirewallRule, error) {
	id, err := devicePauseRuleID(mac, ip)
	if err != nil {
		return "", config.FirewallRule{}, err
	}
	label := strings.TrimSpace(name)
	if label == "" {
		if mac != "" {
			label = strings.ToUpper(strings.TrimSpace(mac))
		} else {
			label = strings.TrimSpace(ip)
		}
	}
	if len(label) > 48 {
		label = label[:48]
	}
	rule := config.FirewallRule{
		ID:        id,
		Name:      "Device Pause: " + label,
		Enabled:   true,
		Chain:     "forward",
		Action:    "drop",
		Protocol:  "any",
		StartTime: strings.TrimSpace(startTime),
		StopTime:  strings.TrimSpace(stopTime),
		Weekdays:  weekdays,
	}
	if strings.TrimSpace(mac) != "" {
		rule.SrcMAC = strings.ToLower(strings.TrimSpace(mac))
	} else {
		rule.SrcAddr = strings.TrimSpace(ip)
	}
	if err := validateFirewallRule(&rule); err != nil {
		return "", config.FirewallRule{}, err
	}
	return id, rule, nil
}

// handleSetDevicePause toggles or schedules a per-device internet pause rule in custom_forward
// without starting the 60s management rollback timer (forward rules cannot lock out router input).
func (s *Server) handleSetDevicePause(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MAC       string   `json:"mac"`
		IP        string   `json:"ip"`
		Name      string   `json:"name"`
		Paused    bool     `json:"paused"`
		StartTime string   `json:"start_time"`
		StopTime  string   `json:"stop_time"`
		Weekdays  []string `json:"weekdays"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	stCur := s.Store.Get()
	if strings.TrimSpace(req.IP) != "" && strings.TrimSpace(req.IP) == stCur.LAN.IP {
		writeErr(w, http.StatusBadRequest, "cannot pause the router LAN gateway address")
		return
	}

	ruleID, rule, err := buildDevicePauseRule(req.MAC, req.IP, req.Name, req.StartTime, req.StopTime, req.Weekdays)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	s.fwMu.Lock()
	defer s.fwMu.Unlock()

	prevStateData, prevStateErr := os.ReadFile(s.Cfg.StatePath)
	prevNftData, prevNftErr := os.ReadFile(uiNftDropInPath)
	revert := func() {
		restoreFileSnapshot(uiNftDropInPath, prevNftData, prevNftErr, 0644)
		restoreFileSnapshot(s.Cfg.StatePath, prevStateData, prevStateErr, 0600)
		_ = s.Store.Reload()
	}

	var fw config.FirewallState
	var lan config.LANState
	if err := s.Store.Update(func(st *config.State) error {
		next := make([]config.FirewallRule, 0, len(st.Firewall.CustomRules)+1)
		for _, existing := range st.Firewall.CustomRules {
			if existing.ID == ruleID {
				continue
			}
			next = append(next, existing)
		}
		if req.Paused {
			next = append([]config.FirewallRule{rule}, next...)
		}
		st.Firewall.CustomRules = next
		fw = st.Firewall
		lan = st.LAN
		return nil
	}); err != nil {
		revert()
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	rendered := RenderCustomNFTForLAN(fw, lan)
	if err := config.AtomicWriteFile(uiNftDropInPath, []byte(rendered), 0644); err != nil {
		revert()
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if _, err := sys.Run(5*time.Second, "nft", "-c", "-f", "/etc/nftables.conf"); err != nil {
		revert()
		writeErr(w, http.StatusInternalServerError, fmt.Sprintf("nftables validation failed: %v", err))
		return
	}
	if err := s.reloadFirewallAndAuxLocked(s.Store.Get()); err != nil {
		revert()
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.Paused && isPauseRuleCurrentlyActive(rule, time.Now()) {
		flushBlockedConntrack(fw)
		if ip := net.ParseIP(strings.TrimSpace(req.IP)); ip != nil {
			args := []string{"-D", "-s", ip.String()}
			if ip.To4() == nil {
				args = append([]string{"-f", "ipv6"}, args...)
			}
			_, _ = sys.Run(2*time.Second, "conntrack", args...)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"rule_id": ruleID,
		"paused":  req.Paused,
		"rule":    rule,
	})
}


func isValidAliasName(name string) bool {
	if len(name) < 2 || len(name) > 32 {
		return false
	}
	for _, ch := range name {
		if !((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_') {
			return false
		}
	}
	return true
}

func (s *Server) handleSetFirewallAliases(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Aliases map[string]config.FirewallAlias `json:"aliases"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if len(req.Aliases) > 64 {
		writeErr(w, http.StatusBadRequest, "maximum 64 firewall aliases supported")
		return
	}
	clean := make(map[string]config.FirewallAlias, len(req.Aliases))
	for rawName, a := range req.Aliases {
		name := strings.TrimSpace(rawName)
		if !isValidAliasName(name) {
			writeErr(w, http.StatusBadRequest, "invalid alias name: "+name)
			return
		}
		typ := strings.ToLower(strings.TrimSpace(a.Type))
		if typ != "host" && typ != "network" && typ != "port" {
			typ = "host"
		}
		members := make([]string, 0, len(a.Members))
		for _, m := range a.Members {
			m = strings.TrimSpace(m)
			if m == "" || len(m) > 128 || strings.ContainsAny(m, "\r\n;{}") {
				continue
			}
			members = append(members, m)
		}
		if len(members) == 0 || len(members) > 32 {
			writeErr(w, http.StatusBadRequest, "alias "+name+" must contain 1..32 members")
			return
		}
		desc := strings.TrimSpace(a.Description)
		if len(desc) > 160 {
			desc = desc[:160]
		}
		clean[name] = config.FirewallAlias{
			Type:        typ,
			Description: desc,
			Members:     members,
		}
	}
	if err := s.Store.Update(func(st *config.State) error {
		st.Firewall.Aliases = clean
		return nil
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "aliases": clean})
}

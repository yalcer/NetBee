// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBeeRF (https://github.com/yalcer/NetBee)

package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// RuntimeConfig holds daemon startup configuration from /etc/netbee/netbeed.json.
type RuntimeConfig struct {
	HTTPSAddr              string   `json:"https_addr"`
	HTTPAddr               string   `json:"http_addr"`
	TLSDIR                 string   `json:"tls_dir"`
	WebDir                 string   `json:"web_dir"`
	StatePath              string   `json:"state_path"`
	AuthPath               string   `json:"auth_path"`
	CrontabPath            string   `json:"crontab_path"`
	CronScriptsDir         string   `json:"cron_scripts_dir,omitempty"`
	RCLocalPath            string   `json:"rc_local_path,omitempty"`
	PacketSteeringConfPath string   `json:"packet_steering_conf_path,omitempty"`
	SQMConfPath            string   `json:"sqm_conf_path,omitempty"`
	FlowdSocketPath        string   `json:"flowd_socket_path,omitempty"`
	DNSSocketPath          string   `json:"dns_socket_path,omitempty"`
	DHCPSocketPath         string   `json:"dhcp_socket_path,omitempty"`
	RollbackSeconds        int      `json:"rollback_seconds"`
	CORSOrigins            []string `json:"cors_origins"`
}

func DefaultRuntimeConfig() RuntimeConfig {
	return RuntimeConfig{
		HTTPSAddr:              ":443",
		HTTPAddr:               ":80",
		TLSDIR:                 "/etc/netbee/tls",
		WebDir:                 "/usr/share/netbee/web",
		StatePath:              "/etc/netbee/state.json",
		AuthPath:               "/etc/netbee/auth.json",
		CrontabPath:            "/etc/cron/crontabs/root",
		CronScriptsDir:         "/etc/netbee/scripts",
		RCLocalPath:            "/etc/rc.local",
		PacketSteeringConfPath: "/etc/netbee/packet-steering.conf",
		SQMConfPath:            "/etc/netbee/sqm.conf",
		FlowdSocketPath:        "/run/netbee-flowd.sock",
		DNSSocketPath:          "/run/netbee-dnsd.sock",
		DHCPSocketPath:         "/run/netbee-dhcpd.sock",
		RollbackSeconds:        60,
		CORSOrigins:            []string{},
	}
}

func LoadRuntimeConfig(path string) (RuntimeConfig, error) {
	cfg := DefaultRuntimeConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return cfg, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, err
	}
	// Scrub retired pre-0.4.0 AdGuard Home fields (adguard_pass/user/url) from persisted netbeed.json
	var rawKeys map[string]json.RawMessage
	if json.Unmarshal(data, &rawKeys) == nil {
		_, hasPass := rawKeys["adguard_pass"]
		_, hasURL := rawKeys["adguard_url"]
		_, hasUser := rawKeys["adguard_user"]
		if hasPass || hasURL || hasUser {
			if clean, mErr := json.MarshalIndent(cfg, "", "  "); mErr == nil {
				_ = AtomicWriteFile(path, append(clean, '\n'), 0600)
			}
		}
	}
	if cfg.WebDir == "" {
		cfg.WebDir = "/usr/share/netbee/web"
	}
	if err := ValidateWebDir(cfg.WebDir); err != nil {
		return cfg, err
	}
	cfg.WebDir = filepath.Clean(cfg.WebDir)
	if cfg.RollbackSeconds <= 0 {
		cfg.RollbackSeconds = 60
	}
	if cfg.RCLocalPath == "" {
		cfg.RCLocalPath = "/etc/rc.local"
	}
	if cfg.PacketSteeringConfPath == "" {
		cfg.PacketSteeringConfPath = "/etc/netbee/packet-steering.conf"
	}
	if cfg.SQMConfPath == "" {
		cfg.SQMConfPath = "/etc/netbee/sqm.conf"
	}
	if cfg.DNSSocketPath == "" {
		cfg.DNSSocketPath = "/run/netbee-dnsd.sock"
	}
	if cfg.DHCPSocketPath == "" {
		cfg.DHCPSocketPath = "/run/netbee-dhcpd.sock"
	}
	return cfg, nil
}

// ValidateWebDir prevents netbeed from serving sensitive OS or configuration
// directories (such as /etc/netbee, /data, /root, or /) as unauthenticated static web assets.
func ValidateWebDir(dir string) error {
	if strings.TrimSpace(dir) == "" || strings.ContainsRune(dir, '\x00') {
		return fmt.Errorf("invalid web_dir: empty or contains NUL")
	}
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("invalid web_dir %q: must be an absolute path", dir)
	}
	clean := filepath.Clean(dir)
	if clean == "/" {
		return fmt.Errorf("invalid web_dir %q: root directory is forbidden", dir)
	}
	forbidden := []string{"/etc", "/root", "/var", "/data", "/proc", "/sys", "/run", "/dev", "/boot", "/home"}
	for _, prefix := range forbidden {
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return fmt.Errorf("invalid web_dir %q: path inside %s is forbidden", dir, prefix)
		}
	}
	return nil
}

// --- Persistent Router State (/etc/netbee/state.json) ---

type FirewallRule struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Enabled   bool     `json:"enabled"`
	Chain     string   `json:"chain"`    // "input", "forward", "output", or "outbound"
	Action    string   `json:"action"`   // "accept", "drop", "reject"
	Protocol  string   `json:"protocol"` // "tcp", "udp", "icmp", "icmpv6", "any"
	InIface   string   `json:"in_iface,omitempty"`
	OutIface  string   `json:"out_iface,omitempty"`
	SrcMAC    string   `json:"src_mac,omitempty"`
	SrcAddr   string   `json:"src_addr,omitempty"`
	SrcPort   string   `json:"src_port,omitempty"`
	DstAddr   string   `json:"dst_addr,omitempty"`
	DstPort   string   `json:"dst_port,omitempty"` // e.g. "443" or "8000-8100"
	ICMPType  string   `json:"icmp_type,omitempty"`
	SetDSCP   string   `json:"set_dscp,omitempty"`
	Weekdays  []string `json:"weekdays,omitempty"`   // e.g. ["Monday","Tuesday"]
	StartTime string   `json:"start_time,omitempty"` // "HH:MM"
	StopTime  string   `json:"stop_time,omitempty"`  // "HH:MM"
	Log       bool     `json:"log"`
}

type PortForward struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Enabled     bool   `json:"enabled"`
	Protocol    string `json:"protocol"` // "tcp", "udp", "both"
	ExtPort     string `json:"ext_port"` // e.g. "443" or "8080-8090"
	IntIP       string `json:"int_ip"`   // e.g. "192.168.10.50"
	IntPort     int    `json:"int_port"` // 0 preserves external port/range 1:1
	SourceCIDR  string `json:"source_cidr,omitempty"`
	NATLoopback bool   `json:"nat_loopback,omitempty"`
}

type FirewallAlias struct {
	Type        string   `json:"type"`
	Description string   `json:"description,omitempty"`
	Members     []string `json:"members"`
}

type FirewallState struct {
	TransparentDNS  bool                     `json:"transparent_dns"`
	ExposeWireGuard bool                     `json:"expose_wireguard"`
	WireGuardPort   int                      `json:"wireguard_port"`
	FlowOffload     bool                     `json:"flow_offload"`
	BlockWANPing    bool                     `json:"block_wan_ping"`
	CustomRules     []FirewallRule           `json:"custom_rules"`
	PortForwards    []PortForward            `json:"port_forwards"`
	Aliases         map[string]FirewallAlias `json:"aliases,omitempty"`
}

type StaticRoute struct {
	ID          string `json:"id"`
	Name        string `json:"name,omitempty"`
	Destination string `json:"destination"`
	Gateway     string `json:"gateway,omitempty"`
	Device      string `json:"device,omitempty"`
	Metric      int    `json:"metric,omitempty"`
	Enabled     bool   `json:"enabled"`
}

type EthtoolConfig struct {
	Autoneg  bool            `json:"autoneg"`
	Speed    int             `json:"speed,omitempty"`  // e.g. 100, 1000, 2500 (used when autoneg=false)
	Duplex   string          `json:"duplex,omitempty"` // "half" or "full" (used when autoneg=false)
	WoL      string          `json:"wol,omitempty"`    // "d" (disabled) or "g" (MagicPacket)
	Offloads map[string]bool `json:"offloads,omitempty"`
}

// CronJob is kept strictly for automatic one-time migration of legacy state.json / .nbak
// backups into WaggleRules after BusyBox crond retirement.
type CronJob struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Schedule string `json:"schedule"`
	Action   string `json:"action"`
	Target   string `json:"target,omitempty"`
	Script   string `json:"script,omitempty"`
	Enabled  bool   `json:"enabled"`
}

// WaggleRule defines a native NetBeeRF automation ("When -> If -> Do").
type WaggleRule struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Description   string            `json:"description,omitempty"`
	Icon          string            `json:"icon,omitempty"`
	Color         string            `json:"color,omitempty"`
	Enabled       bool              `json:"enabled"`
	Trigger       WaggleTrigger     `json:"trigger"`
	ConditionMode string            `json:"condition_mode"` // "all" (AND) or "any" (OR)
	Conditions    []WaggleCondition `json:"conditions"`
	Actions       []WaggleAction    `json:"actions"`
	CooldownSec   int               `json:"cooldown_sec"`
	CreatedAt     string            `json:"created_at,omitempty"`
}

type WaggleTrigger struct {
	Type   string         `json:"type"`
	Params map[string]any `json:"params,omitempty"`
}

type WaggleCondition struct {
	Type   string         `json:"type"`
	Negate bool           `json:"negate,omitempty"`
	Params map[string]any `json:"params,omitempty"`
}

type WaggleAction struct {
	Type            string         `json:"type"`
	Params          map[string]any `json:"params,omitempty"`
	ContinueOnError bool           `json:"continue_on_error,omitempty"`
}

type WatchdogState struct {
	Enabled           bool     `json:"enabled"`
	Targets           []string `json:"targets"`
	IntervalSec       int      `json:"interval_sec"`
	FailThreshold     int      `json:"fail_threshold"`
	Action            string   `json:"action"` // "wan_reconnect" or "wan_and_reboot"
	RebootAfterChecks int      `json:"reboot_after_checks"`
}

type WANState struct {
	Mode          string   `json:"mode"` // "dhcp", "static", "pppoe", "ont_vlan"
	Interface     string   `json:"interface"`
	VLANEnabled   bool     `json:"vlan_enabled,omitempty"`
	VLANID        int      `json:"vlan_id"`
	StaticIP      string   `json:"static_ip,omitempty"`
	StaticNetmask string   `json:"static_netmask,omitempty"`
	StaticGateway string   `json:"static_gateway,omitempty"`
	PPPoEUser     string   `json:"pppoe_user"`
	PPPoEPassword string   `json:"pppoe_password,omitempty"`
	PeerDNS       *bool    `json:"peerdns,omitempty"`
	DNSServers    []string `json:"dns_servers,omitempty"`
	MACClone      string   `json:"mac_clone,omitempty"`
	PinMAC        string   `json:"pin_mac,omitempty"`
	MTU           int      `json:"mtu"`
	IPv6PD        bool     `json:"ipv6_pd"`
}

type LANState struct {
	Interface string `json:"interface"`
	IP        string `json:"ip"`
	Netmask   string `json:"netmask"`
	MTU       int    `json:"mtu,omitempty"`
	PinMAC    string `json:"pin_mac,omitempty"`
}

type WireGuardPeer struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	PublicKey    string `json:"public_key"`
	PresharedKey string `json:"preshared_key,omitempty"`
	HasPSK       bool   `json:"has_psk,omitempty"`
	AllowedIPs   string `json:"allowed_ips"`
	Enabled      bool   `json:"enabled"`
}

type WireGuardState struct {
	Enabled    bool            `json:"enabled"`
	Interface  string          `json:"interface"`
	Address    string          `json:"address"` // e.g. "10.66.66.1/24"
	ListenPort int             `json:"listen_port"`
	PrivateKey string          `json:"private_key,omitempty"`
	PublicKey  string          `json:"public_key,omitempty"`
	Endpoint   string          `json:"endpoint,omitempty"` // public host/DDNS for client configs
	DNS        string          `json:"dns"`                // e.g. "192.168.10.1"
	Peers      []WireGuardPeer `json:"peers"`
}

type WireGuardClientState struct {
	Enabled             bool     `json:"enabled"`
	Interface           string   `json:"interface"`
	Name                string   `json:"name,omitempty"`
	PrivateKey          string   `json:"private_key,omitempty"`
	HasPrivateKey       bool     `json:"has_private_key,omitempty"`
	Address             string   `json:"address"`
	DNS                 string   `json:"dns,omitempty"`
	MTU                 int      `json:"mtu,omitempty"`
	PeerPublicKey       string   `json:"peer_public_key"`
	PresharedKey        string   `json:"preshared_key,omitempty"`
	HasPSK              bool     `json:"has_psk,omitempty"`
	Endpoint            string   `json:"endpoint"`
	AllowedIPs          string   `json:"allowed_ips"`
	PersistentKeepalive int      `json:"persistent_keepalive"`
	RouteMode           string   `json:"route_mode"` // "all_lan" or "selected_devices"
	RoutedDevices       []string `json:"routed_devices"`
	KillSwitch          bool     `json:"kill_switch"`
}

type DDNSState struct {
	Enabled     bool   `json:"enabled"`
	Provider    string `json:"provider"` // "duckdns", "cloudflare", "noip", "custom"
	Hostname    string `json:"hostname"`
	Username    string `json:"username,omitempty"`
	Token       string `json:"token,omitempty"`
	HasToken    bool   `json:"has_token,omitempty"`
	ZoneID      string `json:"zone_id,omitempty"`
	CustomURL   string `json:"custom_url,omitempty"`
	IntervalMin int    `json:"interval_min"`
}


type SmartQoSState struct {
	AutoDSCP        bool              `json:"auto_dscp"`
	BulkThresholdMB int               `json:"bulk_threshold_mb"`
	GameMaxAvgPkt   int               `json:"game_max_avg_pkt"`
	GameMinPPS      int               `json:"game_min_pps"`
	DevicePolicies  map[string]string `json:"device_policies,omitempty"`
}

type UIState struct {
	Language string `json:"language,omitempty"`
}

type State struct {
	WAN              WANState                 `json:"wan"`
	LAN              LANState                 `json:"lan"`
	InterfaceLabels  map[string]string        `json:"interface_labels,omitempty"`
	DisabledServices []string                 `json:"disabled_services"`
	DHCPOptions      []string                 `json:"dhcp_options,omitempty"`
	Watchdog         WatchdogState            `json:"watchdog"`
	DDNS             DDNSState                `json:"ddns"`
	StaticRoutes     []StaticRoute            `json:"static_routes"`
	Ethtool          map[string]EthtoolConfig `json:"ethtool"`
	CronJobs         []CronJob                `json:"cron_jobs,omitempty"`
	WaggleRules      []WaggleRule             `json:"waggle_rules"`
	Firewall         FirewallState            `json:"firewall"`
	WireGuard        WireGuardState           `json:"wireguard"`
	WireGuardClient  WireGuardClientState     `json:"wireguard_client"`
	WireGuardClients []WireGuardClientState   `json:"wireguard_clients"`
	SmartQoS         SmartQoSState            `json:"smart_qos"`
	UI               UIState                  `json:"ui,omitempty"`
}

func DefaultState() State {
	return State{
		WAN: WANState{
			Mode:      "dhcp",
			Interface: "eth1",
			VLANID:    35,
			MTU:       1500,
			IPv6PD:    false,
		},
		LAN: LANState{
			Interface: "eth0",
			IP:        "192.168.10.1",
			Netmask:   "255.255.255.0",
			MTU:       1500,
		},
		InterfaceLabels:  map[string]string{},
		DisabledServices: []string{"dropbear"},
		DHCPOptions:      []string{},
		Watchdog: WatchdogState{
			Enabled:           false,
			Targets:           []string{"1.1.1.1", "8.8.8.8"},
			IntervalSec:       30,
			FailThreshold:     6,
			Action:            "wan_reconnect",
			RebootAfterChecks: 20,
		},
		DDNS: DDNSState{
			Enabled:     false,
			Provider:    "duckdns",
			IntervalMin: 15,
		},
		SmartQoS: SmartQoSState{
			AutoDSCP:        true,
			BulkThresholdMB: 250,
			GameMaxAvgPkt:   560,
			GameMinPPS:      12,
			DevicePolicies:  map[string]string{},
		},
		StaticRoutes: []StaticRoute{},
		Ethtool:      map[string]EthtoolConfig{},
		WaggleRules:  []WaggleRule{},
		Firewall: FirewallState{
			TransparentDNS:  false,
			ExposeWireGuard: false,
			WireGuardPort:   51820,
			FlowOffload:     true,
			CustomRules:     []FirewallRule{},
			PortForwards:    []PortForward{},
			Aliases:         map[string]FirewallAlias{},
		},
		WireGuard: WireGuardState{
			Enabled:    false,
			Interface:  "wg0",
			Address:    "10.66.66.1/24",
			ListenPort: 51820,
			DNS:        "192.168.10.1",
			Peers:      []WireGuardPeer{},
		},
		WireGuardClient: WireGuardClientState{
			Enabled:             false,
			Interface:           "wg1",
			MTU:                 1420,
			AllowedIPs:          "0.0.0.0/0, ::/0",
			PersistentKeepalive: 25,
			RouteMode:           "all_lan",
			RoutedDevices:       []string{},
			KillSwitch:          false,
		},
		UI: UIState{
			Language: "en",
		},
	}
}

// normalizeState fills zero-valued defaults after JSON unmarshaling and clears
// API-only redaction flags (HasToken, HasPSK, etc.) so they are never persisted.
func normalizeState(st *State) {
	if st.WAN.Interface == "" {
		st.WAN.Interface = "eth1"
	}
	if st.WAN.Mode == "" {
		st.WAN.Mode = "dhcp"
	}
	if st.WAN.Mode == "ont_vlan" {
		st.WAN.VLANEnabled = true
	}
	if st.WAN.MTU == 0 {
		if st.WAN.Mode == "pppoe" || st.WAN.Mode == "ont_vlan" {
			st.WAN.MTU = 1492
		} else {
			st.WAN.MTU = 1500
		}
	}
	if st.LAN.Interface == "" {
		st.LAN.Interface = "eth0"
	}
	if st.LAN.IP == "" {
		st.LAN.IP = "192.168.10.1"
	}
	if st.LAN.Netmask == "" {
		st.LAN.Netmask = "255.255.255.0"
	}
	if st.LAN.MTU == 0 {
		st.LAN.MTU = 1500
	}
	if st.InterfaceLabels == nil {
		st.InterfaceLabels = map[string]string{}
	}
	if st.DisabledServices == nil {
		st.DisabledServices = []string{}
	}
	if st.DHCPOptions == nil {
		st.DHCPOptions = []string{}
	}
	if len(st.Watchdog.Targets) == 0 {
		st.Watchdog.Targets = []string{"1.1.1.1", "8.8.8.8"}
	}
	if st.Watchdog.IntervalSec < 10 {
		st.Watchdog.IntervalSec = 30
	}
	if st.Watchdog.FailThreshold < 1 {
		st.Watchdog.FailThreshold = 6
	}
	if st.Watchdog.Action != "wan_reconnect" && st.Watchdog.Action != "wan_and_reboot" {
		st.Watchdog.Action = "wan_reconnect"
	}
	if st.Watchdog.RebootAfterChecks <= st.Watchdog.FailThreshold {
		st.Watchdog.RebootAfterChecks = st.Watchdog.FailThreshold + 14
	}
	if st.DDNS.Provider != "duckdns" && st.DDNS.Provider != "cloudflare" && st.DDNS.Provider != "noip" && st.DDNS.Provider != "custom" {
		st.DDNS.Provider = "duckdns"
	}
	if st.DDNS.IntervalMin < 5 || st.DDNS.IntervalMin > 1440 {
		st.DDNS.IntervalMin = 15
	}
	if st.SmartQoS.BulkThresholdMB < 10 || st.SmartQoS.BulkThresholdMB > 10240 {
		st.SmartQoS.BulkThresholdMB = 250
	}
	if st.SmartQoS.GameMaxAvgPkt < 128 || st.SmartQoS.GameMaxAvgPkt > 900 || st.SmartQoS.GameMaxAvgPkt == 420 {
		st.SmartQoS.GameMaxAvgPkt = 560
	}
	if st.SmartQoS.GameMinPPS < 4 || st.SmartQoS.GameMinPPS > 200 {
		st.SmartQoS.GameMinPPS = 12
	}
	if st.SmartQoS.DevicePolicies == nil {
		st.SmartQoS.DevicePolicies = map[string]string{}
	}
	st.DDNS.HasToken = false
	if st.StaticRoutes == nil {
		st.StaticRoutes = []StaticRoute{}
	}
	if st.Ethtool == nil {
		st.Ethtool = map[string]EthtoolConfig{}
	}
	if st.WaggleRules == nil {
		st.WaggleRules = []WaggleRule{}
	}
	if len(st.CronJobs) > 0 {
		migrateLegacyCronJobs(st)
	}
	for i := range st.WaggleRules {
		normalizeWaggleRule(&st.WaggleRules[i])
	}
	if st.Firewall.WireGuardPort == 0 {
		st.Firewall.WireGuardPort = 51820
	}
	if st.Firewall.CustomRules == nil {
		st.Firewall.CustomRules = []FirewallRule{}
	}
	if st.Firewall.PortForwards == nil {
		st.Firewall.PortForwards = []PortForward{}
	}
	if st.Firewall.Aliases == nil {
		st.Firewall.Aliases = map[string]FirewallAlias{}
	}
	if st.WireGuard.Interface == "" {
		st.WireGuard.Interface = "wg0"
	}
	normalizeWGClientEntry(&st.WireGuardClient, "wg1")
	if len(st.WireGuardClients) == 0 && wgClientHasConfig(st.WireGuardClient) {
		migrated := st.WireGuardClient
		migrated.RoutedDevices = append([]string{}, st.WireGuardClient.RoutedDevices...)
		st.WireGuardClients = []WireGuardClientState{migrated}
	}
	if st.WireGuardClients == nil {
		st.WireGuardClients = []WireGuardClientState{}
	}
	for i := range st.WireGuardClients {
		normalizeWGClientEntry(&st.WireGuardClients[i], "wg1")
	}
	syncLegacyWGClient(st)
	if st.WireGuard.Address == "" {
		st.WireGuard.Address = "10.66.66.1/24"
	}
	if st.WireGuard.ListenPort == 0 {
		st.WireGuard.ListenPort = 51820
	}
	if st.WireGuard.Peers == nil {
		st.WireGuard.Peers = []WireGuardPeer{}
	}
	if st.UI.Language == "" {
		st.UI.Language = "en"
	}
}

func normalizeWGClientEntry(wgc *WireGuardClientState, fallbackIface string) {
	if wgc.Interface == "" {
		wgc.Interface = fallbackIface
	}
	if wgc.MTU < 1280 || wgc.MTU > 1500 {
		wgc.MTU = 1420
	}
	if wgc.AllowedIPs == "" {
		wgc.AllowedIPs = "0.0.0.0/0, ::/0"
	}
	if wgc.PersistentKeepalive < 0 || wgc.PersistentKeepalive > 65535 {
		wgc.PersistentKeepalive = 25
	}
	if wgc.RouteMode != "all_lan" && wgc.RouteMode != "selected_devices" {
		wgc.RouteMode = "all_lan"
	}
	if wgc.RoutedDevices == nil {
		wgc.RoutedDevices = []string{}
	}
	wgc.HasPrivateKey = false
	wgc.HasPSK = false
}

func wgClientHasConfig(wgc WireGuardClientState) bool {
	return wgc.Enabled ||
		wgc.PrivateKey != "" ||
		wgc.PeerPublicKey != "" ||
		wgc.Endpoint != "" ||
		wgc.Address != "" ||
		wgc.Name != ""
}

// EffectiveWireGuardClients returns all configured outbound WireGuard client tunnels,
// automatically migrating a legacy single wg1 entry when wireguard_clients is nil (absent in legacy state).
func (st State) EffectiveWireGuardClients() []WireGuardClientState {
	if len(st.WireGuardClients) > 0 {
		out := make([]WireGuardClientState, len(st.WireGuardClients))
		for i, c := range st.WireGuardClients {
			cp := c
			cp.RoutedDevices = append([]string{}, c.RoutedDevices...)
			out[i] = cp
		}
		return out
	}
	if wgClientHasConfig(st.WireGuardClient) {
		cp := st.WireGuardClient
		cp.RoutedDevices = append([]string{}, st.WireGuardClient.RoutedDevices...)
		if cp.Interface == "" {
			cp.Interface = "wg1"
		}
		return []WireGuardClientState{cp}
	}
	return []WireGuardClientState{}
}

// SetWireGuardClients replaces the multi-tunnel slice (always non-nil) and keeps the
// legacy WireGuardClient mirror in sync (clearing it when the last tunnel is removed).
func (st *State) SetWireGuardClients(clients []WireGuardClientState) {
	if len(clients) == 0 {
		st.WireGuardClients = []WireGuardClientState{}
		st.WireGuardClient = DefaultState().WireGuardClient
		return
	}
	cp := make([]WireGuardClientState, len(clients))
	for i, c := range clients {
		c.RoutedDevices = append([]string{}, c.RoutedDevices...)
		normalizeWGClientEntry(&c, "wg1")
		cp[i] = c
	}
	st.WireGuardClients = cp
	syncLegacyWGClient(st)
}

// AnyWireGuardClientEnabled reports whether at least one outbound WireGuard client tunnel is enabled.
func (st State) AnyWireGuardClientEnabled() bool {
	for _, c := range st.EffectiveWireGuardClients() {
		if c.Enabled {
			return true
		}
	}
	return false
}

func syncLegacyWGClient(st *State) {
	if len(st.WireGuardClients) == 0 {
		st.WireGuardClient = DefaultState().WireGuardClient
		return
	}
	// Prefer wg1 as the canonical legacy mirror; otherwise use the first configured tunnel.
	chosen := st.WireGuardClients[0]
	for _, c := range st.WireGuardClients {
		if c.Interface == "wg1" {
			chosen = c
			break
		}
	}
	chosen.RoutedDevices = append([]string{}, chosen.RoutedDevices...)
	st.WireGuardClient = chosen
}

func cloneRules(src []FirewallRule) []FirewallRule {
	out := make([]FirewallRule, len(src))
	for i, r := range src {
		cp := r
		if r.Weekdays != nil {
			cp.Weekdays = append([]string{}, r.Weekdays...)
		}
		out[i] = cp
	}
	return out
}

type Store struct {
	mu    sync.RWMutex
	path  string
	state State
}

var dropbearEnabledInitPath = "/etc/init.d/S50dropbear"

func loadStateFromJSON(data []byte) (State, error) {
	st := DefaultState()
	if err := json.Unmarshal(data, &st); err != nil {
		return st, err
	}
	// Legacy state.json files written before DisabledServices dropped omitempty omitted the
	// key whenever Dropbear SSH was enabled; preserve enabled state if S50dropbear is on disk.
	var rawFields map[string]json.RawMessage
	if json.Unmarshal(data, &rawFields) == nil {
		if _, explicit := rawFields["disabled_services"]; !explicit {
			if _, err := os.Stat(dropbearEnabledInitPath); err == nil {
				filtered := make([]string, 0, len(st.DisabledServices))
				for _, svc := range st.DisabledServices {
					if svc != "dropbear" {
						filtered = append(filtered, svc)
					}
				}
				st.DisabledServices = filtered
			}
		}
	}
	normalizeState(&st)
	return st, nil
}

func NewStore(path string) (*Store, error) {
	s := &Store{path: path, state: DefaultState()}
	if data, err := os.ReadFile(path); err == nil {
		loaded, uErr := loadStateFromJSON(data)
		if uErr != nil {
			return nil, uErr
		}
		s.state = loaded
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	normalizeState(&s.state)
	return s, nil
}

func cloneEthtoolMap(src map[string]EthtoolConfig) map[string]EthtoolConfig {
	out := make(map[string]EthtoolConfig, len(src))
	for k, v := range src {
		cp := v
		if v.Offloads != nil {
			cp.Offloads = make(map[string]bool, len(v.Offloads))
			for okKey, okVal := range v.Offloads {
				cp.Offloads[okKey] = okVal
			}
		}
		out[k] = cp
	}
	return out
}

func cloneStringMap(src map[string]string) map[string]string {
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

// NetworkBindSnapshot holds the small subset of state needed by per-request HTTP
// management-plane guards without deep-copying slices or maps.
type NetworkBindSnapshot struct {
	LANIP     string
	LANIface  string
	WGEnabled bool
	WGIface   string
	WGAddress string
}

func (s *Store) NetworkBindSnapshot() NetworkBindSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return NetworkBindSnapshot{
		LANIP:     s.state.LAN.IP,
		LANIface:  s.state.LAN.Interface,
		WGEnabled: s.state.WireGuard.Enabled,
		WGIface:   s.state.WireGuard.Interface,
		WGAddress: s.state.WireGuard.Address,
	}
}

func cloneState(src State) State {
	cp := src
	cp.WAN.DNSServers = append([]string{}, src.WAN.DNSServers...)
	if src.WAN.PeerDNS != nil {
		pd := *src.WAN.PeerDNS
		cp.WAN.PeerDNS = &pd
	}
	cp.InterfaceLabels = cloneStringMap(src.InterfaceLabels)
	cp.DisabledServices = append([]string{}, src.DisabledServices...)
	cp.DHCPOptions = append([]string{}, src.DHCPOptions...)
	cp.Watchdog.Targets = append([]string{}, src.Watchdog.Targets...)
	cp.StaticRoutes = append([]StaticRoute{}, src.StaticRoutes...)
	cp.Ethtool = cloneEthtoolMap(src.Ethtool)
	cp.CronJobs = append([]CronJob{}, src.CronJobs...)
	cp.WaggleRules = cloneWaggleRules(src.WaggleRules)
	cp.Firewall.CustomRules = cloneRules(src.Firewall.CustomRules)
	cp.Firewall.PortForwards = append([]PortForward{}, src.Firewall.PortForwards...)
	cp.Firewall.Aliases = make(map[string]FirewallAlias, len(src.Firewall.Aliases))
	for k, v := range src.Firewall.Aliases {
		cp.Firewall.Aliases[k] = FirewallAlias{
			Type:        v.Type,
			Description: v.Description,
			Members:     append([]string{}, v.Members...),
		}
	}
	cp.WireGuard.Peers = append([]WireGuardPeer{}, src.WireGuard.Peers...)
	cp.WireGuardClient.RoutedDevices = append([]string{}, src.WireGuardClient.RoutedDevices...)
	cp.WireGuardClients = make([]WireGuardClientState, len(src.WireGuardClients))
	for i, c := range src.WireGuardClients {
		c.RoutedDevices = append([]string{}, c.RoutedDevices...)
		cp.WireGuardClients[i] = c
	}
	cp.SmartQoS.DevicePolicies = cloneStringMap(src.SmartQoS.DevicePolicies)
	return cp
}

func (s *Store) Get() State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneState(s.state)
}

// Update executes fn against a deep copy of state and atomically persists
// state.json before swapping in-memory state, preventing partial updates on
// validation errors or disk-full failures.
func (s *Store) Update(fn func(*State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := cloneState(s.state)
	if err := fn(&next); err != nil {
		return err
	}
	for i := range next.WireGuard.Peers {
		next.WireGuard.Peers[i].HasPSK = false
	}
	normalizeState(&next)
	if err := AtomicWriteJSON(s.path, next, 0600); err != nil {
		return err
	}
	s.state = next
	return nil
}

// ResetToDefaults overwrites state.json with DefaultState() atomically.
func (s *Store) ResetToDefaults() error {
	return s.Update(func(st *State) error {
		*st = DefaultState()
		return nil
	})
}

// Reload re-reads persistent state from disk (essential after a rollback reverts state.json).
func (s *Store) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := DefaultState()
	if data, err := os.ReadFile(s.path); err == nil {
		loaded, uErr := loadStateFromJSON(data)
		if uErr != nil {
			return uErr
		}
		next = loaded
	} else if !os.IsNotExist(err) {
		return err
	}
	normalizeState(&next)
	s.state = next
	return nil
}

// AtomicWriteFile writes data to a unique temporary file in the same directory and renames it atomically.
// If path is an existing symlink (e.g. /etc/resolv.conf -> ../run/resolv.conf), writes through to its target
// so the symlink itself is preserved.
func AtomicWriteFile(path string, data []byte, perm os.FileMode) error {
	if fi, err := os.Lstat(path); err == nil && (fi.Mode()&os.ModeSymlink) != 0 {
		resolved, rErr := filepath.EvalSymlinks(path)
		if rErr != nil || resolved == "" {
			return fmt.Errorf("refusing atomic write through broken symlink %s", path)
		}
		path = resolved
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func AtomicWriteJSON(path string, v any, perm os.FileMode) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return AtomicWriteFile(path, b, perm)
}

func normalizeWaggleRule(r *WaggleRule) {
	if r.ConditionMode != "any" {
		r.ConditionMode = "all"
	}
	if r.Trigger.Params == nil {
		r.Trigger.Params = map[string]any{}
	}
	if r.Conditions == nil {
		r.Conditions = []WaggleCondition{}
	}
	for i := range r.Conditions {
		if r.Conditions[i].Params == nil {
			r.Conditions[i].Params = map[string]any{}
		}
	}
	if r.Actions == nil {
		r.Actions = []WaggleAction{}
	}
	for i := range r.Actions {
		if r.Actions[i].Params == nil {
			r.Actions[i].Params = map[string]any{}
		}
	}
	if r.CooldownSec < 0 {
		r.CooldownSec = 0
	}
	if r.Color == "" {
		r.Color = "amber"
	}
	if r.Icon == "" {
		r.Icon = "zap"
	}
}

func migrateLegacyCronJobs(st *State) {
	existing := make(map[string]bool, len(st.WaggleRules))
	for _, r := range st.WaggleRules {
		existing[r.ID] = true
	}
	for _, job := range st.CronJobs {
		if job.ID == "" && job.Schedule == "" {
			continue
		}
		ruleID := "waggle_" + job.ID
		if job.ID == "" {
			ruleID = "waggle_migrated"
		}
		for existing[ruleID] {
			ruleID += "_m"
		}
		var act WaggleAction
		switch job.Action {
		case "custom_script":
			act = WaggleAction{Type: "script.shell", Params: map[string]any{"script": job.Script}}
		case "wan_reconnect":
			act = WaggleAction{Type: "wan.reconnect", Params: map[string]any{}}
		case "firewall_reload":
			act = WaggleAction{Type: "firewall.reload", Params: map[string]any{}}
		case "sqm_start":
			act = WaggleAction{Type: "sqm.toggle", Params: map[string]any{"enabled": true}}
		case "sqm_stop":
			act = WaggleAction{Type: "sqm.toggle", Params: map[string]any{"enabled": false}}
		case "logs_rotate":
			act = WaggleAction{Type: "logs.rotate", Params: map[string]any{}}
		case "conntrack_flush":
			act = WaggleAction{Type: "conntrack.flush", Params: map[string]any{}}
		case "service_restart":
			act = WaggleAction{Type: "service.action", Params: map[string]any{"service": job.Target, "action": "restart"}}
		case "reboot":
			act = WaggleAction{Type: "system.reboot", Params: map[string]any{}}
		default:
			continue
		}
		name := job.Name
		if name == "" {
			name = "Migrated Task (" + job.Action + ")"
		}
		st.WaggleRules = append(st.WaggleRules, WaggleRule{
			ID:            ruleID,
			Name:          name,
			Description:   "Migrated automatically from legacy Scheduled Tasks (Cron)",
			Icon:          "calendar-clock",
			Color:         "amber",
			Enabled:       job.Enabled,
			Trigger:       WaggleTrigger{Type: "schedule.cron", Params: map[string]any{"cron": job.Schedule}},
			ConditionMode: "all",
			Conditions:    []WaggleCondition{},
			Actions:       []WaggleAction{act},
			CooldownSec:   0,
		})
		existing[ruleID] = true
	}
	st.CronJobs = nil
}

func cloneAnyValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		return cloneAnyMap(tv)
	case []any:
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = cloneAnyValue(item)
		}
		return out
	case []string:
		return append([]string{}, tv...)
	default:
		return v
	}
}

func cloneAnyMap(src map[string]any) map[string]any {
	if src == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = cloneAnyValue(v)
	}
	return out
}

func cloneWaggleRules(src []WaggleRule) []WaggleRule {
	out := make([]WaggleRule, len(src))
	for i, r := range src {
		cp := r
		cp.Trigger.Params = cloneAnyMap(r.Trigger.Params)
		cp.Conditions = make([]WaggleCondition, len(r.Conditions))
		for j, c := range r.Conditions {
			c.Params = cloneAnyMap(c.Params)
			cp.Conditions[j] = c
		}
		cp.Actions = make([]WaggleAction, len(r.Actions))
		for j, a := range r.Actions {
			a.Params = cloneAnyMap(a.Params)
			cp.Actions[j] = a
		}
		out[i] = cp
	}
	return out
}

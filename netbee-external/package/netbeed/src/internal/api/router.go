// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2027 Y.A.C. (yalcer)
// Project: NetBeeRF (https://github.com/yalcer/NetBee)

package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/yalcer/netbee/netbeed/internal/auth"
	"github.com/yalcer/netbee/netbeed/internal/config"
	"github.com/yalcer/netbee/netbeed/internal/sys"
	"github.com/yalcer/netbee/netbeed/internal/waggle"
)

var errPayloadTooLarge = errors.New("request body exceeds maximum allowed size")

type Server struct {
	Cfg        config.RuntimeConfig
	Store      *config.Store
	Auth       *auth.Manager
	Rollback   *sys.RollbackManager
	Version    string
	DNSCli     *http.Client
	DHCPCli    *http.Client
	diagSem    chan struct{} // caps concurrent diagnostic subprocesses (ping/mtr/iperf3/tcpdump)
	sseSem     chan struct{} // caps concurrent /system/stream SSE subscribers
	iperfSrv   *iperfServerManager
	watchdog   *connectivityWatchdog
	rdnsCache  *reverseDNSCache
	ota        *otaManager
	i18n       *i18nManager
	ddns       *ddnsManager
	peaks      *trafficPeakTracker
	hub          *telemetryHub
	telemetry    *localTelemetry
	presence     *neighborPresenceTracker
	waggleBridge *serverWaggleBridge
	waggle       *waggle.Engine
	bindHookMu   sync.RWMutex
	bindSyncHook func()
	dnsMu        sync.Mutex // serializes live netbee-dnsd / netbee-dhcpd control RPCs
	netApplyMu   sync.Mutex // serializes WAN/LAN/IPv6 interface reconfigurations and rollback hooks
	fwMu         sync.Mutex // serializes nftables drop-in generation, validation, and reloads
}

func NewServer(cfg config.RuntimeConfig, store *config.Store, authMgr *auth.Manager, version string) *Server {
	peaksPath := ""
	rollbackJournalPath := ""
	if cfg.StatePath != "" {
		stateDir := filepath.Dir(cfg.StatePath)
		peaksPath = filepath.Join(stateDir, "traffic-peaks.json")
		rollbackJournalPath = filepath.Join(stateDir, ".rollback", "pending.json")
	}
	peaks := newTrafficPeakTracker(peaksPath)
	srv := &Server{
		Cfg:      cfg,
		Store:    store,
		Auth:     authMgr,
		Rollback: sys.NewRollbackManagerWithJournal(rollbackJournalPath),
		Version:  version,
		DNSCli:   newUnixHTTPClient(cfg.DNSSocketPath),
		DHCPCli:  newUnixHTTPClient(cfg.DHCPSocketPath),
		diagSem:   make(chan struct{}, 2),
		sseSem:    make(chan struct{}, 16),
		iperfSrv:  newIperfServerManager(),
		watchdog:  newConnectivityWatchdog(),
		rdnsCache: newReverseDNSCache(),
		ota:       newOTAManager(),
		i18n:      newI18nManager(),
		ddns:      newDDNSManager(),
		peaks:     peaks,
		hub:       newTelemetryHub(peaks),
		telemetry: newLocalTelemetry(cfg.StatePath, version),
		presence:  newNeighborPresenceTracker(),
	}
	srv.waggleBridge = newServerWaggleBridge(srv)
	srv.waggle = waggle.NewEngine(srv.waggleBridge)
	return srv
}

func (s *Server) Close() {
	if s.waggle != nil {
		s.waggle.Stop()
	}
	// Revert any unconfirmed 60-second anti-lockout mutation before shutdown
	// so a restart or SIGTERM never permanently commits broken network/firewall state.
	if s.Rollback != nil && s.Rollback.Status().Active {
		log.Printf("shutdown with unconfirmed rollback transaction — reverting pending changes")
		s.Rollback.RevertNow()
	}
	if s.hub != nil {
		s.hub.Stop()
	}
	if s.iperfSrv != nil {
		s.iperfSrv.Stop()
	}
	if s.peaks != nil {
		s.peaks.Stop()
	}
}

func (s *Server) acquireDiagSlot() (func(), bool) {
	select {
	case s.diagSem <- struct{}{}:
		return func() { <-s.diagSem }, true
	default:
		return nil, false
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Public / Auth endpoints
	mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/logout", s.requireAuth(s.handleLogout))
	mux.HandleFunc("GET /api/v1/auth/me", s.requireAuth(s.handleMe))
	mux.HandleFunc("POST /api/v1/auth/password", s.requireAuth(s.handleChangePassword))

	// Unified initial UI bootstrap (combines 7 core read slices into one HTTP round-trip)
	mux.HandleFunc("GET /api/v1/bootstrap", s.requireAuth(s.handleBootstrap))

	// System, Hardware Telemetry, Sysctl, TLS, Logs, Rollback & Backup
	mux.HandleFunc("GET /api/v1/system/overview", s.requireAuth(s.handleSystemOverview))
	mux.HandleFunc("GET /api/v1/system/stream", s.requireAuth(s.handleSystemStream))
	mux.HandleFunc("GET /api/v1/system/services", s.requireAuth(s.handleListServices))
	mux.HandleFunc("POST /api/v1/system/services/{name}/{action}", s.requireAuth(s.handleServiceAction))
	mux.HandleFunc("GET /api/v1/system/users", s.requireAuth(s.handleGetOSUsers))
	mux.HandleFunc("PUT /api/v1/system/users/{username}/password", s.requireAuth(s.handleSetOSUserPassword))
	mux.HandleFunc("PUT /api/v1/system/hostname", s.requireAuth(s.handleSetHostname))
	mux.HandleFunc("GET /api/v1/system/timezones", s.requireAuth(s.handleGetTimezones))
	mux.HandleFunc("PUT /api/v1/system/timezone", s.requireAuth(s.handleSetTimezone))
	mux.HandleFunc("GET /api/v1/system/sysctl", s.requireAuth(s.handleGetSysctl))
	mux.HandleFunc("PUT /api/v1/system/sysctl", s.requireAuth(s.handleSetSysctl))
	mux.HandleFunc("GET /api/v1/system/rclocal", s.requireAuth(s.handleGetRCLocal))
	mux.HandleFunc("PUT /api/v1/system/rclocal", s.requireAuth(s.handleSetRCLocal))
	mux.HandleFunc("GET /api/v1/system/watchdog", s.requireAuth(s.handleGetWatchdog))
	mux.HandleFunc("PUT /api/v1/system/watchdog", s.requireAuth(s.handleSetWatchdog))
	mux.HandleFunc("POST /api/v1/system/watchdog/probe", s.requireAuth(s.handleProbeWatchdog))
	mux.HandleFunc("GET /api/v1/system/tls", s.requireAuth(s.handleGetTLS))
	mux.HandleFunc("GET /api/v1/system/tls/ca.crt", s.requireAuth(s.handleDownloadLocalCA))
	mux.HandleFunc("PUT /api/v1/system/tls", s.requireAuth(s.handleSetTLS))
	mux.HandleFunc("DELETE /api/v1/system/tls", s.requireAuth(s.handleDeleteTLS))
	mux.HandleFunc("POST /api/v1/system/reboot", s.requireAuth(s.handleReboot))
	mux.HandleFunc("POST /api/v1/system/poweroff", s.requireAuth(s.handlePoweroff))
	mux.HandleFunc("POST /api/v1/system/factory-reset", s.requireAuth(s.handleFactoryReset))
	mux.HandleFunc("GET /api/v1/system/pending-commit", s.requireAuth(s.handlePendingCommit))
	mux.HandleFunc("POST /api/v1/system/confirm", s.requireAuth(s.handleConfirmCommit))
	mux.HandleFunc("POST /api/v1/system/rollback", s.requireAuth(s.handleRollbackNow))
	mux.HandleFunc("POST /api/v1/system/backup", s.requireAuth(s.handleBackupDownload))
	mux.HandleFunc("GET /api/v1/system/backup/files", s.requireAuth(s.handleGetBackupFiles))
	mux.HandleFunc("POST /api/v1/system/restore", s.requireAuth(s.handleBackupRestore))
	mux.HandleFunc("GET /api/v1/system/ota/status", s.requireAuth(s.handleOTAStatus))
	mux.HandleFunc("GET /api/v1/system/ota/check", s.requireAuth(s.handleOTACheck))
	mux.HandleFunc("GET /api/v1/system/telemetry/events", s.requireAuth(s.handleGetTelemetryEvents))
	mux.HandleFunc("DELETE /api/v1/system/telemetry/events", s.requireAuth(s.handleClearTelemetryEvents))
	mux.HandleFunc("GET /api/v1/system/support-bundle", s.requireAuth(s.handleDownloadSupportBundle))
	mux.HandleFunc("GET /api/v1/system/ota/progress", s.requireAuth(s.handleOTAProgress))
	mux.HandleFunc("POST /api/v1/system/ota/inspect", s.requireAuth(s.handleOTAInspect))
	mux.HandleFunc("POST /api/v1/system/ota/install", s.requireAuth(s.handleOTAInstall))
	mux.HandleFunc("POST /api/v1/system/ota/mark-good", s.requireAuth(s.handleOTAMarkGood))
	mux.HandleFunc("POST /api/v1/system/ota/rollback", s.requireAuth(s.handleOTARollback))
	mux.HandleFunc("POST /api/v1/system/ota/reboot", s.requireAuth(s.handleOTAReboot))
	mux.HandleFunc("GET /api/v1/logs/system", s.requireAuth(s.handleSystemLogs))
	mux.HandleFunc("GET /api/v1/logs/kernel", s.requireAuth(s.handleKernelLogs))
	mux.HandleFunc("POST /api/v1/logs/rotate", s.requireAuth(s.handleLogsRotate))
	mux.HandleFunc("POST /api/v1/logs/clear", s.requireAuth(s.handleLogsClear))

	// Network: Interfaces, Link State/Labels, Ethtool, Static Routes, Neighbors, LAN, WAN & Atomic Role Swap
	mux.HandleFunc("GET /api/v1/network/interfaces", s.requireAuth(s.handleInterfaces))
	mux.HandleFunc("POST /api/v1/network/interfaces/{iface}/state", s.requireAuth(s.handleSetInterfaceState))
	mux.HandleFunc("PUT /api/v1/network/interfaces/{iface}/label", s.requireAuth(s.handleSetInterfaceLabel))
	mux.HandleFunc("GET /api/v1/network/ethtool/{iface}", s.requireAuth(s.handleGetEthtool))
	mux.HandleFunc("PUT /api/v1/network/ethtool/{iface}", s.requireAuth(s.handleSetEthtool))
	mux.HandleFunc("GET /api/v1/network/routes", s.requireAuth(s.handleRoutes))
	mux.HandleFunc("POST /api/v1/network/routes", s.requireAuth(s.handleAddRoute))
	mux.HandleFunc("DELETE /api/v1/network/routes", s.requireAuth(s.handleDelRoute))
	mux.HandleFunc("DELETE /api/v1/network/routes/{id}", s.requireAuth(s.handleDelRouteByID))
	mux.HandleFunc("GET /api/v1/network/neighbors", s.requireAuth(s.handleNeighbors))
	mux.HandleFunc("POST /api/v1/network/devices/pause", s.requireAuth(s.handleSetDevicePause))
	mux.HandleFunc("GET /api/v1/network/wan", s.requireAuth(s.handleGetWAN))
	mux.HandleFunc("PUT /api/v1/network/wan", s.requireAuth(s.handleSetWAN))
	mux.HandleFunc("POST /api/v1/network/wan/reconnect", s.requireAuth(s.handleWANReconnect))
	mux.HandleFunc("GET /api/v1/network/lan", s.requireAuth(s.handleGetLAN))
	mux.HandleFunc("PUT /api/v1/network/lan", s.requireAuth(s.handleSetLAN))
	mux.HandleFunc("POST /api/v1/network/swap", s.requireAuth(s.handleSwapNetworkRoles))

	// Firewall (nftables), Rules/Port-Forwards CRUD, Raw Custom .nft, Flow Offload & Conntrack
	mux.HandleFunc("GET /api/v1/firewall/ruleset", s.requireAuth(s.handleFirewallRuleset))
	mux.HandleFunc("GET /api/v1/firewall/config", s.requireAuth(s.handleGetFirewallConfig))
	mux.HandleFunc("PUT /api/v1/firewall/config", s.requireAuth(s.handleSetFirewallConfig))
	mux.HandleFunc("PATCH /api/v1/firewall/toggles", s.requireAuth(s.handlePatchFirewallToggles))
	mux.HandleFunc("PUT /api/v1/firewall/aliases", s.requireAuth(s.handleSetFirewallAliases))
	mux.HandleFunc("POST /api/v1/firewall/rules", s.requireAuth(s.handleAddFirewallRule))
	mux.HandleFunc("PUT /api/v1/firewall/rules/{id}", s.requireAuth(s.handleUpdateFirewallRule))
	mux.HandleFunc("DELETE /api/v1/firewall/rules/{id}", s.requireAuth(s.handleDelFirewallRule))
	mux.HandleFunc("POST /api/v1/firewall/port-forwards", s.requireAuth(s.handleAddPortForward))
	mux.HandleFunc("PUT /api/v1/firewall/port-forwards/{id}", s.requireAuth(s.handleUpdatePortForward))
	mux.HandleFunc("DELETE /api/v1/firewall/port-forwards/{id}", s.requireAuth(s.handleDelPortForward))
	mux.HandleFunc("GET /api/v1/firewall/raw", s.requireAuth(s.handleGetFirewallRaw))
	mux.HandleFunc("PUT /api/v1/firewall/raw", s.requireAuth(s.handleSetFirewallRaw))
	mux.HandleFunc("PUT /api/v1/firewall/offload", s.requireAuth(s.handleSetFlowOffload))
	mux.HandleFunc("POST /api/v1/firewall/reload", s.requireAuth(s.handleReloadFirewall))
	mux.HandleFunc("GET /api/v1/firewall/conntrack", s.requireAuth(s.handleGetConntrack))
	mux.HandleFunc("DELETE /api/v1/firewall/conntrack", s.requireAuth(s.handleFlushConntrack))

	// DNS & DHCP (netbee-dnsd & netbee-dhcpd via Unix Domain Sockets)
	mux.HandleFunc("GET /api/v1/dns/status", s.requireAuth(s.controlEndpoint(http.MethodGet, "status", false)))
	mux.HandleFunc("GET /api/v1/dns/config", s.requireAuth(s.controlEndpoint(http.MethodGet, "dns_info", false)))
	mux.HandleFunc("PUT /api/v1/dns/config", s.requireAuth(s.controlEndpoint(http.MethodPost, "dns_config", true)))
	mux.HandleFunc("POST /api/v1/dns/upstreams/test", s.requireAuth(s.controlEndpoint(http.MethodPost, "test_upstream_dns", true)))
	mux.HandleFunc("GET /api/v1/dns/stats", s.requireAuth(s.controlEndpoint(http.MethodGet, "stats", false)))
	mux.HandleFunc("POST /api/v1/dns/stats/reset", s.requireAuth(s.controlEndpoint(http.MethodPost, "stats_reset", false)))
	mux.HandleFunc("GET /api/v1/dns/stats/config", s.requireAuth(s.controlEndpoint(http.MethodGet, "stats/config", false)))
	mux.HandleFunc("PUT /api/v1/dns/stats/config", s.requireAuth(s.controlEndpoint(http.MethodPut, "stats/config/update", true)))
	mux.HandleFunc("GET /api/v1/dns/querylog", s.requireAuth(s.controlEndpoint(http.MethodGet, "querylog", false)))
	mux.HandleFunc("POST /api/v1/dns/querylog/clear", s.requireAuth(s.controlEndpoint(http.MethodPost, "querylog_clear", false)))
	mux.HandleFunc("GET /api/v1/dns/querylog/config", s.requireAuth(s.controlEndpoint(http.MethodGet, "querylog/config", false)))
	mux.HandleFunc("PUT /api/v1/dns/querylog/config", s.requireAuth(s.controlEndpoint(http.MethodPut, "querylog/config/update", true)))
	mux.HandleFunc("GET /api/v1/dns/mobileconfig/doh", s.requireAuth(s.controlEndpoint(http.MethodGet, "apple/doh.mobileconfig", false)))
	mux.HandleFunc("GET /api/v1/dns/mobileconfig/dot", s.requireAuth(s.controlEndpoint(http.MethodGet, "apple/dot.mobileconfig", false)))
	mux.HandleFunc("GET /api/v1/dns/encryption", s.requireAuth(s.controlEndpoint(http.MethodGet, "tls/status", false)))
	mux.HandleFunc("PUT /api/v1/dns/encryption", s.requireAuth(s.controlEndpoint(http.MethodPost, "tls/configure", true)))
	mux.HandleFunc("POST /api/v1/dns/encryption/validate", s.requireAuth(s.controlEndpoint(http.MethodPost, "tls/validate", true)))
	mux.HandleFunc("GET /api/v1/dns/access", s.requireAuth(s.controlEndpoint(http.MethodGet, "access/list", false)))
	mux.HandleFunc("PUT /api/v1/dns/access", s.requireAuth(s.controlEndpoint(http.MethodPost, "access/set", true)))
	mux.HandleFunc("GET /api/v1/dns/filters", s.requireAuth(s.controlEndpoint(http.MethodGet, "filtering/status", false)))
	mux.HandleFunc("POST /api/v1/dns/filters", s.requireAuth(s.controlEndpoint(http.MethodPost, "filtering/add_url", true)))
	mux.HandleFunc("PUT /api/v1/dns/filters", s.requireAuth(s.controlEndpoint(http.MethodPost, "filtering/set_url", true)))
	mux.HandleFunc("DELETE /api/v1/dns/filters", s.requireAuth(s.controlEndpoint(http.MethodPost, "filtering/remove_url", true)))
	mux.HandleFunc("POST /api/v1/dns/filters/refresh", s.requireAuth(s.handleDNSFiltersRefresh))
	mux.HandleFunc("POST /api/v1/dns/filtering/config", s.requireAuth(s.controlEndpoint(http.MethodPost, "filtering/config", true)))
	mux.HandleFunc("PUT /api/v1/dns/filtering/config", s.requireAuth(s.controlEndpoint(http.MethodPost, "filtering/config", true)))
	mux.HandleFunc("GET /api/v1/dns/filtering/check-host", s.requireAuth(s.controlEndpoint(http.MethodGet, "filtering/check_host", false)))
	mux.HandleFunc("PUT /api/v1/dns/rules", s.requireAuth(s.controlEndpoint(http.MethodPost, "filtering/set_rules", true)))
	mux.HandleFunc("GET /api/v1/dns/blocked-services", s.requireAuth(s.controlEndpoint(http.MethodGet, "blocked_services/get", false)))
	mux.HandleFunc("GET /api/v1/dns/blocked-services/all", s.requireAuth(s.controlEndpoint(http.MethodGet, "blocked_services/all", false)))
	mux.HandleFunc("PUT /api/v1/dns/blocked-services", s.requireAuth(s.handleDNSBlockedServicesSet))
	mux.HandleFunc("POST /api/v1/dns/cache/clear", s.requireAuth(s.controlEndpoint(http.MethodPost, "cache_clear", false)))
	mux.HandleFunc("POST /api/v1/dns/protection", s.requireAuth(s.controlEndpoint(http.MethodPost, "protection", true)))
	mux.HandleFunc("GET /api/v1/dns/rewrites", s.requireAuth(s.controlEndpoint(http.MethodGet, "rewrite/list", false)))
	mux.HandleFunc("GET /api/v1/dns/rewrites/settings", s.requireAuth(s.controlEndpoint(http.MethodGet, "rewrite/settings", false)))
	mux.HandleFunc("PUT /api/v1/dns/rewrites/settings", s.requireAuth(s.controlEndpoint(http.MethodPut, "rewrite/settings/update", true)))
	mux.HandleFunc("POST /api/v1/dns/rewrites", s.requireAuth(s.controlEndpoint(http.MethodPost, "rewrite/add", true)))
	mux.HandleFunc("PUT /api/v1/dns/rewrites", s.requireAuth(s.controlEndpoint(http.MethodPut, "rewrite/update", true)))
	mux.HandleFunc("DELETE /api/v1/dns/rewrites", s.requireAuth(s.controlEndpoint(http.MethodPost, "rewrite/delete", true)))
	mux.HandleFunc("GET /api/v1/dns/safesearch", s.requireAuth(s.controlEndpoint(http.MethodGet, "safesearch/status", false)))
	mux.HandleFunc("PUT /api/v1/dns/safesearch", s.requireAuth(s.controlEndpoint(http.MethodPut, "safesearch/settings", true)))
	mux.HandleFunc("GET /api/v1/dns/safebrowsing", s.requireAuth(s.controlEndpoint(http.MethodGet, "safebrowsing/status", false)))
	mux.HandleFunc("POST /api/v1/dns/safebrowsing", s.requireAuth(s.controlToggleEndpoint("safebrowsing")))
	mux.HandleFunc("PUT /api/v1/dns/safebrowsing", s.requireAuth(s.controlToggleEndpoint("safebrowsing")))
	mux.HandleFunc("GET /api/v1/dns/parental", s.requireAuth(s.controlEndpoint(http.MethodGet, "parental/status", false)))
	mux.HandleFunc("POST /api/v1/dns/parental", s.requireAuth(s.controlToggleEndpoint("parental")))
	mux.HandleFunc("PUT /api/v1/dns/parental", s.requireAuth(s.controlToggleEndpoint("parental")))
	mux.HandleFunc("GET /api/v1/dns/clients", s.requireAuth(s.controlEndpoint(http.MethodGet, "clients", false)))
	mux.HandleFunc("POST /api/v1/dns/clients/search", s.requireAuth(s.controlEndpoint(http.MethodPost, "clients/search", true)))
	mux.HandleFunc("POST /api/v1/dns/clients", s.requireAuth(s.controlEndpoint(http.MethodPost, "clients/add", true)))
	mux.HandleFunc("PUT /api/v1/dns/clients", s.requireAuth(s.controlEndpoint(http.MethodPost, "clients/update", true)))
	mux.HandleFunc("DELETE /api/v1/dns/clients", s.requireAuth(s.controlEndpoint(http.MethodPost, "clients/delete", true)))
	mux.HandleFunc("GET /api/v1/dhcp/status", s.requireAuth(s.controlEndpoint(http.MethodGet, "dhcp/status", false)))
	mux.HandleFunc("GET /api/v1/dhcp/interfaces", s.requireAuth(s.controlEndpoint(http.MethodGet, "dhcp/interfaces", false)))
	mux.HandleFunc("POST /api/v1/dhcp/find-active", s.requireAuth(s.controlEndpoint(http.MethodPost, "dhcp/find_active_dhcp", true)))
	mux.HandleFunc("PUT /api/v1/dhcp/config", s.requireAuth(s.controlEndpoint(http.MethodPost, "dhcp/set_config", true)))
	mux.HandleFunc("POST /api/v1/dhcp/reset", s.requireAuth(s.handleDHCPReset))
	mux.HandleFunc("POST /api/v1/dhcp/leases/reset", s.requireAuth(s.controlEndpoint(http.MethodPost, "dhcp/reset_leases", false)))
	mux.HandleFunc("GET /api/v1/dhcp/options", s.requireAuth(s.handleDHCPOptionsGet))
	mux.HandleFunc("PUT /api/v1/dhcp/options", s.requireAuth(s.handleDHCPOptionsSet))
	mux.HandleFunc("POST /api/v1/dhcp/leases/static", s.requireAuth(s.controlEndpoint(http.MethodPost, "dhcp/add_static_lease", true)))
	mux.HandleFunc("PUT /api/v1/dhcp/leases/static", s.requireAuth(s.controlEndpoint(http.MethodPost, "dhcp/update_static_lease", true)))
	mux.HandleFunc("DELETE /api/v1/dhcp/leases/static", s.requireAuth(s.controlEndpoint(http.MethodPost, "dhcp/remove_static_lease", true)))

	// WireGuard VPN (Server wg0 & Outbound Client wg1)
	mux.HandleFunc("GET /api/v1/vpn/wireguard", s.requireAuth(s.handleGetWireGuard))
	mux.HandleFunc("PUT /api/v1/vpn/wireguard", s.requireAuth(s.handleSetWireGuard))
	mux.HandleFunc("POST /api/v1/vpn/wireguard/peers", s.requireAuth(s.handleAddWireGuardPeer))
	mux.HandleFunc("PATCH /api/v1/vpn/wireguard/peers/{id}", s.requireAuth(s.handlePatchWireGuardPeer))
	mux.HandleFunc("DELETE /api/v1/vpn/wireguard/peers/{id}", s.requireAuth(s.handleDelWireGuardPeer))
	mux.HandleFunc("GET /api/v1/vpn/wireguard-client", s.requireAuth(s.handleGetWireGuardClient))
	mux.HandleFunc("PUT /api/v1/vpn/wireguard-client", s.requireAuth(s.handleSetWireGuardClient))
	mux.HandleFunc("POST /api/v1/vpn/wireguard-client/import", s.requireAuth(s.handleImportWireGuardClientConf))
	mux.HandleFunc("GET /api/v1/vpn/wireguard-clients", s.requireAuth(s.handleListWireGuardClients))
	mux.HandleFunc("POST /api/v1/vpn/wireguard-clients", s.requireAuth(s.handleCreateWireGuardClient))
	mux.HandleFunc("PUT /api/v1/vpn/wireguard-clients/{iface}", s.requireAuth(s.handleUpdateWireGuardClient))
	mux.HandleFunc("DELETE /api/v1/vpn/wireguard-clients/{iface}", s.requireAuth(s.handleDeleteWireGuardClient))

	// SQM/CAKE QoS & vnStat Traffic
	mux.HandleFunc("GET /api/v1/qos/sqm", s.requireAuth(s.handleGetSQM))
	mux.HandleFunc("PUT /api/v1/qos/sqm", s.requireAuth(s.handleSetSQM))
	mux.HandleFunc("GET /api/v1/qos/smart", s.requireAuth(s.handleGetSmartQoS))
	mux.HandleFunc("PUT /api/v1/qos/smart", s.requireAuth(s.handleSetSmartQoS))
	mux.HandleFunc("PUT /api/v1/qos/smart/device", s.requireAuth(s.handleSetSmartQoSDevice))
	mux.HandleFunc("GET /api/v1/traffic/vnstat", s.requireAuth(s.handleGetVnStat))
	mux.HandleFunc("POST /api/v1/traffic/vnstat/interface", s.requireAuth(s.handleVnStatIface))
	mux.HandleFunc("GET /api/v1/traffic/live", s.requireAuth(s.handleLiveTraffic))
	mux.HandleFunc("GET /api/v1/traffic/peaks", s.requireAuth(s.handleGetTrafficPeaks))
	mux.HandleFunc("POST /api/v1/traffic/peaks/reset", s.requireAuth(s.handleResetTrafficPeaks))

	// NTP (Chrony), IPv6 (radvd/dhcpcd), SSH (Dropbear), Waggle Actions & DDNS
	mux.HandleFunc("GET /api/v1/services/ntp", s.requireAuth(s.handleGetNTP))
	mux.HandleFunc("PUT /api/v1/services/ntp", s.requireAuth(s.handleSetNTP))
	mux.HandleFunc("GET /api/v1/services/ipv6", s.requireAuth(s.handleGetIPv6))
	mux.HandleFunc("PUT /api/v1/services/ipv6", s.requireAuth(s.handleSetIPv6))
	mux.HandleFunc("GET /api/v1/services/ssh", s.requireAuth(s.handleGetSSH))
	mux.HandleFunc("PUT /api/v1/services/ssh", s.requireAuth(s.handleSetSSH))
	mux.HandleFunc("POST /api/v1/services/ssh/keys", s.requireAuth(s.handleAddSSHKey))
	mux.HandleFunc("DELETE /api/v1/services/ssh/keys/{index}", s.requireAuth(s.handleDelSSHKey))
	mux.HandleFunc("GET /api/v1/services/ddns", s.requireAuth(s.handleGetDDNS))
	mux.HandleFunc("PUT /api/v1/services/ddns", s.requireAuth(s.handleSetDDNS))
	mux.HandleFunc("POST /api/v1/services/ddns/update", s.requireAuth(s.handleTriggerDDNS))

	// Waggle Actions (native event + schedule automation engine, replaces crond)
	mux.HandleFunc("GET /api/v1/waggle/catalog", s.requireAuth(s.handleWaggleCatalog))
	mux.HandleFunc("GET /api/v1/waggle/rules", s.requireAuth(s.handleWaggleListRules))
	mux.HandleFunc("POST /api/v1/waggle/rules", s.requireAuth(s.handleWaggleCreateRule))
	mux.HandleFunc("PUT /api/v1/waggle/rules/{id}", s.requireAuth(s.handleWaggleUpdateRule))
	mux.HandleFunc("PATCH /api/v1/waggle/rules/{id}/toggle", s.requireAuth(s.handleWaggleToggleRule))
	mux.HandleFunc("DELETE /api/v1/waggle/rules/{id}", s.requireAuth(s.handleWaggleDeleteRule))
	mux.HandleFunc("POST /api/v1/waggle/rules/{id}/run", s.requireAuth(s.handleWaggleRunRule))
	mux.HandleFunc("GET /api/v1/waggle/runs", s.requireAuth(s.handleWaggleListRuns))
	mux.HandleFunc("DELETE /api/v1/waggle/runs", s.requireAuth(s.handleWaggleClearRuns))
	mux.HandleFunc("POST /api/v1/waggle/webhook-test", s.requireAuth(s.handleWaggleWebhookTest))

	// Diagnostics & Temporary Local iperf3 Benchmark Server
	mux.HandleFunc("POST /api/v1/diag/ping", s.requireAuth(s.handleDiagPing))
	mux.HandleFunc("POST /api/v1/diag/mtr", s.requireAuth(s.handleDiagMTR))
	mux.HandleFunc("POST /api/v1/diag/iperf3", s.requireAuth(s.handleDiagIperf3))
	mux.HandleFunc("GET /api/v1/diag/iperf3/server", s.requireAuth(s.handleGetIperf3Server))
	mux.HandleFunc("POST /api/v1/diag/iperf3/server", s.requireAuth(s.handleStartIperf3Server))
	mux.HandleFunc("DELETE /api/v1/diag/iperf3/server", s.requireAuth(s.handleStopIperf3Server))
	mux.HandleFunc("POST /api/v1/diag/dns", s.requireAuth(s.handleDiagDNS))
	mux.HandleFunc("POST /api/v1/diag/capture", s.requireAuth(s.handleDiagCapture))
	mux.HandleFunc("POST /api/v1/diag/wol", s.requireAuth(s.handleDiagWoL))
	mux.HandleFunc("POST /api/v1/diag/rdns", s.requireAuth(s.handleDiagRDNS))

	mux.HandleFunc("GET /api/v1/i18n/active", s.handleI18nActive)
	mux.HandleFunc("GET /api/v1/i18n/installed", s.requireAuth(s.handleI18nInstalled))
	mux.HandleFunc("GET /api/v1/i18n/catalog", s.requireAuth(s.handleI18nCatalog))
	mux.HandleFunc("POST /api/v1/i18n/install", s.requireAuth(s.handleI18nInstall))
	mux.HandleFunc("PUT /api/v1/i18n/active", s.requireAuth(s.handleI18nSetActive))
	mux.HandleFunc("DELETE /api/v1/i18n/pack/{code}", s.requireAuth(s.handleI18nDeletePack))

	// Static User Frontend Hosting (SPA fallback from web_dir)
	mux.HandleFunc("/", s.handleStaticFrontend)

	return s.lanOnlyGuard(s.corsMiddleware(s.securityHeaders(s.gzipMiddleware(mux))))
}

// LANOnlyGuard provides defense-in-depth by rejecting HTTP/HTTPS requests arriving on
// the WAN interface IP even if nftables is momentarily flushed or misconfigured.
func (s *Server) LANOnlyGuard(next http.Handler) http.Handler {
	return s.lanOnlyGuard(next)
}

func (s *Server) lanOnlyGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && la != nil {
			host, _, err := net.SplitHostPort(la.String())
			if err != nil {
				host = la.String()
			}
			addr, pErr := netip.ParseAddr(host)
			if pErr != nil {
				writeErr(w, http.StatusForbidden, "management plane restricted to LAN, WireGuard, and loopback")
				return
			}
			if !addr.IsLoopback() {
				bind := s.Store.NetworkBindSnapshot()
				zone := addr.Zone()
				localIP := net.IP(addr.AsSlice())
				allowed := false
				if zone != "" {
					if zone == bind.LANIface || (bind.WGEnabled && zone == bind.WGIface) {
						allowed = true
					}
				} else {
					if lanIP := net.ParseIP(bind.LANIP); lanIP != nil && localIP.Equal(lanIP) {
						allowed = true
					}
					if !allowed && bind.WGEnabled {
						if wgIP, _, err := net.ParseCIDR(bind.WGAddress); err == nil && wgIP != nil && localIP.Equal(wgIP) {
							allowed = true
						}
					}
					if !allowed && bind.LANIface != "" {
						if iface, err := net.InterfaceByName(bind.LANIface); err == nil {
							if addrs, err := iface.Addrs(); err == nil {
								for _, a := range addrs {
									if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.Equal(localIP) {
										allowed = true
										break
									}
								}
							}
						}
					}
				}
				if !allowed {
					writeErr(w, http.StatusForbidden, "management plane restricted to LAN, WireGuard, and loopback")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		if r.TLS != nil {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		// Enforce default body read deadline on standard endpoints to defeat Slowloris DoS
		// (long-running SSE streams, OTA uploads, and backup restores manage their own deadlines).
		if r.URL.Path != "/api/v1/system/stream" &&
			!strings.HasPrefix(r.URL.Path, "/api/v1/system/ota/") &&
			r.URL.Path != "/api/v1/system/restore" {
			rc := http.NewResponseController(w)
			_ = rc.SetReadDeadline(time.Now().Add(30 * time.Second))
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Add("Vary", "Origin")
			if s.originAllowed(origin) {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-CSRF-Token, X-Backup-Passphrase, X-Backup-Passphrase-B64")
				if r.Method == http.MethodOptions {
					w.WriteHeader(http.StatusNoContent)
					return
				}
			} else if r.Method == http.MethodOptions && !isSameOrigin(r, origin) {
				writeErr(w, http.StatusForbidden, "origin not allowed")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// originAllowed never permits wildcard "*" with credentials, preventing cross-origin credential theft.
func (s *Server) originAllowed(origin string) bool {
	if origin == "" || origin == "*" {
		return false
	}
	for _, allowed := range s.Cfg.CORSOrigins {
		if allowed != "" && allowed != "*" && strings.EqualFold(allowed, origin) {
			return true
		}
	}
	return false
}

func normalizeHostPort(hostPort, scheme string) string {
	hostPort = strings.ToLower(strings.TrimSpace(hostPort))
	h, p, err := net.SplitHostPort(hostPort)
	if err != nil {
		h = strings.Trim(hostPort, "[]")
		if strings.Contains(h, ":") {
			return "[" + h + "]"
		}
		return h
	}
	if (scheme == "https" && p == "443") || (scheme == "http" && p == "80") {
		if strings.Contains(h, ":") {
			return "[" + h + "]"
		}
		return h
	}
	return net.JoinHostPort(h, p)
}

func isSameOrigin(r *http.Request, origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || r.Host == "" {
		return false
	}
	reqScheme := "http"
	if r.TLS != nil {
		reqScheme = "https"
	}
	if !strings.EqualFold(u.Scheme, reqScheme) {
		return false
	}
	return normalizeHostPort(u.Host, strings.ToLower(u.Scheme)) == normalizeHostPort(r.Host, reqScheme)
}

// SetBindSyncHook registers a callback invoked whenever LAN IP or WireGuard server
// interface bindings change so netbeed re-scopes its HTTP/HTTPS listeners immediately.
func (s *Server) SetBindSyncHook(fn func()) {
	s.bindHookMu.Lock()
	s.bindSyncHook = fn
	s.bindHookMu.Unlock()
}

func (s *Server) notifyBindTargetsChanged() {
	s.bindHookMu.RLock()
	fn := s.bindSyncHook
	s.bindHookMu.RUnlock()
	if fn != nil {
		go fn()
	}
}

func (s *Server) RestoreRuntimeOnBoot() {
	// Recover any unconfirmed anti-lockout rollback journal left behind by a
	// power cut or crash before reading state.json or restoring runtime services.
	if s.Rollback != nil {
		if recovered, reason, err := s.Rollback.RecoverPendingFromDisk(); err != nil {
			log.Printf("boot rollback journal recovery error: %v", err)
		} else if recovered {
			log.Printf("boot recovered unconfirmed rollback journal (%s) — reloading confirmed state", reason)
			_ = s.Store.Reload()
			if os.Geteuid() == 0 {
				_, _ = sys.RunInitScript(10*time.Second, "/etc/init.d/S35nftables", "reload")
				_, _ = sys.RunInitScript(5*time.Second, "/etc/init.d/S84netbee-dhcpd", "restart")
				_, _ = sys.RunInitScript(5*time.Second, "/etc/init.d/S85netbee-dnsd", "restart")
			}
		}
	}
	CleanupStaleOTAFiles()
	if _, err := os.Stat(sysctlRouterConfPath); err == nil {
		_, _ = sys.Run(5*time.Second, "/sbin/sysctl", "-p", sysctlRouterConfPath)
	}
	if _, err := os.Stat("/usr/sbin/netbee-packet-steering"); err == nil {
		_, _ = sys.Run(5*time.Second, "/usr/sbin/netbee-packet-steering", "start")
	}
	st := s.Store.Get()
	syncInitScriptAutostarts(st.DisabledServices)
	reconcileDropbearOnBoot(st.DisabledServices)
	if _, err := os.Stat(nftVarsPath); err == nil {
		_ = syncNetIfConfigs(st)
		ipv6Enabled := st.WAN.IPv6PD || radvdConfExists()
		// Reconcile legacy dhcpcd.conf on upgraded appliances: remove ia_na on PPPoE PD
		// and ensure noipv6/noipv6rs are present when IPv6-PD is disabled so WAN RS stops.
		if rawDhcpcd, dErr := os.ReadFile("/etc/dhcpcd.conf"); dErr == nil {
			curDhcpcd := string(rawDhcpcd)
			needsDhcpcdSync := (st.WAN.IPv6PD && wanUsesPPPoE(st.WAN) && strings.Contains(curDhcpcd, "ia_na 1")) ||
				(!st.WAN.IPv6PD && (!strings.Contains(curDhcpcd, "noipv6\n") || !strings.Contains(curDhcpcd, "noipv6rs\n")))
			if needsDhcpcdSync {
				_ = config.AtomicWriteFile("/etc/dhcpcd.conf", []byte(RenderDHCPCDConf(st.LAN, st.WAN)), 0644)
				_, _ = sys.RunInitScript(10*time.Second, "/etc/init.d/S41dhcpcd", "restart")
			}
		}
		s.syncIPv6SecurityGate(st, ipv6Enabled, false)
	}
	restorePersistedEthtool(st.Ethtool)
	if len(st.CronJobs) > 0 {
		_ = s.syncWaggleScripts(st.WaggleRules)
	}
	if st.WireGuard.Enabled && st.WireGuard.PrivateKey != "" {
		if err := applyWireGuard(st.WireGuard); err != nil {
			log.Printf("boot restore WireGuard failed: %v", err)
		} else {
			log.Printf("boot restore WireGuard (%s) active", st.WireGuard.Interface)
			// Ensure netbee-dnsd is running and bound on wg0 once WireGuard comes up
			if !sys.ProcessRunning("netbee-dnsd") {
				dnsInit, _, _ := sys.ResolveServiceInitScript("/etc/init.d/S85netbee-dnsd")
				if _, sErr := os.Stat(dnsInit); sErr == nil {
					_, _ = sys.Run(8*time.Second, dnsInit, "start")
				}
			}
			s.notifyBindTargetsChanged()
		}
	}
	if st.AnyWireGuardClientEnabled() {
		if err := applyWireGuardClients(st.EffectiveWireGuardClients(), st.LAN, st); err != nil {
			log.Printf("boot restore WireGuard Clients failed (%v) — retrying asynchronously once WAN/DNS settles", err)
			go func() {
				for _, wait := range []time.Duration{3 * time.Second, 5 * time.Second, 8 * time.Second, 12 * time.Second, 20 * time.Second} {
					time.Sleep(wait)
					cur := s.Store.Get()
					if !cur.AnyWireGuardClientEnabled() {
						return
					}
					if err := applyWireGuardClients(cur.EffectiveWireGuardClients(), cur.LAN, cur); err == nil {
						log.Printf("boot restore WireGuard Clients active after retry")
						return
					}
				}
				log.Printf("boot restore WireGuard Clients retries exhausted")
			}()
		} else {
			log.Printf("boot restore WireGuard Clients active")
		}
	}
	if failed := restorePersistedRoutes(st.StaticRoutes); failed > 0 {
		go func() {
			for _, wait := range []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 15 * time.Second} {
				time.Sleep(wait)
				if restorePersistedRoutes(s.Store.Get().StaticRoutes) == 0 {
					log.Printf("boot restore static routes: all persisted routes active")
					return
				}
			}
		}()
	}
}

func readSysfsCarrier(iface string) (int, bool) {
	if iface == "" || !sys.ValidIface(iface) {
		return 0, false
	}
	b, err := os.ReadFile(filepath.Join("/sys/class/net", iface, "carrier"))
	if err != nil {
		return 0, false
	}
	if strings.TrimSpace(string(b)) == "1" {
		return 1, true
	}
	return 0, true
}

// StartLinkMonitor watches physical LAN and WAN carrier transitions (0 -> 1) so unplug/replug
// or downstream router / ONT reboots recover DHCP/PPPoE, IPv6 RA, and RPS immediately.
func (s *Server) checkCarrierTransitions(prev map[string]int) {
	st := s.Store.Get()
	lanIf := st.LAN.Interface
	if lanIf == "" {
		lanIf = "eth0"
	}
	wanIf := st.WAN.Interface
	if wanIf == "" {
		wanIf = "eth1"
	}

	if cur, ok := readSysfsCarrier(lanIf); ok {
		old, seen := prev[lanIf]
		prev[lanIf] = cur
		if seen && old == 0 && cur == 1 {
			log.Printf("link monitor: LAN (%s) carrier restored", lanIf)
			if _, err := os.Stat("/usr/sbin/netbee-packet-steering"); err == nil {
				_, _ = sys.Run(3*time.Second, "/usr/sbin/netbee-packet-steering", "start")
			}
			if _, err := os.Stat("/etc/radvd.conf"); err == nil && sys.ProcessRunning("radvd") {
				_, _ = sys.RunInitScript(5*time.Second, "/etc/init.d/S50radvd", "reload")
			}
			restorePersistedRoutes(st.StaticRoutes)
		}
	}

	if cur, ok := readSysfsCarrier(wanIf); ok {
		old, seen := prev[wanIf]
		prev[wanIf] = cur
		if seen && old == 1 && cur == 0 {
			log.Printf("link monitor: WAN (%s) carrier lost", wanIf)
			s.emitWaggleEvent("wan.down", "link_monitor", map[string]string{"wan.iface": wanIf}, nil)
		} else if seen && old == 0 && cur == 1 {
			log.Printf("link monitor: WAN (%s) carrier restored", wanIf)
			s.emitWaggleEvent("wan.up", "link_monitor", map[string]string{"wan.iface": wanIf}, nil)
			if _, err := os.Stat("/usr/sbin/netbee-packet-steering"); err == nil {
				_, _ = sys.Run(3*time.Second, "/usr/sbin/netbee-packet-steering", "start")
			}
			if st.WAN.Mode == "dhcp" {
				if sys.ProcessRunning("dhcpcd") {
					_, _ = sys.Run(5*time.Second, "dhcpcd", "-n", wanLogicalDev(st.WAN))
				}
			} else if st.WAN.Mode == "pppoe" || st.WAN.Mode == "ont_vlan" {
				if !sys.ProcessRunning("pppd") {
					_, _ = sys.Run(10*time.Second, "ifup", "-f", wanIf)
				}
			}
			if len(st.StaticRoutes) > 0 || (st.WireGuardClient.Enabled && st.WireGuardClient.PrivateKey != "") {
				go func() {
					time.Sleep(3 * time.Second)
					cur := s.Store.Get()
					if len(cur.StaticRoutes) > 0 {
						restorePersistedRoutes(cur.StaticRoutes)
					}
					if cur.WireGuardClient.Enabled && cur.WireGuardClient.PrivateKey != "" {
						wgIf := cur.WireGuardClient.Interface
						if wgIf == "" {
							wgIf = "wg1"
						}
						if _, sErr := os.Stat("/sys/class/net/" + wgIf); sErr != nil {
							if err := applyWireGuardClient(cur.WireGuardClient, cur.LAN, cur); err == nil {
								log.Printf("link monitor: restored WireGuard Client (%s) after WAN recovery", wgIf)
							}
						}
					}
				}()
			}
		}
	}
}

func (s *Server) StartLinkMonitor(ctx context.Context) {
	prev := make(map[string]int)
	s.checkCarrierTransitions(prev)

	// Prefer event-driven kernel Netlink RTMGRP_LINK notifications (~<5 ms reaction,
	// 60s safety-net tick = 97% fewer idle wakeups); fall back to 2s polling if unavailable.
	nlCh, nlOK := sys.WatchLinkEvents(ctx)
	interval := 2 * time.Second
	if nlOK {
		interval = 60 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case _, open := <-nlCh:
			if !open {
				// Netlink socket closed unexpectedly: degrade gracefully to 2s polling
				nlCh = nil
				ticker.Reset(2 * time.Second)
				continue
			}
			s.checkCarrierTransitions(prev)
		case <-ticker.C:
			s.checkCarrierTransitions(prev)
		}
	}
}

type authSessionCtxKey struct{}

func sessionFromRequest(r *http.Request) (auth.Session, bool) {
	if r == nil {
		return auth.Session{}, false
	}
	sess, ok := r.Context().Value(authSessionCtxKey{}).(auth.Session)
	return sess, ok
}

func (s *Server) currentSession(r *http.Request) (auth.Session, bool) {
	if sess, ok := sessionFromRequest(r); ok {
		return sess, true
	}
	return s.Auth.Authenticate(r)
}

func allowSetupMutationWhileDefault(path string) bool {
	switch path {
	case "/api/v1/auth/logout",
		"/api/v1/auth/password",
		"/api/v1/system/hostname",
		"/api/v1/system/timezone",
		"/api/v1/system/confirm",
		"/api/v1/system/rollback",
		"/api/v1/network/wan",
		"/api/v1/firewall/toggles",
		"/api/v1/i18n/install",
		"/api/v1/i18n/active":
		return true
	default:
		return false
	}
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, src, ok := s.Auth.AuthenticateWithSource(r)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "authentication required")
			return
		}
		// Enforce Origin/Sec-Fetch-Site + X-CSRF-Token on all cookie-authenticated mutating requests
		if src == auth.SourceCookie && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if origin := r.Header.Get("Origin"); origin != "" {
				if !isSameOrigin(r, origin) && !s.originAllowed(origin) {
					writeErr(w, http.StatusForbidden, "cross-origin cookie request rejected")
					return
				}
			} else if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
				writeErr(w, http.StatusForbidden, "cross-site cookie request rejected")
				return
			}
			hdr := r.Header.Get("X-CSRF-Token")
			if hdr == "" || !hmac.Equal([]byte(hdr), []byte(sess.CSRFToken)) {
				writeErr(w, http.StatusForbidden, "missing or invalid CSRF token")
				return
			}
		}
		// Block non-setup mutating API calls until the factory default admin password is changed
		if s.Auth.MustChangePassword() && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if !allowSetupMutationWhileDefault(r.URL.Path) {
				writeErr(w, http.StatusForbidden, "default admin password must be changed before modifying router configuration")
				return
			}
		}
		next(w, r.WithContext(context.WithValue(r.Context(), authSessionCtxKey{}, sess)))
	}
}

var gzipWriterPool = sync.Pool{
	New: func() any {
		gw, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		return gw
	},
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gw          *gzip.Writer
	wroteHeader bool
	bypass      bool
}

func (g *gzipResponseWriter) Unwrap() http.ResponseWriter {
	return g.ResponseWriter
}

func (g *gzipResponseWriter) WriteHeader(code int) {
	if g.wroteHeader {
		return
	}
	g.wroteHeader = true
	if code == http.StatusNoContent || code == http.StatusNotModified || g.Header().Get("Content-Encoding") != "" {
		g.bypass = true
		g.ResponseWriter.WriteHeader(code)
		return
	}
	g.Header().Del("Content-Length")
	g.Header().Set("Content-Encoding", "gzip")
	g.Header().Add("Vary", "Accept-Encoding")
	g.ResponseWriter.WriteHeader(code)
}

func (g *gzipResponseWriter) Write(p []byte) (int, error) {
	if !g.wroteHeader {
		if g.Header().Get("Content-Type") == "" {
			g.Header().Set("Content-Type", http.DetectContentType(p))
		}
		g.WriteHeader(http.StatusOK)
	}
	if g.bypass {
		return g.ResponseWriter.Write(p)
	}
	if g.gw == nil {
		gw := gzipWriterPool.Get().(*gzip.Writer)
		gw.Reset(g.ResponseWriter)
		g.gw = gw
	}
	return g.gw.Write(p)
}

func (g *gzipResponseWriter) Flush() {
	if g.gw != nil {
		_ = g.gw.Flush()
	}
	if fl, ok := g.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (g *gzipResponseWriter) Close() {
	if g.gw != nil {
		_ = g.gw.Close()
		g.gw.Reset(io.Discard)
		gzipWriterPool.Put(g.gw)
		g.gw = nil
	}
}

func isPrecompressedExt(ext string) bool {
	switch strings.ToLower(ext) {
	case ".woff2", ".woff", ".png", ".jpg", ".jpeg", ".webp", ".gif", ".gz", ".br", ".xz", ".raucb", ".nbak":
		return true
	}
	return false
}

func isCompressibleStaticExt(ext string) bool {
	switch strings.ToLower(ext) {
	case ".js", ".css", ".html", ".svg", ".json":
		return true
	}
	return false
}

// gzipMiddleware transparently compresses JSON API and text static responses
// while bypassing SSE streams, binary downloads, range requests, and pre-compressed assets.
func (s *Server) gzipMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead ||
			r.Header.Get("Range") != "" ||
			!strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			next.ServeHTTP(w, r)
			return
		}
		p := r.URL.Path
		if p == "/api/v1/system/stream" ||
			p == "/api/v1/system/backup" ||
			p == "/api/v1/diag/capture" ||
			p == "/api/v1/system/tls/ca.crt" ||
			strings.HasPrefix(p, "/api/v1/dns/mobileconfig/") ||
			isPrecompressedExt(filepath.Ext(p)) {
			next.ServeHTTP(w, r)
			return
		}
		grw := &gzipResponseWriter{ResponseWriter: w}
		defer grw.Close()
		next.ServeHTTP(grw, r)
	})
}

func (s *Server) serveStaticWithCaching(w http.ResponseWriter, r *http.Request, target string, info os.FileInfo, cacheControl string) {
	etag := fmt.Sprintf(`"nb-%s-%d-%d"`, s.Version, info.Size(), info.ModTime().Unix())
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", cacheControl)

	if inm := r.Header.Get("If-None-Match"); inm != "" && strings.Contains(inm, etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	ext := filepath.Ext(target)
	if isCompressibleStaticExt(ext) && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") && r.Header.Get("Range") == "" {
		gzTarget := target + ".gz"
		if gzInfo, err := os.Stat(gzTarget); err == nil && !gzInfo.IsDir() {
			if ct := mime.TypeByExtension(ext); ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Add("Vary", "Accept-Encoding")
			http.ServeFile(w, r, gzTarget)
			return
		}
	}
	http.ServeFile(w, r, target)
}

func (s *Server) handleStaticFrontend(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeErr(w, http.StatusNotFound, "endpoint not found")
		return
	}
	baseDir := filepath.Clean(s.Cfg.WebDir)
	indexPath := filepath.Join(baseDir, "index.html")
	indexInfo, err := os.Stat(indexPath)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"service": "netbeed",
			"version": s.Version,
			"status":  "ready",
			"web_dir": s.Cfg.WebDir,
			"message": "Place your frontend build files (index.html, assets/) in web_dir to serve the UI.",
			"api":     "/api/v1/health",
		})
		return
	}

	clean := filepath.Clean("/" + r.URL.Path)
	target := filepath.Join(baseDir, clean)
	if strings.HasPrefix(target, baseDir+string(os.PathSeparator)) {
		if info, err := os.Stat(target); err == nil && !info.IsDir() {
			cacheControl := "no-cache"
			if strings.HasPrefix(clean, "/assets/vendor/") {
				cacheControl = "public, max-age=604800, immutable"
			} else if r.URL.Query().Get("v") != "" {
				cacheControl = "public, max-age=31536000, immutable"
			}
			s.serveStaticWithCaching(w, r, target, info, cacheControl)
			return
		}
	}
	s.serveStaticWithCaching(w, r, indexPath, indexInfo, "no-cache")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeValidatedRawJSON(w http.ResponseWriter, status int, raw []byte, emptyFallback string) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		if emptyFallback == "" {
			emptyFallback = "{}"
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(emptyFallback))
		return
	}
	if !json.Valid(trimmed) {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error": "command returned invalid JSON output",
			"raw":   string(trimmed),
		})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(trimmed)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

func readBoundedBody(r *http.Request, maxBytes int64) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	defer r.Body.Close()
	buf, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(buf)) > maxBytes {
		return nil, errPayloadTooLarge
	}
	return buf, nil
}

func decodeJSON(r *http.Request, dst any) error {
	buf, err := readBoundedBody(r, 1<<20) // 1 MB max JSON payload
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(buf))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("unexpected trailing data after JSON payload")
	}
	return nil
}

// decodeOptionalJSON decodes a JSON request body when present, handling HTTP/2 and chunked
// transfers cleanly where r.ContentLength may be -1. Returns (true, nil) if a body was decoded.
func decodeOptionalJSON(r *http.Request, dst any) (bool, error) {
	buf, err := readBoundedBody(r, 1<<20)
	if err != nil {
		return false, err
	}
	if len(bytes.TrimSpace(buf)) == 0 {
		return false, nil
	}
	dec := json.NewDecoder(bytes.NewReader(buf))
	if err := dec.Decode(dst); err != nil {
		return false, err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return false, errors.New("unexpected trailing data after JSON payload")
	}
	return true, nil
}

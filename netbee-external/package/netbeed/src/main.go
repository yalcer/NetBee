// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2027 Y.A.C. (yalcer)
// Project: NetBeeRF (https://github.com/yalcer/NetBee)
//
// netbeed — NetBeeRF Control Plane Daemon

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"io"
	"log"
	"log/syslog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/yalcer/netbee/netbeed/internal/api"
	"github.com/yalcer/netbee/netbeed/internal/auth"
	"github.com/yalcer/netbee/netbeed/internal/config"
	"github.com/yalcer/netbee/netbeed/internal/sys"
)

var version = "0.5.0"

// certCoversAutoLANIP checks whether an existing TLS certificate can be reused.
// Custom user-supplied certificates are always preserved; NetBee-managed leaf
// certificates are regenerated when upgrading from legacy self-signed certs,
// within 30 days of expiry, or after the router LAN IP changes.
func certCoversAutoLANIP(certPath string, targetIP net.IP) bool {
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		return false
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	// Never overwrite a custom user-supplied TLS certificate
	isAutoCert := len(cert.Issuer.Organization) == 1 && cert.Issuer.Organization[0] == "NetBeeRF" && cert.Subject.CommonName == "netbee.lan"
	if !isAutoCert {
		return true
	}
	// Upgrade legacy pre-CA self-signed certs or >825-day leaf certs to per-device Local Root CA chain
	if cert.Issuer.CommonName == cert.Subject.CommonName || cert.NotAfter.Sub(cert.NotBefore) > 826*24*time.Hour {
		return false
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(certPath), "ca.crt")); err != nil {
		return false
	}
	if time.Now().After(cert.NotAfter.AddDate(0, 0, -30)) {
		return false
	}
	if hn, err := os.Hostname(); err == nil {
		hn = strings.ToLower(strings.TrimSpace(hn))
		if hn != "" && sys.ValidHost(hn) {
			hasHost, hasLan := false, false
			for _, d := range cert.DNSNames {
				if strings.EqualFold(d, hn) {
					hasHost = true
				}
				if strings.EqualFold(d, hn+".lan") {
					hasLan = true
				}
			}
			if !hasHost || !hasLan {
				return false
			}
		}
	}
	if targetIP == nil {
		return true
	}
	for _, ip := range cert.IPAddresses {
		if ip.Equal(targetIP) {
			return true
		}
	}
	return false
}

// tlsCertReloader serves server.crt/server.key and transparently reloads them
// whenever mtime changes (e.g., hostname SAN regeneration or custom TLS upload).
type tlsCertReloader struct {
	certPath string
	keyPath  string
	mu       sync.RWMutex
	cert     *tls.Certificate
	certMod  time.Time
	keyMod   time.Time
}

func newTLSCertReloader(certPath, keyPath string) (*tlsCertReloader, error) {
	r := &tlsCertReloader{certPath: certPath, keyPath: keyPath}
	if _, err := r.reloadLocked(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *tlsCertReloader) reloadLocked() (*tls.Certificate, error) {
	cInfo, err := os.Stat(r.certPath)
	if err != nil {
		return nil, err
	}
	kInfo, err := os.Stat(r.keyPath)
	if err != nil {
		return nil, err
	}
	c, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		return nil, err
	}
	r.cert = &c
	r.certMod = cInfo.ModTime()
	r.keyMod = kInfo.ModTime()
	return r.cert, nil
}

func (r *tlsCertReloader) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	cInfo, cErr := os.Stat(r.certPath)
	kInfo, kErr := os.Stat(r.keyPath)
	r.mu.RLock()
	if r.cert != nil && (cErr != nil || kErr != nil || (cInfo.ModTime().Equal(r.certMod) && kInfo.ModTime().Equal(r.keyMod))) {
		cert := r.cert
		r.mu.RUnlock()
		return cert, nil
	}
	r.mu.RUnlock()

	r.mu.Lock()
	defer r.mu.Unlock()
	if c, err := r.reloadLocked(); err == nil {
		return c, nil
	}
	return r.cert, nil
}

func ensureSelfSignedTLS(tlsDir, lanIP string) (string, string, error) {
	certPath := filepath.Join(tlsDir, "server.crt")
	keyPath := filepath.Join(tlsDir, "server.key")

	parsedLAN := net.ParseIP(lanIP)
	if parsedLAN == nil {
		parsedLAN = net.ParseIP("192.168.10.1")
	}

	if _, err := os.Stat(certPath); err == nil {
		if _, err := os.Stat(keyPath); err == nil && certCoversAutoLANIP(certPath, parsedLAN) {
			return certPath, keyPath, nil
		}
	}
	return api.GenerateSelfSignedTLS(tlsDir, lanIP)
}

// isAllowedRedirectHost restricts HTTP->HTTPS redirect targets to local/private
// addresses and configured router hostnames to prevent Host-header open redirects.
func isAllowedRedirectHost(host, fallbackHost string) bool {
	if host == "" || !sys.ValidHost(host) {
		return false
	}
	if fallbackHost != "" && strings.EqualFold(host, fallbackHost) {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
	}
	lower := strings.ToLower(host)
	if lower == "localhost" || lower == "netbee" || lower == "netbee.lan" || lower == "hive.lan" {
		return true
	}
	if hn, err := os.Hostname(); err == nil && hn != "" {
		hLower := strings.ToLower(strings.TrimSpace(hn))
		if lower == hLower || lower == hLower+".lan" {
			return true
		}
	}
	return false
}

// buildHTTPSRedirectURL safely constructs an HTTPS redirect target, preventing Host-header open redirects,
// preserving non-443 HTTPS ports, and properly bracketing IPv6 literals.
func buildHTTPSRedirectURL(r *http.Request, httpsAddr, fallbackHost string) string {
	host := strings.TrimSpace(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if !isAllowedRedirectHost(host, fallbackHost) {
		if sys.ValidHost(fallbackHost) {
			host = fallbackHost
		} else {
			host = "192.168.10.1"
		}
	}

	httpsPort := "443"
	if _, p, err := net.SplitHostPort(httpsAddr); err == nil && p != "" {
		httpsPort = p
	}

	authority := host
	if httpsPort != "443" {
		authority = net.JoinHostPort(host, httpsPort)
	} else if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		authority = "[" + host + "]"
	}

	reqURI := r.URL.RequestURI()
	if !strings.HasPrefix(reqURI, "/") || strings.HasPrefix(reqURI, "//") {
		reqURI = "/"
	}
	return "https://" + authority + reqURI
}

func main() {
	cfgPath := flag.String("config", "/etc/netbee/netbeed.json", "Path to netbeed JSON config")
	setPass := flag.Bool("set-password", false, "Read a new Web API password from stdin, write auth.json, and exit")
	clearRootDef := flag.Bool("clear-root-default", false, "Mark OS root password as non-default in auth.json and exit")
	rebootTryboot := flag.Bool("reboot-tryboot", false, "Trigger Raspberry Pi 5 native tryboot reboot (0 tryboot) and exit")
	flag.Parse()

	if *rebootTryboot {
		if err := api.TrybootReboot(); err != nil {
			log.Fatalf("tryboot reboot failed: %v", err)
		}
		return
	}

	if *clearRootDef {
		cfg, err := config.LoadRuntimeConfig(*cfgPath)
		if err != nil {
			log.Fatalf("load config: %v", err)
		}
		authMgr, err := auth.NewManager(cfg.AuthPath)
		if err != nil {
			log.Fatalf("init auth manager: %v", err)
		}
		if err := authMgr.SetRootPasswordDefault(false); err != nil {
			log.Fatalf("clear root default flag: %v", err)
		}
		return
	}

	if *setPass {
		cfg, err := config.LoadRuntimeConfig(*cfgPath)
		if err != nil {
			log.Fatalf("load config: %v", err)
		}
		authMgr, err := auth.NewManager(cfg.AuthPath)
		if err != nil {
			log.Fatalf("init auth manager: %v", err)
		}
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 512))
		if err != nil {
			log.Fatalf("read stdin: %v", err)
		}
		pw := strings.TrimRight(string(raw), "\r\n")
		if err := authMgr.SetPasswordDirect(pw); err != nil {
			log.Fatalf("set password: %v", err)
		}
		return
	}

	if sl, err := syslog.New(syslog.LOG_DAEMON|syslog.LOG_INFO, "netbeed"); err == nil {
		defer sl.Close()
		log.SetOutput(io.MultiWriter(os.Stderr, sl))
	}

	cfg, err := config.LoadRuntimeConfig(*cfgPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	store, err := config.NewStore(cfg.StatePath)
	if err != nil {
		log.Fatalf("init state store: %v", err)
	}
	authMgr, err := auth.NewManager(cfg.AuthPath)
	if err != nil {
		log.Fatalf("init auth manager: %v", err)
	}

	certPath, keyPath, err := ensureSelfSignedTLS(cfg.TLSDIR, store.Get().LAN.IP)
	if err != nil {
		log.Fatalf("ensure TLS cert: %v", err)
	}
	certReloader, err := newTLSCertReloader(certPath, keyPath)
	if err != nil {
		// Recover from a corrupt or mismatched server.crt/server.key pair on disk
		// instead of entering an unrecoverable boot crash-loop.
		log.Printf("warning: existing TLS keypair invalid (%v); regenerating emergency self-signed cert", err)
		certPath, keyPath, err = api.GenerateSelfSignedTLS(cfg.TLSDIR, store.Get().LAN.IP)
		if err != nil {
			log.Fatalf("regenerate emergency TLS cert: %v", err)
		}
		certReloader, err = newTLSCertReloader(certPath, keyPath)
		if err != nil {
			log.Fatalf("load regenerated TLS cert: %v", err)
		}
	}

	appCtx, appCancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer appCancel()

	apiSrv := api.NewServer(cfg, store, authMgr, version)

	httpsGroup := newScopedServerGroup("HTTPS", cfg.HTTPSAddr, true, func(bindAddr string) *http.Server {
		return &http.Server{
			Addr:              bindAddr,
			Handler:           apiSrv.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
			// Leave ReadTimeout/WriteTimeout unbounded at the server level so HTTP/2
			// SSE streams and large 64-350 MB OTA .raucb uploads are not terminated
			// mid-transfer; individual handlers enforce explicit deadlines/contexts.
			ReadTimeout:    0,
			WriteTimeout:   0,
			IdleTimeout:    60 * time.Second,
			MaxHeaderBytes: 64 << 10,
			BaseContext: func(_ net.Listener) context.Context {
				return appCtx
			},
			TLSConfig: &tls.Config{
				MinVersion:     tls.VersionTLS12,
				GetCertificate: certReloader.GetCertificate,
				CipherSuites: []uint16{
					tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
					tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
					tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
					tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
					tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
					tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
				},
			},
		}
	})

	var httpGroup *scopedServerGroup
	if cfg.HTTPAddr != "" {
		httpGroup = newScopedServerGroup("HTTP", cfg.HTTPAddr, false, func(bindAddr string) *http.Server {
			return &http.Server{
				Addr: bindAddr,
				Handler: apiSrv.LANOnlyGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					target := buildHTTPSRedirectURL(r, cfg.HTTPSAddr, store.Get().LAN.IP)
					http.Redirect(w, r, target, http.StatusTemporaryRedirect)
				})),
				ReadHeaderTimeout: 5 * time.Second,
				ReadTimeout:       10 * time.Second,
				WriteTimeout:      10 * time.Second,
				IdleTimeout:       30 * time.Second,
				MaxHeaderBytes:    16 << 10,
			}
		})
	}

	syncBindTargets := func() {
		st := store.Get()
		targets := computeLocalBindHosts(st)
		if err := httpsGroup.Sync(targets); err != nil {
			log.Printf("HTTPS listener sync warning: %v", err)
		}
		if httpGroup != nil {
			if err := httpGroup.Sync(targets); err != nil {
				log.Printf("HTTP redirect listener sync warning: %v", err)
			}
		}
	}

	// Initial LAN-scoped bind (never wildcard WAN)
	if err := httpsGroup.Sync(computeLocalBindHosts(store.Get())); err != nil {
		log.Fatalf("HTTPS server startup error: %v", err)
	}
	log.Printf("netbeed %s HTTPS API bound to %v (web_dir=%s)", version, httpsGroup.ActiveAddrs(), cfg.WebDir)
	if httpGroup != nil {
		if err := httpGroup.Sync(computeLocalBindHosts(store.Get())); err != nil {
			log.Printf("HTTP redirect startup warning: %v", err)
		} else {
			log.Printf("netbeed HTTP->HTTPS redirect bound to %v", httpGroup.ActiveAddrs())
		}
	}
	apiSrv.SetBindSyncHook(syncBindTargets)

	// External CLI utilities (netbee-passwd, netbee-backup) send SIGHUP after
	// mutating state.json or auth.json on disk so the daemon refreshes in place.
	hupCh := make(chan os.Signal, 1)
	signal.Notify(hupCh, syscall.SIGHUP)
	defer signal.Stop(hupCh)
	go func() {
		for {
			select {
			case <-appCtx.Done():
				return
			case <-hupCh:
				if err := store.Reload(); err != nil {
					log.Printf("failed to reload state via SIGHUP: %v", err)
				}
				if err := authMgr.ReloadIfChanged(); err != nil {
					log.Printf("failed to reload auth credentials via SIGHUP: %v", err)
				}
				syncBindTargets()
				log.Printf("processed SIGHUP state/auth/listener reload")
			}
		}
	}()

	// Restore persisted runtime interfaces (e.g. WireGuard wg0, RPS) and monitor physical link & WAN reachability
	go apiSrv.RestoreRuntimeOnBoot()
	go apiSrv.StartLinkMonitor(appCtx)
	go apiSrv.StartWatchdog(appCtx)
	go apiSrv.StartDDNS(appCtx)
	go apiSrv.StartSmartQoSSync(appCtx)
	apiSrv.StartTelemetryMonitor(appCtx)
	apiSrv.StartWaggle(appCtx)

	<-appCtx.Done()

	apiSrv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	httpsGroup.ShutdownAll(ctx)
	if httpGroup != nil {
		httpGroup.ShutdownAll(ctx)
	}
}

// computeLocalBindHosts returns the exact non-WAN local IPv4 hosts (loopback, LAN IP,
// and active WireGuard Server IP) on which netbeed should listen when configured with
// a wildcard port (":443" / ":80"), eliminating WAN listening exposure as defense-in-depth.
func computeLocalBindHosts(st config.State) []string {
	hosts := []string{"127.0.0.1"}
	seen := map[string]bool{"127.0.0.1": true}
	addIP := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if idx := strings.IndexByte(raw, '/'); idx != -1 {
			raw = raw[:idx]
		}
		ip := net.ParseIP(raw)
		if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
			return
		}
		s := ip.String()
		if !seen[s] {
			seen[s] = true
			hosts = append(hosts, s)
		}
	}
	addIP(st.LAN.IP)
	if st.WireGuard.Enabled {
		addIP(st.WireGuard.Address)
	}
	return hosts
}

type scopedServerGroup struct {
	label    string
	cfgAddr  string
	isTLS    bool
	makeSrv  func(bindAddr string) *http.Server
	mu       sync.Mutex
	active   map[string]*http.Server
}

func newScopedServerGroup(label, cfgAddr string, isTLS bool, makeSrv func(string) *http.Server) *scopedServerGroup {
	return &scopedServerGroup{
		label:   label,
		cfgAddr: strings.TrimSpace(cfgAddr),
		isTLS:   isTLS,
		makeSrv: makeSrv,
		active:  make(map[string]*http.Server),
	}
}

func (g *scopedServerGroup) desiredAddrs(localHosts []string) []string {
	host, port, err := net.SplitHostPort(g.cfgAddr)
	if err != nil || port == "" {
		return []string{g.cfgAddr}
	}
	// Honor explicit host bindings (e.g. 127.0.0.1:8443 in custom configs/tests)
	if host != "" && host != "0.0.0.0" && host != "::" {
		return []string{g.cfgAddr}
	}
	addrs := make([]string, 0, len(localHosts))
	for _, h := range localHosts {
		addrs = append(addrs, net.JoinHostPort(h, port))
	}
	return addrs
}

func (g *scopedServerGroup) Sync(localHosts []string) error {
	desiredList := g.desiredAddrs(localHosts)
	desiredSet := make(map[string]bool, len(desiredList))
	for _, a := range desiredList {
		desiredSet[a] = true
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	var firstErr error
	for _, addr := range desiredList {
		if _, already := g.active[addr]; already {
			continue
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			log.Printf("%s listener skip %s: %v", g.label, addr, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		srv := g.makeSrv(addr)
		g.active[addr] = srv
		go func(a string, s *http.Server, l net.Listener) {
			var serveErr error
			if g.isTLS {
				serveErr = s.ServeTLS(l, "", "")
			} else {
				serveErr = s.Serve(l)
			}
			if serveErr != nil && serveErr != http.ErrServerClosed {
				log.Printf("%s server error on %s: %v", g.label, a, serveErr)
			}
		}(addr, srv, ln)
	}

	// Close listeners for removed addresses only after desired listeners are active
	for addr, srv := range g.active {
		if !desiredSet[addr] {
			delete(g.active, addr)
			go func(s *http.Server) {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = s.Shutdown(ctx)
			}(srv)
		}
	}

	if len(g.active) == 0 && firstErr != nil {
		return firstErr
	}
	return nil
}

func (g *scopedServerGroup) ActiveAddrs() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, 0, len(g.active))
	for a := range g.active {
		out = append(out, a)
	}
	return out
}

func (g *scopedServerGroup) ShutdownAll(ctx context.Context) {
	g.mu.Lock()
	srvs := make([]*http.Server, 0, len(g.active))
	for a, s := range g.active {
		srvs = append(srvs, s)
		delete(g.active, a)
	}
	g.mu.Unlock()
	for _, s := range srvs {
		_ = s.Shutdown(ctx)
	}
}

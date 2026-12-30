package cli

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/net/netutil"

	"github.com/keans/nimbus/internal/audit"
	"github.com/keans/nimbus/internal/metrics"
	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/server"
	"github.com/keans/nimbus/internal/server/store"
	"github.com/keans/nimbus/internal/service"
	"github.com/keans/nimbus/internal/stun"
	"github.com/keans/nimbus/internal/unixsock"
)

// ServerCmd runs, sets up or removes the coordination server.
type ServerCmd struct {
	Serve     ServerRunCmd       `cmd:"" name:"run" default:"withargs" help:"Run the coordination server in the foreground (the default)."`
	Init      ServerInitCmd      `cmd:"" aliases:"install" help:"Set the server up in one step: write a config file, install and start it as a service, print the first join code (ADR-0040)."`
	Uninstall ServerUninstallCmd `cmd:"" help:"Stop the server service and remove it; the database and config file stay."`
}

// ServerRunCmd runs the coordination server.
type ServerRunCmd struct {
	serverFlags `embed:""`
}

// serverFlags are the flags of 'nimbus server run', also taken by 'server
// init' to write the config file.
type serverFlags struct {
	Listen        string        `default:":8443" env:"NIMBUS_LISTEN" help:"HTTP(S) listen address."`
	CIDR          string        `default:"100.80.0.0/16" env:"NIMBUS_CIDR" help:"Overlay network to allocate node addresses from."`
	CIDR6         string        `name:"cidr6" env:"NIMBUS_CIDR6" help:"Optional IPv6 overlay network, a unique local prefix (fd00::/8) between /48 and /120, e.g. fd7a:1b2c:3d4e::/64. Nodes then also get the IPv6 address with the same host part as their IPv4 one. Empty: IPv4 only."`
	DB            string        `default:"${server_db}" env:"NIMBUS_DB" type:"path" help:"Path of the bbolt database."`
	URL           string        `env:"NIMBUS_URL" help:"Public URL nodes use to reach this server, e.g. https://coord.example.com:8443. Put into join codes; without it 'authkeys create' prints a bare auth key."`
	TLSCert       string        `env:"NIMBUS_TLS_CERT" type:"existingfile" help:"TLS certificate (PEM). Default: a self-signed certificate that join codes pin."`
	TLSKey        string        `env:"NIMBUS_TLS_KEY" type:"existingfile" help:"TLS private key (PEM)."`
	ACMEDomain    []string      `name:"acme-domain" env:"NIMBUS_ACME_DOMAINS" sep:"," help:"Get a certificate from Let's Encrypt for these domain(s). Port 443 of the domain must reach --listen. Repeat or comma-separate."`
	ACMEEmail     string        `name:"acme-email" env:"NIMBUS_ACME_EMAIL" help:"Contact address for Let's Encrypt (optional)."`
	PollTimeout   time.Duration `default:"30s" env:"NIMBUS_POLL_TIMEOUT" help:"How long a map long-poll may block."`
	OfflineAfter  time.Duration `default:"90s" env:"NIMBUS_OFFLINE_AFTER" help:"Drop a node from the map after this long without a poll."`
	RemoveAfter   time.Duration `env:"NIMBUS_REMOVE_AFTER" help:"Remove a node that has been offline this long, as 'nimbus nodes remove' would, e.g. 720h for 30 days. It needs a new join code to come back. Default 0: keep offline nodes."`
	STUNListen    string        `name:"stun-listen" default:":3478" env:"NIMBUS_STUN_LISTEN" help:"UDP address of the STUN responder agents use to discover their public endpoint behind NAT. Empty disables it."`
	NoRelay       bool          `name:"no-relay" env:"NIMBUS_NO_RELAY" help:"Do not relay WireGuard packets for nodes that cannot reach each other directly (symmetric NAT). The relay shares the STUN port."`
	DNSDomain     string        `name:"dns-domain" default:"nimbus.internal" env:"NIMBUS_DNS_DOMAIN" help:"DNS domain of the mesh: nodes resolve each other as <hostname>.<domain>, and by bare hostname where the OS allows. Empty turns name resolution off."`
	MaxConns      int           `default:"4096" env:"NIMBUS_MAX_CONNS" help:"Maximum concurrent client connections."`
	MaxConnsPerIP int           `name:"max-conns-per-ip" default:"256" env:"NIMBUS_MAX_CONNS_PER_IP" help:"Maximum concurrent connections from one address, so one client cannot take all of --max-conns; --trusted-proxy addresses are exempt. Each node needs a few: raise it when many nodes share one NAT address. 0: no limit."`
	RelayMbps     int           `name:"relay-mbps" env:"NIMBUS_RELAY_MBPS" help:"Megabits a second each node may send through the relay; more is dropped. Default 0: no limit."`
	InsecureHTTP  bool          `env:"NIMBUS_SERVER_INSECURE_HTTP" help:"Serve plain HTTP without TLS. Credentials travel unencrypted: test setups only, or behind a TLS-terminating proxy on localhost."`
	AdminSocket   string        `default:"${admin_socket}" env:"NIMBUS_ADMIN_SOCKET" type:"path" help:"Unix socket for the admin commands (nodes, authkeys, acl, server-keys, backup; mode 0600). Empty disables it."`
	EndpointAllow []string      `env:"NIMBUS_ENDPOINT_ALLOW" sep:"," help:"CIDR(s) nodes may advertise as endpoint besides the address they connect from, e.g. when they reach the server through NAT. Repeat or comma-separate."`
	TrustedProxy  []string      `env:"NIMBUS_TRUSTED_PROXIES" sep:"," help:"CIDR(s) of reverse proxies whose X-Forwarded-For header is trusted. Repeat or comma-separate."`
	Downloads     string        `env:"NIMBUS_DOWNLOADS" type:"existingdir" help:"Directory of nimbus binaries named nimbus-<os>-<arch> (e.g. from 'make dist') for the install script to offer, besides this server's own binary for its platform."`
	NoDownloads   bool          `name:"no-downloads" env:"NIMBUS_NO_DOWNLOADS" help:"Serve no install script and no binaries."`
	AuditLog      string        `name:"audit-log" env:"NIMBUS_AUDIT_LOG" type:"path" help:"Append every admin action to this file, one JSON object per line, apart from the operational log (mode 0600). Default: audit.log next to --db; off for none."`
	MetricsListen string        `name:"metrics-listen" env:"NIMBUS_SERVER_METRICS_LISTEN" help:"Serve Prometheus metrics at http://<address>/metrics, e.g. 127.0.0.1:9101. Plain HTTP without authentication: use a loopback or private address, never the public one. Empty (the default): off."`
}

// parsedFlags are the server flags that need parsing.
type parsedFlags struct {
	prefix, prefix6 netip.Prefix
	proxies, allow  []netip.Prefix
}

// parse checks the flags that 'server run' would refuse.
func (c *serverFlags) parse() (parsedFlags, error) {
	var p parsedFlags
	var err error
	if p.prefix, err = netip.ParsePrefix(c.CIDR); err != nil {
		return p, fmt.Errorf("--cidr: %w", err)
	}
	if c.CIDR6 != "" {
		if p.prefix6, err = netip.ParsePrefix(c.CIDR6); err != nil {
			return p, fmt.Errorf("--cidr6: %w", err)
		}
	}
	if err := c.checkTLSFlags(); err != nil {
		return p, err
	}
	if c.MaxConns < 1 {
		return p, errors.New("--max-conns must be positive")
	}
	if c.MaxConnsPerIP < 0 {
		return p, errors.New("--max-conns-per-ip must not be negative")
	}
	if c.RelayMbps < 0 {
		return p, errors.New("--relay-mbps must not be negative")
	}
	if p.proxies, err = parsePrefixes("--trusted-proxy", c.TrustedProxy); err != nil {
		return p, err
	}
	if p.allow, err = parsePrefixes("--endpoint-allow", c.EndpointAllow); err != nil {
		return p, err
	}
	if _, err := c.publicURL(); err != nil {
		return p, err
	}
	return p, nil
}

// Run starts the server.
func (c *ServerRunCmd) Run(g *Globals) error {
	log := g.Logger()
	p, err := c.parse()
	if err != nil {
		return err
	}
	prefix, prefix6, proxies, allow := p.prefix, p.prefix6, p.proxies, p.allow
	if err := os.MkdirAll(filepath.Dir(c.DB), 0o700); err != nil {
		return err
	}
	st, err := store.Open(c.DB)
	if errors.Is(err, store.ErrInUse) {
		return fmt.Errorf("%w: most likely the %s service runs on it already. Restart it to apply a changed config, "+
			"or stop it with '%s' to run the server here (log: %s)", err, service.Server.Name,
			service.StopHint(service.Server), service.LogHint(service.Server))
	}
	if err != nil {
		return err
	}
	defer st.Close()
	tlsCfg, err := c.tlsConfig()
	if err != nil {
		return err
	}
	selfSigned := c.tlsMode() == "self-signed"
	publicURL, err := c.publicURL()
	if err != nil {
		return err
	}
	if publicURL == "" {
		log.Warn("no --url: 'nimbus authkeys create' prints bare auth keys instead of join codes")
	}

	downloads, err := c.downloads()
	if err != nil {
		return err
	}
	if len(downloads) > 0 && publicURL != "" {
		log.Info("install script served for new machines", "url", strings.TrimRight(publicURL, "/")+proto.PathInstall,
			"platforms", slices.Sorted(maps.Keys(downloads)))
	}

	ctx, stop := signalContext()
	defer stop()
	stunPort := 0
	var stunPC net.PacketConn
	if c.STUNListen != "" {
		if stunPC, err = net.ListenPacket("udp", c.STUNListen); err != nil {
			return fmt.Errorf("--stun-listen: %w", err)
		}
		stunPort = stunPC.LocalAddr().(*net.UDPAddr).Port
	}

	auditLog, err := c.openAudit()
	if err != nil {
		return err
	}
	if auditLog != nil {
		log.Info("admin actions are audited", "file", auditLog.Path())
	}
	srv, err := server.New(server.Config{
		Prefix: prefix, Prefix6: prefix6, PollTimeout: c.PollTimeout,
		OfflineAfter: c.OfflineAfter, RemoveAfter: c.RemoveAfter, Logger: log,
		EndpointAllow: allow, TrustedProxies: proxies,
		PublicURL: publicURL, SelfSignedTLS: selfSigned, STUNPort: stunPort,
		Relay: !c.NoRelay, RelayRate: float64(c.RelayMbps) * 1e6 / 8, Domain: strings.ToLower(c.DNSDomain), Downloads: downloads,
		Audit: auditLog,
	}, st)
	if err != nil {
		if stunPC != nil {
			stunPC.Close()
		}
		return err
	}
	if selfSigned {
		tlsCfg = srv.TLSConfig()
	}
	if stunPC != nil {
		var relayFn func(net.PacketConn, []byte, netip.AddrPort)
		if !c.NoRelay {
			relayFn = srv.NewRelay().Handle
		}
		go stun.Serve(ctx, stunPC, log, relayFn)
		log.Info("STUN responder listening", "addr", stunPC.LocalAddr(), "relay", !c.NoRelay)
	}
	if c.AdminSocket != "" {
		if err := os.MkdirAll(filepath.Dir(c.AdminSocket), 0o700); err != nil {
			return err
		}
		stopAdmin, err := unixsock.Serve(c.AdminSocket, srv.AdminHandler())
		if err != nil {
			return fmt.Errorf("admin socket: %w", err)
		}
		defer stopAdmin()
		log.Info("admin socket ready", "path", c.AdminSocket)
	}
	if c.MetricsListen != "" {
		addr, err := metrics.Serve(ctx, c.MetricsListen, srv.MetricsHandler(), log)
		if err != nil {
			return fmt.Errorf("--metrics-listen: %w", err)
		}
		log.Info("metrics listening", "url", "http://"+addr.String()+metrics.Path)
	}
	if keys, err := srv.ListAuthKeys(); err == nil && !slices.ContainsFunc(keys, func(k proto.AdminAuthKey) bool { return k.State == proto.AuthKeyUsable }) {
		log.Warn("no usable auth key: new nodes cannot join until you run 'nimbus authkeys create' on this host")
	}

	go srv.Run(ctx)

	// Timeouts bound how long a client may hold a connection without making
	// progress; writes must outlast a full long-poll (ADR-0012).
	hs := &http.Server{
		Handler:           srv.Handler(),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      c.PollTimeout + 30*time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}
	ln, err := net.Listen("tcp", c.Listen)
	if err != nil {
		return err
	}
	// The total limit inside: a connection refused for its address gives
	// its slot back at once (ADR-0066).
	ln = server.LimitPerIP(netutil.LimitListener(ln, c.MaxConns), c.MaxConnsPerIP, proxies, log)
	errc := make(chan error, 1)
	go func() {
		log.Info("coordination server listening", "addr", ln.Addr(), "network", prefix, "url", publicURL, "tls", c.tlsMode())
		if selfSigned {
			log.Info("self-signed certificate; agents pin it through join codes or --server-fingerprint", "fingerprint", srv.Fingerprint())
		}
		if tlsCfg != nil {
			errc <- hs.ServeTLS(ln, "", "")
		} else {
			log.Warn("serving plain HTTP (--insecure-http): auth keys and tokens travel unencrypted unless a TLS-terminating proxy is in front")
			errc <- hs.Serve(ln)
		}
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Long-polls are cut off; clients simply reconnect.
	hs.Shutdown(sctx)
	return nil
}

// openAudit opens the --audit-log file, nil with "off" (ADR-0051).
func (c *serverFlags) openAudit() (*audit.Log, error) {
	return openAudit(c.AuditLog, c.DB)
}

func openAudit(flag, db string) (*audit.Log, error) {
	path := audit.Resolve(flag, db)
	if path == "" {
		return nil, nil
	}
	return audit.Open(path)
}

// tlsMode names how the server gets its certificate (ADR-0020).
func (c *serverFlags) tlsMode() string {
	switch {
	case c.InsecureHTTP:
		return "off"
	case c.TLSCert != "":
		return "files"
	case len(c.ACMEDomain) > 0:
		return "acme"
	}
	return "self-signed"
}

func (c *serverFlags) checkTLSFlags() error {
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("--tls-cert and --tls-key must be given together")
	}
	n := 0
	for _, set := range []bool{c.InsecureHTTP, c.TLSCert != "", len(c.ACMEDomain) > 0} {
		if set {
			n++
		}
	}
	if n > 1 {
		return errors.New("choose one of --insecure-http, --tls-cert/--tls-key and --acme-domain")
	}
	if c.ACMEEmail != "" && len(c.ACMEDomain) == 0 {
		return errors.New("--acme-email needs --acme-domain")
	}
	return nil
}

// tlsConfig returns the server's TLS config for certificate files and
// ACME. It is nil for plain HTTP and for the self-signed certificate,
// which the server itself serves (ADR-0036).
func (c *serverFlags) tlsConfig() (*tls.Config, error) {
	switch c.tlsMode() {
	case "off":
		return nil, nil
	case "files":
		cert, err := tls.LoadX509KeyPair(c.TLSCert, c.TLSKey)
		if err != nil {
			return nil, err
		}
		return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}, nil
	case "acme":
		if _, port, err := net.SplitHostPort(c.Listen); err == nil && port != "443" {
			slog.Warn("Let's Encrypt validates on port 443: make sure it is forwarded to --listen", "listen", c.Listen)
		}
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(c.ACMEDomain...),
			Cache:      autocert.DirCache(filepath.Join(filepath.Dir(c.DB), "acme")),
			Email:      c.ACMEEmail,
		}
		cfg := m.TLSConfig()
		cfg.MinVersion = tls.VersionTLS12
		return cfg, nil
	}
	return nil, nil
}

// publicURL validates --url, or derives it from the first ACME domain.
func (c *serverFlags) publicURL() (string, error) {
	raw := c.URL
	if raw == "" {
		if len(c.ACMEDomain) == 0 {
			return "", nil
		}
		raw = "https://" + c.ACMEDomain[0]
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.User != nil {
		return "", fmt.Errorf("--url %q must look like https://host[:port]", raw)
	}
	want := "https"
	if c.InsecureHTTP {
		want = "http"
	}
	if u.Scheme != want {
		return "", fmt.Errorf("--url must use %s:// to match the server's TLS setting", want)
	}
	return strings.TrimSuffix(raw, "/"), nil
}

// parsePrefixes parses CIDRs or single addresses.
func parsePrefixes(flag string, in []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, p := range in {
		pp, err := netip.ParsePrefix(p)
		if err != nil {
			ip, ierr := netip.ParseAddr(p)
			if ierr != nil {
				return nil, fmt.Errorf("%s %q: %w", flag, p, err)
			}
			pp = netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen())
		}
		out = append(out, pp.Masked())
	}
	return out, nil
}

// downloads finds the binaries the install script offers (ADR-0044): this
// server's own, then those in --downloads, which win.
func (c *serverFlags) downloads() (map[string]string, error) {
	if c.NoDownloads {
		return nil, nil
	}
	d := map[string]string{}
	if exe, err := os.Executable(); err == nil {
		if exe, err = filepath.EvalSymlinks(exe); err == nil {
			d[runtime.GOOS+"-"+runtime.GOARCH] = exe
		}
	}
	if c.Downloads == "" {
		return d, nil
	}
	entries, err := os.ReadDir(c.Downloads)
	if err != nil {
		return nil, fmt.Errorf("--downloads: %w", err)
	}
	for _, e := range entries {
		p, ok := strings.CutPrefix(e.Name(), "nimbus-")
		if ok && e.Type().IsRegular() && server.ValidPlatform(p) {
			d[p] = filepath.Join(c.Downloads, e.Name())
		}
	}
	return d, nil
}

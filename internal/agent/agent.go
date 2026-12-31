// Package agent is the node daemon: it registers with the coordination
// server, runs the WireGuard device and keeps its peers in sync with the
// network map.
package agent

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/keans/nimbus/internal/dns"
	"github.com/keans/nimbus/internal/keys"
	"github.com/keans/nimbus/internal/metrics"
	"github.com/keans/nimbus/internal/netcfg"
	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/relay"
	"github.com/keans/nimbus/internal/stun"
	"github.com/keans/nimbus/internal/tlspin"
	"github.com/keans/nimbus/internal/wg"
)

// SocketName is the status socket inside the state directory.
const SocketName = "nimbus.sock"

// Config configures the agent.
type Config struct {
	ServerURL string
	AuthKey   string
	StateDir  string
	Hostname  string
	// Endpoint is the host:port advertised to peers. If empty, the agent
	// discovers its public endpoint with STUN and falls back to its local
	// address towards the server (ADR-0026).
	Endpoint   string
	Interface  string
	ListenPort int
	// ListenPortFixed: the user chose ListenPort, so the agent does not
	// move to a port the server suggests (ADR-0053); OnListenPort runs
	// when it does move, to remember the new port.
	ListenPortFixed bool
	OnListenPort    func(port int)
	MTU             int
	// Insecure permits a plain-HTTP server URL (ADR-0012). Test setups only.
	Insecure bool
	// ServerFingerprint pins the server's self-signed certificate
	// (ADR-0020). Empty means verification against the system CAs.
	ServerFingerprint string
	// GroupStatusSocket, if set, is a read-only status socket that members
	// of the group StatusGID may use (ADR-0022).
	GroupStatusSocket string
	StatusGID         int
	// OperatorGID: members of this group may also operate the node
	// through the group socket, such as choose the exit node (ADR-0046).
	// 0 or less: none.
	OperatorGID int
	// Host changes the operating system; nil uses netcfg (ADR-0047).
	Host Host
	// NoSocket: serve the API on no unix socket; an embedding serves it
	// itself (ADR-0047).
	NoSocket bool
	// MetricsListen, if set, is the TCP address of the Prometheus
	// endpoint (ADR-0049). It may be the node's overlay address: it is
	// bound once the interface is up.
	MetricsListen string
	// OnUp, if set, runs once the interface is up and the API ready.
	OnUp func(*Agent)
	// OnRegistered, if set, runs once after the first successful
	// registration; the CLI uses it to remember the settings (ADR-0021).
	OnRegistered func()
	// DiscoverEvery is how often the public endpoint is rediscovered; a
	// change is re-registered at once. Default one minute.
	DiscoverEvery time.Duration
	// NetCheckEvery is how often the local address towards the server is
	// checked, to follow the node to another network (ADR-0028). Default
	// 5 seconds.
	NetCheckEvery time.Duration
	// AdvertiseExit offers this node as exit node; it forwards once an
	// administrator approved it (ADR-0030). Linux and macOS (ADR-0055).
	AdvertiseExit bool
	// AdvertiseRoutes are subnets behind this node offered to peers,
	// served once an administrator approves them (ADR-0033). Linux and macOS.
	AdvertiseRoutes []netip.Prefix
	// ExitNode is the host name of the exit node to send internet traffic
	// through, "" for none (ADR-0030).
	ExitNode string
	// ExitNodeRequired blocks internet traffic instead of sending it out
	// directly while the chosen exit node is unavailable (ADR-0056).
	ExitNodeRequired bool
	ExitDNSRequired  bool // block off-tunnel DNS while an exit is selected
	// DNS resolves the mesh's node names (ADR-0031).
	DNS bool
	// HostsFile is where names go without split DNS; default /etc/hosts.
	HostsFile string
	Logger    *slog.Logger
}

// CheckServerURL enforces HTTPS unless insecure is set.
func CheckServerURL(raw string, insecure bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("server URL: %w", err)
	}
	if u.Host == "" {
		return fmt.Errorf("server URL %q has no host", raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if insecure {
			return nil
		}
		return errors.New("server URL uses plain http: the auth key and node token would be sent unencrypted; use https or pass --insecure-http for test setups")
	default:
		return fmt.Errorf("server URL scheme %q is not supported, use https", u.Scheme)
	}
}

// Agent is a running node.
type Agent struct {
	cfg    Config
	log    *slog.Logger
	client *Client
	key    wgtypes.Key
	dev    *wg.Device
	rec    *Reconciler
	// serverKey is fetched on first registration and kept until the server
	// refuses a proof made with it (its database, and key, may have been
	// reset). It, stunPort and relay are guarded by regMu.
	serverKey *wgtypes.Key
	// shutdown stops Run; the status socket's POST /shutdown calls it.
	shutdown context.CancelFunc
	// stunPort comes with the server key; 0 means no discovery.
	stunPort int
	// relay: the server relays on its STUN port (ADR-0027);
	// relayStream: also over its API port (ADR-0063).
	relay, relayStream bool

	// rev counts changes of the reported state; revCh closes at the next
	// one (ADR-0046).
	revMu sync.Mutex
	rev   uint64
	revCh chan struct{}
	// serverDown: the last request to the server got no answer
	// (ADR-0045).
	serverDown atomic.Bool
	// localAddr is the derived address towards the server (ip:listen-port),
	// invalid if it could not be found. Guarded by mu; it changes when the
	// node moves to another network (ADR-0028).
	localAddr netip.AddrPort
	// portWarned: the warning that the user's listen port collides was
	// logged (ADR-0053).
	portWarned bool
	// localFn finds the current local address towards the server; nil
	// means localTo. Tests replace it.
	localFn func(ctx context.Context) (netip.AddrPort, error)
	// outwardFn finds this host's address towards the internet; nil means
	// outward. Tests replace it.
	outwardFn func(v6 bool) (netip.Addr, error)
	// apiAddr caches the server's resolved API address for localTo, so the
	// network check does not query DNS every few seconds. Only netLoop
	// uses it.
	apiAddr   netip.AddrPort
	apiAddrAt time.Time
	// regMu serialises registrations from the poll and discovery loops.
	regMu sync.Mutex
	// pending is a new node key the server has not accepted yet
	// (ADR-0035); guarded by regMu.
	pending *wgtypes.Key
	// pins are the accepted fingerprints of the server's certificate,
	// nil without pinning; they follow a rotation (ADR-0036).
	pins *tlspin.Pins

	mu       sync.Mutex
	endpoint string // advertised endpoint, see Config.Endpoint
	local    string // advertised local endpoint, or empty
	reg      *proto.RegisterResponse
	netmap   *proto.NetworkMap
	lastErr  string
	// cancelPoll aborts the map poll in flight, which may hang on a
	// connection from the previous network.
	cancelPoll context.CancelFunc
	// exitChoice is the chosen exit node, exitErr why this node cannot
	// forward as one (ADR-0030); dnsMode says how names resolve
	// (ADR-0031). serverIPs are the server's addresses, kept out of the
	// tunnel when an exit node is in use.
	exitChoice  string
	exitErr     string
	routesErr   string // why the routes are not as they should be (ADR-0061)
	relayVia    string // "udp" or "https", how the relay is reached (ADR-0063)
	probes      probes // pings to relayed peers' direct endpoints (ADR-0082)
	dnsMode     string
	dnsAllNames bool           // takesAllNames, for the status (ADR-0081)
	dnsUp       netip.AddrPort // the DNS server's upstream (ADR-0034)
	exitDNS     string         // why lookups bypass the exit node in use (ADR-0071)
	serverIPs   []netip.Addr
	serverIPsAt time.Time

	// applyMu serialises applying maps with what follows from them: exit
	// routes, forwarding and names. It guards the fields below.
	applyMu         sync.Mutex
	installDNSGuard func() (func() error, error)
	undoDNSGuard    func() error
	closing         bool
	routes          RouteTable     // nil until the interface is up
	tunnel          []netip.Prefix // routed into the tunnel now
	skipped         []netip.Prefix // peers' routes overlapping local networks
	exitActive      bool           // the exit node's routes are among tunnel
	// exitBlocked: the chosen exit node is missing and --exit-node-required
	// keeps its routes, so internet traffic is dropped (ADR-0056).
	// Written under applyMu, read by Status without it.
	exitBlocked atomic.Bool
	fwd         Forwarder // exit node and subnet router side
	fwdExit     bool
	fwdRoutes   []netip.Prefix
	fwdErr      error
	dnsSrv      *dns.Server
	dnsAddr     netip.Addr // where the system sends queries to dnsSrv
	dnsUndo     func() error
	hostsMode   bool
	dnsAll      bool // the system sends every name to the agent
	dnsKeepErr  string
	domain      string
}

// newAgent validates cfg, fills in derived values and loads the node key.
func newAgent(cfg Config) (*Agent, error) {
	if cfg.ExitDNSRequired && (!cfg.DNS || cfg.Host != nil) {
		return nil, errors.New("--exit-dns-required needs DNS enabled and the native Linux or macOS agent")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if err := CheckServerURL(cfg.ServerURL, cfg.Insecure); err != nil {
		return nil, err
	}
	// Several after the server announced a rotation (ADR-0036).
	pins, err := tlspin.ParsePins(cfg.ServerFingerprint)
	if err != nil {
		return nil, fmt.Errorf("--server-fingerprint: %w", err)
	}
	if len(pins) > 0 {
		if !strings.HasPrefix(cfg.ServerURL, "https:") {
			return nil, errors.New("a server fingerprint needs an https:// server URL")
		}
	}
	if cfg.Insecure && strings.HasPrefix(cfg.ServerURL, "http:") {
		cfg.Logger.Warn("using plain HTTP to the coordination server: credentials are sent unencrypted")
	}
	if cfg.Hostname == "" {
		h, _ := os.Hostname()
		cfg.Hostname = proto.SanitizeHostname(h)
	} else if err := proto.ValidateHostname(cfg.Hostname); err != nil {
		return nil, fmt.Errorf("--hostname: %w", err)
	}
	key, err := keys.LoadOrCreate(filepath.Join(cfg.StateDir, keys.FileName))
	if err != nil {
		return nil, fmt.Errorf("load key: %w", err)
	}
	if cfg.DiscoverEvery <= 0 {
		cfg.DiscoverEvery = time.Minute
	}
	if cfg.NetCheckEvery <= 0 {
		cfg.NetCheckEvery = 5 * time.Second
	}
	canForward := osHost{}.CanForward()
	if cfg.Host != nil {
		canForward = cfg.Host.CanForward()
	}
	if cfg.AdvertiseExit && !canForward {
		return nil, errors.New("--advertise-exit: this host cannot be an exit node")
	}
	if len(cfg.AdvertiseRoutes) > 0 && !canForward {
		return nil, errors.New("--advertise-routes: this host cannot be a subnet router")
	}
	if err := proto.ValidateRoutes(cfg.AdvertiseRoutes); err != nil {
		return nil, fmt.Errorf("--advertise-routes: %w", err)
	}
	if cfg.ExitNode != "" {
		if err := proto.ValidateHostname(cfg.ExitNode); err != nil {
			return nil, fmt.Errorf("--exit-node: %w", err)
		}
	}
	if cfg.HostsFile == "" {
		cfg.HostsFile = dns.HostsFile
	}
	local, derr := deriveEndpoint(cfg.ServerURL, cfg.ListenPort)
	if cfg.Endpoint != "" {
		if err := proto.ValidateEndpoint(cfg.Endpoint); err != nil {
			return nil, fmt.Errorf("--endpoint: %w", err)
		}
	} else if derr != nil {
		return nil, fmt.Errorf("derive endpoint (set --endpoint): %w", derr)
	}
	t := NewTransport()
	a := &Agent{cfg: cfg, log: cfg.Logger, key: key, localAddr: local, revCh: make(chan struct{})}
	t.DialContext = a.dialServer(&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second})
	if len(pins) > 0 {
		a.pins = tlspin.NewPins(pins...)
		t.TLSClientConfig = a.pins.Config()
	}
	a.client = NewClient(cfg.ServerURL, &http.Client{Timeout: 2 * time.Minute, Transport: t})
	if err := a.loadPending(); err != nil {
		return nil, err
	}
	a.endpoint = cmp.Or(cfg.Endpoint, local.String())
	a.exitChoice = cfg.ExitNode
	a.setLocal()
	return a, nil
}

// endpoints returns the advertised endpoint and local endpoint.
func (a *Agent) endpoints() (string, string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.endpoint, a.local
}

// setLocal advertises the local address as local endpoint when it is a
// private address that differs from the advertised one. Callers hold a.mu
// or own a exclusively.
func (a *Agent) setLocal() {
	a.local = ""
	if a.localAddr.IsValid() && a.localAddr.String() != a.endpoint &&
		proto.ValidateLocalEndpoint(a.localAddr.String()) == nil {
		a.local = a.localAddr.String()
	}
}

// publicIP is the IP of the advertised endpoint, for choosing peers' local
// endpoints; invalid if the endpoint is a name.
func (a *Agent) publicIP() netip.Addr {
	ep, _ := a.endpoints()
	ap, err := netip.ParseAddrPort(ep)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// serverInfo returns the server key and STUN port, fetching them if needed.
func (a *Agent) serverInfo(ctx context.Context) (wgtypes.Key, int, error) {
	a.regMu.Lock()
	defer a.regMu.Unlock()
	if err := a.ensureServerKey(ctx); err != nil {
		return wgtypes.Key{}, 0, err
	}
	return *a.serverKey, a.stunPort, nil
}

// ensureServerKey fetches the server key and STUN port once. Callers hold
// regMu.
func (a *Agent) ensureServerKey(ctx context.Context) error {
	if a.serverKey != nil {
		return nil
	}
	info, err := a.client.ServerKey(ctx)
	if err != nil {
		return err
	}
	a.serverKey, a.stunPort, a.relay, a.relayStream = &info.Key, info.STUNPort, info.Relay, info.RelayStream
	return nil
}

// stunServer is the server host's STUN (and relay) address.
func (a *Agent) stunServer(ctx context.Context, port int) (netip.AddrPort, error) {
	ips, err := a.serverAddrs(ctx)
	if err != nil {
		return netip.AddrPort{}, err
	}
	ip := ips[0]
	for _, c := range ips { // the WireGuard socket handles both; prefer IPv4
		if c.Is4() {
			ip = c
			break
		}
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(port)), nil
}

// stunTimeout bounds one STUN query towards the server.
const stunTimeout = 3 * time.Second

// stunTarget returns the server's STUN address, or an invalid one if the
// server has no STUN responder.
func (a *Agent) stunTarget(ctx context.Context) (netip.AddrPort, error) {
	_, port, err := a.serverInfo(ctx)
	if err != nil || port == 0 {
		return netip.AddrPort{}, err
	}
	return a.stunServer(ctx, port)
}

// discover finds the public endpoint with STUN, through query, unless the
// endpoint was given explicitly or the server has no STUN responder. It
// reports whether the advertised endpoints changed.
func (a *Agent) discover(ctx context.Context, query func(context.Context, netip.AddrPort) (netip.AddrPort, error)) (bool, error) {
	if a.cfg.Endpoint != "" {
		return false, nil
	}
	srv, err := a.stunTarget(ctx)
	if err != nil || !srv.IsValid() {
		return false, err
	}
	qctx, cancel := context.WithTimeout(ctx, stunTimeout)
	defer cancel()
	pub, err := query(qctx, srv)
	if err != nil {
		return false, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	old, oldLocal := a.endpoint, a.local
	a.endpoint = a.offLoopback(pub).String()
	a.setLocal()
	return a.endpoint != old || a.local != oldLocal, nil
}

// netLoop follows the node's network (ADR-0028). Every NetCheckEvery it
// checks the local address towards the server; every DiscoverEvery, or at
// once after the local address changed, it rediscovers the public endpoint
// with STUN (ADR-0026). Changed endpoints are registered at once.
func (a *Agent) netLoop(ctx context.Context) {
	t := time.NewTicker(a.cfg.NetCheckEvery)
	defer t.Stop()
	lastDiscover := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		// First, so the check below sees the path outside the tunnel.
		a.refreshRoutes(ctx)
		a.refreshForward()
		a.keepDNS()
		roamed := a.checkLocal(ctx)
		changed := roamed
		if roamed || time.Since(lastDiscover) >= a.cfg.DiscoverEvery {
			lastDiscover = time.Now()
			c, err := a.discover(ctx, a.dev.Discover)
			if err != nil {
				a.log.Debug("endpoint discovery failed", "err", err)
			}
			changed = changed || c
		}
		if roamed {
			a.afterRoaming(ctx)
		}
		if !changed {
			continue
		}
		ep, local := a.endpoints()
		a.log.Info("endpoint changed, registering it", "endpoint", ep, "local_endpoint", local)
		if err := a.register(ctx); err != nil {
			a.log.Warn("re-register after endpoint change failed; the poll loop retries", "err", err)
			continue
		}
		a.followPortSuggestion(ctx) // the node may have roamed behind a NAT shared with another node
	}
}

// checkLocal finds the local address towards the server and reports
// whether it changed. Without one (offline) nothing changes: the node
// keeps its endpoints until it is back.
func (a *Agent) checkLocal(ctx context.Context) bool {
	find := a.localFn
	if find == nil {
		find = a.localTo
	}
	local, err := find(ctx)
	if err != nil {
		a.log.Debug("no route to the server", "err", err)
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.reg != nil && slices.ContainsFunc(a.reg.Addresses(), func(p netip.Prefix) bool { return p.Contains(local.Addr()) }) {
		// The server is routed into the tunnel, through an exit node
		// whose bypass route is not there yet (ADR-0030). Not an address
		// to advertise.
		return false
	}
	if local == a.localAddr {
		return false
	}
	a.log.Info("local address changed, following the node to the new network", "from", a.localAddr, "to", local)
	a.localAddr = local
	if a.cfg.Endpoint == "" {
		// Until STUN answers, or if the server has none.
		a.endpoint = a.offLoopback(local).String()
	}
	a.setLocal()
	return true
}

// offLoopback replaces a loopback endpoint with this host's address
// towards the internet. STUN and the route to the server find loopback
// when the server runs on this host and its name resolves to loopback
// here, as /etc/hosts often has it; peers elsewhere could never use that
// (ADR-0080). With a loopback server URL, as in a test on one machine,
// loopback is what the peers use too, and it stays.
func (a *Agent) offLoopback(ap netip.AddrPort) netip.AddrPort {
	ip := ap.Addr().Unmap()
	if !ip.IsLoopback() || loopbackURL(a.cfg.ServerURL) {
		return ap
	}
	find := a.outwardFn
	if find == nil {
		find = outward
	}
	out, err := find(ip.Is6())
	if err != nil || !out.IsValid() || out.IsLoopback() {
		a.log.Debug("server on this host, no other address to advertise", "err", err)
		return ap
	}
	return netip.AddrPortFrom(out, ap.Port())
}

// loopbackURL reports whether the URL's host is localhost or a loopback
// address.
func loopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	h := u.Hostname()
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(h)
	return err == nil && ip.IsLoopback()
}

// outward is the address the kernel picks towards the internet, for IPv6
// with v6. It sends nothing: the destination is a documentation address
// (RFC 5737, RFC 3849), only routed by the default route.
func outward(v6 bool) (netip.Addr, error) {
	dst := "192.0.2.1:9"
	if v6 {
		dst = "[2001:db8::1]:9"
	}
	c, err := net.Dial("udp", dst)
	if err != nil {
		return netip.Addr{}, err
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap(), nil
}

// localTo is the local address the kernel picks towards the server's API,
// with the listen port. It sends nothing.
func (a *Agent) localTo(ctx context.Context) (netip.AddrPort, error) {
	if !a.apiAddr.IsValid() || time.Since(a.apiAddrAt) > time.Minute {
		ap, err := resolveAPI(ctx, a.cfg.ServerURL)
		switch {
		case err == nil:
			a.apiAddr, a.apiAddrAt = ap, time.Now()
		case !a.apiAddr.IsValid():
			return netip.AddrPort{}, err
		} // else DNS failed: keep the last address (ADR-0056)
	}
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(a.apiAddr))
	if err != nil {
		a.apiAddr = netip.AddrPort{} // resolve again next time
		return netip.AddrPort{}, err
	}
	defer c.Close()
	ip := c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	return netip.AddrPortFrom(ip, uint16(a.cfg.ListenPort)), nil
}

// afterRoaming drops what belongs to the previous network: connections to
// the server, the map poll in flight, the relay's idea of this node's
// address and relayed paths, which may work directly now.
func (a *Agent) afterRoaming(ctx context.Context) {
	a.client.Reset()
	a.mu.Lock()
	if a.cancelPoll != nil {
		a.cancelPoll()
	}
	a.mu.Unlock()
	if a.rec != nil {
		for _, name := range a.rec.RetryDirect() {
			a.log.Info("new network, trying direct again", "peer", name)
		}
	}
	a.regMu.Lock()
	relayOn := a.relay
	a.regMu.Unlock()
	if relayOn {
		if err := a.sayHello(ctx); err != nil {
			a.log.Debug("relay hello failed", "err", err)
		}
	}
}

// relayLoop says hello to the relay every relay.HelloEvery, which also keeps
// the NAT mapping towards it open (ADR-0027). The relay address follows the
// server's DNS name. Before each hello it checks that UDP reaches the
// server; if not, it relays over the server's HTTPS port (ADR-0063).
func (a *Agent) relayLoop(ctx context.Context) {
	t := time.NewTicker(relay.HelloEvery)
	defer t.Stop()
	defer a.dev.StopRelayStream()
	var streamDone <-chan error
	for {
		streamDone = a.chooseRelayPath(ctx, streamDone)
		if err := a.sayHello(ctx); err != nil {
			a.log.Debug("relay hello failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case err := <-streamDone:
			a.log.Info("relay over HTTPS ended", "err", err)
			streamDone = nil // the next round opens a new one if UDP is still blocked
		}
	}
}

// chooseRelayPath relays over UDP while STUN towards the server is
// answered, and otherwise over a stream on the server's HTTPS port, if it
// offers one (ADR-0063). done reports the end of the stream in use; the
// result replaces it.
func (a *Agent) chooseRelayPath(ctx context.Context, done <-chan error) <-chan error {
	streaming := a.dev.RelayStream()
	if a.udpToServer(ctx) {
		if streaming {
			a.dev.StopRelayStream()
			a.log.Info("UDP reaches the server again, relaying over UDP")
		}
		a.setRelayVia("udp")
		return nil
	}
	if streaming {
		return done
	}
	a.regMu.Lock()
	offered := a.relayStream
	a.regMu.Unlock()
	if !offered {
		a.setRelayVia("udp")
		return nil
	}
	sctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	s, err := a.client.RelayStream(sctx)
	cancel()
	if err != nil {
		a.log.Warn("UDP to the server is blocked, and the relay over HTTPS failed", "err", err)
		a.setRelayVia("")
		return nil
	}
	a.log.Warn("UDP to the server is blocked, relaying over HTTPS")
	a.setRelayVia("https")
	return a.dev.UseRelayStream(s)
}

// udpToServer reports whether the server answers STUN over UDP. Without
// a STUN port, or before the server is known, it says yes: there is
// nothing to fall back from.
func (a *Agent) udpToServer(ctx context.Context) bool {
	srv, err := a.stunTarget(ctx)
	if err != nil || !srv.IsValid() {
		return true
	}
	qctx, cancel := context.WithTimeout(ctx, stunTimeout)
	defer cancel()
	_, err = a.dev.Discover(qctx, srv)
	return err == nil || ctx.Err() != nil
}

func (a *Agent) setRelayVia(via string) {
	a.mu.Lock()
	changed := a.relayVia != via
	a.relayVia = via
	a.mu.Unlock()
	if changed {
		a.notify()
	}
}

func (a *Agent) sayHello(ctx context.Context) error {
	sk, port, err := a.serverInfo(ctx)
	if err != nil {
		return err
	}
	srv, err := a.stunServer(ctx, port)
	if err != nil {
		return err
	}
	if err := a.dev.SetRelay(srv); err != nil {
		return err
	}
	h, err := relay.Hello(a.privateKey(), sk, time.Now())
	if err != nil {
		return err
	}
	return a.dev.SendRelay(h)
}

// pathLoop moves peers between direct paths and the relay, and probes
// relayed peers' direct paths (ADR-0027, ADR-0082).
func (a *Agent) pathLoop(ctx context.Context) {
	t := time.NewTicker(CheckEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		dump, err := a.dev.IpcGet()
		if err != nil {
			continue
		}
		stats, err := wg.ParseStats(dump)
		if err != nil {
			continue
		}
		switches, err := a.rec.CheckPaths(stats)
		if len(switches) > 0 {
			a.notify()
		}
		for _, s := range switches {
			if s.Relayed {
				a.log.Info("no direct connection, using the relay", "peer", s.Hostname)
			} else {
				a.log.Info("relay path stale, trying direct again", "peer", s.Hostname)
			}
		}
		if err != nil {
			a.log.Warn("switch peer path", "err", err)
		}
		a.sendProbes()
	}
}

// firstRegister registers and then runs cfg.OnRegistered.
func (a *Agent) firstRegister(ctx context.Context) error {
	err := a.register(ctx)
	if errors.Is(err, ErrForbidden) && a.cfg.AuthKey != "" && a.pending == nil {
		// The administrator revoked this key but has given a new auth key
		// (a new join code): join as a new node with a new key (ADR-0043).
		err = a.rejoinWithNewKey(ctx)
	}
	if err != nil {
		return explainStop(err)
	}
	a.followPortSuggestion(ctx)
	if a.cfg.OnRegistered != nil {
		a.cfg.OnRegistered()
	}
	return nil
}

// Join registers the node without bringing up the interface: it spends the
// auth key, so a service started afterwards needs none (ADR-0021). Without
// the WireGuard socket, discovery uses a temporary one: the public IP is
// right, the port is a guess that the service corrects (ADR-0026).
func Join(ctx context.Context, cfg Config) (*proto.RegisterResponse, error) {
	a, err := newAgent(cfg)
	if err != nil {
		return nil, err
	}
	_, err = a.discover(ctx, func(ctx context.Context, srv netip.AddrPort) (netip.AddrPort, error) {
		pc, err := net.ListenPacket("udp", ":0")
		if err != nil {
			return netip.AddrPort{}, err
		}
		defer pc.Close()
		pub, err := stun.Query(ctx, pc, srv)
		return netip.AddrPortFrom(pub.Addr(), uint16(a.cfg.ListenPort)), err
	})
	if err != nil {
		a.log.Info("endpoint discovery failed, advertising the local address", "err", err)
	}
	if err := a.firstRegister(ctx); err != nil {
		return nil, err
	}
	reg := a.registration()
	return &reg, nil
}

// startupTimeout bounds the server requests before the interface is up.
const startupTimeout = 20 * time.Second

// discoverTimeout bounds endpoint discovery at start: it is best effort.
const discoverTimeout = 5 * time.Second

// Run starts the node and blocks until ctx is cancelled or a client of the
// status socket asks it to shut down.
func Run(ctx context.Context, cfg Config) error {
	a, err := newAgent(cfg)
	if err != nil {
		return err
	}
	ctx, a.shutdown = context.WithCancel(ctx)
	defer a.shutdown()
	// The status socket closes last: 'nimbus down' waits for it to vanish,
	// by which time the interface and routes are gone.
	stopStatus := func() {}
	defer func() { stopStatus() }()
	a.log.Info("starting", "public_key", a.key.PublicKey().String())

	// The device comes first: endpoint discovery must use its socket,
	// because that socket's NAT mapping is what peers need (ADR-0026).
	cfg = a.cfg
	t, err := a.host().OpenTUN(cfg.Interface, cfg.MTU)
	if err != nil {
		return fmt.Errorf("create tun %q: %w (are you root?)", cfg.Interface, err)
	}
	a.dev, err = wg.New(t, a.key, cfg.ListenPort, a.log)
	if err != nil {
		return err
	}
	defer a.dev.Close()
	// Bounded, unlike the long polls: an unreachable server must not hold
	// up a start from the last map for minutes (ADR-0045).
	sctx, cancel := context.WithTimeout(ctx, startupTimeout)
	defer cancel()
	dctx, dcancel := context.WithTimeout(sctx, discoverTimeout)
	_, err = a.discover(dctx, a.dev.Discover)
	dcancel()
	if err != nil {
		a.log.Info("endpoint discovery failed, advertising the local address", "err", err)
	}
	var last *lastState
	if err := a.firstRegister(sctx); err != nil {
		if last = a.offlineStart(err); last == nil {
			return err
		}
	}
	reg := a.registration()
	a.rec = NewReconciler(a.dev, DefaultResolver, reg.Prefix, reg.OverlayIP)
	a.rec.Prefix6, a.rec.Self6 = reg.Prefix6, reg.OverlayIP6
	a.rec.SelfPublic = a.publicIP
	a.rec.SetExit(cfg.ExitNode)
	a.resolveServer(ctx)

	addrs := reg.Addresses()
	if err := a.host().Configure(a.dev.Name(), addrs); err != nil {
		return err
	}
	defer func() {
		if err := a.host().Teardown(a.dev.Name(), addrs); err != nil {
			a.log.Warn("teardown", "err", err)
		}
	}()
	a.log.Info("interface up", "interface", a.dev.Name(), "addresses", addrs)
	a.fwd = a.host().NewForward(a.dev.Name())
	if a.routes, err = a.host().StartRoutes(a.dev.Name()); err != nil {
		return err
	}
	defer a.teardown()
	if cfg.ExitDNSRequired {
		a.installDNSGuard = func() (func() error, error) { return netcfg.GuardDNS(a.dev.Name()) }
		if cfg.ExitNode != "" {
			if err := a.startDNSGuard(); err != nil {
				return err
			}
		}
	}

	if !cfg.NoSocket {
		if stopStatus, err = a.serveStatus(filepath.Join(cfg.StateDir, SocketName)); err != nil {
			return err
		}
	}
	if cfg.GroupStatusSocket != "" {
		stopGroup, err := a.serveGroupStatus(cfg.GroupStatusSocket, cfg.StatusGID)
		if err != nil {
			return fmt.Errorf("group status socket: %w", err)
		}
		defer stopGroup()
		a.log.Info("status readable without sudo", "socket", cfg.GroupStatusSocket, "gid", cfg.StatusGID)
	}
	if cfg.MetricsListen != "" {
		addr, err := metrics.Serve(ctx, cfg.MetricsListen, a.MetricsHandler(), a.log)
		if err != nil {
			return fmt.Errorf("metrics: %w", err)
		}
		a.log.Info("metrics listening", "url", "http://"+addr.String()+metrics.Path)
	}

	// Run is the only goroutine yet: no lock needed.
	go a.netLoop(ctx)
	if a.relay {
		// Only once the relay's address is known: a relay endpoint does
		// not work before.
		a.rec.Relay = func(id string) string {
			if !a.dev.HasRelay() {
				return ""
			}
			return wg.RelayPrefix + id
		}
		a.dev.OnPong(a.pong)
		a.rec.RelayDown = a.serverDown.Load
		go a.relayLoop(ctx)
		go a.pathLoop(ctx)
	}
	if cfg.OnUp != nil {
		cfg.OnUp(a)
	}
	var since uint64
	if last != nil {
		a.applyMap(ctx, last.Map)
		since = last.Map.Version
	}
	err = a.pollLoop(ctx, since, last != nil)
	a.log.Info("shutting down")
	return err
}

// teardown undoes exit routes, forwarding and name resolution before the
// interface goes away.
func (a *Agent) teardown() {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	if err := a.routes.Stop(); err != nil {
		a.log.Warn("remove routes", "err", err)
	}
	if err := a.fwd.Stop(); err != nil {
		a.log.Warn("stop forwarding", "err", err)
	}
	a.closing = true
	a.stopNames()
	if err := a.stopDNSGuard(); err != nil {
		a.log.Warn("remove DNS guard", "err", err)
	}
}

// errAddressChanged is returned by register when the server assigned a new
// overlay address, which happens after an administrator removed the node.
var errAddressChanged = errors.New("overlay address changed")

func (a *Agent) register(ctx context.Context) error {
	a.regMu.Lock()
	defer a.regMu.Unlock()
	if err := a.ensureServerKey(ctx); err != nil {
		return err
	}
	ep, local := a.endpoints()
	req := proto.RegisterRequest{
		AuthKey: a.cfg.AuthKey, Hostname: a.cfg.Hostname, Endpoint: ep, LocalEndpoint: local, Timestamp: time.Now().UnixMilli(),
		AdvertiseExit: a.cfg.AdvertiseExit, AdvertiseRoutes: a.cfg.AdvertiseRoutes,
	}
	if err := a.signRegistration(&req); err != nil {
		return err
	}
	reg, err := a.client.Register(ctx, req)
	if errors.Is(err, ErrUnauthorized) && !errors.Is(err, ErrAuthKeyRejected) {
		a.serverKey = nil // the proof may have used a stale server key; refetch next time
	}
	if err != nil {
		return err
	}
	a.finishRotation() // the server knows the new key now (ADR-0035)
	if err := proto.ValidateRegistration(reg); err != nil {
		return fmt.Errorf("refusing network settings from server: %w", err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.reg != nil && !slices.Equal(a.reg.Addresses(), reg.Addresses()) {
		// Applying a new address live is not supported; keep the old one so
		// the reconciler's view stays consistent with the interface.
		return fmt.Errorf("%w: server moved this node from %v to %v", errAddressChanged, a.reg.Addresses(), reg.Addresses())
	}
	if reg.Hostname != a.cfg.Hostname {
		a.log.Warn("hostname taken, server assigned another", "requested", a.cfg.Hostname, "assigned", reg.Hostname)
	}
	a.reg = reg
	a.log.Info("registered", "node_id", reg.NodeID, "hostname", reg.Hostname, "ip", reg.OverlayIP, "endpoint", ep, "local_endpoint", local)
	a.notify()
	return nil
}

func (a *Agent) registration() proto.RegisterResponse {
	a.mu.Lock()
	defer a.mu.Unlock()
	return *a.reg
}

// pollLoop applies network maps until ctx is done. It returns an error only
// for conditions a retry cannot fix: the key was revoked, or the node was
// removed and re-registered with a different address.
func (a *Agent) pollLoop(ctx context.Context, since uint64, unregistered bool) error {
	backoff := time.Second
	for ctx.Err() == nil {
		if unregistered {
			// Started from the last network map while the server was
			// unreachable (ADR-0045): register first, once it answers.
			err := a.register(ctx)
			if stop, ok := a.stopFor(err); ok {
				return stop
			}
			switch {
			case err == nil:
				unregistered, since = false, 0
				a.serverDown.Store(false)
				a.log.Info("server reachable again; registered")
				continue
			case ctx.Err() != nil:
				return nil
			}
			a.setErr(err)
			a.log.Debug("server still unreachable", "err", err, "retry_in", backoff)
			if !sleepBackoff(ctx, &backoff) {
				return nil
			}
			continue
		}
		pctx, cancel := context.WithCancel(ctx)
		a.mu.Lock()
		a.cancelPoll = cancel
		a.mu.Unlock()
		m, err := a.client.Map(pctx, a.registration().NodeToken, since)
		kicked := pctx.Err() != nil
		cancel()
		if down := errors.Is(err, ErrUnreachable); a.serverDown.Swap(down) != down {
			a.notify()
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if kicked {
				continue // the network changed (ADR-0028): poll again at once
			}
			a.setErr(err)
			a.log.Warn("map poll failed", "err", err, "retry_in", backoff)
			if errors.Is(err, ErrUnauthorized) {
				// Token rotated, node removed by an admin, or server DB reset.
				rerr := a.register(ctx)
				if stop, ok := a.stopFor(rerr); ok {
					return stop
				}
				switch {
				case rerr != nil:
					a.log.Warn("re-register failed", "err", rerr)
				default:
					since = 0
				}
			}
			if !sleepBackoff(ctx, &backoff) {
				return nil
			}
			continue
		}
		backoff = time.Second
		if m.Version == since {
			continue // long-poll timeout, nothing new
		}
		since = m.Version
		a.applyMap(ctx, m)
		a.saveLastState(m)
		a.log.Info("network map applied", "version", m.Version, "peers", len(m.Peers))
	}
	return nil
}

// applyMap brings the device, filter, routes and names in line with m.
func (a *Agent) applyMap(ctx context.Context, m *proto.NetworkMap) {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	err := a.rec.Apply(m.Peers)
	a.setErr(err)
	if err != nil {
		a.log.Warn("apply network map", "err", err)
	}
	a.mu.Lock()
	a.netmap = m
	a.mu.Unlock()
	a.followServer(m)
	a.applyFilter(m)
	a.afterApply(ctx, m)
	a.notify()
}

func (a *Agent) setErr(err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	a.mu.Lock()
	changed := a.lastErr != msg
	a.lastErr = msg
	a.mu.Unlock()
	if changed {
		a.notify()
	}
}

// deriveEndpoint is the local address towards the server, with port: the
// fallback endpoint, and the local endpoint behind NAT (ADR-0026).
func deriveEndpoint(serverURL string, port int) (netip.AddrPort, error) {
	a := &Agent{cfg: Config{ServerURL: serverURL, ListenPort: port}}
	return a.localTo(context.Background())
}

// resolveAPI resolves the host and port of the server URL.
func resolveAPI(ctx context.Context, serverURL string) (netip.AddrPort, error) {
	u, err := url.Parse(serverURL)
	if err != nil {
		return netip.AddrPort{}, err
	}
	p := u.Port()
	if p == "" {
		p = "443"
		if u.Scheme == "http" {
			p = "80"
		}
	}
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("server port %q: %w", p, err)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
	if err != nil || len(ips) == 0 {
		return netip.AddrPort{}, fmt.Errorf("resolve %s: %w", u.Hostname(), err)
	}
	return netip.AddrPortFrom(ips[0].Unmap(), uint16(port)), nil
}

// rejoinHint tells how to bring a node back with one command (ADR-0043).
const rejoinHint = "to rejoin, get a new join code ('nimbus authkeys create' on the server host or an admin node) and run " +
	"'sudo nimbus service install --join=<code>' (or 'sudo nimbus up --join=<code>'); the node keeps its name and settings"

// explainStop adds what to do to the errors that stop the agent.
// stopFor reports whether a registration error ends the agent, because a
// retry cannot fix it: the key was revoked, the server no longer knows
// this node (an administrator removed it, or restored an older database)
// and the auth key cannot re-admit it, or the server moved the node to
// another address. The remembered network state (ADR-0045) no longer
// applies in each case, so it is forgotten: a restart must not start from
// it again.
func (a *Agent) stopFor(err error) (stop error, ok bool) {
	switch {
	case errors.Is(err, ErrForbidden), errors.Is(err, ErrAuthKeyRejected):
		a.forgetLastState()
		return explainStop(err), true
	case errors.Is(err, errAddressChanged):
		a.forgetLastState()
		return fmt.Errorf("%w; restart the agent to use the new address", err), true
	}
	return nil, false
}

func explainStop(err error) error {
	switch {
	case errors.Is(err, ErrForbidden):
		return fmt.Errorf("this node's key has been revoked by the administrator; %s: %w", rejoinHint, err)
	case errors.Is(err, ErrAuthKeyRejected):
		return fmt.Errorf("the server does not know this node (it was removed, or the server was restored from an older backup) "+
			"and has no usable auth key for it; %s: %w", rejoinHint, err)
	}
	return err
}

// rejoinWithNewKey registers with a new WireGuard key and, only once the
// server accepted it, stores it, keeping the revoked one as
// private.key.revoked. If the auth key is refused too, nothing changes.
func (a *Agent) rejoinWithNewKey(ctx context.Context) error {
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return err
	}
	a.mu.Lock()
	old := a.key
	a.key = k
	a.mu.Unlock()
	if err := a.register(ctx); err != nil {
		a.mu.Lock()
		a.key = old
		a.mu.Unlock()
		return err
	}
	path := filepath.Join(a.cfg.StateDir, keys.FileName)
	if err := os.Rename(path, path+".revoked"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := keys.Save(path, k, true); err != nil {
		return err
	}
	if a.dev != nil {
		if err := a.dev.IpcSet("private_key=" + wg.KeyHex(k) + "\n"); err != nil {
			return err
		}
	}
	a.log.Warn("this node's key was revoked; joined again with a new key and the new auth key",
		"revoked", old.PublicKey().String(), "new", k.PublicKey().String(), "kept", path+".revoked")
	return nil
}

// sleepBackoff waits for *backoff and doubles it, up to a minute; false
// if ctx ended first.
func sleepBackoff(ctx context.Context, backoff *time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(*backoff):
	}
	*backoff = min(*backoff*2, time.Minute)
	return true
}

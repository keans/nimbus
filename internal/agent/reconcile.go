package agent

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/wg"
)

// KeepaliveSeconds keeps NAT/firewall state warm between peers.
const KeepaliveSeconds = 25

// Path switching (ADR-0027, ADR-0082).
const (
	// CheckEvery is how often the agent checks paths and sends probes.
	CheckEvery = time.Second
	// DirectTimeout is how long a new direct path may go without a
	// handshake before the peer is moved to the relay. A direct path is
	// mostly set after a probe came back, and starts with a handshake
	// at once.
	DirectTimeout = 5 * time.Second
	// StaleAfter is the handshake age at which a path counts as broken.
	// With keepalives, a working session re-handshakes every 2 minutes,
	// and WireGuard rejects a session's keys after 3.
	StaleAfter = 3 * time.Minute
	// A relayed peer's direct endpoint is probed every ProbeEvery for
	// ProbeWindow after it was set up, while both sides punch holes;
	// then every ProbeLater, twice as long after each direct path that
	// a probe found but that carried no handshake, up to ProbeMax.
	ProbeEvery  = time.Second
	ProbeWindow = 15 * time.Second
	ProbeLater  = time.Minute
	ProbeMax    = 15 * time.Minute
)

// Configurer is the part of the WireGuard device the reconciler needs.
type Configurer interface {
	IpcSet(uapi string) error
}

// Resolver turns a host:port endpoint into ip:port as the UAPI requires.
type Resolver func(endpoint string) (string, error)

// DefaultResolver resolves host names via DNS and rejects addresses a peer
// cannot be reached at.
func DefaultResolver(ep string) (string, error) {
	if err := proto.ValidateEndpoint(ep); err != nil {
		return "", err
	}
	a, err := net.ResolveUDPAddr("udp", ep)
	if err != nil {
		return "", err
	}
	ap := a.AddrPort()
	if err := proto.ValidateEndpointIP(ap.Addr()); err != nil {
		return "", err
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String(), nil
}

// Reconciler applies network maps to a device, sending only the differences.
// It only accepts peers whose addresses are single hosts inside the overlay
// prefix (ADR-0013).
type Reconciler struct {
	dev     Configurer
	resolve Resolver
	prefix  netip.Prefix
	self    netip.Addr
	// Prefix6 and Self6 are the IPv6 overlay and this node's address in it
	// (ADR-0029). Without them, peers' IPv6 addresses are left out.
	Prefix6 netip.Prefix
	Self6   netip.Addr

	mu      sync.Mutex
	current map[string]proto.Peer // by base64 public key, endpoint resolved
	paths   map[string]*path      // by base64 public key
	// SelfPublic returns this node's public IP. A peer with the same public
	// IP sits behind the same NAT and is reached at its local endpoint
	// (ADR-0026). Nil: always use the advertised endpoint.
	SelfPublic func() netip.Addr
	// Relay returns the UAPI endpoint that reaches a node id through the
	// relay, or "" if there is no relay now (ADR-0027). Nil: never relay.
	Relay func(nodeID string) string
	// RelayDown reports that the server, and so the relay, is
	// unreachable (ADR-0045): no peer moves onto the relay then, and
	// relayed peers try their direct endpoints, the only way left.
	RelayDown func() bool
	// Now is the clock for path switching; nil means time.Now.
	Now func() time.Time
	// exit is the host name of the chosen exit node (ADR-0030), "" for
	// none. Guarded by mu.
	exit string
}

// allTraffic is what an exit node's allowed IPs add: everything.
var allTraffic = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}

// path is how a peer is reached: since when, and whether through the
// relay.
type path struct {
	since   time.Time
	relayed bool
	// works: WireGuard roamed onto it, so authenticated packets came
	// along it at since.
	works bool
	// A relayed path probes its peer's direct endpoint (ADR-0082): every
	// ProbeEvery until quickUntil, then every `every`, next at probeAt.
	quickUntil, probeAt time.Time
	every               time.Duration
	// probed: a direct path set because a probe came back.
	probed bool
}

// relayedPath is a new relayed path, probing quickly while both sides
// punch holes, from quick on.
func relayedPath(now time.Time, quick bool, every time.Duration) *path {
	st := &path{since: now, relayed: true, probeAt: now, every: every}
	if quick {
		st.quickUntil = now.Add(ProbeWindow)
	} else {
		st.probeAt = now.Add(every)
	}
	return st
}

// NewReconciler returns a reconciler for an empty device in overlay network
// prefix, where this node has address self.
func NewReconciler(dev Configurer, resolve Resolver, prefix netip.Prefix, self netip.Addr) *Reconciler {
	if resolve == nil {
		resolve = DefaultResolver
	}
	return &Reconciler{dev: dev, resolve: resolve, prefix: prefix, self: self,
		current: map[string]proto.Peer{}, paths: map[string]*path{}}
}

func (r *Reconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Peers returns a copy of the applied peers.
func (r *Reconciler) Peers() map[string]proto.Peer {
	r.mu.Lock()
	defer r.mu.Unlock()
	return maps.Clone(r.current)
}

// Apply makes the device's peer set equal to peers. Invalid peers are skipped
// and each peer is configured in its own operation, so one bad entry cannot
// stop the others from being applied. Skipped peers are reported in the
// returned error.
func (r *Reconciler) Apply(peers []proto.Peer) error {
	r.mu.Lock()
	exit := r.exit
	r.mu.Unlock()
	desired, errs := r.validate(peers, exit)
	r.mu.Lock()
	defer r.mu.Unlock()

	// Removals first, in one operation: they only reference keys we set
	// ourselves.
	var rm strings.Builder
	// Relayed nodes that left under one key, by id: a node that rotated
	// its key (ADR-0035) is still behind the same NAT.
	relayedByID := map[string]string{} // node id -> endpoint
	for _, k := range sortedKeys(r.current) {
		if _, ok := desired[k]; !ok {
			fmt.Fprintf(&rm, "public_key=%s\nremove=true\n", mustHexKey(k))
			if st := r.paths[k]; st != nil && st.relayed {
				relayedByID[r.current[k].NodeID] = r.current[k].Endpoint
			}
			delete(r.paths, k)
		}
	}
	if rm.Len() > 0 {
		if err := r.dev.IpcSet(rm.String()); err != nil {
			return fmt.Errorf("remove peers: %w", err)
		}
	}

	now := r.now()
	for _, k := range sortedKeys(desired) {
		p := desired[k]
		o, ok := r.current[k]
		if ok && o.Endpoint == p.Endpoint && slices.Equal(o.AllowedIPs, p.AllowedIPs) {
			continue
		}
		// A peer keeps its path while only its addresses change. A new
		// one, or a new endpoint, starts on the relay, which works at
		// once, and probes the direct path (ADR-0082).
		ep := p.Endpoint
		st := r.paths[k]
		if prev, rotated := relayedByID[p.NodeID]; !ok && rotated && prev == p.Endpoint {
			// Still behind the same NAT (ADR-0035): no quick probing.
			ok, o, st = true, p, relayedPath(now, false, ProbeLater)
		}
		keep := ok && o.Endpoint == p.Endpoint && st != nil
		if !keep || st.relayed {
			if rel := r.relayFor(p); rel != "" && !r.relayDown() {
				ep = rel
			}
		}
		if err := r.dev.IpcSet(peerConfig(k, p, ep)); err != nil {
			errs = append(errs, fmt.Errorf("peer %s: %w", p.Hostname, err))
			// Do not leave a half-configured peer behind.
			_ = r.dev.IpcSet(fmt.Sprintf("public_key=%s\nremove=true\n", mustHexKey(k)))
			delete(desired, k)
			delete(r.paths, k)
			continue
		}
		switch {
		case keep && st.relayed == (ep != p.Endpoint):
			r.paths[k] = st
		case ep != p.Endpoint:
			r.paths[k] = relayedPath(now, true, ProbeLater)
		default:
			r.paths[k] = &path{since: now}
		}
	}
	r.current = desired
	if len(errs) > 0 {
		return fmt.Errorf("skipped peers: %w", errors.Join(errs...))
	}
	return nil
}

// SetExit chooses the exit node by host name, "" for none. It takes effect
// with the next Apply; callers serialise the two.
func (r *Reconciler) SetExit(hostname string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.exit = hostname
}

// Exit returns the applied peer that carries this node's internet traffic,
// if the chosen exit node is in the map and approved (ADR-0030).
func (r *Reconciler) Exit() (proto.Peer, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.current {
		if r.isExit(p) {
			return p, true
		}
	}
	return proto.Peer{}, false
}

func (r *Reconciler) isExit(p proto.Peer) bool {
	return p.ExitNode && r.exit != "" && strings.EqualFold(p.Hostname, r.exit)
}

func (r *Reconciler) validate(peers []proto.Peer, exit string) (map[string]proto.Peer, []error) {
	desired := make(map[string]proto.Peer, len(peers))
	claimed := map[netip.Prefix]bool{}
	var errs []error
	for _, p := range peers {
		name := p.Hostname
		if proto.ValidateHostname(name) != nil {
			name = "(invalid name)"
		}
		bad := func(format string, a ...any) {
			errs = append(errs, fmt.Errorf("peer %s: %s", name, fmt.Sprintf(format, a...)))
		}
		k, err := wgtypes.ParseKey(p.PublicKey)
		if err != nil {
			bad("invalid public key")
			continue
		}
		p.PublicKey = k.String()
		if _, dup := desired[p.PublicKey]; dup {
			bad("duplicate public key")
			continue
		}
		if len(p.AllowedIPs) == 0 {
			bad("no allowed IPs")
			continue
		}
		ok := true
		allowed := make([]netip.Prefix, 0, len(p.AllowedIPs))
		for _, a := range p.AllowedIPs {
			if is6(a.Addr()) && !r.Prefix6.IsValid() {
				continue // this node has no IPv6 overlay (ADR-0029)
			}
			if err := r.checkAllowed(a, claimed); err != nil {
				bad("%v", err)
				ok = false
				continue
			}
			allowed = append(allowed, a)
		}
		if !ok {
			continue
		}
		if !slices.ContainsFunc(allowed, func(a netip.Prefix) bool { return a.Addr().Is4() }) {
			bad("no IPv4 overlay address")
			continue
		}
		p.Hostname = name
		// Subnet routes (ADR-0033): a bad or taken one is dropped, the
		// peer stays.
		var routes []netip.Prefix
		for _, rt := range p.Routes {
			switch {
			case rt.Addr().Is6() && !r.Prefix6.IsValid():
				continue // as for IPv6 overlay addresses (ADR-0029)
			case claimed[rt] || slices.Contains(routes, rt):
				errs = append(errs, fmt.Errorf("peer %s: route %s ignored: another peer routes it", name, rt))
				continue
			}
			if err := proto.ValidateRoute(rt, r.prefix, r.Prefix6); err != nil {
				errs = append(errs, fmt.Errorf("peer %s: route ignored: %w", name, err))
				continue
			}
			routes = append(routes, rt)
		}
		p.Routes = routes
		p.AllowedIPs = append(slices.Clip(allowed), routes...)
		// The server only marks the node; the routes are this node's
		// choice (ADR-0030).
		if p.ExitNode && exit != "" && strings.EqualFold(name, exit) {
			p.AllowedIPs = append(p.AllowedIPs, allTraffic...)
		}
		ep, err := r.resolve(r.pick(p))
		if err != nil {
			bad("endpoint %q: %v", r.pick(p), err)
			continue
		}
		p.Endpoint = ep
		for _, a := range allowed {
			claimed[a] = true
		}
		for _, rt := range routes {
			claimed[rt] = true
		}
		desired[p.PublicKey] = p
	}
	return desired, errs
}

// checkAllowed accepts a single host address inside the matching overlay
// that is neither this node's nor claimed by another peer (ADR-0013).
func (r *Reconciler) checkAllowed(a netip.Prefix, claimed map[netip.Prefix]bool) error {
	ip := a.Addr()
	var overlay netip.Prefix
	var self netip.Addr
	switch {
	case ip.Is4() && a.Bits() == 32:
		overlay, self = r.prefix, r.self
	case is6(ip) && a.Bits() == 128:
		overlay, self = r.Prefix6, r.Self6
	default:
		return fmt.Errorf("allowed IP %s is not a single host address", a)
	}
	switch {
	case !overlay.Contains(ip):
		return fmt.Errorf("allowed IP %s is outside the overlay %s", a, overlay)
	case ip == self:
		return fmt.Errorf("allowed IP %s is this node's own address", a)
	case claimed[a]:
		return fmt.Errorf("allowed IP %s is claimed by another peer", a)
	}
	return nil
}

func is6(ip netip.Addr) bool { return ip.Is6() && !ip.Is4In6() }

// pick chooses the endpoint to reach p at: its local endpoint if it shares
// this node's public IP, otherwise the advertised one.
func (r *Reconciler) pick(p proto.Peer) string {
	if p.LocalEndpoint == "" || r.SelfPublic == nil || proto.ValidateLocalEndpoint(p.LocalEndpoint) != nil {
		return p.Endpoint
	}
	pub, err := netip.ParseAddrPort(p.Endpoint)
	if self := r.SelfPublic(); err != nil || !self.IsValid() || pub.Addr().Unmap() != self {
		return p.Endpoint
	}
	return p.LocalEndpoint
}

func (r *Reconciler) relayDown() bool { return r.RelayDown != nil && r.RelayDown() }

func (r *Reconciler) relayFor(p proto.Peer) string {
	if r.Relay == nil || p.NodeID == "" {
		return ""
	}
	return r.Relay(p.NodeID)
}

// Switch is a path change made by CheckPaths.
type Switch struct {
	Hostname string
	Relayed  bool
}

// CheckPaths moves peers between their direct endpoint and the relay
// (ADR-0027, ADR-0082), given the device's live statistics. A direct path
// without a handshake for DirectTimeout after it was set, or with a
// handshake older than StaleAfter, moves to the relay. A relayed path
// without a handshake for StaleAfter (the relay is gone) moves back to
// direct. Only one side needs to switch: WireGuard's roaming moves the
// other side along when authenticated packets arrive on the new path.
func (r *Reconciler) CheckPaths(stats map[string]wg.PeerStats) ([]Switch, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	down := r.relayDown()
	var out []Switch
	var errs []error
	for _, k := range sortedKeys(r.current) {
		p, st := r.current[k], r.paths[k]
		if st == nil {
			continue
		}
		// WireGuard roams a peer to where its authenticated packets come
		// from: onto the relay when the peer relays to us first, or off
		// it when the peer's probe found the direct path. Record that, so
		// the path state, which a key rotation carries over, is the one
		// in use.
		if live := stats[k].Endpoint; live != "" && strings.HasPrefix(live, wg.RelayPrefix) != st.relayed {
			if st.relayed {
				st = &path{since: now, works: true}
			} else {
				st = relayedPath(now, false, st.every)
				st.works = true
			}
			r.paths[k] = st
			continue
		}
		hs := stats[k].LastHandshake
		// A handshake on the current path counts; an older one does not.
		limit, ref := DirectTimeout, st.since
		if st.relayed || st.works {
			limit = StaleAfter
		}
		if hs.After(ref) {
			limit, ref = StaleAfter, hs
		}
		if now.Sub(ref) < limit && !(down && st.relayed) {
			continue
		}
		ep := p.Endpoint
		if !st.relayed {
			if down {
				continue
			}
			if ep = r.relayFor(p); ep == "" {
				continue
			}
		}
		if err := r.dev.IpcSet(fmt.Sprintf("public_key=%s\nendpoint=%s\n", mustHexKey(k), ep)); err != nil {
			errs = append(errs, fmt.Errorf("peer %s: %w", p.Hostname, err))
			continue
		}
		next := &path{since: now}
		if !st.relayed {
			// A direct path a probe found, but WireGuard did not take:
			// probe less often from now on.
			every := cmp.Or(st.every, ProbeLater)
			if st.probed {
				every = min(2*every, ProbeMax)
			}
			next = relayedPath(now, false, every)
		}
		r.paths[k] = next
		out = append(out, Switch{Hostname: p.Hostname, Relayed: !st.relayed})
	}
	return out, errors.Join(errs...)
}

// Probe asks for a reply from a relayed peer's direct endpoint.
type Probe struct {
	Key  string // base64 public key
	Addr netip.AddrPort
}

// Probes returns the relayed peers whose direct endpoint is due for a
// probe, and schedules the next one (ADR-0082).
func (r *Reconciler) Probes() []Probe {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	var out []Probe
	for _, k := range sortedKeys(r.current) {
		st := r.paths[k]
		if st == nil || !st.relayed || now.Before(st.probeAt) {
			continue
		}
		ap, err := netip.ParseAddrPort(r.current[k].Endpoint)
		if err != nil {
			continue
		}
		out = append(out, Probe{Key: k, Addr: ap})
		if now.Before(st.quickUntil) {
			st.probeAt = now.Add(ProbeEvery)
		} else {
			st.probeAt = now.Add(st.every)
		}
	}
	return out
}

// DirectFound moves a relayed peer to its direct endpoint, which answered
// a probe. The peer is set up again, so WireGuard starts a handshake on
// the new path at once: DirectTimeout judges it by that.
func (r *Reconciler) DirectFound(key string) (Switch, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.current[key]
	st := r.paths[key]
	if !ok || st == nil || !st.relayed {
		return Switch{}, false, nil
	}
	if err := r.dev.IpcSet(fmt.Sprintf("public_key=%s\nremove=true\n", mustHexKey(key))); err != nil {
		return Switch{}, false, fmt.Errorf("peer %s: %w", p.Hostname, err)
	}
	if err := r.dev.IpcSet(peerConfig(key, p, p.Endpoint)); err != nil {
		// Back onto the relay, which worked.
		if rel := r.relayFor(p); rel != "" {
			_ = r.dev.IpcSet(peerConfig(key, p, rel))
		}
		return Switch{}, false, fmt.Errorf("peer %s: %w", p.Hostname, err)
	}
	r.paths[key] = &path{since: r.now(), probed: true, every: st.every}
	return Switch{Hostname: p.Hostname}, true, nil
}

// EndpointIPs are the addresses peers' probes may come from: their
// direct endpoints' (ADR-0082).
func (r *Reconciler) EndpointIPs() []netip.Addr {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []netip.Addr
	for _, p := range r.current {
		if ap, err := netip.ParseAddrPort(p.Endpoint); err == nil {
			out = append(out, ap.Addr().Unmap())
		}
	}
	return out
}

// RetryDirect probes relayed peers' direct endpoints quickly again, after
// this node moved to another network where they may work (ADR-0028,
// ADR-0082). They stay on the relay meanwhile. It returns the peers.
func (r *Reconciler) RetryDirect() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	var out []string
	for _, k := range sortedKeys(r.current) {
		st := r.paths[k]
		if st == nil || !st.relayed {
			continue
		}
		st.quickUntil, st.probeAt, st.every = now.Add(ProbeWindow), now, ProbeLater
		out = append(out, r.current[k].Hostname)
	}
	return out
}

func peerConfig(key string, p proto.Peer, endpoint string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "public_key=%s\nendpoint=%s\npersistent_keepalive_interval=%d\nreplace_allowed_ips=true\n",
		mustHexKey(key), endpoint, KeepaliveSeconds)
	for _, a := range p.AllowedIPs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", a)
	}
	return b.String()
}

// mustHexKey converts a key that validate already parsed.
func mustHexKey(b64 string) string {
	k, err := wgtypes.ParseKey(b64)
	if err != nil {
		panic(err)
	}
	return wg.KeyHex(k)
}

func sortedKeys(m map[string]proto.Peer) []string {
	return slices.Sorted(maps.Keys(m))
}

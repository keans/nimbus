package netcfg

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
)

// sysRoute is one route of the host's main routing table: traffic to Dst
// leaves through interface Index, via gateway Gw if valid.
type sysRoute struct {
	Dst   netip.Prefix
	Gw    netip.Addr
	Index int
}

// exitRoutes are the halves of each address family: together they cover
// everything, and each is more specific than a default route, which
// therefore stays untouched (ADR-0030). The IPv4 halves come first.
var exitRoutes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1"),
	netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1"),
}

// exitHalves are the routes that send all traffic into the tunnel, given
// the routing table: IPv4 always, IPv6 if the host has an IPv6 default
// route, so that IPv6 does not leak around the exit node, and without
// one fails at once instead of disappearing into the tunnel.
func exitHalves(routes []sysRoute) []netip.Prefix {
	if slices.ContainsFunc(routes, func(r sysRoute) bool { return r.Dst.Bits() == 0 && r.Dst.Addr().Is6() }) {
		return exitRoutes
	}
	return exitRoutes[:2]
}

// ErrRoutesUnread is returned by Sync when it cannot read the routing
// table: it then changes nothing, and the routes in place stay
// (ADR-0070).
var ErrRoutesUnread = errors.New("routes left as they are")

// Routes sends traffic for a set of prefixes into the tunnel interface:
// subnet routes (ADR-0033) and an exit node's halves (ADR-0030).
// Addresses the tunnel itself depends on (the coordination server, the
// relay and peers' endpoints) get host routes along the path they took
// before, wherever a tunnel prefix would capture them, so WireGuard's own
// packets never loop into the tunnel.
type Routes struct {
	ifname string
	index  int

	mu     sync.Mutex
	hosts  map[netip.Addr]sysRoute // installed bypass routes
	tunnel map[netip.Prefix]bool   // installed routes into the tunnel
}

// StartRoutes prepares routing through ifname. Nothing changes until Sync.
func StartRoutes(ifname string) (*Routes, error) {
	ifc, err := net.InterfaceByName(ifname)
	if err != nil {
		return nil, fmt.Errorf("lookup %s: %w", ifname, err)
	}
	return &Routes{ifname: ifname, index: ifc.Index, hosts: map[netip.Addr]sysRoute{}, tunnel: map[netip.Prefix]bool{}}, nil
}

// Sync makes the routes into the tunnel equal tunnel, with exit also the
// halves that send all traffic there, chosen from the same reading of the
// routing table (ADR-0070). It gives each
// address in bypass that one of them would capture a host route through
// the path the host's routing table offers now. Call it again when either
// set or the network changes; routes towards a gateway that went away are
// replaced. New bypass routes go in before new tunnel routes.
func (e *Routes) Sync(tunnel []netip.Prefix, exit bool, bypass []netip.Addr) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	all, err := listRoutes()
	if err != nil {
		return fmt.Errorf("read routing table: %w: %w", err, ErrRoutesUnread)
	}
	if exit {
		tunnel = append(slices.Clone(tunnel), exitHalves(all)...)
	}
	routes := all[:0]
	for _, r := range all {
		if r.Index == e.index {
			continue // the overlay and tunnel routes
		}
		if cur, ok := e.hosts[r.Dst.Addr()]; ok && r.Dst.IsSingleIP() && cur.Index == r.Index {
			continue // our own bypass route
		}
		routes = append(routes, r)
	}
	want := map[netip.Addr]sysRoute{}
	for _, ip := range bypass {
		ip = ip.Unmap()
		if !ip.IsValid() || ip.IsLoopback() {
			continue
		}
		r, ok := bestRoute(routes, ip)
		if !ok || !captured(tunnel, ip, r.Dst.Bits()) {
			continue // unreachable, or the host's own route wins
		}
		want[ip] = sysRoute{Dst: netip.PrefixFrom(ip, ip.BitLen()), Gw: r.Gw, Index: r.Index}
	}
	var errs []error
	for ip, cur := range e.hosts {
		if w, ok := want[ip]; ok && w != cur {
			if err := delRoute(cur); err != nil {
				errs = append(errs, err)
			}
			delete(e.hosts, ip)
		}
	}
	for ip, w := range want {
		if _, ok := e.hosts[ip]; ok {
			continue
		}
		if err := addRoute(w); err != nil {
			errs = append(errs, err)
			continue
		}
		e.hosts[ip] = w
	}
	keep := map[netip.Prefix]bool{}
	for _, p := range tunnel {
		keep[p] = true
		if e.tunnel[p] {
			continue
		}
		if err := addRoute(sysRoute{Dst: p, Index: e.index}); err != nil {
			errs = append(errs, err)
			continue
		}
		e.tunnel[p] = true
	}
	for p := range e.tunnel {
		if !keep[p] {
			if err := delRoute(sysRoute{Dst: p, Index: e.index}); err != nil {
				errs = append(errs, err)
			}
			delete(e.tunnel, p)
		}
	}
	for ip, cur := range e.hosts {
		if _, ok := want[ip]; !ok {
			if err := delRoute(cur); err != nil {
				errs = append(errs, err)
			}
			delete(e.hosts, ip)
		}
	}
	return errors.Join(errs...)
}

// captured reports whether a tunnel prefix would win over the host's own
// route of length bits to ip.
func captured(tunnel []netip.Prefix, ip netip.Addr, bits int) bool {
	return slices.ContainsFunc(tunnel, func(p netip.Prefix) bool { return p.Contains(ip) && p.Bits() >= bits })
}

// Stop removes the tunnel routes first, then the bypass routes.
func (e *Routes) Stop() error {
	return e.Sync(nil, false, nil)
}

// bestRoute is the longest-prefix match for ip among routes of its family;
// among equally long ones the first wins, as listed by the kernel.
func bestRoute(routes []sysRoute, ip netip.Addr) (sysRoute, bool) {
	best, found := sysRoute{}, false
	for _, r := range routes {
		if r.Dst.Addr().Is6() != ip.Is6() || !r.Dst.Contains(ip) {
			continue
		}
		if !found || r.Dst.Bits() > best.Dst.Bits() {
			best, found = r, true
		}
	}
	return best, found
}

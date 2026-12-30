package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/keans/nimbus/internal/netcfg"
	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/wg"
)

// Exit nodes (ADR-0030) and subnet routes (ADR-0033). A client routes its
// peers' approved subnets into the tunnel, and with a chosen exit node
// also everything else, except the addresses the tunnel itself needs. A
// node approved as exit node or subnet router forwards and masquerades its
// peers' traffic.

// afterApply brings routing, forwarding and name resolution in line with
// the applied map m. Callers hold applyMu. It returns why the routes are
// not as they should be, if they are not.
func (a *Agent) afterApply(ctx context.Context, m *proto.NetworkMap) error {
	err := a.syncRoutes()
	a.syncForward(m.Self)
	a.syncNames(ctx, m.Domain)
	return err
}

// syncRoutes routes the peers' subnets and, with an exit node in the map,
// everything into the tunnel. Without the chosen exit node in the map,
// traffic goes out directly: the node keeps working when the exit node
// goes offline or loses its approval. With --exit-node-required it is
// blocked instead (ADR-0056): the exit routes stay, and WireGuard drops
// what no peer accepts, while the bypass routes keep the server and the
// peers reachable.
//
// It runs on every map and every network check, so it follows the host's
// connectivity (a new IPv6 default route brings the IPv6 halves) and
// retries what failed. If the routing table cannot be read, the last
// exit routes stay. Traffic counts as blocked only once the routes are
// in place; until then the status says why not (ADR-0061).
func (a *Agent) syncRoutes() error {
	if a.routes == nil {
		return nil
	}
	var tunnel, skipped []netip.Prefix
	local := localNets(a.ifname())
	for _, p := range a.rec.Peers() {
		for _, r := range p.Routes {
			// A subnet the host is on itself stays local: routing it away
			// would cut the host off from its own network.
			if slices.ContainsFunc(local, r.Overlaps) {
				skipped = append(skipped, r)
				continue
			}
			tunnel = append(tunnel, r)
		}
	}
	if !slices.Equal(skipped, a.skipped) && len(skipped) > 0 {
		a.log.Info("not routing peers' subnets that overlap a local network", "routes", skipped)
	}
	a.skipped = skipped

	a.mu.Lock()
	choice := a.exitChoice
	a.mu.Unlock()
	p, exit := a.rec.Exit()
	block := choice != "" && !exit && a.cfg.ExitNodeRequired
	var errs []error
	all := exit || block // everything into the tunnel
	var bypass []netip.Addr
	if len(tunnel) > 0 || all {
		bypass = a.bypass()
	}
	if err := a.routes.Sync(tunnel, all, bypass); err != nil {
		errs = append(errs, err)
		// Not known to be in place, unless nothing changed (ADR-0070).
		block = block && errors.Is(err, netcfg.ErrRoutesUnread) && a.exitBlocked.Load()
	}
	switch {
	case exit && !a.exitActive:
		a.log.Info("internet traffic goes through the exit node", "exit_node", p.Hostname)
	case block && !a.exitBlocked.Load():
		a.log.Warn("exit node unavailable, internet traffic is blocked until it is back (--exit-node-required)", "exit_node", choice)
	case !exit && !block && a.exitActive && choice != "":
		a.log.Warn("exit node unavailable, internet traffic goes out directly until it is back", "exit_node", choice)
	case !exit && !block && (a.exitActive || a.exitBlocked.Load()) && len(errs) == 0:
		a.log.Info("exit node off, internet traffic goes out directly")
	}
	a.exitActive = exit
	a.exitBlocked.Store(block)
	a.tunnel = tunnel
	err := errors.Join(errs...)
	a.setRoutesErr(err)
	return err
}

// setRoutesErr reports err in the status, and logs it when it changes.
func (a *Agent) setRoutesErr(err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	a.mu.Lock()
	old := a.routesErr
	a.routesErr = msg
	a.mu.Unlock()
	switch {
	case msg != "" && msg != old:
		a.log.Warn("routes", "err", err)
	case msg == "" && old != "":
		a.log.Info("routes in place again")
	}
	if msg != old {
		a.notify()
	}
}

// ifname is the tunnel interface's name.
func (a *Agent) ifname() string {
	if a.dev == nil {
		return ""
	}
	return a.dev.Name()
}

// localNets are the networks of this host's interfaces other than the
// tunnel.
func localNets(tun string) []netip.Prefix {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, ifc := range ifs {
		if ifc.Name == tun || ifc.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, ad := range addrs {
			if n, ok := ad.(*net.IPNet); ok {
				ip, _ := netip.AddrFromSlice(n.IP)
				bits, _ := n.Mask.Size()
				if p := netip.PrefixFrom(ip.Unmap(), bits).Masked(); p.IsValid() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
					out = append(out, p)
				}
			}
		}
	}
	return out
}

// syncForward forwards peers' traffic for what the administrator
// approved: as exit node, if this node offers itself, and into its
// approved subnet routes.
func (a *Agent) syncForward(self proto.Peer) {
	exit := a.cfg.AdvertiseExit && self.ExitNode
	var routes []netip.Prefix
	for _, r := range self.Routes {
		if slices.Contains(a.cfg.AdvertiseRoutes, r) {
			routes = append(routes, r)
		}
	}
	if exit == a.fwdExit && slices.Equal(routes, a.fwdRoutes) && a.fwdErr == nil {
		return
	}
	reg := a.registration()
	err := a.fwd.Set(reg.Prefix, reg.Prefix6, exit, routes)
	a.fwdErr = err
	switch {
	case err != nil:
		a.log.Error("cannot forward peers' traffic", "err", err)
		a.setExitErr(err)
	default:
		a.setExitErr(a.fwd.Warning())
		if w := a.fwd.Warning(); w != nil {
			a.log.Warn("forwarding", "err", w)
		}
	}
	if exit != a.fwdExit {
		if exit {
			a.log.Info("approved as exit node, forwarding peers' internet traffic")
		} else {
			a.log.Info("no longer an exit node")
		}
	}
	if !slices.Equal(routes, a.fwdRoutes) {
		a.log.Info("routing peers' traffic into approved subnets", "routes", routes)
	}
	a.fwdExit, a.fwdRoutes = exit, routes
}

// refreshForward applies the forwarding again while there is any. On
// macOS the rules name the host's uplinks and addresses, so they follow
// network changes this way; unchanged rules are not reloaded (ADR-0055).
func (a *Agent) refreshForward() {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	if a.fwd == nil || !a.fwdExit && len(a.fwdRoutes) == 0 {
		return
	}
	reg := a.registration()
	err := a.fwd.Set(reg.Prefix, reg.Prefix6, a.fwdExit, a.fwdRoutes)
	if err != nil && a.fwdErr == nil {
		a.log.Error("cannot forward peers' traffic", "err", err)
	}
	a.fwdErr = err
	if err == nil {
		err = a.fwd.Warning()
	}
	a.setExitErr(err)
}

func (a *Agent) setExitErr(err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.exitErr = ""
	if err != nil {
		a.exitErr = err.Error()
	}
}

// bypass lists the addresses that must not be routed into the tunnel:
// the server's (API, STUN, relay) and the peers' current endpoints.
func (a *Agent) bypass() []netip.Addr {
	a.mu.Lock()
	out := slices.Clone(a.serverIPs)
	a.mu.Unlock()
	add := func(ep string) {
		if ap, err := netip.ParseAddrPort(ep); err == nil {
			out = append(out, ap.Addr().Unmap())
		}
	}
	for _, p := range a.rec.Peers() {
		add(p.Endpoint)
	}
	// WireGuard follows peers that roam before the map says so. Tests
	// have no device.
	if a.dev != nil {
		if dump, err := a.dev.IpcGet(); err == nil {
			if stats, err := wg.ParseStats(dump); err == nil {
				for _, st := range stats {
					add(st.Endpoint)
				}
			}
		}
	}
	slices.SortFunc(out, func(x, y netip.Addr) int { return x.Compare(y) })
	return slices.Compact(out)
}

// resolveServer refreshes the server's addresses for the bypass routes at
// most once a minute. It does not hold applyMu: DNS may be slow.
func (a *Agent) resolveServer(ctx context.Context) {
	a.mu.Lock()
	fresh := time.Since(a.serverIPsAt) < time.Minute
	a.mu.Unlock()
	if !fresh {
		_, _ = a.serverAddrs(ctx)
	}
}

// serverAddrs resolves the server's host name and remembers the
// addresses. If DNS fails, it returns the remembered ones: while
// --exit-node-required blocks internet traffic, a public resolver may be
// out of reach, but the server's addresses keep their bypass routes
// (ADR-0056).
func (a *Agent) serverAddrs(ctx context.Context) ([]netip.Addr, error) {
	u, err := url.Parse(a.cfg.ServerURL)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
	if err == nil && len(ips) == 0 {
		err = errors.New("no addresses")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil {
		if len(a.serverIPs) > 0 {
			a.log.Debug("resolve server, using its last addresses", "err", err)
			return slices.Clone(a.serverIPs), nil
		}
		return nil, fmt.Errorf("resolve %s: %w", u.Hostname(), err)
	}
	for i := range ips {
		ips[i] = ips[i].Unmap()
	}
	a.serverIPs, a.serverIPsAt = ips, time.Now()
	return slices.Clone(ips), nil
}

// dialServer dials the server like d, but falls back to its remembered
// addresses when the host name does not resolve (see serverAddrs).
func (a *Agent) dialServer(d *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := d.DialContext(ctx, network, addr)
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) {
			return c, err
		}
		_, port, perr := net.SplitHostPort(addr)
		a.mu.Lock()
		ips := slices.Clone(a.serverIPs)
		a.mu.Unlock()
		if perr != nil || len(ips) == 0 {
			return c, err
		}
		for _, ip := range ips {
			if c, derr := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port)); derr == nil {
				return c, nil
			}
		}
		return nil, err
	}
}

// refreshRoutes follows the network: new gateway, new peer endpoints, a
// local network or a default route that came or went. It computes the
// routes again, so a failed change is retried too (ADR-0061).
func (a *Agent) refreshRoutes(ctx context.Context) {
	a.applyMu.Lock()
	active := a.routes != nil
	a.applyMu.Unlock()
	if !active {
		return
	}
	a.resolveServer(ctx)
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	_ = a.syncRoutes() // reported in the status
}

// ExitRequest is the body of PUT PathExitNode.
type ExitRequest struct {
	Node string `json:"node"` // host name, "" for none
}

// ExitResponse answers PUT PathExitNode once the choice is taken
// (ADR-0061). Applied: the peers and routes follow it; Saved: it is in
// the settings file, for the next start. A node run without a settings
// file has nothing to save it in: Saved is false without an error.
// Errors say what failed.
type ExitResponse struct {
	Node    string   `json:"node"`
	Applied bool     `json:"applied"`
	Saved   bool     `json:"saved"`
	Errors  []string `json:"errors,omitempty"`
}

// errNoExit: the requested node is not an approved exit node.
var errNoExit = errors.New("not an exit node")

// setExitNode chooses the exit node at runtime and remembers the choice in
// the settings file, if there is one. An error means the choice was not
// taken; what failed after it was taken is in the response.
func (a *Agent) setExitNode(ctx context.Context, name string) (ExitResponse, error) {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	a.mu.Lock()
	m := a.netmap
	a.mu.Unlock()
	if name != "" {
		var avail []string
		found := false
		if m != nil {
			for _, p := range m.Peers {
				if p.ExitNode {
					avail = append(avail, p.Hostname)
					found = found || strings.EqualFold(p.Hostname, name)
				}
			}
		}
		if !found {
			if len(avail) == 0 {
				return ExitResponse{}, fmt.Errorf("%w: %s; no node offers itself as approved exit node", errNoExit, name)
			}
			return ExitResponse{}, fmt.Errorf("%w: %s; available: %s", errNoExit, name, strings.Join(avail, ", "))
		}
	}
	if a.closing {
		return ExitResponse{}, errors.New("agent shutting down")
	}
	if name != "" {
		if err := a.startDNSGuard(); err != nil {
			return ExitResponse{}, err
		}
	}
	resp := ExitResponse{Node: name, Applied: true}
	fail := func(what string, err error) {
		a.log.Warn(what, "err", err)
		resp.Errors = append(resp.Errors, what+": "+err.Error())
	}
	a.rec.SetExit(name)
	a.mu.Lock()
	a.exitChoice = name
	a.mu.Unlock()
	if m != nil {
		if err := a.rec.Apply(m.Peers); err != nil {
			resp.Applied = false
			fail("apply the peers", err)
		}
		if err := a.afterApply(ctx, m); err != nil {
			resp.Applied = false
			fail("update the routes", err)
		}
	}
	if name == "" {
		if err := a.stopDNSGuard(); err != nil {
			resp.Applied = false
			fail("remove DNS guard", err)
		}
	}
	a.notify()
	if _, err := os.Stat(filepath.Join(a.cfg.StateDir, SettingsName)); err == nil {
		s, err := LoadSettings(a.cfg.StateDir)
		if err == nil {
			s.ExitNode = name
			err = s.Save(a.cfg.StateDir)
		}
		if err != nil {
			fail("remember the exit node", err)
		} else {
			resp.Saved = true
		}
	}
	return resp, nil
}

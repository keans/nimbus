// Package embed runs the agent inside an app's Network Extension
// (ADR-0047). The system owns the tunnel there: it hands the agent a TUN
// file descriptor and applies addresses, routes and DNS from the
// extension's network settings. Host turns the agent's calls into those
// settings; Tunnel starts the agent and serves its API (ADR-0046) to the
// app through provider messages.
package embed

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"sync"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/keans/nimbus/internal/agent"
	"github.com/keans/nimbus/internal/dns"
)

// Settings are the extension's network settings, which the Swift side
// turns into NEPacketTunnelNetworkSettings. They are sent whole on every
// change.
type Settings struct {
	// Addresses are the interface's overlay addresses with their
	// network's length.
	Addresses []netip.Prefix `json:"addresses"`
	// Routes go into the tunnel: the overlay, peers' subnets and, with an
	// exit node, the default routes.
	Routes []netip.Prefix `json:"routes"`
	MTU    int            `json:"mtu"`
	// DNSServers, if set, answer the names in MatchDomains; with no
	// MatchDomains, every name (ADR-0031, ADR-0034).
	DNSServers   []netip.Addr `json:"dns_servers,omitempty"`
	MatchDomains []string     `json:"match_domains,omitempty"`
}

// Host is an agent.Host for a Network Extension.
type Host struct {
	fd    int
	apply func(Settings) error
	// openTUN replaces the file descriptor in tests.
	openTUN func(mtu int) (tun.Device, error)

	log *slog.Logger // set by start; nil discards

	mu  sync.Mutex
	cur Settings
	tun *dnsTUN // the open tunnel, which answers DNS (ADR-0075)
	// stopping: the extension is stopping. The system removes the
	// tunnel's settings itself then, and does not answer new ones until a
	// timeout, so the agent's cleanup changes nothing.
	stopping bool
}

// NewHost returns a Host for the tunnel file descriptor fd that calls
// apply with the network settings whenever they change.
func NewHost(fd int, apply func(Settings) error) *Host {
	return &Host{fd: fd, apply: apply}
}

var (
	_ agent.Host      = (*Host)(nil)
	_ agent.TunnelDNS = (*Host)(nil)
)

// OpenTUN wraps the extension's tunnel.
func (h *Host) OpenTUN(_ string, mtu int) (tun.Device, error) {
	h.mu.Lock()
	h.cur.MTU = mtu
	h.mu.Unlock()
	var dev tun.Device
	var err error
	switch {
	case h.openTUN != nil:
		dev, err = h.openTUN(mtu)
	case h.fd < 0:
		err = errors.New("no tunnel file descriptor")
	default:
		var f *os.File
		if f, err = pollable(h.fd); err != nil {
			break
		}
		// MTU 0: the sandboxed extension may not set it on the utun
		// itself (SIOCSIFMTU fails with EPERM); the system sets it from
		// the network settings, which carry h.cur.MTU.
		if dev, err = tun.CreateTUNFromFile(f, 0); err != nil {
			f.Close()
		}
	}
	if err != nil {
		return nil, err
	}
	t := &dnsTUN{Device: dev, log: h.log}
	h.mu.Lock()
	h.tun = t
	h.mu.Unlock()
	return t, nil
}

// pollable returns a non-blocking copy of fd that Go's poller reads, as
// wireguard-go's CreateTUN does for a utun it opens. A blocking read is
// not interrupted by Close: closing the device would wait for a packet,
// and the extension's stop for the system's timeout. The copy leaves the
// system's descriptor to the system.
func pollable(fd int) (*os.File, error) {
	dup, err := unix.Dup(fd)
	if err != nil {
		return nil, fmt.Errorf("tunnel file descriptor: %w", err)
	}
	if err := unix.SetNonblock(dup, true); err != nil {
		unix.Close(dup)
		return nil, fmt.Errorf("tunnel file descriptor: %w", err)
	}
	return os.NewFile(uintptr(dup), "utun"), nil
}

// ServeDNS answers the queries the system sends to the overlay network's
// DNS address inside the tunnel, since the extension may not listen on
// port 53 (ADR-0075).
func (h *Host) ServeDNS(ctx context.Context, srv *dns.Server, prefix netip.Prefix) (netip.Addr, error) {
	addr, err := DNSAddr(prefix)
	if err != nil {
		return netip.Addr{}, err
	}
	h.mu.Lock()
	t := h.tun
	h.mu.Unlock()
	if t == nil {
		return netip.Addr{}, errors.New("no tunnel to answer DNS in")
	}
	t.serve(ctx, srv, addr)
	return addr, nil
}

func (h *Host) update(f func(*Settings)) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stopping {
		return nil
	}
	next := h.cur
	next.Addresses = slices.Clone(h.cur.Addresses)
	next.Routes = slices.Clone(h.cur.Routes)
	f(&next)
	if equal(next, h.cur) {
		return nil
	}
	if err := h.apply(next); err != nil {
		return err
	}
	h.cur = next
	return nil
}

func equal(a, b Settings) bool {
	return slices.Equal(a.Addresses, b.Addresses) && slices.Equal(a.Routes, b.Routes) && a.MTU == b.MTU &&
		slices.Equal(a.DNSServers, b.DNSServers) && slices.Equal(a.MatchDomains, b.MatchDomains)
}

// Configure sets the addresses; their networks go into the tunnel.
func (h *Host) Configure(_ string, addrs []netip.Prefix) error {
	return h.update(func(s *Settings) {
		s.Addresses = slices.Clone(addrs)
		s.Routes = withOverlay(addrs, s.Routes)
	})
}

// Teardown removes everything: the agent is stopping. When the extension
// stops too, the system does that itself.
func (h *Host) Teardown(string, []netip.Prefix) error {
	return h.update(func(s *Settings) { *s = Settings{MTU: s.MTU} })
}

// withOverlay is routes with the networks of addrs, sorted, without
// duplicates.
func withOverlay(addrs, routes []netip.Prefix) []netip.Prefix {
	out := slices.Clone(routes)
	for _, a := range addrs {
		if p := a.Masked(); !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(x, y netip.Prefix) int {
		if c := x.Addr().Compare(y.Addr()); c != 0 {
			return c
		}
		return x.Bits() - y.Bits()
	})
	return out
}

// StartRoutes returns the routes into the tunnel. The extension's own
// sockets never go through it, so there is nothing to bypass.
func (h *Host) StartRoutes(string) (agent.RouteTable, error) { return routeTable{h}, nil }

type routeTable struct{ h *Host }

// Sync routes tunnel, and with exit the default routes, into the tunnel.
func (r routeTable) Sync(tunnel []netip.Prefix, exit bool, _ []netip.Addr) error {
	if exit {
		tunnel = append(slices.Clone(tunnel), netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"))
	}
	return r.h.update(func(s *Settings) { s.Routes = withOverlay(s.Addresses, tunnel) })
}

func (r routeTable) Stop() error {
	return r.h.update(func(s *Settings) { s.Routes = withOverlay(s.Addresses, nil) })
}

// NewForward refuses: an extension cannot forward other hosts' traffic.
func (h *Host) NewForward(string) agent.Forwarder { return noForward{} }

// CanForward is false.
func (h *Host) CanForward() bool { return false }

type noForward struct{}

func (noForward) Set(_, _ netip.Prefix, exit bool, routes []netip.Prefix) error {
	if exit || len(routes) > 0 {
		return errors.New("the app cannot be an exit node or subnet router; run the nimbus command line on Linux or macOS for that")
	}
	return nil
}
func (noForward) Stop() error    { return nil }
func (noForward) Warning() error { return nil }

// KeepDNS has nothing to keep: the system applies the tunnel's settings
// and nothing else rewrites them.
func (h *Host) KeepDNS(netip.Addr, string) (bool, error) { return false, nil }

// SetDNS sends the mesh's names, or with all every name, to the agent's
// DNS server through the extension's DNS settings.
func (h *Host) SetDNS(_ string, server netip.Addr, domain string, zones []string, all bool) (string, func() error, error) {
	err := h.update(func(s *Settings) {
		s.DNSServers = []netip.Addr{server}
		s.MatchDomains = nil
		if !all {
			s.MatchDomains = append([]string{domain}, zones...)
		}
	})
	if err != nil {
		return "", nil, err
	}
	undo := func() error {
		return h.update(func(s *Settings) { s.DNSServers, s.MatchDomains = nil, nil })
	}
	if all {
		return "network extension, all names", undo, nil
	}
	return "network extension", undo, nil
}

// Current returns the settings last applied.
func (h *Host) Current() Settings {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cur
}

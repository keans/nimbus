package agent

import (
	"context"
	"net/netip"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/keans/nimbus/internal/dns"
	"github.com/keans/nimbus/internal/netcfg"
)

// Host is what the agent changes in the operating system (ADR-0047). The
// default uses netcfg: the agent creates the TUN device and sets
// addresses, routes, forwarding and DNS itself, as root. In a Network
// Extension the system does that: the app's tunnel provider supplies a
// Host that turns these calls into the extension's network settings.
type Host interface {
	// OpenTUN returns the tunnel device; name is --interface.
	OpenTUN(name string, mtu int) (tun.Device, error)
	// Configure sets the interface's overlay addresses; Teardown
	// removes them.
	Configure(ifname string, addrs []netip.Prefix) error
	Teardown(ifname string, addrs []netip.Prefix) error
	// StartRoutes returns the routes into the tunnel, in sync with the
	// map from then on.
	StartRoutes(ifname string) (RouteTable, error)
	// NewForward returns what forwards peers' traffic as exit node or
	// subnet router; CanForward says whether this host can.
	NewForward(ifname string) Forwarder
	CanForward() bool
	// SetDNS sends names in domain and the reverse zones, or with all
	// every name, to the agent's DNS server; netcfg.ErrNoSplitDNS if the
	// system cannot (ADR-0031, ADR-0034).
	SetDNS(ifname string, server netip.Addr, domain string, zones []string, all bool) (method string, undo func() error, err error)
	// KeepDNS checks, while every name goes to server, that the system
	// still sends them there, and takes the resolver over again if
	// something rewrote it; retaken reports that (ADR-0064).
	KeepDNS(server netip.Addr, domain string) (retaken bool, err error)
}

// TunnelDNS is implemented by a host whose agent cannot listen on its
// overlay address, such as a Network Extension (ADR-0075). ServeDNS has
// srv answer the queries the system sends into the tunnel to an address
// in prefix, until ctx is done, and returns that address.
type TunnelDNS interface {
	ServeDNS(ctx context.Context, srv *dns.Server, prefix netip.Prefix) (netip.Addr, error)
}

// RouteTable keeps the routes into the tunnel: tunnel, and with exit the
// routes that send all traffic there, as the table chooses them
// (ADR-0070). bypass are the addresses that must not go through it (the
// server, peers' endpoints).
type RouteTable interface {
	Sync(tunnel []netip.Prefix, exit bool, bypass []netip.Addr) error
	Stop() error
}

// Forwarder forwards peers' traffic. Warning reports a partial failure,
// such as IPv6 traffic that is not forwarded.
type Forwarder interface {
	Set(prefix, prefix6 netip.Prefix, exit bool, routes []netip.Prefix) error
	Stop() error
	Warning() error
}

// host is the configured Host, or the operating system's.
func (a *Agent) host() Host {
	if a.cfg.Host != nil {
		return a.cfg.Host
	}
	return osHost{}
}

// osHost changes the operating system through netcfg, as root.
type osHost struct{}

func (osHost) OpenTUN(name string, mtu int) (tun.Device, error) { return tun.CreateTUN(name, mtu) }
func (osHost) Configure(ifname string, addrs []netip.Prefix) error {
	return netcfg.Configure(ifname, addrs)
}
func (osHost) Teardown(ifname string, addrs []netip.Prefix) error {
	return netcfg.Teardown(ifname, addrs)
}
func (osHost) StartRoutes(ifname string) (RouteTable, error) { return netcfg.StartRoutes(ifname) }
func (osHost) NewForward(ifname string) Forwarder            { return osForward{netcfg.NewForward(ifname)} }
func (osHost) CanForward() bool                              { return netcfg.CanForward }
func (osHost) SetDNS(ifname string, server netip.Addr, domain string, zones []string, all bool) (string, func() error, error) {
	return netcfg.SetDNS(ifname, server, domain, zones, all)
}
func (osHost) KeepDNS(server netip.Addr, domain string) (bool, error) {
	return netcfg.KeepDNS(server, domain)
}

type osForward struct{ *netcfg.Forward }

func (f osForward) Warning() error { return f.Forward.Warning }

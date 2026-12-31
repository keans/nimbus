package agent

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/keans/nimbus/internal/dns"
	"github.com/keans/nimbus/internal/netcfg"
	"github.com/keans/nimbus/internal/proto"
)

// Name resolution (ADR-0031): the agent answers DNS queries for
// <hostname>.<domain> and reverse lookups of overlay addresses (ADR-0034)
// on its overlay address, or in a Network Extension on an address inside
// the tunnel (ADR-0075), and points the system's resolver there for those
// names. Where the system has no split DNS, the names go into a
// block of the hosts file instead. Other names go through the exit node
// (ADR-0034): a node using one forwards them to the exit node's agent, and
// captures the system's queries where it can; an approved exit node
// resolves them for its peers.

// syncNames updates the records and upstream, and follows a changed
// domain or exit node. Callers hold applyMu.
func (a *Agent) syncNames(ctx context.Context, domain string) {
	defer a.noteExitDNS()
	if !a.cfg.DNS {
		return
	}
	if domain != "" && proto.ValidateDomain(domain) != nil {
		a.log.Warn("ignoring invalid DNS domain from server", "domain", domain)
		domain = ""
	}
	domain = strings.ToLower(domain)
	upstream, all := a.upstream()
	if domain != a.domain || all != a.dnsAll {
		a.stopNames()
		if domain != "" {
			a.startNames(ctx, domain, all)
		}
	}
	if a.domain == "" {
		return
	}
	recs := a.records()
	if a.dnsSrv != nil {
		reg := a.registration()
		a.dnsSrv.Set(dns.Config{Domain: a.domain, Records: recs, Upstream: upstream,
			Overlays: []netip.Prefix{reg.Prefix, reg.Prefix6}})
		if upstream != a.dnsUpstream() {
			a.log.Info("names outside the mesh", "upstream", upstreamText(upstream))
		}
		a.mu.Lock()
		a.dnsUp = upstream
		a.mu.Unlock()
	}
	if a.hostsMode {
		if err := dns.WriteHosts(a.cfg.HostsFile, a.domain, recs); err != nil {
			a.log.Warn("update hosts file", "err", err)
		}
	}
}

// upstream is where the DNS server sends names outside the mesh. An
// approved exit node resolves them for its peers with the host's own
// resolver, even if it uses an exit node itself: two exit nodes using each
// other would otherwise pass queries back and forth. A node using an exit
// node sends them to the exit node's agent, and all reports that the
// system should send every name there. Otherwise there is no upstream.
func (a *Agent) upstream() (up netip.AddrPort, all bool) {
	if a.fwdExit {
		ap, err := dns.SystemResolver(dns.ResolvConf, a.registration().OverlayIP)
		if err != nil {
			a.log.Warn("exit node cannot resolve names for its peers", "err", err)
		}
		return ap, false
	}
	if p, ok := a.rec.Exit(); ok && a.exitActive {
		for _, ip := range proto.HostAddrs(p.AllowedIPs, p.Routes) {
			if ip.Is4() {
				return netip.AddrPortFrom(ip, 53), true
			}
		}
	}
	return netip.AddrPort{}, false
}

// startNames starts the DNS server for domain and configures the system;
// with all, it sends every name to the agent, where the system allows.
func (a *Agent) startNames(ctx context.Context, domain string, all bool) {
	a.domain, a.dnsAll = domain, all
	reg := a.registration()
	if a.dnsSrv == nil {
		srv := dns.NewServer(a.log)
		addr, err := a.serveDNS(ctx, srv, reg.OverlayIP, reg.Prefix)
		if err != nil {
			a.log.Warn("DNS server cannot start, names resolve through the hosts file only", "err", err)
			a.hostsMode = true
			a.setDNSState("hosts file")
			return
		}
		a.dnsSrv, a.dnsAddr = srv, addr
	}
	var zones []string
	for _, p := range []netip.Prefix{reg.Prefix, reg.Prefix6} {
		if p.IsValid() {
			zones = append(zones, dns.ReverseZones(p)...)
		}
	}
	method, undo, err := a.host().SetDNS(a.dev.Name(), a.dnsAddr, domain, zones, all)
	switch {
	case errors.Is(err, netcfg.ErrNoSplitDNS):
		a.hostsMode = true
		a.setDNSState("hosts file")
	case err != nil:
		a.log.Warn("configure system DNS, using the hosts file", "err", err)
		a.hostsMode = true
		a.setDNSState("hosts file")
	default:
		a.dnsUndo = undo
		a.setDNSState(method)
	}
	a.log.Info("node names resolve", "domain", domain, "via", a.dnsState())
}

// serveDNS starts srv where the system can reach it: on the overlay
// address, or where the host has it answer inside the tunnel (ADR-0075).
// It returns the address the system's resolver must use.
func (a *Agent) serveDNS(ctx context.Context, srv *dns.Server, overlay netip.Addr, prefix netip.Prefix) (netip.Addr, error) {
	if t, ok := a.host().(TunnelDNS); ok {
		return t.ServeDNS(ctx, srv, prefix)
	}
	_, err := srv.Serve(ctx, netip.AddrPortFrom(overlay, 53))
	return overlay, err
}

// keepDNS takes the system's resolver over again if something, such as a
// DHCP renewal or a new primary service, rewrote it while every name goes
// through the exit node (ADR-0064).
func (a *Agent) keepDNS() {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	if !a.dnsAll || a.dnsUndo == nil {
		return
	}
	retaken, err := a.host().KeepDNS(a.dnsAddr, a.domain)
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if err != nil && msg != a.dnsKeepErr {
		a.log.Warn("system DNS was changed, and cannot be taken over again", "err", err)
	}
	a.dnsKeepErr = msg
	if retaken {
		a.log.Info("system DNS was changed, every name goes through the exit node again")
	}
	a.noteExitDNS()
}

// exitDNSBypass says why lookups go to the system's own resolver, often
// one on the local network, while internet traffic goes through the exit
// node, or "" if they go through it too (ADR-0071). Callers hold applyMu.
func (a *Agent) exitDNSBypass() string {
	switch {
	case !a.exitActive:
		return ""
	case !a.cfg.DNS:
		return "DNS is off on this node (--no-dns)"
	case a.domain == "":
		return "the server has no DNS domain (--dns-domain)"
	case !a.takesAllNames():
		return "the system's resolver could not be taken over"
	case a.dnsKeepErr != "":
		return "the system's resolver was changed and could not be taken over again"
	}
	return ""
}

// noteExitDNS warns when lookups start or stop bypassing the exit node.
// Callers hold applyMu.
func (a *Agent) noteExitDNS() {
	why := a.exitDNSBypass()
	a.mu.Lock()
	was := a.exitDNS
	a.exitDNS = why
	a.mu.Unlock()
	if was != why {
		a.notify()
	}
	switch {
	case why != "" && why != was && a.undoDNSGuard != nil:
		a.log.Warn("exit DNS unavailable, off-tunnel DNS is blocked", "reason", why)
	case why != "" && why != was:
		a.log.Warn("DNS lookups bypass the exit node: the local network sees the names this node looks up", "reason", why)
	case why == "" && was != "" && a.exitActive:
		a.log.Info("DNS lookups go through the exit node again")
	}
}

// stopNames undoes the system configuration. The DNS server keeps running
// for a new domain; the context of Run stops it.
func (a *Agent) stopNames() {
	if a.dnsUndo != nil {
		if err := a.dnsUndo(); err != nil {
			a.log.Warn("restore system DNS", "err", err)
		}
		a.dnsUndo = nil
	}
	if a.hostsMode {
		if err := dns.WriteHosts(a.cfg.HostsFile, a.domain, nil); err != nil {
			a.log.Warn("clean hosts file", "err", err)
		}
		a.hostsMode = false
	}
	if a.dnsSrv != nil {
		a.dnsSrv.Set(dns.Config{})
	}
	a.dnsKeepErr = ""
	a.domain, a.dnsAll = "", false
	a.setDNSState("")
	a.mu.Lock()
	a.dnsUp = netip.AddrPort{}
	a.mu.Unlock()
}

// records are this node's and its peers' names and overlay addresses.
func (a *Agent) records() dns.Records {
	reg := a.registration()
	recs := dns.Records{}
	add := func(name string, addrs []netip.Addr) {
		if proto.ValidateHostname(name) != nil {
			return
		}
		name = strings.ToLower(name)
		recs[name] = append(recs[name], addrs...)
	}
	var self []netip.Addr
	for _, p := range reg.Addresses() {
		self = append(self, p.Addr())
	}
	add(reg.Hostname, self)
	for _, p := range a.rec.Peers() {
		add(p.Hostname, proto.HostAddrs(p.AllowedIPs, p.Routes)) // a /32 subnet route is not the peer's name
	}
	return recs
}

func upstreamText(ap netip.AddrPort) string {
	if !ap.IsValid() {
		return "refused"
	}
	return ap.String()
}

func (a *Agent) dnsUpstream() netip.AddrPort {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.dnsUp
}

// takesAllNames says whether the system sends every name to the agent
// now: asked for, taken over, and not fallen back to the hosts file.
// Callers hold applyMu.
func (a *Agent) takesAllNames() bool {
	return a.dnsAll && a.dnsUndo != nil && !a.hostsMode
}

// setDNSState records how names resolve, and whether every name goes to
// the agent, for the status, which does not take applyMu (ADR-0081).
// Callers hold applyMu.
func (a *Agent) setDNSState(s string) {
	all := a.takesAllNames()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.dnsMode, a.dnsAllNames = s, all
}

func (a *Agent) dnsState() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.dnsMode
}

// Install before selecting an exit, including a remembered but missing
// exit. Keep the guard across map changes, DNS repairs and exit switches.
func (a *Agent) startDNSGuard() error {
	if !a.cfg.ExitDNSRequired || a.undoDNSGuard != nil {
		return nil
	}
	undo, err := a.installDNSGuard()
	if err != nil {
		return fmt.Errorf("--exit-dns-required: %w", err)
	}
	a.undoDNSGuard = undo
	return nil
}

func (a *Agent) stopDNSGuard() error {
	if a.undoDNSGuard == nil {
		return nil
	}
	if err := a.undoDNSGuard(); err != nil {
		return err
	}
	a.undoDNSGuard = nil
	return nil
}

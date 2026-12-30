package agent

import (
	"context"
	"fmt"
	"net/netip"
)

// followPortSuggestion moves WireGuard to the port the server suggested in
// the last registration, if any: another node behind the same NAT uses
// this node's port, and their NAT mappings collide (ADR-0053). It then
// discovers the endpoint again and registers it. A port the user chose is
// kept, with a warning. Only the goroutine that registers calls it.
func (a *Agent) followPortSuggestion(ctx context.Context) {
	a.mu.Lock()
	port := 0
	if a.reg != nil {
		port = a.reg.ListenPort
	}
	a.mu.Unlock()
	if port == 0 || port == a.cfg.ListenPort {
		return
	}
	if a.cfg.ListenPortFixed {
		if !a.portWarned {
			a.portWarned = true
			a.log.Warn("another node behind the same NAT uses this listen port, so peers may not reach this node directly; "+
				fmt.Sprintf("give it another one, e.g. --listen-port=%d", port), "listen_port", a.cfg.ListenPort)
		}
		return
	}
	if a.dev != nil {
		if err := a.dev.IpcSet(fmt.Sprintf("listen_port=%d\n", port)); err != nil {
			a.log.Warn("could not move to the suggested listen port", "port", port, "err", err)
			return
		}
	}
	old := a.cfg.ListenPort
	a.cfg.ListenPort = port
	a.mu.Lock()
	oldLocal := a.localAddr
	if a.localAddr.IsValid() {
		a.localAddr = netip.AddrPortFrom(a.localAddr.Addr(), uint16(port))
	}
	if ep, err := netip.ParseAddrPort(a.endpoint); err == nil && a.cfg.Endpoint == "" &&
		(a.endpoint == oldLocal.String() || a.dev == nil) {
		// Not discovered from the device's socket: the old port was a guess.
		a.endpoint = netip.AddrPortFrom(ep.Addr(), uint16(port)).String()
	}
	a.setLocal()
	a.mu.Unlock()
	a.log.Info("another node behind the same NAT uses this listen port; moved to the one the server suggested",
		"from", old, "to", port)
	if a.dev != nil {
		if _, err := a.discover(ctx, a.dev.Discover); err != nil {
			a.log.Info("endpoint discovery on the new port failed", "err", err)
		}
	}
	if err := a.register(ctx); err != nil {
		a.log.Warn("registering the new listen port failed; the poll loop retries", "err", err)
	}
	if a.cfg.OnListenPort != nil {
		a.cfg.OnListenPort(port)
	}
}

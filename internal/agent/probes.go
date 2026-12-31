package agent

import (
	"crypto/rand"
	"net/netip"
	"sync"
	"time"

	"github.com/keans/nimbus/internal/relay"
)

// probeTTL is how long a ping waits for its pong.
const probeTTL = 5 * time.Second

// probes are the pings sent to relayed peers' direct endpoints, waiting
// for their pongs (ADR-0082).
type probes struct {
	mu      sync.Mutex
	waiting map[relay.Nonce]sentProbe
}

type sentProbe struct {
	Probe
	at time.Time
}

// add records a ping to p and returns its nonce.
func (ps *probes) add(p Probe, now time.Time) relay.Nonce {
	var n relay.Nonce
	_, _ = rand.Read(n[:])
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if ps.waiting == nil {
		ps.waiting = map[relay.Nonce]sentProbe{}
	}
	for k, w := range ps.waiting {
		if now.Sub(w.at) > probeTTL {
			delete(ps.waiting, k)
		}
	}
	ps.waiting[n] = sentProbe{Probe: p, at: now}
	return n
}

// answered returns the peer key a pong answers: its nonce is one sent,
// and it comes from the address pinged.
func (ps *probes) answered(from netip.AddrPort, n relay.Nonce) (string, bool) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	w, ok := ps.waiting[n]
	if !ok || w.Addr.Addr().Unmap() != from.Addr().Unmap() {
		return "", false
	}
	delete(ps.waiting, n)
	return w.Key, true
}

// sendProbes pings the relayed peers whose direct endpoint is due, and
// lets only peers' endpoints ping this node.
func (a *Agent) sendProbes() {
	a.dev.SetProbePeers(a.rec.EndpointIPs())
	now := time.Now()
	for _, p := range a.rec.Probes() {
		n := a.probes.add(p, now)
		if err := a.dev.Probe(p.Addr, n); err != nil {
			a.log.Debug("probe direct path", "addr", p.Addr, "err", err)
		}
	}
}

// pong moves a peer whose direct endpoint answered off the relay. It runs
// on WireGuard's receive path: the switch happens elsewhere.
func (a *Agent) pong(from netip.AddrPort, n relay.Nonce) {
	key, ok := a.probes.answered(from, n)
	if !ok {
		return
	}
	go func() {
		s, switched, err := a.rec.DirectFound(key)
		if err != nil {
			a.log.Warn("switch peer path", "err", err)
		}
		if switched {
			a.log.Info("direct connection found, leaving the relay", "peer", s.Hostname)
			a.notify()
		}
	}()
}

package agent

import (
	"net/netip"
	"testing"
	"time"

	"github.com/keans/nimbus/internal/relay"
)

// A pong counts only with a nonce sent, from the address pinged, once,
// and within probeTTL (ADR-0082).
func TestProbesMatchPongs(t *testing.T) {
	var ps probes
	now := time.Unix(1_800_000_000, 0)
	to := netip.MustParseAddrPort("192.0.2.1:51820")
	n := ps.add(Probe{Key: "k", Addr: to}, now)
	if _, ok := ps.answered(to, relay.Nonce{0xff}); ok {
		t.Fatal("unknown nonce accepted")
	}
	if _, ok := ps.answered(netip.MustParseAddrPort("198.51.100.1:51820"), n); ok {
		t.Fatal("pong from elsewhere accepted")
	}
	// Another port is fine: the peer's NAT may have picked it.
	if k, ok := ps.answered(netip.MustParseAddrPort("192.0.2.1:40000"), n); !ok || k != "k" {
		t.Fatalf("pong: %q %v", k, ok)
	}
	if _, ok := ps.answered(to, n); ok {
		t.Fatal("pong accepted twice")
	}
	old := ps.add(Probe{Key: "k", Addr: to}, now)
	ps.add(Probe{Key: "k", Addr: to}, now.Add(probeTTL+time.Second))
	if _, ok := ps.answered(to, old); ok {
		t.Fatal("expired ping answered")
	}
}

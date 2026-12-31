package agent

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/keans/nimbus/internal/dns"
	"github.com/keans/nimbus/internal/proto"
)

// namesAgent is an agent registered as host "Self" with peers applied.
func namesAgent(t *testing.T, peers ...proto.Peer) *Agent {
	t.Helper()
	r := NewReconciler(&recorder{}, identity, overlay, selfIP)
	if err := r.Apply(peers); err != nil {
		t.Fatal(err)
	}
	return &Agent{rec: r, reg: &proto.RegisterResponse{
		Hostname: "Self", OverlayIP: selfIP, Prefix: overlay,
		OverlayIP6: netip.MustParseAddr("fd7a::1"), Prefix6: netip.MustParsePrefix("fd7a::/64"),
	}}
}

func TestRecords(t *testing.T) {
	nas, _ := peer(t, "NAS", "100.80.0.2", "192.0.2.1:51820")
	router, _ := peer(t, "router", "100.80.0.3", "192.0.2.2:51820")
	// A /32 subnet route behind the router is not the router's name.
	route := netip.MustParsePrefix("192.168.1.7/32")
	router.Routes = []netip.Prefix{route}
	bad, _ := peer(t, "bad name", "100.80.0.4", "192.0.2.3:51820")

	recs := namesAgent(t, nas, router, bad).records()
	want := map[string][]netip.Addr{
		"self":   {selfIP, netip.MustParseAddr("fd7a::1")},
		"nas":    {netip.MustParseAddr("100.80.0.2")},
		"router": {netip.MustParseAddr("100.80.0.3")},
	}
	if len(recs) != len(want) {
		t.Fatalf("records %v, want %v", recs, want)
	}
	for name, addrs := range want {
		if !slices.Equal(recs[name], addrs) {
			t.Errorf("%s: %v, want %v", name, recs[name], addrs)
		}
	}
}

func TestUpstreamThroughExitNode(t *testing.T) {
	gw, _ := peer(t, "gw", "100.80.0.2", "192.0.2.1:51820")
	gw.ExitNode = true
	a := namesAgent(t, gw)
	if up, all := a.upstream(); up.IsValid() || all {
		t.Fatalf("no exit node chosen: %v, %v", up, all)
	}
	a.rec.SetExit("gw")
	if err := a.rec.Apply([]proto.Peer{gw}); err != nil {
		t.Fatal(err)
	}
	// Chosen but not in use yet.
	if up, _ := a.upstream(); up.IsValid() {
		t.Fatalf("inactive exit node used: %v", up)
	}
	a.exitActive = true
	up, all := a.upstream()
	if up != netip.MustParseAddrPort("100.80.0.2:53") || !all {
		t.Fatalf("upstream %v, all %v; want the exit node's agent for every name", up, all)
	}
	if upstreamText(up) != "100.80.0.2:53" || upstreamText(netip.AddrPort{}) != "refused" {
		t.Error("upstreamText")
	}
}

// keepHost records KeepDNS calls.
type keepHost struct {
	Host  // only KeepDNS is used
	calls []string
	err   error
}

func (h *keepHost) KeepDNS(server netip.Addr, domain string) (bool, error) {
	h.calls = append(h.calls, server.String()+" "+domain)
	return h.err == nil, h.err
}

// tunnelDNSHost answers DNS inside the tunnel (ADR-0075).
type tunnelDNSHost struct {
	Host
	prefix netip.Prefix
}

func (h *tunnelDNSHost) ServeDNS(_ context.Context, _ *dns.Server, prefix netip.Prefix) (netip.Addr, error) {
	h.prefix = prefix
	return netip.MustParseAddr("100.80.0.1"), nil
}

// A host that answers DNS inside the tunnel decides the server's address;
// other hosts listen on the overlay address.
func TestServeDNS(t *testing.T) {
	a := namesAgent(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	prefix := netip.MustParsePrefix("100.80.0.0/16")
	h := &tunnelDNSHost{}
	a.cfg = Config{Host: h}
	addr, err := a.serveDNS(ctx, dns.NewServer(slog.New(slog.DiscardHandler)), netip.MustParseAddr("100.80.0.7"), prefix)
	if err != nil || addr != netip.MustParseAddr("100.80.0.1") || h.prefix != prefix {
		t.Fatalf("in the tunnel: %v %v %v", addr, err, h.prefix)
	}
	a.cfg = Config{Host: &keepHost{}}
	addr, err = a.serveDNS(ctx, dns.NewServer(slog.New(slog.DiscardHandler)), netip.MustParseAddr("127.0.0.1"), prefix)
	// Without root, port 53 is refused: the reason for ADR-0075.
	if addr != netip.MustParseAddr("127.0.0.1") || err != nil && !strings.Contains(err.Error(), "127.0.0.1:53") {
		t.Fatalf("on the overlay address: %v %v", addr, err)
	}
}

// The resolver is checked on every network check while every name goes
// through the exit node, and only then (ADR-0064).
func TestKeepDNS(t *testing.T) {
	a := namesAgent(t)
	h := &keepHost{}
	a.cfg = Config{Host: h}
	a.log = slog.New(slog.DiscardHandler)
	a.domain = "nimbus.internal"
	a.dnsAddr = a.registration().OverlayIP

	a.keepDNS() // mesh names only
	a.dnsAll = true
	a.keepDNS() // every name, but the system was not configured (hosts file)
	if len(h.calls) != 0 {
		t.Fatalf("checked without a takeover: %v", h.calls)
	}
	a.dnsUndo = func() error { return nil }
	a.keepDNS()
	h.err = errors.New("scutil failed")
	a.keepDNS()
	a.keepDNS()
	if want := []string{"100.80.0.1 nimbus.internal", "100.80.0.1 nimbus.internal", "100.80.0.1 nimbus.internal"}; !slices.Equal(h.calls, want) {
		t.Fatalf("calls %v, want %v", h.calls, want)
	}
	if a.dnsKeepErr != "scutil failed" {
		t.Fatalf("error %q not kept for the log", a.dnsKeepErr)
	}
}

// Lookups that miss the exit node in use are reported (ADR-0071).
func TestExitDNSBypass(t *testing.T) {
	a := namesAgent(t)
	a.log = slog.New(slog.DiscardHandler)
	a.cfg.DNS = true
	a.noteExitDNS()
	if a.exitDNS != "" {
		t.Fatalf("no exit node, but %q", a.exitDNS)
	}
	a.exitActive = true
	steps := []struct {
		set  func()
		want string
	}{
		{func() {}, "no DNS domain"},
		{func() { a.domain = "nimbus.internal"; a.hostsMode = true }, "could not be taken over"},
		{func() { a.hostsMode, a.dnsAll, a.dnsUndo = false, true, func() error { return nil } }, ""},
		{func() { a.dnsKeepErr = "scutil failed" }, "could not be taken over again"},
		{func() { a.dnsKeepErr = ""; a.cfg.DNS = false }, "--no-dns"},
	}
	for i, s := range steps {
		s.set()
		a.noteExitDNS()
		if s.want == "" && a.exitDNS != "" || !strings.Contains(a.exitDNS, s.want) {
			t.Errorf("step %d: %q, want %q", i, a.exitDNS, s.want)
		}
	}
}

// The status says whether every name goes to the agent as a field, not
// only in the DNS description's words (ADR-0081).
func TestDNSAllNames(t *testing.T) {
	a := namesAgent(t)
	undo := func() error { return nil }
	for _, c := range []struct {
		name                string
		asked, taken, hosts bool
		want                bool
	}{
		{"every name, taken over", true, true, false, true},
		{"mesh names only", false, true, false, false},
		{"not taken over", true, false, false, false},
		{"hosts file", true, true, true, false},
	} {
		a.dnsAll, a.dnsUndo, a.hostsMode = c.asked, nil, c.hosts
		if c.taken {
			a.dnsUndo = undo
		}
		a.setDNSState("mode")
		if a.dnsAllNames != c.want {
			t.Fatalf("%s: all %v, want %v", c.name, a.dnsAllNames, c.want)
		}
	}
	b, err := json.Marshal(Status{DNS: "systemd-resolved, all names through the exit node", DNSAll: true})
	if err != nil || !strings.Contains(string(b), `"dns_all":true`) {
		t.Fatalf("json %s %v", b, err)
	}
	if b, _ := json.Marshal(Status{DNS: "systemd-resolved"}); strings.Contains(string(b), "dns_all") {
		t.Fatalf("false is left out: %s", b)
	}
}

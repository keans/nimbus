package agent

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// The server on this host, its name resolving to loopback: STUN and the
// route to the server find 127.0.0.1, and the node advertises its address
// towards the internet instead (ADR-0080).
func TestOffLoopback(t *testing.T) {
	k, _ := wgtypes.GeneratePrivateKey()
	public := netip.MustParseAddr("159.69.144.16")
	var asked []bool
	a := &Agent{
		cfg:       Config{ServerURL: "https://198.51.100.1:8443", ListenPort: 51820},
		log:       slog.New(slog.DiscardHandler),
		serverKey: &k, stunPort: 3478,
		outwardFn: func(v6 bool) (netip.Addr, error) { asked = append(asked, v6); return public, nil },
	}
	seen := netip.MustParseAddrPort("127.0.0.1:51820")
	query := func(context.Context, netip.AddrPort) (netip.AddrPort, error) { return seen, nil }
	if _, err := a.discover(context.Background(), query); err != nil {
		t.Fatal(err)
	}
	if ep, local := a.endpoints(); ep != "159.69.144.16:51820" || local != "" {
		t.Fatalf("endpoints %q %q", ep, local)
	}
	seen = netip.MustParseAddrPort("[::1]:51820")
	a.discover(context.Background(), query)
	if len(asked) != 2 || asked[0] || !asked[1] {
		t.Fatalf("families asked: %v", asked)
	}

	// The route to the server, before STUN answers.
	a.localFn = func(context.Context) (netip.AddrPort, error) { return netip.MustParseAddrPort("127.0.0.1:51820"), nil }
	if !a.checkLocal(context.Background()) || a.endpoint != "159.69.144.16:51820" {
		t.Fatalf("local route: %q", a.endpoint)
	}

	// A public endpoint is left alone.
	asked = nil
	seen = netip.MustParseAddrPort("203.0.113.7:40000")
	a.discover(context.Background(), query)
	if a.endpoint != "203.0.113.7:40000" || asked != nil {
		t.Fatalf("public endpoint: %q, asked %v", a.endpoint, asked)
	}

	// No address towards the internet: loopback stays, which is no worse.
	a.outwardFn = func(bool) (netip.Addr, error) { return netip.Addr{}, errors.New("no route") }
	seen = netip.MustParseAddrPort("127.0.0.1:51820")
	a.discover(context.Background(), query)
	if a.endpoint != "127.0.0.1:51820" {
		t.Fatalf("no route: %q", a.endpoint)
	}

	// A server on a loopback URL: everything runs on this machine, and
	// loopback is what peers use.
	for _, u := range []string{"https://127.0.0.1:8443", "https://localhost:8443", "https://[::1]:8443"} {
		a.cfg.ServerURL = u
		a.outwardFn = func(bool) (netip.Addr, error) { return public, nil }
		a.discover(context.Background(), query)
		if a.endpoint != "127.0.0.1:51820" {
			t.Fatalf("%s: %q", u, a.endpoint)
		}
	}
}

func TestLoopbackURL(t *testing.T) {
	for u, want := range map[string]bool{
		"https://127.0.0.1:8443": true, "https://LOCALHOST": true, "https://[::1]:8443": true, "https://127.1.2.3": true,
		"https://coord.example:8443": false, "https://159.69.144.16": false, "::bad": false,
	} {
		if got := loopbackURL(u); got != want {
			t.Errorf("loopbackURL(%q) = %v", u, got)
		}
	}
	if ip, err := outward(false); err == nil && (!ip.Is4() || ip.IsLoopback()) {
		t.Fatalf("outward: %v", ip)
	}
}

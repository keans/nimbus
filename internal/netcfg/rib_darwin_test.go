//go:build darwin

package netcfg

import (
	"net/netip"
	"testing"
)

// The host's own routing table must have a default route that public
// addresses take.
func TestListRoutesDarwin(t *testing.T) {
	rs, err := listRoutes()
	if err != nil {
		t.Fatal(err)
	}
	r, ok := bestRoute(rs, netip.MustParseAddr("1.1.1.1"))
	if !ok {
		t.Skip("no IPv4 default route on this host")
	}
	t.Logf("1.1.1.1 via %v", r)
	if r.Dst.Bits() != 0 || r.Index == 0 {
		t.Errorf("1.1.1.1 routed by %v, want the default route", r)
	}
}

// addRoute picks "change" for a destination the table has.
func TestHasRouteDarwin(t *testing.T) {
	rs, err := listRoutes()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := bestRoute(rs, netip.MustParseAddr("1.1.1.1")); !ok {
		t.Skip("no IPv4 default route on this host")
	}
	if ok, err := hasRoute(netip.MustParsePrefix("0.0.0.0/0")); err != nil || !ok {
		t.Errorf("default route not found: %v, %v", ok, err)
	}
	// Documentation addresses (RFC 5737) are not routed anywhere specific.
	if ok, err := hasRoute(netip.MustParsePrefix("198.51.100.0/24")); err != nil || ok {
		t.Errorf("unused prefix found: %v, %v", ok, err)
	}
}

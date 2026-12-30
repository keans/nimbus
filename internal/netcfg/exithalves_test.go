package netcfg

import (
	"net/netip"
	"slices"
	"testing"
)

// The IPv6 halves come with an IPv6 default route and go with it.
func TestExitHalves(t *testing.T) {
	v4 := sysRoute{Dst: netip.MustParsePrefix("0.0.0.0/0"), Gw: netip.MustParseAddr("192.0.2.1"), Index: 2}
	v6 := sysRoute{Dst: netip.MustParsePrefix("::/0"), Gw: netip.MustParseAddr("fe80::1"), Index: 2}
	ula := sysRoute{Dst: netip.MustParsePrefix("fd00::/64"), Index: 2}
	for _, c := range []struct {
		name   string
		routes []sysRoute
		want   int
	}{
		{"IPv4 only", []sysRoute{v4, ula}, 2},
		{"dual stack", []sysRoute{v4, v6}, 4},
		{"no default route", nil, 2},
	} {
		if got := exitHalves(c.routes); !slices.Equal(got, exitRoutes[:c.want]) {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

package netcfg

import (
	"net/netip"
	"testing"
)

func TestBestRoute(t *testing.T) {
	gw := netip.MustParseAddr("192.168.1.1")
	routes := []sysRoute{
		{Dst: netip.MustParsePrefix("0.0.0.0/0"), Gw: gw, Index: 2},
		{Dst: netip.MustParsePrefix("192.168.1.0/24"), Index: 2},
		{Dst: netip.MustParsePrefix("10.0.0.0/8"), Gw: netip.MustParseAddr("192.168.1.254"), Index: 2},
		{Dst: netip.MustParsePrefix("::/0"), Gw: netip.MustParseAddr("fe80::1"), Index: 3},
	}
	for _, tc := range []struct {
		ip   string
		want string // destination of the chosen route, "" for none
	}{
		{"203.0.113.7", "0.0.0.0/0"},
		{"192.168.1.20", "192.168.1.0/24"},
		{"10.1.2.3", "10.0.0.0/8"},
		{"2001:db8::1", "::/0"},
	} {
		r, ok := bestRoute(routes, netip.MustParseAddr(tc.ip))
		got := ""
		if ok {
			got = r.Dst.String()
		}
		if got != tc.want {
			t.Errorf("bestRoute(%s) = %q, want %q", tc.ip, got, tc.want)
		}
	}
	if _, ok := bestRoute(routes[1:3], netip.MustParseAddr("203.0.113.7")); ok {
		t.Error("found a route without a default route")
	}
}

func TestCaptured(t *testing.T) {
	tunnel := []netip.Prefix{netip.MustParsePrefix("10.2.0.0/24"), netip.MustParsePrefix("0.0.0.0/1")}
	for _, tc := range []struct {
		ip   string
		bits int // length of the host's own route
		want bool
	}{
		{"10.2.0.7", 0, true},   // default route loses to the subnet route
		{"10.2.0.7", 24, true},  // a tie goes to the tunnel's replacement
		{"10.2.0.7", 32, false}, // a host route wins
		{"10.9.0.1", 0, true},   // the exit half
		{"10.9.0.1", 8, false},  // a local /8 beats the /1
		{"200.0.0.1", 0, false}, // outside every tunnel prefix
	} {
		if got := captured(tunnel, netip.MustParseAddr(tc.ip), tc.bits); got != tc.want {
			t.Errorf("captured(%s, /%d) = %v, want %v", tc.ip, tc.bits, got, tc.want)
		}
	}
}

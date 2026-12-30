package proto

import (
	"net/netip"
	"strings"
	"testing"
)

func TestValidateEndpoint(t *testing.T) {
	good := []string{"192.0.2.1:51820", "[2001:db8::1]:51820", "node.example.com:1", "localhost:65535"}
	bad := []string{":51820", "0.0.0.0:51820", "[::]:51820", "224.0.0.1:1", "255.255.255.255:1",
		"192.0.2.1:0", "192.0.2.1:65536", "192.0.2.1:x", "192.0.2.1", "a b:1", "host\n:1"}
	for _, ep := range good {
		if err := ValidateEndpoint(ep); err != nil {
			t.Errorf("%q: unexpected error %v", ep, err)
		}
	}
	for _, ep := range bad {
		if err := ValidateEndpoint(ep); err == nil {
			t.Errorf("%q: accepted", ep)
		}
	}
}

func TestHostname(t *testing.T) {
	for _, h := range []string{"node1", "Keans-MacBook.local", "a_b"} {
		if err := ValidateHostname(h); err != nil {
			t.Errorf("%q: %v", h, err)
		}
	}
	for _, h := range []string{"", "-x", ".x", "a b", "evil\x1b[2J", "ünï", string(make([]byte, 64))} {
		if err := ValidateHostname(h); err == nil {
			t.Errorf("%q accepted", h)
		}
	}
	for _, in := range []string{"My Mac", "\x1b[31mred", "", "--", "ünï"} {
		if err := ValidateHostname(SanitizeHostname(in)); err != nil {
			t.Errorf("SanitizeHostname(%q) = %q invalid: %v", in, SanitizeHostname(in), err)
		}
	}
}

func TestValidateRegistration(t *testing.T) {
	ok := RegisterResponse{OverlayIP: netip.MustParseAddr("100.80.0.2"), Prefix: netip.MustParsePrefix("100.80.0.0/16")}
	if err := ValidateRegistration(&ok); err != nil {
		t.Fatal(err)
	}
	cases := []RegisterResponse{
		{OverlayIP: netip.MustParseAddr("100.80.0.2"), Prefix: netip.MustParsePrefix("0.0.0.0/0")},
		{OverlayIP: netip.MustParseAddr("10.0.0.2"), Prefix: netip.MustParsePrefix("10.0.0.0/7")},
		{OverlayIP: netip.MustParseAddr("10.9.0.2"), Prefix: netip.MustParsePrefix("100.80.0.0/16")},
		{OverlayIP: netip.MustParseAddr("100.80.0.0"), Prefix: netip.MustParsePrefix("100.80.0.0/16")},
		{OverlayIP: netip.MustParseAddr("127.0.0.2"), Prefix: netip.MustParsePrefix("127.0.0.0/8")},
		{OverlayIP: netip.MustParseAddr("100.80.0.2"), Prefix: netip.MustParsePrefix("100.80.0.1/16")},
		{OverlayIP: netip.MustParseAddr("fd00::2"), Prefix: netip.MustParsePrefix("fd00::/64")},
	}
	for _, c := range cases {
		if err := ValidateRegistration(&c); err == nil {
			t.Errorf("%s in %s accepted", c.OverlayIP, c.Prefix)
		}
	}
}

func TestValidateRegistrationIPv6(t *testing.T) {
	base := RegisterResponse{OverlayIP: netip.MustParseAddr("100.80.0.5"), Prefix: netip.MustParsePrefix("100.80.0.0/16")}
	ok := base
	ok.OverlayIP6, ok.Prefix6 = netip.MustParseAddr("fd7a:1b2c:3d4e::5"), netip.MustParsePrefix("fd7a:1b2c:3d4e::/64")
	if err := ValidateRegistration(&ok); err != nil {
		t.Fatal(err)
	}
	if got := ok.Addresses(); len(got) != 2 || got[1] != netip.MustParsePrefix("fd7a:1b2c:3d4e::5/64") {
		t.Fatalf("addresses %v", got)
	}
	if got := base.Addresses(); len(got) != 1 || got[0] != netip.MustParsePrefix("100.80.0.5/16") {
		t.Fatalf("IPv4-only addresses %v", got)
	}
	for name, mod := range map[string]func(*RegisterResponse){
		"global prefix": func(r *RegisterResponse) {
			r.Prefix6 = netip.MustParsePrefix("2001:db8::/64")
			r.OverlayIP6 = netip.MustParseAddr("2001:db8::5")
		},
		"too wide": func(r *RegisterResponse) {
			r.Prefix6 = netip.MustParsePrefix("fd00::/8")
			r.OverlayIP6 = netip.MustParseAddr("fd00::5")
		},
		"too narrow":      func(r *RegisterResponse) { r.Prefix6 = netip.MustParsePrefix("fd7a:1b2c:3d4e::/124") },
		"address outside": func(r *RegisterResponse) { r.OverlayIP6 = netip.MustParseAddr("fd7a:1b2c:3d4f::5") },
		"network address": func(r *RegisterResponse) { r.OverlayIP6 = netip.MustParseAddr("fd7a:1b2c:3d4e::") },
		"address only":    func(r *RegisterResponse) { r.Prefix6 = netip.Prefix{} },
		"prefix only":     func(r *RegisterResponse) { r.OverlayIP6 = netip.Addr{} },
		"host bits":       func(r *RegisterResponse) { r.Prefix6 = netip.MustParsePrefix("fd7a:1b2c:3d4e::1/64") },
	} {
		r := ok
		mod(&r)
		if err := ValidateRegistration(&r); err == nil {
			t.Errorf("%s: accepted %v in %v", name, r.OverlayIP6, r.Prefix6)
		}
	}
}

func TestValidateDomain(t *testing.T) {
	for _, d := range []string{"nimbus.internal", "mesh", "a-b.example.com", "X1.Internal"} {
		if err := ValidateDomain(d); err != nil {
			t.Errorf("%q: %v", d, err)
		}
	}
	for _, d := range []string{"", "nimbus.internal.", ".x", "a..b", "-a.b", "a-.b", "a_b.c", "a/b", "../etc", strings.Repeat("a.", 100) + "a"} {
		if ValidateDomain(d) == nil {
			t.Errorf("%q accepted", d)
		}
	}
}

func TestValidateRoute(t *testing.T) {
	overlay, overlay6 := netip.MustParsePrefix("100.80.0.0/16"), netip.MustParsePrefix("fd7a::/64")
	for _, r := range []string{"192.168.1.0/24", "10.0.0.0/8", "203.0.113.7/32", "2001:db8::/48"} {
		if err := ValidateRoute(netip.MustParsePrefix(r), overlay, overlay6); err != nil {
			t.Errorf("%s: %v", r, err)
		}
	}
	for _, r := range []string{"0.0.0.0/0", "10.0.0.0/7", "192.168.1.1/24", "127.0.0.0/8", "224.0.0.0/8",
		"169.254.0.0/16", "100.80.5.0/24", "100.0.0.0/8", "::/0", "fe80::/64", "fd7a::/48"} {
		if ValidateRoute(netip.MustParsePrefix(r), overlay, overlay6) == nil {
			t.Errorf("%s accepted", r)
		}
	}
	dup := []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24"), netip.MustParsePrefix("10.1.0.0/24")}
	if ValidateRoutes(dup) == nil {
		t.Error("duplicate accepted")
	}
}

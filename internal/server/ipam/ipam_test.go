package ipam

import (
	"errors"
	"net/netip"
	"testing"
)

func TestAllocateUniqueAndExhaust(t *testing.T) {
	a, err := New(netip.MustParsePrefix("10.0.0.0/29"), nil)
	if err != nil {
		t.Fatal(err)
	}
	// /29: .0 network, .1 reserved, .7 broadcast -> .2..6 usable (5)
	seen := map[netip.Addr]bool{}
	for i := 0; i < 5; i++ {
		ip, err := a.Allocate()
		if err != nil {
			t.Fatalf("alloc %d: %v", i, err)
		}
		if seen[ip] {
			t.Fatalf("duplicate %s", ip)
		}
		seen[ip] = true
	}
	if _, err := a.Allocate(); !errors.Is(err, ErrExhausted) {
		t.Fatalf("want ErrExhausted, got %v", err)
	}
	for _, bad := range []string{"10.0.0.0", "10.0.0.1", "10.0.0.7"} {
		if seen[netip.MustParseAddr(bad)] {
			t.Fatalf("allocated reserved address %s", bad)
		}
	}
}

func TestReleaseReuse(t *testing.T) {
	a, _ := New(netip.MustParsePrefix("10.0.0.0/30"), nil) // only .2 usable
	ip, err := a.Allocate()
	if err != nil || ip != netip.MustParseAddr("10.0.0.2") {
		t.Fatalf("got %s, %v", ip, err)
	}
	a.Release(ip)
	ip2, err := a.Allocate()
	if err != nil || ip2 != ip {
		t.Fatalf("reuse: got %s, %v", ip2, err)
	}
}

func TestPreUsed(t *testing.T) {
	used := []netip.Addr{netip.MustParseAddr("10.0.0.2")}
	a, err := New(netip.MustParsePrefix("10.0.0.0/24"), used)
	if err != nil {
		t.Fatal(err)
	}
	ip, _ := a.Allocate()
	if ip == used[0] {
		t.Fatal("allocated a pre-used address")
	}
	if err := a.Reserve(used[0]); err == nil {
		t.Fatal("double reserve succeeded")
	}
}

func TestPrefixBounds(t *testing.T) {
	for _, p := range []string{"0.0.0.0/0", "10.0.0.0/7", "10.0.0.0/31", "fd00::/64"} {
		if _, err := New(netip.MustParsePrefix(p), nil); err == nil {
			t.Errorf("%s accepted", p)
		}
	}
}

func TestMap6(t *testing.T) {
	p4 := netip.MustParsePrefix("100.80.0.0/16")
	for _, c := range []struct{ p6, ip4, want string }{
		{"fd7a:1b2c:3d4e::/64", "100.80.0.5", "fd7a:1b2c:3d4e::5"},
		{"fd7a:1b2c:3d4e::/64", "100.80.255.254", "fd7a:1b2c:3d4e::fffe"},
		{"fd7a:1b2c:3d4e::ab:0/112", "100.80.1.2", "fd7a:1b2c:3d4e::ab:102"},
	} {
		p6 := netip.MustParsePrefix(c.p6)
		if err := CheckPrefix6(p4, p6); err != nil {
			t.Fatal(err)
		}
		if got := Map6(netip.MustParseAddr(c.ip4), p4, p6); got.String() != c.want {
			t.Errorf("Map6(%s in %s) = %s, want %s", c.ip4, c.p6, got, c.want)
		}
	}
	if err := CheckPrefix6(p4, netip.MustParsePrefix("fd7a:1b2c:3d4e::/120")); err == nil {
		t.Fatal("a /120 cannot hold a /16")
	}
}

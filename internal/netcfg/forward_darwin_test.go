//go:build darwin

package netcfg

import (
	"net/netip"
	"testing"
)

func TestPFRules(t *testing.T) {
	p4 := netip.MustParsePrefix("100.80.0.0/16")
	p6 := netip.MustParsePrefix("fd7a:1b2c:3d4e::/64")
	ups := []uplink{
		{name: "en0", addr4: netip.MustParseAddr("192.168.1.5"), addr6: netip.MustParseAddr("2001:db8::5")},
		{name: "en7", addr4: netip.MustParseAddr("10.0.0.9")},
	}
	self := []netip.Addr{netip.MustParseAddr("10.0.0.9"), netip.MustParseAddr("100.80.0.3"), netip.MustParseAddr("192.168.1.5")}
	lan := netip.MustParsePrefix("192.168.1.0/24")
	v6net := netip.MustParsePrefix("2001:db8:1::/64")

	t.Run("exit", func(t *testing.T) {
		got := pfRules("utun5", []netip.Prefix{p4, p6}, true, []netip.Prefix{lan}, ups, self)
		want := `nat on en0 inet from 100.80.0.0/16 to any -> 192.168.1.5
nat on en7 inet from 100.80.0.0/16 to any -> 10.0.0.9
nat on en0 inet6 from fd7a:1b2c:3d4e::/64 to any -> 2001:db8::5
pass in quick on utun5 from any to { 10.0.0.9, 100.80.0.3, 192.168.1.5 }
pass in quick on utun5 inet from any to 192.168.1.0/24
block drop in quick on utun5 inet from any to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10 }
pass in quick on utun5 inet from any to any
block drop in quick on utun5 inet6 from any to { fc00::/7, fe80::/10 }
pass in quick on utun5 inet6 from any to any
block drop in quick on utun5 all
`
		if got != want {
			t.Fatalf("got\n%s\nwant\n%s", got, want)
		}
	})
	t.Run("subnet router, IPv6 not forwarded", func(t *testing.T) {
		got := pfRules("utun5", []netip.Prefix{p4}, false, []netip.Prefix{lan, v6net}, ups, self)
		want := `nat on en0 inet from 100.80.0.0/16 to 192.168.1.0/24 -> 192.168.1.5
nat on en7 inet from 100.80.0.0/16 to 192.168.1.0/24 -> 10.0.0.9
pass in quick on utun5 from any to { 10.0.0.9, 100.80.0.3, 192.168.1.5 }
pass in quick on utun5 inet from any to 192.168.1.0/24
block drop in quick on utun5 all
`
		if got != want {
			t.Fatalf("got\n%s\nwant\n%s", got, want)
		}
	})
}

// TestHostAddrs reads this Mac's interfaces: the tunnel is no uplink, but
// its addresses are the host's.
func TestHostAddrs(t *testing.T) {
	ups, self, err := hostAddrs("lo0")
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range ups {
		if u.name == "lo0" {
			t.Fatal("loopback listed as uplink")
		}
		for _, a := range []netip.Addr{u.addr4, u.addr6} {
			if a.IsValid() && (a.IsLinkLocalUnicast() || a.IsLoopback()) {
				t.Fatalf("%s: unusable translation address %s", u.name, a)
			}
		}
	}
	for _, a := range self {
		if a.IsLoopback() {
			t.Fatalf("loopback address %s listed", a)
		}
	}
}

package agent

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/wg"
)

var (
	overlay = netip.MustParsePrefix("100.80.0.0/16")
	selfIP  = netip.MustParseAddr("100.80.0.1")
)

// recorder records IpcSet calls and fails any call mentioning failOn.
type recorder struct {
	calls  []string
	failOn string
}

func (r *recorder) IpcSet(s string) error {
	r.calls = append(r.calls, s)
	if r.failOn != "" && strings.Contains(s, r.failOn) {
		return errors.New("invalid")
	}
	return nil
}

func identity(ep string) (string, error) { return ep, nil }

func peer(t *testing.T, name, ip, ep string) (proto.Peer, string) {
	k, _ := wgtypes.GeneratePrivateKey()
	pk := k.PublicKey()
	return proto.Peer{Hostname: name, PublicKey: pk.String(), Endpoint: ep,
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix(ip + "/32")}}, wg.KeyHex(pk)
}

func TestReconcileAddChangeRemove(t *testing.T) {
	rec := &recorder{}
	r := NewReconciler(rec, identity, overlay, selfIP)
	a, ah := peer(t, "a", "100.80.0.2", "192.0.2.1:51820")
	b, bh := peer(t, "b", "100.80.0.3", "192.0.2.2:51820")

	if err := r.Apply([]proto.Peer{a, b}); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(rec.calls, "")
	if len(rec.calls) != 2 || !strings.Contains(all, ah) || !strings.Contains(all, bh) ||
		!strings.Contains(all, "persistent_keepalive_interval=25") {
		t.Fatalf("add: %q", rec.calls)
	}

	// No change: no IpcSet.
	if err := r.Apply([]proto.Peer{a, b}); err != nil {
		t.Fatal(err)
	}
	if len(rec.calls) != 2 {
		t.Fatalf("no-op produced call: %q", rec.calls[2:])
	}

	// b moves, a leaves.
	b.Endpoint = "192.0.2.9:51820"
	if err := r.Apply([]proto.Peer{b}); err != nil {
		t.Fatal(err)
	}
	if got := rec.calls[2]; got != "public_key="+ah+"\nremove=true\n" {
		t.Fatalf("remove: %q", got)
	}
	want := "public_key=" + bh + "\nendpoint=192.0.2.9:51820\npersistent_keepalive_interval=25\nreplace_allowed_ips=true\nallowed_ip=100.80.0.3/32\n"
	if got := rec.calls[3]; got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestReconcileSkipsUnresolvable(t *testing.T) {
	rec := &recorder{}
	r := NewReconciler(rec, func(ep string) (string, error) {
		if ep == "bad:1" {
			return "", errors.New("nxdomain")
		}
		return ep, nil
	}, overlay, selfIP)
	a, ah := peer(t, "a", "100.80.0.2", "192.0.2.1:1")
	b, _ := peer(t, "b", "100.80.0.3", "bad:1")
	err := r.Apply([]proto.Peer{a, b})
	if err == nil || !strings.Contains(err.Error(), "nxdomain") {
		t.Fatalf("want resolve error, got %v", err)
	}
	if len(rec.calls) != 1 || !strings.Contains(rec.calls[0], ah) || len(r.Peers()) != 1 {
		t.Fatalf("good peer not applied: %q", rec.calls)
	}
}

// A peer that the device rejects must not stop the other peers.
func TestReconcileIsolatesDeviceErrors(t *testing.T) {
	a, ah := peer(t, "a", "100.80.0.2", "192.0.2.1:1")
	b, bh := peer(t, "b", "100.80.0.3", "192.0.2.2:1")
	c, ch := peer(t, "c", "100.80.0.4", "192.0.2.3:1")
	rec := &recorder{failOn: "endpoint=192.0.2.2:1"}
	r := NewReconciler(rec, identity, overlay, selfIP)
	if err := r.Apply([]proto.Peer{a, b, c}); err == nil {
		t.Fatal("expected error for b")
	}
	got := r.Peers()
	if _, ok := got[a.PublicKey]; !ok {
		t.Error("a missing")
	}
	if _, ok := got[c.PublicKey]; !ok {
		t.Error("c missing")
	}
	if _, ok := got[b.PublicKey]; ok {
		t.Error("b applied despite error")
	}
	all := strings.Join(rec.calls, "")
	if !strings.Contains(all, ah) || !strings.Contains(all, ch) || !strings.Contains(all, "public_key="+bh+"\nremove=true") {
		t.Fatalf("calls: %q", rec.calls)
	}
}

func TestReconcileRejectsHostileAllowedIPs(t *testing.T) {
	cases := map[string]string{
		"default route":   "0.0.0.0/0",
		"outside overlay": "10.0.0.5/32",
		"wide":            "100.80.0.0/24",
		"own address":     "100.80.0.1/32",
		"ipv6":            "fd00::1/128",
	}
	for name, cidr := range cases {
		t.Run(name, func(t *testing.T) {
			rec := &recorder{}
			r := NewReconciler(rec, identity, overlay, selfIP)
			p, _ := peer(t, "evil", "100.80.0.9", "192.0.2.1:1")
			p.AllowedIPs = []netip.Prefix{netip.MustParsePrefix(cidr)}
			if err := r.Apply([]proto.Peer{p}); err == nil {
				t.Fatal("accepted")
			}
			if len(rec.calls) != 0 || len(r.Peers()) != 0 {
				t.Fatalf("applied: %q", rec.calls)
			}
		})
	}
}

func TestReconcileRejectsDuplicateClaims(t *testing.T) {
	rec := &recorder{}
	r := NewReconciler(rec, identity, overlay, selfIP)
	a, _ := peer(t, "a", "100.80.0.2", "192.0.2.1:1")
	b, _ := peer(t, "b", "100.80.0.2", "192.0.2.2:1")
	if err := r.Apply([]proto.Peer{a, b}); err == nil {
		t.Fatal("duplicate claim accepted")
	}
	if len(r.Peers()) != 1 {
		t.Fatalf("peers = %d", len(r.Peers()))
	}
}

func TestDefaultResolverRejectsUnreachable(t *testing.T) {
	for _, ep := range []string{":51820", "0.0.0.0:1", "[::]:1", "224.0.0.1:1"} {
		if _, err := DefaultResolver(ep); err == nil {
			t.Errorf("%q accepted", ep)
		}
	}
	got, err := DefaultResolver("[::ffff:192.0.2.1]:51820")
	if err != nil || got != "192.0.2.1:51820" {
		t.Fatalf("mapped address: %q %v", got, err)
	}
}

func TestReconcileUsesLocalEndpointBehindSameNAT(t *testing.T) {
	self := netip.MustParseAddr("203.0.113.7")
	r := NewReconciler(&recorder{}, identity, overlay, selfIP)
	r.SelfPublic = func() netip.Addr { return self }

	same, _ := peer(t, "same", "100.80.0.20", "203.0.113.7:40001")
	same.LocalEndpoint = "192.168.1.20:51820"
	other, _ := peer(t, "other", "100.80.0.21", "198.51.100.9:51820")
	other.LocalEndpoint = "192.168.1.21:51820"
	hostile, _ := peer(t, "hostile", "100.80.0.22", "203.0.113.7:40002")
	hostile.LocalEndpoint = "198.51.100.1:51820" // not private: ignored

	if err := r.Apply([]proto.Peer{same, other, hostile}); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"same": "192.168.1.20:51820", "other": "198.51.100.9:51820", "hostile": "203.0.113.7:40002"}
	for _, p := range r.Peers() {
		if p.Endpoint != want[p.Hostname] {
			t.Errorf("%s: endpoint %s, want %s", p.Hostname, p.Endpoint, want[p.Hostname])
		}
	}

	// Without a known public IP the advertised endpoint is used.
	r2 := NewReconciler(&recorder{}, identity, overlay, selfIP)
	r2.Apply([]proto.Peer{same})
	for _, p := range r2.Peers() {
		if p.Endpoint != "203.0.113.7:40001" {
			t.Errorf("no self IP: endpoint %s", p.Endpoint)
		}
	}
}

func TestCheckPathsSwitchesToRelayAndBack(t *testing.T) {
	rec := &recorder{}
	now := time.Unix(1_800_000_000, 0)
	r := NewReconciler(rec, identity, overlay, selfIP)
	r.Now = func() time.Time { return now }
	r.Relay = func(id string) string { return wg.RelayPrefix + id }
	a, ah := peer(t, "a", "100.80.0.2", "192.0.2.1:51820")
	a.NodeID = "000000000000000a"
	b, _ := peer(t, "b", "100.80.0.3", "192.0.2.2:51820")
	b.NodeID = "000000000000000b"
	if err := r.Apply([]proto.Peer{a, b}); err != nil {
		t.Fatal(err)
	}
	stats := map[string]wg.PeerStats{}
	check := func(want ...Switch) {
		t.Helper()
		rec.calls = nil
		got, err := r.CheckPaths(stats)
		// Peers are checked in public-key order, which is random here.
		slices.SortFunc(got, func(x, y Switch) int { return strings.Compare(x.Hostname, y.Hostname) })
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("switches = %v, %v; want %v", got, err, want)
		}
	}

	// Too early to give up on the direct path.
	now = now.Add(DirectTimeout - time.Second)
	check()
	// b handshook directly; a did not and moves to the relay.
	stats[b.PublicKey] = wg.PeerStats{LastHandshake: now}
	now = now.Add(2 * time.Second)
	check(Switch{Hostname: "a", Relayed: true})
	if len(rec.calls) != 1 || rec.calls[0] != "public_key="+ah+"\nendpoint=relay:000000000000000a\n" {
		t.Fatalf("calls %q", rec.calls)
	}
	// A handshake through the relay keeps it there; a stays relayed when
	// only its addresses change.
	stats[a.PublicKey] = wg.PeerStats{LastHandshake: now}
	a.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("100.80.0.4/32")}
	rec.calls = nil
	if err := r.Apply([]proto.Peer{a, b}); err != nil {
		t.Fatal(err)
	}
	if len(rec.calls) != 1 || !strings.Contains(rec.calls[0], "endpoint=relay:000000000000000a\n") {
		t.Fatalf("relayed peer reconfigured directly: %q", rec.calls)
	}
	now = now.Add(time.Minute)
	stats[b.PublicKey] = wg.PeerStats{LastHandshake: now}
	check()
	// b's direct session goes stale: relay. a's relay goes stale too:
	// direct again.
	now = now.Add(StaleAfter + time.Second)
	check(Switch{Hostname: "a", Relayed: false}, Switch{Hostname: "b", Relayed: true})
	if !strings.Contains(strings.Join(rec.calls, ""), "endpoint=192.0.2.1:51820\n") {
		t.Fatalf("a not moved back: %q", rec.calls)
	}
	// A new advertised endpoint gets a direct try.
	b.Endpoint = "192.0.2.9:51820"
	rec.calls = nil
	if err := r.Apply([]proto.Peer{a, b}); err != nil {
		t.Fatal(err)
	}
	if len(rec.calls) != 1 || !strings.Contains(rec.calls[0], "endpoint=192.0.2.9:51820\n") {
		t.Fatalf("calls %q", rec.calls)
	}
}

func TestCheckPathsWithoutRelay(t *testing.T) {
	rec := &recorder{}
	now := time.Unix(1_800_000_000, 0)
	r := NewReconciler(rec, identity, overlay, selfIP)
	r.Now = func() time.Time { return now }
	a, _ := peer(t, "a", "100.80.0.2", "192.0.2.1:51820")
	a.NodeID = "000000000000000a"
	if err := r.Apply([]proto.Peer{a}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	rec.calls = nil
	if got, err := r.CheckPaths(nil); len(got) != 0 || err != nil || len(rec.calls) != 0 {
		t.Fatalf("switched without a relay: %v %v %q", got, err, rec.calls)
	}
}

func TestRetryDirectAfterRoaming(t *testing.T) {
	rec := &recorder{}
	now := time.Unix(1_800_000_000, 0)
	r := NewReconciler(rec, identity, overlay, selfIP)
	r.Now = func() time.Time { return now }
	r.Relay = func(id string) string { return wg.RelayPrefix + id }
	a, ah := peer(t, "a", "100.80.0.2", "192.0.2.1:51820")
	a.NodeID = "000000000000000a"
	b, _ := peer(t, "b", "100.80.0.3", "192.0.2.2:51820")
	b.NodeID = "000000000000000b"
	if err := r.Apply([]proto.Peer{a, b}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(DirectTimeout + time.Second)
	stats := map[string]wg.PeerStats{b.PublicKey: {LastHandshake: now}}
	if got, _ := r.CheckPaths(stats); len(got) != 1 {
		t.Fatalf("switches %v", got)
	}
	rec.calls = nil
	got, err := r.RetryDirect()
	if err != nil || len(got) != 1 || got[0] != (Switch{Hostname: "a"}) {
		t.Fatalf("retry: %v %v", got, err)
	}
	if len(rec.calls) != 1 || rec.calls[0] != "public_key="+ah+"\nendpoint=192.0.2.1:51820\n" {
		t.Fatalf("calls %q", rec.calls)
	}
	// The direct path gets a full DirectTimeout again.
	now = now.Add(DirectTimeout - time.Second)
	if got, _ := r.CheckPaths(stats); len(got) != 0 {
		t.Fatalf("relayed again too early: %v", got)
	}
}

func TestReconcileIPv6(t *testing.T) {
	p6 := netip.MustParsePrefix("fd7a:1b2c:3d4e::/64")
	a, _ := peer(t, "a", "100.80.0.2", "192.0.2.1:51820")
	a.AllowedIPs = append(a.AllowedIPs, netip.MustParsePrefix("fd7a:1b2c:3d4e::2/128"))

	// Without an IPv6 overlay, the peer's IPv6 address is left out.
	rec := &recorder{}
	r := NewReconciler(rec, identity, overlay, selfIP)
	if err := r.Apply([]proto.Peer{a}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rec.calls[0], "fd7a") || !strings.Contains(rec.calls[0], "allowed_ip=100.80.0.2/32") {
		t.Fatalf("IPv4-only node: %q", rec.calls)
	}

	rec = &recorder{}
	r = NewReconciler(rec, identity, overlay, selfIP)
	r.Prefix6, r.Self6 = p6, netip.MustParseAddr("fd7a:1b2c:3d4e::1")
	if err := r.Apply([]proto.Peer{a}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rec.calls[0], "allowed_ip=fd7a:1b2c:3d4e::2/128\n") {
		t.Fatalf("IPv6 node: %q", rec.calls)
	}
	for name, ip := range map[string]string{
		"outside":  "fd00::2/128",
		"own":      "fd7a:1b2c:3d4e::1/128",
		"too wide": "fd7a:1b2c:3d4e::/64",
	} {
		b, _ := peer(t, "b", "100.80.0.3", "192.0.2.2:51820")
		b.AllowedIPs = append(b.AllowedIPs, netip.MustParsePrefix(ip))
		if err := r.Apply([]proto.Peer{a, b}); err == nil {
			t.Errorf("%s IPv6 address %s accepted", name, ip)
		}
	}
	// IPv6 alone is not enough.
	c, _ := peer(t, "c", "100.80.0.4", "192.0.2.3:51820")
	c.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("fd7a:1b2c:3d4e::4/128")}
	if err := r.Apply([]proto.Peer{a, c}); err == nil {
		t.Error("peer without IPv4 address accepted")
	}
}

func TestReconcileExitNode(t *testing.T) {
	rec := &recorder{}
	r := NewReconciler(rec, identity, overlay, selfIP)
	gw, gwh := peer(t, "gw", "100.80.0.2", "192.0.2.1:51820")
	other, _ := peer(t, "other", "100.80.0.3", "192.0.2.2:51820")
	gw.ExitNode = true

	// Chosen but not approved: no default route.
	r.SetExit("other")
	if err := r.Apply([]proto.Peer{gw, other}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(rec.calls, ""), "0.0.0.0/0") {
		t.Fatalf("unapproved exit node got all traffic: %q", rec.calls)
	}
	if _, ok := r.Exit(); ok {
		t.Fatal("Exit() reports an unapproved node")
	}

	// Choosing the approved one reconfigures only it.
	r.SetExit("GW")
	n := len(rec.calls)
	if err := r.Apply([]proto.Peer{gw, other}); err != nil {
		t.Fatal(err)
	}
	if got := rec.calls[n:]; len(got) != 1 || !strings.Contains(got[0], gwh) ||
		!strings.Contains(got[0], "allowed_ip=0.0.0.0/0\nallowed_ip=::/0\n") {
		t.Fatalf("exit on: %q", got)
	}
	if p, ok := r.Exit(); !ok || p.Hostname != "gw" {
		t.Fatalf("Exit() = %v, %v", p, ok)
	}

	// The server withdraws the approval: back to its own address only.
	gw.ExitNode = false
	n = len(rec.calls)
	if err := r.Apply([]proto.Peer{gw, other}); err != nil {
		t.Fatal(err)
	}
	if got := rec.calls[n:]; len(got) != 1 || strings.Contains(got[0], "0.0.0.0/0") {
		t.Fatalf("exit withdrawn: %q", got)
	}
	if _, ok := r.Exit(); ok {
		t.Fatal("Exit() after withdrawal")
	}

	// A server cannot hand out a default route itself.
	other.AllowedIPs = append(other.AllowedIPs, netip.MustParsePrefix("0.0.0.0/0"))
	if err := r.Apply([]proto.Peer{gw, other}); err == nil {
		t.Fatal("accepted 0.0.0.0/0 from the server")
	}
}

func TestReconcileSubnetRoutes(t *testing.T) {
	rec := &recorder{}
	r := NewReconciler(rec, identity, overlay, selfIP)
	a, ah := peer(t, "a", "100.80.0.2", "192.0.2.1:51820")
	b, bh := peer(t, "b", "100.80.0.3", "192.0.2.2:51820")
	lan := netip.MustParsePrefix("192.168.1.0/24")
	a.Routes = []netip.Prefix{lan, netip.MustParsePrefix("100.80.9.0/24")} // second overlaps the overlay
	b.Routes = []netip.Prefix{lan, netip.MustParsePrefix("10.9.0.0/16")}   // lan already taken by a
	if err := r.Apply([]proto.Peer{a, b}); err == nil {
		t.Fatal("bad routes not reported")
	}
	calls := strings.Join(rec.calls, "")
	if !strings.Contains(calls, ah) || !strings.Contains(calls, bh) {
		t.Fatalf("a peer with a bad route was skipped: %q", rec.calls)
	}
	got := r.Peers()
	if !slices.Equal(got[a.PublicKey].Routes, []netip.Prefix{lan}) ||
		!slices.Equal(got[b.PublicKey].Routes, []netip.Prefix{netip.MustParsePrefix("10.9.0.0/16")}) {
		t.Fatalf("routes: a %v, b %v", got[a.PublicKey].Routes, got[b.PublicKey].Routes)
	}
	if !strings.Contains(calls, "allowed_ip=192.168.1.0/24\n") || strings.Contains(calls, "100.80.9.0/24") {
		t.Fatalf("allowed IPs: %q", rec.calls)
	}
}

// A relayed node that rotates its key stays relayed under the new key: it
// is still behind the same NAT (ADR-0035).
func TestRotatedPeerStaysRelayed(t *testing.T) {
	rec := &recorder{}
	now := time.Unix(1_800_000_000, 0)
	r := NewReconciler(rec, identity, overlay, selfIP)
	r.Now = func() time.Time { return now }
	r.Relay = func(id string) string { return wg.RelayPrefix + id }
	a, _ := peer(t, "a", "100.80.0.2", "192.0.2.1:51820")
	a.NodeID = "000000000000000a"
	if err := r.Apply([]proto.Peer{a}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(DirectTimeout + time.Second)
	if sw, _ := r.CheckPaths(map[string]wg.PeerStats{}); len(sw) != 1 || !sw[0].Relayed {
		t.Fatalf("not relayed: %v", sw)
	}
	rotated, rh := peer(t, "a", "100.80.0.2", "192.0.2.1:51820")
	rotated.NodeID = a.NodeID
	rec.calls = nil
	if err := r.Apply([]proto.Peer{rotated}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(rec.calls, ""), "public_key="+rh+"\nendpoint=relay:000000000000000a\n") {
		t.Fatalf("rotated peer not relayed: %q", rec.calls)
	}
	// A peer that WireGuard roamed onto the relay, because it relayed to
	// us first, counts as relayed too, and stays so when it rotates.
	b, _ := peer(t, "b", "100.80.0.3", "192.0.2.2:51820")
	b.NodeID = "000000000000000b"
	r.Apply([]proto.Peer{rotated, b})
	if sw, _ := r.CheckPaths(map[string]wg.PeerStats{b.PublicKey: {Endpoint: "relay:000000000000000b"}}); len(sw) != 0 {
		t.Fatalf("roaming is no switch: %v", sw)
	}
	b2, b2h := peer(t, "b", "100.80.0.3", "192.0.2.2:51820")
	b2.NodeID = b.NodeID
	rec.calls = nil
	r.Apply([]proto.Peer{rotated, b2})
	if !strings.Contains(strings.Join(rec.calls, ""), "public_key="+b2h+"\nendpoint=relay:000000000000000b\n") {
		t.Fatalf("roamed peer not relayed after its rotation: %q", rec.calls)
	}
	// A moved node gets a direct try under its new key.
	moved, mh := peer(t, "a", "100.80.0.2", "192.0.2.7:51820")
	moved.NodeID = a.NodeID
	rec.calls = nil
	r.Apply([]proto.Peer{moved})
	if !strings.Contains(strings.Join(rec.calls, ""), "public_key="+mh+"\nendpoint=192.0.2.7:51820\n") {
		t.Fatalf("moved peer: %q", rec.calls)
	}
}

// While the server is unreachable, no peer moves onto its relay, and
// relayed peers go back to their direct endpoints (ADR-0045).
func TestCheckPathsWhileRelayDown(t *testing.T) {
	rec := &recorder{}
	now := time.Unix(1_800_000_000, 0)
	r := NewReconciler(rec, identity, overlay, selfIP)
	r.Now = func() time.Time { return now }
	r.Relay = func(id string) string { return wg.RelayPrefix + id }
	down := false
	r.RelayDown = func() bool { return down }
	a, _ := peer(t, "a", "100.80.0.2", "192.0.2.1:51820")
	a.NodeID = "000000000000000a"
	b, _ := peer(t, "b", "100.80.0.3", "192.0.2.2:51820")
	b.NodeID = "000000000000000b"
	if err := r.Apply([]proto.Peer{a}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(DirectTimeout + time.Second)
	if sw, _ := r.CheckPaths(nil); len(sw) != 1 || !sw[0].Relayed {
		t.Fatalf("a not relayed: %v", sw)
	}
	r.Apply([]proto.Peer{a, b})
	down = true
	now = now.Add(DirectTimeout + time.Second)
	sw, _ := r.CheckPaths(nil)
	if len(sw) != 1 || sw[0] != (Switch{Hostname: "a", Relayed: false}) {
		t.Fatalf("relay down: switches %v, want only a back to direct", sw)
	}
	now = now.Add(DirectTimeout + time.Second)
	if sw, _ := r.CheckPaths(nil); len(sw) != 0 {
		t.Fatalf("moved onto a relay that is down: %v", sw)
	}
	down = false
	if sw, _ := r.CheckPaths(nil); len(sw) != 2 {
		t.Fatalf("relay back: %v", sw)
	}
}

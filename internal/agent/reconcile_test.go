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

// pathTest is a reconciler with a relay and a clock, and two peers.
type pathTest struct {
	t      *testing.T
	rec    *recorder
	r      *Reconciler
	now    time.Time
	a, b   proto.Peer
	ah, bh string
	stats  map[string]wg.PeerStats
}

func newPathTest(t *testing.T) *pathTest {
	pt := &pathTest{t: t, rec: &recorder{}, now: time.Unix(1_800_000_000, 0), stats: map[string]wg.PeerStats{}}
	pt.r = NewReconciler(pt.rec, identity, overlay, selfIP)
	pt.r.Now = func() time.Time { return pt.now }
	pt.r.Relay = func(id string) string { return wg.RelayPrefix + id }
	pt.a, pt.ah = peer(t, "a", "100.80.0.2", "192.0.2.1:51820")
	pt.a.NodeID = "000000000000000a"
	pt.b, pt.bh = peer(t, "b", "100.80.0.3", "192.0.2.2:51820")
	pt.b.NodeID = "000000000000000b"
	return pt
}

func (pt *pathTest) apply(peers ...proto.Peer) string {
	pt.t.Helper()
	pt.rec.calls = nil
	if err := pt.r.Apply(peers); err != nil {
		pt.t.Fatal(err)
	}
	return strings.Join(pt.rec.calls, "")
}

func (pt *pathTest) check(want ...Switch) {
	pt.t.Helper()
	pt.rec.calls = nil
	got, err := pt.r.CheckPaths(pt.stats)
	slices.SortFunc(got, func(x, y Switch) int { return strings.Compare(x.Hostname, y.Hostname) })
	if err != nil || !slices.Equal(got, want) {
		pt.t.Fatalf("switches = %v, %v; want %v", got, err, want)
	}
}

// probed returns the host names Probes asks to ping now.
func (pt *pathTest) probed() []string {
	var out []string
	for _, p := range pt.r.Probes() {
		out = append(out, pt.r.current[p.Key].Hostname)
	}
	slices.Sort(out)
	return out
}

// New peers start on the relay, which works at once, and probe their
// direct endpoints every second while both sides punch holes, then once a
// minute (ADR-0082).
func TestNewPeersStartOnTheRelay(t *testing.T) {
	pt := newPathTest(t)
	calls := pt.apply(pt.a, pt.b)
	if !strings.Contains(calls, "endpoint=relay:000000000000000a\n") || !strings.Contains(calls, "endpoint=relay:000000000000000b\n") {
		t.Fatalf("calls %q", calls)
	}
	if got := pt.probed(); !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("first probes %v", got)
	}
	if p := pt.r.Probes(); len(p) != 0 {
		t.Fatalf("probed again at once: %v", p)
	}
	pt.now = pt.now.Add(ProbeEvery)
	if got := pt.probed(); len(got) != 2 {
		t.Fatalf("no quick probe: %v", got)
	}
	// After the window, once a minute.
	pt.now = pt.now.Add(ProbeWindow)
	pt.probed()
	pt.now = pt.now.Add(ProbeEvery)
	if got := pt.probed(); len(got) != 0 {
		t.Fatalf("still quick: %v", got)
	}
	pt.now = pt.now.Add(ProbeLater)
	if got := pt.probed(); len(got) != 2 {
		t.Fatalf("no later probe: %v", got)
	}
	// A relayed path with handshakes stays, also when only addresses
	// change.
	pt.stats[pt.a.PublicKey] = wg.PeerStats{LastHandshake: pt.now}
	pt.stats[pt.b.PublicKey] = wg.PeerStats{LastHandshake: pt.now}
	pt.now = pt.now.Add(time.Minute)
	pt.check()
	pt.probed()
	pt.a.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("100.80.0.4/32")}
	if calls := pt.apply(pt.a, pt.b); !strings.Contains(calls, "endpoint=relay:000000000000000a\n") {
		t.Fatalf("relayed peer reconfigured directly: %q", calls)
	}
	if got := pt.probed(); len(got) != 0 {
		t.Fatalf("an address change restarted probing: %v", got)
	}
	// The relay goes stale: direct again.
	pt.now = pt.now.Add(StaleAfter + time.Second)
	pt.check(Switch{Hostname: "a"}, Switch{Hostname: "b"})
}

// A pong moves the peer to its direct path, set up again so a handshake
// starts at once. Without one within DirectTimeout it goes back to the
// relay, probing less often from then on.
func TestDirectFoundAndLost(t *testing.T) {
	pt := newPathTest(t)
	pt.apply(pt.a, pt.b)
	pt.r.Probes()
	pt.rec.calls = nil
	s, ok, err := pt.r.DirectFound(pt.a.PublicKey)
	if err != nil || !ok || s != (Switch{Hostname: "a"}) {
		t.Fatalf("direct found: %v %v %v", s, ok, err)
	}
	if len(pt.rec.calls) != 2 || pt.rec.calls[0] != "public_key="+pt.ah+"\nremove=true\n" ||
		!strings.Contains(pt.rec.calls[1], "endpoint=192.0.2.1:51820\n") {
		t.Fatalf("calls %q", pt.rec.calls)
	}
	if _, ok, _ := pt.r.DirectFound(pt.a.PublicKey); ok {
		t.Fatal("a second pong switched again")
	}
	// b handshakes on its new direct path and keeps it; a does not.
	pt.r.DirectFound(pt.b.PublicKey)
	pt.now = pt.now.Add(time.Second)
	pt.stats[pt.b.PublicKey] = wg.PeerStats{LastHandshake: pt.now}
	pt.now = pt.now.Add(DirectTimeout)
	pt.check(Switch{Hostname: "a", Relayed: true})
	if pt.rec.calls[0] != "public_key="+pt.ah+"\nendpoint=relay:000000000000000a\n" {
		t.Fatalf("calls %q", pt.rec.calls)
	}
	// a probes again only after twice ProbeLater.
	pt.now = pt.now.Add(ProbeLater)
	if got := pt.probed(); len(got) != 0 {
		t.Fatalf("probed too soon: %v", got)
	}
	pt.now = pt.now.Add(ProbeLater)
	if got := pt.probed(); !slices.Equal(got, []string{"a"}) {
		t.Fatalf("probes %v", got)
	}
	// b's direct session goes stale: relay. a's relay works.
	pt.stats[pt.a.PublicKey] = wg.PeerStats{LastHandshake: pt.now.Add(StaleAfter - time.Second)}
	pt.now = pt.now.Add(StaleAfter)
	pt.check(Switch{Hostname: "b", Relayed: true})
}

// WireGuard roams a peer off the relay when the peer's probe found the
// direct path first: that path works, with no DirectTimeout to meet.
func TestRoamedOffTheRelay(t *testing.T) {
	pt := newPathTest(t)
	pt.apply(pt.a)
	pt.stats[pt.a.PublicKey] = wg.PeerStats{Endpoint: "192.0.2.1:51820", LastHandshake: pt.now}
	pt.check()
	if got := pt.probed(); len(got) != 0 {
		t.Fatalf("a direct peer probed: %v", got)
	}
	pt.now = pt.now.Add(DirectTimeout + time.Minute)
	pt.check()
}

func TestRetryDirectAfterRoaming(t *testing.T) {
	pt := newPathTest(t)
	pt.apply(pt.a)
	pt.now = pt.now.Add(ProbeWindow + time.Second)
	pt.r.Probes()
	pt.rec.calls = nil
	if got := pt.r.RetryDirect(); !slices.Equal(got, []string{"a"}) {
		t.Fatalf("retry: %v", got)
	}
	// It stays on the relay, which works, and probes quickly again.
	if len(pt.rec.calls) != 0 {
		t.Fatalf("calls %q", pt.rec.calls)
	}
	if got := pt.probed(); len(got) != 1 {
		t.Fatalf("no probe: %v", got)
	}
	pt.now = pt.now.Add(ProbeEvery)
	if got := pt.probed(); len(got) != 1 {
		t.Fatalf("no quick probe: %v", got)
	}
}

// A relayed node that rotates its key stays relayed under the new key: it
// is still behind the same NAT (ADR-0035), so it probes only later.
func TestRotatedPeerStaysRelayed(t *testing.T) {
	pt := newPathTest(t)
	pt.apply(pt.a)
	rotated, rh := peer(t, "a", "100.80.0.2", "192.0.2.1:51820")
	rotated.NodeID = pt.a.NodeID
	if calls := pt.apply(rotated); !strings.Contains(calls, "public_key="+rh+"\nendpoint=relay:000000000000000a\n") {
		t.Fatalf("rotated peer not relayed: %q", calls)
	}
	if got := pt.probed(); len(got) != 0 {
		t.Fatalf("rotated peer probes at once: %v", got)
	}
	// A moved node starts on the relay too, probing at once.
	moved, mh := peer(t, "a", "100.80.0.2", "192.0.2.7:51820")
	moved.NodeID = pt.a.NodeID
	if calls := pt.apply(moved); !strings.Contains(calls, "public_key="+mh+"\nendpoint=relay:000000000000000a\n") {
		t.Fatalf("moved peer: %q", calls)
	}
	if got := pt.probed(); len(got) != 1 {
		t.Fatalf("moved peer does not probe: %v", got)
	}
}

// Before the relay is known, or while the server is down, peers start
// directly; relayed peers go back to direct while it is down, and move to
// the relay once it is back (ADR-0045).
func TestCheckPathsWhileRelayDown(t *testing.T) {
	pt := newPathTest(t)
	down := false
	pt.r.RelayDown = func() bool { return down }
	pt.apply(pt.a)
	down = true
	if calls := pt.apply(pt.a, pt.b); !strings.Contains(calls, "endpoint=192.0.2.2:51820\n") {
		t.Fatalf("b put on a relay that is down: %q", calls)
	}
	pt.check(Switch{Hostname: "a"})
	pt.now = pt.now.Add(DirectTimeout + time.Second)
	pt.check()
	down = false
	pt.check(Switch{Hostname: "a", Relayed: true}, Switch{Hostname: "b", Relayed: true})
}

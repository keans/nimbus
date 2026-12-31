package embed

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/keans/nimbus/internal/agent"
	"github.com/keans/nimbus/internal/joincode"
	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/server"
	"github.com/keans/nimbus/internal/server/store"
)

// The agent in an extension: it joins with a join code, hands its
// addresses, routes and DNS to the extension as settings, serves its API
// through provider messages, and leaves the settings to the system when
// it stops.
func TestTunnel(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv, err := server.New(server.Config{Prefix: netip.MustParsePrefix("100.80.0.0/24"), PollTimeout: time.Second,
		OfflineAfter: time.Minute, Logger: slog.New(slog.DiscardHandler), Now: time.Now, SelfSignedTLS: true,
		Domain: "nimbus.internal"}, st)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: srv.Handler()}
	go hs.Serve(tls.NewListener(ln, srv.TLSConfig()))
	defer hs.Close()
	_, key, err := srv.CreateAuthKey(proto.AdminCreateAuthKeyRequest{})
	if err != nil {
		t.Fatal(err)
	}
	code := joincode.Code{Server: "https://" + ln.Addr().String(), Fingerprint: srv.Fingerprint(), AuthKey: key}.String()

	var applied []Settings
	host := NewHost(-1, func(s Settings) error { applied = append(applied, s); return nil })
	var ch *tuntest.ChannelTUN
	host.openTUN = func(int) (tun.Device, error) { ch = tuntest.NewChannelTUN(); return ch.TUN(), nil }
	pc, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	port := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	opts := Options{StateDir: t.TempDir(), JoinCode: code, Hostname: "phone", ListenPort: port}
	tn, err := start(opts, host, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}

	cur := host.Current()
	if len(cur.Addresses) != 1 || cur.Addresses[0].Bits() != 24 || !slices.Contains(cur.Routes, netip.MustParsePrefix("100.80.0.0/24")) ||
		cur.MTU != DefaultMTU {
		t.Fatalf("settings: %+v", cur)
	}
	// Names resolve inside the tunnel, at the network's first address
	// (ADR-0075): the system sends queries there, and the answer comes
	// back through the tunnel.
	dnsIP := netip.MustParseAddr("100.80.0.1")
	deadline := time.Now().Add(5 * time.Second)
	for cur = host.Current(); !slices.Equal(cur.DNSServers, []netip.Addr{dnsIP}); cur = host.Current() {
		if time.Now().After(deadline) {
			t.Fatalf("no DNS settings: %+v", cur)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(cur.MatchDomains) == 0 || cur.MatchDomains[0] != "nimbus.internal" {
		t.Fatalf("match domains: %v", cur.MatchDomains)
	}
	self := netip.AddrPortFrom(cur.Addresses[0].Addr(), 40000)
	ch.Outbound <- udpPacket(nil, self, netip.AddrPortFrom(dnsIP, 53), query(t, "phone.nimbus.internal.", dnsmessage.TypeA))
	select {
	case reply := <-ch.Inbound:
		var p dnsmessage.Parser
		if len(reply) < 28 {
			t.Fatalf("reply: % x", reply)
		}
		p.Start(reply[28:])
		p.SkipAllQuestions()
		a, err := p.Answer()
		if r, ok := a.Body.(*dnsmessage.AResource); err != nil || !ok || netip.AddrFrom4(r.A) != self.Addr() {
			t.Fatalf("answer: %v %v", a.Body, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no DNS answer through the tunnel")
	}

	var resp Response
	json.Unmarshal(tn.API([]byte(`{"method":"GET","path":"`+agent.PathVersion+`"}`)), &resp)
	var v agent.VersionResponse
	if resp.Status != 200 || json.Unmarshal(resp.Body, &v) != nil || !v.Embedded || v.CanForward || v.Role != "root" {
		t.Fatalf("version: %+v %s", resp, resp.Body)
	}
	json.Unmarshal(tn.API([]byte(`{"method":"GET","path":"`+agent.PathStatus+`"}`)), &resp)
	var s agent.Status
	if resp.Status != 200 || json.Unmarshal(resp.Body, &s) != nil || s.Hostname != "phone" || s.OverlayIP != cur.Addresses[0].Addr() {
		t.Fatalf("status: %+v %s", resp, resp.Body)
	}
	json.Unmarshal(tn.API([]byte(`{"method":"PUT","path":"`+agent.PathExitNode+`","body":{"node":"nope"}}`)), &resp)
	if resp.Status != 400 {
		t.Fatalf("unknown exit node: %+v %s", resp, resp.Body)
	}
	if json.Unmarshal(tn.API([]byte(`nonsense`)), &resp); resp.Status != 400 {
		t.Fatalf("malformed request: %+v", resp)
	}

	// The extension stops: the system removes the settings, and would not
	// answer new ones in time.
	// The app's status long-poll is waiting meanwhile: the stop ends it,
	// and neither waits out its 25 seconds.
	polled := make(chan time.Time, 1)
	go func() {
		tn.API([]byte(`{"method":"GET","path":"` + agent.PathStatus + `?since=` + strconv.FormatUint(s.Revision, 10) + `&wait=25s"}`))
		polled <- time.Now()
	}()
	// And the extension waits for the agent's end all along, as
	// nimbus_wait does: the stop must not depend on who sees it first
	// (ADR-0083).
	waited := make(chan error, 1)
	go func() { waited <- tn.Wait() }()
	time.Sleep(100 * time.Millisecond)
	before := host.Current()
	stopAt := time.Now()
	stopped := make(chan error, 1)
	go func() { stopped <- tn.Stop() }()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stop still waiting while another waits for the agent")
	}
	if d := time.Since(stopAt); d > 3*time.Second {
		t.Fatalf("stop took %v", d)
	}
	if err := <-waited; err != nil {
		t.Fatalf("wait after stop: %v", err)
	}
	select {
	case at := <-polled:
		if d := at.Sub(stopAt); d > 3*time.Second {
			t.Fatalf("long-poll ended %v after the stop", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("long-poll still waiting after the stop")
	}
	if last := host.Current(); !equal(last, before) || len(last.Addresses) == 0 {
		t.Fatalf("settings after stop: %+v, want %+v", last, before)
	}

	// Started again without a join code, from the remembered settings,
	// with an exit node that is not there: with --exit-node-required the
	// default routes stay in the tunnel, where no peer takes the traffic
	// (ADR-0056).
	opts.JoinCode, opts.ExitNode, opts.ExitNodeRequired = "", "gw", true
	tn, err = start(opts, host, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for !slices.Contains(host.Current().Routes, netip.MustParsePrefix("0.0.0.0/0")) {
		if time.Now().After(deadline) {
			t.Fatalf("no blocking default route: %+v", host.Current())
		}
		time.Sleep(10 * time.Millisecond)
	}
	json.Unmarshal(tn.API([]byte(`{"method":"GET","path":"`+agent.PathStatus+`"}`)), &resp)
	if s = (agent.Status{}); json.Unmarshal(resp.Body, &s) != nil || s.ExitNode != "gw" || s.ExitNodeActive || !s.ExitNodeBlocked {
		t.Fatalf("status while blocked: %s", resp.Body)
	}
	// Choosing no exit node lifts the block.
	json.Unmarshal(tn.API([]byte(`{"method":"PUT","path":"`+agent.PathExitNode+`","body":{"node":""}}`)), &resp)
	if resp.Status != 200 && resp.Status != 204 {
		t.Fatalf("exit node off: %+v %s", resp, resp.Body)
	}
	if r := host.Current().Routes; slices.Contains(r, netip.MustParsePrefix("0.0.0.0/0")) {
		t.Fatalf("still blocked after choosing none: %v", r)
	}
	tn.Stop()

	// Without it, the missing exit node sends traffic out directly.
	opts.ExitNode, opts.ExitNodeRequired = "gw", false
	if tn, err = start(opts, host, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	defer tn.Stop()
	time.Sleep(100 * time.Millisecond)
	if r := host.Current().Routes; slices.Contains(r, netip.MustParsePrefix("0.0.0.0/0")) {
		t.Fatalf("default route without --exit-node-required: %v", r)
	}
}

func TestConfigNeedsJoin(t *testing.T) {
	if _, err := Config(Options{StateDir: t.TempDir()}, nil, slog.New(slog.DiscardHandler)); !errors.Is(err, ErrNotJoined) {
		t.Fatalf("without a join code or settings: %v, want ErrNotJoined", err)
	}
	if _, err := Config(Options{StateDir: t.TempDir(), JoinCode: "nj1-garbage"}, nil, slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("bad join code accepted")
	}
}

func TestHostSettings(t *testing.T) {
	var n int
	h := NewHost(-1, func(Settings) error { n++; return nil })
	addrs := []netip.Prefix{netip.MustParsePrefix("100.80.0.5/16"), netip.MustParsePrefix("fd7a::5/64")}
	h.Configure("", addrs)
	rt, _ := h.StartRoutes("")
	rt.Sync([]netip.Prefix{netip.MustParsePrefix("10.1.0.0/24")}, true, nil)
	rt.Sync([]netip.Prefix{netip.MustParsePrefix("10.1.0.0/24")}, true, nil) // no change: not applied
	_, undo, _ := h.SetDNS("", netip.MustParsePrefix("100.80.0.5/16").Addr(), "nimbus.internal", []string{"80.100.in-addr.arpa"}, false)
	cur := h.Current()
	want := []string{"0.0.0.0/0", "10.1.0.0/24", "100.80.0.0/16", "::/0", "fd7a::/64"}
	var got []string
	for _, r := range cur.Routes {
		got = append(got, r.String())
	}
	if !slices.Equal(got, want) || n != 3 || !slices.Equal(cur.MatchDomains, []string{"nimbus.internal", "80.100.in-addr.arpa"}) {
		t.Fatalf("routes %v (want %v), applied %d times, domains %v", got, want, n, cur.MatchDomains)
	}
	undo()
	if h.Current().DNSServers != nil {
		t.Fatal("DNS settings kept after undo")
	}
	if err := h.NewForward("").Set(netip.Prefix{}, netip.Prefix{}, true, nil); err == nil {
		t.Fatal("an extension cannot forward")
	}
}

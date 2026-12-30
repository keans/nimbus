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
	"testing"
	"time"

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
// through provider messages, and takes the settings back when it stops.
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
	host.openTUN = func(int) (tun.Device, error) { return tuntest.NewChannelTUN().TUN(), nil }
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
	// The DNS server cannot bind the overlay address here, so no DNS
	// settings; in the extension the address is on the utun.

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

	if err := tn.Stop(); err != nil {
		t.Fatal(err)
	}
	if last := host.Current(); len(last.Addresses) != 0 || len(last.Routes) != 0 {
		t.Fatalf("settings after stop: %+v", last)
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
	deadline := time.Now().Add(5 * time.Second)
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

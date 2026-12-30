package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/keans/nimbus/internal/joincode"
	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/regauth"
)

func adminDo(t *testing.T, h http.Handler, method, path string, body, out any) int {
	t.Helper()
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, bytes.NewReader(b)))
	if out != nil {
		json.Unmarshal(rec.Body.Bytes(), out)
	}
	return rec.Code
}

func TestRemoveNode(t *testing.T) {
	s, ts, clk := newTestServer(t)
	admin := s.AdminHandler()
	a, _, _ := register(t, ts.URL, "", "a", clk)
	b, _, _ := register(t, ts.URL, "", "b", clk)

	var nodes []proto.AdminNode
	if code := adminDo(t, admin, "GET", proto.AdminPathNodes, nil, &nodes); code != 200 || len(nodes) != 2 {
		t.Fatalf("list: %d %+v", code, nodes)
	}
	// Remove by hostname.
	if code := adminDo(t, admin, "POST", proto.AdminPathRemove, proto.AdminRemoveRequest{Node: "B"}, nil); code != 200 {
		t.Fatalf("remove: %d", code)
	}
	if _, code := getMap(t, ts.URL, b.NodeToken, 0); code != http.StatusUnauthorized {
		t.Fatalf("removed node's token still works: %d", code)
	}
	m, _ := getMap(t, ts.URL, a.NodeToken, 0)
	if len(m.Peers) != 0 {
		t.Fatalf("removed node still in map: %+v", m.Peers)
	}
	if code := adminDo(t, admin, "POST", proto.AdminPathRemove, proto.AdminRemoveRequest{Node: "b"}, nil); code != 404 {
		t.Fatalf("second remove: %d", code)
	}
	// Address is free again (only removal, no revocation: may rejoin).
	if s.ipam.Reserve(b.OverlayIP) != nil {
		t.Fatal("address not released")
	}
	s.ipam.Release(b.OverlayIP)
}

func TestRemoveWakesLongPollOfRemovedNode(t *testing.T) {
	s, ts, clk := newTestServer(t)
	a, _, _ := register(t, ts.URL, "", "a", clk)
	m0, _ := getMap(t, ts.URL, a.NodeToken, 0)
	done := make(chan int, 1)
	go func() {
		_, code := getMap(t, ts.URL, a.NodeToken, m0.Version)
		done <- code
	}()
	time.Sleep(100 * time.Millisecond)
	s.RemoveNode(a.NodeID, false)
	select {
	case code := <-done:
		if code != http.StatusUnauthorized {
			t.Fatalf("code = %d, want 401", code)
		}
	case <-time.After(time.Second):
		t.Fatal("long-poll not woken")
	}
	// The woken poll must not bring the removed node back as online: the
	// expiry would then look up a node that is gone.
	s.mu.Lock()
	_, online := s.online[a.NodeID]
	s.mu.Unlock()
	if online {
		t.Fatal("removed node tracked as online again")
	}
	clk.Advance(time.Hour)
	s.expire()
}

func TestRevokeBlocksRejoin(t *testing.T) {
	s, ts, clk := newTestServer(t)
	admin := s.AdminHandler()
	k, _ := wgtypes.GeneratePrivateKey()
	if _, code := post(t, ts.URL, signedReq(t, ts.URL, k, "a", clk.Now())); code != 200 {
		t.Fatal(code)
	}
	var resp proto.AdminRemoveResponse
	if code := adminDo(t, admin, "POST", proto.AdminPathRemove,
		proto.AdminRemoveRequest{Node: k.PublicKey().String(), Revoke: true}, &resp); code != 200 {
		t.Fatalf("revoke: %d", code)
	}
	clk.Advance(time.Second)
	if _, code := post(t, ts.URL, signedReq(t, ts.URL, k, "a", clk.Now())); code != http.StatusForbidden {
		t.Fatalf("revoked key rejoined: %d", code)
	}
	// The reusable auth key the node joined with was revoked too: the same
	// machine cannot come back under a fresh WireGuard key.
	if resp.RevokedAuthKey == "" {
		t.Fatal("reusable auth key not revoked with node")
	}
	if _, _, code := register(t, ts.URL, "", "a-new-key", clk); code != http.StatusUnauthorized {
		t.Fatalf("rejoin with fresh key and old auth key: %d", code)
	}

	var revoked []proto.AdminRevocation
	adminDo(t, admin, "GET", proto.AdminPathRevoked, nil, &revoked)
	if len(revoked) != 1 || revoked[0].Hostname != "a" {
		t.Fatalf("revoked list: %+v", revoked)
	}
	if code := adminDo(t, admin, "POST", proto.AdminPathUnrevoke,
		proto.AdminUnrevokeRequest{PublicKey: k.PublicKey().String()}, nil); code != http.StatusNoContent {
		t.Fatalf("unrevoke: %d", code)
	}
	clk.Advance(time.Second)
	fresh := mustCreateKey(t, s, proto.AdminCreateAuthKeyRequest{})
	req := signedReq(t, ts.URL, k, "a", clk.Now())
	req.AuthKey = fresh
	resign(t, ts.URL, k, &req)
	if _, code := post(t, ts.URL, req); code != 200 {
		t.Fatalf("rejoin after unrevoke with new auth key: %d", code)
	}
}

func TestRevokeWithSingleUseKey(t *testing.T) {
	s, ts, clk := newTestServer(t)
	once := mustCreateKey(t, s, proto.AdminCreateAuthKeyRequest{})
	a, _, _ := register(t, ts.URL, once, "a", clk)
	resp, err := s.RemoveNode(a.NodeID, true)
	if err != nil || resp.RevokedAuthKey != "" {
		t.Fatalf("consumed single-use key needs no revocation: %+v %v", resp, err)
	}
}

func TestAuthKeyAdminAPI(t *testing.T) {
	s, _, _ := newTestServer(t)
	admin := s.AdminHandler()
	var created proto.AdminCreateAuthKeyResponse
	code := adminDo(t, admin, "POST", proto.AdminPathAuthKeys,
		proto.AdminCreateAuthKeyRequest{Reusable: true, ExpiresIn: time.Hour, Description: "ci"}, &created)
	if code != 200 || !strings.HasPrefix(created.Key, "nk-"+created.ID+"-") || created.State != proto.AuthKeyUsable {
		t.Fatalf("create: %d %+v", code, created)
	}
	if created.JoinCode != "" {
		t.Fatalf("join code without --url: %q", created.JoinCode)
	}
	var list []proto.AdminAuthKey
	adminDo(t, admin, "GET", proto.AdminPathAuthKeys, nil, &list)
	if len(list) != 2 { // plus the one newTestServer created
		t.Fatalf("list: %+v", list)
	}
	raw, _ := json.Marshal(list)
	if strings.Contains(string(raw), created.Key) || strings.Contains(string(raw), "hash") {
		t.Fatal("listing leaks key material")
	}
	var revoked proto.AdminAuthKey
	if code := adminDo(t, admin, "POST", proto.AdminPathAuthKeyRevoke,
		proto.AdminRevokeAuthKeyRequest{ID: created.ID}, &revoked); code != 200 || revoked.State != proto.AuthKeyRevoked {
		t.Fatalf("revoke: %d %+v", code, revoked)
	}
	if code := adminDo(t, admin, "POST", proto.AdminPathAuthKeyRevoke,
		proto.AdminRevokeAuthKeyRequest{ID: "nothere0"}, nil); code != 404 {
		t.Fatalf("revoke unknown: %d", code)
	}
}

func TestEndpointMustBeSourceOrAllowed(t *testing.T) {
	_, ts, clk := newTestServer(t, func(c *Config) {
		c.EndpointAllow = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	})
	k, _ := wgtypes.GeneratePrivateKey()
	try := func(ep string) int {
		req := signedReq(t, ts.URL, k, "a", clk.Now())
		req.Endpoint = ep
		if err := regauth.Sign(k, serverKey(t, ts.URL), &req); err != nil {
			t.Fatal(err)
		}
		clk.Advance(time.Second)
		_, code := post(t, ts.URL, req)
		return code
	}
	for _, ep := range []string{"192.0.2.1:51820", "localhost:51820", "node.example.com:51820"} {
		if code := try(ep); code != http.StatusBadRequest {
			t.Errorf("%s: code = %d, want 400", ep, code)
		}
	}
	if code := try("127.0.0.1:51820"); code != 200 {
		t.Fatalf("own source address rejected: %d", code)
	}
	if code := try("203.0.113.9:51820"); code != 200 {
		t.Fatalf("allowed range rejected: %d", code)
	}
}

func TestClientIP(t *testing.T) {
	s := &Server{cfg: Config{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}}
	cases := []struct {
		remote string
		xff    []string
		want   string
	}{
		{"192.0.2.7:1234", nil, "192.0.2.7"},
		{"192.0.2.7:1234", []string{"198.51.100.1"}, "192.0.2.7"}, // untrusted peer: header ignored
		{"10.0.0.1:1234", nil, "10.0.0.1"},
		{"10.0.0.1:1234", []string{"198.51.100.1"}, "198.51.100.1"},
		{"10.0.0.1:1234", []string{"6.6.6.6, 198.51.100.1"}, "198.51.100.1"},  // forged left entry ignored
		{"10.0.0.1:1234", []string{"198.51.100.1, 10.0.0.2"}, "198.51.100.1"}, // proxy chain
		{"10.0.0.1:1234", []string{"6.6.6.6", "198.51.100.1"}, "198.51.100.1"},
		{"10.0.0.1:1234", []string{"garbage"}, "10.0.0.1"},
		{"[::ffff:10.0.0.1]:1234", []string{"198.51.100.1"}, "198.51.100.1"},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		for _, h := range c.xff {
			r.Header.Add("X-Forwarded-For", h)
		}
		if got := s.clientIP(r).String(); got != c.want {
			t.Errorf("remote=%s xff=%q: got %s, want %s", c.remote, c.xff, got, c.want)
		}
	}
}

func TestRateLimitPerClientBehindProxy(t *testing.T) {
	_, ts, clk := newTestServer(t, func(c *Config) {
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	})
	try := func(client, authKey string) int {
		k, _ := wgtypes.GeneratePrivateKey()
		req := signedReq(t, ts.URL, k, "n", clk.Now())
		req.AuthKey = authKey
		resign(t, ts.URL, k, &req)
		body, _ := json.Marshal(req)
		r, _ := http.NewRequest("POST", ts.URL+proto.PathRegister, bytes.NewReader(body))
		r.Header.Set("X-Forwarded-For", client)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for i := 0; i < 10; i++ {
		try("198.51.100.1", "wrong-auth-key-0123456789")
	}
	if code := try("198.51.100.1", testAuthKey); code != http.StatusTooManyRequests {
		t.Fatalf("attacker not limited: %d", code)
	}
	if code := try("198.51.100.2", testAuthKey); code != 200 {
		t.Fatalf("other client behind same proxy limited: %d", code)
	}
}

func TestCreateAuthKeyReturnsJoinCode(t *testing.T) {
	s, _, _ := newTestServer(t, func(c *Config) { c.PublicURL, c.SelfSignedTLS = "https://coord.example:8443", true })
	fp := s.Fingerprint()
	var created proto.AdminCreateAuthKeyResponse
	if code := adminDo(t, s.AdminHandler(), "POST", proto.AdminPathAuthKeys, proto.AdminCreateAuthKeyRequest{}, &created); code != 200 {
		t.Fatalf("create: %d", code)
	}
	c, err := joincode.Parse(created.JoinCode)
	if err != nil {
		t.Fatal(err)
	}
	if want := (joincode.Code{Server: "https://coord.example:8443", Fingerprint: fp, AuthKey: created.Key}); c != want {
		t.Fatalf("join code %+v, want %+v", c, want)
	}
}

func TestEndpointRejectionExplainsNAT(t *testing.T) {
	s := &Server{}
	client := netip.MustParseAddr("198.51.100.7")
	err := s.checkEndpoint("192.168.1.20:51820", client)
	if err == nil || !strings.Contains(err.Error(), "behind NAT") ||
		!strings.Contains(err.Error(), "--endpoint=198.51.100.7:<port>") ||
		!strings.Contains(err.Error(), "--endpoint-allow=192.168.1.0/24") {
		t.Fatalf("private endpoint: %v", err)
	}
	err = s.checkEndpoint("203.0.113.5:51820", client)
	if err == nil || strings.Contains(err.Error(), "NAT") || !strings.Contains(err.Error(), "--endpoint=198.51.100.7:<port>") {
		t.Fatalf("public endpoint: %v", err)
	}
}

func TestExitNodeNeedsOfferAndApproval(t *testing.T) {
	s, ts, clk := newTestServer(t, func(c *Config) { c.Domain = "nimbus.internal" })
	admin := s.AdminHandler()
	k, _ := wgtypes.GeneratePrivateKey()
	req := signedReq(t, ts.URL, k, "gw", clk.Now())
	req.AdvertiseExit = true
	if err := regauth.Sign(k, serverKey(t, ts.URL), &req); err != nil {
		t.Fatal(err)
	}
	if _, code := post(t, ts.URL, req); code != http.StatusOK {
		t.Fatalf("register gw: %d", code)
	}
	_, _, _ = register(t, ts.URL, "", "c", clk)
	c2, _, _ := register(t, ts.URL, "", "d", clk)
	exitOf := func() (bool, string) {
		m, _ := getMap(t, ts.URL, c2.NodeToken, 0)
		for _, p := range m.Peers {
			if p.Hostname == "gw" {
				return p.ExitNode, m.Domain
			}
		}
		t.Fatal("gw not in map")
		return false, ""
	}
	if on, domain := exitOf(); on || domain != "nimbus.internal" {
		t.Fatalf("before approval: exit %v, domain %q", on, domain)
	}
	var n proto.AdminNode
	if code := adminDo(t, admin, "POST", proto.AdminPathExit, proto.AdminExitRequest{Node: "gw", Approve: true}, &n); code != http.StatusOK {
		t.Fatalf("approve: %d", code)
	}
	if !n.AdvertiseExit || !n.ExitApproved {
		t.Fatalf("approve: %+v", n)
	}
	if on, _ := exitOf(); !on {
		t.Fatal("approved exit node not marked in the map")
	}
	// A node approved without offering itself is no exit node.
	adminDo(t, admin, "POST", proto.AdminPathExit, proto.AdminExitRequest{Node: "c", Approve: true}, nil)
	m, _ := getMap(t, ts.URL, c2.NodeToken, 0)
	for _, p := range m.Peers {
		if p.Hostname == "c" && p.ExitNode {
			t.Fatal("c is an exit node without offering itself")
		}
	}
	adminDo(t, admin, "POST", proto.AdminPathExit, proto.AdminExitRequest{Node: "gw", Approve: false}, nil)
	if on, _ := exitOf(); on {
		t.Fatal("exit node still marked after withdrawal")
	}
	if code := adminDo(t, admin, "POST", proto.AdminPathExit, proto.AdminExitRequest{Node: "ghost", Approve: true}, nil); code != http.StatusNotFound {
		t.Fatalf("unknown node: %d", code)
	}
}

func TestSubnetRoutesNeedOfferAndApproval(t *testing.T) {
	s, ts, clk := newTestServer(t)
	admin := s.AdminHandler()
	lan, other := netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("10.9.0.0/16")
	k, _ := wgtypes.GeneratePrivateKey()
	req := signedReq(t, ts.URL, k, "router", clk.Now())
	req.AdvertiseRoutes = []netip.Prefix{lan, other}
	resign(t, ts.URL, k, &req)
	if _, code := post(t, ts.URL, req); code != http.StatusOK {
		t.Fatalf("register: %d", code)
	}
	c, _, _ := register(t, ts.URL, "", "c", clk)
	routesOf := func() []netip.Prefix {
		m, _ := getMap(t, ts.URL, c.NodeToken, 0)
		for _, p := range m.Peers {
			if p.Hostname == "router" {
				return p.Routes
			}
		}
		t.Fatal("router not in map")
		return nil
	}
	if r := routesOf(); len(r) != 0 {
		t.Fatalf("unapproved routes in map: %v", r)
	}
	var n proto.AdminNode
	adminDo(t, admin, "POST", proto.AdminPathRoutes, proto.AdminRoutesRequest{Node: "router", Routes: []netip.Prefix{lan}}, &n)
	if r := routesOf(); len(r) != 1 || r[0] != lan {
		t.Fatalf("after approving one: %v", r)
	}
	adminDo(t, admin, "POST", proto.AdminPathRoutes, proto.AdminRoutesRequest{Node: "router", All: true}, &n)
	if r := routesOf(); len(r) != 2 || len(n.ApprovedRoutes) != 2 {
		t.Fatalf("after approving all: map %v, approved %v", r, n.ApprovedRoutes)
	}
	adminDo(t, admin, "POST", proto.AdminPathRoutes, proto.AdminRoutesRequest{Node: "router"}, nil)
	if r := routesOf(); len(r) != 0 {
		t.Fatalf("after approving none: %v", r)
	}
	bad := proto.AdminRoutesRequest{Node: "router", Routes: []netip.Prefix{netip.MustParsePrefix("100.80.0.0/24")}}
	if code := adminDo(t, admin, "POST", proto.AdminPathRoutes, bad, nil); code != http.StatusBadRequest {
		t.Fatalf("overlay route approved: %d", code)
	}
	req = signedReq(t, ts.URL, k, "router", clk.Now().Add(time.Second))
	req.AdvertiseRoutes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	if _, code := post(t, ts.URL, req); code != http.StatusBadRequest {
		t.Fatalf("default route offered: %d", code)
	}
}

// A node on the server's own host connects over loopback and may
// advertise one of the host's addresses, and only those (ADR-0080).
func TestEndpointFromThisHost(t *testing.T) {
	host := netip.MustParseAddr("159.69.144.16")
	s := &Server{cfg: Config{HostAddrs: func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("127.0.0.1"), host}, nil }}}
	loop := netip.MustParseAddr("127.0.0.1")
	if err := s.checkEndpoint("159.69.144.16:51820", loop); err != nil {
		t.Fatalf("own address from loopback: %v", err)
	}
	if err := s.checkEndpoint("[::ffff:159.69.144.16]:51820", netip.MustParseAddr("::1")); err != nil {
		t.Fatalf("mapped own address from ::1: %v", err)
	}
	if s.checkEndpoint("203.0.113.5:51820", loop) == nil {
		t.Fatal("another host's address accepted from loopback")
	}
	if s.checkEndpoint("159.69.144.16:51820", netip.MustParseAddr("198.51.100.7")) == nil {
		t.Fatal("the server's address accepted from elsewhere")
	}
	s.cfg.HostAddrs = func() ([]netip.Addr, error) { return nil, errors.New("no interfaces") }
	if s.checkEndpoint("159.69.144.16:51820", loop) == nil {
		t.Fatal("accepted without the host's addresses")
	}
	addrs, err := interfaceAddrs()
	if err != nil || !slices.Contains(addrs, loop) {
		t.Fatalf("interface addresses: %v %v", addrs, err)
	}
}

package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/regauth"
	"github.com/keans/nimbus/internal/relay"
	"github.com/keans/nimbus/internal/server/store"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }

// testAuthKey is a reusable managed key created by newTestServer.
var testAuthKey string

func mustCreateKey(t *testing.T, s *Server, req proto.AdminCreateAuthKeyRequest) string {
	t.Helper()
	_, k, err := s.CreateAuthKey(req)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (c *clock) Advance(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

func testConfig(clk *clock) Config {
	return Config{
		Prefix:        netip.MustParsePrefix("100.80.0.0/24"),
		PollTimeout:   2 * time.Second,
		OfflineAfter:  time.Minute,
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:           clk.Now,
		EndpointAllow: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, // clients connect from 127.0.0.1
	}
}

func newTestServer(t *testing.T, opts ...func(*Config)) (*Server, *httptest.Server, *clock) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	cfg := testConfig(clk)
	for _, o := range opts {
		o(&cfg)
	}
	s, err := New(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	testAuthKey = mustCreateKey(t, s, proto.AdminCreateAuthKeyRequest{Reusable: true})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return s, ts, clk
}

func serverKey(t *testing.T, url string) wgtypes.Key {
	t.Helper()
	resp, err := http.Get(url + proto.PathServerKey)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var sk proto.ServerKeyResponse
	json.NewDecoder(resp.Body).Decode(&sk)
	k, err := wgtypes.ParseKey(sk.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// signedReq builds a correctly signed registration for priv at time ts.
func signedReq(t *testing.T, url string, priv wgtypes.Key, host string, ts time.Time) proto.RegisterRequest {
	t.Helper()
	req := proto.RegisterRequest{AuthKey: testAuthKey, PublicKey: priv.PublicKey().String(),
		Hostname: host, Endpoint: "192.0.2.1:51820", Timestamp: ts.UnixMilli()}
	if err := regauth.Sign(priv, serverKey(t, url), &req); err != nil {
		t.Fatal(err)
	}
	return req
}

// resign signs req again after a test changed it: the proof covers every
// field the server acts on (ADR-0067).
func resign(t *testing.T, url string, priv wgtypes.Key, req *proto.RegisterRequest) {
	t.Helper()
	if err := regauth.Sign(priv, serverKey(t, url), req); err != nil {
		t.Fatal(err)
	}
}

func post(t *testing.T, url string, req proto.RegisterRequest) (proto.RegisterResponse, int) {
	t.Helper()
	body, _ := json.Marshal(req)
	resp, err := http.Post(url+proto.PathRegister, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var rr proto.RegisterResponse
	json.NewDecoder(resp.Body).Decode(&rr)
	return rr, resp.StatusCode
}

// register joins a fresh node; authKey overrides the valid key if non-empty.
func register(t *testing.T, url, authKey, host string, clk *clock) (proto.RegisterResponse, string, int) {
	t.Helper()
	k, _ := wgtypes.GeneratePrivateKey()
	req := signedReq(t, url, k, host, clk.Now())
	if authKey != "" {
		req.AuthKey = authKey
		resign(t, url, k, &req)
	}
	rr, code := post(t, url, req)
	return rr, req.PublicKey, code
}

func getMap(t *testing.T, url, token string, since uint64) (proto.NetworkMap, int) {
	t.Helper()
	req, _ := http.NewRequest("GET", fmt.Sprintf("%s%s?since=%d", url, proto.PathMap, since), nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m proto.NetworkMap
	json.NewDecoder(resp.Body).Decode(&m)
	return m, resp.StatusCode
}

func TestRegisterRejectsBadAuthKey(t *testing.T) {
	s, ts, clk := newTestServer(t)
	s.mu.Lock()
	v := s.version
	s.mu.Unlock()
	k, _ := wgtypes.GeneratePrivateKey()
	req := signedReq(t, ts.URL, k, "a", clk.Now())
	req.AuthKey = "wrong-auth-key-0123456789"
	resign(t, ts.URL, k, &req)
	body, _ := json.Marshal(req)
	resp, err := http.Post(ts.URL+proto.PathRegister, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var e proto.Error
	json.NewDecoder(resp.Body).Decode(&e)
	if resp.StatusCode != http.StatusUnauthorized || e.Code != proto.CodeAuthKeyRejected {
		t.Fatalf("code = %d, error = %+v", resp.StatusCode, e)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.version != v {
		t.Fatal("rejected registration bumped the map version")
	}
}

func TestMapRequiresToken(t *testing.T) {
	_, ts, _ := newTestServer(t)
	if _, code := getMap(t, ts.URL, "nope", 0); code != http.StatusUnauthorized {
		t.Fatalf("code = %d", code)
	}
}

func TestRegisterAndMap(t *testing.T) {
	_, ts, clk := newTestServer(t)
	a, _, code := register(t, ts.URL, "", "a", clk)
	if code != 200 {
		t.Fatalf("register a: %d", code)
	}
	b, bpub, _ := register(t, ts.URL, "", "b", clk)
	if a.OverlayIP == b.OverlayIP {
		t.Fatal("duplicate overlay IP")
	}
	m, code := getMap(t, ts.URL, a.NodeToken, 0)
	if code != 200 {
		t.Fatalf("map: %d", code)
	}
	if m.Self.NodeID != a.NodeID || len(m.Peers) != 1 || m.Peers[0].PublicKey != bpub {
		t.Fatalf("unexpected map %+v", m)
	}
	if m.Peers[0].AllowedIPs[0] != netip.PrefixFrom(b.OverlayIP, 32) {
		t.Fatalf("allowed ips %v", m.Peers[0].AllowedIPs)
	}
}

func TestLongPollWakesOnChange(t *testing.T) {
	_, ts, clk := newTestServer(t)
	a, _, _ := register(t, ts.URL, "", "a", clk)
	m0, _ := getMap(t, ts.URL, a.NodeToken, 0)

	done := make(chan proto.NetworkMap, 1)
	go func() {
		m, _ := getMap(t, ts.URL, a.NodeToken, m0.Version)
		done <- m
	}()
	select {
	case <-done:
		t.Fatal("long-poll returned before any change")
	case <-time.After(200 * time.Millisecond):
	}
	register(t, ts.URL, "", "b", clk)
	select {
	case m := <-done:
		if m.Version <= m0.Version || len(m.Peers) != 1 {
			t.Fatalf("unexpected map %+v", m)
		}
	case <-time.After(time.Second):
		t.Fatal("long-poll did not wake")
	}
}

func TestLongPollTimesOutWithSameVersion(t *testing.T) {
	_, ts, clk := newTestServer(t)
	a, _, _ := register(t, ts.URL, "", "a", clk)
	m0, _ := getMap(t, ts.URL, a.NodeToken, 0)
	start := time.Now()
	m1, code := getMap(t, ts.URL, a.NodeToken, m0.Version)
	if code != 200 || m1.Version != m0.Version {
		t.Fatalf("code=%d version=%d want %d", code, m1.Version, m0.Version)
	}
	if time.Since(start) < time.Second {
		t.Fatal("returned too early")
	}
}

func TestReRegisterKeepsIP(t *testing.T) {
	s, ts, clk := newTestServer(t)
	k, _ := wgtypes.GeneratePrivateKey()
	r1, code := post(t, ts.URL, signedReq(t, ts.URL, k, "a", clk.Now()))
	if code != 200 {
		t.Fatalf("first: %d", code)
	}
	clk.Advance(time.Second)
	req := signedReq(t, ts.URL, k, "a", clk.Now())
	req.Endpoint = "192.0.2.9:2"
	regauth.Sign(k, serverKey(t, ts.URL), &req)
	r2, code := post(t, ts.URL, req)
	if code != 200 {
		t.Fatalf("second: %d", code)
	}
	if r1.OverlayIP != r2.OverlayIP || r1.NodeID != r2.NodeID || r2.Hostname != "a" {
		t.Fatalf("identity changed: %+v vs %+v", r1, r2)
	}
	if _, code := getMap(t, ts.URL, r1.NodeToken, 0); code != http.StatusUnauthorized {
		t.Fatalf("old token still valid: %d", code)
	}
	if s.nodes[r2.NodeID].Endpoint != "192.0.2.9:2" {
		t.Fatal("endpoint not updated")
	}
}

func TestRegisterRequiresKeyPossession(t *testing.T) {
	_, ts, clk := newTestServer(t)
	victim, _ := wgtypes.GeneratePrivateKey()
	if _, code := post(t, ts.URL, signedReq(t, ts.URL, victim, "victim", clk.Now())); code != 200 {
		t.Fatalf("victim: %d", code)
	}
	// Attacker knows the auth key and the victim's public key, but not its
	// private key: it signs with its own key.
	attacker, _ := wgtypes.GeneratePrivateKey()
	clk.Advance(time.Second)
	req := signedReq(t, ts.URL, attacker, "victim", clk.Now())
	req.PublicKey = victim.PublicKey().String()
	req.Endpoint = "192.0.2.66:51820" // allowed range, so only the proof can stop it
	if _, code := post(t, ts.URL, req); code != http.StatusUnauthorized {
		t.Fatalf("hijack: code = %d, want 401", code)
	}
	// Unsigned.
	req.Proof = ""
	if _, code := post(t, ts.URL, req); code != http.StatusUnauthorized {
		t.Fatalf("unsigned: code = %d, want 401", code)
	}
}

func TestRegisterRejectsReplay(t *testing.T) {
	_, ts, clk := newTestServer(t)
	k, _ := wgtypes.GeneratePrivateKey()
	req := signedReq(t, ts.URL, k, "a", clk.Now())
	if _, code := post(t, ts.URL, req); code != 200 {
		t.Fatalf("first: %d", code)
	}
	if _, code := post(t, ts.URL, req); code != http.StatusUnauthorized {
		t.Fatalf("replay: code = %d, want 401", code)
	}
	clk.Advance(regauth.MaxSkew + time.Second)
	stale := signedReq(t, ts.URL, k, "a", clk.Now().Add(-regauth.MaxSkew-time.Second))
	if _, code := post(t, ts.URL, stale); code != http.StatusUnauthorized {
		t.Fatalf("stale: code = %d, want 401", code)
	}
}

func TestRegisterValidatesInput(t *testing.T) {
	_, ts, clk := newTestServer(t)
	k, _ := wgtypes.GeneratePrivateKey()
	for _, tc := range []struct{ host, ep string }{
		{"a", ":51820"},                // would break every peer's WireGuard config
		{"a", "0.0.0.0:51820"},         //
		{"a", "192.0.2.1:0"},           //
		{"evil\x1b[2J", "192.0.2.1:1"}, // terminal escape in name
		{"", "192.0.2.1:1"},
	} {
		req := signedReq(t, ts.URL, k, tc.host, clk.Now())
		req.Endpoint = tc.ep
		regauth.Sign(k, serverKey(t, ts.URL), &req)
		if _, code := post(t, ts.URL, req); code != http.StatusBadRequest {
			t.Errorf("host=%q ep=%q: code = %d, want 400", tc.host, tc.ep, code)
		}
		clk.Advance(time.Second)
	}
}

func TestHostnamesAreUnique(t *testing.T) {
	_, ts, clk := newTestServer(t)
	a, _, _ := register(t, ts.URL, "", "web", clk)
	b, _, _ := register(t, ts.URL, "", "web", clk)
	c, _, _ := register(t, ts.URL, "", "WEB", clk)
	if a.Hostname != "web" || b.Hostname != "web-2" || c.Hostname != "WEB-3" {
		t.Fatalf("got %q %q %q", a.Hostname, b.Hostname, c.Hostname)
	}
}

func TestFailedRegistrationsAreRateLimited(t *testing.T) {
	_, ts, clk := newTestServer(t)
	for i := 0; i < 10; i++ {
		if _, _, code := register(t, ts.URL, "wrong-auth-key-0123456789", "a", clk); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, code)
		}
	}
	if _, _, code := register(t, ts.URL, "", "a", clk); code != http.StatusTooManyRequests {
		t.Fatalf("after burst: code = %d, want 429", code)
	}
	clk.Advance(7 * time.Second)
	if _, _, code := register(t, ts.URL, "", "a", clk); code != 200 {
		t.Fatalf("after refill: code = %d, want 200", code)
	}
}

func TestSingleUseAuthKey(t *testing.T) {
	s, ts, clk := newTestServer(t)
	once := mustCreateKey(t, s, proto.AdminCreateAuthKeyRequest{})
	if _, _, code := register(t, ts.URL, once, "a", clk); code != 200 {
		t.Fatalf("first use: %d", code)
	}
	if _, _, code := register(t, ts.URL, once, "b", clk); code != http.StatusUnauthorized {
		t.Fatalf("second use: %d, want 401", code)
	}
}

func TestExpiredAndRevokedAuthKeys(t *testing.T) {
	s, ts, clk := newTestServer(t)
	short := mustCreateKey(t, s, proto.AdminCreateAuthKeyRequest{Reusable: true, ExpiresIn: time.Minute})
	clk.Advance(time.Minute)
	if _, _, code := register(t, ts.URL, short, "a", clk); code != http.StatusUnauthorized {
		t.Fatalf("expired: %d", code)
	}
	info, k, err := s.CreateAuthKey(proto.AdminCreateAuthKeyRequest{Reusable: true})
	if err != nil {
		t.Fatal(err)
	}
	id := info.ID
	if _, err := s.RevokeAuthKey(id); err != nil {
		t.Fatal(err)
	}
	if _, _, code := register(t, ts.URL, k, "a", clk); code != http.StatusUnauthorized {
		t.Fatalf("revoked: %d", code)
	}
	// Right id, wrong secret.
	forged := "nk-" + id + "-" + strings.Repeat("0", 48)
	if _, _, code := register(t, ts.URL, forged, "a", clk); code != http.StatusUnauthorized {
		t.Fatalf("forged secret: %d", code)
	}
}

func TestKnownNodeReRegistersWithoutAuthKey(t *testing.T) {
	s, ts, clk := newTestServer(t)
	once := mustCreateKey(t, s, proto.AdminCreateAuthKeyRequest{})
	k, _ := wgtypes.GeneratePrivateKey()
	req := signedReq(t, ts.URL, k, "a", clk.Now())
	req.AuthKey = once
	resign(t, ts.URL, k, &req)
	r1, code := post(t, ts.URL, req)
	if code != 200 {
		t.Fatal(code)
	}
	clk.Advance(time.Second)
	req = signedReq(t, ts.URL, k, "a", clk.Now())
	req.AuthKey = "" // e.g. agent restart after the single-use key was consumed
	resign(t, ts.URL, k, &req)
	r2, code := post(t, ts.URL, req)
	if code != 200 || r2.OverlayIP != r1.OverlayIP {
		t.Fatalf("re-register without key: %d %+v", code, r2)
	}
	// A node the server does not know still needs a key.
	other, _ := wgtypes.GeneratePrivateKey()
	req = signedReq(t, ts.URL, other, "c", clk.Now())
	req.AuthKey = ""
	resign(t, ts.URL, other, &req)
	if _, code := post(t, ts.URL, req); code != http.StatusUnauthorized {
		t.Fatalf("new node without key: %d", code)
	}
}

func TestExpiryRemovesSilentNode(t *testing.T) {
	s, ts, clk := newTestServer(t)
	a, _, _ := register(t, ts.URL, "", "a", clk)
	b, _, _ := register(t, ts.URL, "", "b", clk)

	clk.Advance(30 * time.Second)
	getMap(t, ts.URL, a.NodeToken, 0) // a stays alive, b is silent
	clk.Advance(45 * time.Second)
	s.expire()

	m, _ := getMap(t, ts.URL, a.NodeToken, 0)
	if len(m.Peers) != 0 {
		t.Fatalf("silent node still in map: %+v", m.Peers)
	}
	// b comes back
	getMap(t, ts.URL, b.NodeToken, 0)
	m, _ = getMap(t, ts.URL, a.NodeToken, 0)
	if len(m.Peers) != 1 {
		t.Fatalf("returning node not in map: %+v", m.Peers)
	}
}

func TestStatePersistsAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	clk := &clock{t: time.Now()}
	cfg := testConfig(clk)
	st, _ := store.Open(filepath.Join(dir, "db"))
	s1, _ := New(cfg, st)
	testAuthKey = mustCreateKey(t, s1, proto.AdminCreateAuthKeyRequest{Reusable: true})
	ts := httptest.NewServer(s1.Handler())
	a, _, _ := register(t, ts.URL, "", "a", clk)
	v1 := s1.version
	ts.Close()
	st.Close()

	st, _ = store.Open(filepath.Join(dir, "db"))
	defer st.Close()
	s2, err := New(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	if s2.version <= v1 {
		t.Fatalf("map version went from %d to %d across a restart", v1, s2.version)
	}
	ts = httptest.NewServer(s2.Handler())
	defer ts.Close()
	m, code := getMap(t, ts.URL, a.NodeToken, 0)
	if code != 200 || m.Self.AllowedIPs[0].Addr() != a.OverlayIP {
		t.Fatalf("code=%d map=%+v", code, m)
	}
	b, _, _ := register(t, ts.URL, "", "b", clk)
	if b.OverlayIP == a.OverlayIP {
		t.Fatal("IP reused after restart")
	}
}

func TestLocalEndpoint(t *testing.T) {
	_, ts, clk := newTestServer(t)
	try := func(local string, public ...string) (proto.RegisterResponse, int) {
		k, _ := wgtypes.GeneratePrivateKey()
		req := signedReq(t, ts.URL, k, "n", clk.Now())
		req.LocalEndpoint = local
		if len(public) > 0 {
			req.Endpoint = public[0]
		}
		if err := regauth.Sign(k, serverKey(t, ts.URL), &req); err != nil {
			t.Fatal(err)
		}
		clk.Advance(time.Second)
		return post(t, ts.URL, req)
	}
	for _, bad := range []string{"203.0.113.9:51820", "lan.example:51820", "10.0.0.1", "10.0.0.1:0"} {
		if _, code := try(bad); code != http.StatusBadRequest {
			t.Errorf("local endpoint %q: code %d, want 400", bad, code)
		}
	}
	a, code := try("192.168.1.10:51820")
	if code != 200 {
		t.Fatalf("private local endpoint refused: %d", code)
	}
	local := func(token string) string {
		t.Helper()
		m, _ := getMap(t, ts.URL, token, 0)
		for _, p := range m.Peers {
			if p.NodeID == a.NodeID {
				return p.LocalEndpoint
			}
		}
		t.Fatal("node missing from the map")
		return ""
	}
	b, _ := try("")
	if got := local(b.NodeToken); got != "192.168.1.10:51820" {
		t.Fatalf("peer behind the same address: local endpoint %q", got)
	}
	// A peer elsewhere does not learn the LAN address (ADR-0071).
	c, code := try("", "192.0.2.2:51820")
	if code != 200 {
		t.Fatalf("register elsewhere: %d", code)
	}
	if got := local(c.NodeToken); got != "" {
		t.Fatalf("peer behind another address sees local endpoint %q", got)
	}
}

func TestServerKeyAnnouncesSTUNPort(t *testing.T) {
	_, ts, _ := newTestServer(t, func(c *Config) { c.STUNPort = 3478 })
	resp, err := http.Get(ts.URL + proto.PathServerKey)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var sk proto.ServerKeyResponse
	json.NewDecoder(resp.Body).Decode(&sk)
	if sk.STUNPort != 3478 || sk.Relay {
		t.Fatalf("stun port %d, relay %v", sk.STUNPort, sk.Relay)
	}
}

func TestRelayServesMembersOnly(t *testing.T) {
	s, ts, clk := newTestServer(t, func(c *Config) { c.STUNPort = 3478; c.Relay = true })
	resp, err := http.Get(ts.URL + proto.PathServerKey)
	if err != nil {
		t.Fatal(err)
	}
	var sk proto.ServerKeyResponse
	json.NewDecoder(resp.Body).Decode(&sk)
	resp.Body.Close()
	if !sk.Relay {
		t.Fatal("relay not announced")
	}

	// Two members say hello from their addresses; a's frame reaches b.
	keys := map[string]wgtypes.Key{}
	ids := map[string]string{}
	for _, h := range []string{"a", "b"} {
		k, _ := wgtypes.GeneratePrivateKey()
		rr, code := post(t, ts.URL, signedReq(t, ts.URL, k, h, clk.Now()))
		if code != http.StatusOK {
			t.Fatalf("register %s: %d", h, code)
		}
		keys[h], ids[h] = k, rr.NodeID
	}
	pcA, pcB := listenUDP(t), listenUDP(t)
	relayPC := listenUDP(t)
	r := s.NewRelay()
	for h, pc := range map[string]net.PacketConn{"a": pcA, "b": pcB} {
		hello, err := relay.Hello(keys[h], serverKey(t, ts.URL), clk.Now())
		if err != nil {
			t.Fatal(err)
		}
		r.Handle(relayPC, hello, pc.LocalAddr().(*net.UDPAddr).AddrPort())
	}
	bID, _ := relay.ParseID(ids["b"])
	send := func() bool {
		r.Handle(relayPC, relay.AppendData(nil, relay.TypeSend, bID, []byte("wg")), pcA.LocalAddr().(*net.UDPAddr).AddrPort())
		pcB.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		buf := make([]byte, 64)
		_, _, err := pcB.ReadFrom(buf)
		return err == nil
	}
	if !send() {
		t.Fatal("frame between members not relayed")
	}
	// Removing b stops the relay for it at once.
	if _, err := s.RemoveNode(ids["b"], false); err != nil {
		t.Fatal(err)
	}
	if send() {
		t.Fatal("frame relayed to a removed node")
	}
}

func listenUDP(t *testing.T) net.PacketConn {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	return pc
}

func TestIPv6Overlay(t *testing.T) {
	p6 := netip.MustParsePrefix("fd7a:1b2c:3d4e::/64")
	_, ts, clk := newTestServer(t, func(c *Config) { c.Prefix6 = p6 })
	a, _, code := register(t, ts.URL, "", "a", clk)
	if code != http.StatusOK {
		t.Fatalf("register: %d", code)
	}
	if err := proto.ValidateRegistration(&a); err != nil || a.Prefix6 != p6 {
		t.Fatalf("registration %+v: %v", a, err)
	}
	b, _, _ := register(t, ts.URL, "", "b", clk)
	m, _ := getMap(t, ts.URL, a.NodeToken, 0)
	if len(m.Peers) != 1 || !slices.Equal(m.Peers[0].AllowedIPs, []netip.Prefix{
		netip.PrefixFrom(b.OverlayIP, 32), netip.PrefixFrom(b.OverlayIP6, 128),
	}) {
		t.Fatalf("peers %+v", m.Peers)
	}
	if b.OverlayIP6.As16()[15] != b.OverlayIP.As4()[3] {
		t.Fatalf("%s does not match %s", b.OverlayIP6, b.OverlayIP)
	}

	// Off by default.
	_, ts4, clk4 := newTestServer(t)
	c, _, _ := register(t, ts4.URL, "", "c", clk4)
	if c.OverlayIP6.IsValid() || c.Prefix6.IsValid() {
		t.Fatalf("IPv6 without --cidr6: %+v", c)
	}
}

func TestIPv6OverlayRejectsBadPrefixes(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, p := range []string{"2001:db8::/64", "fd7a:1b2c:3d4e::/120", "fd00::/8"} {
		cfg := testConfig(&clock{t: time.Unix(1_700_000_000, 0)})
		cfg.Prefix = netip.MustParsePrefix("100.80.0.0/16") // more hosts than a /120 holds
		cfg.Prefix6 = netip.MustParsePrefix(p)
		if _, err := New(cfg, st); err == nil {
			t.Errorf("--cidr6 %s accepted", p)
		}
	}
}

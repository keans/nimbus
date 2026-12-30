package server

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/relay"
)

// One address gets at most max connections; closing one frees its slot,
// and exempt addresses are not counted (ADR-0066).
func TestLimitPerIP(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := LimitPerIP(inner, 2, nil, nil)
	defer ln.Close()
	accepted := make(chan net.Conn, 10)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	dial := func() net.Conn {
		t.Helper()
		c, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	// closed reports whether the server closed c.
	closed := func(c net.Conn) bool {
		_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		_, err := c.Read(make([]byte, 1))
		ne, ok := err.(net.Error)
		return !(ok && ne.Timeout())
	}
	a, b := dial(), dial()
	defer a.Close()
	defer b.Close()
	sa, sb := <-accepted, <-accepted
	over := dial()
	defer over.Close()
	if !closed(over) {
		t.Fatal("third connection from one address kept open")
	}
	if closed(a) || closed(b) {
		t.Fatal("connections within the limit closed")
	}
	_ = sa.Close()
	_ = sa.Close() // a second Close must not free another slot
	c := dial()
	defer c.Close()
	sc := <-accepted
	defer sc.Close()
	defer sb.Close()
	if closed(c) {
		t.Fatal("connection after one closed refused")
	}
	if d := dial(); !closed(d) {
		t.Fatal("double Close freed two slots")
	}

	// Exempt addresses, such as trusted proxies, are not limited.
	inner2, _ := net.Listen("tcp", "127.0.0.1:0")
	ln2 := LimitPerIP(inner2, 1, []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, nil)
	defer ln2.Close()
	go func() {
		for {
			if _, err := ln2.Accept(); err != nil {
				return
			}
		}
	}()
	for range 3 {
		c, err := net.Dial("tcp", inner2.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if closed(c) {
			t.Fatal("exempt address limited")
		}
	}
	if LimitPerIP(inner2, 0, nil, nil) != inner2 {
		t.Fatal("0 should mean no limit")
	}
}

// Map polls with unknown tokens count against the same per-address
// budget as failed registrations (ADR-0066). Valid tokens and known keys
// still get through, so one client cannot lock out the nodes behind its
// address (ADR-0067).
func TestUnknownTokensAreRateLimited(t *testing.T) {
	_, ts, clk := newTestServer(t)
	k, _ := wgtypes.GeneratePrivateKey()
	rr, code := post(t, ts.URL, signedReq(t, ts.URL, k, "a", clk.Now()))
	if code != http.StatusOK {
		t.Fatal(code)
	}
	for i := range 10 {
		if _, code := getMap(t, ts.URL, "not-a-token", 0); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, code)
		}
	}
	if _, code := getMap(t, ts.URL, "not-a-token", 0); code != http.StatusTooManyRequests {
		t.Fatalf("unknown token after burst: %d, want 429", code)
	}
	if _, code := getMap(t, ts.URL, rr.NodeToken, 0); code != http.StatusOK {
		t.Fatalf("valid token after burst: %d, want 200", code)
	}
	if _, _, code := register(t, ts.URL, "", "b", clk); code != http.StatusTooManyRequests {
		t.Fatalf("new node after burst: %d, want 429", code)
	}
	clk.Advance(time.Millisecond)
	req := signedReq(t, ts.URL, k, "a", clk.Now())
	req.AuthKey = "" // a known node re-registers without one
	resign(t, ts.URL, k, &req)
	if _, code := post(t, ts.URL, req); code != http.StatusOK {
		t.Fatalf("known node after burst: %d, want 200", code)
	}
	clk.Advance(7 * time.Second)
	if _, code := getMap(t, ts.URL, "not-a-token", 0); code != http.StatusUnauthorized {
		t.Fatalf("after refill: %d", code)
	}
}

// IPv6 clients are counted by their /64, IPv4 ones by address.
func TestClientKey(t *testing.T) {
	for in, want := range map[string]string{
		"2001:db8:1:2:aaaa::1":    "2001:db8:1:2::",
		"2001:db8:1:2:ffff::ffff": "2001:db8:1:2::",
		"192.0.2.7":               "192.0.2.7",
		"::ffff:192.0.2.7":        "192.0.2.7",
	} {
		if got := clientKey(netip.MustParseAddr(in)); got.String() != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	l := newFailLimiter(1, time.Hour, time.Now)
	l.fail(netip.MustParseAddr("2001:db8:1:2::1"))
	if l.allow(netip.MustParseAddr("2001:db8:1:2::99")) {
		t.Fatal("another address in the same /64 not limited")
	}
	if !l.allow(netip.MustParseAddr("2001:db8:1:3::1")) {
		t.Fatal("another /64 limited")
	}
}

// Relay streams that do not start with a valid hello count as failed
// attempts too (ADR-0066).
func TestBadRelayStreamsAreRateLimited(t *testing.T) {
	s, ts, _ := newTestServer(t, func(c *Config) { c.Relay = true })
	s.NewRelay()
	host := strings.TrimPrefix(ts.URL, "http://")
	open := func() string {
		t.Helper()
		c, err := net.Dial("tcp", host)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", relay.StreamPath, relay.StreamProtocol)
		br := bufio.NewReader(c)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode == http.StatusSwitchingProtocols {
			// A data frame instead of a hello: the server must close.
			_ = relay.WriteFrame(c, relay.AppendData(nil, relay.TypeSend, relay.ID{1}, []byte("x")))
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, err := br.ReadByte(); err == nil {
				t.Fatal("stream without hello answered")
			} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatal("stream without hello kept open")
			}
		}
		return resp.Status
	}
	for i := range 10 {
		if got := open(); !strings.HasPrefix(got, "101") {
			t.Fatalf("stream %d: %s", i, got)
		}
	}
	// The limiter counts after the stream ends, which the server sees
	// just after the client did.
	deadline := time.Now().Add(2 * time.Second)
	for {
		got := open()
		if strings.HasPrefix(got, "429") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after 10 bad streams: %s, want 429", got)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A relay stream is charged before its hello, so one address can have
// only as many waiting as its budget allows (ADR-0067).
func TestPendingRelayStreamsAreLimited(t *testing.T) {
	s, ts, _ := newTestServer(t, func(c *Config) { c.Relay = true })
	s.NewRelay()
	host := strings.TrimPrefix(ts.URL, "http://")
	upgrade := func() (net.Conn, int) {
		t.Helper()
		c, err := net.Dial("tcp", host)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", relay.StreamPath, relay.StreamProtocol)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		return c, resp.StatusCode
	}
	for i := range 10 {
		c, code := upgrade()
		defer c.Close() // waiting for a hello, never sent
		if code != http.StatusSwitchingProtocols {
			t.Fatalf("stream %d: %d", i, code)
		}
	}
	c, code := upgrade()
	c.Close()
	if code != http.StatusTooManyRequests {
		t.Fatalf("11th waiting stream: %d, want 429", code)
	}
}

// Downloads are limited per address: 10 at once, then one a minute
// (ADR-0067).
func TestDownloadsAreLimited(t *testing.T) {
	_, ts, clk := newTestServer(t, func(c *Config) {
		c.PublicURL, c.Downloads = "https://nimbus.example", map[string]string{"linux-amd64": "/bin/sh"}
	})
	get := func() int {
		resp, err := http.Get(ts.URL + proto.PathDownload + "nimbus-linux-amd64")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for i := range 10 {
		if code := get(); code != http.StatusOK {
			t.Fatalf("download %d: %d", i, code)
		}
	}
	if code := get(); code != http.StatusTooManyRequests {
		t.Fatalf("11th download: %d, want 429", code)
	}
	clk.Advance(time.Minute)
	if code := get(); code != http.StatusOK {
		t.Fatalf("after a minute: %d", code)
	}
}

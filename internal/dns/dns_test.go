package dns

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func testServer() *Server {
	s := NewServer(slog.Default())
	s.Set(Config{Domain: "Nimbus.Internal.", Records: Records{
		"laptop": {netip.MustParseAddr("100.80.0.2"), netip.MustParseAddr("fd7a::2")},
		"nas":    {netip.MustParseAddr("100.80.0.3")},
	}, Overlays: []netip.Prefix{netip.MustParsePrefix("100.80.0.0/16"), netip.MustParsePrefix("fd7a::/64")}})
	return s
}

// resolver sends queries to Answer through an in-memory connection, so the
// test runs Go's own DNS client against the server.
func resolver(s *Server) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		c, srv := net.Pipe()
		go func() {
			defer srv.Close()
			buf := make([]byte, 1500)
			for {
				n, err := srv.Read(buf)
				if err != nil {
					return
				}
				// net.Pipe is a stream: Go's client frames as for UDP when
				// the conn is a net.PacketConn, as for TCP otherwise.
				q := buf[2:n]
				out := s.Answer(context.Background(), q)
				if out == nil {
					return
				}
				srv.Write(append([]byte{byte(len(out) >> 8), byte(len(out))}, out...))
			}
		}()
		return c, nil
	}}
}

func TestLookup(t *testing.T) {
	r := resolver(testServer())
	ctx := context.Background()
	got, err := r.LookupNetIP(ctx, "ip", "LAPTOP.nimbus.internal")
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(got, func(a, b netip.Addr) int { return a.Compare(b) })
	want := []netip.Addr{netip.MustParseAddr("100.80.0.2"), netip.MustParseAddr("fd7a::2")}
	if !slices.Equal(got, want) {
		t.Errorf("laptop = %v, want %v", got, want)
	}
	got, err = r.LookupNetIP(ctx, "ip6", "nas.nimbus.internal")
	var de *net.DNSError
	if err == nil || !errors.As(err, &de) || !de.IsNotFound {
		t.Errorf("AAAA of an IPv4-only node = %v, %v; want no records", got, err)
	}
	_, err = r.LookupNetIP(ctx, "ip", "ghost.nimbus.internal")
	if !errors.As(err, &de) || !de.IsNotFound {
		t.Errorf("unknown node: err = %v, want not found", err)
	}
}

func TestAnswerCodes(t *testing.T) {
	s := testServer()
	ask := func(name string, typ dnsmessage.Type) dnsmessage.Header {
		t.Helper()
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, RecursionDesired: true})
		b.StartQuestions()
		b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET})
		q, _ := b.Finish()
		var p dnsmessage.Parser
		h, err := p.Start(s.Answer(context.Background(), q))
		if err != nil {
			t.Fatal(err)
		}
		if h.ID != 7 || !h.Response {
			t.Fatalf("bad header %+v", h)
		}
		return h
	}
	if h := ask("example.com.", dnsmessage.TypeA); h.RCode != dnsmessage.RCodeRefused {
		t.Errorf("foreign name: %v, want refused", h.RCode)
	}
	if h := ask("ghost.nimbus.internal.", dnsmessage.TypeA); h.RCode != dnsmessage.RCodeNameError || !h.Authoritative {
		t.Errorf("unknown node: %+v, want authoritative NXDOMAIN", h)
	}
	if h := ask("nimbus.internal.", dnsmessage.TypeA); h.RCode != dnsmessage.RCodeSuccess {
		t.Errorf("domain apex: %v, want success", h.RCode)
	}
	if s.Answer(context.Background(), []byte{1, 2, 3}) != nil {
		t.Error("answered garbage")
	}
}

func TestServe(t *testing.T) {
	s := testServer()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ap, err := s.Serve(ctx, netip.MustParseAddrPort("127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	for _, network := range []string{"udp", "tcp"} {
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, ap.String())
		}}
		c, cancel := context.WithTimeout(ctx, 2*time.Second)
		got, err := r.LookupNetIP(c, "ip4", "nas.nimbus.internal")
		cancel()
		if err != nil || len(got) != 1 || got[0] != netip.MustParseAddr("100.80.0.3") {
			t.Errorf("%s: nas = %v, %v", network, got, err)
		}
	}
}

func TestWriteHosts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts")
	orig := "127.0.0.1\tlocalhost\n10.1.0.10\tnode1"
	os.WriteFile(path, []byte(orig), 0o644)
	r := Records{"nas": {netip.MustParseAddr("100.80.0.3")}, "bad name": {netip.MustParseAddr("100.80.0.9")}}
	for range 2 { // the second write changes nothing
		if err := WriteHosts(path, "nimbus.internal", r); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(path)
	want := orig + "\n" + hostsBegin + "\n100.80.0.3\tnas.nimbus.internal nas\n" + hostsEnd + "\n"
	if string(b) != want {
		t.Errorf("hosts =\n%s\nwant\n%s", b, want)
	}
	if err := WriteHosts(path, "nimbus.internal", nil); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(path)
	if strings.Contains(string(b), "nimbus") || !strings.HasPrefix(string(b), orig) {
		t.Errorf("after removal: %q", b)
	}
}

func TestReverseLookup(t *testing.T) {
	r := resolver(testServer())
	ctx := context.Background()
	for ip, want := range map[string]string{"100.80.0.3": "nas.nimbus.internal.", "fd7a::2": "laptop.nimbus.internal."} {
		names, err := r.LookupAddr(ctx, ip)
		if err != nil || len(names) != 1 || names[0] != want {
			t.Errorf("%s: %v, %v; want %s", ip, names, err, want)
		}
	}
	var de *net.DNSError
	if _, err := r.LookupAddr(ctx, "100.80.0.99"); !errors.As(err, &de) || !de.IsNotFound {
		t.Errorf("unknown overlay address: %v", err)
	}
	if _, err := r.LookupAddr(ctx, "192.0.2.1"); err == nil {
		t.Error("answered a reverse lookup outside the overlay")
	}
}

func TestReverseZones(t *testing.T) {
	for p, want := range map[string]string{
		"100.80.0.0/16":       "80.100.in-addr.arpa",
		"10.0.0.0/8":          "10.in-addr.arpa",
		"100.80.0.0/23":       "0.80.100.in-addr.arpa 1.80.100.in-addr.arpa",
		"fd7a:1b2c:3d4e::/48": "e.4.d.3.c.2.b.1.a.7.d.f.ip6.arpa",
		"fd7a::/63":           "0.0.0.0.0.0.0.0.0.0.0.0.a.7.d.f.ip6.arpa 1.0.0.0.0.0.0.0.0.0.0.0.a.7.d.f.ip6.arpa",
	} {
		if got := strings.Join(ReverseZones(netip.MustParsePrefix(p)), " "); got != want {
			t.Errorf("%s: %q, want %q", p, got, want)
		}
	}
	if n := len(ReverseZones(netip.MustParsePrefix("100.80.0.0/10"))); n != 64 {
		t.Errorf("/10: %d zones, want 64", n)
	}
}

// Names outside the mesh go to the upstream; mesh names never do.
func TestForward(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	up := NewServer(slog.Default())
	up.Set(Config{Domain: "example.com", Records: Records{"www": {netip.MustParseAddr("192.0.2.80")}}})
	upAddr, err := up.Serve(ctx, netip.MustParseAddrPort("127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	s := testServer()
	s.cfg.Upstream = upAddr
	r := resolver(s)
	if got, err := r.LookupNetIP(ctx, "ip4", "www.example.com"); err != nil || len(got) != 1 || got[0] != netip.MustParseAddr("192.0.2.80") {
		t.Errorf("forwarded: %v, %v", got, err)
	}
	if got, err := r.LookupNetIP(ctx, "ip4", "nas.nimbus.internal"); err != nil || len(got) != 1 {
		t.Errorf("mesh name with an upstream: %v, %v", got, err)
	}
	s.cfg.Upstream = netip.MustParseAddrPort("127.0.0.1:1") // nothing listens
	var de *net.DNSError
	if _, err := r.LookupNetIP(ctx, "ip4", "www.example.com"); !errors.As(err, &de) || de.IsNotFound {
		t.Errorf("dead upstream: %v, want a server failure", err)
	}
}

func TestSystemResolver(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolv.conf")
	self := netip.MustParseAddr("100.80.0.2")
	os.WriteFile(path, []byte("# comment\nsearch lan\nnameserver 100.80.0.2\nnameserver 127.0.0.53\nnameserver 9.9.9.9\n"), 0o644)
	if ap, err := SystemResolver(path, self); err != nil || ap != netip.MustParseAddrPort("127.0.0.53:53") {
		t.Errorf("got %v, %v", ap, err)
	}
	os.WriteFile(path, []byte("nameserver 100.80.0.2\n"), 0o644)
	if _, err := SystemResolver(path, self); err == nil {
		t.Error("used its own address as upstream")
	}
}

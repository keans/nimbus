package agent

import (
	"context"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/server"
	"github.com/keans/nimbus/internal/server/store"
)

// A node that shares its NAT and port with an older node moves to the
// port the server suggests and remembers it, unless the user chose the
// port (ADR-0053).
func TestFollowPortSuggestion(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv, err := server.New(server.Config{Prefix: netip.MustParsePrefix("100.80.0.0/24"), Logger: slog.New(slog.DiscardHandler),
		EndpointAllow: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}, st)
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := srv.CreateAuthKey(proto.AdminCreateAuthKeyRequest{Reusable: true})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	join := func(host, local string, fixed bool) (*Agent, int) {
		t.Helper()
		moved := 0
		a, err := newAgent(Config{ServerURL: ts.URL, Insecure: true, StateDir: t.TempDir(), Hostname: host, AuthKey: key,
			Endpoint: "192.0.2.1:51820", ListenPort: 51820, ListenPortFixed: fixed,
			OnListenPort: func(p int) { moved = p }, Logger: slog.New(slog.DiscardHandler)})
		if err != nil {
			t.Fatal(err)
		}
		a.localAddr = netip.MustParseAddrPort(local) // behind the NAT at 192.0.2.1
		a.setLocal()
		if err := a.firstRegister(context.Background()); err != nil {
			t.Fatal(err)
		}
		return a, moved
	}
	if _, moved := join("a", "10.0.0.1:51820", false); moved != 0 {
		t.Fatalf("first node moved to %d", moved)
	}
	b, moved := join("b", "10.0.0.2:51820", false)
	if moved != 51821 || b.cfg.ListenPort != 51821 {
		t.Fatalf("second node: moved to %d, listens on %d, want 51821", moved, b.cfg.ListenPort)
	}
	if _, local := b.endpoints(); local != "10.0.0.2:51821" {
		t.Fatalf("local endpoint %q after the move", local)
	}
	if b.registration().ListenPort != 0 {
		t.Fatalf("server still suggests %d after the move", b.registration().ListenPort)
	}
	c, moved := join("c", "10.0.0.3:51820", true)
	if moved != 0 || c.cfg.ListenPort != 51820 || !c.portWarned {
		t.Fatalf("chosen port: moved to %d, listens on %d, warned %v", moved, c.cfg.ListenPort, c.portWarned)
	}
}

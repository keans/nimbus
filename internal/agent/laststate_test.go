package agent

import (
	"context"
	"errors"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/server"
	"github.com/keans/nimbus/internal/server/store"
)

// A node that has run before comes up from its last map while the server
// is unreachable, and not when the server refuses it (ADR-0045).
func TestOfflineStart(t *testing.T) {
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
	_, authKey, err := srv.CreateAuthKey(proto.AdminCreateAuthKeyRequest{})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	dir := t.TempDir()
	agent := func() *Agent {
		a, err := newAgent(Config{ServerURL: ts.URL, Insecure: true, StateDir: dir, Hostname: "laptop", AuthKey: authKey,
			Endpoint: "192.0.2.1:51820", ListenPort: 51820, Logger: slog.New(slog.DiscardHandler)})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	first := agent()
	if err := first.firstRegister(context.Background()); err != nil {
		t.Fatal(err)
	}
	m := &proto.NetworkMap{Version: 7, Peers: []proto.Peer{{Hostname: "web"}}}
	first.saveLastState(m)
	if fi, err := os.Stat(filepath.Join(dir, LastStateName)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("saved state: %v %v", fi, err)
	}

	// The server goes away.
	ts.Close()
	a := agent()
	err = a.firstRegister(context.Background())
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("register without a server: %v", err)
	}
	last := a.offlineStart(err)
	if last == nil || last.Map.Version != 7 || len(last.Map.Peers) != 1 {
		t.Fatalf("offline start: %+v", last)
	}
	if got, want := a.registration().OverlayIP, first.registration().OverlayIP; got != want {
		t.Fatalf("offline address %v, want %v", got, want)
	}
	if a.serverKey == nil || *a.serverKey != *first.serverKey {
		t.Fatal("server key not restored")
	}

	// Another server, or another key: no offline start.
	b := agent()
	b.cfg.ServerURL = "https://elsewhere.example"
	if b.loadLastState() != nil {
		t.Fatal("state used for another server")
	}
	os.Rename(filepath.Join(dir, "private.key"), filepath.Join(dir, "private.key.old"))
	if agent().loadLastState() != nil {
		t.Fatal("state used for another key")
	}
	os.Rename(filepath.Join(dir, "private.key.old"), filepath.Join(dir, "private.key"))

	// A refusal is no outage: no offline start, and the state is gone.
	if agent().offlineStart(errors.New("server returned 400 Bad Request")) != nil {
		t.Fatal("offline start after a refusal")
	}
	if agent().offlineStart(ErrForbidden) != nil {
		t.Fatal("offline start after a revocation")
	}
	if _, err := os.Stat(filepath.Join(dir, LastStateName)); err == nil {
		t.Fatal("state kept after a revocation")
	}
}

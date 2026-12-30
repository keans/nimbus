package agent

import (
	"context"
	"errors"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keans/nimbus/internal/keys"
	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/server"
	"github.com/keans/nimbus/internal/server/store"
)

// A revoked node comes back with a new auth key: it moves to a new key and
// keeps its name; without a new key it stops with the rejoin command
// (ADR-0043).
func TestRejoinAfterRevocation(t *testing.T) {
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
	newKey := func() string {
		_, k, err := srv.CreateAuthKey(proto.AdminCreateAuthKeyRequest{})
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	dir := t.TempDir()
	join := func(authKey string) error {
		a, err := newAgent(Config{ServerURL: ts.URL, Insecure: true, StateDir: dir, Hostname: "laptop", AuthKey: authKey,
			Endpoint: "192.0.2.1:51820", ListenPort: 51820, Logger: slog.New(slog.DiscardHandler)})
		if err != nil {
			t.Fatal(err)
		}
		return a.firstRegister(context.Background())
	}
	if err := join(newKey()); err != nil {
		t.Fatal(err)
	}
	first, _ := keys.Load(filepath.Join(dir, keys.FileName))
	if _, err := srv.RemoveNode("laptop", true); err != nil {
		t.Fatal(err)
	}

	// Without a new auth key: stop, and say how to rejoin.
	err = join("")
	if !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), "--join=<code>") {
		t.Fatalf("revoked without a new key: %v", err)
	}
	// With an auth key that is refused too, nothing changes.
	info, refused, err := srv.CreateAuthKey(proto.AdminCreateAuthKeyRequest{})
	if err != nil {
		t.Fatal(err)
	}
	srv.RevokeAuthKey(info.ID)
	if err := join(refused); !errors.Is(err, ErrAuthKeyRejected) {
		t.Fatalf("refused auth key: %v", err)
	}
	if k, _ := keys.Load(filepath.Join(dir, keys.FileName)); k != first {
		t.Fatal("key replaced although the rejoin failed")
	}
	if _, err := os.Stat(filepath.Join(dir, keys.FileName+".revoked")); err == nil {
		t.Fatal("revoked key moved although the rejoin failed")
	}
	// With one: a new key, the old one kept, same name.
	if err := join(newKey()); err != nil {
		t.Fatalf("rejoin: %v", err)
	}
	now, _ := keys.Load(filepath.Join(dir, keys.FileName))
	if now == first {
		t.Fatal("still the revoked key")
	}
	if old, err := keys.Load(filepath.Join(dir, keys.FileName+".revoked")); err != nil || old != first {
		t.Fatalf("revoked key not kept: %v", err)
	}
	nodes := srv.ListNodes()
	if len(nodes) != 1 || nodes[0].Hostname != "laptop" || nodes[0].PublicKey != now.PublicKey().String() {
		t.Fatalf("nodes after rejoin: %+v", nodes)
	}
	if _, err := os.Stat(filepath.Join(dir, keys.PendingName)); err == nil {
		t.Fatal("pending key left behind")
	}
}

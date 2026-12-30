package agent

import (
	"context"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/keans/nimbus/internal/keys"
	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/server"
	"github.com/keans/nimbus/internal/server/store"
	"github.com/keans/nimbus/internal/tlspin"
)

// The agent moves to a new key and keeps its id; a rotation interrupted
// before the new key was stored finishes at the next start (ADR-0035).
func TestRotateKey(t *testing.T) {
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
	_, authKey, err := srv.CreateAuthKey(proto.AdminCreateAuthKeyRequest{Reusable: true})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	dir := t.TempDir()
	start := func() *Agent {
		a, err := newAgent(Config{ServerURL: ts.URL, Insecure: true, StateDir: dir, Hostname: "h", AuthKey: authKey,
			Endpoint: "192.0.2.1:51820", ListenPort: 51820, Logger: slog.New(slog.DiscardHandler)})
		if err != nil {
			t.Fatal(err)
		}
		if err := a.register(context.Background()); err != nil {
			t.Fatal(err)
		}
		return a
	}
	onDisk := func() wgtypes.Key {
		k, err := keys.Load(filepath.Join(dir, keys.FileName))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	serverKey := func() string {
		nodes := srv.ListNodes()
		if len(nodes) != 1 {
			t.Fatalf("%d nodes, want 1", len(nodes))
		}
		return nodes[0].PublicKey
	}

	a := start()
	id := a.registration().NodeID
	pub, err := a.RotateKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if pub != onDisk().PublicKey() || serverKey() != pub.String() || a.registration().NodeID != id {
		t.Fatalf("after rotation: agent %s, disk %s, server %s", pub, onDisk().PublicKey(), serverKey())
	}
	if _, err := os.Stat(filepath.Join(dir, keys.PendingName)); !os.IsNotExist(err) {
		t.Fatalf("pending key left behind: %v", err)
	}

	// A rotation cut short: the new key waits, the old one is in use.
	next, _ := wgtypes.GeneratePrivateKey()
	if err := keys.Save(filepath.Join(dir, keys.PendingName), next, false); err != nil {
		t.Fatal(err)
	}
	b := start()
	if b.privateKey() != next || onDisk() != next || serverKey() != next.PublicKey().String() || b.registration().NodeID != id {
		t.Fatalf("pending rotation not finished at start: server has %s", serverKey())
	}
}

// Pins announced by the server replace the agent's and are remembered
// (ADR-0036).
func TestFollowServerPins(t *testing.T) {
	dir := t.TempDir()
	old, next := strings.Repeat("aa", 32), strings.Repeat("bb", 32)
	if err := (Settings{Server: "https://s:8443", ServerFingerprint: old}).Save(dir); err != nil {
		t.Fatal(err)
	}
	a := &Agent{cfg: Config{ServerURL: "https://s:8443", StateDir: dir}, log: slog.New(slog.DiscardHandler), pins: tlspin.NewPins(old)}
	a.followServer(&proto.NetworkMap{ServerPins: []string{next, old}})
	if got := strings.Join(a.pins.List(), ","); got != old+","+next {
		t.Fatalf("pins %s", got)
	}
	s, _ := LoadSettings(dir)
	if s.ServerFingerprint != old+","+next {
		t.Fatalf("remembered %q", s.ServerFingerprint)
	}
	a.followServer(&proto.NetworkMap{ServerPins: []string{"not-a-pin"}})
	if len(a.pins.List()) != 2 {
		t.Fatal("invalid pins adopted")
	}
	a.followServer(&proto.NetworkMap{ServerPins: []string{next}})
	if s, _ := LoadSettings(dir); s.ServerFingerprint != next {
		t.Fatalf("after the switch: %q", s.ServerFingerprint)
	}
}

package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestShutdownOverStatusSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "ag") // short: unix socket paths are limited
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithCancel(context.Background())
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), shutdown: cancel}
	stop, err := a.serveStatus(filepath.Join(dir, SocketName))
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if err := Shutdown(context.Background(), filepath.Join(dir, SocketName)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("agent context not cancelled")
	}
}

func TestSettingsRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if s, err := LoadSettings(dir); err != nil || s != (Settings{}) {
		t.Fatalf("missing file: %+v, %v", s, err)
	}
	want := Settings{Server: "https://x:1", ServerFingerprint: "ab", Hostname: "h", ListenPort: 1}
	if err := want.Save(dir); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, SettingsName))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("settings file mode: %v %v", fi.Mode(), err)
	}
	if got, err := LoadSettings(dir); err != nil || got != want {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestGroupStatusSocketCannotShutDown(t *testing.T) {
	dir, err := os.MkdirTemp("", "ag")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), shutdown: cancel}
	path := filepath.Join(dir, "status.sock")
	stop, err := a.serveGroupStatus(path, os.Getgid())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if err := Shutdown(context.Background(), path); err == nil {
		t.Fatal("shutdown accepted on the group socket")
	}
	if ctx.Err() != nil {
		t.Fatal("agent context cancelled through the group socket")
	}
}

func TestDiscoverUpdatesEndpoints(t *testing.T) {
	k, _ := wgtypes.GeneratePrivateKey()
	a := &Agent{
		cfg:       Config{ServerURL: "https://127.0.0.1:8443"},
		serverKey: &k, stunPort: 3478,
		localAddr: netip.MustParseAddrPort("10.0.0.5:51820"),
		endpoint:  "10.0.0.5:51820",
	}
	pub := netip.MustParseAddrPort("203.0.113.7:40000")
	var asked netip.AddrPort
	query := func(_ context.Context, srv netip.AddrPort) (netip.AddrPort, error) {
		asked = srv
		return pub, nil
	}
	changed, err := a.discover(context.Background(), query)
	if err != nil || !changed {
		t.Fatalf("first discovery: changed=%v err=%v", changed, err)
	}
	if asked != netip.MustParseAddrPort("127.0.0.1:3478") {
		t.Fatalf("asked %v", asked)
	}
	if ep, local := a.endpoints(); ep != "203.0.113.7:40000" || local != "10.0.0.5:51820" {
		t.Fatalf("endpoints %s %s", ep, local)
	}
	if a.publicIP() != pub.Addr() {
		t.Fatalf("public IP %v", a.publicIP())
	}
	if changed, _ := a.discover(context.Background(), query); changed {
		t.Fatal("unchanged mapping reported as change")
	}

	// Not behind NAT: the public address is the local one, no local endpoint.
	pub = netip.MustParseAddrPort("10.0.0.5:51820")
	a.discover(context.Background(), query)
	if ep, local := a.endpoints(); ep != "10.0.0.5:51820" || local != "" {
		t.Fatalf("no NAT: %s %q", ep, local)
	}

	// An explicit --endpoint is never replaced.
	a.cfg.Endpoint, a.endpoint = "198.51.100.1:51820", "198.51.100.1:51820"
	if changed, _ := a.discover(context.Background(), query); changed || a.endpoint != "198.51.100.1:51820" {
		t.Fatal("explicit endpoint replaced")
	}
}

func TestCheckLocalFollowsNetwork(t *testing.T) {
	k, _ := wgtypes.GeneratePrivateKey()
	local := netip.MustParseAddrPort("10.0.0.5:51820")
	var findErr error
	a := &Agent{
		cfg:       Config{ServerURL: "https://127.0.0.1:8443"},
		log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		serverKey: &k, stunPort: 3478,
		localAddr: local, endpoint: "203.0.113.7:40000", local: "10.0.0.5:51820",
		localFn: func(context.Context) (netip.AddrPort, error) { return local, findErr },
	}
	ctx := context.Background()
	if a.checkLocal(ctx) {
		t.Fatal("unchanged network reported as change")
	}
	// Offline: keep everything.
	findErr = errors.New("network unreachable")
	local = netip.AddrPort{}
	if a.checkLocal(ctx) {
		t.Fatal("lost network reported as change")
	}
	// Another network: the local address is the endpoint until STUN answers.
	findErr, local = nil, netip.MustParseAddrPort("192.168.1.9:51820")
	if !a.checkLocal(ctx) {
		t.Fatal("new network not noticed")
	}
	if ep, l := a.endpoints(); ep != "192.168.1.9:51820" || l != "" {
		t.Fatalf("before STUN: %s %q", ep, l)
	}
	query := func(context.Context, netip.AddrPort) (netip.AddrPort, error) {
		return netip.MustParseAddrPort("198.51.100.4:40001"), nil
	}
	if changed, err := a.discover(ctx, query); err != nil || !changed {
		t.Fatalf("discover: %v %v", changed, err)
	}
	if ep, l := a.endpoints(); ep != "198.51.100.4:40001" || l != "192.168.1.9:51820" {
		t.Fatalf("after STUN: %s %q", ep, l)
	}
	// An explicit endpoint stays; the local endpoint still follows.
	a.cfg.Endpoint, a.endpoint = "198.51.100.1:51820", "198.51.100.1:51820"
	local = netip.MustParseAddrPort("10.9.0.2:51820")
	if !a.checkLocal(ctx) {
		t.Fatal("new network not noticed")
	}
	if ep, l := a.endpoints(); ep != "198.51.100.1:51820" || l != "10.9.0.2:51820" {
		t.Fatalf("explicit endpoint: %s %q", ep, l)
	}
}

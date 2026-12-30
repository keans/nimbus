package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/keans/nimbus/internal/netcfg"
	"github.com/keans/nimbus/internal/proto"
)

// fakeForward records what the agent asks it to forward.
type fakeForward struct {
	calls   int
	exit    bool
	routes  []netip.Prefix
	err     error
	warning error
}

func (f *fakeForward) Set(_, _ netip.Prefix, exit bool, routes []netip.Prefix) error {
	f.calls++
	f.exit, f.routes = exit, routes
	return f.err
}
func (f *fakeForward) Stop() error    { return nil }
func (f *fakeForward) Warning() error { return f.warning }

func forwardAgent(t *testing.T, cfg Config) (*Agent, *fakeForward) {
	t.Helper()
	a := namesAgent(t)
	a.cfg, a.log = cfg, slog.New(slog.DiscardHandler)
	fwd := &fakeForward{}
	a.fwd = fwd
	return a, fwd
}

func TestSyncForward(t *testing.T) {
	lan, other := netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("10.0.0.0/8")
	a, fwd := forwardAgent(t, Config{AdvertiseExit: true, AdvertiseRoutes: []netip.Prefix{lan}})

	// Approved as exit node and for the advertised route; a route the
	// server approved that the node does not offer is not forwarded.
	a.syncForward(proto.Peer{ExitNode: true, Routes: []netip.Prefix{lan, other}})
	if fwd.calls != 1 || !fwd.exit || !slices.Equal(fwd.routes, []netip.Prefix{lan}) {
		t.Fatalf("forward %+v", fwd)
	}
	// Nothing changed: the forwarder is left alone.
	a.syncForward(proto.Peer{ExitNode: true, Routes: []netip.Prefix{lan, other}})
	if fwd.calls != 1 {
		t.Fatalf("unchanged approval reapplied: %d calls", fwd.calls)
	}

	// A failure is reported in the status and retried next time.
	fwd.err = errors.New("no iptables")
	a.syncForward(proto.Peer{})
	if a.exitErr != "no iptables" {
		t.Fatalf("exitErr %q", a.exitErr)
	}
	fwd.err, fwd.warning = nil, errors.New("IPv6 not forwarded")
	a.syncForward(proto.Peer{})
	if fwd.calls != 3 || fwd.exit || len(fwd.routes) != 0 {
		t.Fatalf("failed change not retried: %+v", fwd)
	}
	if a.exitErr != "IPv6 not forwarded" {
		t.Fatalf("warning not reported: %q", a.exitErr)
	}

	// Without --advertise-exit an approval does not make an exit node.
	b, bfwd := forwardAgent(t, Config{})
	b.syncForward(proto.Peer{ExitNode: true})
	if bfwd.calls != 0 {
		t.Fatalf("not offered, yet forwarding: %+v", bfwd)
	}
}

func TestSetExitNode(t *testing.T) {
	gw, _ := peer(t, "gw", "100.80.0.2", "192.0.2.1:51820")
	plain, _ := peer(t, "plain", "100.80.0.3", "192.0.2.2:51820")
	gw.ExitNode = true
	a, _ := forwardAgent(t, Config{StateDir: t.TempDir()})
	ctx := context.Background()

	if _, err := a.setExitNode(ctx, "gw"); !errors.Is(err, errNoExit) || !strings.Contains(err.Error(), "no node offers") {
		t.Fatalf("without a map: %v", err)
	}
	a.netmap = &proto.NetworkMap{Peers: []proto.Peer{gw, plain}}
	if _, err := a.setExitNode(ctx, "plain"); !errors.Is(err, errNoExit) || !strings.Contains(err.Error(), "available: gw") {
		t.Fatalf("not an exit node: %v", err)
	}

	// The choice is remembered only when there is a settings file.
	if r, err := a.setExitNode(ctx, "GW"); err != nil || !r.Applied || r.Saved || len(r.Errors) > 0 {
		t.Fatalf("%+v, %v", r, err)
	}
	if p, ok := a.rec.Exit(); !ok || p.Hostname != "gw" || a.exitChoice != "GW" {
		t.Fatalf("exit %v, %v, choice %q", p, ok, a.exitChoice)
	}
	if _, err := os.Stat(filepath.Join(a.cfg.StateDir, SettingsName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("settings file created: %v", err)
	}
	if err := (Settings{}).Save(a.cfg.StateDir); err != nil {
		t.Fatal(err)
	}
	if r, err := a.setExitNode(ctx, ""); err != nil || !r.Applied || !r.Saved {
		t.Fatalf("%+v, %v", r, err)
	}
	if _, ok := a.rec.Exit(); ok {
		t.Fatal("exit node still set after choosing none")
	}
	if r, err := a.setExitNode(ctx, "gw"); err != nil || !r.Saved {
		t.Fatalf("%+v, %v", r, err)
	}
	if s, err := LoadSettings(a.cfg.StateDir); err != nil || s.ExitNode != "gw" {
		t.Fatalf("settings %+v, %v", s, err)
	}
}

// fakeRoutes records the routes the agent installs, with halves as the
// routing table's exit routes. With err it fails as a partial
// installation would; with an error that wraps netcfg.ErrRoutesUnread,
// as an unreadable table would: changing nothing.
type fakeRoutes struct {
	tunnel []netip.Prefix
	halves []netip.Prefix
	err    error
}

func (r *fakeRoutes) Sync(tunnel []netip.Prefix, exit bool, _ []netip.Addr) error {
	if errors.Is(r.err, netcfg.ErrRoutesUnread) {
		return r.err
	}
	r.tunnel = slices.Clone(tunnel)
	if exit {
		r.tunnel = append(r.tunnel, r.halves...)
	}
	return r.err
}
func (r *fakeRoutes) Stop() error { return nil }

var (
	halves4 = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}
	halves6 = []netip.Prefix{netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1")}
)

// exitAgent has chosen the exit node gw, which is in the map if present.
func exitAgent(t *testing.T, present, required bool) (*Agent, *fakeRoutes) {
	t.Helper()
	gw, _ := peer(t, "gw", "100.80.0.2", "192.0.2.1:51820")
	gw.ExitNode = true
	var peers []proto.Peer
	if present {
		peers = append(peers, gw)
	}
	a := namesAgent(t, peers...)
	routes := &fakeRoutes{halves: halves4}
	a.cfg = Config{ExitNodeRequired: required}
	a.log = slog.New(slog.DiscardHandler)
	a.routes, a.exitChoice = routes, "gw"
	a.serverIPsAt = time.Now() // no DNS in refreshRoutes
	a.rec.SetExit("gw")
	if err := a.rec.Apply(peers); err != nil {
		t.Fatal(err)
	}
	return a, routes
}

func (a *Agent) routesStatus() (blocked bool, err string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.exitBlocked.Load(), a.routesErr
}

// The kill switch counts as on only once its routes are in place; a
// failed installation is in the status and retried (ADR-0061).
func TestKillSwitchStatus(t *testing.T) {
	a, routes := exitAgent(t, false, true)
	routes.err = errors.New("add route 128.0.0.0/1: file exists")
	if err := a.syncRoutes(); err == nil {
		t.Fatal("no error from a partial installation")
	}
	if blocked, msg := a.routesStatus(); blocked || !strings.Contains(msg, "128.0.0.0/1") {
		t.Fatalf("partial installation: blocked %v, error %q", blocked, msg)
	}
	if !slices.Equal(routes.tunnel, halves4) {
		t.Fatalf("tried %v", routes.tunnel)
	}
	// The next network check retries and succeeds.
	routes.err = nil
	a.refreshRoutes(context.Background())
	if blocked, msg := a.routesStatus(); !blocked || msg != "" {
		t.Fatalf("after recovery: blocked %v, error %q", blocked, msg)
	}
}

// A routing table that cannot be read leaves the routes as they are; the
// kill switch counts as on only if it was before (ADR-0070).
func TestRoutingTableUnreadable(t *testing.T) {
	ctx := context.Background()
	unread := fmt.Errorf("read routing table: route socket: permission denied: %w", netcfg.ErrRoutesUnread)
	t.Run("at first", func(t *testing.T) {
		a, routes := exitAgent(t, false, true)
		routes.err = unread
		_ = a.syncRoutes()
		if blocked, msg := a.routesStatus(); blocked || len(routes.tunnel) != 0 || !strings.Contains(msg, "permission denied") {
			t.Fatalf("blocked %v, routes %v, error %q", blocked, routes.tunnel, msg)
		}
		routes.err = nil
		a.refreshRoutes(ctx)
		if blocked, msg := a.routesStatus(); !blocked || !slices.Equal(routes.tunnel, halves4) || msg != "" {
			t.Fatalf("not retried: blocked %v, routes %v, error %q", blocked, routes.tunnel, msg)
		}
	})
	t.Run("while blocking", func(t *testing.T) {
		a, routes := exitAgent(t, false, true)
		routes.halves = append(slices.Clone(halves4), halves6...)
		if err := a.syncRoutes(); err != nil {
			t.Fatal(err)
		}
		routes.err = unread
		a.refreshRoutes(ctx)
		blocked, msg := a.routesStatus()
		if !blocked || len(routes.tunnel) != 4 || !strings.Contains(msg, "permission denied") {
			t.Fatalf("routes dropped: blocked %v, routes %v, error %q", blocked, routes.tunnel, msg)
		}
	})
}

// The exit routes follow the host's connectivity without a new map: IPv6
// halves come with an IPv6 default route and go with it (ADR-0061).
func TestExitRoutesFollowConnectivity(t *testing.T) {
	for _, present := range []bool{true, false} {
		a, routes := exitAgent(t, present, true)
		ctx := context.Background()
		for _, step := range []struct {
			name string
			want []netip.Prefix
		}{
			{"IPv4 only", halves4},
			{"dual stack", append(slices.Clone(halves4), halves6...)},
			{"IPv4 only again", halves4},
		} {
			routes.halves = step.want
			a.refreshRoutes(ctx)
			if !slices.Equal(routes.tunnel, step.want) {
				t.Errorf("exit node present %v, %s: routes %v, want %v", present, step.name, routes.tunnel, step.want)
			}
			if blocked, _ := a.routesStatus(); blocked == present || a.exitActive != present {
				t.Errorf("exit node present %v, %s: blocked %v, active %v", present, step.name, blocked, a.exitActive)
			}
		}
	}
}

// setExitNode says what took effect and what was saved (ADR-0061).
func TestSetExitNodeFailures(t *testing.T) {
	ctx := context.Background()
	gw, gwHex := peer(t, "gw", "100.80.0.2", "192.0.2.1:51820")
	gw.ExitNode = true
	setup := func(t *testing.T) (*Agent, *recorder, *fakeRoutes) {
		a, routes := exitAgent(t, true, false)
		rec := &recorder{}
		a.rec = NewReconciler(rec, identity, overlay, selfIP)
		a.netmap = &proto.NetworkMap{Peers: []proto.Peer{gw}}
		a.cfg.StateDir = t.TempDir()
		a.exitChoice = ""
		if err := (Settings{}).Save(a.cfg.StateDir); err != nil {
			t.Fatal(err)
		}
		return a, rec, routes
	}
	check := func(t *testing.T, r ExitResponse, err error, applied, saved bool, msg string) {
		t.Helper()
		if err != nil || r.Applied != applied || r.Saved != saved || len(r.Errors) != 1 || !strings.Contains(r.Errors[0], msg) {
			t.Fatalf("%+v, %v; want applied %v, saved %v, error with %q", r, err, applied, saved, msg)
		}
	}
	t.Run("peers", func(t *testing.T) {
		a, rec, _ := setup(t)
		rec.failOn = gwHex
		r, err := a.setExitNode(ctx, "gw")
		check(t, r, err, false, true, "apply the peers")
	})
	t.Run("routes", func(t *testing.T) {
		a, _, routes := setup(t)
		routes.err = errors.New("add route 0.0.0.0/1: network is unreachable")
		r, err := a.setExitNode(ctx, "gw")
		check(t, r, err, false, true, "network is unreachable")
	})
	t.Run("settings", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root writes into a read-only directory")
		}
		a, _, _ := setup(t)
		if err := os.Chmod(a.cfg.StateDir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(a.cfg.StateDir, 0o755) })
		r, err := a.setExitNode(ctx, "gw")
		check(t, r, err, true, false, "remember the exit node")
	})
}

func TestExitDNSGuardLifecycle(t *testing.T) {
	gw, _ := peer(t, "gw", "100.80.0.2", "192.0.2.1:51820")
	gw.ExitNode = true
	a, _ := forwardAgent(t, Config{StateDir: t.TempDir()})
	a.cfg.ExitDNSRequired = true
	a.netmap = &proto.NetworkMap{Peers: []proto.Peer{gw}}
	ctx := context.Background()
	denied := errors.New("firewall unavailable")
	a.installDNSGuard = func() (func() error, error) { return nil, denied }
	if _, err := a.setExitNode(ctx, "gw"); !errors.Is(err, denied) || a.exitChoice != "" {
		t.Fatalf("failed guard changed exit: %v %q", err, a.exitChoice)
	}
	installs, removes := 0, 0
	a.installDNSGuard = func() (func() error, error) {
		installs++
		return func() error { removes++; return nil }, nil
	}
	for _, name := range []string{"gw", "gw", ""} {
		if _, err := a.setExitNode(ctx, name); err != nil {
			t.Fatal(err)
		}
		if (name != "") != (a.undoDNSGuard != nil) {
			t.Fatalf("guard for %q", name)
		}
	}
	if installs != 1 || removes != 1 {
		t.Fatalf("install %d remove %d", installs, removes)
	}
}

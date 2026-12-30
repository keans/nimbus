package cli

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keans/nimbus/internal/agent"
	"github.com/keans/nimbus/internal/joincode"
)

func TestNodeFlagsRememberSettings(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	fp := strings.Repeat("ab", 32)
	code := joincode.Code{Server: "https://coord:8443", Fingerprint: fp, AuthKey: "nk-secret"}.String()

	if _, err := (&nodeFlags{StateDir: dir}).config(log); err == nil || !strings.Contains(err.Error(), "--join") {
		t.Fatalf("no server and nothing remembered: %v", err)
	}

	first, err := (&nodeFlags{StateDir: dir, Join: code, Hostname: "box", MTU: 1300}).config(log)
	if err != nil {
		t.Fatal(err)
	}
	if first.ServerURL != "https://coord:8443" || first.ServerFingerprint != fp || first.AuthKey != "nk-secret" ||
		first.ListenPort != agent.DefaultListenPort || first.MTU != 1300 {
		t.Fatalf("first: %+v", first)
	}
	if _, err := os.Stat(filepath.Join(dir, agent.SettingsName)); err == nil {
		t.Fatal("settings saved before registration")
	}
	first.OnRegistered()
	raw, _ := os.ReadFile(filepath.Join(dir, agent.SettingsName))
	if strings.Contains(string(raw), "nk-secret") {
		t.Fatal("auth key remembered")
	}

	// Next start: no flags at all.
	again, err := (&nodeFlags{StateDir: dir}).config(log)
	if err != nil {
		t.Fatal(err)
	}
	if again.ServerURL != first.ServerURL || again.ServerFingerprint != fp || again.AuthKey != "" ||
		again.Hostname != "box" || again.MTU != 1300 {
		t.Fatalf("remembered: %+v", again)
	}

	// A flag overrides the remembered value; another server drops the pin.
	other, err := (&nodeFlags{StateDir: dir, Server: "https://elsewhere", MTU: 1400}).config(log)
	if err != nil {
		t.Fatal(err)
	}
	if other.ServerURL != "https://elsewhere" || other.ServerFingerprint != "" || other.MTU != 1400 || other.Hostname != "box" {
		t.Fatalf("override: %+v", other)
	}
}

func TestNodeFlagsConflicts(t *testing.T) {
	code := joincode.Code{Server: "https://coord", AuthKey: "k"}.String()
	for name, f := range map[string]nodeFlags{
		"join and server":   {Join: code, Server: "https://x"},
		"join and auth key": {Join: code, AuthKey: "k"},
		"bad join code":     {Join: "nj1-xx"},
	} {
		f.StateDir = t.TempDir()
		if _, err := f.config(slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestStatusGroup(t *testing.T) {
	if gid, err := lookupGroup(""); err != nil || gid != -1 {
		t.Fatalf("empty: %d %v", gid, err)
	}
	if gid, err := lookupGroup("1234"); err != nil || gid != 1234 {
		t.Fatalf("numeric: %d %v", gid, err)
	}
	if _, err := lookupGroup("no-such-group-nimbus"); err == nil {
		t.Fatal("unknown group accepted")
	}

	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg, err := (&nodeFlags{StateDir: dir, Server: "https://x", StatusGroup: "20", StatusSocket: "/tmp/s.sock"}).config(log)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.StatusGID != 20 || cfg.GroupStatusSocket != "/tmp/s.sock" {
		t.Fatalf("config: %+v", cfg)
	}
	cfg.OnRegistered()
	again, err := (&nodeFlags{StateDir: dir, StatusSocket: "/tmp/s.sock"}).config(log)
	if err != nil || again.StatusGID != 20 {
		t.Fatalf("status group not remembered: %+v %v", again, err)
	}
	none, _ := (&nodeFlags{StateDir: t.TempDir(), Server: "https://x", StatusSocket: "/tmp/s.sock"}).config(log)
	if none.GroupStatusSocket != "" {
		t.Fatalf("group socket without --status-group: %q", none.GroupStatusSocket)
	}
}

func TestNodeFlagsExitAndDNS(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	yes, no := true, false
	first, err := (&nodeFlags{StateDir: dir, Server: "https://x", AdvertiseExit: &yes, DNS: &no, ExitNode: "gw", ExitNodeRequired: &yes}).config(log)
	if err != nil {
		t.Fatal(err)
	}
	if !first.AdvertiseExit || first.DNS || first.ExitNode != "gw" || !first.ExitNodeRequired {
		t.Fatalf("first: %+v", first)
	}
	first.OnRegistered()
	again, _ := (&nodeFlags{StateDir: dir}).config(log)
	if !again.AdvertiseExit || again.DNS || again.ExitNode != "gw" || !again.ExitNodeRequired {
		t.Fatalf("remembered: %+v", again)
	}
	off, _ := (&nodeFlags{StateDir: dir, AdvertiseExit: &no, DNS: &yes, ExitNode: "OFF", ExitNodeRequired: &no}).config(log)
	if off.AdvertiseExit || !off.DNS || off.ExitNode != "" || off.ExitNodeRequired {
		t.Fatalf("turned off: %+v", off)
	}
	if fresh, _ := (&nodeFlags{StateDir: t.TempDir(), Server: "https://x"}).config(log); !fresh.DNS || fresh.AdvertiseExit || fresh.ExitNodeRequired {
		t.Fatalf("defaults: %+v", fresh)
	}
}

func TestNodeFlagsAdvertiseRoutes(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	first, err := (&nodeFlags{StateDir: dir, Server: "https://x", AdvertiseRoutes: []string{"192.168.1.0/24", "10.9.0.0/16"}}).config(log)
	if err != nil || len(first.AdvertiseRoutes) != 2 {
		t.Fatalf("first: %v %v", first.AdvertiseRoutes, err)
	}
	first.OnRegistered()
	if again, _ := (&nodeFlags{StateDir: dir}).config(log); len(again.AdvertiseRoutes) != 2 {
		t.Fatalf("not remembered: %v", again.AdvertiseRoutes)
	}
	if none, _ := (&nodeFlags{StateDir: dir, AdvertiseRoutes: []string{"none"}}).config(log); len(none.AdvertiseRoutes) != 0 {
		t.Fatalf("none: %v", none.AdvertiseRoutes)
	}
	if _, err := (&nodeFlags{StateDir: dir, AdvertiseRoutes: []string{"0.0.0.0/0"}}).config(log); err == nil {
		t.Fatal("default route accepted")
	}
}

func TestNodeFlagsMetricsListen(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg, err := (&nodeFlags{StateDir: dir, Server: "https://x", MetricsListen: "127.0.0.1:9586"}).config(log)
	if err != nil || cfg.MetricsListen != "127.0.0.1:9586" {
		t.Fatalf("metrics listen: %q %v", cfg.MetricsListen, err)
	}
	cfg.OnRegistered()
	again, _ := (&nodeFlags{StateDir: dir}).config(log)
	if again.MetricsListen != "127.0.0.1:9586" {
		t.Fatalf("not remembered: %q", again.MetricsListen)
	}
	off, _ := (&nodeFlags{StateDir: dir, MetricsListen: "off"}).config(log)
	if off.MetricsListen != "" {
		t.Fatalf("'off' kept %q", off.MetricsListen)
	}
	off.OnRegistered()
	if later, _ := (&nodeFlags{StateDir: dir}).config(log); later.MetricsListen != "" {
		t.Fatalf("'off' not remembered: %q", later.MetricsListen)
	}
}

func TestExitDNSRequired(t *testing.T) {
	dir := t.TempDir()
	yes, no := true, false
	f := nodeFlags{StateDir: dir, Server: "https://x", ExitDNSRequired: &yes}
	cfg, err := f.config(slog.Default())
	if err != nil || !cfg.ExitDNSRequired {
		t.Fatalf("set: %v", err)
	}
	cfg.OnRegistered()
	f = nodeFlags{StateDir: dir}
	if cfg, err = f.config(slog.Default()); err != nil || !cfg.ExitDNSRequired {
		t.Fatalf("remembered: %v", err)
	}
	f.DNS = &no
	if _, err = f.config(slog.Default()); err == nil {
		t.Fatal("accepted --no-dns with required exit DNS")
	}
	f.ExitDNSRequired = &no
	if cfg, err = f.config(slog.Default()); err != nil || cfg.ExitDNSRequired {
		t.Fatalf("clear: %v", err)
	}
}

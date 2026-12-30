package netcfg

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func useResolvConf(t *testing.T, content string) {
	t.Helper()
	dir := t.TempDir()
	oldConf, oldBackup := resolvConf, resolvConfBackup
	resolvConf, resolvConfBackup = filepath.Join(dir, "resolv.conf"), filepath.Join(dir, "resolv.conf.nimbus-orig")
	t.Cleanup(func() { resolvConf, resolvConfBackup = oldConf, oldBackup })
	if err := os.WriteFile(resolvConf, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestResolvConfTakeOver(t *testing.T) {
	const orig = "nameserver 192.168.1.1\nsearch fritz.box\n"
	server := netip.MustParseAddr("100.80.0.5")

	t.Run("and give back", func(t *testing.T) {
		useResolvConf(t, orig)
		undo, err := takeOverResolvConf(server, "nimbus.internal")
		if err != nil {
			t.Fatal(err)
		}
		got := read(t, resolvConf)
		if !strings.Contains(got, "nameserver 100.80.0.5\n") || !strings.Contains(got, "search nimbus.internal\n") || strings.Contains(got, "192.168.1.1") {
			t.Fatalf("resolv.conf:\n%s", got)
		}
		if err := undo(); err != nil {
			t.Fatal(err)
		}
		if got := read(t, resolvConf); got != orig {
			t.Fatalf("not restored:\n%s", got)
		}
		if _, err := os.Stat(resolvConfBackup); !os.IsNotExist(err) {
			t.Fatalf("backup left: %v", err)
		}
	})

	t.Run("after a crash", func(t *testing.T) {
		useResolvConf(t, orig)
		if _, err := takeOverResolvConf(server, "nimbus.internal"); err != nil {
			t.Fatal(err)
		}
		// The agent died; the next start takes over again, from the
		// original, not from its own file.
		undo, err := takeOverResolvConf(netip.MustParseAddr("100.80.0.6"), "nimbus.internal")
		if err != nil {
			t.Fatal(err)
		}
		if got := read(t, resolvConfBackup); got != orig {
			t.Fatalf("backup is not the original:\n%s", got)
		}
		if err := undo(); err != nil {
			t.Fatal(err)
		}
		if got := read(t, resolvConf); got != orig {
			t.Fatalf("not restored:\n%s", got)
		}
		// A start without an exit node only restores.
		if _, err := takeOverResolvConf(server, "x"); err != nil {
			t.Fatal(err)
		}
		if err := restoreResolvConf(); err != nil || read(t, resolvConf) != orig {
			t.Fatalf("restore: %v\n%s", err, read(t, resolvConf))
		}
	})

	t.Run("rewritten meanwhile", func(t *testing.T) {
		useResolvConf(t, orig)
		undo, err := takeOverResolvConf(server, "nimbus.internal")
		if err != nil {
			t.Fatal(err)
		}
		const dhcp = "nameserver 10.0.0.1\n"
		if err := os.WriteFile(resolvConf, []byte(dhcp), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := undo(); err != nil {
			t.Fatal(err)
		}
		if got := read(t, resolvConf); got != dhcp {
			t.Fatalf("a newer file was overwritten:\n%s", got)
		}
	})
}

// A rewritten resolv.conf is taken over again, and the rewrite becomes the
// original to restore (ADR-0064).
func TestKeepResolvConf(t *testing.T) {
	const orig, dhcp = "nameserver 192.168.1.1\n", "nameserver 10.0.0.1\nsearch hotel.example\n"
	server := netip.MustParseAddr("100.80.0.5")
	keep := func(t *testing.T, want bool) {
		t.Helper()
		if retaken, err := keepResolvConf(server, "nimbus.internal"); retaken != want || err != nil {
			t.Fatalf("keepResolvConf = %v, %v; want %v", retaken, err, want)
		}
	}
	useResolvConf(t, orig)
	keep(t, false) // not taken over yet
	undo, err := takeOverResolvConf(server, "nimbus.internal")
	if err != nil {
		t.Fatal(err)
	}
	keep(t, false) // unchanged
	if err := os.WriteFile(resolvConf, []byte(dhcp), 0o644); err != nil {
		t.Fatal(err)
	}
	keep(t, true) // rewritten
	if got := read(t, resolvConf); !strings.Contains(got, "nameserver 100.80.0.5\n") {
		t.Fatalf("resolv.conf:\n%s", got)
	}
	if err := undo(); err != nil {
		t.Fatal(err)
	}
	if got := read(t, resolvConf); got != dhcp {
		t.Fatalf("restored the older original:\n%s", got)
	}
}

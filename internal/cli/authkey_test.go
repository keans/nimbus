package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadAuthKey(t *testing.T) {
	p := filepath.Join(t.TempDir(), "key")
	os.WriteFile(p, []byte("  nk-0123abcd-0123456789\n"), 0o600)
	got, err := readAuthKey(p)
	if err != nil {
		t.Fatal(err)
	}
	if got != "nk-0123abcd-0123456789" {
		t.Fatalf("got %q", got)
	}
	os.Chmod(p, 0o644)
	if _, err := readAuthKey(p); err == nil {
		t.Fatal("world-readable file accepted")
	}
	os.WriteFile(p+"2", []byte("\n"), 0o600)
	if _, err := readAuthKey(p + "2"); err == nil {
		t.Fatal("empty file accepted")
	}
}

func TestSafe(t *testing.T) {
	if got := safe("ok\x1b[2Jname\n"); got != "ok?[2Jname?" {
		t.Fatalf("got %q", got)
	}
}

package keys

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadOrCreate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", FileName)
	k1, err := LoadOrCreate(p)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("perm = %v, want 0600", fi.Mode().Perm())
	}
	k2, err := LoadOrCreate(p)
	if err != nil {
		t.Fatal(err)
	}
	if k1 != k2 {
		t.Fatal("second load returned a different key")
	}
	if err := Save(p, k1, false); err == nil {
		t.Fatal("Save without force overwrote existing key")
	}
	entries, _ := os.ReadDir(filepath.Dir(p))
	if len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}
}

func TestForceReplacesLoosePermissions(t *testing.T) {
	p := filepath.Join(t.TempDir(), FileName)
	if err := os.WriteFile(p, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	k, _ := Generate()
	if err := Save(p, k, true); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("perm after force = %v, want 0600", fi.Mode().Perm())
	}
}

func TestLoadRejectsInsecureFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, FileName)
	k, _ := Generate()
	Save(p, k, false)
	os.Chmod(p, 0o644)
	if _, err := Load(p); err == nil {
		t.Fatal("world-readable key accepted")
	}
	link := filepath.Join(dir, "link.key")
	os.Chmod(p, 0o600)
	os.Symlink(p, link)
	if _, err := Load(link); err != nil {
		t.Fatalf("symlink to a secure key should load: %v", err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("directory accepted as key")
	}
}

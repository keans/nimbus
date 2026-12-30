package store

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nimbus.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{ID: "a1", PublicKey: "pk", Hostname: "h", Endpoint: "1.2.3.4:51820",
		OverlayIP: netip.MustParseAddr("100.80.0.2"), TokenHash: "x", CreatedAt: time.Now().UTC()}
	err = s.Update(func(tx *Tx) error {
		if err := tx.PutNode(n); err != nil {
			return err
		}
		return tx.SetVersion(42)
	})
	if err != nil {
		t.Fatal(err)
	}
	k1, err := s.ServerKey()
	if err != nil {
		t.Fatal(err)
	}
	s.Close()

	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got, err := s.GetNode("a1")
	if err != nil {
		t.Fatal(err)
	}
	if got.OverlayIP != n.OverlayIP || got.Endpoint != n.Endpoint {
		t.Fatalf("got %+v", got)
	}
	if k2, _ := s.ServerKey(); k2 != k1 {
		t.Fatal("server key not persisted")
	}
	if v, _ := s.Version(); v != 42 {
		t.Fatalf("version = %d", v)
	}
	all, _ := s.ListNodes()
	if len(all) != 1 {
		t.Fatalf("list len = %d", len(all))
	}
	if err := s.Update(func(tx *Tx) error { return tx.DeleteNode("a1") }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetNode("a1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestRevocation(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.Update(func(tx *Tx) error { return tx.PutNode(&Node{ID: "n1", PublicKey: "pk1"}) })
	err = s.Update(func(tx *Tx) error {
		if err := tx.DeleteNode("n1"); err != nil {
			return err
		}
		if err := tx.Revoke(&Revocation{PublicKey: "pk1", NodeID: "n1"}); err != nil {
			return err
		}
		return tx.PutAuthKey(&AuthKey{ID: "k1", Revoked: true})
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetNode("n1"); !errors.Is(err, ErrNotFound) {
		t.Fatal("node not deleted")
	}
	if r, _ := s.IsRevoked("pk1"); !r {
		t.Fatal("not revoked")
	}
	if k, err := s.GetAuthKey("k1"); err != nil || !k.Revoked {
		t.Fatalf("auth key not revoked with node: %+v %v", k, err)
	}
	if l, _ := s.ListRevoked(); len(l) != 1 || l[0].NodeID != "n1" {
		t.Fatalf("list = %+v", l)
	}
	if err := s.Unrevoke("pk1"); err != nil {
		t.Fatal(err)
	}
	if r, _ := s.IsRevoked("pk1"); r {
		t.Fatal("still revoked")
	}
	if err := s.Unrevoke("pk1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second unrevoke: %v", err)
	}
}

func TestAuthKeys(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	k := &AuthKey{ID: "abcd", Hash: "h", Reusable: true}
	if err := s.Update(func(tx *Tx) error { return tx.PutAuthKey(k) }); err != nil {
		t.Fatal(err)
	}
	err = s.Update(func(tx *Tx) error {
		got, err := tx.GetAuthKey("abcd")
		if err != nil {
			return err
		}
		got.Uses++
		if err := tx.PutAuthKey(got); err != nil {
			return err
		}
		return tx.PutNode(&Node{ID: "n1", AuthKeyID: "abcd"})
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.GetAuthKey("abcd")
	if err != nil || got.Uses != 1 {
		t.Fatalf("got %+v %v", got, err)
	}
	if n, _ := s.GetNode("n1"); n.AuthKeyID != "abcd" {
		t.Fatal("node key id not stored")
	}
	// A failing transaction leaves nothing behind.
	boom := errors.New("boom")
	err = s.Update(func(tx *Tx) error {
		if err := tx.DeleteNode("n1"); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if _, err := s.GetNode("n1"); err != nil {
		t.Fatal("rolled-back delete took effect")
	}
	if l, _ := s.ListAuthKeys(); len(l) != 1 {
		t.Fatalf("list = %d", len(l))
	}
	if _, err := s.GetAuthKey("nope"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestTLSKeyPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	a, err := st.TLSKey()
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	if st, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	b, err := st.TLSKey()
	if err != nil {
		t.Fatal(err)
	}
	if !a.Equal(b) {
		t.Fatal("TLS key changed across reopen")
	}
}

func TestBackupInspectRaiseVersion(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ServerKey(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.TLSKey(); err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(tx *Tx) error {
		if err := tx.SetVersion(7); err != nil {
			return err
		}
		return tx.PutNode(&Node{ID: "n1", Hostname: "a"})
	}); err != nil {
		t.Fatal(err)
	}
	// The open database cannot be inspected or copied as a file.
	if _, err := Inspect(filepath.Join(dir, "db")); !errors.Is(err, ErrInUse) {
		t.Fatalf("inspect while open: %v", err)
	}
	f, err := os.Create(filepath.Join(dir, "backup"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Backup(f); err != nil {
		t.Fatal(err)
	}
	f.Close()
	st.Close()

	sum, err := Inspect(filepath.Join(dir, "backup"))
	if err != nil || sum.Nodes != 1 || sum.Version != 7 || sum.TLSKey == nil || sum.NextTLSKey != nil || sum.Policy {
		t.Fatalf("summary %+v, %v", sum, err)
	}
	if err := RaiseVersion(filepath.Join(dir, "backup"), 3); err != nil {
		t.Fatal(err)
	}
	if err := RaiseVersion(filepath.Join(dir, "backup"), 20); err != nil {
		t.Fatal(err)
	}
	if sum, _ := Inspect(filepath.Join(dir, "backup")); sum.Version != 20 {
		t.Fatalf("version %d, want 20", sum.Version)
	}
	if err := os.WriteFile(filepath.Join(dir, "junk"), []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Inspect(filepath.Join(dir, "junk")); err == nil {
		t.Fatal("junk accepted")
	}
}

func TestOpenLocked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := Open(path); !errors.Is(err, ErrInUse) {
		t.Fatalf("second open: %v, want ErrInUse", err)
	}
}

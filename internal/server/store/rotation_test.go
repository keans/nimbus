package store

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func openTemp(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "nimbus.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return s, path
}

func TestRotateServerKey(t *testing.T) {
	s, path := openTemp(t)

	// Nothing pending on a fresh store.
	if r, err := s.Rotation(); err != nil || r.PrevKey != nil || r.NextTLS != nil {
		t.Fatalf("fresh rotation %+v, %v", r, err)
	}
	// There is no key to rotate before the first one exists.
	next, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	until := time.Unix(1_900_000_000, 0).UTC()
	if err := s.Update(func(tx *Tx) error { return tx.RotateServerKey(next, until) }); err == nil {
		t.Fatal("rotated a missing server key")
	}

	old, err := s.ServerKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.RotateServerKey(next, until) }); err != nil {
		t.Fatal(err)
	}
	s.Close()

	// The rotation survives a restart.
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if cur, _ := s.ServerKey(); cur != next {
		t.Fatal("next key is not the current one")
	}
	r, err := s.Rotation()
	if err != nil {
		t.Fatal(err)
	}
	if r.PrevKey == nil || *r.PrevKey != old || !r.PrevUntil.Equal(until) {
		t.Fatalf("rotation %+v, want previous %v until %v", r, old, until)
	}

	// A second rotation replaces the previous key.
	third, _ := wgtypes.GeneratePrivateKey()
	if err := s.Update(func(tx *Tx) error { return tx.RotateServerKey(third, until.Add(time.Hour)) }); err != nil {
		t.Fatal(err)
	}
	if r, _ := s.Rotation(); r.PrevKey == nil || *r.PrevKey != next || !r.PrevUntil.Equal(until.Add(time.Hour)) {
		t.Fatalf("after second rotation %+v", r)
	}

	if err := s.Update(func(tx *Tx) error { return tx.DropPreviousKey() }); err != nil {
		t.Fatal(err)
	}
	if r, _ := s.Rotation(); r.PrevKey != nil || !r.PrevUntil.IsZero() {
		t.Fatalf("after drop %+v", r)
	}
	if cur, _ := s.ServerKey(); cur != third {
		t.Fatal("drop changed the current key")
	}
}

func TestTLSKeyRotation(t *testing.T) {
	s, path := openTemp(t)
	defer func() { s.Close() }()

	cur, err := s.TLSKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.PromoteTLSKey() }); err == nil {
		t.Fatal("promoted without a next key")
	}

	next, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1_900_000_000, 0).UTC()
	if err := s.Update(func(tx *Tx) error { return tx.SetNextTLSKey(next, at) }); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}

	r, err := s.Rotation()
	if err != nil {
		t.Fatal(err)
	}
	if r.NextTLS == nil || !r.NextTLS.Equal(next) || !r.TLSSwitchAt.Equal(at) {
		t.Fatalf("rotation %+v", r)
	}
	if k, _ := s.TLSKey(); !k.Equal(cur) {
		t.Fatal("a pending key replaced the current one early")
	}
	if sum := inspectCopy(t, s); sum.NextTLSKey == nil || !sum.NextTLSKey.Equal(&next.PublicKey) {
		t.Fatalf("inspect does not show the pending key: %+v", sum)
	}

	if err := s.Update(func(tx *Tx) error { return tx.PromoteTLSKey() }); err != nil {
		t.Fatal(err)
	}
	if k, _ := s.TLSKey(); !k.Equal(next) {
		t.Fatal("promote did not make the next key current")
	}
	if r, _ := s.Rotation(); r.NextTLS != nil || !r.TLSSwitchAt.IsZero() {
		t.Fatalf("after promote %+v", r)
	}
}

func TestRotationRejectsCorruptTLSKey(t *testing.T) {
	s, _ := openTemp(t)
	defer s.Close()
	if err := s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketMeta).Put(keyTLSNext, []byte("junk"))
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rotation(); err == nil {
		t.Fatal("corrupt next TLS key accepted")
	}
}

func TestPolicy(t *testing.T) {
	s, path := openTemp(t)
	if p, err := s.Policy(); err != nil || p != nil {
		t.Fatalf("fresh policy %q, %v", p, err)
	}
	raw := []byte(`{"rules":[]}`)
	if err := s.Update(func(tx *Tx) error { return tx.SetPolicy(raw) }); err != nil {
		t.Fatal(err)
	}
	s.Close()
	var err error
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p, err := s.Policy()
	if err != nil || !bytes.Equal(p, raw) {
		t.Fatalf("policy %q, %v", p, err)
	}
	if sum := inspectCopy(t, s); !sum.Policy {
		t.Fatal("inspect does not show the policy")
	}
	// The returned slice is a copy, safe to keep after the transaction.
	p[0] = 'X'
	if again, _ := s.Policy(); !bytes.Equal(again, raw) {
		t.Fatal("Policy returned the database's own memory")
	}
	if err := s.Update(func(tx *Tx) error { return tx.SetPolicy(nil) }); err != nil {
		t.Fatal(err)
	}
	if p, _ := s.Policy(); p != nil {
		t.Fatalf("policy %q after delete", p)
	}
}

func TestBackupFile(t *testing.T) {
	s, path := openTemp(t)
	mustKeys(t, s)
	if err := s.Update(func(tx *Tx) error { return tx.PutNode(&Node{ID: "n1"}) }); err != nil {
		t.Fatal(err)
	}
	// The open database is refused, not copied half-written.
	if _, err := BackupFile(path, &bytes.Buffer{}); !errors.Is(err, ErrInUse) {
		t.Fatalf("backup while open: %v", err)
	}
	s.Close()

	out := filepath.Join(t.TempDir(), "copy.db")
	f, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	n, err := BackupFile(path, f)
	f.Close()
	if err != nil || n == 0 {
		t.Fatalf("backup %d bytes, %v", n, err)
	}
	if sum, err := Inspect(out); err != nil || sum.Nodes != 1 {
		t.Fatalf("copy %+v, %v", sum, err)
	}
	if _, err := BackupFile(filepath.Join(t.TempDir(), "missing"), &bytes.Buffer{}); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
}

// inspectCopy summarizes a backup of the open store s.
func inspectCopy(t *testing.T, s *Store) Summary {
	t.Helper()
	mustKeys(t, s)
	out := filepath.Join(t.TempDir(), "copy.db")
	f, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Backup(f); err != nil {
		t.Fatal(err)
	}
	f.Close()
	sum, err := Inspect(out)
	if err != nil {
		t.Fatal(err)
	}
	return sum
}

// mustKeys creates the server keys, which Inspect requires.
func mustKeys(t *testing.T, s *Store) {
	t.Helper()
	if _, err := s.ServerKey(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TLSKey(); err != nil {
		t.Fatal(err)
	}
}

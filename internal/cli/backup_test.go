package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keans/nimbus/internal/audit"
	"github.com/keans/nimbus/internal/server/store"
)

func TestBackupAndRestoreOffline(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "server.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	st.ServerKey()
	st.TLSKey()
	st.Update(func(tx *store.Tx) error {
		tx.SetVersion(10)
		return tx.PutNode(&store.Node{ID: "n1", Hostname: "a"})
	})
	// While the server has the database open, restore refuses.
	backup := filepath.Join(dir, "backup.db")
	if err := (&RestoreCmd{File: db, DB: db}).Run(nil); err == nil || !strings.Contains(err.Error(), "stop the server") {
		t.Fatalf("restore while in use: %v", err)
	}
	st.Close()

	noSocket := filepath.Join(dir, "admin.sock")
	if err := (&BackupCmd{File: backup, AdminSocket: noSocket, DB: db}).Run(nil); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(backup); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("backup file: %v, %v", fi, err)
	}
	if err := (&BackupCmd{File: backup, AdminSocket: noSocket, DB: db}).Run(nil); err == nil {
		t.Fatal("existing backup overwritten without --force")
	}

	// Changes after the backup: a second node, a newer map version.
	st, _ = store.Open(db)
	st.Update(func(tx *store.Tx) error {
		tx.SetVersion(50)
		return tx.PutNode(&store.Node{ID: "n2", Hostname: "b"})
	})
	st.Close()

	if err := (&RestoreCmd{File: backup, DB: db}).Run(nil); err != nil {
		t.Fatal(err)
	}
	sum, err := store.Inspect(db)
	if err != nil || sum.Nodes != 1 || sum.Version != 51 {
		t.Fatalf("restored: %+v, %v (want 1 node, version 51)", sum, err)
	}
	kept, _ := filepath.Glob(db + ".before-restore-*")
	if len(kept) != 1 {
		t.Fatalf("kept %v", kept)
	}
	if old, err := store.Inspect(kept[0]); err != nil || old.Nodes != 2 {
		t.Fatalf("kept database: %+v, %v", old, err)
	}
	if _, err := os.Stat(db + ".restore-tmp"); err == nil {
		t.Fatal("temporary file left behind")
	}
	if err := (&RestoreCmd{File: filepath.Join(dir, "admin.sock.missing"), DB: db}).Run(nil); err == nil {
		t.Fatal("missing backup accepted")
	}

	// Recorded in the audit log next to the database (ADR-0051).
	raw, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var e audit.Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		if e.Actor.Type != audit.ActorCLI {
			t.Errorf("actor %+v", e.Actor)
		}
		got = append(got, e.Action+":"+e.Result)
	}
	if want := "restore:error backup:ok restore:ok restore:error"; strings.Join(got, " ") != want {
		t.Fatalf("audit log %v, want %s", got, want)
	}
	if err := (&RestoreCmd{File: backup, DB: db, AuditLog: audit.Off}).Run(nil); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(filepath.Join(dir, "audit.log")); len(again) != len(raw) {
		t.Fatal("recorded with --audit-log=off")
	}
}

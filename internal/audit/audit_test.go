package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func read(t *testing.T, path string) []Entry {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []Entry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("line %q: %v", sc.Text(), err)
		}
		out = append(out, e)
	}
	return out
}

func TestLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "audit.log")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	l.Write(Entry{Actor: Actor{Type: ActorSocket}, Action: "nodes.remove", Target: "laptop", Result: ResultOK})
	res, msg := Result(errors.New("no such node"))
	l.Write(Entry{Actor: Local(), Action: "restore", Result: res, Error: msg})
	got := read(t, path)
	if len(got) != 2 || got[0].Action != "nodes.remove" || got[0].Time.IsZero() || got[0].Time.Location().String() != "UTC" {
		t.Fatalf("entries %+v", got)
	}
	if got[1].Result != ResultError || got[1].Error != "no such node" || got[1].Actor.Type != ActorCLI || got[1].Actor.UID == nil {
		t.Fatalf("second entry %+v", got[1])
	}

	var none *Log
	if err := none.Write(Entry{Action: "x"}); err != nil {
		t.Fatal(err)
	}
}

func TestOpenRefusesReadableFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	os.WriteFile(path, nil, 0o644)
	if _, err := Open(path); err == nil {
		t.Fatal("opened a log others can read")
	}
}

func TestResolve(t *testing.T) {
	for flag, want := range map[string]string{"": "/var/lib/nimbus/audit.log", Off: "", "/x/a.log": "/x/a.log"} {
		if got := Resolve(flag, "/var/lib/nimbus/server.db"); got != want {
			t.Errorf("%q: got %q, want %q", flag, got, want)
		}
	}
}

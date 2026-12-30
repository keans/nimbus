package cli

import (
	"strings"
	"testing"

	"github.com/keans/nimbus/internal/agent"
)

func TestDoctorPrepare(t *testing.T) {
	dir := t.TempDir()
	if _, err := (&DoctorCmd{StateDir: dir}).prepare(); err == nil || !strings.Contains(err.Error(), "--join") {
		t.Fatalf("no server known: %v", err)
	}
	d, err := (&DoctorCmd{StateDir: dir, Server: "https://coord.example:8443", ServerFingerprint: strings.Repeat("ab", 32) + "," + strings.Repeat("cd", 32)}).prepare()
	if err != nil || d.Server.Host != "coord.example:8443" || len(d.Pins) != 2 {
		t.Fatalf("flags: %+v, %v", d, err)
	}
	if _, err := (&DoctorCmd{StateDir: dir, Server: "http://coord:80"}).prepare(); err == nil {
		t.Fatal("http without --insecure-http accepted")
	}
}

func TestDoctorPrefersRememberedServer(t *testing.T) {
	dir := t.TempDir()
	pin := strings.Repeat("ab", 32)
	if err := (agent.Settings{Server: "https://remembered:8443", ServerFingerprint: pin}).Save(dir); err != nil {
		t.Fatal(err)
	}
	stale := "nj1-" // a join code left in the environment after the first join is ignored
	d, err := (&DoctorCmd{StateDir: dir, Join: stale}).prepare()
	if err != nil || d.Server.Host != "remembered:8443" || len(d.Pins) != 1 || d.Pins[0] != pin {
		t.Fatalf("remembered: %+v, %v", d, err)
	}
	other := strings.Repeat("cd", 32)
	if d, _ := (&DoctorCmd{StateDir: dir, ServerFingerprint: other}).prepare(); d.Pins[0] != other {
		t.Fatalf("--server-fingerprint did not win: %v", d.Pins)
	}
}

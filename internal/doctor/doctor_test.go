package doctor

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keans/nimbus/internal/agent"
	"github.com/keans/nimbus/internal/server"
	"github.com/keans/nimbus/internal/server/store"
	"github.com/keans/nimbus/internal/stun"
)

// doctorServer runs a real coordination server with its self-signed
// certificate and, if stun, a STUN responder.
func doctorServer(t *testing.T, withSTUN bool) (u *url.URL, pin string) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := server.Config{Prefix: netip.MustParsePrefix("100.80.0.0/24"), PollTimeout: time.Second,
		OfflineAfter: time.Minute, Logger: log, Now: time.Now, SelfSignedTLS: true}
	if withSTUN {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(func() { cancel(); pc.Close() })
		go stun.Serve(ctx, pc, log, nil)
		cfg.STUNPort = pc.LocalAddr().(*net.UDPAddr).Port
	} else {
		// A UDP port nothing answers on.
		pc, _ := net.ListenPacket("udp4", "127.0.0.1:0")
		cfg.STUNPort = pc.LocalAddr().(*net.UDPAddr).Port
		pc.Close()
	}
	srv, err := server.New(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	// Not httptest's StartTLS: it adds its own certificate.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: srv.Handler()}
	go hs.Serve(tls.NewListener(ln, srv.TLSConfig()))
	t.Cleanup(func() { hs.Close() })
	u, _ = url.Parse("https://" + ln.Addr().String())
	return u, srv.Fingerprint()
}

func runDoctor(u *url.URL, pins []string, now func() time.Time) map[string]Check {
	cfg := Config{Server: u, Pins: pins, Now: now, Timeout: 3 * time.Second,
		Status:  func(context.Context) (*agent.Status, error) { return nil, errors.New("no agent") },
		NoAgent: func(error) Check { return Check{Name: "agent", Status: Warn} }}
	out := map[string]Check{}
	for _, c := range Run(context.Background(), cfg) {
		out[c.Name] = c
	}
	return out
}

func TestDoctorHealthyServer(t *testing.T) {
	u, pin := doctorServer(t, true)
	r := runDoctor(u, []string{pin}, time.Now)
	for _, name := range []string{"server address", "server tcp", "server tls", "server api", "clock", "server udp"} {
		if r[name].Status != OK {
			t.Errorf("%s: %+v", name, r[name])
		}
	}
	if !strings.Contains(r["server udp"].Detail, "no NAT") {
		t.Errorf("udp: %s", r["server udp"].Detail)
	}
	if r["agent"].Status != Warn {
		t.Errorf("agent: %+v", r["agent"])
	}
}

func TestDoctorFindsProblems(t *testing.T) {
	u, pin := doctorServer(t, false)

	// A pin the server does not present names the one it does.
	other := strings.Repeat("ab", 32)
	r := runDoctor(u, []string{other}, time.Now)
	if r["server tls"].Status != Fail || !strings.Contains(r["server tls"].Detail, pin) {
		t.Errorf("wrong pin: %+v", r["server tls"])
	}
	if _, ok := r["server api"]; ok {
		t.Error("api checked after a TLS failure")
	}
	// Without a pin, the self-signed certificate is not trusted.
	if r := runDoctor(u, nil, time.Now); r["server tls"].Status != Fail || !strings.Contains(r["server tls"].Hint, pin) {
		t.Errorf("no pin: %+v", r["server tls"])
	}

	// Clock 10 minutes ahead; UDP port silent.
	r = runDoctor(u, []string{pin}, func() time.Time { return time.Now().Add(10 * time.Minute) })
	if r["clock"].Status != Fail {
		t.Errorf("clock: %+v", r["clock"])
	}
	if r["server udp"].Status != Fail {
		t.Errorf("udp: %+v", r["server udp"])
	}

	// Nothing listens.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	closed, _ := url.Parse("https://" + addr)
	if r := runDoctor(closed, []string{pin}, time.Now); r["server tcp"].Status != Fail ||
		!strings.Contains(r["server tcp"].Hint, "nothing listens") {
		t.Errorf("closed port: %+v", r["server tcp"])
	}
}

func TestDoctorAgent(t *testing.T) {
	u, _ := url.Parse("https://127.0.0.1:1")
	now := time.Now()
	status := &agent.Status{Hostname: "laptop", LastError: "revoked", Peers: []agent.PeerStatus{
		{Hostname: "fresh", LastHandshake: now.Add(-time.Minute)},
		{Hostname: "stale\x1b", Relayed: true},
	}}
	checks := Run(context.Background(), Config{Server: u, Now: func() time.Time { return now }, Timeout: time.Second,
		Status: func(context.Context) (*agent.Status, error) { return status, nil }})
	got := map[string]Check{}
	for _, c := range checks {
		got[c.Name] = c
	}
	if got["agent"].Status != Fail || !strings.Contains(got["agent"].Detail, "revoked") {
		t.Errorf("agent: %+v", got["agent"])
	}
	if got["peers"].Status != Warn || !strings.Contains(got["peers"].Detail, "1 of 2") || !strings.Contains(got["peers"].Detail, "stale?") {
		t.Errorf("peers: %+v", got["peers"])
	}
	if got["relay"].Status != OK {
		t.Errorf("relay: %+v", got["relay"])
	}
	if _, ok := got["tun device"]; ok {
		t.Error("tun checked without Platform")
	}
	if !Failed(checks) {
		t.Error("Failed: false")
	}
	// Without Status, no agent checks.
	for _, c := range Run(context.Background(), Config{Server: u, Timeout: time.Second}) {
		if c.Name == "agent" || c.Name == "peers" {
			t.Errorf("agent checked without Status: %+v", c)
		}
	}
}

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/keans/nimbus/internal/proto"
)

func TestCheckServerURL(t *testing.T) {
	cases := []struct {
		url      string
		insecure bool
		ok       bool
	}{
		{"https://coord.example.com:8443", false, true},
		{"http://coord.example.com:8443", false, false},
		{"http://coord.example.com:8443", true, true},
		{"ftp://coord.example.com", true, false},
		{"https://", false, false},
		{"coord.example.com:8443", false, false},
	}
	for _, c := range cases {
		err := CheckServerURL(c.url, c.insecure)
		if (err == nil) != c.ok {
			t.Errorf("%q insecure=%v: err=%v", c.url, c.insecure, err)
		}
	}
}

func TestClientDoesNotFollowRedirects(t *testing.T) {
	leaked := make(chan string, 1)
	evil := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		leaked <- string(b)
	}))
	defer evil.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	_, err := NewClient(srv.URL, nil).Register(context.Background(), proto.RegisterRequest{AuthKey: "top-secret"})
	if err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatalf("want redirect error, got %v", err)
	}
	select {
	case body := <-leaked:
		t.Fatalf("auth key forwarded to redirect target: %s", body)
	default:
	}
}

func TestClientMapsForbidden(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"error":"revoked"}`))
	}))
	defer srv.Close()
	_, err := NewClient(srv.URL, nil).Register(context.Background(), proto.RegisterRequest{})
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("want ErrForbidden, got %v", err)
	}
}

func TestClientMapsAuthKeyRejected(t *testing.T) {
	for _, tc := range []struct {
		body     string
		rejected bool
	}{
		{`{"error":"bad key","code":"` + proto.CodeAuthKeyRejected + `"}`, true},
		{`{"error":"invalid proof"}`, false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(tc.body))
		}))
		_, err := NewClient(srv.URL, nil).Register(context.Background(), proto.RegisterRequest{})
		srv.Close()
		if !errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrAuthKeyRejected) != tc.rejected {
			t.Fatalf("%s: got %v", tc.body, err)
		}
	}
}

func TestRegisterCachesServerKey(t *testing.T) {
	serverPriv, _ := wgtypes.GeneratePrivateKey()
	var keyFetches atomic.Int32
	var refuse atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case proto.PathServerKey:
			keyFetches.Add(1)
			json.NewEncoder(w).Encode(proto.ServerKeyResponse{PublicKey: serverPriv.PublicKey().String()})
		case proto.PathRegister:
			if refuse.Load() {
				w.WriteHeader(http.StatusUnauthorized)
				w.Write([]byte(`{"error":"invalid proof"}`))
				return
			}
			json.NewEncoder(w).Encode(proto.RegisterResponse{NodeID: "n", Hostname: "h", NodeToken: "t",
				OverlayIP: netip.MustParseAddr("100.80.0.2"), Prefix: netip.MustParsePrefix("100.80.0.0/16")})
		}
	}))
	defer srv.Close()
	key, _ := wgtypes.GeneratePrivateKey()
	a := &Agent{cfg: Config{Hostname: "h", Endpoint: "192.0.2.1:51820"}, log: slog.New(slog.DiscardHandler),
		client: NewClient(srv.URL, nil), key: key}
	ctx := context.Background()
	for range 2 {
		if err := a.register(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if n := keyFetches.Load(); n != 1 {
		t.Fatalf("server key fetched %d times for 2 registrations", n)
	}
	refuse.Store(true)
	if err := a.register(ctx); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("want ErrUnauthorized, got %v", err)
	}
	refuse.Store(false)
	if err := a.register(ctx); err != nil {
		t.Fatal(err)
	}
	if n := keyFetches.Load(); n != 2 {
		t.Fatalf("server key not refetched after a refused proof (%d fetches)", n)
	}
}

func TestClientResetUsesNewConnections(t *testing.T) {
	var conns atomic.Int32
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(proto.ServerKeyResponse{PublicKey: wgtypes.Key{}.String()})
	}))
	ts.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	ts.Start()
	defer ts.Close()
	c := NewClient(ts.URL, &http.Client{Transport: NewTransport()})
	for range 2 {
		if _, err := c.ServerKey(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if n := conns.Load(); n != 1 {
		t.Fatalf("%d connections before reset, want 1 (kept alive)", n)
	}
	c.Reset()
	if _, err := c.ServerKey(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := conns.Load(); n != 2 {
		t.Fatalf("%d connections after reset, want 2", n)
	}
}

package unixsock

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestServeAndCall(t *testing.T) {
	// Keep the path short: unix socket paths are limited to ~104 bytes.
	dir, err := os.MkdirTemp("", "us")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "s.sock")
	mux := http.NewServeMux()
	mux.HandleFunc("POST /echo", func(w http.ResponseWriter, r *http.Request) {
		var v map[string]string
		json.NewDecoder(r.Body).Decode(&v)
		json.NewEncoder(w).Encode(v)
	})
	mux.HandleFunc("GET /fail", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"error":"no such node"}`))
	})
	stop, err := Serve(path, mux)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("socket mode = %#o, want 0600", perm)
	}
	var out map[string]string
	if err := Call(context.Background(), path, "POST", "/echo", map[string]string{"a": "b"}, &out); err != nil || out["a"] != "b" {
		t.Fatalf("echo: %v %v", out, err)
	}
	err = Call(context.Background(), path, "GET", "/fail", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "no such node") {
		t.Fatalf("want server message, got %v", err)
	}
	var se *StatusError
	if !errors.As(err, &se) || se.Code != http.StatusNotFound {
		t.Fatalf("want a 404 StatusError, got %#v", err)
	}
	var buf strings.Builder
	if _, err := Download(context.Background(), path, "/fail", &buf); !errors.As(err, &se) || se.Msg != "no such node" {
		t.Fatalf("download: %#v", err)
	}
	if _, err := Download(context.Background(), path, "/missing", &buf); !errors.As(err, &se) || se.Code != http.StatusNotFound ||
		!strings.HasPrefix(se.Msg, "404 Not Found") {
		t.Fatalf("plain-text error: %#v", err)
	}
}

func TestServeGroup(t *testing.T) {
	dir, err := os.MkdirTemp("", "us")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "sub", "s.sock")
	stop, err := ServeGroup(path, http.NewServeMux(), os.Getgid())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o660 {
		t.Fatalf("socket mode %#o, want 0660", perm)
	}
	if di, _ := os.Stat(filepath.Dir(path)); di.Mode().Perm() != 0o755 {
		t.Fatalf("socket dir mode %#o, want 0755", di.Mode().Perm())
	}
}

// Package unixsock serves and calls local HTTP APIs over unix sockets that
// only the owning user can connect to.
package unixsock

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type connKey struct{}

// Conn returns the connection a request served by Serve came in on, for
// checking the caller's credentials; nil otherwise.
func Conn(ctx context.Context) net.Conn {
	c, _ := ctx.Value(connKey{}).(net.Conn)
	return c
}

// MaxBody caps how much of a response Call reads.
const MaxBody = 4 << 20

// Serve listens on path with mode 0600 and serves h until stop is called.
// A stale socket file at path is replaced.
func Serve(path string, h http.Handler) (stop func(), err error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// Create the socket with mode 0600 directly; a chmod afterwards would
	// leave a window in which other users could connect.
	old := syscall.Umask(0o177)
	ln, err := net.Listen("unix", path)
	syscall.Umask(old)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", path, err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, connKey{}, c) }}
	go srv.Serve(ln)
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		srv.Shutdown(ctx)
		os.Remove(path)
	}, nil
}

// ServeGroup is Serve for a socket that members of group gid may use too
// (mode 0660). Its directory is created with mode 0755 if missing. Only
// read-only handlers belong on such a socket.
func ServeGroup(path string, h http.Handler, gid int) (stop func(), err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	stop, err = Serve(path, h)
	if err != nil {
		return nil, err
	}
	// Widening from 0600 afterwards is safe: until then only the owner can
	// connect.
	if err := os.Chown(path, -1, gid); err != nil {
		stop()
		return nil, fmt.Errorf("chown %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o660); err != nil {
		stop()
		return nil, err
	}
	return stop, nil
}

// Call sends method to path on the socket with an optional JSON body and
// decodes a JSON response into out (if non-nil). Non-2xx responses become
// a *StatusError carrying the server's message.
func Call(ctx context.Context, socket, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://local"+path, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := do(socket, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, MaxBody)).Decode(out)
}

// Download GETs path from the socket and copies the response body to w,
// without a size limit. Non-2xx responses become errors.
func Download(ctx context.Context, socket, path string, w io.Writer) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local"+path, nil)
	if err != nil {
		return 0, err
	}
	resp, err := do(socket, req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return io.Copy(w, resp.Body)
}

// StatusError is a non-2xx response: Code is its HTTP status, Msg the
// server's message.
type StatusError struct {
	Code int
	Msg  string
}

func (e *StatusError) Error() string { return e.Msg }

// do sends req to the socket. A non-2xx response becomes a *StatusError,
// and its body is closed.
func do(socket string, req *http.Request) (*http.Response, error) {
	hc := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach %s (is the process running, and are you the same user or root?): %w", socket, err)
	}
	if resp.StatusCode/100 == 2 {
		return resp, nil
	}
	defer resp.Body.Close()
	var e struct {
		Error string `json:"error"`
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, MaxBody))
	if json.Unmarshal(b, &e) == nil && e.Error != "" {
		return nil, &StatusError{Code: resp.StatusCode, Msg: e.Error}
	}
	return nil, &StatusError{Code: resp.StatusCode, Msg: resp.Status + ": " + strings.TrimSpace(string(b))}
}

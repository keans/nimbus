package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/relay"
)

var (
	// ErrUnauthorized means the server rejected our credentials.
	ErrUnauthorized = errors.New("unauthorized")
	// ErrForbidden means this node's key has been revoked (ADR-0014).
	ErrForbidden = errors.New("forbidden")
	// ErrAuthKeyRejected (always wrapped with ErrUnauthorized) means the
	// server does not know this node and refused its auth key.
	ErrAuthKeyRejected = errors.New("auth key rejected")
	// ErrUnreachable means no answer from the server: the connection
	// failed, or a proxy in front of it answered 5xx (ADR-0045).
	ErrUnreachable = errors.New("server unreachable")
)

// Client talks to the coordination server.
type Client struct {
	base string
	mu   sync.Mutex
	http *http.Client // replaced by Reset
}

// NewClient returns a client for the server at baseURL. Redirects are never
// followed, so the auth key is only ever sent to the configured server
// (ADR-0012).
func NewClient(baseURL string, hc *http.Client) *Client {
	if hc == nil {
		hc = &http.Client{Timeout: 2 * time.Minute}
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{base: strings.TrimRight(baseURL, "/"), http: hc}
}

// ServerKey fetches the server's public key for the registration proof and
// the port of its STUN responder (0 if none).
func (c *Client) ServerKey(ctx context.Context) (ServerInfo, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+proto.PathServerKey, nil)
	if err != nil {
		return ServerInfo{}, err
	}
	var out proto.ServerKeyResponse
	if err := c.do(r, &out); err != nil {
		return ServerInfo{}, fmt.Errorf("server key: %w", err)
	}
	if out.STUNPort < 0 || out.STUNPort > 65535 {
		return ServerInfo{}, fmt.Errorf("server announced invalid STUN port %d", out.STUNPort)
	}
	k, err := wgtypes.ParseKey(out.PublicKey)
	if err != nil {
		return ServerInfo{}, err
	}
	return ServerInfo{Key: k, STUNPort: out.STUNPort, Relay: out.Relay && out.STUNPort != 0,
		RelayStream: out.RelayStream && out.Relay && out.STUNPort != 0}, nil
}

// Reset moves later requests onto new connections, after the node moved
// to another network (ADR-0028). HTTP/2 multiplexes every request over one
// connection, and that one is bound to an address the node no longer has:
// new requests on it would hang until the client timeout. Requests in
// flight keep the old connection until they end or their context is
// cancelled.
func (c *Client) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	old := c.http
	hc := *old
	if t, ok := old.Transport.(*http.Transport); ok {
		hc.Transport = t.Clone()
	} else if old.Transport == nil {
		hc.Transport = NewTransport()
	}
	c.http = &hc
	old.CloseIdleConnections()
}

func (c *Client) client() *http.Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.http
}

// NewTransport is the agent's HTTP transport. HTTP/2 pings find a dead
// connection, for example after a NAT forgot it, within a minute instead
// of at the client timeout.
func NewTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.HTTP2 = &http.HTTP2Config{SendPingTimeout: 30 * time.Second, PingTimeout: 15 * time.Second}
	return t
}

// ServerInfo is what GET /api/v1/server-key returns, validated.
type ServerInfo struct {
	Key      wgtypes.Key
	STUNPort int  // 0: no STUN responder
	Relay    bool // the STUN port relays too (ADR-0027)
	// RelayStream: the relay is reachable over the API's port (ADR-0063).
	RelayStream bool
}

// RelayStream opens the relay over the server's HTTPS port (ADR-0063),
// with the client's TLS settings and pins, on a connection of its own:
// HTTP/1.1, since an HTTP/2 stream cannot be upgraded. ctx bounds the
// setup only; the stream lasts until closed.
func (c *Client) RelayStream(ctx context.Context) (io.ReadWriteCloser, error) {
	t, ok := c.client().Transport.(*http.Transport)
	if !ok {
		t = NewTransport()
	}
	t = t.Clone()
	t.ForceAttemptHTTP2 = false
	t.HTTP2 = nil
	t.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	if t.TLSClientConfig != nil {
		t.TLSClientConfig.NextProtos = []string{"http/1.1"}
	}
	// The request lives as long as the stream: its context must not end
	// with the setup.
	req, err := http.NewRequestWithContext(context.WithoutCancel(ctx), http.MethodGet, c.base+relay.StreamPath, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", relay.StreamProtocol)
	type result struct {
		resp *http.Response
		err  error
	}
	done := make(chan result, 1)
	go func() {
		resp, err := (&http.Client{Transport: t}).Do(req)
		done <- result{resp, err}
	}()
	var res result
	select {
	case res = <-done:
	case <-ctx.Done():
		t.CloseIdleConnections()
		go func() {
			if r := <-done; r.resp != nil {
				r.resp.Body.Close()
			}
		}()
		return nil, fmt.Errorf("relay stream: %w", ctx.Err())
	}
	if res.err != nil {
		return nil, fmt.Errorf("relay stream: %w: %w", ErrUnreachable, res.err)
	}
	if res.resp.StatusCode != http.StatusSwitchingProtocols {
		defer res.resp.Body.Close()
		return nil, fmt.Errorf("relay stream: %w", statusErr(res.resp))
	}
	rw, ok := res.resp.Body.(io.ReadWriteCloser)
	if !ok {
		res.resp.Body.Close()
		return nil, errors.New("relay stream: the upgraded connection is not writable")
	}
	return rw, nil
}

// Register joins the network.
func (c *Client) Register(ctx context.Context, req proto.RegisterRequest) (*proto.RegisterResponse, error) {
	body, _ := json.Marshal(req)
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+proto.PathRegister, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/json")
	var out proto.RegisterResponse
	if err := c.do(r, &out); err != nil {
		return nil, fmt.Errorf("register: %w", err)
	}
	return &out, nil
}

// Map long-polls for a network map newer than since.
func (c *Client) Map(ctx context.Context, token string, since uint64) (*proto.NetworkMap, error) {
	u := c.base + proto.PathMap + "?" + url.Values{"since": {strconv.FormatUint(since, 10)}}.Encode()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	r.Header.Set("Authorization", "Bearer "+token)
	var out proto.NetworkMap
	if err := c.do(r, &out); err != nil {
		return nil, fmt.Errorf("map: %w", err)
	}
	return &out, nil
}

func (c *Client) do(r *http.Request, out any) error {
	resp, err := c.client().Do(r)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnreachable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return statusErr(resp)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, proto.MaxResponseBytes)).Decode(out)
}

// statusErr turns a response the client did not expect into an error,
// with the server's message.
func statusErr(resp *http.Response) error {
	var e proto.Error
	json.NewDecoder(io.LimitReader(resp.Body, proto.MaxResponseBytes)).Decode(&e)
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		if e.Code == proto.CodeAuthKeyRejected {
			return fmt.Errorf("%w: %w: %s", ErrUnauthorized, ErrAuthKeyRejected, e.Error)
		}
		return fmt.Errorf("%w: %s", ErrUnauthorized, e.Error)
	case http.StatusForbidden:
		return fmt.Errorf("%w: %s", ErrForbidden, e.Error)
	}
	if resp.StatusCode >= 500 {
		return fmt.Errorf("%w: server returned %s: %s", ErrUnreachable, resp.Status, e.Error)
	}
	return fmt.Errorf("server returned %s: %s", resp.Status, e.Error)
}

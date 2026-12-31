package embed

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"

	"github.com/keans/nimbus/internal/agent"
	"github.com/keans/nimbus/internal/joincode"
)

// Options start a tunnel. The app passes them as JSON.
type Options struct {
	// StateDir is the extension's own container directory; the agent
	// keeps its key, settings and last map there.
	StateDir string `json:"state_dir"`
	// JoinCode joins on the first start; later starts use the remembered
	// settings and need none.
	JoinCode string `json:"join_code,omitempty"`
	Hostname string `json:"hostname,omitempty"`
	// ExitNode overrides the remembered choice when set; "off" for none.
	ExitNode string `json:"exit_node,omitempty"`
	// ExitNodeRequired blocks internet traffic while the exit node is
	// unavailable, instead of sending it out directly (ADR-0056).
	ExitNodeRequired bool `json:"exit_node_required,omitempty"`
	// NoDNS turns name resolution off.
	NoDNS bool `json:"no_dns,omitempty"`
	MTU   int  `json:"mtu,omitempty"`
	// ListenPort is WireGuard's UDP port; default 51820.
	ListenPort int `json:"listen_port,omitempty"`
	// Debug logs at debug level, for troubleshooting (ADR-0054).
	Debug bool `json:"debug,omitempty"`
}

// ErrNotJoined is the start failure of a node with no remembered server
// and no join code: the app asks for a join code (ADR-0048).
var ErrNotJoined = errors.New("not joined yet: enter a join code from 'nimbus authkeys create'")

// DefaultMTU fits WireGuard over IPv6 with a 1500 byte link MTU.
const DefaultMTU = 1280

// Tunnel is a running agent in an extension.
type Tunnel struct {
	Host   *Host
	ctx    context.Context // the agent's; ends with Stop
	cancel context.CancelFunc
	// done closes when the agent ends, err set: closed, not sent, so
	// Stop and nimbus_wait both see it (ADR-0083).
	done chan struct{}
	err  error
	api  http.Handler
	mu   sync.Mutex
	ag   *agent.Agent
}

// Config builds the agent configuration from opts and the remembered
// settings, as 'nimbus up' does (ADR-0021).
func Config(opts Options, host *Host, log *slog.Logger) (agent.Config, error) {
	if opts.StateDir == "" {
		return agent.Config{}, errors.New("no state directory")
	}
	saved, err := agent.LoadSettings(opts.StateDir)
	if err != nil {
		return agent.Config{}, err
	}
	given := agent.Settings{Hostname: opts.Hostname, ExitNode: opts.ExitNode}
	var authKey string
	if opts.JoinCode != "" {
		c, err := joincode.Parse(opts.JoinCode)
		if err != nil {
			return agent.Config{}, err
		}
		given.Server, given.ServerFingerprint, authKey = c.Server, c.Fingerprint, c.AuthKey
	}
	want := saved.Merge(given)
	if want.Server == "" {
		return agent.Config{}, ErrNotJoined
	}
	want.NoDNS, want.ExitNodeRequired = opts.NoDNS, opts.ExitNodeRequired
	cfg := agent.Config{
		ServerURL: want.Server, ServerFingerprint: want.ServerFingerprint, AuthKey: authKey,
		StateDir: opts.StateDir, Hostname: want.Hostname, ExitNode: want.ExitNode, ExitNodeRequired: want.ExitNodeRequired, DNS: !want.NoDNS,
		Interface: "utun", ListenPort: cmp.Or(opts.ListenPort, agent.DefaultListenPort), MTU: cmp.Or(opts.MTU, DefaultMTU),
		ListenPortFixed: opts.ListenPort != 0,
		Logger:          log, Host: host, StatusGID: -1, NoSocket: true,
		// Without a DNS server names are not resolved; there is no hosts
		// file to fall back to in a sandbox.
		HostsFile: filepath.Join(opts.StateDir, "hosts"),
		OnRegistered: func() {
			if want == saved {
				return
			}
			if err := want.Save(opts.StateDir); err != nil {
				log.Warn("could not remember settings", "err", err)
			}
		},
	}
	return cfg, nil
}

// Start runs the agent on the extension's tunnel fd. It returns once the
// interface is up or the start failed.
func Start(opts Options, fd int, apply func(Settings) error, log *slog.Logger) (*Tunnel, error) {
	return start(opts, NewHost(fd, apply), log)
}

func start(opts Options, host *Host, log *slog.Logger) (*Tunnel, error) {
	host.log = log
	host.mu.Lock()
	host.stopping = false
	host.mu.Unlock()
	cfg, err := Config(opts, host, log)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	t := &Tunnel{Host: host, ctx: ctx, cancel: cancel, done: make(chan struct{})}
	up := make(chan *agent.Agent, 1)
	cfg.OnUp = func(a *agent.Agent) { up <- a }
	go func() {
		t.err = agent.Run(ctx, cfg)
		close(t.done)
	}()
	select {
	case a := <-up:
		t.mu.Lock()
		t.ag = a
		t.api = a.APIHandler(func(*http.Request) agent.Role { return agent.RoleRoot })
		t.mu.Unlock()
		return t, nil
	case <-t.done:
		cancel()
		err := t.err
		if err == nil {
			err = errors.New("the agent stopped")
		}
		return nil, err
	}
}

// Stop stops the agent and waits for it. The extension is stopping, so
// the network settings stay as they are: the system removes them.
func (t *Tunnel) Stop() error {
	t.Host.mu.Lock()
	t.Host.stopping = true
	t.Host.mu.Unlock()
	t.cancel()
	return t.Wait()
}

// Wait waits for the agent's end and returns the error that stopped it,
// such as a revocation, or nil after Stop. Any number may wait.
func (t *Tunnel) Wait() error {
	<-t.done
	return t.err
}

// Request is an API call carried in a provider message.
type Request struct {
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body,omitempty"`
}

// Response answers a Request.
type Response struct {
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body,omitempty"`
}

// API serves one request from the app through the agent's API handler,
// as the agent's unix sockets do on Linux (ADR-0046). It blocks for as
// long as the request does, such as a status long-poll.
func (t *Tunnel) API(raw []byte) []byte {
	var req Request
	if err := json.Unmarshal(raw, &req); err != nil || req.Method == "" || !strings.HasPrefix(req.Path, "/") {
		return mustJSON(Response{Status: http.StatusBadRequest, Body: mustJSON(map[string]string{"error": "malformed request"})})
	}
	t.mu.Lock()
	h := t.api
	t.mu.Unlock()
	if h == nil {
		return mustJSON(Response{Status: http.StatusServiceUnavailable, Body: mustJSON(map[string]string{"error": "the tunnel is not up"})})
	}
	// Ends with the tunnel: a status long-poll must not outlive a stop.
	r := httptest.NewRequestWithContext(t.ctx, req.Method, req.Path, bytes.NewReader(req.Body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	resp := Response{Status: w.Code}
	if b := bytes.TrimSpace(w.Body.Bytes()); len(b) > 0 {
		if json.Valid(b) {
			resp.Body = b
		} else {
			resp.Body = mustJSON(map[string]string{"error": string(b)})
		}
	}
	return mustJSON(resp)
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprint("embed: ", err))
	}
	return b
}

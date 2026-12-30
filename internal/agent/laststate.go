package agent

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/keans/nimbus/internal/proto"
)

// LastStateName is the file in the state directory that holds the last
// registration and network map, so that the agent comes up while the
// server is unreachable (ADR-0045). It holds the node token: mode 0600.
const LastStateName = "network.json"

type lastState struct {
	Server       string                 `json:"server"`
	PublicKey    string                 `json:"public_key"`
	Registration proto.RegisterResponse `json:"registration"`
	ServerKey    string                 `json:"server_key"`
	STUNPort     int                    `json:"stun_port,omitempty"`
	Relay        bool                   `json:"relay,omitempty"`
	Endpoint     string                 `json:"endpoint,omitempty"`
	Map          *proto.NetworkMap      `json:"map"`
}

func (a *Agent) lastStatePath() string { return filepath.Join(a.cfg.StateDir, LastStateName) }

// saveLastState remembers m with the registration it belongs to.
func (a *Agent) saveLastState(m *proto.NetworkMap) {
	a.regMu.Lock()
	st := lastState{Server: a.cfg.ServerURL, STUNPort: a.stunPort, Relay: a.relay, Map: m}
	if a.serverKey != nil {
		st.ServerKey = a.serverKey.String()
	}
	a.regMu.Unlock()
	a.mu.Lock()
	st.PublicKey = a.key.PublicKey().String()
	st.Endpoint = a.endpoint
	st.Registration = *a.reg
	a.mu.Unlock()
	b, err := json.Marshal(st)
	if err == nil {
		err = writePrivate(a.cfg.StateDir, LastStateName, b)
	}
	if err != nil {
		a.log.Warn("could not remember the network map; the node needs the server to start", "err", err)
	}
}

// loadLastState returns the remembered state if it belongs to this server
// and this key, else nil.
func (a *Agent) loadLastState() *lastState {
	b, err := os.ReadFile(a.lastStatePath())
	if err != nil {
		return nil
	}
	var st lastState
	if json.Unmarshal(b, &st) != nil || st.Map == nil || st.Server != a.cfg.ServerURL ||
		st.PublicKey != a.privateKey().PublicKey().String() || !st.Registration.OverlayIP.IsValid() {
		return nil
	}
	return &st
}

// forgetLastState removes the remembered state, when the server has
// stopped this node: it must not come back from it.
func (a *Agent) forgetLastState() {
	if err := os.Remove(a.lastStatePath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		a.log.Warn("could not remove the remembered network map", "err", err)
	}
}

// offlineStart decides what to do when the first registration failed
// with err. If the server is merely unreachable and the node has run
// before, it takes the last registration and map and returns them: direct
// tunnels to peers that are still where they were come up at once, and
// the agent registers once the server answers. Otherwise nil: the start
// fails.
func (a *Agent) offlineStart(err error) *lastState {
	if errors.Is(err, ErrForbidden) || errors.Is(err, ErrAuthKeyRejected) {
		a.forgetLastState()
		return nil
	}
	if !errors.Is(err, ErrUnreachable) {
		return nil
	}
	st := a.loadLastState()
	if st == nil {
		return nil
	}
	a.mu.Lock()
	reg := st.Registration
	a.reg = &reg
	if a.cfg.Endpoint == "" && st.Endpoint != "" {
		// Discovery needs the server: keep the endpoint it found last, so
		// that peers behind the same NAT are still reached locally.
		a.endpoint = st.Endpoint
		a.setLocal()
	}
	a.mu.Unlock()
	a.serverDown.Store(true)
	a.regMu.Lock()
	if a.serverKey == nil {
		if k, err := wgtypes.ParseKey(st.ServerKey); err == nil {
			a.serverKey, a.stunPort, a.relay = &k, st.STUNPort, st.Relay
		}
	}
	a.regMu.Unlock()
	a.log.Warn("server unreachable; starting from the last network map until it answers",
		"err", err, "map_version", st.Map.Version, "peers", len(st.Map.Peers))
	return st
}

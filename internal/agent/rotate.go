package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/keans/nimbus/internal/keys"
	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/regauth"
	"github.com/keans/nimbus/internal/tlspin"
	"github.com/keans/nimbus/internal/wg"
)

// Node key rotation (ADR-0035): the new key waits in keys.PendingName
// until the server has accepted it, so a crash or a failed request at any
// point leaves the node with a key the server knows. A pending key found at
// start is registered first.

// privateKey is the node's current private key.
func (a *Agent) privateKey() wgtypes.Key {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.key
}

func (a *Agent) pendingPath() string { return filepath.Join(a.cfg.StateDir, keys.PendingName) }

// loadPending picks up a rotation that did not finish.
func (a *Agent) loadPending() error {
	k, err := keys.Load(a.pendingPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("pending key rotation: %w", err)
	}
	a.pending = &k
	a.log.Info("finishing a key rotation", "public_key", k.PublicKey().String())
	return nil
}

// RotateKey moves the node to a new key and returns its public key. The
// node keeps its id and address; peers learn the new key with their next
// map.
func (a *Agent) RotateKey(ctx context.Context) (wgtypes.Key, error) {
	a.regMu.Lock()
	if a.pending == nil {
		k, err := keys.LoadOrCreate(a.pendingPath())
		if err != nil {
			a.regMu.Unlock()
			return wgtypes.Key{}, err
		}
		a.pending = &k
	}
	a.regMu.Unlock()
	if err := a.register(ctx); err != nil {
		return wgtypes.Key{}, fmt.Errorf("the server did not accept the new key; it is kept and tried again at the next registration: %w", err)
	}
	// The old token is gone: poll with the new one at once.
	a.mu.Lock()
	if a.cancelPoll != nil {
		a.cancelPoll()
	}
	a.mu.Unlock()
	a.regMu.Lock()
	relayOn := a.relay
	a.regMu.Unlock()
	if relayOn {
		if err := a.sayHello(ctx); err != nil {
			a.log.Debug("relay hello failed", "err", err)
		}
	}
	return a.privateKey().PublicKey(), nil
}

// signRegistration signs req with the node key, or for a pending rotation
// with the new key and the old one. Callers hold regMu.
func (a *Agent) signRegistration(req *proto.RegisterRequest) error {
	cur := a.privateKey()
	if a.pending == nil {
		req.PublicKey = cur.PublicKey().String()
		return regauth.Sign(cur, *a.serverKey, req)
	}
	req.PublicKey = a.pending.PublicKey().String()
	if err := regauth.Sign(*a.pending, *a.serverKey, req); err != nil {
		return err
	}
	return regauth.SignRotation(cur, *a.serverKey, req)
}

// finishRotation makes the accepted pending key the node key, on disk and
// in the device. Callers hold regMu.
func (a *Agent) finishRotation() {
	if a.pending == nil {
		return
	}
	k := *a.pending
	if err := os.Rename(a.pendingPath(), filepath.Join(a.cfg.StateDir, keys.FileName)); err != nil {
		// The server knows the new key; the next start registers it again.
		a.log.Error("could not store the new key; it stays pending", "err", err)
	}
	a.mu.Lock()
	old := a.key
	a.key = k
	a.mu.Unlock()
	a.pending = nil
	if a.dev != nil {
		if err := a.dev.IpcSet("private_key=" + wg.KeyHex(k) + "\n"); err != nil {
			a.log.Error("set the new key on the device", "err", err)
		}
	}
	a.log.Info("node key rotated", "from", old.PublicKey().String(), "to", k.PublicKey().String())
}

// followServer adopts the server's X25519 key and certificate pins from a
// map (ADR-0036). New pins are remembered, so the node still trusts the
// server after the certificate changed while it was down. Callers hold
// applyMu.
func (a *Agent) followServer(m *proto.NetworkMap) {
	if k, err := wgtypes.ParseKey(m.ServerKey); err == nil && m.ServerKey != "" {
		a.regMu.Lock()
		rotated := a.serverKey != nil && *a.serverKey != k
		if rotated {
			a.log.Info("server key rotated", "public_key", k.String())
			a.serverKey = &k
		}
		relayOn := a.relay
		a.regMu.Unlock()
		if rotated && relayOn && a.dev != nil {
			// The relay knows this node by the server key of its last
			// hello; say hello with the new key now, before the server
			// drops the old one (ADR-0036), not at the next periodic hello.
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if err := a.sayHello(ctx); err != nil {
					a.log.Debug("relay hello with the new server key failed", "err", err)
				}
			}()
		}
	}
	if a.pins == nil || len(m.ServerPins) == 0 || len(m.ServerPins) > 4 {
		return
	}
	for _, fp := range m.ServerPins {
		if tlspin.ValidateFingerprint(fp) != nil {
			a.log.Warn("ignoring invalid certificate pins from server", "pins", m.ServerPins)
			return
		}
	}
	pins := slices.Clone(m.ServerPins)
	slices.Sort(pins)
	if old := a.pins.List(); slices.Equal(old, pins) {
		return
	}
	a.pins.Set(pins)
	a.log.Info("server certificate pins changed", "pins", pins)
	if _, err := os.Stat(filepath.Join(a.cfg.StateDir, SettingsName)); err != nil {
		return
	}
	s, err := LoadSettings(a.cfg.StateDir)
	if err == nil && s.Server == a.cfg.ServerURL {
		s.ServerFingerprint = strings.Join(pins, ",")
		err = s.Save(a.cfg.StateDir)
	}
	if err != nil {
		a.log.Warn("could not remember the server's new certificate pins", "err", err)
	}
}

// adminProxy passes a request on the root socket to the server's admin
// API. The server decides whether this node may: the agent only adds its
// credentials.
func (a *Agent) adminProxy(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, PathAdmin)
	u := a.cfg.ServerURL + proto.PathAdmin + path
	if r.URL.RawQuery != "" {
		u += "?" + r.URL.RawQuery
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, u, http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeAPIErr(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Header.Set("Content-Type", r.Header.Get("Content-Type"))
	req.Header.Set("Authorization", "Bearer "+a.registration().NodeToken)
	resp, err := a.client.client().Do(req)
	if err != nil {
		writeAPIErr(w, http.StatusBadGateway, "server: "+err.Error())
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, io.LimitReader(resp.Body, proto.MaxResponseBytes))
}

// applyFilter sets the access rules from a map (ADR-0038). A filter that
// does not validate lets nothing in: failing open would ignore the
// administrator's rules.
func (a *Agent) applyFilter(m *proto.NetworkMap) {
	f := m.Filter
	if f != nil {
		if err := proto.ValidateFilter(f); err != nil {
			a.log.Warn("invalid access rules from server; letting nothing in from the tunnel", "err", err)
			f = &proto.Filter{}
		}
	}
	was, _ := a.dev.Filter.Active()
	a.dev.Filter.Set(f)
	switch {
	case f != nil && !was:
		a.log.Info("access rules apply", "rules", len(f.Rules))
	case f == nil && was:
		a.log.Info("no access rules: everything from the mesh is allowed")
	}
}

package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/server/store"
	"github.com/keans/nimbus/internal/tlspin"
)

// Server key rotation (ADR-0036). The X25519 key changes at once; the
// previous one stays valid for registration proofs and relay hellos until
// the grace period ends. The self-signed TLS key changes only when the
// grace period ends: until then the server announces the next key's
// fingerprint in every map, and agents add it to their pins.

// serverKeys holds the keys; guarded by Server.mu.
type serverKeys struct {
	key       wgtypes.Key
	pub       string // key's public key, sent in every map
	prev      *wgtypes.Key
	prevUntil time.Time

	tlsKey      *ecdsa.PrivateKey // nil unless the certificate is self-signed
	cert        *tls.Certificate
	fingerprint string
	nextTLS     *ecdsa.PrivateKey
	nextFP      string
	switchAt    time.Time
}

// loadKeys reads the keys and a rotation in progress from st.
func loadKeys(st *store.Store, selfSigned bool, now time.Time) (serverKeys, error) {
	var k serverKeys
	var err error
	if k.key, err = st.ServerKey(); err != nil {
		return k, err
	}
	k.pub = k.key.PublicKey().String()
	r, err := st.Rotation()
	if err != nil {
		return k, err
	}
	k.prev, k.prevUntil = r.PrevKey, r.PrevUntil
	if !selfSigned {
		return k, nil
	}
	tk, err := st.TLSKey()
	if err != nil {
		return k, err
	}
	if err := k.setTLS(tk, now); err != nil {
		return k, err
	}
	if r.NextTLS != nil {
		k.setNext(r.NextTLS, r.TLSSwitchAt)
	}
	return k, nil
}

// setTLS issues a certificate for key and makes it the current one.
func (k *serverKeys) setTLS(key *ecdsa.PrivateKey, now time.Time) error {
	cert, err := tlspin.SelfSigned(key, now)
	if err != nil {
		return err
	}
	k.tlsKey, k.cert, k.fingerprint = key, &cert, tlspin.Fingerprint(cert.Leaf)
	return nil
}

func (k *serverKeys) setNext(key *ecdsa.PrivateKey, at time.Time) {
	k.nextTLS, k.switchAt = key, at
	k.nextFP = ""
	if key != nil {
		k.nextFP = tlspin.FingerprintKey(&key.PublicKey)
	}
}

// valid returns the X25519 keys accepted at now: the current one first.
func (k *serverKeys) valid(now time.Time) []wgtypes.Key {
	out := []wgtypes.Key{k.key}
	if k.prev != nil && now.Before(k.prevUntil) {
		out = append(out, *k.prev)
	}
	return out
}

// pins are the fingerprints agents should accept: the current one and a
// pending next one.
func (k *serverKeys) pins() []string {
	if k.fingerprint == "" {
		return nil
	}
	out := []string{k.fingerprint}
	if k.nextFP != "" {
		out = append(out, k.nextFP)
	}
	return out
}

// validKeys returns the X25519 private keys accepted now. It reads the
// copy setKeysLocked publishes, so the relay's packet path never waits for
// Server.mu (ADR-0067).
func (s *Server) validKeys() []wgtypes.Key {
	k := s.x25519.Load()
	if k == nil {
		return nil
	}
	return k.valid(s.cfg.Now())
}

// setKeysLocked replaces the keys and publishes their X25519 part.
func (s *Server) setKeysLocked(k serverKeys) {
	s.keys = k
	s.x25519.Store(&serverKeys{key: k.key, prev: k.prev, prevUntil: k.prevUntil})
}

// TLSConfig is the server's TLS configuration with its self-signed
// certificate, which changes when a TLS key rotation ends. Nil unless
// the server was configured with SelfSignedTLS.
func (s *Server) TLSConfig() *tls.Config {
	if !s.cfg.SelfSignedTLS {
		return nil
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			return s.keys.cert, nil
		},
	}
}

// Fingerprint is the pin of the current self-signed certificate, empty
// for a CA-issued one.
func (s *Server) Fingerprint() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keys.fingerprint
}

// ServerKeys describes the keys and a rotation in progress.
func (s *Server) ServerKeys() proto.AdminServerKeys {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.serverKeysLocked()
}

func (s *Server) serverKeysLocked() proto.AdminServerKeys {
	k := &s.keys
	out := proto.AdminServerKeys{PublicKey: k.pub, TLSFingerprint: k.fingerprint,
		NextTLSFingerprint: k.nextFP}
	if k.prev != nil {
		out.PreviousPublicKey, out.PreviousUntil = k.prev.PublicKey().String(), k.prevUntil
	}
	if k.nextTLS != nil {
		out.TLSSwitchAt = k.switchAt
	}
	return out
}

var errNoSelfSigned = errors.New("the server's certificate is not self-signed: renew it with its CA, or restart with a new --tls-cert/--tls-key")

// RotateKeys starts a rotation of the X25519 key, the self-signed TLS key,
// or both (ADR-0036).
func (s *Server) RotateKeys(req proto.AdminRotateRequest) (proto.AdminServerKeys, error) {
	if !req.X25519 && !req.TLS {
		return proto.AdminServerKeys{}, fmt.Errorf("%w: choose the X25519 key, the TLS key or both", errBadRequest)
	}
	if req.Grace < 0 {
		return proto.AdminServerKeys{}, fmt.Errorf("%w: negative grace period", errBadRequest)
	}
	if req.TLS && !s.cfg.SelfSignedTLS {
		return proto.AdminServerKeys{}, fmt.Errorf("%w: %w", errBadRequest, errNoSelfSigned)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Now().UTC()
	until := now.Add(req.Grace)
	next := s.keys
	var nextKey wgtypes.Key
	var nextTLS *ecdsa.PrivateKey
	var err error
	if req.X25519 {
		if nextKey, err = wgtypes.GeneratePrivateKey(); err != nil {
			return proto.AdminServerKeys{}, err
		}
		prev := next.key
		next.key, next.prev, next.prevUntil = nextKey, &prev, until
		next.pub = nextKey.PublicKey().String()
	}
	switchNow := req.TLS && req.Grace == 0
	if req.TLS {
		nextTLS = next.nextTLS
		if nextTLS == nil || !switchNow {
			if nextTLS, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
				return proto.AdminServerKeys{}, err
			}
		}
		next.setNext(nextTLS, until)
		if switchNow {
			if err := next.setTLS(nextTLS, now); err != nil {
				return proto.AdminServerKeys{}, err
			}
			next.setNext(nil, time.Time{})
		}
	}
	err = s.commitLocked(func(tx *store.Tx) error {
		if req.X25519 {
			if err := tx.RotateServerKey(nextKey, until); err != nil {
				return err
			}
		}
		if req.TLS {
			if err := tx.SetNextTLSKey(nextTLS, until); err != nil {
				return err
			}
			if switchNow {
				return tx.PromoteTLSKey()
			}
		}
		return nil
	})
	if err != nil {
		return proto.AdminServerKeys{}, err
	}
	s.setKeysLocked(next)
	if req.X25519 {
		s.log.Info("server key rotated; the previous key stays valid until "+until.Format(time.RFC3339),
			"public_key", next.key.PublicKey().String())
	}
	switch {
	case switchNow:
		s.log.Warn("TLS key replaced at once: agents that did not learn the new pin must join again",
			"fingerprint", next.fingerprint)
	case req.TLS:
		s.log.Info("TLS key rotation started; agents learn the new pin now, the certificate changes at "+until.Format(time.RFC3339),
			"next_fingerprint", next.nextFP)
	}
	return s.serverKeysLocked(), nil
}

// finishRotations ends grace periods that are over: it drops the previous
// X25519 key and switches to the next TLS key.
func (s *Server) finishRotations() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Now()
	next := s.keys
	dropPrev := next.prev != nil && !now.Before(next.prevUntil)
	promote := next.nextTLS != nil && !now.Before(next.switchAt)
	if !dropPrev && !promote {
		return
	}
	if dropPrev {
		next.prev, next.prevUntil = nil, time.Time{}
	}
	if promote {
		if err := next.setTLS(next.nextTLS, now); err != nil {
			s.log.Error("switch TLS key", "err", err)
			return
		}
		next.setNext(nil, time.Time{})
	}
	err := s.commitLocked(func(tx *store.Tx) error {
		if dropPrev {
			if err := tx.DropPreviousKey(); err != nil {
				return err
			}
		}
		if promote {
			return tx.PromoteTLSKey()
		}
		return nil
	})
	if err != nil {
		s.log.Error("finish key rotation", "err", err)
		return
	}
	s.setKeysLocked(next)
	if dropPrev {
		s.log.Info("previous server key no longer accepted")
	}
	if promote {
		s.log.Info("TLS key switched; agents pinned to the old key only must join again", "fingerprint", next.fingerprint)
	}
}

package server

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/server/store"
)

// Managed auth keys (ADR-0017) look like "nk-<id>-<secret>": the id names
// the key in listings and revocations, the secret is 192 random bits.
const authKeyPrefix = "nk-"

var errInvalidAuthKey = errors.New("invalid, expired, used or revoked auth key")

// ErrAuthKeyNotFound is returned when an admin request names an unknown key.
var ErrAuthKeyNotFound = errors.New("no such auth key")

// CreateAuthKey creates a key and returns its record and the full key
// string. The string is shown once and never stored.
func (s *Server) CreateAuthKey(req proto.AdminCreateAuthKeyRequest) (proto.AdminAuthKey, string, error) {
	if req.ExpiresIn < 0 {
		return proto.AdminAuthKey{}, "", fmt.Errorf("%w: expiry must not be negative", errBadRequest)
	}
	if len(req.Description) > 200 {
		return proto.AdminAuthKey{}, "", fmt.Errorf("%w: description too long", errBadRequest)
	}
	tags, err := cleanTags(req.Tags)
	if err != nil {
		return proto.AdminAuthKey{}, "", fmt.Errorf("%w: %w", errBadRequest, err)
	}
	if req.ApproveAllRoutes && len(req.ApproveRoutes) > 0 {
		return proto.AdminAuthKey{}, "", fmt.Errorf("%w: approve all routes or a list, not both", errBadRequest)
	}
	if err := proto.ValidateRoutes(req.ApproveRoutes, s.overlays()...); err != nil {
		return proto.AdminAuthKey{}, "", fmt.Errorf("%w: %w", errBadRequest, err)
	}
	id, err := randHex(4)
	if err != nil {
		return proto.AdminAuthKey{}, "", err
	}
	secret, err := randHex(24)
	if err != nil {
		return proto.AdminAuthKey{}, "", err
	}
	full := authKeyPrefix + id + "-" + secret
	now := s.cfg.Now().UTC()
	k := &store.AuthKey{
		ID: id, Hash: hashToken(full), Description: req.Description,
		Reusable: req.Reusable, CreatedAt: now,
		Tags: tags, ApproveExit: req.ApproveExit, ApproveRoutes: sortedRoutes(req.ApproveRoutes), ApproveAllRoutes: req.ApproveAllRoutes,
	}
	if req.ExpiresIn > 0 {
		k.ExpiresAt = now.Add(req.ExpiresIn)
	}
	if err := s.store.Update(func(tx *store.Tx) error { return tx.PutAuthKey(k) }); err != nil {
		return proto.AdminAuthKey{}, "", err
	}
	s.log.Info("auth key created", "id", id, "reusable", k.Reusable, "expires", k.ExpiresAt,
		"tags", k.Tags, "approve_exit", k.ApproveExit, "approve_routes", k.ApproveRoutes, "approve_all_routes", k.ApproveAllRoutes)
	return s.authKeyInfo(k), full, nil
}

// ListAuthKeys returns all keys, newest first.
func (s *Server) ListAuthKeys() ([]proto.AdminAuthKey, error) {
	keys, err := s.store.ListAuthKeys()
	if err != nil {
		return nil, err
	}
	out := make([]proto.AdminAuthKey, len(keys))
	for i, k := range keys {
		out[i] = s.authKeyInfo(k)
	}
	slices.SortFunc(out, func(a, b proto.AdminAuthKey) int { return b.CreatedAt.Compare(a.CreatedAt) })
	return out, nil
}

// RevokeAuthKey makes key id unusable. Nodes that already joined with it are
// not affected. Read and write share one transaction, which also serialises
// it with registrations consuming the key (see admitLocked).
func (s *Server) RevokeAuthKey(id string) (proto.AdminAuthKey, error) {
	var k *store.AuthKey
	err := s.store.Update(func(tx *store.Tx) error {
		var err error
		if k, err = tx.GetAuthKey(id); err != nil {
			return err
		}
		k.Revoked = true
		return tx.PutAuthKey(k)
	})
	if errors.Is(err, store.ErrNotFound) {
		return proto.AdminAuthKey{}, fmt.Errorf("%w: %q", ErrAuthKeyNotFound, id)
	}
	if err != nil {
		return proto.AdminAuthKey{}, err
	}
	s.log.Info("auth key revoked", "id", id)
	return s.authKeyInfo(k), nil
}

func (s *Server) authKeyInfo(k *store.AuthKey) proto.AdminAuthKey {
	return proto.AdminAuthKey{
		ID: k.ID, Description: k.Description, Reusable: k.Reusable, CreatedAt: k.CreatedAt,
		ExpiresAt: k.ExpiresAt, Uses: k.Uses, LastUsedBy: k.LastUsedBy, State: s.keyState(k),
		AuthKeyGrants: proto.AuthKeyGrants{Tags: k.Tags, ApproveExit: k.ApproveExit,
			ApproveRoutes: k.ApproveRoutes, ApproveAllRoutes: k.ApproveAllRoutes},
	}
}

// keyState says whether k can admit a new node, and if not, why.
func (s *Server) keyState(k *store.AuthKey) string {
	switch {
	case k.Revoked:
		return proto.AuthKeyRevoked
	case !k.ExpiresAt.IsZero() && !s.cfg.Now().Before(k.ExpiresAt):
		return proto.AuthKeyExpired
	case !k.Reusable && k.Uses > 0:
		return proto.AuthKeyUsed
	}
	return proto.AuthKeyUsable
}

// admitLocked checks the auth key a new node presents, consumes one use of
// it and returns the new node with a fresh id and address. The key is read
// and written in tx, so two registrations cannot both consume a single-use
// key and a concurrent revocation cannot be lost. On error nothing stays
// allocated.
func (s *Server) admitLocked(tx *store.Tx, presented, pubkey string, now time.Time) (*store.Node, *store.AuthKey, error) {
	rest, ok := strings.CutPrefix(presented, authKeyPrefix)
	id, _, ok2 := strings.Cut(rest, "-")
	if !ok || !ok2 {
		return nil, nil, errInvalidAuthKey
	}
	k, err := tx.GetAuthKey(id)
	if err != nil || subtle.ConstantTimeCompare([]byte(hashToken(presented)), []byte(k.Hash)) != 1 {
		return nil, nil, errInvalidAuthKey
	}
	if state := s.keyState(k); state != proto.AuthKeyUsable {
		s.log.Warn("auth key refused", "id", id, "reason", state)
		return nil, nil, errInvalidAuthKey
	}
	ip, err := s.ipam.Allocate()
	if err != nil {
		return nil, nil, err
	}
	nodeID, err := randHex(8)
	if err == nil {
		k.Uses++
		k.LastUsedBy = nodeID
		err = tx.PutAuthKey(k)
	}
	if err != nil {
		s.ipam.Release(ip)
		return nil, nil, err
	}
	n := &store.Node{ID: nodeID, PublicKey: pubkey, OverlayIP: ip, CreatedAt: now, AuthKeyID: k.ID, Tags: k.Tags}
	return n, k, nil
}

// grantRoles approves what the auth key a node joined with pre-approves
// (ADR-0042), among what the node offers.
func grantRoles(n *store.Node, k *store.AuthKey) {
	if k.ApproveExit && n.AdvertiseExit {
		n.ExitApproved = true
	}
	for _, r := range n.AdvertisedRoutes {
		if k.ApproveAllRoutes || slices.ContainsFunc(k.ApproveRoutes, func(a netip.Prefix) bool {
			return a.Bits() <= r.Bits() && a.Contains(r.Addr())
		}) {
			n.ApprovedRoutes = append(n.ApprovedRoutes, r)
		}
	}
	n.ApprovedRoutes = sortedRoutes(n.ApprovedRoutes)
}

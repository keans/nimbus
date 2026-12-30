// Package regauth implements the registration proof of possession (ADR-0011).
//
// A node proves it holds the private key for the public key it registers by
// computing an X25519 shared secret with the server's static key and using it
// to MAC the request. Only the holder of either private key can compute it.
package regauth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/keans/nimbus/internal/proto"
)

// MaxSkew is how far a request timestamp may differ from the server clock.
const MaxSkew = 5 * time.Minute

// v2 adds LocalEndpoint (ADR-0026); v3 the exit and route offers and the
// auth key's digest (ADR-0067).
const label = "nimbus register v3"

// ErrInvalidProof is returned when the MAC does not verify.
var ErrInvalidProof = errors.New("invalid proof of key possession")

// Sign sets req.Proof. req.Timestamp must already be set.
func Sign(nodePriv, serverPub wgtypes.Key, req *proto.RegisterRequest) error {
	mac, err := compute(nodePriv, serverPub, serverPub, req)
	if err != nil {
		return err
	}
	req.Proof = hex.EncodeToString(mac)
	return nil
}

// Verify checks req.Proof against the server's private key and the request
// timestamp against now. Replay of a still-fresh request must be rejected by
// the caller by requiring increasing timestamps per public key.
func Verify(serverPriv wgtypes.Key, req *proto.RegisterRequest, now time.Time) error {
	ts := time.UnixMilli(req.Timestamp)
	if d := now.Sub(ts); d > MaxSkew || d < -MaxSkew {
		return fmt.Errorf("request timestamp is %v away from server time (max %v); check the clock", d.Round(time.Second), MaxSkew)
	}
	nodePub, err := wgtypes.ParseKey(req.PublicKey)
	if err != nil {
		return err
	}
	got, err := hex.DecodeString(req.Proof)
	if err != nil {
		return ErrInvalidProof
	}
	want, err := compute(serverPriv, nodePub, serverPriv.PublicKey(), req)
	if err != nil {
		return ErrInvalidProof
	}
	if !hmac.Equal(got, want) {
		return ErrInvalidProof
	}
	return nil
}

// DeriveKey is the MAC key for label between two X25519 keys: SHA-256 of
// label and X25519(priv, pub), the same from either side's private key and
// the other's public key. It fails for a low-order point.
func DeriveKey(label string, priv, pub wgtypes.Key) ([]byte, error) {
	shared, err := curve25519.X25519(priv[:], pub[:])
	if err != nil {
		return nil, err
	}
	k := sha256.Sum256(append([]byte(label), shared...))
	return k[:], nil
}

// mac derives the key for label from X25519(priv, pub) and MACs label,
// the length-prefixed fields and the timestamp.
func mac(label string, priv, pub wgtypes.Key, ts int64, fields ...string) ([]byte, error) {
	k, err := DeriveKey(label, priv, pub)
	if err != nil {
		return nil, fmt.Errorf("key agreement: %w", err)
	}
	m := hmac.New(sha256.New, k)
	for _, f := range append([]string{label}, fields...) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(f)))
		m.Write(n[:])
		m.Write([]byte(f))
	}
	var t [8]byte
	binary.BigEndian.PutUint64(t[:], uint64(ts))
	m.Write(t[:])
	return m.Sum(nil), nil
}

// compute MACs every request field the server acts on, bound to the
// server's public key: the routes in sorted order, as the server stores
// them, and the auth key as its SHA-256, so the MAC does not depend on
// how the key is sent. RotateFrom has a proof of its own.
func compute(priv, pub, serverPub wgtypes.Key, req *proto.RegisterRequest) ([]byte, error) {
	routes := slices.Clone(req.AdvertiseRoutes)
	slices.SortFunc(routes, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	rs := make([]string, len(routes))
	for i, r := range routes {
		rs[i] = r.String()
	}
	authKey := ""
	if req.AuthKey != "" {
		sum := sha256.Sum256([]byte(req.AuthKey))
		authKey = hex.EncodeToString(sum[:])
	}
	return mac(label, priv, pub, req.Timestamp, req.PublicKey, req.Hostname, req.Endpoint, req.LocalEndpoint,
		strconv.FormatBool(req.AdvertiseExit), strings.Join(rs, ","), authKey, serverPub.String())
}

const rotateLabel = "nimbus rotate v1"

// SignRotation sets req.RotateFrom and req.RotateProof: proof that the
// sender holds oldPriv and moves to req.PublicKey (ADR-0035). req.PublicKey
// and req.Timestamp must already be set; Sign with the new key separately.
func SignRotation(oldPriv, serverPub wgtypes.Key, req *proto.RegisterRequest) error {
	req.RotateFrom = oldPriv.PublicKey().String()
	mac, err := computeRotation(oldPriv, serverPub, serverPub, req)
	if err != nil {
		return err
	}
	req.RotateProof = hex.EncodeToString(mac)
	return nil
}

// VerifyRotation checks req.RotateProof against the server's private key.
// The timestamp is checked by Verify, which must pass as well.
func VerifyRotation(serverPriv wgtypes.Key, req *proto.RegisterRequest) error {
	oldPub, err := wgtypes.ParseKey(req.RotateFrom)
	if err != nil {
		return ErrInvalidProof
	}
	got, err := hex.DecodeString(req.RotateProof)
	if err != nil {
		return ErrInvalidProof
	}
	want, err := computeRotation(serverPriv, oldPub, serverPriv.PublicKey(), req)
	if err != nil || !hmac.Equal(got, want) {
		return ErrInvalidProof
	}
	return nil
}

// computeRotation MACs the old key, the new key and the timestamp with the
// old key's shared secret.
func computeRotation(priv, pub, serverPub wgtypes.Key, req *proto.RegisterRequest) ([]byte, error) {
	return mac(rotateLabel, priv, pub, req.Timestamp, req.RotateFrom, req.PublicKey, serverPub.String())
}

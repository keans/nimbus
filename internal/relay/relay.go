// Package relay defines the frames of the UDP relay on the coordination
// server (ADR-0027). Nodes that cannot reach a peer directly, typically
// behind symmetric NAT, send WireGuard packets to the relay, which forwards
// them to the peer. The relay sees only WireGuard ciphertext.
//
// Every frame starts with "NR" and a type byte. 'N' (0x4e) can start
// neither a STUN message (first two bits zero) nor a WireGuard message
// (type 1-4), so all three share one UDP port.
//
//	hello  node -> relay   "NR" 0x01 | public key [32] | unix ms [8] | MAC [32]
//	send   node -> relay   "NR" 0x02 | destination node id [8] | WireGuard packet
//	recv   relay -> node   "NR" 0x03 | source node id [8]      | WireGuard packet
//	ping   node -> node    "NR" 0x04 | nonce [8]
//	pong   node -> node    "NR" 0x05 | the ping's nonce [8]
//
// Pings and pongs never pass the relay: a node sends them to a peer's
// direct endpoint, from its WireGuard socket, to find out whether the
// direct path works while traffic goes through the relay (ADR-0082).
package relay

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/keans/nimbus/internal/regauth"
)

// Frame types.
const (
	TypeHello byte = 0x01
	TypeSend  byte = 0x02
	TypeRecv  byte = 0x03
	TypePing  byte = 0x04
	TypePong  byte = 0x05
)

// NonceLen is the size of a probe's nonce.
const NonceLen = 8

// Nonce ties a pong to its ping: one sent from elsewhere cannot guess it.
type Nonce [NonceLen]byte

// AppendProbe appends a ping or pong frame to dst.
func AppendProbe(dst []byte, typ byte, n Nonce) []byte {
	return append(append(dst, 'N', 'R', typ), n[:]...)
}

// ParseProbe returns the type and nonce of a ping or pong frame.
func ParseProbe(b []byte) (byte, Nonce, bool) {
	var n Nonce
	if len(b) != 3+NonceLen || !Is(b) || (Type(b) != TypePing && Type(b) != TypePong) {
		return 0, n, false
	}
	copy(n[:], b[3:])
	return Type(b), n, true
}

const (
	// HeaderLen is the size of a send or recv header.
	HeaderLen = 3 + IDLen
	// IDLen is the size of a node id (16 hex characters).
	IDLen    = 8
	helloLen = 3 + 32 + 8 + 32
	label    = "nimbus relay hello v1"
	// MaxSkew is how far a hello timestamp may be from the relay's clock.
	MaxSkew = 5 * time.Minute
	// HelloEvery is how often nodes say hello; it also keeps the NAT
	// mapping towards the relay open.
	HelloEvery = 25 * time.Second
	// Expiry drops a node that has not said hello for this long.
	Expiry = 3 * HelloEvery
)

// ID is a node id in its 8-byte form.
type ID [IDLen]byte

// ParseID converts a 16-hex-character node id.
func ParseID(s string) (ID, error) {
	var id ID
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != IDLen {
		return id, fmt.Errorf("node id %q is not %d hex bytes", s, IDLen)
	}
	copy(id[:], b)
	return id, nil
}

func (id ID) String() string { return hex.EncodeToString(id[:]) }

// Is reports whether b is a relay frame.
func Is(b []byte) bool { return len(b) >= 3 && b[0] == 'N' && b[1] == 'R' }

// Type returns the frame type; call Is first.
func Type(b []byte) byte { return b[2] }

// AppendData appends a send or recv frame for id and packet to dst.
func AppendData(dst []byte, typ byte, id ID, packet []byte) []byte {
	dst = append(dst, 'N', 'R', typ)
	dst = append(dst, id[:]...)
	return append(dst, packet...)
}

// ParseData splits a send or recv frame.
func ParseData(b []byte) (ID, []byte, error) {
	var id ID
	if len(b) < HeaderLen {
		return id, nil, errors.New("short relay frame")
	}
	copy(id[:], b[3:HeaderLen])
	return id, b[HeaderLen:], nil
}

// Hello builds a hello frame. Its MAC proves the sender holds the node's
// private key, like the registration proof (ADR-0011).
func Hello(nodePriv, serverPub wgtypes.Key, now time.Time) ([]byte, error) {
	pub := nodePriv.PublicKey()
	b := make([]byte, 0, helloLen)
	b = append(b, 'N', 'R', TypeHello)
	b = append(b, pub[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(now.UnixMilli()))
	key, err := HelloKey(nodePriv, serverPub)
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, key)
	m.Write(b)
	return m.Sum(b), nil
}

// ParseHello returns the public key and timestamp (unix ms) of a hello
// frame, before its MAC is checked.
func ParseHello(b []byte) (wgtypes.Key, int64, error) {
	var pub wgtypes.Key
	if len(b) != helloLen || !Is(b) || Type(b) != TypeHello {
		return pub, 0, errors.New("malformed hello")
	}
	copy(pub[:], b[3:35])
	return pub, int64(binary.BigEndian.Uint64(b[35:43])), nil
}

// CheckHello verifies a hello frame's MAC, made with key from HelloKey, and
// that its timestamp is within MaxSkew of now. The caller must also reject
// timestamps that are not newer than the last accepted one, or a replayed
// hello could move a node.
func CheckHello(key, b []byte, now time.Time) error {
	_, ts, err := ParseHello(b)
	if err != nil {
		return err
	}
	if d := now.Sub(time.UnixMilli(ts)); d > MaxSkew || d < -MaxSkew {
		return errors.New("hello timestamp out of range")
	}
	m := hmac.New(sha256.New, key)
	m.Write(b[:43])
	if !hmac.Equal(m.Sum(nil), b[43:]) {
		return errors.New("invalid hello MAC")
	}
	return nil
}

// HelloKey returns the MAC key of hellos between a node and the server,
// from either side's private key and the other's public key. The relay
// caches it, so a hello costs an HMAC and not an X25519 operation.
func HelloKey(priv, pub wgtypes.Key) ([]byte, error) {
	return regauth.DeriveKey(label, priv, pub)
}

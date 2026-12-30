// Package store persists coordination-server state in a bbolt file (ADR-0007).
package store

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	bolt "go.etcd.io/bbolt"
)

var (
	bucketNodes    = []byte("nodes")
	bucketMeta     = []byte("meta")
	bucketRevoked  = []byte("revoked")
	bucketAuthKeys = []byte("authkeys")
	keyVersion     = []byte("map_version")
	keyServer      = []byte("server_private_key")
	keyTLS         = []byte("tls_private_key")
	// A server key rotation in progress (ADR-0036).
	keyServerPrev      = []byte("server_previous_key")
	keyServerPrevUntil = []byte("server_previous_until")
	keyTLSNext         = []byte("tls_next_key")
	keyTLSSwitchAt     = []byte("tls_switch_at")
	keyPolicy          = []byte("acl_policy") // ADR-0038
)

// ErrNotFound is returned when a node does not exist.
var ErrNotFound = errors.New("store: not found")

// Node is a registered mesh member.
type Node struct {
	ID        string `json:"id"`
	PublicKey string `json:"public_key"`
	Hostname  string `json:"hostname"`
	Endpoint  string `json:"endpoint"`
	// LocalEndpoint is the node's private-network endpoint (ADR-0026).
	LocalEndpoint string     `json:"local_endpoint,omitempty"`
	OverlayIP     netip.Addr `json:"overlay_ip"`
	TokenHash     string     `json:"token_hash"` // hex sha256 of the bearer token
	// LastRegister is the timestamp (unix ms) of the last accepted
	// registration; later ones must be newer (replay protection, ADR-0011).
	LastRegister int64 `json:"last_register"`
	// AuthKeyID is the managed auth key the node first joined with (ADR-0017).
	AuthKeyID string `json:"auth_key_id,omitempty"`
	// AdvertiseExit is the node's offer to be an exit node, ExitApproved
	// the administrator's consent (ADR-0030).
	AdvertiseExit bool `json:"advertise_exit,omitempty"`
	ExitApproved  bool `json:"exit_approved,omitempty"`
	// AdvertisedRoutes are the subnets the node offers, ApprovedRoutes
	// those the administrator allowed (ADR-0033).
	AdvertisedRoutes []netip.Prefix `json:"advertised_routes,omitempty"`
	ApprovedRoutes   []netip.Prefix `json:"approved_routes,omitempty"`
	// Admin lets the node's root user run the admin commands through its
	// agent (ADR-0037).
	Admin bool `json:"admin,omitempty"`
	// Tags select the node in access rules (ADR-0038).
	Tags []string `json:"tags,omitempty"`
	// KeyRotatedAt is when the node last rotated its key (ADR-0035).
	KeyRotatedAt time.Time `json:"key_rotated_at,omitzero"`
	// AwaySince is when the server last heard from the node before it
	// went offline; zero while it is online. It survives restarts, so
	// that 'nodes list' and --remove-after know how long a node has been
	// away (ADR-0057).
	AwaySince time.Time `json:"away_since,omitzero"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Store wraps a bbolt database.
type Store struct{ db *bolt.DB }

// Open opens (creating if needed) the database at path.
func Open(path string) (*Store, error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if errors.Is(err, bolt.ErrTimeout) {
		return nil, fmt.Errorf("open store %s: %w", path, ErrInUse)
	}
	if err != nil {
		return nil, fmt.Errorf("open store %s: %w", path, err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bucketNodes, bucketMeta, bucketRevoked, bucketAuthKeys} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// GetNode returns the node with the given id.
func (s *Store) GetNode(id string) (*Node, error) { return getJSON[Node](s, bucketNodes, id) }

// ListNodes returns all nodes ordered by id.
func (s *Store) ListNodes() ([]*Node, error) { return listJSON[Node](s, bucketNodes) }

// Version returns the persisted network-map version.
func (s *Store) Version() (uint64, error) {
	var v uint64
	err := s.db.View(func(tx *bolt.Tx) error {
		if b := tx.Bucket(bucketMeta).Get(keyVersion); len(b) == 8 {
			v = binary.BigEndian.Uint64(b)
		}
		return nil
	})
	return v, err
}

// ServerKey returns the server's static X25519 key, creating and persisting
// it on first use (ADR-0011).
func (s *Store) ServerKey() (wgtypes.Key, error) {
	var k wgtypes.Key
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketMeta)
		if v := b.Get(keyServer); len(v) == wgtypes.KeyLen {
			copy(k[:], v)
			return nil
		}
		var err error
		if k, err = wgtypes.GeneratePrivateKey(); err != nil {
			return err
		}
		return b.Put(keyServer, k[:])
	})
	return k, err
}

// TLSKey returns the key of the server's self-signed TLS certificate,
// creating and persisting it on first use. Agents pin its fingerprint
// (ADR-0020), so it must survive restarts.
func (s *Store) TLSKey() (*ecdsa.PrivateKey, error) {
	var k *ecdsa.PrivateKey
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketMeta)
		if v := b.Get(keyTLS); v != nil {
			var err error
			k, err = parseTLSKey(v)
			return err
		}
		var err error
		if k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return err
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return err
		}
		return b.Put(keyTLS, der)
	})
	return k, err
}

// Revocation records a public key that may not register again (ADR-0014).
type Revocation struct {
	PublicKey string    `json:"public_key"`
	NodeID    string    `json:"node_id"`
	Hostname  string    `json:"hostname"`
	RevokedAt time.Time `json:"revoked_at"`
}

func putJSON(b *bolt.Bucket, key string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return b.Put([]byte(key), data)
}

func getJSON[T any](s *Store, bucket []byte, key string) (v *T, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		v, err = getJSONTx[T](tx, bucket, key)
		return err
	})
	return v, err
}

func getJSONTx[T any](tx *bolt.Tx, bucket []byte, key string) (*T, error) {
	b := tx.Bucket(bucket).Get([]byte(key))
	if b == nil {
		return nil, ErrNotFound
	}
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

// listJSON returns every value in bucket, ordered by key.
func listJSON[T any](s *Store, bucket []byte) ([]*T, error) {
	out := []*T{}
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucket).ForEach(func(_, data []byte) error {
			var v T
			if err := json.Unmarshal(data, &v); err != nil {
				return err
			}
			out = append(out, &v)
			return nil
		})
	})
	return out, err
}

// IsRevoked reports whether pubkey has been revoked.
func (s *Store) IsRevoked(pubkey string) (bool, error) {
	var found bool
	err := s.db.View(func(tx *bolt.Tx) error {
		found = tx.Bucket(bucketRevoked).Get([]byte(pubkey)) != nil
		return nil
	})
	return found, err
}

// ListRevoked returns all revocations.
func (s *Store) ListRevoked() ([]*Revocation, error) { return listJSON[Revocation](s, bucketRevoked) }

// Unrevoke lifts the revocation of pubkey. It returns ErrNotFound if the key
// was not revoked.
func (s *Store) Unrevoke(pubkey string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketRevoked)
		if b.Get([]byte(pubkey)) == nil {
			return ErrNotFound
		}
		return b.Delete([]byte(pubkey))
	})
}

// AuthKey is a managed pre-auth key (ADR-0017). Only its hash is stored.
type AuthKey struct {
	ID          string    `json:"id"`
	Hash        string    `json:"hash"` // hex sha256 of the full key string
	Description string    `json:"description,omitempty"`
	Reusable    bool      `json:"reusable"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at,omitzero"` // zero: never
	Uses        int       `json:"uses"`
	LastUsedBy  string    `json:"last_used_by,omitempty"` // node id
	Revoked     bool      `json:"revoked"`
	// What a node joining with the key gets (ADR-0042).
	Tags             []string       `json:"tags,omitempty"`
	ApproveExit      bool           `json:"approve_exit,omitempty"`
	ApproveRoutes    []netip.Prefix `json:"approve_routes,omitempty"`
	ApproveAllRoutes bool           `json:"approve_all_routes,omitempty"`
}

// GetAuthKey returns the auth key with the given id.
func (s *Store) GetAuthKey(id string) (*AuthKey, error) {
	return getJSON[AuthKey](s, bucketAuthKeys, id)
}

// ListAuthKeys returns all auth keys.
func (s *Store) ListAuthKeys() ([]*AuthKey, error) { return listJSON[AuthKey](s, bucketAuthKeys) }

// Tx is a read-write transaction. Everything written through one Tx is
// committed together or not at all.
type Tx struct{ tx *bolt.Tx }

// Update runs fn in a single read-write transaction. bbolt serialises
// writers, so a read followed by a write inside fn cannot interleave with
// another Update.
func (s *Store) Update(fn func(*Tx) error) error {
	return s.db.Update(func(tx *bolt.Tx) error { return fn(&Tx{tx}) })
}

// PutNode inserts or replaces a node.
func (t *Tx) PutNode(n *Node) error { return putJSON(t.tx.Bucket(bucketNodes), n.ID, n) }

// DeleteNode removes a node.
func (t *Tx) DeleteNode(id string) error { return t.tx.Bucket(bucketNodes).Delete([]byte(id)) }

// GetAuthKey returns the auth key with the given id, or ErrNotFound.
func (t *Tx) GetAuthKey(id string) (*AuthKey, error) {
	return getJSONTx[AuthKey](t.tx, bucketAuthKeys, id)
}

// PutAuthKey inserts or replaces an auth key.
func (t *Tx) PutAuthKey(k *AuthKey) error { return putJSON(t.tx.Bucket(bucketAuthKeys), k.ID, k) }

// Revoke records a revocation.
func (t *Tx) Revoke(r *Revocation) error {
	return putJSON(t.tx.Bucket(bucketRevoked), r.PublicKey, r)
}

// SetVersion persists the network-map version.
func (t *Tx) SetVersion(v uint64) error {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return t.tx.Bucket(bucketMeta).Put(keyVersion, b[:])
}

// Rotation is a server key rotation in progress (ADR-0036): the previous
// X25519 key, still accepted until PrevUntil, and the next TLS key, which
// replaces the current one at TLSSwitchAt. Nil keys: nothing pending.
type Rotation struct {
	PrevKey     *wgtypes.Key
	PrevUntil   time.Time
	NextTLS     *ecdsa.PrivateKey
	TLSSwitchAt time.Time
}

// Rotation returns the rotation in progress.
func (s *Store) Rotation() (Rotation, error) {
	var r Rotation
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketMeta)
		if v := b.Get(keyServerPrev); len(v) == wgtypes.KeyLen {
			var k wgtypes.Key
			copy(k[:], v)
			r.PrevKey, r.PrevUntil = &k, getTime(b, keyServerPrevUntil)
		}
		if v := b.Get(keyTLSNext); v != nil {
			k, err := parseTLSKey(v)
			if err != nil {
				return err
			}
			r.NextTLS, r.TLSSwitchAt = k, getTime(b, keyTLSSwitchAt)
		}
		return nil
	})
	return r, err
}

// RotateServerKey makes next the server's X25519 key and keeps the current
// one as previous key until until, replacing an older previous key.
func (t *Tx) RotateServerKey(next wgtypes.Key, until time.Time) error {
	b := t.tx.Bucket(bucketMeta)
	cur := b.Get(keyServer)
	if len(cur) != wgtypes.KeyLen {
		return errors.New("store: no server key to rotate")
	}
	if err := b.Put(keyServerPrev, append([]byte(nil), cur...)); err != nil {
		return err
	}
	if err := putTime(b, keyServerPrevUntil, until); err != nil {
		return err
	}
	return b.Put(keyServer, next[:])
}

// DropPreviousKey ends the grace period of the previous X25519 key.
func (t *Tx) DropPreviousKey() error {
	b := t.tx.Bucket(bucketMeta)
	if err := b.Delete(keyServerPrev); err != nil {
		return err
	}
	return b.Delete(keyServerPrevUntil)
}

// SetNextTLSKey stores the TLS key that replaces the current one at at,
// replacing a pending one.
func (t *Tx) SetNextTLSKey(k *ecdsa.PrivateKey, at time.Time) error {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return err
	}
	b := t.tx.Bucket(bucketMeta)
	if err := b.Put(keyTLSNext, der); err != nil {
		return err
	}
	return putTime(b, keyTLSSwitchAt, at)
}

// PromoteTLSKey makes the next TLS key the current one.
func (t *Tx) PromoteTLSKey() error {
	b := t.tx.Bucket(bucketMeta)
	next := b.Get(keyTLSNext)
	if next == nil {
		return errors.New("store: no next TLS key")
	}
	if err := b.Put(keyTLS, append([]byte(nil), next...)); err != nil {
		return err
	}
	if err := b.Delete(keyTLSNext); err != nil {
		return err
	}
	return b.Delete(keyTLSSwitchAt)
}

func parseTLSKey(der []byte) (*ecdsa.PrivateKey, error) {
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("stored TLS key: %w", err)
	}
	k, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("stored TLS key has unexpected type %T", parsed)
	}
	return k, nil
}

func getTime(b *bolt.Bucket, key []byte) time.Time {
	v := b.Get(key)
	if len(v) != 8 {
		return time.Time{}
	}
	return time.Unix(int64(binary.BigEndian.Uint64(v)), 0).UTC()
}

func putTime(b *bolt.Bucket, key []byte, t time.Time) error {
	return b.Put(key, binary.BigEndian.AppendUint64(nil, uint64(t.Unix())))
}

// Policy returns the stored access policy, raw JSON, or nil (ADR-0038).
func (s *Store) Policy() ([]byte, error) {
	var out []byte
	err := s.db.View(func(tx *bolt.Tx) error {
		if v := tx.Bucket(bucketMeta).Get(keyPolicy); v != nil {
			out = append([]byte(nil), v...)
		}
		return nil
	})
	return out, err
}

// SetPolicy stores the access policy; nil deletes it.
func (t *Tx) SetPolicy(raw []byte) error {
	b := t.tx.Bucket(bucketMeta)
	if raw == nil {
		return b.Delete(keyPolicy)
	}
	return b.Put(keyPolicy, raw)
}

// Backup writes a consistent copy of the database to w while it stays in
// use (ADR-0039).
func (s *Store) Backup(w io.Writer) (int64, error) {
	var n int64
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		n, err = tx.WriteTo(w)
		return err
	})
	return n, err
}

// ErrInUse: another process, normally the running server, holds the lock
// on the database. Callers say what to do about it.
var ErrInUse = errors.New("another process has the database open")

// Summary describes a database file, for checking a backup.
type Summary struct {
	Nodes, AuthKeys, Revoked int
	Version                  uint64
	ServerKey                wgtypes.Key // public
	TLSKey                   *ecdsa.PublicKey
	NextTLSKey               *ecdsa.PublicKey // pending rotation (ADR-0036)
	Policy                   bool             // access rules set (ADR-0038)
}

// Inspect opens the database at path read-only and summarizes it. It
// fails with ErrInUse while the server runs on it, and if the file is not
// a Nimbus server database.
func Inspect(path string) (Summary, error) {
	db, err := openReadOnly(path)
	if err != nil {
		return Summary{}, err
	}
	defer db.Close()
	var sum Summary
	err = db.View(func(tx *bolt.Tx) error {
		meta := tx.Bucket(bucketMeta)
		if meta == nil || tx.Bucket(bucketNodes) == nil {
			return errors.New("no nodes or meta bucket")
		}
		k := meta.Get(keyServer)
		if len(k) != wgtypes.KeyLen {
			return errors.New("no server key")
		}
		sum.ServerKey = wgtypes.Key(k).PublicKey()
		if v := meta.Get(keyVersion); len(v) == 8 {
			sum.Version = binary.BigEndian.Uint64(v)
		}
		for key, dst := range map[string]**ecdsa.PublicKey{string(keyTLS): &sum.TLSKey, string(keyTLSNext): &sum.NextTLSKey} {
			if v := meta.Get([]byte(key)); v != nil {
				pk, err := parseTLSKey(v)
				if err != nil {
					return err
				}
				*dst = &pk.PublicKey
			}
		}
		sum.Policy = meta.Get(keyPolicy) != nil
		count := func(name []byte) int {
			if b := tx.Bucket(name); b != nil {
				return b.Stats().KeyN
			}
			return 0
		}
		sum.Nodes, sum.AuthKeys, sum.Revoked = count(bucketNodes), count(bucketAuthKeys), count(bucketRevoked)
		return nil
	})
	if err != nil {
		return Summary{}, fmt.Errorf("%s is not a usable server database: %w", path, err)
	}
	return sum, nil
}

// RaiseVersion sets the stored map version to at least v, so that a
// restored database does not go back behind what agents have seen.
func RaiseVersion(path string, v uint64) error {
	s, err := Open(path)
	if err != nil {
		return err
	}
	defer s.Close()
	cur, err := s.Version()
	if err != nil || cur >= v {
		return err
	}
	return s.Update(func(tx *Tx) error { return tx.SetVersion(v) })
}

// BackupFile writes a consistent copy of the database at path, which no
// server may have open, to w.
func BackupFile(path string, w io.Writer) (int64, error) {
	db, err := openReadOnly(path)
	if err != nil {
		return 0, err
	}
	defer db.Close()
	return (&Store{db: db}).Backup(w)
}

// openReadOnly opens the database at path, which must exist, read-only:
// ErrInUse if a server has it open.
func openReadOnly(path string) (*bolt.DB, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{ReadOnly: true, Timeout: time.Second})
	if errors.Is(err, bolt.ErrTimeout) {
		return nil, ErrInUse
	}
	if err != nil {
		return nil, fmt.Errorf("%s is not a server database: %w", path, err)
	}
	return db, nil
}

package regauth

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/keans/nimbus/internal/proto"
)

// legacyMAC is the MAC as first written, before the shared helper: the
// proofs must stay byte for byte the same, or deployed nodes and servers
// stop understanding each other.
func legacyMAC(label string, priv, pub wgtypes.Key, ts int64, fields ...string) []byte {
	shared, _ := curve25519.X25519(priv[:], pub[:])
	k := sha256.Sum256(append([]byte(label), shared...))
	m := hmac.New(sha256.New, k[:])
	for _, f := range append([]string{label}, fields...) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(f)))
		m.Write(n[:])
		m.Write([]byte(f))
	}
	var t [8]byte
	binary.BigEndian.PutUint64(t[:], uint64(ts))
	m.Write(t[:])
	return m.Sum(nil)
}

func TestProofsUnchanged(t *testing.T) {
	node, _ := wgtypes.GeneratePrivateKey()
	old, _ := wgtypes.GeneratePrivateKey()
	srv, _ := wgtypes.GeneratePrivateKey()
	sp := srv.PublicKey()
	req := &proto.RegisterRequest{PublicKey: node.PublicKey().String(), Hostname: "h", Endpoint: "192.0.2.1:51820",
		LocalEndpoint: "10.0.0.2:51820", Timestamp: 1_800_000_000_123, RotateFrom: old.PublicKey().String(),
		AuthKey: "an-auth-key-0123456789", AdvertiseExit: true,
		AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("192.168.2.0/24"), netip.MustParsePrefix("10.1.0.0/16")}}
	keySum := sha256.Sum256([]byte(req.AuthKey))

	got, err := compute(node, sp, sp, req)
	if err != nil {
		t.Fatal(err)
	}
	// v3 (ADR-0067): the offers, routes sorted, and the auth key's digest.
	if want := legacyMAC("nimbus register v3", node, sp, req.Timestamp, req.PublicKey, req.Hostname, req.Endpoint, req.LocalEndpoint,
		"true", "10.1.0.0/16,192.168.2.0/24", hex.EncodeToString(keySum[:]), sp.String()); !bytes.Equal(got, want) {
		t.Fatal("registration proof changed")
	}
	got, err = computeRotation(old, sp, sp, req)
	if err != nil {
		t.Fatal(err)
	}
	if want := legacyMAC(rotateLabel, old, sp, req.Timestamp, req.RotateFrom, req.PublicKey, sp.String()); !bytes.Equal(got, want) {
		t.Fatal("rotation proof changed")
	}
	shared, _ := curve25519.X25519(node[:], sp[:])
	want := sha256.Sum256(append([]byte("any label"), shared...))
	if k, err := DeriveKey("any label", node, sp); err != nil || !bytes.Equal(k, want[:]) {
		t.Fatal("DeriveKey changed")
	}
}

// Changing a field the server acts on breaks the proof (ADR-0067).
func TestProofCoversOffers(t *testing.T) {
	node, _ := wgtypes.GeneratePrivateKey()
	srv, _ := wgtypes.GeneratePrivateKey()
	base := proto.RegisterRequest{PublicKey: node.PublicKey().String(), Hostname: "h", Endpoint: "192.0.2.1:51820",
		Timestamp: 1_800_000_000_123, AuthKey: "an-auth-key-0123456789",
		AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}}
	if err := Sign(node, srv.PublicKey(), &base); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*proto.RegisterRequest){
		"exit": func(r *proto.RegisterRequest) { r.AdvertiseExit = true },
		"routes": func(r *proto.RegisterRequest) {
			r.AdvertiseRoutes = append(r.AdvertiseRoutes, netip.MustParsePrefix("0.0.0.0/1"))
		},
		"auth key": func(r *proto.RegisterRequest) { r.AuthKey = "another-auth-key-012345" },
	} {
		req := base
		req.AdvertiseRoutes = slices.Clone(base.AdvertiseRoutes)
		change(&req)
		if err := Verify(srv, &req, time.UnixMilli(req.Timestamp)); err == nil {
			t.Errorf("%s changed, proof still valid", name)
		}
	}
	// The order of the routes does not matter.
	req := base
	req.AdvertiseRoutes = []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}
	if err := Verify(srv, &req, time.UnixMilli(req.Timestamp)); err != nil {
		t.Fatal(err)
	}
}

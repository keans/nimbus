package regauth

import (
	"errors"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/keans/nimbus/internal/proto"
)

func TestSignVerify(t *testing.T) {
	srv, _ := wgtypes.GeneratePrivateKey()
	node, _ := wgtypes.GeneratePrivateKey()
	other, _ := wgtypes.GeneratePrivateKey()
	now := time.Now()
	req := func() *proto.RegisterRequest {
		return &proto.RegisterRequest{PublicKey: node.PublicKey().String(), Hostname: "a",
			Endpoint: "192.0.2.1:51820", Timestamp: now.UnixMilli()}
	}

	r := req()
	if err := Sign(node, srv.PublicKey(), r); err != nil {
		t.Fatal(err)
	}
	if err := Verify(srv, r, now); err != nil {
		t.Fatalf("valid proof rejected: %v", err)
	}

	// Tampered field.
	r2 := *r
	r2.Endpoint = "198.51.100.1:51820"
	if err := Verify(srv, &r2, now); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("tampered endpoint: %v", err)
	}
	r2b := *r
	r2b.LocalEndpoint = "10.0.0.5:51820"
	if err := Verify(srv, &r2b, now); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("added local endpoint: %v", err)
	}

	// Signed with a different private key than the claimed public key.
	r3 := req()
	Sign(other, srv.PublicKey(), r3)
	if err := Verify(srv, r3, now); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("wrong key: %v", err)
	}

	// Signed for a different server.
	srv2, _ := wgtypes.GeneratePrivateKey()
	r4 := req()
	Sign(node, srv2.PublicKey(), r4)
	if err := Verify(srv, r4, now); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("other server: %v", err)
	}

	// Stale.
	if err := Verify(srv, r, now.Add(MaxSkew+time.Second)); err == nil {
		t.Fatal("stale request accepted")
	}

	// Garbage proof.
	r5 := *r
	r5.Proof = "zz"
	if err := Verify(srv, &r5, now); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("garbage proof: %v", err)
	}
}

func TestRotationProof(t *testing.T) {
	server, _ := wgtypes.GeneratePrivateKey()
	oldKey, _ := wgtypes.GeneratePrivateKey()
	newKey, _ := wgtypes.GeneratePrivateKey()
	req := proto.RegisterRequest{PublicKey: newKey.PublicKey().String(), Hostname: "n", Endpoint: "192.0.2.1:51820",
		Timestamp: time.Now().UnixMilli()}
	if err := Sign(newKey, server.PublicKey(), &req); err != nil {
		t.Fatal(err)
	}
	if err := SignRotation(oldKey, server.PublicKey(), &req); err != nil {
		t.Fatal(err)
	}
	if err := VerifyRotation(server, &req); err != nil {
		t.Fatalf("valid rotation refused: %v", err)
	}
	other, _ := wgtypes.GeneratePrivateKey()
	for name, mod := range map[string]func(*proto.RegisterRequest){
		"other new key": func(r *proto.RegisterRequest) { r.PublicKey = other.PublicKey().String() },
		"other old key": func(r *proto.RegisterRequest) { r.RotateFrom = other.PublicKey().String() },
		"timestamp":     func(r *proto.RegisterRequest) { r.Timestamp++ },
		"bad proof":     func(r *proto.RegisterRequest) { r.RotateProof = "zz" },
	} {
		r := req
		mod(&r)
		if VerifyRotation(server, &r) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	otherServer, _ := wgtypes.GeneratePrivateKey()
	if VerifyRotation(otherServer, &req) == nil {
		t.Error("accepted by another server")
	}
}

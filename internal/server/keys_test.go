package server

import (
	"net/http"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/regauth"
)

// A node moves to a new key with proof of both keys and keeps its id and
// address; the old key is no longer a member (ADR-0035).
func TestNodeKeyRotation(t *testing.T) {
	_, ts, clk := newTestServer(t)
	oldKey, _ := wgtypes.GeneratePrivateKey()
	first, code := post(t, ts.URL, signedReq(t, ts.URL, oldKey, "n", clk.Now()))
	if code != http.StatusOK {
		t.Fatalf("register: %d", code)
	}
	newKey, _ := wgtypes.GeneratePrivateKey()
	rotation := func(old, next wgtypes.Key, at time.Time) proto.RegisterRequest {
		req := signedReq(t, ts.URL, next, "n", at)
		req.AuthKey = ""
		resign(t, ts.URL, next, &req)
		if err := regauth.SignRotation(old, serverKey(t, ts.URL), &req); err != nil {
			t.Fatal(err)
		}
		return req
	}
	stranger, _ := wgtypes.GeneratePrivateKey()
	if _, code := post(t, ts.URL, rotation(stranger, newKey, clk.Now().Add(time.Second))); code != http.StatusUnauthorized {
		t.Fatalf("rotation from an unknown key without auth key: %d", code)
	}
	bad := rotation(oldKey, newKey, clk.Now().Add(time.Second))
	bad.RotateProof = bad.Proof
	if _, code := post(t, ts.URL, bad); code != http.StatusUnauthorized {
		t.Fatalf("bad rotation proof: %d", code)
	}
	req := rotation(oldKey, newKey, clk.Now().Add(2*time.Second))
	rotated, code := post(t, ts.URL, req)
	if code != http.StatusOK || rotated.NodeID != first.NodeID || rotated.OverlayIP != first.OverlayIP {
		t.Fatalf("rotation: %d, %+v; want id %s and %s", code, rotated, first.NodeID, first.OverlayIP)
	}
	if _, code := post(t, ts.URL, req); code != http.StatusUnauthorized {
		t.Fatalf("replayed rotation: %d", code)
	}
	m, _ := getMap(t, ts.URL, rotated.NodeToken, 0)
	if m.Self.PublicKey != newKey.PublicKey().String() {
		t.Fatalf("map has key %s", m.Self.PublicKey)
	}
	if _, code := getMap(t, ts.URL, first.NodeToken, 0); code != http.StatusUnauthorized {
		t.Fatalf("old token still valid: %d", code)
	}
	again := rotation(oldKey, newKey, clk.Now().Add(3*time.Second)) // a retry after a lost answer
	if r, code := post(t, ts.URL, again); code != http.StatusOK || r.NodeID != first.NodeID {
		t.Fatalf("repeated rotation: %d %+v", code, r)
	}
	old := signedReq(t, ts.URL, oldKey, "n", clk.Now().Add(4*time.Second))
	old.AuthKey = ""
	resign(t, ts.URL, oldKey, &old)
	if _, code := post(t, ts.URL, old); code != http.StatusUnauthorized {
		t.Fatalf("old key still registers: %d", code)
	}
}

// Proofs made with the previous X25519 key work until its grace period
// ends; the self-signed TLS key changes only then (ADR-0036).
func TestServerKeyRotation(t *testing.T) {
	s, ts, clk := newTestServer(t, func(c *Config) { c.SelfSignedTLS = true })
	admin := s.AdminHandler()
	oldPub := serverKey(t, ts.URL)
	oldFP := s.Fingerprint()
	k, _ := wgtypes.GeneratePrivateKey()
	reg, code := post(t, ts.URL, signedReq(t, ts.URL, k, "n", clk.Now()))
	if code != http.StatusOK {
		t.Fatalf("register: %d", code)
	}
	var keys proto.AdminServerKeys
	if code := adminDo(t, admin, "POST", proto.AdminPathServerKeysRotate,
		proto.AdminRotateRequest{X25519: true, TLS: true, Grace: time.Hour}, &keys); code != http.StatusOK {
		t.Fatalf("rotate: %d", code)
	}
	newPub := serverKey(t, ts.URL)
	if newPub == oldPub || keys.PreviousPublicKey != oldPub.String() || keys.TLSFingerprint != oldFP || keys.NextTLSFingerprint == "" {
		t.Fatalf("after rotate: %+v", keys)
	}
	m, _ := getMap(t, ts.URL, reg.NodeToken, 0)
	if m.ServerKey != newPub.String() || len(m.ServerPins) != 2 || m.ServerPins[0] != oldFP || m.ServerPins[1] != keys.NextTLSFingerprint {
		t.Fatalf("map announces key %s, pins %v", m.ServerKey, m.ServerPins)
	}
	withOld := func(at time.Time) int {
		req := proto.RegisterRequest{PublicKey: k.PublicKey().String(), Hostname: "n", Endpoint: "192.0.2.1:51820", Timestamp: at.UnixMilli()}
		if err := regauth.Sign(k, oldPub, &req); err != nil {
			t.Fatal(err)
		}
		_, code := post(t, ts.URL, req)
		return code
	}
	if code := withOld(clk.Now().Add(time.Second)); code != http.StatusOK {
		t.Fatalf("proof with the previous key during the grace period: %d", code)
	}
	clk.Advance(2 * time.Hour)
	s.finishRotations()
	if code := withOld(clk.Now()); code != http.StatusUnauthorized {
		t.Fatalf("proof with the previous key after the grace period: %d", code)
	}
	if s.Fingerprint() != keys.NextTLSFingerprint {
		t.Fatalf("TLS key not switched: %s", s.Fingerprint())
	}
	reg, _ = post(t, ts.URL, signedReq(t, ts.URL, k, "n", clk.Now().Add(time.Second)))
	m, _ = getMap(t, ts.URL, reg.NodeToken, 0)
	if len(m.ServerPins) != 1 || m.ServerPins[0] != keys.NextTLSFingerprint {
		t.Fatalf("pins after the switch: %v", m.ServerPins)
	}
	var now proto.AdminServerKeys
	adminDo(t, admin, "POST", proto.AdminPathServerKeysRotate, proto.AdminRotateRequest{TLS: true}, &now)
	if now.TLSFingerprint == m.ServerPins[0] || now.NextTLSFingerprint != "" || now.PreviousPublicKey != "" {
		t.Fatalf("TLS rotation with grace 0 did not switch at once: %+v", now)
	}
	if code := adminDo(t, admin, "POST", proto.AdminPathServerKeysRotate, proto.AdminRotateRequest{}, nil); code != http.StatusBadRequest {
		t.Fatalf("empty rotation: %d", code)
	}
}

func TestTLSRotationNeedsSelfSigned(t *testing.T) {
	s, _, _ := newTestServer(t)
	code := adminDo(t, s.AdminHandler(), "POST", proto.AdminPathServerKeysRotate, proto.AdminRotateRequest{TLS: true, Grace: time.Hour}, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("TLS rotation with a CA certificate: %d", code)
	}
}

// Admin nodes reach the admin API with their node token; granting admin
// rights stays on the server's socket (ADR-0037).
func TestRemoteAdmin(t *testing.T) {
	s, ts, clk := newTestServer(t)
	reg, _, _ := register(t, ts.URL, "", "laptop", clk)
	call := func(method, path, token string) int {
		req, _ := http.NewRequest(method, ts.URL+proto.PathAdmin+path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := call("GET", proto.AdminPathNodes, "wrong"); code != http.StatusUnauthorized {
		t.Fatalf("unknown token: %d", code)
	}
	if code := call("GET", proto.AdminPathNodes, reg.NodeToken); code != http.StatusForbidden {
		t.Fatalf("node without admin rights: %d", code)
	}
	if code := adminDo(t, s.AdminHandler(), "POST", proto.AdminPathAdmin, proto.AdminRoleRequest{Node: "laptop", Admin: true}, nil); code != http.StatusOK {
		t.Fatalf("grant: %d", code)
	}
	if code := call("GET", proto.AdminPathNodes, reg.NodeToken); code != http.StatusOK {
		t.Fatalf("admin node: %d", code)
	}
	if code := call("GET", proto.AdminPathAuthKeys, reg.NodeToken); code != http.StatusOK {
		t.Fatalf("admin node lists auth keys: %d", code)
	}
	if code := call("POST", proto.AdminPathAdmin, reg.NodeToken); code != http.StatusForbidden {
		t.Fatalf("admin node grants admin rights: %d", code)
	}
	adminDo(t, s.AdminHandler(), "POST", proto.AdminPathAdmin, proto.AdminRoleRequest{Node: "laptop"}, nil)
	if code := call("GET", proto.AdminPathNodes, reg.NodeToken); code != http.StatusForbidden {
		t.Fatalf("withdrawn admin rights: %d", code)
	}
}

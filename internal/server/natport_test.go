package server

import (
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/keans/nimbus/internal/regauth"
)

// Two nodes behind one NAT with the same listen port: the younger is told
// to move, to a port no node behind that NAT uses (ADR-0053).
func TestFreePortBehindSharedNAT(t *testing.T) {
	_, ts, clk := newTestServer(t)
	join := func(k wgtypes.Key, host, local string) int {
		t.Helper()
		req := signedReq(t, ts.URL, k, host, clk.Now())
		req.LocalEndpoint = local
		if err := regauth.Sign(k, serverKey(t, ts.URL), &req); err != nil {
			t.Fatal(err)
		}
		rr, code := post(t, ts.URL, req)
		if code != 200 {
			t.Fatalf("register %s: %d", host, code)
		}
		clk.Advance(time.Second)
		return rr.ListenPort
	}
	a, b, c, d := newKey(t), newKey(t), newKey(t), newKey(t)
	if p := join(a, "a", "10.0.0.1:51820"); p != 0 {
		t.Fatalf("first node told to move to %d", p)
	}
	if p := join(c, "c", "10.0.0.3:51821"); p != 0 {
		t.Fatalf("free port 51821 told to move to %d", p)
	}
	if p := join(b, "b", "10.0.0.2:51820"); p != 51822 {
		t.Fatalf("second node on 51820: suggested %d, want 51822 (51821 is c's)", p)
	}
	if p := join(a, "a", "10.0.0.1:51820"); p != 0 {
		t.Fatalf("older node told to move to %d on re-registration", p)
	}
	if p := join(b, "b", "10.0.0.2:51822"); p != 0 {
		t.Fatalf("moved node told to move again, to %d", p)
	}
	// Same port on the same machine is not a collision: no NAT between.
	if p := join(d, "d", ""); p != 0 {
		t.Fatalf("node without a local endpoint told to move to %d", p)
	}
}

func newKey(t *testing.T) wgtypes.Key {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

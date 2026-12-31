package relay

import (
	"bytes"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/keans/nimbus/internal/stun"
)

func TestHello(t *testing.T) {
	srv, _ := wgtypes.GeneratePrivateKey()
	node, _ := wgtypes.GeneratePrivateKey()
	now := time.Now()
	h, err := Hello(node, srv.PublicKey(), now)
	if err != nil {
		t.Fatal(err)
	}
	pub, ts, err := ParseHello(h)
	if err != nil || pub != node.PublicKey() || ts != now.UnixMilli() {
		t.Fatalf("parse: %v %v %v", pub, ts, err)
	}
	key, _ := HelloKey(srv, pub)
	if err := CheckHello(key, h, now); err != nil {
		t.Fatal(err)
	}
	bad := bytes.Clone(h)
	bad[40] ^= 1 // another timestamp
	if err := CheckHello(key, bad, now); err == nil {
		t.Fatal("tampered hello accepted")
	}
	if err := CheckHello(key, h, now.Add(MaxSkew+time.Second)); err == nil {
		t.Fatal("stale hello accepted")
	}
	other, _ := wgtypes.GeneratePrivateKey()
	okey, _ := HelloKey(other, pub)
	if err := CheckHello(okey, h, now); err == nil {
		t.Fatal("hello for another server accepted")
	}
}

func TestDataFrames(t *testing.T) {
	id, err := ParseID("0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	f := AppendData(nil, TypeSend, id, []byte("ciphertext"))
	if !Is(f) || Type(f) != TypeSend || len(f) != HeaderLen+10 {
		t.Fatalf("frame %x", f)
	}
	got, p, err := ParseData(f)
	if err != nil || got != id || string(p) != "ciphertext" || got.String() != "0123456789abcdef" {
		t.Fatalf("parse: %v %q %v", got, p, err)
	}
	if _, err := ParseID("xyz"); err == nil {
		t.Fatal("bad id accepted")
	}
}

func TestNotConfusedWithSTUNOrWireGuard(t *testing.T) {
	wg := []byte{4, 0, 0, 0, 1, 2, 3, 4}
	if Is(wg) {
		t.Fatal("WireGuard data taken for relay")
	}
	req := stun.Request(stun.NewTxID())
	if Is(req) {
		t.Fatal("STUN taken for relay")
	}
	if stun.IsResponse(AppendData(nil, TypeRecv, ID{}, nil)) {
		t.Fatal("relay taken for STUN")
	}
}

func TestProbeFrames(t *testing.T) {
	n := Nonce{1, 2, 3}
	for _, typ := range []byte{TypePing, TypePong} {
		got, gn, ok := ParseProbe(AppendProbe(nil, typ, n))
		if !ok || got != typ || gn != n {
			t.Fatalf("%d: %d %v %v", typ, got, gn, ok)
		}
	}
	if _, _, ok := ParseProbe(AppendData(nil, TypeSend, ID{1}, []byte("x"))); ok {
		t.Fatal("a send frame parsed as a probe")
	}
	if _, _, ok := ParseProbe(AppendProbe(nil, TypePing, n)[:5]); ok {
		t.Fatal("short probe parsed")
	}
}

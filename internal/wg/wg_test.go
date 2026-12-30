package wg

import (
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestParseStats(t *testing.T) {
	k1, _ := wgtypes.GeneratePrivateKey()
	k2, _ := wgtypes.GeneratePrivateKey()
	p1, p2 := k1.PublicKey(), k2.PublicKey()
	dump := "private_key=00\nlisten_port=51820\n" +
		"public_key=" + KeyHex(p1) + "\nendpoint=192.0.2.1:51820\nlast_handshake_time_sec=1700000000\nlast_handshake_time_nsec=5\nrx_bytes=10\ntx_bytes=20\n" +
		"public_key=" + KeyHex(p2) + "\nlast_handshake_time_sec=0\nlast_handshake_time_nsec=0\nrx_bytes=0\ntx_bytes=0\nerrno=0\n"
	st, err := ParseStats(dump)
	if err != nil {
		t.Fatal(err)
	}
	a := st[p1.String()]
	if a.Endpoint != "192.0.2.1:51820" || a.RxBytes != 10 || a.TxBytes != 20 || a.LastHandshake.Unix() != 1700000000 {
		t.Fatalf("peer1 = %+v", a)
	}
	if b := st[p2.String()]; !b.LastHandshake.IsZero() {
		t.Fatalf("peer2 handshake should be zero: %+v", b)
	}
}

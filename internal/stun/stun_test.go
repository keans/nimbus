package stun

import (
	"context"
	"encoding/hex"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestResponseRoundTrip(t *testing.T) {
	for _, a := range []string{"203.0.113.7:51820", "[2001:db8::1]:4242"} {
		ap := netip.MustParseAddrPort(a)
		id := NewTxID()
		b := Response(id, ap)
		if !IsResponse(b) {
			t.Fatalf("%s: not recognised as a response", a)
		}
		gotID, got, err := ParseResponse(b)
		if err != nil || gotID != id || got != ap {
			t.Fatalf("%s: got %v %v %v", a, gotID, got, err)
		}
	}
}

// RFC 5769 section 2.2: sample IPv4 response.
func TestRFC5769Vector(t *testing.T) {
	b, _ := hex.DecodeString("0101003c2112a442b7e7a701bc34d686fa87dfae" +
		"8022000b7465737420766563746f7220" + // SOFTWARE
		"002000080001a147e112a643" + // XOR-MAPPED-ADDRESS 192.0.2.1:32853
		"00080014" + "2b91f599fd9e90c38c7489f92af9ba53f06be7d7" + // MESSAGE-INTEGRITY (ignored)
		"80280004c07d4c96") // FINGERPRINT (ignored)
	_, ap, err := ParseResponse(b)
	if err != nil || ap != netip.MustParseAddrPort("192.0.2.1:32853") {
		t.Fatalf("got %v %v", ap, err)
	}
}

func TestWireGuardIsNotSTUN(t *testing.T) {
	// A WireGuard handshake initiation: type 1, three zero bytes, then a
	// sender index that happens to equal the magic cookie.
	wg := make([]byte, 148)
	wg[0] = 1
	copy(wg[4:], []byte{0x21, 0x12, 0xa4, 0x42})
	if IsResponse(wg) {
		t.Fatal("WireGuard message taken for STUN")
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	for _, b := range [][]byte{nil, make([]byte, 19), append(Request(NewTxID()), 1)} {
		if _, _, err := ParseResponse(b); err == nil {
			t.Errorf("accepted %x", b)
		}
	}
}

func TestServeAndQuery(t *testing.T) {
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Serve(ctx, srv, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)

	cl, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	qctx, qcancel := context.WithTimeout(ctx, 3*time.Second)
	defer qcancel()
	got, err := Query(qctx, cl, srv.LocalAddr().(*net.UDPAddr).AddrPort())
	if err != nil {
		t.Fatal(err)
	}
	if want := cl.LocalAddr().(*net.UDPAddr).AddrPort(); got != want {
		t.Fatalf("mapped %v, want %v", got, want)
	}
}

// A connected socket, as a sandboxed app must use, gets the same answer
// (ADR-0084).
func TestDialAndQuery(t *testing.T) {
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Serve(ctx, srv, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)

	server := srv.LocalAddr().(*net.UDPAddr).AddrPort()
	cl, err := Dial("udp4", server)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	qctx, qcancel := context.WithTimeout(ctx, 3*time.Second)
	defer qcancel()
	got, err := Query(qctx, cl, server)
	if err != nil {
		t.Fatal(err)
	}
	if want := cl.LocalAddr().(*net.UDPAddr).AddrPort(); got != want {
		t.Fatalf("mapped %v, want %v", got, want)
	}
}

// An answer with the right transaction id from another address is ignored
// (ADR-0067).
func TestQueryIgnoresOtherSenders(t *testing.T) {
	srv, _ := net.ListenPacket("udp", "127.0.0.1:0")
	imposter, _ := net.ListenPacket("udp", "127.0.0.1:0")
	client, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer srv.Close()
	defer imposter.Close()
	defer client.Close()
	real := netip.MustParseAddrPort("198.51.100.7:40000")
	fake := netip.MustParseAddrPort("203.0.113.66:6666")
	go func() {
		buf := make([]byte, MaxPacket)
		n, from, err := srv.ReadFrom(buf)
		if err != nil {
			return
		}
		_, id, _, _ := parse(buf[:n])
		imposter.WriteTo(Response(id, fake), from)
		time.Sleep(50 * time.Millisecond)
		srv.WriteTo(Response(id, real), from)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got, err := Query(ctx, client, srv.LocalAddr().(*net.UDPAddr).AddrPort())
	if err != nil {
		t.Fatal(err)
	}
	if got != real {
		t.Fatalf("got %v, want the server's answer %v", got, real)
	}
}

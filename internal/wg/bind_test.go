package wg

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/keans/nimbus/internal/relay"
	"github.com/keans/nimbus/internal/stun"
)

func TestBindDiscoversAndHidesSTUN(t *testing.T) {
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go stun.Serve(ctx, srv, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)

	b := newBind(conn.NewStdNetBind())
	fns, port, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	// Stand in for wireguard-go's receive loop: record what it would see.
	seen := make(chan []byte, 16)
	for _, fn := range fns {
		go func() {
			bufs, sizes, eps := batch()
			for {
				n, err := fn(bufs, sizes, eps)
				if err != nil {
					return
				}
				for i := range n {
					if sizes[i] > 0 {
						seen <- append([]byte(nil), bufs[i][:sizes[i]]...)
					}
				}
			}
		}()
	}

	d := &Device{bind: b}
	qctx, qcancel := context.WithTimeout(ctx, 3*time.Second)
	defer qcancel()
	got, err := d.Discover(qctx, srv.LocalAddr().(*net.UDPAddr).AddrPort())
	if err != nil {
		t.Fatal(err)
	}
	if got.Port() != port || got.Addr() != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("discovered %v, want 127.0.0.1:%d", got, port)
	}

	// Ordinary traffic still reaches WireGuard.
	c, err := net.Dial("udp4", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port).String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("wireguard-ish payload that is long enough"))
	select {
	case p := <-seen:
		if stun.IsResponse(p) {
			t.Fatal("STUN response leaked to WireGuard")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ordinary packet not delivered")
	}
	select {
	case p := <-seen:
		t.Fatalf("unexpected extra packet %q", p)
	default:
	}
}

// batch returns buffers as wireguard-go passes them: a whole batch, which
// StdNetBind needs on Linux, where it reads into the batch's last slots
// and splits coalesced datagrams into the others.
func batch() ([][]byte, []int, []conn.Endpoint) {
	bufs := make([][]byte, conn.IdealBatchSize)
	for i := range bufs {
		bufs[i] = make([]byte, 1<<16)
	}
	return bufs, make([]int, len(bufs)), make([]conn.Endpoint, len(bufs))
}

// recvLoop stands in for wireguard-go's receive loop and reports what it
// would see.
type recvd struct {
	p  []byte
	ep string
}

func recvLoop(t *testing.T, fns []conn.ReceiveFunc) chan recvd {
	t.Helper()
	ch := make(chan recvd, 16)
	for _, fn := range fns {
		go func() {
			bufs, sizes, eps := batch()
			for {
				n, err := fn(bufs, sizes, eps)
				if err != nil {
					return
				}
				for i := range n {
					if sizes[i] > 0 {
						ch <- recvd{append([]byte(nil), bufs[i][:sizes[i]]...), eps[i].DstToString()}
					}
				}
			}
		}()
	}
	return ch
}

func TestBindRelaysPackets(t *testing.T) {
	srvKey, _ := wgtypes.GeneratePrivateKey()
	relayPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	keyA, _ := wgtypes.GeneratePrivateKey()
	keyB, _ := wgtypes.GeneratePrivateKey()
	idA, _ := relay.ParseID("000000000000000a")
	idB, _ := relay.ParseID("000000000000000b")
	members := map[string]relay.ID{keyA.PublicKey().String(): idA, keyB.PublicKey().String(): idB}
	rs := relay.NewServer(func() []wgtypes.Key { return []wgtypes.Key{srvKey} }, func(pub string) (relay.ID, bool) { id, ok := members[pub]; return id, ok }, nil)
	go stun.Serve(ctx, relayPC, slog.New(slog.NewTextHandler(io.Discard, nil)), rs.Handle)
	relayAP := relayPC.LocalAddr().(*net.UDPAddr).AddrPort()

	open := func(key wgtypes.Key) (*Device, chan recvd) {
		b := newBind(conn.NewStdNetBind())
		fns, _, err := b.Open(0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { b.Close() })
		d := &Device{bind: b}
		if err := d.SetRelay(relayAP); err != nil {
			t.Fatal(err)
		}
		h, _ := relay.Hello(key, srvKey.PublicKey(), time.Now())
		if err := d.SendRelay(h); err != nil {
			t.Fatal(err)
		}
		return d, recvLoop(t, fns)
	}
	a, _ := open(keyA)
	_, gotB := open(keyB)

	ep, err := a.bind.ParseEndpoint("relay:000000000000000b")
	if err != nil {
		t.Fatal(err)
	}
	if ep.DstToString() != "relay:000000000000000b" {
		t.Fatalf("endpoint %s", ep.DstToString())
	}
	// The hellos race the first packets; resend until one arrives.
	deadline := time.After(3 * time.Second)
	for {
		if err := a.bind.Send([][]byte{[]byte("ciphertext")}, ep); err != nil {
			t.Fatal(err)
		}
		select {
		case r := <-gotB:
			if string(r.p) != "ciphertext" || r.ep != "relay:000000000000000a" {
				t.Fatalf("B received %q from %s", r.p, r.ep)
			}
			return
		case <-time.After(100 * time.Millisecond):
		case <-deadline:
			t.Fatal("nothing relayed to B")
		}
	}
}

func TestBindDropsForeignRelayFrames(t *testing.T) {
	b := newBind(conn.NewStdNetBind())
	fns, port, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	got := recvLoop(t, fns)
	d := &Device{bind: b}
	if err := d.SetRelay(netip.MustParseAddrPort("127.0.0.1:9")); err != nil {
		t.Fatal(err)
	}
	// A recv frame that does not come from the relay must not reach
	// WireGuard, wrapped or unwrapped.
	pc, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer pc.Close()
	to := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port))
	pc.WriteTo(relay.AppendData(nil, relay.TypeRecv, relay.ID{1}, []byte("forged")), to)
	pc.WriteTo([]byte("wireguard"), to)
	r := <-got
	if string(r.p) != "wireguard" {
		t.Fatalf("got %q", r.p)
	}
	if _, err := newBind(conn.NewStdNetBind()).ParseEndpoint("relay:000000000000000b"); err == nil {
		t.Fatal("relay endpoint accepted without a relay")
	}
}

// While a relay stream is set, relay frames go over it, and recv frames
// from it reach WireGuard as from the source's relay endpoint; Close ends
// the extra receive function (ADR-0063).
func TestBindRelayStream(t *testing.T) {
	b := newBind(conn.NewStdNetBind())
	fns, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	d := &Device{bind: b}
	if err := d.SetRelay(netip.MustParseAddrPort("127.0.0.1:3478")); err != nil {
		t.Fatal(err)
	}
	node, relaySide := net.Pipe()
	done := d.UseRelayStream(node)
	if !d.RelayStream() {
		t.Fatal("stream not in use")
	}
	peer, _ := relay.ParseID("00000000000000aa")
	ep, err := b.ParseEndpoint(RelayPrefix + peer.String())
	if err != nil {
		t.Fatal(err)
	}

	// Out: a send frame on the stream.
	go func() { _ = b.Send([][]byte{[]byte("wg out")}, ep) }()
	buf := make([]byte, relay.MaxFrame)
	_ = relaySide.SetReadDeadline(time.Now().Add(2 * time.Second))
	f, err := relay.ReadFrame(relaySide, buf)
	if err != nil {
		t.Fatal(err)
	}
	if id, p, _ := relay.ParseData(f); relay.Type(f) != relay.TypeSend || id != peer || string(p) != "wg out" {
		t.Fatalf("stream got %q", f)
	}

	// In: through the last receive function, from the peer's endpoint.
	go func() { _ = relay.WriteFrame(relaySide, relay.AppendData(nil, relay.TypeRecv, peer, []byte("wg in"))) }()
	stream := fns[len(fns)-1]
	bufs, sizes, eps := batch()
	if n, err := stream(bufs, sizes, eps); err != nil || n != 1 || string(bufs[0][:sizes[0]]) != "wg in" ||
		eps[0].DstToString() != RelayPrefix+peer.String() {
		t.Fatalf("received %d %q from %v, %v", n, bufs[0][:sizes[0]], eps[0], err)
	}

	// The stream ends: back to UDP.
	_ = relaySide.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("end of the stream not reported")
	}
	if d.RelayStream() {
		t.Fatal("ended stream still in use")
	}

	ended := make(chan error, 1)
	go func() { _, err := stream(bufs, sizes, eps); ended <- err }()
	_ = b.Close()
	select {
	case err := <-ended:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("after Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("receive function not ended by Close")
	}
}

// A server on loopback answers from 127.0.0.1 when its name resolves to
// 127.0.1.1 on its host; other sources, ports and families do not count
// (ADR-0080).
func TestFromAddrLoopback(t *testing.T) {
	from := func(s string) conn.Endpoint { return &conn.StdNetEndpoint{AddrPort: netip.MustParseAddrPort(s)} }
	server := netip.MustParseAddrPort("127.0.1.1:3478")
	for src, want := range map[string]bool{
		"127.0.1.1:3478":          true,
		"127.0.0.1:3478":          true,
		"127.0.0.1:3479":          false,
		"[::1]:3478":              false,
		"[::ffff:127.0.0.1]:3478": true,
		"192.0.2.1:3478":          false,
	} {
		if got := fromAddr(from(src), server); got != want {
			t.Errorf("from %s to %s: %v", src, server, got)
		}
	}
	public := netip.MustParseAddrPort("159.69.144.16:3478")
	if fromAddr(from("127.0.0.1:3478"), public) || !fromAddr(from("159.69.144.16:3478"), public) {
		t.Error("a public server's address must match exactly")
	}
	if fromAddr(nil, server) || fromAddr(from("127.0.0.1:3478"), netip.AddrPort{}) {
		t.Error("nil source or no server matched")
	}
}

// A ping from a peer's direct endpoint gets a pong from the WireGuard
// socket; one from elsewhere gets nothing. Pongs go to OnPong, and
// neither reaches WireGuard (ADR-0082).
func TestBindProbes(t *testing.T) {
	b := newBind(conn.NewStdNetBind())
	fns, port, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	got := recvLoop(t, fns)
	d := &Device{bind: b}
	pongs := make(chan relay.Nonce, 4)
	d.OnPong(func(from netip.AddrPort, n relay.Nonce) { pongs <- n })
	to := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port))

	peerConn, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer peerConn.Close()
	ping := relay.AppendProbe(nil, relay.TypePing, relay.Nonce{7})
	read := func() ([]byte, bool) {
		buf := make([]byte, 64)
		peerConn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, _, err := peerConn.ReadFrom(buf)
		return buf[:n], err == nil
	}
	// Not a peer's address yet: no answer.
	peerConn.WriteTo(ping, to)
	if p, ok := read(); ok {
		t.Fatalf("answered a stranger: %q", p)
	}
	d.SetProbePeers([]netip.Addr{netip.MustParseAddr("127.0.0.1")})
	peerConn.WriteTo(ping, to)
	p, ok := read()
	if typ, n, valid := relay.ParseProbe(p); !ok || !valid || typ != relay.TypePong || n != (relay.Nonce{7}) {
		t.Fatalf("pong %q %v", p, ok)
	}
	// This node's own ping, and the peer's pong.
	peerAP := peerConn.LocalAddr().(*net.UDPAddr).AddrPort()
	if err := d.Probe(peerAP, relay.Nonce{9}); err != nil {
		t.Fatal(err)
	}
	p, _ = read()
	if typ, n, _ := relay.ParseProbe(p); typ != relay.TypePing || n != (relay.Nonce{9}) {
		t.Fatalf("ping %q", p)
	}
	peerConn.WriteTo(relay.AppendProbe(nil, relay.TypePong, relay.Nonce{9}), to)
	select {
	case n := <-pongs:
		if n != (relay.Nonce{9}) {
			t.Fatalf("pong nonce %v", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no pong")
	}
	// Nothing of it reached WireGuard.
	peerConn.WriteTo([]byte("wireguard"), to)
	if r := <-got; string(r.p) != "wireguard" {
		t.Fatalf("got %q", r.p)
	}
}

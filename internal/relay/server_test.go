package relay

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type node struct {
	key  wgtypes.Key
	id   ID
	addr netip.AddrPort
}

func newNode(t *testing.T, sid, addr string) node {
	t.Helper()
	k, _ := wgtypes.GeneratePrivateKey()
	id, err := ParseID(sid)
	if err != nil {
		t.Fatal(err)
	}
	return node{k, id, netip.MustParseAddrPort(addr)}
}

func TestServerForwardsBetweenMembers(t *testing.T) {
	srv, _ := wgtypes.GeneratePrivateKey()
	a := newNode(t, "000000000000000a", "198.51.100.1:40000")
	b := newNode(t, "000000000000000b", "203.0.113.9:50000")
	stranger := newNode(t, "00000000000000cc", "192.0.2.7:1")
	members := map[string]ID{a.key.PublicKey().String(): a.id, b.key.PublicKey().String(): b.id}
	now := time.Unix(1_800_000_000, 0)
	s := NewServer(func() []wgtypes.Key { return []wgtypes.Key{srv} }, func(pub string) (ID, bool) { id, ok := members[pub]; return id, ok }, func() time.Time { return now })

	hello := func(n node, at time.Time, from netip.AddrPort) {
		h, err := Hello(n.key, srv.PublicKey(), at)
		if err != nil {
			t.Fatal(err)
		}
		s.hello(h, addr{udp: from})
	}
	send := func(from node, to ID) (netip.AddrPort, []byte, bool) {
		p := AppendData(nil, TypeSend, to, []byte("wg"))
		dst, ok := s.route(p, addr{udp: from.addr})
		return dst.udp, p, ok
	}

	hello(a, now, a.addr)
	if _, _, ok := send(a, b.id); ok {
		t.Fatal("forwarded to a node that has not said hello")
	}
	hello(b, now, b.addr)
	hello(stranger, now, stranger.addr)
	dst, p, ok := send(a, b.id)
	if !ok || dst != b.addr {
		t.Fatalf("route a->b: %v %v", dst, ok)
	}
	if id, pkt, _ := ParseData(p); Type(p) != TypeRecv || id != a.id || string(pkt) != "wg" {
		t.Fatalf("recv frame %x", p)
	}
	if _, _, ok := send(stranger, a.id); ok {
		t.Fatal("non-member's frame forwarded")
	}
	if _, _, ok := send(a, stranger.id); ok {
		t.Fatal("frame forwarded to non-member")
	}

	// A replayed hello cannot move a's address.
	evil := netip.MustParseAddrPort("192.0.2.66:6666")
	h, _ := Hello(a.key, srv.PublicKey(), now)
	s.hello(h, addr{udp: evil})
	if dst, _, _ := send(b, a.id); dst != a.addr {
		t.Fatalf("replayed hello moved a to %v", dst)
	}
	// A newer one does (the NAT mapping changed).
	moved := netip.MustParseAddrPort("198.51.100.1:40001")
	hello(a, now.Add(time.Second), moved)
	if dst, _, _ := send(b, a.id); dst != moved {
		t.Fatalf("a not moved: %v", dst)
	}
	if _, ok := s.route(AppendData(nil, TypeSend, b.id, nil), addr{udp: a.addr}); ok {
		t.Fatal("a's old address still accepted")
	}

	// Removal from the network stops relaying at once.
	delete(members, b.key.PublicKey().String())
	if _, _, ok := send(a, b.id); ok {
		t.Fatal("forwarded to a removed node")
	}
	members[b.key.PublicKey().String()] = b.id

	// Silence expires.
	now = now.Add(Expiry + time.Second)
	if _, _, ok := send(a, b.id); ok {
		t.Fatal("forwarded to an expired node")
	}
}

func TestServerHandleWritesToDestination(t *testing.T) {
	srv, _ := wgtypes.GeneratePrivateKey()
	pcA, _ := net.ListenPacket("udp", "127.0.0.1:0")
	pcB, _ := net.ListenPacket("udp", "127.0.0.1:0")
	relayPC, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer pcA.Close()
	defer pcB.Close()
	defer relayPC.Close()
	a := newNode(t, "000000000000000a", pcA.LocalAddr().String())
	b := newNode(t, "000000000000000b", pcB.LocalAddr().String())
	members := map[string]ID{a.key.PublicKey().String(): a.id, b.key.PublicKey().String(): b.id}
	s := NewServer(func() []wgtypes.Key { return []wgtypes.Key{srv} }, func(pub string) (ID, bool) { id, ok := members[pub]; return id, ok }, nil)
	for _, n := range []node{a, b} {
		h, _ := Hello(n.key, srv.PublicKey(), time.Now())
		s.Handle(relayPC, h, n.addr)
	}
	s.Handle(relayPC, AppendData(nil, TypeSend, b.id, []byte("ciphertext")), a.addr)
	buf := make([]byte, 100)
	pcB.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := pcB.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if id, pkt, _ := ParseData(buf[:n]); id != a.id || string(pkt) != "ciphertext" {
		t.Fatalf("got %x", buf[:n])
	}
	// Counted for the metrics (ADR-0049): one packet forwarded, from a
	// alone; one to a node that never said hello dropped.
	s.Handle(relayPC, AppendData(nil, TypeSend, ID{9}, []byte("x")), a.addr)
	if st := s.Stats(); st != (Stats{Nodes: 1, Forwarded: 1, Bytes: uint64(len("ciphertext")), Dropped: 1}) {
		t.Fatalf("stats %+v", st)
	}
}

// With a rate, a node may send a second's worth at once, then what refills;
// packets over it are dropped and counted, and a new hello does not refill
// the budget (ADR-0066).
func TestServerRateLimitsSenders(t *testing.T) {
	srv, _ := wgtypes.GeneratePrivateKey()
	a := newNode(t, "000000000000000a", "198.51.100.1:40000")
	b := newNode(t, "000000000000000b", "203.0.113.9:50000")
	members := map[string]ID{a.key.PublicKey().String(): a.id, b.key.PublicKey().String(): b.id}
	now := time.Unix(1_800_000_000, 0)
	s := NewServer(func() []wgtypes.Key { return []wgtypes.Key{srv} }, func(pub string) (ID, bool) { id, ok := members[pub]; return id, ok }, func() time.Time { return now })
	const rate = 100_000 // bytes a second, above the minimum burst
	s.SetRate(rate)
	hello := func(n node) {
		h, _ := Hello(n.key, srv.PublicKey(), now)
		s.hello(h, addr{udp: n.addr})
	}
	hello(a)
	hello(b)
	pkt := make([]byte, 1000)
	send := func(from node, to ID) bool {
		_, ok := s.route(AppendData(nil, TypeSend, to, pkt), addr{udp: from.addr})
		return ok
	}
	for i := range rate / len(pkt) {
		if !send(a, b.id) {
			t.Fatalf("packet %d within the burst dropped", i)
		}
	}
	if send(a, b.id) {
		t.Fatal("packet over the burst forwarded")
	}
	if !send(b, a.id) {
		t.Fatal("b limited by a's traffic")
	}
	now = now.Add(time.Second / 10) // a tenth refills 10 packets
	hello(a)
	for i := range 10 {
		if !send(a, b.id) {
			t.Fatalf("refilled packet %d dropped", i)
		}
	}
	if send(a, b.id) {
		t.Fatal("hello refilled the budget")
	}
	if st := s.Stats(); st.Limited != 2 {
		t.Fatalf("limited = %d, want 2", st.Limited)
	}
	s.SetRate(0)
	if !send(a, b.id) {
		t.Fatal("limit not lifted")
	}
}

// During a server key rotation, hellos made with the previous key are
// accepted until it is dropped (ADR-0036).
func TestServerAcceptsPreviousKey(t *testing.T) {
	cur, _ := wgtypes.GeneratePrivateKey()
	prev, _ := wgtypes.GeneratePrivateKey()
	a := newNode(t, "000000000000000a", "198.51.100.1:40000")
	keys := []wgtypes.Key{cur, prev}
	now := time.Unix(1_800_000_000, 0)
	s := NewServer(func() []wgtypes.Key { return keys }, func(string) (ID, bool) { return a.id, true },
		func() time.Time { return now })
	known := func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.byID[a.id] != nil
	}
	for i, sk := range []wgtypes.Key{prev, cur} {
		h, _ := Hello(a.key, sk.PublicKey(), now.Add(time.Duration(i)*time.Second))
		s.hello(h, addr{udp: a.addr})
		if !known() {
			t.Fatalf("hello for server key %d refused", i)
		}
	}
	keys = []wgtypes.Key{cur}
	s.mu.Lock()
	delete(s.byID, a.id)
	s.mu.Unlock()
	h, _ := Hello(a.key, prev.PublicKey(), now.Add(5*time.Second))
	s.hello(h, addr{udp: a.addr})
	if known() {
		t.Fatal("hello for a dropped server key accepted")
	}
}

// A hello stays unusable after the node's entry is gone, while it is
// still within MaxSkew (ADR-0067).
func TestHelloReplayAfterExpiry(t *testing.T) {
	srv, _ := wgtypes.GeneratePrivateKey()
	a := newNode(t, "000000000000000a", "198.51.100.1:40000")
	b := newNode(t, "000000000000000b", "203.0.113.9:50000")
	members := map[string]ID{a.key.PublicKey().String(): a.id, b.key.PublicKey().String(): b.id}
	now := time.Unix(1_800_000_000, 0)
	s := NewServer(func() []wgtypes.Key { return []wgtypes.Key{srv} }, func(pub string) (ID, bool) { id, ok := members[pub]; return id, ok }, func() time.Time { return now })
	ha, _ := Hello(a.key, srv.PublicKey(), now)
	s.hello(ha, addr{udp: a.addr})
	// a falls silent; a later hello by b sweeps a's entry.
	now = now.Add(Expiry + time.Second)
	hb, _ := Hello(b.key, srv.PublicKey(), now)
	s.hello(hb, addr{udp: b.addr})
	s.mu.Lock()
	_, kept := s.byID[a.id]
	s.mu.Unlock()
	if kept {
		t.Fatal("a's entry not swept")
	}
	evil := netip.MustParseAddrPort("192.0.2.66:6666")
	s.hello(ha, addr{udp: evil})
	if _, ok := s.route(AppendData(nil, TypeSend, a.id, []byte("x")), addr{udp: b.addr}); ok {
		t.Fatal("replayed hello accepted after a's entry expired")
	}
	// Memos go once a hello could no longer pass CheckHello.
	now = now.Add(memoKeep + Expiry)
	s.hello(func() []byte { h, _ := Hello(b.key, srv.PublicKey(), now); return h }(), addr{udp: b.addr})
	s.mu.Lock()
	_, kept = s.memos[a.id]
	s.mu.Unlock()
	if kept {
		t.Fatal("a's memo kept forever")
	}
}

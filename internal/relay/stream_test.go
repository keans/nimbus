package relay

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// sentTo records what the relay writes to its UDP socket.
type sentTo struct {
	net.PacketConn
	mu  sync.Mutex
	got map[string][]byte
}

func (c *sentTo) WriteTo(p []byte, a net.Addr) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got[a.String()] = append([]byte(nil), p...)
	return len(p), nil
}

func (c *sentTo) to(a netip.AddrPort) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.got[a.String()]
}

func TestFrames(t *testing.T) {
	var b bytes.Buffer
	for _, f := range [][]byte{[]byte("NR\x0212345678wg"), {}, bytes.Repeat([]byte{1}, MaxFrame)} {
		if err := WriteFrame(&b, f); err != nil {
			t.Fatal(err)
		}
	}
	if err := WriteFrame(&b, make([]byte, MaxFrame+1)); err == nil {
		t.Fatal("oversized frame written")
	}
	buf := make([]byte, MaxFrame)
	for _, want := range []int{13, 0, MaxFrame} {
		f, err := ReadFrame(&b, buf)
		if err != nil || len(f) != want {
			t.Fatalf("frame of %d bytes: %d, %v", want, len(f), err)
		}
	}
	if _, err := ReadFrame(&b, buf); err == nil {
		t.Fatal("read past the end")
	}
}

// A node on a stream (ADR-0063) and a node on UDP reach each other
// through the relay; a closed stream forgets its node.
func TestServeStream(t *testing.T) {
	srv, _ := wgtypes.GeneratePrivateKey()
	a := newNode(t, "000000000000000a", "198.51.100.1:40000") // UDP
	b := newNode(t, "000000000000000b", "0.0.0.0:0")          // stream
	members := map[string]ID{a.key.PublicKey().String(): a.id, b.key.PublicKey().String(): b.id}
	s := NewServer(func() []wgtypes.Key { return []wgtypes.Key{srv} },
		func(pub string) (ID, bool) { id, ok := members[pub]; return id, ok }, nil)
	pc := &sentTo{got: map[string][]byte{}}

	node, relaySide := net.Pipe()
	served := make(chan struct{})
	go func() { _ = s.ServeStream(relaySide, nil, nil); close(served) }()

	hb, _ := Hello(b.key, srv.PublicKey(), time.Now())
	if err := WriteFrame(node, hb); err != nil {
		t.Fatal(err)
	}
	ha, _ := Hello(a.key, srv.PublicKey(), time.Now())
	s.Handle(pc, ha, a.addr)
	known := func(id ID) bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.byID[id] != nil
	}
	waitFor(t, func() bool { return known(b.id) }, "hello on the stream not accepted")

	// UDP to stream.
	s.Handle(pc, AppendData(nil, TypeSend, b.id, []byte("to b")), a.addr)
	buf := make([]byte, MaxFrame)
	_ = node.SetReadDeadline(time.Now().Add(2 * time.Second))
	f, err := ReadFrame(node, buf)
	if err != nil {
		t.Fatal(err)
	}
	if id, p, _ := ParseData(f); Type(f) != TypeRecv || id != a.id || string(p) != "to b" {
		t.Fatalf("stream got %q", f)
	}

	// Stream to UDP.
	if err := WriteFrame(node, AppendData(nil, TypeSend, a.id, []byte("to a"))); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return pc.to(a.addr) != nil }, "nothing sent to a")
	if id, p, _ := ParseData(pc.to(a.addr)); id != b.id || string(p) != "to a" {
		t.Fatalf("a got %q", pc.to(a.addr))
	}

	_ = node.Close()
	<-served
	if known(b.id) {
		t.Fatal("node of a closed stream still known")
	}
	s.Handle(pc, AppendData(nil, TypeSend, b.id, []byte("gone")), a.addr)
	if st := s.Stats(); st.Forwarded != 2 || st.Dropped != 1 {
		t.Fatalf("stats %+v", st)
	}
}

// A stream must start with an accepted hello.
func TestServeStreamNeedsHello(t *testing.T) {
	srv, _ := wgtypes.GeneratePrivateKey()
	stranger := newNode(t, "00000000000000cc", "0.0.0.0:0")
	s := NewServer(func() []wgtypes.Key { return []wgtypes.Key{srv} }, func(string) (ID, bool) { return ID{}, false }, nil)
	for _, first := range [][]byte{
		AppendData(nil, TypeSend, stranger.id, []byte("wg")),
		func() []byte { h, _ := Hello(stranger.key, srv.PublicKey(), time.Now()); return h }(), // not a member
	} {
		node, relaySide := net.Pipe()
		served := make(chan struct{})
		var err error
		go func() { err = s.ServeStream(relaySide, nil, nil); close(served) }()
		_ = WriteFrame(node, first)
		select {
		case <-served:
			if !errors.Is(err, ErrHelloRejected) {
				t.Fatalf("stream starting with %q: %v, want ErrHelloRejected", first[:3], err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("stream starting with %q kept open", first[:3])
		}
		_ = node.Close()
	}
}

// waitFor polls cond for about a second, failing with msg if it stays false.
func waitFor(t *testing.T, cond func() bool, msg string) {
	t.Helper()
	for i := 0; !cond(); i++ {
		if i > 100 {
			t.Fatal(msg)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// stuckConn is a stream whose node stopped reading: writes block until the
// stream is closed, and reads end when told to.
type stuckConn struct {
	frames chan []byte // what the node sends
	closed chan struct{}
	once   sync.Once
}

func (c *stuckConn) Read(p []byte) (int, error) {
	select {
	case f, ok := <-c.frames:
		if !ok {
			return 0, io.EOF
		}
		return copy(p, f), nil
	case <-c.closed:
		return 0, io.EOF
	}
}

func (c *stuckConn) Write(p []byte) (int, error) {
	<-c.closed
	return 0, io.ErrClosedPipe
}

func (c *stuckConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

// A stream ends even while its writer is stuck on a node that stopped
// reading, and calls accepted once its hello is accepted (ADR-0067).
func TestServeStreamEndsWithStuckWriter(t *testing.T) {
	srv, _ := wgtypes.GeneratePrivateKey()
	a := newNode(t, "000000000000000a", "198.51.100.1:40000")
	b := newNode(t, "000000000000000b", "0.0.0.0:0")
	members := map[string]ID{a.key.PublicKey().String(): a.id, b.key.PublicKey().String(): b.id}
	s := NewServer(func() []wgtypes.Key { return []wgtypes.Key{srv} },
		func(pub string) (ID, bool) { id, ok := members[pub]; return id, ok }, nil)
	c := &stuckConn{frames: make(chan []byte, 4), closed: make(chan struct{})}
	hb, _ := Hello(b.key, srv.PublicKey(), time.Now())
	var framed bytes.Buffer
	_ = WriteFrame(&framed, hb)
	c.frames <- framed.Bytes()
	accepted := make(chan struct{})
	served := make(chan error, 1)
	go func() { served <- s.ServeStream(c, nil, func() { close(accepted) }) }()
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("hello not accepted")
	}
	// a sends to b over UDP; the writer blocks on b's stream.
	ha, _ := Hello(a.key, srv.PublicKey(), time.Now())
	pc := &sentTo{got: map[string][]byte{}}
	s.Handle(pc, ha, a.addr)
	s.Handle(pc, AppendData(nil, TypeSend, b.id, []byte("wg")), a.addr)
	close(c.frames) // the node's side of the stream ends
	select {
	case err := <-served:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stream with a stuck writer did not end")
	}
}

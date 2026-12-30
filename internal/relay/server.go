package relay

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Members looks up a registered node by public key (base64) and returns
// its node id. The relay serves registered nodes only, and calls it for
// every packet: it must be cheap.
type Members func(pub string) (id ID, ok bool)

// Server forwards send frames between nodes that said hello from the
// frame's source address. It runs on the STUN socket of the coordination
// server (ADR-0027), and on streams over its HTTPS port (ADR-0063).
type Server struct {
	keys    func() []wgtypes.Key // the server's private keys, see NewServer
	members Members
	now     func() time.Time

	mu        sync.Mutex
	byID      map[ID]*entry
	memos     map[ID]*memo
	byAddr    map[addr]ID
	macKeys   map[keyPair][]byte // HelloKey per server key and member, see CheckHello
	lastSweep time.Time
	streams   map[uint64]chan []byte // frames waiting to be written to each stream
	pending   int                    // streams that have not said hello yet
	pc        net.PacketConn         // the UDP socket, from Handle
	rate      float64                // bytes a second each node may send, 0 for no limit (ADR-0066)

	nextStream atomic.Uint64

	forwarded, bytes, dropped, limited atomic.Uint64
}

// Stats are the relay's counters since it started, and the nodes that
// sent packets through it within the last Expiry.
type Stats struct {
	Nodes                     int
	Forwarded, Bytes, Dropped uint64
	// Limited are the packets of Dropped that were over a node's rate.
	Limited uint64
}

// Stats returns the relay's counters (ADR-0049).
func (s *Server) Stats() Stats {
	now := s.now()
	s.mu.Lock()
	n := 0
	for _, e := range s.byID {
		if !e.sent.IsZero() && now.Sub(e.sent) <= Expiry {
			n++
		}
	}
	s.mu.Unlock()
	return Stats{Nodes: n, Forwarded: s.forwarded.Load(), Bytes: s.bytes.Load(), Dropped: s.dropped.Load(), Limited: s.limited.Load()}
}

// addr is where a node said hello from: a UDP address, or a stream.
type addr struct {
	udp    netip.AddrPort
	stream uint64 // 0 for UDP
}

const (
	// streamQueue is how many frames may wait for a slow stream; more
	// are dropped, as UDP would.
	streamQueue = 256
	// MaxStreams bounds the streams open at once.
	MaxStreams = 4096
	// MaxPending bounds the streams that have not said hello yet, so
	// clients without credentials cannot hold all of MaxStreams
	// (ADR-0067).
	MaxPending = 256
	// writeWait is how long writing one frame to a stream may take; a
	// node that stops reading loses its stream (ADR-0067).
	writeWait = 10 * time.Second
)

// ErrTooManyStreams: ServeStream refused a stream over MaxStreams.
var ErrTooManyStreams = errors.New("too many relay streams")

// ErrHelloRejected: a stream did not start with a hello the relay
// accepts, in time.
var ErrHelloRejected = errors.New("relay stream without a valid hello")

// helloWait is how long a new stream may take to say hello; agents say it
// at once.
const helloWait = 10 * time.Second

type entry struct {
	addr addr
	pub  string
	seen time.Time // when its hello was accepted
	sent time.Time // when it last sent a packet through the relay
}

// memo is what the relay remembers of a node beyond its entry, which goes
// when its stream ends or it falls silent: the last hello's timestamp, so
// that an older hello cannot be replayed while it is still within MaxSkew,
// and its byte budget, so that reconnecting does not refill it (ADR-0067).
type memo struct {
	ts   int64     // timestamp of the last accepted hello
	seen time.Time // when it was accepted
	// budget is how many bytes the node may still send under the rate,
	// as of filled; it refills at rate up to rateBurst.
	budget float64
	filled time.Time
}

// memoKeep is how long a memo outlives the node's last hello: a hello
// stays within MaxSkew of the relay's clock for at most twice MaxSkew.
const memoKeep = 2 * MaxSkew

// SetRate limits the WireGuard bytes each node may send through the relay
// to bytesPerSecond, with a burst of a second's worth; 0 lifts the limit.
// Packets over it are dropped, as a full link would (ADR-0066).
func (s *Server) SetRate(bytesPerSecond float64) {
	s.mu.Lock()
	s.rate = max(0, bytesPerSecond)
	s.mu.Unlock()
}

// rateBurst is how many bytes a node may send at once under rate: a
// second's worth, and at least a full frame.
func rateBurst(rate float64) float64 { return max(rate, MaxFrame) }

// spendLocked takes n bytes from e's budget, or reports false if it has
// not enough.
func (s *Server) spendLocked(e *memo, n int, now time.Time) bool {
	if s.rate == 0 {
		return true
	}
	burst := rateBurst(s.rate)
	if e.filled.IsZero() {
		e.budget = burst
	} else {
		e.budget = min(burst, e.budget+now.Sub(e.filled).Seconds()*s.rate)
	}
	e.filled = now
	if e.budget < float64(n) {
		return false
	}
	e.budget -= float64(n)
	return true
}

type keyPair struct{ server, node wgtypes.Key }

// NewServer returns a relay that authenticates hellos with the server's
// private keys: the current one, and during a rotation the previous one
// (ADR-0036).
func NewServer(keys func() []wgtypes.Key, members Members, now func() time.Time) *Server {
	if now == nil {
		now = time.Now
	}
	return &Server{keys: keys, members: members, now: now,
		byID: map[ID]*entry{}, memos: map[ID]*memo{}, byAddr: map[addr]ID{}, macKeys: map[keyPair][]byte{}, streams: map[uint64]chan []byte{}}
}

// Handle processes one relay frame received from from. Send frames are
// rewritten in place into recv frames and written to their destination.
func (s *Server) Handle(pc net.PacketConn, p []byte, from netip.AddrPort) {
	if !Is(p) {
		return
	}
	s.mu.Lock()
	s.pc = pc
	s.mu.Unlock()
	s.frame(p, addr{udp: netip.AddrPortFrom(from.Addr().Unmap(), from.Port())})
}

// frame processes one frame from from.
func (s *Server) frame(p []byte, from addr) {
	switch Type(p) {
	case TypeHello:
		s.hello(p, from)
	case TypeSend:
		to, ok := s.route(p, from)
		if !ok || !s.deliver(p, to) {
			s.dropped.Add(1)
			return
		}
		s.forwarded.Add(1)
		s.bytes.Add(uint64(len(p) - HeaderLen))
	}
}

// deliver writes a recv frame to a node's address.
func (s *Server) deliver(p []byte, to addr) bool {
	s.mu.Lock()
	if to.stream == 0 {
		pc := s.pc
		s.mu.Unlock() // no lock held during the write
		if pc == nil {
			return false
		}
		_, err := pc.WriteTo(p, net.UDPAddrFromAddrPort(to.udp))
		return err == nil
	}
	defer s.mu.Unlock() // q is closed under it
	q := s.streams[to.stream]
	if q == nil {
		return false
	}
	select {
	case q <- append([]byte(nil), p...): // p is the reader's buffer
		return true
	default:
		return false
	}
}

// appendFrames appends f and the frames already waiting in q, without
// blocking, until about MaxFrame bytes are collected.
func appendFrames(out, f []byte, q <-chan []byte) []byte {
	for {
		if b, err := AppendFrame(out, f); err == nil {
			out = b
		}
		if len(out) >= MaxFrame {
			return out
		}
		select {
		case g, ok := <-q:
			if !ok {
				return out
			}
			f = g
		default:
			return out
		}
	}
}

// ServeStream relays frames on a stream from a node, such as an upgraded
// HTTPS connection (ADR-0063), until it ends or fails, and closes it. r,
// if not nil, reads c with what is buffered already. The first frame must
// be a hello the relay accepts, else it returns ErrHelloRejected. If c has
// read deadlines, that hello must come within helloWait and the stream
// ends after Expiry without a frame. Frames for the node are written in
// order; if more than streamQueue are waiting, newer ones are dropped,
// and a frame that cannot be written within writeWait ends the stream.
// accepted, if not nil, is called once the hello is accepted.
func (s *Server) ServeStream(c io.ReadWriteCloser, r *bufio.Reader, accepted func()) error {
	id := s.nextStream.Add(1)
	q := make(chan []byte, streamQueue)
	s.mu.Lock()
	if len(s.streams) >= MaxStreams || s.pending >= MaxPending {
		s.mu.Unlock()
		_ = c.Close()
		return ErrTooManyStreams
	}
	s.streams[id] = q
	s.pending++
	s.mu.Unlock()
	pending := true
	endPending := func() {
		if pending {
			pending = false
			s.mu.Lock()
			s.pending--
			s.mu.Unlock()
		}
	}
	defer endPending()
	wdeadline, _ := c.(interface{ SetWriteDeadline(time.Time) error })
	done := make(chan struct{})
	go func() {
		defer close(done)
		var out []byte
		for f := range q {
			// Write what is waiting at once, up to about MaxFrame.
			out = appendFrames(out[:0], f, q)
			if wdeadline != nil {
				_ = wdeadline.SetWriteDeadline(time.Now().Add(writeWait))
			}
			if _, err := c.Write(out); err != nil {
				_ = c.Close() // ends the reader too
				for range q {
				}
				return
			}
		}
	}()
	if r == nil {
		r = bufio.NewReader(c)
	}
	from := addr{stream: id}
	deadline, _ := c.(interface{ SetReadDeadline(time.Time) error })
	buf := make([]byte, MaxFrame)
	read := func(wait time.Duration) []byte {
		if deadline != nil {
			_ = deadline.SetReadDeadline(time.Now().Add(wait))
		}
		p, err := ReadFrame(r, buf)
		if err != nil || !Is(p) {
			return nil
		}
		return p
	}
	result := ErrHelloRejected
	if p := read(helloWait); p != nil && Type(p) == TypeHello {
		s.frame(p, from)
		s.mu.Lock()
		_, ok := s.byAddr[from] // else not a member, or a bad hello
		s.mu.Unlock()
		if ok {
			result = nil
			endPending()
			if accepted != nil {
				accepted()
			}
			for p := read(Expiry); p != nil; p = read(Expiry) {
				s.frame(p, from)
			}
		}
	}
	s.mu.Lock()
	delete(s.streams, id)
	close(q)
	if nid, ok := s.byAddr[from]; ok {
		delete(s.byAddr, from)
		if e := s.byID[nid]; e != nil && e.addr == from {
			delete(s.byID, nid)
		}
	}
	s.mu.Unlock()
	// Closing first ends a write blocked on a node that stopped reading,
	// so the writer cannot hold the stream open.
	_ = c.Close()
	<-done
	return result
}

func (s *Server) hello(p []byte, from addr) {
	pub, ts, err := ParseHello(p)
	if err != nil {
		return
	}
	// Membership first: it is a map lookup, while a new key costs X25519.
	id, ok := s.members(pub.String())
	if !ok {
		return
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	valid := false
	for _, sk := range s.keys() {
		kp := keyPair{sk, pub}
		key := s.macKeys[kp]
		if key == nil {
			if key, err = HelloKey(sk, pub); err != nil {
				return
			}
			s.macKeys[kp] = key
		}
		if CheckHello(key, p, now) == nil {
			valid = true
			break
		}
	}
	if !valid {
		return
	}
	e, m := s.byID[id], s.memos[id]
	if m != nil && ts <= m.ts {
		return // replayed or reordered
	}
	if m == nil {
		m = &memo{}
		s.memos[id] = m
	}
	m.ts, m.seen = ts, now
	if e != nil && e.addr != from {
		delete(s.byAddr, e.addr)
	}
	if other, ok := s.byAddr[from]; ok && other != id {
		// Another node had this address; its NAT mapping is gone.
		delete(s.byID, other)
	}
	ne := &entry{addr: from, pub: pub.String(), seen: now}
	if e != nil {
		ne.sent = e.sent
	}
	s.byID[id] = ne
	s.byAddr[from] = id
	s.sweepLocked(now)
}

// route turns a send frame from a known node into a recv frame for its
// destination and returns the destination's address.
func (s *Server) route(p []byte, from addr) (addr, bool) {
	dst, _, err := ParseData(p)
	if err != nil {
		return addr{}, false
	}
	now := s.now()
	s.mu.Lock()
	src, ok := s.byAddr[from]
	se, de := s.byID[src], s.byID[dst]
	s.mu.Unlock()
	if !ok || se == nil || de == nil || src == dst || now.Sub(se.seen) > Expiry || now.Sub(de.seen) > Expiry {
		return addr{}, false
	}
	// Removed or revoked nodes lose the relay at once, not at expiry.
	if id, ok := s.members(se.pub); !ok || id != src {
		return addr{}, false
	}
	if id, ok := s.members(de.pub); !ok || id != dst {
		return addr{}, false
	}
	s.mu.Lock()
	ok = s.memos[src] != nil && s.spendLocked(s.memos[src], len(p)-HeaderLen, now)
	if ok {
		se.sent = now
	}
	s.mu.Unlock()
	if !ok {
		s.limited.Add(1)
		return addr{}, false
	}
	p[2] = TypeRecv
	copy(p[3:HeaderLen], src[:])
	return de.addr, true
}

// sweepLocked forgets nodes that stopped saying hello, and their keys.
func (s *Server) sweepLocked(now time.Time) {
	if now.Sub(s.lastSweep) < Expiry {
		return
	}
	s.lastSweep = now
	for id, m := range s.memos {
		if now.Sub(m.seen) > memoKeep {
			delete(s.memos, id)
		}
	}
	live := map[string]bool{}
	for id, e := range s.byID {
		if now.Sub(e.seen) > Expiry {
			delete(s.byID, id)
			delete(s.byAddr, e.addr)
			continue
		}
		live[e.pub] = true
	}
	current := map[wgtypes.Key]bool{}
	for _, k := range s.keys() {
		current[k] = true
	}
	for k := range s.macKeys {
		if !live[k.node.String()] || !current[k.server] {
			delete(s.macKeys, k)
		}
	}
}

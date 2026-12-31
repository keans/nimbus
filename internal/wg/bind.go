package wg

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/keans/nimbus/internal/relay"
	"github.com/keans/nimbus/internal/stun"
)

// RelayPrefix starts the UAPI endpoint of a peer reached through the relay:
// "relay:<node id>" (ADR-0027).
const RelayPrefix = "relay:"

// udpBind is WireGuard's UDP socket with STUN and the relay on the side.
//
//   - STUN (ADR-0026): the NAT mapping a peer must use is the one of this
//     very socket, so endpoint discovery sends from it and receives on it.
//     STUN responses are taken out of the receive path; WireGuard skips
//     packets of size zero.
//   - Relay (ADR-0027): a peer endpoint "relay:<node id>" sends through the
//     relay, wrapped in a send frame. Recv frames from the relay are
//     unwrapped and appear to come from the relay endpoint of their source,
//     so WireGuard's roaming moves a peer onto the relay when the peer
//     switched first.
//   - Relay stream (ADR-0063): while one is set, relay frames go over it
//     instead of UDP, and recv frames from it reach WireGuard through an
//     extra receive function.
type udpBind struct {
	conn.Bind
	mu      sync.Mutex
	pending map[stun.TxID]stunWait
	relay   conn.Endpoint // nil until SetRelay
	relayAP netip.AddrPort
	// peers are the relay endpoints handed to WireGuard, one per peer, so
	// that relayed packets need no new endpoint each (cleared by SetRelay).
	peers map[relay.ID]*relayEndpoint

	stream    io.ReadWriteCloser // the relay over HTTPS, or nil
	streamMu  sync.Mutex         // serialises writes to stream, guards streamOut
	streamOut []byte             // the frames of one write to stream
	streamIn  chan streamPacket  // read from stream, for WireGuard
	closing   chan struct{}      // closed by Close, ends the stream's receive function

	// Probes (ADR-0082): pings are answered only from these addresses,
	// the peers' direct endpoints, so the socket reflects nothing to
	// anyone else; pongs go to onPong.
	probeIPs map[netip.Addr]bool
	onPong   func(from netip.AddrPort, n relay.Nonce)
}

type streamPacket struct {
	buf *[]byte // from frameBufs; the receive function puts it back
	ep  conn.Endpoint
}

func newBind(b conn.Bind) *udpBind {
	return &udpBind{Bind: b, pending: map[stun.TxID]stunWait{}, peers: map[relay.ID]*relayEndpoint{},
		streamIn: make(chan streamPacket, 256)}
}

// frameBufs are buffers for relay frames sent, and for packets received
// over the relay stream: relayed packets would otherwise cost
// an allocation each.
var frameBufs = sync.Pool{New: func() any { return new([]byte) }}

// relayPeer returns the relay endpoint of id, or nil without a relay.
func (b *udpBind) relayPeer(id relay.ID) *relayEndpoint {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.relayAP.IsValid() {
		return nil
	}
	e := b.peers[id]
	if e == nil {
		e = &relayEndpoint{id: id, relay: b.relayAP}
		b.peers[id] = e
	}
	return e
}

// fromRelayAddr reports whether from is the relay's address.
func (b *udpBind) fromRelayAddr(from conn.Endpoint) bool {
	b.mu.Lock()
	ap := b.relayAP
	b.mu.Unlock()
	return fromAddr(from, ap)
}

// fromAddr reports whether a packet received from from came from ap.
// For a server on loopback, any loopback address with its port counts:
// the server's name may resolve to 127.0.1.1, as /etc/hosts often has
// it, while a server listening on all addresses answers from 127.0.0.1.
// All of loopback is this host, so nobody else can send from there
// (ADR-0080).
func fromAddr(from conn.Endpoint, ap netip.AddrPort) bool {
	if !ap.IsValid() || from == nil {
		return false
	}
	var src netip.AddrPort
	if se, ok := from.(*conn.StdNetEndpoint); ok {
		src = se.AddrPort // without formatting, per packet
	} else if src, _ = netip.ParseAddrPort(from.DstToString()); !src.IsValid() {
		return false
	}
	if src == ap {
		return true
	}
	a, b := src.Addr().Unmap(), ap.Addr().Unmap()
	return src.Port() == ap.Port() && a.IsLoopback() && b.IsLoopback() && a.Is4() == b.Is4()
}

// stunWait is a STUN query waiting for its answer from server.
type stunWait struct {
	server netip.AddrPort
	ch     chan netip.AddrPort
}

// relayEndpoint is a peer reached through the relay.
type relayEndpoint struct {
	id    relay.ID
	relay netip.AddrPort
}

func (e *relayEndpoint) ClearSrc()           {}
func (e *relayEndpoint) SrcToString() string { return "" }
func (e *relayEndpoint) DstToString() string { return RelayPrefix + e.id.String() }
func (e *relayEndpoint) DstIP() netip.Addr   { return e.relay.Addr() }
func (e *relayEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

// DstToBytes identifies the peer for WireGuard's cookie MACs.
func (e *relayEndpoint) DstToBytes() []byte { return append([]byte(RelayPrefix), e.id[:]...) }

func (b *udpBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.Bind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	for i, fn := range fns {
		fns[i] = func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := fn(bufs, sizes, eps)
			for j := range n {
				p := bufs[j][:sizes[j]]
				switch {
				case stun.IsResponse(p):
					b.deliver(p, eps[j])
					sizes[j] = 0
				case relay.Is(p):
					sizes[j] = 0
					if !b.fromRelayAddr(eps[j]) {
						b.probe(p, eps[j])
						continue
					}
					if data, ep := b.recvFrame(p); ep != nil {
						sizes[j] = copy(bufs[j], data)
						eps[j] = ep
					}
				}
			}
			return n, err
		}
	}
	closing := make(chan struct{})
	b.mu.Lock()
	b.closing = closing
	b.mu.Unlock()
	fns = append(fns, func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		var p streamPacket
		select {
		case p = <-b.streamIn:
		case <-closing:
			return 0, net.ErrClosed
		}
		// Hand WireGuard what is waiting, up to a batch.
		n := 0
		for {
			sizes[n] = copy(bufs[n], *p.buf)
			eps[n] = p.ep
			frameBufs.Put(p.buf)
			if n++; n == len(bufs) {
				return n, nil
			}
			select {
			case p = <-b.streamIn:
			default:
				return n, nil
			}
		}
	})
	return fns, actual, nil
}

// Close ends the relay stream's receive function with the socket's.
func (b *udpBind) Close() error {
	b.mu.Lock()
	if b.closing != nil {
		close(b.closing)
		b.closing = nil
	}
	b.mu.Unlock()
	return b.Bind.Close()
}

// recvFrame unwraps a recv frame from the relay, over UDP or the stream:
// its payload and the relay endpoint of its source, or a nil endpoint if
// p is not a valid recv frame.
func (b *udpBind) recvFrame(p []byte) ([]byte, conn.Endpoint) {
	if relay.Type(p) != relay.TypeRecv {
		return nil, nil
	}
	id, data, err := relay.ParseData(p)
	if err != nil {
		return nil, nil
	}
	if e := b.relayPeer(id); e != nil {
		return data, e
	}
	return nil, nil // the relay went away meanwhile; a nil *relayEndpoint is not a nil Endpoint
}

// probe answers a ping from a peer's direct endpoint, and hands on a pong.
func (b *udpBind) probe(p []byte, from conn.Endpoint) {
	typ, n, ok := relay.ParseProbe(p)
	if !ok || from == nil {
		return
	}
	src, err := netip.ParseAddrPort(from.DstToString())
	if err != nil {
		return
	}
	b.mu.Lock()
	allowed, onPong := b.probeIPs[src.Addr().Unmap()], b.onPong
	b.mu.Unlock()
	switch {
	case typ == relay.TypePing && allowed:
		// To where the ping came from: a NAT may have given the peer
		// another port than it advertised.
		_ = b.Bind.Send([][]byte{relay.AppendProbe(nil, relay.TypePong, n)}, from)
	case typ == relay.TypePong && onPong != nil:
		onPong(src, n)
	}
}

// SetProbePeers sets the addresses whose pings are answered: the peers'
// direct endpoints (ADR-0082).
func (d *Device) SetProbePeers(ips []netip.Addr) {
	m := make(map[netip.Addr]bool, len(ips))
	for _, ip := range ips {
		m[ip.Unmap()] = true
	}
	d.bind.mu.Lock()
	d.bind.probeIPs = m
	d.bind.mu.Unlock()
}

// OnPong sets what receives pongs: their source and nonce. It runs on
// WireGuard's receive path, so it must not block.
func (d *Device) OnPong(fn func(from netip.AddrPort, n relay.Nonce)) {
	d.bind.mu.Lock()
	d.bind.onPong = fn
	d.bind.mu.Unlock()
}

// Probe sends a ping to a peer's direct endpoint, from WireGuard's socket:
// it also opens this side's NAT mapping towards the peer.
func (d *Device) Probe(to netip.AddrPort, n relay.Nonce) error {
	ep, err := d.bind.Bind.ParseEndpoint(to.String())
	if err != nil {
		return err
	}
	return d.bind.Bind.Send([][]byte{relay.AppendProbe(nil, relay.TypePing, n)}, ep)
}

// HasRelay reports whether the relay's address is known: relay endpoints
// work only from then on.
func (d *Device) HasRelay() bool {
	d.bind.mu.Lock()
	defer d.bind.mu.Unlock()
	return d.bind.relayAP.IsValid()
}

// ParseEndpoint also accepts "relay:<node id>".
func (b *udpBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	rest, ok := strings.CutPrefix(s, RelayPrefix)
	if !ok {
		return b.Bind.ParseEndpoint(s)
	}
	id, err := relay.ParseID(rest)
	if err != nil {
		return nil, err
	}
	e := b.relayPeer(id)
	if e == nil {
		return nil, errors.New("no relay configured")
	}
	return e, nil
}

// Send wraps packets for relay endpoints in send frames.
func (b *udpBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	re, ok := ep.(*relayEndpoint)
	if !ok {
		return b.Bind.Send(bufs, ep)
	}
	frames := make([][]byte, len(bufs))
	held := make([]*[]byte, len(bufs))
	for i, p := range bufs {
		held[i] = frameBufs.Get().(*[]byte)
		frames[i] = relay.AppendData((*held[i])[:0], relay.TypeSend, re.id, p)
	}
	err := b.sendFrames(frames)
	// sendFrames has written or copied the frames when it returns.
	for i, h := range held {
		*h = frames[i]
		frameBufs.Put(h)
	}
	return err
}

// deliver hands a STUN answer to the query waiting for it, if it comes
// from the server that query asked: an answer from anyone else could make
// the node advertise a wrong endpoint (ADR-0067).
func (b *udpBind) deliver(p []byte, from conn.Endpoint) {
	id, ap, err := stun.ParseResponse(p)
	if err != nil {
		return
	}
	b.mu.Lock()
	w, ok := b.pending[id]
	b.mu.Unlock()
	if ok && fromAddr(from, w.server) {
		select {
		case w.ch <- ap:
		default:
		}
	}
}

// SetRelay sets the relay's address; peers configured with a relay
// endpoint before keep the old one until they are configured again.
func (d *Device) SetRelay(ap netip.AddrPort) error {
	d.bind.mu.Lock()
	same := ap == d.bind.relayAP
	d.bind.mu.Unlock()
	if same {
		return nil // the agent says hello again; nothing changed
	}
	ep, err := d.bind.Bind.ParseEndpoint(ap.String())
	if err != nil {
		return err
	}
	d.bind.mu.Lock()
	defer d.bind.mu.Unlock()
	d.bind.relay, d.bind.relayAP = ep, ap
	clear(d.bind.peers)
	return nil
}

// SendRelay sends a frame, such as a hello, to the relay: over the relay
// stream if there is one.
func (d *Device) SendRelay(frame []byte) error {
	return d.bind.sendFrames([][]byte{frame})
}

// sendFrames sends relay frames over the relay stream if there is one,
// else over UDP to the relay.
func (b *udpBind) sendFrames(frames [][]byte) error {
	b.mu.Lock()
	dst, stream := b.relay, b.stream
	b.mu.Unlock()
	switch {
	case stream != nil:
		return b.writeStream(stream, frames)
	case dst != nil:
		return b.Bind.Send(frames, dst)
	}
	return errors.New("no relay configured")
}

// writeStream writes frames to the relay stream; a failed write closes it,
// which ends its reader.
func (b *udpBind) writeStream(s io.ReadWriteCloser, frames [][]byte) error {
	b.streamMu.Lock()
	defer b.streamMu.Unlock()
	out := b.streamOut[:0]
	for _, f := range frames {
		var err error
		if out, err = relay.AppendFrame(out, f); err != nil {
			return err
		}
	}
	b.streamOut = out
	if _, err := s.Write(out); err != nil {
		_ = s.Close()
		return err
	}
	return nil
}

// UseRelayStream sends relay frames over s instead of UDP until s fails
// or StopRelayStream (ADR-0063). The channel reports why s ended. Recv
// frames read from s reach WireGuard like those from the relay's UDP
// address; when WireGuard falls behind, they are dropped, as UDP would.
func (d *Device) UseRelayStream(s io.ReadWriteCloser) <-chan error {
	b := d.bind
	b.swapStream(s)
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, relay.MaxFrame)
		for {
			f, err := relay.ReadFrame(s, buf)
			if err != nil {
				b.mu.Lock()
				if b.stream == s {
					b.stream = nil
				}
				b.mu.Unlock()
				_ = s.Close()
				done <- err
				return
			}
			if !relay.Is(f) {
				continue
			}
			p, ep := b.recvFrame(f)
			if ep == nil {
				continue
			}
			h := frameBufs.Get().(*[]byte)
			*h = append((*h)[:0], p...)
			select {
			case b.streamIn <- streamPacket{h, ep}:
			default:
				frameBufs.Put(h)
			}
		}
	}()
	return done
}

// StopRelayStream goes back to the relay over UDP.
func (d *Device) StopRelayStream() { d.bind.swapStream(nil) }

// RelayStream reports whether relay frames go over a stream.
func (d *Device) RelayStream() bool {
	d.bind.mu.Lock()
	defer d.bind.mu.Unlock()
	return d.bind.stream != nil
}

// swapStream makes s the relay stream, nil for none, and closes the old one.
func (b *udpBind) swapStream(s io.ReadWriteCloser) {
	b.mu.Lock()
	old := b.stream
	b.stream = s
	b.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
}

// Discover asks the STUN server for the public address of WireGuard's own
// socket, resending every 500ms until ctx is done.
func (d *Device) Discover(ctx context.Context, server netip.AddrPort) (netip.AddrPort, error) {
	b := d.bind
	ep, err := b.Bind.ParseEndpoint(server.String())
	if err != nil {
		return netip.AddrPort{}, err
	}
	id := stun.NewTxID()
	ch := make(chan netip.AddrPort, 1)
	b.mu.Lock()
	b.pending[id] = stunWait{server: netip.AddrPortFrom(server.Addr().Unmap(), server.Port()), ch: ch}
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		delete(b.pending, id)
		b.mu.Unlock()
	}()
	req := stun.Request(id)
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		if err := b.Bind.Send([][]byte{req}, ep); err != nil {
			return netip.AddrPort{}, fmt.Errorf("send STUN request: %w", err)
		}
		select {
		case ap := <-ch:
			return ap, nil
		case <-ctx.Done():
			return netip.AddrPort{}, fmt.Errorf("no STUN answer from %s: %w", server, ctx.Err())
		case <-t.C:
		}
	}
}

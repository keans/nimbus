package embed

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"sync"
	"time"
)

// DNS over TCP to the DNS address in the tunnel (ADR-0075): clients ask
// again over TCP for an answer too large for UDP. This is TCP just enough
// for a query and its answer on the device itself, where no segment is
// lost or reordered: no retransmission, and the client's window is taken
// to fit an answer (64 KiB at most).

const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpPSH = 0x08
	tcpACK = 0x10
)

const (
	maxTCPConns = 32               // open connections at a time
	tcpIdle     = 30 * time.Second // a quiet connection is forgotten
	maxSegment  = 1200             // payload per segment, below the overlay MTU
)

// tcpConn is a connection from a client to the DNS address.
type tcpConn struct {
	mu             sync.Mutex
	rcvNxt, sndNxt uint32
	mss            int
	in             []byte // received bytes not yet a whole query
	pending        int    // queries being answered
	peerFIN        bool   // the client is done sending
	finSent        bool
	seen           time.Time
}

// tcpSegment returns the TCP segment and sender of pkt if it is an
// unfragmented IPv4 TCP segment to port 53 of addr.
func tcpSegment(pkt []byte, addr netip.Addr) ([]byte, netip.AddrPort, bool) {
	seg, src, ok := toDNS(pkt, addr, protoTCP)
	if !ok || len(seg) < 20 || binary.BigEndian.Uint16(seg[2:4]) != 53 {
		return nil, netip.AddrPort{}, false
	}
	if off := int(seg[12]>>4) * 4; off < 20 || off > len(seg) {
		return nil, netip.AddrPort{}, false
	}
	return seg, netip.AddrPortFrom(src, binary.BigEndian.Uint16(seg[0:2])), true
}

// tcp handles a segment from a client. It runs in Read, so it only
// answers in a goroutine.
func (t *dnsTUN) tcp(h *dnsHandler, seg []byte, from netip.AddrPort) {
	seq, ack := binary.BigEndian.Uint32(seg[4:8]), binary.BigEndian.Uint32(seg[8:12])
	flags := seg[13]
	off := int(seg[12]>>4) * 4
	data := seg[off:]
	h.mu.Lock()
	c := h.tcp[from]
	switch {
	case flags&tcpRST != 0:
		delete(h.tcp, from)
		h.mu.Unlock()
		return
	case flags&tcpSYN != 0 && flags&tcpACK == 0:
		now := time.Now()
		for k, o := range h.tcp {
			if now.Sub(o.seen) > tcpIdle {
				delete(h.tcp, k)
			}
		}
		if len(h.tcp) >= maxTCPConns && c == nil {
			h.mu.Unlock()
			t.reset(h, from, 0, seq+1)
			return
		}
		c = &tcpConn{rcvNxt: seq + 1, sndNxt: rand.Uint32(), mss: synMSS(seg[20:off]), seen: now}
		h.tcp[from] = c
		h.mu.Unlock()
		c.mu.Lock()
		t.send(h, from, c, tcpSYN|tcpACK, nil)
		c.sndNxt++
		c.mu.Unlock()
		return
	case c == nil:
		h.mu.Unlock()
		if flags&tcpACK != 0 {
			t.reset(h, from, ack, 0)
		}
		return
	}
	h.mu.Unlock()

	c.mu.Lock()
	defer c.mu.Unlock()
	c.seen = time.Now()
	if c.finSent && c.peerFIN && flags&tcpACK != 0 && ack == c.sndNxt {
		h.forget(from, c) // the last ACK
		return
	}
	if len(data) == 0 && flags&tcpFIN == 0 {
		return // a bare ACK
	}
	if seq != c.rcvNxt {
		t.send(h, from, c, tcpACK, nil) // a repeat: say what we have
		return
	}
	c.in = append(c.in, data...)
	c.rcvNxt += uint32(len(data))
	if flags&tcpFIN != 0 {
		c.rcvNxt++
		c.peerFIN = true
	}
	t.send(h, from, c, tcpACK, nil)
	for len(c.in) >= 2 {
		n := 2 + int(binary.BigEndian.Uint16(c.in))
		if len(c.in) < n {
			break
		}
		query := append([]byte(nil), c.in[2:n]...)
		c.in = c.in[n:]
		c.pending++
		if !h.spawn(func() { t.answerTCP(h, from, c, query) }) {
			c.pending--
			h.forget(from, c)
			t.send(h, from, c, tcpRST|tcpACK, nil)
			return
		}
	}
	t.closeIfDone(h, from, c)
}

// answerTCP answers query on c, in segments of at most the client's MSS.
func (t *dnsTUN) answerTCP(h *dnsHandler, from netip.AddrPort, c *tcpConn, query []byte) {
	out := h.srv.Answer(h.ctx, query)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pending--
	if len(out) > 0 && len(out) <= 0xffff && h.ctx.Err() == nil && !c.finSent {
		msg := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(out)), uint16(len(out)))
		msg = append(msg, out...)
		for len(msg) > 0 {
			n := min(len(msg), c.mss)
			t.send(h, from, c, tcpPSH|tcpACK, msg[:n])
			c.sndNxt += uint32(n)
			msg = msg[n:]
		}
	}
	t.closeIfDone(h, from, c)
}

// closeIfDone sends FIN once the client is done and every query answered.
// It needs c.mu.
func (t *dnsTUN) closeIfDone(h *dnsHandler, from netip.AddrPort, c *tcpConn) {
	if c.peerFIN && c.pending == 0 && !c.finSent {
		t.send(h, from, c, tcpFIN|tcpACK, nil)
		c.sndNxt++
		c.finSent = true
	}
}

// forget drops c, unless a new connection from the same port replaced it.
func (h *dnsHandler) forget(from netip.AddrPort, c *tcpConn) {
	h.mu.Lock()
	if h.tcp[from] == c {
		delete(h.tcp, from)
	}
	h.mu.Unlock()
}

// send writes a segment of c with payload to the client. It needs c.mu.
func (t *dnsTUN) send(h *dnsHandler, to netip.AddrPort, c *tcpConn, flags byte, payload []byte) {
	t.write(tcpPacket(netip.AddrPortFrom(h.addr, 53), to, c.sndNxt, c.rcvNxt, flags, payload))
}

// reset answers a segment for no connection with RST (RFC 9293, 3.10.7.1).
func (t *dnsTUN) reset(h *dnsHandler, to netip.AddrPort, seq, ack uint32) {
	flags := byte(tcpRST)
	if ack != 0 {
		flags |= tcpACK
	}
	t.write(tcpPacket(netip.AddrPortFrom(h.addr, 53), to, seq, ack, flags, nil))
}

// synMSS returns the MSS of a SYN's options, capped at maxSegment; 536,
// the default, without one.
func synMSS(opts []byte) int {
	for len(opts) > 0 {
		switch kind := opts[0]; {
		case kind == 0:
			return 536
		case kind == 1:
			opts = opts[1:]
			continue
		case len(opts) < 2 || int(opts[1]) < 2 || int(opts[1]) > len(opts):
			return 536
		case kind == 2 && opts[1] == 4:
			return max(min(int(binary.BigEndian.Uint16(opts[2:4])), maxSegment), 64)
		}
		opts = opts[opts[1]:]
	}
	return 536
}

// tcpPacket builds an IPv4 TCP segment from src to dst at replyOffset.
func tcpPacket(src, dst netip.AddrPort, seq, ack uint32, flags byte, payload []byte) []byte {
	b, seg := ipv4Header(make([]byte, replyOffset, replyOffset+40+len(payload)), protoTCP, src.Addr(), dst.Addr(), 20+len(payload))
	b = binary.BigEndian.AppendUint16(b, src.Port())
	b = binary.BigEndian.AppendUint16(b, dst.Port())
	b = binary.BigEndian.AppendUint32(b, seq)
	b = binary.BigEndian.AppendUint32(b, ack)
	b = append(b, 5<<4, flags, 0xff, 0xff, 0, 0, 0, 0) // header length, flags, window, checksum, urgent
	b = append(b, payload...)
	binary.BigEndian.PutUint16(b[seg+16:], transportChecksum(protoTCP, src.Addr(), dst.Addr(), b[seg:]))
	return b
}

package embed

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/keans/nimbus/internal/dns"
)

// The extension's DNS server lives inside the tunnel (ADR-0075): the
// sandboxed extension may not listen on port 53 of its overlay address,
// so the system sends queries to the overlay network's reserved first
// address, which routes into the tunnel, and dnsTUN answers them there
// before WireGuard sees them.

// DNSAddr is the address in the tunnel that answers DNS for prefix: the
// network address plus one, which the server never assigns (ADR-0006).
func DNSAddr(prefix netip.Prefix) (netip.Addr, error) {
	if !prefix.IsValid() || !prefix.Addr().Is4() || prefix.Bits() > 30 {
		return netip.Addr{}, errors.New("no IPv4 overlay prefix for the DNS address")
	}
	return prefix.Masked().Addr().Next(), nil
}

// replyOffset leaves room in front of a reply for the header the TUN
// device writes there (4 bytes on Darwin).
const replyOffset = 16

// maxAnswers bounds the queries answered at a time; more are dropped, and
// their clients ask again. It keeps the extension's memory bounded.
const maxAnswers = 64

// dnsTUN takes UDP and TCP packets to port 53 of the DNS address out of
// the packets the system sends into the tunnel, and writes the answers
// back.
type dnsTUN struct {
	tun.Device
	log *slog.Logger // nil: discard
	h   atomic.Pointer[dnsHandler]

	warned atomic.Int64 // when a write last failed, in Unix nanoseconds
}

type dnsHandler struct {
	ctx  context.Context
	srv  *dns.Server
	addr netip.Addr
	sem  chan struct{} // maxAnswers

	mu  sync.Mutex
	tcp map[netip.AddrPort]*tcpConn
}

// serve answers queries to addr with srv from now on.
func (t *dnsTUN) serve(ctx context.Context, srv *dns.Server, addr netip.Addr) {
	t.h.Store(&dnsHandler{ctx: ctx, srv: srv, addr: addr, sem: make(chan struct{}, maxAnswers),
		tcp: map[netip.AddrPort]*tcpConn{}})
}

// spawn runs f unless maxAnswers are running, and reports whether it did.
func (h *dnsHandler) spawn(f func()) bool {
	select {
	case h.sem <- struct{}{}:
	default:
		return false
	}
	go func() {
		defer func() { <-h.sem }()
		f()
	}()
	return true
}

// write sends a packet built at replyOffset into the tunnel. A failure is
// logged at most once a minute: an answer lost now and then is asked for
// again, but a tunnel that takes none should show in the log.
func (t *dnsTUN) write(pkt []byte) {
	_, err := t.Device.Write([][]byte{pkt}, replyOffset)
	if err == nil || t.log == nil {
		return
	}
	now := time.Now().UnixNano()
	if last := t.warned.Load(); now-last > int64(time.Minute) && t.warned.CompareAndSwap(last, now) {
		t.log.Warn("DNS: writing an answer into the tunnel failed", "err", err)
	}
}

// Read hands the system's packets to WireGuard, without the queries.
// The packets that stay are moved forward by copying: each buffer
// belongs to its index in WireGuard's batch.
func (t *dnsTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for {
		n, err := t.Device.Read(bufs, sizes, offset)
		h := t.h.Load()
		if h == nil || h.ctx.Err() != nil {
			return n, err
		}
		kept := 0
		for i := range n {
			pkt := bufs[i][offset : offset+sizes[i]]
			if query, from, ok := dnsQuery(pkt, h.addr); ok {
				query = append([]byte(nil), query...)
				h.spawn(func() { t.answer(h, query, from) })
				continue
			}
			if seg, from, ok := tcpSegment(pkt, h.addr); ok {
				t.tcp(h, seg, from)
				continue
			}
			if kept != i {
				copy(bufs[kept][offset:], pkt)
				sizes[kept] = sizes[i]
			}
			kept++
		}
		// Only queries: read again rather than return an empty batch.
		if kept > 0 || n == 0 || err != nil {
			return kept, err
		}
	}
}

func (t *dnsTUN) answer(h *dnsHandler, query []byte, to netip.AddrPort) {
	out := h.srv.AnswerUDP(h.ctx, query)
	if out == nil || h.ctx.Err() != nil {
		return
	}
	t.write(udpPacket(make([]byte, replyOffset, replyOffset+28+len(out)), netip.AddrPortFrom(h.addr, 53), to, out))
}

const (
	protoTCP = 6
	protoUDP = 17
)

// toDNS returns the transport header and payload of pkt, and its source
// address, if pkt is an unfragmented IPv4 packet of proto to addr.
func toDNS(pkt []byte, addr netip.Addr, proto byte) ([]byte, netip.Addr, bool) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 || pkt[9] != proto {
		return nil, netip.Addr{}, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(pkt[2:4]))
	if ihl < 20 || total < ihl+8 || total > len(pkt) || binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 {
		return nil, netip.Addr{}, false // malformed, or a fragment
	}
	if netip.AddrFrom4([4]byte(pkt[16:20])) != addr {
		return nil, netip.Addr{}, false
	}
	return pkt[ihl:total], netip.AddrFrom4([4]byte(pkt[12:16])), true
}

// dnsQuery returns the payload and sender of pkt if it is an unfragmented
// IPv4 UDP datagram to port 53 of addr.
func dnsQuery(pkt []byte, addr netip.Addr) ([]byte, netip.AddrPort, bool) {
	udp, src, ok := toDNS(pkt, addr, protoUDP)
	if !ok {
		return nil, netip.AddrPort{}, false
	}
	l := int(binary.BigEndian.Uint16(udp[4:6]))
	if binary.BigEndian.Uint16(udp[2:4]) != 53 || l < 8 || l > len(udp) {
		return nil, netip.AddrPort{}, false
	}
	return udp[8:l], netip.AddrPortFrom(src, binary.BigEndian.Uint16(udp[0:2])), true
}

// udpPacket appends an IPv4 UDP datagram from src to dst to b.
func udpPacket(b []byte, src, dst netip.AddrPort, payload []byte) []byte {
	b, seg := ipv4Header(b, protoUDP, src.Addr(), dst.Addr(), 8+len(payload))
	b = binary.BigEndian.AppendUint16(b, src.Port())
	b = binary.BigEndian.AppendUint16(b, dst.Port())
	b = binary.BigEndian.AppendUint16(b, uint16(8+len(payload)))
	b = append(b, 0, 0)
	b = append(b, payload...)
	c := transportChecksum(protoUDP, src.Addr(), dst.Addr(), b[seg:])
	if c == 0 {
		c = 0xffff // 0 means "no checksum" in UDP
	}
	binary.BigEndian.PutUint16(b[seg+6:], c)
	return b
}

// ipv4Header appends the header of an IPv4 packet from src to dst with n
// bytes of proto to b, and returns b and where the n bytes go.
func ipv4Header(b []byte, proto byte, src, dst netip.Addr, n int) ([]byte, int) {
	start := len(b)
	s, d := src.As4(), dst.As4()
	b = append(b, 0x45, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(20+n))
	b = append(b, 0, 0, 0x40, 0, 64, proto, 0, 0) // ID, don't fragment, TTL, protocol, checksum
	b = append(b, s[:]...)
	b = append(b, d[:]...)
	binary.BigEndian.PutUint16(b[start+10:], ^checksum(0, b[start:start+20]))
	return b, len(b)
}

// transportChecksum is the UDP or TCP checksum of seg, with the
// pseudo-header of addresses, protocol and length.
func transportChecksum(proto byte, src, dst netip.Addr, seg []byte) uint16 {
	s, d := src.As4(), dst.As4()
	sum := checksum(0, s[:])
	sum = checksum(sum, d[:])
	sum = checksum(sum, []byte{0, proto, byte(len(seg) >> 8), byte(len(seg))})
	return ^checksum(sum, seg)
}

// checksum adds b to the one's complement sum sum.
func checksum(sum uint16, b []byte) uint16 {
	s := uint32(sum)
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s > 0xffff {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}

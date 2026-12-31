// Package stun implements the small part of STUN (RFC 8489) Nimbus needs
// for NAT traversal (ADR-0025): binding requests, binding responses with
// XOR-MAPPED-ADDRESS, a server that answers them and a client that asks.
// There is no authentication, no other method and no other attribute.
package stun

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"
)

const (
	magicCookie       = 0x2112A442
	headerLen         = 20
	typeRequest       = 0x0001
	typeSuccess       = 0x0101
	attrMappedAddress = 0x0001
	attrXORMapped     = 0x0020
	// MaxPacket bounds what the server reads and what it answers.
	MaxPacket = 576
)

// TxID is a transaction id.
type TxID [12]byte

// NewTxID returns a random transaction id.
func NewTxID() TxID {
	var id TxID
	rand.Read(id[:])
	return id
}

func header(typ uint16, length int, id TxID) []byte {
	b := make([]byte, headerLen, headerLen+length)
	binary.BigEndian.PutUint16(b[0:], typ)
	binary.BigEndian.PutUint16(b[2:], uint16(length))
	binary.BigEndian.PutUint32(b[4:], magicCookie)
	copy(b[8:], id[:])
	return b
}

// Request returns a binding request.
func Request(id TxID) []byte { return header(typeRequest, 0, id) }

// Errors of parse. They are values: the relay's packets, which share the
// server's socket, all fail parse.
var (
	errNotSTUN   = errors.New("not a STUN message")
	errBadLength = errors.New("bad STUN length")
)

// parse checks the header and returns the type, transaction id and
// attributes.
func parse(b []byte) (uint16, TxID, []byte, error) {
	var id TxID
	if len(b) < headerLen || b[0]&0xc0 != 0 || binary.BigEndian.Uint32(b[4:]) != magicCookie {
		return 0, id, nil, errNotSTUN
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if n%4 != 0 || headerLen+n != len(b) {
		return 0, id, nil, errBadLength
	}
	copy(id[:], b[8:20])
	return binary.BigEndian.Uint16(b[0:]), id, b[headerLen:], nil
}

// IsResponse reports whether b looks like a binding success response. A
// WireGuard message never does: its second byte is always zero.
func IsResponse(b []byte) bool {
	return len(b) >= headerLen && b[0] == 0x01 && b[1] == 0x01 && binary.BigEndian.Uint32(b[4:]) == magicCookie
}

// Response returns a binding success response telling the client its
// address as the server saw it.
func Response(id TxID, addr netip.AddrPort) []byte {
	ip := addr.Addr().Unmap()
	alen := 4
	family := byte(0x01)
	if ip.Is6() {
		alen, family = 16, 0x02
	}
	b := header(typeSuccess, 4+4+alen, id)
	attr := make([]byte, 4+4+alen)
	binary.BigEndian.PutUint16(attr[0:], attrXORMapped)
	binary.BigEndian.PutUint16(attr[2:], uint16(4+alen))
	attr[5] = family
	binary.BigEndian.PutUint16(attr[6:], addr.Port()^uint16(magicCookie>>16))
	xorAddr(attr[8:], ip.AsSlice(), id)
	return append(b, attr...)
}

// xorAddr writes ip XOR (cookie || txid) into dst.
func xorAddr(dst, ip []byte, id TxID) {
	var key [16]byte
	binary.BigEndian.PutUint32(key[:], magicCookie)
	copy(key[4:], id[:])
	for i := range ip {
		dst[i] = ip[i] ^ key[i]
	}
}

// ParseResponse returns the transaction id and mapped address of a binding
// success response. XOR-MAPPED-ADDRESS is preferred; MAPPED-ADDRESS from
// old servers is accepted.
func ParseResponse(b []byte) (TxID, netip.AddrPort, error) {
	typ, id, attrs, err := parse(b)
	if err != nil {
		return id, netip.AddrPort{}, err
	}
	if typ != typeSuccess {
		return id, netip.AddrPort{}, fmt.Errorf("STUN message type %#04x is not a binding success", typ)
	}
	var mapped netip.AddrPort
	for len(attrs) >= 4 {
		at := binary.BigEndian.Uint16(attrs[0:])
		n := int(binary.BigEndian.Uint16(attrs[2:]))
		padded := (n + 3) &^ 3
		if 4+padded > len(attrs) {
			return id, netip.AddrPort{}, errors.New("truncated STUN attribute")
		}
		v := attrs[4 : 4+n]
		switch at {
		case attrXORMapped:
			if ap, ok := decodeAddr(v, id, true); ok {
				return id, ap, nil
			}
		case attrMappedAddress:
			if ap, ok := decodeAddr(v, id, false); ok {
				mapped = ap
			}
		}
		attrs = attrs[4+padded:]
	}
	if mapped.IsValid() {
		return id, mapped, nil
	}
	return id, netip.AddrPort{}, errors.New("STUN response has no mapped address")
}

func decodeAddr(v []byte, id TxID, xor bool) (netip.AddrPort, bool) {
	if len(v) < 4 {
		return netip.AddrPort{}, false
	}
	alen := map[byte]int{0x01: 4, 0x02: 16}[v[1]]
	if alen == 0 || len(v) != 4+alen {
		return netip.AddrPort{}, false
	}
	port := binary.BigEndian.Uint16(v[2:])
	ip := make([]byte, alen)
	copy(ip, v[4:])
	if xor {
		port ^= uint16(magicCookie >> 16)
		xorAddr(ip, v[4:], id)
	}
	a, _ := netip.AddrFromSlice(ip)
	return netip.AddrPortFrom(a.Unmap(), port), true
}

// Serve answers binding requests on pc until ctx is done. Other packets go
// to other, which shares the socket (the relay, ADR-0027), or are dropped
// if it is nil. A response is 32 or 44 bytes for a 20-byte request, at
// most 2.2 times as large, so the server is a poor amplifier; it is not
// throttled per source, which would need state per spoofed address
// (ADR-0067).
func Serve(ctx context.Context, pc net.PacketConn, log *slog.Logger, other func(pc net.PacketConn, p []byte, from netip.AddrPort)) {
	go func() {
		<-ctx.Done()
		pc.Close()
	}()
	buf := make([]byte, MaxPacket)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() == nil {
				log.Warn("stun read", "err", err)
			}
			return
		}
		ua, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		typ, id, _, err := parse(buf[:n])
		if err != nil || typ != typeRequest {
			if other != nil {
				other(pc, buf[:n], ua.AddrPort())
			}
			continue
		}
		pc.WriteTo(Response(id, ua.AddrPort()), from)
	}
}

// sameAddr compares addresses with IPv4-mapped IPv6 ones unmapped.
func sameAddr(a, b netip.AddrPort) bool {
	return a.Addr().Unmap() == b.Addr().Unmap() && a.Port() == b.Port()
}

// Query asks server for the address it sees pc's packets come from. It
// retries every 500ms until ctx is done.
func Query(ctx context.Context, pc net.PacketConn, server netip.AddrPort) (netip.AddrPort, error) {
	id := NewTxID()
	req := Request(id)
	dst := net.UDPAddrFromAddrPort(server)
	buf := make([]byte, MaxPacket)
	for {
		if _, err := pc.WriteTo(req, dst); err != nil {
			return netip.AddrPort{}, err
		}
		deadline := time.Now().Add(500 * time.Millisecond)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		pc.SetReadDeadline(deadline)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				break // timeout: resend
			}
			// Only the server's answer counts: anyone else's could make
			// the node advertise a wrong endpoint (ADR-0067).
			if ua, ok := from.(*net.UDPAddr); !ok || !sameAddr(ua.AddrPort(), server) {
				continue
			}
			if got, ap, err := ParseResponse(buf[:n]); err == nil && got == id {
				pc.SetReadDeadline(time.Time{})
				return ap, nil
			}
		}
		if ctx.Err() != nil {
			return netip.AddrPort{}, fmt.Errorf("no STUN answer from %s: %w", server, ctx.Err())
		}
	}
}

// Dial returns a socket connected to server, for Query. A sandboxed app
// may send from a connected UDP socket but not bind an unconnected one:
// that is a server's right, and fails with "operation not permitted"
// (ADR-0084). Its LocalAddr is the address the system sends from.
func Dial(network string, server netip.AddrPort) (net.PacketConn, error) {
	c, err := net.DialUDP(network, nil, net.UDPAddrFromAddrPort(server))
	if err != nil {
		return nil, err
	}
	return connected{c}, nil
}

// connected lets Query use a connected socket: it only ever talks to the
// one server, and reads only what that server sends.
type connected struct{ *net.UDPConn }

func (c connected) WriteTo(b []byte, _ net.Addr) (int, error) { return c.Write(b) }

func (c connected) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := c.Read(b)
	return n, c.RemoteAddr(), err
}

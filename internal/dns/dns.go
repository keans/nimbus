// Package dns resolves the mesh's node names (ADR-0031): a small DNS
// server for <hostname>.<domain> and reverse lookups of overlay addresses,
// run by every agent on its overlay address, which can forward other names
// to an upstream (ADR-0034); and a managed block in the hosts file for
// systems without split DNS.
package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// TTL of answers: short, so renamed or removed nodes vanish quickly.
const TTL = 10

// Records maps lower-case host names (without the domain) to their
// overlay addresses.
type Records map[string][]netip.Addr

// Config is what a Server answers.
type Config struct {
	// Domain holds the node names; empty answers nothing from Records.
	Domain  string
	Records Records
	// Overlays are the prefixes whose reverse (PTR) lookups the server
	// answers from Records (ADR-0034).
	Overlays []netip.Prefix
	// Upstream, if valid, receives every other query; otherwise other
	// queries are refused (ADR-0034).
	Upstream netip.AddrPort
}

// Server answers A, AAAA and PTR queries for the mesh, and forwards or
// refuses the rest.
type Server struct {
	log *slog.Logger

	mu      sync.RWMutex
	cfg     Config
	reverse map[netip.Addr]string // overlay address -> fully qualified name
	// sem bounds the queries waiting for an upstream.
	sem chan struct{}
}

// NewServer returns a server that answers nothing yet.
func NewServer(log *slog.Logger) *Server {
	return &Server{log: log, sem: make(chan struct{}, 64)}
}

// Set replaces what the server answers.
func (s *Server) Set(c Config) {
	c.Domain = strings.ToLower(strings.TrimSuffix(c.Domain, "."))
	rev := map[netip.Addr]string{}
	if c.Domain != "" {
		for name, addrs := range c.Records {
			for _, a := range addrs {
				rev[a] = name + "." + c.Domain + "."
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg, s.reverse = c, rev
}

// Upstream is the server's current upstream, invalid if none.
func (s *Server) Upstream() netip.AddrPort {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg.Upstream
}

// answer is what the server knows about a question.
type answer struct {
	mine  bool // the name is the mesh's: answer it, never forward
	found bool // the name exists
	addrs []netip.Addr
	ptr   string
}

func (s *Server) lookup(name string) answer {
	s.mu.RLock()
	defer s.mu.RUnlock()
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if ip, ok := parseReverse(name); ok {
		for _, o := range s.cfg.Overlays {
			if o.Contains(ip) {
				ptr, found := s.reverse[ip]
				return answer{mine: true, found: found, ptr: ptr}
			}
		}
		return answer{}
	}
	d := s.cfg.Domain
	if d == "" {
		return answer{}
	}
	if name == d {
		return answer{mine: true, found: true}
	}
	host, ok := strings.CutSuffix(name, "."+d)
	if !ok {
		return answer{}
	}
	addrs, found := s.cfg.Records[host]
	return answer{mine: true, found: found, addrs: addrs}
}

// Answer builds the response to one query message, or nil to drop it.
// Names outside the mesh go to the upstream, if there is one.
func (s *Server) Answer(ctx context.Context, query []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil || h.Response {
		return nil
	}
	resp := dnsmessage.Header{ID: h.ID, Response: true, OpCode: h.OpCode, RecursionDesired: h.RecursionDesired}
	q, err := p.Question()
	if err != nil || h.OpCode != 0 {
		resp.RCode = dnsmessage.RCodeNotImplemented
		return build(resp, nil, nil, "")
	}
	a := s.lookup(q.Name.String())
	if !a.mine {
		if up := s.Upstream(); up.IsValid() {
			return s.forward(ctx, up, query, resp, q)
		}
		resp.RCode = dnsmessage.RCodeRefused
		return build(resp, &q, nil, "")
	}
	resp.Authoritative = true
	resp.RecursionAvailable = s.Upstream().IsValid()
	if !a.found {
		resp.RCode = dnsmessage.RCodeNameError
		return build(resp, &q, nil, "")
	}
	if a.ptr != "" {
		if q.Type == dnsmessage.TypePTR || q.Type == dnsmessage.TypeALL {
			return build(resp, &q, nil, a.ptr)
		}
		return build(resp, &q, nil, "")
	}
	var answers []netip.Addr
	for _, ad := range a.addrs {
		if ad.Is4() && (q.Type == dnsmessage.TypeA || q.Type == dnsmessage.TypeALL) ||
			ad.Is6() && (q.Type == dnsmessage.TypeAAAA || q.Type == dnsmessage.TypeALL) {
			answers = append(answers, ad)
		}
	}
	return build(resp, &q, answers, "")
}

// forward relays query to up and returns its answer, or SERVFAIL.
func (s *Server) forward(ctx context.Context, up netip.AddrPort, query []byte, resp dnsmessage.Header, q dnsmessage.Question) []byte {
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		resp.RCode = dnsmessage.RCodeServerFailure // overloaded
		return build(resp, &q, nil, "")
	}
	out, err := Exchange(ctx, up, query)
	if err != nil {
		s.log.Debug("DNS forward", "upstream", up, "name", q.Name.String(), "err", err)
		resp.RCode = dnsmessage.RCodeServerFailure
		return build(resp, &q, nil, "")
	}
	return out
}

// Exchange sends query to server over UDP, and again over TCP if the
// answer is truncated, and returns the answer.
func Exchange(ctx context.Context, server netip.AddrPort, query []byte) ([]byte, error) {
	if len(query) < 2 {
		return nil, errors.New("short query")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	dl, _ := ctx.Deadline()
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", server.String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(dl)
	if _, err := c.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		var p dnsmessage.Parser
		h, err := p.Start(buf[:n])
		if err != nil || !h.Response || h.ID != binary.BigEndian.Uint16(query) {
			continue // not the answer to this query
		}
		if !h.Truncated {
			return buf[:n], nil
		}
		break
	}
	t, err := d.DialContext(ctx, "tcp", server.String())
	if err != nil {
		return nil, err
	}
	defer t.Close()
	t.SetDeadline(dl)
	if _, err := t.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err := io.ReadFull(t, l[:]); err != nil {
		return nil, err
	}
	out := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err = io.ReadFull(t, out)
	return out, err
}

// build encodes a response with an optional question and answers: the
// addresses, or a PTR record if ptr is set.
func build(h dnsmessage.Header, q *dnsmessage.Question, answers []netip.Addr, ptr string) []byte {
	b := dnsmessage.NewBuilder(nil, h)
	b.EnableCompression()
	b.StartQuestions()
	if q == nil {
		out, _ := b.Finish()
		return out
	}
	b.Question(*q)
	b.StartAnswers()
	rh := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: TTL}
	if ptr != "" {
		if n, err := dnsmessage.NewName(ptr); err == nil {
			b.PTRResource(rh, dnsmessage.PTRResource{PTR: n})
		}
	}
	for _, a := range answers {
		if a.Is4() {
			b.AResource(rh, dnsmessage.AResource{A: a.As4()})
		} else {
			b.AAAAResource(rh, dnsmessage.AAAAResource{AAAA: a.As16()})
		}
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

// parseReverse turns a complete reverse name (lower case, no trailing dot)
// into its address: d.c.b.a.in-addr.arpa, or 32 nibbles under ip6.arpa.
func parseReverse(name string) (netip.Addr, bool) {
	if rest, ok := strings.CutSuffix(name, ".in-addr.arpa"); ok {
		parts := strings.Split(rest, ".")
		if len(parts) != 4 {
			return netip.Addr{}, false
		}
		var b [4]byte
		for i, p := range parts {
			v, err := strconv.ParseUint(p, 10, 8)
			if err != nil {
				return netip.Addr{}, false
			}
			b[3-i] = byte(v)
		}
		return netip.AddrFrom4(b), true
	}
	if rest, ok := strings.CutSuffix(name, ".ip6.arpa"); ok {
		parts := strings.Split(rest, ".")
		if len(parts) != 32 {
			return netip.Addr{}, false
		}
		var b [16]byte
		for i, p := range parts {
			v, err := strconv.ParseUint(p, 16, 4)
			if err != nil || len(p) != 1 {
				return netip.Addr{}, false
			}
			n := 31 - i // nibble index, most significant first
			b[n/2] |= byte(v) << (4 * (1 - n%2))
		}
		return netip.AddrFrom16(b), true
	}
	return netip.Addr{}, false
}

// ReverseZones are the reverse DNS zones that cover p exactly: whole
// octets (IPv4) or nibbles (IPv6), split into up to 256 zones where p is
// not aligned. Nil if p would need more.
func ReverseZones(p netip.Prefix) []string {
	p = p.Masked()
	unit := 8
	if p.Addr().Is6() {
		unit = 4
	}
	bits := (p.Bits() + unit - 1) / unit * unit
	extra := bits - p.Bits()
	var out []string
	for i := range 1 << extra {
		b := p.Addr().AsSlice()
		for j := range extra { // the extra bits below the prefix are i
			if i>>(extra-1-j)&1 == 1 {
				bit := p.Bits() + j
				b[bit/8] |= 0x80 >> (bit % 8)
			}
		}
		out = append(out, zoneName(b, bits, unit))
	}
	return out
}

func zoneName(b []byte, bits, unit int) string {
	var labels []string
	if unit == 8 {
		for i := bits/8 - 1; i >= 0; i-- {
			labels = append(labels, strconv.Itoa(int(b[i])))
		}
		return strings.Join(append(labels, "in-addr.arpa"), ".")
	}
	for n := bits/4 - 1; n >= 0; n-- {
		v := b[n/2] >> (4 * (1 - n%2)) & 0xf
		labels = append(labels, strconv.FormatUint(uint64(v), 16))
	}
	return strings.Join(append(labels, "ip6.arpa"), ".")
}

// Serve answers on UDP and TCP at ap until ctx is done; port 0 picks a
// free one. It returns the address once both listeners are open, or the
// error that kept one from opening.
func (s *Server) Serve(ctx context.Context, ap netip.AddrPort) (netip.AddrPort, error) {
	pc, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(ap))
	if err != nil {
		return netip.AddrPort{}, err
	}
	ap = pc.LocalAddr().(*net.UDPAddr).AddrPort()
	ln, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(ap))
	if err != nil {
		pc.Close()
		return netip.AddrPort{}, err
	}
	go func() {
		<-ctx.Done()
		pc.Close()
		ln.Close()
	}()
	go s.serveUDP(ctx, pc)
	go s.serveTCP(ctx, ln)
	return ap, nil
}

func (s *Server) serveUDP(ctx context.Context, pc *net.UDPConn) {
	for {
		buf := make([]byte, 1500)
		n, from, err := pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				s.log.Warn("DNS read", "err", err)
			}
			return
		}
		// Each in its own goroutine: a forwarded query waits for the
		// upstream.
		go func() {
			if out := s.AnswerUDP(ctx, buf[:n]); out != nil {
				pc.WriteToUDPAddrPort(out, from)
			}
		}()
	}
}

// MaxUDP is the largest answer sent over UDP.
const MaxUDP = 1232

// AnswerUDP is Answer for a query that came over UDP. Forwarded answers
// come sized for the client's EDNS buffer; beyond MaxUDP, the safe size,
// the answer is truncated and the client asks again over TCP.
func (s *Server) AnswerUDP(ctx context.Context, query []byte) []byte {
	out := s.Answer(ctx, query)
	if len(out) > MaxUDP {
		out = truncate(out)
	}
	return out
}

// truncate turns a response into an empty one with the TC bit, telling
// the client to ask again over TCP.
func truncate(msg []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	h.Truncated = true
	return build(h, &q, nil, "")
}

func (s *Server) serveTCP(ctx context.Context, ln *net.TCPListener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				s.log.Warn("DNS accept", "err", err)
			}
			return
		}
		go func() {
			defer c.Close()
			for {
				c.SetDeadline(time.Now().Add(10 * time.Second))
				var l [2]byte
				if _, err := io.ReadFull(c, l[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				out := s.Answer(ctx, q)
				if out == nil {
					return
				}
				if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...)); err != nil {
					return
				}
			}
		}()
	}
}

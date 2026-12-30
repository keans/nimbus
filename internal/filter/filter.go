// Package filter applies a node's access rules to the packets that arrive
// from the tunnel (ADR-0038). It runs in the agent between wireguard-go and
// the TUN device, so it works the same on Linux and macOS and covers
// traffic to the node itself as well as traffic it forwards as subnet
// router or exit node.
//
// Rules describe who may open connections. Answers to connections the node
// opened itself are let in: TCP packets other than a connection request
// (SYN without ACK) always pass, UDP packets pass when they answer a flow
// the node sent within the last two minutes, and ICMP other than echo
// requests passes (replies, errors, path MTU discovery).
package filter

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/keans/nimbus/internal/proto"
)

// FlowTimeout is how long an outgoing UDP flow lets answers in.
const FlowTimeout = 2 * time.Minute

// maxFlows bounds the flow table; when it is full, expired flows are
// dropped first and then the table is cleared.
const maxFlows = 65536

// IP protocol numbers.
const (
	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58
)

// Filter decides about packets. The zero value, and one with no rules
// set, allows everything.
type Filter struct {
	rules   atomic.Pointer[proto.Filter] // nil: allow all
	dropped atomic.Uint64
	now     func() time.Time

	mu    sync.Mutex
	flows map[flow]time.Time // outgoing UDP flows, by their answer's tuple
}

// flow is a UDP 4-tuple as seen on an incoming answer.
type flow struct {
	src, dst         netip.Addr
	srcPort, dstPort uint16
}

// New returns a filter that allows everything until Set.
func New() *Filter {
	return &Filter{now: time.Now, flows: map[flow]time.Time{}}
}

// Set replaces the rules; nil allows everything.
func (f *Filter) Set(r *proto.Filter) { f.rules.Store(r) }

// Active reports whether rules are set, and how many.
func (f *Filter) Active() (bool, int) {
	r := f.rules.Load()
	if r == nil {
		return false, 0
	}
	return true, len(r.Rules)
}

// Dropped is the number of packets refused so far.
func (f *Filter) Dropped() uint64 { return f.dropped.Load() }

// packet is what the filter needs from an IP header.
type packet struct {
	src, dst         netip.Addr
	proto            uint8
	srcPort, dstPort uint16
	tcpSYNOnly       bool // a connection request
	echoRequest      bool
	laterFragment    bool // carries no transport header
	ok               bool
}

func parse(b []byte) packet {
	var p packet
	if len(b) < 1 {
		return p
	}
	var l4 []byte
	switch b[0] >> 4 {
	case 4:
		if len(b) < 20 {
			return p
		}
		ihl := int(b[0]&0x0f) * 4
		if ihl < 20 || len(b) < ihl {
			return p
		}
		p.src = netip.AddrFrom4([4]byte(b[12:16]))
		p.dst = netip.AddrFrom4([4]byte(b[16:20]))
		p.proto = b[9]
		p.laterFragment = binary.BigEndian.Uint16(b[6:8])&0x1fff != 0
		l4 = b[ihl:]
	case 6:
		if len(b) < 40 {
			return p
		}
		p.src = netip.AddrFrom16([16]byte(b[8:24]))
		p.dst = netip.AddrFrom16([16]byte(b[24:40]))
		p.proto = b[6]
		l4 = b[40:]
		// Skip the usual extension headers; a fragment header after the
		// first fragment leaves no transport header.
	ext:
		for i := 0; i < 8; i++ {
			switch p.proto {
			case 0, 43, 60: // hop-by-hop, routing, destination options
				if len(l4) < 8 {
					return p
				}
				n := (int(l4[1]) + 1) * 8
				if len(l4) < n {
					return p
				}
				p.proto, l4 = l4[0], l4[n:]
				continue
			case 44: // fragment
				if len(l4) < 8 {
					return p
				}
				p.laterFragment = binary.BigEndian.Uint16(l4[2:4])&0xfff8 != 0
				p.proto, l4 = l4[0], l4[8:]
				continue
			}
			break ext
		}
	default:
		return p
	}
	p.ok = true
	if p.laterFragment {
		return p
	}
	switch p.proto {
	case protoTCP:
		if len(l4) < 14 {
			p.ok = false
			return p
		}
		p.srcPort, p.dstPort = binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4])
		flags := l4[13]
		p.tcpSYNOnly = flags&0x02 != 0 && flags&0x10 == 0
	case protoUDP:
		if len(l4) < 8 {
			p.ok = false
			return p
		}
		p.srcPort, p.dstPort = binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4])
	case protoICMP:
		p.echoRequest = len(l4) > 0 && l4[0] == 8
	case protoICMPv6:
		p.echoRequest = len(l4) > 0 && l4[0] == 128
	}
	return p
}

// Outgoing records a packet the node sends into the tunnel, so answers to
// it are let in.
func (f *Filter) Outgoing(b []byte) {
	if f.rules.Load() == nil {
		return
	}
	p := parse(b)
	if !p.ok || p.proto != protoUDP || p.laterFragment {
		return
	}
	k := flow{src: p.dst, dst: p.src, srcPort: p.dstPort, dstPort: p.srcPort}
	now := f.now()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.flows) >= maxFlows {
		for k, t := range f.flows {
			if now.Sub(t) > FlowTimeout {
				delete(f.flows, k)
			}
		}
		if len(f.flows) >= maxFlows {
			clear(f.flows)
		}
	}
	f.flows[k] = now
}

// Incoming reports whether a packet from the tunnel may pass, and counts
// the ones that may not.
func (f *Filter) Incoming(b []byte) bool {
	r := f.rules.Load()
	if r == nil {
		return true
	}
	if f.allow(r, parse(b)) {
		return true
	}
	f.dropped.Add(1)
	return false
}

func (f *Filter) allow(r *proto.Filter, p packet) bool {
	if !p.ok {
		return false
	}
	switch {
	case p.laterFragment:
		// Useless without the first fragment, which was checked.
		return true
	case p.proto == protoTCP && !p.tcpSYNOnly:
		return true // part of a connection; a new one starts with SYN
	case (p.proto == protoICMP || p.proto == protoICMPv6) && !p.echoRequest:
		return true
	case p.proto == protoUDP:
		f.mu.Lock()
		t, ok := f.flows[flow{src: p.src, dst: p.dst, srcPort: p.srcPort, dstPort: p.dstPort}]
		f.mu.Unlock()
		if ok && f.now().Sub(t) <= FlowTimeout {
			return true
		}
	}
	for i := range r.Rules {
		if matches(r, &r.Rules[i], p) {
			return true
		}
	}
	return false
}

func matches(f *proto.Filter, r *proto.FilterRule, p packet) bool {
	if !containsAddr(r.Src, p.src) {
		return false
	}
	if !containsAddr(r.Dst, p.dst) && !(r.Internet && !containsAddr(f.Local, p.dst)) {
		return false
	}
	for _, pr := range r.Ports {
		switch pr.Proto {
		case "*":
			return true
		case "icmp":
			if p.proto == protoICMP || p.proto == protoICMPv6 {
				return true
			}
		case "tcp":
			if p.proto == protoTCP && pr.First <= p.dstPort && p.dstPort <= pr.Last {
				return true
			}
		case "udp":
			if p.proto == protoUDP && pr.First <= p.dstPort && p.dstPort <= pr.Last {
				return true
			}
		}
	}
	return false
}

func containsAddr(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

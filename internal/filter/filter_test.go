package filter

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/keans/nimbus/internal/proto"
)

// pkt4 builds an IPv4 packet with a TCP, UDP or ICMP header.
func pkt4(src, dst string, protocol uint8, sport, dport uint16, tcpFlags byte) []byte {
	b := make([]byte, 20+20)
	b[0] = 0x45
	b[9] = protocol
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(b[12:16], s[:])
	copy(b[16:20], d[:])
	l4 := b[20:]
	switch protocol {
	case protoTCP:
		binary.BigEndian.PutUint16(l4[0:], sport)
		binary.BigEndian.PutUint16(l4[2:], dport)
		l4[13] = tcpFlags
	case protoUDP:
		binary.BigEndian.PutUint16(l4[0:], sport)
		binary.BigEndian.PutUint16(l4[2:], dport)
	case protoICMP:
		l4[0] = byte(dport) // the ICMP type
	}
	return b
}

func pkt6(src, dst string, protocol uint8, sport, dport uint16, tcpFlags byte) []byte {
	b := make([]byte, 40+20)
	b[0] = 0x60
	b[6] = protocol
	s, d := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	copy(b[8:24], s[:])
	copy(b[24:40], d[:])
	l4 := b[40:]
	switch protocol {
	case protoTCP:
		binary.BigEndian.PutUint16(l4[0:], sport)
		binary.BigEndian.PutUint16(l4[2:], dport)
		l4[13] = tcpFlags
	case protoICMPv6:
		l4[0] = byte(dport)
	}
	return b
}

const (
	syn    = 0x02
	synAck = 0x12
	ack    = 0x10
)

func TestFilter(t *testing.T) {
	f := New()
	now := time.Unix(1_800_000_000, 0)
	f.now = func() time.Time { return now }
	self, laptop, nas := "100.80.0.2", "100.80.0.3", "100.80.0.4"
	if !f.Incoming(pkt4(nas, self, protoTCP, 1000, 22, syn)) {
		t.Fatal("no rules must allow everything")
	}
	f.Set(&proto.Filter{
		Local: []netip.Prefix{netip.MustParsePrefix("100.80.0.0/16"), netip.MustParsePrefix("fd7a::/64"), netip.MustParsePrefix("192.168.1.0/24")},
		Rules: []proto.FilterRule{
			{Src: []netip.Prefix{netip.MustParsePrefix(laptop + "/32"), netip.MustParsePrefix("fd7a::3/128")},
				Dst:   []netip.Prefix{netip.MustParsePrefix(self + "/32"), netip.MustParsePrefix("fd7a::2/128")},
				Ports: []proto.PortRule{{Proto: "tcp", First: 22, Last: 22}, {Proto: "icmp"}}},
			{Src: []netip.Prefix{netip.MustParsePrefix(nas + "/32")}, Dst: []netip.Prefix{netip.MustParsePrefix("192.168.1.10/32")},
				Ports: []proto.PortRule{{Proto: "*"}}},
			{Src: []netip.Prefix{netip.MustParsePrefix(laptop + "/32")}, Internet: true, Ports: []proto.PortRule{{Proto: "*"}}},
		},
	})
	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"allowed port", pkt4(laptop, self, protoTCP, 40000, 22, syn), true},
		{"allowed over IPv6", pkt6("fd7a::3", "fd7a::2", protoTCP, 40000, 22, syn), true},
		{"other port", pkt4(laptop, self, protoTCP, 40000, 80, syn), false},
		{"other source", pkt4(nas, self, protoTCP, 40000, 22, syn), false},
		{"answer to our connection", pkt4(nas, self, protoTCP, 80, 40000, synAck), true},
		{"established", pkt4(nas, self, protoTCP, 80, 40000, ack), true},
		{"ping allowed", pkt4(laptop, self, protoICMP, 0, 8, 0), true},
		{"ping refused", pkt4(nas, self, protoICMP, 0, 8, 0), false},
		{"echo reply", pkt4(nas, self, protoICMP, 0, 0, 0), true},
		{"ping6 refused", pkt6("fd7a::4", "fd7a::2", protoICMPv6, 0, 128, 0), false},
		{"udp unsolicited", pkt4(nas, self, protoUDP, 53, 5353, 0), false},
		{"subnet host", pkt4(nas, "192.168.1.10", protoUDP, 1, 2, 0), true},
		{"other subnet host", pkt4(nas, "192.168.1.11", protoUDP, 1, 2, 0), false},
		{"internet through exit", pkt4(laptop, "203.0.113.5", protoTCP, 1, 443, syn), true},
		{"internet rule is not the node itself", pkt4(laptop, self, protoTCP, 1, 443, syn), false},
		{"internet rule is not a local subnet", pkt4(laptop, "192.168.1.11", protoTCP, 1, 443, syn), false},
		{"other protocol", pkt4(laptop, self, 47, 0, 0, 0), false},
		{"garbage", []byte{0x45, 0}, false},
	}
	for _, c := range cases {
		if got := f.Incoming(c.pkt); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if f.Dropped() == 0 {
		t.Error("drops not counted")
	}

	// UDP answers are let in for a while after the node sent the query.
	f.Outgoing(pkt4(self, nas, protoUDP, 5353, 53, 0))
	if !f.Incoming(pkt4(nas, self, protoUDP, 53, 5353, 0)) {
		t.Error("UDP answer refused")
	}
	if f.Incoming(pkt4(nas, self, protoUDP, 53, 5354, 0)) {
		t.Error("UDP to another port allowed")
	}
	now = now.Add(FlowTimeout + time.Second)
	if f.Incoming(pkt4(nas, self, protoUDP, 53, 5353, 0)) {
		t.Error("UDP answer allowed after the flow expired")
	}
}

func TestLaterFragmentPasses(t *testing.T) {
	f := New()
	f.Set(&proto.Filter{})
	p := pkt4("100.80.0.3", "100.80.0.2", protoUDP, 1, 2, 0)
	binary.BigEndian.PutUint16(p[6:8], 100) // fragment offset
	if !f.Incoming(p) {
		t.Error("later fragment refused")
	}
	binary.BigEndian.PutUint16(p[6:8], 0x2000) // first fragment, more follow
	if f.Incoming(p) {
		t.Error("first fragment allowed without a rule")
	}
}

func TestActive(t *testing.T) {
	f := New()
	if on, n := f.Active(); on || n != 0 {
		t.Fatalf("new filter active: %v, %d", on, n)
	}
	f.Set(&proto.Filter{Rules: make([]proto.FilterRule, 3)})
	if on, n := f.Active(); !on || n != 3 {
		t.Fatalf("active %v, %d rules, want true, 3", on, n)
	}
	f.Set(nil)
	if on, _ := f.Active(); on {
		t.Fatal("still active after Set(nil)")
	}
}

func TestOutgoingWithoutRulesRecordsNothing(t *testing.T) {
	f := New()
	f.Outgoing(pkt4("100.80.0.2", "100.80.0.4", protoUDP, 5353, 53, 0))
	if len(f.flows) != 0 {
		t.Fatalf("%d flows recorded with no rules set", len(f.flows))
	}
	f.Set(&proto.Filter{})
	// Only UDP is tracked; TCP answers pass on their flags.
	f.Outgoing(pkt4("100.80.0.2", "100.80.0.4", protoTCP, 40000, 80, syn))
	f.Outgoing([]byte{0x45})
	if len(f.flows) != 0 {
		t.Fatalf("%d flows recorded for TCP and garbage", len(f.flows))
	}
}

func TestFlowTableBounded(t *testing.T) {
	f := New()
	now := time.Unix(1_800_000_000, 0)
	f.now = func() time.Time { return now }
	f.Set(&proto.Filter{})
	self, peer := "100.80.0.2", "100.80.0.4"

	// Fill the table with flows that then expire.
	for i := range maxFlows {
		f.Outgoing(pkt4(self, peer, protoUDP, uint16(i%60000+1), uint16(i/60000+1), 0))
	}
	if len(f.flows) != maxFlows {
		t.Fatalf("%d flows, want %d", len(f.flows), maxFlows)
	}
	now = now.Add(FlowTimeout + time.Second)
	f.Outgoing(pkt4(self, peer, protoUDP, 5353, 53, 0))
	if len(f.flows) != 1 {
		t.Fatalf("%d flows after the expired ones were swept, want 1", len(f.flows))
	}

	// A table full of live flows is cleared rather than grown.
	for i := range maxFlows {
		f.Outgoing(pkt4(self, peer, protoUDP, uint16(i%60000+1), uint16(i/60000+100), 0))
	}
	if len(f.flows) > maxFlows {
		t.Fatalf("%d flows, more than %d", len(f.flows), maxFlows)
	}
	f.Outgoing(pkt4(self, peer, protoUDP, 1, 9999, 0))
	if len(f.flows) > maxFlows {
		t.Fatalf("table grew to %d", len(f.flows))
	}
	if !f.Incoming(pkt4(peer, self, protoUDP, 9999, 1, 0)) {
		t.Error("the newest flow was not kept")
	}
}

func TestIPv6ExtensionHeaders(t *testing.T) {
	f := New()
	f.Set(&proto.Filter{Rules: []proto.FilterRule{{
		Src:   []netip.Prefix{netip.MustParsePrefix("fd7a::3/128")},
		Dst:   []netip.Prefix{netip.MustParsePrefix("fd7a::2/128")},
		Ports: []proto.PortRule{{Proto: "tcp", First: 22, Last: 22}},
	}}})
	// withExt puts an 8-byte extension header of type ext in front of the
	// transport header of an IPv6 TCP packet.
	withExt := func(ext uint8, fragOffset uint16, dport uint16) []byte {
		p := pkt6("fd7a::3", "fd7a::2", protoTCP, 40000, dport, syn)
		h := make([]byte, 8)
		h[0] = protoTCP
		if ext == 44 {
			binary.BigEndian.PutUint16(h[2:4], fragOffset<<3)
		}
		p[6] = ext
		return append(append(p[:40:40], h...), p[40:]...)
	}
	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"hop-by-hop, allowed port", withExt(0, 0, 22), true},
		{"hop-by-hop, other port", withExt(0, 0, 80), false},
		{"destination options, other port", withExt(60, 0, 80), false},
		{"first fragment is checked", withExt(44, 0, 80), false},
		{"later fragment passes", withExt(44, 10, 80), true},
		{"truncated extension header", withExt(0, 0, 22)[:44], false},
		{"truncated IPv6 header", pkt6("fd7a::3", "fd7a::2", protoTCP, 40000, 22, syn)[:39], false},
	}
	for _, c := range cases {
		if got := f.Incoming(c.pkt); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestTruncatedTransportHeaders(t *testing.T) {
	f := New()
	f.Set(&proto.Filter{Rules: []proto.FilterRule{{
		Src:   []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		Dst:   []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		Ports: []proto.PortRule{{Proto: "*"}},
	}}})
	tcp := pkt4("100.80.0.3", "100.80.0.2", protoTCP, 1, 22, syn)
	udp := pkt4("100.80.0.3", "100.80.0.2", protoUDP, 1, 53, 0)
	badIHL := pkt4("100.80.0.3", "100.80.0.2", protoTCP, 1, 22, syn)
	badIHL[0] = 0x44 // header length 16
	for name, p := range map[string][]byte{
		"tcp":       tcp[:20+13],
		"udp":       udp[:20+7],
		"short ihl": badIHL,
		"empty":     nil,
		"ipv5":      {0x50},
	} {
		if f.Incoming(p) {
			t.Errorf("%s: truncated packet allowed even by an allow-all rule", name)
		}
	}
	if !f.Incoming(tcp) || !f.Incoming(udp) {
		t.Error("whole packets refused by an allow-all rule")
	}
}

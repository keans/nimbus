package embed

import (
	"context"
	"encoding/binary"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/keans/nimbus/internal/dns"
)

func TestDNSAddr(t *testing.T) {
	for in, want := range map[string]string{
		"100.80.0.0/16": "100.80.0.1", "100.80.7.9/24": "100.80.7.1", "10.0.0.0/30": "10.0.0.1",
	} {
		if got, err := DNSAddr(netip.MustParsePrefix(in)); err != nil || got != netip.MustParseAddr(want) {
			t.Errorf("DNSAddr(%s) = %v, %v; want %s", in, got, err, want)
		}
	}
	for _, in := range []netip.Prefix{{}, netip.MustParsePrefix("fd00::/64"), netip.MustParsePrefix("10.0.0.0/31")} {
		if _, err := DNSAddr(in); err == nil {
			t.Errorf("DNSAddr(%v): no error", in)
		}
	}
}

func query(t *testing.T, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, RecursionDesired: true})
	b.StartQuestions()
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

var (
	dnsIP  = netip.MustParseAddr("100.80.0.1")
	client = netip.MustParseAddrPort("100.80.0.2:5353")
)

// Built packets parse back, with valid checksums, and only UDP to port 53
// of the DNS address counts as a query.
func TestDNSPackets(t *testing.T) {
	payload := []byte("hello, odd length")
	pkt := udpPacket(nil, client, netip.AddrPortFrom(dnsIP, 53), payload)
	if checksum(0, pkt[:20]) != 0xffff {
		t.Fatal("bad IPv4 header checksum")
	}
	src, dst := client.Addr().As4(), dnsIP.As4()
	sum := checksum(checksum(checksum(0, src[:]), dst[:]), []byte{0, 17, 0, byte(8 + len(payload))})
	if checksum(sum, pkt[20:]) != 0xffff {
		t.Fatal("bad UDP checksum")
	}
	got, from, ok := dnsQuery(pkt, dnsIP)
	if !ok || string(got) != string(payload) || from != client {
		t.Fatalf("dnsQuery = %q, %v, %v", got, from, ok)
	}

	for name, p := range map[string][]byte{
		"other address": udpPacket(nil, client, netip.MustParseAddrPort("100.80.0.3:53"), payload),
		"other port":    udpPacket(nil, client, netip.AddrPortFrom(dnsIP, 853), payload),
		"short":         pkt[:24],
		"fragment":      func() []byte { p := append([]byte(nil), pkt...); p[6] |= 0x20; return p }(),
		"TCP":           func() []byte { p := append([]byte(nil), pkt...); p[9] = 6; return p }(),
		"IPv6":          append([]byte{0x60}, pkt[1:]...),
		"UDP too long":  func() []byte { p := append([]byte(nil), pkt...); p[25] = 255; return p }(),
	} {
		if _, _, ok := dnsQuery(p, dnsIP); ok {
			t.Errorf("%s: taken as a query", name)
		}
	}
}

// batchTUN returns its packets in one batch and records what is written.
type batchTUN struct {
	tun.Device
	in      [][]byte
	written chan []byte
}

func (b *batchTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n := 0
	for ; n < len(b.in) && n < len(bufs); n++ {
		sizes[n] = copy(bufs[n][offset:], b.in[n])
	}
	b.in = b.in[n:]
	return n, nil
}

func (b *batchTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, p := range bufs {
		b.written <- append([]byte(nil), p[offset:]...)
	}
	return len(bufs), nil
}

// Queries leave the batch and are answered into the tunnel; the other
// packets reach WireGuard in order.
func TestDNSTUN(t *testing.T) {
	srv := dns.NewServer(slog.New(slog.DiscardHandler))
	phone := netip.MustParseAddr("100.80.0.5")
	srv.Set(dns.Config{Domain: "mesh.test", Records: dns.Records{"phone": {phone}}})
	other1 := udpPacket(nil, client, netip.MustParseAddrPort("100.80.0.5:9"), []byte("one"))
	other2 := udpPacket(nil, client, netip.MustParseAddrPort("100.80.0.5:9"), []byte("two"))
	q := udpPacket(nil, client, netip.AddrPortFrom(dnsIP, 53), query(t, "phone.mesh.test.", dnsmessage.TypeA))

	dev := &batchTUN{written: make(chan []byte, 1)}
	tn := &dnsTUN{Device: dev}
	const offset = 16
	bufs, sizes := make([][]byte, 4), make([]int, 4)
	for i := range bufs {
		bufs[i] = make([]byte, 1500)
	}

	// Before serve, queries pass like any packet.
	dev.in = [][]byte{q}
	if n, _ := tn.Read(bufs, sizes, offset); n != 1 {
		t.Fatalf("before serve: %d packets", n)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tn.serve(ctx, srv, dnsIP)
	dev.in = [][]byte{other1, q, other2}
	n, err := tn.Read(bufs, sizes, offset)
	if err != nil || n != 2 || string(bufs[0][offset:offset+sizes[0]]) != string(other1) ||
		string(bufs[1][offset:offset+sizes[1]]) != string(other2) {
		t.Fatalf("read %d, %v", n, err)
	}

	var reply []byte
	select {
	case reply = <-dev.written:
	case <-time.After(5 * time.Second):
		t.Fatal("no answer")
	}
	if netip.AddrFrom4([4]byte(reply[12:16])) != dnsIP || netip.AddrFrom4([4]byte(reply[16:20])) != client.Addr() ||
		reply[20] != 0 || reply[21] != 53 || int(reply[22])<<8|int(reply[23]) != int(client.Port()) {
		t.Fatalf("reply addressed wrongly: % x", reply[:28])
	}
	var p dnsmessage.Parser
	if _, err := p.Start(reply[28:]); err != nil {
		t.Fatal(err)
	}
	p.SkipAllQuestions()
	a, err := p.Answer()
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := a.Body.(*dnsmessage.AResource); !ok || netip.AddrFrom4(r.A) != phone {
		t.Fatalf("answer %v", a.Body)
	}

	// A batch of only queries is not returned empty: Read waits for more.
	dev.in = [][]byte{q, other1}
	if n, _ := tn.Read(bufs[:1], sizes, offset); n != 1 || string(bufs[0][offset:offset+sizes[0]]) != string(other1) {
		t.Fatalf("after a query-only batch: %d", n)
	}
	<-dev.written

	// Stopped: queries pass again, to be dropped by WireGuard.
	cancel()
	dev.in = [][]byte{q}
	if n, _ := tn.Read(bufs, sizes, offset); n != 1 {
		t.Fatalf("after stop: %d packets", n)
	}
}

// DNS needs the tunnel open and an IPv4 overlay.
func TestServeDNSErrors(t *testing.T) {
	h := NewHost(-1, func(Settings) error { return nil })
	srv := dns.NewServer(slog.New(slog.DiscardHandler))
	if _, err := h.ServeDNS(context.Background(), srv, netip.MustParsePrefix("100.80.0.0/16")); err == nil {
		t.Error("served without a tunnel")
	}
	if _, err := h.OpenTUN("utun", 1280); err == nil {
		t.Error("opened a tunnel without a file descriptor")
	}
	h.openTUN = func(int) (tun.Device, error) { return &batchTUN{}, nil }
	if _, err := h.OpenTUN("utun", 1280); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ServeDNS(context.Background(), srv, netip.MustParsePrefix("fd00::/64")); err == nil {
		t.Error("served on an IPv6 overlay")
	}
	if addr, err := h.ServeDNS(context.Background(), srv, netip.MustParsePrefix("100.80.0.0/16")); err != nil || addr != dnsIP {
		t.Errorf("ServeDNS = %v, %v", addr, err)
	}
}

// nextSegment reads the next written segment and checks its flags.
func nextSegment(t *testing.T, dev *batchTUN, flags byte) (seq, ack uint32, payload []byte) {
	t.Helper()
	var p []byte
	select {
	case p = <-dev.written:
	case <-time.After(5 * time.Second):
		t.Fatalf("no segment, want flags %#x", flags)
	}
	seg, _, ok := toDNS(p, client.Addr(), protoTCP)
	if !ok || checksum(0, p[:20]) != 0xffff || transportChecksum(protoTCP, dnsIP, client.Addr(), seg) != 0 {
		t.Fatalf("bad segment % x", p)
	}
	if seg[13] != flags {
		t.Fatalf("flags %#x, want %#x", seg[13], flags)
	}
	return binary.BigEndian.Uint32(seg[4:8]), binary.BigEndian.Uint32(seg[8:12]), seg[20:]
}

// fromClient builds a segment from the client to the DNS address.
func fromClient(seq, ack uint32, flags byte, payload []byte) []byte {
	return tcpPacket(client, netip.AddrPortFrom(dnsIP, 53), seq, ack, flags, payload)[replyOffset:]
}

// An answer too large for UDP comes truncated, and whole over TCP.
func TestDNSTUNOverTCP(t *testing.T) {
	srv := dns.NewServer(slog.New(slog.DiscardHandler))
	var many []netip.Addr
	for i := range 200 {
		many = append(many, netip.AddrFrom4([4]byte{100, 80, byte(i / 250), byte(1 + i%250)}))
	}
	srv.Set(dns.Config{Domain: "mesh.test", Records: dns.Records{"big": many}})
	q := query(t, "big.mesh.test.", dnsmessage.TypeA)
	if out := srv.AnswerUDP(context.Background(), q); len(out) > dns.MaxUDP {
		t.Fatalf("UDP answer of %d bytes", len(out))
	}

	dev := &batchTUN{written: make(chan []byte, 64)}
	tn := &dnsTUN{Device: dev}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tn.serve(ctx, srv, dnsIP)
	bufs, sizes := [][]byte{make([]byte, 1500)}, []int{0}
	deliver := func(p []byte) {
		t.Helper()
		// Read returns once WireGuard has a packet: follow each segment
		// with another packet.
		dev.in = [][]byte{p, udpPacket(nil, client, netip.MustParseAddrPort("100.80.0.5:9"), nil)}
		if n, _ := tn.Read(bufs, sizes, 0); n != 1 {
			t.Fatalf("read %d", n)
		}
	}

	deliver(fromClient(1000, 0, tcpSYN, nil))
	iss, ack, _ := nextSegment(t, dev, tcpSYN|tcpACK)
	if ack != 1001 {
		t.Fatalf("SYN-ACK acks %d", ack)
	}
	msg := binary.BigEndian.AppendUint16(nil, uint16(len(q)))
	msg = append(msg, q...)
	deliver(fromClient(1001, iss+1, tcpACK|tcpPSH, msg))
	if _, ack, _ := nextSegment(t, dev, tcpACK); ack != 1001+uint32(len(msg)) {
		t.Fatalf("query acked to %d", ack)
	}
	var got []byte
	next := iss + 1
	for len(got) < 2 || len(got) < 2+int(binary.BigEndian.Uint16(got)) {
		seq, _, payload := nextSegment(t, dev, tcpPSH|tcpACK)
		if seq != next || len(payload) > 536 {
			t.Fatalf("segment at %d of %d bytes, want at %d, at most 536", seq, len(payload), next)
		}
		next += uint32(len(payload))
		got = append(got, payload...)
	}
	var p dnsmessage.Parser
	h, err := p.Start(got[2:])
	if err != nil || h.Truncated {
		t.Fatalf("answer %+v, %v", h, err)
	}
	p.SkipAllQuestions()
	answers, err := p.AllAnswers()
	if err != nil || len(answers) != len(many) {
		t.Fatalf("%d answers, %v", len(answers), err)
	}

	// The client closes; so does the server, and forgets the connection.
	end := 1001 + uint32(len(msg))
	deliver(fromClient(end, next, tcpFIN|tcpACK, nil))
	nextSegment(t, dev, tcpACK)
	nextSegment(t, dev, tcpFIN|tcpACK)
	deliver(fromClient(end+1, next+1, tcpACK, nil))
	if h := tn.h.Load(); len(h.tcp) != 0 {
		t.Fatalf("%d connections left", len(h.tcp))
	}

	// A segment for no connection is reset.
	deliver(fromClient(5, 77, tcpACK, []byte("x")))
	if seq, _, _ := nextSegment(t, dev, tcpRST); seq != 77 {
		t.Fatalf("RST at %d", seq)
	}
}

// At most maxAnswers queries are answered at a time.
func TestDNSAnswerLimit(t *testing.T) {
	h := &dnsHandler{sem: make(chan struct{}, maxAnswers)}
	block := make(chan struct{})
	for range maxAnswers {
		if !h.spawn(func() { <-block }) {
			t.Fatal("refused below the limit")
		}
	}
	if h.spawn(func() {}) {
		t.Fatal("ran above the limit")
	}
	close(block)
}

func TestSynMSS(t *testing.T) {
	for _, c := range []struct {
		opts []byte
		want int
	}{
		{nil, 536},
		{[]byte{2, 4, 0x05, 0xb4}, maxSegment}, // 1460, capped
		{[]byte{1, 1, 2, 4, 0x03, 0xe8}, 1000}, // after NOPs
		{[]byte{3, 3, 7, 2, 4, 0x02, 0x00}, 512},
		{[]byte{2, 9}, 536}, // malformed
	} {
		if got := synMSS(c.opts); got != c.want {
			t.Errorf("synMSS(% x) = %d, want %d", c.opts, got, c.want)
		}
	}
}

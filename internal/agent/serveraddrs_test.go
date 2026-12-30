package agent

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"testing"
)

// While the exit node is required and away, a public resolver may be out
// of reach: the server's remembered addresses stand in (ADR-0056).
func TestServerAddrsFallBackToRemembered(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	a := &Agent{cfg: Config{ServerURL: "https://nimbus.invalid:" + port}, log: slog.New(slog.DiscardHandler)}
	ctx := context.Background()
	dial := a.dialServer(&net.Dialer{})

	if _, err := a.serverAddrs(ctx); err == nil {
		t.Fatal("resolved nimbus.invalid with nothing remembered")
	}
	if _, err := dial(ctx, "tcp", "nimbus.invalid:"+port); err == nil {
		t.Fatal("dialled nimbus.invalid with nothing remembered")
	}

	lo := netip.MustParseAddr("127.0.0.1")
	a.serverIPs = []netip.Addr{lo}
	if ips, err := a.serverAddrs(ctx); err != nil || len(ips) != 1 || ips[0] != lo {
		t.Fatalf("remembered addresses: %v, %v", ips, err)
	}
	c, err := dial(ctx, "tcp", "nimbus.invalid:"+port)
	if err != nil {
		t.Fatalf("dial through remembered address: %v", err)
	}
	c.Close()
	if st, err := a.stunServer(ctx, 3478); err != nil || st != netip.AddrPortFrom(lo, 3478) {
		t.Fatalf("STUN address %v, %v", st, err)
	}
}

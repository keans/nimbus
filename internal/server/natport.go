package server

import (
	"net/netip"
	"strings"

	"github.com/keans/nimbus/internal/server/store"
)

// freePortLocked returns a WireGuard port for n to move to when an older
// node behind the same NAT uses n's port, else 0 (ADR-0053).
//
// Nodes behind one NAT share its public address. Most NATs keep a socket's
// port when it is free; for a second node with the same port they choose
// another one per destination, so the port the second node learns with
// STUN is not the one its peers would reach (ADR-0026). The server sees
// it: both nodes come from the same public address and report the same
// port in their local endpoints. The younger one moves, to the next port
// that no node behind that NAT uses.
func (s *Server) freePortLocked(n *store.Node) int {
	local, err := netip.ParseAddrPort(n.LocalEndpoint)
	if err != nil {
		return 0 // not behind a NAT, or not known
	}
	pub := parseHostAddr(n.Endpoint)
	if !pub.IsValid() {
		return 0
	}
	used := map[uint16]bool{}
	taken := false
	for id, o := range s.nodes {
		if id == n.ID || parseHostAddr(o.Endpoint) != pub {
			continue
		}
		ol, err := netip.ParseAddrPort(o.LocalEndpoint)
		if err != nil {
			continue
		}
		used[ol.Port()] = true
		if ol.Port() == local.Port() && ol.Addr() != local.Addr() && older(o, n) {
			taken = true
		}
	}
	if !taken {
		return 0
	}
	for p := int(local.Port()) + 1; p <= 65535 && p <= int(local.Port())+1000; p++ {
		if !used[uint16(p)] {
			return p
		}
	}
	return 0
}

// older reports whether a joined before b; the node id breaks a tie.
func older(a, b *store.Node) bool {
	if !a.CreatedAt.Equal(b.CreatedAt) {
		return a.CreatedAt.Before(b.CreatedAt)
	}
	return strings.Compare(a.ID, b.ID) < 0
}

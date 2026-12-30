// Package ipam allocates single overlay addresses out of a prefix (ADR-0006).
package ipam

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
)

// ErrExhausted is returned when no address is left in the prefix.
var ErrExhausted = errors.New("ipam: address space exhausted")

// Allocator hands out addresses from a prefix, skipping the network address,
// the first host (reserved) and, for IPv4, the broadcast address.
type Allocator struct {
	mu     sync.Mutex
	prefix netip.Prefix
	used   map[netip.Addr]struct{}
	next   netip.Addr
}

// New creates an allocator for prefix. used lists addresses already taken
// (e.g. loaded from the store).
func New(prefix netip.Prefix, used []netip.Addr) (*Allocator, error) {
	prefix = prefix.Masked()
	if !prefix.Addr().Is4() {
		return nil, fmt.Errorf("ipam: only IPv4 prefixes are supported, got %s", prefix)
	}
	if prefix.Bits() > 30 {
		return nil, fmt.Errorf("ipam: prefix %s is too small", prefix)
	}
	if prefix.Bits() < 8 {
		// Agents refuse overlays wider than /8 (ADR-0013).
		return nil, fmt.Errorf("ipam: prefix %s is too large, use /8 or smaller", prefix)
	}
	a := &Allocator{prefix: prefix, used: make(map[netip.Addr]struct{})}
	for _, u := range used {
		if err := a.Reserve(u); err != nil {
			return nil, err
		}
	}
	a.next = a.first()
	return a, nil
}

// Prefix returns the managed prefix.
func (a *Allocator) Prefix() netip.Prefix { return a.prefix }

// first is network+2: network+1 is reserved (e.g. for a future gateway).
func (a *Allocator) first() netip.Addr { return a.prefix.Addr().Next().Next() }

func (a *Allocator) valid(ip netip.Addr) bool {
	if !a.prefix.Contains(ip) || ip.Less(a.first()) {
		return false
	}
	return a.prefix.Contains(ip.Next()) // excludes broadcast
}

// Reserve marks ip as used.
func (a *Allocator) Reserve(ip netip.Addr) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.valid(ip) {
		return fmt.Errorf("ipam: %s is not allocatable in %s", ip, a.prefix)
	}
	if _, ok := a.used[ip]; ok {
		return fmt.Errorf("ipam: %s already in use", ip)
	}
	a.used[ip] = struct{}{}
	return nil
}

// Allocate returns the next free address, scanning round-robin so that
// recently released addresses are not reused immediately.
func (a *Allocator) Allocate() (netip.Addr, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	start := a.next
	if !a.valid(start) {
		start = a.first()
	}
	ip := start
	for {
		if _, ok := a.used[ip]; !ok {
			a.used[ip] = struct{}{}
			a.next = ip.Next()
			return ip, nil
		}
		ip = ip.Next()
		if !a.valid(ip) {
			ip = a.first()
		}
		if ip == start {
			return netip.Addr{}, ErrExhausted
		}
	}
}

// Release frees ip.
func (a *Allocator) Release(ip netip.Addr) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.used, ip)
}

// CheckPrefix6 reports whether every address of the IPv4 overlay p4 has
// its own IPv6 address in p6 under Map6 (ADR-0029).
func CheckPrefix6(p4, p6 netip.Prefix) error {
	if 128-p6.Bits() < 32-p4.Bits() {
		return fmt.Errorf("IPv6 overlay %s has fewer host bits than the IPv4 overlay %s (%d < %d)",
			p6, p4, 128-p6.Bits(), 32-p4.Bits())
	}
	return nil
}

// Map6 derives a node's IPv6 overlay address from its IPv4 one: the host
// part of ip4 in p4 becomes the host part in p6, so 100.80.0.5 in
// 100.80.0.0/16 is fd..::5 (ADR-0029). The addresses need no allocation or
// storage of their own; p6 must pass CheckPrefix6.
func Map6(ip4 netip.Addr, p4, p6 netip.Prefix) netip.Addr {
	host := binary.BigEndian.Uint32(ip4.AsSlice()) - binary.BigEndian.Uint32(p4.Masked().Addr().AsSlice())
	b := p6.Masked().Addr().As16()
	binary.BigEndian.PutUint32(b[12:], binary.BigEndian.Uint32(b[12:])|host)
	return netip.AddrFrom16(b)
}

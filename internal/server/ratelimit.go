package server

import (
	"net/netip"
	"sync"
	"time"
)

// clientKey is what the per-address limits count by: an IPv4 address, or
// the /64 of an IPv6 one, since a single IPv6 host usually has a whole /64
// to choose source addresses from (ADR-0067).
func clientKey(ip netip.Addr) netip.Addr {
	if ip.Is6() && !ip.Is4In6() {
		return netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	return ip.Unmap()
}

// failLimiter is a token bucket per client address (see clientKey) that
// is drained only by failed attempts, so legitimate requests are never
// throttled while online guessing is (ADR-0012, ADR-0066).
type failLimiter struct {
	mu     sync.Mutex
	burst  float64
	refill time.Duration // time to regain one token
	now    func() time.Time
	m      map[netip.Addr]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newFailLimiter(burst int, refill time.Duration, now func() time.Time) *failLimiter {
	return &failLimiter{burst: float64(burst), refill: refill, now: now, m: map[netip.Addr]*bucket{}}
}

func (l *failLimiter) get(key netip.Addr) *bucket {
	now := l.now()
	b, ok := l.m[key]
	if !ok {
		b = &bucket{tokens: l.burst, last: now}
		l.m[key] = b
	}
	b.tokens = min(l.burst, b.tokens+float64(now.Sub(b.last))/float64(l.refill))
	b.last = now
	return b
}

// allow reports whether the client at ip may make an attempt.
func (l *failLimiter) allow(ip netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.get(clientKey(ip)).tokens >= 1
}

// fail records a failed attempt by the client at ip.
func (l *failLimiter) fail(ip netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.get(clientKey(ip))
	b.tokens = max(0, b.tokens-1)
}

// take takes a token if the client at ip has one, for an attempt that is
// charged up front and refunded once it succeeds.
func (l *failLimiter) take(ip netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.get(clientKey(ip))
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// refund gives back a token taken by take.
func (l *failLimiter) refund(ip netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.get(clientKey(ip))
	b.tokens = min(l.burst, b.tokens+1)
}

// gc drops buckets that have fully refilled.
func (l *failLimiter) gc() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k := range l.m {
		if l.get(k).tokens >= l.burst {
			delete(l.m, k)
		}
	}
}

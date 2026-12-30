package server

import (
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"
)

// LimitPerIP returns a listener that closes new connections from an
// address (an IPv6 one by its /64) that already has max open, so one
// client cannot take all of --max-conns (ADR-0066, ADR-0067). Addresses
// in exempt, such as trusted proxies, are not limited. max < 1 returns ln
// unchanged.
func LimitPerIP(ln net.Listener, max int, exempt []netip.Prefix, log *slog.Logger) net.Listener {
	if max < 1 {
		return ln
	}
	return &perIPListener{Listener: ln, max: max, exempt: exempt, log: log, open: map[netip.Addr]int{}}
}

type perIPListener struct {
	net.Listener
	max    int
	exempt []netip.Prefix
	log    *slog.Logger

	mu     sync.Mutex
	open   map[netip.Addr]int
	warned time.Time // last warning, at most one a minute
}

func (l *perIPListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ip := parseHostAddr(c.RemoteAddr().String())
		if !ip.IsValid() || containsAddr(l.exempt, ip) {
			return c, nil
		}
		ip = clientKey(ip) // an IPv6 client by its /64 (ADR-0067)
		l.mu.Lock()
		if l.open[ip] >= l.max {
			warn := time.Since(l.warned) >= time.Minute
			if warn {
				l.warned = time.Now()
			}
			l.mu.Unlock()
			_ = c.Close()
			if warn && l.log != nil {
				l.log.Warn("connections refused: too many from one address (--max-conns-per-ip)", "client", ip, "max", l.max)
			}
			continue
		}
		l.open[ip]++
		l.mu.Unlock()
		return &perIPConn{Conn: c, l: l, ip: ip}, nil
	}
}

func (l *perIPListener) release(ip netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open[ip]--; l.open[ip] <= 0 {
		delete(l.open, ip)
	}
}

// perIPConn gives its slot back on the first Close. Hijacked connections,
// such as relay streams (ADR-0063), keep theirs until they are closed.
type perIPConn struct {
	net.Conn
	l    *perIPListener
	ip   netip.Addr
	once sync.Once
}

func (c *perIPConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.l.release(c.ip) })
	return err
}

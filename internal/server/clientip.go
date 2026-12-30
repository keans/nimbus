package server

import (
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// clientIP returns the address of the client that made r. X-Forwarded-For
// is honoured only when the direct peer is a trusted proxy; the header is
// then read from the right, skipping trusted hops, so a client cannot forge
// its address by sending the header itself (ADR-0016).
func (s *Server) clientIP(r *http.Request) netip.Addr {
	remote := parseHostAddr(r.RemoteAddr)
	if !s.trusted(remote) {
		return remote
	}
	var hops []string
	for _, h := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(h, ",")...)
	}
	client := remote
	for i := len(hops) - 1; i >= 0; i-- {
		ip, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			// Malformed header: do not guess, attribute to the last
			// trusted hop.
			return client
		}
		ip = ip.Unmap()
		if !s.trusted(ip) {
			return ip
		}
		client = ip
	}
	return client
}

func (s *Server) trusted(ip netip.Addr) bool { return containsAddr(s.cfg.TrustedProxies, ip) }

func containsAddr(prefixes []netip.Prefix, ip netip.Addr) bool {
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(ip) })
}

func parseHostAddr(hostport string) netip.Addr {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return ip.Unmap()
}

package proto

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
)

// MaxHostnameLen is the longest accepted node name.
const MaxHostnameLen = 63

// MinOverlayBits is the widest overlay prefix an agent accepts. A wider prefix
// would let the server route large parts of the host's traffic into the mesh.
const MinOverlayBits = 8

// IPv6 overlay prefixes (ADR-0029) must be unique local addresses
// (fc00::/7) between /48 and /120: a node never routes public IPv6 space
// into the mesh, and a /120 still holds 256 nodes.
const (
	MinOverlayBits6 = 48
	MaxOverlayBits6 = 120
)

var ula = netip.MustParsePrefix("fc00::/7")

// ValidateOverlay6 checks an IPv6 overlay prefix.
func ValidateOverlay6(p netip.Prefix) error {
	if !p.IsValid() || !p.Addr().Is6() || p.Addr().Is4In6() {
		return fmt.Errorf("IPv6 overlay prefix %s is not a valid IPv6 prefix", p)
	}
	if p != p.Masked() {
		return fmt.Errorf("IPv6 overlay prefix %s has host bits set", p)
	}
	if !ula.Contains(p.Addr()) {
		return fmt.Errorf("IPv6 overlay prefix %s is not a unique local address (fc00::/7)", p)
	}
	if p.Bits() < MinOverlayBits6 || p.Bits() > MaxOverlayBits6 {
		return fmt.Errorf("IPv6 overlay prefix %s must be between /%d and /%d", p, MinOverlayBits6, MaxOverlayBits6)
	}
	return nil
}

// ValidateHostname accepts 1-63 characters of [A-Za-z0-9._-], not starting
// with '-' or '.'.
func ValidateHostname(h string) error {
	if h == "" || len(h) > MaxHostnameLen {
		return fmt.Errorf("hostname must be 1-%d characters", MaxHostnameLen)
	}
	if h[0] == '-' || h[0] == '.' {
		return errors.New("hostname must start with a letter or digit")
	}
	for _, r := range h {
		if !hostnameRune(r) {
			return fmt.Errorf("hostname contains invalid character %q", r)
		}
	}
	return nil
}

func hostnameRune(r rune) bool {
	return r < unicode.MaxASCII && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
		r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_')
}

// Printable replaces non-printable characters with '?', for names and
// messages from the network shown on a terminal or in an app.
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
}

// SanitizeHostname turns an arbitrary OS hostname into a valid node name.
func SanitizeHostname(h string) string {
	var b strings.Builder
	for _, r := range h {
		if hostnameRune(r) {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	s := strings.TrimLeft(b.String(), "-.")
	if len(s) > MaxHostnameLen {
		s = s[:MaxHostnameLen]
	}
	if s == "" {
		s = "node"
	}
	return s
}

// ValidateEndpoint checks a host:port endpoint as advertised by a node. The
// host must be present (a name or a unicast IP) and the port 1-65535.
func ValidateEndpoint(ep string) error {
	if len(ep) > 260 {
		return errors.New("endpoint too long")
	}
	host, port, err := net.SplitHostPort(ep)
	if err != nil {
		return fmt.Errorf("endpoint must be host:port: %w", err)
	}
	if host == "" {
		return errors.New("endpoint host is empty")
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return fmt.Errorf("endpoint port %q is invalid", port)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ValidateEndpointIP(ip)
	}
	for _, r := range host {
		if !hostnameRune(r) {
			return fmt.Errorf("endpoint host contains invalid character %q", r)
		}
	}
	return nil
}

// ValidateLocalEndpoint checks a node's private-network endpoint: an IP
// literal in a private (RFC 1918, ULA) or link-local range, and a port
// (ADR-0026). Peers use it only when they share the node's public address,
// so it cannot point outsiders anywhere.
func ValidateLocalEndpoint(ep string) error {
	if err := ValidateEndpoint(ep); err != nil {
		return err
	}
	ap, err := netip.ParseAddrPort(ep)
	if err != nil {
		return errors.New("local endpoint must be ip:port")
	}
	if ip := ap.Addr().Unmap(); !ip.IsPrivate() && !ip.IsLinkLocalUnicast() {
		return fmt.Errorf("local endpoint %s is not a private or link-local address", ip)
	}
	return nil
}

// ValidateEndpointIP rejects addresses a peer can never be reached at.
func ValidateEndpointIP(ip netip.Addr) error {
	ip = ip.Unmap()
	switch {
	case !ip.IsValid():
		return errors.New("endpoint address is missing")
	case ip.IsUnspecified():
		return fmt.Errorf("endpoint address %s is unspecified", ip)
	case ip.IsMulticast() || ip.IsInterfaceLocalMulticast():
		return fmt.Errorf("endpoint address %s is multicast", ip)
	case ip.Is4() && ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return errors.New("endpoint address is broadcast")
	}
	return nil
}

// ValidateRegistration checks the network settings the server handed out
// before the agent applies them to the host (ADR-0013).
func ValidateRegistration(r *RegisterResponse) error {
	if r.ListenPort != 0 && (r.ListenPort < 1024 || r.ListenPort > 65535) {
		return fmt.Errorf("suggested listen port %d is out of range", r.ListenPort)
	}
	p := r.Prefix
	if !p.IsValid() || !p.Addr().Is4() {
		return fmt.Errorf("overlay prefix %s is not a valid IPv4 prefix", p)
	}
	if p != p.Masked() {
		return fmt.Errorf("overlay prefix %s has host bits set", p)
	}
	if p.Bits() < MinOverlayBits || p.Bits() > 30 {
		return fmt.Errorf("overlay prefix %s must be between /%d and /30", p, MinOverlayBits)
	}
	ip := r.OverlayIP
	if !ip.Is4() || !p.Contains(ip) || ip == p.Addr() {
		return fmt.Errorf("overlay address %s is not a host address in %s", ip, p)
	}
	if ip.IsLoopback() || ip.IsMulticast() || ip.IsUnspecified() {
		return fmt.Errorf("overlay address %s is not allowed", ip)
	}
	// IPv6 is optional, but comes complete.
	if !r.Prefix6.IsValid() && !r.OverlayIP6.IsValid() {
		return nil
	}
	if err := ValidateOverlay6(r.Prefix6); err != nil {
		return err
	}
	if ip6 := r.OverlayIP6; !ip6.Is6() || !r.Prefix6.Contains(ip6) || ip6 == r.Prefix6.Addr() {
		return fmt.Errorf("IPv6 overlay address %s is not a host address in %s", ip6, r.Prefix6)
	}
	return nil
}

// MaxDomainLen leaves room for a 63-character node name in front of the
// mesh domain within DNS's 253-character limit.
const MaxDomainLen = 253 - MaxHostnameLen - 1

// ValidateDomain checks the mesh's DNS domain (ADR-0031): dot-separated
// labels of letters, digits and inner hyphens, without a trailing dot.
func ValidateDomain(d string) error {
	if d == "" || len(d) > MaxDomainLen {
		return fmt.Errorf("DNS domain must be 1-%d characters", MaxDomainLen)
	}
	for _, l := range strings.Split(d, ".") {
		if l == "" || len(l) > 63 {
			return fmt.Errorf("DNS domain %q has an empty or overlong label", d)
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return fmt.Errorf("DNS domain %q has a label starting or ending with '-'", d)
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return fmt.Errorf("DNS domain %q contains invalid character %q", d, r)
			}
		}
	}
	return nil
}

// MaxRoutes caps the subnet routes one node may offer.
const MaxRoutes = 64

// Minimum prefix lengths of a subnet route (ADR-0033): no default route,
// which is what exit nodes are for, and nothing wider than a /8 or /16.
const (
	MinRouteBits  = 8
	MinRouteBits6 = 16
)

// ValidateRoute checks a subnet route a node offers: a masked prefix of
// unicast space, neither too wide nor overlapping the overlays.
func ValidateRoute(p netip.Prefix, overlays ...netip.Prefix) error {
	if !p.IsValid() || p.Addr().Is4In6() || p.Addr().Zone() != "" {
		return fmt.Errorf("route %s is not a valid prefix", p)
	}
	if p != p.Masked() {
		return fmt.Errorf("route %s has host bits set", p)
	}
	minBits := MinRouteBits
	if p.Addr().Is6() {
		minBits = MinRouteBits6
	}
	if p.Bits() < minBits {
		return fmt.Errorf("route %s is wider than /%d; use an exit node for internet traffic", p, minBits)
	}
	if a := p.Addr(); a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.IsUnspecified() {
		return fmt.Errorf("route %s is not routable unicast space", p)
	}
	for _, o := range overlays {
		if o.IsValid() && o.Overlaps(p) {
			return fmt.Errorf("route %s overlaps the overlay %s", p, o)
		}
	}
	return nil
}

// ValidateRoutes checks a node's offered routes: each one, their number,
// and no duplicates.
func ValidateRoutes(routes []netip.Prefix, overlays ...netip.Prefix) error {
	if len(routes) > MaxRoutes {
		return fmt.Errorf("at most %d routes", MaxRoutes)
	}
	seen := map[netip.Prefix]bool{}
	for _, r := range routes {
		if err := ValidateRoute(r, overlays...); err != nil {
			return err
		}
		if seen[r] {
			return fmt.Errorf("route %s given twice", r)
		}
		seen[r] = true
	}
	return nil
}

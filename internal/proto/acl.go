package proto

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Access rules (ADR-0038). Without a policy every node reaches every
// other node, every approved subnet and every approved exit node. With
// one, traffic in the mesh is denied unless a rule allows it.

// Policy is the administrator's access policy.
type Policy struct {
	Rules []Rule `json:"rules" yaml:"rules"`
}

// Rule allows traffic from the nodes in From to the destinations in To on
// Ports.
//
// Sources: "*" (every node), "tag:<tag>", a node's host name, or a prefix:
// the nodes whose overlay address it contains and the hosts behind approved
// subnet routes inside it (ADR-0042).
// Destinations: the same, with a prefix also covering addresses behind
// approved subnet routes, "exit" for the internet through any exit node,
// or "exit:<host name>" through that one.
// Ports: "*" (the default: everything), "icmp", "tcp:22", "udp:53",
// "tcp:8000-8100", "tcp:*", or a bare port or range for TCP and UDP.
type Rule struct {
	From  []string `json:"from" yaml:"from"`
	To    []string `json:"to" yaml:"to"`
	Ports []string `json:"ports,omitempty" yaml:"ports,omitempty"`
}

// Limits of a policy.
const (
	MaxRules     = 1000
	MaxSelectors = 256 // per From, To and Ports
	MaxTags      = 32  // per node
	MaxTagLen    = 32
)

// Selector kinds, from ParseSelector.
const (
	SelAll    = "all"
	SelTag    = "tag"
	SelHost   = "host"
	SelPrefix = "prefix"
	SelExit   = "exit" // Value: "" for any exit node, or a host name
)

// Selector is a parsed source or destination.
type Selector struct {
	Kind   string
	Value  string // tag or host name, lower case
	Prefix netip.Prefix
}

var tagRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// ValidateTag checks a tag name, without the "tag:" prefix.
func ValidateTag(t string) error {
	if len(t) > MaxTagLen || !tagRE.MatchString(t) {
		return fmt.Errorf("tag %q: use up to %d lower-case letters, digits and inner hyphens", t, MaxTagLen)
	}
	return nil
}

// ParseSelector parses a source (dst false) or destination.
func ParseSelector(s string, dst bool) (Selector, error) {
	s = strings.TrimSpace(s)
	switch {
	case s == "*":
		return Selector{Kind: SelAll}, nil
	case strings.HasPrefix(s, "tag:"):
		t := strings.ToLower(s[4:])
		if err := ValidateTag(t); err != nil {
			return Selector{}, err
		}
		return Selector{Kind: SelTag, Value: t}, nil
	case s == "exit" || strings.HasPrefix(s, "exit:"):
		if !dst {
			return Selector{}, fmt.Errorf("%q: exit nodes are destinations only", s)
		}
		h := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(s, "exit"), ":"))
		if h != "" {
			if err := ValidateHostname(h); err != nil {
				return Selector{}, fmt.Errorf("%q: %w", s, err)
			}
		}
		return Selector{Kind: SelExit, Value: h}, nil
	case strings.Contains(s, "/"):
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return Selector{}, err
		}
		if p != p.Masked() {
			return Selector{}, fmt.Errorf("%q has host bits set; did you mean %s?", s, p.Masked())
		}
		return Selector{Kind: SelPrefix, Prefix: p}, nil
	}
	h := strings.ToLower(s)
	if err := ValidateHostname(h); err != nil {
		return Selector{}, fmt.Errorf("%q is not *, tag:<tag>, a host name or a prefix: %w", s, err)
	}
	return Selector{Kind: SelHost, Value: h}, nil
}

// PortRule is one protocol and port range. Proto is "tcp", "udp", "icmp"
// (ICMP and ICMPv6 echo requests) or "*" (every protocol, every port).
// TCP and UDP rules cover First to Last.
type PortRule struct {
	Proto string `json:"proto"`
	First uint16 `json:"first,omitempty"`
	Last  uint16 `json:"last,omitempty"`
}

// ParsePorts parses a rule's Ports; none means everything.
func ParsePorts(in []string) ([]PortRule, error) {
	if len(in) == 0 {
		return []PortRule{{Proto: "*"}}, nil
	}
	var out []PortRule
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		switch s {
		case "*":
			out = append(out, PortRule{Proto: "*"})
			continue
		case "icmp":
			out = append(out, PortRule{Proto: "icmp"})
			continue
		}
		protos := []string{"tcp", "udp"}
		rng := s
		if p, r, ok := strings.Cut(s, ":"); ok {
			if p != "tcp" && p != "udp" {
				return nil, fmt.Errorf("port %q: protocol must be tcp or udp", s)
			}
			protos, rng = []string{p}, r
		}
		first, last, err := parseRange(rng)
		if err != nil {
			return nil, fmt.Errorf("port %q: %w", s, err)
		}
		for _, p := range protos {
			out = append(out, PortRule{Proto: p, First: first, Last: last})
		}
	}
	return out, nil
}

func parseRange(s string) (uint16, uint16, error) {
	if s == "*" {
		return 1, 65535, nil
	}
	a, b, isRange := strings.Cut(s, "-")
	if !isRange {
		b = a
	}
	first, err1 := strconv.ParseUint(a, 10, 16)
	last, err2 := strconv.ParseUint(b, 10, 16)
	if err1 != nil || err2 != nil || first == 0 || last < first {
		return 0, 0, errors.New("want a port 1-65535, a range like 8000-8100, or *")
	}
	return uint16(first), uint16(last), nil
}

// ValidatePolicy checks the syntax of every rule.
func ValidatePolicy(p *Policy) error {
	if len(p.Rules) > MaxRules {
		return fmt.Errorf("%d rules, at most %d", len(p.Rules), MaxRules)
	}
	for i, r := range p.Rules {
		if len(r.From) == 0 || len(r.To) == 0 {
			return fmt.Errorf("rule %d: needs from and to", i+1)
		}
		if len(r.From) > MaxSelectors || len(r.To) > MaxSelectors || len(r.Ports) > MaxSelectors {
			return fmt.Errorf("rule %d: more than %d entries in from, to or ports", i+1, MaxSelectors)
		}
		for _, s := range r.From {
			if _, err := ParseSelector(s, false); err != nil {
				return fmt.Errorf("rule %d: from: %w", i+1, err)
			}
		}
		for _, s := range r.To {
			if _, err := ParseSelector(s, true); err != nil {
				return fmt.Errorf("rule %d: to: %w", i+1, err)
			}
		}
		if _, err := ParsePorts(r.Ports); err != nil {
			return fmt.Errorf("rule %d: %w", i+1, err)
		}
	}
	return nil
}

// Filter is what a node lets in from the tunnel, sent in its map
// (ADR-0038). A nil Filter allows everything.
type Filter struct {
	// Local are the overlay prefixes and the node's own approved routes;
	// a rule with Internet matches destinations outside them.
	Local []netip.Prefix `json:"local"`
	Rules []FilterRule   `json:"rules"`
}

// FilterRule allows packets from Src to Dst (or, with Internet, to
// addresses outside Filter.Local) on Ports.
type FilterRule struct {
	Src      []netip.Prefix `json:"src"`
	Dst      []netip.Prefix `json:"dst,omitempty"`
	Internet bool           `json:"internet,omitempty"`
	Ports    []PortRule     `json:"ports"`
}

// MaxFilterRules caps a filter received from the server.
const MaxFilterRules = 4096

// ValidateFilter checks a filter received from the server.
func ValidateFilter(f *Filter) error {
	if len(f.Rules) > MaxFilterRules {
		return fmt.Errorf("filter has %d rules, at most %d", len(f.Rules), MaxFilterRules)
	}
	for _, p := range f.Local {
		if !p.IsValid() {
			return errors.New("filter: invalid local prefix")
		}
	}
	for i, r := range f.Rules {
		for _, p := range append(append([]netip.Prefix(nil), r.Src...), r.Dst...) {
			if !p.IsValid() {
				return fmt.Errorf("filter rule %d: invalid prefix", i)
			}
		}
		for _, pr := range r.Ports {
			switch pr.Proto {
			case "*", "icmp":
			case "tcp", "udp":
				if pr.First == 0 || pr.Last < pr.First {
					return fmt.Errorf("filter rule %d: invalid port range", i)
				}
			default:
				return fmt.Errorf("filter rule %d: unknown protocol %q", i, pr.Proto)
			}
		}
	}
	return nil
}

// AdminPathBackup streams a copy of the server database (ADR-0039). It
// holds the server's private keys, so only the admin socket serves it.
const AdminPathBackup = "/backup"

// Admin paths for access rules and tags (ADR-0038).
const (
	AdminPathACL     = "/acl"
	AdminPathACLTest = "/acl/test"
	AdminPathTags    = "/nodes/tags"
)

// AdminPolicy is the stored policy. Host names in it were bound to the
// node ids in Bindings when it was set, so a node that later takes a
// name does not inherit its rules. A nil Policy: everything is allowed.
type AdminPolicy struct {
	Policy    *Policy           `json:"policy"`
	Bindings  map[string]string `json:"bindings,omitempty"` // host name -> node id
	UpdatedAt time.Time         `json:"updated_at,omitzero"`
}

// AdminACLTestRequest asks whether From may reach To on Port ("tcp:22",
// "udp:53", "icmp"; empty: any). From is a node, To a node, an address,
// or "exit:<node>".
type AdminACLTestRequest struct {
	From string `json:"from"`
	To   string `json:"to"`
	Port string `json:"port,omitempty"`
}

// AdminACLTestResponse answers it: Rule is the 1-based rule that allows
// it, 0 for none.
type AdminACLTestResponse struct {
	Allowed bool   `json:"allowed"`
	Rule    int    `json:"rule,omitempty"`
	Reason  string `json:"reason"`
}

// AdminTagsRequest sets a node's tags; empty clears them.
type AdminTagsRequest struct {
	Node string   `json:"node"`
	Tags []string `json:"tags"`
}

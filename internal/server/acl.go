package server

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/server/store"
)

// Access rules (ADR-0038). The server enforces them in two places: a node
// sees only the peers it may reach or that may reach it, and only the
// routes and exit nodes it may use; and every node gets the filter of what
// it lets in from the tunnel, which its agent applies to each packet.

// acl is the compiled policy; nil means everything is allowed.
type acl struct {
	stored  proto.AdminPolicy
	rules   []aclRule
	addrsOf func(*store.Node) []netip.Prefix // a node's overlay addresses
}

type aclRule struct {
	from, to []proto.Selector
	ports    []proto.PortRule
}

func compilePolicy(ap proto.AdminPolicy) (*acl, error) {
	if ap.Policy == nil {
		return nil, nil
	}
	if err := proto.ValidatePolicy(ap.Policy); err != nil {
		return nil, err
	}
	a := &acl{stored: ap}
	for _, r := range ap.Policy.Rules {
		var c aclRule
		for _, s := range r.From {
			sel, _ := proto.ParseSelector(s, false)
			c.from = append(c.from, sel)
		}
		for _, s := range r.To {
			sel, _ := proto.ParseSelector(s, true)
			c.to = append(c.to, sel)
		}
		c.ports, _ = proto.ParsePorts(r.Ports)
		a.rules = append(a.rules, c)
	}
	return a, nil
}

// loadPolicy reads the stored policy.
func loadPolicy(st *store.Store) (*acl, error) {
	raw, err := st.Policy()
	if err != nil || raw == nil {
		return nil, err
	}
	var ap proto.AdminPolicy
	if err := json.Unmarshal(raw, &ap); err != nil {
		return nil, fmt.Errorf("stored access policy: %w", err)
	}
	return compilePolicy(ap)
}

// isNode reports whether sel selects node n. A prefix selects the nodes
// whose overlay address it contains.
func (a *acl) isNode(sel proto.Selector, n *store.Node) bool {
	switch sel.Kind {
	case proto.SelAll:
		return true
	case proto.SelTag:
		return slices.Contains(n.Tags, sel.Value)
	case proto.SelHost:
		return a.stored.Bindings[sel.Value] == n.ID
	case proto.SelPrefix:
		addrs := []netip.Prefix{netip.PrefixFrom(n.OverlayIP, 32)}
		if a.addrsOf != nil {
			addrs = a.addrsOf(n)
		}
		return slices.ContainsFunc(addrs, func(p netip.Prefix) bool { return sel.Prefix.Contains(p.Addr()) })
	}
	return false
}

// dstCovers reports whether a destination selector covers node n, a
// subnet it routes, or n as exit node.
func (a *acl) dstCovers(sel proto.Selector, n *store.Node) bool {
	if a.isNode(sel, n) || a.exitOf(sel, n) {
		return true
	}
	return sel.Kind == proto.SelPrefix && slices.ContainsFunc(activeRoutes(n), sel.Prefix.Overlaps)
}

// subnetSources are the parts of router's approved routes that rule r
// names as sources (ADR-0042): hosts behind the router.
func subnetSources(r aclRule, router *store.Node) []netip.Prefix {
	var out []netip.Prefix
	for _, sel := range r.from {
		if sel.Kind != proto.SelPrefix {
			continue
		}
		for _, route := range activeRoutes(router) {
			if sel.Prefix.Overlaps(route) {
				out = append(out, narrower(sel.Prefix, route))
			}
		}
	}
	return out
}

// narrower is the smaller of two overlapping prefixes.
func narrower(a, b netip.Prefix) netip.Prefix {
	if a.Bits() >= b.Bits() {
		return a
	}
	return b
}

// subnetReaches reports whether hosts behind router may send to dst.
func (a *acl) subnetReaches(router, dst *store.Node) bool {
	if router.ID == dst.ID {
		return false
	}
	for _, r := range a.rules {
		if len(subnetSources(r, router)) > 0 && slices.ContainsFunc(r.to, func(s proto.Selector) bool { return a.dstCovers(s, dst) }) {
			return true
		}
	}
	return false
}

func (a *acl) fromMatches(r aclRule, n *store.Node) bool {
	return slices.ContainsFunc(r.from, func(s proto.Selector) bool { return a.isNode(s, n) })
}

// exitOf reports whether sel selects n as exit node.
func (a *acl) exitOf(sel proto.Selector, n *store.Node) bool {
	return sel.Kind == proto.SelExit && n.AdvertiseExit && n.ExitApproved &&
		(sel.Value == "" || a.stored.Bindings[sel.Value] == n.ID)
}

// reaches reports whether some rule lets src send to dst: to dst itself,
// to a subnet it routes, or through it as exit node.
func (a *acl) reaches(src, dst *store.Node) bool {
	for _, r := range a.rules {
		if a.fromMatches(r, src) && slices.ContainsFunc(r.to, func(s proto.Selector) bool { return a.dstCovers(s, dst) }) {
			return true
		}
	}
	return false
}

// routesFor are the routes of p that viewer may send to, and the parts of
// them whose hosts may send to viewer, which viewer must accept from p and
// answer through it (ADR-0042).
func (a *acl) routesFor(viewer, p *store.Node) []netip.Prefix {
	var out []netip.Prefix
	for _, route := range activeRoutes(p) {
		for _, r := range a.rules {
			if a.fromMatches(r, viewer) && slices.ContainsFunc(r.to, func(s proto.Selector) bool {
				return s.Kind == proto.SelPrefix && s.Prefix.Overlaps(route)
			}) {
				out = append(out, route)
				break
			}
		}
	}
	for _, r := range a.rules {
		if slices.ContainsFunc(r.to, func(s proto.Selector) bool { return a.dstCovers(s, viewer) }) {
			out = append(out, subnetSources(r, p)...)
		}
	}
	// Drop parts inside a whole route already listed.
	out = sortedRoutes(out)
	var keep []netip.Prefix
	for _, x := range out {
		if !slices.ContainsFunc(out, func(y netip.Prefix) bool { return y != x && y.Bits() < x.Bits() && y.Contains(x.Addr()) }) {
			keep = append(keep, x)
		}
	}
	return keep
}

// exitFor reports whether viewer may use p as exit node.
func (a *acl) exitFor(viewer, p *store.Node) bool {
	for _, r := range a.rules {
		if a.fromMatches(r, viewer) && slices.ContainsFunc(r.to, func(s proto.Selector) bool { return a.exitOf(s, p) }) {
			return true
		}
	}
	return false
}

// addrs are n's overlay addresses as host prefixes.
func (s *Server) addrs(n *store.Node) []netip.Prefix {
	out := []netip.Prefix{netip.PrefixFrom(n.OverlayIP, 32)}
	if ip6 := s.ip6(n); ip6.IsValid() {
		out = append(out, netip.PrefixFrom(ip6, 128))
	}
	return out
}

// overlays are the overlay prefixes.
func (s *Server) overlays() []netip.Prefix {
	out := []netip.Prefix{s.cfg.Prefix}
	if s.cfg.Prefix6.IsValid() {
		out = append(out, s.cfg.Prefix6)
	}
	return out
}

// filterLocked is what n lets in from the tunnel. s.mu must be held.
func (s *Server) filterLocked(n *store.Node) *proto.Filter {
	a := s.acl
	routes := activeRoutes(n)
	f := &proto.Filter{Local: append(s.overlays(), routes...), Rules: []proto.FilterRule{}}
	var ids []string // sorted node ids, computed once when a rule needs them
	for _, r := range a.rules {
		var src []netip.Prefix
		for _, sel := range r.from {
			if sel.Kind == proto.SelPrefix {
				src = append(src, sel.Prefix) // nodes and hosts behind routers (ADR-0042)
			}
		}
		if slices.ContainsFunc(r.from, func(sel proto.Selector) bool { return sel.Kind == proto.SelAll }) {
			src = append(src, s.overlays()...)
		} else {
			if ids == nil {
				ids = sortedIDs(s.nodes)
			}
			for _, id := range ids {
				// A node's own packets never come from the tunnel.
				if m := s.nodes[id]; id != n.ID && a.fromMatches(r, m) {
					src = append(src, s.addrs(m)...)
				}
			}
		}
		if len(src) == 0 {
			continue
		}
		var dst []netip.Prefix
		internet := false
		for _, sel := range r.to {
			if a.isNode(sel, n) {
				dst = append(dst, s.addrs(n)...)
			}
			if a.exitOf(sel, n) {
				internet = true
			}
			if sel.Kind == proto.SelPrefix {
				for _, route := range routes {
					if !sel.Prefix.Overlaps(route) {
						continue
					}
					dst = append(dst, narrower(sel.Prefix, route))
				}
			}
		}
		dst = sortedRoutes(dst)
		if len(dst) > 0 || internet {
			f.Rules = append(f.Rules, proto.FilterRule{Src: src, Dst: dst, Internet: internet, Ports: r.ports})
		}
		if internet {
			// Users of an exit node resolve names through it (ADR-0034).
			f.Rules = append(f.Rules, proto.FilterRule{Src: src, Dst: s.addrs(n),
				Ports: []proto.PortRule{{Proto: "udp", First: 53, Last: 53}, {Proto: "tcp", First: 53, Last: 53}}})
		}
	}
	return f
}

func sortedIDs(m map[string]*store.Node) []string {
	return slices.Sorted(maps.Keys(m))
}

// Policy returns the access policy; a nil Policy allows everything.
func (s *Server) Policy() proto.AdminPolicy {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.acl == nil {
		return proto.AdminPolicy{}
	}
	return s.acl.stored
}

// SetPolicy replaces the access policy; nil removes it. Host names are
// bound to the nodes that have them now.
func (s *Server) SetPolicy(p *proto.Policy) (proto.AdminPolicy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ap := proto.AdminPolicy{Policy: p}
	if p != nil {
		if err := proto.ValidatePolicy(p); err != nil {
			return proto.AdminPolicy{}, fmt.Errorf("%w: %w", errBadRequest, err)
		}
		ap.Bindings = map[string]string{}
		ap.UpdatedAt = s.cfg.Now().UTC()
		for _, r := range p.Rules {
			for i, list := range [][]string{r.From, r.To} {
				for _, raw := range list {
					sel, _ := proto.ParseSelector(raw, i == 1)
					if (sel.Kind != proto.SelHost && sel.Kind != proto.SelExit) || sel.Value == "" {
						continue
					}
					n := s.byHostnameLocked(sel.Value)
					if n == nil {
						return proto.AdminPolicy{}, fmt.Errorf("%w: no node is called %q: join it first, or use a tag", errBadRequest, sel.Value)
					}
					ap.Bindings[sel.Value] = n.ID
				}
			}
		}
	}
	compiled, err := compilePolicy(ap)
	if err != nil {
		return proto.AdminPolicy{}, fmt.Errorf("%w: %w", errBadRequest, err)
	}
	if compiled != nil {
		compiled.addrsOf = s.addrs
	}
	var raw []byte
	if p != nil {
		if raw, err = json.Marshal(ap); err != nil {
			return proto.AdminPolicy{}, err
		}
	}
	if err := s.commitLocked(func(tx *store.Tx) error { return tx.SetPolicy(raw) }); err != nil {
		return proto.AdminPolicy{}, err
	}
	s.acl = compiled
	if p == nil {
		s.log.Info("access policy removed: every node may reach every other")
	} else {
		s.log.Info("access policy set", "rules", len(p.Rules))
	}
	return ap, nil
}

func (s *Server) byHostnameLocked(h string) *store.Node {
	for _, n := range s.nodes {
		if strings.EqualFold(n.Hostname, h) {
			return n
		}
	}
	return nil
}

// SetTags replaces the tags of the node identified by ref.
func (s *Server) SetTags(ref string, tags []string) (proto.AdminNode, error) {
	clean, err := cleanTags(tags)
	if err != nil {
		return proto.AdminNode{}, fmt.Errorf("%w: %w", errBadRequest, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.findLocked(ref)
	if n == nil {
		return proto.AdminNode{}, fmt.Errorf("%w: %q", ErrNodeNotFound, ref)
	}
	if !slices.Equal(clean, n.Tags) {
		updated := *n
		updated.Tags = clean
		if err := s.commitLocked(func(tx *store.Tx) error { return tx.PutNode(&updated) }); err != nil {
			return proto.AdminNode{}, err
		}
		*n = updated
		s.log.Info("tags changed", "node", n.ID, "hostname", n.Hostname, "tags", clean)
	}
	a := s.adminNode(n)
	a.Online, a.LastSeen = s.online[n.ID], s.lastSeen[n.ID]
	return a, nil
}

// TestAccess explains whether a node may reach a destination: a node, an
// address (overlay or behind a subnet route), or "exit[:<node>]".
func (s *Server) TestAccess(req proto.AdminACLTestRequest) (proto.AdminACLTestResponse, error) {
	var want *proto.PortRule
	if req.Port != "" {
		pr, err := proto.ParsePorts([]string{req.Port})
		if err != nil || len(pr) != 1 || pr[0].Proto == "*" || pr[0].Proto != "icmp" && pr[0].First != pr[0].Last {
			return proto.AdminACLTestResponse{}, fmt.Errorf("%w: port must look like tcp:22, udp:53 or icmp", errBadRequest)
		}
		want = &pr[0]
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acl
	// The source: a node, or an address, such as a host behind a subnet
	// router (ADR-0042).
	var fromMatches func(aclRule) bool
	var srcName string
	if src := s.findLocked(req.From); src != nil {
		srcName = src.Hostname
		fromMatches = func(r aclRule) bool { return a.fromMatches(r, src) }
	} else if ip, err := netip.ParseAddr(req.From); err == nil {
		if n := s.byAddrLocked(ip); n != nil {
			srcName = n.Hostname
			fromMatches = func(r aclRule) bool { return a.fromMatches(r, n) }
		} else {
			srcName = ip.String()
			fromMatches = func(r aclRule) bool {
				return slices.ContainsFunc(r.from, func(sel proto.Selector) bool {
					return sel.Kind == proto.SelPrefix && sel.Prefix.Contains(ip)
				})
			}
		}
	} else {
		return proto.AdminACLTestResponse{}, fmt.Errorf("%w: %q", ErrNodeNotFound, req.From)
	}
	if a == nil {
		return proto.AdminACLTestResponse{Allowed: true, Reason: "no access policy: everything is allowed"}, nil
	}
	// The destination: which selectors can cover it.
	var covers func(proto.Selector) bool
	var what string
	exitRef, isExit := strings.CutPrefix(req.To, "exit")
	ip, ipErr := netip.ParseAddr(req.To)
	switch {
	case isExit && (exitRef == "" || exitRef[0] == ':'):
		var via *store.Node
		if exitRef != "" {
			if via = s.findLocked(exitRef[1:]); via == nil {
				return proto.AdminACLTestResponse{}, fmt.Errorf("%w: %q", ErrNodeNotFound, exitRef[1:])
			}
		}
		what = "the internet through any exit node"
		covers = func(sel proto.Selector) bool {
			return sel.Kind == proto.SelExit && (via == nil || sel.Value == "" || a.stored.Bindings[sel.Value] == via.ID)
		}
		if via != nil {
			what = "the internet through " + via.Hostname
		}
	case ipErr == nil:
		if dst := s.byAddrLocked(ip); dst != nil {
			what = dst.Hostname
			covers = func(sel proto.Selector) bool { return a.isNode(sel, dst) }
		} else {
			what = ip.String()
			covers = func(sel proto.Selector) bool { return sel.Kind == proto.SelPrefix && sel.Prefix.Contains(ip) }
		}
	default:
		dst := s.findLocked(req.To)
		if dst == nil {
			return proto.AdminACLTestResponse{}, fmt.Errorf("%w: %q", ErrNodeNotFound, req.To)
		}
		what = dst.Hostname
		covers = func(sel proto.Selector) bool { return a.isNode(sel, dst) }
	}
	for i, r := range a.rules {
		if !fromMatches(r) || !slices.ContainsFunc(r.to, covers) {
			continue
		}
		if want == nil || slices.ContainsFunc(r.ports, func(p proto.PortRule) bool { return portCovers(p, *want) }) {
			return proto.AdminACLTestResponse{Allowed: true, Rule: i + 1,
				Reason: fmt.Sprintf("rule %d allows %s to reach %s", i+1, srcName, what)}, nil
		}
	}
	on := ""
	if want != nil {
		on = " on " + req.Port
	}
	return proto.AdminACLTestResponse{Reason: fmt.Sprintf("no rule allows %s to reach %s%s", srcName, what, on)}, nil
}

func portCovers(rule, want proto.PortRule) bool {
	switch {
	case rule.Proto == "*":
		return true
	case rule.Proto != want.Proto:
		return false
	case want.Proto == "icmp":
		return true
	}
	return rule.First <= want.First && want.First <= rule.Last
}

func (s *Server) byAddrLocked(ip netip.Addr) *store.Node {
	for _, n := range s.nodes {
		if n.OverlayIP == ip || s.ip6(n) == ip {
			return n
		}
	}
	return nil
}

// cleanTags validates tags, drops a "tag:" prefix, sorts and dedups them.
func cleanTags(tags []string) ([]string, error) {
	if len(tags) > proto.MaxTags {
		return nil, fmt.Errorf("at most %d tags", proto.MaxTags)
	}
	var clean []string
	for _, t := range tags {
		t = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(t), "tag:"))
		if err := proto.ValidateTag(t); err != nil {
			return nil, err
		}
		clean = append(clean, t)
	}
	slices.Sort(clean)
	return slices.Compact(clean), nil
}

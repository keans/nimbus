//go:build darwin

package netcfg

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// pfAnchor holds the rules. The main ruleset of macOS (/etc/pf.conf)
// evaluates every anchor below com.apple, for translation and filtering
// alike, so the rules work without changing it (ADR-0055).
const pfAnchor = "com.apple/nimbus"

// Forward forwards the overlay's traffic out of this host with pf,
// translated to the address of the interface it leaves by: as exit node,
// to the internet (ADR-0030), and as subnet router, into the approved
// subnets (ADR-0033). Anything else arriving on the tunnel and not meant
// for this host is dropped (ADR-0055).
type Forward struct {
	ifname  string
	loaded  string // the rules in the anchor
	token   string // our reference on pf being enabled, from pfctl -E
	sysctl  bool   // we enabled IPv4 forwarding
	flushed bool   // rules left behind by an earlier run are gone
	// Warning reports why some IPv6 traffic is not forwarded.
	Warning error
}

// NewForward forwards nothing yet.
func NewForward(ifname string) *Forward { return &Forward{ifname: ifname} }

// Set forwards traffic from the overlay prefixes p4 and p6 (if valid): to
// everywhere but local networks with exit, and into routes. The rules
// name the host's uplinks and addresses, so the agent calls Set again when
// the network changes; it reloads them only if they differ. IPv4
// forwarding is enabled as needed and restored by Stop. IPv6 is forwarded
// only if the host already forwards IPv6, as on Linux.
func (f *Forward) Set(p4, p6 netip.Prefix, exit bool, routes []netip.Prefix) error {
	f.Warning = nil
	if !f.flushed {
		_ = flushAnchor() // after a crash
		f.flushed = true
	}
	var srcs []netip.Prefix
	for _, v6 := range []bool{false, true} {
		src := p4
		if v6 {
			src = p6
		}
		if !src.IsValid() || !exit && !slices.ContainsFunc(routes, func(r netip.Prefix) bool { return r.Addr().Is6() == v6 }) {
			continue
		}
		if v6 {
			if on, err := unix.SysctlUint32("net.inet6.ip6.forwarding"); err != nil || on != 1 {
				f.Warning = errors.New("IPv6 traffic is not forwarded: forwarding is off; enable it with sysctl -w net.inet6.ip6.forwarding=1")
				continue
			}
		} else if err := f.enable4(); err != nil {
			return err
		}
		srcs = append(srcs, src)
	}
	if len(srcs) == 0 {
		return f.unload()
	}
	ups, self, err := hostAddrs(f.ifname)
	if err != nil {
		return err
	}
	rules := pfRules(f.ifname, srcs, exit, routes, ups, self)
	if rules == f.loaded {
		return nil
	}
	if err := f.enablePF(); err != nil {
		return err
	}
	if err := pfctl(rules, "-a", pfAnchor, "-f", "-"); err != nil {
		return fmt.Errorf("load pf rules: %w", err)
	}
	f.loaded = rules
	return nil
}

// enable4 turns on IPv4 forwarding, unless it is on.
func (f *Forward) enable4() error {
	if on, err := unix.SysctlUint32("net.inet.ip.forwarding"); err == nil && on == 1 {
		return nil
	}
	if err := run("sysctl", "-w", "net.inet.ip.forwarding=1"); err != nil {
		return fmt.Errorf("enable IPv4 forwarding: %w", err)
	}
	f.sysctl = true
	return nil
}

var pfToken = regexp.MustCompile(`Token : (\d+)`)

// enablePF checks that the main ruleset evaluates the com.apple anchors
// and enables pf, taking a reference that Stop gives back: pf stays on
// while anything else holds one, and goes back off otherwise.
func (f *Forward) enablePF() error {
	if f.token != "" {
		return nil
	}
	nat, err1 := pfctlOutput("-s", "nat")
	filter, err2 := pfctlOutput("-s", "rules")
	if err := errors.Join(err1, err2); err != nil {
		return fmt.Errorf("read pf rules: %w", err)
	}
	if !strings.Contains(nat, `nat-anchor "com.apple/*"`) || !strings.Contains(filter, `anchor "com.apple/*"`) {
		return errors.New(`pf's main ruleset does not evaluate the "com.apple/*" anchors; load the system's with 'sudo pfctl -f /etc/pf.conf', or add nat-anchor and anchor lines for them to your own`)
	}
	out, err := pfctlOutput("-E")
	if err != nil {
		return fmt.Errorf("enable pf: %w", err)
	}
	m := pfToken.FindStringSubmatch(out)
	if m == nil {
		return fmt.Errorf("enable pf: no reference token in %q", out)
	}
	f.token = m[1]
	return nil
}

// unload removes the rules and gives back the reference on pf.
func (f *Forward) unload() error {
	var errs []error
	if f.loaded != "" {
		if err := flushAnchor(); err != nil {
			errs = append(errs, err)
		}
		f.loaded = ""
	}
	if f.token != "" {
		if err := pfctl("", "-X", f.token); err != nil {
			errs = append(errs, err)
		}
		f.token = ""
	}
	return errors.Join(errs...)
}

// Stop removes the rules and restores IPv4 forwarding.
func (f *Forward) Stop() error {
	err := f.unload()
	if f.sysctl {
		err = errors.Join(err, run("sysctl", "-w", "net.inet.ip.forwarding=0"))
		f.sysctl = false
	}
	return err
}

// uplink is an interface traffic can leave by, with the addresses that
// forwarded traffic is translated to.
type uplink struct {
	name         string
	addr4, addr6 netip.Addr
}

// hostAddrs lists the uplinks, every interface but the tunnel and
// loopback with a usable address, and all addresses of this host.
func hostAddrs(tun string) ([]uplink, []netip.Addr, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, nil, err
	}
	var ups []uplink
	var self []netip.Addr
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		up := uplink{name: ifc.Name}
		for _, ad := range addrs {
			n, ok := ad.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(n.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			self = append(self, ip)
			switch {
			case ip.IsLinkLocalUnicast() || !ip.IsGlobalUnicast():
			case ip.Is4() && !up.addr4.IsValid():
				up.addr4 = ip
			case ip.Is6() && !up.addr6.IsValid():
				up.addr6 = ip
			}
		}
		if ifc.Name != tun && (up.addr4.IsValid() || up.addr6.IsValid()) {
			ups = append(ups, up)
		}
	}
	slices.SortFunc(ups, func(a, b uplink) int { return strings.Compare(a.name, b.name) })
	slices.SortFunc(self, netip.Addr.Compare)
	return ups, slices.Compact(self), nil
}

// pfRules is the anchor's rule set: translation for what is forwarded
// from the overlay prefixes srcs, then filter rules on the tunnel, where
// the first match decides (quick). Traffic for this host itself passes;
// the agent's access rules have already filtered it (ADR-0038).
func pfRules(tun string, srcs []netip.Prefix, exit bool, routes []netip.Prefix, ups []uplink, self []netip.Addr) string {
	var b strings.Builder
	family := func(v6 bool) string {
		if v6 {
			return "inet6"
		}
		return "inet"
	}
	var fwd []netip.Prefix // routes of the forwarded families
	for _, r := range routes {
		if slices.ContainsFunc(srcs, func(s netip.Prefix) bool { return s.Addr().Is6() == r.Addr().Is6() }) {
			fwd = append(fwd, r)
		}
	}
	for _, src := range srcs {
		v6 := src.Addr().Is6()
		for _, u := range ups {
			to := u.addr4
			if v6 {
				to = u.addr6
			}
			if !to.IsValid() {
				continue
			}
			if exit {
				fmt.Fprintf(&b, "nat on %s %s from %s to any -> %s\n", u.name, family(v6), src, to)
				continue
			}
			for _, r := range fwd {
				if r.Addr().Is6() == v6 {
					fmt.Fprintf(&b, "nat on %s %s from %s to %s -> %s\n", u.name, family(v6), src, r, to)
				}
			}
		}
	}
	if len(self) > 0 {
		s := make([]string, len(self))
		for i, a := range self {
			s[i] = a.String()
		}
		fmt.Fprintf(&b, "pass in quick on %s from any to { %s }\n", tun, strings.Join(s, ", "))
	}
	for _, r := range fwd {
		fmt.Fprintf(&b, "pass in quick on %s %s from any to %s\n", tun, family(r.Addr().Is6()), r)
	}
	if exit {
		for _, src := range srcs {
			v6 := src.Addr().Is6()
			fmt.Fprintf(&b, "block drop in quick on %s %s from any to { %s }\n", tun, family(v6), strings.Join(exitBlocked[v6], ", "))
			fmt.Fprintf(&b, "pass in quick on %s %s from any to any\n", tun, family(v6))
		}
	}
	fmt.Fprintf(&b, "block drop in quick on %s all\n", tun)
	return b.String()
}

// flushAnchor removes the anchor's translation and filter rules. Not
// with -F all, which would also flush the state table of every
// connection pf tracks, the host's own included.
func flushAnchor() error {
	return errors.Join(pfctl("", "-a", pfAnchor, "-F", "nat"), pfctl("", "-a", pfAnchor, "-F", "rules"))
}

// pfctl runs pfctl with stdin, its output in the error.
func pfctl(stdin string, args ...string) error {
	cmd := exec.Command("pfctl", args...)
	cmd.Stdin = strings.NewReader(stdin)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("pfctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// pfctlOutput runs pfctl and returns what it printed; pfctl writes its
// notes, the reference token included, to stderr.
func pfctlOutput(args ...string) (string, error) {
	out, err := exec.Command("pfctl", args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("pfctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

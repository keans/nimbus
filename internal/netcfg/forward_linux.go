//go:build linux

package netcfg

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
)

// Forward forwards the overlay's traffic out of this host, masqueraded
// behind its address: as exit node, to the internet (ADR-0030), and as
// subnet router, into the approved subnets (ADR-0033). Anything else
// arriving on the tunnel is not forwarded.
type Forward struct {
	ifname string
	rules  map[bool][][]string // family (is IPv6) -> installed rules
	sysctl func() error        // restores IPv4 forwarding, if we enabled it
	// Warning reports why some IPv6 traffic is not forwarded.
	Warning error
}

// NewForward forwards nothing yet.
func NewForward(ifname string) *Forward {
	return &Forward{ifname: ifname, rules: map[bool][][]string{}}
}

// Set forwards traffic from the overlay prefixes p4 and p6 (if valid): to
// everywhere but local networks with exit, and into routes. IPv4
// forwarding is enabled as needed and restored by Stop. IPv6 is forwarded
// only if the host already forwards IPv6, because enabling it makes Linux
// ignore router advertisements, which could cut the host's own IPv6.
func (f *Forward) Set(p4, p6 netip.Prefix, exit bool, routes []netip.Prefix) error {
	f.Warning = nil
	var errs []error
	for _, v6 := range []bool{false, true} {
		src := p4
		if v6 {
			src = p6
		}
		var fam []netip.Prefix
		for _, r := range routes {
			if r.Addr().Is6() == v6 {
				fam = append(fam, r)
			}
		}
		want := [][]string(nil)
		if (exit || len(fam) > 0) && src.IsValid() {
			want = f.ruleSet(src, exit, fam, v6)
		}
		if len(want) > 0 {
			if err := f.enable(v6); err != nil {
				if !v6 {
					errs = append(errs, err)
					continue
				}
				f.Warning, want = err, nil
			}
		}
		if err := f.apply(v6, want); err != nil {
			if v6 {
				f.Warning = fmt.Errorf("IPv6 traffic is not forwarded: %w", err)
			} else {
				errs = append(errs, fmt.Errorf("%w (forwarding needs iptables)", err))
			}
		}
	}
	return errors.Join(errs...)
}

// ruleSet lists the rules top to bottom, each as table, chain, spec.
func (f *Forward) ruleSet(src netip.Prefix, exit bool, routes []netip.Prefix, v6 bool) [][]string {
	in := f.ifname
	rules := [][]string{{"filter", "FORWARD", "-o", in, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"}}
	for _, r := range routes {
		rules = append(rules, []string{"filter", "FORWARD", "-i", in, "-d", r.String(), "-j", "ACCEPT"},
			// Hosts on the subnet may start connections into the mesh; the
			// receivers' access rules decide (ADR-0042).
			[]string{"filter", "FORWARD", "-o", in, "-s", r.String(), "-j", "ACCEPT"})
	}
	if exit {
		for _, d := range exitBlocked[v6] {
			rules = append(rules, []string{"filter", "FORWARD", "-i", in, "-d", d, "-j", "DROP"})
		}
		rules = append(rules, []string{"filter", "FORWARD", "-i", in, "-j", "ACCEPT"},
			[]string{"nat", "POSTROUTING", "-s", src.String(), "!", "-o", in, "-j", "MASQUERADE"})
	} else {
		rules = append(rules, []string{"filter", "FORWARD", "-i", in, "-j", "DROP"})
		for _, r := range routes {
			rules = append(rules, []string{"nat", "POSTROUTING", "-s", src.String(), "-d", r.String(), "-j", "MASQUERADE"})
		}
	}
	return rules
}

// enable checks or turns on forwarding for the family.
func (f *Forward) enable(v6 bool) error {
	if v6 {
		b, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/forwarding")
		if err != nil || strings.TrimSpace(string(b)) != "1" {
			return errors.New("IPv6 traffic is not forwarded: forwarding is off; enable it with sysctl net.ipv6.conf.all.forwarding=1 (and accept_ra=2 on the uplink)")
		}
		return nil
	}
	const path = "/proc/sys/net/ipv4/ip_forward"
	b, err := os.ReadFile(path)
	if err == nil && strings.TrimSpace(string(b)) == "1" {
		return nil
	}
	if err == nil {
		err = os.WriteFile(path, []byte("1\n"), 0o644)
	}
	if err != nil {
		return fmt.Errorf("enable IPv4 forwarding (sysctl net.ipv4.ip_forward=1): %w", err)
	}
	if f.sysctl == nil {
		f.sysctl = func() error { return os.WriteFile(path, []byte("0\n"), 0o644) }
	}
	return nil
}

// apply replaces the family's installed rules with want, unless they are
// equal. Rules are inserted at the top in reverse, so they end up in
// order above whatever else the chains hold.
func (f *Forward) apply(v6 bool, want [][]string) error {
	cur := f.rules[v6]
	if slices.EqualFunc(cur, want, slices.Equal) {
		return nil
	}
	cmd := "iptables"
	if v6 {
		cmd = "ip6tables"
	}
	var errs []error
	for _, r := range cur {
		if err := run(cmd, append([]string{"-w", "-t", r[0], "-D", r[1]}, r[2:]...)...); err != nil {
			errs = append(errs, err)
		}
	}
	f.rules[v6] = nil
	for i := len(want) - 1; i >= 0; i-- {
		r := want[i]
		if err := run(cmd, append([]string{"-w", "-t", r[0], "-I", r[1], "1"}, r[2:]...)...); err != nil {
			errs = append(errs, err)
			continue
		}
		f.rules[v6] = append([][]string{r}, f.rules[v6]...)
	}
	return errors.Join(errs...)
}

// Stop removes every rule and restores IPv4 forwarding.
func (f *Forward) Stop() error {
	err := errors.Join(f.apply(false, nil), f.apply(true, nil))
	if f.sysctl != nil {
		err = errors.Join(err, f.sysctl())
		f.sysctl = nil
	}
	return err
}

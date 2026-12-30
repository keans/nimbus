package dns

import (
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
)

// HostsFile is the system hosts file.
const HostsFile = "/etc/hosts"

const (
	hostsBegin = "# BEGIN nimbus: node names of the mesh, managed by the agent (ADR-0031)"
	hostsEnd   = "# END nimbus"
)

// WriteHosts replaces the nimbus block of the hosts file at path with
// entries for r, each as <name>.<domain> and as bare <name>; empty r
// removes the block. The file is rewritten in place rather than replaced,
// because a container's /etc/hosts is a bind mount that a rename cannot
// replace, and only if its content changes.
func WriteHosts(path, domain string, r Records) error {
	old, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	text := stripBlock(string(old))
	if len(r) > 0 {
		if text != "" && !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		text += block(domain, r)
	}
	if text == string(old) {
		return nil
	}
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, st.Mode())
	if err != nil {
		return err
	}
	if _, err := f.WriteString(text); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// stripBlock removes every nimbus block, including one an agent that
// crashed left behind.
func stripBlock(s string) string {
	var out []string
	in := false
	for _, l := range strings.SplitAfter(s, "\n") {
		switch t := strings.TrimSpace(l); {
		case t == hostsBegin:
			in = true
		case in && t == hostsEnd:
			in = false
		case !in && l != "":
			out = append(out, l)
		}
	}
	return strings.Join(out, "")
}

func block(domain string, r Records) string {
	names := make([]string, 0, len(r))
	for n := range r {
		if safeName(n) {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	var b strings.Builder
	b.WriteString(hostsBegin + "\n")
	for _, n := range names {
		for _, a := range r[n] {
			fmt.Fprintf(&b, "%s\t%s.%s %s\n", a, n, domain, n)
		}
	}
	b.WriteString(hostsEnd + "\n")
	return b.String()
}

// safeName keeps anything that could break the file's syntax out of it.
func safeName(n string) bool {
	if n == "" || n[0] == '#' {
		return false
	}
	for _, r := range n {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_') {
			return false
		}
	}
	return true
}

// ResolvConf is the system resolver configuration.
const ResolvConf = "/etc/resolv.conf"

// SystemResolver is the first nameserver in the resolv.conf at path other
// than self, which an exit node's agent forwards its peers' queries to
// (ADR-0034). On hosts with systemd-resolved that is its local stub.
func SystemResolver(path string, self netip.Addr) (netip.AddrPort, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return netip.AddrPort{}, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		ip, err := netip.ParseAddr(f[1])
		if err != nil || ip.Unmap() == self || ip.Zone() != "" {
			continue
		}
		return netip.AddrPortFrom(ip.Unmap(), 53), nil
	}
	return netip.AddrPort{}, fmt.Errorf("no nameserver in %s", path)
}

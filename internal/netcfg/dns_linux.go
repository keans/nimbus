//go:build linux

package netcfg

import (
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// SetDNS sends queries for domain, and bare host names, to server on
// ifname through systemd-resolved (ADR-0031), as well as the reverse zones
// (ADR-0034). With all, every other query goes there too, for DNS through
// the exit node. Without systemd-resolved as the system resolver it
// returns ErrNoSplitDNS, and the caller falls back to the hosts file;
// with all it takes over /etc/resolv.conf instead, as the server answers
// every name (ADR-0062).
func SetDNS(ifname string, server netip.Addr, domain string, reverse []string, all bool) (method string, undo func() error, err error) {
	if !usesResolved() {
		if err := restoreResolvConf(); err != nil {
			return "", nil, err
		}
		if !all {
			return "", nil, ErrNoSplitDNS
		}
		undo, err := takeOverResolvConf(server, domain)
		if err != nil {
			return "", nil, err
		}
		return "/etc/resolv.conf, all names through the exit node", undo, nil
	}
	if err := run("resolvectl", "dns", ifname, server.String()); err != nil {
		return "", nil, err
	}
	// A search domain, not a routing-only "~domain": bare names work too.
	domains := []string{domain}
	for _, z := range reverse {
		domains = append(domains, "~"+z)
	}
	if all {
		domains = append(domains, "~.") // longest match: every other name
	}
	if err := run("resolvectl", append([]string{"domain", ifname}, domains...)...); err != nil {
		run("resolvectl", "revert", ifname)
		return "", nil, err
	}
	// Without all, other names stay with the host's own servers; older
	// versions lack the setting and do the same for a link with a search
	// domain.
	_ = run("resolvectl", "default-route", ifname, strconv.FormatBool(all))
	method = "systemd-resolved"
	if all {
		method += ", all names through the exit node"
	}
	return method, func() error { return run("resolvectl", "revert", ifname) }, nil
}

// KeepDNS takes /etc/resolv.conf over again if it was rewritten while
// every name goes through the exit node (ADR-0064). systemd-resolved keeps
// the tunnel link's settings itself: nothing to do there.
func KeepDNS(server netip.Addr, domain string) (bool, error) {
	return keepResolvConf(server, domain)
}

// usesResolved reports whether systemd-resolved answers the system's
// queries: its stub is the nameserver in /etc/resolv.conf.
func usesResolved() bool {
	if _, err := exec.LookPath("resolvectl"); err != nil {
		return false
	}
	b, err := os.ReadFile("/etc/resolv.conf")
	return err == nil && strings.Contains(string(b), "127.0.0.53")
}

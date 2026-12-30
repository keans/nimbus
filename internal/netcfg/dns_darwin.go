//go:build darwin

package netcfg

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const resolverMarker = "# written by nimbus (ADR-0031); removed when the agent stops\n"

// KeepDNS takes the primary service's DNS over again if it was rewritten,
// or another service became the primary one, while every name goes
// through the exit node (ADR-0064).
func KeepDNS(server netip.Addr, domain string) (bool, error) {
	return keepPrimaryDNS(server, domain)
}

// SetDNS sends queries for names under domain, and bare host names, to
// server (ADR-0032), and the reverse zones (ADR-0034). It publishes DNS
// services in the system configuration's dynamic store, as VPN clients
// do: configd turns their match domains into supplemental resolvers and
// adds the mesh domain, but not the reverse zones, to the search list. If
// that fails, a file in /etc/resolver covers full names only (ADR-0031).
// With all, every other name goes to server too: the primary service's
// DNS is replaced until undo (ADR-0062).
func SetDNS(_ string, server netip.Addr, domain string, reverse []string, all bool) (method string, undo func() error, err error) {
	removeResolverFile(domain) // left by an older agent or the fallback
	if err := restorePrimaryDNS(); err != nil {
		return "", nil, err
	}
	method, undo, err = splitDNS(server, domain, reverse)
	if err != nil || !all {
		return method, undo, err
	}
	undoAll, err := overridePrimaryDNS(server, domain)
	if err != nil {
		return "", nil, errors.Join(err, undo())
	}
	return method + ", all names through the exit node", func() error { return errors.Join(undoAll(), undo()) }, nil
}

// splitDNS sends the mesh domain and the reverse zones to server.
func splitDNS(server netip.Addr, domain string, reverse []string) (method string, undo func() error, err error) {
	key := "State:/Network/Service/nimbus." + domain + "/DNS"
	revKey := "State:/Network/Service/nimbus." + domain + ".reverse/DNS"
	cmds := fmt.Sprintf("d.init\nd.add ServerAddresses * %s\nd.add SupplementalMatchDomains * %s\n"+
		"d.add SupplementalMatchDomainsNoSearch # 0\nset %s\n", server, domain, key)
	if len(reverse) > 0 {
		cmds += fmt.Sprintf("d.init\nd.add ServerAddresses * %s\nd.add SupplementalMatchDomains * %s\n"+
			"d.add SupplementalMatchDomainsNoSearch # 1\nset %s\n", server, strings.Join(reverse, " "), revKey)
	}
	out, serr := runScutil(cmds + "show " + key + "\n")
	if serr == nil && strings.Contains(out, domain) {
		return "system configuration (scutil)", func() error {
			_, err := runScutil("remove " + key + "\nremove " + revKey + "\n")
			return err
		}, nil
	}
	undo, err = writeResolverFile(server, domain)
	if err != nil {
		return "", nil, err
	}
	return "/etc/resolver (full names only)", undo, nil
}

// scutil runs commands in scutil(8) and returns its output. scutil exits
// 0 even when a command fails, so callers check the output.
func scutil(cmds string) (string, error) {
	c := exec.Command("scutil")
	c.Stdin = strings.NewReader(cmds)
	out, err := c.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("scutil: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func writeResolverFile(server netip.Addr, domain string) (func() error, error) {
	path := filepath.Join("/etc/resolver", domain)
	if b, err := os.ReadFile(path); err == nil && !bytes.HasPrefix(b, []byte(resolverMarker)) {
		return nil, fmt.Errorf("%s exists and was not written by nimbus; remove it or choose another --dns-domain on the server", path)
	}
	if err := os.MkdirAll("/etc/resolver", 0o755); err != nil {
		return nil, err
	}
	content := fmt.Sprintf("%snameserver %s\n", resolverMarker, server)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		return nil, err
	}
	return func() error { return removeResolverFile(domain) }, nil
}

// removeResolverFile removes /etc/resolver/<domain> if nimbus wrote it.
func removeResolverFile(domain string) error {
	path := filepath.Join("/etc/resolver", domain)
	if b, err := os.ReadFile(path); err == nil && bytes.HasPrefix(b, []byte(resolverMarker)) {
		return os.Remove(path)
	}
	return nil
}

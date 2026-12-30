package netcfg

import (
	"fmt"
	"regexp"
)

// Interface names are interpolated into firewall configuration, not argv.
var dnsInterface = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)

// GuardDNS prevents new DNS traffic from leaving outside the tunnel.
// Keep local resolver stubs reachable. Their upstream packets are filtered too.
func GuardDNS(tun string) (func() error, error) {
	if !dnsInterface.MatchString(tun) || tun == "lo" || tun == "lo0" {
		return nil, fmt.Errorf("invalid DNS guard interface %q", tun)
	}
	return guardDNS(tun)
}

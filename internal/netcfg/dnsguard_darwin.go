package netcfg

import (
	"errors"
	"fmt"
)

// Keep these rules independent of forwarding changes in com.apple/nimbus.
const dnsAnchor = "com.apple/nimbus-dns"

func dnsRules(tun string) string {
	// Nest the two interface exclusions. A negated list would expand
	// into independent rules and block local resolver traffic as well.
	return fmt.Sprintf(`anchor "external" out quick on ! %s {
 block drop out quick on ! lo0 proto { tcp udp } from any to any port { 53 853 }
}
`, tun)
}

func guardDNS(tun string) (func() error, error) {
	pf := new(Forward)
	if err := pf.enablePF(); err != nil {
		return nil, err
	}
	if err := pfctl(dnsRules(tun), "-a", dnsAnchor, "-f", "-"); err != nil {
		return nil, errors.Join(err, pf.unload())
	}
	return func() error {
		if err := pfctl("", "-a", dnsAnchor, "-F", "rules"); err != nil {
			return err
		}
		return pf.unload()
	}, nil
}

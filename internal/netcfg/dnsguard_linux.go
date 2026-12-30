package netcfg

import (
	"fmt"
	"os/exec"
	"strings"
)

// Replace stale rules in one nftables transaction. The inet family
// covers both IP versions, including IPv6 added after activation.
func dnsRules(tun string) string {
	return fmt.Sprintf(`add table inet nimbus_dns
delete table inet nimbus_dns
table inet nimbus_dns {
 chain output {
  type filter hook output priority filter; policy accept;
  oifname != "lo" oifname != "%s" meta l4proto { tcp, udp } th dport { 53, 853 } counter reject
 }
}
`, tun)
}

func guardDNS(tun string) (func() error, error) {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(dnsRules(tun))
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("install DNS rules with nft: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return func() error { return run("nft", "delete", "table", "inet", "nimbus_dns") }, nil
}

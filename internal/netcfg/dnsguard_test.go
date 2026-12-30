package netcfg

import (
	"strings"
	"testing"
)

func TestDNSGuardRules(t *testing.T) {
	for _, s := range []string{"nimbus0", "tcp", "udp", "53", "853"} {
		if !strings.Contains(dnsRules("nimbus0"), s) {
			t.Errorf("rules missing %s", s)
		}
	}
	for _, bad := range []string{"", "lo", "lo0", "tun*", "tun\ninvalid", "eth\"0"} {
		if _, err := GuardDNS(bad); err == nil {
			t.Errorf("unsafe interface %q", bad)
		}
	}
}

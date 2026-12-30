//go:build darwin

package netcfg

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeStore is the dynamic store as far as scutil's d.init, d.add, set,
// remove and show go.
type fakeStore map[string]dnsDict

func (s fakeStore) run(cmds string) (string, error) {
	var out strings.Builder
	var cur dnsDict
	for _, line := range strings.Split(strings.TrimSpace(cmds), "\n") {
		f := strings.Fields(line)
		switch f[0] {
		case "d.init":
			cur = dnsDict{}
		case "d.add":
			v := dnsValue{}
			rest := f[2:]
			if rest[0] == "#" {
				v.Number, rest = true, rest[1:]
			}
			if rest[0] == "*" {
				v.Array, rest = true, rest[1:]
			}
			v.Values = rest
			cur[f[1]] = v
		case "set":
			s[f[1]] = cur
		case "remove":
			delete(s, f[1])
		case "show":
			if f[1] == "State:/Network/Global/IPv4" {
				svc := "1234-ABCD"
				if p, ok := s[primaryKey]; ok {
					svc = p["PrimaryService"].Values[0]
				}
				fmt.Fprintf(&out, "<dictionary> {\n  PrimaryInterface : en0\n  PrimaryService : %s\n  Router : 192.168.1.1\n}\n", svc)
				continue
			}
			d, ok := s[f[1]]
			if !ok {
				out.WriteString("  No such key\n")
				continue
			}
			out.WriteString("<dictionary> {\n")
			for k, v := range d {
				if v.Array {
					fmt.Fprintf(&out, "  %s : <array> {\n", k)
					for i, x := range v.Values {
						fmt.Fprintf(&out, "    %d : %s\n", i, x)
					}
					out.WriteString("  }\n")
				} else {
					fmt.Fprintf(&out, "  %s : %s\n", k, v.Values[0])
				}
			}
			out.WriteString("}\n")
		}
	}
	return out.String(), nil
}

func useFakeStore(t *testing.T, s fakeStore) {
	t.Helper()
	oldRun, oldBackup := runScutil, dnsBackup
	runScutil, dnsBackup = s.run, filepath.Join(t.TempDir(), "nimbus-dns.json")
	t.Cleanup(func() { runScutil, dnsBackup = oldRun, oldBackup })
}

const (
	primaryKey = "test:primary" // the fake's primary service, if not 1234-ABCD
	stateKey   = "State:/Network/Service/1234-ABCD/DNS"
	setupKey   = "Setup:/Network/Service/1234-ABCD/DNS"
)

func dhcpDNS() dnsDict {
	return dnsDict{"ServerAddresses": {Array: true, Values: []string{"192.168.1.1", "fd00::1"}},
		"DomainName": {Values: []string{"fritz.box"}}, "SearchOrder": {Number: true, Values: []string{"1"}}}
}

func TestParseScutilDict(t *testing.T) {
	out := `<dictionary> {
  DomainName : fritz.box
  SearchOrder : 1
  ServerAddresses : <array> {
    0 : 192.168.1.1
    1 : fd00::1
  }
}
`
	d := parseScutilDict(out)
	if fmt.Sprint(d) != fmt.Sprint(dhcpDNS()) {
		t.Fatalf("got %v", d)
	}
	if parseScutilDict("  No such key\n") != nil {
		t.Fatal("missing key parsed as a dictionary")
	}
	if got := setScutilDict(stateKey, d); got != "d.init\nd.add DomainName fritz.box\nd.add SearchOrder # 1\nd.add ServerAddresses * 192.168.1.1 fd00::1\nset "+stateKey+"\n" {
		t.Fatalf("commands:\n%s", got)
	}
}

func TestOverridePrimaryDNS(t *testing.T) {
	server := netip.MustParseAddr("100.80.0.5")
	ours := func(s fakeStore, key string) bool {
		return fmt.Sprint(s[key]["ServerAddresses"].Values) == "[100.80.0.5]" && fmt.Sprint(s[key]["SearchDomains"].Values) == "[nimbus.internal]"
	}

	t.Run("from DHCP, and back", func(t *testing.T) {
		s := fakeStore{stateKey: dhcpDNS()}
		useFakeStore(t, s)
		undo, err := overridePrimaryDNS(server, "nimbus.internal")
		if err != nil {
			t.Fatal(err)
		}
		if !ours(s, stateKey) {
			t.Fatalf("state %v", s[stateKey])
		}
		if _, ok := s[setupKey]; ok {
			t.Fatal("setup key created")
		}
		if err := undo(); err != nil {
			t.Fatal(err)
		}
		if fmt.Sprint(s[stateKey]) != fmt.Sprint(dhcpDNS()) {
			t.Fatalf("not restored: %v", s[stateKey])
		}
		if _, err := os.Stat(dnsBackup); !os.IsNotExist(err) {
			t.Fatalf("backup left: %v", err)
		}
	})

	t.Run("servers set by hand", func(t *testing.T) {
		manual := dnsDict{"ServerAddresses": {Array: true, Values: []string{"9.9.9.9"}}}
		s := fakeStore{stateKey: dhcpDNS(), setupKey: manual}
		useFakeStore(t, s)
		undo, err := overridePrimaryDNS(server, "nimbus.internal")
		if err != nil {
			t.Fatal(err)
		}
		if !ours(s, stateKey) || !ours(s, setupKey) {
			t.Fatalf("store %v", s)
		}
		if err := undo(); err != nil {
			t.Fatal(err)
		}
		if fmt.Sprint(s[setupKey]) != fmt.Sprint(manual) || fmt.Sprint(s[stateKey]) != fmt.Sprint(dhcpDNS()) {
			t.Fatalf("not restored: %v", s)
		}
	})

	t.Run("after a crash", func(t *testing.T) {
		s := fakeStore{} // no DNS from DHCP yet: the key is removed again
		useFakeStore(t, s)
		if _, err := overridePrimaryDNS(server, "nimbus.internal"); err != nil {
			t.Fatal(err)
		}
		// The agent died. The next start restores before anything else.
		if err := restorePrimaryDNS(); err != nil {
			t.Fatal(err)
		}
		if _, ok := s[stateKey]; ok {
			t.Fatalf("key left: %v", s[stateKey])
		}
	})
}

// Rewritten keys and a new primary service are taken over again, and the
// undo puts back what was there last (ADR-0064).
func TestKeepPrimaryDNS(t *testing.T) {
	server := netip.MustParseAddr("100.80.0.5")
	servers := func(d dnsDict) string { return fmt.Sprint(d["ServerAddresses"].Values) }
	keep := func(t *testing.T, want bool) {
		t.Helper()
		if retaken, err := keepPrimaryDNS(server, "nimbus.internal"); retaken != want || err != nil {
			t.Fatalf("retaken %v, %v; want %v", retaken, err, want)
		}
	}

	t.Run("not taken over", func(t *testing.T) {
		s := fakeStore{stateKey: dhcpDNS()}
		useFakeStore(t, s)
		keep(t, false)
		if servers(s[stateKey]) != "[192.168.1.1 fd00::1]" {
			t.Fatalf("changed: %v", s[stateKey])
		}
	})

	t.Run("DHCP renewal", func(t *testing.T) {
		s := fakeStore{stateKey: dhcpDNS()}
		useFakeStore(t, s)
		undo, err := overridePrimaryDNS(server, "nimbus.internal")
		if err != nil {
			t.Fatal(err)
		}
		keep(t, false)
		renewed := dnsDict{"ServerAddresses": {Array: true, Values: []string{"10.0.0.1"}}}
		s[stateKey] = renewed
		keep(t, true)
		if servers(s[stateKey]) != "[100.80.0.5]" {
			t.Fatalf("not retaken: %v", s[stateKey])
		}
		keep(t, false)
		if err := undo(); err != nil {
			t.Fatal(err)
		}
		if fmt.Sprint(s[stateKey]) != fmt.Sprint(renewed) {
			t.Fatalf("restored %v, want the renewed %v", s[stateKey], renewed)
		}
	})

	t.Run("servers set by hand meanwhile", func(t *testing.T) {
		s := fakeStore{stateKey: dhcpDNS()}
		useFakeStore(t, s)
		undo, _ := overridePrimaryDNS(server, "nimbus.internal")
		manual := dnsDict{"ServerAddresses": {Array: true, Values: []string{"9.9.9.9"}}}
		s[setupKey] = manual
		keep(t, true)
		if servers(s[setupKey]) != "[100.80.0.5]" || servers(s[stateKey]) != "[100.80.0.5]" {
			t.Fatalf("store %v", s)
		}
		if err := undo(); err != nil {
			t.Fatal(err)
		}
		if fmt.Sprint(s[setupKey]) != fmt.Sprint(manual) || fmt.Sprint(s[stateKey]) != fmt.Sprint(dhcpDNS()) {
			t.Fatalf("not restored: %v", s)
		}
	})

	t.Run("new primary service", func(t *testing.T) {
		const wifi = "State:/Network/Service/5678-WIFI/DNS"
		s := fakeStore{stateKey: dhcpDNS()}
		useFakeStore(t, s)
		undo, _ := overridePrimaryDNS(server, "nimbus.internal")
		hotel := dnsDict{"ServerAddresses": {Array: true, Values: []string{"172.16.0.1"}}}
		s[wifi] = hotel
		s[primaryKey] = dnsDict{"PrimaryService": {Values: []string{"5678-WIFI"}}}
		keep(t, true)
		if servers(s[wifi]) != "[100.80.0.5]" {
			t.Fatalf("new service not taken over: %v", s[wifi])
		}
		if fmt.Sprint(s[stateKey]) != fmt.Sprint(dhcpDNS()) {
			t.Fatalf("old service not given back: %v", s[stateKey])
		}
		if err := undo(); err != nil {
			t.Fatal(err)
		}
		if fmt.Sprint(s[wifi]) != fmt.Sprint(hotel) {
			t.Fatalf("new service not restored: %v", s[wifi])
		}
	})
}

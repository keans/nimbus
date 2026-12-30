package proto

import (
	"net/netip"
	"strings"
	"testing"
)

func TestValidatePolicy(t *testing.T) {
	ok := &Policy{Rules: []Rule{
		{From: []string{"tag:web"}, To: []string{"db"}, Ports: []string{"tcp:5432"}},
		{From: []string{"*"}, To: []string{"exit"}},
		{From: []string{"100.80.0.0/16"}, To: []string{"192.168.1.0/24", "exit:home"}, Ports: []string{"icmp", "udp:53"}},
	}}
	if err := ValidatePolicy(ok); err != nil {
		t.Fatalf("valid policy: %v", err)
	}
	if err := ValidatePolicy(&Policy{}); err != nil {
		t.Fatalf("empty policy: %v", err)
	}

	many := make([]string, MaxSelectors+1)
	for i := range many {
		many[i] = "*"
	}
	for _, c := range []struct {
		name string
		p    Policy
		want string
	}{
		{"too many rules", Policy{Rules: make([]Rule, MaxRules+1)}, "at most"},
		{"no from", Policy{Rules: []Rule{{To: []string{"*"}}}}, "rule 1: needs from and to"},
		{"no to", Policy{Rules: []Rule{{From: []string{"*"}}}}, "needs from and to"},
		{"too many from", Policy{Rules: []Rule{{From: many, To: []string{"*"}}}}, "more than"},
		{"too many ports", Policy{Rules: []Rule{{From: []string{"*"}, To: []string{"*"}, Ports: many}}}, "more than"},
		// exit is a destination only.
		{"exit as source", Policy{Rules: []Rule{{From: []string{"exit"}, To: []string{"*"}}}}, "rule 1: from:"},
		{"bad destination", Policy{Rules: []Rule{{From: []string{"*"}, To: []string{"tag:"}}}}, "rule 1: to:"},
		{"bad port", Policy{Rules: []Rule{{From: []string{"*"}, To: []string{"*"}}, {From: []string{"*"}, To: []string{"*"}, Ports: []string{"tcp:0"}}}}, "rule 2:"},
	} {
		err := ValidatePolicy(&c.p)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want %q", c.name, err, c.want)
		}
	}
}

func TestValidateFilter(t *testing.T) {
	pfx := netip.MustParsePrefix
	ok := &Filter{
		Local: []netip.Prefix{pfx("100.80.0.0/16")},
		Rules: []FilterRule{
			{Src: []netip.Prefix{pfx("100.80.0.2/32")}, Dst: []netip.Prefix{pfx("100.80.0.3/32")},
				Ports: []PortRule{{Proto: "tcp", First: 22, Last: 22}, {Proto: "icmp"}}},
			{Src: []netip.Prefix{pfx("100.80.0.0/16")}, Internet: true, Ports: []PortRule{{Proto: "*"}}},
		},
	}
	if err := ValidateFilter(ok); err != nil {
		t.Fatalf("valid filter: %v", err)
	}
	if err := ValidateFilter(&Filter{}); err != nil {
		t.Fatalf("empty filter: %v", err)
	}

	src := []netip.Prefix{pfx("100.80.0.2/32")}
	for _, c := range []struct {
		name string
		f    Filter
	}{
		{"too many rules", Filter{Rules: make([]FilterRule, MaxFilterRules+1)}},
		{"invalid local", Filter{Local: []netip.Prefix{{}}}},
		{"invalid src", Filter{Rules: []FilterRule{{Src: []netip.Prefix{{}}}}}},
		{"invalid dst", Filter{Rules: []FilterRule{{Src: src, Dst: []netip.Prefix{{}}}}}},
		{"zero port", Filter{Rules: []FilterRule{{Src: src, Ports: []PortRule{{Proto: "tcp"}}}}}},
		{"reversed range", Filter{Rules: []FilterRule{{Src: src, Ports: []PortRule{{Proto: "udp", First: 9, Last: 8}}}}}},
		{"unknown protocol", Filter{Rules: []FilterRule{{Src: src, Ports: []PortRule{{Proto: "sctp", First: 1, Last: 1}}}}}},
	} {
		if err := ValidateFilter(&c.f); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
}

func TestValidateLocalEndpoint(t *testing.T) {
	good := []string{"192.168.1.5:51820", "10.0.0.1:1", "172.16.0.9:51820", "[fd00::1]:51820",
		"169.254.1.1:51820", "[fe80::1]:51820", "[::ffff:192.168.1.5]:51820"}
	bad := []string{"192.0.2.1:51820", "8.8.8.8:53", "[2001:db8::1]:51820", "nas.local:51820",
		"192.168.1.5:0", "192.168.1.5", "0.0.0.0:51820"}
	for _, ep := range good {
		if err := ValidateLocalEndpoint(ep); err != nil {
			t.Errorf("%q: unexpected error %v", ep, err)
		}
	}
	for _, ep := range bad {
		if err := ValidateLocalEndpoint(ep); err == nil {
			t.Errorf("%q: accepted", ep)
		}
	}
}

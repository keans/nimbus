package proto

import (
	"slices"
	"testing"
)

func TestParsePorts(t *testing.T) {
	got, err := ParsePorts([]string{"22", "udp:53", "tcp:8000-8100", "icmp", "tcp:*"})
	want := []PortRule{{"tcp", 22, 22}, {"udp", 22, 22}, {"udp", 53, 53}, {"tcp", 8000, 8100}, {"icmp", 0, 0}, {"tcp", 1, 65535}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("got %v, %v", got, err)
	}
	if all, _ := ParsePorts(nil); !slices.Equal(all, []PortRule{{Proto: "*"}}) {
		t.Fatalf("default: %v", all)
	}
	for _, bad := range []string{"0", "70000", "tcp:9-8", "sctp:1", "tcp:", "x"} {
		if _, err := ParsePorts([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestParseSelector(t *testing.T) {
	for _, c := range []struct {
		in   string
		dst  bool
		kind string
	}{
		{"*", false, SelAll}, {"tag:web", false, SelTag}, {"Laptop", false, SelHost},
		{"192.168.1.0/24", true, SelPrefix}, {"192.168.1.0/24", false, SelPrefix}, {"exit", true, SelExit}, {"exit:home", true, SelExit},
	} {
		s, err := ParseSelector(c.in, c.dst)
		if err != nil || s.Kind != c.kind {
			t.Errorf("%q: %+v, %v", c.in, s, err)
		}
	}
	for _, c := range []struct {
		in  string
		dst bool
	}{
		{"exit", false}, {"192.168.1.1/24", true}, {"192.168.1.1/24", false}, {"tag:Bad Tag", false}, {"a b", false},
	} {
		if _, err := ParseSelector(c.in, c.dst); err == nil {
			t.Errorf("%q (dst %v) accepted", c.in, c.dst)
		}
	}
	if ValidatePolicy(&Policy{Rules: []Rule{{From: []string{"*"}}}}) == nil {
		t.Error("rule without to accepted")
	}
}

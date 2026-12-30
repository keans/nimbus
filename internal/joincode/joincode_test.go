package joincode

import (
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	c := Code{Server: "https://coord.example.com:8443", Fingerprint: strings.Repeat("ab", 32), AuthKey: "nk-01234567-" + strings.Repeat("c", 48)}
	got, err := Parse("  " + c.String() + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if got != c {
		t.Fatalf("got %+v, want %+v", got, c)
	}
	noPin := Code{Server: "https://coord.example.com", AuthKey: "k"}
	if got, err := Parse(noPin.String()); err != nil || got != noPin {
		t.Fatalf("without fingerprint: %+v, %v", got, err)
	}
}

func TestParseRejects(t *testing.T) {
	for name, s := range map[string]string{
		"no prefix":       "abc",
		"bad base64":      Prefix + "!!!",
		"bad json":        Prefix + "bm90IGpzb24",
		"no key":          Code{Server: "https://x"}.String(),
		"bad scheme":      Code{Server: "ftp://x", AuthKey: "k"}.String(),
		"no host":         Code{Server: "https://", AuthKey: "k"}.String(),
		"bad fingerprint": Code{Server: "https://x", Fingerprint: "zz", AuthKey: "k"}.String(),
	} {
		if _, err := Parse(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLink(t *testing.T) {
	c := Code{Server: "https://coord.example.com:8443", Fingerprint: strings.Repeat("ab", 32), AuthKey: "nk-01234567-" + strings.Repeat("c", 48)}
	link := c.Link()
	if want := "nimbus://join?code=" + c.String(); link != want {
		t.Fatalf("link %q, want %q", link, want)
	}
	for _, s := range []string{link, " " + link + "\n", "NIMBUS://JOIN?code=" + c.String(), "nimbus://join/?code=" + c.String()} {
		if got, err := Parse(s); err != nil || got != c {
			t.Errorf("%q: %+v, %v", s, got, err)
		}
	}
	for name, s := range map[string]string{
		"other host":   "nimbus://open?code=" + c.String(),
		"path":         "nimbus://join/x?code=" + c.String(),
		"no code":      "nimbus://join?x=1",
		"damaged code": "nimbus://join?code=" + Prefix + "!!!",
		"bad url":      "nimbus://join?code=%zz",
	} {
		if _, err := Parse(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

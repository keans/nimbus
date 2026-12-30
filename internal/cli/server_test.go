package cli

import "testing"

func TestServerTLSFlags(t *testing.T) {
	ok := []serverFlags{
		{},
		{InsecureHTTP: true},
		{TLSCert: "c", TLSKey: "k"},
		{ACMEDomain: []string{"a.example"}, ACMEEmail: "ops@example.com"},
	}
	for _, c := range ok {
		if err := c.checkTLSFlags(); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
	bad := []serverFlags{
		{TLSCert: "c"},
		{InsecureHTTP: true, TLSCert: "c", TLSKey: "k"},
		{InsecureHTTP: true, ACMEDomain: []string{"a"}},
		{ACMEEmail: "x@y"},
	}
	for _, c := range bad {
		if err := c.checkTLSFlags(); err == nil {
			t.Errorf("%+v: accepted", c)
		}
	}
}

func TestServerPublicURL(t *testing.T) {
	cases := []struct {
		cmd     serverFlags
		want    string
		wantErr bool
	}{
		{serverFlags{}, "", false},
		{serverFlags{URL: "https://coord.example:8443/"}, "https://coord.example:8443", false},
		{serverFlags{ACMEDomain: []string{"coord.example"}}, "https://coord.example", false},
		{serverFlags{URL: "http://coord:8443", InsecureHTTP: true}, "http://coord:8443", false},
		{serverFlags{URL: "http://coord:8443"}, "", true},
		{serverFlags{URL: "https://coord", InsecureHTTP: true}, "", true},
		{serverFlags{URL: "https://coord/api"}, "", true},
		{serverFlags{URL: "coord:8443"}, "", true},
	}
	for _, c := range cases {
		got, err := c.cmd.publicURL()
		if got != c.want || (err != nil) != c.wantErr {
			t.Errorf("%+v: got %q, %v", c.cmd, got, err)
		}
	}
}

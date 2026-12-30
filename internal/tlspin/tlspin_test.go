package tlspin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestFingerprintStableAcrossReissue(t *testing.T) {
	k := newKey(t)
	a, err := SelfSigned(k, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, err := SelfSigned(k, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if Fingerprint(a.Leaf) != Fingerprint(b.Leaf) {
		t.Fatal("fingerprint changed for the same key")
	}
	if err := ValidateFingerprint(Fingerprint(a.Leaf)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "abc", strings.Repeat("z", FingerprintLen)} {
		if ValidateFingerprint(bad) == nil {
			t.Errorf("ValidateFingerprint(%q) accepted", bad)
		}
	}
}

func TestClientConfigPins(t *testing.T) {
	cert, err := SelfSigned(newKey(t), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	get := func(fp string) error {
		var conf *tls.Config // no pin: the system roots
		if fp != "" {
			conf = NewPins(fp).Config()
		}
		hc := &http.Client{Transport: &http.Transport{TLSClientConfig: conf}}
		resp, err := hc.Get(srv.URL)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := get(Fingerprint(cert.Leaf)); err != nil {
		t.Fatalf("pinned fingerprint refused: %v", err)
	}
	other, _ := SelfSigned(newKey(t), time.Now())
	if err := get(Fingerprint(other.Leaf)); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("wrong fingerprint accepted: %v", err)
	}
	if err := get(""); err == nil {
		t.Fatal("self-signed certificate accepted without a pin")
	}
}

func TestPinsChange(t *testing.T) {
	a, _ := SelfSigned(newKey(t), time.Now())
	b, _ := SelfSigned(newKey(t), time.Now())
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{b}}
	srv.StartTLS()
	defer srv.Close()
	pins := NewPins(Fingerprint(a.Leaf))
	get := func() error {
		hc := &http.Client{Transport: &http.Transport{TLSClientConfig: pins.Config(), DisableKeepAlives: true}}
		resp, err := hc.Get(srv.URL)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if get() == nil {
		t.Fatal("unpinned key accepted")
	}
	pins.Set([]string{Fingerprint(a.Leaf), Fingerprint(b.Leaf)})
	if err := get(); err != nil {
		t.Fatalf("announced key refused: %v", err)
	}
}

func TestFingerprintKey(t *testing.T) {
	k := newKey(t)
	c, _ := SelfSigned(k, time.Now())
	if FingerprintKey(&k.PublicKey) != Fingerprint(c.Leaf) {
		t.Fatal("key and certificate fingerprints differ")
	}
}

func TestParsePins(t *testing.T) {
	a, b := strings.Repeat("ab", FingerprintLen/2), strings.Repeat("0c", FingerprintLen/2)
	got, err := ParsePins(" " + strings.ToUpper(a) + ", ," + b + " ")
	if err != nil || len(got) != 2 || got[0] != a || got[1] != b {
		t.Fatalf("ParsePins: %v, %v", got, err)
	}
	if got, err := ParsePins(""); err != nil || got != nil {
		t.Fatalf("empty: %v, %v", got, err)
	}
	if _, err := ParsePins(a + ",xyz"); err == nil {
		t.Fatal("invalid fingerprint accepted")
	}
	if p := NewPins(a); !p.Match(a) || p.Match(b) {
		t.Fatal("Match")
	}
}

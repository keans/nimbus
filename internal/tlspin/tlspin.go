// Package tlspin creates the server's self-signed certificate and lets
// agents trust it by its public-key fingerprint instead of a CA (ADR-0020).
package tlspin

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync"
	"time"
)

// FingerprintLen is the length of a fingerprint in hex characters.
const FingerprintLen = 2 * sha256.Size

// Fingerprint returns the lowercase hex SHA-256 of the certificate's
// SubjectPublicKeyInfo. It stays the same when a certificate is reissued
// for the same key.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// FingerprintKey is the fingerprint of every certificate for pub.
func FingerprintKey(pub crypto.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// ValidateFingerprint checks that s looks like a Fingerprint result.
func ValidateFingerprint(s string) error {
	if len(s) != FingerprintLen {
		return fmt.Errorf("fingerprint must be %d hex characters, got %d", FingerprintLen, len(s))
	}
	if _, err := hex.DecodeString(s); err != nil {
		return errors.New("fingerprint must be hex")
	}
	return nil
}

// SelfSigned returns a certificate for key, valid from an hour ago for ten
// years. A new one is made on every server start; only the key, and so the
// fingerprint, is kept.
func SelfSigned(key crypto.Signer, now time.Time) (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "nimbus coordination server"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// ParsePins parses a comma-separated list of fingerprints, as given to
// --server-fingerprint: spaces and empty entries are ignored, and
// fingerprints are lower-cased like Fingerprint's.
func ParsePins(s string) ([]string, error) {
	var out []string
	for _, fp := range strings.Split(s, ",") {
		if fp = strings.ToLower(strings.TrimSpace(fp)); fp == "" {
			continue
		}
		if err := ValidateFingerprint(fp); err != nil {
			return nil, err
		}
		out = append(out, fp)
	}
	return out, nil
}

// Pins is the set of fingerprints an agent accepts. It changes while the
// agent runs, when the server announces a rotation of its key (ADR-0036).
type Pins struct {
	mu  sync.RWMutex
	fps []string
}

// NewPins returns a set of the given fingerprints.
func NewPins(fps ...string) *Pins {
	p := &Pins{}
	p.Set(fps)
	return p
}

// Set replaces the fingerprints.
func (p *Pins) Set(fps []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fps = slices.Clone(fps)
}

// List returns the fingerprints.
func (p *Pins) List() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return slices.Clone(p.fps)
}

// Match reports whether got is one of the fingerprints, in constant time.
func (p *Pins) Match(got string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	ok := false
	for _, fp := range p.fps {
		if subtle.ConstantTimeCompare([]byte(got), []byte(fp)) == 1 {
			ok = true
		}
	}
	return ok
}

// Config returns a TLS config that accepts exactly the servers whose leaf
// certificate has one of the fingerprints at the time of the handshake.
func (p *Pins) Config() *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // replaced by VerifyConnection below
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("server sent no certificate")
			}
			got := Fingerprint(cs.PeerCertificates[0])
			if !p.Match(got) {
				return fmt.Errorf("server certificate fingerprint %s does not match the pinned %s", got, strings.Join(p.List(), " or "))
			}
			return nil
		},
	}
}

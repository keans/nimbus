// Package joincode bundles everything a node needs to join into one string:
// the server URL, the server certificate's fingerprint and an auth key
// (ADR-0020).
package joincode

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/keans/nimbus/internal/tlspin"
)

// Prefix starts every join code and names its format version.
const Prefix = "nj1-"

// LinkPrefix starts a join link, nimbus://join?code=<join code>, which
// the Nimbus apps open, and which the QR code of 'nimbus authkeys create
// --qr' holds (ADR-0052).
const LinkPrefix = "nimbus://join?"

// Code is a decoded join code.
type Code struct {
	Server      string `json:"s"`
	Fingerprint string `json:"f,omitempty"` // empty: verify against system CAs
	AuthKey     string `json:"k"`
}

// Validate checks the fields.
func (c Code) Validate() error {
	u, err := url.Parse(c.Server)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("server URL %q is not an http(s) URL", c.Server)
	}
	if c.Fingerprint != "" {
		if err := tlspin.ValidateFingerprint(c.Fingerprint); err != nil {
			return err
		}
	}
	if c.AuthKey == "" {
		return errors.New("no auth key")
	}
	return nil
}

// String encodes c.
func (c Code) String() string {
	b, _ := json.Marshal(c)
	return Prefix + base64.RawURLEncoding.EncodeToString(b)
}

// Link returns the join link of c.
func (c Code) Link() string { return LinkPrefix + url.Values{"code": {c.String()}}.Encode() }

// Parse decodes and validates a join code, given bare or as a join link.
func Parse(s string) (Code, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(strings.ToLower(s), "nimbus:") {
		var err error
		if s, err = fromLink(s); err != nil {
			return Code{}, err
		}
	}
	rest, ok := strings.CutPrefix(s, Prefix)
	if !ok {
		return Code{}, fmt.Errorf("not a join code: it must start with %q", Prefix)
	}
	b, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil {
		return Code{}, errors.New("join code is damaged (bad base64); copy it again")
	}
	var c Code
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return Code{}, errors.New("join code is damaged (bad JSON); copy it again")
	}
	if err := c.Validate(); err != nil {
		return Code{}, fmt.Errorf("join code: %w", err)
	}
	return c, nil
}

// fromLink returns the join code in a join link.
func fromLink(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || !strings.EqualFold(u.Scheme, "nimbus") || !strings.EqualFold(u.Host, "join") || strings.Trim(u.Path, "/") != "" {
		return "", fmt.Errorf("not a join link: it must look like %scode=%s...", LinkPrefix, Prefix)
	}
	code := u.Query().Get("code")
	if code == "" {
		return "", errors.New("join link has no code")
	}
	return code, nil
}

// Package keys manages the node's WireGuard (Curve25519) identity key.
package keys

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// FileName is the name of the private key file inside the state directory.
const FileName = "private.key"

// PendingName holds a new key until the server accepted it (ADR-0035).
const PendingName = "private.key.new"

// Generate returns a new random private key.
func Generate() (wgtypes.Key, error) {
	return wgtypes.GeneratePrivateKey()
}

// Load reads a base64 private key from path. It refuses files that are not
// regular files or that group or others can access.
func Load(path string) (wgtypes.Key, error) {
	s, err := ReadSecret(path)
	if err != nil {
		return wgtypes.Key{}, err
	}
	k, err := wgtypes.ParseKey(s)
	if err != nil {
		return wgtypes.Key{}, fmt.Errorf("parse key %s: %w", path, err)
	}
	return k, nil
}

// ReadSecret returns the trimmed contents (at most 1 KiB) of a secret file.
// It refuses files that are not regular files or that group or others can
// access.
func ReadSecret(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return "", fmt.Errorf("%s has insecure permissions %#o; run: chmod 600 %s", path, perm, path)
	}
	b, err := io.ReadAll(io.LimitReader(f, 1024))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// Save writes k to path with mode 0600, creating parent directories with
// mode 0700. The key is written to a temporary file first and then moved into
// place, so the result never has looser permissions than 0600 and is never
// half-written. Without force an existing file is not replaced.
func Save(path string, k wgtypes.Key, force bool) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".private.key-*") // created with mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := fmt.Fprintln(tmp, k.String()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if force {
		return os.Rename(tmp.Name(), path)
	}
	// Link fails atomically if path already exists.
	return os.Link(tmp.Name(), path)
}

// LoadOrCreate loads the key at path, generating and saving a new one if the
// file does not exist.
func LoadOrCreate(path string) (wgtypes.Key, error) {
	k, err := Load(path)
	if err == nil {
		return k, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return wgtypes.Key{}, err
	}
	k, err = Generate()
	if err != nil {
		return wgtypes.Key{}, err
	}
	return k, Save(path, k, false)
}

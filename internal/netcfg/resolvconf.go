package netcfg

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
)

// Taking over /etc/resolv.conf, for all names through the exit node on
// Linux without systemd-resolved (ADR-0062). The file is written in place,
// not replaced, because containers often bind-mount it. The original is
// kept next to it until the agent gives the file back, so a crashed agent
// is undone by the next start.

// The paths; tests change them.
var (
	resolvConf       = "/etc/resolv.conf"
	resolvConfBackup = "/etc/resolv.conf.nimbus-orig"
)

const resolvMarker = "# written by nimbus (ADR-0062): all names through the exit node; the original is in "

// takeOverResolvConf points the system's resolver at server, searching
// domain, and returns the undo.
func takeOverResolvConf(server netip.Addr, domain string) (func() error, error) {
	if err := restoreResolvConf(); err != nil {
		return nil, err
	}
	orig, err := os.ReadFile(resolvConf)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	// The backup first: once the file is ours, the original must be
	// recoverable.
	if err := writeSynced(resolvConfBackup, orig, 0o644); err != nil {
		return nil, fmt.Errorf("back up %s: %w", resolvConf, err)
	}
	if err := writeSynced(resolvConf, resolvContent(server, domain), 0o644); err != nil {
		_ = os.Remove(resolvConfBackup)
		return nil, err
	}
	return restoreResolvConf, nil
}

// resolvContent is the /etc/resolv.conf that takeOverResolvConf writes.
func resolvContent(server netip.Addr, domain string) []byte {
	return fmt.Appendf(nil, "%s%s\nnameserver %s\nsearch %s\noptions edns0\n", resolvMarker, resolvConfBackup, server, domain)
}

// keepResolvConf takes /etc/resolv.conf over again if something, such
// as a DHCP client, rewrote it since (ADR-0064). The rewritten file
// becomes the original that the undo restores: it is the newer one. It
// does nothing while the file is not taken over.
func keepResolvConf(server netip.Addr, domain string) (bool, error) {
	if _, err := os.Stat(resolvConfBackup); err != nil {
		return false, nil
	}
	cur, err := os.ReadFile(resolvConf)
	if err == nil && bytes.Equal(cur, resolvContent(server, domain)) {
		return false, nil
	}
	if _, err := takeOverResolvConf(server, domain); err != nil {
		return false, err
	}
	return true, nil
}

// restoreResolvConf puts the original back if the file is still ours, and
// drops the backup. A file that something else rewrote meanwhile, such as
// a DHCP client, is left as it is.
func restoreResolvConf() error {
	orig, err := os.ReadFile(resolvConfBackup)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	cur, err := os.ReadFile(resolvConf)
	if err == nil && bytes.HasPrefix(cur, []byte(resolvMarker)) {
		if err := writeSynced(resolvConf, orig, 0o644); err != nil {
			return fmt.Errorf("restore %s: %w", resolvConf, err)
		}
	}
	return os.Remove(resolvConfBackup)
}

// writeSynced writes data to path in place and syncs it.
func writeSynced(path string, data []byte, perm fs.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if serr := f.Sync(); err == nil {
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

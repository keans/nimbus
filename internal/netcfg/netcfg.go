// Package netcfg assigns the overlay address to the TUN interface and routes
// the overlay prefix through it (ADR-0010: Linux and macOS).
package netcfg

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// DefaultInterface is the interface name requested on this platform.
var DefaultInterface = defaultInterface

// ErrNoSplitDNS: the system offers no way to send one domain's queries to
// the agent; the caller uses the hosts file instead (ADR-0031).
var ErrNoSplitDNS = errors.New("no split DNS: systemd-resolved is not the system resolver")

// run runs a command, with its output in the error.
func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

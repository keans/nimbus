//go:build darwin

package netcfg

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

const defaultInterface = "utun"

// Configure assigns each address as a host address on the utun interface
// and routes its overlay prefix through it.
func Configure(ifname string, addrs []netip.Prefix) error {
	// A crashed agent may have left the primary service's DNS pointing
	// at its address (ADR-0062).
	if err := restorePrimaryDNS(); err != nil {
		return fmt.Errorf("restore DNS left by an earlier run: %w", err)
	}
	for _, a := range addrs {
		ip := a.Addr().String()
		if a.Addr().Is4() {
			if err := run("ifconfig", ifname, "inet", ip, ip, "netmask", "255.255.255.255", "up"); err != nil {
				return err
			}
			if err := run("route", "-q", "-n", "add", "-inet", a.Masked().String(), "-interface", ifname); err != nil {
				return err
			}
			continue
		}
		if err := run("ifconfig", ifname, "inet6", ip, "prefixlen", "128", "up"); err != nil {
			return err
		}
		if err := run("route", "-q", "-n", "add", "-inet6", a.Masked().String(), "-interface", ifname); err != nil {
			return err
		}
	}
	return nil
}

// Teardown removes the overlay routes. The addresses go away with the utun.
func Teardown(ifname string, addrs []netip.Prefix) error {
	var errs []string
	for _, a := range addrs {
		family := "-inet"
		if a.Addr().Is6() {
			family = "-inet6"
		}
		if err := run("route", "-q", "-n", "delete", family, a.Masked().String(), "-interface", ifname); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

// CheckTUN reports whether this process can create a TUN device: utun is
// built into macOS and needs root (used by 'nimbus doctor').
func CheckTUN() error {
	if os.Geteuid() != 0 {
		return errors.New("creating a utun device needs root: run with sudo")
	}
	return nil
}

// FindTunnelFD returns the file descriptor of this process's utun
// control socket: in a Network Extension, the tunnel the system created
// for the provider (ADR-0047). The extension's packet flow does not
// expose it.
func FindTunnelFD() (int, error) {
	info := &unix.CtlInfo{}
	copy(info.Name[:], "com.apple.net.utun_control")
	for fd := 0; fd < 1024; fd++ {
		sa, err := unix.Getpeername(fd)
		if err != nil {
			continue
		}
		ctl, ok := sa.(*unix.SockaddrCtl)
		if !ok {
			continue
		}
		if info.Id == 0 {
			if err := unix.IoctlCtlInfo(fd, info); err != nil {
				continue
			}
		}
		if ctl.ID == info.Id {
			return fd, nil
		}
	}
	return -1, errors.New("no utun file descriptor in this process")
}

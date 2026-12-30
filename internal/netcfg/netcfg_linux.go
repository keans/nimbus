//go:build linux

package netcfg

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const defaultInterface = "nimbus0"

// Configure sets each address with its overlay prefix length on ifname and
// brings it up. The kernel adds the connected routes for the prefixes.
func Configure(ifname string, addrs []netip.Prefix) error {
	// A crashed agent may have left /etc/resolv.conf pointing at its
	// address (ADR-0062).
	if err := restoreResolvConf(); err != nil {
		return fmt.Errorf("restore DNS left by an earlier run: %w", err)
	}
	link, err := netlink.LinkByName(ifname)
	if err != nil {
		return fmt.Errorf("lookup %s: %w", ifname, err)
	}
	for _, a := range addrs {
		bits := 32
		if a.Addr().Is6() {
			bits = 128
		}
		addr := &netlink.Addr{IPNet: &net.IPNet{IP: a.Addr().AsSlice(), Mask: net.CIDRMask(a.Bits(), bits)}}
		if a.Addr().Is6() {
			// The overlay address is unique by construction; duplicate
			// address detection would only delay it.
			addr.Flags = unix.IFA_F_NODAD
		}
		if err := netlink.AddrReplace(link, addr); err != nil {
			if a.Addr().Is6() {
				return fmt.Errorf("add address %s to %s (is IPv6 disabled? sysctl net.ipv6.conf.all.disable_ipv6): %w", a, ifname, err)
			}
			return fmt.Errorf("add address %s to %s: %w", a, ifname, err)
		}
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("set %s up: %w", ifname, err)
	}
	return nil
}

// Teardown is a no-op on Linux: removing the TUN device drops its addresses
// and routes.
func Teardown(string, []netip.Prefix) error { return nil }

// listRoutes reads the main routing table of both address families.
func listRoutes() ([]sysRoute, error) {
	var out []sysRoute
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rs, err := netlink.RouteListFiltered(fam, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
		if err != nil {
			if fam == netlink.FAMILY_V6 {
				continue // IPv6 disabled
			}
			return nil, err
		}
		for _, r := range rs {
			s := sysRoute{Index: r.LinkIndex}
			if r.Dst != nil {
				ip, _ := netip.AddrFromSlice(r.Dst.IP)
				bits, _ := r.Dst.Mask.Size()
				s.Dst = netip.PrefixFrom(ip.Unmap(), bits)
			} else if fam == netlink.FAMILY_V4 {
				s.Dst = netip.MustParsePrefix("0.0.0.0/0")
			} else {
				s.Dst = netip.MustParsePrefix("::/0")
			}
			gw := r.Gw
			if len(r.MultiPath) > 0 { // first next hop of a multipath route
				gw, s.Index = r.MultiPath[0].Gw, r.MultiPath[0].LinkIndex
			}
			if ip, ok := netip.AddrFromSlice(gw); ok {
				s.Gw = ip.Unmap()
			}
			if s.Dst.IsValid() && s.Index != 0 {
				out = append(out, s)
			}
		}
	}
	return out, nil
}

func netlinkRoute(r sysRoute) *netlink.Route {
	a := r.Dst.Addr()
	nr := &netlink.Route{
		LinkIndex: r.Index,
		Dst:       &net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(r.Dst.Bits(), a.BitLen())},
	}
	if r.Gw.IsValid() {
		nr.Gw = r.Gw.AsSlice()
	}
	return nr
}

func addRoute(r sysRoute) error {
	if err := netlink.RouteReplace(netlinkRoute(r)); err != nil {
		return fmt.Errorf("add route %s: %w", r.Dst, err)
	}
	return nil
}

func delRoute(r sysRoute) error {
	if err := netlink.RouteDel(netlinkRoute(r)); err != nil && !errors.Is(err, unix.ESRCH) {
		return fmt.Errorf("delete route %s: %w", r.Dst, err)
	}
	return nil
}

// CheckTUN reports whether this process can create a TUN device: it opens
// /dev/net/tun, which needs root or CAP_NET_ADMIN (used by 'nimbus doctor').
func CheckTUN() error {
	f, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	switch {
	case err == nil:
		return f.Close()
	case errors.Is(err, fs.ErrNotExist):
		return errors.New("/dev/net/tun is missing: load the tun module (modprobe tun), or start the container with --device /dev/net/tun")
	case errors.Is(err, fs.ErrPermission):
		return errors.New("no permission to open /dev/net/tun: run as root, or with CAP_NET_ADMIN")
	}
	return err
}

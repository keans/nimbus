//go:build darwin

package netcfg

import (
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// listRoutes reads the routing table. Interface-scoped duplicates, cloned
// per-destination entries and link-layer entries are left out: they are
// not what a new connection would be routed by.
func listRoutes() ([]sysRoute, error) {
	return ribRoutes(unix.RTF_IFSCOPE | unix.RTF_WASCLONED | unix.RTF_LLINFO)
}

// ribRoutes reads the routing table without the entries that have any of
// the skip flags.
func ribRoutes(skip int) ([]sysRoute, error) {
	rib, err := route.FetchRIB(syscall.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return nil, err
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return nil, err
	}
	var out []sysRoute
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || rm.Flags&unix.RTF_UP == 0 || rm.Flags&skip != 0 {
			continue
		}
		if len(rm.Addrs) <= unix.RTAX_NETMASK {
			continue
		}
		dst, zoned := ribAddr(rm.Addrs[unix.RTAX_DST])
		if !dst.IsValid() || zoned {
			continue
		}
		n := dst.BitLen()
		if rm.Flags&unix.RTF_HOST == 0 {
			n = maskBits(rm.Addrs[unix.RTAX_NETMASK])
		}
		r := sysRoute{Dst: netip.PrefixFrom(dst, n).Masked(), Index: rm.Index}
		if rm.Flags&unix.RTF_GATEWAY != 0 {
			r.Gw, _ = ribAddr(rm.Addrs[unix.RTAX_GATEWAY])
		}
		out = append(out, r)
	}
	return out, nil
}

func ribAddr(a route.Addr) (ip netip.Addr, zoned bool) {
	switch a := a.(type) {
	case *route.Inet4Addr:
		return netip.AddrFrom4(a.IP), false
	case *route.Inet6Addr:
		return netip.AddrFrom16(a.IP), a.ZoneID != 0
	}
	return netip.Addr{}, false
}

// maskBits counts a netmask's bits; a missing one is the default route's.
func maskBits(a route.Addr) int {
	n := 0
	switch a := a.(type) {
	case *route.Inet4Addr:
		for _, b := range a.IP {
			n += bits.OnesCount8(b)
		}
	case *route.Inet6Addr:
		for _, b := range a.IP {
			n += bits.OnesCount8(b)
		}
	}
	return n
}

// routeArgs builds the route(8) arguments for r: a host or network
// destination, via its gateway or directly out of its interface.
func routeArgs(op string, r sysRoute) ([]string, error) {
	fam := "-inet"
	if r.Dst.Addr().Is6() {
		fam = "-inet6"
	}
	args := []string{"-q", "-n", op, fam}
	if r.Dst.IsSingleIP() {
		args = append(args, "-host", r.Dst.Addr().String())
	} else {
		args = append(args, "-net", r.Dst.String())
	}
	if op == "delete" && r.Dst.IsSingleIP() {
		return args, nil
	}
	if r.Gw.IsValid() {
		return append(args, r.Gw.String()), nil
	}
	ifc, err := net.InterfaceByIndex(r.Index)
	if err != nil {
		return nil, fmt.Errorf("route %s: %w", r.Dst, err)
	}
	return append(args, "-interface", ifc.Name), nil
}

// addRoute adds r, or changes the route the table already has for the
// same destination: one left behind, for example by an agent that
// crashed, or a cloned or link-layer entry, which route(8) cannot add
// over either.
func addRoute(r sysRoute) error {
	op := "add"
	if exists, err := hasRoute(r.Dst); err == nil && exists {
		op = "change"
	}
	args, err := routeArgs(op, r)
	if err != nil {
		return err
	}
	err = run("route", args...)
	if op == "add" && err != nil && strings.Contains(err.Error(), "File exists") {
		// Added meanwhile by someone else.
		args, _ = routeArgs("change", r)
		return run("route", args...)
	}
	return err
}

// hasRoute reports whether the table has an unscoped route for dst.
func hasRoute(dst netip.Prefix) (bool, error) {
	all, err := ribRoutes(unix.RTF_IFSCOPE)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(all, func(r sysRoute) bool { return r.Dst == dst.Masked() }), nil
}

func delRoute(r sysRoute) error {
	args, err := routeArgs("delete", r)
	if err != nil {
		return err
	}
	return run("route", args...)
}

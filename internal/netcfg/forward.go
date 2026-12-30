package netcfg

// CanForward: Linux and macOS nodes can be exit nodes and subnet routers
// (ADR-0030, ADR-0033, ADR-0055).
const CanForward = true

// Destinations an exit node does not forward to: its own local networks
// are not part of what it offers (ADR-0030). Approved subnet routes are
// accepted before this applies (ADR-0033).
var exitBlocked = map[bool][]string{
	false: {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10"},
	true:  {"fc00::/7", "fe80::/10"},
}

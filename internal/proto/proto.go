// Package proto defines the JSON wire types of the coordination API (ADR-0005)
// and the validation rules shared by server and agent (ADR-0013).
package proto

import (
	"net/netip"
	"slices"
)

const (
	PathRegister  = "/api/v1/register"
	PathMap       = "/api/v1/map"
	PathServerKey = "/api/v1/server-key"
	PathHealth    = "/healthz"
	// PathAdmin is the prefix of the admin API for admin nodes, under
	// which the admin socket's paths are served (ADR-0037).
	PathAdmin = "/api/v1/admin"
	// PathInstall serves the install script, PathDownload the binaries it
	// installs, as PathDownload + "nimbus-<os>-<arch>" (ADR-0044).
	PathInstall  = "/install.sh"
	PathDownload = "/download/"

	// MaxResponseBytes caps how much of a server response a client reads.
	MaxResponseBytes = 4 << 20
)

// Addresses returns the node's overlay addresses, each with the length of
// its overlay prefix: the IPv4 one, then the IPv6 one if there is one.
func (r *RegisterResponse) Addresses() []netip.Prefix {
	out := []netip.Prefix{netip.PrefixFrom(r.OverlayIP, r.Prefix.Bits())}
	if r.OverlayIP6.IsValid() {
		out = append(out, netip.PrefixFrom(r.OverlayIP6, r.Prefix6.Bits()))
	}
	return out
}

// ServerKeyResponse publishes the server's X25519 public key, used for the
// registration proof of possession (ADR-0011).
type ServerKeyResponse struct {
	PublicKey string `json:"public_key"`
	// STUNPort is the UDP port of the server's STUN responder on the same
	// host as the API, or 0 if it has none (ADR-0026).
	STUNPort int `json:"stun_port,omitempty"`
	// Relay reports that the STUN port also relays WireGuard packets
	// between nodes that cannot reach each other directly (ADR-0027).
	Relay bool `json:"relay,omitempty"`
	// RelayStream reports that the relay is also reachable over the API's
	// own port, for nodes whose network blocks UDP (ADR-0063).
	RelayStream bool `json:"relay_stream,omitempty"`
}

// RegisterRequest is sent by a node to join the network. It is authenticated
// with a pre-shared auth key (ADR-0008) and proves possession of the private
// key belonging to PublicKey (ADR-0011).
type RegisterRequest struct {
	AuthKey   string `json:"auth_key"`
	PublicKey string `json:"public_key"` // base64 WireGuard public key
	Hostname  string `json:"hostname"`
	Endpoint  string `json:"endpoint"` // host:port where peers reach this node
	// LocalEndpoint is the node's address in its own private network, used
	// only by peers behind the same public address (ADR-0026). Optional.
	LocalEndpoint string `json:"local_endpoint,omitempty"`
	// AdvertiseExit offers this node as an exit node; an administrator
	// must approve it before peers may use it (ADR-0030).
	AdvertiseExit bool `json:"advertise_exit,omitempty"`
	// AdvertiseRoutes are networks behind this node that it offers to
	// route for its peers, once an administrator approves them (ADR-0033).
	AdvertiseRoutes []netip.Prefix `json:"advertise_routes,omitempty"`
	// RotateFrom is the node's previous public key when it moves to the
	// new PublicKey, keeping its id and address; RotateProof shows it
	// holds that key too (ADR-0035).
	RotateFrom  string `json:"rotate_from,omitempty"`
	RotateProof string `json:"rotate_proof,omitempty"`
	Timestamp   int64  `json:"timestamp"` // unix milliseconds, part of the proof
	Proof       string `json:"proof"`     // hex HMAC, see internal/regauth
}

// RegisterResponse carries the node's overlay identity and its bearer token.
type RegisterResponse struct {
	NodeID    string       `json:"node_id"`
	Hostname  string       `json:"hostname"` // may differ from the request if the name was taken
	OverlayIP netip.Addr   `json:"overlay_ip"`
	Prefix    netip.Prefix `json:"prefix"` // the whole overlay network
	// OverlayIP6 and Prefix6 are the node's IPv6 overlay address and the
	// IPv6 overlay network, if the server has one (ADR-0029).
	OverlayIP6 netip.Addr   `json:"overlay_ip6,omitzero"`
	Prefix6    netip.Prefix `json:"prefix6,omitzero"`
	NodeToken  string       `json:"node_token"`
	// ListenPort, if set, is a free WireGuard port the server suggests:
	// an older node behind the same NAT uses this node's port, so their
	// NAT mappings collide (ADR-0053).
	ListenPort int `json:"listen_port,omitempty"`
}

// Peer is one other node as seen by the receiver of a NetworkMap.
type Peer struct {
	NodeID    string `json:"node_id"`
	Hostname  string `json:"hostname"`
	PublicKey string `json:"public_key"`
	Endpoint  string `json:"endpoint"`
	// LocalEndpoint, if set, is used instead of Endpoint by peers whose own
	// public address equals Endpoint's (ADR-0026).
	LocalEndpoint string         `json:"local_endpoint,omitempty"`
	AllowedIPs    []netip.Prefix `json:"allowed_ips"`
	// ExitNode: the node offers itself as an exit node and an
	// administrator approved it (ADR-0030). In NetworkMap.Self it tells
	// the node to forward its peers' internet traffic.
	ExitNode bool `json:"exit_node,omitempty"`
	// Routes are networks behind the node, offered by it and approved by
	// an administrator, that peers reach through it (ADR-0033).
	Routes []netip.Prefix `json:"routes,omitempty"`
}

// HostAddrs are a peer's own overlay addresses among its allowed IPs:
// the single addresses that are not routes behind it, nor an exit node's
// 0.0.0.0/0 and ::/0.
func HostAddrs(allowed, routes []netip.Prefix) []netip.Addr {
	var out []netip.Addr
	for _, p := range allowed {
		if p.IsSingleIP() && !slices.Contains(routes, p) {
			out = append(out, p.Addr())
		}
	}
	return out
}

// NetworkMap is the full set of peers for one node at a given version.
type NetworkMap struct {
	Version uint64 `json:"version"`
	Self    Peer   `json:"self"`
	Peers   []Peer `json:"peers"`
	// Domain is the DNS domain of the mesh: node names resolve as
	// <hostname>.<domain> (ADR-0031). Empty: no name resolution.
	Domain string `json:"domain,omitempty"`
	// ServerKey is the server's current X25519 public key, so agents
	// follow a rotation without waiting for a refused proof (ADR-0036).
	ServerKey string `json:"server_key,omitempty"`
	// ServerPins are the fingerprints of the self-signed TLS keys the
	// server presents now and after a pending rotation. Agents that pin
	// the server accept exactly these (ADR-0036). Empty with a CA-issued
	// certificate.
	ServerPins []string `json:"server_pins,omitempty"`
	// Filter is what this node lets in from the tunnel (ADR-0038). Nil:
	// no access policy, everything is allowed.
	Filter *Filter `json:"filter,omitempty"`
}

// Error is the body of every non-2xx response.
type Error struct {
	Error string `json:"error"`
	Code  string `json:"code,omitempty"` // machine-readable reason, one of the Code* constants
}

// CodeAuthKeyRejected marks a registration refused because the node is
// unknown and its auth key is missing, invalid, expired, used or revoked.
const CodeAuthKeyRejected = "auth_key_rejected"

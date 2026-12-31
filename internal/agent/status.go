package agent

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/keans/nimbus/internal/unixsock"
	"github.com/keans/nimbus/internal/wg"
)

// Status is the agent state served on the status socket.
type Status struct {
	// Revision changes with every change of the state below except the
	// counters; GET /v1/status?since=<revision> waits for it (ADR-0046).
	Revision  uint64       `json:"revision"`
	NodeID    string       `json:"node_id"`
	Hostname  string       `json:"hostname"`
	PublicKey string       `json:"public_key"`
	OverlayIP netip.Addr   `json:"overlay_ip"`
	Network   netip.Prefix `json:"network"`
	Interface string       `json:"interface"`
	// OverlayIP6 and Network6 are set with an IPv6 overlay (ADR-0029).
	OverlayIP6 netip.Addr   `json:"overlay_ip6,omitzero"`
	Network6   netip.Prefix `json:"network6,omitzero"`
	Endpoint   string       `json:"endpoint"`
	// LocalEndpoint is advertised to peers behind the same NAT (ADR-0026).
	LocalEndpoint string `json:"local_endpoint,omitempty"`
	Server        string `json:"server"`
	MapVersion    uint64 `json:"map_version"`
	LastError     string `json:"last_error,omitempty"`
	// ExitNode is the chosen exit node and ExitNodeActive whether traffic
	// goes through it now; ExitNodes are the peers that can be chosen.
	// OffersExit says whether this node offers itself and is approved;
	// ExitError why it cannot forward as exit node or subnet router
	// (ADR-0030, ADR-0033).
	ExitNode       string `json:"exit_node,omitempty"`
	ExitNodeActive bool   `json:"exit_node_active,omitempty"`
	// ExitNodeBlocked: the chosen exit node is unavailable and
	// --exit-node-required blocks internet traffic (ADR-0056).
	ExitNodeBlocked bool     `json:"exit_node_blocked,omitempty"`
	ExitNodes       []string `json:"exit_nodes,omitempty"`
	OffersExit      string   `json:"offers_exit,omitempty"`
	ExitError       string   `json:"exit_error,omitempty"`
	// RoutesError says why the routes into the tunnel, subnet or exit
	// routes, are not as they should be; the agent retries (ADR-0061).
	RoutesError string `json:"routes_error,omitempty"`
	// RelayVia is how the relay is reached: "udp", or "https" while UDP
	// to the server is blocked (ADR-0063).
	RelayVia string `json:"relay_via,omitempty"`
	// Routes are the subnets this node routes for its peers: offered and
	// approved (ADR-0033). LocalRoutes are peers' subnets not routed
	// because this host is on an overlapping network itself.
	Routes      []netip.Prefix `json:"routes,omitempty"`
	LocalRoutes []netip.Prefix `json:"local_routes,omitempty"`
	// Domain is the mesh's DNS domain, DNS how this node resolves names
	// in it (ADR-0031).
	Domain string `json:"dns_domain,omitempty"`
	DNS    string `json:"dns,omitempty"`
	// DNSAll is true while the system sends every name to the agent, not
	// only the mesh's: apps read this rather than DNS's words (ADR-0081).
	DNSAll bool `json:"dns_all,omitempty"`
	// DNSUpstream receives names outside the mesh: the exit node's agent,
	// or on an exit node the host's resolver (ADR-0034).
	DNSUpstream netip.AddrPort `json:"dns_upstream,omitzero"`
	// ExitDNSRequired applies while a native agent has a selected exit.
	ExitDNSRequired bool `json:"exit_dns_required,omitempty"`
	// ExitDNS says why lookups go to the system's own resolver while
	// traffic goes through the exit node (ADR-0071).
	ExitDNS string `json:"exit_dns_bypass,omitempty"`
	// ServerPins are the accepted fingerprints of the server's
	// certificate, which follow a rotation (ADR-0036).
	ServerPins []string `json:"server_pins,omitempty"`
	// AccessRules is the number of rules this node applies to packets
	// from the tunnel, -1 without an access policy; Dropped counts the
	// packets refused (ADR-0038).
	AccessRules int          `json:"access_rules"`
	Dropped     uint64       `json:"dropped,omitempty"`
	Peers       []PeerStatus `json:"peers"`
}

// Values of Status.OffersExit.
const (
	OffersExitApproved = "approved"
	OffersExitPending  = "awaiting approval"
)

// PeerStatus is one peer with live WireGuard counters.
type PeerStatus struct {
	Hostname  string `json:"hostname"`
	PublicKey string `json:"public_key"`
	Endpoint  string `json:"endpoint"`
	// ExitNode: an approved exit node (ADR-0030).
	ExitNode bool `json:"exit_node,omitempty"`
	// Routes: subnets reached through the peer (ADR-0033).
	Routes []netip.Prefix `json:"routes,omitempty"`
	// Relayed: WireGuard currently reaches the peer through the relay
	// (ADR-0027), set by this node or by the peer's packets.
	Relayed       bool           `json:"relayed,omitempty"`
	AllowedIPs    []netip.Prefix `json:"allowed_ips"`
	LastHandshake time.Time      `json:"last_handshake,omitzero"`
	RxBytes       uint64         `json:"rx_bytes"`
	TxBytes       uint64         `json:"tx_bytes"`
}

func (a *Agent) status() (Status, error) {
	a.applyMu.Lock()
	local := slices.Clone(a.skipped)
	a.applyMu.Unlock()
	dump, err := a.dev.IpcGet()
	if err != nil {
		return Status{}, err
	}
	stats, err := wg.ParseStats(dump)
	if err != nil {
		return Status{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s := Status{
		Revision: a.revisionNow(),
		Hostname: a.reg.Hostname, NodeID: a.reg.NodeID, PublicKey: a.key.PublicKey().String(), OverlayIP: a.reg.OverlayIP,
		Network: a.reg.Prefix, OverlayIP6: a.reg.OverlayIP6, Network6: a.reg.Prefix6, Interface: a.dev.Name(), Endpoint: a.endpoint, LocalEndpoint: a.local,
		Server: a.cfg.ServerURL, LastError: a.lastErr, Peers: []PeerStatus{},
	}
	if a.pins != nil {
		s.ServerPins = a.pins.List()
	}
	s.AccessRules = -1
	if on, n := a.dev.Filter.Active(); on {
		s.AccessRules = n
	}
	s.Dropped = a.dev.Filter.Dropped()
	s.ExitNode, s.ExitError, s.DNS, s.DNSUpstream, s.LocalRoutes = a.exitChoice, a.exitErr, a.dnsMode, a.dnsUp, local
	s.ExitDNSRequired, s.DNSAll = a.cfg.ExitDNSRequired, a.dnsAllNames
	s.RoutesError, s.RelayVia, s.ExitDNS = a.routesErr, a.relayVia, a.exitDNS
	if a.netmap != nil {
		s.MapVersion = a.netmap.Version
		s.Domain = a.netmap.Domain
		s.Routes = a.netmap.Self.Routes
		if a.cfg.AdvertiseExit {
			s.OffersExit = OffersExitPending
			if a.netmap.Self.ExitNode {
				s.OffersExit = OffersExitApproved
			}
		}
	}
	s.ExitNodeBlocked = a.exitBlocked.Load()
	if p, ok := a.rec.Exit(); ok {
		s.ExitNodeActive = strings.EqualFold(p.Hostname, a.exitChoice)
	}
	for pk, p := range a.rec.Peers() {
		st := stats[pk]
		if p.ExitNode {
			s.ExitNodes = append(s.ExitNodes, p.Hostname)
		}
		s.Peers = append(s.Peers, PeerStatus{
			Hostname: p.Hostname, PublicKey: pk, Endpoint: p.Endpoint, AllowedIPs: p.AllowedIPs, ExitNode: p.ExitNode, Routes: p.Routes,
			Relayed:       strings.HasPrefix(st.Endpoint, wg.RelayPrefix),
			LastHandshake: st.LastHandshake, RxBytes: st.RxBytes, TxBytes: st.TxBytes,
		})
	}
	slices.SortFunc(s.Peers, func(x, y PeerStatus) int { return strings.Compare(x.Hostname, y.Hostname) })
	slices.Sort(s.ExitNodes)
	return s, nil
}

// SetExitNode chooses the exit node of a running agent, "" for none.
func SetExitNode(ctx context.Context, socket, node string) (ExitResponse, error) {
	var resp ExitResponse
	err := unixsock.Call(ctx, socket, http.MethodPut, PathExitNode, ExitRequest{Node: node}, &resp)
	return resp, err
}

// FetchStatus reads the status from a running agent's socket.
func FetchStatus(ctx context.Context, socket string) (*Status, error) {
	var s Status
	if err := unixsock.Call(ctx, socket, http.MethodGet, PathStatus, nil, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// Shutdown asks a running agent to exit cleanly.
func Shutdown(ctx context.Context, socket string) error {
	return unixsock.Call(ctx, socket, http.MethodPost, PathShutdown, nil, nil)
}

// RotateKeyResponse carries the node's new public key.
type RotateKeyResponse struct {
	PublicKey string `json:"public_key"`
}

// RotateKey asks a running agent to move to a new key and returns it.
func RotateKey(ctx context.Context, socket string) (string, error) {
	var out RotateKeyResponse
	err := unixsock.Call(ctx, socket, http.MethodPost, PathRotateKey, nil, &out)
	return out.PublicKey, err
}

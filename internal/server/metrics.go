package server

import (
	"net/http"

	"github.com/keans/nimbus/internal/metrics"
)

// Reasons a registration is rejected, the label of
// nimbus_server_registration_rejections_total.
const (
	rejectInvalid     = "invalid_request" // malformed request, hostname, routes
	rejectEndpoint    = "endpoint"        // endpoint not allowed (ADR-0018)
	rejectProof       = "proof"           // bad proof of possession or rotation (ADR-0017, ADR-0035)
	rejectAuthKey     = "auth_key"        // unknown, used up, expired or revoked auth key
	rejectRevoked     = "revoked"         // the node's key is revoked
	rejectReplay      = "replay"          // replayed registration
	rejectRateLimited = "rate_limited"    // too many failures from the address (ADR-0012)
	rejectExhausted   = "exhausted"       // no overlay address left
)

var rejectReasons = []string{rejectInvalid, rejectEndpoint, rejectProof, rejectAuthKey, rejectRevoked,
	rejectReplay, rejectRateLimited, rejectExhausted}

// Kinds of accepted registrations.
const (
	regNew    = "new"    // a node joins
	regRenew  = "renew"  // a known node registers again
	regRotate = "rotate" // a node moves to a new key (ADR-0035)
)

// Outcomes of a map poll.
const (
	pollChanged   = "changed"   // the map changed while the poll waited
	pollTimeout   = "timeout"   // nothing changed within the poll timeout
	pollImmediate = "immediate" // the node's map was out of date already
)

// stats are the server's counters for the metrics (ADR-0049).
type stats struct {
	registered, rejected, polls metrics.CounterVec
	// delivery: from a map change to the response of a poll waiting for it.
	delivery *metrics.Histogram
}

func newStats() stats {
	return stats{delivery: metrics.NewHistogram(.001, .005, .01, .025, .05, .1, .25, .5, 1, 2.5)}
}

// MetricsHandler serves the server's metrics in the Prometheus format
// (ADR-0049). Serve it on its own address, not on the public API port.
func (s *Server) MetricsHandler() http.Handler {
	return metrics.Handler(s.writeMetrics)
}

func (s *Server) writeMetrics(w *metrics.Writer) {
	s.mu.Lock()
	total, online := len(s.nodes), 0
	for id := range s.nodes {
		if s.online[id] {
			online++
		}
	}
	version, r := s.version, s.relay
	s.mu.Unlock()

	w.Family("nimbus_server_nodes", metrics.Gauge, "Registered nodes by state: online nodes are in the map.")
	w.Sample("nimbus_server_nodes", float64(online), "state", "online")
	w.Sample("nimbus_server_nodes", float64(total-online), "state", "offline")
	s.stats.registered.Write(w, "nimbus_server_registrations_total",
		"Accepted registrations by kind: a new node, a known node again, or a key rotation.", "kind", regNew, regRenew, regRotate)
	s.stats.rejected.Write(w, "nimbus_server_registration_rejections_total",
		"Rejected registrations by reason.", "reason", rejectReasons...)
	w.One("nimbus_server_map_version", metrics.Gauge, "Current network map version.", float64(version))
	s.stats.polls.Write(w, "nimbus_server_map_polls_total",
		"Answered map polls by outcome: the map changed while waiting, the poll timed out, or the node was behind already.",
		"result", pollChanged, pollTimeout, pollImmediate)
	s.stats.delivery.Write(w, "nimbus_server_map_delivery_seconds",
		"Time from a map change to the response of each poll that waited for it.")
	if r == nil {
		return // no relay: no relay metrics
	}
	rs := r.Stats()
	w.One("nimbus_server_relay_nodes", metrics.Gauge, "Nodes that sent packets through the relay in the last 75 seconds.", float64(rs.Nodes))
	w.One("nimbus_server_relay_packets_total", metrics.Counter, "Packets forwarded by the relay.", float64(rs.Forwarded))
	w.One("nimbus_server_relay_bytes_total", metrics.Counter, "WireGuard bytes forwarded by the relay, without the relay header.", float64(rs.Bytes))
	w.One("nimbus_server_relay_dropped_packets_total", metrics.Counter, "Packets the relay did not forward: unknown or expired sender or destination, over the sender's --relay-mbps, or a send error.", float64(rs.Dropped))
	w.One("nimbus_server_relay_limited_packets_total", metrics.Counter, "Packets the relay dropped because the sender was over --relay-mbps.", float64(rs.Limited))
}

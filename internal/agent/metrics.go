package agent

import (
	"net/http"
	"time"

	"github.com/keans/nimbus/internal/metrics"
)

// MetricsHandler serves the agent's metrics in the Prometheus format
// (ADR-0049), read from the same state as GET /v1/status.
func (a *Agent) MetricsHandler() http.Handler {
	return metrics.Handler(func(w *metrics.Writer) {
		s, err := a.status()
		if err != nil {
			a.log.Debug("metrics", "err", err)
			w.One("nimbus_agent_up", metrics.Gauge, "Whether the agent could read its WireGuard device.", 0)
			return
		}
		writeAgentMetrics(w, &s, time.Now())
	})
}

func writeAgentMetrics(w *metrics.Writer, s *Status, now time.Time) {
	w.One("nimbus_agent_up", metrics.Gauge, "Whether the agent could read its WireGuard device.", 1)
	w.One("nimbus_agent_map_version", metrics.Gauge, "Version of the last network map applied.", float64(s.MapVersion))

	relayed := 0
	for _, p := range s.Peers {
		if p.Relayed {
			relayed++
		}
	}
	w.Family("nimbus_agent_peers", metrics.Gauge, "Peers by path: direct, or through the server's relay (ADR-0027).")
	w.Sample("nimbus_agent_peers", float64(len(s.Peers)-relayed), "path", "direct")
	w.Sample("nimbus_agent_peers", float64(relayed), "path", "relay")

	w.Family("nimbus_agent_peer_handshake_age_seconds", metrics.Gauge, "Seconds since the last WireGuard handshake with the peer; peers without one are left out.")
	for _, p := range s.Peers {
		if !p.LastHandshake.IsZero() {
			w.Sample("nimbus_agent_peer_handshake_age_seconds", now.Sub(p.LastHandshake).Seconds(), "peer", p.Hostname)
		}
	}
	w.Family("nimbus_agent_peer_receive_bytes_total", metrics.Counter, "Bytes received from the peer.")
	for _, p := range s.Peers {
		w.Sample("nimbus_agent_peer_receive_bytes_total", float64(p.RxBytes), "peer", p.Hostname)
	}
	w.Family("nimbus_agent_peer_transmit_bytes_total", metrics.Counter, "Bytes sent to the peer.")
	for _, p := range s.Peers {
		w.Sample("nimbus_agent_peer_transmit_bytes_total", float64(p.TxBytes), "peer", p.Hostname)
	}
	w.Family("nimbus_agent_peer_relayed", metrics.Gauge, "1 if the peer is reached through the relay, 0 if directly.")
	for _, p := range s.Peers {
		v := 0.0
		if p.Relayed {
			v = 1
		}
		w.Sample("nimbus_agent_peer_relayed", v, "peer", p.Hostname)
	}

	w.One("nimbus_agent_access_rules", metrics.Gauge, "Access rules applied to packets from the tunnel; -1 without an access policy (ADR-0038).", float64(s.AccessRules))
	w.One("nimbus_agent_dropped_packets_total", metrics.Counter, "Packets from the tunnel dropped by the access rules.", float64(s.Dropped))
}

package agent

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/keans/nimbus/internal/metrics"
)

func TestAgentMetrics(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := &Status{MapVersion: 7, AccessRules: 3, Dropped: 12, Peers: []PeerStatus{
		{Hostname: "a", LastHandshake: now.Add(-30 * time.Second), RxBytes: 100, TxBytes: 200},
		{Hostname: "b", Relayed: true, LastHandshake: now.Add(-90 * time.Second)},
		{Hostname: "c"}, // no handshake yet
	}}
	rec := httptest.NewRecorder()
	metrics.Handler(func(w *metrics.Writer) { writeAgentMetrics(w, s, now) }).
		ServeHTTP(rec, httptest.NewRequest("GET", metrics.Path, nil))
	got := rec.Body.String()
	for _, want := range []string{
		"nimbus_agent_up 1",
		"nimbus_agent_map_version 7",
		`nimbus_agent_peers{path="direct"} 2`,
		`nimbus_agent_peers{path="relay"} 1`,
		`nimbus_agent_peer_handshake_age_seconds{peer="a"} 30`,
		`nimbus_agent_peer_handshake_age_seconds{peer="b"} 90`,
		`nimbus_agent_peer_receive_bytes_total{peer="a"} 100`,
		`nimbus_agent_peer_transmit_bytes_total{peer="a"} 200`,
		`nimbus_agent_peer_relayed{peer="b"} 1`,
		"nimbus_agent_access_rules 3",
		"nimbus_agent_dropped_packets_total 12",
	} {
		if !strings.Contains(got, want+"\n") {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, `handshake_age_seconds{peer="c"}`) {
		t.Error("handshake age for a peer without a handshake")
	}
}

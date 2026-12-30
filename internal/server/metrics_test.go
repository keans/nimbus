package server

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func scrapeMetrics(t *testing.T, s *Server) string {
	t.Helper()
	rec := httptest.NewRecorder()
	s.MetricsHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	return rec.Body.String()
}

func TestMetrics(t *testing.T) {
	s, ts, clk := newTestServer(t)
	a, _, _ := register(t, ts.URL, "", "a", clk)
	register(t, ts.URL, "wrong-auth-key-0123456789", "x", clk)
	k, _ := wgtypes.GeneratePrivateKey()
	req := signedReq(t, ts.URL, k, "c", clk.Now())
	post(t, ts.URL, req)
	post(t, ts.URL, req) // replayed
	m0, _ := getMap(t, ts.URL, a.NodeToken, 0)

	done := make(chan struct{})
	go func() {
		getMap(t, ts.URL, a.NodeToken, m0.Version)
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)
	register(t, ts.URL, "", "b", clk)
	<-done

	got := scrapeMetrics(t, s)
	for _, want := range []string{
		`nimbus_server_nodes{state="online"} 3`,
		`nimbus_server_nodes{state="offline"} 0`,
		`nimbus_server_registrations_total{kind="new"} 3`,
		`nimbus_server_registrations_total{kind="renew"} 0`,
		`nimbus_server_registration_rejections_total{reason="auth_key"} 1`,
		`nimbus_server_registration_rejections_total{reason="replay"} 1`,
		`nimbus_server_registration_rejections_total{reason="proof"} 0`,
		`nimbus_server_map_polls_total{result="immediate"} 1`,
		`nimbus_server_map_polls_total{result="changed"} 1`,
		`nimbus_server_map_delivery_seconds_count 1`,
	} {
		if !strings.Contains(got, want+"\n") {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "nimbus_server_relay_") {
		t.Error("relay metrics without a relay")
	}
	s.NewRelay()
	if got := scrapeMetrics(t, s); !strings.Contains(got, "nimbus_server_relay_nodes 0\n") {
		t.Errorf("no relay metrics:\n%s", got)
	}

	s.mu.Lock()
	v := s.version
	s.mu.Unlock()
	if !strings.Contains(got, fmt.Sprintf("nimbus_server_map_version %d\n", v)) {
		t.Errorf("map version %d missing", v)
	}
}

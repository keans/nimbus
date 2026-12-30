package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/server/store"
)

func TestBackupThroughAdminSocket(t *testing.T) {
	s, ts, clk := newTestServer(t, func(c *Config) { c.SelfSignedTLS = true })
	reg, _, _ := register(t, ts.URL, "", "laptop", clk)

	rec := httptest.NewRecorder()
	s.AdminHandler().ServeHTTP(rec, httptest.NewRequest("GET", proto.AdminPathBackup, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("backup: %d", rec.Code)
	}
	path := filepath.Join(t.TempDir(), "backup.db")
	if err := os.WriteFile(path, rec.Body.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	sum, err := store.Inspect(path)
	if err != nil || sum.Nodes != 1 || sum.TLSKey == nil {
		t.Fatalf("backup: %+v, %v", sum, err)
	}

	// Not through the mesh, not even for an admin node: it holds the
	// server's private keys.
	if _, err := s.SetAdmin("laptop", true); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", ts.URL+proto.PathAdmin+proto.AdminPathBackup, nil)
	req.Header.Set("Authorization", "Bearer "+reg.NodeToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("remote backup: %d", resp.StatusCode)
	}
}

// After a restore from an older backup, agents ask for maps newer than
// the server's version; they must get the map at once, not after a poll
// timeout.
func TestMapAnswersAgentAheadOfServer(t *testing.T) {
	s, ts, clk := newTestServer(t, func(c *Config) { c.PollTimeout = 10 * time.Second })
	reg, _, _ := register(t, ts.URL, "", "laptop", clk)
	s.mu.Lock()
	v := s.version
	s.mu.Unlock()
	start := time.Now()
	m, code := getMap(t, ts.URL, reg.NodeToken, v+1000)
	if code != http.StatusOK || m.Version != v {
		t.Fatalf("map: %d, version %d", code, m.Version)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("map took %v", d)
	}
}

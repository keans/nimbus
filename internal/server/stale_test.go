package server

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/keans/nimbus/internal/audit"
)

// A node offline for longer than --remove-after is removed, also when the
// server restarted in between: when it went away is stored (ADR-0057).
func TestRemoveStaleNodes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	const removeAfter = 30 * 24 * time.Hour
	s, ts, clk := newTestServer(t, func(c *Config) { c.Audit, c.RemoveAfter = l, removeAfter })
	a, _, _ := register(t, ts.URL, "", "a", clk)
	b, _, _ := register(t, ts.URL, "", "b", clk)
	gone := clk.Now()

	// b goes silent; a polls on.
	clk.Advance(45 * time.Second)
	getMap(t, ts.URL, a.NodeToken, 0)
	clk.Advance(30 * time.Second)
	s.expire()
	n, err := s.store.GetNode(b.NodeID)
	if err != nil || !n.AwaySince.Equal(gone) {
		t.Fatalf("away since %v, want %v (%v)", n.AwaySince, gone, err)
	}
	if n, _ := s.store.GetNode(a.NodeID); !n.AwaySince.IsZero() {
		t.Fatalf("online node away since %v", n.AwaySince)
	}

	// A restart keeps b offline, with its last-seen time.
	s2, err := New(s.cfg, s.store)
	if err != nil {
		t.Fatal(err)
	}
	var listed bool
	for _, n := range s2.ListNodes() {
		if n.NodeID == b.NodeID {
			listed = true
			if n.Online || !n.LastSeen.Equal(gone) || !n.RemoveAt.Equal(gone.Add(removeAfter)) {
				t.Fatalf("after restart: %+v", n)
			}
		}
	}
	if !listed {
		t.Fatal("b not listed after restart")
	}

	// Not yet, then removed; a, still online, stays.
	clk.Advance(removeAfter - time.Hour)
	s2.removeStale()
	if len(s2.ListNodes()) != 2 {
		t.Fatal("removed too early")
	}
	clk.Advance(2 * time.Hour)
	s2.mu.Lock()
	s2.touchLocked(a.NodeID) // a's poll; the expiry would otherwise take it too
	s2.mu.Unlock()
	s2.removeStale()
	nodes := s2.ListNodes()
	if len(nodes) != 1 || nodes[0].NodeID != a.NodeID {
		t.Fatalf("after removal: %+v", nodes)
	}
	if _, err := s2.store.GetNode(b.NodeID); err == nil {
		t.Fatal("b still stored")
	}

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var last audit.Entry
	for sc := bufio.NewScanner(f); sc.Scan(); {
		json.Unmarshal(sc.Bytes(), &last)
	}
	if last.Action != "nodes.remove" || last.Actor.Type != audit.ActorServer || last.Target != b.NodeID || last.Result != audit.ResultOK {
		t.Fatalf("audit entry %+v", last)
	}
}

// A node that comes back is no longer away, in the store too.
func TestReturningNodeIsNotAway(t *testing.T) {
	s, ts, clk := newTestServer(t)
	a, _, _ := register(t, ts.URL, "", "a", clk)
	clk.Advance(2 * time.Minute)
	s.expire()
	if n, _ := s.store.GetNode(a.NodeID); n.AwaySince.IsZero() {
		t.Fatal("not marked away")
	}
	getMap(t, ts.URL, a.NodeToken, 0)
	if n, _ := s.store.GetNode(a.NodeID); !n.AwaySince.IsZero() {
		t.Fatalf("still away since %v after polling", n.AwaySince)
	}
}

func TestRemoveAfterMustExceedOfflineAfter(t *testing.T) {
	cfg := testConfig(&clock{t: time.Now()})
	cfg.RemoveAfter = cfg.OfflineAfter
	if _, err := New(cfg, nil); err == nil {
		t.Fatal("accepted --remove-after not longer than --offline-after")
	}
}

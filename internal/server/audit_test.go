package server

import (
	"bufio"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keans/nimbus/internal/audit"
	"github.com/keans/nimbus/internal/proto"
)

func auditEntries(t *testing.T, path string) []audit.Entry {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []audit.Entry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e audit.Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

// Admin actions go to the audit log with actor, target and result; reads
// do not (ADR-0051).
func TestAuditLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s, ts, clk := newTestServer(t, func(c *Config) { c.Audit = l })
	reg, _, _ := register(t, ts.URL, "", "laptop", clk)
	h := s.AdminHandler()

	var created proto.AdminCreateAuthKeyResponse
	adminDo(t, h, "POST", proto.AdminPathAuthKeys, proto.AdminCreateAuthKeyRequest{Reusable: true,
		AuthKeyGrants: proto.AuthKeyGrants{Tags: []string{"server"}}}, &created)
	adminDo(t, h, "GET", proto.AdminPathNodes, nil, nil)
	adminDo(t, h, "POST", proto.AdminPathTags, proto.AdminTagsRequest{Node: "laptop", Tags: []string{"dev"}}, nil)
	adminDo(t, h, "POST", proto.AdminPathACL, proto.AdminPolicy{Policy: &proto.Policy{Rules: []proto.Rule{{From: []string{"*"}, To: []string{"*"}}}}}, nil)
	adminDo(t, h, "POST", proto.AdminPathACL, proto.AdminPolicy{}, nil)
	adminDo(t, h, "POST", proto.AdminPathRemove, proto.AdminRemoveRequest{Node: "nosuch"}, nil)

	// An admin node: denied without rights, recorded with its identity.
	remote := func(path string, body string) int {
		req, _ := http.NewRequest("POST", ts.URL+proto.PathAdmin+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+reg.NodeToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := remote(proto.AdminPathAuthKeyRevoke, `{"id":"`+created.ID+`"}`); code != http.StatusForbidden {
		t.Fatalf("revoke without admin rights: %d", code)
	}
	adminDo(t, h, "POST", proto.AdminPathAdmin, proto.AdminRoleRequest{Node: "laptop", Admin: true}, nil)
	if code := remote(proto.AdminPathAuthKeyRevoke, `{"id":"`+created.ID+`"}`); code != http.StatusOK {
		t.Fatalf("revoke as admin node: %d", code)
	}

	got := auditEntries(t, path)
	want := []struct{ actor, action, target, result string }{
		{audit.ActorSocket, "authkeys.create", created.ID, audit.ResultOK},
		{audit.ActorSocket, "nodes.tags", "laptop", audit.ResultOK},
		{audit.ActorSocket, "acl.set", "", audit.ResultOK},
		{audit.ActorSocket, "acl.clear", "", audit.ResultOK},
		{audit.ActorSocket, "nodes.remove", "nosuch", audit.ResultError},
		{audit.ActorNode, "authkeys.revoke", "", audit.ResultDenied},
		{audit.ActorSocket, "nodes.admin", "laptop", audit.ResultOK},
		{audit.ActorNode, "authkeys.revoke", created.ID, audit.ResultOK},
	}
	if len(got) != len(want) {
		t.Fatalf("%d entries, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		g := got[i]
		if g.Actor.Type != w.actor || g.Action != w.action || g.Target != w.target || g.Result != w.result {
			t.Errorf("entry %d: %+v, want %+v", i, g, w)
		}
	}
	if g := got[0].Details["grants"]; g == nil {
		t.Errorf("auth key grants not recorded: %+v", got[0].Details)
	}
	if got[1].Details["hostname"] != "laptop" || got[1].Details["node_id"] != reg.NodeID {
		t.Errorf("node not named: %+v", got[1].Details)
	}
	if got[2].Details["rules"] != float64(1) || got[2].Details["sha256"] == nil {
		t.Errorf("policy not identified: %+v", got[2].Details)
	}
	if a := got[7].Actor; a.NodeID != reg.NodeID || a.Hostname != "laptop" || a.Client == "" {
		t.Errorf("admin node not identified: %+v", a)
	}
	for _, e := range got {
		if b, _ := json.Marshal(e); created.Key != "" && strings.Contains(string(b), created.Key) {
			t.Fatalf("auth key in the audit log: %s", b)
		}
	}
}

package server

import (
	"net/http"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/keans/nimbus/internal/proto"
)

func TestAccessPolicy(t *testing.T) {
	s, ts, clk := newTestServer(t)
	admin := s.AdminHandler()
	lan := netip.MustParsePrefix("192.168.1.0/24")
	join := func(host string, mod func(*proto.RegisterRequest)) proto.RegisterResponse {
		k, _ := wgtypes.GeneratePrivateKey()
		req := signedReq(t, ts.URL, k, host, clk.Now())
		if mod != nil {
			mod(&req)
			resign(t, ts.URL, k, &req)
		}
		r, code := post(t, ts.URL, req)
		if code != http.StatusOK {
			t.Fatalf("register %s: %d", host, code)
		}
		return r
	}
	laptop := join("laptop", nil)
	web := join("web", func(r *proto.RegisterRequest) { r.AdvertiseExit = true })
	db := join("db", func(r *proto.RegisterRequest) { r.AdvertiseRoutes = []netip.Prefix{lan} })
	other := join("other", nil)
	s.ApproveExit("web", true)
	s.ApproveRoutes("db", nil, true)
	s.SetTags("laptop", []string{"admin"})
	s.SetTags("web", []string{"web"})
	s.SetTags("db", []string{"db"})

	policy := &proto.Policy{Rules: []proto.Rule{
		{From: []string{"tag:admin"}, To: []string{"*"}},
		{From: []string{"tag:web"}, To: []string{"tag:db"}, Ports: []string{"tcp:5432"}},
		{From: []string{"laptop"}, To: []string{"192.168.1.0/28", "exit:web"}},
	}}
	if code := adminDo(t, admin, "POST", proto.AdminPathACL, proto.AdminPolicy{Policy: &proto.Policy{Rules: []proto.Rule{
		{From: []string{"nobody"}, To: []string{"*"}}}}}, nil); code != http.StatusBadRequest {
		t.Fatalf("policy with an unknown host name: %d", code)
	}
	var set proto.AdminPolicy
	if code := adminDo(t, admin, "POST", proto.AdminPathACL, proto.AdminPolicy{Policy: policy}, &set); code != http.StatusOK {
		t.Fatalf("set policy: %d", code)
	}
	if set.Bindings["laptop"] != laptop.NodeID || set.Bindings["web"] != web.NodeID {
		t.Fatalf("bindings %v", set.Bindings)
	}

	peers := func(r proto.RegisterResponse) (map[string]proto.Peer, *proto.Filter) {
		m, code := getMap(t, ts.URL, r.NodeToken, 0)
		if code != http.StatusOK {
			t.Fatalf("map: %d", code)
		}
		out := map[string]proto.Peer{}
		for _, p := range m.Peers {
			out[p.Hostname] = p
		}
		return out, m.Filter
	}
	names := func(m map[string]proto.Peer) []string {
		var out []string
		for h := range m {
			out = append(out, h)
		}
		slices.Sort(out)
		return out
	}
	lp, lf := peers(laptop)
	if got := names(lp); !slices.Equal(got, []string{"db", "other", "web"}) {
		t.Fatalf("laptop sees %v", got)
	}
	if !slices.Equal(lp["db"].Routes, []netip.Prefix{lan}) || !lp["web"].ExitNode {
		t.Fatalf("laptop: db routes %v, web exit %v", lp["db"].Routes, lp["web"].ExitNode)
	}
	if lf == nil || len(lf.Rules) != 0 {
		t.Fatalf("laptop's filter: nobody may reach it: %+v", lf)
	}
	wp, wf := peers(web)
	if got := names(wp); !slices.Equal(got, []string{"db", "laptop"}) {
		t.Fatalf("web sees %v", got)
	}
	if len(wp["db"].Routes) != 0 {
		t.Fatalf("web may not use db's subnet: %v", wp["db"].Routes)
	}
	if !slices.ContainsFunc(wf.Rules, func(r proto.FilterRule) bool { return r.Internet }) {
		t.Fatalf("exit node web has no internet rule: %+v", wf)
	}
	dp, df := peers(db)
	if got := names(dp); !slices.Equal(got, []string{"laptop", "web"}) || dp["web"].ExitNode {
		t.Fatalf("db sees %v (web exit %v)", got, dp["web"].ExitNode)
	}
	if !slices.ContainsFunc(df.Rules, func(r proto.FilterRule) bool {
		return slices.Contains(r.Dst, netip.MustParsePrefix("192.168.1.0/28"))
	}) {
		t.Fatalf("db's filter lacks the narrowed subnet rule: %+v", df)
	}
	if op, _ := peers(other); len(op) != 1 || op["laptop"].Hostname == "" {
		t.Fatalf("other sees %v, want only laptop, which may reach it", names(op))
	}

	test := func(from, to, port string, want bool) {
		t.Helper()
		var res proto.AdminACLTestResponse
		if code := adminDo(t, admin, "POST", proto.AdminPathACLTest, proto.AdminACLTestRequest{From: from, To: to, Port: port}, &res); code != http.StatusOK {
			t.Fatalf("test %s -> %s: %d", from, to, code)
		}
		if res.Allowed != want {
			t.Errorf("%s -> %s %s: %v (%s), want %v", from, to, port, res.Allowed, res.Reason, want)
		}
	}
	test("laptop", "db", "tcp:22", true)
	test("web", "db", "tcp:5432", true)
	test("web", "db", "tcp:22", false)
	test("web", db.OverlayIP.String(), "tcp:5432", true)
	test("laptop", "192.168.1.5", "", true)
	test("laptop", "192.168.1.200", "", false)
	test("laptop", "exit:web", "", true)
	test("db", "exit", "", false)

	// A node that takes a bound name later does not inherit its rules.
	s.RemoveNode("laptop", false)
	clk.Advance(time.Second)
	impostor := join("laptop", nil)
	if ip, _ := peers(impostor); len(ip) != 0 {
		t.Fatalf("new node named laptop sees %v", names(ip))
	}
	test("laptop", "exit:web", "", false)

	if code := adminDo(t, admin, "POST", proto.AdminPathACL, proto.AdminPolicy{}, nil); code != http.StatusOK {
		t.Fatalf("clear: %d", code)
	}
	if p, f := peers(other); f != nil || len(p) != 3 {
		t.Fatalf("after clearing: filter %v, peers %v", f, names(p))
	}
}

func TestTagsValidated(t *testing.T) {
	s, ts, clk := newTestServer(t)
	register(t, ts.URL, "", "n", clk)
	if _, err := s.SetTags("n", []string{"Bad Tag"}); err == nil {
		t.Fatal("invalid tag accepted")
	}
	n, err := s.SetTags("n", []string{"tag:web", "db", "web"})
	if err != nil || !slices.Equal(n.Tags, []string{"db", "web"}) {
		t.Fatalf("tags %v, %v", n.Tags, err)
	}
}

func TestAuthKeyGrants(t *testing.T) {
	s, ts, clk := newTestServer(t)
	lan, other := netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("10.9.0.0/16")
	if _, _, err := s.CreateAuthKey(proto.AdminCreateAuthKeyRequest{AuthKeyGrants: proto.AuthKeyGrants{Tags: []string{"Bad Tag"}}}); err == nil {
		t.Fatal("invalid tag accepted")
	}
	if _, _, err := s.CreateAuthKey(proto.AdminCreateAuthKeyRequest{AuthKeyGrants: proto.AuthKeyGrants{
		ApproveRoutes: []netip.Prefix{lan}, ApproveAllRoutes: true}}); err == nil {
		t.Fatal("all and a list accepted")
	}
	_, key, err := s.CreateAuthKey(proto.AdminCreateAuthKeyRequest{Reusable: true, AuthKeyGrants: proto.AuthKeyGrants{
		Tags: []string{"tag:router", "lab"}, ApproveExit: true, ApproveRoutes: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}}})
	if err != nil {
		t.Fatal(err)
	}
	k, _ := wgtypes.GeneratePrivateKey()
	req := signedReq(t, ts.URL, k, "router", clk.Now())
	req.AuthKey, req.AdvertiseExit, req.AdvertiseRoutes = key, true, []netip.Prefix{lan, other}
	resign(t, ts.URL, k, &req)
	if _, code := post(t, ts.URL, req); code != http.StatusOK {
		t.Fatalf("register: %d", code)
	}
	var nodes []proto.AdminNode
	adminDo(t, s.AdminHandler(), "GET", proto.AdminPathNodes, nil, &nodes)
	n := nodes[slices.IndexFunc(nodes, func(n proto.AdminNode) bool { return n.Hostname == "router" })]
	if !slices.Equal(n.Tags, []string{"lab", "router"}) || !n.ExitApproved || !slices.Equal(n.ApprovedRoutes, []netip.Prefix{lan}) {
		t.Fatalf("granted: tags %v, exit %v, routes %v (want lab,router / true / %v only)", n.Tags, n.ExitApproved, n.ApprovedRoutes, lan)
	}
	// A plain key grants nothing.
	k2, _ := wgtypes.GeneratePrivateKey()
	req2 := signedReq(t, ts.URL, k2, "plain", clk.Now())
	req2.AdvertiseExit = true
	resign(t, ts.URL, k2, &req2)
	post(t, ts.URL, req2)
	adminDo(t, s.AdminHandler(), "GET", proto.AdminPathNodes, nil, &nodes)
	p := nodes[slices.IndexFunc(nodes, func(n proto.AdminNode) bool { return n.Hostname == "plain" })]
	if len(p.Tags) != 0 || p.ExitApproved {
		t.Fatalf("plain key granted %v, %v", p.Tags, p.ExitApproved)
	}
}

func TestSubnetSources(t *testing.T) {
	s, ts, clk := newTestServer(t)
	lan := netip.MustParsePrefix("192.168.1.0/24")
	join := func(host string, routes ...netip.Prefix) proto.RegisterResponse {
		k, _ := wgtypes.GeneratePrivateKey()
		req := signedReq(t, ts.URL, k, host, clk.Now())
		req.AdvertiseRoutes = routes
		resign(t, ts.URL, k, &req)
		r, code := post(t, ts.URL, req)
		if code != http.StatusOK {
			t.Fatalf("register %s: %d", host, code)
		}
		return r
	}
	router := join("router", lan)
	web := join("web")
	other := join("other")
	s.ApproveRoutes("router", nil, true)
	s.SetTags("web", []string{"web"})
	if _, err := s.SetPolicy(&proto.Policy{Rules: []proto.Rule{
		{From: []string{"192.168.1.0/28"}, To: []string{"tag:web"}, Ports: []string{"tcp:443"}},
	}}); err != nil {
		t.Fatal(err)
	}
	mapOf := func(r proto.RegisterResponse) proto.NetworkMap {
		m, code := getMap(t, ts.URL, r.NodeToken, 0)
		if code != http.StatusOK {
			t.Fatalf("map: %d", code)
		}
		return m
	}
	// web accepts the /28 from the router and answers through it.
	wm := mapOf(web)
	if len(wm.Peers) != 1 || wm.Peers[0].Hostname != "router" || !slices.Equal(wm.Peers[0].Routes, []netip.Prefix{netip.MustParsePrefix("192.168.1.0/28")}) {
		t.Fatalf("web's peers: %+v", wm.Peers)
	}
	if !slices.ContainsFunc(wm.Filter.Rules, func(r proto.FilterRule) bool {
		return slices.Contains(r.Src, netip.MustParsePrefix("192.168.1.0/28")) && slices.Contains(r.Dst, netip.PrefixFrom(web.OverlayIP, 32))
	}) {
		t.Fatalf("web's filter lacks the subnet source: %+v", wm.Filter)
	}
	// The router sees web, but may not use its own subnet route to reach
	// nothing else; other sees nobody.
	rm := mapOf(router)
	if len(rm.Peers) != 1 || rm.Peers[0].Hostname != "web" {
		t.Fatalf("router's peers: %+v", rm.Peers)
	}
	if om := mapOf(other); len(om.Peers) != 0 {
		t.Fatalf("other sees %+v", om.Peers)
	}
	test := func(from, to, port string, want bool) {
		t.Helper()
		res, err := s.TestAccess(proto.AdminACLTestRequest{From: from, To: to, Port: port})
		if err != nil || res.Allowed != want {
			t.Errorf("%s -> %s %s: %+v, %v", from, to, port, res, err)
		}
	}
	test("192.168.1.5", "web", "tcp:443", true)
	test("192.168.1.20", "web", "tcp:443", false)
	test("192.168.1.5", "web", "tcp:22", false)
	test("router", "web", "tcp:443", false) // the router itself is not in the /28
}

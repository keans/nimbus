package cli

import (
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/keans/nimbus/internal/agent"
	"github.com/keans/nimbus/internal/doctor"
	"github.com/keans/nimbus/internal/proto"
)

func TestBytes(t *testing.T) {
	for n, want := range map[uint64]string{
		0: "0 B", 1023: "1023 B", 1024: "1.0 KiB", 1536: "1.5 KiB",
		1 << 20: "1.0 MiB", 5 << 30: "5.0 GiB", 1 << 60: "1.0 EiB",
	} {
		if got := bytes(n); got != want {
			t.Errorf("bytes(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestAgo(t *testing.T) {
	if got := ago(time.Time{}); got != "never" {
		t.Errorf("zero time: %q", got)
	}
	if got := span(26 * time.Hour); got != "26h0m" {
		t.Fatalf("span of a day: %q", got)
	}
	if got := span(30*24*time.Hour + time.Hour); got != "30d" {
		t.Fatalf("span of a month: %q", got)
	}
	now := time.Now()
	for _, c := range []struct {
		n    proto.AdminNode
		want string
	}{
		{proto.AdminNode{Online: true, LastSeen: now}, "online"},
		{proto.AdminNode{}, "offline"},
		{proto.AdminNode{LastSeen: now.Add(-3 * 24 * time.Hour)}, "offline 3d"},
		{proto.AdminNode{LastSeen: now.Add(-3 * 24 * time.Hour), RemoveAt: now.Add(27 * 24 * time.Hour)}, "offline 3d, removed in 27d"},
		{proto.AdminNode{LastSeen: now.Add(-31 * 24 * time.Hour), RemoveAt: now.Add(-time.Minute)}, "offline 31d, removed soon"},
	} {
		if got := nodeState(c.n, now); got != c.want {
			t.Errorf("nodeState(%+v) = %q, want %q", c.n, got, c.want)
		}
	}
	if got := ago(time.Now().Add(-90 * time.Second)); got != "1m30s ago" {
		t.Errorf("90s: %q", got)
	}
}

func TestExpiry(t *testing.T) {
	if got := expiry(time.Time{}); got != "never" {
		t.Errorf("zero time: %q", got)
	}
	ts := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	if got, err := time.Parse(time.RFC3339, expiry(ts)); err != nil || !got.Equal(ts) {
		t.Errorf("expiry %q, %v", expiry(ts), err)
	}
}

func TestKeyKindAndCount(t *testing.T) {
	if keyKind(true) != "reusable" || keyKind(false) != "single-use" {
		t.Error("keyKind")
	}
	if count(0) != "no" || count(3) != "3" {
		t.Error("count")
	}
}

func TestExitState(t *testing.T) {
	for _, c := range []struct {
		offer, approved bool
		want            string
	}{{false, false, "-"}, {true, false, "offered"}, {false, true, "approved"}, {true, true, "yes"}} {
		if got := exitState(proto.AdminNode{AdvertiseExit: c.offer, ExitApproved: c.approved}); got != c.want {
			t.Errorf("offer %v approved %v: %q, want %q", c.offer, c.approved, got, c.want)
		}
	}
}

func TestRouteListings(t *testing.T) {
	a, b := netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("10.0.0.0/8")
	if got := routeState(proto.AdminNode{}); got != "-" {
		t.Errorf("no routes: %q", got)
	}
	n := proto.AdminNode{AdvertisedRoutes: []netip.Prefix{a, b}, ApprovedRoutes: []netip.Prefix{b}}
	if got, want := routeState(n), "192.168.1.0/24 (pending), 10.0.0.0/8"; got != want {
		t.Errorf("routeState %q, want %q", got, want)
	}
	if got := prefixes(nil); got != "none" {
		t.Errorf("no prefixes: %q", got)
	}
	if got := prefixes([]netip.Prefix{a, b}); got != "192.168.1.0/24, 10.0.0.0/8" {
		t.Errorf("prefixes %q", got)
	}
}

func TestTagAndGrantLists(t *testing.T) {
	if got := tagList(nil); got != "-" {
		t.Errorf("no tags: %q", got)
	}
	// Tags come from the server; control characters are not printed.
	if got := tagList([]string{"web", "d\x1bb"}); got != "tag:web,tag:d?b" {
		t.Errorf("tagList %q", got)
	}
	for _, c := range []struct {
		g    proto.AuthKeyGrants
		want string
	}{
		{proto.AuthKeyGrants{}, "-"},
		{proto.AuthKeyGrants{ApproveExit: true}, "exit"},
		{proto.AuthKeyGrants{Tags: []string{"ci"}, ApproveAllRoutes: true,
			ApproveRoutes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}, "tag:ci routes:all"},
		{proto.AuthKeyGrants{Tags: []string{"a", "b"}, ApproveExit: true,
			ApproveRoutes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8")}},
			"tag:a,tag:b exit routes:10.0.0.0/8,fd00::/8"},
	} {
		if got := grantList(c.g); got != c.want {
			t.Errorf("grantList(%+v) = %q, want %q", c.g, got, c.want)
		}
	}
}

func TestPrintChecks(t *testing.T) {
	var buf strings.Builder
	printChecks(&buf, []doctor.Check{
		{Name: "tun", Status: doctor.OK, Detail: "fine", Hint: "not shown"},
		{Name: "server", Status: doctor.Fail, Detail: "unreachable", Hint: "start it"},
		{Name: "names", Status: doctor.Warn, Detail: "no resolver"},
	})
	out := buf.String()
	if strings.Contains(out, "not shown") {
		t.Error("hint printed for a passing check")
	}
	if !strings.Contains(out, "→ start it") {
		t.Error("hint missing for a failing check")
	}
	if !strings.HasSuffix(out, "\n1 problems, 1 warnings\n") {
		t.Errorf("summary line: %q", out)
	}
	buf.Reset()
	printChecks(&buf, []doctor.Check{{Name: "tun", Status: doctor.OK}})
	if !strings.HasSuffix(buf.String(), "no problems, no warnings\n") {
		t.Errorf("clean summary: %q", buf.String())
	}
}

// serveUnix serves h on a new unix socket at path until the test ends.
func serveUnix(t *testing.T, path string, h http.Handler) {
	t.Helper()
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
}

// shortTempDir is a temporary directory with a path short enough for unix
// sockets, which t.TempDir is not on macOS.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "nb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// serveSocket answers every request on a new unix socket at path with
// the request's path as JSON, and returns a function reporting how many
// requests it has served.
func serveSocket(t *testing.T, path string) func() int {
	t.Helper()
	var mu sync.Mutex
	seen := 0
	serveUnix(t, path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen++
		mu.Unlock()
		if r.URL.Path == "/fail" || r.URL.Path == agent.PathAdmin+"/fail" {
			w.WriteHeader(http.StatusForbidden)
			json.NewEncoder(w).Encode(map[string]string{"error": "not an admin node"})
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"path": r.URL.Path})
	}))
	return func() int {
		mu.Lock()
		defer mu.Unlock()
		return seen
	}
}

func TestAdminCallRouting(t *testing.T) {
	dir := shortTempDir(t)
	adminSock := filepath.Join(dir, "admin.sock")
	f := adminFlags{AdminSocket: adminSock, StateDir: dir}

	// Neither socket: a clear error naming both.
	if err := f.call(http.MethodGet, proto.AdminPathNodes, nil, nil); err == nil ||
		!strings.Contains(err.Error(), adminSock) || !strings.Contains(err.Error(), agent.SocketName) {
		t.Fatalf("no sockets: %v", err)
	}

	// Only the agent: requests go through it, under its admin prefix.
	agentSeen := serveSocket(t, filepath.Join(dir, agent.SocketName))
	var out map[string]string
	if err := f.call(http.MethodGet, proto.AdminPathNodes, nil, &out); err != nil {
		t.Fatal(err)
	}
	if out["path"] != agent.PathAdmin+proto.AdminPathNodes {
		t.Fatalf("through the agent: path %q", out["path"])
	}

	// With the server's socket present, it is used directly...
	adminSeen := serveSocket(t, adminSock)
	if err := f.call(http.MethodPost, proto.AdminPathNodes, map[string]int{"x": 1}, &out); err != nil {
		t.Fatal(err)
	}
	if out["path"] != proto.AdminPathNodes || adminSeen() != 1 {
		t.Fatalf("direct: path %q, admin socket served %d", out["path"], adminSeen())
	}
	// ...unless --remote asks for the agent.
	f.Remote = true
	if err := f.call(http.MethodGet, proto.AdminPathNodes, nil, nil); err != nil {
		t.Fatal(err)
	}
	if agentSeen() != 2 || adminSeen() != 1 {
		t.Fatalf("--remote: agent served %d, admin socket %d", agentSeen(), adminSeen())
	}

	// The server's error message reaches the user.
	if err := f.call(http.MethodGet, "/fail", nil, nil); err == nil || err.Error() != "not an admin node" {
		t.Fatalf("error: %v", err)
	}
}

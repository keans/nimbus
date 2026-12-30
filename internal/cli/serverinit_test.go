package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/keans/nimbus/internal/proto"
)

func TestServerFlagDefaultsMatchKong(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty.yaml")
	os.WriteFile(empty, []byte("{}\n"), 0o600)
	for _, e := range os.Environ() {
		if strings.HasPrefix(e, "NIMBUS_") {
			t.Skip("NIMBUS_* variables set")
		}
	}
	want := parse(t, empty, "server").Server.Serve.serverFlags
	got, err := flagDefaults[serverFlags]()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("defaults\n got %+v\nwant %+v", got, want)
	}
}

func TestServerConfigCoversServerFlags(t *testing.T) {
	ft := reflect.TypeOf(serverFlags{})
	for i := range ft.NumField() {
		if _, ok := reflect.TypeOf(ServerConfig{}).FieldByName(ft.Field(i).Name); !ok {
			t.Errorf("server flag %s has no ServerConfig field", ft.Field(i).Name)
		}
	}
}

func TestGuessURL(t *testing.T) {
	public := func() (netip.Addr, error) { return netip.MustParseAddr("203.0.113.7"), nil }
	lan := func() (netip.Addr, error) { return netip.MustParseAddr("192.168.1.20"), nil }
	v6 := func() (netip.Addr, error) { return netip.MustParseAddr("2001:db8::7"), nil }
	none := func() (netip.Addr, error) { return netip.Addr{}, errors.New("no route") }
	for _, c := range []struct {
		listen   string
		insecure bool
		out      func() (netip.Addr, error)
		want     string
		private  bool
	}{
		{":8443", false, public, "https://203.0.113.7:8443", false},
		{":8443", false, lan, "https://192.168.1.20:8443", true},
		{"[::]:9443", false, v6, "https://[2001:db8::7]:9443", false},
		{"198.51.100.4:443", false, lan, "https://198.51.100.4:443", false},
		{"coord.example:8443", true, lan, "http://coord.example:8443", false},
	} {
		got, private := guessURL(c.listen, c.insecure, "nimbus", c.out, fakeResolver{})
		if got != c.want || private != c.private {
			t.Errorf("%s: %s (private %v), want %s (%v)", c.listen, got, private, c.want, c.private)
		}
	}
	if got, private := guessURL(":8443", false, "nimbus", none, fakeResolver{}); got != "https://nimbus:8443" || !private {
		t.Errorf("without a route: %s, %v", got, private)
	}
	named := fakeResolver{
		forward: map[string][]netip.Addr{"coord.example.com": {netip.MustParseAddr("203.0.113.7")}},
		reverse: map[string][]string{"203.0.113.7": {"coord.example.com."}},
	}
	if got, private := guessURL(":8443", false, "nimbus", public, named); got != "https://coord.example.com:8443" || private {
		t.Errorf("with a name: %s, %v", got, private)
	}
}

// fakeResolver answers from maps: names to addresses, addresses to names.
type fakeResolver struct {
	forward map[string][]netip.Addr
	reverse map[string][]string
}

func (r fakeResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	if n, ok := r.reverse[addr]; ok {
		return n, nil
	}
	return nil, errors.New("no PTR")
}

func (r fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := r.forward[host]; ok {
		return a, nil
	}
	return nil, errors.New("no such host")
}

func TestNameFor(t *testing.T) {
	ip := netip.MustParseAddr("159.69.144.16")
	other := netip.MustParseAddr("198.51.100.9")
	r := fakeResolver{
		forward: map[string][]netip.Addr{
			"coord.example.com":                           {other, ip},
			"stale.example.com":                           {other},
			"static.16.144.69.159.clients.your-server.de": {ip},
			"mesh.example.org":                            {ip},
		},
		reverse: map[string][]string{
			"159.69.144.16": {"static.16.144.69.159.clients.your-server.de."},
		},
	}
	for _, c := range []struct {
		hostname string
		r        fakeResolver
		private  bool
		want     string
	}{
		{"coord.example.com", r, false, "coord.example.com"},  // the host's own name
		{"coord.example.com.", r, false, "coord.example.com"}, // trailing dot
		{"coord.example.com", r, true, "coord.example.com"},   // also for a private address
		{"nimbus", r, false, ""},                              // not qualified; the PTR is generated
		{"stale.example.com", r, false, ""},                   // resolves elsewhere
		{"nimbus", fakeResolver{forward: r.forward, reverse: map[string][]string{
			"159.69.144.16": {"mesh.example.org."}}}, false, "mesh.example.org"}, // a PTR someone chose
		{"nimbus", fakeResolver{forward: r.forward, reverse: map[string][]string{
			"159.69.144.16": {"mesh.example.org."}}}, true, ""}, // no PTR lookup for a private address
		{"nimbus", fakeResolver{forward: r.forward, reverse: map[string][]string{
			"159.69.144.16": {"stale.example.com."}}}, false, ""}, // a PTR that does not resolve back
	} {
		if got := nameFor(context.Background(), c.r, c.hostname, ip, c.private); got != c.want {
			t.Errorf("hostname %q, private %v: %q, want %q", c.hostname, c.private, got, c.want)
		}
	}
}

func TestGeneratedName(t *testing.T) {
	v4 := netip.MustParseAddr("10.0.12.7")
	v6 := netip.MustParseAddr("2a01:4f8:c17:1234::5ab")
	for _, c := range []struct {
		name string
		ip   netip.Addr
		want bool
	}{
		{"ip-10-0-12-7.eu-central-1.compute.internal", v4, true},
		{"7.12.0.10.in-addr.example.net", v4, true},
		{"10-0-12-7.dsl.example", v4, true},
		{"coord.example.com", v4, false},
		{"host-10-0-12.example", v4, false},
		{"static.5ab.example.de", v6, true},
		{"2a01-4f8-c17-1234--5ab.example", v6, true},
		{"coord.example.com", v6, false},
	} {
		if got := generatedName(c.name, c.ip); got != c.want {
			t.Errorf("%s for %s: %v, want %v", c.name, c.ip, got, c.want)
		}
	}
}

func newInit(t *testing.T) *ServerInitCmd {
	t.Helper()
	def, err := flagDefaults[serverFlags]()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	def.DB = filepath.Join(dir, "server.db")
	def.AdminSocket = filepath.Join(dir, "admin.sock")
	return &ServerInitCmd{serverFlags: def, ConfigFile: filepath.Join(dir, "etc", "server.yaml"), NoService: true,
		in: strings.NewReader(""), out: &strings.Builder{}}
}

func TestServerInitWritesConfig(t *testing.T) {
	c := newInit(t)
	c.URL = "https://coord.example:8443/"
	c.CIDR6 = "fd7a:1b2c:3d4e::/64"
	c.PollTimeout = 10 * time.Second
	if err := c.Run(nil); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(c.ConfigFile)
	for _, absent := range []string{"offline-after", "stun-listen", "max-conns", "dns-domain"} {
		if strings.Contains(string(raw), absent) {
			t.Errorf("default %s written:\n%s", absent, raw)
		}
	}
	// 'server run --config' reads back what init was given.
	run := parse(t, c.ConfigFile, "server", "run").Server.Serve
	if run.URL != "https://coord.example:8443" || run.DB != c.DB || run.CIDR6 != c.CIDR6 ||
		run.PollTimeout != 10*time.Second || run.Listen != ":8443" || run.OfflineAfter != 90*time.Second {
		t.Fatalf("read back %+v\n%s", run.serverFlags, raw)
	}
	if !strings.Contains(c.out.(*strings.Builder).String(), "nimbus server run --config "+c.ConfigFile) {
		t.Errorf("output:\n%s", c.out)
	}

	again := newInit(t)
	again.ConfigFile, again.URL = c.ConfigFile, "https://coord.example:8443"
	if err := again.Run(nil); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("existing config overwritten: %v", err)
	}
	again.Force = true
	if err := again.Run(nil); err != nil {
		t.Fatal(err)
	}
}

func TestServerInitURL(t *testing.T) {
	c := newInit(t)
	if err := c.Run(nil); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("without --url, --yes or a terminal: %v", err)
	}
	c.Yes = true
	if err := c.Run(nil); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(c.ConfigFile)
	if !strings.Contains(string(raw), "url: https://") {
		t.Fatalf("no guessed url:\n%s", raw)
	}

	bad := newInit(t)
	bad.URL = "http://coord.example:8443"
	if err := bad.Run(nil); err == nil {
		t.Fatal("http URL with TLS accepted")
	}
	if _, err := os.Stat(bad.ConfigFile); err == nil {
		t.Fatal("config written despite a bad flag")
	}
}

func TestServerSubcommands(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty.yaml")
	os.WriteFile(empty, []byte("{}\n"), 0o600)
	c := parse(t, empty, "server", "init", "--no-service", "--url=https://a:1", "--cidr=10.9.0.0/16")
	if c.Server.Init.URL != "https://a:1" || c.Server.Init.CIDR != "10.9.0.0/16" || !c.Server.Init.NoService ||
		c.Server.Init.ConfigFile != DefaultServerConfig {
		t.Fatalf("init flags %+v", c.Server.Init)
	}
}

// Empty values that turn something off survive the config file.
func TestServerInitKeepsEmptyValues(t *testing.T) {
	c := newInit(t)
	c.URL = "https://coord.example:8443"
	c.STUNListen, c.DNSDomain = "", ""
	if err := c.Run(nil); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(c.ConfigFile)
	run := parse(t, c.ConfigFile, "server", "run").Server.Serve
	if run.STUNListen != "" || run.DNSDomain != "" {
		t.Fatalf("read back stun-listen %q, dns-domain %q\n%s", run.STUNListen, run.DNSDomain, raw)
	}
	// A missing key still means the default.
	if run.AdminSocket != DefaultAdminSocket && run.AdminSocket != c.AdminSocket {
		t.Fatalf("admin-socket %q\n%s", run.AdminSocket, raw)
	}
}

// With its own user the server keeps its files out of the agent's state
// directory (ADR-0058).
func TestServerInitOwnPaths(t *testing.T) {
	c := &ServerInitCmd{User: "nimbus"}
	c.DB, c.AdminSocket = DefaultServerDB, DefaultAdminSocket
	if _, err := os.Stat(DefaultServerDB); err == nil {
		t.Skip("a server database exists on this host")
	}
	if err := c.ownPaths(); err != nil {
		t.Fatal(err)
	}
	if c.DB != ServerStateDir+"/server.db" || c.AdminSocket != ServerStateDir+"/admin.sock" {
		t.Fatalf("paths %s, %s", c.DB, c.AdminSocket)
	}
	c.DB = DefaultStateDir + "/other.db"
	if err := c.ownPaths(); err == nil || !strings.Contains(err.Error(), "agent's state directory") {
		t.Fatalf("shared directory accepted: %v", err)
	}
	// As root, or without a service, nothing moves.
	for _, r := range []*ServerInitCmd{{User: "root"}, {User: "nimbus", NoService: true}} {
		r.DB = DefaultServerDB
		if err := r.ownPaths(); err != nil || r.DB != DefaultServerDB {
			t.Fatalf("%+v: %s, %v", r, r.DB, err)
		}
	}
}

func TestReadableBy(t *testing.T) {
	f := filepath.Join(t.TempDir(), "key.pem")
	os.WriteFile(f, []byte("x"), 0o600)
	uid, gid := os.Getuid(), os.Getgid()
	if err := readableBy(f, uid, gid); err != nil {
		t.Fatalf("owner: %v", err)
	}
	if err := readableBy(f, uid+1000, gid+1000); err == nil {
		t.Fatal("0600 file readable by another user")
	}
	os.Chmod(f, 0o640)
	if err := readableBy(f, uid+1000, gid); err != nil {
		t.Fatalf("group: %v", err)
	}
}

func TestServerInitJoinSelfFlags(t *testing.T) {
	c := newInit(t)
	c.URL, c.JoinExit = "https://coord.example:8443", true
	if err := c.Run(nil); err == nil || !strings.Contains(err.Error(), "--no-service") {
		t.Fatalf("--join-self-exit with --no-service: %v", err)
	}
	if !c.joining() {
		t.Error("--join-self-exit does not imply --join-self")
	}
}

// fakeAdmin serves the admin socket's auth-key endpoint, recording the
// request, at a short path: unix socket paths are limited.
func fakeAdmin(t *testing.T, resp proto.AdminCreateAuthKeyResponse) (string, *proto.AdminCreateAuthKeyRequest) {
	t.Helper()
	socket := filepath.Join(shortTempDir(t), "admin.sock")
	var got proto.AdminCreateAuthKeyRequest
	serveUnix(t, socket, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != proto.AdminPathAuthKeys {
			http.NotFound(w, r)
			return
		}
		json.NewDecoder(r.Body).Decode(&got)
		json.NewEncoder(w).Encode(resp)
	}))
	return socket, &got
}

func TestJoinThisHost(t *testing.T) {
	socket, req := fakeAdmin(t, proto.AdminCreateAuthKeyResponse{JoinCode: "nimbus1-code"})
	c := newInit(t)
	c.AdminSocket, c.JoinSelf, c.JoinExit = socket, true, true
	var code string
	c.joinSelf = func(_ *Globals, cd string) error { code = cd; return nil }
	if err := c.joinThisHost(nil); err != nil {
		t.Fatal(err)
	}
	if code != "nimbus1-code" {
		t.Errorf("joined with %q", code)
	}
	if req.Reusable || req.ExpiresIn != 24*time.Hour || !req.ApproveExit {
		t.Errorf("key request %+v: want single use, 24h, exit approved", *req)
	}

	// The join failed: a new code, and the old one is not shown.
	c.joinSelf = func(*Globals, string) error { return errors.New("server unreachable") }
	err := c.joinThisHost(nil)
	if err == nil || strings.Contains(err.Error(), "nimbus1-code") || !strings.Contains(err.Error(), "server unreachable") ||
		!strings.Contains(err.Error(), "authkeys create --approve-exit") ||
		!strings.Contains(err.Error(), "sudo nimbus service install --advertise-exit --join=<code>") {
		t.Errorf("failed join: %v", err)
	}

	// Joined, but the service did not install: no code needed.
	c.joinSelf = func(*Globals, string) error { return &joinedError{errors.New("launchctl failed")} }
	err = c.joinThisHost(nil)
	if err == nil || strings.Contains(err.Error(), "--join") || !strings.Contains(err.Error(), "launchctl failed") ||
		!strings.HasSuffix(err.Error(), "\n  sudo nimbus service install") {
		t.Errorf("failed service install: %v", err)
	}
}

func TestNodeFlagDefaults(t *testing.T) {
	nf, err := flagDefaults[nodeFlags]()
	if err != nil {
		t.Fatal(err)
	}
	if nf.StateDir != DefaultStateDir || nf.AdvertiseExit != nil {
		t.Errorf("defaults %+v", nf)
	}
}

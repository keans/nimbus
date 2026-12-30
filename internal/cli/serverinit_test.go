package cli

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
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
	got, err := serverFlagDefaults()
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
		got, private := guessURL(c.listen, c.insecure, c.out)
		if got != c.want || private != c.private {
			t.Errorf("%s: %s (private %v), want %s (%v)", c.listen, got, private, c.want, c.private)
		}
	}
	if got, private := guessURL(":8443", false, none); !strings.HasSuffix(got, ":8443") || !private {
		t.Errorf("without a route: %s, %v", got, private)
	}
}

func newInit(t *testing.T) *ServerInitCmd {
	t.Helper()
	def, err := serverFlagDefaults()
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

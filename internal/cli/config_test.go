package cli

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alecthomas/kong"
)

func writeConfig(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// parse runs the real command tree with the config file at path.
func parse(t *testing.T, path string, args ...string) *CLI {
	t.Helper()
	r, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	var c CLI
	k, err := kong.New(&c, kong.Resolvers(r), kong.Exit(func(int) { t.Fatal("kong exited") }), Vars())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Parse(args); err != nil {
		t.Fatal(err)
	}
	return &c
}

const sampleConfig = `
log-level: debug
server:
  url: https://coord.example:8443
  listen: ":9443"
  poll-timeout: 10s
  endpoint-allow: [10.0.0.0/8, 192.168.0.0/16]
  admin-socket: /run/nimbus/admin.sock
agent:
  state-dir: /srv/nimbus
  hostname: box
  mtu: 1380
  status-group: staff
  advertise-exit: true
  dns: false
`

func TestConfigFileFillsFlags(t *testing.T) {
	path := writeConfig(t, "nimbus.yaml", sampleConfig)

	c := parse(t, path, "server")
	if c.LogLevel != "debug" || c.Server.Serve.URL != "https://coord.example:8443" || c.Server.Serve.Listen != ":9443" ||
		c.Server.Serve.PollTimeout != 10*time.Second || strings.Join(c.Server.Serve.EndpointAllow, " ") != "10.0.0.0/8 192.168.0.0/16" ||
		c.Server.Serve.CIDR != "100.80.0.0/16" {
		t.Fatalf("server: %+v", c.Server)
	}
	if p, _ := parsePrefixes("x", c.Server.Serve.EndpointAllow); len(p) != 2 || p[1] != netip.MustParsePrefix("192.168.0.0/16") {
		t.Fatalf("endpoint-allow: %v", p)
	}
	if c := parse(t, path, "nodes", "list"); c.Nodes.List.AdminSocket != "/run/nimbus/admin.sock" {
		t.Fatalf("nodes: %+v", c.Nodes.List)
	}
	c = parse(t, path, "service", "install")
	if f := c.Service.Install.nodeFlags; f.StateDir != "/srv/nimbus" || f.Hostname != "box" || f.MTU != 1380 || f.StatusGroup != "staff" ||
		f.AdvertiseExit == nil || !*f.AdvertiseExit || f.DNS == nil || *f.DNS {
		t.Fatalf("service install: %+v", f)
	}
	if c := parse(t, path, "status"); c.Status.StateDir != "/srv/nimbus" {
		t.Fatalf("status: %+v", c.Status)
	}
}

func TestConfigFileOverriddenByEnvAndFlags(t *testing.T) {
	path := writeConfig(t, "nimbus.yml", sampleConfig)
	t.Setenv("NIMBUS_LISTEN", ":7000")
	c := parse(t, path, "server", "--url=https://other:1")
	if c.Server.Serve.Listen != ":7000" || c.Server.Serve.URL != "https://other:1" || c.Server.Serve.PollTimeout != 10*time.Second {
		t.Fatalf("precedence: %+v", c.Server)
	}
}

func TestConfigFileRejects(t *testing.T) {
	for name, tc := range map[string]struct{ file, body, want string }{
		"typo":        {"c.yaml", "server:\n  lisen: :1\n", "lisen"},
		"secret":      {"c.yaml", "agent:\n  join: nj1-abc\n", "join"},
		"not yaml":    {"c.toml", "x = 1\n", "only YAML"},
		"wrong types": {"c.yaml", "agent:\n  mtu: big\n", "line 2"},
	} {
		_, err := LoadConfig(writeConfig(t, tc.file, tc.body))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := LoadConfig(writeConfig(t, "empty.yaml", "\n")); err != nil {
		t.Errorf("empty file: %v", err)
	}
}

func TestConfigPath(t *testing.T) {
	t.Setenv("NIMBUS_CONFIG", "/env.yaml")
	for args, want := range map[string]string{
		"server --config /a.yaml": "/a.yaml",
		"--config=/b.yaml up":     "/b.yaml",
		"up -- --config /c.yaml":  "/env.yaml",
		"status":                  "/env.yaml",
	} {
		if got := ConfigPath(strings.Fields(args)); got != want {
			t.Errorf("%q: got %q, want %q", args, got, want)
		}
	}
}

func TestExampleConfigIsValid(t *testing.T) {
	c := parse(t, "../../docs/nimbus.example.yaml", "server")
	if c.Server.Serve.URL != "https://coord.example.com:8443" {
		t.Fatalf("example not applied: %+v", c.Server)
	}
}

// Every command but version reads a config section, and only a known one,
// and so is in its help group (ADR-0076).
func TestCommandsHaveConfigSection(t *testing.T) {
	var c CLI
	k, err := kong.New(&c, Vars(), HelpGroups())
	if err != nil {
		t.Fatal(err)
	}
	for _, cmd := range k.Model.Children {
		switch sec := cmd.Tag.Get("config"); {
		case cmd.Name == "version":
		case sec != "server" && sec != "agent":
			t.Errorf("command %s: config section %q, want server or agent", cmd.Name, sec)
		case cmd.Group == nil:
			t.Errorf("command %s: no help group", cmd.Name)
		}
	}
}

func TestExitDNSFlagPrecedence(t *testing.T) {
	path := writeConfig(t, "nimbus.yaml", "agent:\n  exit-dns-required: true\n")
	if v := parse(t, path, "up").Up.ExitDNSRequired; v == nil || !*v {
		t.Fatal("missing YAML setting")
	}
	if v := parse(t, path, "up", "--no-exit-dns-required").Up.ExitDNSRequired; v == nil || *v {
		t.Fatal("negated flag ignored")
	}
	t.Setenv("NIMBUS_EXIT_DNS_REQUIRED", "false")
	if v := parse(t, path, "up").Up.ExitDNSRequired; v == nil || *v {
		t.Fatal("environment ignored")
	}
	if v := parse(t, path, "up", "--exit-dns-required").Up.ExitDNSRequired; v == nil || !*v {
		t.Fatal("positive flag ignored")
	}
}

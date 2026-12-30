package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/keans/nimbus/internal/agent"
	"github.com/keans/nimbus/internal/joincode"
	"github.com/keans/nimbus/internal/keys"
	"github.com/keans/nimbus/internal/netcfg"
	"github.com/keans/nimbus/internal/proto"
)

// Built-in agent defaults, used when neither a flag nor the remembered
// settings give a value.
const (
	defaultMTU = 1420
)

// nodeFlags configure the agent. They are shared by 'up' and 'service
// install'. Everything except the secrets is remembered in the state
// directory after the first successful join (ADR-0021).
type nodeFlags struct {
	Join              string   `env:"NIMBUS_JOIN" help:"Join code from 'nimbus authkeys create': server URL, certificate pin and auth key in one. Needed only for the first start. Prefer --join-file with reusable keys: command lines are visible to other users."`
	JoinFile          string   `env:"NIMBUS_JOIN_FILE" type:"existingfile" help:"File containing the join code (mode 0600)."`
	Server            string   `env:"NIMBUS_SERVER" help:"Coordination server URL, e.g. https://coord.example.com:8443, when not using --join."`
	ServerFingerprint string   `env:"NIMBUS_SERVER_FINGERPRINT" help:"Fingerprint of the server's self-signed certificate (logged by 'nimbus server'), when not using --join."`
	AuthKey           string   `env:"NIMBUS_AUTH_KEY" help:"Auth key, when not using --join; needed only for the first start. Prefer --auth-key-file."`
	AuthKeyFile       string   `env:"NIMBUS_AUTH_KEY_FILE" type:"existingfile" help:"File containing the auth key (mode 0600)."`
	Insecure          bool     `name:"insecure-http" env:"NIMBUS_INSECURE_HTTP" help:"Allow a plain-http server URL, like the server's --insecure-http. Credentials are sent unencrypted: test setups only."`
	StateDir          string   `default:"${state_dir}" env:"NIMBUS_STATE_DIR" type:"path" help:"Directory for the private key, remembered settings and status socket."`
	Hostname          string   `env:"NIMBUS_HOSTNAME" help:"Name shown to peers (default: OS hostname)."`
	Endpoint          string   `env:"NIMBUS_ENDPOINT" help:"host:port peers use to reach this node (default: local IP towards the server + listen port)."`
	Interface         string   `env:"NIMBUS_INTERFACE" help:"TUN interface name (default: ${default_interface})."`
	ListenPort        int      `env:"NIMBUS_LISTEN_PORT" help:"WireGuard UDP port (default: 51820, or a free one the server suggests behind a NAT shared with another node). Given here, it is kept."`
	MTU               int      `env:"NIMBUS_MTU" help:"Interface MTU (default: 1420)."`
	StatusGroup       string   `env:"NIMBUS_STATUS_GROUP" help:"Let members of this group (name or GID) run 'nimbus status' without sudo, through a read-only socket. On macOS, 'staff' covers every normal user."`
	StatusSocket      string   `default:"${group_status_socket}" env:"NIMBUS_STATUS_SOCKET" type:"path" help:"Path of the local API socket for --status-group and --operator-group."`
	OperatorGroup     string   `env:"NIMBUS_OPERATOR_GROUP" help:"Let members of this group (name or GID) also operate the node through that socket, e.g. choose the exit node from a user interface. They must be able to connect: members of --status-group, or this group alone if that is not set."`
	AdvertiseExit     *bool    `negatable:"" env:"NIMBUS_ADVERTISE_EXIT" help:"Offer this node as exit node for other nodes' internet traffic, once the administrator approves it with 'nimbus nodes exit'. Linux and macOS; not in the apps."`
	AdvertiseRoutes   []string `env:"NIMBUS_ADVERTISE_ROUTES" sep:"," help:"Offer the subnets behind this node to other nodes, e.g. 192.168.1.0/24, once the administrator approves them with 'nimbus nodes routes'; 'none' for none. Repeat or comma-separate. Linux and macOS; not in the apps."`
	ExitNode          string   `env:"NIMBUS_EXIT_NODE" help:"Send internet traffic through this exit node (host name); 'off' for none. Change it while running with 'nimbus exit-node'."`
	ExitDNSRequired   *bool    `name:"exit-dns-required" negatable:"" env:"NIMBUS_EXIT_DNS_REQUIRED" help:"Block DNS outside the tunnel (TCP/UDP 53 and 853) while an exit node is selected. Requires DNS and nft on Linux or pf on macOS."`
	ExitNodeRequired  *bool    `negatable:"" env:"NIMBUS_EXIT_NODE_REQUIRED" help:"Block internet traffic while the chosen exit node is unavailable, instead of sending it out directly. The server, the peers and the local network stay reachable. Only while the agent runs."`
	DNS               *bool    `name:"dns" negatable:"" env:"NIMBUS_DNS" help:"Resolve node names as <hostname>.<domain> (default on; --no-dns to turn off)."`
	MetricsListen     string   `name:"metrics-listen" env:"NIMBUS_METRICS_LISTEN" help:"Serve Prometheus metrics at http://<address>/metrics, e.g. 127.0.0.1:9586, or the node's overlay address to scrape it through the mesh; 'off' to stop. Plain HTTP without authentication. Default: off."`
}

// config merges the flags with the remembered settings: a flag wins, then
// the remembered value, then the built-in default. The returned config
// saves the merged settings once the node has registered.
func (f *nodeFlags) config(log *slog.Logger) (agent.Config, error) {
	if f.Join != "" && f.JoinFile != "" {
		return agent.Config{}, errors.New("give only one of --join or --join-file")
	}
	if f.AuthKey != "" && f.AuthKeyFile != "" {
		return agent.Config{}, errors.New("give only one of --auth-key or --auth-key-file")
	}
	want := agent.Settings{
		Server: f.Server, ServerFingerprint: f.ServerFingerprint, Insecure: f.Insecure,
		Hostname: f.Hostname, Endpoint: f.Endpoint, Interface: f.Interface, ListenPort: f.ListenPort, MTU: f.MTU,
		StatusGroup: f.StatusGroup, OperatorGroup: f.OperatorGroup, ExitNode: f.ExitNode, AdvertiseRoutes: strings.Join(f.AdvertiseRoutes, ","),
		MetricsListen: f.MetricsListen,
	}
	authKey := f.AuthKey
	if f.AuthKeyFile != "" {
		var err error
		if authKey, err = readAuthKey(f.AuthKeyFile); err != nil {
			return agent.Config{}, err
		}
	}
	if code := f.Join; code != "" || f.JoinFile != "" {
		if f.JoinFile != "" {
			var err error
			if code, err = keys.ReadSecret(f.JoinFile); err != nil {
				return agent.Config{}, err
			}
		}
		if f.Server != "" || f.ServerFingerprint != "" || authKey != "" {
			return agent.Config{}, errors.New("--join already contains the server, fingerprint and auth key; do not combine it with --server, --server-fingerprint or --auth-key")
		}
		c, err := joincode.Parse(code)
		if err != nil {
			return agent.Config{}, err
		}
		want.Server, want.ServerFingerprint, authKey = c.Server, c.Fingerprint, c.AuthKey
	}

	saved, err := agent.LoadSettings(f.StateDir)
	if err != nil {
		return agent.Config{}, err
	}
	want = saved.Merge(want)
	if want.Server == "" {
		return agent.Config{}, fmt.Errorf("no server: pass --join with a code from 'nimbus authkeys create' (nothing remembered in %s)", f.StateDir)
	}
	routes, err := parseRoutes(want.AdvertiseRoutes)
	if err != nil {
		return agent.Config{}, err
	}
	// Negatable flags: given ones win, otherwise the remembered value.
	if f.AdvertiseExit != nil {
		want.AdvertiseExit = *f.AdvertiseExit
	}
	if f.ExitNodeRequired != nil {
		want.ExitNodeRequired = *f.ExitNodeRequired
	}
	if f.ExitDNSRequired != nil {
		want.ExitDNSRequired = *f.ExitDNSRequired
	}
	if f.DNS != nil {
		want.NoDNS = !*f.DNS
	}
	if want.ExitDNSRequired && want.NoDNS {
		return agent.Config{}, fmt.Errorf("--exit-dns-required conflicts with --no-dns")
	}
	gid, err := lookupGroup(want.StatusGroup)
	if err != nil {
		return agent.Config{}, err
	}
	opGID, err := lookupGroup(want.OperatorGroup)
	if err != nil {
		return agent.Config{}, fmt.Errorf("--operator-group: %w", err)
	}
	if gid < 0 {
		gid = opGID // the socket's group: operators must connect
	}

	return agent.Config{
		ServerURL: want.Server, ServerFingerprint: want.ServerFingerprint, AuthKey: authKey, Insecure: want.Insecure,
		StateDir: f.StateDir, Hostname: want.Hostname, Endpoint: want.Endpoint,
		Interface:  cmp.Or(want.Interface, netcfg.DefaultInterface),
		ListenPort: cmp.Or(want.ListenPort, agent.DefaultListenPort),
		// Given now: kept. Remembered or default: moved if it collides
		// behind a shared NAT (ADR-0053).
		ListenPortFixed: f.ListenPort != 0,
		OnListenPort: func(port int) {
			want.ListenPort = port
			if err := want.Save(f.StateDir); err != nil {
				log.Warn("could not remember the new listen port", "err", err)
			}
		},
		MTU:              cmp.Or(want.MTU, defaultMTU),
		AdvertiseExit:    want.AdvertiseExit,
		AdvertiseRoutes:  routes,
		ExitNode:         want.ExitNode,
		ExitNodeRequired: want.ExitNodeRequired,
		ExitDNSRequired:  want.ExitDNSRequired,
		DNS:              !want.NoDNS,
		MetricsListen:    want.MetricsListen,
		Logger:           log,
		StatusGID:        gid,
		OperatorGID:      opGID,
		GroupStatusSocket: func() string {
			if gid < 0 {
				return ""
			}
			return f.StatusSocket
		}(),
		OnRegistered: func() {
			if want == saved {
				return
			}
			if err := want.Save(f.StateDir); err != nil {
				log.Warn("could not remember settings; pass the same flags next time", "err", err)
				return
			}
			log.Info("settings remembered; next time 'nimbus up' needs no flags", "file", filepath.Join(f.StateDir, agent.SettingsName))
		},
	}, nil
}

// lookupGroup resolves a group name or numeric GID. An empty name returns
// -1: no group socket.
func lookupGroup(name string) (int, error) {
	if name == "" {
		return -1, nil
	}
	if gid, err := strconv.Atoi(name); err == nil && gid >= 0 {
		return gid, nil
	}
	g, err := user.LookupGroup(name)
	if err != nil {
		return 0, fmt.Errorf("--status-group: %w (a numeric GID works too)", err)
	}
	return strconv.Atoi(g.Gid)
}

// UpCmd runs the node agent.
type UpCmd struct {
	nodeFlags `embed:""`
}

// Run starts the agent and blocks until interrupted or 'nimbus down'.
func (c *UpCmd) Run(g *Globals) error {
	cfg, err := c.config(g.Logger())
	if err != nil {
		return err
	}
	ctx, stop := signalContext()
	defer stop()
	return agent.Run(ctx, cfg)
}

// ExitNodeCmd lists the exit nodes, or chooses one for the running agent
// (ADR-0030).
type ExitNodeCmd struct {
	StateDir string `default:"${state_dir}" env:"NIMBUS_STATE_DIR" type:"path" help:"State directory of the agent."`
	Node     string `arg:"" optional:"" help:"Host name of the exit node to use, or 'off'. Without it, list the exit nodes."`
}

// Run talks to the agent's status socket.
func (c *ExitNodeCmd) Run(*Globals) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	socket := filepath.Join(c.StateDir, agent.SocketName)
	if c.Node == "" {
		s, err := agent.FetchStatus(ctx, socket)
		if err != nil {
			return noAgentErr(err)
		}
		if len(s.ExitNodes) == 0 {
			fmt.Println("no exit nodes: a Linux or macOS node offers itself with 'nimbus up --advertise-exit', and the administrator approves it with 'nimbus nodes exit <node> on'")
		}
		for _, n := range s.ExitNodes {
			mark := " "
			if strings.EqualFold(n, s.ExitNode) {
				mark = "*"
			}
			fmt.Printf("%s %s\n", mark, safe(n))
		}
		if s.ExitNode != "" && !s.ExitNodeActive {
			fmt.Printf("chosen exit node %s is unavailable: internet traffic %s\n", safe(s.ExitNode), exitFallback(s))
		}
		return nil
	}
	node := c.Node
	if strings.EqualFold(node, agent.Off) {
		node = ""
	}
	resp, err := agent.SetExitNode(ctx, socket, node)
	if err != nil {
		return noAgentErr(err)
	}
	for _, e := range resp.Errors {
		fmt.Fprintf(os.Stderr, "warning: %s\n", safe(e))
	}
	if !resp.Applied {
		return fmt.Errorf("exit node %s chosen, but not in effect yet; the agent retries, see 'nimbus status'", safe(c.Node))
	}
	if node == "" {
		fmt.Println("exit node off: internet traffic goes out directly")
	} else {
		fmt.Printf("internet traffic now goes through %s\n", safe(node))
	}
	return nil
}

// parseRoutes reads the comma-separated --advertise-routes.
func parseRoutes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			return nil, fmt.Errorf("--advertise-routes: %w", err)
		}
		out = append(out, p)
	}
	if err := proto.ValidateRoutes(out); err != nil {
		return nil, fmt.Errorf("--advertise-routes: %w", err)
	}
	return out, nil
}

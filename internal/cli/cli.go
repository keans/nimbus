// Package cli defines the kong command tree of the nimbus binary (ADR-0004).
package cli

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/alecthomas/kong"

	"github.com/keans/nimbus/internal/netcfg"
)

// DefaultStateDir is where node and server state live by default.
const DefaultStateDir = "/var/lib/nimbus"

// DefaultGroupStatusSocket is the read-only status socket for members of
// the agent's --status-group (ADR-0022).
const DefaultGroupStatusSocket = "/var/run/nimbus/status.sock"

// DefaultAdminSocket is the server's admin socket.
const DefaultAdminSocket = DefaultStateDir + "/admin.sock"

// DefaultServerDB is the server's database.
const DefaultServerDB = DefaultStateDir + "/server.db"

// ServerStateDir holds the database, admin socket and audit log of a
// server that runs as its own user (ADR-0058). It is not the agent's
// state directory: that user must not be able to change the root agent's
// files.
const ServerStateDir = "/var/lib/nimbus-server"

// serverPath is the default path of the server's file name: in
// ServerStateDir once 'server init --user' created it, else, as before, in
// DefaultStateDir. Commands on the server host so find the server without
// flags either way.
func serverPath(name string) string {
	if fi, err := os.Stat(ServerStateDir); err == nil && fi.IsDir() {
		return filepath.Join(ServerStateDir, name)
	}
	return filepath.Join(DefaultStateDir, name)
}

// Vars are the variables of the flags' default tags, for kong.New.
func Vars() kong.Vars {
	return kong.Vars{
		"state_dir":           DefaultStateDir,
		"admin_socket":        serverPath("admin.sock"),
		"server_db":           serverPath("server.db"),
		"server_user":         defaultServerUser,
		"server_state_dir":    ServerStateDir,
		"server_config":       DefaultServerConfig,
		"default_interface":   netcfg.DefaultInterface,
		"group_status_socket": DefaultGroupStatusSocket,
	}
}

// CLI is the root command. A command's config tag names the section of
// the --config file it reads (ADR-0023); without one it reads none. It
// also puts the command under the node or the server commands in the help
// (ADR-0076).
type CLI struct {
	Globals

	Up         UpCmd         `cmd:"" config:"agent" help:"Join the mesh and run the node agent in the foreground (needs root)."`
	Down       DownCmd       `cmd:"" config:"agent" help:"Stop the running agent (needs root)."`
	Service    ServiceCmd    `cmd:"" config:"agent" help:"Install or remove the agent as a system service (needs root)."`
	Keygen     KeygenCmd     `cmd:"" config:"agent" help:"Create the node's WireGuard key and print its public key."`
	Doctor     DoctorCmd     `cmd:"" config:"agent" help:"Check this node for setup problems: TUN device, the way to the server (name, TCP, TLS pin, UDP), clock, agent, peers, names."`
	Status     StatusCmd     `cmd:"" config:"agent" help:"Show the state of the local agent and its peers."`
	ExitNode   ExitNodeCmd   `cmd:"" config:"agent" name:"exit-node" help:"List exit nodes, or send internet traffic through one (needs root)."`
	RotateKey  RotateKeyCmd  `cmd:"" config:"agent" name:"rotate-key" help:"Move this node to a new WireGuard key; it keeps its id and address (needs root)."`
	Server     ServerCmd     `cmd:"" config:"server" help:"Run the coordination server, or set it up as a service with 'server init'."`
	Nodes      NodesCmd      `cmd:"" config:"server" help:"Administer registered nodes (on the server host or an admin node)."`
	AuthKeys   AuthKeysCmd   `cmd:"" config:"server" name:"authkeys" help:"Create, list and revoke auth keys (on the server host or an admin node)."`
	ACL        ACLCmd        `cmd:"" config:"server" name:"acl" help:"Show, set or test the access rules (on the server host or an admin node)."`
	Backup     BackupCmd     `cmd:"" config:"server" help:"Copy the server database, with its keys, to a file (on the server host, also while it runs)."`
	Restore    RestoreCmd    `cmd:"" config:"server" help:"Replace the server database with a backup (on the server host, with the server stopped)."`
	ServerKeys ServerKeysCmd `cmd:"" config:"server" name:"server-keys" help:"Show or rotate the server's keys (on the server host or an admin node)."`
	Version    VersionCmd    `cmd:"" help:"Print the version."`
}

// helpGroups are the help groups of the config sections (ADR-0076).
var helpGroups = map[string]*kong.Group{
	"agent":  {Key: "node", Title: "Node commands (on a machine in the mesh):"},
	"server": {Key: "server", Title: "Server commands (on the server host, the admin ones also on an admin node):"},
}

// HelpGroups, for kong.New, lists each command of CLI in the help group of
// its config section (ADR-0076).
func HelpGroups() kong.Option {
	return kong.PostBuild(func(k *kong.Kong) error {
		for _, cmd := range k.Model.Children {
			cmd.Group = helpGroups[cmd.Tag.Get("config")]
		}
		return nil
	})
}

// Globals are flags shared by every command.
type Globals struct {
	Config    string `env:"NIMBUS_CONFIG" type:"existingfile" help:"YAML config file; flags and NIMBUS_* variables override it."`
	LogLevel  string `enum:"debug,info,warn,error" default:"info" env:"NIMBUS_LOG_LEVEL" help:"Log level (${enum})."`
	LogFormat string `enum:"text,json" default:"text" env:"NIMBUS_LOG_FORMAT" help:"Log format (${enum})."`
}

// Logger builds the slog logger selected by the global flags.
func (g *Globals) Logger() *slog.Logger {
	var lvl slog.Level
	_ = lvl.UnmarshalText([]byte(g.LogLevel))
	opts := &slog.HandlerOptions{Level: lvl}
	var h slog.Handler = slog.NewTextHandler(os.Stderr, opts)
	if g.LogFormat == "json" {
		h = slog.NewJSONHandler(os.Stderr, opts)
	}
	l := slog.New(h)
	slog.SetDefault(l)
	return l
}

// signalContext is cancelled on SIGINT or SIGTERM.
func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

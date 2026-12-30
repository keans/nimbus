package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/keans/nimbus/internal/agent"
	"github.com/keans/nimbus/internal/doctor"
	"github.com/keans/nimbus/internal/joincode"
	"github.com/keans/nimbus/internal/netcfg"
	"github.com/keans/nimbus/internal/tlspin"
)

// DoctorCmd checks a node for the usual setup problems (ADR-0041).
type DoctorCmd struct {
	Join              string `env:"NIMBUS_JOIN" help:"Join code, to check a node before its first join; only its server URL and pin are used, not the auth key. A joined node is checked against its remembered server."`
	JoinFile          string `env:"NIMBUS_JOIN_FILE" type:"existingfile" help:"File containing the join code."`
	Server            string `env:"NIMBUS_SERVER" help:"Server URL to check, when not joined yet and without a join code."`
	ServerFingerprint string `env:"NIMBUS_SERVER_FINGERPRINT" help:"Pinned fingerprint(s) of the server's self-signed certificate, comma-separated."`
	Insecure          bool   `name:"insecure-http" env:"NIMBUS_INSECURE_HTTP" help:"Allow a plain-http server URL."`
	StateDir          string `default:"${state_dir}" env:"NIMBUS_STATE_DIR" type:"path" help:"Agent state directory: remembered settings and status socket."`
	StatusSocket      string `default:"${group_status_socket}" env:"NIMBUS_STATUS_SOCKET" type:"path" help:"Read-only status socket used when not running as root."`
	JSON              bool   `env:"NIMBUS_JSON" help:"Print the results as JSON."`
}

// doctorRun is what prepare found: the checks' configuration and where
// the agent's status is read.
type doctorRun struct {
	doctor.Config
	socket string
}

// Run runs the checks, prints them and fails if one failed.
func (c *DoctorCmd) Run(*Globals) error {
	d, err := c.prepare()
	if err != nil {
		return err
	}
	checks := doctor.Run(context.Background(), d.Config)
	if c.JSON {
		if err := printJSON(checks); err != nil {
			return err
		}
	} else {
		printChecks(os.Stdout, checks)
	}
	if doctor.Failed(checks) {
		os.Exit(1)
	}
	return nil
}

// prepare finds the server and its pins: from the join code, the flags or
// the remembered settings, in that order.
func (c *DoctorCmd) prepare() (*doctorRun, error) {
	d := &doctorRun{Config: doctor.Config{Now: time.Now, Timeout: 5 * time.Second, Platform: netcfg.CheckTUN}}
	insecure := c.Insecure
	d.socket = filepath.Join(c.StateDir, agent.SocketName)
	if os.Geteuid() != 0 {
		d.socket = c.StatusSocket
	}
	d.Status = func(ctx context.Context) (*agent.Status, error) { return agent.FetchStatus(ctx, d.socket) }
	d.NoAgent = func(error) doctor.Check {
		hint := "start it with 'sudo nimbus up' or 'sudo nimbus service install'"
		if os.Geteuid() != 0 {
			hint = "run with sudo to read its status, or start the agent with --status-group"
		}
		return doctor.Check{Name: "agent", Status: doctor.Warn, Detail: "no running agent answers on " + d.socket, Hint: hint}
	}
	join := c.Join
	if c.JoinFile != "" {
		b, err := os.ReadFile(c.JoinFile)
		if err != nil {
			return nil, err
		}
		join = strings.TrimSpace(string(b))
	}
	// The server: --server, else the one the agent uses (remembered at the
	// first join), else the join code of a node that has not joined yet.
	// --server-fingerprint replaces the pins from any of them.
	raw, fps := c.Server, ""
	settings, err := agent.LoadSettings(c.StateDir)
	if err != nil && !errors.Is(err, os.ErrPermission) {
		return nil, err
	}
	switch {
	case raw != "":
	case settings.Server != "":
		raw, fps, insecure = settings.Server, settings.ServerFingerprint, insecure || settings.Insecure
	case join != "":
		code, err := joincode.Parse(join)
		if err != nil {
			return nil, err
		}
		raw, fps = code.Server, code.Fingerprint
		insecure = insecure || strings.HasPrefix(code.Server, "http://")
	case errors.Is(err, os.ErrPermission):
		return nil, errors.New("cannot read the remembered settings: run with sudo, or pass --join or --server")
	default:
		return nil, errors.New("this node has not joined yet: pass the join code (--join or --join-file) or --server to check the way to the server")
	}
	if c.ServerFingerprint != "" {
		fps = c.ServerFingerprint
	}
	// The agent's own checks, so that doctor accepts what 'up' accepts.
	if err := agent.CheckServerURL(raw, insecure); err != nil {
		return nil, err
	}
	if d.Server, err = url.Parse(raw); err != nil {
		return nil, err
	}
	if d.Pins, err = tlspin.ParsePins(fps); err != nil {
		return nil, fmt.Errorf("--server-fingerprint: %w", err)
	}
	return d, nil
}

func printChecks(w io.Writer, checks []doctor.Check) {
	for _, c := range checks {
		fmt.Fprintf(w, "%-5s %-15s %s\n", c.Status, c.Name, c.Detail)
		if c.Hint != "" && c.Status != doctor.OK {
			fmt.Fprintf(w, "%21s %s\n", "→", c.Hint)
		}
	}
	fails, warns := 0, 0
	for _, c := range checks {
		switch c.Status {
		case doctor.Fail:
			fails++
		case doctor.Warn:
			warns++
		}
	}
	fmt.Fprintf(w, "\n%s problems, %s warnings\n", count(fails), count(warns))
}

func count(n int) string {
	if n == 0 {
		return "no"
	}
	return strconv.Itoa(n)
}

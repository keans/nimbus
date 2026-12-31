package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/keans/nimbus/internal/agent"
	"github.com/keans/nimbus/internal/proto"
)

// StatusCmd prints the local agent's state.
type StatusCmd struct {
	StateDir string `default:"${state_dir}" env:"NIMBUS_STATE_DIR" type:"path" help:"Agent state directory (holds the status socket)."`
	JSON     bool   `env:"NIMBUS_STATUS_JSON" help:"Print raw JSON."`
	// Non-root users read the group socket (ADR-0022).
	StatusSocket string `default:"${group_status_socket}" env:"NIMBUS_STATUS_SOCKET" type:"path" help:"Read-only status socket used when not running as root (see 'up --status-group')."`
}

// Run queries the status socket.
func (c *StatusCmd) Run(*Globals) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	socket := filepath.Join(c.StateDir, agent.SocketName)
	if os.Geteuid() != 0 {
		socket = c.StatusSocket
	}
	s, err := agent.FetchStatus(ctx, socket)
	if err != nil {
		// The group socket is missing too when the agent runs without
		// --status-group, so only root can tell that no agent runs.
		if os.Geteuid() != 0 {
			return fmt.Errorf("%w\nRun with sudo, or start the agent with --status-group=<a group you are in>", err)
		}
		return noAgentErr(err)
	}
	if c.JSON {
		return printJSON(s)
	}
	// Everything printed may come from the server or other nodes: strip
	// control characters so it cannot drive the terminal.
	fmt.Printf("node      %s (%s)\n", safe(s.Hostname), safe(s.NodeID))
	fmt.Printf("address   %s in %s on %s\n", s.OverlayIP, s.Network, safe(s.Interface))
	if s.OverlayIP6.IsValid() {
		fmt.Printf("address   %s in %s\n", s.OverlayIP6, s.Network6)
	}
	if s.LocalEndpoint != "" {
		fmt.Printf("endpoint  %s (behind NAT, local %s)\n", safe(s.Endpoint), safe(s.LocalEndpoint))
	} else {
		fmt.Printf("endpoint  %s\n", safe(s.Endpoint))
	}
	fmt.Printf("server    %s (map v%d)\n", safe(s.Server), s.MapVersion)
	if s.Domain != "" {
		how := safe(s.DNS)
		if how == "" {
			how = "off"
		}
		fmt.Printf("names     <host>.%s via %s\n", safe(s.Domain), how)
		if s.DNSUpstream.IsValid() {
			fmt.Printf("          other names through %s\n", s.DNSUpstream)
		}
	}
	if s.AccessRules >= 0 {
		fmt.Printf("access    %d rules for traffic from the mesh, %d packets refused\n", s.AccessRules, s.Dropped)
	}
	switch {
	case s.ExitNode != "" && s.ExitNodeActive:
		fmt.Printf("exit node %s: internet traffic goes through it\n", safe(s.ExitNode))
	case s.ExitNode != "":
		fmt.Printf("exit node %s unavailable: internet traffic %s\n", safe(s.ExitNode), exitFallback(s))
	}
	if len(s.Routes) > 0 {
		fmt.Printf("routes    %s (for peers)\n", prefixes(s.Routes))
	}
	if len(s.LocalRoutes) > 0 {
		fmt.Printf("local     %s: peers route these, but this host is on them itself\n", prefixes(s.LocalRoutes))
	}
	if s.OffersExit != "" {
		fmt.Printf("offers    exit node (%s)\n", s.OffersExit)
	}
	if s.ExitError != "" {
		fmt.Printf("forward   %s\n", safe(s.ExitError))
	}
	if s.ExitDNSRequired && s.ExitNode != "" {
		fmt.Println("DNS       off-tunnel DNS blocked (TCP/UDP 53 and 853)")
	}
	if s.ExitDNS != "" && s.ExitDNSRequired {
		fmt.Printf("WARNING   exit DNS unavailable: %s\n", safe(s.ExitDNS))
	} else if s.ExitDNS != "" {
		fmt.Printf("WARNING   DNS lookups bypass the exit node: %s\n", safe(s.ExitDNS))
	}
	if s.RelayVia == "https" {
		fmt.Println("relay     over HTTPS: UDP to the server is blocked")
	}
	if s.RoutesError != "" {
		fmt.Printf("routing   %s (retrying)\n", safe(s.RoutesError))
	}
	if s.LastError != "" {
		fmt.Printf("error     %s\n", safe(s.LastError))
	}
	fmt.Println()
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "PEER\tADDRESS\tENDPOINT\tHANDSHAKE\tRX\tTX")
	for _, p := range s.Peers {
		var addrs []string
		for _, a := range proto.HostAddrs(p.AllowedIPs, p.Routes) {
			addrs = append(addrs, a.String())
		}
		ep := safe(p.Endpoint)
		if p.Relayed {
			ep = "relay (direct " + ep + " failed)"
		}
		name := safe(p.Hostname)
		if p.ExitNode {
			name += " (exit node)"
		}
		if len(p.Routes) > 0 {
			name += " (routes " + prefixes(p.Routes) + ")"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", name, strings.Join(addrs, ","),
			ep, ago(p.LastHandshake), bytes(p.RxBytes), bytes(p.TxBytes))
	}
	return tw.Flush()
}

// safe replaces non-printable characters with '?'.
func safe(s string) string { return proto.Printable(s) }

func ago(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return span(time.Since(t)) + " ago"
}

// span is d for people: seconds while short, then hours, then days.
func span(d time.Duration) string {
	switch {
	case d < time.Hour:
		return d.Round(time.Second).String()
	case d < 48*time.Hour:
		return strings.TrimSuffix(d.Round(time.Minute).String(), "0s")
	default:
		return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
	}
}

func bytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// exitFallback says what happens to internet traffic while the chosen exit
// node is unavailable (ADR-0030, ADR-0056).
func exitFallback(s *agent.Status) string {
	if s.ExitNodeBlocked {
		return "is blocked until it is back (--exit-node-required)"
	}
	if s.RoutesError != "" {
		return "may go out directly: the routes are not in place"
	}
	return "goes out directly"
}

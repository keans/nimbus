package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/keans/nimbus/internal/agent"
	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/unixsock"
)

// NodesCmd groups the admin commands (ADR-0014). They talk to the running
// server over its admin socket, as the server's user or root, or on an
// admin node through the local agent, as root (ADR-0037).
type NodesCmd struct {
	List     NodesListCmd     `cmd:"" default:"1" help:"List registered nodes."`
	Remove   NodesRemoveCmd   `cmd:"" help:"Remove a node; it may rejoin with the auth key unless --revoke is given."`
	Revoked  NodesRevokedCmd  `cmd:"" help:"List revoked node keys."`
	Unrevoke NodesUnrevokeCmd `cmd:"" help:"Allow a revoked key to join again."`
	Exit     NodesExitCmd     `cmd:"" help:"Approve a node as exit node for other nodes' internet traffic, or withdraw the approval."`
	Routes   NodesRoutesCmd   `cmd:"" help:"Show or approve the subnet routes a node offers."`
	Tags     NodesTagsCmd     `cmd:"" help:"Show or set the tags that access rules select a node by."`
	Admin    NodesAdminCmd    `cmd:"" help:"Let a node's root user run these admin commands through its agent, or stop it (on the server host only)."`
}

type adminFlags struct {
	AdminSocket string `default:"${admin_socket}" env:"NIMBUS_ADMIN_SOCKET" type:"path" help:"Server admin socket."`
	Remote      bool   `env:"NIMBUS_REMOTE" help:"Go through the local agent to the server, on a node with admin rights ('nimbus nodes admin <node> on'). The default without a server admin socket on this host."`
	StateDir    string `default:"${state_dir}" env:"NIMBUS_STATE_DIR" type:"path" help:"State directory of the local agent, for --remote."`
	JSON        bool   `env:"NIMBUS_JSON" help:"Print raw JSON."`
}

// call sends an admin request to the server's socket or, with --remote or
// without that socket, through the local agent (ADR-0037).
func (f adminFlags) call(method, path string, body, out any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if !f.Remote {
		if _, err := os.Stat(f.AdminSocket); err == nil || !errors.Is(err, fs.ErrNotExist) {
			return unixsock.Call(ctx, f.AdminSocket, method, path, body, out)
		}
	}
	socket := filepath.Join(f.StateDir, agent.SocketName)
	if _, err := os.Stat(socket); err != nil {
		return fmt.Errorf("neither the server's admin socket %s nor an agent at %s: run this on the server host, or as root on an admin node", f.AdminSocket, socket)
	}
	return unixsock.Call(ctx, socket, method, agent.PathAdmin+path, body, out)
}

// findNode looks up the node with id, host name or public key ref.
func (f adminFlags) findNode(ref string) (proto.AdminNode, error) {
	var nodes []proto.AdminNode
	if err := f.call(http.MethodGet, proto.AdminPathNodes, nil, &nodes); err != nil {
		return proto.AdminNode{}, err
	}
	i := slices.IndexFunc(nodes, func(n proto.AdminNode) bool {
		return n.NodeID == ref || strings.EqualFold(n.Hostname, ref) || n.PublicKey == ref
	})
	if i < 0 {
		return proto.AdminNode{}, fmt.Errorf("no such node: %q", ref)
	}
	return nodes[i], nil
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// NodesListCmd lists nodes.
type NodesListCmd struct {
	adminFlags `embed:""`
}

// Run lists nodes.
func (c *NodesListCmd) Run(*Globals) error {
	var nodes []proto.AdminNode
	if err := c.call(http.MethodGet, proto.AdminPathNodes, nil, &nodes); err != nil {
		return err
	}
	if c.JSON {
		return printJSON(nodes)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tHOSTNAME\tADDRESS\tENDPOINT\tSTATE\tEXIT\tROUTES\tADMIN\tTAGS\tLAST SEEN\tPUBLIC KEY")
	for _, n := range nodes {
		state := nodeState(n, time.Now())
		addr := n.OverlayIP.String()
		if n.OverlayIP6.IsValid() {
			addr += "," + n.OverlayIP6.String()
		}
		admin := "-"
		if n.Admin {
			admin = "yes"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", safe(n.NodeID), safe(n.Hostname), addr,
			safe(n.Endpoint), state, exitState(n), routeState(n), admin, tagList(n.Tags), ago(n.LastSeen), safe(n.PublicKey))
	}
	return tw.Flush()
}

// nodeState is online, or how long the node has been offline and when
// --remove-after removes it (ADR-0057).
func nodeState(n proto.AdminNode, now time.Time) string {
	switch {
	case n.Online:
		return "online"
	case n.LastSeen.IsZero():
		return "offline"
	case n.RemoveAt.IsZero():
		return "offline " + span(now.Sub(n.LastSeen))
	case !n.RemoveAt.After(now):
		return "offline " + span(now.Sub(n.LastSeen)) + ", removed soon"
	default:
		return "offline " + span(now.Sub(n.LastSeen)) + ", removed in " + span(n.RemoveAt.Sub(now))
	}
}

// NodesRemoveCmd removes or revokes a node.
type NodesRemoveCmd struct {
	adminFlags `embed:""`
	Node       string `arg:"" help:"Node id, hostname or public key."`
	Revoke     bool   `env:"NIMBUS_REVOKE" help:"Also ban the node's key so it cannot rejoin, even with a valid auth key."`
}

// Run removes the node.
func (c *NodesRemoveCmd) Run(*Globals) error {
	var n proto.AdminRemoveResponse
	err := c.call(http.MethodPost, proto.AdminPathRemove,
		proto.AdminRemoveRequest{Node: c.Node, Revoke: c.Revoke}, &n)
	if err != nil {
		return err
	}
	if c.JSON {
		return printJSON(n)
	}
	verb := "removed"
	if c.Revoke {
		verb = "removed and revoked"
	}
	fmt.Printf("%s %s (%s, %s)\n", verb, safe(n.Hostname), safe(n.NodeID), n.OverlayIP)
	if n.RevokedAuthKey != "" {
		fmt.Printf("also revoked reusable auth key %s, which this node joined with\n", safe(n.RevokedAuthKey))
	}
	return nil
}

// NodesRevokedCmd lists revocations.
type NodesRevokedCmd struct {
	adminFlags `embed:""`
}

// Run lists revoked keys.
func (c *NodesRevokedCmd) Run(*Globals) error {
	var revoked []proto.AdminRevocation
	if err := c.call(http.MethodGet, proto.AdminPathRevoked, nil, &revoked); err != nil {
		return err
	}
	if c.JSON {
		return printJSON(revoked)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "PUBLIC KEY\tHOSTNAME\tID\tREVOKED")
	for _, r := range revoked {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", safe(r.PublicKey), safe(r.Hostname), safe(r.NodeID),
			r.RevokedAt.Local().Format(time.RFC3339))
	}
	return tw.Flush()
}

// NodesUnrevokeCmd lifts a revocation.
type NodesUnrevokeCmd struct {
	adminFlags `embed:""`
	PublicKey  string `arg:"" help:"Public key to allow again."`
}

// Run lifts the revocation.
func (c *NodesUnrevokeCmd) Run(*Globals) error {
	if err := c.call(http.MethodPost, proto.AdminPathUnrevoke,
		proto.AdminUnrevokeRequest{PublicKey: c.PublicKey}, nil); err != nil {
		return err
	}
	fmt.Println("revocation lifted; the key may join again")
	return nil
}

// exitState summarises offer and approval: "-" neither, "offered" awaits
// approval, "approved" waits for the offer, "yes" both (ADR-0030).
func exitState(n proto.AdminNode) string {
	switch {
	case n.AdvertiseExit && n.ExitApproved:
		return "yes"
	case n.AdvertiseExit:
		return "offered"
	case n.ExitApproved:
		return "approved"
	}
	return "-"
}

// NodesExitCmd approves an exit node or withdraws the approval.
type NodesExitCmd struct {
	adminFlags `embed:""`
	Node       string `arg:"" help:"Node id, hostname or public key."`
	State      string `arg:"" enum:"on,off" help:"on: may carry other nodes' internet traffic; off: may not."`
}

// Run changes the approval.
func (c *NodesExitCmd) Run(*Globals) error {
	var n proto.AdminNode
	err := c.call(http.MethodPost, proto.AdminPathExit, proto.AdminExitRequest{Node: c.Node, Approve: c.State == "on"}, &n)
	if err != nil {
		return err
	}
	if c.JSON {
		return printJSON(n)
	}
	switch {
	case !n.ExitApproved:
		fmt.Printf("%s may not be used as exit node\n", safe(n.Hostname))
	case n.AdvertiseExit:
		fmt.Printf("%s is an exit node now; nodes use it with 'nimbus exit-node %s'\n", safe(n.Hostname), safe(n.Hostname))
	default:
		fmt.Printf("%s is approved, and becomes an exit node once it runs with --advertise-exit\n", safe(n.Hostname))
	}
	return nil
}

// routeState lists the offered routes, marking those not approved
// (ADR-0033).
func routeState(n proto.AdminNode) string {
	if len(n.AdvertisedRoutes) == 0 {
		return "-"
	}
	out := make([]string, len(n.AdvertisedRoutes))
	for i, r := range n.AdvertisedRoutes {
		out[i] = r.String()
		if !slices.Contains(n.ApprovedRoutes, r) {
			out[i] += " (pending)"
		}
	}
	return strings.Join(out, ", ")
}

// NodesRoutesCmd shows or sets a node's approved subnet routes.
type NodesRoutesCmd struct {
	adminFlags `embed:""`
	Node       string   `arg:"" help:"Node id, hostname or public key."`
	Routes     []string `arg:"" optional:"" help:"Prefixes to approve, replacing the approved set; 'all' for every route the node offers now, 'none' to approve none. Without them, show the routes."`
}

// Run shows or changes the approval.
func (c *NodesRoutesCmd) Run(*Globals) error {
	if len(c.Routes) == 0 {
		n, err := c.findNode(c.Node)
		if err != nil {
			return err
		}
		if c.JSON {
			return printJSON(n)
		}
		printRoutes(n)
		return nil
	}
	req := proto.AdminRoutesRequest{Node: c.Node, Routes: []netip.Prefix{}}
	switch strings.ToLower(strings.Join(c.Routes, " ")) {
	case "all":
		req.All = true
	case "none":
	default:
		for _, r := range c.Routes {
			p, err := netip.ParsePrefix(r)
			if err != nil {
				return err
			}
			req.Routes = append(req.Routes, p)
		}
	}
	var n proto.AdminNode
	if err := c.call(http.MethodPost, proto.AdminPathRoutes, req, &n); err != nil {
		return err
	}
	if c.JSON {
		return printJSON(n)
	}
	printRoutes(n)
	return nil
}

func printRoutes(n proto.AdminNode) {
	fmt.Printf("%s offers:   %s\n", safe(n.Hostname), prefixes(n.AdvertisedRoutes))
	fmt.Printf("%s approved: %s\n", safe(n.Hostname), prefixes(n.ApprovedRoutes))
}

func prefixes(ps []netip.Prefix) string {
	if len(ps) == 0 {
		return "none"
	}
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return strings.Join(out, ", ")
}

// NodesAdminCmd grants or withdraws admin rights (ADR-0037).
type NodesAdminCmd struct {
	adminFlags `embed:""`
	Node       string `arg:"" help:"Node id, hostname or public key."`
	State      string `arg:"" enum:"on,off" help:"on: the node's root user may run 'nimbus nodes' and 'nimbus authkeys'; off: it may not."`
}

// Run changes the rights.
func (c *NodesAdminCmd) Run(*Globals) error {
	var n proto.AdminNode
	if err := c.call(http.MethodPost, proto.AdminPathAdmin, proto.AdminRoleRequest{Node: c.Node, Admin: c.State == "on"}, &n); err != nil {
		return err
	}
	if c.JSON {
		return printJSON(n)
	}
	if n.Admin {
		fmt.Printf("%s is an admin node: its root user can run 'nimbus nodes' and 'nimbus authkeys' there\n", safe(n.Hostname))
	} else {
		fmt.Printf("%s has no admin rights\n", safe(n.Hostname))
	}
	return nil
}

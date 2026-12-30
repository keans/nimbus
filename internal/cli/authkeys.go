package cli

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/keans/nimbus/internal/joincode"
	"github.com/keans/nimbus/internal/proto"
)

// AuthKeysCmd manages auth keys over the admin socket (ADR-0017).
type AuthKeysCmd struct {
	List   AuthKeysListCmd   `cmd:"" default:"1" help:"List auth keys (secrets are never shown again)."`
	Create AuthKeysCreateCmd `cmd:"" help:"Create an auth key and print it once."`
	Revoke AuthKeysRevokeCmd `cmd:"" help:"Revoke an auth key; nodes that already joined are not affected."`
}

// AuthKeysCreateCmd creates a key.
type AuthKeysCreateCmd struct {
	adminFlags  `embed:""`
	Reusable    bool          `env:"NIMBUS_AUTHKEY_REUSABLE" help:"Allow the key to join more than one node (default: single use)."`
	Expires     time.Duration `default:"24h" env:"NIMBUS_AUTHKEY_EXPIRES" help:"Validity period; 0 means the key never expires."`
	Description string        `env:"NIMBUS_AUTHKEY_DESCRIPTION" help:"Free-text note shown in 'authkeys list'."`
	Quiet       bool          `short:"q" env:"NIMBUS_QUIET" help:"Print only the join code (or the bare key if the server has no --url), for scripts."`
	QR          bool          `name:"qr" env:"NIMBUS_AUTHKEY_QR" help:"Also show the join link as a QR code, for the Nimbus app to scan (ADR-0052)."`
	// Grants for the nodes that join with the key (ADR-0042).
	Tag           []string `name:"tag" env:"NIMBUS_AUTHKEY_TAGS" sep:"," help:"Tag for access rules that nodes joining with this key get, e.g. --tag web; repeat or comma-separate."`
	ApproveExit   bool     `env:"NIMBUS_AUTHKEY_APPROVE_EXIT" help:"Approve the exit-node offer (--advertise-exit) of nodes joining with this key."`
	ApproveRoutes string   `env:"NIMBUS_AUTHKEY_APPROVE_ROUTES" help:"Approve the subnet routes that nodes joining with this key advertise: 'all', or the prefixes they may be inside, comma-separated."`
}

// Run creates the key.
func (c *AuthKeysCreateCmd) Run(*Globals) error {
	var resp proto.AdminCreateAuthKeyResponse
	grants := proto.AuthKeyGrants{Tags: c.Tag, ApproveExit: c.ApproveExit}
	switch r := strings.TrimSpace(c.ApproveRoutes); r {
	case "", "none":
	case "all":
		grants.ApproveAllRoutes = true
	default:
		for _, p := range strings.Split(r, ",") {
			pfx, err := netip.ParsePrefix(strings.TrimSpace(p))
			if err != nil {
				return fmt.Errorf("--approve-routes: %w", err)
			}
			grants.ApproveRoutes = append(grants.ApproveRoutes, pfx)
		}
	}
	if c.QR && (c.JSON || c.Quiet) {
		return errors.New("--qr draws for people: not with --json or --quiet")
	}
	err := c.call(http.MethodPost, proto.AdminPathAuthKeys, proto.AdminCreateAuthKeyRequest{
		Reusable: c.Reusable, ExpiresIn: c.Expires, Description: c.Description, AuthKeyGrants: grants,
	}, &resp)
	if err != nil {
		return err
	}
	switch {
	case c.JSON:
		return printJSON(resp)
	case c.Quiet:
		fmt.Println(cmp.Or(resp.JoinCode, resp.Key))
		return nil
	}
	kind := fmt.Sprintf("%s key %s, expires %s. It is shown only now.", keyKind(resp.Reusable), resp.ID, expiry(resp.ExpiresAt))
	if g := grantList(resp.AuthKeyGrants); g != "-" {
		kind += " Nodes joining with it get: " + g + "."
	}
	if resp.JoinCode == "" {
		fmt.Printf("%s\n\n%s Store it in a 0600 file and pass it to\n"+
			"'nimbus up --server <url> --auth-key-file <file>'. Start the server with --url to get join codes instead.\n", resp.Key, kind)
		if c.QR {
			fmt.Println("\nNo QR code: the server has no --url, so there is no join code to show.")
		}
		return nil
	}
	code, err := joincode.Parse(resp.JoinCode)
	if err != nil {
		return fmt.Errorf("the server sent a bad join code: %w", err)
	}
	fmt.Printf("%s\n\n%s On the new node run:\n\n"+
		"  sudo nimbus service install --join <code>   # join and start at every boot\n"+
		"  sudo nimbus up --join <code>                # or: run in the foreground\n", resp.JoinCode, kind)
	if resp.InstallCommand != "" {
		ask := ""
		if resp.Reusable {
			// Never on a command line: shell history and ps would show it.
			ask = " It asks for the code."
		}
		fmt.Printf("\nOn a machine without nimbus, this installs it and joins (on Linux and macOS, as root).%s\n\n  %s\n", ask, resp.InstallCommand)
	}
	scan := ""
	if c.QR {
		scan = ", or scan the code"
	}
	fmt.Printf("\nWith the Nimbus app, open this link%s:\n\n  %s\n", scan, code.Link())
	if c.QR {
		fmt.Println()
		return writeQR(os.Stdout, code.Link())
	}
	return nil
}

// AuthKeysListCmd lists keys.
type AuthKeysListCmd struct {
	adminFlags `embed:""`
}

// Run lists keys.
func (c *AuthKeysListCmd) Run(*Globals) error {
	var keys []proto.AdminAuthKey
	if err := c.call(http.MethodGet, proto.AdminPathAuthKeys, nil, &keys); err != nil {
		return err
	}
	if c.JSON {
		return printJSON(keys)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTATE\tTYPE\tUSES\tEXPIRES\tLAST USED BY\tGRANTS\tDESCRIPTION")
	for _, k := range keys {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\t%s\t%s\n", safe(k.ID), safe(k.State), keyKind(k.Reusable), k.Uses,
			expiry(k.ExpiresAt), safe(k.LastUsedBy), grantList(k.AuthKeyGrants), safe(k.Description))
	}
	return tw.Flush()
}

// AuthKeysRevokeCmd revokes a key.
type AuthKeysRevokeCmd struct {
	adminFlags `embed:""`
	ID         string `arg:"" help:"Key id, as shown by 'authkeys list'."`
}

// Run revokes the key.
func (c *AuthKeysRevokeCmd) Run(*Globals) error {
	var k proto.AdminAuthKey
	if err := c.call(http.MethodPost, proto.AdminPathAuthKeyRevoke, proto.AdminRevokeAuthKeyRequest{ID: c.ID}, &k); err != nil {
		return err
	}
	if c.JSON {
		return printJSON(k)
	}
	fmt.Printf("auth key %s revoked\n", safe(k.ID))
	return nil
}

func keyKind(reusable bool) string {
	if reusable {
		return "reusable"
	}
	return "single-use"
}

func expiry(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.Local().Format(time.RFC3339)
}

// grantList shows what a key grants: tags, exit, routes.
func grantList(g proto.AuthKeyGrants) string {
	var out []string
	if len(g.Tags) > 0 {
		out = append(out, tagList(g.Tags))
	}
	if g.ApproveExit {
		out = append(out, "exit")
	}
	switch {
	case g.ApproveAllRoutes:
		out = append(out, "routes:all")
	case len(g.ApproveRoutes) > 0:
		rs := make([]string, len(g.ApproveRoutes))
		for i, r := range g.ApproveRoutes {
			rs[i] = r.String()
		}
		out = append(out, "routes:"+strings.Join(rs, ","))
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, " ")
}

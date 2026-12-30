package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"text/tabwriter"
	"time"

	"github.com/keans/nimbus/internal/agent"
	"github.com/keans/nimbus/internal/keys"
	"github.com/keans/nimbus/internal/proto"
)

// RotateKeyCmd moves the node to a new WireGuard key, keeping its id and
// address (ADR-0035).
type RotateKeyCmd struct {
	StateDir string `default:"${state_dir}" env:"NIMBUS_STATE_DIR" type:"path" help:"State directory of the agent."`
}

// Run asks the running agent to rotate, or prepares the rotation for its
// next start.
func (c *RotateKeyCmd) Run(*Globals) error {
	socket := filepath.Join(c.StateDir, agent.SocketName)
	if _, err := os.Stat(socket); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		pub, err := agent.RotateKey(ctx, socket)
		if err != nil {
			return err
		}
		fmt.Printf("node key rotated, new public key %s\npeers pick it up with their next network map\n", safe(pub))
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if _, err := keys.Load(filepath.Join(c.StateDir, keys.FileName)); err != nil {
		return fmt.Errorf("no node key to rotate: %w", err)
	}
	k, err := keys.LoadOrCreate(filepath.Join(c.StateDir, keys.PendingName))
	if err != nil {
		return err
	}
	fmt.Printf("the agent is not running; it moves to the new key %s when it next starts\n", k.PublicKey())
	return nil
}

// ServerKeysCmd shows and rotates the server's keys (ADR-0036).
type ServerKeysCmd struct {
	List   ServerKeysListCmd   `cmd:"" default:"1" help:"Show the server's keys and a rotation in progress."`
	Rotate ServerKeysRotateCmd `cmd:"" help:"Replace the server's X25519 key, its self-signed TLS key, or both."`
}

// ServerKeysListCmd shows the keys.
type ServerKeysListCmd struct {
	adminFlags `embed:""`
}

// Run shows the keys.
func (c *ServerKeysListCmd) Run(*Globals) error {
	var k proto.AdminServerKeys
	if err := c.call(http.MethodGet, proto.AdminPathServerKeys, nil, &k); err != nil {
		return err
	}
	return printServerKeys(k, c.JSON)
}

// ServerKeysRotateCmd starts a rotation.
type ServerKeysRotateCmd struct {
	adminFlags `embed:""`
	X25519     bool          `name:"x25519" env:"NIMBUS_ROTATE_X25519" help:"Replace the X25519 key of registration proofs and the relay. Agents follow at once; the old key is accepted during the grace period."`
	TLS        bool          `name:"tls" env:"NIMBUS_ROTATE_TLS" help:"Replace the self-signed TLS key. Agents learn the new pin now; the certificate changes when the grace period ends."`
	Grace      time.Duration `default:"168h" env:"NIMBUS_ROTATE_GRACE" help:"How long old keys stay valid. Agents offline for all of it must join again (TLS). 0 switches at once."`
}

// Run starts the rotation.
func (c *ServerKeysRotateCmd) Run(*Globals) error {
	if !c.X25519 && !c.TLS {
		return errors.New("choose --x25519, --tls or both")
	}
	var k proto.AdminServerKeys
	if err := c.call(http.MethodPost, proto.AdminPathServerKeysRotate, proto.AdminRotateRequest{X25519: c.X25519, TLS: c.TLS, Grace: c.Grace}, &k); err != nil {
		return err
	}
	if !c.JSON && c.TLS {
		fmt.Println("new join codes carry the new pin only once the certificate has changed; agents that joined before learn it from the server")
	}
	return printServerKeys(k, c.JSON)
}

func printServerKeys(k proto.AdminServerKeys, asJSON bool) error {
	if asJSON {
		return printJSON(k)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "X25519 key\t%s\n", safe(k.PublicKey))
	if k.PreviousPublicKey != "" {
		fmt.Fprintf(tw, "previous key\t%s, accepted until %s\n", safe(k.PreviousPublicKey), k.PreviousUntil.Local().Format(time.RFC3339))
	}
	if k.TLSFingerprint == "" {
		fmt.Fprintln(tw, "TLS\tnot self-signed: no pin")
	} else {
		fmt.Fprintf(tw, "TLS pin\t%s\n", safe(k.TLSFingerprint))
	}
	if k.NextTLSFingerprint != "" {
		fmt.Fprintf(tw, "next TLS pin\t%s, from %s\n", safe(k.NextTLSFingerprint), k.TLSSwitchAt.Local().Format(time.RFC3339))
	}
	return tw.Flush()
}

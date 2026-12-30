package cli

import (
	"fmt"
	"path/filepath"

	"github.com/keans/nimbus/internal/keys"
)

// KeygenCmd creates the node key.
type KeygenCmd struct {
	StateDir string `default:"${state_dir}" env:"NIMBUS_STATE_DIR" type:"path" help:"Directory to write private.key to."`
	Force    bool   `env:"NIMBUS_KEYGEN_FORCE" help:"Overwrite an existing key (the node gets a new identity)."`
}

// Run writes the key and prints the public key.
func (c *KeygenCmd) Run(*Globals) error {
	k, err := keys.Generate()
	if err != nil {
		return err
	}
	path := filepath.Join(c.StateDir, keys.FileName)
	if err := keys.Save(path, k, c.Force); err != nil {
		return fmt.Errorf("save %s: %w (use --force to replace)", path, err)
	}
	fmt.Println(k.PublicKey().String())
	return nil
}

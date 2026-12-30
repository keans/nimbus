package cli

import (
	"fmt"

	"github.com/keans/nimbus/internal/keys"
)

// readAuthKey reads the auth key from path. Files readable by group or
// others are refused.
func readAuthKey(path string) (string, error) {
	k, err := keys.ReadSecret(path)
	if err != nil {
		return "", err
	}
	if k == "" {
		return "", fmt.Errorf("%s contains no auth key", path)
	}
	return k, nil
}

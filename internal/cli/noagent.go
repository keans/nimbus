package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"runtime"

	"github.com/keans/nimbus/internal/service"
)

// noAgent reports whether err says that no agent listens on the socket:
// it does not exist, as when the agent never ran or the Nimbus app runs
// it instead, which has no socket (ADR-0047).
func noAgent(err error) bool { return errors.Is(err, fs.ErrNotExist) }

// noAgentErr explains err if no agent runs here.
func noAgentErr(err error) error {
	if !noAgent(err) {
		return err
	}
	if runtime.GOOS == "darwin" {
		return fmt.Errorf("no nimbus agent runs here (%w).\nIf you use the Nimbus app, its agent runs in the app, which shows the status and the exit nodes.\n"+
			"Otherwise join this Mac with 'sudo nimbus service install --join=<code>', or start the agent with '%s'",
			err, service.StartHint(service.Agent))
	}
	return fmt.Errorf("no nimbus agent runs here (%w).\nJoin this host with 'sudo nimbus service install --join=<code>', or start the agent with '%s'",
		err, service.StartHint(service.Agent))
}

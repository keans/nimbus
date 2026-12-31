package cli

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keans/nimbus/internal/agent"
	"github.com/keans/nimbus/internal/service"
)

// Without an agent, the commands say so, and how to get one.
func TestNoAgentErr(t *testing.T) {
	_, err := agent.FetchStatus(context.Background(), filepath.Join(t.TempDir(), agent.SocketName))
	if !noAgent(err) {
		t.Fatalf("missing socket not recognized: %v", err)
	}
	if msg := noAgentErr(err).Error(); !strings.Contains(msg, "no nimbus agent runs here") ||
		!strings.Contains(msg, "service install --join") || !strings.Contains(msg, service.StartHint(service.Agent)) || !strings.Contains(msg, agent.SocketName) {
		t.Errorf("message: %s", msg)
	}
	other := errors.New("permission denied")
	if noAgentErr(other) != other {
		t.Error("other errors changed")
	}
}

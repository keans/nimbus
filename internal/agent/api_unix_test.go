package agent

import (
	"os"
	"testing"
)

func primaryGID(t *testing.T) int {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("root is always an operator")
	}
	return os.Getgid()
}

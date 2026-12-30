package cli

import (
	"fmt"
	"runtime"

	"github.com/keans/nimbus/internal/version"
)

// VersionCmd prints the version.
type VersionCmd struct{}

// Run keeps the release identifier on the first line.
func (VersionCmd) Run(*Globals) error {
	fmt.Printf("nimbus %s\nCommit:    %s\nBuilt:     %s\nPlatform:  %s/%s\n",
		version.Version, version.Commit, version.BuildDate, runtime.GOOS, runtime.GOARCH)
	return nil
}

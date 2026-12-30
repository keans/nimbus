// Command genunits writes the systemd units the deb and rpm packages ship
// into a directory (ADR-0059), so they match what 'nimbus service
// install' writes. The release build runs it:
//
//	go run ./internal/service/genunits bin/packaging
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/keans/nimbus/internal/service"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: genunits <dir>")
		os.Exit(2)
	}
	files, err := service.PackageFiles("/usr/bin/nimbus")
	if err == nil {
		err = os.MkdirAll(os.Args[1], 0o755)
	}
	for name, content := range files {
		if err != nil {
			break
		}
		err = os.WriteFile(filepath.Join(os.Args[1], name), []byte(content), 0o644)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "genunits:", err)
		os.Exit(1)
	}
}

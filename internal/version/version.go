// Package version holds build metadata shared by the CLI and embedded core.
// Release builds set these strings with the Go linker's -X option.
package version

var (
	Version   = "0.1.0-dev"
	Commit    = "unknown"
	BuildDate = "unknown" // UTC, RFC 3339
)

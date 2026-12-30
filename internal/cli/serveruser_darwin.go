//go:build darwin

package cli

// defaultServerUser: on macOS the server runs as root (ADR-0058).
const defaultServerUser = "root"

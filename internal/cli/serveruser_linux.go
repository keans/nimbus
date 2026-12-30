//go:build linux

package cli

// defaultServerUser runs the server installed by 'server init' as its own
// user (ADR-0058).
const defaultServerUser = "nimbus"

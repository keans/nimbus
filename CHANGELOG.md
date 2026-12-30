# Changelog

## 0.1.1 — 2026-12-30

### Documentation

- Shortened the README and moved detailed instructions into guides for [installation](docs/installation.md), [commands](docs/commands.md), [operations](docs/operations.md) and [development](docs/development.md).
- Expanded the [Apple integration guide](docs/api.md#in-the-macos-and-ios-apps) and [project comparison](docs/about.md#related-projects). The documentation site now includes the changelog and license.

## 0.1.0 — 2026-12-30

Initial version of Nimbus, a self-hosted WireGuard mesh for Linux and macOS.

### Networking

- Join nodes with a code and reach them by hostname or stable overlay address. IPv4 is enabled by default, with optional IPv6.
- Connect peers directly across NAT. When a direct connection fails, relay encrypted traffic over UDP or HTTPS.
- Share approved subnets or route internet traffic and DNS through an exit node.

### Security and privacy

- Control access between nodes, revoke devices and rotate node and server keys.
- Use `--exit-node-required` to block internet traffic while the selected exit node is unavailable. Local networks remain reachable.
- See DNS bypass warnings in `nimbus status`. On Linux and macOS, `--exit-dns-required` blocks off-tunnel TCP and UDP traffic to ports 53 and 853 while an exit is selected. It does not cover DNS over HTTPS.

### Administration and apps

- Set up the server with `nimbus server init` and run nodes as systemd or launchd services.
- Diagnose connectivity with `nimbus doctor`, monitor Prometheus metrics, review the audit log and back up or restore the server database.
- Query the versioned local API or embed the Go core in a macOS or iOS Network Extension using the Swift package.
- Inspect the version, commit, UTC build time and target platform with `nimbus version`.

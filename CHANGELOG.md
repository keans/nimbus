# Changelog

## Unreleased

The first planned release is `v0.1.0`.

### Added

- Create a WireGuard mesh with a coordination server, join codes and managed access rules.
- Route traffic through exit nodes and subnet routers, and resolve mesh names with built-in DNS.
- Run the agent on Linux and macOS or embed the core in a macOS or iOS Network Extension.
- Block off-tunnel DNS on Linux and macOS with `--exit-dns-required` while an exit node is selected.
- Inspect the version, commit, UTC build time and target platform with `nimbus version` or the agent's local API.

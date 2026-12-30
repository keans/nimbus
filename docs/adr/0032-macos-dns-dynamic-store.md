# 0032. Bare names on macOS through the system configuration

- Status: accepted, amended by [0062](0062-all-dns-through-the-exit-node-everywhere.md)
- Date: 2026-12-29
- Amends: [0031](0031-name-resolution.md)

## Context

ADR-0031 points macOS at the agent's DNS server with a file in `/etc/resolver`. That routes queries for `<hostname>.<domain>` correctly, but macOS never uses such a file's domain as a search domain, so `ssh laptop` fails where it works on Linux.

macOS builds its resolver configuration in `configd` from the system configuration's dynamic store, the way VPN clients add their DNS. A service's DNS entry with `SupplementalMatchDomains` becomes a resolver for those domains. Unless the entry sets `SupplementalMatchDomainsNoSearch`, configd also appends the domains to the search list of the default resolver.

## Decision

- On macOS, the agent publishes `State:/Network/Service/nimbus.<domain>/DNS` with `scutil`. It sets `ServerAddresses` to its overlay address, `SupplementalMatchDomains` to the mesh domain, and `SupplementalMatchDomainsNoSearch` to 0. It removes the key when it stops, and the next start overwrites a key that a crashed agent left behind.
- scutil exits with status 0 even when a command fails, so the agent reads the key back to confirm the change took effect.
- If publishing fails, the agent falls back to the `/etc/resolver` file of ADR-0031, which serves full names only. It removes a file it wrote earlier before trying again, so the two never both exist.
- `nimbus status` names the method in use: `system configuration (scutil)` or `/etc/resolver (full names only)`.

## Consequences

- Bare names work on macOS as on Linux with systemd-resolved.
- The mesh domain is searched for every single-label name on the Mac. That is the same trade-off as on Linux.
- The key lives in configd's memory: it disappears when configd restarts or the Mac reboots, and a crashed agent leaves it behind until the next start or reboot.
- Like the rest of the macOS network setup, this has no automated test: CI and the e2e test run Linux. `scutil`'s syntax was checked on macOS without root, and a manual check script publishes a test domain and confirms both the resolver and the search domain.

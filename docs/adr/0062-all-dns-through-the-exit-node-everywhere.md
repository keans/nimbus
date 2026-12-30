# 0062. All DNS through the exit node on macOS and without systemd-resolved

- Status: accepted, amended by [0064](0064-keep-dns-on-the-exit-node.md), [0071](0071-privacy-of-locations-and-lookups.md)
- Date: 2026-12-30
- Amends: [0031](0031-name-resolution.md), [0032](0032-macos-dns-dynamic-store.md), [0034](0034-dns-through-exit-node.md)

## Context

While a node uses an exit node, its agent forwards names outside the mesh to the exit node's agent ([ADR-0034](0034-dns-through-exit-node.md)). Only systemd-resolved also sent the system's own queries there (`~.` on the tunnel link). On macOS the mesh domain was a supplemental resolver only ([ADR-0032](0032-macos-dns-dynamic-store.md)). On Linux without systemd-resolved, the names went into the hosts file ([ADR-0031](0031-name-resolution.md)). Everywhere else, every other lookup went to the local network's resolver, so the network the exit node was meant to hide from saw every name.

Taking over the system's resolver changes state the agent does not own. It must be undone when the agent stops or the exit node goes away, and also after the agent crashes, or the host is left asking a dead address.

## Decision

While an exit node is in use, the agent also points the system's default resolver at its own DNS server. That server answers mesh names itself and forwards every other name to the exit node.

- **Linux without systemd-resolved:** the agent writes `/etc/resolv.conf`, with `nameserver <overlay address>`, `search <domain>` (bare names work too) and a marker line. The file is written in place, not replaced, because containers bind-mount it. The original goes first into `/etc/resolv.conf.nimbus-orig`, synced, before the file is changed.
- **macOS:** the agent replaces the DNS of the primary network service (`PrimaryService` in `State:/Network/Global/IPv4`) in the dynamic store. That is the `State:` key, which the DHCP client writes, and the `Setup:` key if servers were set by hand, since those win. The originals go into `/var/run/nimbus-dns.json` first, and caches are flushed. `/var/run`, like the dynamic store, is cleared at boot, so the backup outlives a crashed agent but not a reboot, which needs no restore.
- **Undo:** when the exit node goes away, when the agent stops, or before the agent configures names again, the originals are put back. A `resolv.conf` that something else has rewritten meanwhile (no marker), such as a DHCP client, is left as it is. Bringing up the interface also restores from a leftover backup, so a crashed agent is undone by the next start, `--no-dns` included.
- The status's `dns` says so: `/etc/resolv.conf, all names through the exit node`, or the macOS method with `, all names through the exit node`.

## Consequences

- With an exit node, the local network sees no lookups from a macOS node, or from a Linux node without systemd-resolved.
- The agent does not re-assert its settings. A DHCP renewal that rewrites `resolv.conf` or the primary service's DNS, or a switch to another primary service (say, from Wi-Fi to Ethernet), sends lookups to the local network again until the exit node or the domain changes. Watching for that is left for later.
- On macOS only DNS entries made of strings, numbers and lists are restored; that covers what the system writes.
- The Linux side is in the end-to-end test: node1, without systemd-resolved, takes over the bind-mounted `resolv.conf` with node3 as exit node and gives it back when the approval is withdrawn. Taking over and restoring, crash recovery and a rewritten file are unit-tested. The macOS side is unit-tested against a fake `scutil` holding the store's keys, but not on a real Mac as root.

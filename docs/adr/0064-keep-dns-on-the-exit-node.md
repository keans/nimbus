# 0064. Keep DNS on the exit node after network changes

- Status: accepted
- Date: 2026-12-30
- Amends: [0062](0062-all-dns-through-the-exit-node-everywhere.md)

## Context

While a node uses an exit node, the agent sends all its DNS there by taking over the system's resolver once ([ADR-0062](0062-all-dns-through-the-exit-node-everywhere.md)): `/etc/resolv.conf` on Linux without systemd-resolved, and the primary network service's DNS on macOS. Others write the same places. A DHCP client rewrites `/etc/resolv.conf`, or the service's `State:` DNS key, at every lease renewal. On macOS a change in the network settings rewrites the `Setup:` key, and moving from Ethernet to Wi-Fi makes another service the primary one. After any of these, lookups go to the local network again, often unnoticed, while the exit node keeps carrying the traffic. systemd-resolved keeps the tunnel link's settings itself and is not affected.

## Decision

The agent checks the takeover on every network check (every 5 seconds), only while it sends every name through the exit node and has taken the resolver over.

- **Linux:** if `/etc/resolv.conf` no longer starts with the agent's marker or no longer names the agent's address, the agent takes it over again. The rewritten file replaces the backup in `/etc/resolv.conf.nimbus-orig`.
- **macOS:** if the primary service is the one taken over, the agent reads its `State:` and `Setup:` DNS keys. A key whose servers are no longer the agent's is replaced again, and its new value replaces the original in the backup. A `Setup:` key that appeared meanwhile, with servers set by hand, is taken over too; one that was removed is not put back later. If another service is now the primary one, the old service gets its DNS back and the new one is taken over, as at the start.
- The undo, when the exit node goes away or the agent stops, puts back the latest original: what the DHCP client or the user set last, not what was there when the exit node was chosen.
- The agent logs each new takeover, and a failing one once until its error changes.

## Consequences

- A renewal or a network switch sends lookups to the local network for at most one network check, about 5 seconds, plus the cache of the resolver that saw the change.
- The check reads one small file, or runs `scutil` up to three times, every 5 seconds while every name goes through an exit node. It costs nothing otherwise.
- The agent only compares the server addresses. If something else rewrites a key with the agent's address in it, the agent leaves it alone.
- Unit tests cover a rewritten `resolv.conf` and its restore, and on macOS a DHCP renewal, servers set by hand meanwhile, and a new primary service, against a fake dynamic store. The end-to-end test rewrites node1's `resolv.conf` while it uses node3 as its exit node and waits for the agent to take it over again.

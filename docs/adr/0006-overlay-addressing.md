# 0006. Overlay addressing: IPAM from a CGNAT range, /32 per node

- Status: accepted, amended by [0014](0014-node-removal-and-revocation.md), [0029](0029-ipv6-overlay.md)
- Date: 2026-12-29

## Context

Every node needs a stable overlay IP that does not collide with the LANs the nodes sit on.

## Decision

- The server allocates IPv4 addresses from `--cidr`. The default is `100.80.0.0/16`, inside the CGNAT range `100.64.0.0/10`, which is rarely used on LANs.
- `internal/server/ipam` never hands out the network address, the first host (reserved for a future gateway or DNS) or the broadcast address.
- It allocates round-robin, so a released address is not reused right away.
- A node keeps its address for as long as its WireGuard public key stays the same. Re-registering the same key returns the same IP.
- In the WireGuard config each peer gets `AllowedIPs = <ip>/32`.
- The local interface gets the address and a route for the whole overlay prefix.

## Consequences

- Addresses stay stable across restarts and endpoint changes.
- IPv6 overlay addresses are not supported yet. That needs a follow-up ADR.
- Nodes are never removed from the store automatically, so their addresses stay reserved. An admin "delete node" command is future work.

# 0002. Central coordination server, peer-to-peer data plane

- Status: accepted, amended by [0013](0013-validate-control-plane-data.md), [0027](0027-relay.md), [0030](0030-exit-nodes.md), [0057](0057-remove-stale-nodes.md)
- Date: 2026-12-29

## Context

In a WireGuard mesh every node must know every other node's public key, overlay address and endpoint. The options:

- **Static config files:** simple, but every join means editing every node.
- **Fully decentralised membership** (gossip, DHT): no single point of failure, but much harder to get right and to secure.
- **Coordination server:** the model of Tailscale/Headscale and Netmaker. A central server holds membership while the data flows directly between peers.

## Decision

We will run a central **coordination server** (`nimbus server`) that:

- authenticates joining nodes ([0008](0008-authentication.md)),
- assigns overlay addresses ([0006](0006-overlay-addressing.md)),
- distributes the network map to every node ([0005](0005-control-protocol.md)).

The server holds **no** WireGuard keys of its own and never forwards packets. Nodes build a full mesh: every node has every other online node as a WireGuard peer.

## Consequences

- Membership changes propagate automatically, within the time of one long-poll.
- The server is a single point of failure for the *control plane* only. Existing tunnels keep working while it is down, but joins and changes stall.
- A compromised server can inject peers into the mesh, so the server is part of the trusted computing base.
- A full mesh needs O(n²) tunnels. That is fine for the hundreds of nodes we target, not for tens of thousands.

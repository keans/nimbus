# 0013. Validate control-plane data on server and agent

- Status: accepted, amended by [0015](0015-endpoint-policy.md), [0026](0026-nat-traversal.md), [0029](0029-ipv6-overlay.md), [0030](0030-exit-nodes.md), [0033](0033-subnet-routes.md)
- Date: 2026-12-29
- Amends: [0002](0002-coordination-server.md), [0009](0009-no-nat-traversal-v1.md)

## Context

The review found three problems with data passed through the control plane:

- **An empty endpoint host broke every node.** An endpoint such as `:51820` passed validation. wireguard-go then rejected it and aborted the *entire* config update at that line. One bad member stopped every other node from applying any later peer changes.
- **The agent applied the server's settings without checks.** A prefix of `0.0.0.0/0` would route all host traffic into the tunnel. Peer addresses outside the overlay let a peer forge source addresses.
- **Hostnames could hold anything,** including terminal escape sequences printed by `nimbus status`, and could copy another node's name.

## Decision

The rules live in `internal/proto/validate.go` and are used by both sides.

**Server (on register):**
- **Hostname:** 1–63 characters of `[A-Za-z0-9._-]`. A name already used by another node gets a `-2`, `-3`, … suffix, compared case-insensitively. The assigned name is returned in the response.
- **Endpoint:** `host:port` with a non-empty host and a port from 1 to 65535. A literal IP must not be unspecified, multicast or broadcast.
- **Overlay prefix:** IPAM refuses prefixes wider than /8.

**Agent (defence in depth; the server is still trusted for membership):**
- **Registration:** the prefix must be IPv4, between /8 and /30, with no host bits set. The node's own address must be a host address inside it.
- **Peers:**
  - Each allowed IP must be a single IPv4 /32 inside the overlay. It must not be the node's own address or claimed by another peer.
  - Endpoints must resolve to a usable unicast address.
  - Invalid peers are skipped and reported.
- **Applying:** each peer is configured in its own `IpcSet` call. A peer the device rejects is removed again and skipped; the others are applied.
- **Output:** `nimbus status` replaces non-printable characters in anything that came from the network.

## Consequences

- A misbehaving or compromised member can no longer break the mesh for everyone, and a compromised server can no longer take over the host's routing table.
- A peer update takes one UAPI call per changed peer instead of one per map. That is negligible at our scale.
- Hostnames may differ from the OS hostname: they are sanitised, and suffixed when the name is taken.

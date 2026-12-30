# 0033. Subnet routes

- Status: accepted, amended by [0038](0038-access-rules.md), [0055](0055-exit-nodes-and-subnet-routers-on-macos.md)
- Date: 2026-12-29
- Amends: [0013](0013-validate-control-plane-data.md), [0030](0030-exit-nodes.md)

## Context

Many hosts cannot run an agent: printers, NAS boxes, cloud services in a private network. They should still be reachable from the mesh through a node on their network, a subnet router. As with exit nodes (ADR-0030), the router receives traffic meant for others, and peers send traffic into networks the server names. So the node has to offer the network, and the administrator has to approve it. A route must also not disturb a client that is on that network itself.

## Decision

- **The offer.** A Linux node offers networks with `nimbus up --advertise-routes=192.168.1.0/24,…` (env `NIMBUS_ADVERTISE_ROUTES`, config key `advertise-routes`, remembered; `none` clears it). The registration carries `advertise_routes`.
- **Validation.** Server and agent apply the same rules to offered and received routes:
  - a prefix with no host bits set;
  - no wider than /8 for IPv4 or /16 for IPv6, so no default route: that is what exit nodes are for;
  - unicast space that is neither loopback, multicast nor link-local;
  - no overlap with the overlay prefixes;
  - at most 64 per node, with no duplicates.
- **The approval.** `nimbus nodes routes <node> <prefix>…` sets the approved routes, `all` approves every route the node offers now, and `none` withdraws them. Without arguments the command shows offered and approved routes. `nimbus nodes list` shows them in a `ROUTES` column, with unapproved ones marked `(pending)`. Each peer in the map carries `routes`: the routes that are both offered and approved.
- **Clients** add a peer's routes to its WireGuard allowed IPs. A route another peer already claims is ignored and reported, and the peer itself is kept. IPv6 routes need an IPv6 overlay (ADR-0029). The agent routes them into the TUN unless the host is on an overlapping network itself; `nimbus status` lists those as `local`. Routing that network away would cut the host off from it, and its own path to the network works already.
- **One routing mechanism.** Exit routes (ADR-0030) become one case of a general set of prefixes routed into the TUN. Bypass host routes for the server and the peers' endpoints are added wherever any of these prefixes would capture them, so a peer whose endpoint lies in a routed subnet still connects directly.
- **The router.** For its approved routes, the agent:
  - enables IPv4 forwarding;
  - accepts forwarded traffic from the TUN to those networks only;
  - masquerades it behind its own address, so hosts there need no route back to the overlay;
  - drops any other traffic arriving from the TUN, unless it is also an approved exit node.
  Exit-node and subnet rules are one rule set, rebuilt in a fixed order on every change, so approved subnets stay reachable through an exit node that otherwise blocks private ranges. macOS cannot be a subnet router.

## Consequences

- Hosts behind a subnet router see connections coming from the router's address, not from the original node. Connections can only be opened from the mesh into the subnet, not the other way.
- Two routers for the same prefix give no failover: the first peer in the map wins.
- Overlapping but unequal routes follow WireGuard's longest-prefix match.
- No access rules yet: every node can reach every approved subnet (see `TODO.md`).
- The e2e test covers:
  - routes that are not approved, which are not used;
  - two routers, each giving a peer access to its LAN;
  - a client on the routed LAN, which keeps it local;
  - withdrawing an approval.
- The macOS client side shares the route code with exit nodes and has no automated test there.

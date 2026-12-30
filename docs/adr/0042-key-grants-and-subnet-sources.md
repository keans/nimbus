# 0042. Tags and roles from auth keys; subnet hosts as sources

- Status: accepted
- Date: 2026-12-30

## Context

ADR-0038 left two gaps in access rules.

- **New nodes are not covered.** A new node had no tags until an administrator set them, so tag-based rules did not cover it at first. Exit-node offers and subnet routes also waited for a separate approval, so provisioning a router took two steps on two hosts.
- **Only nodes could be sources.** While a policy was set, hosts behind a subnet router (ADR-0033) could not start connections into the mesh: no rule could name them, and no node accepted their packets.

## Decision

**Grants on auth keys.**
- `nimbus authkeys create` takes `--tag` (repeatable), `--approve-exit` and `--approve-routes all|<prefixes>`. The key stores them.
- When a node is admitted with the key, it gets the tags. If it offers to be an exit node, the offer is approved. Its advertised routes are approved if they lie inside one of the key's prefixes, or all of them with `all`.
- The grants apply only at admission. Routes the node advertises later, and tags it should have later, need the administrator as before.
- The node cannot ask for grants. They are part of the key the administrator made, and whoever can create keys (the server host or an admin node, ADR-0037) can already set tags and approve roles.
- `authkeys list` shows each key's grants, and the server logs what a key granted to which node.

**Prefixes as sources.**
- A rule's `from` may hold a prefix. It covers the nodes whose overlay address it contains, and the hosts behind approved subnet routes inside it.
- For a destination node, the server includes the router as a peer. It adds to that peer's routes the part of the router's subnet that may reach the node, so WireGuard accepts packets from those hosts and the answers go back through the router.
- The node's packet filter allows the prefix as a source. The router sees the destination node as a peer.
- `acl test` accepts an address as the source, such as `nimbus acl test 192.168.1.5 web tcp:443`.
- The router's forwarding rules now accept connections from its subnets into the tunnel (`FORWARD -o <tun> -s <route>`), so this works when the host's FORWARD policy is DROP. The receivers' filters decide what gets in.

## Consequences

- A provisioning key such as `--tag server --approve-routes 10.0.0.0/8` sets new routers up completely when they join.
- A reusable key with grants is worth more to an attacker: anyone holding it joins with those tags and roles. Keep such keys short-lived, and revoke them after use.
- A destination that a subnet may reach gets a route to that part of the subnet. Sending into it on its own still needs a rule, which the router's filter enforces.
- Hosts on a subnet need a route to the overlay through the router (on the LAN's gateway or on the hosts); Nimbus does not set that up.
- This amends ADR-0038.

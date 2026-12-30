# 0071. Privacy of node locations and DNS lookups

- Status: accepted
- Date: 2026-12-30
- Amends: [0026](0026-nat-traversal.md), [0062](0062-all-dns-through-the-exit-node-everywhere.md)

## Context

A privacy review found four places where Nimbus revealed more than it needs to:

- **LAN addresses.** Every node got every peer's local endpoint, the peer's address in its own private network (ADR-0026). Only peers behind the same public address use it: the agent ignores it otherwise. Everyone else still learned which private network each device was on.
- **The server log.** At info level the server logged each registration with the node's public endpoint, local endpoint and client address. An agent registers again whenever its endpoint changes, so the log became a history of where each device had been, kept as long as the logs are kept. Binary downloads logged the client address too.
- **Hostnames.** The agent defaults to the machine's host name. It often contains the owner's name, as in "annas-macbook-pro", and every peer, the server log, the mesh DNS and the per-peer metrics labels show it.
- **DNS around the exit node.** While an exit node carries a node's traffic, the agent sends all DNS there by taking over the system's resolver (ADR-0062). If that is not in effect, lookups go to the system's own resolver, usually on the local network, which the exit node was meant to bypass. The causes are DNS turned off, no mesh domain, a takeover that failed, or a resolver that was changed again and could not be retaken (ADR-0064). The agent then said only "hosts file" in `nimbus status`, even with `--exit-node-required`.

## Decision

- **The server sends a peer's local endpoint only to nodes that advertise the same public address.** This is the agent's own condition for using it, so connections do not change.
- **Addresses only at debug level.** The info-level lines for registrations and downloads name the node, its hostname and its overlay address, but not its endpoints or client address. A debug line with the addresses follows (`--log-level debug`). The other places that log a client address stay as they are: rejected registrations, refused relay streams, the per-address connection cap and remote admin requests. They are security events, and the address is what an administrator acts on.
- **The agent reports lookups that bypass the exit node in use.** It logs a warning with the reason when they start, and an info line when they go through the exit node again. `nimbus status` shows the reason on a `WARNING` line, and the JSON status carries it as `exit_dns_bypass`. The agent does not block those lookups, not even with `--exit-node-required`. Its own lookups of the server's name use the same resolver, and ADR-0056 keeps a resolver on the local network reachable for that reason. A node with DNS turned off, or a mesh without a domain, is a configuration the administrator chose; the warning makes its cost visible.
- **The README says what peers and the server learn**: hostnames, public addresses and, with an exit node, the lookups and connections. It recommends `--hostname` for a name that does not identify the owner.

## Consequences

- A member learns the public address of the peers it may reach, which direct connections need, but no longer their private networks. A peer that roams onto the same NAT gets the local endpoint with its next map, because the map changes with every endpoint.
- Troubleshooting connectivity from the server log needs `--log-level debug` now.
- The DNS warning names the reason but cannot fix it. An administrator who wants a block instead must make sure the takeover works.
- The default hostname is unchanged. Changing it would rename existing nodes.

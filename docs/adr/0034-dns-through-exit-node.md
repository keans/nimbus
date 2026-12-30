# 0034. DNS through the exit node, and reverse lookups

- Status: accepted, amended by [0038](0038-access-rules.md), [0062](0062-all-dns-through-the-exit-node-everywhere.md)
- Date: 2026-12-29
- Amends: [0031](0031-name-resolution.md)

## Context

With an exit node (ADR-0030), a node's internet traffic leaves through another node, but its DNS queries still go to whatever resolver its network handed out. A resolver on the local network is reached directly, outside the tunnel, so the local network still sees every name the node looks up. A public resolver sees the queries come from the exit node, but each client still picks its own resolver, unlike the rest of its traffic. The agent's DNS server (ADR-0031) also refused names outside the mesh, and it could not answer reverse lookups of overlay addresses: `ping` and `ss -r` showed numbers instead of names, as did logs.

## Decision

- **Reverse lookups.** The agent's DNS server answers PTR queries for addresses in the overlay prefixes, IPv4 and IPv6, with `<hostname>.<domain>.`. An unknown overlay address gets NXDOMAIN. The system sends it the reverse zones that cover the overlay prefixes. Where a prefix does not end on an octet or nibble boundary, that takes up to 256 zones (a /10 is 64 `in-addr.arpa` zones).
  - On Linux with systemd-resolved, the zones are routing-only domains (`~80.100.in-addr.arpa`).
  - On macOS, the zones go into a second DNS service in the dynamic store, which is not searched.
  - The hosts-file fallback covers reverse lookups already.
- **Names outside the mesh.** The DNS server forwards every name that is not the mesh's to an upstream, unchanged, over UDP, and over TCP when the answer is truncated. It waits up to 3 seconds and runs at most 64 forwards at once. A failure gives SERVFAIL. Names in the domain and the overlay's reverse zones are never forwarded. Without an upstream, other names are still refused, as before. The upstream is:
  - **on an approved exit node:** the first `nameserver` in the host's `/etc/resolv.conf` that is not its own overlay address, for example systemd-resolved's `127.0.0.53` or a container runtime's resolver. An exit node that uses another exit node still resolves through its own host, so two exit nodes never pass queries back and forth.
  - **on a node using an exit node:** the exit node's agent at its overlay address, port 53. The queries travel inside the tunnel and leave the mesh as the exit node's own lookups. When the exit node goes away, the upstream goes too.
- **Capturing the system's queries.** While a node uses an exit node, it sends all of the system's DNS to the agent where it can do that safely and undo it:
  - On Linux with systemd-resolved, the link also gets the routing domain `~.` and `default-route yes`. Other names then go to the agent, and on to the exit node, instead of to the network's resolver. Stopping the exit node reverts this.
  - macOS keeps its own resolvers for names outside the mesh: making the agent the primary resolver means taking over the primary service's DNS, which this agent does not do yet. The queries still travel through the exit node's tunnel unless the resolver is on the local network.
  - In the hosts-file fallback the system is not changed. An administrator can point `/etc/resolv.conf` at the overlay address by hand.
- `nimbus status` shows the upstream (`dns_upstream`), and the agent logs changes to it.

## Consequences

- With systemd-resolved and an exit node, the local network sees no DNS queries from the node. The exit node's resolver sees the queries and their source, an overlay address. This is the same trust the node already places in the exit node for its traffic.
- An exit node is a recursive resolver for the mesh, reachable only on its overlay address. No access rules restrict who may use it (see `TODO.md`).
- Every outside name now passes through two agents before reaching a resolver. The agents do not cache. The exit node's resolver usually does.
- DNSSEC-validating clients still work: queries and answers are passed on unchanged.
- The e2e test covers:
  - a reverse lookup of a peer;
  - a name that only the exit node's resolver knows, resolved by a client through its own agent;
  - the same query refused once the exit node is off.
- The resolved and macOS settings have no automated test, as in ADR-0031 and ADR-0032.

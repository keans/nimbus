# 0038. Access rules

- Status: accepted, amended by [0042](0042-key-grants-and-subnet-sources.md)
- Date: 2026-12-30

## Context

Every node could reach every port on every other node, every approved subnet, and could use every approved exit node. In a mesh that mixes laptops, servers and a home router, an administrator needs to say who may reach whom, and on which ports. The rules must work on Linux and macOS alike (ADR-0010). They must not depend on a firewall tool such as iptables or pf. They must also cover traffic that a node forwards as subnet router (ADR-0033) or exit node (ADR-0030), not only traffic to the node itself.

## Decision

We will add an access policy that the administrator sets on the server, and enforce it in two places.

**The policy.** It is a list of rules, each with `from`, `to` and optional `ports`. Traffic is denied unless a rule allows it. Without a policy, everything is allowed, as before, so existing meshes keep working.
- Sources are `*`, a node's host name, or `tag:<tag>`. An administrator gives nodes tags with `nimbus nodes tags NODE TAG…`.
- Destinations are the same, plus a subnet prefix for addresses behind approved routes, `exit` for the internet through any exit node, and `exit:<node>` for one exit node.
- Ports are `*` (the default), `icmp`, `tcp:22`, `udp:53`, a range like `tcp:8000-8100`, or a bare port for both TCP and UDP.
- `nimbus acl set FILE` reads YAML or JSON. `nimbus acl show`, `nimbus acl clear` and `nimbus acl test FROM TO [PORT]` complete the commands.
- The policy is stored in bbolt and served through the admin API, so admin nodes can manage it too (ADR-0037).
- When the policy is set, host names are bound to the ids of the nodes that have them. A node that later joins under a name the policy uses does not inherit its rules; setting the policy again rebinds the names. A name that no node has is refused: use a tag for nodes that have not joined yet.

**Map filtering on the server.**
- A node's map contains only the peers it may send to or receive from. Other nodes do not learn its key, address or endpoint.
- A peer's routes are only those the node may use, so the agent does not route the others into the tunnel.
- A peer is marked as exit node only if the node may use it.

**A packet filter in the agent.**
- The server compiles each node's map into a `Filter`: the source and destination prefixes and ports that the node lets in from the tunnel.
- The filter's destinations are the node's own addresses, its approved routes, narrowed to what the rule names, and, for rules that allow an exit node, every address outside the overlay and the node's routes.
- Users of an exit node may also reach its DNS port, so that name resolution through the exit node keeps working (ADR-0034).
- The agent applies the filter between wireguard-go and the TUN device, so the operating system never sees a refused packet.
- Rules describe who may start a connection. Answers pass without a rule:
  - TCP segments other than a connection request (SYN without ACK).
  - UDP datagrams that answer a flow the node sent within two minutes.
  - ICMP other than echo requests.
  - Fragments after the first.
- A filter that does not validate lets nothing in. Failing open would ignore the administrator's rules.
- `nimbus status` shows the number of rules and the refused packets.

## Consequences

- Both ends enforce the policy. Even a node with modified software, which sends to a peer it was not shown, is stopped by the receiver's filter.
- The filter is stateless for TCP. A peer that crafts segments without SYN reaches a listening port only through an established connection, which needs a SYN first. Probing a closed port with such segments can still reveal that the port is closed. This is a deliberate trade-off against a full connection tracker in the agent.
- Only nodes are sources. Hosts behind a subnet router cannot be named in `from`: while a policy is set, connections they start toward the mesh are refused, and answers to connections from the mesh pass.
- Rules match addresses, so a rule follows a node across address changes only through the next map. The server sends a new map to every node on each change, as before.
- Tags are set by the administrator, not claimed by nodes at join time. An auth key cannot hand out tags. This could be added later.
- A large mesh with many rules makes maps larger, because each filter lists the addresses of the matching sources.
- This amends ADR-0030, ADR-0033 and ADR-0034, which said that there were no access rules.

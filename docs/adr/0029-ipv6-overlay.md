# 0029. Optional IPv6 overlay addresses, derived from the IPv4 ones

- Status: accepted
- Date: 2026-12-29
- Amends: [0006](0006-overlay-addressing.md), [0013](0013-validate-control-plane-data.md)

## Context

ADR-0006 gives every node one IPv4 address from a CGNAT prefix. Some applications prefer or need IPv6, and an IPv4-only overlay leaves them out. Not every host can use IPv6, though: it may be disabled in the kernel, in containers or by policy. So the feature has to stay optional, and a network that does not use it must behave exactly as before.

## Decision

- **Off by default.** `nimbus server --cidr6=<prefix>` (env `NIMBUS_CIDR6`, config key `cidr6`) turns it on. Without it, nothing changes: no IPv6 field is sent, and agents configure no IPv6.
- **The prefix** must be a unique local prefix (`fc00::/7`, in practice a random `fd../48` subnet as in RFC 4193), between /48 and /120. It must have at least as many host bits as the IPv4 overlay. The server refuses to start otherwise, and agents enforce the same range, so a server cannot route public IPv6 space into a node.
- **Addresses are derived, not allocated.** A node's IPv6 address is the IPv6 prefix with the host part of its IPv4 address: `100.80.0.5` in `100.80.0.0/16` becomes `fd7a:1b2c:3d4e::5` in `fd7a:1b2c:3d4e::/64`. This needs:
  - no second allocator and no new stored data;
  - nothing for nodes registered before `--cidr6` was set, which get their address on their next registration;
  - nothing to keep the two families consistent: the IPv4 and IPv6 address always belong to the same node.
- **Protocol.**
  - The registration response gains `overlay_ip6` and `prefix6`.
  - A peer's `allowed_ips` gains its `/128`.
  - `nimbus status` and `nimbus nodes list` show the IPv6 address.
- **Agent.**
  - The agent validates the IPv6 fields like the IPv4 ones (ADR-0013): both or neither, a ULA prefix in range, and an address inside it.
  - It adds the address to the TUN, without duplicate address detection, since the address is unique by construction, and routes the prefix through it.
  - A peer's `/128` is accepted only inside the announced IPv6 prefix. A peer must still have its IPv4 address.
  - An agent without an IPv6 overlay leaves peers' IPv6 addresses out instead of rejecting the peers.
- **IPv6 is only inside the tunnel.** The underlay (endpoints, STUN, relay) is unchanged and still prefers IPv4 towards the server.

## Consequences

- A dual-stack overlay costs a single flag, and the e2e test pings every pair over both families, relayed pairs included.
- Changing or removing `--cidr6` later changes or removes every node's IPv6 address. Running agents detect the changed address at their next registration and stop with "restart the agent", as for a changed IPv4 address.
- An IPv6-only overlay is not possible: the IPv4 address remains the node's primary identity in the protocol.
- Hosts with IPv6 disabled cannot join a dual-stack overlay: the agent fails to add the address and says which sysctl to check. On macOS the IPv6 configuration (`ifconfig inet6`, `route -inet6`) is covered by `go vet` only, not by a test on a real machine.
- Older agents reject peers that list IPv6 addresses. Agents and servers must be upgraded together, as for ADR-0026, which is acceptable before the first release.

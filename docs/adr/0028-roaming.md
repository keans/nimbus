# 0028. Roaming: follow a node to another network without a restart

- Status: accepted, amended by [0082](0082-relay-first-then-direct.md)
- Date: 2026-12-29
- Amends: [0026](0026-nat-traversal.md), [0027](0027-relay.md)

## Context

A laptop moves between home, office and mobile networks. With ADR-0026 the agent rediscovered its public endpoint every minute, so a changed NAT mapping was fixed. Its local address, however, was fixed at start: the fallback endpoint and the `local_endpoint` that peers behind the same NAT use stayed wrong until a restart.

Two more things broke on a move:

- **The server connection.** The agent talks HTTP/2, which runs every request over one connection. That connection stays bound to an address the node no longer has. In the e2e test a re-registration hung on it until the client's 2-minute timeout.
- **Relayed peers.** Peers relayed on the old network might work directly on the new one, but nothing retried them.

WireGuard handles its own side: its socket is bound to all addresses, its peers roam to the address authenticated packets come from, and on Linux it drops cached source addresses when routes change.

## Decision

- **Detect.** Every 5 seconds the agent asks the kernel which local address it would use towards the server's API address. It connects a UDP socket, which sends nothing. The API address is resolved at most once a minute. If there is no route (offline), nothing changes until the network is back.
- **React.** When the local address changes, the agent:
  1. uses the new local address as its provisional endpoint (with an explicit `--endpoint`, only the local endpoint changes);
  2. moves its HTTP client to a fresh transport, so new requests open new connections, and cancels the map poll in flight, which reconnects at once;
  3. moves relayed peers back to their direct endpoints; `CheckPaths` relays them again after 15 seconds if needed (ADR-0027);
  4. says hello to the relay from the new address;
  5. rediscovers its public endpoint with STUN and re-registers. Peers learn the new endpoint from the next map; peers that receive the node's packets directly roam even sooner.
- **One loop.** The check replaces ADR-0026's discovery loop. STUN still runs every minute without a move, to catch changed NAT mappings. The loop now runs with an explicit `--endpoint` and without STUN too, because the local endpoint must follow either way.
- **HTTP/2 pings.** The agent's transport sends HTTP/2 pings after 30 seconds without traffic and drops the connection if one gets no answer within 15 seconds. A connection lost without the node moving, for example when a NAT forgets it, is then noticed within a minute rather than at the 2-minute client timeout.

## Consequences

- A node that moves reconnects within seconds, without a restart. The e2e test moves a running node to another address and checks that every peer reaches it again.
- A move is noticed only if the address towards the server changes. Moving between two networks that hand out the same private address behind different NATs is caught by the minute-by-minute STUN check instead.
- The overlay address does not change on a move; it belongs to the node's key (ADR-0006).
- A move to a network without a route to the server leaves the mesh untouched until the server is reachable again. Peers that the node can still reach directly keep working.

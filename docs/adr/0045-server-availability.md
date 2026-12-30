# 0045. Server availability

- Status: accepted
- Date: 2026-12-30

## Context

There is one coordination server (ADR-0002). While it is down, running agents keep their WireGuard configuration and direct tunnels keep working. But the server is also the relay (ADR-0027), the only way to join or change the mesh, and the place that tells peers where a node moved (ADR-0028).

One gap was worse than it needed to be: an agent registered before bringing up its interface. After a reboot or a crash during an outage, it could not start at all and retried until the server came back, so a short outage took down every node that restarted in it.

What happens during an outage was not documented, nor how to replace a lost server host.

## Decision

- **Agents start from their last map.**
  - After each new map, the agent saves the map, its registration and the server's key and relay settings to `network.json` (0600: it holds the node token) in the state directory.
  - At start, server requests are bounded at 20 seconds. If the server does not answer (connection error, timeout, or a 5xx from a proxy), and the saved state belongs to the same server URL and the same node key, the agent comes up from it: interface, peers, access rules, routes and names. It registers once the server answers, and then takes the current map.
  - Endpoint discovery at start gets 5 seconds of those 20, and the saved state keeps the endpoint found last, so peers behind the same NAT are still reached on their local endpoints.
  - While the server is unreachable, no peer is moved onto the relay, which is down too. Relayed peers go back to their direct endpoints, the only path left: when one end of a pair restarts, the other would otherwise give up on the direct path and wait on a dead relay.
  - A refusal is no outage. If the server answers 401 or 403, or any other 4xx, the agent does not start from the saved state. After a revocation, or a removal it cannot rejoin from, it deletes the state.
- **A cold standby, from backups.** No replication and no second active server:
  - bbolt has one writer;
  - two servers handing out maps for one mesh would need consensus;
  - the mesh tolerates hours without a server.

  The documented procedure (`docs/availability.md`):
  1. Name the server by a DNS name or a floating IP.
  2. Copy regular backups to a standby host (ADR-0039). They hold the X25519 and TLS keys, so the standby presents the same pin.
  3. On failure: stop the primary, restore the latest backup on the standby, start it, and move the name.

  The map-version rules from ADR-0039 make agents take the restored map at once.
- **Document the outage behaviour** for each part of the mesh, in `docs/availability.md`.

## Consequences

- A node that restarts during an outage is back on its direct tunnels in seconds, with the policy it last had. It cannot learn of changes until the server is back, as before for running nodes.
- A node removed or revoked while it was off, during an outage, comes up from its old map. Its peers have dropped it, so handshakes fail, and it stops as soon as the server answers.
- `network.json` is one more secret in the state directory, of the same kind as `private.key`: the token only authorizes map polls for this node.
- Failover is manual and loses what changed since the last backup. The procedure lists what to check after it.
- Automatic failover, and a relay that does not depend on the server, remain possible later. A second relay needs its own ADR.

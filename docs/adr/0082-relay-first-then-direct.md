# 0082. Start on the relay, move to direct once a probe gets through

- Status: accepted
- Date: 2026-12-31
- Amends: [0027](0027-relay.md), [0028](0028-roaming.md)

## Context

With ADR-0027 a new peer first got its direct endpoint. Only when no WireGuard handshake came within 15 seconds, checked every 5 seconds, did it move to the relay. A pair that needs the relay therefore connected about 20 seconds after a node started, joined, moved or switched networks. The app showed "Connected" all that time while the other device could not be reached.

A WireGuard peer has one endpoint, so the direct path cannot be tried with WireGuard's own packets while traffic goes through the relay. And moving a working relayed peer onto an untried direct path, as roaming did (ADR-0028), interrupted it whenever the direct path did not work.

## Decision

- **Relay first.** Once the relay's address is known, the reconciler sets a new peer, or a peer with a new endpoint, to its relay endpoint. The relay works at once for every pair that reaches the server. A peer whose only change is its addresses keeps its path. Without a relay, or while the server is down (ADR-0045), peers start direct as before.
- **Probes.** Two new frame types use the relay framing on the WireGuard socket. They never pass the relay:
  - `ping` (`NR` 0x04, 8-byte nonce): a node sends it to a relayed peer's direct endpoint.
  - `pong` (`NR` 0x05, the same nonce): the peer answers to the address the ping came from.
  - A ping goes out every second for 15 seconds after a peer is set up, then once a minute. Both sides ping each other, so the pings also punch the holes in both NATs that ADR-0026's keepalives punched before.
- **Who is answered.** A node answers pings only from the IP addresses of its peers' direct endpoints, so its socket reflects nothing to anyone else. The port may differ, because a NAT may have picked another one. A pong counts only if its nonce is one this node sent within 5 seconds, and if it comes from the IP address that was pinged. An off-path sender cannot guess the nonce.
- **Direct found.** On a pong, the peer is set up again with its direct endpoint: removed, then added. WireGuard then starts a handshake on the new path at once, instead of waiting up to two minutes for the next rekey. The other side's WireGuard roams to the direct path when that handshake arrives, and its reconciler records the path as working.
- **Direct lost.** A direct path still gets `DirectTimeout`, now 5 seconds, to show a handshake, and paths are checked every second. If a path a probe found fails, the peer goes back to the relay, and its later probes come twice as far apart each time, up to 15 minutes. This keeps a path that answers pings but does not carry WireGuard from flapping.
- **Roaming (amends ADR-0028).** After a move, relayed peers stay on the relay and probe every second again, instead of being moved to their direct endpoints unchecked.
- **Unchanged:** a relayed path without a handshake for 3 minutes, because the relay is gone, goes direct, and a direct session older than 3 minutes moves to the relay (ADR-0027).

## Consequences

- **Connect time.** A pair connects within about a second of the map arriving, through the relay. Pairs that can connect directly move to the direct path within one or two seconds more. ADR-0027's "about 15–20 seconds" no longer holds.
- **Relay traffic.**
  - Every pair passes its first packets through the relay. The relay therefore carries a little traffic even for pairs that never need it.
  - A relayed pair now also finds a direct path later on, which ADR-0027 left out ("a periodic direct probe is left for later").
- **Path checks.** The agent reads WireGuard's statistics every second instead of every 5. That is one UAPI dump per second.
- **Compatibility.** An older agent ignores pings, so a newer node stays relayed to it. The older one still sends its handshakes directly, and they get through the hole the newer node's pings opened, so WireGuard roams the pair to the direct path in most cases. Agents should be upgraded together, as before the first release.
- **Same NAT.** Peers behind the same NAT also start on the relay, for about a second, before they move to their local endpoints.

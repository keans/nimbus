# 0027. Relay on the coordination server for nodes that cannot connect directly

- Status: accepted, amended by [0028](0028-roaming.md), [0036](0036-server-key-rotation.md), [0063](0063-relay-over-https.md), [0066](0066-dos-limits.md), [0067](0067-hardening-after-review.md), [0082](0082-relay-first-then-direct.md)
- Date: 2026-12-29
- Amends: [0002](0002-coordination-server.md), [0026](0026-nat-traversal.md)

## Context

Hole punching (ADR-0026) needs a NAT that keeps one public port per socket. Symmetric NATs, common in carrier-grade and corporate networks, pick a new port per destination. The port a node discovers with STUN is then useless to its peers, and a node behind such a NAT cannot reach any peer that is itself behind NAT. ADR-0002 kept user traffic off the server. A fallback that forwards packets breaks that, but only for pairs that have no other way to connect.

## Decision

- **Where:** the relay runs on the coordination server's STUN socket (`--stun-listen`, UDP 3478), so there is still one UDP port to open. It is on by default; `--no-relay` turns it off. The server announces it in `GET /api/v1/server-key` (`relay: true`).
- **Frames:** every frame starts with `NR` and a type byte. The first byte `N` (0x4e) can start neither a STUN message (first two bits zero) nor a WireGuard message (type 1–4), so the three share the port and the node's WireGuard socket.
  - `hello` (node → relay): public key, unix-ms timestamp and an HMAC. The HMAC key is derived from X25519(node key, server key), like the registration proof (ADR-0011).
  - `send` (node → relay): 8-byte destination node id, then the WireGuard packet.
  - `recv` (relay → node): 8-byte source node id, then the WireGuard packet.
- **Membership:**
  - A hello is accepted only from a registered node, with a timestamp within 5 minutes and newer than that node's last accepted one, so a replayed hello cannot redirect a node's traffic.
  - The address a hello comes from becomes the node's relay address. Nodes say hello every 25 seconds, which also keeps their NAT mapping towards the relay open. Silence for 75 seconds forgets them.
  - Every forwarded packet re-checks that both nodes are still registered, so removing or revoking a node cuts it off at once.
  - The relay forwards only between such addresses: it is no open proxy, and it never sends more than it receives.
- **Cost of a hello:** membership is checked first (a map lookup), and the derived HMAC key is cached per member. A flood of hellos therefore costs HMACs, not X25519 operations.
- **What the relay sees:** WireGuard ciphertext, node ids, addresses and timing. It cannot read or forge traffic; WireGuard still authenticates every packet end to end.
- **Node side:**
  - The WireGuard socket wrapper from ADR-0026 accepts the UAPI endpoint `relay:<node id>`. It wraps outgoing packets in send frames, and unwraps recv frames that come from the relay address.
  - An unwrapped packet appears to come from `relay:<source id>`. WireGuard's roaming therefore moves the peer onto the relay as soon as authenticated packets arrive through it: only one side needs to decide to switch.
- **Switching:** the reconciler tracks each peer's path. Every 5 seconds it checks WireGuard's handshake times.
  - **Direct to relay:** a direct path with no handshake 15 seconds after it was configured, or with a handshake older than 3 minutes (WireGuard rejects a session's keys after 3), moves to the relay.
  - **Relay to direct:** a relayed path with no handshake for 3 minutes, because the relay is gone, moves back to direct.
  - **New endpoint:** when a peer advertises a new endpoint, it gets another direct try.
  - **Status:** `nimbus status` marks relayed peers.

## Consequences

- Every pair of nodes can connect as long as both reach the server over UDP. Pairs that can connect directly still do; the e2e test checks both cases, with a symmetric NAT built from `MASQUERADE --random-fully`.
- Relayed traffic costs the server bandwidth and adds latency. One server is the only relay, so place it close to the nodes that need it, or run with `--no-relay`.
- Recovery takes time: a pair that needs the relay connects about 15–20 seconds after a node (re)starts, while the direct attempt times out.
- No traffic moves back from the relay to a direct path while the relay works: a later direct path is used only when a peer advertises a new endpoint or the relay fails. A periodic direct probe is left for later.
- The relay header is 11 bytes. With the default MTU of 1420 and an IPv4 underlay, relayed packets still fit in 1500 bytes. Over IPv6 they may fragment; agents prefer IPv4 for the server's address.
- Like STUN, the relay is UDP-only. A node whose network blocks UDP towards the server needs a TCP or HTTPS fallback, which is not built.

# 0026. NAT traversal: STUN on the coordination server and hole punching

- Status: accepted, amended by [0027](0027-relay.md), [0028](0028-roaming.md), [0053](0053-free-port-behind-a-shared-nat.md), [0067](0067-hardening-after-review.md), [0071](0071-privacy-of-locations-and-lookups.md)
- Date: 2026-12-29
- Supersedes: [0009](0009-no-nat-traversal-v1.md)
- Amends: [0013](0013-validate-control-plane-data.md), [0015](0015-endpoint-policy.md), [0018](0018-endpoint-allowlist.md)

## Context

ADR-0009 left NAT traversal out of v1: every node had to be reachable at the address it advertised. Most laptops and home servers sit behind NAT, so in practice nodes needed `--endpoint-allow`, port forwarding or a shared network. The endpoint policy (ADR-0015, ADR-0018) rejected the obvious workaround of advertising a private address, for good reason.

## Decision

- **STUN responder on the server.** `nimbus server --stun-listen` (default `:3478/udp`; empty disables) answers RFC 8489 binding requests with XOR-MAPPED-ADDRESS. The implementation (`internal/stun`) covers binding requests only: no authentication, no other methods. A response is barely larger than its request, so the responder is no useful amplifier. The port is announced in `GET /api/v1/server-key` (`stun_port`).
- **Discovery from WireGuard's own socket.** A NAT mapping belongs to a socket, so the agent must ask from the socket peers will use. `internal/wg` wraps wireguard-go's UDP bind: it sends STUN requests through the bind and takes STUN responses out of the receive path, by setting their size to zero, which wireguard-go skips. STUN binding responses start with `0x0101`, while every WireGuard message has a zero second byte, so the two never collide. The agent therefore creates the WireGuard device before it registers.
- **Two endpoints per node.**
  - `endpoint` is the discovered public address:port. It falls back to the local address towards the server if discovery fails or the server has no STUN. An explicit `--endpoint` is used as is, and no discovery happens.
  - `local_endpoint` is the local address towards the server. It is sent only when it is private (RFC 1918 or ULA) or link-local and differs from `endpoint`.
  - Both are covered by the registration proof. The proof label becomes `nimbus register v2`.
- **Endpoint policy.**
  - `endpoint` is checked as before (ADR-0015, ADR-0018): it must be the address the registration comes from, or in an allowed range. A STUN-discovered address passes, because the node's UDP and HTTPS traffic leave through the same NAT address.
  - `local_endpoint` must be a private or link-local IP literal, and is otherwise rejected. It is safe to accept, because peers use it only when their own public IP equals the node's: then they sit behind the same NAT, in the network that private address belongs to.
- **Choosing a peer's address.** The reconciler uses a peer's `local_endpoint` if the peer's `endpoint` IP equals this node's own public IP. Many routers do not hairpin, so peers behind the same NAT must talk locally. Otherwise it uses `endpoint`. Agents still validate both endpoints (ADR-0013).
- **Hole punching.** No extra protocol is used. Both nodes receive each other's public endpoint in the same map broadcast. Both configure the peer with `persistent_keepalive=25`, so both send at about the same time. Each outgoing packet opens the mapping the other side's packets need. WireGuard's handshake retries cover the race, and its keepalives keep the mappings open.
- **Rediscovery.** The agent repeats discovery every minute. If its mapping changed, for example after a NAT reboot, it re-registers at once. Registrations are serialised.
- **`service install`** registers before the service starts, without the WireGuard socket. It discovers with a temporary socket, so the IP is right and the port is assumed to be the listen port. The service corrects the port on its first start.

## Consequences

- Nodes behind common NATs connect directly with no configuration. These are NATs that keep one public port per socket (endpoint-independent mapping), which covers most home routers, Linux MASQUERADE and cloud NAT gateways with default settings. `--endpoint-allow` is now only needed for special setups.
- **Symmetric NATs** use a new port per destination, and so do NATs where two nodes behind them use the same listen port and the mappings collide. In both cases the discovered port is useless to peers, and those peers cannot connect. A relay is the remaining TODO item. Nodes behind the same NAT should use different `--listen-port`s.
- The coordination server must also be reachable over UDP at the STUN port. Behind an HTTP-only reverse proxy, discovery fails and agents fall back to their local address, which is the old behaviour.
- The e2e test models two home routers: MASQUERADE plus a firewall that drops unsolicited inbound packets. A router that accepts unsolicited packets to its own address creates a conntrack entry that steals the port from the LAN node's mapping. Real routers drop such packets, and the test routers do too.
- The protocol changed: the proof label and the new fields. Agents and servers must be upgraded together, which is acceptable before the first release.

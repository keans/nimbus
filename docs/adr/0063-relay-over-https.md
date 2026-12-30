# 0063. The relay over the server's HTTPS port

- Status: accepted, amended by [0066](0066-dos-limits.md), [0067](0067-hardening-after-review.md)
- Date: 2026-12-30
- Amends: [0027](0027-relay.md)

## Context

STUN and the relay run on the server's UDP port 3478 ([ADR-0027](0027-relay.md)). Hotel, guest and corporate networks often block outgoing UDP, or allow only DNS. Such a node registers and fetches its map over HTTPS, but cannot reach a single peer: hole punching needs UDP, and so does the relay. The server's HTTPS port is open wherever the node can join at all.

## Decision

The relay also accepts its frames on a stream over the API's own HTTPS port.

- **The stream.** The node sends `GET /api/v1/relay` with `Connection: Upgrade` and `Upgrade: nimbus-relay`. The server answers `101 Switching Protocols` and hands the connection to the relay. From then on both sides exchange the same frames as over UDP (hello, send, recv), each preceded by its length in 2 bytes. The agent uses a connection of its own with HTTP/1.1, since an HTTP/2 stream cannot be upgraded, and with the same TLS settings and pins as for the API ([ADR-0020](0020-join-codes-and-automatic-tls.md)). `GET /api/v1/server-key` announces it with `relay_stream: true`.
- **The relay** treats a stream like a UDP address. A hello on it, with the same MAC, timestamp and membership checks, makes the stream the node's relay address. Packets are forwarded between UDP and stream addresses alike, so a node on a stream reaches peers on UDP and the other way round. A stream must start with a hello the relay accepts, and it ends after 75 seconds without a frame (`Expiry`). It is dropped from membership when it closes. Each stream queues at most 256 frames for writing; more are dropped, as UDP would drop them. At most 4096 streams are open at once.
- **When the agent uses it.** Before each hello, every 25 seconds, the agent asks the server's STUN responder through WireGuard's socket, with a 3-second timeout. With no answer and a server that offers the stream, it opens one and relays over it. Hellos keep it alive. Once STUN answers again, it closes the stream and relays over UDP. If the stream breaks, the next round opens a new one at once. WireGuard is not told: the peers' endpoints stay `relay:<node id>`, and the socket wrapper sends their frames over whichever path is in use and passes recv frames from the stream to WireGuard through an extra receive function.
- **Status.** `relay_via` in the status is `udp` or `https`. `nimbus status` prints `relay     over HTTPS: UDP to the server is blocked`, and the agent logs each switch.

## Consequences

- A node whose network blocks UDP towards the server still reaches every peer through the relay, as long as it can reach the server's HTTPS port. Its peers need nothing new.
- WireGuard over TCP suffers from TCP's retransmissions and head-of-line blocking, and adds TLS overhead. It is a last resort, used only while UDP to the server is blocked.
- Peers that could reach a node directly over UDP still try that first, as before. Under a UDP block they cannot, and the pair moves to the relay as described in ADR-0027.
- A reverse proxy in front of the server must pass HTTP/1.1 upgrades for `/api/v1/relay`, as it would for WebSockets.
- The STUN check costs one small UDP exchange every 25 seconds per relaying node.
- The end-to-end test blocks UDP from node5 to the server at its NAT router: node5 switches to HTTPS, still reaches the peers it reaches only through the relay, and goes back to UDP when the block is lifted. Unit tests cover the framing, the relay between a stream and UDP, a stream that does not start with an accepted hello, and the socket wrapper's stream path.

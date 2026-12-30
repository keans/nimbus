# 0080. A node on the server's host: its address, not loopback, and the server's answers from any loopback address

- Status: accepted
- Date: 2026-12-30
- Amends: [0015](0015-endpoint-policy.md), [0026](0026-nat-traversal.md), [0077](0077-server-host-joins-the-mesh.md)

## Context

A node finds its public endpoint by asking the server's STUN responder where its packets come from ([ADR-0026](0026-nat-traversal.md)). Before STUN answers, it advertises the address the kernel picks towards the server. A node on the server's own host, as `server init --join-self` sets up ([ADR-0077](0077-server-host-joins-the-mesh.md)), reaches the server through its public URL. On many servers `/etc/hosts` maps the host's own name to `127.0.0.1` or `127.0.1.1`. The node then reaches the server over loopback, and both ways find a loopback address. The node advertised `127.0.0.1:51820`, and every peer sent its WireGuard packets to itself: the node could not be reached directly from anywhere.

The same node got no UDP answers from the server either. Debian and Ubuntu map the host's name to `127.0.1.1`, so the node sent its STUN requests and relay frames there. The server listens on all addresses, and Linux sends its answers to `127.0.0.1` from the route's source address, `127.0.0.1`. The node accepted packets only from the exact address it sent to, so it dropped them. STUN failed, the node reported UDP to the server as blocked, and relayed packets from its peers were dropped too: it was not reachable through the relay either.

The node cannot simply advertise another address: the server accepts only the address a node connects from, or one in an allowed range ([ADR-0015](0015-endpoint-policy.md)), and this node connects from `127.0.0.1`.

## Decision

- **Agent.** A loopback endpoint, found by STUN or by the route to the server, is replaced with the address the kernel picks towards the internet. Finding it sends nothing: the agent connects a UDP socket to a documentation address, which only the default route covers, and reads the socket's local address. The port stays. If the server URL is itself loopback (`localhost`, `127.0.0.1`, `::1`), everything runs on one machine, as in tests, and loopback stays. Without a default route, loopback stays too.
- **Agent.** For a server on a loopback address, a packet from any loopback address with the server's port counts as from the server, for STUN answers and relay frames. All of loopback is this host, so nobody else can send from there. The address family must match; for a server elsewhere the address must match exactly, as before.
- **Server.** A node that connects over loopback runs on the server's host. It may advertise any address of the host's network interfaces, in addition to what ADR-0015 allows.

## Consequences

- The server host's node is reachable directly at the host's public address, if its WireGuard port is open, and through the relay over UDP.
- On a host behind NAT, the address towards the internet is private. Peers in other networks then reach the node through the relay, as they would any node behind NAT.
- The endpoint policy still keeps nodes from pointing peers at a third party: the extra addresses are the server host's own, and only a node on that host connects over loopback. A reverse proxy on the same host that is not configured as a trusted proxy ([ADR-0016](0016-trusted-proxies.md)) makes every node appear to connect over loopback, and lets any of them advertise the server host's addresses.
- Removing the host's name from the loopback line of `/etc/hosts` is no longer needed.

# 0030. Exit nodes

- Status: accepted, amended by [0033](0033-subnet-routes.md), [0038](0038-access-rules.md), [0055](0055-exit-nodes-and-subnet-routers-on-macos.md), [0056](0056-exit-node-kill-switch.md), [0061](0061-exit-routes-that-hold.md)
- Date: 2026-12-29
- Amends: [0002](0002-coordination-server.md), [0013](0013-validate-control-plane-data.md)

## Context

Nodes reach each other's overlay addresses, but their internet traffic always leaves from wherever they are. A laptop on an untrusted network, or a node that needs a fixed public address, should be able to send its internet traffic through another node it trusts: an exit node.

An exit node receives everything its users send. So two parties have to agree: the node offering itself, and the administrator. A node must also not be able to claim other nodes' traffic just by registering under a familiar name.

Routing everything into the tunnel must not capture the tunnel's own packets: WireGuard's UDP to peers, STUN and the relay, and the agent's HTTPS to the server.

## Decision

- **The offer.** A Linux node offers itself with `nimbus up --advertise-exit` (env `NIMBUS_ADVERTISE_EXIT`, config key `advertise-exit`, remembered like the other settings). The registration carries `advertise_exit`.
- **The approval.** The administrator approves it with `nimbus nodes exit <node> on`, and withdraws it with `off`. The approval is stored with the node, and `nimbus nodes list` shows offer and approval in an `EXIT` column. Only a node that offers itself and is approved appears in the map with `exit_node: true`. Removing the node removes its approval too.
- **The choice.** A node chooses an exit node by host name, with `nimbus up --exit-node <name>` (`off` for none) or at runtime with `nimbus exit-node <name|off>` over the root status socket. The runtime choice is remembered in the settings file. `nimbus exit-node` without an argument lists the exit nodes.
- **The server never sends a default route.** Peers' allowed IPs stay single overlay addresses (ADR-0013). The client itself adds `0.0.0.0/0` and `::/0` to the chosen peer, and only while that peer is marked as an exit node.
- **Client routing.** The agent adds `0.0.0.0/1` and `128.0.0.0/1` through the TUN. It adds `::/1` and `8000::/1` too if the host has an IPv6 default route, so that IPv6 does not leak around the exit node. The halves are more specific than the default route and leave it untouched, which keeps teardown simple.
- **Bypass routes.** Addresses the tunnel depends on get host routes through the path the host's routing table offered before. These are the server's addresses and the peers' endpoints, both as advertised and as WireGuard currently uses them. Addresses already reached through a route more specific than /1, such as the local network, need none.
  - The agent updates these routes after each map and every 5 seconds, so they follow roaming (ADR-0028) and a changed gateway.
  - The same code runs on Linux (netlink) and macOS (routing socket and `route`).
  - Policy routing with firewall marks would avoid host routes on Linux, but macOS has nothing like it. One mechanism, tested on Linux, is worth more than two.
- **If the exit node goes away, traffic goes out directly.** When the chosen node is missing from the map, the agent removes the routes and logs a warning, and `nimbus status` says so. A node goes missing when it is offline, removed, or its approval is withdrawn. A kill switch that blocks traffic instead could also cut the agent off from the DNS servers it needs to reach the coordination server again.
- **The exit node.** Once approved, the agent:
  - enables IPv4 forwarding if it is off, restoring it when it stops;
  - inserts iptables rules that masquerade the overlay's traffic and accept it in `FORWARD`;
  - drops forwarded traffic to private, link-local and CGNAT ranges, because an exit node offers the internet, not its own LAN.
  It forwards IPv6 only if the host already forwards IPv6, because enabling IPv6 forwarding makes Linux ignore router advertisements and could cut the host's own IPv6. The rules are removed when the approval is withdrawn or the agent stops. macOS cannot be an exit node.

## Consequences

- Every approved exit node can carry the internet traffic of every node that chooses it. There are no access rules yet (see `TODO.md`).
- The e2e test covers the offer, the refused choice before approval, traffic to a host only the exit node can reach, the mesh and the relay staying usable, and the fallback after the approval is withdrawn.
- Until the server notices that a dead exit node is offline (`--offline-after`, 90 seconds by default), traffic sent to it is lost.
- DNS queries to a resolver on the local network stay local. Queries to a public resolver go through the exit node.
- The macOS client routes are checked with `go vet` and by reading this Mac's routing table in a unit test, not by a test that changes routes.
- An agent that crashes leaves its bypass host routes behind. They point where the traffic went anyway. On macOS the next start replaces them.

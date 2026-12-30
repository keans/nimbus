# 0056. An optional kill switch for exit nodes

- Status: accepted, amended by [0061](0061-exit-routes-that-hold.md)
- Date: 2026-12-30
- Amends: [0030](0030-exit-nodes.md)

## Context

If the chosen exit node goes away, a node's internet traffic goes out directly (ADR-0030). That keeps the node working, but someone who uses an exit node to keep their traffic off an untrusted network would rather lose the connection than have it leak there unnoticed.

ADR-0030 left out a kill switch because blocking could also cut the agent off from the DNS servers it needs to reach the coordination server again. The agent needs the server to learn that the exit node is back.

## Decision

- **Opt-in.** `nimbus up --exit-node-required` (env `NIMBUS_EXIT_NODE_REQUIRED`, config key `exit-node-required`, remembered like the other settings; `--no-exit-node-required` turns it off). In the Network Extension it is `StartOptions.exitNodeRequired` (`exit_node_required` in the core's options). The default stays "out directly".
- **Blocking keeps the exit routes.** While an exit node is chosen and missing from the map, the agent keeps routing the address space into the TUN, as when the exit node is there. No peer then has `0.0.0.0/0` or `::/0` in its allowed IPs, so WireGuard drops the packets. There are no firewall rules to install, undo or leave behind after a crash, and the same code covers Linux, macOS and the Network Extension.
- **What still works.** The routes that kept the tunnel's own traffic out of the tunnel stay as well: the server's addresses and the peers' endpoints. The mesh, the relay and subnet routes stay reachable, and so does the local network, whose routes are more specific than the exit routes.
- **DNS.** A resolver on the local network stays reachable, but a public one does not. When the server's host name does not resolve, the agent uses the server's last addresses: for the API, STUN and the relay, and for the bypass routes. A server whose address changes while the exit node is away cannot be found again until the block ends.
- **Ending the block.** It ends when the exit node is back, when the user chooses another exit node or none (`nimbus exit-node off`), or when the agent stops.
- **Visibility.** The agent logs a warning when it starts blocking. `nimbus status` and `nimbus exit-node` say that traffic is blocked, and the local API reports `exit_node_blocked` in the status.

## Consequences

- The kill switch works only while the agent runs. When the agent stops, or crashes and the system removes its TUN device, traffic goes out directly again. A kill switch that outlives the agent would need firewall rules that can strand a host offline; this decision does not attempt one.
- Before the first network map is applied after a start, nothing is blocked yet.
- Applications see dropped packets, not refused connections, so they fail by timeout.
- Choosing an exit node and turning the kill switch on are separate settings. Setting `--exit-node-required` without an exit node does nothing.

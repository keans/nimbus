# About Nimbus

Nimbus connects your machines into one private network. Every machine (a *node*) gets a stable address such as `100.80.0.3` and can reach every other node directly, wherever it is, through encrypted WireGuard tunnels.

## What it is

- **A single Go binary** that is both the coordination server (`nimbus server`) and the node agent (`nimbus up`).
- **A full mesh.** Nodes talk to each other directly. The server only introduces them: it hands out addresses and tells every node who its peers are and how to reach them. Only when two nodes cannot reach each other at all does it relay their packets, which stay encrypted end to end.
- **Self-hosted.** You run the server yourself. There is no account, no external service and no telemetry.
- **Small and explicit.** Every design decision is written down as an [Architecture Decision Record](adr/README.md), including the trade-offs and what was left out.

## Who it is for

Nimbus suits small and medium networks you administer yourself: a homelab, a few servers in different clouds, laptops that need to reach those servers, or a team's development machines. It runs on Linux and macOS.

## Status

The first tagged version is `v0.1.0`. The protocol and the on-disk formats may still change.

## How it fits together

The [quick start](quickstart.md) walks through it step by step:

1. You start `nimbus server` on a host every node can reach.
2. `nimbus authkeys create` prints a join code.
3. On each machine, `sudo nimbus service install --join <code>` joins the network and keeps the agent running.
4. The nodes find each other, also through NAT, and talk directly.

The [architecture overview](architecture.md) describes the pieces in detail. The [background](background.md) page explains the ideas behind them.

## Limits in v1

- **One server.** It is the only relay, so relayed traffic costs it bandwidth, and every pair's first packets pass through it until a probe finds the direct path, a second or two after a node starts ([ADR-0082](adr/0082-relay-first-then-direct.md)). While the server is down, direct tunnels keep working and restarting nodes come up from their last map, but nothing can join or change, and relayed pairs lose their connection. A standby restored from backups replaces a lost host ([availability.md](availability.md), [ADR-0045](adr/0045-server-availability.md)).
- **Access rules are stateless.** The packet filter does not track TCP connections, so only connection requests are checked against the access rules ([ADR-0038](adr/0038-access-rules.md)). Hosts on a subnet that a rule lets into the mesh need a route to the overlay through the subnet router ([ADR-0042](adr/0042-key-grants-and-subnet-sources.md)).
- **Exit nodes and subnet routers** run Linux (iptables) or macOS (pf, with the system's `com.apple/*` anchors in place), not the apps ([ADR-0055](adr/0055-exit-nodes-and-subnet-routers-on-macos.md)). If the chosen exit node goes offline, traffic goes out directly unless `--exit-node-required` is set, and that block holds only while the agent runs. DNS through the exit node goes through systemd-resolved, `/etc/resolv.conf` without it, or the primary network service's DNS on macOS, each restored afterwards, and after a crash by the next start ([ADR-0034](adr/0034-dns-through-exit-node.md)). If a DHCP renewal or a new primary network service changes them meanwhile, the agent takes them over again within about 5 seconds ([ADR-0064](adr/0064-keep-dns-on-the-exit-node.md)).
- **Offline nodes stay registered** until `nimbus nodes remove`, or `--remove-after` on the server, removes them ([ADR-0057](adr/0057-remove-stale-nodes.md)).
- **Endpoint ranges.** Within a range allowed by `--endpoint-allow`, a member can name another host as its endpoint. Keep those ranges narrow.

## Related projects

| Project | Open source? | How it works |
|---|---|---|
| [WireGuard](https://www.wireguard.com/) | Yes ([WireGuard tools](https://github.com/WireGuard/wireguard-tools) use GPL-2.0) | Provides encrypted IP tunnels. You configure peers and distribute public keys yourself or use a tool such as Nimbus to automate those steps. |
| [Tailscale](https://tailscale.com/docs/concepts/what-is-tailscale) | Partly. The [CLI and daemon](https://github.com/tailscale/tailscale) are open source. The hosted coordination server is proprietary. | Connects devices over WireGuard using a hosted coordination service. Users sign in through an identity provider. |
| [Headscale](https://github.com/juanfont/headscale) | Yes (BSD-3-Clause) | Lets you run your own coordination server while using Tailscale clients. Nimbus uses its own clients and control protocol. |
| [NetBird](https://github.com/netbirdio/netbird) | Yes (BSD-3-Clause and AGPL-3.0) | Combines a WireGuard mesh with identity-based access policies and a management dashboard. You can self-host it or use its cloud service. |
| [Netmaker](https://github.com/gravitl/netmaker) | Partly. Community code uses Apache-2.0. Pro has a separate license. | Manages WireGuard networks across sites and cloud environments. Gateways can connect entire subnets. |
| [innernet](https://github.com/tonarino/innernet) | Yes (MIT) | Organizes WireGuard peers into IP ranges (CIDRs). Administrators link ranges to let their members communicate. |
| [Nebula](https://github.com/slackhq/nebula) | Yes (MIT) | Uses certificates to identify hosts and discovery nodes called lighthouses to help peers find each other. |
| [ZeroTier](https://docs.zerotier.com/protocol/) | Partly. [ZeroTier One](https://github.com/zerotier/ZeroTierOne#license) has an MPL-2.0 core and non-free components. | Emulates an Ethernet switch across a peer-to-peer network, so devices can share a virtual Ethernet segment. |

# Nimbus

Nimbus connects your machines in a self-hosted **WireGuard mesh**. Run one Go binary as the coordination server or as a node on Linux and macOS. Nodes join with a code, get stable IP addresses and reach each other by name.

Peers connect directly when possible. When NAT gets in the way, the server relays encrypted traffic. You can also share a subnet or route internet traffic through an approved exit node.

## Quick start

[Install Nimbus](docs/installation.md) on the server and each node. By default, the server needs TCP port 8443 and UDP port 3478 reachable from the nodes.

On the server, start the setup wizard and copy the first single-use join code.

```sh
sudo nimbus server init
```

On the first node, replace `<join-code>` with that code.

```sh
sudo nimbus service install --join='<join-code>'
sudo nimbus status
```

Follow the [quick start](docs/quickstart.md) to add more nodes and test connectivity. By default, all nodes can reach each other on every port. Set [access rules](docs/acl.example.yaml) before adding nodes that need restricted access.

## Documentation

- **Run a network** — [Commands](docs/commands.md), [configuration](docs/nimbus.example.yaml), [networking, security and metrics](docs/operations.md), [backup and recovery](docs/availability.md)
- **Understand the design** — [Overview and limits](docs/about.md), [WireGuard and NAT](docs/background.md), [architecture](docs/architecture.md), [design decisions](docs/adr/README.md)
- **Build and integrate** — [Development](docs/development.md), [testing](docs/testing.md), [local API and Apple apps](docs/api.md), [changelog](CHANGELOG.md)

## Related projects

| Project | Open source? | Focus |
|---|---|---|
| [WireGuard](https://www.wireguard.com/) | Yes | WireGuard tunnels with manual peer setup |
| [Tailscale](https://tailscale.com/docs/concepts/what-is-tailscale) | Partly | Hosted coordination and open-source client tools |
| [Headscale](https://github.com/juanfont/headscale) | Yes | Self-hosted coordination for Tailscale clients |
| [NetBird](https://github.com/netbirdio/netbird) | Yes | Identity-based access and a management dashboard |
| [Netmaker](https://github.com/gravitl/netmaker) | Partly | WireGuard gateways for sites and cloud networks |
| [innernet](https://github.com/tonarino/innernet) | Yes | Access rules between groups of IP addresses |
| [Nebula](https://github.com/slackhq/nebula) | Yes | Certificate-based mesh with discovery nodes |
| [ZeroTier](https://docs.zerotier.com/protocol/) | Partly | Virtual Ethernet networks |

See the [comparison and license details](docs/about.md#related-projects).

Nimbus is available under the [MIT license](LICENCE).

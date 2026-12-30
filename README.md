# Nimbus

Nimbus connects your machines in a self-hosted **WireGuard mesh**. Run one Go binary as the coordination server or as a node on Linux and macOS. Nodes join with a code, get stable IP addresses and reach each other by name.

Peers connect directly when possible. When NAT gets in the way, the server relays encrypted traffic. You can also share a subnet or route internet traffic through an approved exit node.

## Install

Releases on [GitHub](https://github.com/keans/nimbus/releases) have packages for Linux and macOS on amd64 and arm64. Set `V` to the release you want, without the leading `v`. The commands pick your machine's architecture by themselves.

### macOS

```sh
brew install keans/nimbus/nimbus
```

Upgrade with `brew upgrade nimbus`. To keep the agent running after you join, use `sudo brew services start nimbus`.

### Debian and Ubuntu

Add the apt repository once, then install and upgrade with apt:

```sh
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://keans.github.io/nimbus/apt/nimbus.gpg | sudo tee /etc/apt/keyrings/nimbus.gpg >/dev/null
echo "deb [signed-by=/etc/apt/keyrings/nimbus.gpg] https://keans.github.io/nimbus/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/nimbus.list
sudo apt update && sudo apt install nimbus
```

Or install a package from a release:

```sh
V=0.1.5
ARCH=$(dpkg --print-architecture)   # amd64 or arm64
curl -fLO "https://github.com/keans/nimbus/releases/download/v${V}/nimbus_${V}_${ARCH}.deb"
sudo apt install "./nimbus_${V}_${ARCH}.deb"
```

### Fedora, RHEL and other rpm-based systems

```sh
V=0.1.5
ARCH=$(uname -m)                    # x86_64 or aarch64
curl -fLO "https://github.com/keans/nimbus/releases/download/v${V}/nimbus-${V}-1.${ARCH}.rpm"
sudo dnf install "./nimbus-${V}-1.${ARCH}.rpm"
```

The deb and rpm packages install the binary and the agent's systemd unit, and start nothing. From the apt repository, `apt upgrade` finds new versions. Upgrade a downloaded package by installing a newer one the same way: `dnf upgrade` does not find new versions yet.

### Other Linux, or macOS without Homebrew

Install the bare binary of the latest release:

```sh
OS=$(uname -s | tr A-Z a-z)                                 # linux or darwin
ARCH=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')  # amd64 or arm64
curl -fLo nimbus "https://github.com/keans/nimbus/releases/latest/download/nimbus-${OS}-${ARCH}"
sudo install -m 755 nimbus /usr/local/bin/nimbus
```

`nimbus service install` in the quick start creates the systemd or launchd service.

Check any install with `nimbus version`, then follow the quick start below. [Installation](docs/installation.md) explains how to verify a download's signature and how to build from source.

## Quick start

Install Nimbus on the server and each node. By default, the server needs TCP port 8443 and UDP port 3478 reachable from the nodes.

On the server, start the setup wizard, then create a single-use join code.

```sh
sudo nimbus server init
nimbus authkeys create
```

Run `server init` only once. The installed service starts automatically at boot. If you used `--no-service`, start the server each time with `nimbus server run --config /etc/nimbus/server.yaml`.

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

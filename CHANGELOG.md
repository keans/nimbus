# Changelog

## 0.1.7 — 2026-12-31

### Fixed

- Switching off the macOS or iOS app's tunnel took about 25 seconds and the menu said "Disconnecting…" all that time: the core's stop never saw the agent end. It now returns within milliseconds, and the extension waits for it at most 2 seconds ([ADR-0083](docs/adr/0083-bounded-extension-stop.md)).
- In the sandboxed macOS app, Troubleshooting's "server udp" check failed with "bind: operation not permitted" and reported UDP as broken when it was not. The check and `nimbus join`'s discovery now probe from a connected socket ([ADR-0084](docs/adr/0084-connected-udp-probes.md)).

## 0.1.6 — 2026-12-31

### Changed

- `nimbus status`, `exit-node` and `down` say when no agent runs on the host, instead of a socket error. On a Mac they point to the Nimbus app, whose agent has no socket and which shows the status itself. On Linux and macOS they also say how to start an installed agent that is stopped. Without root, `nimbus status` still says to run it with sudo or start the agent with `--status-group`, since the group socket is also missing when the agent runs without it.
- New peers start on the relay and move to the direct path once a probe gets through ([ADR-0082](docs/adr/0082-relay-first-then-direct.md)). A pair that needs the relay used to connect only after about 20 seconds, while the app already showed "Connected"; it now connects within about a second, and pairs that can go direct move there a second or two later. After a network change, relayed peers stay on the relay until a direct path answers, instead of being cut off on an untried one. A relayed pair now also finds a direct path that opens later. Upgrade all agents: an older one never answers the probes.
- The status has a `dns_all` field, true while every name goes to the agent ([ADR-0081](docs/adr/0081-dns-all-in-status.md)). The macOS app reads it instead of the wording of `dns`.

## 0.1.5 — 2026-12-30

### Fixed

- A node on the server's own host dropped every UDP answer from the server when the host's name resolved to `127.0.1.1`, as on Debian and Ubuntu: the answers came from `127.0.0.1`. It reported "UDP to the server is blocked" and could not be reached through the relay. It now takes the server's answers from any loopback address ([ADR-0080](docs/adr/0080-server-host-node-endpoint.md)). Update that node and restart it.

## 0.1.4 — 2026-12-30

### Fixed

- A node on the server's own host, as `server init --join-self` sets up, advertised `127.0.0.1` as its endpoint when the host's name resolved to loopback there, and no peer could reach it directly. It now advertises the host's address towards the internet, which the server accepts from a node on its host ([ADR-0080](docs/adr/0080-server-host-node-endpoint.md)). Update the server and that node, then restart the node.
- Switching off the macOS or iOS app's tunnel took 20 seconds and logged errors about refused network settings. The extension now leaves removing the settings to the system ([ADR-0079](docs/adr/0079-extension-stop-leaves-settings-to-the-system.md)), and closing the tunnel no longer waits for a packet that never comes: it reads a non-blocking copy of the system's descriptor, as wireguard-go does for a tunnel it opens.

## 0.1.3 — 2026-12-30

### Breaking changes

- Environment variables no longer mean different things for different commands ([ADR-0076](docs/adr/0076-cli-consistency.md)): `NIMBUS_FORCE` is now `NIMBUS_KEYGEN_FORCE`, `NIMBUS_BACKUP_FORCE` or `NIMBUS_SERVER_INIT_FORCE`, and the server reads `NIMBUS_SERVER_METRICS_LISTEN` and `NIMBUS_SERVER_INSECURE_HTTP`. Flags and config keys are unchanged.

### Added

- `nimbus server init --join-self` (or `--join-self-exit`) also joins the server host to the mesh; on a terminal it asks ([ADR-0077](docs/adr/0077-server-host-joins-the-mesh.md)).
- `nimbus server install` as another name for `server init`.

### Changed

- `nimbus --help` groups the node and the server commands.
- `nimbus server init` suggests the host's DNS name instead of its address for the server URL ([ADR-0074](docs/adr/0074-server-url-with-a-name.md)).
- `nimbus server init` no longer creates a join code: create one with `nimbus authkeys create` when a machine joins ([ADR-0078](docs/adr/0078-server-init-makes-no-join-code.md)).
- `nimbus server run` explains a database in use by the running service instead of failing with `timeout`.

### Fixed

- The macOS and iOS apps resolve the names of other devices, with DNS answered inside the tunnel over UDP and TCP ([ADR-0075](docs/adr/0075-dns-inside-the-extension-tunnel.md)).

### Documentation

- Where to find the [logs](docs/operations.md#logs).

## 0.1.2 — 2026-12-30

### Added

- An apt repository for Debian and Ubuntu on GitHub Pages, signed with its own key and updated after each release, so `apt upgrade` finds new versions ([ADR-0073](docs/adr/0073-apt-repository.md)).

### Fixed

- The macOS app's tunnel failed to start with `failed to set MTU … operation not permitted`.

### Documentation

- How to install from the apt repository, and how to set up its signing key for releases.
- How to install a release's `.deb` or `.rpm` package by hand.

## 0.1.1 — 2026-12-30

### Documentation

- Shortened the README and moved detailed instructions into guides for [installation](docs/installation.md), [commands](docs/commands.md), [operations](docs/operations.md) and [development](docs/development.md).
- Expanded the [Apple integration guide](docs/api.md#in-the-macos-and-ios-apps) and [project comparison](docs/about.md#related-projects). The documentation site now includes the changelog and license.

## 0.1.0 — 2026-12-30

Initial version of Nimbus, a self-hosted WireGuard mesh for Linux and macOS.

### Networking

- Join nodes with a code and reach them by hostname or stable overlay address. IPv4 is enabled by default, with optional IPv6.
- Connect peers directly across NAT. When a direct connection fails, relay encrypted traffic over UDP or HTTPS.
- Share approved subnets or route internet traffic and DNS through an exit node.

### Security and privacy

- Control access between nodes, revoke devices and rotate node and server keys.
- Use `--exit-node-required` to block internet traffic while the selected exit node is unavailable. Local networks remain reachable.
- See DNS bypass warnings in `nimbus status`. On Linux and macOS, `--exit-dns-required` blocks off-tunnel TCP and UDP traffic to ports 53 and 853 while an exit is selected. It does not cover DNS over HTTPS.

### Administration and apps

- Set up the server with `nimbus server init` and run nodes as systemd or launchd services.
- Diagnose connectivity with `nimbus doctor`, monitor Prometheus metrics, review the audit log and back up or restore the server database.
- Query the versioned local API or embed the Go core in a macOS or iOS Network Extension using the Swift package.
- Inspect the version, commit, UTC build time and target platform with `nimbus version`.

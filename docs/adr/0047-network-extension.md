# 0047. The core in a Network Extension for macOS and iOS

- Status: accepted, amended by [0059](0059-releases-and-packages.md), [0060](0060-robust-tunnel-provider.md)
- Date: 2026-12-30

## Context

A native app for macOS and iOS, distributed through the App Store, cannot
run `nimbus up` as root: iOS has no root daemons, and App Store apps on
macOS are sandboxed. The only way to run a VPN there is a packet tunnel
provider, an app extension the system starts, which gets a utun interface
and sets addresses, routes and DNS through `NEPacketTunnelNetworkSettings`
instead of `ifconfig`, `route` and `/etc/resolver` (ADR-0010). The app's
UI lives in a separate repository.

## Decision

We will run the same agent in the extension, with the operating system
behind an interface:

- `agent.Host` is the seam. `osHost` wraps `internal/netcfg` as before; an
  embedding passes its own in `agent.Config.Host`.
- `internal/embed` implements it for the extension. It opens the TUN on the
  utun file descriptor, collects addresses, routes, MTU and DNS servers
  and domains into one `Settings` value, and hands it to the extension
  whenever it changes. The extension applies it and returns when it is in
  effect. Forwarding is refused: the node can use an exit node but not be
  one, and cannot advertise routes (`can_forward: false`).
- `embed.Start` builds the configuration as `nimbus up` does: a join code
  on the first start, the remembered settings after that, the state
  directory in the extension's container. It serves the API of
  [ADR-0046](0046-local-api.md) as `Tunnel.API`, an envelope of method,
  path and body, so the app talks to the extension with provider messages
  and the same long-poll.
- `cmd/libnimbus` (`//go:build darwin`, a `main` package never linked into
  the nimbus binary) exports that as C functions: `nimbus_start`,
  `nimbus_wait`, `nimbus_stop`, `nimbus_api`, `nimbus_version`,
  `nimbus_free`. With a file descriptor of -1 it finds the utun by its
  control socket, since the packet flow does not expose it.
- `make apple-lib` builds it with `-buildmode=c-archive` for macOS (arm64,
  amd64), iOS devices and the simulator, into `NimbusCore.xcframework`.
- A Swift package in this repository (`Package.swift`, sources in
  `apple/`) gives the app repository two libraries: `NimbusTunnelKit`, the
  provider glue (`NimbusTunnel` turns settings JSON into
  `NEPacketTunnelNetworkSettings` and calls the core), and `NimbusAPI`,
  the API's models and a client over provider messages.

The extension target itself, with its bundle identifiers, entitlements
(packet tunnel provider, and on macOS the sandbox with network client and
server) and signing, lives in the app's repository. It subclasses
`NEPacketTunnelProvider` and forwards to `NimbusTunnel`.

We chose a C archive over gomobile: it needs no extra tool, the interface is
six functions, and the Swift side stays ordinary code.

## Consequences

- The agent's code is the same on every platform; what differs is in
  `osHost` and `embed.Host`. Linux builds contain none of it: `embed` is
  only imported by `cmd/libnimbus`, which builds only for darwin.
- The extension's own sockets (to the server, WireGuard, STUN) bypass its
  tunnel, so exit-node routes need no exceptions for them.
- Names are resolved by the agent's DNS server on its overlay address,
  through the settings' DNS servers and match domains.
- The core, its C functions and the Swift package change together in this
  repository; the app pins a version of it. Publishing the XCFramework as a
  release asset, for a remote Swift package dependency, is follow-up work.
- iOS limits an extension's memory (about 50 MB). The Go runtime and
  wireguard-go fit, but large maps should be watched.

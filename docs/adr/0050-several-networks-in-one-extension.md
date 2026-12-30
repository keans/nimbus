# 0050. Several networks in one Network Extension

- Status: accepted, amended by [0060](0060-robust-tunnel-provider.md)
- Date: 2026-12-30

## Context

The extension of [ADR-0047](0047-network-extension.md) keeps one state
directory: joining with a join code from another server replaces the
remembered server, key and node identity. Users who belong to more than one
mesh, such as home and work, would have to join again every time they
switch, and each join uses up an auth key.

Running several meshes at once is a different problem: every server
defaults to the same overlay network (`--cidr 100.80.0.0/16`) and DNS domain
(`nimbus.internal`), every agent to WireGuard port 51820, the core holds one
agent per process, and iOS allows one VPN at a time.

## Decision

We will keep several joined networks in one extension, with one of them
running at a time:

- `StartOptions.network` names the network to start: 1-64 letters, digits
  and '-', such as a UUID the app makes when the user joins. Its state lives
  in `networks/<id>` under the extension's state directory, each with its
  own key, settings and last map. Without it, the extension uses the state
  directory itself, as before.
- `StartOptions.forget` lists networks the user removed; the extension
  deletes their state before starting, so their keys do not stay behind.
  The network being started is never deleted.
- The app keeps the list of networks, with a name for each taken from the
  join code's server (`JoinCode`, decoded in `NimbusAPI`), and switches by
  stopping the tunnel and starting it with another `network`.

The core is unchanged: it still sees one state directory per start.

## Consequences

- Switching networks needs no join code and keeps each node's identity on
  its server.
- The app owns the list: if the app's data is lost, the extension's state
  for its networks stays until the user joins again and removes them.
- Running several networks at the same time stays out of scope; it would
  need distinct overlay networks, DNS domains and listen ports per server,
  and one tunnel configuration per network.

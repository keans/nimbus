# 0079. An extension's stop leaves the network settings to the system

- Status: accepted, amended by [0083](0083-bounded-extension-stop.md)
- Date: 2026-12-30
- Amends: [0047](0047-network-extension.md), [0060](0060-robust-tunnel-provider.md)

## Context

When the agent stops, it undoes what it set up: it removes the DNS settings, the routes and the addresses. In a Network Extension these are the extension's network settings ([ADR-0047](0047-network-extension.md)), so each undo sent new settings to the system. While the extension is stopping, the system does not answer `setTunnelNetworkSettings`. Each undo waited for the bridge's 10-second timeout ([ADR-0060](0060-robust-tunnel-provider.md)), and macOS ended the stop at its own 20-second limit. Switching off took 20 seconds, and the log showed errors about settings the system "refused".

## Decision

Once `Tunnel.Stop` is called, the extension's `Host` sends no more network settings. The system removes the tunnel's addresses, routes and DNS itself when the extension stops. The agent's own cleanup still runs; on the host it changes nothing. A new start clears the state.

The extension logs how long the core took to stop.

## Consequences

- Switching off no longer waits for setting timeouts.
- `Host.Current()` keeps the last settings applied after a stop: what the system had until it removed the tunnel.
- A stop of the agent alone, such as after a revocation, still updates the settings: the extension keeps running until the app stops it.

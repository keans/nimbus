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

Nimbus is young and has no released version yet. The protocol and the on-disk formats may still change.

## How it fits together

The [quick start](quickstart.md) walks through it step by step:

1. You start `nimbus server` on a host every node can reach.
2. `nimbus authkeys create` prints a join code.
3. On each machine, `sudo nimbus service install --join <code>` joins the network and keeps the agent running.
4. The nodes find each other, also through NAT, and talk directly.

The [architecture overview](architecture.md) describes the pieces in detail. The [background](background.md) page explains the ideas behind them.

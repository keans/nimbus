# 0075. DNS inside the extension's tunnel

- Status: accepted
- Date: 2026-12-30
- Amends: [0031](0031-name-resolution.md), [0047](0047-network-extension.md)

## Context

The agent answers DNS for the mesh's names on port 53 of its overlay address ([ADR-0031](0031-name-resolution.md)), and [ADR-0047](0047-network-extension.md) kept that for the macOS and iOS apps: the Network Extension's settings name the overlay address as DNS server. But the extension runs sandboxed and without root. macOS lets such a process listen on a port below 1024 only on the wildcard address, so listening on the overlay address fails (`bind: permission denied`). The agent then falls back to the hosts file, which an extension cannot write either. In the apps, no names of other devices resolved.

Listening on the wildcard address would work, but it would answer DNS for the local network on every interface. A high port does not help: the system's resolver asks DNS servers on port 53, and the extension's settings cannot name another port.

A packet tunnel provider sees every packet the system sends into the tunnel before WireGuard does. The server reserves the overlay network's first address, network + 1, "for a future gateway or DNS", and never assigns it to a node ([ADR-0006](0006-overlay-addressing.md)). It lies in the overlay prefix, which the extension already routes into the tunnel.

## Decision

We will answer DNS in the extension inside the tunnel, at network + 1 (`100.80.0.1` for `100.80.0.0/16`).

- The agent asks its host to serve DNS. A host that can answer inside the tunnel implements `agent.TunnelDNS`: it starts answering and returns the address the system must use. The agent hands that address to `SetDNS` and `KeepDNS`. Other hosts listen on the overlay address as before.
- `embed.Host` wraps the tunnel device it opens. Its `Read` takes the unfragmented IPv4 UDP datagrams to port 53 of network + 1 out of the batch before WireGuard sees them. The agent's DNS server answers each one, and the answer is written back into the tunnel as a UDP datagram from network + 1, port 53. The other packets reach WireGuard unchanged and in order.
- The extension's settings name network + 1 as DNS server, with the mesh's domain and reverse zones as match domains, or for every name while the node uses an exit node.
- UDP answers over 1232 bytes are truncated, as on the overlay address, and the client asks again over TCP. TCP to port 53 of network + 1 is answered too, by a minimal TCP in the tunnel: handshake, length-prefixed queries, the answer in segments of the client's MSS, and close. On the device nothing is lost or reordered, so it does not retransmit. It keeps at most 32 connections, each forgotten after 30 seconds of quiet.
- At most 64 queries are answered at a time, which bounds the extension's memory; more are dropped, and their clients ask again. A failed write of an answer into the tunnel is logged, at most once a minute.

## Consequences

- Names and reverse lookups work in the apps, without root and without a socket on port 53.
- The address is only used inside each extension's own tunnel and never leaves the node. A future gateway at network + 1 ([ADR-0006](0006-overlay-addressing.md)) would not be reachable from the apps, which answer that address themselves.
- The TCP is enough for DNS on the device, not general: it ignores the client's window beyond the 64 KiB an answer can take, and an answer lost in the tunnel is not sent again.
- Only the IPv4 overlay is used. A mesh always has one: the server allocates from an IPv4 prefix ([ADR-0006](0006-overlay-addressing.md)).
- The agent outside an extension is unchanged.

# Background

This page explains the ideas Nimbus is built on. It is not needed to run Nimbus, but it helps to understand its design and its limits.

## WireGuard

[WireGuard](https://www.wireguard.com/) is a VPN protocol built into Linux and available on most other systems. Its design is deliberately small:

- **Keys are identities.** Each side has a Curve25519 key pair. A peer is configured by its public key, the addresses it may use inside the tunnel (*allowed IPs*), and optionally an *endpoint*, the IP address and UDP port where it can be reached.
- **No connection setup to configure.** Peers run a short handshake when they have something to send, then exchange encrypted UDP packets. Without traffic, WireGuard stays silent.
- **Roaming.** When a peer sends an authenticated packet from a new address, the other side simply replies to that new address.
- **No discovery and no key distribution.** WireGuard does not know how to find peers or how to learn their keys. Someone has to configure every peer on every machine.

Nimbus runs WireGuard in-process with [wireguard-go](https://git.zx2c4.com/wireguard-go/), the userspace implementation, so it behaves the same on Linux and macOS and needs no kernel module ([ADR-0003](adr/0003-userspace-wireguard-go.md)).

## Hub and spoke versus mesh

A classic VPN is a *hub*: every client connects to one central server, and all traffic between two clients goes through it. That is simple, but the hub carries all traffic, adds latency, and is a single point of failure.

In a *mesh* every node has a direct tunnel to every other node. Traffic takes the shortest path and the network keeps working without the centre. The price is configuration: with *n* nodes there are *n(n−1)/2* tunnels, and every node must know every other node's key and endpoint. Doing that by hand does not scale beyond a handful of machines.

## The coordination server

Nimbus solves the configuration problem with a **coordination server** that only handles metadata ([ADR-0002](adr/0002-coordination-server.md)):

- Nodes **register** with their public key and get an overlay address.
- Each node keeps a **long-poll** open to the server and receives the current **network map**: every peer's key, address and endpoint. A change reaches all nodes within moments ([ADR-0005](adr/0005-control-protocol.md)).
- The agent turns the map into WireGuard peer configuration.

The server never holds a private key and cannot read user traffic: even when it relays packets, they are WireGuard ciphertext. If it goes down, existing tunnels keep working; only joins and changes wait until it is back.

This split between a central *control plane* and a peer-to-peer *data plane* is the same idea behind products such as Tailscale and their open-source relatives (Headscale, NetBird, Nebula's lighthouses). Nimbus is an independent, much smaller implementation of the idea.

## Trust

Who may join, and how does a node know it talks to the real server?

- **Auth keys** decide who may join. They are created by the administrator, are single-use by default and expire ([ADR-0017](adr/0017-managed-auth-keys.md)).
- **Proof of possession.** A node proves it holds the private key for the public key it registers, so no one can register someone else's key ([ADR-0011](adr/0011-registration-proof-of-possession.md)).
- **Certificate pinning.** The server can use a self-signed certificate. The join code carries its fingerprint, so the node trusts exactly that server without any certificate authority ([ADR-0020](adr/0020-join-codes-and-automatic-tls.md)).
- **Validation everywhere.** Nodes check everything the server sends before applying it to the host, and the server checks everything nodes send ([ADR-0013](adr/0013-validate-control-plane-data.md)).

## NAT

Most machines do not have a public IP address. They sit behind a router that performs **network address translation (NAT)**: outgoing packets get the router's public address and a port the router picks, and the router remembers this *mapping* so replies find their way back. Packets from the outside that match no mapping are dropped. That is why two machines behind different routers cannot simply send to each other.

Two techniques get around it ([ADR-0026](adr/0026-nat-traversal.md)):

- **Endpoint discovery with STUN.** A node sends a small UDP request to a server on the public internet, which answers with the address and port it saw: the node's public mapping. Nimbus's coordination server answers these requests, and the agent sends them from WireGuard's own socket, because only that socket's mapping is useful to peers.
- **Hole punching.** When both nodes learn each other's public mapping from the network map, both send to each other at about the same time. Each outgoing packet creates the mapping that lets the other side's packets in. WireGuard's keepalives then keep the mappings open.

```mermaid
sequenceDiagram
    participant A as node A (LAN 1)
    participant RA as router A (NAT)
    participant S as coordination server
    participant RB as router B (NAT)
    participant B as node B (LAN 2)
    A->>RA: STUN request from the WireGuard port
    RA->>S: from 198.51.100.1:51820
    S-->>A: "you are 198.51.100.1:51820"
    B->>RB: STUN request
    RB->>S: from 203.0.113.9:51820
    S-->>B: "you are 203.0.113.9:51820"
    A->>S: register endpoint 198.51.100.1:51820
    B->>S: register endpoint 203.0.113.9:51820
    S-->>A: map: B at 203.0.113.9:51820
    S-->>B: map: A at 198.51.100.1:51820
    A->>RA: handshake to B
    RA->>RB: opens a mapping for B (B's router may still drop it)
    B->>RB: handshake to A
    RB->>RA: matches A's mapping: let in
    RA->>A: delivered
    A-->>B: reply goes through both open mappings
    Note over A,B: keepalives every 25 s keep both mappings open
```

Nodes behind the *same* router use each other's private addresses instead, because many routers cannot send traffic back into their own network (no *hairpinning*).

This works with the common kinds of NAT, which keep the same public port for a socket no matter where it sends to. Some carrier-grade and corporate NATs pick a new port for every destination (*symmetric NAT*). Then the discovered port is useless to peers, and only a **relay** can connect such nodes. The coordination server is that relay, on the same UDP port as STUN ([ADR-0027](adr/0027-relay.md)). A node starts with the relay, which works at once, and meanwhile sends small probes to the peer's direct address. When one is answered, it moves that peer to the direct path ([ADR-0082](adr/0082-relay-first-then-direct.md)). They stay WireGuard-encrypted, so the server can forward them but not read or change them.

# 0015. Endpoint policy: endpoints must match the registration source

- Status: accepted, amended by [0018](0018-endpoint-allowlist.md), [0022](0022-usability-fixes.md), [0026](0026-nat-traversal.md)
- Date: 2026-12-29
- Amends: [0009](0009-no-nat-traversal-v1.md), [0013](0013-validate-control-plane-data.md)

## Context

Any member could advertise an arbitrary third party's address as its endpoint. Every peer would then send WireGuard handshakes and keepalives to that address: a small but unwanted flow of traffic, and a way to misuse the mesh to probe other hosts. Host names were worse: the server and the agents may resolve them differently, for example through DNS rebinding.

## Decision

The server has an endpoint policy, `--endpoint-policy`:

- **`source` (default):** the endpoint host must be a **literal IP address equal to the address the registration came from**. That is the TCP peer address, or the forwarded client address behind a trusted proxy ([0016](0016-trusted-proxies.md)). Host names are rejected. The error message names the expected address and the way out.
- **`any`:** every endpoint that passes [0013](0013-validate-control-plane-data.md) is accepted. Use it when nodes reach the server through NAT, a VPN or an untrusted proxy, so that the source address is not the one peers should use.

The agent's derived default endpoint, *(local IP towards the server) : listen port*, satisfies `source` whenever there is no NAT between node and server.

## Consequences

- With the default policy, a member can only point peers at an address it actually sends from. A TCP source address cannot practically be spoofed.
- Topologies where the server sees a different address than peers should use need `--endpoint-policy=any`, and then member endpoints are trusted again.
- When NAT traversal is added ([0009](0009-no-nat-traversal-v1.md)), observed endpoints will replace advertised ones, and this policy will be revisited.

# 0009. No NAT traversal in v1; nodes advertise their endpoints explicitly

- Status: superseded by [0026](0026-nat-traversal.md)
- Date: 2026-12-29

## Context

Direct WireGuard sessions need each peer to reach the other's UDP endpoint. Behind NAT that takes STUN discovery, hole punching and a relay fallback, which together are a large piece of work.

## Decision

Version 1 does **not** traverse NAT.

- Each node advertises one endpoint, set with `--endpoint host:port`.
- When the flag is not given, the endpoint is derived as *(local IP used to reach the server) : listen port*. That is correct when all nodes share a routable network: a LAN, a VPC, or hosts with public IPs.
- Host names in endpoints are resolved by the agent before they are configured.
- All peers use `persistent_keepalive=25`, so stateful firewalls keep their mappings.

## Consequences

- Nodes behind NAT can only take part if a port is forwarded and `--endpoint` is set to the public address.
- Because the data plane is userspace with its own socket ([0003](0003-userspace-wireguard-go.md)), STUN and hole punching can be added later without architectural change. A relay can be added as a new server role. Each will need its own ADR.

# 0018. Endpoint allowlist replaces the `any` policy

- Status: accepted, amended by [0026](0026-nat-traversal.md)
- Date: 2026-12-29
- Amends: [0015](0015-endpoint-policy.md)

## Context

[0015](0015-endpoint-policy.md) offered `--endpoint-policy=any` for nodes that reach the server through NAT. That mode trusted every member's endpoint again, including host names that the server and agents might resolve differently, so a member could again point peers at arbitrary third parties.

## Decision

- `--endpoint-policy` is removed.
- **Endpoints must always be literal IP addresses.** Host names are rejected.
- An endpoint is accepted when it is **either**:
  - the IP address the registration came from (as in 0015, resolved through trusted proxies, [0016](0016-trusted-proxies.md)), **or**
  - inside a range the administrator listed with `--endpoint-allow=<CIDR>`. The flag is repeatable and empty by default.
- The rejection message names the expected address and the flag.

## Consequences

- NAT setups keep working when the administrator names the ranges nodes may advertise, such as the site's public prefix or a LAN.
- A member can only point peers at its own source address or at administrator-approved ranges. Within an approved range it could still name another host, so ranges should be kept narrow.
- Nodes whose addresses change, for example with dynamic DNS, must advertise an IP inside an allowed range and re-register when it changes. NAT traversal ([0009](0009-no-nat-traversal-v1.md)) remains the long-term answer.

# 0008. Authentication: pre-shared auth keys, then per-node tokens

- Status: accepted, amended by [0011](0011-registration-proof-of-possession.md), [0012](0012-control-plane-transport-hardening.md), [0014](0014-node-removal-and-revocation.md), [0017](0017-managed-auth-keys.md)
- Date: 2026-12-29

## Context

Only authorised machines may join the mesh, and only a node itself may fetch its own map.

## Decision

- **Joining:** `register` requires an **auth key**. It must match one of the server's `--auth-key` values, and the comparison runs in constant time. Several keys can be configured, so keys can be rotated.
- **After joining:** the server returns a random 256-bit **node token**.
  - The server stores only its SHA-256 hash.
  - The agent keeps the token in memory and sends it as `Authorization: Bearer`.
  - Re-registration rotates the token.
- **When a token is rejected** (401), the agent re-registers with its auth key and keeps its identity, because identity is the WireGuard key.
- **Transport:** the server speaks TLS when `--tls-cert`/`--tls-key` are given. Plain HTTP is allowed for tests and logs a warning.

## Consequences

- Simple to operate: one secret is handed to new machines.
- Anyone holding the auth key can join. Expiring, single-use or per-user keys, and an OIDC login, are future work.
- A stolen node token lets the holder read the map (keys, IPs, endpoints) but not decrypt traffic.
- Without TLS, auth keys and tokens travel in clear text.

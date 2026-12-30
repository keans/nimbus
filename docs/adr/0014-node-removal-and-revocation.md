# 0014. Node removal and revocation through a local admin socket

- Status: accepted, amended by [0017](0017-managed-auth-keys.md), [0037](0037-remote-admin.md)
- Date: 2026-12-29
- Amends: [0006](0006-overlay-addressing.md), [0008](0008-authentication.md)

## Context

Until now a registered node could never be removed. Its address stayed reserved forever, a leaked node token stayed valid, and a decommissioned or compromised machine could rejoin at any time with the auth key. Administration needs an interface that cannot be reached over the network.

## Decision

- **Admin socket.** The server serves an admin API on a **unix socket**, `--admin-socket` (default `/var/lib/nimbus/admin.sock`). The socket is created with mode 0600, so only the server's user or root can connect. There is no network-reachable admin API and no admin credential to manage. An empty value disables the socket.
- **Commands.** `nimbus nodes` talks to the socket:
  - `list`
  - `remove <id|hostname|public-key> [--revoke]`
  - `revoked`
  - `unrevoke <public-key>`
- **Remove.**
  - Deletes the node, invalidates its token and releases its overlay address.
  - Bumps the map version, so all peers drop the node within one poll. The node's own long-poll is woken and answered with `401`.
  - The node may rejoin with the auth key. It then gets a new address, and its agent exits asking for a restart, because the agent does not change its address while running.
- **Revoke** is remove plus a ban.
  - The public key goes into a `revoked` bucket in the same transaction.
  - Registration with a revoked key is answered with `403`. The check happens only after the proof of possession ([0011](0011-registration-proof-of-possession.md)), so only the key's owner learns that it is banned.
  - On `403` the agent stops with a clear error instead of retrying.

## Consequences

- Administrators can decommission nodes and lock out compromised ones without rotating the shared auth key.
- Administration requires a shell on the server host, which keeps the attack surface minimal. Remote administration, if wanted, needs its own ADR.
- A banned machine can rejoin with a *new* key if it still holds the auth key. To lock out the machine itself, rotate the auth key as well.

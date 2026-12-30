# 0017. Managed, revocable auth keys

- Status: accepted, amended by [0019](0019-one-transaction-per-state-change.md)
- Date: 2026-12-29
- Amends: [0008](0008-authentication.md), [0012](0012-control-plane-transport-hardening.md), [0014](0014-node-removal-and-revocation.md)

## Context

The server's auth keys were static strings given with `--auth-key`/`--auth-key-file` and shared by every node. A revoked machine ([0014](0014-node-removal-and-revocation.md)) still held that key and could rejoin under a newly generated WireGuard key. The only defence was to rotate the key everywhere. Nothing recorded which key a node joined with, and keys never expired.

## Decision

Static server keys are removed. Auth keys are **managed by the server** and administered over the admin socket:

- **Commands.**
  - `nimbus authkeys create [--reusable] [--expires 24h] [--description …] [-q]` prints the key **once**.
  - `nimbus authkeys list` and `nimbus authkeys revoke <id>` list and revoke keys.
- **Format.** A key looks like `nk-<id>-<secret>`: an 8-hex id and 192 random bits. Only the SHA-256 hash is stored. The id is used to look the key up, and the full value is compared in constant time.
- **Defaults.**
  - Keys are **single-use** and expire after 24 hours.
  - `--reusable` keys can join many nodes. `--expires 0` means never.
  - The server rejects revoked, expired and already-used keys with one generic message, and records the actual reason only in its log.
  - Consuming a single-use key happens in the same transaction that stores the node.
- **Binding.** Each node records the key it joined with (`auth_key_id`).
- **Revocation.** `nimbus nodes remove --revoke` also revokes that key if it is reusable and still usable. A machine that is locked out cannot rejoin under a new WireGuard key. Single-use keys are already used up.
- **The auth key is needed only to join for the first time.** A node the server already knows re-registers on the proof of possession alone ([0011](0011-registration-proof-of-possession.md)). Agents therefore keep working across restarts after their key is used up or revoked. `nimbus up` accepts `--auth-key`/`--auth-key-file` optionally.
- **Removed nodes.** A node that was removed but not revoked needs a new key to rejoin. Its agent stops with a clear message instead of retrying forever.

The 16-character minimum and the server's key files from [0012](0012-control-plane-transport-hardening.md) are no longer needed and have been removed. Generated keys are always strong.

## Consequences

- Revoking a node shuts out the machine as well as its WireGuard key, and does so without disturbing nodes that are already joined.
- Joins can be single-use, time-limited and traced, because `authkeys list` shows the uses and the last node that used each key.
- A new server accepts no joins until an administrator creates a key. The server logs a warning at startup when no usable key exists.
- Nodes that joined with the same reusable key are not affected when it is revoked. They no longer need it.

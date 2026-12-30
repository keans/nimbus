# 0007. Server storage: bbolt

- Status: accepted, amended by [0019](0019-one-transaction-per-state-change.md)
- Date: 2026-12-29

## Context

The server must persist nodes (id, key, IP, endpoint, token hash) and the map version across restarts. The data set is small and only one process writes it.

## Decision

We will use **bbolt** (`go.etcd.io/bbolt`), an embedded, pure-Go, transactional key/value store, at `--db` (default `/var/lib/nimbus/server.db`).

- Bucket `nodes` holds node id → JSON record.
- Bucket `meta` holds the map version.
- All indexes (by token hash, by public key) and liveness state live in memory and are rebuilt on startup.

## Consequences

- No external database. The CGO-free static binary is kept. Backup means copying one file.
- A single server process: bbolt holds an exclusive file lock, so the server cannot be scaled horizontally. That is acceptable for v1.
- Liveness is not persisted. After a restart every node is assumed online until `offline-after` passes.

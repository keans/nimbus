# 0005. Control protocol: HTTPS + JSON with long-poll map updates

- Status: accepted, amended by [0011](0011-registration-proof-of-possession.md), [0031](0031-name-resolution.md)
- Date: 2026-12-29

## Context

Nodes must learn about membership changes quickly, through ordinary firewalls and proxies, with little moving machinery. The options were gRPC streaming, WebSockets, server-sent events and HTTP long-polling.

## Decision

The control API is plain **HTTP(S) + JSON**, defined in `internal/proto`:

| Endpoint | Purpose |
|---|---|
| `POST /api/v1/register` | Join with auth key, public key, hostname and endpoint. Returns node id, overlay IP, network prefix and node token. |
| `GET /api/v1/map?since=V` | Long-poll. Blocks until the map version is greater than `V` (or `--poll-timeout`, default 30s, passes), then returns the full map. |
| `GET /healthz` | Liveness probe. |

- The server keeps a single monotonically increasing **map version**, which is persisted.
- Every membership change (register, node online or offline) bumps the version and wakes all waiting pollers by closing a broadcast channel.
- The map is always sent in full, not as a diff. The agent computes the diff itself ([reconciler](../../internal/agent/reconcile.go)).
- The long-poll doubles as a **heartbeat**. A node that has not polled for `--offline-after` (default 90s) is dropped from everyone's map until it polls again.
- The server bumps the version on startup, so clients holding a pre-restart version resync.

## Consequences

- Works with any HTTP stack, curl-debuggable, no code generation.
- Each node holds one idle HTTP request open. That is cheap in Go.
- Full maps are O(n) per update per node. Fine at our target scale.
- Liveness detection is coarse: up to `offline-after` plus one expiry tick.

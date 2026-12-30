# 0057. Removing stale nodes

- Status: accepted
- Date: 2026-12-30
- Amends: [0002](0002-coordination-server.md)

## Context

The server marks a node offline when it stops polling (`--offline-after`), but it never deletes the node. Laptops that were reinstalled, containers that were thrown away and test machines pile up in `nimbus nodes list`, keep their overlay addresses and their host names, and stay in the database for good. Removing them by hand needs the administrator to know how long each has been away. The server knew that only in memory: after a restart every node counted as just seen.

## Decision

- **The server remembers when a node went away.** When it marks a node offline, it stores the time it last heard from it (`away_since` in the node's record) and clears it when the node polls or registers again. These are rare writes, not one per poll. After a restart, a node with that time stays offline and keeps its last-seen time. The others get the existing grace period, as before.
- **`--remove-after`.** `nimbus server --remove-after 720h` (env `NIMBUS_REMOVE_AFTER`, config key `remove-after`) removes a node that has been offline for that long. It is the same removal as `nimbus nodes remove`: the address is freed, the token stops working, and the key is not revoked. The node can come back with a new join code and keeps its name if that is still free. The default, 0, keeps offline nodes as before. The value must be longer than `--offline-after`.
- **Recorded like an admin action.** Each removal goes to the audit log (ADR-0051) as `nodes.remove` by the actor `server`, with the node's name, its last-seen time and the setting. It also goes to the operational log.
- **Visible beforehand.** `nimbus nodes list` shows how long an offline node has been away, such as `offline 12d`, and with `--remove-after` also `removed in 18d`. The JSON carries `remove_at`.

## Consequences

- A node that was online when the server stopped and never came back counts as away from the restart, not from its last poll before it. Removal can come later than expected, never earlier.
- An agent whose node was removed stops, with the hint to rejoin (ADR-0043), like after a manual removal.
- Durations use Go's units, so 30 days is `720h`.
- Databases written before this decision have no `away_since`. Their offline nodes count as away from the first time this version marks them offline.

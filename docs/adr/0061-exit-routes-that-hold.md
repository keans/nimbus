# 0061. Exit routes that hold, and say when they do not

- Status: accepted, amended by [0065](0065-exit-routes-for-both-families-when-unknown.md), [0070](0070-exit-routes-from-one-reading.md)
- Date: 2026-12-30
- Amends: [0030](0030-exit-nodes.md), [0046](0046-local-api.md), [0056](0056-exit-node-kill-switch.md)

## Context

The agent computed the exit routes ([ADR-0030](0030-exit-nodes.md)) only when a map came or the exit node changed, and it trusted that this worked:

- The status said internet traffic was blocked (`--exit-node-required`, [ADR-0056](0056-exit-node-kill-switch.md)) as soon as blocking was wanted. It said so even when installing the routes had failed, completely or partly, so the user believed in a kill switch that was not there. A failed installation was logged once and never retried.
- When the routing table could not be read to choose the exit routes (IPv4 halves, plus IPv6 halves with an IPv6 default route), the agent dropped the exit routes altogether. While blocking, that sent traffic out directly, which is what the kill switch is meant to prevent.
- A network change that did not change the map, such as joining a network with IPv6, kept the old halves: IPv6 traffic then bypassed the exit node, or was not blocked.
- `PUT /v1/exit-node` answered 204 once the choice was taken, even when applying the peers, installing the routes or saving the choice to the settings file had failed ([ADR-0046](0046-local-api.md)).

## Decision

- **Every network check recomputes the routes** (every 5 seconds, [ADR-0028](0028-roaming.md)), not only a new map. That is the peers' subnets, the local networks they must not shadow, and the exit halves from the routing table. So the halves follow the host's IPv6 connectivity, and whatever failed is retried. Unchanged routes are not touched.
- **The last working exit routes stay when the routing table cannot be read.** Without earlier ones there is nothing to route: the exit node is not used yet, and the error is shown until the next check succeeds.
- **Blocked means installed.** `exit_node_blocked` is true only after the routes were installed without an error. Any failure, from reading the table or from installing, goes into a new status field `routes_error`, which `nimbus status` prints as `routing … (retrying)`, and is logged once when it changes. The Swift `Status` gets `exitNodeBlocked` and `routesError`.
- **`PUT /v1/exit-node` answers what happened**, with 200 and `{"node", "applied", "saved", "errors"}`:
  - `applied`: the peers and the routes follow the choice.
  - `saved`: the choice is in the settings file, for the next start. It is false without an error when the agent runs without a settings file.
  - `errors`: what failed.

  An exit node that is not available stays a `400`. `nimbus exit-node <name>` prints the errors as warnings, and fails if the change is not in effect.

## Consequences

- The kill switch's status can be trusted, and partly installed routes are completed on the next check.
- A routing table that cannot be read no longer opens a hole in the kill switch.
- The agent reads the routing table for the halves every 5 seconds while an exit node is chosen; it did so already for the bypass routes.
- Clients that ignored the 204's empty body keep working: the answer is still a 2xx.
- The tests use a fake routing table and route installer: partial installation and recovery, a table that cannot be read at first and while blocking, IPv4 only to dual stack and back with the exit node present and missing, and failures to apply peers, install routes and save the choice.

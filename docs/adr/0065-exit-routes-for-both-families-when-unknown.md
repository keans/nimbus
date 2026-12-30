# 0065. Exit routes for both address families when the routing table cannot be read

- Status: superseded by [0070](0070-exit-routes-from-one-reading.md)
- Date: 2026-12-30
- Amends: [0061](0061-exit-routes-that-hold.md)

## Context

The agent routes the halves of each address family into the tunnel for an exit node and for the kill switch: IPv4 always, and IPv6 if the host has an IPv6 default route ([ADR-0030](0030-exit-nodes.md), [ADR-0056](0056-exit-node-kill-switch.md)). It reads the routing table to know. When it cannot, it keeps the last halves that worked ([ADR-0061](0061-exit-routes-that-hold.md)). Before any have worked, for example right after the start, ADR-0061 routed nothing: the exit node was not used, and `--exit-node-required` blocked nothing, so traffic went out directly until the next check succeeded. The status said so, but the kill switch exists to prevent exactly that.

## Decision

If the routing table cannot be read and no exit routes have worked before, the agent routes the halves of both families into the tunnel. An exit node is then used, or the kill switch blocks, as if the host had IPv6. The error stays in `routes_error`, and the next network check that reads the table puts the right halves in place. The fallback is not remembered as halves that worked.

## Consequences

- A routing table that cannot be read no longer sends traffic out directly, not even at the start.
- On a host without IPv6, the IPv6 halves route nothing that could have gone anywhere: no IPv6 traffic leaves without an IPv6 path. With an exit node, IPv6 then goes to the exit node, which forwards it only if it has IPv6 itself.
- If the host routes cannot be installed either, nothing changes: the route installer reports that, and the status shows nothing as blocked ([ADR-0061](0061-exit-routes-that-hold.md)).
- The unit tests cover an unreadable table at the start, with an exit node and while blocking.

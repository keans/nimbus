# 0070. Exit routes chosen from the reading that installs them

- Status: accepted
- Date: 2026-12-30
- Supersedes: [0065](0065-exit-routes-for-both-families-when-unknown.md)
- Amends: [0061](0061-exit-routes-that-hold.md)

## Context

For an exit node and for the kill switch, the agent routes the halves of each address family into the tunnel: IPv4 always, and IPv6 if the host has an IPv6 default route ([ADR-0030](0030-exit-nodes.md), [ADR-0056](0056-exit-node-kill-switch.md)). Choosing the halves and installing them were two separate steps:
- On every network check the agent read the routing table to pick the halves, and the route installer then read it again to install them and the bypass routes.
- When the first read failed, the agent kept the last halves that worked ([ADR-0061](0061-exit-routes-that-hold.md)), or before any had worked routed both families ([ADR-0065](0065-exit-routes-for-both-families-when-unknown.md)).

That fallback mattered only if the table could be read the second time but not the first: otherwise the installer failed too, and installed nothing. It cost two readings of the table per check, a memory of the last halves in the agent, and a method on the agent's host interface.

Routing IPv6 into the tunnel always, which would also have removed the choice, was considered and rejected. On a host without an IPv6 path, IPv6 connections then go into the tunnel and are dropped, so programs that try IPv6 first wait for a timeout instead of failing at once and using IPv4.

## Decision

The route installer chooses the halves. The agent tells it whether all traffic goes into the tunnel, and the installer picks the halves from the same reading of the routing table that it installs routes from. The choice stays as before: IPv4 always, IPv6 with an IPv6 default route. In the apps, the system's tunnel settings take the default routes of both families, as before.

If the routing table cannot be read, the installer changes nothing and says so (`netcfg.ErrRoutesUnread`). The routes already in place stay, which is what keeping the last halves did. The kill switch still counts as on if it was on before, and the error is in `routes_error`. At the start, nothing is in place, so the kill switch shows as off until a reading succeeds. ADR-0061's rule that traffic counts as blocked only once its routes are in place holds unchanged.

## Consequences

- One reading of the routing table per network check, not two.
- The agent no longer remembers exit routes, and its host interface has no `ExitPrefixes` method. The halves and the IPv6 choice live in `netcfg` only, where a unit test covers them.
- At the start, an unreadable routing table means no exit routes yet, as it did in practice before: the installer could not install the fallback halves of ADR-0065 without reading the table either. The status shows the error and the kill switch as off.
- An IPv6 default route that appears is still picked up by the next network check, within about 5 seconds.

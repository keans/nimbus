# 0055. Exit nodes and subnet routers on macOS

- Status: accepted
- Date: 2026-12-30
- Amends: [0030](0030-exit-nodes.md), [0033](0033-subnet-routes.md)

## Context

Only Linux nodes could be exit nodes ([ADR-0030](0030-exit-nodes.md)) or subnet routers ([ADR-0033](0033-subnet-routes.md)): forwarding used iptables. A Mac at home or in an office is often the machine that is always on, and it should be able to offer the same. macOS has IP forwarding (`net.inet.ip.forwarding`) and the `pf` packet filter, which translates addresses (`nat`) and filters. pf has one main ruleset, which the system loads from `/etc/pf.conf` at startup. That file evaluates every anchor below `com.apple`, and other software (the application firewall, Internet Sharing) puts its rules there. pf can be enabled with a reference count (`pfctl -E`, `pfctl -X <token>`), so several programs can enable it without turning it off for each other. Unlike iptables' MASQUERADE, a pf `nat` rule names the interface traffic leaves by and the address it is translated to.

## Decision

We will forward on macOS with pf rules in the anchor `com.apple/nimbus`. The main ruleset is not changed.

- **Translation.** For each uplink (every interface but the tunnel and loopback with a usable address) there is one `nat` rule per forwarded family, to its first address of that family. As exit node, from the overlay prefix to anywhere. As subnet router, from the overlay prefix to each approved subnet.
- **Filtering on the tunnel,** with `quick` rules, first match decides, in the same order as on Linux:
  1. Traffic to this host's own addresses passes; the agent's access rules have already filtered it ([ADR-0038](0038-access-rules.md)).
  2. Traffic into approved subnets passes.
  3. As exit node, traffic to local networks (the private, link-local and CGNAT ranges, and their IPv6 counterparts) is dropped, and everything else passes.
  4. Everything else arriving on the tunnel is dropped.
- **Following the network.** Because the rules name interfaces and addresses, the agent applies forwarding again on every network check (every 5 seconds, [ADR-0028](0028-roaming.md)). The rules are rebuilt and reloaded only if their text changed. On Linux the same call changes nothing.
- **Enabling.** Before the first load the agent checks that the main ruleset evaluates the `com.apple/*` anchors, and enables pf with a reference. Without the anchors it refuses with a hint (`sudo pfctl -f /etc/pf.conf`). It turns on IPv4 forwarding if it is off. As on Linux, IPv6 is forwarded only if the host already forwards it (`net.inet6.ip6.forwarding`); otherwise the status shows why not. When forwarding ends or the agent stops, the anchor's rules are removed, the reference given back, and IPv4 forwarding restored if the agent turned it on. At start the agent removes them once, in case an earlier run crashed.
- `--advertise-exit` and `--advertise-routes` work on Linux and macOS. The macOS and iOS apps still cannot forward: a Network Extension does not forward other hosts' traffic ([ADR-0047](0047-network-extension.md)).

## Consequences

- A Mac can be an exit node or a subnet router, with the same approval, access rules and DNS through the exit node as a Linux node.
- An agent that crashes leaves IPv4 forwarding on and its pf reference taken, so pf stays enabled until reboot. The next start removes its rules.
- A user who loaded their own pf ruleset without the `com.apple/*` anchors must add them; the agent says so instead of changing the ruleset.
- The anchor is flushed by its translation and filter rules only: flushing everything (`-F all`) would also clear pf's state table, and with it connections of the host that other rules track.
- The rules are tested as text, and the text was checked with `pfctl -n`. Forwarding itself is not tested automatically on macOS: the end-to-end test runs Linux containers.

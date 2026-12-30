# 0072. Block off-tunnel DNS while an exit node is selected

- Status: accepted
- Date: 2026-12-30
- Amends: [0071](0071-privacy-of-locations-and-lookups.md)

## Context

A warning alone leaves the system resolver free to contact a LAN resolver during DNS takeover failures. The exit-node kill switch deliberately preserves LAN connectivity. Periodically repairing resolver settings leaves a window after a network change.

## Decision

The native agent accepts `--exit-dns-required`, off by default. It requires DNS enabled. Once the agent has bootstrapped and before it applies a selected exit, it installs host firewall rules for both address families. They reject or drop outgoing TCP and UDP to ports 53 and 853 outside loopback and the Nimbus interface. This includes conventional DNS, DNS over TLS and DNS over QUIC on their standard ports. The resolver still uses the selected exit's DNS service. A local stub can answer from cache, but its network queries face the same rules.

Linux uses a dedicated nftables inet table. macOS uses the system pf anchors and a separate enable reference. The agent refuses startup with a selected exit or a new selection if it cannot install the rules. They stay across exit switches, resolver changes and exit outages. Choosing no exit or stopping the agent removes them. The general internet kill switch remains independent.

## Consequences

- This is a host-wide policy for one native agent per host. A server name may be unreachable after a network change. The agent can retry its cached addresses. Initial discovery and registration occur before the guard.
- The policy filters interfaces and ports. It cannot identify DNS over HTTPS or other nonstandard transports, restrict which resolver is reached through the tunnel, or control a separate proxy outside this host. Existing pf states, custom firewall policies and external rule changes may affect enforcement.
- Other off-tunnel services using these destination ports, including a peer listening on UDP 53, may become unreachable. No rules are installed by the Apple Network Extension.
- A crash can leave rules installed. Restarting with a selected exit replaces them. If stale rules prevent startup, after stopping Nimbus remove only its table with `sudo nft delete table inet nimbus_dns` on Linux or clear its filter anchor with `sudo pfctl -a com.apple/nimbus-dns -F rules` on macOS.

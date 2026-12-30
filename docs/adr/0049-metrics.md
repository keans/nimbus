# 0049. Prometheus metrics on a listen address of their own

- Status: accepted
- Date: 2026-12-30

## Context

The server and the agents log what they do, and `nimbus status` and
`nimbus nodes list` show the current state, but nothing records numbers over
time. An operator cannot see how many nodes are online during a day, how
often registrations fail and why, how quickly a map change reaches the
nodes, how much the relay carries, or which peers fall back to the relay or
stop handshaking. Prometheus is the common way to collect such numbers, and
Grafana and alerting rules build on it.

Metrics must not widen what is reachable. The server's API port is public,
and the agent has no TCP listener at all; both must stay that way unless the
operator asks for more. The values also tell an observer a lot: host names,
traffic per peer, rejection reasons.

The agent's core also runs inside a Network Extension on iOS
([ADR-0047](0047-network-extension.md)), with a tight memory limit, so every
dependency counts. The official Go client library brings in several modules
(protobuf among them) for features Nimbus does not need: a dozen
counters, gauges and one histogram, served in the text format.

## Decision

We will serve Prometheus metrics in the text exposition format (0.0.4) at
`/metrics` on a TCP address of their own, off by default:

- **Server:** `nimbus server run --metrics-listen <addr>` (`NIMBUS_METRICS_LISTEN`,
  config key `server.metrics-listen`).
- **Agent:** `nimbus up --metrics-listen <addr>` (`NIMBUS_METRICS_LISTEN`,
  config key `agent.metrics-listen`), remembered like the other agent flags
  ([ADR-0021](0021-agent-lifecycle.md)); `off` clears it. The agent binds it
  once the interface is up, so the address may be the node's overlay
  address: Prometheus then scrapes it through the mesh, and access rules
  ([ADR-0038](0038-access-rules.md)) decide who may.

The listener serves `/metrics` only, plain HTTP without authentication, with
the same kind of timeouts as the API ([ADR-0012](0012-control-plane-transport-hardening.md)).
The flag help and the docs say to use a loopback, private or overlay address.
Neither the public API port nor the unix sockets serve metrics.

A small package, `internal/metrics`, writes the format: counters, gauges,
counters by one label, and histograms with fixed buckets. Most values are
read from the state at scrape time, so they cannot drift from it: the node
counts, the map version, and on the agent everything, from the same status
that `GET /v1/status` returns ([ADR-0046](0046-local-api.md)). Events are
counted where they happen.

Server metrics:

| Metric | Type | Meaning |
|---|---|---|
| `nimbus_server_nodes{state}` | gauge | registered nodes, `online` (in the map) or `offline` |
| `nimbus_server_registrations_total{kind}` | counter | accepted: `new`, `renew` (a known node again), `rotate` (key rotation, [ADR-0035](0035-node-key-rotation.md)) |
| `nimbus_server_registration_rejections_total{reason}` | counter | `invalid_request`, `endpoint`, `proof`, `auth_key`, `revoked`, `replay`, `rate_limited`, `exhausted` |
| `nimbus_server_map_version` | gauge | current map version |
| `nimbus_server_map_polls_total{result}` | counter | answered polls: `changed`, `timeout`, `immediate` (the node was behind) |
| `nimbus_server_map_delivery_seconds` | histogram | from a map change to the response of each poll waiting for it |
| `nimbus_server_relay_nodes` | gauge | nodes that sent packets through the relay in the last 75 seconds ([ADR-0027](0027-relay.md)) |
| `nimbus_server_relay_packets_total`, `_bytes_total`, `_dropped_packets_total` | counter | relay traffic; bytes without the relay header |

Agent metrics:

| Metric | Type | Meaning |
|---|---|---|
| `nimbus_agent_up` | gauge | 1 if the agent could read its WireGuard device |
| `nimbus_agent_map_version` | gauge | version of the applied map |
| `nimbus_agent_peers{path}` | gauge | peers reached `direct` or through the `relay` |
| `nimbus_agent_peer_relayed{peer}` | gauge | 1 if that peer is reached through the relay |
| `nimbus_agent_peer_handshake_age_seconds{peer}` | gauge | since the last handshake; peers without one are left out |
| `nimbus_agent_peer_receive_bytes_total{peer}`, `_transmit_bytes_total{peer}` | counter | WireGuard's byte counters |
| `nimbus_agent_access_rules` | gauge | rules applied, -1 without a policy |
| `nimbus_agent_dropped_packets_total` | counter | packets from the tunnel refused by the access rules |

The `peer` label is the peer's host name, which the server keeps unique.
Label sets are bounded: reasons, kinds and results are fixed lists, written
as 0 from the start so that rates work at once, and peers are the mesh's
nodes.

## Consequences

- Operators can graph and alert on the mesh with standard tools, and a
  rejection reason or a peer stuck on the relay shows without reading logs.
- Nothing is exposed unless the flag is given. When it is, anyone who can
  reach the address learns host names and traffic volumes; on the overlay
  address the access rules limit that, elsewhere the operator must.
- The format writer is ours to maintain. It covers the text format only, no
  OpenMetrics, exemplars or summaries; switching to the official library
  later changes no metric name.
- Byte counters restart with the agent or when a peer's key changes;
  Prometheus treats that as a counter reset.
- The embedded core in the Network Extension serves no metrics: it has no
  flag for it, and the app reads the status through the provider instead.
- With many peers the agent writes one series per peer and metric; a mesh of
  some hundred nodes stays far below what Prometheus handles per target.

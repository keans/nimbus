# 0046. A versioned local API for user interfaces

- Status: accepted, amended by [0061](0061-exit-routes-that-hold.md)
- Date: 2026-12-30

## Context

The agent's status socket served unversioned paths (`/status`,
`/exit-node`, …) for the CLI only. User interfaces are next: a SwiftUI app
on macOS and iOS ([ADR-0047](0047-network-extension.md)) and, on Linux, a
tray icon or desktop extension. They need a stable contract, a way to learn
about changes without polling, and access for a desktop user who is not
root, without giving that user everything root can do. The second socket for
`--status-group` ([ADR-0022](0022-usability-fixes.md)) only allowed reading.

## Decision

We will serve one API, version 1, under `/v1`, on every transport: the root
socket, the group socket, and provider messages in the Network Extension. A
change that breaks clients gets `/v2`; additions to the JSON do not. The old
unversioned paths are removed: the CLI is built with the agent, and nothing
else used them.

We will give every caller a role, decided by the agent from the socket's
peer credentials (`SO_PEERCRED`, `LOCAL_PEERCRED`) in
`internal/netcfg`:

- reader: version and status, for members of `--status-group`;
- operator: also the exit-node choice, for members of the new
  `--operator-group` (`NIMBUS_OPERATOR_GROUP`) and for root;
- root: everything, on the root socket and for the app in the extension.

Without `--status-group`, the operator group owns the group socket. Key
rotation, shutdown and the admin proxy stay root's.

We will add a `revision` to the status, bumped on every change a UI shows
(map, exit node, path changes, server connection, errors), and let
`GET /v1/status?since=<revision>&wait=<duration>` wait for the next one, up
to 60 seconds. `GET /v1/version` tells a client the API version, its role
and whether the node can forward, so it can hide what it may not do.

The API is documented in `docs/api.md`.

## Consequences

- A Linux UI can be written in any language with an HTTP client that speaks
  over a unix socket, and runs as the desktop user.
- Counters are not part of the revision: they would wake every client every
  second. A UI that shows them polls while visible.
- Peer credentials are trusted only on unix sockets; the API is never served
  on TCP.
- An operator can move all of the node's traffic to an exit node it can
  reach, as root can. Giving that to a group is the administrator's choice.

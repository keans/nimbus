# Local API

The agent serves a small HTTP+JSON API for user interfaces: a menu bar app,
a GNOME extension, a tray icon, a script. It is the same API that `nimbus
status`, `nimbus exit-node`, `nimbus rotate-key` and `nimbus down` use. It is
versioned: every path starts with `/v1`, and a change that breaks clients
gets a new prefix ([ADR-0046](adr/0046-local-api.md)).

## Where it is served

| Where | Who | Role |
|---|---|---|
| `<state-dir>/nimbus.sock` (mode 0600) | root | root |
| `--status-socket` (default `/var/run/nimbus/status.sock`, mode 0660, group `--status-group`) | root | root |
| | members of `--operator-group` | operator |
| | other members of `--status-group` | reader |
| macOS and iOS apps: provider messages to the Network Extension ([ADR-0047](adr/0047-network-extension.md)) | the app | root |

The agent learns who is calling from the socket's peer credentials
(`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS), not from anything the
client sends. Without `--status-group`, the operator group (if set) owns the
second socket.

A client over the socket speaks plain HTTP; the host name is ignored:

```sh
curl --unix-socket /var/run/nimbus/status.sock http://nimbus/v1/status
```

## Roles

- **reader**: read the version and the status.
- **operator**: also choose the exit node.
- **root**: also rotate the node key, stop the agent, and use the admin API
  through the node.

A request that needs a higher role gets `403`.

## Endpoints

| Method and path | Role | Answer |
|---|---|---|
| `GET /v1/version` | reader | `{"version", "commit", "build_date", "arch", "api": 1, "os", "role", "embedded", "can_forward"}`: what the client may show. `role` is the caller's own; `can_forward` is false where the node cannot be an exit node or route subnets (the Network Extension, macOS). |
| `GET /v1/status` | reader | The status as `nimbus status --json` prints it, with a `revision`. |
| `GET /v1/status?since=<revision>&wait=25s` | reader | Waits until the revision is past `since` (at most `wait`, at most 60s) and answers the status, changed or not. A UI loops on this instead of polling. |
| `PUT /v1/exit-node` | operator | Body `{"node": "<name>"}`, `""` for none. `200` with `{"node", "applied", "saved", "errors"}`: whether the peers and routes follow the choice, whether it is in the settings file, and what failed; or `400` with the reason when the node is no available exit node ([ADR-0061](adr/0061-exit-routes-that-hold.md)). |
| `POST /v1/rotate-key` | root | `{"public_key"}` |
| `POST /v1/shutdown` | root | `202`; the agent stops. |
| `/v1/admin/…` | root | The server's admin API with the node's token ([ADR-0037](adr/0037-remote-admin.md)). |

Errors are `{"error": "<message>"}` with a 4xx or 5xx status. An unknown path
is `404`.

The status field `exit_dns_required` reports the saved policy in use. With an exit selected, this policy blocks off-tunnel TCP/UDP ports 53 and 853. The optional `exit_dns_bypass` explains why the system resolver is not using the exit DNS service. With enforcement enabled those queries may fail. A change to this warning wakes status readers. If firewall setup fails, `PUT /v1/exit-node` returns 500 and keeps the previous choice.

The revision changes when the map, the exit node, a peer's path (direct or
relayed), the connection to the server or the last error changes. Traffic
counters and handshake times change without a new revision: a UI that shows
them polls `GET /v1/status` every few seconds while it is visible.

## A long-poll client

```sh
rev=0
while :; do
  s=$(curl -s --unix-socket /var/run/nimbus/status.sock "http://nimbus/v1/status?since=$rev&wait=25s")
  rev=$(printf '%s' "$s" | jq .revision)
  printf '%s' "$s" | jq -r '"\(.hostname): \(.peers | length) peers, exit \(.exit_node // "none")"'
done
```

## In the macOS and iOS apps

There is no socket: the core runs in the app's Network Extension, and the app
sends each request as a provider message, an envelope
`{"method", "path", "body"}` answered by `{"status", "body"}`. The Swift
package in this repository wraps it (`NimbusAPI`: `NimbusClient`,
`ProviderMessageTransport`), so the app calls `client.status(since:)` and
`client.setExitNode(_:)`.

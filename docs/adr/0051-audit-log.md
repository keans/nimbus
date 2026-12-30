# 0051. An audit log of admin actions

- Status: accepted
- Date: 2026-12-30

## Context

Admin actions change who is in the mesh and what they may reach: auth keys
and their grants ([ADR-0042](0042-key-grants-and-subnet-sources.md)),
removals and revocations ([ADR-0014](0014-node-removal-and-revocation.md)),
route and exit-node approvals, tags, admin rights, access rules
([ADR-0038](0038-access-rules.md)), server key rotations
([ADR-0036](0036-server-key-rotation.md)), and backups, which copy the
server's private keys ([ADR-0039](0039-backup-and-restore.md)). Since
[ADR-0037](0037-remote-admin.md) admin nodes can do most of this from
elsewhere.

The operational log mentions some of these actions, among thousands of
lines about polls and registrations, at levels that a `--log-level` can
hide, and in a format chosen for reading. Nothing answers "who created this
key, from where, and with which grants" reliably, and nothing records the
attempts that were refused.

## Decision

We will append every admin action to an audit log of its own: one JSON
object per line, apart from the operational log.

- **Where:** `nimbus server run --audit-log <file>` (`NIMBUS_AUDIT_LOG`,
  config key `server.audit-log`). By default `audit.log` next to the
  database (`--db`), so it is on unless turned off with `off`. The file is
  created with mode 0600; the server refuses to start with one that others
  can read or write.
- **Entry:** `time` (UTC), `actor`, `action`, `target`, `details`, `result`
  and `error`:
  - `actor.type` is `socket` for the local admin socket, `node` for an admin
    node with its `node_id`, `hostname` and the `client` address it
    connected from, and `cli` for `nimbus backup` and `restore` working on
    the database file, with the `uid` and the `sudo_user`.
  - `result` is `ok`, `error` (with the message) or `denied`: an admin
    node's request it may not make, or a node without admin rights.
  - `target` is what the administrator named: a node by id, host name or
    public key, an auth key's id; `details` add the node's id and host name
    once found, and what changed.
- **Actions:** `authkeys.create` (reusable, expiry, description and the
  grants, never the key), `authkeys.revoke`, `nodes.remove` (with `revoke`
  and the auth key revoked with it), `nodes.unrevoke`, `nodes.routes`,
  `nodes.exit`, `nodes.tags`, `nodes.admin`, `acl.set` (the number of rules
  and the SHA-256 of the policy, not the policy) and `acl.clear`,
  `server-keys.rotate`, `backup` and `restore`. Reads are not recorded,
  except backups.
- **Who writes:** the server, for everything that reaches its admin API.
  `nimbus backup` of a stopped server and `nimbus restore`, which run while
  the server is stopped, append to the same file themselves; they take
  `--audit-log` too.

The file is opened, appended to and synced for each entry. Admin actions
are rare, so the cost does not matter, and a log rotation (`logrotate`,
with or without `copytruncate`) needs no signal. An entry is written after
the action, with its outcome. If it cannot be written the action stands and
the server logs an error: a full disk must not stop an administrator from
revoking a node.

## Consequences

- An administrator can answer who did what, from which node and when, and
  see refused attempts by admin nodes, with `jq` or by shipping the file to
  a log system.
- The audit log is on by default and grows with admin actions only, not
  with traffic; it needs rotating only on busy servers.
- It is kept on the server host. A root user there can change it, like the
  database; tamper evidence (signed or chained entries, a remote sink) is
  not part of this decision.
- Malformed requests that are rejected before the action is known are not
  recorded; the operational log has them.
- A backup does not contain the audit log; keep it with the server's logs.

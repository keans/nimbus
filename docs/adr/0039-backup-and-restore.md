# 0039. Backup and restore

- Status: accepted
- Date: 2026-12-30

## Context

The server's bbolt database (ADR-0007) holds everything the mesh depends on. It cannot be rebuilt:
- the nodes, with their addresses, token hashes and roles;
- auth keys and revocations;
- the server's X25519 key (ADR-0011) and self-signed TLS key, which agents pin (ADR-0020), with any rotation in progress (ADR-0036);
- tags and the access policy (ADR-0038).

Losing the database means every node has to join again with a new join code. Copying the file while the server runs can give an inconsistent copy, and an administrator restoring one by hand has nothing that checks it.

## Decision

We will add `nimbus backup FILE` and `nimbus restore FILE`, which run on the server host and read the `server` section of the config file.

**Backup**
- While the server runs, the backup goes through its admin socket. The server streams a copy from a single bbolt read transaction (`GET /backup`), so it is consistent and the server keeps serving.
- Without the socket, `nimbus backup` reads the database file directly, opened read-only. bbolt's file lock refuses this while a server has the file open.
- The copy goes to a temporary 0600 file next to the target. It is checked by opening it as a database (buckets, server key, keys parse), then renamed into place. An existing file is kept unless `--force` is given.
- The backup holds the server's private keys. The admin API serves it only on the server's own socket, never to admin nodes over the mesh (ADR-0037).

**Restore**
- `nimbus restore` needs the server stopped; the file lock tells. It checks the backup the same way.
- It keeps the current database as `<db>.before-restore-<time>` and moves the backup into its place. The file keeps the previous owner, as the server may run as its own user.
- It prints what the backup holds. It warns when the restored self-signed TLS key is not one the agents pin, because they would then refuse the server.
- It raises the stored map version above both databases' versions. The server also answers at once an agent that asks for a newer map than it has, instead of waiting the poll timeout. Either way, agents take the restored map as soon as the server is back.

The backup file is not encrypted. It is a file with the server's secrets, and is protected like the database itself (mode 0600, storage the administrator trusts). Encrypting it would only move the problem to a passphrase or key that must be backed up too.

## Consequences

- A restore takes the mesh back to the time of the backup:
  - Nodes that joined later, and nodes that rotated their key later (ADR-0035), are unknown to the restored server. They must join again with a new join code.
  - Removals, revocations, policy and tag changes made later are lost.
- A server X25519 key that differs after the restore needs nothing: agents fetch the key again when a proof is refused.
- A self-signed TLS key that switched after the backup cannot be undone for agents that dropped the old pin. Back up after each rotation; restore warns.
- Backups are one-off commands. Scheduling them, with cron or a systemd timer, and keeping copies off the host are left to the administrator.

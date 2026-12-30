# 0043. Rejoin with one command

- Status: accepted
- Date: 2026-12-30

## Context

An agent stops for good in three cases:

- its node was removed and it has no auth key to rejoin (ADR-0014);
- the server was restored from a backup older than the node (ADR-0039);
- its key was revoked (ADR-0014).

In the first two cases, `nimbus up --join=NEW` already brought the node back: the server admits the known public key with the new auth key. Neither the agent's message nor the docs said so. A revoked node could not come back at all: its WireGuard key stays banned. The only way was to delete the state directory, which also discarded the node's remembered name and settings.

## Decision

- When an administrator gives a revoked node a new join code (`nimbus up --join=NEW`, or `nimbus service install --join=NEW`), the agent:
  1. makes a new WireGuard key;
  2. registers with that key and the new auth key;
  3. only then stores the new key, keeping the revoked one as `private.key.revoked`.
- If the new auth key is refused too, nothing on disk changes.
- The node keeps its hostname and remembered settings, but gets a new node id, address and token: to the server it is a new node, as a new machine would be. The ban on the old key stays.
- Without a new auth key, the agent stops as before. Its message now names the command to rejoin, for revocation as for removal and restore.
- `service install` restarts an installed service, so on a node set up as a service the rejoin is one command.

## Consequences

- The decision to let a revoked machine back in stays with whoever can create auth keys. A revoked node cannot come back by itself: revocation also revokes the reusable key it joined with (ADR-0014).
- The new node gets a new overlay address. Access rules that name it by host name need to be set again (ADR-0038), because they bound the old node's id; rules by tag need the tags set again, or a key that grants them (ADR-0042).

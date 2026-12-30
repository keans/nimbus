# 0076. One meaning per environment variable, and grouped help

- Status: accepted
- Date: 2026-12-30
- Amends: [0004](0004-kong-cli.md), [0049](0049-metrics.md)

## Context

Every flag has a `NIMBUS_*` variable (ADR-0004), and several commands read the same one. Mostly that is meant: `NIMBUS_ADMIN_SOCKET` is the same socket for every admin command. A review of the whole command tree found variables that mean different things for different commands:

- `NIMBUS_FORCE` overwrote the config file for `server init`, the backup file for `backup`, and the node's key for `keygen`, which gives the node a new identity. Exported for one, it silently applied to the others.
- `NIMBUS_METRICS_LISTEN` and `NIMBUS_INSECURE_HTTP` set the server's and the agent's flags at once (ADR-0049). A host that runs both, the server host joined as a node, cannot set one without the other, and two listeners on one address fail.

The command list was also hard to read: node and server commands were mixed, and the server was set up with `server init` but the agent with `service install`.

## Decision

- **One meaning per variable.** A variable is shared only by flags that mean the same thing, and not between server and agent commands. Exceptions are the output format (`NIMBUS_JSON`) and the agent's state directory (`NIMBUS_STATE_DIR`), through which the admin commands reach the server from an admin node. We rename:
  - `keygen --force` to `NIMBUS_KEYGEN_FORCE`, `backup --force` to `NIMBUS_BACKUP_FORCE`, `server init --force` to `NIMBUS_SERVER_INIT_FORCE`;
  - the server's `--metrics-listen` to `NIMBUS_SERVER_METRICS_LISTEN` and `--insecure-http` to `NIMBUS_SERVER_INSECURE_HTTP`. The agent keeps `NIMBUS_METRICS_LISTEN` and `NIMBUS_INSECURE_HTTP`.

  Flag names and config-file keys do not change. A test (`TestEnvVarsNotShared`) checks the rule for every flag.
- **Grouped help.** `nimbus --help` lists the node commands and the server commands under their own headings. The heading follows from each command's config section (agent or server), so a new command needs no extra tag.
- **`server install`** is an alias of `server init`, matching `service install` for the agent. We keep the command tree otherwise: moving the admin commands under `server` would break scripts and docs, and the grouped help gives most of the clarity.

## Consequences

- Setups that export the old names for these flags must use the new ones: `NIMBUS_FORCE` is gone, and `NIMBUS_METRICS_LISTEN` and `NIMBUS_INSECURE_HTTP` no longer reach the server. Config files and flags are not affected.
- A new flag whose variable collides with one of another meaning fails the tests.

# 0004. kong for the CLI, one binary with subcommands

- Status: accepted, amended by [0023](0023-config-file.md)
- Date: 2026-12-29

## Context

Nimbus has a server role and a node role, plus small utilities (keygen, status). We need declarative flags with env-var fallback and good help output.

## Decision

We will ship a **single binary `nimbus`** whose command tree is defined with [`github.com/alecthomas/kong`](https://github.com/alecthomas/kong):

- Subcommands: `server`, `up`, `keygen`, `status`, `version`.
- Each subcommand is a struct in `internal/cli` with a `Run(*Globals) error` method.
- Global flags (`--log-level`, `--log-format`) live in `Globals`.
- Every flag has an `NIMBUS_*` environment variable.
- Platform defaults are injected through `kong.Vars`.

## Consequences

- The CLI is defined by struct tags. Help output and env support come for free.
- One artifact to build, ship and version.
- New commands must follow the same pattern; other CLI frameworks are not used.

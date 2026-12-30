# 0078. server init creates no join code

- Status: accepted
- Date: 2026-12-30
- Amends: [0040](0040-server-init.md), [0044](0044-install-from-the-server.md), [0077](0077-server-host-joins-the-mesh.md)

## Context

`nimbus server init` ended by creating a single-use join code and printing it with the commands to join a machine ([ADR-0040](0040-server-init.md)). Setting up a server and creating a credential are different steps. The code appeared in the setup output, perhaps in a log, whether or not a node would join within its 24 hours. With `--join-self` ([ADR-0077](0077-server-host-joins-the-mesh.md)) a second code was created for the host, so the output showed one code while the host joined with another. And codes came from two commands, with different output.

## Decision

`server init` creates no join code for other machines. Once the server answers, and the host has joined if asked, it says to create one with `nimbus authkeys create` on the server host, which prints the code and the install command ([ADR-0044](0044-install-from-the-server.md)).

The single-use key for the host itself under `--join-self` stays: it is used at once and never printed.

## Consequences

- Join codes come only from `nimbus authkeys create`, created when a machine is about to join.
- Setting up the first node takes one more command on the server.

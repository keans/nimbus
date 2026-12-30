# 0077. The server host can join the mesh in server init

- Status: accepted
- Date: 2026-12-30
- Amends: [0040](0040-server-init.md)

## Context

The coordination server is not a node ([ADR-0002](0002-coordination-server.md)): it has no overlay address and is not in the node list. Users often want the server's host in the mesh too, to reach it by name or to use it as exit node, since it usually has a public address. That already works by running the agent next to the server, but it takes a second join code and a second command, and users expect the server to be listed.

Running the agent inside the server process would be simpler to configure but undoes [ADR-0058](0058-server-as-its-own-user.md): on Linux the server runs as an unprivileged user, while the agent needs root to create its interface. It would also tie their failures and restarts together.

## Decision

We will keep the server and the agent as separate services, and let `nimbus server init` join its own host as a step of setup:

- On a terminal it asks "Also join this host to the mesh as a node? [y/N]". `--join-self` (`NIMBUS_SERVER_INIT_JOIN_SELF`) answers yes without asking; `--yes` alone keeps the default, no.
- `--join-self-exit` also offers the host as exit node and approves it, through the key's grant ([ADR-0042](0042-key-grants-and-subnet-sources.md)).
- After the server has started, `server init` creates a single-use key for the host, valid for 24 hours and described as "server init: this host", and runs `service install` with it in the same process, with the agent's defaults. The agent joins through the server's public URL like any node.
- Joining needs the service and the admin socket, so `--join-self` is refused with `--no-service` or `--admin-socket=''`. If the join fails, the server stays set up. The error never shows the key, since it may end up in a log: if the host joined and only the service did not install, it says to run `service install` again, which needs no key; otherwise it revokes the unused key and says how to join with a new one.

There is no option for the running server to join by itself: joining is a one-time step, and the agent then runs on its own.

## Consequences

- One command sets up the server and puts its host in the mesh, optionally as exit node.
- The host's agent reaches the server through its public URL. Behind a router without hairpin NAT, that URL may not answer from the host itself. The join then fails, the server stays set up, and the host joins with a new code once the URL answers.
- The e2e tests run without systemd and cannot install services, so the step is covered by unit tests with a fake admin socket.

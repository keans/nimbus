# 0058. The server as its own user

- Status: accepted
- Date: 2026-12-30
- Amends: [0040](0040-server-init.md)

## Context

`nimbus server init` installs the server as a root service (ADR-0040), like the agent. The agent needs root for the TUN device, routes and DNS. The server needs none of that. It needs its database, admin socket, audit log and ACME cache, and its ports: 8443 and 3478 by default, and 443 with Let's Encrypt. A flaw in the server's HTTP, STUN or relay code would hand an attacker root on the coordination host.

The server and the agent share the state directory `/var/lib/nimbus` by default. Giving that directory to a server user would let it rename or replace the root agent's key and settings on a host that runs both.

## Decision

- **`server init` creates and uses a system user.** `--user` (env `NIMBUS_SERVER_USER`) defaults to `nimbus` on Linux. It is created with `useradd --system` if missing, with its own group and no login shell. `--user root` keeps the old behaviour. On macOS the server stays root, because creating system users there has no simple, stable tool. Like `--no-service`, `--user` describes the setup, not a running server, so it is not a config-file key.
- **Its own state directory.** As its own user, the server keeps its database, admin socket, audit log and ACME cache in `/var/lib/nimbus-server`, owned by that user with mode 0700. Database and socket paths at their defaults move there, and the config file names them. A path in the agent's state directory is refused.
- **The systemd unit.** It runs the server with `User=` and `Group=`, `AmbientCapabilities=CAP_NET_BIND_SERVICE` for ports below 1024, `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` and `NoNewPrivileges=yes`. That user can bind those ports and do nothing root could.
- **Existing root servers stay as they are.** If a database exists at the old path, `server init` with a user stops and explains: keep it with `--user root`, or move the files first. Nothing is migrated automatically.
- **Commands on the server host find it.** The default database and admin-socket paths of `nimbus nodes`, `authkeys`, `backup`, `restore` and `server run` are in `/var/lib/nimbus-server` once that directory exists, and in `/var/lib/nimbus` otherwise.
- **Files root writes keep the server's owner.** `nimbus restore` gives the restored database the owner of the one it replaces, or of its directory. An audit log that a root command creates gets its directory's owner. Certificate files given with `--tls-cert`/`--tls-key` must be readable by the user; `server init` checks this.

## Consequences

- A compromised server process can change the mesh's control data, but not the host.
- The e2e test runs the server as `nobody` in a container. The systemd unit itself is checked by unit tests only, since the e2e containers have no systemd.
- Root can still use the admin socket and run every admin command. Members of the server's group cannot, as the socket's mode stays 0600.
- `--downloads` must be readable by the user.
- Release packages ship the server unit as root (ADR-0040). Running it as its own user there needs the package to create the user, which is left to the packaging.

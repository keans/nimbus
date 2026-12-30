# 0040. One-step server setup

- Status: accepted, amended by [0058](0058-server-as-its-own-user.md), [0078](0078-server-init-makes-no-join-code.md)
- Date: 2026-12-30

## Context

Joining a node is one command (`nimbus service install --join=…`, ADR-0021, ADR-0022), but setting up the server took several steps:
- choosing `--url`;
- running `nimbus server` in the foreground, or writing a systemd unit or launchd plist by hand;
- opening TCP 8443 and UDP 3478, without a way to check them;
- running `nimbus authkeys create` for the first join code.

Mistakes in any of these show up only later, as nodes that cannot join.

## Decision

We will add `nimbus server init`, which does all of it, and `nimbus server uninstall`. `nimbus server` becomes a parent command: `server run` runs the server and is the default, so `nimbus server --url=…`, existing units and scripts keep working.

`server init`:
- **Takes the flags of `server run`** and checks them as `server run` would, before writing anything.
- **Chooses the URL** when `--url` and `--acme-domain` are not given. It guesses from the listen address, or from the address this host uses for outgoing traffic. It finds that address by connecting a UDP socket to a documentation address, which sends no packet and asks no outside service. It says when the address is private, and what to forward. On a terminal it asks for confirmation; otherwise it needs `--url` or `--yes`.
- **Writes a config file** (`--config-file`, default `/etc/nimbus/server.yaml`, ADR-0023). The file holds the URL, the listen address, the network and the database path, and every flag that differs from its default. Values that stay at the default are left out, so later releases can change defaults. An existing file is replaced only with `--force`, and a server that already answers on the admin socket is not set up twice.
- **Installs the server as a service** that runs `nimbus server run --config <file>`, and starts it. This is the `nimbus-server` systemd unit, or the `com.github.keans.nimbus-server` launchd daemon. It uses the service code of the agent (ADR-0021), which now handles both units, and the same check that only root can replace the binary.
- **Checks the server from this host.** It waits for the admin socket, then sends a TCP connection to the HTTPS port and a STUN request to the UDP port.
- **Gives firewall and NAT hints.** For an active ufw or firewalld it prints the commands that open the ports. When the URL does not point at this host, it says which ports to forward. Whether the ports are reachable from outside, only a node can tell; that is left to `nimbus doctor` (see `TODO.md`).
- **Prints the first join code**, single-use and valid for 24 hours, with the command to join a node.

`--no-service` only writes the config file, for containers and other service managers.

`server uninstall` stops and removes the service and keeps the database and the config file.

The one-off flags of `init` (`--config-file`, `--no-service`, `--yes`, `--force`) are not config-file keys: they say how to set the server up, not how it runs.

## Consequences

- A new server is one command, and its configuration is a file the administrator can read and edit, rather than flags in a unit file.
- The server runs as root, like the agent. A dedicated user would need ownership of the state directory and the admin socket; this can be added later.
- The guessed URL can be wrong: behind NAT, with several addresses, or when nodes use a DNS name. The prompt and `--url` cover this.
- This amends ADR-0021: the service package installs the server as well as the agent.

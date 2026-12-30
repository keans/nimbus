# 0022. Usability fixes: one insecure flag, status without sudo, endpoint hints

- Status: accepted
- Date: 2026-12-29
- Amends: [0012](0012-control-plane-transport-hardening.md), [0015](0015-endpoint-policy.md)

## Context

Three small problems from the post-v1 review:

- The same opt-out had two names: `--insecure-http` on the server and `--insecure` on the agent.
- `nimbus status` needed sudo, because the status socket is root-only (mode 0600). The socket also accepts `POST /shutdown` (ADR-0021), so it cannot simply be opened up.
- A rejected endpoint did not tell the operator that NAT is the usual cause, or what to pass to fix it.

## Decision

- **One name.** The agent's flag is now `--insecure-http` (`NIMBUS_INSECURE_HTTP`), like the server's. The old name is dropped without an alias, because nothing has been released yet. The key in `settings.json` stays `insecure`.
- **Read-only group socket.** `nimbus up --status-group=<name or GID>` serves a second socket, by default `/var/run/nimbus/status.sock` (`--status-socket`).
  - It has mode 0660, owner root and the given group. Its directory is created with mode 0755 if missing.
  - It serves only `GET /status`. Shutdown stays on the root-only socket in the state directory.
  - The socket is created with mode 0600 and only then widened, so there is no window in which it is too open.
  - `nimbus status` uses the group socket when not run as root. On failure it says to use sudo or `--status-group`.
  - The group is remembered in `settings.json`. Group names are resolved through `/etc/group`; a numeric GID always works. On macOS, `staff` contains every normal user.
- **Endpoint hints.** When the server rejects an endpoint, it names the address the node connects from.
  - If the advertised endpoint is private or link-local, the message says the node is probably behind NAT. It suggests either `--endpoint=<source>:<port>` with the WireGuard port forwarded, or `--endpoint-allow=<the endpoint's /24 or /64>` on the server.
  - Otherwise it suggests `--endpoint=<source>:<port>` or `--endpoint-allow`.

## Consequences

- Scripts that used `--insecure` or `NIMBUS_INSECURE` on the agent must switch to the new name.
- Members of the status group can see peer hostnames, endpoints, public keys and traffic counters. None of these are secrets, but the group should still be chosen deliberately.
- The rejection message suggests a /24 (or /64) as a guess at the private network. The administrator still decides what to allow.

# 0037. Remote admin through admin nodes

- Status: accepted
- Date: 2026-12-30
- Amends: [0014](0014-node-removal-and-revocation.md)

## Context

`nimbus nodes` and `nimbus authkeys` use the server's admin socket (ADR-0014), so the administrator has to log in to the server host for every new node or approval. The server is not part of the mesh: it runs no WireGuard interface, so there is no overlay address to serve an admin API on. Nodes, however, already have an authenticated channel to it: TLS pinned to the server (ADR-0020), and a node token that only the agent holds, in memory.

## Decision

- **Admin nodes.** The administrator grants a node admin rights on the server host with `nimbus nodes admin <node> on`, and withdraws them with `off`. The flag is stored with the node and shown in `nimbus nodes list`. It survives re-registration and key rotation (ADR-0035), and disappears when the node is removed.
- **API.** The server serves the admin API under `/api/v1/admin/`, with the same paths and requests as on the socket. A request must carry the token of a node with admin rights. Unknown tokens count as failed attempts for the per-address rate limit (ADR-0012). Every remote request is logged with the node and path. Granting admin rights is refused there: only the server host can make admins.
- **Path through the agent.** The agent's root-only status socket forwards `/admin/…` to that API and adds the node token. The agent does not check anything itself; the server decides. So on an admin node, root has the admin commands, and other users do not: the status socket is mode 0600, and the group status socket (ADR-0022) does not forward.
- **CLI.** `nimbus nodes`, `nimbus authkeys` and `nimbus server-keys` use the server's admin socket if it exists. Otherwise they go through the local agent; `--remote` (`NIMBUS_REMOTE`) forces that. Join codes created remotely are the same as on the server host.

## Consequences

- Root on an admin node is a full administrator, apart from making other admins. Grant admin rights to machines that are as well protected as the server host.
- A stolen node token is worth more on an admin node. Tokens never leave the agent's memory, rotate on every registration, and stop working when the node is removed.
- Remote admin needs a running agent, and works only while the server is reachable, like everything else.
- The e2e test checks that admin commands are refused without admin rights, that an admin node lists nodes and creates a join code, and that it cannot grant admin rights.

# 0041. `nimbus doctor`

- Status: accepted
- Date: 2026-12-30

## Context

When a node does not come up, the cause is almost always one of a few setup problems:
- no TUN device (a container without `/dev/net/tun`, or not root);
- the server's name does not resolve, or its TCP port is closed or filtered;
- the certificate does not match the pin, after a rotation the node missed (ADR-0036) or a restore (ADR-0039);
- the clock is more than five minutes off, so registration proofs are refused (ADR-0011);
- UDP to the server is blocked, so there is neither STUN nor the relay (ADR-0026, ADR-0027);
- peers that never complete a handshake;
- names that do not resolve.

Each shows up as a log line or a retry, often far from its cause. `nimbus server init` can only check the server from the server host (ADR-0040). Whether its ports are reachable from outside, only a node can tell.

## Decision

We will add `nimbus doctor`, which checks a node and prints one line per check (`ok`, `warn` or `FAIL`), with a hint for each problem. It exits 1 if a check failed, for scripts, and `--json` prints the results.

**Which server it checks**
- The server given with `--server`, if any.
- Otherwise the server the agent uses, remembered at its first join.
- Otherwise the join code of a node that has not joined yet, so a node can be checked before its first join. Only the URL and the pin are read, never the auth key, and nothing is registered.
- `--server-fingerprint` replaces the pins from any of these.

**The checks**, each run only when the one before it passed:
1. The TUN device can be created (in `internal/netcfg`, behind build tags).
2. The server name resolves.
3. Its TCP port connects. Refused and timed-out connections get different hints.
4. **TLS.** The certificate is read first, then checked against the pins or the system's CAs. On a mismatch, `doctor` prints the fingerprint the server presents, so the administrator can tell a rotation from a wrong server.
5. **The API** answers like a Nimbus server.
6. **The clock.** The HTTP `Date` header of that answer is compared with this clock; more than 30 seconds is a warning, more than five minutes a failure.
7. **UDP.** A STUN request goes from a new socket to the server's STUN port, so a running agent is not disturbed. The answer shows whether UDP gets through, and whether the node is behind NAT. Without UDP the relay cannot help either, which the hint says.

**Then, from the running agent's status:**
- its last error;
- peers without a handshake in the last three minutes;
- peers through the relay;
- whether its own name resolves through the system resolver, as other programs would ask.

## Consequences

- One command answers most "why does this node not connect" questions, and its output can be pasted into a support request without secrets.
- The checks do not tell a symmetric NAT from an ordinary one: that needs two STUN servers. Relayed peers in the agent's status show it in practice.
- `doctor` checks only the way to the server and the agent's view. It does not test paths between nodes beyond what WireGuard handshakes show.

# 0031. Name resolution: a DNS server in every agent

- Status: accepted, amended by [0032](0032-macos-dns-dynamic-store.md), [0034](0034-dns-through-exit-node.md), [0062](0062-all-dns-through-the-exit-node-everywhere.md)
- Date: 2026-12-29
- Amends: [0005](0005-control-protocol.md)

## Context

Nodes have unique, validated host names, but users must type overlay addresses: `ssh 100.80.0.7` instead of `ssh laptop`. The names are in every node's network map already, so each node can answer for all of them without asking anyone.

There are two ways to get names into a system's lookups:
- **A managed block in `/etc/hosts`.** It is simple and used by every resolver, but it edits a shared file and only holds exact names.
- **A DNS server that the system asks for one domain** (split DNS). It touches no shared file and can grow into more than A records, but needs a split-DNS hook in the OS. macOS has `/etc/resolver`, and Linux has systemd-resolved, though not everywhere.

## Decision

- **The domain.** The server sends the mesh's domain in every map: `nimbus server --dns-domain`, default `nimbus.internal`. Empty turns name resolution off. `.internal` is reserved for private use, so it cannot collide with a real top-level domain; `.local` would clash with mDNS. Agents validate the domain like other server data (ADR-0013).
- **A DNS server in every agent.**
  - It listens on UDP and TCP port 53 of the node's overlay IPv4 address, not on any other interface.
  - It answers A and AAAA queries for `<hostname>.<domain>`, case-insensitively, from the node's own map, with a 10-second TTL. Unknown names get an authoritative NXDOMAIN, and names outside the domain get REFUSED.
  - It uses `golang.org/x/net/dns/dnsmessage`, so there is no new dependency.
- **Pointing the system at it.**
  - On Linux with systemd-resolved as the system resolver, `resolvectl` sets the server and the domain on the TUN. The domain is a search domain, so bare names (`ssh laptop`) work too.
  - On macOS, a marked file `/etc/resolver/<domain>` does the same for full names. macOS does not search that domain for bare names.
  - Everywhere else, the agent writes a marked block into `/etc/hosts` with full and bare names. It rewrites the file in place, because in containers it is a bind mount. The file is rewritten only when the block changes, and the block is removed at shutdown and replaced at the next start.
- **On by default.** `nimbus up --no-dns` (env `NIMBUS_DNS=false`, config key `dns`) turns it off for one node. `nimbus status` shows the domain and how names resolve.

## Consequences

- `ssh laptop.nimbus.internal` works on every node; bare names work on Linux.
- Any member can query any node's DNS server over the mesh. It only tells what the map already does.
- A DNS server already bound to port 53 on all addresses keeps the agent's server from starting. The agent then uses the hosts file only.
- If systemd-resolved restarts, it forgets the link's DNS settings until the agent restarts.
- Reverse lookups (PTR), and answering for names outside the mesh (as an exit node's DNS would), are not implemented.
- The e2e test, on Alpine without systemd-resolved, resolves names through the hosts file and asks the DNS servers locally and over the mesh. The systemd-resolved and macOS paths are checked with `go vet` only.

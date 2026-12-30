# Operations

## Networking

- **Direct first.** Nodes behind ordinary NAT routers find each other on their own: the server tells them their public address (STUN) and they punch holes through both NATs ([ADR-0026](adr/0026-nat-traversal.md)). Nodes behind the same NAT use their local addresses, and get different listen ports by themselves ([ADR-0053](adr/0053-free-port-behind-a-shared-nat.md)); a `--listen-port` given explicitly is kept, with a warning if it collides.
- **Relay as fallback.** Nodes behind symmetric NAT (some carrier-grade and corporate NATs) relay through the server's UDP port 3478; WireGuard keeps the traffic end-to-end encrypted ([ADR-0027](adr/0027-relay.md)). Where UDP to the server is blocked, as in some hotel and corporate networks, nodes relay over the server's HTTPS port instead; a reverse proxy in front of the server must pass HTTP/1.1 upgrades for `/api/v1/relay` ([ADR-0063](adr/0063-relay-over-https.md)). `nimbus status` shows which peers are relayed, and how.
- **Roaming.** A node that moves to another network is followed within seconds, without a restart ([ADR-0028](adr/0028-roaming.md)). A changed NAT mapping on the same network is picked up within a minute.
- **Names.** Every node is reachable by name, full (`laptop.nimbus.internal`) or bare (`laptop`), through `/etc/hosts` and the agent's DNS server ([architecture.md](architecture.md)).
- **IPv6.** Overlay addresses for IPv6 are optional (`--cidr6`, [ADR-0029](adr/0029-ipv6-overlay.md)); every node always has an IPv4 one.
- **Exit nodes and subnet routers.** A node approved as exit node carries other nodes' internet traffic, and DNS with it ([ADR-0030](adr/0030-exit-nodes.md), [ADR-0062](adr/0062-all-dns-through-the-exit-node-everywhere.md)); `--exit-node-required` keeps traffic in the tunnel while the exit node is away ([ADR-0056](adr/0056-exit-node-kill-switch.md)). Approved subnet routes reach LANs behind other nodes ([ADR-0033](adr/0033-subnet-routes.md)).

## Security

- **Transport.** Every control-plane connection uses TLS unless you opt out explicitly ([ADR-0012](adr/0012-control-plane-transport-hardening.md)). The default self-signed certificate is pinned by its public-key fingerprint, which nodes get from the join code ([ADR-0020](adr/0020-join-codes-and-automatic-tls.md)).
- **Auth keys.** The server generates the keys and stores only their hashes. Keys are single-use and expire after 24h by default. They can be revoked, and each node records the key it joined with. A key is needed only for a node's first join. Failed join attempts are rate-limited per source IP. Keep keys in 0600 files rather than on the command line, where `ps` shows them ([ADR-0017](adr/0017-managed-auth-keys.md)).
- **Proof of key ownership.** A node proves it owns its WireGuard key when it registers, so a member cannot take over another node's identity ([ADR-0011](adr/0011-registration-proof-of-possession.md)). Node clocks must be within 5 minutes of the server's.
- **Validation.** Server and agents validate everything exchanged through the control plane: hostnames, endpoints, the overlay prefix and peer addresses. A bad or malicious member cannot break the mesh or redirect host traffic ([ADR-0013](adr/0013-validate-control-plane-data.md)).
- **Endpoints.** A node can only advertise the IP address it connects from, or one in an administrator-approved range, so it cannot point peers at a third party ([ADR-0015](adr/0015-endpoint-policy.md), [ADR-0018](adr/0018-endpoint-allowlist.md)).
- **Install command.** The server serves an install script and its binaries. The printed `curl` line pins the server's key, as the join code does, and the script checks each binary against its SHA-256. A reusable key's code is never put on the line: the script asks for it ([ADR-0044](adr/0044-install-from-the-server.md)).
- **Revocation.** Nodes can be removed, or permanently revoked together with their reusable auth key, through the server's local admin socket ([ADR-0014](adr/0014-node-removal-and-revocation.md)). A stopped node (removed, revoked, or unknown after a restore) comes back with a new join code: `sudo nimbus service install --join=<code>` or `nimbus up --join=<code>`. A revoked node then joins with a new WireGuard key; the revoked key stays banned ([ADR-0043](adr/0043-rejoin-with-one-command.md)).
- **Access rules.** Without a policy, every node reaches every port on every other node, every approved subnet and exit node. With one, traffic is denied unless a rule allows it, by node, tag, subnet, exit node and port; subnets behind routers can be sources too, and auth keys can give joining nodes their tags and roles ([ADR-0042](adr/0042-key-grants-and-subnet-sources.md)). The server shows each node only the peers, routes and exit nodes it may use, and each agent filters what comes in from the tunnel, on Linux and macOS alike ([ADR-0038](adr/0038-access-rules.md)).
- **Remote admin.** The administrator can make a node an admin node. Its root user then runs the admin commands through its agent, which adds the node token; only the server host can make admins ([ADR-0037](adr/0037-remote-admin.md)).
- **Key rotation.** A node moves to a new key with proof of both keys and keeps its id and address ([ADR-0035](adr/0035-node-key-rotation.md)). The server rotates its X25519 key with a grace period. It announces a new TLS key in the maps before switching to it, so agents update their pin ([ADR-0036](adr/0036-server-key-rotation.md)).
- **Backups.** `nimbus backup` copies the server database, including the server's private keys, to a 0600 file. Only the server host can make one, not admin nodes; keep backups as safe as the server ([ADR-0039](adr/0039-backup-and-restore.md)).
- **Audit log.** Every admin action goes to its own 0600 file, one JSON object per line: by default `audit.log` next to the database (`--audit-log`, `off` for none). An entry records when, who (the admin socket, an admin node with its address, or `nimbus backup`/`restore` on the host), the action, its target and the result, refused attempts by admin nodes included. Auth keys and access rules themselves are never written to it, only their ids and a hash ([ADR-0051](adr/0051-audit-log.md)). For example: `sudo jq -c 'select(.actor.type=="node")' /var/lib/nimbus/audit.log`.
- **Denial of service.** Requests have timeouts and size limits, and the server holds at most `--max-conns` connections, `--max-conns-per-ip` of them from one address (an IPv6 client counts by its /64). Failed joins, unknown node tokens, failed remote admin requests and relay streams still waiting for a valid hello share one throttle per address: 10 at once, then one every 6 seconds. Valid tokens and known nodes are not throttled, so one bad client cannot lock out the nodes behind its address. Binary downloads are limited to 10 at once per address, then one a minute. `--relay-mbps` caps what each node may send through the relay. Floods that fill the link or the UDP port must be stopped in front of the server ([ADR-0012](adr/0012-control-plane-transport-hardening.md), [ADR-0066](adr/0066-dos-limits.md), [ADR-0067](adr/0067-hardening-after-review.md)).
- **Require DNS through the tunnel.** Run `sudo nimbus up --exit-node homeserver --exit-dns-required` on Linux (requires `nft`) or macOS (requires pf). After startup discovery and registration, Nimbus blocks off-tunnel TCP and UDP to ports 53 and 853, even on the LAN and while the selected exit is offline. Local resolver stubs remain reachable. DNS may fail instead of falling back. This does not cover DNS over HTTPS or arbitrary ports. Add `--exit-node-required` to block other internet traffic during an outage. The flag is remembered. Use `--no-exit-dns-required` to clear it. Choosing `nimbus exit-node off` or stopping the agent removes the rules. See [ADR-0072](adr/0072-required-exit-dns.md) for limitations and crash recovery.
- **Privacy.** Nothing is sent anywhere but to your own server and peers: there is no telemetry. Each node learns the hostname and public address of the peers it may reach. The LAN address of a peer is sent only to nodes behind the same public address. The default hostname is the machine's, which often contains the owner's name: use `--hostname` for one that does not. The server logs endpoints and client addresses only at `--log-level debug`, except for refused and security-relevant requests. An exit node sees the DNS lookups and connections of the nodes that use it. If a node's lookups do not go through its exit node, for example with `--no-dns`, the agent warns and `nimbus status` shows a `WARNING` line ([ADR-0071](adr/0071-privacy-of-locations-and-lookups.md)).
- **Proxies.** `X-Forwarded-For` is honoured only from explicitly trusted proxies ([ADR-0016](adr/0016-trusted-proxies.md)).
- **Local files.** Private keys, auth-key and join-code files must have mode 0600, or Nimbus refuses them. The status and admin sockets are created with mode 0600, so only root can run `nimbus down`. The optional `--status-group` socket is read-only, except that members of `--operator-group` may choose the exit node there ([ADR-0046](adr/0046-local-api.md)). `nimbus service install` refuses a binary that a non-root user could replace ([ADR-0021](adr/0021-agent-lifecycle.md)). On Linux, `nimbus server init` runs the server as its own user, with only the right to bind ports below 1024 and its files outside the agent's state directory ([ADR-0058](adr/0058-server-as-its-own-user.md)).

## Logs

The agent and the server log to stderr. Where that goes depends on how they run:

| Runs as | Agent | Server |
|---|---|---|
| systemd (packages, `nimbus service install`, `nimbus server init`) | `journalctl -u nimbus -f` | `journalctl -u nimbus-server -f` |
| launchd (`nimbus service install`, `nimbus server init`) | `sudo tail -f /var/log/nimbus.log` | `sudo tail -f /var/log/nimbus-server.log` |
| Homebrew service | `tail -f "$(brew --prefix)/var/log/nimbus.log"` | |
| In the foreground | the terminal | the terminal |

- **Level and format.** `--log-level` (`debug`, `info`, `warn`, `error`; default `info`) and `--log-format` (`text`, `json`) are global flags, also set by `NIMBUS_LOG_LEVEL` and `NIMBUS_LOG_FORMAT` or `log-level` and `log-format` in the config file. For a systemd service, run `sudo systemctl edit nimbus`, add `Environment=NIMBUS_LOG_LEVEL=debug` under `[Service]`, then `sudo systemctl restart nimbus`. At `info`, the server leaves out endpoints and client addresses, except for refused and security-relevant requests ([ADR-0071](adr/0071-privacy-of-locations-and-lookups.md)).
- **Audit log.** Admin actions on the server go to a separate file, `audit.log` next to the database by default (see [Security](#security)).
- **Apps.** In the macOS and iOS apps, the core writes its log to the `LogFile` of `NimbusTunnel`, and `StartOptions.debug` turns on debug logging ([Apple integration](api.md#in-the-macos-and-ios-apps)).
- **First checks.** `nimbus status` shows the node, its peers and warnings, and `nimbus doctor` checks the setup.

## Metrics

Server and agent serve Prometheus metrics at `/metrics` on an address of their own, off by default ([ADR-0049](adr/0049-metrics.md)):

```sh
nimbus server run --metrics-listen 127.0.0.1:9101
sudo nimbus up --metrics-listen 100.80.0.5:9586   # the node's overlay address: scrape it through the mesh
```

- **Server:** nodes online and offline, registrations by kind and rejections by reason, the map version, map polls and how long a change takes to reach the waiting nodes, and the relay's nodes, packets, bytes and drops, those over `--relay-mbps` on their own.
- **Agent:** peers direct and through the relay, handshake age and bytes per peer, and packets dropped by the access rules.

The endpoint is plain HTTP without authentication and shows host names and traffic. Bind it to a loopback, private or overlay address, never to the public one; on the overlay address, access rules decide who may scrape it.

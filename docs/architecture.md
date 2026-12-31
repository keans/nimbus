# Nimbus architecture

Nimbus builds a full-mesh WireGuard network. A central **coordination server** manages membership. Data travels **directly** between nodes and never through the server. The reasoning behind each choice is in the [ADRs](adr/README.md).

The CLI and embedded core read build metadata from `internal/version` ([ADR-0068](adr/0068-build-version.md)). The release tag identifies the software version independently of the local API and control protocol versions.

```mermaid
flowchart TB
    admin([Administrator]) -- "nimbus authkeys create<br/>(admin socket or admin node)" --> server
    subgraph cp [Control plane: HTTPS + STUN]
        server["nimbus server<br/>register · IPAM · network map<br/>bbolt · STUN responder"]
    end
    A["nimbus up<br/>node A · 100.80.0.2"]
    B["nimbus up<br/>node B · 100.80.0.3"]
    C["nimbus up<br/>node C · 100.80.0.4"]
    A -. "register, long-poll map" .-> server
    B -. "register, long-poll map" .-> server
    C -. "register, long-poll map" .-> server
    A <== "WireGuard (UDP)" ==> B
    B <== "WireGuard (UDP)" ==> C
    A <== "WireGuard (UDP)" ==> C
```

Dotted lines carry only metadata (keys, addresses, endpoints). User traffic flows directly between nodes over the thick WireGuard links. Only a pair that cannot connect directly sends it through the server's relay, as WireGuard ciphertext ([ADR-0027](adr/0027-relay.md)).

## Components

| Package | Role |
|---|---|
| `cmd/nimbus` | Entry point; kong parsing ([ADR-0004](adr/0004-kong-cli.md)), with an optional YAML config file read by cleanenv ([ADR-0023](adr/0023-config-file.md)) |
| `internal/cli` | One struct per subcommand: `server`, `up`, `down`, `service`, `keygen`, `status`, `exit-node`, `nodes`, `authkeys`, `version` |
| `internal/proto` | JSON wire types, API paths and the shared validation rules ([ADR-0005](adr/0005-control-protocol.md), [ADR-0013](adr/0013-validate-control-plane-data.md)) |
| `internal/regauth` | Registration proof of key possession ([ADR-0011](adr/0011-registration-proof-of-possession.md)) |
| `internal/server` | HTTP handlers, auth, map versioning and broadcast, liveness expiry |
| `internal/server/ipam` | Overlay address allocation ([ADR-0006](adr/0006-overlay-addressing.md)) |
| `internal/server/store` | bbolt persistence ([ADR-0007](adr/0007-server-storage-bbolt.md)) |
| `internal/agent` | Node daemon: register, poll loop, reconciler, exit-node choice, status socket |
| `internal/wg` | Embedded wireguard-go device, its UDP socket with STUN and relay on the side, and UAPI parsing ([ADR-0003](adr/0003-userspace-wireguard-go.md), [ADR-0026](adr/0026-nat-traversal.md), [ADR-0027](adr/0027-relay.md)) |
| `internal/stun` | Minimal STUN binding client and responder ([ADR-0026](adr/0026-nat-traversal.md)) |
| `internal/relay` | Relay frames, signed hellos and the relay server, over UDP and over streams on the HTTPS port ([ADR-0027](adr/0027-relay.md), [ADR-0063](adr/0063-relay-over-https.md)) |
| `internal/netcfg` | Interface address and routes, routes into the tunnel with bypass routes, forwarding for exit nodes and subnet routers (iptables on Linux, a pf anchor on macOS), split DNS; Linux and macOS ([ADR-0010](adr/0010-supported-platforms.md), [ADR-0030](adr/0030-exit-nodes.md), [ADR-0031](adr/0031-name-resolution.md), [ADR-0033](adr/0033-subnet-routes.md), [ADR-0055](adr/0055-exit-nodes-and-subnet-routers-on-macos.md)) |
| `internal/dns` | The agent's DNS server for `<hostname>.<domain>` and reverse lookups, forwarding other names through the exit node, and the managed hosts-file block ([ADR-0031](adr/0031-name-resolution.md), [ADR-0034](adr/0034-dns-through-exit-node.md)) |
| `internal/keys` | Node private key generation and storage |
| `internal/joincode` | Join code encoding: server URL, certificate fingerprint, auth key ([ADR-0020](adr/0020-join-codes-and-automatic-tls.md)) |
| `internal/filter` | The agent's packet filter for access rules, between wireguard-go and the TUN device ([ADR-0038](adr/0038-access-rules.md)) |
| `internal/tlspin` | Self-signed server certificate and fingerprint pinning on the agent, with pins that follow a rotation ([ADR-0020](adr/0020-join-codes-and-automatic-tls.md), [ADR-0036](adr/0036-server-key-rotation.md)) |
| `internal/service` | systemd unit and launchd daemon install, Linux and macOS, for the agent and, through `nimbus server init`, the server; also the agent's unit in the deb and rpm packages (`genunits`) ([ADR-0021](adr/0021-agent-lifecycle.md), [ADR-0040](adr/0040-server-init.md), [ADR-0059](adr/0059-releases-and-packages.md)) |
| `internal/embed` | The agent in a macOS/iOS Network Extension: `agent.Host` on a utun fd, settings handed to the extension, the API as provider messages ([ADR-0047](adr/0047-network-extension.md)), DNS answered inside the tunnel ([ADR-0075](adr/0075-dns-inside-the-extension-tunnel.md)), the system left to remove the settings on a stop ([ADR-0079](adr/0079-extension-stop-leaves-settings-to-the-system.md)) |
| `internal/doctor` | The checks of `nimbus doctor`: the way to the server, the clock, UDP and the agent's status; used by the command line and, through `nimbus_doctor`, the apps ([ADR-0041](adr/0041-doctor.md), [ADR-0054](adr/0054-troubleshooting-in-the-apps.md)) |
| `cmd/libnimbus` | darwin-only C archive of `internal/embed` and `internal/doctor` for the apps (`make apple-lib`); `Package.swift` and `apple/` hold the Swift package around it, which a tagged release points at the zipped XCFramework release asset ([ADR-0059](adr/0059-releases-and-packages.md)) |
| `internal/unixsock` | 0600 unix-socket HTTP server and client, used by the agent status socket and the server admin socket |
| `internal/atomicfile` | Replacing a file in one step (temporary file, sync, rename), for settings, config files and service units |
| `internal/audit` | The audit log of admin actions: JSON lines in a 0600 file, appended by the server and by `nimbus backup`/`restore` ([ADR-0051](adr/0051-audit-log.md)) |
| `internal/metrics` | Prometheus text format and the `--metrics-listen` listener of server and agent ([ADR-0049](adr/0049-metrics.md)) |

## Node lifecycle

The first join, end to end:

```mermaid
sequenceDiagram
    autonumber
    actor Admin
    participant S as nimbus server
    participant N as nimbus up (new node)
    participant P as other nodes
    Admin->>S: nimbus authkeys create
    S-->>Admin: join code (URL, cert fingerprint, auth key)
    Admin->>N: sudo nimbus service install --join=nj1-…
    N->>N: load or create WireGuard key, create TUN device
    N->>S: GET /api/v1/server-key (TLS pinned to fingerprint)
    S-->>N: server public key, STUN port
    N->>S: STUN binding request from the WireGuard socket
    S-->>N: public address:port as seen by the server
    N->>S: POST /api/v1/register (key, hostname, endpoints, proof, auth key)
    S->>S: validate, spend auth key, assign IP, store node + bump map version (one transaction)
    S-->>N: node id, overlay IP, prefix, node token
    N->>N: save settings.json, configure interface and routes
    par every node's long-poll wakes
        S-->>P: network map (now includes N)
    and
        N->>S: GET /api/v1/map?since=0
        S-->>N: network map (all peers)
    end
    N<<->>P: WireGuard handshakes, then traffic
```

0. **Settings.** `up` merges its flags with `<state-dir>/settings.json`: a flag wins, then the remembered value, then the default. A join code (`--join`) supplies server URL, certificate fingerprint and auth key at once ([ADR-0020](adr/0020-join-codes-and-automatic-tls.md), [ADR-0021](adr/0021-agent-lifecycle.md)).
1. **Key and device.** `up` loads `<state-dir>/private.key`, or creates it with mode 0600. The WireGuard public key is the node's identity. It then creates the TUN device and starts wireguard-go, before registering, because endpoint discovery needs WireGuard's socket.
2. **Register.**
   - If it has a fingerprint, the agent accepts only the server certificate with that public key; otherwise it verifies against the system CAs ([ADR-0020](adr/0020-join-codes-and-automatic-tls.md)).
   - The agent fetches the server's public key and STUN port from `GET /api/v1/server-key`.
   - Unless `--endpoint` is given, it sends a STUN request from WireGuard's own UDP socket and advertises the answer, its public address:port, as its endpoint. Its local address goes along as `local_endpoint` if it is private. If discovery fails, the local address is the endpoint ([ADR-0026](adr/0026-nat-traversal.md)).
   - If an older node behind the same public address reports the same port in its `local_endpoint`, the NAT cannot keep that port for both. The registration response then suggests a free `listen_port`. Unless `--listen-port` was given, the agent rebinds WireGuard to it, discovers and registers again, and remembers the port ([ADR-0053](adr/0053-free-port-behind-a-shared-nat.md)).
   - It sends `POST /api/v1/register` with public key, hostname, endpoint and a timestamp, plus a MAC that proves it owns the private key and covers every field the server acts on, the exit and route offers and the auth key's digest included ([ADR-0011](adr/0011-registration-proof-of-possession.md), [ADR-0067](adr/0067-hardening-after-review.md)). On its first join it also sends a managed auth key ([ADR-0017](adr/0017-managed-auth-keys.md)).
   - The server checks, in order:
     - the input ([ADR-0013](adr/0013-validate-control-plane-data.md));
     - the endpoint: the client's own address or an allowed range ([ADR-0015](adr/0015-endpoint-policy.md), [ADR-0018](adr/0018-endpoint-allowlist.md)), or for a client on loopback, a node on the server's host, one of the host's addresses, which such a node advertises instead of loopback ([ADR-0080](adr/0080-server-host-node-endpoint.md)), with the client address resolved through trusted proxies ([ADR-0016](adr/0016-trusted-proxies.md));
     - the proof and its freshness;
     - that the key has not been revoked ([ADR-0014](adr/0014-node-removal-and-revocation.md));
     - for unknown keys only: that the auth key is valid, unexpired, unrevoked and, if single-use, unused. It is consumed in the same transaction that stores the node and the new map version ([ADR-0019](adr/0019-one-transaction-per-state-change.md)). Failed attempts count against a per-IP rate limit ([ADR-0012](adr/0012-control-plane-transport-hardening.md)).
   - The server returns the node id, the assigned hostname (made unique if needed), the overlay IP, the network prefix and a node token ([ADR-0008](adr/0008-authentication.md)). With `--cidr6` it also returns the IPv6 overlay address, derived from the IPv4 one, and the IPv6 prefix ([ADR-0029](adr/0029-ipv6-overlay.md)).
   - The agent rejects any prefix or address that fails validation.
   - After the first successful registration the agent saves the merged settings, without the auth key, to `settings.json` ([ADR-0021](adr/0021-agent-lifecycle.md)). `nimbus service install` stops here and leaves the rest to the service it installs. After each map, the agent also saves it with its registration to `network.json` (0600). If the server does not answer at start (20 seconds), a node that has run before comes up from that file, and registers once the server answers ([ADR-0045](adr/0045-server-availability.md)).
3. **Interface.** The agent assigns the overlay IP, and the IPv6 one if there is one, and routes the overlay prefixes through the TUN.
   - Every 5 seconds it checks its local address towards the server. After a move to another network it reconnects to the server, retries relayed peers directly, and rediscovers and re-registers its endpoints ([ADR-0028](adr/0028-roaming.md)).
   - Every minute it repeats STUN discovery and re-registers if its NAT mapping changed.
4. **Poll loop.** The agent sends `GET /api/v1/map?since=V` with its bearer token.
   - The server blocks until the map version is greater than `V`.
   - The returned peers go to the **reconciler**. For each peer it picks the `local_endpoint` if the peer shares this node's public IP (same NAT), otherwise the `endpoint`. The server sends a peer's `local_endpoint` only to nodes with the same public address, so others do not learn its private network ([ADR-0071](adr/0071-privacy-of-locations-and-lookups.md)). It skips any peer whose addresses or endpoint are invalid, then applies the remaining changes with one UAPI `IpcSet` per peer, so a single bad entry cannot block the others.
   - On 401 the agent re-registers. On other errors it backs off exponentially, up to 1 minute.
   - If the server relays, the agent says hello to the relay every 25 seconds. A new peer starts on its relay endpoint `relay:<node id>`, which works at once. The agent pings the peer's direct endpoint from the WireGuard socket, every second for 15 seconds and then once a minute, and a pong moves the peer to the direct path ([ADR-0082](adr/0082-relay-first-then-direct.md)). Every second it moves a direct peer without a handshake 5 seconds after its endpoint was set, or with a handshake older than 3 minutes, back to the relay. A relayed peer goes direct when the relay fails ([ADR-0027](adr/0027-relay.md)). Before each hello the agent checks that the server answers STUN; if UDP to the server is blocked, it relays over a stream on the server's HTTPS port instead (`GET /api/v1/relay`, upgraded), with the same frames, and goes back to UDP once STUN answers again ([ADR-0063](adr/0063-relay-over-https.md)).

   ```mermaid
   flowchart LR
       new["new peer or endpoint"] --> relay["relay:&lt;node id&gt;"]
       relay -- "pong to a probe" --> direct["direct endpoint"]
       direct -- "no handshake for 5 s,<br/>or session older than 3 min" --> relay
       relay -- "no handshake for 3 min" --> direct
   ```

   How a change reaches every node:

   ```mermaid
   sequenceDiagram
       participant A as node A
       participant S as server
       participant B as node B
       A->>S: GET /map?since=7 (blocks)
       B->>S: GET /map?since=7 (blocks)
       Note over S: a node registers, changes its endpoint,<br/>goes offline or is removed
       S->>S: version 8 (stored with the change)
       S-->>A: map v8
       S-->>B: map v8
       A->>A: reconcile: IpcSet only for changed peers
       B->>B: reconcile
       A->>S: GET /map?since=8 (blocks again, doubles as heartbeat)
       B->>S: GET /map?since=8
   ```

5. **Names.** With the map's domain (`--dns-domain`, default `nimbus.internal`), the agent answers DNS queries for `<hostname>.<domain>` on port 53 of its overlay IPv4 address. It points the system at that server for the domain: through systemd-resolved on Linux, which makes bare names work too, or through a DNS service in the system configuration (`scutil`) on macOS, which also searches the domain ([ADR-0032](adr/0032-macos-dns-dynamic-store.md)). Without systemd-resolved, it writes the names into a marked block of `/etc/hosts` instead ([ADR-0031](adr/0031-name-resolution.md)). In the apps' Network Extension, which may not listen on port 53, the server answers inside the tunnel instead: the extension's settings send queries to the overlay network's reserved first address (`100.80.0.1`), and the tunnel device answers them before WireGuard sees them ([ADR-0075](adr/0075-dns-inside-the-extension-tunnel.md)). The server also answers reverse lookups of overlay addresses. While the node uses an exit node, it forwards all other names to the exit node's agent, which asks its host's resolver; the node sends all its DNS there, so the local network sees none of it: through systemd-resolved, by taking over `/etc/resolv.conf` without it, and on macOS by replacing the primary network service's DNS in the dynamic store. The originals are kept in a backup that the next start restores from after a crash ([ADR-0034](adr/0034-dns-through-exit-node.md), [ADR-0062](adr/0062-all-dns-through-the-exit-node-everywhere.md)). On every network check the agent takes the resolver over again if a DHCP renewal, a change in the network settings or a new primary service on macOS rewrote it; the rewritten settings become the originals to restore ([ADR-0064](adr/0064-keep-dns-on-the-exit-node.md)). If lookups still bypass the exit node in use, because DNS is off, the mesh has no domain or the takeover failed, the agent warns and `nimbus status` shows why; it does not block them ([ADR-0071](adr/0071-privacy-of-locations-and-lookups.md)).
   On native Linux and macOS agents, `--exit-dns-required` additionally blocks off-tunnel DNS on TCP/UDP ports 53 and 853 while an exit is selected. Firewall setup precedes exit selection and failure rejects the choice ([ADR-0072](adr/0072-required-exit-dns.md)).

6. **Exit nodes.** A Linux or macOS node started with `--advertise-exit` offers itself; once the administrator runs `nimbus nodes exit <node> on`, the map marks it `exit_node` and the node starts forwarding and masquerading the overlay's traffic: with iptables on Linux, and on macOS with pf rules in the anchor `com.apple/nimbus`, which the agent rebuilds when the host's interfaces or addresses change ([ADR-0055](adr/0055-exit-nodes-and-subnet-routers-on-macos.md)). A node that chooses it (`--exit-node`, or `nimbus exit-node <name>` at runtime) adds `0.0.0.0/0` and `::/0` to that peer only. It then routes the two halves of the address space into the TUN, after host routes that keep the server and the peers' endpoints on their old path. When the exit node leaves the map, traffic goes out directly again ([ADR-0030](adr/0030-exit-nodes.md)). The agent recomputes these routes on every network check, and the route installer picks the halves from the same reading of the routing table that it installs them from: the IPv6 halves follow an IPv6 default route, failures are retried, and if the table cannot be read nothing changes, so the routes in place stay ([ADR-0070](adr/0070-exit-routes-from-one-reading.md)). The status reports traffic as blocked by `--exit-node-required` only once its routes are in place, and says why they are not in `routes_error` ([ADR-0061](adr/0061-exit-routes-that-hold.md)). With `--exit-node-required` the agent keeps the two halves in the TUN instead: no peer accepts the traffic, so WireGuard drops it, while the host routes keep the server and the peers reachable; if the server's name no longer resolves, the agent uses its last addresses ([ADR-0056](adr/0056-exit-node-kill-switch.md)).

   **Subnet routes** work the same way for single networks: a Linux or macOS node offers them with `--advertise-routes`, the administrator approves them with `nimbus nodes routes`, and peers add them to the router's allowed IPs and route them into the TUN, except networks the peer is on itself. The router forwards into exactly those networks, masqueraded. Exit routes and subnet routes are one set of TUN routes with shared bypass routes, and one set of firewall rules on the forwarding side ([ADR-0033](adr/0033-subnet-routes.md)).

   ```mermaid
   flowchart LR
       app["application on node A"] -- "0.0.0.0/1, 128.0.0.0/1" --> tun["TUN: WireGuard to exit node E"]
       wgsock["WireGuard UDP, STUN, relay,<br/>HTTPS to the server"] -- "host routes via the old gateway" --> gw["local router"]
       tun --> E["exit node E<br/>forward + masquerade"] --> internet((internet))
       gw --> internet
   ```

   **Access rules.** Without a policy, the map holds every online peer. With one (`nimbus acl set`), the server leaves out peers that the node may neither reach nor be reached by, strips the routes and the exit flag it may not use, and adds a `filter`: the sources, destinations and ports that the node lets in from the tunnel, compiled from the rules. The agent applies it between wireguard-go and the TUN device (`internal/filter`), so it covers the node itself and the networks it forwards to as router or exit node. Connection requests and new UDP flows need a rule; answers pass ([ADR-0038](adr/0038-access-rules.md)). A prefix in a rule's `from` also covers hosts behind subnet routers: their router becomes a peer of the destination, with that part of its subnet as a route, so the destination accepts and answers them. Auth keys can carry tags and pre-approved exit and route offers, applied when a node joins with them ([ADR-0042](adr/0042-key-grants-and-subnet-sources.md)).

7. **Status and local API.** `<state-dir>/nimbus.sock` (root only) serves the local API v1 ([api.md](api.md), [ADR-0046](adr/0046-local-api.md)): `GET /v1/version`, `GET /v1/status` (with `?since=<revision>` a long-poll for UIs), `PUT /v1/exit-node` (used by `nimbus exit-node`), `POST /v1/rotate-key` (used by `nimbus rotate-key`), `POST /v1/shutdown` (used by `nimbus down`), and `/v1/admin/…`, which it forwards to the server's admin API with the node token ([ADR-0037](adr/0037-remote-admin.md)). With `--status-group` or `--operator-group`, a second socket (`/var/run/nimbus/status.sock`, mode 0660) serves the same API with a role from the caller's peer credentials: readers see the status, operators may also choose the exit node. `nimbus status` uses it when not run as root ([ADR-0022](adr/0022-usability-fixes.md)). The response joins the applied map with live counters from `IpcGet`. `nimbus status` reads it.
8. **Removal.**
   - When an administrator runs `nimbus nodes remove`, the node's token stops working.
   - The agent then tries to re-register. It needs a new auth key for that. Without one, the server answers `401` with `"code": "auth_key_rejected"` and the agent stops with an explanation. Other `401`s, such as a proof refused because of clock skew, are retried. If it rejoins with a new key but gets a different address, it exits.
   - After `--revoke` the agent receives `403` and stops. A reusable auth key the node joined with is revoked as well.
   - Both messages name the command to rejoin. With a new join code the node comes back. After a revocation, it joins with a new WireGuard key, kept only once the server accepted it; the revoked key stays as `private.key.revoked` ([ADR-0043](adr/0043-rejoin-with-one-command.md)).
   **Key rotation.** `nimbus rotate-key` writes a new key to `private.key.new` and registers it, signed with the new and the old key. The server moves the node to it, keeping id and address, and only then does the agent replace `private.key` and switch the device. A pending key found at start is registered first ([ADR-0035](adr/0035-node-key-rotation.md)). Every map also carries the server's X25519 key and, with a self-signed certificate, the fingerprints the server presents now or after a pending rotation. Agents adopt both and save the pins in `settings.json` ([ADR-0036](adr/0036-server-key-rotation.md)).
9. **Shutdown.** On SIGINT, SIGTERM or `nimbus down` the agent removes the exit routes, the forwarding rules and its DNS settings, then the routes, and closes the device, which deletes the TUN. The status socket goes last, which tells `nimbus down` that the agent is gone.

## Installing from the server

With a public URL, the server serves `/install.sh` and `/download/nimbus-<os>-<arch>`: its own binary and those in `--downloads` ([ADR-0044](adr/0044-install-from-the-server.md)). The line `authkeys create` prints fetches the script with curl pinned to the self-signed key (`--pinnedpubkey`, the join code's fingerprint in base64). The script holds the SHA-256 of every binary and checks the download against it. It installs the binary and runs `nimbus service install` with the join code in a 0600 file. Reusable codes are asked for on the terminal instead of appearing on the line.

## Server state

- **Persisted:** nodes (id, public key, hostname, endpoint, overlay IP, token hash, timestamps, last registration timestamp for replay protection, exit-node offer and approval, offered and approved subnet routes, admin rights, tags, last key rotation), the access policy with the node ids its host names were bound to, revoked public keys, auth keys (hash, type, expiry, uses, revoked), the map version, the server's X25519 key and the key of its self-signed TLS certificate ([ADR-0020](adr/0020-join-codes-and-automatic-tls.md)), and during a rotation the previous X25519 key and the next TLS key with the end of their grace periods ([ADR-0036](adr/0036-server-key-rotation.md)).
- **Backup and restore:** `nimbus backup` gets a consistent copy from the running server through the admin socket, or reads the file of a stopped one. `nimbus restore` checks a backup, keeps the current database next to it and raises the map version so agents resync at once. A server also answers at once an agent that has seen a newer map than it has ([ADR-0039](adr/0039-backup-and-restore.md)).
- **Admin access:** through the 0600 unix socket `--admin-socket` ([ADR-0014](adr/0014-node-removal-and-revocation.md)), and under `/api/v1/admin/` for admin nodes, authenticated by their node token. Only the socket can grant admin rights ([ADR-0037](adr/0037-remote-admin.md)). Every changing request, and every backup, is appended to the audit log with its actor (socket or admin node) and result; refused requests from admin nodes too. `nimbus backup` of a stopped server and `nimbus restore` append their own entries ([ADR-0051](adr/0051-audit-log.md)).
- **Logging:** at info level the server logs nodes by id, hostname and overlay address. Their endpoints and client addresses appear only at `--log-level debug`, except in rejected registrations, refused relay streams, the per-address connection cap and remote admin requests ([ADR-0071](adr/0071-privacy-of-locations-and-lookups.md)).
- **Server user:** on Linux, `nimbus server init` runs the server as the system user `nimbus`, with only `CAP_NET_BIND_SERVICE`. Its database, admin socket, audit log and ACME cache are in `/var/lib/nimbus-server`, apart from the root agent's `/var/lib/nimbus`. The commands on the server host find them there by default ([ADR-0058](adr/0058-server-as-its-own-user.md)).
- **Derived, not stored:** IPv6 overlay addresses, computed from the IPv4 address and `--cidr6` ([ADR-0029](adr/0029-ipv6-overlay.md)).
- **In memory only:** indexes by token hash and by public key, plus last-seen times and online flags.
- **Map version:** a single counter. It is bumped on every register, on every online/offline transition and at startup. Bumping closes a broadcast channel, which wakes every pending long-poll at once.
- **Liveness:** a node that has not polled for `--offline-after` is left out of other nodes' maps until it polls again. The server stores when it went away, so that `nodes list` shows it across restarts, and with `--remove-after` removes a node that stays away that long, recorded in the audit log ([ADR-0057](adr/0057-remove-stale-nodes.md)).
- **Limits:** the listener holds at most `--max-conns` connections, `--max-conns-per-ip` from one address (trusted proxies exempt). One token bucket per client address (an IPv6 client by its /64) counts failed registrations, map polls with unknown tokens and failed remote admin requests; over it the server answers `429`, but valid tokens and known keys still get through. A relay stream takes a token before its hello and gives it back once the hello is accepted, and must say it within 10 seconds; frames to a stream must be written within 10 seconds. Binary downloads have a bucket of their own: 10, then one a minute. The relay remembers each node's last hello and its byte budget for `--relay-mbps` beyond its stream, and reads the server keys from a copy published on every change, never under the server's lock ([ADR-0066](adr/0066-dos-limits.md), [ADR-0067](adr/0067-hardening-after-review.md)).
- **Metrics:** with `--metrics-listen`, server and agent serve Prometheus metrics on an address of their own, never on the API port. Node counts and the map version are read from this state at scrape time, the agent's metrics from its status; registrations by kind, rejections by reason, poll outcomes, map delivery latency and relay traffic are counted as they happen, in memory only ([ADR-0049](adr/0049-metrics.md)).

## Limits

- The server is the only relay, over UDP or, when UDP to it is blocked, over its HTTPS port ([ADR-0027](adr/0027-relay.md), [ADR-0063](adr/0063-relay-over-https.md)).
- IPv6 overlay addresses are optional and derived from the IPv4 ones; there is no IPv6-only overlay ([ADR-0029](adr/0029-ipv6-overlay.md)).
- One server instance. What works while it is down, and a standby from backups: [availability.md](availability.md) ([ADR-0045](adr/0045-server-availability.md)).
- The agent's filter does not track TCP connections ([ADR-0038](adr/0038-access-rules.md)).
- Exit nodes and subnet routers run Linux or macOS, not the apps ([ADR-0055](adr/0055-exit-nodes-and-subnet-routers-on-macos.md)). If the chosen one goes away, traffic goes out directly, unless `--exit-node-required` blocks it while the agent runs ([ADR-0030](adr/0030-exit-nodes.md), [ADR-0056](adr/0056-exit-node-kill-switch.md)).

# Nimbus

Nimbus is a **WireGuard mesh network** written in Go.
- A small **coordination server** registers nodes, assigns overlay IPs and distributes the peer list.
- Every node runs an embedded userspace WireGuard (wireguard-go) and connects **directly** to every other node.
- The server forwards traffic only for pairs of nodes that cannot connect directly (symmetric NAT), and then sees only WireGuard ciphertext.
- Nodes find each other by name (`ssh laptop`), reach approved **subnets** behind other nodes, and can send their internet traffic through an approved **exit node**.

```
          nimbus server  (register · IPAM · network map)
            ▲     ▲     ▲        HTTPS long-poll
            │     │     │
        node A ─ node B ─ node C   WireGuard full mesh (UDP)
```

### Compared with similar tools

| Tool | How it differs from Nimbus |
|---|---|
| Plain WireGuard | You write each peer's config and hand out keys yourself; no NAT traversal, relay or names. Nimbus does that for you on top of WireGuard. |
| Tailscale | The same idea, far more mature, with more platforms and sign-in through identity providers. Its coordination server is a hosted service; Nimbus's is yours. |
| Headscale | A self-hosted replacement for Tailscale's coordination server, used with the Tailscale clients. Nimbus has its own server and clients. |
| NetBird | Also open source, self-hostable and WireGuard-based, with sign-in through identity providers; self-hosting runs several services. Nimbus is one binary for server and nodes. |
| ZeroTier, Nebula | Their own protocols instead of WireGuard: ZeroTier a virtual Ethernet network, Nebula certificates and "lighthouse" nodes. |

Nimbus is small and young: one Go binary, one server you run yourself, join codes instead of accounts, and Linux, macOS and iOS only.

**Start here:** [docs/quickstart.md](docs/quickstart.md) to set up a network. See [docs/about.md](docs/about.md) for what Nimbus is for, [docs/background.md](docs/background.md) for the ideas behind it (WireGuard, mesh networks, NAT), [docs/architecture.md](docs/architecture.md) for the design and [docs/adr/](docs/adr/README.md) for the reasoning behind every decision.

## Requirements

- Linux or macOS on nodes and on the server ([ADR-0010](docs/adr/0010-supported-platforms.md)); macOS and iOS apps through a Network Extension (see Apps and user interfaces below).
- Root (or `CAP_NET_ADMIN` on Linux) for `nimbus up`, which creates a TUN device.
- A server reachable on its HTTPS port (`:8443` by default) and on UDP port 3478 (STUN and relay).
- Go 1.27+ only to build from source.

## Install

See the [changelog](CHANGELOG.md) for release notes. Run `nimbus version` to identify a build. Releases use Git tags such as `v0.1.0`. Run `./scripts/version.sh` to preview the version used by `make build`. A clean checkout of `v0.1.0` reports `0.1.0`. Three commits later, a development build might report `0.1.1-dev.3+8e68abe`. Changes to tracked files add `.dirty` to the build metadata. Fetch the full history and tags for accurate commit counts.

Releases are on GitHub, for Linux and macOS on amd64 and arm64 ([ADR-0059](docs/adr/0059-releases-and-packages.md)):

```sh
brew install keans/nimbus/nimbus                 # macOS; later: sudo brew services start nimbus
sudo apt install ./nimbus_<version>_amd64.deb     # Debian, Ubuntu: /usr/bin/nimbus and the agent's systemd unit
sudo dnf install ./nimbus-<version>-1.x86_64.rpm  # Fedora, RHEL
```

Each release also has tarballs, the bare binaries for `nimbus server --downloads`, and `NimbusCore.xcframework.zip` for the apps. `SHA256SUMS` covers them all and is signed keylessly with cosign by the release workflow:

```sh
cosign verify-blob --bundle SHA256SUMS.sigstore.json SHA256SUMS \
  --certificate-identity-regexp '^https://github.com/keans/nimbus/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
shasum -a 256 -c --ignore-missing SHA256SUMS
```

The packages enable nothing: join once with `sudo nimbus up --join …`, then `sudo systemctl enable --now nimbus`, or use `nimbus service install` as in the quick start. A server is set up with `sudo nimbus server init`.

## Quick start

```sh
sudo nimbus server init                    # on the server host: config, service, checks, first join code
sudo nimbus service install --join=nj1-…   # on every node that has nimbus
curl -fsS -k --pinnedpubkey sha256//… https://…/install.sh | sudo sh -s -- --join=nj1-…   # or: install and join, as printed
```

The full walkthrough, including TLS options, status, stopping and administration, is in [docs/quickstart.md](docs/quickstart.md).

## Commands

All flags can also be set with environment variables (`NIMBUS_*`, shown in `--help`) or in a YAML config file passed with `--config` (or `NIMBUS_CONFIG`). The file's keys are the flag names; flags and variables override it. An empty value (`""`) turns off what an empty flag turns off, such as `dns-domain`, `stun-listen` or `admin-socket`. See [docs/nimbus.example.yaml](docs/nimbus.example.yaml) and [ADR-0023](docs/adr/0023-config-file.md).

| Command | Purpose | Key flags |
|---|---|---|
| `nimbus server init` | Set the server up in one step: choose the URL, write `/etc/nimbus/server.yaml`, install and start the `nimbus-server` service, check its ports and print the first join code ([ADR-0040](docs/adr/0040-server-init.md)); on Linux the service runs as the user `nimbus` with its data in `/var/lib/nimbus-server` ([ADR-0058](docs/adr/0058-server-as-its-own-user.md)); takes the flags of `server run` | `--url` (guessed and confirmed if missing), `--config-file`, `--no-service`, `--yes`, `--force`, `--user` (`nimbus`; `root`) |
| `nimbus server uninstall` | Stop and remove the server service; database and config stay | |
| `nimbus server [run]` | Run the coordination server in the foreground | `--url`, `--listen` (`:8443`), `--cidr` (`100.80.0.0/16`), `--cidr6` (optional IPv6 overlay), `--db`, TLS: self-signed by default, or `--acme-domain`/`--acme-email`, `--tls-cert/--tls-key`, `--insecure-http`; `--stun-listen` (`:3478`, also the relay), `--no-relay`, `--dns-domain` (`nimbus.internal`, empty: off), `--poll-timeout` (30s), `--offline-after` (90s), `--remove-after` (remove nodes offline this long, off), `--max-conns` (4096), `--max-conns-per-ip` (256, trusted proxies exempt), `--relay-mbps` (relay bandwidth per node, off), `--endpoint-allow`, `--trusted-proxy`, `--admin-socket`, `--downloads` (binaries for the install script), `--no-downloads`, `--metrics-listen` (Prometheus, off), `--audit-log` (`audit.log` next to `--db`, `off`) |
| `nimbus up` | Join the mesh and run the agent in the foreground; flags are remembered after the first join | `--join` / `--join-file` (first join only), or `--server`, `--server-fingerprint`, `--auth-key-file` / `--auth-key`; `--insecure-http`, `--state-dir` (`/var/lib/nimbus`), `--endpoint`, `--hostname`, `--interface`, `--listen-port` (51820), `--mtu` (1420), `--status-group`, `--operator-group`, `--status-socket`, `--advertise-exit`, `--advertise-routes <prefixes\|none>`, `--exit-node <name\|off>`, `--exit-node-required`, `--no-dns`, `--metrics-listen <addr\|off>` (Prometheus, off) |
| `nimbus down` | Stop the running agent | `--state-dir`, `--timeout` (15s) |
| `nimbus service install` / `uninstall` | Join and run the agent as a systemd/launchd service | same flags as `up` |
| `nimbus keygen` | Create the node key and print the public key | `--state-dir`, `--force` |
| `nimbus doctor` | Check this node: TUN device, the server's name, TCP port, TLS pin and UDP port, the clock, the agent, its peers and names; exits 1 on a problem ([ADR-0041](docs/adr/0041-doctor.md)) | `--join` (before the first join), `--server`, `--server-fingerprint`, `--json` |
| `nimbus status` | Show the local agent and its peers; without root it reads the `--status-group` socket | `--state-dir`, `--json`, `--status-socket` |
| `nimbus rotate-key` | Move this node to a new WireGuard key; it keeps id and address. Without a running agent, at its next start ([ADR-0035](docs/adr/0035-node-key-rotation.md)) | `--state-dir` |
| `nimbus exit-node [<name>\|off]` | List exit nodes, or send this node's internet traffic through one; remembered | `--state-dir` |
| `nimbus nodes list` | List registered nodes, with how long offline ones have been away (on the server host, or as root on an admin node) | `--admin-socket`, `--remote`, `--state-dir`, `--json` |
| `nimbus nodes remove <node>` | Remove a node by id, hostname or public key; `--revoke` also bans its key | `--revoke` |
| `nimbus nodes revoked` / `unrevoke <key>` | List or lift key bans | |
| `nimbus nodes routes <node> [<prefix>…\|all\|none]` | Show or approve the subnet routes a node offers with `--advertise-routes` | |
| `nimbus nodes admin <node> on\|off` | Let a node's root user run the admin commands through its agent, or stop it; on the server host only ([ADR-0037](docs/adr/0037-remote-admin.md)) | |
| `nimbus nodes tags <node> [<tag>…\|none]` | Show or set the tags that access rules select a node by ([ADR-0038](docs/adr/0038-access-rules.md)) | |
| `nimbus nodes exit <node> on\|off` | Approve a node that offers itself with `--advertise-exit` as exit node, or withdraw the approval | |
| `nimbus authkeys create` | Create an auth key and print its join code, once (on the server host or an admin node), the command that installs nimbus on a new machine and joins it ([ADR-0044](docs/adr/0044-install-from-the-server.md)), and the join link `nimbus://join?code=…` for the apps, which `--join` accepts too ([ADR-0052](docs/adr/0052-join-links-and-qr-codes.md)) | `--reusable`, `--expires` (24h, 0 = never), `--description`, `-q`, `--qr` (the link as a QR code to scan); for joining nodes: `--tag`, `--approve-exit`, `--approve-routes all\|<prefixes>` ([ADR-0042](docs/adr/0042-key-grants-and-subnet-sources.md)) |
| `nimbus authkeys list` / `revoke <id>` | List or revoke auth keys | `--json` |
| `nimbus acl` / `acl set <file>` / `acl clear` | Show, replace or remove the access rules; without rules every node reaches everything ([example](docs/acl.example.yaml), [ADR-0038](docs/adr/0038-access-rules.md)) | `--json` |
| `nimbus acl test <from> <to> [<port>]` | Explain whether a node may reach a node, an address or `exit[:<node>]`, e.g. on `tcp:22`; exits 1 if not | |
| `nimbus backup <file>` | Copy the server database with its keys to a 0600 file, also while the server runs; on the server host ([ADR-0039](docs/adr/0039-backup-and-restore.md)) | `--db`, `--admin-socket`, `--force` |
| `nimbus restore <file>` | Replace the server database with a backup, keeping the old one; the server must be stopped | `--db` |
| `nimbus server-keys` / `server-keys rotate` | Show the server's keys, or replace its X25519 key, its self-signed TLS key or both; old keys stay valid for the grace period ([ADR-0036](docs/adr/0036-server-key-rotation.md)) | `--x25519`, `--tls`, `--grace` (168h, 0 = at once) |
| `nimbus version` | Print the version, commit, UTC build time and platform | |

Global flags: `--config`, `--log-level` (debug, info, warn, error) and `--log-format` (text, json).

## Networking

- **Direct first.** Nodes behind ordinary NAT routers find each other on their own: the server tells them their public address (STUN) and they punch holes through both NATs ([ADR-0026](docs/adr/0026-nat-traversal.md)). Nodes behind the same NAT use their local addresses, and get different listen ports by themselves ([ADR-0053](docs/adr/0053-free-port-behind-a-shared-nat.md)); a `--listen-port` given explicitly is kept, with a warning if it collides.
- **Relay as fallback.** Nodes behind symmetric NAT (some carrier-grade and corporate NATs) relay through the server's UDP port 3478; WireGuard keeps the traffic end-to-end encrypted ([ADR-0027](docs/adr/0027-relay.md)). Where UDP to the server is blocked, as in some hotel and corporate networks, nodes relay over the server's HTTPS port instead; a reverse proxy in front of the server must pass HTTP/1.1 upgrades for `/api/v1/relay` ([ADR-0063](docs/adr/0063-relay-over-https.md)). `nimbus status` shows which peers are relayed, and how.
- **Roaming.** A node that moves to another network is followed within seconds, without a restart ([ADR-0028](docs/adr/0028-roaming.md)). A changed NAT mapping on the same network is picked up within a minute.
- **Names.** Every node is reachable by name, full (`laptop.nimbus.internal`) or bare (`laptop`), through `/etc/hosts` and the agent's DNS server ([docs/architecture.md](docs/architecture.md)).
- **IPv6.** Overlay addresses for IPv6 are optional (`--cidr6`, [ADR-0029](docs/adr/0029-ipv6-overlay.md)); every node always has an IPv4 one.
- **Exit nodes and subnet routers.** A node approved as exit node carries other nodes' internet traffic, and DNS with it ([ADR-0030](docs/adr/0030-exit-nodes.md), [ADR-0062](docs/adr/0062-all-dns-through-the-exit-node-everywhere.md)); `--exit-node-required` keeps traffic in the tunnel while the exit node is away ([ADR-0056](docs/adr/0056-exit-node-kill-switch.md)). Approved subnet routes reach LANs behind other nodes ([ADR-0033](docs/adr/0033-subnet-routes.md)).

## Security

- **Transport.** Every control-plane connection uses TLS unless you opt out explicitly ([ADR-0012](docs/adr/0012-control-plane-transport-hardening.md)). The default self-signed certificate is pinned by its public-key fingerprint, which nodes get from the join code ([ADR-0020](docs/adr/0020-join-codes-and-automatic-tls.md)).
- **Auth keys.** The server generates the keys and stores only their hashes. Keys are single-use and expire after 24h by default. They can be revoked, and each node records the key it joined with. A key is needed only for a node's first join. Failed join attempts are rate-limited per source IP. Keep keys in 0600 files rather than on the command line, where `ps` shows them ([ADR-0017](docs/adr/0017-managed-auth-keys.md)).
- **Proof of key ownership.** A node proves it owns its WireGuard key when it registers, so a member cannot take over another node's identity ([ADR-0011](docs/adr/0011-registration-proof-of-possession.md)). Node clocks must be within 5 minutes of the server's.
- **Validation.** Server and agents validate everything exchanged through the control plane: hostnames, endpoints, the overlay prefix and peer addresses. A bad or malicious member cannot break the mesh or redirect host traffic ([ADR-0013](docs/adr/0013-validate-control-plane-data.md)).
- **Endpoints.** A node can only advertise the IP address it connects from, or one in an administrator-approved range, so it cannot point peers at a third party ([ADR-0015](docs/adr/0015-endpoint-policy.md), [ADR-0018](docs/adr/0018-endpoint-allowlist.md)).
- **Install command.** The server serves an install script and its binaries. The printed `curl` line pins the server's key, as the join code does, and the script checks each binary against its SHA-256. A reusable key's code is never put on the line: the script asks for it ([ADR-0044](docs/adr/0044-install-from-the-server.md)).
- **Revocation.** Nodes can be removed, or permanently revoked together with their reusable auth key, through the server's local admin socket ([ADR-0014](docs/adr/0014-node-removal-and-revocation.md)). A stopped node (removed, revoked, or unknown after a restore) comes back with a new join code: `sudo nimbus service install --join=<code>` or `nimbus up --join=<code>`. A revoked node then joins with a new WireGuard key; the revoked key stays banned ([ADR-0043](docs/adr/0043-rejoin-with-one-command.md)).
- **Access rules.** Without a policy, every node reaches every port on every other node, every approved subnet and exit node. With one, traffic is denied unless a rule allows it, by node, tag, subnet, exit node and port; subnets behind routers can be sources too, and auth keys can give joining nodes their tags and roles ([ADR-0042](docs/adr/0042-key-grants-and-subnet-sources.md)). The server shows each node only the peers, routes and exit nodes it may use, and each agent filters what comes in from the tunnel, on Linux and macOS alike ([ADR-0038](docs/adr/0038-access-rules.md)).
- **Remote admin.** The administrator can make a node an admin node. Its root user then runs the admin commands through its agent, which adds the node token; only the server host can make admins ([ADR-0037](docs/adr/0037-remote-admin.md)).
- **Key rotation.** A node moves to a new key with proof of both keys and keeps its id and address ([ADR-0035](docs/adr/0035-node-key-rotation.md)). The server rotates its X25519 key with a grace period. It announces a new TLS key in the maps before switching to it, so agents update their pin ([ADR-0036](docs/adr/0036-server-key-rotation.md)).
- **Backups.** `nimbus backup` copies the server database, including the server's private keys, to a 0600 file. Only the server host can make one, not admin nodes; keep backups as safe as the server ([ADR-0039](docs/adr/0039-backup-and-restore.md)).
- **Audit log.** Every admin action goes to its own 0600 file, one JSON object per line: by default `audit.log` next to the database (`--audit-log`, `off` for none). An entry records when, who (the admin socket, an admin node with its address, or `nimbus backup`/`restore` on the host), the action, its target and the result, refused attempts by admin nodes included. Auth keys and access rules themselves are never written to it, only their ids and a hash ([ADR-0051](docs/adr/0051-audit-log.md)). For example: `sudo jq -c 'select(.actor.type=="node")' /var/lib/nimbus/audit.log`.
- **Denial of service.** Requests have timeouts and size limits, and the server holds at most `--max-conns` connections, `--max-conns-per-ip` of them from one address (an IPv6 client counts by its /64). Failed joins, unknown node tokens, failed remote admin requests and relay streams still waiting for a valid hello share one throttle per address: 10 at once, then one every 6 seconds. Valid tokens and known nodes are not throttled, so one bad client cannot lock out the nodes behind its address. Binary downloads are limited to 10 at once per address, then one a minute. `--relay-mbps` caps what each node may send through the relay. Floods that fill the link or the UDP port must be stopped in front of the server ([ADR-0012](docs/adr/0012-control-plane-transport-hardening.md), [ADR-0066](docs/adr/0066-dos-limits.md), [ADR-0067](docs/adr/0067-hardening-after-review.md)).
- **Require DNS through the tunnel.** Run `sudo nimbus up --exit-node homeserver --exit-dns-required` on Linux (requires `nft`) or macOS (requires pf). After startup discovery and registration, Nimbus blocks off-tunnel TCP and UDP to ports 53 and 853, even on the LAN and while the selected exit is offline. Local resolver stubs remain reachable. DNS may fail instead of falling back. This does not cover DNS over HTTPS or arbitrary ports. Add `--exit-node-required` to block other internet traffic during an outage. The flag is remembered. Use `--no-exit-dns-required` to clear it. Choosing `nimbus exit-node off` or stopping the agent removes the rules. See [ADR-0072](docs/adr/0072-required-exit-dns.md) for limitations and crash recovery.
- **Privacy.** Nothing is sent anywhere but to your own server and peers: there is no telemetry. Each node learns the hostname and public address of the peers it may reach. The LAN address of a peer is sent only to nodes behind the same public address. The default hostname is the machine's, which often contains the owner's name: use `--hostname` for one that does not. The server logs endpoints and client addresses only at `--log-level debug`, except for refused and security-relevant requests. An exit node sees the DNS lookups and connections of the nodes that use it. If a node's lookups do not go through its exit node, for example with `--no-dns`, the agent warns and `nimbus status` shows a `WARNING` line ([ADR-0071](docs/adr/0071-privacy-of-locations-and-lookups.md)).
- **Proxies.** `X-Forwarded-For` is honoured only from explicitly trusted proxies ([ADR-0016](docs/adr/0016-trusted-proxies.md)).
- **Local files.** Private keys, auth-key and join-code files must have mode 0600, or Nimbus refuses them. The status and admin sockets are created with mode 0600, so only root can run `nimbus down`. The optional `--status-group` socket is read-only, except that members of `--operator-group` may choose the exit node there ([ADR-0046](docs/adr/0046-local-api.md)). `nimbus service install` refuses a binary that a non-root user could replace ([ADR-0021](docs/adr/0021-agent-lifecycle.md)). On Linux, `nimbus server init` runs the server as its own user, with only the right to bind ports below 1024 and its files outside the agent's state directory ([ADR-0058](docs/adr/0058-server-as-its-own-user.md)).

## Metrics

Server and agent serve Prometheus metrics at `/metrics` on an address of their own, off by default ([ADR-0049](docs/adr/0049-metrics.md)):

```sh
nimbus server run --metrics-listen 127.0.0.1:9101
sudo nimbus up --metrics-listen 100.80.0.5:9586   # the node's overlay address: scrape it through the mesh
```

- **Server:** nodes online and offline, registrations by kind and rejections by reason, the map version, map polls and how long a change takes to reach the waiting nodes, and the relay's nodes, packets, bytes and drops, those over `--relay-mbps` on their own.
- **Agent:** peers direct and through the relay, handshake age and bytes per peer, and packets dropped by the access rules.

The endpoint is plain HTTP without authentication and shows host names and traffic. Bind it to a loopback, private or overlay address, never to the public one; on the overlay address, access rules decide who may scrape it.

## Apps and user interfaces

The agent serves a versioned local API on its unix sockets ([docs/api.md](docs/api.md), [ADR-0046](docs/adr/0046-local-api.md)): the status with a long-poll for changes, and the exit-node choice for members of `--operator-group`. A Linux tray app or desktop extension uses it as the desktop user.

macOS and iOS apps run the core in a Network Extension ([ADR-0047](docs/adr/0047-network-extension.md)). The app's repository adds this repository's Swift package (`Package.swift`), at a released version (`.package(url: "https://github.com/keans/nimbus", exact: "0.1.0")`), whose tag points at the release's XCFramework, or as a local checkout after `make apple-lib` ([ADR-0059](docs/adr/0059-releases-and-packages.md)). It keeps the extension target, which forwards to `NimbusTunnel`:

```swift
import NetworkExtension
import NimbusAPI
import NimbusTunnelKit

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private lazy var tunnel = NimbusTunnel(provider: self)
    nonisolated(nonsending) override func startTunnel(options: [String: NSObject]?) async throws {
        try await tunnel.start(options: StartOptions(providerOptions: options))
    }
    override func stopTunnel(with reason: NEProviderStopReason) async { await tunnel.stop() }
    override func handleAppMessage(_ data: Data) async -> Data? { await tunnel.handleAppMessage(data) }
}
```

The app starts the tunnel with `startVPNTunnel(options: StartOptions(joinCode: …).providerOptions)` the first time; a failed start comes back as a `TunnelError`, with `.notJoined` when a join code is needed ([ADR-0048](docs/adr/0048-typed-tunnel-start.md)), and `.forgetFailed` when the state of a network in `StartOptions.forget` could not be deleted. The extension answers app messages that are not UTF-8 with a 400 and waits at most 10 seconds for the system to apply network settings ([ADR-0060](docs/adr/0060-robust-tunnel-provider.md)). It talks to it with `NimbusClient(transport: ProviderMessageTransport(session:))` from `NimbusAPI`. In the extension, a node can use an exit node but not be one or route subnets. An app can keep several joined networks and switch between them with `StartOptions.network`, one at a time ([ADR-0050](docs/adr/0050-several-networks-in-one-extension.md)). For troubleshooting ([ADR-0054](docs/adr/0054-troubleshooting-in-the-apps.md)), `NimbusTunnel` writes the core's log to a `LogFile` the app can read, `StartOptions.debug` turns on debug logging, and `NimbusDoctor` runs the checks of `nimbus doctor` in the app.

## Development

```sh
make build             # bin/nimbus for this machine
make build-linux       # bin/nimbus-linux-{amd64,arm64}
make dist              # bin/dist/nimbus-{linux,darwin}-{amd64,arm64}, for 'nimbus server --downloads'
make check             # gofmt check, go vet (host, linux, darwin) + go test -race
make e2e               # Docker: 1 server, 3 NAT routers, 5 nodes (needs jq)
make docs              # Hugo docs site into bin/site; make docs-serve to preview
make apple-lib         # Xcode: the core as apple/build/NimbusCore.xcframework for macOS and iOS apps
swift test             # the Swift package (NimbusAPI, NimbusTunnelKit), after make apple-lib
make release-snapshot  # goreleaser and Xcode: every release file in dist/, unsigned and unpublished
```

The e2e test covers the full mesh over IPv4 and IPv6, NAT traversal and both relays, names and DNS, exit nodes and the kill switch, subnet routes, remote admin, key rotation, access rules, backup and restore, roaming, expiry, revocation and server outages; [docs/testing.md](docs/testing.md) lists every step.

CI (`.github/workflows/ci.yml`) runs `make check`, `goreleaser check`, `make e2e`, `make docs`, and on macOS `make apple-lib` and `swift test`. A release is started by hand: run the Release workflow with a version such as `v0.1.0`. It builds the XCFramework, points `Package.swift` at it on a release commit that only the tag holds, builds, signs and publishes the release with goreleaser, and updates the Homebrew tap `keans/homebrew-nimbus`, which needs the secret `HOMEBREW_TAP_TOKEN` ([ADR-0059](docs/adr/0059-releases-and-packages.md)).

Architectural changes need an ADR ([template](docs/adr/template.md)).

## Documentation site

The documentation is also published as a website, built with [Hugo](https://gohugo.io/) (0.160 or newer) and the [hugo-geekdoc](https://github.com/thegeeklab/hugo-geekdoc) theme ([ADR-0024](docs/adr/0024-documentation-site-hugo.md), [ADR-0025](docs/adr/0025-geekdoc-theme.md)).

```sh
make docs         # build into bin/site
make docs-serve   # preview at http://localhost:1313 with live reload
```

- **One source.** The site is generated from the Markdown in this repository: this README is the home page, and `docs/quickstart.md`, `docs/about.md`, `docs/background.md`, `docs/architecture.md`, `docs/availability.md`, `docs/api.md`, `docs/testing.md`, the ADRs in `docs/adr/`, and `docs/nimbus.example.yaml` become their own pages. Nothing is copied into `site/`; edit the Markdown files as usual.
- **Links.** Keep linking to repository files (`docs/adr/0012-….md`); a render hook turns them into site links. Links to files that are not pages stay plain text until `params.repoURL` is set. All site links are relative, so `bin/site` works at any host and path; view it through a web server (`make docs-serve`), because a browser opening the files directly does not open a folder's `index.html`.
- **New pages.** New ADRs appear automatically. A new top-level document needs an entry in `site/content/_content.gotmpl`, which makes it a section: the sidebar lists sections only.
- **Theme.** The first build downloads a pinned geekdoc release into `site/themes/` and checks its SHA-256. To upgrade, change `GEEKDOC_VERSION` and `GEEKDOC_SHA256` in the Makefile and run `make clean docs`.
- **Hosting.** Set `baseURL` (and optionally `params.repoURL` for links to files outside the site) in `site/hugo.toml`, then publish `bin/site` to any static host.

## Limits in v1

- **One server.** It is the only relay, so relayed traffic costs it bandwidth, and a relayed pair connects 15–20 seconds after a node starts, once the direct attempt has timed out. While the server is down, direct tunnels keep working and restarting nodes come up from their last map, but nothing can join or change, and relayed pairs lose their connection. A standby restored from backups replaces a lost host ([docs/availability.md](docs/availability.md), [ADR-0045](docs/adr/0045-server-availability.md)).
- **Access rules are stateless.** The packet filter does not track TCP connections, so only connection requests are checked against the access rules ([ADR-0038](docs/adr/0038-access-rules.md)). Hosts on a subnet that a rule lets into the mesh need a route to the overlay through the subnet router ([ADR-0042](docs/adr/0042-key-grants-and-subnet-sources.md)).
- **Exit nodes and subnet routers** run Linux (iptables) or macOS (pf, with the system's `com.apple/*` anchors in place), not the apps ([ADR-0055](docs/adr/0055-exit-nodes-and-subnet-routers-on-macos.md)). If the chosen exit node goes offline, traffic goes out directly unless `--exit-node-required` is set, and that block holds only while the agent runs. DNS through the exit node goes through systemd-resolved, `/etc/resolv.conf` without it, or the primary network service's DNS on macOS, each restored afterwards, and after a crash by the next start ([ADR-0034](docs/adr/0034-dns-through-exit-node.md)). If a DHCP renewal or a new primary network service changes them meanwhile, the agent takes them over again within about 5 seconds ([ADR-0064](docs/adr/0064-keep-dns-on-the-exit-node.md)).
- **Offline nodes stay registered** until `nimbus nodes remove`, or `--remove-after` on the server, removes them ([ADR-0057](docs/adr/0057-remove-stale-nodes.md)).
- **Endpoint ranges.** Within a range allowed by `--endpoint-allow`, a member can name another host as its endpoint. Keep those ranges narrow.

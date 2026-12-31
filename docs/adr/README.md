# Architecture Decision Records

The process is defined in [0001](0001-record-architecture-decisions.md). New ADRs start from [template.md](template.md).

| # | Title | Status |
|---|---|---|
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | accepted |
| [0002](0002-coordination-server.md) | Central coordination server, peer-to-peer data plane | accepted, amended by 0013, 0027, 0030, 0057 |
| [0003](0003-userspace-wireguard-go.md) | Userspace wireguard-go with a TUN device | accepted |
| [0004](0004-kong-cli.md) | kong for the CLI, one binary with subcommands | accepted, amended by 0023 |
| [0005](0005-control-protocol.md) | Control protocol: HTTPS + JSON with long-poll map updates | accepted, amended by 0011, 0031 |
| [0006](0006-overlay-addressing.md) | Overlay addressing: IPAM from a CGNAT range, /32 per node | accepted, amended by 0014, 0029 |
| [0007](0007-server-storage-bbolt.md) | Server storage: bbolt | accepted, amended by 0019 |
| [0008](0008-authentication.md) | Authentication: pre-shared auth keys, then per-node tokens | accepted, amended by 0011, 0012, 0014, 0017 |
| [0009](0009-no-nat-traversal-v1.md) | No NAT traversal in v1 | superseded by 0026 |
| [0010](0010-supported-platforms.md) | Supported platforms: Linux and macOS | accepted, amended by 0021 |
| [0011](0011-registration-proof-of-possession.md) | Registration requires proof of key possession | accepted, amended by 0035, 0036, 0067 |
| [0012](0012-control-plane-transport-hardening.md) | Control-plane transport hardening | accepted, amended by 0016, 0017, 0020, 0022, 0066 |
| [0013](0013-validate-control-plane-data.md) | Validate control-plane data on server and agent | accepted, amended by 0015, 0026, 0029, 0030, 0033 |
| [0014](0014-node-removal-and-revocation.md) | Node removal and revocation through a local admin socket | accepted, amended by 0017, 0037 |
| [0015](0015-endpoint-policy.md) | Endpoint policy: endpoints must match the registration source | accepted, amended by 0018, 0022, 0026, 0080 |
| [0016](0016-trusted-proxies.md) | Client address behind trusted reverse proxies | accepted |
| [0017](0017-managed-auth-keys.md) | Managed, revocable auth keys | accepted, amended by 0019 |
| [0018](0018-endpoint-allowlist.md) | Endpoint allowlist replaces the `any` policy | accepted, amended by 0026 |
| [0019](0019-one-transaction-per-state-change.md) | One transaction per state change, including the map version | accepted |
| [0020](0020-join-codes-and-automatic-tls.md) | Join codes and automatic TLS | accepted, amended by 0036 |
| [0021](0021-agent-lifecycle.md) | Agent lifecycle: remembered settings, system service, `nimbus down` | accepted, amended by 0040 |
| [0022](0022-usability-fixes.md) | Usability fixes: one insecure flag, status without sudo, endpoint hints | accepted |
| [0023](0023-config-file.md) | Optional YAML config file, read with cleanenv | accepted |
| [0024](0024-documentation-site-hugo.md) | Documentation site built with Hugo | accepted, amended by 0025 |
| [0025](0025-geekdoc-theme.md) | hugo-geekdoc theme for the documentation site | accepted |
| [0026](0026-nat-traversal.md) | NAT traversal: STUN on the coordination server and hole punching | accepted, amended by 0027, 0028, 0053, 0067, 0071, 0080 |
| [0027](0027-relay.md) | Relay on the coordination server for nodes that cannot connect directly | accepted, amended by 0028, 0036, 0063, 0066, 0067 |
| [0028](0028-roaming.md) | Roaming: follow a node to another network without a restart | accepted |
| [0029](0029-ipv6-overlay.md) | Optional IPv6 overlay addresses, derived from the IPv4 ones | accepted |
| [0030](0030-exit-nodes.md) | Exit nodes | accepted, amended by 0033, 0038, 0055, 0056, 0061 |
| [0031](0031-name-resolution.md) | Name resolution: a DNS server in every agent | accepted, amended by 0032, 0034, 0062 |
| [0032](0032-macos-dns-dynamic-store.md) | Bare names on macOS through the system configuration | accepted, amended by 0062 |
| [0033](0033-subnet-routes.md) | Subnet routes | accepted, amended by 0038, 0055 |
| [0034](0034-dns-through-exit-node.md) | DNS through the exit node, and reverse lookups | accepted, amended by 0038, 0062 |
| [0035](0035-node-key-rotation.md) | Node key rotation | accepted |
| [0036](0036-server-key-rotation.md) | Server key rotation | accepted |
| [0037](0037-remote-admin.md) | Remote admin through admin nodes | accepted |
| [0038](0038-access-rules.md) | Access rules | accepted, amended by 0042 |
| [0039](0039-backup-and-restore.md) | Backup and restore of the server database | accepted |
| [0040](0040-server-init.md) | One-step server setup | accepted, amended by 0058 |
| [0041](0041-doctor.md) | `nimbus doctor` | accepted |
| [0042](0042-key-grants-and-subnet-sources.md) | Tags and roles from auth keys; subnet hosts as sources | accepted |
| [0043](0043-rejoin-with-one-command.md) | Rejoin with one command | accepted |
| [0044](0044-install-from-the-server.md) | Install from the coordination server | accepted |
| [0045](0045-server-availability.md) | Server availability | accepted |
| [0046](0046-local-api.md) | A versioned local API for user interfaces | accepted, amended by 0061 |
| [0047](0047-network-extension.md) | The core in a Network Extension for macOS and iOS | accepted, amended by 0059, 0060 |
| [0048](0048-typed-tunnel-start.md) | Typed start options and errors for the Network Extension | accepted, amended by 0060 |
| [0049](0049-metrics.md) | Prometheus metrics on a listen address of their own | accepted |
| [0050](0050-several-networks-in-one-extension.md) | Several networks in one Network Extension | accepted, amended by 0060 |
| [0051](0051-audit-log.md) | An audit log of admin actions | accepted |
| [0052](0052-join-links-and-qr-codes.md) | Join links and QR codes for the apps | accepted |
| [0053](0053-free-port-behind-a-shared-nat.md) | A free listen port for nodes behind a shared NAT | accepted |
| [0054](0054-troubleshooting-in-the-apps.md) | Troubleshooting in the macOS and iOS apps | accepted |
| [0055](0055-exit-nodes-and-subnet-routers-on-macos.md) | Exit nodes and subnet routers on macOS | accepted |
| [0056](0056-exit-node-kill-switch.md) | An optional kill switch for exit nodes | accepted, amended by 0061 |
| [0057](0057-remove-stale-nodes.md) | Removing stale nodes | accepted |
| [0058](0058-server-as-its-own-user.md) | The server as its own user | accepted |
| [0059](0059-releases-and-packages.md) | Releases and packages on GitHub | accepted |
| [0060](0060-robust-tunnel-provider.md) | Robust calls between the app, the extension and the system | accepted |
| [0061](0061-exit-routes-that-hold.md) | Exit routes that hold, and say when they do not | accepted, amended by 0065, 0070 |
| [0062](0062-all-dns-through-the-exit-node-everywhere.md) | All DNS through the exit node on macOS and without systemd-resolved | accepted, amended by 0064, 0071 |
| [0063](0063-relay-over-https.md) | The relay over the server's HTTPS port | accepted, amended by 0066, 0067 |
| [0064](0064-keep-dns-on-the-exit-node.md) | Keep DNS on the exit node after network changes | accepted |
| [0065](0065-exit-routes-for-both-families-when-unknown.md) | Exit routes for both address families when the routing table cannot be read | superseded by 0070 |
| [0066](0066-dos-limits.md) | Limits against denial of service | accepted, amended by 0067 |
| [0067](0067-hardening-after-review.md) | Closing the gaps a security review found in the limits and the relay | accepted |
| [0068](0068-build-version.md) | Build version and provenance | accepted |
| [0069](0069-semantic-versions.md) | Semantic versions for local and release builds | accepted |
| [0070](0070-exit-routes-from-one-reading.md) | Exit routes chosen from the reading that installs them | accepted |
| [0071](0071-privacy-of-locations-and-lookups.md) | Privacy of node locations and DNS lookups | accepted |
| [0072](0072-required-exit-dns.md) | Block off-tunnel DNS while an exit node is selected | accepted |
| [0073](0073-apt-repository.md) | Apt repository on GitHub Pages | accepted |
| [0074](0074-server-url-with-a-name.md) | Suggest a DNS name for the server URL | accepted |
| [0075](0075-dns-inside-the-extension-tunnel.md) | DNS inside the extension's tunnel | accepted |
| [0076](0076-cli-consistency.md) | One meaning per environment variable, and grouped help | accepted |
| [0077](0077-server-host-joins-the-mesh.md) | The server host can join the mesh in server init | accepted, amended by 0080 |
| [0078](0078-server-init-makes-no-join-code.md) | server init creates no join code | accepted |
| [0079](0079-extension-stop-leaves-settings-to-the-system.md) | An extension's stop leaves the network settings to the system | accepted |
| [0080](0080-server-host-node-endpoint.md) | A node on the server's host: its address, not loopback, and the server's answers from any loopback address | accepted |
| [0081](0081-dns-all-in-status.md) | The status says in a field whether every name goes to the agent | accepted |
| [0082](0082-relay-first-then-direct.md) | Start on the relay, move to direct once a probe gets through | accepted |
| [0083](0083-bounded-extension-stop.md) | A stop every waiter sees, and at most 2 seconds of it | accepted |
| [0084](0084-connected-udp-probes.md) | STUN probes from connected sockets, which a sandbox allows | accepted |

# Commands

Run `nimbus <command> --help` for flags and their `NIMBUS_*` environment variables. Set non-secret server and agent defaults in a YAML file with `--config` (or `NIMBUS_CONFIG`). The file's keys are the flag names; flags and variables override it. An empty value (`""`) turns off what an empty flag turns off, such as `dns-domain`, `stun-listen` or `admin-socket`. See [nimbus.example.yaml](nimbus.example.yaml) and [ADR-0023](adr/0023-config-file.md).

| Command | Purpose | Key flags |
|---|---|---|
| `nimbus server init` | Set the server up in one step: choose the URL, write `/etc/nimbus/server.yaml`, install and start the `nimbus-server` service, check its ports and print the first join code ([ADR-0040](adr/0040-server-init.md)); on Linux the service runs as the user `nimbus` with its data in `/var/lib/nimbus-server` ([ADR-0058](adr/0058-server-as-its-own-user.md)); takes the flags of `server run` | `--url` (guessed and confirmed if missing), `--config-file`, `--no-service`, `--yes`, `--force`, `--user` (`nimbus`; `root`) |
| `nimbus server uninstall` | Stop and remove the server service; database and config stay | |
| `nimbus server [run]` | Run the coordination server in the foreground | `--url`, `--listen` (`:8443`), `--cidr` (`100.80.0.0/16`), `--cidr6` (optional IPv6 overlay), `--db`, TLS: self-signed by default, or `--acme-domain`/`--acme-email`, `--tls-cert/--tls-key`, `--insecure-http`; `--stun-listen` (`:3478`, also the relay), `--no-relay`, `--dns-domain` (`nimbus.internal`, empty: off), `--poll-timeout` (30s), `--offline-after` (90s), `--remove-after` (remove nodes offline this long, off), `--max-conns` (4096), `--max-conns-per-ip` (256, trusted proxies exempt), `--relay-mbps` (relay bandwidth per node, off), `--endpoint-allow`, `--trusted-proxy`, `--admin-socket`, `--downloads` (binaries for the install script), `--no-downloads`, `--metrics-listen` (Prometheus, off), `--audit-log` (`audit.log` next to `--db`, `off`) |
| `nimbus up` | Join the mesh and run the agent in the foreground; flags are remembered after the first join | `--join` / `--join-file` (first join only), or `--server`, `--server-fingerprint`, `--auth-key-file` / `--auth-key`; `--insecure-http`, `--state-dir` (`/var/lib/nimbus`), `--endpoint`, `--hostname`, `--interface`, `--listen-port` (51820), `--mtu` (1420), `--status-group`, `--operator-group`, `--status-socket`, `--advertise-exit`, `--advertise-routes <prefixes\|none>`, `--exit-node <name\|off>`, `--exit-node-required`, `--exit-dns-required`, `--no-dns`, `--metrics-listen <addr\|off>` (Prometheus, off) |
| `nimbus down` | Stop the running agent | `--state-dir`, `--timeout` (15s) |
| `nimbus service install` / `uninstall` | Join and run the agent as a systemd/launchd service | same flags as `up` |
| `nimbus keygen` | Create the node key and print the public key | `--state-dir`, `--force` |
| `nimbus doctor` | Check this node: TUN device, the server's name, TCP port, TLS pin and UDP port, the clock, the agent, its peers and names; exits 1 on a problem ([ADR-0041](adr/0041-doctor.md)) | `--join` (before the first join), `--server`, `--server-fingerprint`, `--json` |
| `nimbus status` | Show the local agent and its peers; without root it reads the `--status-group` socket | `--state-dir`, `--json`, `--status-socket` |
| `nimbus rotate-key` | Move this node to a new WireGuard key; it keeps id and address. Without a running agent, at its next start ([ADR-0035](adr/0035-node-key-rotation.md)) | `--state-dir` |
| `nimbus exit-node [<name>\|off]` | List exit nodes, or send this node's internet traffic through one; remembered | `--state-dir` |
| `nimbus nodes list` | List registered nodes, with how long offline ones have been away (on the server host, or as root on an admin node) | `--admin-socket`, `--remote`, `--state-dir`, `--json` |
| `nimbus nodes remove <node>` | Remove a node by id, hostname or public key; `--revoke` also bans its key | `--revoke` |
| `nimbus nodes revoked` / `unrevoke <key>` | List or lift key bans | |
| `nimbus nodes routes <node> [<prefix>…\|all\|none]` | Show or approve the subnet routes a node offers with `--advertise-routes` | |
| `nimbus nodes admin <node> on\|off` | Let a node's root user run the admin commands through its agent, or stop it; on the server host only ([ADR-0037](adr/0037-remote-admin.md)) | |
| `nimbus nodes tags <node> [<tag>…\|none]` | Show or set the tags that access rules select a node by ([ADR-0038](adr/0038-access-rules.md)) | |
| `nimbus nodes exit <node> on\|off` | Approve a node that offers itself with `--advertise-exit` as exit node, or withdraw the approval | |
| `nimbus authkeys create` | Create an auth key and print its join code, once (on the server host or an admin node), the command that installs nimbus on a new machine and joins it ([ADR-0044](adr/0044-install-from-the-server.md)), and the join link `nimbus://join?code=…` for the apps, which `--join` accepts too ([ADR-0052](adr/0052-join-links-and-qr-codes.md)) | `--reusable`, `--expires` (24h, 0 = never), `--description`, `-q`, `--qr` (the link as a QR code to scan); for joining nodes: `--tag`, `--approve-exit`, `--approve-routes all\|<prefixes>` ([ADR-0042](adr/0042-key-grants-and-subnet-sources.md)) |
| `nimbus authkeys list` / `revoke <id>` | List or revoke auth keys | `--json` |
| `nimbus acl` / `acl set <file>` / `acl clear` | Show, replace or remove the access rules; without rules every node reaches everything ([example](acl.example.yaml), [ADR-0038](adr/0038-access-rules.md)) | `--json` |
| `nimbus acl test <from> <to> [<port>]` | Explain whether a node may reach a node, an address or `exit[:<node>]`, e.g. on `tcp:22`; exits 1 if not | |
| `nimbus backup <file>` | Copy the server database with its keys to a 0600 file, also while the server runs; on the server host ([ADR-0039](adr/0039-backup-and-restore.md)) | `--db`, `--admin-socket`, `--force` |
| `nimbus restore <file>` | Replace the server database with a backup, keeping the old one; the server must be stopped | `--db` |
| `nimbus server-keys` / `server-keys rotate` | Show the server's keys, or replace its X25519 key, its self-signed TLS key or both; old keys stay valid for the grace period ([ADR-0036](adr/0036-server-key-rotation.md)) | `--x25519`, `--tls`, `--grace` (168h, 0 = at once) |
| `nimbus version` | Print the version, commit, UTC build time and platform | |

Global flags: `--config`, `--log-level` (debug, info, warn, error) and `--log-format` (text, json).

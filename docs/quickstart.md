# Quick start

This guide sets up a coordination server and joins nodes to it. You need Linux or macOS on the nodes and root on each of them. Background on the ideas is in [background](background.md).

**1. Set up the coordination server** on a host every node can reach ([ADR-0040](adr/0040-server-init.md)):

```sh
sudo nimbus server init
```

It asks for the URL nodes use to reach the server, suggesting this host's DNS name if it has one that resolves to its address, or else the address ([ADR-0074](adr/0074-server-url-with-a-name.md)). It writes `/etc/nimbus/server.yaml`, and installs and starts the `nimbus-server` service (systemd or launchd). It checks that the server answers on TCP 8443 and UDP 3478, and says how to open them in ufw or firewalld, or what to forward if the URL is a router's address. It creates no join code; step 2 does ([ADR-0078](adr/0078-server-init-makes-no-join-code.md)). Give it the flags of `nimbus server run` to change the defaults, such as `--url=https://coord.example.com:8443`, `--cidr6=fd7a:1b2c:3d4e::/64` or `--acme-domain=coord.example.com`. Run `server init` only once. The installed service starts automatically at boot.

**The server host as a node.** The server only coordinates: it has no address in the mesh and is not listed among the nodes. To reach the host through the mesh, or to use it as exit node, `server init` asks whether to join it too, or takes `--join-self` (with `--join-self-exit` it is also offered and approved as exit node). It then installs the agent as the `nimbus` service next to `nimbus-server`, as `sudo nimbus service install` would ([ADR-0077](adr/0077-server-host-joins-the-mesh.md)).

**Manual starts.** If you used `sudo nimbus server init --no-service`, for example in a container, run this command on the first and all subsequent starts to reuse the saved configuration:

```sh
nimbus server run --config /etc/nimbus/server.yaml
```

This runs the server in the foreground. Leave it running and use another terminal for step 2.

The server creates a self-signed certificate on first start and keeps it. Nodes trust it through the fingerprint in their join code, so no CA is needed ([ADR-0020](adr/0020-join-codes-and-automatic-tls.md)). For a public certificate use `--acme-domain=coord.example.com` (Let's Encrypt; port 443 must reach the server) or `--tls-cert`/`--tls-key`.

To change a setting later, edit `/etc/nimbus/server.yaml` and restart the service (`sudo systemctl restart nimbus-server`, or `sudo launchctl kickstart -k system/com.github.keans.nimbus-server` on macOS). `sudo nimbus server uninstall` removes the service and keeps the database and the file.

**2. Create a join code** on the same host for each machine, or one reusable code for several. Each contains the server URL, the certificate fingerprint and a new auth key, and is printed only once ([ADR-0017](adr/0017-managed-auth-keys.md)):

```sh
nimbus authkeys create                          # single-use, valid for 24h
nimbus authkeys create --reusable --expires 1h  # for provisioning several nodes
```

**3. Join each node** with that one command:

```sh
sudo nimbus service install --join=nj1-…    # join, then run as a service (systemd/launchd), also after reboots
# or, in the foreground:
sudo nimbus up --join=nj1-…
```

On a machine without nimbus, paste the line `authkeys create` prints below the code instead. It downloads nimbus from the server, checks it against the pinned key and its checksum, installs it to `/usr/local/bin` and runs `service install` ([ADR-0044](adr/0044-install-from-the-server.md)):

```sh
curl -fsS -k --pinnedpubkey sha256//… https://coord.example.com:8443/install.sh | sudo sh -s -- --join=nj1-…
```

Flags after the code go to `nimbus`, e.g. `--hostname=web1`; `--no-service` runs the agent in the foreground. For a reusable key the line has no code, and the script asks for it. The server offers its own binary; for other platforms, build them with `make dist` and start the server with `--downloads bin/dist`.

`authkeys create` also prints a join link, `nimbus://join?code=nj1-…`, for the Nimbus apps; with `--qr` it draws the link as a QR code for a phone to scan. `--join` takes the link as well as the code ([ADR-0052](adr/0052-join-links-and-qr-codes.md)).

The agent remembers its settings in `/var/lib/nimbus/settings.json` ([ADR-0021](adr/0021-agent-lifecycle.md)), so later starts are just `sudo nimbus up`. Add `--endpoint=203.0.113.7:51820` if peers should use a different address. A reusable join code on the command line is visible to other users; `--join-file` reads it from a 0600 file instead.

For a throwaway test you can run the server with `--insecure-http` (and `--url=http://…`), with `--insecure-http` on the nodes too. Credentials then cross the network unencrypted.

If a node does not come up, run `sudo nimbus doctor` on it. Before the first join, use `nimbus doctor --join=nj1-…`. It checks the TUN device, the server's name, TCP port, certificate pin and UDP port, the clock, and the running agent, and says what to do about each problem ([ADR-0041](adr/0041-doctor.md)).

**4. Check and use the mesh:**

```sh
sudo nimbus status
# node      laptop (3f9c0a1e5b7d2c44)
# address   100.80.0.3 in 100.80.0.0/16 on utun5
# ...
# PEER    ADDRESS     ENDPOINT             HANDSHAKE  RX      TX
# server1 100.80.0.2  192.168.1.20:51820   4s ago     1.2 KiB 1.4 KiB

ping 100.80.0.2
ping server1.nimbus.internal   # node names resolve too, also bare: ping server1
```

To run `nimbus status` without sudo, start the agent with `--status-group=<group>` (on macOS, `staff` covers every normal user). Members of that group can then read, but not stop, the agent ([ADR-0022](adr/0022-usability-fixes.md)).

Stop the agent with `sudo nimbus down` (or Ctrl-C). The interface and routes are removed. `sudo nimbus service uninstall` removes the service; the node stays registered.

**5. Administer nodes** on the server host, as the server's user or root, or as root on an admin node (see below):

```sh
nimbus nodes                          # list nodes
nimbus nodes remove laptop            # forget a node; it may rejoin
nimbus nodes remove laptop --revoke   # ban its key (and its reusable auth key): the agent stops, the machine cannot rejoin
                                      # until you give it a new join code: sudo nimbus service install --join=<code>
nimbus nodes exit homeserver on|off   # approve an exit node, or withdraw the approval
nimbus nodes routes homeserver all    # approve the subnets it offers ('none' withdraws)
nimbus authkeys list                  # uses, expiry and last user of every auth key
nimbus authkeys revoke <id>
```

**Admin nodes.** To administer from your laptop instead of the server host, make it an admin node, on the server host ([ADR-0037](adr/0037-remote-admin.md)):

```sh
nimbus nodes admin laptop on          # on the server host
sudo nimbus authkeys create           # then on the laptop: goes through its agent to the server
```

Root on an admin node can do everything but make other admins, so choose machines that are as well protected as the server host.

**Access rules.** By default every node reaches every other node. To restrict that, tag the nodes and set a policy ([example](acl.example.yaml), [ADR-0038](adr/0038-access-rules.md)):

```sh
nimbus nodes tags laptop admin
nimbus nodes tags db1 db
nimbus acl set acl.yaml                 # anything not allowed is refused
nimbus acl test laptop db1 tcp:5432     # explains which rule allows it
nimbus acl clear                        # back to everything allowed
```

`nimbus status` on a node shows how many rules it applies and how many packets it refused. To cover new nodes from the start, give the auth key their tags and roles: `nimbus authkeys create --tag web` or, for subnet routers, `--tag router --approve-routes 10.0.0.0/8`. A prefix in a rule's `from` lets hosts behind a subnet router start connections into the mesh ([ADR-0042](adr/0042-key-grants-and-subnet-sources.md)).

**Backups.** The server database holds the nodes, the auth keys, the access rules and the server's keys; without it every node must join again. Back it up regularly, and after each key rotation ([ADR-0039](adr/0039-backup-and-restore.md)):

```sh
nimbus backup /root/nimbus-$(date +%F).db     # also while the server runs; the file is 0600
# to restore: stop the server, then
nimbus restore /root/nimbus-2026-12-30.db     # keeps the old database as server.db.before-restore-…
```

Nodes that joined or rotated their key after the backup must join again with a new join code. To replace a lost server host from these backups, see [availability.md](availability.md).

**Rotating keys.** A node moves to a new WireGuard key with `sudo nimbus rotate-key`; it keeps its name and addresses ([ADR-0035](adr/0035-node-key-rotation.md)). The server's keys rotate with `nimbus server-keys rotate --x25519 --tls`. Agents follow the new X25519 key at once. They learn the new certificate pin during the grace period (`--grace`, a week by default), after which the server switches. A node that was offline for the whole week must join again ([ADR-0036](adr/0036-server-key-rotation.md)).

**Names.** Every node resolves the others as `<hostname>.nimbus.internal` ([ADR-0031](adr/0031-name-resolution.md)). The agent runs a small DNS server on its overlay address and registers it with systemd-resolved on Linux, or with the system configuration on macOS ([ADR-0032](adr/0032-macos-dns-dynamic-store.md)); both make bare names like `ssh server1` work. On Linux without systemd-resolved it writes the names into `/etc/hosts`. Choose another domain with `nimbus server --dns-domain=…`, or turn names off with `--dns-domain=` on the server, or `--no-dns` on a node. `nimbus status` shows which method a node uses. Reverse lookups of overlay addresses work as well, so tools show names instead of numbers. While a node uses an exit node, other names are resolved by the exit node too: on Linux with systemd-resolved, all of the node's DNS goes through it ([ADR-0034](adr/0034-dns-through-exit-node.md)).

**Exit nodes.** A node can send its internet traffic through another node, for example from a café's Wi-Fi through a server at home ([ADR-0030](adr/0030-exit-nodes.md)). The exit node must run Linux or macOS and offer itself, and the administrator must approve it:

```sh
sudo nimbus up --advertise-exit         # on the exit node (remembered)
nimbus nodes exit homeserver on         # on the server host
sudo nimbus exit-node                   # on a client: list exit nodes
sudo nimbus exit-node homeserver        # use it (remembered); 'off' to stop
```

Traffic to the mesh, the local network, the server and peers stays on its usual path. If the exit node goes offline or loses its approval, traffic goes out directly again. The exit node forwards only to the internet, not into its own local network, and forwards IPv6 only if its host already forwards IPv6.

**Subnet routes.** Hosts that cannot run Nimbus, such as a printer or a NAS, are reachable through a Linux or macOS node on their network ([ADR-0033](adr/0033-subnet-routes.md)):

```sh
sudo nimbus up --advertise-routes=192.168.1.0/24   # on the router node (remembered; 'none' to stop)
nimbus nodes routes homeserver                     # on the server host: what it offers
nimbus nodes routes homeserver all                 # approve; or list prefixes, or 'none'
```

Every node then reaches `192.168.1.0/24` through it, except nodes on that network themselves. Hosts in the subnet see the router's address as the source.

**IPv6.** To give nodes IPv6 overlay addresses as well, start the server with `--cidr6` and your own random unique local prefix, for example `--cidr6=fd7a:1b2c:3d4e::/64` ([ADR-0029](adr/0029-ipv6-overlay.md)). A node with IPv4 address `100.80.0.5` then also gets `fd7a:1b2c:3d4e::5`. It is optional: without the flag the overlay stays IPv4-only.

**Endpoints and NAT.** Peers connect to a node at its *endpoint*, an IP address and UDP port. Nodes discover their public endpoint themselves: the server answers STUN requests on UDP port 3478 (`--stun-listen`), so make sure that port is reachable too. Nodes behind the same router use each other's local addresses; nodes behind different routers connect by hole punching ([ADR-0026](adr/0026-nat-traversal.md), and the [background](background.md) page explains how).

Nodes that still cannot reach each other, for example behind a symmetric NAT, fall back to a relay on the server's same UDP port ([ADR-0027](adr/0027-relay.md)); `nimbus status` marks such peers. To avoid the relay, or if the server's UDP port is blocked, the server accepts an endpoint only if it is the address the node connects from, or inside a range allowed with `--endpoint-allow` ([ADR-0015](adr/0015-endpoint-policy.md), [ADR-0018](adr/0018-endpoint-allowlist.md)). If a node is rejected, the error says why and what to pass ([ADR-0022](adr/0022-usability-fixes.md)):

- **All nodes share the private network** (for example 192.168.1.0/24) and the server is outside it. Allow that network on the server: `nimbus server --endpoint-allow=192.168.1.0/24`.
- **The node is reachable from outside**: forward its WireGuard UDP port on the router and start it with `--endpoint=<public IP>:51820`.

Two nodes behind the same router should use different `--listen-port`s.

Behind a reverse proxy, also pass `--trusted-proxy=<proxy CIDR>` to the server ([ADR-0016](adr/0016-trusted-proxies.md)).

# Testing

```sh
make check   # gofmt check, go vet (host, linux, darwin) + go test -race
make e2e     # Docker end-to-end test (needs jq)
swift test   # the Swift package (NimbusAPI, NimbusTunnelKit), after make apple-lib
```

## End-to-end test

The e2e test (`test/e2e/run.sh`) builds a Linux image and starts the mesh with Docker Compose: a server and one node on a public network, two nodes behind one NAT router, one node behind another, and one behind a symmetric NAT, plus a host only the exit node can reach ([topology](../test/e2e/compose.yaml)). It:

1. checks that every node pings every other node's overlay IP;
2. checks the NAT cases: two nodes behind one router use their local endpoints, nodes behind two different routers connect by hole punching, and the node behind the symmetric NAT uses the relay for NATed peers only; with UDP to the server blocked, that node relays over HTTPS, and returns to UDP once it is unblocked;
3. runs `nimbus doctor` on a NATed node and on the relayed one, and with a wrong pin; resolves node names, full and bare, through `/etc/hosts` and asks the agents' DNS servers for A, AAAA and PTR records, locally and over the mesh;
4. checks the exit node: it cannot be chosen before the administrator approves it; once chosen, a host only it can reach answers, while the mesh and the relay keep working, and a rewritten `/etc/resolv.conf` is taken over again; after the approval is withdrawn, the node's kill switch (`--exit-node-required`) keeps internet traffic in the tunnel while the mesh and the server stay reachable, until the exit node is approved again; with no exit node chosen, traffic goes out directly again;
   then two subnet routers: unapproved routes are not used, approved ones reach the routers' LANs, a client on a routed LAN keeps it local, and a withdrawn approval stops the route;
   then remote admin: a node runs `nimbus nodes` and `nimbus authkeys create` once it is an admin node, but cannot make others admins; then key rotation: the server's X25519 key changes at once and the agents follow, and a node rotates its key and is still reached directly and through the relay;
   then access rules, set from the admin node: nodes see only the peers they may reach or be reached by, pings and TCP ports are allowed or refused per rule and tag, and clearing the rules reopens the mesh;
5. moves a running node to another address and checks that every peer follows;
6. checks that a non-root user in `--status-group` can run `nimbus status` but not `nimbus down`;
7. stops one node and waits for the others to drop it;
8. revokes another node with `nimbus nodes remove --revoke` and checks that its agent stops and its peer disappears;
9. checks that the revoked machine cannot rejoin with a fresh WireGuard key, because its reusable auth key was revoked too, and that it rejoins with one command and a new join code;
10. rotates the server's TLS key with a short grace period: the agents learn and remember the new pin before the certificate changes; then backs up the running server, changes a node, stops the server and restores the backup: the change is gone, the agents take the restored map at once, and the mesh and the relay keep working; then runs `nimbus server init --no-service` in a fresh container and starts a server from the config file it wrote, and runs a server as `nobody`;
    also: a host on a subnet router's LAN reaches only what a subnet rule allows, a node joining with a granting auth key gets its tags and roles, and a fresh container joins with the pasted install command; then stops the server: direct tunnels keep working, and a node restarted meanwhile comes up from its last map and registers when the server is back;
11. stops a node with `nimbus down` and recreates its container without a join code: it must come back from its remembered settings and the pin it learned, without a usable auth key.

The server runs with its self-signed certificate; the test creates a join code with `nimbus authkeys create`. Container logs are written to `test/e2e/e2e.log`.

Every run uses the Docker Compose project `nimbus-e2e`, so only one run at a time can use a Docker host.

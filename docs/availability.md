# Server availability

The coordination server is a single instance ([ADR-0002](adr/0002-coordination-server.md)). It carries no traffic between nodes that reach each other directly, so an outage stops changes to the mesh rather than the mesh itself ([ADR-0045](adr/0045-server-availability.md)).

## While the server is down

| | |
|---|---|
| Direct tunnels | Keep working, as do exit nodes and subnet routes reached directly. The agents keep the last map: peers, routes, access rules. |
| Names | Keep resolving, from the agents' hosts entries and DNS servers. |
| Relayed pairs | Lose their connection: the server is the relay ([ADR-0027](adr/0027-relay.md)). Agents move them back to their direct endpoints, which works where the NATs allow it; pairs behind symmetric NATs have no other path. No peer is moved onto the relay during the outage. |
| A node that restarts | Comes up from its last map (`network.json` in the state directory) and registers once the server answers. A node that has never reached the server cannot start. |
| A node that moves | Peers it can reach directly follow it, through WireGuard's own roaming. Peers that would need its new address from the server do not ([ADR-0028](adr/0028-roaming.md)). |
| New nodes, admin commands | Nothing can join. No node can be removed, approved or tagged, and no access rule can change. Remote admin goes through the server too ([ADR-0037](adr/0037-remote-admin.md)). |
| Key rotation | Neither nodes nor the server can rotate keys. A rotation's grace period runs on the server's clock, so it may end while agents cannot learn the new key ([ADR-0036](adr/0036-server-key-rotation.md)). |
| Revocations made before the outage | Hold: peers that got the map drop the node, and the node cannot rejoin. |

When the server is back, it treats every node as online and sends each its current map within one poll. Agents that started from their last map register again first.

## A standby server

There is no live replica: the database is one bbolt file with one writer ([ADR-0007](adr/0007-server-storage-bbolt.md)). A cold standby built from backups covers the loss of the server host:

1. **Name the server by DNS.** Agents and join codes use the URL (`--url`). Use a name whose address you can move to the standby, or a floating IP. A bare IP address works only if the standby can take it over.
2. **Back up regularly** on the primary, and after each key rotation, and copy the file to the standby host ([ADR-0039](adr/0039-backup-and-restore.md)):

   ```sh
   nimbus backup /var/backups/nimbus/server.db && scp /var/backups/nimbus/server.db standby:/var/backups/nimbus/
   ```

   For example as a systemd timer or a cron job every hour. The backup holds the server's X25519 key and its self-signed TLS key, so the standby presents the same certificate pin, and agents trust it without joining again.
3. **Prepare the standby** with the same configuration (`/etc/nimbus/server.yaml`, the same `--url`), and the TLS files if you use `--tls-cert`. With `--acme-domain` the standby gets its own certificate once the name points to it. Install the service but leave it stopped: `sudo nimbus server init --url=<same url>`, then `sudo systemctl disable --now nimbus-server`.
4. **Fail over:**
   - Make sure the primary is stopped: two servers for one mesh hand out conflicting maps.
   - Restore the latest backup on the standby (`sudo nimbus restore /var/backups/nimbus/server.db`) and start the service.
   - Point the name or IP at the standby. Agents reach it at their next poll, and take its map at once, because the restore raises the map version.

What the standby does not know:

- Nodes that joined after the last backup, or rotated their key after it, are unknown. They stop and say how to rejoin ([ADR-0043](adr/0043-rejoin-with-one-command.md)).
- Removals, revocations, approvals, tags and access-rule changes made after the backup are lost. Check them after a failover.
- Single-use auth keys spent after the backup are valid again. Revoke the ones you handed out since (`nimbus authkeys list`).

The more often you back up, the less of this there is. A server whose host survives needs none of it: restart it, and agents carry on.

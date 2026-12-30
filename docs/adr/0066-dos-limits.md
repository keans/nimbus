# 0066. Limits against denial of service

- Status: accepted, amended by [0067](0067-hardening-after-review.md)
- Date: 2026-12-30
- Amends: [0012](0012-control-plane-transport-hardening.md), [0027](0027-relay.md), [0063](0063-relay-over-https.md)

## Context

ADR-0012 bounds how long a request may take, how large it may be and how many connections are open in all (`--max-conns`), and throttles failed registrations per address. Some cheap ways to exhaust the server remained:

- **One address could hold every connection.** `--max-conns` is shared by all clients, so a single host opening 4096 idle TLS connections locked out every node.
- **Unknown node tokens were free.** A map poll with a wrong token got `401` at once, as often as the client liked. Guessing a 32-byte token is hopeless, but the flood itself was not slowed down, unlike failed registrations and remote admin requests.
- **Relay streams could idle before their hello.** A stream on the HTTPS port (ADR-0063) had 75 seconds (`relay.Expiry`) to send its first frame, and a stream without a valid hello cost nothing.
- **A node could use the relay without limit.** A registered node, or someone with its key, could push as much as the server's link carries through the relay, at the cost of every other relayed pair.

## Decision

- **Connections per address.** `--max-conns-per-ip` (`NIMBUS_MAX_CONNS_PER_IP`, default 256, 0 for no limit) caps the connections open at once from one address. The listener closes a connection over the limit right after accepting it, so it gives its slot of `--max-conns` back at once, and logs at most one warning a minute. Addresses in `--trusted-proxy` are exempt, since all clients behind a proxy share its address. An agent needs a few connections (the API, and a relay stream when UDP is blocked), so 256 leaves room for about a hundred nodes behind one NAT address.
- **Unknown tokens are failed attempts.** A map poll with an unknown token drains the same per-address bucket as a failed registration (10 at once, then one every 6 seconds), and over it the server answers `429`. Registration, remote admin and map polls share the bucket, so a client that guesses one cannot keep guessing another. Agents back off on `401` and `429` already.
- **Relay streams.** The first frame of a stream must come within 20 seconds; agents send their hello as soon as the stream is up. A stream that does not start with a hello the relay accepts counts as a failed attempt for its address, and a stream is refused with `429` while the address is over the limit.
- **Relay bandwidth per node.** `--relay-mbps` (`NIMBUS_RELAY_MBPS`, default 0 for no limit) caps the WireGuard bytes each node may send through the relay, over UDP and streams alike. Each node has a token bucket that holds a second's worth, and at least one full frame. Packets over it are dropped, as on a full link, so WireGuard and TCP inside the tunnel slow down. A new hello does not refill the bucket. The drops count as `nimbus_server_relay_dropped_packets_total` and on their own as `nimbus_server_relay_limited_packets_total`.

## Consequences

- An office with more than about a hundred nodes behind one public address needs a higher `--max-conns-per-ip`. Once over it, new connections from that address fail until others close.
- After a restore from an old backup, nodes behind one address whose tokens are gone use up the bucket together, and get `429` until it refills. They re-register with their keys as before, only more slowly.
- A stream that ends drops the node's relay state, its bucket included, so reconnecting gains at most one second's worth, at the cost of a new TLS connection.
- The relay limit is the same for every node, and the default is off. Limits per node or tag, and a total for the relay, are not offered.
- Floods that fill the network link, or the UDP port with STUN requests, still have to be stopped in front of the server, by a firewall or the hosting provider. STUN answers are no larger than the requests, so the server cannot be used to amplify traffic.
- The e2e test runs with the defaults, so it checks that they do not get in the way of ordinary traffic. The limits themselves are covered by unit tests.

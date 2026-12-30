# 0067. Closing the gaps a security review found in the limits and the relay

- Status: accepted
- Date: 2026-12-30
- Amends: [0011](0011-registration-proof-of-possession.md), [0026](0026-nat-traversal.md), [0027](0027-relay.md), [0063](0063-relay-over-https.md), [0066](0066-dos-limits.md)

## Context

A review of the limits from ADR-0066 and of the relay found:

- **IPv6 made the per-address limits useless.** A single host usually has a whole /64 to pick source addresses from, so it could guess without throttling and open thousands of connections that each counted as another address.
- **The throttle locked out good nodes.** Map polls and remote admin requests checked the throttle before the token. One client failing behind a shared NAT address got `429` for every node behind it, and registrations of known nodes were refused as well.
- **Relay streams could be held without credentials.** A stream was charged only once its hello failed, up to 20 seconds later. Until then it counted towards the relay's 4096 streams, so a few addresses could fill them.
- **A stuck stream never ended.** When a node stopped reading, the frame writer blocked forever, and the stream waited for it before closing the connection. The goroutine, the connection and its slots leaked.
- **Old hellos could be replayed.** The relay remembered a node's last hello only in its entry, which goes after 75 seconds of silence or when a stream ends. A hello is valid for 5 minutes (`MaxSkew`), so one recorded from the plaintext UDP path could take over the node's relay address in between.
- **The relay waited on the server's lock.** Checking a hello read the server keys under `Server.mu`, which is held during database writes and map builds, while holding the relay's own lock, so relayed packets of every node waited too.
- **Binary downloads were unthrottled,** with a 15-minute write deadline each.
- **The registration proof left out fields the server acts on:** the exit and route offers and the auth key. Only TLS protected them.
- **The STUN client took answers from anyone** who guessed or saw the transaction id, and could be made to advertise a wrong endpoint.
- **ADR-0066 claimed STUN answers are no larger than requests.** They are 1.6 to 2.2 times larger (32 or 44 bytes for 20).

## Decision

- **IPv6 by /64.** The throttle and `--max-conns-per-ip` count an IPv6 client by its /64, an IPv4 one by its address.
- **Credentials first.** Map polls and remote admin requests look up the token first. Only unknown tokens meet the throttle and count against it. Over the limit, registration still accepts a key the server knows, or one a node rotates from. Its proof is checked as always, but it needs no auth key and cannot be guessed.
- **Relay streams are charged up front.** A stream takes a token from its address's budget before the upgrade and gets it back once its hello is accepted, so an address can have only as many streams waiting as it has tokens (10). The relay also holds at most 256 streams that have not said hello yet, which must come within 10 seconds.
- **Writes have a deadline.** Writing one frame to a stream may take 10 seconds; a node that stops reading loses its stream. When a stream ends, the connection is closed before waiting for the writer, so a blocked write cannot keep it open.
- **The relay remembers hellos.** The last accepted hello's timestamp is kept per node for twice `MaxSkew`, apart from the entry, and only newer hellos are accepted. The node's relay byte budget (`--relay-mbps`) lives there too, so reconnecting does not refill it.
- **No server lock on the packet path.** The server publishes its X25519 keys atomically whenever they change, as it does with the members, and the relay reads that copy.
- **Downloads.** Each address may start 10 binary downloads at once, then one a minute; over that the server answers `429` with `Retry-After`.
- **Registration proof v3.** The proof label becomes `nimbus register v3`. It adds the exit offer, the offered routes in sorted order and the SHA-256 of the auth key. The key rotation proof is unchanged.
- **STUN answers from the server only.** The agent accepts an answer only from the address it asked, on WireGuard's socket and on its own.
- **STUN amplification.** The responder stays unthrottled. A limit per source would have to keep state per spoofed address, which costs more than it saves at a factor of about 2.

## Consequences

- Agents and servers from before this change do not understand each other's registrations: the proof changed. There is no released version yet, so both sides are updated together.
- After a server restart the relay knows no hellos, so a hello recorded in the last 5 minutes can be replayed once, until the node's own next hello, at most 25 seconds later, takes its address back.
- An office with more than ten nodes behind one address, all relaying over HTTPS, opens its streams over a few seconds rather than at once.
- Installing more than ten machines from one address takes a minute for each one after the tenth.
- The server still reflects about twice the bytes of each STUN request. Floods against the UDP port have to be stopped in front of the server.

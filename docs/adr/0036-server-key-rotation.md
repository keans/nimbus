# 0036. Server key rotation

- Status: accepted
- Date: 2026-12-30
- Amends: [0011](0011-registration-proof-of-possession.md), [0020](0020-join-codes-and-automatic-tls.md), [0027](0027-relay.md)

## Context

The server has two long-lived keys in its database:

- the **X25519 key**, used for registration proofs (ADR-0011) and relay hellos (ADR-0027);
- the **self-signed TLS key**, whose fingerprint every agent pins (ADR-0020).

Neither key could be changed. A new X25519 key meant failed registrations until each agent refetched it, and a new TLS key meant every node had to join again with a new join code.

## Decision

`nimbus server-keys` shows the keys. `nimbus server-keys rotate --x25519 --tls --grace 168h` replaces one or both. It runs over the admin API, on the server host or an admin node (ADR-0037).

- **X25519.** The new key takes effect at once. The previous key stays valid for registration proofs and relay hellos until the grace period ends, and is then dropped. Every network map now carries the server's current public key (`server_key`), so running agents switch within a second instead of waiting for a refused proof. Agents that were offline still refetch the key after a refused proof, as before.
- **TLS.** A certificate cannot be chosen per client, so the switch is announced in advance:
  - The rotation creates the next key and stores it with the time of the switch, the end of the grace period.
  - Until then, every map carries both fingerprints in `server_pins`.
  - Agents that pin the server accept exactly the announced pins, and save them in `settings.json`, so they also trust the new certificate after a restart.
  - When the grace period ends, the server presents a certificate for the new key on new connections, and announces only its fingerprint.
  - Join codes carry the current fingerprint, so a node that joins during the grace period learns the next one from its first map.
  - `--grace 0` switches at once, also to a key that is already pending, for a key that is known to be compromised. Agents that did not see the announcement must then join again.
  - A server with `--tls-cert` or `--acme-domain` has no pin to rotate, and refuses `--tls`.
- **Restarts.** The previous X25519 key and the pending TLS key are kept in the database, so a restart during the grace period changes nothing. A background check every `--offline-after`/3 ends grace periods that are over.

## Consequences

- An agent accepts new pins from the server it already trusts. A compromised server could make its agents accept a certificate of its choice, but such a server controls the agents' maps already.
- An agent that stays offline for the whole TLS grace period can no longer reach the server after the switch and must join again. The default grace period is a week. X25519 rotation never locks agents out.
- Existing connections keep the old certificate until they close. Only new connections see the switch.
- The e2e test rotates the X25519 key without a grace period while the nodes keep working. It then rotates the TLS key with a short grace period, and restarts a node after the switch with only the pin it saved.

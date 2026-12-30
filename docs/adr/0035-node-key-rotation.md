# 0035. Node key rotation

- Status: accepted
- Date: 2026-12-30
- Amends: [0011](0011-registration-proof-of-possession.md)

## Context

A node's WireGuard key is its identity: the server finds the node by it, and peers accept its packets by it. Until now a node kept its key forever. A node that suspects its key was copied, for example from a backup, could only be removed and join again with a new auth key, and then came back with a new id and a new overlay address.

## Decision

- **Command.** `nimbus rotate-key` (root) asks the running agent, over its root status socket, to move to a new key. If no agent is running, it prepares the new key, and the agent moves to it at its next start.
- **Protocol.** The registration request gets two fields, `rotate_from` (the old public key) and `rotate_proof`. As always, the request carries the new key and its proof of possession (ADR-0011). `rotate_proof` is the same construction with the old key: an HMAC keyed by `SHA-256("nimbus rotate v1" ‖ X25519(old_priv, server_pub))` over the label, the old key, the new key, the server key and the timestamp. Only the holder of both keys can produce the pair, and it cannot be moved to another new key, another server or another time.
- **Server.** The server handles a registration in this order:
  - **Known new key:** an ordinary re-registration. This also covers a rotation whose answer was lost.
  - **Known old key, valid rotation proof:** the node keeps its id, address, hostname, approvals and admin rights under the new key. The timestamp must be newer than the node's last registration, as for every registration. The old key and the node's old token stop working at once.
  - **Unknown old key:** the request is a first registration and needs an auth key.

  An invalid rotation proof is refused. The old key is not added to the revocation list: it no longer belongs to any node, so on its own it only gets a new node in with an auth key, like any other key.
- **Agent.** The new key is written to `private.key.new` (mode 0600) before the request. Once the server accepts it, the file replaces `private.key`, and the device switches to the new key. If the agent fails or crashes at any point, a key the server knows is still on disk: a pending key found at start is registered first, as a rotation or, if the server already has it, as an ordinary registration. Peers learn the new key from their next map. A peer that reached the node through the relay keeps using the relay under the new key, because the node is still behind the same NAT.
- `nimbus nodes list --json` shows `key_rotated_at`.

## Consequences

- A rotation interrupts the node's sessions for as long as its peers take to receive the new map, usually under a second.
- Stealing the old key after a rotation gives nothing but a would-be new node, which still needs an auth key.
- The e2e test rotates a node's key while it runs and checks that it keeps id and address and is reached directly and through the relay.

# 0011. Registration requires proof of key possession

- Status: accepted, amended by [0035](0035-node-key-rotation.md), [0036](0036-server-key-rotation.md), [0067](0067-hardening-after-review.md)
- Date: 2026-12-29
- Amends: [0005](0005-control-protocol.md), [0008](0008-authentication.md)

## Context

Under [0008](0008-authentication.md) the server trusted any public key presented together with a valid auth key. Anyone holding the auth key could therefore register *another node's* public key and:

- redirect every peer to an endpoint of their choice, cutting the victim off;
- obtain a fresh node token for the victim, which logs the victim out;
- claim a key before its owner joins.

They could not decrypt traffic, because that needs the private key. WireGuard keys are X25519, a key-agreement scheme that cannot sign.

## Decision

The node proves it holds its private key with a MAC keyed by an X25519 shared secret. The code is in `internal/regauth`.

1. **Server key.** The server keeps a static X25519 key in its database and publishes the public half at `GET /api/v1/server-key`.
2. **Signing.** The node computes `X25519(node_priv, server_pub)` and derives `k = SHA-256("nimbus register v1" ‖ shared)`. It sends `proof = HMAC-SHA256(k, …)` over these length-prefixed fields:
   - label
   - public key
   - hostname
   - endpoint
   - server public key
   - `timestamp` (unix ms)
3. **Verification.** The server computes the same secret as `X25519(server_priv, node_pub)` and checks the MAC in constant time.
4. **Freshness.**
   - The timestamp must be within ±5 minutes of server time.
   - For a key the server already knows, the timestamp must be strictly greater than the last accepted one, which is stored per node as `last_register`.
   - Together these stop replay.

Because the server's public key is part of the MAC, a proof made for one server cannot be relayed to another.

## Consequences

- Only the holder of a private key can register or update that key. Endpoint hijacking and token theft by other members are no longer possible.
- Node clocks must be within 5 minutes of the server's clock.
- Losing the server database also loses the server key. Nodes then simply register again, because they fetch the key on every registration.
- This is a custom construction built from standard primitives. It should be reviewed again if the protocol is extended.

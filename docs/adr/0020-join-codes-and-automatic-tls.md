# 0020. Join codes and automatic TLS

- Status: accepted, amended by [0036](0036-server-key-rotation.md)
- Date: 2026-12-29
- Amends: [0012](0012-control-plane-transport-hardening.md)

## Context

Joining a node took several separate pieces of information: the server URL, an auth key in a 0600 file, and a TLS certificate that the node trusts. ADR-0012 made the server refuse to start without `--tls-cert`/`--tls-key`, so even a small private mesh needed a certificate first. A private CA or a self-signed certificate then had to be installed on every node, and `--insecure-http` was the tempting shortcut.

## Decision

- **Join code.** `nimbus authkeys create` prints one string, `nj1-` followed by unpadded base64url of `{"s": server URL, "f": certificate fingerprint, "k": auth key}`. `nimbus up --join <code>` (or `--join-file`, or `NIMBUS_JOIN`) replaces `--server`, `--server-fingerprint` and `--auth-key`, and may not be combined with them. A code is as secret as the auth key inside it.
- **Public URL.** The server does not know how nodes reach it. `nimbus server --url` sets it. Without `--url` (and without ACME) `authkeys create` prints the bare auth key as before, and the server logs a warning at startup. `-q` prints the join code if there is one, otherwise the key.
- **TLS modes.** Exactly one of these applies:
  - **Self-signed (the default).** On first start the server creates an ECDSA P-256 key and stores it in the bbolt meta bucket next to the WireGuard server key. On every start it issues itself a new certificate for that key, valid for ten years. The fingerprint is the hex SHA-256 of the certificate's SubjectPublicKeyInfo. It goes into join codes and into the startup log.
  - **`--tls-cert`/`--tls-key`.** As before. Agents verify against the system CAs and nothing is pinned, because CA certificates are usually renewed with new keys.
  - **`--acme-domain` (plus optional `--acme-email`).** The certificate comes from Let's Encrypt via `x/crypto/acme/autocert` with the TLS-ALPN-01 challenge, so port 443 of the domain must reach `--listen`. The cache lives in `acme/` next to the database. `--url` defaults to `https://<first domain>`.
  - **`--insecure-http`.** As before.
- **Pinning on the agent.** With a fingerprint (from the join code or `--server-fingerprint`) the agent accepts exactly the server whose leaf certificate has that SubjectPublicKeyInfo. Names, CAs and dates are not checked: the pin replaces them. Without a fingerprint, normal verification applies. A fingerprint requires an `https://` URL. Plain HTTP still needs `--insecure` on the agent even when it comes from a join code.

## Consequences

- A server starts with TLS and no flags, and a node joins with one code. The certificate is trusted because it came in the same code as the auth key from the administrator, not because of a CA.
- The fingerprint pins the key, not the certificate, so restarts and reissues keep it stable. Losing the database loses the TLS key, and agents with the old pin must join again. This is the same as for the WireGuard server key (see the backup item in TODO.md).
- Rotating the self-signed key is not supported yet. It needs the same grace period as server key rotation.
- ACME cannot be tested in the e2e test. The test uses the self-signed default and join codes instead of `--insecure-http`.
- Join codes on the command line are visible in `ps`, like `--auth-key`. Single-use keys are spent by the join. For reusable keys, `--join-file` and `NIMBUS_JOIN` avoid this.

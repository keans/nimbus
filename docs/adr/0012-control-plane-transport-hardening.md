# 0012. Control-plane transport hardening

- Status: accepted, amended by [0016](0016-trusted-proxies.md), [0017](0017-managed-auth-keys.md), [0020](0020-join-codes-and-automatic-tls.md), [0022](0022-usability-fixes.md), [0066](0066-dos-limits.md)
- Date: 2026-12-29
- Amends: [0008](0008-authentication.md)

## Context

A security review of v1 found:

- **Plain HTTP was allowed with only a warning.** The auth key and node tokens could be sniffed, and an attacker in the path could change the network settings nodes receive.
- **The auth key was a command-line argument,** which is visible in `ps` and shell history. Its length was not checked, and failed registrations were not rate-limited.
- **The HTTP server had only a header timeout,** so slow clients could hold connections open indefinitely.
- **The client followed redirects,** which re-sends a POST body containing the auth key to the new location.
- **The client read response bodies without a size limit.**

## Decision

- **TLS by default.**
  - `nimbus server` refuses to start without `--tls-cert`/`--tls-key` unless `--insecure-http` is given.
  - `nimbus up` refuses `http://` URLs unless `--insecure` is given.
  - Both log a warning whenever they run insecure.
- **Auth keys.**
  - Keys must be at least 16 characters long.
  - `--auth-key-file` is available on both server (one key per line, `#` starts a comment) and agent, and is preferred. Key files must have mode 0600.
  - The server compares SHA-256 digests in constant time, so the key length does not leak either.
- **Rate limiting.** Failed registrations drain a per-source-IP token bucket: a burst of 10, then one attempt every 6 seconds. Over the limit the server answers `429`. Successful registrations do not consume tokens.
- **Server limits.**
  - Timeouts: read-header 10s, read 30s, write = poll timeout + 30s, idle 2m.
  - Maximum header size: 32 KiB.
  - `--max-conns` (default 4096) caps concurrent connections.
  - Registration bodies are limited to 16 KiB.
- **Client.** It never follows redirects and reads at most 4 MiB of any response.

## Consequences

- A production setup needs a certificate.
- The e2e test runs with `--insecure-http`/`--insecure` inside an isolated Docker network.
- Rate limiting uses the TCP peer address. Behind a reverse proxy all clients share one bucket. Trusting forwarding headers is deliberately not supported.

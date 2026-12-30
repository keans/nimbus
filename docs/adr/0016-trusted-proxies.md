# 0016. Client address behind trusted reverse proxies

- Status: accepted
- Date: 2026-12-29
- Amends: [0012](0012-control-plane-transport-hardening.md)

## Context

The registration rate limit ([0012](0012-control-plane-transport-hardening.md)) and the endpoint policy ([0015](0015-endpoint-policy.md)) both depend on the client's IP address. Behind a reverse proxy the server only sees the proxy's address, so all clients would share one rate-limit bucket and fail the `source` endpoint policy. Trusting `X-Forwarded-For` blindly would let any client choose its own address.

## Decision

- `--trusted-proxy` takes CIDRs or single IPs. It is repeatable and empty by default.
- `X-Forwarded-For` is honoured **only** when the direct TCP peer is inside one of those ranges.
- The header, including repeated header lines, is read **from the right**. Trusted hops are skipped, and the first untrusted address is the client. Entries a client prepends itself are never reached.
- If an entry is malformed, the request is attributed to the last trusted hop instead of guessing.
- The resulting address is used for rate limiting, for the endpoint policy and in logs.
- When TLS ends at the proxy, run the server with `--insecure-http` and listen on a loopback or private address only.

## Consequences

- Behind a proxy, clients get their own rate-limit buckets, and the `source` endpoint policy works.
- A misconfigured `--trusted-proxy`, for example one covering client networks, lets those clients spoof their address. The default trusts nobody.

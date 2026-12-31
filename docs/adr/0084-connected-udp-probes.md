# 0084. STUN probes from connected sockets, which a sandbox allows

- Status: accepted
- Date: 2026-12-31

## Context

Two STUN probes bound an unconnected UDP socket with `ListenPacket(":0")`:
- the doctor's "server udp" check;
- `nimbus join`'s discovery, which has no WireGuard socket yet (ADR-0026).

In the sandboxed macOS app, which runs the doctor from Troubleshooting, binding a socket is a server's right, which the app does not have and should not ask for. The check failed with "listen udp4 :0: bind: operation not permitted" and reported UDP as broken when it was not.

## Decision

`stun.Dial` returns a UDP socket connected to the STUN server, wrapped so `stun.Query` can use it. Sending from a connected socket is a client's right. Both probes use it. The doctor reads the local address from that socket, which replaces a second socket opened only to learn it.

## Consequences

- The check works in the sandboxed app, with the client entitlement alone.
- A connected socket receives only from the server it is connected to. `Query` already ignored anyone else's answers (ADR-0067), so this changes nothing there.

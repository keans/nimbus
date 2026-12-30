# 0048. Typed start options and errors for the Network Extension

- Status: accepted, amended by [0060](0060-robust-tunnel-provider.md)
- Date: 2026-12-30

## Context

With [ADR-0047](0047-network-extension.md) the app and its extension agree on
the tunnel's start options and errors only through strings: the option keys
(`join_code`, `hostname`, …) are typed in both, and every start failure is
one `NSError` code with the core's message. An app that wants to show its
join form when the node has not joined yet has to match the English text of
the error, and a renamed key is silently ignored by the extension.

Under Swift 6 the documented `startTunnel(options:) async throws` override
also does not compile when it passes the non-Sendable options dictionary on
to `NimbusTunnel.start`.

## Decision

We will type both in `NimbusAPI`, which the app and the extension both import:

- `StartOptions` holds the start options. The app passes its
  `providerOptions` to `startVPNTunnel(options:)`; the extension reads them
  back with `StartOptions(providerOptions:)` and passes the Sendable value to
  `NimbusTunnel.start(options:)`, which builds the core's JSON from it. The
  override is declared `nonisolated(nonsending)`, so the dictionary never
  leaves the caller's context.
- `TunnelError` (domain `nimbus`) is what the extension throws: code 1, the
  start failed; 2, the core stopped by itself (revoked, removed); 3, the
  node has not joined and needs a join code. `TunnelError.code(of:)` finds it
  in the error from `fetchLastDisconnectError`, also when the system wraps
  it as an underlying error.
- In the core, `embed.ErrNotJoined` is the error for a start without a join
  code or remembered server. `nimbus_start` takes an `int *code` and stores
  `NIMBUS_START_NOT_JOINED` (3) for it, else `NIMBUS_START_FAILED` (1), next to
  the message; the codes are defined in `nimbus_callbacks.h` and are
  `TunnelError`'s.

## Consequences

- The app tells "needs a join code" from other failures by code, so the
  core's messages can change freely.
- `nimbus_start` has a new parameter and `NimbusTunnel.optionKeys` and
  `optionsJSON` are gone: apps pinned to an older version must update their
  extension's `startTunnel` with the new version, as shown in the README.
- New failure kinds get a code in the header and in `TunnelError.Code`; a
  test checks that the two agree.

# 0060. Robust calls between the app, the extension and the system

- Status: accepted
- Date: 2026-12-30
- Amends: [0047](0047-network-extension.md), [0048](0048-typed-tunnel-start.md), [0050](0050-several-networks-in-one-extension.md)

## Context

`NimbusTunnel`, which runs the core in the packet tunnel provider ([ADR-0047](0047-network-extension.md)), trusted three things it does not control:

- It turned each app message into a C string with a forced unwrap, so a message that was not UTF-8 crashed the extension.
- It waited for `setTunnelNetworkSettings` to call back without a limit. A callback that never came blocked the core's goroutine for good, and with it the core's start or map update.
- It ignored every error when it deleted the state of networks the app removed ([ADR-0050](0050-several-networks-in-one-extension.md)). A network whose deletion failed kept its key on disk, and nobody was told.

## Decision

- **App messages.** A message that is not valid UTF-8, or holds a NUL byte (which would cut it short as a C string), gets `{"status":400,...}` in the local API's response format ([ADR-0046](0046-local-api.md)) and does not reach the core. The extension keeps serving the next message.
- **Network settings.** `apply` waits at most 10 seconds for the system's callback. On a timeout, it logs the timeout and reports failure to the core, like refused settings. Only the first call of the callback counts. A call after the timeout, or a second call, is ignored, behind a lock, so it cannot race with the waiter.
- **Forgotten networks.** Every network in `StartOptions.forget` is tried. One that has no state is nothing to delete. If any state could not be deleted, the start fails with a new `TunnelError` code, `.forgetFailed` (4), naming each network and the reason ([ADR-0048](0048-typed-tunnel-start.md)). The tunnel does not start, so the app learns of it while it can still act: it can tell the user, retry, or start again with that network left out of `forget`.

## Consequences

- An app sending a broken message gets an error back instead of losing the tunnel.
- A system that does not answer delays the core by 10 seconds instead of blocking it.
- A start can now fail because of an old network's state. Apps should handle `.forgetFailed` like the other start errors.
- The three cases are unit-tested in `NimbusTunnelKitTests`, with the system's callback replaced by closures: on time, failing, never, late and twice.

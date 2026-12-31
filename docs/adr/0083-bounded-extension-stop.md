# 0083. A stop every waiter sees, and at most 2 seconds of it

- Status: accepted
- Date: 2026-12-31
- Amends: [0079](0079-extension-stop-leaves-settings-to-the-system.md)

## Context

On a Mac, switching Nimbus off took about 25 seconds:
- The extension logged "extension stopping" at once.
- The system ended it only some 25 seconds later.
- "extension stopped after …", logged once `nimbus_stop` returns, never appeared.

So the core's stop did not return, and the menu said "Disconnecting…" all that time.

The cause: the agent's end was sent as one value on a channel that two callers read:
- `nimbus_wait`, which the extension runs for the tunnel's whole life to learn of a revocation;
- `Tunnel.Stop`.

`nimbus_wait` nearly always got the value first, and the stop waited until the system killed the process. The embedded tunnel's test had no `nimbus_wait`, so it never showed this.

## Decision

- **Closed, not sent.** The agent's end closes a channel, and its error is kept: `Tunnel.Wait` returns it to any number of callers. `nimbus_wait` and `Stop` both use it. The tunnel test now stops while another caller waits.
- **A bounded wait, as a safety net.** `NimbusTunnel.stop` waits for `nimbus_stop` at most 2 seconds, then returns. It logs how long the stop took, or that the core did not stop in time. The system ends the extension's process once the stop returns, and with it the core and the tunnel, and it removes the tunnel's settings itself (ADR-0079).
- **Requests end with the tunnel.** API requests from the app run with the tunnel's context, so a status long-poll ends with the stop instead of waiting out its 25 seconds.

## Consequences

- Switching off takes about as long as the agent's own shutdown, a few milliseconds in the logs; at most about 2 seconds.
- The 2-second bound stays as a safety net: a core that hangs in its stop is cut short. On a Mac nothing is lost: the agent keeps no state that only a clean stop writes. Its last map and settings are written as they change.

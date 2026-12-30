# 0054. Troubleshooting in the macOS and iOS apps

- Status: accepted
- Date: 2026-12-30

## Context

On Linux and in a terminal, a user who cannot connect runs `nimbus doctor`
([ADR-0041](0041-doctor.md)) and reads the agent's log. In the apps of
[ADR-0047](0047-network-extension.md) neither is at hand: the core logs
only to the system log, from the extension's process, which a sandboxed app
cannot read; the log level is fixed at info; and the doctor's checks live in
the command line's package. When the tunnel does not start, the extension
is gone again before anyone can ask it anything.

## Decision

We will give the apps what the command line has:

- **A log file.** `NimbusTunnel` takes a `LogFile` (in `NimbusAPI`) and
  appends every line of the core, and its own start, stop and failure
  events in the same slog text format. The app keeps the file in an app
  group's container that the app and the extension share, so the app can
  show it, also after a failed start. At 2 MB it moves to `nimbus.log.1`,
  replacing the one before.
- **A debug level.** `StartOptions.debug`, and `debug` in `embed.Options`,
  make the core log at debug level until the next start.
- **The doctor's checks as a package.** They move from `internal/cli` to
  `internal/doctor`, which takes the server, its pins, an optional TUN check
  and an optional source of the agent's status. `nimbus doctor` keeps its
  flags and output.
- **The checks in the app.** `cmd/libnimbus` exports `nimbus_doctor`: the
  server URL, its pins and, if the tunnel runs, the agent's status as JSON
  in, the checks out. The Swift package wraps it as `NimbusDoctor`, which the
  app links, so the checks run in the app's own process. They need no
  tunnel, and the network is the same as the extension's. The TUN check is
  left out there.

What to send for help is the app's choice; it should leave out join codes
and auth keys.

## Consequences

- A user can see why a start failed, check the way to the server and send
  the details to an administrator without a terminal.
- The app links the core library as well as the extension, which makes it
  larger; the alternative, the same checks written again in Swift, would
  drift from `nimbus doctor`.
- The app needs the server's URL and pins without the extension's state: it
  takes them from the join code and keeps the pins current from the
  agent's status (`server_pins`).
- Debug logs can be large and contain the mesh's addresses; they stay on
  the device unless the user sends them.

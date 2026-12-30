# 0021. Agent lifecycle: remembered settings, system service, `nimbus down`

- Status: accepted, amended by [0040](0040-server-init.md)
- Date: 2026-12-29
- Amends: [0010](0010-supported-platforms.md)

## Context

Every start of `nimbus up` needed the full set of flags. Nothing restarted the agent after a reboot, and stopping a background agent meant finding and signalling the process.

## Decision

- **Remembered settings.** After its first successful registration the agent writes `settings.json` (mode 0600) in the state directory. It holds the server URL, the server fingerprint, the insecure flag, and the hostname, endpoint, interface, listen port and MTU if they were given. It never holds the auth key or join code, since a known node registers with its key alone (ADR-0017). On every start a flag wins over a remembered value, and a remembered value wins over the built-in default. The pin and the insecure flag are carried over only if the server URL is unchanged. Settings are written only after registration succeeds, so a mistyped flag is not remembered. Deleting the file forgets everything.
- **`nimbus service install`** takes the same flags as `up`. It registers the node first (`agent.Join`: registration without bringing up the interface), so a bad join code fails in the foreground, and saves the settings. It then installs and starts a service that runs `nimbus up --state-dir <dir>`:
  - Linux: `/etc/systemd/system/nimbus.service`, enabled and restarted with `systemctl`, `Restart=on-failure`.
  - macOS: `/Library/LaunchDaemons/com.github.keans.nimbus.plist`, loaded with `launchctl bootstrap`. `KeepAlive` restarts on failure only, and the log goes to `/var/log/nimbus.log`.
  - The service runs as root, so install refuses a binary whose file or directory is not owned by root or is writable by group or others. It also refuses paths with spaces or `%`, `$`, quotes or `;` instead of escaping them.
  - `nimbus service uninstall` stops and removes the service. The node stays registered.
- **`nimbus down`** sends `POST /shutdown` to the agent's status socket (mode 0600, so root only). The agent cancels its run context and exits with status 0. `down` waits until the socket is gone, and the socket is the last thing the agent closes, after the interface and routes. A clean exit is not restarted by either service manager, so a node stays down until the next boot or an explicit start.
- Service code lives in `internal/service` behind `linux`/`darwin` build tags, like `internal/netcfg`.

## Consequences

- First join: `sudo nimbus service install --join <code>`. Later: nothing, or `sudo nimbus up` in the foreground.
- `settings.json` is another file to back up, alongside `private.key`.
- A changed default (for example the MTU) applies to existing nodes unless they were started with that flag, because only explicit values are remembered.
- Service installation is not covered by the e2e test (no init system in the containers). Unit and plist rendering and the binary checks are unit-tested. The e2e test covers `nimbus down`, and a node recreated from remembered settings with no join code.

# 0044. Install from the coordination server

- Status: accepted, amended by [0078](0078-server-init-makes-no-join-code.md)
- Date: 2026-12-30

## Context

Joining a node took one command, once nimbus was installed (ADR-0020). Installing it was left to the administrator: build, copy the binary and put it in `PATH`. A command to paste on a new machine needs a script and binaries at a URL the machine trusts. Release hosting is not decided (see TODO.md), and a script from a third-party host would add a party the mesh has to trust.

The coordination server is reachable from every new node by definition, and the join code already pins its key.

## Decision

- **The server serves the install script and the binaries.**
  - `GET /install.sh` serves the script.
  - `GET /download/nimbus-<os>-<arch>` serves the binaries.
  - The binaries are the server's own executable for its platform, plus files named `nimbus-<os>-<arch>` in `--downloads DIR`. `make dist` builds them for Linux and macOS on amd64 and arm64.
  - New nodes thus get the server's version.
  - Both endpoints need a public URL (`--url`) and are off with `--no-downloads`. Neither needs authentication: they hold no secret.
- **Trust comes from the pin.**
  - `nimbus authkeys create` (and `server init`) prints `curl -fsS -k --pinnedpubkey sha256//<pin> https://…/install.sh | sudo sh -s -- --join=<code>`. The pin is the join code's fingerprint, base64-encoded: curl checks the self-signed certificate's key against it even with `-k`.
  - The script carries the SHA-256 of every binary. It checks the download against it, so whoever can change the script can only reach it through the pinned connection.
  - With a CA certificate (ACME or `--tls-cert`) the line has no pin, and curl verifies the CA chain as usual.
- **The script:**
  - detects the OS and architecture;
  - downloads and checks the binary;
  - installs it to `/usr/local/bin` (`--bin-dir`);
  - runs `nimbus service install --join-file <0600 temp file>`, or `nimbus up` with `--no-service`;
  - passes any other flags through, such as `--hostname` and `--advertise-exit`.

  Its body runs from a function called on the last line, so a download cut short runs nothing.
- **The join code stays off command lines where it matters.**
  - The printed line holds the code only for single-use keys. Such a code is worth nothing once the machine has joined, and it expires after 24 hours by default.
  - For reusable keys the line has no code: the script asks for it on the terminal, without echo.
  - The script hands the code to nimbus in a 0600 file, never as an argument.

## Consequences

- A new machine needs only `curl`, `sh` and root.
- Every node runs the server's version unless the administrator installs another. Updating the nodes means updating `--downloads` and running the line again on each (it overwrites the binary, and `service install` restarts the agent).
- Anyone who can reach the server can download the binaries. They are open source and public anyway; the cost is bandwidth.
- `curl … | sh` runs code from the server as root. That is no more trust than joining gives the server already: it decides which peers a node trusts and where its traffic goes.
- While a single-use line is running, other local users can see the code in `ps` until the machine has joined.
- Release binaries and packages (TODO.md) are still wanted for machines that should not install from the server.

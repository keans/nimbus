# 0052. Join links and QR codes

- Status: accepted
- Date: 2026-12-30

## Context

A join code ([ADR-0020](0020-join-codes-and-automatic-tls.md)) is a long string that you paste into `nimbus up --join`. The apps on macOS and iOS ([ADR-0047](0047-network-extension.md)) need a way in that involves no typing: an iPhone has no terminal to paste into, and a code of more than 200 characters is too long to type.

## Decision

We will define a join link, `nimbus://join?code=<join code>`, which the apps register as a URL scheme. It holds the same join code and nothing else, so everything that holds for join codes also holds for links: the pin, single use, expiry and the auth key's grants.

- `nimbus authkeys create` prints the link after the code. With `--qr` (`NIMBUS_AUTHKEY_QR`) it also draws the link as a QR code in the terminal, which the app's camera scans. The code uses error correction level M with a four-module quiet zone. It is drawn with half-block characters, two module rows per line, black on white whatever the terminal's colours, so it fits in 80 columns. `--qr` cannot be combined with `--json` or `--quiet`, which are for scripts.
- `joincode.Parse` accepts a link as well as a bare code. So do `nimbus up --join`, `service install --join` and the Network Extension's start options, and the app can pass on what it scanned or was opened with unchanged.
- The QR code is drawn with `rsc.io/qr`, a small encoder with no dependencies of its own. The terminal drawing is our own code.

## Consequences

- A phone joins by scanning the screen of the machine where the administrator runs `authkeys create`. The app's scanner and URL handler are app work and are not in this repository yet.
- Anyone who can see the QR code can join with it, just as with the printed code. A single-use key is spent by the first join, and the default expiry of 24 hours still applies.
- A link opened by another app is just a join code that arrives some other way. The app must still show which server it joins and ask before joining.

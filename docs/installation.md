# Installation

## Requirements

- Linux or macOS on nodes and on the server ([ADR-0010](adr/0010-supported-platforms.md)); macOS and iOS apps through a Network Extension (see [Apple integration](api.md#in-the-macos-and-ios-apps)).
- Root (or `CAP_NET_ADMIN` on Linux) for `nimbus up`, which creates a TUN device.
- A server reachable on its HTTPS port (`:8443` by default) and on UDP port 3478 (STUN and relay).
- Go 1.27+ only to build from source.

## Build from source

From the repository root, run these commands on each target machine.

```sh
make build
sudo install -m 755 bin/nimbus /usr/local/bin/nimbus
nimbus version
```

See [Development](development.md) for cross-compilation, tests and release builds.

## Release packages

The release workflow targets Linux and macOS on amd64 and arm64 ([ADR-0059](adr/0059-releases-and-packages.md)):

```sh
brew install keans/nimbus/nimbus                 # macOS; later: sudo brew services start nimbus
sudo apt install ./nimbus_<version>_amd64.deb     # Debian, Ubuntu: /usr/bin/nimbus and the agent's systemd unit
sudo dnf install ./nimbus-<version>-1.x86_64.rpm  # Fedora, RHEL
```

Each release also has tarballs, the bare binaries for `nimbus server --downloads`, and `NimbusCore.xcframework.zip` for the apps. `SHA256SUMS` covers them all and is signed keylessly with cosign by the release workflow:

```sh
cosign verify-blob --bundle SHA256SUMS.sigstore.json SHA256SUMS \
  --certificate-identity-regexp '^https://github.com/keans/nimbus/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
shasum -a 256 -c --ignore-missing SHA256SUMS
```

The packages enable nothing: join once with `sudo nimbus up --join …`, then `sudo systemctl enable --now nimbus`, or use `nimbus service install` as in the [quick start](quickstart.md). A server is set up with `sudo nimbus server init`.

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

The release workflow targets Linux and macOS on amd64 and arm64 ([ADR-0059](adr/0059-releases-and-packages.md)). Releases are on [GitHub](https://github.com/keans/nimbus/releases); download a package from there and install it:

```sh
brew tap keans/nimbus
brew install nimbus
sudo brew services start nimbus

V=0.1.5                                           # the release, without the leading v
curl -fLO "https://github.com/keans/nimbus/releases/download/v${V}/nimbus_${V}_amd64.deb"
sudo apt install "./nimbus_${V}_amd64.deb"        # Debian, Ubuntu: /usr/bin/nimbus and the agent's systemd unit
curl -fLO "https://github.com/keans/nimbus/releases/download/v${V}/nimbus-${V}-1.x86_64.rpm"
sudo dnf install "./nimbus-${V}-1.x86_64.rpm"     # Fedora, RHEL
```

On arm64 the packages are `nimbus_${V}_arm64.deb` and `nimbus-${V}-1.aarch64.rpm`. Without a package manager, take the bare binary of the latest release, `nimbus-<os>-<arch>` (for example `nimbus-linux-amd64` or `nimbus-darwin-arm64`), from `https://github.com/keans/nimbus/releases/latest/download/` and install it with `sudo install -m 755`. Upgrade by installing a newer package the same way, or with `brew upgrade nimbus`. Until there is a yum repository, `dnf upgrade` does not find new versions.

### Apt repository

On Debian and Ubuntu, the apt repository on GitHub Pages holds the packages of the latest three releases, signed with the repository's own key ([ADR-0073](adr/0073-apt-repository.md)). Add it once, then install and upgrade with apt:

```sh
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://keans.github.io/nimbus/apt/nimbus.gpg | sudo tee /etc/apt/keyrings/nimbus.gpg >/dev/null
echo "deb [signed-by=/etc/apt/keyrings/nimbus.gpg] https://keans.github.io/nimbus/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/nimbus.list
sudo apt update && sudo apt install nimbus     # later: sudo apt upgrade
```

Each release also has tarballs, the bare binaries for `nimbus server --downloads`, and `NimbusCore.xcframework.zip` for the apps. `SHA256SUMS` covers them all and is signed keylessly with cosign by the release workflow:

```sh
cosign verify-blob --bundle SHA256SUMS.sigstore.json SHA256SUMS \
  --certificate-identity-regexp '^https://github.com/keans/nimbus/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
shasum -a 256 -c --ignore-missing SHA256SUMS
```

The packages enable nothing: join once with `sudo nimbus up --join …`, then `sudo systemctl enable --now nimbus`, or use `nimbus service install` as in the [quick start](quickstart.md). A server is set up with `sudo nimbus server init`.

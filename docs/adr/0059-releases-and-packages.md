# 0059. Releases and packages on GitHub

- Status: accepted
- Date: 2026-12-30
- Amends: [0047](0047-network-extension.md)

## Context

Nimbus had no releases. The Makefile embedded the version from `git describe`, but there were no tags, no checksums or signatures, no packages, and no CI. The app repository depended on a local checkout with a locally built `NimbusCore.xcframework` ([ADR-0047](0047-network-extension.md)), because `Package.swift` pointed at a path. The Go module is `github.com/keans/nimbus`, and the apps and `swift test` need macOS with Xcode to build.

## Decision

We will release on GitHub, built and signed by GitHub Actions.

- **Builds.** goreleaser (`.goreleaser.yaml`) builds `nimbus` for Linux and macOS on amd64 and arm64, statically (`CGO_ENABLED=0`), with `-trimpath` and the tag as version. Each platform is a `nimbus_<version>_<os>_<arch>.tar.gz` with README, licence and example config, and also a bare `nimbus-<os>-<arch>`, the names that `nimbus server --downloads` serves to the install script ([ADR-0044](0044-install-from-the-server.md)).
- **Checksums and signatures.** `SHA256SUMS` covers every file, the XCFramework included. It is signed keylessly with cosign (Sigstore): the signature in `SHA256SUMS.sigstore.json` binds it to this repository's release workflow through the workflow's GitHub identity, with no key to keep or leak. The release job checks the signature before it updates the tap.
- **Packages.** deb and rpm packages install `/usr/bin/nimbus` and the agent's systemd unit (`nimbus up --state-dir /var/lib/nimbus`), rendered at build time by the same code as `nimbus service install` (`service.PackageFiles`, run by `internal/service/genunits`). The server's unit is not shipped: `nimbus server init` writes it, with the server's own user ([ADR-0058](0058-server-as-its-own-user.md)). Installing enables nothing, because the agent needs a join first. An upgrade restarts the running services, the server's included; removal stops and disables them and keeps the state. A Homebrew formula in the tap `keans/homebrew-nimbus` installs the macOS binary with a launchd service (`sudo brew services start nimbus`). goreleaser's casks cannot declare a service, so `packaging/homebrew-formula.sh` writes the formula from `SHA256SUMS`, and the release workflow pushes it.
- **CI** (`.github/workflows/ci.yml`), on every push and pull request: `make check` and `goreleaser check`, `make e2e`, `make docs`, and on macOS `make apple-lib` and `swift test`.
- **Releasing** (`.github/workflows/release.yml`) is started by hand with a version such as `v0.1.0`. A macOS job runs `make check`, builds and zips the XCFramework (`make apple-zip`), runs `swift test`, and sets `coreVersion` and `coreChecksum` in `Package.swift`. It commits that on top of the branch and pushes only the tag, not the branch. A Linux job then builds, signs and publishes the release from the tag, the zipped XCFramework as an asset, and updates the tap. `make release-snapshot` builds the same files locally, unsigned and unpublished.
- **The app's dependency.** `Package.swift` uses the local `apple/build/NimbusCore.xcframework` if it exists or no version is set, and otherwise the release asset with its checksum. A tagged version therefore resolves to the asset, and the default branch, with no version set, keeps building from a local checkout as before.

## Consequences

- Users install with `brew install keans/nimbus/nimbus`, a downloaded deb or rpm, or the tarball, and can check the files with `cosign verify-blob` and `shasum -a 256 -c`.
- The app repository depends on the package with `.package(url: "https://github.com/keans/nimbus", exact: "<version>")`.
- Each tag points at a release commit that is not on the default branch. `git describe` on the branch still finds the previous tag, since tags are fetched, but the branch does not contain it.
- The repository needs a GitHub remote, a tap repository `keans/homebrew-nimbus`, and a secret `HOMEBREW_TAP_TOKEN` that can push to the tap.
- The packages are release files only: there is no apt or yum repository, so upgrades are by hand or through Homebrew.
- The Homebrew service runs as root a binary that belongs to the Homebrew user, which `nimbus service install` refuses ([ADR-0021](0021-agent-lifecycle.md)). On a Mac where that user is also the administrator, this grants nothing that `sudo` does not already. `nimbus service install` remains the stricter way.

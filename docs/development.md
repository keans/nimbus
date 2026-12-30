# Development

```sh
make build             # bin/nimbus for this machine
make build-linux       # bin/nimbus-linux-{amd64,arm64}
make dist              # bin/dist/nimbus-{linux,darwin}-{amd64,arm64}, for 'nimbus server --downloads'
make check             # gofmt check, go vet (host, linux, darwin) + go test -race
make e2e               # Docker: 1 server, 3 NAT routers, 5 nodes (needs jq)
make docs              # Hugo docs site into bin/site; make docs-serve to preview
make apple-lib         # Xcode: the core as apple/build/NimbusCore.xcframework for macOS and iOS apps
swift test             # the Swift package (NimbusAPI, NimbusTunnelKit), after make apple-lib
make release-snapshot  # goreleaser and Xcode: every release file in dist/, unsigned and unpublished
```

The e2e test covers the full mesh over IPv4 and IPv6, NAT traversal and both relays, names and DNS, exit nodes and the kill switch, subnet routes, remote admin, key rotation, access rules, backup and restore, roaming, expiry, revocation and server outages; [testing.md](testing.md) lists every step.

CI (`.github/workflows/ci.yml`) runs `make check`, `goreleaser check`, `make e2e`, `make docs`, and on macOS `make apple-lib` and `swift test`. A release is started by hand: run the Release workflow with a version such as `v0.1.0`. It builds the XCFramework, points `Package.swift` at it on a release commit that only the tag holds, builds, signs and publishes the release with goreleaser, and updates the Homebrew tap `keans/homebrew-nimbus`, which needs the secret `HOMEBREW_TAP_TOKEN` ([ADR-0059](adr/0059-releases-and-packages.md)).

After each release, the Apt repository workflow (`.github/workflows/apt.yml`, also startable by hand) builds the apt repository from the deb packages of the latest three releases with `packaging/apt-repo.sh` and deploys it to GitHub Pages ([ADR-0073](adr/0073-apt-repository.md)). Set the repository's Pages source to "GitHub Actions" and keep the signing key as the secret `APT_SIGNING_KEY`. Create the key once, without passphrase and for nothing else:

```sh
gpg --batch --passphrase '' --quick-gen-key "Nimbus apt repository" ed25519 sign never
gpg --armor --export-secret-keys "Nimbus apt repository" | gh secret set APT_SIGNING_KEY
```

Keep an offline backup of the key: users trust it through the published `nimbus.gpg`, so a new key means every user installs that again.

Architectural changes need an ADR ([template](adr/template.md)).

## Version numbers

See the [changelog](../CHANGELOG.md) for release notes. Run `nimbus version` to identify a build. Releases use Git tags such as `v0.1.0`. Run `./scripts/version.sh` to preview the version used by `make build`. A clean checkout of `v0.1.0` reports `0.1.0`. Three commits later, a development build might report `0.1.1-dev.3+8e68abe`. Changes to tracked files add `.dirty` to the build metadata. Fetch the full history and tags for accurate commit counts.

## Documentation site

The documentation is also published as a website, built with [Hugo](https://gohugo.io/) (0.160 or newer) and the [hugo-geekdoc](https://github.com/thegeeklab/hugo-geekdoc) theme ([ADR-0024](adr/0024-documentation-site-hugo.md), [ADR-0025](adr/0025-geekdoc-theme.md)).

```sh
make docs         # build into bin/site
make docs-serve   # preview at http://localhost:1313 with live reload
```

- **One source.** Hugo reads the repository README as its home page and mounts the changelog and guides directly. Edit those files in place.
- **Links.** Keep linking to repository files (`docs/adr/0012-….md`); a render hook turns them into site links. Links to files that are not pages stay plain text until `params.repoURL` is set. All site links are relative, so `bin/site` works at any host and path; view it through a web server (`make docs-serve`), because a browser opening the files directly does not open a folder's `index.html`.
- **New pages.** New ADRs appear automatically. For a guide, update the mounts in `site/hugo.toml`, the page list in `site/content/_content.gotmpl` and the link mapping in `site/layouts/_default/_markup/render-link.html`.
- **Theme.** The first build downloads a pinned geekdoc release into `site/themes/` and checks its SHA-256. To upgrade, change `GEEKDOC_VERSION` and `GEEKDOC_SHA256` in the Makefile and run `make clean docs`.
- **Hosting.** Set `baseURL` (and optionally `params.repoURL` for links to files outside the site) in `site/hugo.toml`, then publish `bin/site` to any static host.

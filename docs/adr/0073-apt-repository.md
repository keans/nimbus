# 0073. Apt repository on GitHub Pages

- Status: accepted
- Date: 2026-12-30
- Amends: [0059](0059-releases-and-packages.md)

## Context

Releases ship deb packages as release files only ([ADR-0059](0059-releases-and-packages.md)), so `apt upgrade` never finds a new version and every upgrade is a download by hand. An apt repository is static files: the packages and signed indexes. apt cannot check the keyless cosign signature of `SHA256SUMS`; it needs a repository signed with an OpenPGP key. The indexes must name each package by a path below the repository, so the packages cannot stay only on the release pages.

## Decision

We will publish an apt repository on GitHub Pages, at `https://keans.github.io/nimbus/apt`, with the suite `stable` and the component `main` for amd64 and arm64.

- **Its own workflow.** `.github/workflows/apt.yml` runs after each successful run of the Release workflow (`workflow_run`, because a release made with `GITHUB_TOKEN` raises no release event) and can be started by hand. The release workflow is unchanged.
- **Built from the releases.** The workflow downloads the deb packages of the latest three releases into `pool/main/n/nimbus/`, and `packaging/apt-repo.sh` writes the indexes with `apt-ftparchive`. Nothing is kept between runs and no packages are committed: each run rebuilds the whole repository and deploys it with `actions/deploy-pages`.
- **Signed with a repository key.** A dedicated OpenPGP key without passphrase, used for nothing else, is kept as the secret `APT_SIGNING_KEY`. The script signs `Release` as `InRelease` and `Release.gpg` and publishes the public key as `nimbus.gpg`, which users install under `/etc/apt/keyrings` and name with `signed-by`.

## Consequences

- Users add the repository once and upgrade with `apt upgrade`. Downloading a package from a release still works.
- The repository needs a GitHub Pages source of "GitHub Actions" and the secret `APT_SIGNING_KEY`. A leaked key lets anyone sign packages that apt accepts from a spoofed repository; replacing it means every user installs the new `nimbus.gpg`.
- Only the latest three releases can be installed from the repository, which keeps the site well below the Pages limits (1 GB per site, 100 MB per file).
- A Pages deployment replaces the whole site. If the documentation site is published on Pages too, it has to be built in the same workflow, with the repository under `apt/`.
- There is no yum repository yet; rpm upgrades stay by hand.

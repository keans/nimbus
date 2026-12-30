# 0068. Build version and provenance

- Status: accepted
- Date: 2026-12-30
- Amends: [0059](0059-releases-and-packages.md)

## Context

The CLI and embedded agent had separate version variables. A release must identify the same version across platforms while giving operators enough information to identify each build.

## Decision

Use the Git release tag as the version. The release workflow passes the intended tag to the Apple build before creating the tag with the Swift package checksum. GoReleaser reads the resulting tag. Both builds inject the version, source commit and UTC build time into `internal/version` with Go linker flags.

## Consequences

The Apple framework and CLI share a release version. Their source commits and build times can differ because the Swift manifest commit follows the framework build. Plain Go builds report `dev` with unknown commit and build time. API and protocol versions remain independent.

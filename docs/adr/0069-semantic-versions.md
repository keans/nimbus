# 0069. Semantic versions for local and release builds

- Status: accepted
- Date: 2026-12-30
- Amends: [0068](0068-build-version.md)

## Context

Git descriptions can be bare commit hashes. Release tags on Swift manifest commits can also be outside the history of the default branch.

## Decision

Keep the leading `v` in Git tags and release URLs. Strip it from runtime versions. For development builds, `scripts/version.sh` counts commits since the nearest release, using a release manifest commit's parent when the tag is off the branch. A stable release advances the patch number. A prerelease keeps its target version. A development version is a prediction and does not determine the next tag.

Before the first release, count all commits towards `0.1.0`. Use the short hash as build metadata and append `.dirty` for changes to tracked files. A modified tagged checkout keeps the tagged version with its hash and dirty marker.

## Consequences

The script requires full history and tags for accurate results. Plain Go builds and source trees without Git history default to `0.1.0-dev`. Build metadata distinguishes artifacts but does not change SemVer precedence.

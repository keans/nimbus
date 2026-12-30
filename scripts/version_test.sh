#!/usr/bin/env bash
set -euo pipefail
script="$(cd "$(dirname "$0")" && pwd)/version.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
git init -q -b main
git config user.name test
git config user.email test@example.org
expect() {
    local want=$1 got
    shift
    got=$("$script" "$@")
    if [[ $got != "$want" ]]; then
        echo "version: got $got, want $want" >&2
        exit 1
    fi
}
expect 0.1.0-dev
expect 1.2.3-rc.1 --release v1.2.3-rc.1
for bad in v01.0.0 v0.1.0-rc.01 v1.0.0-rc..1 v1.2 1.2.3; do
    if "$script" --release "$bad" 2>/dev/null; then exit 1; fi
done
echo initial > Package.swift
git add Package.swift
git commit -qm initial
hash=$(git rev-parse --short HEAD)
expect "0.1.0-dev.1+$hash"
echo change >> Package.swift
expect "0.1.0-dev.1+$hash.dirty"
git restore Package.swift
git tag -a v0.1.0 -m release
expect 0.1.0
echo change >> Package.swift
git add Package.swift
expect "0.1.0+$hash.dirty"
git commit -qm next
git tag v9.9.9-invalid.01
expect "0.1.1-dev.1+$(git rev-parse --short HEAD)"
git tag v0.2.0-rc.1
expect 0.2.0-rc.1
git switch -q --detach
echo release >> Package.swift
git commit -qam 'Release v0.2.0'
git tag -a v0.2.0 -m release
expect 0.2.0
git switch -q main
git commit --allow-empty -qm next
expect "0.2.1-dev.1+$(git rev-parse --short HEAD)"

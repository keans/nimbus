#!/usr/bin/env bash
# Print the runtime SemVer. Run from the repository root.
set -euo pipefail
export LC_ALL=C
number='(0|[1-9][0-9]*)'
id="($number|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
release="^v$number\.$number\.$number(-$id(\.$id)*)?$"

# The release workflow builds the Apple core before the tag exists.
if [[ $# != 0 ]]; then
    if [[ $# == 2 && $1 == --release && $2 =~ $release ]]; then
        echo "${2#v}"
        exit 0
    fi
    echo "usage: $0 [--release vMAJOR.MINOR.PATCH[-PRERELEASE]]" >&2
    exit 1
fi

if ! hash=$(git rev-parse --short HEAD 2>/dev/null); then
    echo 0.1.0-dev
    exit 0
fi
dirty=
if ! git diff --quiet HEAD --; then dirty=.dirty; fi

head=$(git rev-parse HEAD)
base=0.1.0
count=$(git rev-list --count HEAD)
while read -r tag; do
    [[ $tag =~ $release ]] || continue
    ref="refs/tags/$tag"
    commit=$(git rev-parse -q --verify "$ref^{commit}") || continue
    if [[ $commit == "$head" ]]; then
        if [[ -z $dirty ]]; then
            echo "${tag#v}"
        else
            echo "${tag#v}+$hash.dirty"
        fi
        exit 0
    fi

    # ADR-0059 tags a Package.swift-only commit off the release branch.
    if ! git merge-base --is-ancestor "$commit" HEAD; then
        [[ $(git log -1 --format=%s "$commit") == "Release $tag" ]] || continue
        [[ $(git diff-tree --no-commit-id --name-only -r "$commit") == Package.swift ]] || continue
        commit=$(git rev-parse "$commit^")
        git merge-base --is-ancestor "$commit" HEAD || continue
    fi
    distance=$(git rev-list --count "$commit..HEAD")
    (( distance < count )) || continue
    count=$distance
    base=${tag#v}
    if [[ $base == *-* ]]; then
        # Continue towards the same release after a release candidate.
        base=${base%%-*}
    else
        base="${base%.*}.$(( ${base##*.} + 1 ))"
    fi
done < <(git -c versionsort.suffix=- tag --list 'v*' --sort=-version:refname)
echo "$base-dev.$count+$hash$dirty"

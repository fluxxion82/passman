#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

fail() {
    printf '::error::%s\n' "$1" >&2
    exit 1
}

[[ $# == 1 ]] || fail "Usage: $0 <tag>"
tag=$1
[[ $tag =~ ^v[0-9A-Za-z][0-9A-Za-z._+-]*$ ]] || fail "Invalid release tag name"

# Fetch only the remote tag, even if a branch has the same name or a local tag is stale.
ref=refs/passman/release-tag
git fetch --quiet --no-tags --depth=1 origin "+refs/tags/$tag:$ref" 2>/dev/null ||
    fail "Could not fetch refs/tags/$tag from origin (tag missing or inaccessible)"
sha=$(git rev-parse --verify "$ref^{commit}" 2>/dev/null) ||
    fail "Tag $tag does not resolve to a commit"
[[ $sha =~ ^[0-9a-f]{40}$ ]] || fail "Invalid commit SHA for $tag"

# The release page must not name a version the bundle does not report. Read the blob
# directly because a sparse checkout can have a different workflow revision on disk.
version=$(git cat-file blob "$sha:gradle.properties" 2>/dev/null |
    grep -E '^VERSION_NAME=' | cut -d= -f2 | tr -d '[:space:]') ||
    fail "Cannot read VERSION_NAME from gradle.properties at $sha"
[[ $tag == "v$version" ]] ||
    fail "tag $tag does not match VERSION_NAME=$version in gradle.properties"

printf '%s\n' "$sha"

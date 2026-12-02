#!/bin/sh
# Says which version a commit on main should be released as, or why it should not be: one line,
# `vX.Y.Z` or `skip: <reason>`. Counted from the highest stable tag, and only when code changed since
# it (docs, tests, workflows and the license alone are not a release). A change that adds a file under
# src/ (a new module) is the next minor version; anything else the next patch. A new major version is
# a tag pushed by hand, which this then leaves alone.
#
#   sh .github/scripts/next-release.sh [commit]      (default HEAD; needs the tags fetched)
set -eu

head="$(git rev-parse "${1:-HEAD}")"

latest="$(git tag -l 'v[0-9]*.[0-9]*.[0-9]*' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -t. -k1.2,1n -k2,2n -k3,3n | tail -n 1 || true)"
if [ -z "$latest" ]; then
    echo "skip: there is no stable release tag to count from"
    exit 0
fi

if git tag --points-at "$head" | grep -qE '^v[0-9]+\.[0-9]+\.[0-9]+'; then
    echo "skip: this commit is already tagged"
    exit 0
fi

if ! git merge-base --is-ancestor "$latest" "$head"; then
    echo "skip: $latest is not behind this commit"
    exit 0
fi

changed="$(git diff --name-only "$latest" "$head" | grep -vE '^(.*\.md|LICENSE|\.gitignore|(tests|\.github)/.*)$' || true)"
if [ -z "$changed" ]; then
    echo "skip: only docs, tests or workflows changed since $latest"
    exit 0
fi

version="${latest#v}"
major="${version%%.*}"
rest="${version#*.}"
minor="${rest%%.*}"
patch="${rest#*.}"

added="$(git diff --name-only --diff-filter=A "$latest" "$head" -- src || true)"
if [ -n "$added" ]; then
    echo "v$major.$((minor + 1)).0"
else
    echo "v$major.$minor.$((patch + 1))"
fi

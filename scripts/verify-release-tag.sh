#!/usr/bin/env bash
# Checks a release tag before anything is installed, built or published.
#
#   bash scripts/verify-release-tag.sh v1.2.3
#
# The tag must be an annotated tag signed with the release key, point at a
# commit that is on main, and name the version in that commit's package.json. On a tag push it must also be the
# commit the workflow run was started for (GITHUB_SHA).
#
# Writes `commit`, `version` and `channel` to $GITHUB_OUTPUT. The tag name is
# untrusted text: it is checked against a strict pattern before any use.
set -euo pipefail

fail() {
  echo "::error::$1" >&2
  exit 1
}

tag="${1:-}"
semver='[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?'
[[ "$tag" =~ ^v$semver$ ]] || fail "Not a release tag name (expected vX.Y.Z)"

# actions/checkout can store the peeled commit under the local tag name, so
# fetch the tag object itself, and main, into refs of our own.
git fetch --quiet --no-tags origin \
  "+refs/tags/$tag:refs/release-check/tag" \
  "+refs/heads/main:refs/release-check/main" \
  || fail "Tag $tag or main not found on origin"

[ "$(git cat-file -t refs/release-check/tag)" = tag ] \
  || fail "$tag is not an annotated tag"
# Release tags are signed with the ShieldFive release key.
signers="${RELEASE_SIGNERS_FILE:-}"
if [ -z "$signers" ]; then
  signers="$(mktemp)"
  trap 'rm -f "$signers"' EXIT
  echo 'shieldfive-release ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBxA+NQBWsvuOrNcVd2IvnnUliY3CnTM0tMRU2EWUOqK' > "$signers"
fi
git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile="$signers" \
  verify-tag refs/release-check/tag || fail "$tag has no valid release signature"

commit="$(git rev-parse 'refs/release-check/tag^{commit}')"
git merge-base --is-ancestor "$commit" refs/release-check/main \
  || fail "$tag points at $commit, which is not on main"
if [ "${GITHUB_EVENT_NAME:-}" = push ] && [ "$commit" != "${GITHUB_SHA:-}" ]; then
  fail "$tag moved after this run started"
fi

version="$(git show "$commit:package.json" \
  | node -p 'JSON.parse(require("fs").readFileSync(0, "utf8")).version')"
[ "v$version" = "$tag" ] \
  || fail "Tag $tag does not match package.json version $version"

# 1.0.0 -> latest; 1.0.0-beta.1 -> beta
channel=latest
if [[ "$version" == *-* ]]; then
  channel="$(sed -E 's/^[^-]*-([a-zA-Z]+).*$/\1/' <<< "$version")"
  [[ "$channel" =~ ^[a-zA-Z]+$ ]] || fail "No channel name in prerelease $version"
fi

echo "$tag -> $commit, version $version, dist-tag $channel"
{
  echo "commit=$commit"
  echo "version=$version"
  echo "channel=$channel"
} >> "${GITHUB_OUTPUT:-/dev/null}"

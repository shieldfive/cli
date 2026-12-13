#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 || ! -f "$1" ]]; then
  echo "Usage: bash scripts/test-npm-package.sh <npm tarball>" >&2
  exit 2
fi

tarball="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
consumer="$(mktemp -d)"
trap 'rm -rf "$consumer"' EXIT

cd "$consumer"
npm install --no-audit --no-fund "$tarball"
./node_modules/.bin/sf --help > help.txt
grep -Fq 'sf <command>' help.txt

# These suites import ../src from the installed package and check the upload
# protocol, decrypted bytes and sync retry behavior.
cd node_modules/@shieldfive/cli
mkdir -p test
cp "$root"/test/{upload.flow.test,multipartCrypto.roundtrip.test,sync.test,v1Reference}.mjs test/
node --test test/{upload.flow.test,multipartCrypto.roundtrip.test,sync.test}.mjs

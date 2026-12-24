#!/usr/bin/env bash
# Refuses a release folder that isn't exactly the files for the platforms that
# were signed: nothing missing, and nothing extra. This is what stops an
# unsigned Windows or macOS binary from being attached to a release.
#
#   packaging/check-release-assets.sh <dir> <version> <platform>...
set -euo pipefail
dir="${1:?usage: check-release-assets.sh <dir> <version> <platform>...}"
version="${2:?version}"
shift 2
expected="$("$(dirname "$0")/release-assets.sh" "$version" "$@" | LC_ALL=C sort)"
found="$(cd "$dir" && find . -mindepth 1 ! -name 'SHA256SUMS' ! -name 'SHA256SUMS.sigstore.json' | sed 's|^\./||' | LC_ALL=C sort)"
if [ "$expected" != "$found" ]; then
  echo "::error::release files don't match the signed platforms ($*)"
  diff <(echo "$expected") <(echo "$found") | sed -n 's/^</missing:/p; s/^>/not allowed:/p'
  exit 1
fi
echo "release files match: $*"

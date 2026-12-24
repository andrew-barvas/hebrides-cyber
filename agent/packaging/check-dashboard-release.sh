#!/usr/bin/env bash
# Fails if the dashboard claims a release that isn't there. Reads
# hebridescyber-app/src/lib/deviceAgent/agentRelease.json, downloads the release
# it names and verifies the signature. `"version": null` claims nothing, so it
# passes. Needs cosign, curl and jq.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
manifest="${1:-$here/../../hebridescyber-app/src/lib/deviceAgent/agentRelease.json}"
version="$(jq -r '.version // ""' "$manifest")"
mapfile -t platforms < <(jq -r '.platforms[]' "$manifest")

if [ -z "$version" ]; then
  [ "${#platforms[@]}" -eq 0 ] || { echo "::error::platforms listed with no version"; exit 1; }
  echo "The dashboard claims no release."
  exit 0
fi
[ "${#platforms[@]}" -gt 0 ] || { echo "::error::a version with no platforms"; exit 1; }

dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
base="https://github.com/andrew-barvas/hebrides-cyber/releases/download/agent-v${version}"
get() {
  curl -fsSL --retry 3 -o "$dir/$1" "$base/$1" \
    || { echo "::error::the dashboard claims release $version, but $base/$1 can't be downloaded"; exit 1; }
}

get SHA256SUMS
get SHA256SUMS.sigstore.json
# Every file in the release, not only the claimed ones, so that verify-sums.sh
# can check the whole list.
while read -r _ name; do
  [[ "$name" =~ ^hebrides-agent[A-Za-z0-9._-]+$ ]] || { echo "::error::unexpected file name in SHA256SUMS: $name"; exit 1; }
  get "$name"
done < "$dir/SHA256SUMS"
"$here/verify-sums.sh" "$dir" "$version"
assets="$("$here/release-assets.sh" "$version" "${platforms[@]}")"
while read -r name; do
  [ -f "$dir/$name" ] || { echo "::error::the dashboard claims $name, but the release doesn't have it"; exit 1; }
done <<<"$assets"
echo "Release $version (${platforms[*]}) is published and its signature is good."

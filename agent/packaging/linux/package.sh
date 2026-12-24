#!/usr/bin/env bash
# Builds the .deb and .rpm for amd64 and arm64 from binaries build.sh made.
# Needs nfpm on PATH (agent-release.yml installs a pinned one).
#
#   packaging/linux/package.sh <version> <binary-dir> <out-dir>
#
# The binary dir holds hebrides-agent-*-linux-<arch> and THIRD-PARTY-LICENSES.
set -euo pipefail
version="${1:?usage: package.sh <version> <binary-dir> <out-dir>}"
bin_dir="$(cd "${2:?binary dir}" && pwd)"
mkdir -p "${3:?out dir}"
out_dir="$(cd "$3" && pwd)"
cd "$(dirname "$0")/../.."

export VERSION="$version"
export THIRD_PARTY="$bin_dir/THIRD-PARTY-LICENSES"
for GOARCH in amd64 arm64; do
  export GOARCH
  binaries=("$bin_dir"/hebrides-agent-*-linux-"$GOARCH")
  if [ "${#binaries[@]}" -ne 1 ] || [ ! -f "${binaries[0]}" ]; then
    echo "expected exactly one linux/$GOARCH binary in $bin_dir" >&2
    exit 1
  fi
  export BINARY="${binaries[0]}"
  rpm_arch=x86_64; [ "$GOARCH" = arm64 ] && rpm_arch=aarch64
  nfpm package -f packaging/linux/nfpm.yaml -p deb -t "$out_dir/hebrides-agent_${version}_${GOARCH}.deb"
  nfpm package -f packaging/linux/nfpm.yaml -p rpm -t "$out_dir/hebrides-agent-${version}.${rpm_arch}.rpm"
done

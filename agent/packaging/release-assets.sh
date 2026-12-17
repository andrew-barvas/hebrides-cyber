#!/usr/bin/env bash
# The exact file names a release may hold, one per line. The release workflow's
# guard, the dashboard check and the dashboard's own links all follow this list
# (agentRelease.test.ts compares the last).
#
#   packaging/release-assets.sh <version> <linux|windows|macos>...
set -euo pipefail
version="${1:?usage: release-assets.sh <version> <platform>...}"
shift
for platform in "$@"; do
  case "$platform" in
    linux)
      echo "hebrides-agent_${version}_amd64.deb"
      echo "hebrides-agent_${version}_arm64.deb"
      echo "hebrides-agent-${version}.x86_64.rpm"
      echo "hebrides-agent-${version}.aarch64.rpm"
      ;;
    windows)
      echo "hebrides-agent-${version}-windows-amd64.zip"
      echo "hebrides-agent-${version}-windows-arm64.zip"
      ;;
    macos)
      echo "hebrides-agent-${version}-macos.pkg"
      ;;
    *) echo "unknown platform: $platform" >&2; exit 2 ;;
  esac
done

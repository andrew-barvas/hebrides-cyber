#!/usr/bin/env bash
# Builds the macOS installer: a universal binary, the launchd plist and a 0700
# config folder. Run on macOS.
#
#   packaging/macos/build-pkg.sh <version> <binary-dir> <out.pkg>
#
# With APP_IDENTITY and INSTALLER_IDENTITY set ("Developer ID Application: …"
# and "Developer ID Installer: …") the binary and the package are signed.
# Without them the package is unsigned, for dry runs only: agent-release.yml
# never uploads one.
set -euo pipefail
version="${1:?usage: build-pkg.sh <version> <binary-dir> <out.pkg>}"
bin_dir="${2:?binary dir}"
out="${3:?output .pkg}"
here="$(cd "$(dirname "$0")" && pwd)"
label=uk.co.hebridescyber.agent

if [ "${APP_IDENTITY:+set}" != "${INSTALLER_IDENTITY:+set}" ]; then
  echo "set both APP_IDENTITY and INSTALLER_IDENTITY, or neither" >&2
  exit 1
fi

root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
install -d -m 0755 "$root/usr/local/bin" "$root/Library/LaunchDaemons"
install -d -m 0755 "$root/Library/Application Support"
install -d -m 0700 "$root/Library/Application Support/HebridesCyber"
install -m 0644 "$here/$label.plist" "$root/Library/LaunchDaemons/$label.plist"
lipo -create -output "$root/usr/local/bin/hebrides-agent" \
  "$bin_dir/hebrides-agent-$version-darwin-amd64" "$bin_dir/hebrides-agent-$version-darwin-arm64"
chmod 0755 "$root/usr/local/bin/hebrides-agent"
# Go's licence: its standard library is compiled into the binary.
install -d -m 0755 "$root/usr/local/share/doc/hebrides-agent"
install -m 0644 "$bin_dir/THIRD-PARTY-LICENSES" "$root/usr/local/share/doc/hebrides-agent/THIRD-PARTY-LICENSES"

sign=()
if [ -n "${APP_IDENTITY:-}" ]; then
  # The hardened runtime and a secure timestamp are required for notarisation.
  codesign --force --options runtime --timestamp --identifier "$label" \
    --sign "$APP_IDENTITY" "$root/usr/local/bin/hebrides-agent"
  codesign --verify --strict --verbose=2 "$root/usr/local/bin/hebrides-agent"
  sign=(--sign "$INSTALLER_IDENTITY" --timestamp)
fi

# macOS ships bash 3.2, where expanding an empty array under `set -u` fails.
pkgbuild --root "$root" --identifier "$label" --version "$version" \
  --scripts "$here/scripts" ${sign[@]+"${sign[@]}"} "$out"

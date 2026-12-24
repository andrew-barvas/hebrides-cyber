#!/usr/bin/env bash
# Installs a release tool into ~/.local/bin on a Linux amd64 CI runner, pinned
# by version and SHA-256. Both pins were at least 14 days old when chosen, like
# the scan tools in hebridescyber-app/docker/scan-tools.sh. To move one, take
# the hash from the project's own checksums file.
#
#   packaging/ci-tools.sh nfpm|cosign...
set -euo pipefail
NFPM_VERSION=2.49.0
NFPM_SHA256=2afaa5ffb5e3493402e31e7c67a5a1fb42133e3f66fc315ca0051934125561c7
COSIGN_VERSION=3.1.6
COSIGN_SHA256=318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6

bin="$HOME/.local/bin"
mkdir -p "$bin"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fetch() { # url sha256 file
  curl -fsSL --retry 3 -o "$3" "$1"
  echo "$2  $3" | sha256sum -c -
}

for tool in "$@"; do
  case "$tool" in
    nfpm)
      fetch "https://github.com/goreleaser/nfpm/releases/download/v${NFPM_VERSION}/nfpm_${NFPM_VERSION}_Linux_x86_64.tar.gz" "$NFPM_SHA256" "$tmp/nfpm.tar.gz"
      tar -xzf "$tmp/nfpm.tar.gz" -C "$tmp" nfpm
      install -m 0755 "$tmp/nfpm" "$bin/nfpm"
      "$bin/nfpm" --version
      ;;
    cosign)
      fetch "https://github.com/sigstore/cosign/releases/download/v${COSIGN_VERSION}/cosign-linux-amd64" "$COSIGN_SHA256" "$tmp/cosign"
      install -m 0755 "$tmp/cosign" "$bin/cosign"
      "$bin/cosign" version
      ;;
    *) echo "unknown tool: $tool" >&2; exit 2 ;;
  esac
done
[ -z "${GITHUB_PATH:-}" ] || echo "$bin" >> "$GITHUB_PATH"

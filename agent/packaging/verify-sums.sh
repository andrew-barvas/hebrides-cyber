#!/usr/bin/env bash
# Checks a release folder the way INSTALL.md tells a customer to: SHA256SUMS was
# signed by agent-release.yml running on this version's tag, and the files match
# it. Needs cosign.
#
#   packaging/verify-sums.sh <dir> <version>
set -euo pipefail
dir="${1:?usage: verify-sums.sh <dir> <version>}"
version="${2:?version}"
cd "$dir"
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/andrew-barvas/hebrides-cyber/.github/workflows/agent-release.yml@refs/tags/agent-v${version}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS
sha256sum --check --strict SHA256SUMS

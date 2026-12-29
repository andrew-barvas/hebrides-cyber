#!/usr/bin/env bash
# Writes a release's notes: what's in it, what isn't, and how to check it.
#
#   packaging/release-notes.sh <version> <platform>...
set -euo pipefail
version="${1:?usage: release-notes.sh <version> <platform>...}"
shift
has() { case " $platforms " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }
platforms="$*"
repo=https://github.com/andrew-barvas/hebrides-cyber

cat <<EOF
The HebridesCyber device agent, version $version. Once a day it reports a machine's OS version, installed software, pending updates and, on Windows and Linux, security settings, disk space and open ports to your HebridesCyber dashboard. It never scans the network.

| System | File |
|---|---|
| Debian, Ubuntu (x86-64) | \`hebrides-agent_${version}_amd64.deb\` |
| Debian, Ubuntu (ARM64) | \`hebrides-agent_${version}_arm64.deb\` |
| Fedora, RHEL, Rocky, Alma (x86-64) | \`hebrides-agent-${version}.x86_64.rpm\` |
| Fedora, RHEL, Rocky, Alma (ARM64) | \`hebrides-agent-${version}.aarch64.rpm\` |
EOF
if has windows; then
  echo "| Windows (x64) | \`hebrides-agent-${version}-windows-amd64.zip\` |"
  echo "| Windows (ARM64) | \`hebrides-agent-${version}-windows-arm64.zip\` |"
fi
if has macos; then
  echo "| macOS 13 and later | \`hebrides-agent-${version}-macos.pkg\` |"
fi
echo

missing=""
has windows || missing="Windows"
has macos || missing="${missing:+$missing or }macOS"
if [ -n "$missing" ]; then
  echo "**There is no $missing version in this release.** Don't run one you find anywhere else."
  echo
fi

cat <<EOF
## Check your download first

With the [GitHub CLI](https://cli.github.com), signed in:

\`\`\`
gh attestation verify <file> --repo andrew-barvas/hebrides-cyber --signer-workflow andrew-barvas/hebrides-cyber/.github/workflows/agent-release.yml --source-ref refs/tags/agent-v$version
\`\`\`

[INSTALL.md]($repo/blob/agent-v$version/agent/INSTALL.md) has the cosign way, and how to install, upgrade and remove the agent.
EOF

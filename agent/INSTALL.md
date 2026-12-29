# Installing the device agent

For customers. Releases are on the
[GitHub releases page](https://github.com/andrew-barvas/hebrides-cyber/releases)
with tags like `agent-v1.2.3`, and the dashboard (Cyber Essentials → Devices)
links the current one once there is one. A platform with no file in the release
has no supported version: don't run one you find anywhere else, or a build
artifact from GitHub Actions.

The examples use version `1.2.3` on an x86-64 machine. Put in the version you
downloaded, and on ARM64 use the `_arm64.deb` or `.aarch64.rpm` file.

## 1. Check the download is genuine

Do this before installing. Use either way; both prove the file was built by this
repository's release workflow, from that version's tag, and hasn't been changed.

**With the GitHub CLI** (`gh`, signed in to any GitHub account):

```bash
gh attestation verify hebrides-agent_1.2.3_amd64.deb \
  --repo andrew-barvas/hebrides-cyber \
  --signer-workflow andrew-barvas/hebrides-cyber/.github/workflows/agent-release.yml \
  --source-ref refs/tags/agent-v1.2.3
```

**With cosign** (version 3 or later, no account needed). Also download
`SHA256SUMS` and `SHA256SUMS.sigstore.json` from the same release:

```bash
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity https://github.com/andrew-barvas/hebrides-cyber/.github/workflows/agent-release.yml@refs/tags/agent-v1.2.3 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
```

The first command must print `Verified OK` and the second must print `OK` beside
your file. The checksum alone isn't enough: someone who could swap the file could
swap `SHA256SUMS` too, which is why its signature is checked first.

If a check fails, don't install the file. Tell us at admin@hebridescyber.co.uk.

## 2. Install (Linux)

```bash
sudo apt install ./hebrides-agent_1.2.3_amd64.deb      # Debian, Ubuntu
sudo dnf install ./hebrides-agent-1.2.3.x86_64.rpm     # Fedora, RHEL, Rocky, Alma
```

The package installs:

| What | Where |
|---|---|
| The agent | `/usr/bin/hebrides-agent` |
| A daily timer, turned on | `hebrides-agent.timer` and `hebrides-agent.service` (systemd) |
| A folder only root can read, for the device token | `/etc/hebrides-agent` |

The timer does nothing until the device is enrolled.

## 3. Connect the device

Add the device in the dashboard, copy its token, then:

```bash
sudo hebrides-agent enrol --token hcd_…
sudo hebrides-agent report
```

The report holds the OS version, installed software, pending updates, security
settings, disk space and open ports. It has no logs, files or account names.
`hebrides-agent inventory` prints exactly what would be sent, and sends nothing.

The token from the dashboard is only for connecting. Each report replaces it
with a new one, saved in `/etc/hebrides-agent`, and a device that sends nothing
for 30 days has to be connected again. So don't copy that folder to another
machine: add each device in the dashboard and give it its own token. If you
restore a device from a backup, revoke it, add it again and run `enrol` with
the new token.

## Upgrading and removing

Upgrade by checking and installing the newer package the same way. The token is
kept, and if you turned the timer off it stays off. There is no package
repository yet, so `apt upgrade` and `dnf upgrade` don't update the agent.

To remove it:

```bash
sudo apt purge hebrides-agent                                      # Debian, Ubuntu
sudo dnf remove hebrides-agent && sudo rm -rf /etc/hebrides-agent  # Fedora, RHEL, Rocky, Alma
```

`apt remove` and `dnf remove` on their own leave the device token in
`/etc/hebrides-agent`. Revoke the device in the dashboard as well: that is what
stops its token working.

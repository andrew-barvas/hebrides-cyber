# Signing and releasing the agent (owner steps)

`.github/workflows/agent-release.yml` builds, signs and publishes the agent when
a tag `agent-vX.Y.Z` is pushed. What it can release depends on credentials only
the owner can get:

| Platform | State | Waits on |
|---|---|---|
| Linux | Ready: needs no credentials | The owner pushing a tag (below) |
| Windows | Jobs written, skipped with a notice | Artifact Signing, OT-70 |
| macOS | Jobs written, skipped with a notice | Apple Developer Program, OT-71 |

A platform whose credentials are missing is left out of the release. An unsigned
Windows or macOS binary is never attached: those jobs fail unless every file
verifies, and `packaging/check-release-assets.sh` refuses a release folder that
holds anything else.

`.github/workflows/agent.yml` still builds **unsigned** binaries on every change.
They're for testing, not for customers: Windows SmartScreen warns on them, macOS
Gatekeeper blocks them, and nobody can tell a genuine binary from a tampered one.

## Cutting a release

1. Check that "Device Agent Release" is green for the latest agent change. To run
   it again without publishing: Actions → Device Agent Release → Run workflow, on
   `master`. A manual run also signs for Windows and macOS once their credentials
   exist, which is how to test them, and still publishes nothing.
2. Tag a commit that is on `master`, and push the tag:

   ```bash
   git fetch origin
   git tag agent-v1.0.0 origin/master
   git push origin agent-v1.0.0
   ```

   `agent-v1.0.0-rc.1` makes a pre-release, to try the whole route first. The
   workflow refuses other tag shapes and commits that aren't on `master`.
3. When the run is green, open the release and follow `INSTALL.md` on a clean
   machine, as a customer would.
4. Offer it on the dashboard: open a pull request that sets
   `hebridescyber-app/src/lib/deviceAgent/agentRelease.json` to the version and
   platforms (the run's summary prints the exact text). CI downloads that release
   and verifies its signature before the pull request can go green. Release
   candidates aren't accepted there.

If a job fails, re-run the failed jobs. If a release is wrong, don't reuse its
tag: fix it and release the next version, because the signature of the old one
stays in a public log. To withdraw a release, set `agentRelease.json` back to
`"version": null` (or the previous version) first, then delete the release.

### Worth doing once, before the first release

- **Protect the tags.** Settings → Rules → Rulesets → New tag ruleset, target
  `agent-v*`, restrict creations, updates and deletions, with yourself as bypass.
  Anyone who can push such a tag can publish a release.
- **Approve each release by hand (optional).** Settings → Environments → New
  environment `agent-release`, add yourself as a required reviewer, and limit
  deployments to tag `agent-v*` and branch `master`. The workflow creates the
  environment without these rules if it doesn't exist.

## Linux

`packaging/linux/nfpm.yaml` makes the `.deb` and `.rpm`, for x86-64 and ARM64.
Every change is installed, upgraded and removed on Debian, Ubuntu, Alma and
Fedora containers, and on two machines with systemd running.

`SHA256SUMS` is signed with **keyless cosign**: GitHub vouches that this workflow
on this tag made it, so there is no signing key to look after or leak. The files
also get a GitHub build attestation. `INSTALL.md` shows customers how to check
either. Both name the repository, so **moving or renaming the repository changes
the commands**; update `INSTALL.md`, `packaging/verify-sums.sh`,
`packaging/check-dashboard-release.sh`, `packaging/release-notes.sh` and
`agentRelease.ts` together. Older releases keep the old name in their signature.

The packages aren't GPG-signed and there is no apt or dnf repository, so
customers upgrade by installing the next package. A repository would need a GPG
key.

## Windows: Azure Artifact Signing (OT-70)

Azure Artifact Signing used to be called Trusted Signing. Checked on
learn.microsoft.com on 2026-12-16:

- **No certificate skips SmartScreen.** EV certificates used to; Microsoft
  [removed that in 2024](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/code-signing-options).
  EV, OV and Artifact Signing all start with no reputation and
  [build it through downloads](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation),
  which Microsoft says can take several weeks and hundreds of clean installs. So
  expect a "Windows protected your PC" warning on early installs, tell customers
  to expect it, and don't pay extra for EV to avoid it. Keep signing as the same
  publisher: that is how reputation carries over to the next version.
- **It needs a paid Azure subscription** (pay-as-you-go or an enterprise
  agreement). [Free, trial and sponsored ones aren't supported](https://learn.microsoft.com/en-us/azure/artifact-signing/faq).
  Microsoft puts the cost at about $9.99 a month.
- **It needs a registered organisation.** UK organisations are eligible;
  [individuals only in the US and Canada](https://learn.microsoft.com/en-us/azure/artifact-signing/quickstart).
  Identity checks take 1 to 30 business days.
- An OV certificate from a CA (DigiCert, Sectigo, GlobalSign) is the alternative.
  Its key must be in a hardware token or cloud HSM, and the `windows` job would
  need changing to use it.

Once the account, identity validation and a Public Trust certificate profile
exist:

1. In Entra ID, make an app registration for the workflow. Add a federated
   credential: GitHub Actions, this repository, entity type **Environment**, name
   `agent-release`. No client secret is needed.
2. On the Artifact Signing account, give that app the role **Artifact Signing
   Certificate Profile Signer**.
3. Set these repository **variables** (none is secret):

   | Variable | Value |
   |---|---|
   | `AGENT_AZURE_CLIENT_ID` | the app registration's client ID |
   | `AGENT_AZURE_TENANT_ID` | the tenant ID |
   | `AGENT_AZURE_SIGNING_ENDPOINT` | the account's region, e.g. `https://neu.codesigning.azure.net` (there is no UK region) |
   | `AGENT_AZURE_SIGNING_ACCOUNT` | the account name |
   | `AGENT_AZURE_SIGNING_PROFILE` | the certificate profile name |

4. Put the limits on the `agent-release` environment described above. The
   environment is what Azure trusts, so without them any branch's workflow could
   sign.
5. Run the workflow by hand and check the `windows` job is green.

It releases one `.zip` per architecture holding the signed `hebrides-agent.exe`,
`install.ps1` and `uninstall.ps1`. `agent.yml` runs both scripts, unsigned, on a real
Windows machine on every change.

## macOS: Developer ID and notarisation (OT-71)

Needs **Apple Developer Program** membership as an organisation, which needs a
D-U-N-S number. Then:

1. Create a *Developer ID Application* and a *Developer ID Installer*
   certificate, and export both with their private keys into one `.p12`.
2. Create an App Store Connect **team** API key for `notarytool`.
3. Set these:

   | Name | Kind | Value |
   |---|---|---|
   | `AGENT_MACOS_CERTS_P12` | secret | the `.p12`, base64-encoded |
   | `AGENT_MACOS_CERTS_PASSWORD` | secret | its password |
   | `AGENT_MACOS_NOTARY_KEY` | secret | the contents of the `.p8` file |
   | `AGENT_MACOS_NOTARY_KEY_ID` | variable | the key ID |
   | `AGENT_MACOS_NOTARY_ISSUER` | variable | the issuer ID |

4. Run the workflow by hand and check the `macos` job is green.

It releases one universal `.pkg`, signed, notarised and stapled, that loads the
daily launchd job. CI already builds and installs the same package unsigned on
every change; only the signing steps haven't been run.

## Installers for fleets (packaging decision first, OT-72)

Whether the agent ships inside Lookout or as a separate Cyber Essentials add-on
changes which plan unlocks it (`src/lib/deviceAgent/access.ts`, one constant) and
the installer's branding, so these wait:

- **Windows:** an MSI (WiX) that installs to `Program Files\HebridesCyber`, sets
  the `ProgramData\HebridesCyber` ACL to Administrators and SYSTEM, takes the
  token as a property (`msiexec /i hebrides-agent.msi TOKEN=hcd_…`, for Intune
  and GPO), enrols, and registers the task. Sign the MSI as well as the exe.
- **macOS:** MDM deployment, passing the token in a configuration profile or a
  post-install script.

## Checks before the first customer install

- Linux: both checks in `INSTALL.md` pass on a machine that isn't yours.
- Windows: `Get-AuthenticodeSignature` says `Valid` on a clean VM. Note what
  SmartScreen shows, and tell customers to expect it. A standard user can't read
  `C:\ProgramData\HebridesCyber\agent.json` after the dashboard's install steps.
- macOS: the `.pkg` opens without a Gatekeeper warning on a clean Mac.
- `hebrides-agent inventory` output matches what the OS's own tools show.
- Revoking the device in the dashboard makes the next `report` exit 3.

// The device agent release the dashboard offers, and how to install it.
//
// agentRelease.json is the only place that says what is released. It stays at
// `"version": null` until a signed release exists, and changing it is a pull
// request: the "Device Agent Release" workflow then downloads the release it
// names and verifies the signature (agent/packaging/check-dashboard-release.sh),
// so the dashboard can't offer something that isn't there.
import manifest from "./agentRelease.json";

export const AGENT_PLATFORMS = ["linux", "windows", "macos"] as const;
export type AgentPlatform = (typeof AGENT_PLATFORMS)[number];
export type AgentRelease = { version: string; platforms: AgentPlatform[] };

export const PLATFORM_NAMES: Record<AgentPlatform, string> = { linux: "Linux", windows: "Windows", macos: "macOS" };

/** Reads the manifest; null when nothing is released. Throws on one that half-claims a release. */
export function parseAgentRelease(raw: { version: string | null; platforms: string[] }): AgentRelease | null {
  const unknown = raw.platforms.filter((p) => !(AGENT_PLATFORMS as readonly string[]).includes(p));
  if (unknown.length > 0) throw new Error(`agentRelease.json: unknown platform ${unknown.join(", ")}`);
  if ((raw.version === null) !== (raw.platforms.length === 0)) throw new Error("agentRelease.json: set version and platforms together");
  if (raw.version === null) return null;
  // A release candidate is for the owner's own testing, so it's never offered.
  if (!/^\d+\.\d+\.\d+$/.test(raw.version)) throw new Error(`agentRelease.json: ${raw.version} is not a released version`);
  return { version: raw.version, platforms: raw.platforms as AgentPlatform[] };
}

export const AGENT_RELEASE = parseAgentRelease(manifest);

/** Whether to suggest installing the agent. Until there's a release, that advice is a dead end. */
export const AGENT_AVAILABLE = AGENT_RELEASE !== null;

const REPO = "andrew-barvas/hebrides-cyber";
const WORKFLOW = `${REPO}/.github/workflows/agent-release.yml`;

export type AgentDownload = { label: string; file: string; url: string };
export type InstallStep = { title: string; command: string };
/** One way to install: the files to choose from, and the commands for `files[0]`. */
export type InstallGuide = { platform: AgentPlatform; label: string; files: AgentDownload[]; steps: InstallStep[] };

/** The release's page: every file, its checksum and its signature. */
export function releaseUrl(version: string): string {
  return `https://github.com/${REPO}/releases/tag/agent-v${version}`;
}

/** The customer guide as it was at that release, with the cosign check that needs no account. */
export function guideUrl(version: string): string {
  return `https://github.com/${REPO}/blob/agent-v${version}/agent/INSTALL.md`;
}

/** How to check and install the agent, for the released platforms only. `token`
 *  is a freshly issued one, or null for a placeholder. */
export function installGuides(release: AgentRelease | null, token: string | null): InstallGuide[] {
  if (!release) return [];
  const { version, platforms } = release;
  const t = token ?? "<device token>";
  const download = (label: string, file: string): AgentDownload => ({
    label,
    file,
    url: `https://github.com/${REPO}/releases/download/agent-v${version}/${file}`,
  });
  const verify = (file: string): InstallStep => ({
    title: "Check it's genuine (needs the GitHub CLI, signed in). Stop if this fails.",
    command: `gh attestation verify ${file} --repo ${REPO} --signer-workflow ${WORKFLOW} --source-ref refs/tags/agent-v${version}`,
  });
  const unixEnrol: InstallStep = { title: "Connect this device and send the first report", command: `sudo hebrides-agent enrol --token ${t} && sudo hebrides-agent report` };

  const guides: InstallGuide[] = [];
  if (platforms.includes("linux")) {
    const deb = `hebrides-agent_${version}_amd64.deb`;
    const rpm = `hebrides-agent-${version}.x86_64.rpm`;
    guides.push(
      {
        platform: "linux",
        label: "Debian and Ubuntu",
        files: [download("x86-64", deb), download("ARM64", `hebrides-agent_${version}_arm64.deb`)],
        steps: [verify(deb), { title: "Install", command: `sudo apt install ./${deb}` }, unixEnrol],
      },
      {
        platform: "linux",
        label: "Fedora, RHEL, Rocky and Alma",
        files: [download("x86-64", rpm), download("ARM64", `hebrides-agent-${version}.aarch64.rpm`)],
        steps: [verify(rpm), { title: "Install", command: `sudo dnf install ./${rpm}` }, unixEnrol],
      },
    );
  }
  if (platforms.includes("windows")) {
    const zip = `hebrides-agent-${version}-windows-amd64.zip`;
    const dir = '"$env:ProgramFiles\\HebridesCyber"';
    guides.push({
      platform: "windows",
      label: "Windows (PowerShell, as Administrator)",
      files: [download("x64", zip), download("ARM64", `hebrides-agent-${version}-windows-arm64.zip`)],
      steps: [
        verify(zip),
        { title: "Install", command: `Expand-Archive ${zip} ${dir} -Force` },
        {
          title: "Connect this device, and keep its token readable by administrators only",
          command: `& "$env:ProgramFiles\\HebridesCyber\\hebrides-agent.exe" enrol --token ${t}; icacls "$env:ProgramData\\HebridesCyber" /inheritance:r /grant "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F"`,
        },
        {
          title: "Send the first report, then one every day",
          command: `& "$env:ProgramFiles\\HebridesCyber\\hebrides-agent.exe" report; & "$env:ProgramFiles\\HebridesCyber\\register-task.ps1"`,
        },
      ],
    });
  }
  if (platforms.includes("macos")) {
    const pkg = `hebrides-agent-${version}-macos.pkg`;
    guides.push({
      platform: "macos",
      label: "macOS 13 and later",
      files: [download("Intel and Apple silicon", pkg)],
      steps: [verify(pkg), { title: "Install", command: `sudo installer -pkg ${pkg} -target /` }, unixEnrol],
    });
  }
  return guides;
}

/** Says plainly what can't be installed yet; null once everything can. */
export function unavailableNote(release: AgentRelease | null): string | null {
  const missing = AGENT_PLATFORMS.filter((p) => !release?.platforms.includes(p)).map((p) => PLATFORM_NAMES[p]);
  if (missing.length === 0) return null;
  if (!release) return "The agent hasn't been released yet, so there's nothing to download for Linux, Windows or macOS. You can add devices now and install the agent when it's out.";
  return `${missing.join(" and ")} ${missing.length === 1 ? "isn't" : "aren't"} available yet. We'll only offer ${missing.length === 1 ? "it" : "them"} here once the download is signed.`;
}

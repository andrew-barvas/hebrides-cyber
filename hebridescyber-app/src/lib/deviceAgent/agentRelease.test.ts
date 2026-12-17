import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { AGENT_PLATFORMS, installGuides, parseAgentRelease, unavailableNote, type AgentRelease } from "./agentRelease";
import manifest from "./agentRelease.json";

const linux: AgentRelease = { version: "1.2.3", platforms: ["linux"] };
const all: AgentRelease = { version: "1.2.3", platforms: [...AGENT_PLATFORMS] };
const agentDir = path.resolve(__dirname, "../../../../agent");

describe("parseAgentRelease", () => {
  it("accepts the committed manifest", () => {
    expect(() => parseAgentRelease(manifest)).not.toThrow();
  });

  it("reads no release, and a release", () => {
    expect(parseAgentRelease({ version: null, platforms: [] })).toBeNull();
    expect(parseAgentRelease({ version: "1.2.3", platforms: ["linux"] })).toEqual(linux);
  });

  it.each([
    [{ version: null, platforms: ["linux"] }, /together/],
    [{ version: "1.2.3", platforms: [] }, /together/],
    [{ version: "1.2.3", platforms: ["linux", "bsd"] }, /unknown platform bsd/],
    [{ version: "1.2.3-rc.1", platforms: ["linux"] }, /not a released version/],
    [{ version: "v1.2.3", platforms: ["linux"] }, /not a released version/],
  ])("refuses %j", (raw, message) => {
    expect(() => parseAgentRelease(raw)).toThrow(message);
  });
});

describe("installGuides", () => {
  it("offers nothing before a release", () => {
    expect(installGuides(null, "hcd_x")).toEqual([]);
  });

  it("offers only the released platforms", () => {
    expect(installGuides(linux, "hcd_x").map((g) => g.label)).toEqual(["Debian and Ubuntu", "Fedora, RHEL, Rocky and Alma"]);
    expect(new Set(installGuides(all, null).map((g) => g.platform))).toEqual(new Set(AGENT_PLATFORMS));
  });

  it("checks the download before installing it, and enrols with the token", () => {
    const [deb] = installGuides(linux, "hcd_x");
    expect(deb.files[0].url).toBe("https://github.com/andrew-barvas/hebrides-cyber/releases/download/agent-v1.2.3/hebrides-agent_1.2.3_amd64.deb");
    expect(deb.steps.map((s) => s.command)).toEqual([
      "gh attestation verify hebrides-agent_1.2.3_amd64.deb --repo andrew-barvas/hebrides-cyber --signer-workflow andrew-barvas/hebrides-cyber/.github/workflows/agent-release.yml --source-ref refs/tags/agent-v1.2.3",
      "sudo apt install ./hebrides-agent_1.2.3_amd64.deb",
      "sudo hebrides-agent enrol --token hcd_x && sudo hebrides-agent report",
    ]);
    for (const g of installGuides(all, null)) {
      expect(g.steps[0].command).toContain(`gh attestation verify ${g.files[0].file} `);
      expect(g.steps.some((s) => s.command.includes("enrol --token <device token>"))).toBe(true);
    }
  });

  it("links exactly the files the release workflow publishes", () => {
    const script = readFileSync(path.join(agentDir, "packaging/release-assets.sh"), "utf8");
    const published = [...script.matchAll(/echo "(hebrides-agent[^"]+)"/g)].map((m) => m[1].replace("${version}", "1.2.3")).sort();
    const linked = installGuides(all, null).flatMap((g) => g.files.map((f) => f.file)).sort();
    expect(published.length).toBeGreaterThan(0);
    expect(linked).toEqual(published);
  });

  it("names the workflow that signs releases", () => {
    expect(() => readFileSync(path.join(agentDir, "../.github/workflows/agent-release.yml"))).not.toThrow();
  });
});

describe("unavailableNote", () => {
  it("names every platform that isn't released", () => {
    expect(unavailableNote(null)).toMatch(/hasn't been released yet.*Linux, Windows or macOS/);
    expect(unavailableNote(linux)).toMatch(/^Windows and macOS aren't available yet/);
    expect(unavailableNote({ version: "1.2.3", platforms: ["linux", "windows"] })).toMatch(/^macOS isn't available yet/);
    expect(unavailableNote(all)).toBeNull();
  });
});

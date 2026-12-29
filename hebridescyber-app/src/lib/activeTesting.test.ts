import { describe, it, expect, vi, beforeEach } from "vitest";

const state = vi.hoisted(() => ({ on: false }));
vi.mock("./activeTesting", async (original) => ({
  ...(await original<typeof import("./activeTesting")>()),
  activeTestingEnabled: () => state.on,
}));

import { ACTIVE_TESTING_OFF_SINCE } from "./activeTesting";
import { assessFindings } from "./exploitability/assess";
import { canDetectFromResults, planLifecycleSync, scanCoverage, type LifecycleDbRow } from "./findingLifecycle";
import { fullRetestRefusal, toolsForRecheck } from "./findingRetest";
import { enablesOffensiveTools, EXTENDED_TOOL_NAMES, isNonIntrusiveProfile, PASSIVE_TOOLS, resolveToolConfig, toolsSendTestInput, usesActiveTools, type ScanProfile } from "./scanProfiles";

const PROFILES: ScanProfile[] = ["safe", "full", "api", "cms", "osint", "exposure", "offensive", "ai-pentest"];
// Everything that sends test input, tries a list of paths or logins, or presses buttons.
const ACTIVE = ["sqlmap", "commix", "dalfox", "zapAjaxSpider", "kiterunner", "arjun", "whatwaf", "wpscan", "cmsmap", "sessionCheck", "apiSpecInjection", "contentDiscovery", "credentialSpray", "strix", "cairn"] as const;

beforeEach(() => {
  state.on = false;
});

describe("the switch itself", () => {
  it("is off in the code that ships", async () => {
    const real = await vi.importActual<typeof import("./activeTesting")>("./activeTesting");
    expect(real.activeTestingEnabled()).toBe(false);
  });
});

describe("which scans have to ask about an engagement", () => {
  it("is none of them while active testing is off", () => {
    for (const p of PROFILES) expect(usesActiveTools(p, { sqlmap: true })).toBe(false);
    expect(toolsSendTestInput([...EXTENDED_TOOL_NAMES], "offensive")).toBe(false);
  });

  it("is every one but the passive profiles once it is on", () => {
    state.on = true;
    expect(PROFILES.filter((p) => !usesActiveTools(p))).toEqual(["safe", "exposure"]);
    // A profile that isn't passive also re-proves findings, whatever its bundle switches off.
    expect(usesActiveTools("full", Object.fromEntries(EXTENDED_TOOL_NAMES.map((t) => [t, false])))).toBe(true);
  });

  it("includes a bundle that adds an active tool to a passive profile", () => {
    state.on = true;
    expect(usesActiveTools("safe", { sqlmap: true })).toBe(true);
    expect(usesActiveTools("safe", { httpx: true })).toBe(false);
    // Exposure never lets one in.
    expect(usesActiveTools("exposure", { sqlmap: true })).toBe(false);
  });

  it("asks about a single tool by what it sends", () => {
    state.on = true;
    for (const t of EXTENDED_TOOL_NAMES.filter((n) => !PASSIVE_TOOLS.has(n))) expect(toolsSendTestInput([t], "full"), t).toBe(true);
    // These have an active mode, which only the passive profiles turn off.
    for (const t of ["nuclei", "zap", "deepTls"] as const) {
      expect(toolsSendTestInput([t], "full"), t).toBe(true);
      expect(toolsSendTestInput([t], "exposure"), t).toBe(false);
    }
    expect(toolsSendTestInput(["nmap", "secretScan"], "full")).toBe(false);
  });
});

describe("with active testing off", () => {
  it.each(PROFILES)("'%s' runs no tool that sends test input", (profile) => {
    const config = resolveToolConfig(profile);
    expect(ACTIVE.filter((t) => config[t])).toEqual([]);
    expect(isNonIntrusiveProfile(profile)).toBe(true);
  });

  it("a scan bundle can't switch one back on", () => {
    const config = resolveToolConfig("full", Object.fromEntries(EXTENDED_TOOL_NAMES.map((t) => [t, true])));
    expect(ACTIVE.filter((t) => config[t])).toEqual([]);
  });

  it("the default scan keeps its passive checks", () => {
    const config = resolveToolConfig("full");
    for (const t of ["nuclei", "zap", "nmap", "deepTls", "secretScan", "dependencyManifest", "sast", "m365", "badsecrets", "jwtAnalysis", "katana"] as const) expect(config[t], t).toBe(true);
  });

  it("offensive profiles still meet the authorisation gate", () => {
    expect(enablesOffensiveTools("offensive")).toBe(true);
    expect(enablesOffensiveTools("ai-pentest")).toBe(true);
    expect(enablesOffensiveTools("full")).toBe(false);
  });

  it("a finding only an active tool can recheck is refused, and the reason isn't the customer's settings", () => {
    const target = { scan_profile: "api", scan_bundle_id: null, scan_window_start: null, scan_window_end: null, scan_window_tz: null };
    expect(toolsForRecheck(["sqlmap.sqli:id"], "api")).toEqual([]);
    expect(fullRetestRefusal("sqlmap.sqli:id", target, null, new Date())).toMatch(/active testing, which is switched off/);
    expect(fullRetestRefusal("custom-nuclei:mine", target, null, new Date())).toMatch(/active testing, which is switched off/);
    expect(fullRetestRefusal("nmap.open-port:22", { ...target, scan_profile: "full" }, null, new Date())).toBeNull();
    // Not part of the profile either way: still the customer's setting.
    expect(fullRetestRefusal("sqlmap.sqli:id", { ...target, scan_profile: "full" }, null, new Date())).toMatch(/scan profile no longer runs/);
  });
});

describe("the exploitability rating", () => {
  it("says no test input was sent, whatever the site's scan type", () => {
    const [a] = assessFindings([{ checkId: "exposure.exposed-file:/.env", severity: "high", title: "t", detail: "d", remediation: "" }], { host: "a.test", scanProfile: "full" });
    expect(a.nonIntrusive).toBe(true);
  });
});

describe("with active testing on", () => {
  it("the profiles are as they were", () => {
    state.on = true;
    expect(resolveToolConfig("api").sqlmap).toBe(true);
    expect(resolveToolConfig("full").arjun).toBe(true);
    expect(isNonIntrusiveProfile("full")).toBe(false);
    expect(isNonIntrusiveProfile("exposure")).toBe(true);
  });
});

describe("a passive run says nothing about what an active one found", () => {
  const held = { extended: { zap: { status: "completed", activeTestingOff: true }, nmap: { status: "completed" } } };
  const xss = { checkId: "zap.alert:Cross Site Scripting (Reflected)" };

  it("in a comparison of two scans", () => {
    const canDetect = canDetectFromResults(held);
    expect(canDetect(xss)).toBe(false);
    expect(canDetect({ ...xss, metadata: { foundWithoutActiveTesting: true } } as never)).toBe(true);
    expect(canDetect({ checkId: "nmap.open-port:22" })).toBe(true);
    expect(canDetectFromResults({ extended: { zap: { status: "completed" } } })(xss)).toBe(true);
  });

  const row = (last_seen_at: string): LifecycleDbRow => ({
    owner: "o", target_host: "a.test", check_id: xss.checkId, severity: "high", title: "x", source: "zap",
    first_seen_at: "2026-11-01T00:00:00Z", last_seen_at, last_scan_id: "s0", resolved_at: null, sla_warned_at: null, sla_breach_notified_at: null,
  });
  const sync = (last_seen_at: string, results: { extended: Record<string, unknown> } = held) =>
    planLifecycleSync({ owner: "o", host: "a.test", scanId: "s1", scanAt: "2027-02-01T00:00:00Z", existing: [row(last_seen_at)], current: [], coverage: scanCoverage(results.extended) });

  it("in the site's list of open findings, unless a passive run has seen it too", () => {
    expect(sync("2026-12-01T00:00:00Z")).toEqual([]);
    expect(sync(new Date(Date.parse(ACTIVE_TESTING_OFF_SINCE) + 1000).toISOString())[0].resolved_at).toBe("2027-02-01T00:00:00Z");
    expect(sync("2026-12-01T00:00:00Z", { extended: { zap: { status: "completed" } } })[0].resolved_at).toBe("2027-02-01T00:00:00Z");
  });
});

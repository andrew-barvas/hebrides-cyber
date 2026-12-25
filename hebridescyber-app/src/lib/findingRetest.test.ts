import { describe, expect, it, vi } from "vitest";

// These cover what runs with active testing on; activeTesting.test.ts covers it off.
vi.mock("@/lib/activeTesting", async (original) => ({ ...(await original<typeof import("@/lib/activeTesting")>()), activeTestingEnabled: () => true }));
import { EXTENDED_TOOL_PREFIXES } from "./extendedToolCheckIds";
import { extendedToolOf } from "./findingLifecycle";
import { fullRetestRefusal, recheckOutcome, recheckTools, retestOutcome, toolsForRecheck, type RetestTarget } from "./findingRetest";
import type { Finding } from "./scanners";

const NOON = new Date("2026-12-24T12:00:00Z");
const target = (over: Partial<RetestTarget> = {}): RetestTarget => ({ scan_profile: "full", scan_window_start: null, scan_window_end: null, scan_window_tz: null, ...over });
const finding = (checkId: string, more: Partial<Finding> = {}) => ({ checkId, severity: "high", title: "t", detail: "d", ...more }) as Finding;

describe("extendedToolOf", () => {
  it("names a tool for every deep-check prefix but the retired one", () => {
    expect(EXTENDED_TOOL_PREFIXES.filter((p) => extendedToolOf(`${p}.x`) === null)).toEqual(["xsser"]);
  });
  it("is null for a base check", () => {
    expect(extendedToolOf("headers.missing")).toBeNull();
  });
});

describe("fullRetestRefusal", () => {
  it("allows a finding whose tool the site's profile runs", () => {
    expect(fullRetestRefusal("nuclei.cve-1", target(), null, NOON)).toBeNull();
  });
  it("refuses a site that isn't monitored", () => {
    expect(fullRetestRefusal("nuclei.cve-1", null, null, NOON)).toMatch(/monitored/);
  });
  it("refuses when the profile, or the bundle over it, no longer runs the tool", () => {
    expect(fullRetestRefusal("sqlmap.sqli:id", target(), null, NOON)).toMatch(/no longer runs/);
    expect(fullRetestRefusal("nuclei.cve-1", target(), { base_profile: "full", tool_overrides: { nuclei: false } }, NOON)).toMatch(/no longer runs/);
    expect(fullRetestRefusal("xsser.old", target(), null, NOON)).toMatch(/no longer runs/);
  });
  it.each(["offensive", "ai-pentest"])("never starts the %s profile", (scan_profile) => {
    expect(fullRetestRefusal("nuclei.cve-1", target({ scan_profile }), null, NOON)).toMatch(/authorised testing/);
  });
  it("allows a customer's own check only where the profile runs those", () => {
    expect(fullRetestRefusal("custom-nuclei:internal-admin", target(), null, NOON)).toBeNull();
    // Exposure keeps nuclei but never sends a customer's own requests.
    expect(fullRetestRefusal("custom-nuclei:internal-admin", target({ scan_profile: "exposure" }), null, NOON)).toMatch(/no longer runs/);
    expect(fullRetestRefusal("nuclei.cve-1", target({ scan_profile: "exposure" }), null, NOON)).toBeNull();
  });
  it("respects the site's scan window", () => {
    const night = target({ scan_window_start: "22:00:00", scan_window_end: "06:00:00", scan_window_tz: "UTC" });
    expect(fullRetestRefusal("nuclei.cve-1", night, null, NOON)).toContain("between 22:00 and 06:00 (UTC)");
    expect(fullRetestRefusal("nuclei.cve-1", night, null, new Date("2026-12-24T23:00:00Z"))).toBeNull();
  });
});

describe("retestOutcome", () => {
  it("is still present when reported, or folded into another tool's finding", () => {
    expect(retestOutcome("tls.expiring", { findings: [finding("tls.expiring")] })).toBe("still_present");
    expect(retestOutcome("nuclei.a", { findings: [finding("zap.b", { corroboratedBy: [{ tool: "nuclei", checkId: "nuclei.a", title: "t" }] } as Partial<Finding>)] })).toBe("still_present");
  });
  it("is fixed for a customer's own check only when that template ran", () => {
    const id = "custom-nuclei:internal-admin";
    const results = (customNuclei: unknown, findings: Finding[] = []) => ({ findings, extended: { nuclei: { status: "completed" }, customNuclei } });
    expect(retestOutcome(id, { findings: [] })).toBe("not_checked");
    expect(retestOutcome(id, results({ status: "error", note: "x" }))).toBe("not_checked");
    expect(retestOutcome(id, results({ status: "completed", templatesRun: ["another"] }))).toBe("not_checked");
    expect(retestOutcome(id, results({ status: "completed", templatesRun: ["internal-admin"] }))).toBe("fixed");
    expect(retestOutcome(id, results({ status: "completed", templatesRun: ["internal-admin"] }, [finding(id)]))).toBe("still_present");
  });
  it("is fixed only when the check that found it ran", () => {
    expect(retestOutcome("tls.expiring", { findings: [], tls: { status: "checked" } })).toBe("fixed");
    expect(retestOutcome("tls.expiring", { findings: [], tls: { status: "error" } })).toBe("not_checked");
    expect(retestOutcome("nuclei.a", { findings: [] })).toBe("not_checked");
    expect(retestOutcome("workspace.adminsWithout2sv", { findings: [] })).toBe("not_checked");
    expect(retestOutcome("nuclei.a", { findings: [], extended: { nuclei: { status: "completed" } } })).toBe("fixed");
  });
});

describe("recheckTools", () => {
  it("names the one tool that found it", () => {
    expect(recheckTools(["nuclei.finding:x"])).toEqual(["nuclei"]);
    expect(recheckTools(["nmap.dangerous-port:6379"])).toEqual(["nmap"]);
    expect(recheckTools(["zap.10021"])).toEqual(["zap"]);
    expect(recheckTools(["api-spec.sqli:id"])).toEqual(["apiSpecInjection"]);
  });
  it("runs every tool that reported it, so one of them going quiet isn't a fix", () => {
    expect(recheckTools(["deep-tls.old", "nuclei.finding:tls"])).toEqual(["deepTls", "nuclei"]);
  });
  it.each([
    ["a basic check also reported it", ["nuclei.finding:x", "headers.missing"]],
    ["its tool needs what other tools find first", ["metadataLeak.author:u"]],
    ["it is about a connected account, not the site", ["cloudPosture.public-bucket"]],
    ["its tool is only for authorised testing", ["strix.finding:x"]],
    ["the crawl writes it, not ZAP", ["zap.redirect-only-target"]],
    ["its tool is retired", ["xsser.old"]],
    ["there is nothing to look for", []],
  ])("leaves it to a full scan when %s", (_why, ids) => {
    expect(recheckTools(ids)).toBeNull();
  });
});

describe("toolsForRecheck", () => {
  it("keeps to what the site's own profile runs", () => {
    expect(toolsForRecheck(["sqlmap.sqli:id"], "full")).toEqual([]);
    expect(toolsForRecheck(["sqlmap.sqli:id"], "api")).toEqual(["sqlmap"]);
    expect(toolsForRecheck(["nuclei.finding:x"], "full", { nuclei: false })).toEqual([]);
    expect(toolsForRecheck(["arjun.hidden-parameter:u"], "exposure", { arjun: true })).toEqual([]);
  });
});

describe("recheckOutcome", () => {
  const ids = ["nuclei.finding:x"];
  it("is fixed only when the tool finished and didn't see it", () => {
    expect(recheckOutcome(ids, { findings: [], extended: { nuclei: { status: "completed" } } })).toBe("fixed");
    expect(recheckOutcome(ids, { findings: [finding(ids[0])], extended: { nuclei: { status: "completed" } } })).toBe("still_present");
    for (const status of ["error", "not_configured", "partial"]) expect(recheckOutcome(ids, { findings: [], extended: { nuclei: { status } } })).toBe("not_checked");
    expect(recheckOutcome(ids, { findings: [], extended: {} })).toBe("not_checked");
  });
  it("needs every tool that reported it to agree", () => {
    const both = ["deep-tls.old", "nuclei.finding:tls"];
    expect(recheckOutcome(both, { findings: [], extended: { deepTls: { status: "completed" }, nuclei: { status: "error" } } })).toBe("not_checked");
    expect(recheckOutcome(both, { findings: [finding(both[1])], extended: { deepTls: { status: "completed" }, nuclei: { status: "completed" } } })).toBe("still_present");
  });
  it("respects what a finished tool says it couldn't look at", () => {
    const id = "network-exposure.service-cve:CVE-1";
    expect(recheckOutcome([id], { findings: [], extended: { networkExposure: { status: "completed", incompleteChecks: ["network-exposure.service-cve"] } } })).toBe("not_checked");
  });
});

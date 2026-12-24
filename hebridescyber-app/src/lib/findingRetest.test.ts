import { describe, expect, it } from "vitest";
import { EXTENDED_TOOL_PREFIXES } from "./extendedToolCheckIds";
import { extendedToolOf } from "./findingLifecycle";
import { fullRetestRefusal, retestOutcome, type RetestTarget } from "./findingRetest";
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
  it("is fixed only when the check that found it ran", () => {
    expect(retestOutcome("tls.expiring", { findings: [], tls: { status: "checked" } })).toBe("fixed");
    expect(retestOutcome("tls.expiring", { findings: [], tls: { status: "error" } })).toBe("not_checked");
    expect(retestOutcome("nuclei.a", { findings: [] })).toBe("not_checked");
    expect(retestOutcome("workspace.adminsWithout2sv", { findings: [] })).toBe("not_checked");
    expect(retestOutcome("nuclei.a", { findings: [], extended: { nuclei: { status: "completed" } } })).toBe("fixed");
  });
});

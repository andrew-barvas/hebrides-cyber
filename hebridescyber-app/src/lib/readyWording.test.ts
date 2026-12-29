import { describe, expect, it } from "vitest";
import { scoreCvss } from "./cvss";
import { COVERAGE_AREA_IDS } from "./engagementCoverage";
import { findingFields } from "./engagementFindingFields";
import { customerDetails } from "./findingLibrary";
import { READY_WORDING } from "./readyWording";
import { holdsSecret } from "./secretText";

const words = (e: (typeof READY_WORDING)[number]) => [e.title, e.business_impact, e.remediation];

describe("READY_WORDING", () => {
  it("has its own title and id for each entry, in title order", () => {
    const titles = READY_WORDING.map((e) => e.title.toLowerCase());
    expect(new Set(titles).size).toBe(titles.length);
    expect(new Set(READY_WORDING.map((e) => e.id)).size).toBe(READY_WORDING.length);
    for (const e of READY_WORDING) expect(e.id).toMatch(/^ready:[a-z0-9-]+$/);
    expect(titles).toEqual([...titles].sort((a, b) => a.localeCompare(b)));
  });

  it("covers every test area", () => {
    const used = new Set<string | null>(READY_WORDING.map((e) => e.area));
    expect(COVERAGE_AREA_IDS.filter((a) => !used.has(a))).toEqual([]);
  });

  it.each(READY_WORDING.map((e) => [e.title, e] as const))("%s: can be saved as a finding, and its severity fits its score", (_title, e) => {
    const parsed = findingFields.safeParse({ title: e.title, severity: e.severity, area: e.area, cvssVector: e.cvss_vector, businessImpact: e.business_impact, remediation: e.remediation });
    expect(parsed.error?.issues ?? []).toEqual([]);
    // Written out in full, so what is shown is what is saved.
    if (e.cvss_vector) expect(scoreCvss(e.cvss_vector)).toMatchObject({ vector: e.cvss_vector, rating: e.severity });
  });

  it("names no system or address, and holds nothing that looks like a password", () => {
    expect(READY_WORDING.filter((e) => holdsSecret(...words(e)) || customerDetails(words(e), []))).toEqual([]);
  });

  it("explains itself: what could happen, and what to do", () => {
    for (const e of READY_WORDING) {
      expect(e.business_impact.length, e.title).toBeGreaterThan(40);
      expect(e.remediation.length, e.title).toBeGreaterThan(60);
      // Placeholders would reach the customer if the tester missed one.
      expect(words(e).join(" "), e.title).not.toMatch(/\[|\]|TODO|XXX|\u2014/);
    }
  });
});

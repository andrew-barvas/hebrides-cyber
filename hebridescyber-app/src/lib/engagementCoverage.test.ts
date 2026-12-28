import { describe, expect, it } from "vitest";
import { COVERAGE_AREAS, COVERAGE_LISTS, areaName, byList, coverageProblem, coverageProgress, fullCoverage, guidesFor, readLists, type CoverageRow } from "./engagementCoverage";

const all = (change: Record<string, Partial<CoverageRow>> = {}) => fullCoverage(COVERAGE_LISTS[0].areas.map((a) => ({ area: a.id, status: "done", note: "", ...change[a.id] })));

describe("engagement coverage", () => {
  it("lists every area, not started until something is stored, and drops ones it doesn't know", () => {
    const entries = fullCoverage([
      { area: "ATHN", status: "done", note: "" },
      { area: "ZZZZ", status: "done", note: "" },
    ]);
    expect(entries).toHaveLength(12);
    expect(entries.filter((e) => e.status !== "not_started").map((e) => e.area)).toEqual(["ATHN"]);
  });

  it("counts progress out of the areas that apply", () => {
    expect(coverageProgress(all({ APIT: { status: "not_applicable", note: "No API" }, CRYP: { status: "in_progress" } }))).toEqual({ done: 10, applicable: 11 });
  });

  it("holds the report back until every area is accounted for, naming the open ones", () => {
    expect(coverageProblem("reported", all())).toBeNull();
    expect(coverageProblem("reported", all({ SESS: { status: "in_progress" } }))).toContain("Sessions");
    expect(coverageProblem("closed", fullCoverage([]))).toContain("Information gathering");
  });

  it("wants a reason for an area that doesn't apply, and at least one that was tested", () => {
    expect(coverageProblem("reported", all({ APIT: { status: "not_applicable" } }))).toContain("APIs");
    expect(coverageProblem("reported", all({ APIT: { status: "not_applicable", note: "No API" } }))).toBeNull();
    const none = fullCoverage(COVERAGE_LISTS[0].areas.map((a) => ({ area: a.id, status: "not_applicable", note: "n/a" })));
    expect(coverageProblem("reported", none)).toMatch(/at least one/i);
  });

  it("lets a stopped engagement be reported with areas not reached", () => {
    expect(coverageProblem("aborted", fullCoverage([]))).toBeNull();
  });

  it("gives every area of every list its own four-letter id", () => {
    const ids = COVERAGE_AREAS.map((a) => a.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of ids) expect(id).toMatch(/^[A-Z]{4}$/);
  });

  it("lists only the areas of the lists an engagement uses", () => {
    expect(fullCoverage([], ["api"]).map((e) => e.area)).toEqual(COVERAGE_LISTS[1].areas.map((a) => a.id));
    expect(byList(fullCoverage([], ["cloud", "web"])).map((l) => l.name)).toEqual(["Web application", "Cloud account"]);
  });

  it("doesn't ask about APIs twice, but never hides what was recorded", () => {
    expect(fullCoverage([], ["web", "api"]).some((e) => e.area === "APIT")).toBe(false);
    expect(fullCoverage([{ area: "APIT", status: "done", note: "" }], ["web", "api"]).some((e) => e.area === "APIT")).toBe(true);
  });

  it("falls back to the web list, and drops lists it doesn't know", () => {
    expect(readLists(undefined)).toEqual(["web"]);
    expect(readLists([])).toEqual(["web"]);
    expect(readLists(["cloud", "nope", "api"])).toEqual(["api", "cloud"]);
  });

  it("names the guides behind the areas shown", () => {
    expect(guidesFor(fullCoverage([]))).toBe("the OWASP Web Security Testing Guide");
    expect(guidesFor(fullCoverage([], ["web", "api"]))).toBe("the OWASP Web Security Testing Guide and the OWASP API Security Top 10 (2023)");
    expect(guidesFor([])).toBe("");
  });

  it("names areas, and nothing else", () => {
    expect(areaName("ATHZ")).toBe("Access control");
    expect(areaName("nope")).toBeNull();
    expect(areaName(null)).toBeNull();
  });
});

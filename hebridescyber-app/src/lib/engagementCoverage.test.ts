import { describe, expect, it } from "vitest";
import { COVERAGE_AREAS, areaName, coverageProblem, coverageProgress, fullCoverage, type CoverageRow } from "./engagementCoverage";

const all = (change: Record<string, Partial<CoverageRow>> = {}) => fullCoverage(COVERAGE_AREAS.map((a) => ({ area: a.id, status: "done", note: "", ...change[a.id] })));

describe("engagement coverage", () => {
  it("lists every area, not started until something is stored, and drops ones it doesn't know", () => {
    const entries = fullCoverage([
      { area: "ATHN", status: "done", note: "" },
      { area: "ZZZZ", status: "done", note: "" },
    ]);
    expect(entries).toHaveLength(COVERAGE_AREAS.length);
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
    const none = fullCoverage(COVERAGE_AREAS.map((a) => ({ area: a.id, status: "not_applicable", note: "n/a" })));
    expect(coverageProblem("reported", none)).toMatch(/at least one/i);
  });

  it("lets a stopped engagement be reported with areas not reached", () => {
    expect(coverageProblem("aborted", fullCoverage([]))).toBeNull();
  });

  it("names areas, and nothing else", () => {
    expect(areaName("ATHZ")).toBe("Access control");
    expect(areaName("nope")).toBeNull();
    expect(areaName(null)).toBeNull();
  });
});

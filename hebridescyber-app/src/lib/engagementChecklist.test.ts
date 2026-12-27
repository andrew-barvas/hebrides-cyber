import { describe, expect, it } from "vitest";
import { COVERAGE_AREAS, COVERAGE_LISTS, fullCoverage, testsLine } from "./engagementCoverage";
import { CHECKLIST, areaOfTest, checklistProblem, needsReason, testCounts, testsIn, testsLeft, withTestCounts, type ChecklistRow } from "./engagementChecklist";

const row = (test_id: string, status: ChecklistRow["status"], reason = "", note = ""): ChecklistRow => ({ test_id, status, reason, note });

/** How many tests WSTG v4.2 publishes in each area (checklist/checklist.json at its v4.2 tag, read 2026-12-27). */
const PUBLISHED: Record<string, number> = { INFO: 10, CONF: 11, IDNT: 5, ATHN: 10, ATHZ: 4, SESS: 9, INPV: 19, ERRH: 2, CRYP: 4, BUSL: 9, CLNT: 13, APIT: 1 };

describe("the catalogue", () => {
  it("has tests for every area, each with its own id that names the area", () => {
    for (const a of COVERAGE_AREAS) expect(testsIn(a.id).length, a.id).toBeGreaterThan(0);
    expect(new Set(CHECKLIST.map((t) => t.id)).size).toBe(CHECKLIST.length);
    expect(new Set(CHECKLIST.map((t) => t.name)).size).toBe(CHECKLIST.length);
    for (const t of CHECKLIST) {
      // The same pattern as the check in migration 164.
      expect(t.id).toMatch(/^(WSTG|API|CLOUD)-[A-Z]{4}-[0-9]{2}$/);
      expect(areaOfTest(t.id)).toBe(t.area);
    }
  });

  it("cites a WSTG test only where v4.2 has one", () => {
    for (const { id } of COVERAGE_LISTS[0].areas) {
      expect(testsIn(id).map((t) => t.id)).toEqual(Array.from({ length: PUBLISHED[id] }, (_, i) => `WSTG-${id}-${String(i + 1).padStart(2, "0")}`));
      for (const t of testsIn(id)) expect(t.reference).toBe(`${t.id}, OWASP Web Security Testing Guide v4.2`);
    }
  });

  it("cites only the area's own guide for APIs and cloud accounts", () => {
    for (const l of COVERAGE_LISTS.slice(1)) for (const a of l.areas) for (const t of testsIn(a.id)) expect(`the ${t.reference}`).toBe(l.guide);
  });

  it("says what is checked, never how", () => {
    for (const t of CHECKLIST) expect(t.name).not.toMatch(/[<>{}$|;`]|payload|exploit|inject|brute|fuzz|sqlmap|burp|nmap|metasploit|bypass|\.\.\//i);
  });
});

describe("an area's tests", () => {
  it("wants a reason only for a test left out", () => {
    expect((["not_started", "passed", "finding", "not_applicable", "not_tested"] as const).filter(needsReason)).toEqual(["not_applicable", "not_tested"]);
  });

  it("leaves an area whose checklist nobody has used exactly as it was", () => {
    expect(checklistProblem(["ERRH", "ATHN"], [])).toBeNull();
    expect(checklistProblem(["ERRH"], [row("WSTG-ATHN-01", "passed")])).toBeNull();
  });

  it("holds an area open while it has tests not started, and names it", () => {
    const one = [row("WSTG-ERRH-01", "passed")];
    expect(testsLeft("ERRH", one).map((t) => t.id)).toEqual(["WSTG-ERRH-02"]);
    expect(checklistProblem(["ERRH"], one)).toMatch(/Error handling \(1 test\)/);
    // Going back on the only test recorded still counts as having used it.
    expect(checklistProblem(["ERRH"], [row("WSTG-ERRH-01", "not_started")])).toMatch(/Error handling \(2 tests\)/);
    expect(checklistProblem(["ERRH"], [...one, row("WSTG-ERRH-02", "not_tested", "No access")])).toBeNull();
  });
});

describe("what the customer sees", () => {
  const rows = [
    row("WSTG-ATHZ-01", "passed", "", "private note"),
    row("WSTG-ATHZ-02", "finding"),
    row("WSTG-ATHZ-03", "not_tested", "No second account was supplied"),
    row("WSTG-ATHZ-04", "not_tested", "No second account was supplied"),
  ];

  it("counts tests, gives each reason once, and never says a finding was raised or shows a note", () => {
    const counts = testCounts("ATHZ", rows)!;
    expect(counts).toEqual({ total: 4, done: 2, notTested: 2, reasons: ["No second account was supplied"] });
    expect(testsLine(counts)).toBe("2 of 4 tests done. 2 not tested: No second account was supplied.");
  });

  it("leaves out tests that don't apply, and a reason's own full stop", () => {
    const counts = testCounts("ERRH", [row("WSTG-ERRH-01", "not_applicable", "x"), row("WSTG-ERRH-02", "not_tested", "Out of time.")])!;
    expect(testsLine(counts)).toBe("0 of 1 test done. 1 not tested: Out of time.");
    expect(testsLine({ total: 0, done: 0, notTested: 0, reasons: [] })).toBe("None of the tests in this area applied.");
  });

  it("adds nothing to an area without a checklist, or one that doesn't apply", () => {
    const entries = fullCoverage([{ area: "ATHZ", status: "in_progress", note: "" }, { area: "ERRH", status: "not_applicable", note: "None" }]);
    const shown = withTestCounts(entries, [...rows, row("WSTG-ERRH-01", "passed")]);
    expect(shown.filter((e) => e.tests).map((e) => e.area)).toEqual(["ATHZ"]);
    expect(shown.find((e) => e.area === "INFO")).toEqual(entries.find((e) => e.area === "INFO"));
  });
});

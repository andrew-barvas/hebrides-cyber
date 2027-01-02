import { describe, expect, it } from "vitest";
import { countScannerResults, needsSecondLook, scannerResultsText, type ScannerResults } from "./ruleOut";

const row = (check_id: string, status: string, over: object = {}) => ({ host: "a.example", check_id, severity: "high", status, source: "scan", rule_out_reason: null, ...over });
const item = (check_id: string, over: object = {}) => ({ host: "a.example", check_id, severity: "high", included: true, outcome: "confirmed", ...over });
const none = { false_alarm: 0, duplicate: 0, not_a_problem: 0, not_reproduced: 0 };

describe("countScannerResults", () => {
  it("counts each result once, by what was decided, and leaves out what was found by hand", () => {
    const got = countScannerResults({
      findings: [row("a", "confirmed"), row("b", "ruled_out", { rule_out_reason: "false_alarm" }), row("c", "ruled_out", { rule_out_reason: "duplicate", source: "import" }), row("d", "withdrawn"), row("e", "draft"), row("manual:1", "confirmed", { source: "manual" })],
      items: [item("a"), item("b", { included: false }), item("manual:1")],
      scanned: [{ host: "a.example", check_id: "a", severity: "high" }, { host: "a.example", check_id: "b", severity: "high" }],
    });
    expect(got).toEqual({ total: 5, confirmed: 1, ruled_out: { ...none, false_alarm: 1, duplicate: 1 }, withdrawn: 1, information: 0, open: 1 });
  });

  it("counts one that was never brought in, and one confirmed only in the report", () => {
    const scanned = ["x", "y", "z"].map((check_id) => ({ host: "a.example", check_id, severity: check_id === "z" ? "info" : "low" }));
    expect(countScannerResults({ findings: [], items: [item("x")], scanned })).toEqual({ total: 3, confirmed: 1, ruled_out: none, withdrawn: 0, information: 1, open: 1 });
  });

  it("doesn't count a draft as confirmed when the report leaves it out", () => {
    expect(countScannerResults({ findings: [row("a", "draft")], items: [item("a", { included: false })], scanned: [] })).toMatchObject({ confirmed: 0, open: 1 });
  });
});

describe("scannerResultsText", () => {
  const results = (over: Partial<ScannerResults>): ScannerResults => ({ total: 42, confirmed: 9, ruled_out: { ...none, false_alarm: 30, not_reproduced: 3 }, withdrawn: 0, information: 0, open: 0, ...over });

  it("says how many, and how many for each reason", () => {
    expect(scannerResultsText(results({}))).toEqual(["We checked 42 scanner results: 9 confirmed, 33 ruled out.", "Ruled out: 30 false alarms, 3 that couldn't be reproduced."]);
  });

  it("never says all were checked when some weren't settled", () => {
    const [line] = scannerResultsText(results({ total: 48, information: 4, open: 1, withdrawn: 1 }));
    expect(line).toBe("Scanners reported 48 results: 9 confirmed, 33 ruled out, 1 withdrawn, 4 for information only, 1 neither confirmed nor ruled out.");
  });

  it("speaks of one in the singular, and says nothing when there were none or none were counted", () => {
    expect(scannerResultsText(results({ total: 1, confirmed: 0, ruled_out: { ...none, false_alarm: 1 } }))).toEqual(["We checked 1 scanner result: 0 confirmed, 1 ruled out.", "Ruled out: 1 false alarm."]);
    expect(scannerResultsText(results({ total: 9, ruled_out: none }))).toEqual(["We checked 9 scanner results: 9 confirmed, 0 ruled out."]);
    expect(scannerResultsText(results({ total: 0 }))).toEqual([]);
    expect(scannerResultsText(null)).toEqual([]);
  });
});

it("asks for a second person for a high or critical one only when that is switched on, by the worst it has ever been", () => {
  expect(needsSecondLook({ severity: "high", worst_severity: "high" }, true)).toBe(true);
  expect(needsSecondLook({ severity: "low", worst_severity: "critical" }, true)).toBe(true);
  expect(needsSecondLook({ severity: "medium", worst_severity: "medium" }, true)).toBe(false);
  expect(needsSecondLook({ severity: "critical", worst_severity: "critical" }, false)).toBe(false);
});

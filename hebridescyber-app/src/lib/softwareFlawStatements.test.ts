import { describe, expect, it } from "vitest";
import { placeFlaws, statementState, type FlawStatement } from "./softwareFlawStatements";
import type { SoftwareListResult } from "./softwareLists";

const NOW = new Date("2026-12-29T15:00:00Z");
const flaw = (id: string, exploited = false) => ({ id, cves: [], severity: "high" as const, exploited, summary: "" });
const result = (exploited = false): SoftwareListResult => ({
  checked: 3,
  affected: [
    { e: "npm", n: "a", v: "1", flaws: ["X", "Y"], fixed: null },
    { e: "npm", n: "a", v: "2", flaws: ["X"], fixed: null },
  ],
  flaws: { X: flaw("X", exploited), Y: flaw("Y") },
  exploitedKnown: true,
  withoutDetails: 0,
});
const says = (version: string, flaw_id: string, over: Partial<FlawStatement> = {}): FlawStatement => ({
  id: `${version}${flaw_id}`, list_id: "l", ecosystem: "npm", part: "a", version, flaw_id, justification: "component_not_present", detail: "Not shipped at all", review_on: "2027-01-31", exploited_when_set: false, updated_at: "", ...over,
});

describe("statementState", () => {
  it("holds to the end of its review date, and no longer", () => {
    const at = (review_on: string) => statementState({ review_on, exploited_when_set: false }, { exploited: false }, NOW);
    expect(at("2026-12-29")).toBe("set_aside");
    expect(at("2026-12-28")).toBe("review_due");
  });

  it("stops holding when the flaw starts being used in attacks afterwards", () => {
    const at = (exploited_when_set: boolean) => statementState({ review_on: "2027-01-31", exploited_when_set }, { exploited: true }, NOW);
    expect(at(false)).toBe("now_exploited");
    expect(at(true)).toBe("set_aside");
  });
});

describe("placeFlaws", () => {
  it("counts everything when nothing has been said", () => {
    const got = placeFlaws("l", result(), [], NOW);
    expect([got.openParts, [...got.counted], got.setAside]).toEqual([2, ["X", "Y"], []]);
  });

  it("covers only the exact version, and only that list", () => {
    const got = placeFlaws("l", result(), [says("1", "X"), says("2", "X", { list_id: "other" })], NOW);
    expect(got.place({ e: "npm", n: "a", v: "1" }, "X").state).toBe("set_aside");
    expect(got.place({ e: "npm", n: "a", v: "2" }, "X").state).toBe("open");
    // Still in version 2, so the flaw itself still counts.
    expect(got.setAside).toEqual([]);
  });

  it("sets a flaw aside once it has been answered in every part, and a part once all its flaws are", () => {
    const got = placeFlaws("l", result(), [says("1", "X"), says("2", "X")], NOW);
    expect([got.openParts, [...got.counted], got.setAside]).toEqual([1, ["Y"], ["X"]]);
  });

  it("counts a flaw again when its answer has lapsed", () => {
    for (const [exploited, over] of [[false, { review_on: "2026-12-01" }], [true, {}]] as const) {
      const got = placeFlaws("l", result(exploited), [says("1", "X", over), says("2", "X", over)], NOW);
      expect(got.setAside).toEqual([]);
      expect(got.place({ e: "npm", n: "a", v: "1" }, "X").statement).not.toBeNull();
    }
  });
});

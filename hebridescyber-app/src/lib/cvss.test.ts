import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { bestNvdCvss, scoreCvss, scoreCvss31, scoreCvss40 } from "./cvss";

describe("bestNvdCvss", () => {
  const m = (baseScore: number, type = "Primary") => ({ type, cvssData: { baseScore, vectorString: `v${baseScore}` } });

  it("prefers 3.x so scores stay comparable, then 4.0, then 2.0", () => {
    expect(bestNvdCvss({ cvssMetricV31: [m(7.5)], cvssMetricV40: [m(9.3)] })).toEqual({ score: 7.5, vector: "v7.5", version: "3.1" });
    expect(bestNvdCvss({ cvssMetricV40: [m(9.3)], cvssMetricV2: [m(5)] })).toEqual({ score: 9.3, vector: "v9.3", version: "4.0" });
    expect(bestNvdCvss({ cvssMetricV2: [m(5)] })?.version).toBe("2.0");
  });

  it("prefers NVD's own score to another's", () => {
    expect(bestNvdCvss({ cvssMetricV40: [m(6, "Secondary"), m(9.3)] })?.score).toBe(9.3);
  });

  it("says nothing when there is no score, never zero", () => {
    expect(bestNvdCvss(undefined)).toBeNull();
    expect(bestNvdCvss({ cvssMetricV31: [], cvssMetricV40: [{ type: "Primary" }] })).toBeNull();
  });
});

describe("scoreCvss31", () => {
  // Published scores: the specification's examples and well-known NVD entries.
  it.each([
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10, "critical"],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "medium"],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "high"],
    ["CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, "high"],
    ["CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9, "medium"],
    ["CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4, "medium"],
    ["CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6, "low"],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0, "none"],
  ])("scores %s as %s", (vector, score, rating) => {
    expect(scoreCvss31(vector)).toEqual({ vector, score, rating });
  });

  it("accepts any order and case, and gives the standard order back", () => {
    expect(scoreCvss31(" cvss:3.1/c:h/i:h/a:h/av:n/ac:l/pr:n/ui:n/s:u ")?.vector).toBe("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
  });

  it.each([
    ["nothing", ""],
    ["another version", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"],
    ["a missing metric", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H"],
    ["a repeated metric", "CVSS:3.1/AV:N/AV:N/PR:N/UI:N/S:U/C:H/I:H/A:H"],
    ["an unknown value", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"],
    ["an unknown scope", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:X/C:H/I:H/A:H"],
    ["temporal metrics", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P"],
    ["a built-in property name", "CVSS:3.1/AV:constructor/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"],
  ])("refuses %s", (_what, vector) => {
    expect(scoreCvss31(vector)).toBeNull();
  });
});

describe("scoreCvss40", () => {
  // From FIRST's own calculator.
  it.each([
    ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10, "critical"],
    ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3, "critical"],
    ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", 8.7, "high"],
    ["CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.5, "high"],
    ["CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N", 5.3, "medium"],
    ["CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 1, "low"],
    ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0, "none"],
  ])("scores %s as %s", (vector, score, rating) => {
    expect(scoreCvss40(vector)).toEqual({ vector, score, rating });
  });

  // Every base vector there is, against what FIRST's calculator (commit c5b0d409) gave for the
  // same list in the same order. Their code isn't kept here, only a hash of its 104,976 answers.
  it("gives FIRST's score for every base vector", () => {
    const values = { AV: "NALP", AC: "LH", AT: "NP", PR: "NLH", UI: "NPA", VC: "HLN", VI: "HLN", VA: "HLN", SC: "HLN", SI: "HLN", SA: "HLN" };
    let vectors = ["CVSS:4.0"];
    for (const [metric, letters] of Object.entries(values)) vectors = vectors.flatMap((v) => [...letters].map((l) => `${v}/${metric}:${l}`));
    expect(vectors).toHaveLength(104_976);
    const scores = vectors.map((v) => scoreCvss40(v)?.score.toFixed(1)).join(",");
    expect(createHash("sha256").update(scores).digest("hex")).toBe("cc6d403f2e6b89abd6997c0ea6f902cfa80d39cfafb8ee63e62e11434f76e016");
  }, 60_000);

  it("accepts any order and case, and gives the standard order back", () => {
    expect(scoreCvss40(" cvss:4.0/sa:n/si:n/sc:n/va:h/vi:h/vc:h/ui:n/pr:n/at:n/ac:l/av:n ")?.vector).toBe("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N");
  });

  it.each([
    ["nothing", ""],
    ["a missing metric", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N"],
    ["a repeated metric", "CVSS:4.0/AV:N/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"],
    ["a 3.1 value", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:R/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"],
    ["the environmental safety value", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:S/SA:N"],
    ["threat metrics", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P"],
    ["3.1 metrics", "CVSS:4.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"],
    ["a built-in property name", "CVSS:4.0/AV:constructor/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"],
  ])("refuses %s", (_what, vector) => {
    expect(scoreCvss40(vector)).toBeNull();
  });
});

describe("scoreCvss", () => {
  it("scores either version and says which", () => {
    expect(scoreCvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toMatchObject({ version: "3.1", score: 9.8 });
    expect(scoreCvss("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")).toMatchObject({ version: "4.0", score: 9.3 });
    expect(scoreCvss("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toBeNull();
  });
});

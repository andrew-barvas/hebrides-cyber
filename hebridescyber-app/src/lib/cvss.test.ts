import { describe, expect, it } from "vitest";
import { bestNvdCvss, scoreCvss31 } from "./cvss";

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

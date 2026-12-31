import { describe, expect, it } from "vitest";
import { MAX_FINDING_CVES, cveIdsIn, parseCveIds } from "./cveIds";

describe("parseCveIds", () => {
  it("takes commas, spaces and lower case, once each", () => {
    expect(parseCveIds(" cve-2026-12345, CVE-2026-12345\nCVE-2026-0001 ")).toEqual({ ids: ["CVE-2026-12345", "CVE-2026-0001"], bad: [] });
    expect(parseCveIds("")).toEqual({ ids: [], bad: [] });
  });
  it("says what isn't one, rather than dropping it", () => {
    expect(parseCveIds("CVE-26-1, CVE-2026-0001x")).toEqual({ ids: [], bad: ["CVE-26-1", "CVE-2026-0001X"] });
  });
});

describe("cveIdsIn", () => {
  it("finds each id in what a tool wrote", () => {
    expect(cveIdsIn("nuclei:cve-2026-1234", "Fixes CVE-2026-1234 and (CVE-2025-99999).", null)).toEqual(["CVE-2026-1234", "CVE-2025-99999"]);
  });
  it("isn't fooled by part of a longer word, and stops at the most a finding holds", () => {
    expect(cveIdsIn("XCVE-2026-1234 CVE-2026-1234A CVE-2026-12")).toEqual([]);
    expect(cveIdsIn(Array.from({ length: 40 }, (_, i) => `CVE-2026-${1000 + i}`).join(" "))).toHaveLength(MAX_FINDING_CVES);
  });
});

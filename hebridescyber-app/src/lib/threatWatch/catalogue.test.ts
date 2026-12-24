import { describe, expect, it } from "vitest";
import {
  buildSnapshot,
  isExploitLink,
  isIsoDate,
  kevDraft,
  kevDraftSlug,
  matchRuleSchema,
  publishProblems,
  readSnapshot,
  rulesFromRanges,
  threatDraftSchema,
  type ThreatDraft,
} from "./catalogue";
import { STARTER_THREATS } from "./starters";
import type { CveTechRanges, KevAddition } from "../emergingThreats";

const base = (): ThreatDraft =>
  threatDraftSchema.parse({
    slug: "nemesiis",
    name: "NemesIIS",
    severity: "critical",
    summary: "A flaw in .NET Framework.",
    affectedText: ".NET Framework 4.8",
    fixText: "Install the December update.",
    mitigationText: "",
    blogSlug: "",
    disclosedAt: "2026-12-08",
    cves: ["cve-2026-142748"],
    rules: [],
    safeChecks: [],
    guidance: [
      { kind: "fix", text: "Install it", linkUrl: "https://msrc.microsoft.com/x" },
      { kind: "after_patch", text: "Check for intruders" },
    ],
    sources: [{ kind: "vendor", url: "https://msrc.microsoft.com/x", title: "Advisory", retrievedAt: "2026-12-14" }],
  });

const rule = {
  id: "nemesiis-agent-kb",
  source: "agent_dotnet_update",
  product: "dotnet_framework",
  applies_if: { os_family: "windows", iis_installed: true },
  vulnerable_if: { kb_missing_any: ["KB5137287"], release_in: [{ gte: "4.8", lt: "4.9" }] },
  fixed_if: { kb_present_any: ["KB5137287"] },
  requires: [{ cpu_feature: "avx512vbmi", unknown_means: "possibly" }],
  verdict_when_vulnerable: "exposed",
  confidence: "high",
};

describe("isIsoDate", () => {
  it("accepts real dates and refuses rolled-over or malformed ones", () => {
    expect(isIsoDate("2026-12-08")).toBe(true);
    expect(isIsoDate("2026-02-31")).toBe(false);
    expect(isIsoDate("8 Dec 2026")).toBe(false);
  });
});

describe("isExploitLink", () => {
  it("refuses exploit archives and GitHub code, allows advisories", () => {
    expect(isExploitLink("https://www.exploit-db.com/exploits/1")).toBe(true);
    expect(isExploitLink("https://packetstormsecurity.com/files/1")).toBe(true);
    expect(isExploitLink("https://github.com/someone/poc")).toBe(true);
    expect(isExploitLink("https://raw.githubusercontent.com/a/b/c")).toBe(true);
    expect(isExploitLink("https://github.com/advisories/GHSA-xxxx")).toBe(false);
    expect(isExploitLink("https://msrc.microsoft.com/update-guide")).toBe(false);
    expect(isExploitLink("not a url")).toBe(false);
  });

  it("allows a project's own security advisory on GitHub, and nothing else in that repository", () => {
    expect(isExploitLink("https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7")).toBe(false);
    expect(isExploitLink("https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7/")).toBe(false);
    expect(isExploitLink("https://github.com/vitejs/vite/security/advisories")).toBe(false);
    expect(isExploitLink("https://GitHub.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7?tab=x")).toBe(false);
    // Anything else under the repository stays refused: code, files, PRs, a fake advisory id.
    expect(isExploitLink("https://github.com/vitejs/vite/blob/main/poc.js")).toBe(true);
    expect(isExploitLink("https://github.com/vitejs/vite/security")).toBe(true);
    expect(isExploitLink("https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7/poc")).toBe(true);
    expect(isExploitLink("https://github.com/vitejs/vite/security/advisories/not-an-id")).toBe(true);
    expect(isExploitLink("https://raw.githubusercontent.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7")).toBe(true);
    expect(isExploitLink("https://gist.github.com/x/security/advisories/GHSA-p4f5-76q4-ffq7")).toBe(true);
  });
});

describe("matchRuleSchema", () => {
  it("accepts the §5.2 shape", () => {
    expect(matchRuleSchema.parse(rule)).toMatchObject({ id: "nemesiis-agent-kb", confidence: "high" });
  });

  it("refuses unknown keys, sources, empty conditions and bad KB numbers", () => {
    expect(matchRuleSchema.safeParse({ ...rule, run: "code" }).success).toBe(false);
    expect(matchRuleSchema.safeParse({ ...rule, source: "shell" }).success).toBe(false);
    expect(matchRuleSchema.safeParse({ ...rule, vulnerable_if: {} }).success).toBe(false);
    expect(matchRuleSchema.safeParse({ ...rule, vulnerable_if: { kb_missing_any: ["5137287"] } }).success).toBe(false);
    expect(matchRuleSchema.safeParse({ ...rule, vulnerable_if: { version_in: [{}] } }).success).toBe(false);
    expect(matchRuleSchema.safeParse({ ...rule, vulnerable_if: { release_in: [{}] } }).success).toBe(false);
    expect(matchRuleSchema.safeParse({ ...rule, id: "Bad Id" }).success).toBe(false);
  });
});

describe("threatDraftSchema", () => {
  it("normalises CVEs and empty optionals", () => {
    const d = base();
    expect(d.cves).toEqual(["CVE-2026-142748"]);
    expect(d.mitigationText).toBeNull();
    expect(d.blogSlug).toBeNull();
    expect(d.guidance[1].linkUrl).toBeNull();
  });

  it("refuses duplicates, bad slugs, http links, exploit links and unlisted safe checks", () => {
    const input = { ...base(), cves: ["CVE-2026-1111", "CVE-2026-1111"] };
    expect(threatDraftSchema.safeParse(input).success).toBe(false);
    expect(threatDraftSchema.safeParse({ ...base(), slug: "Bad Slug" }).success).toBe(false);
    // A threat with a page's own name could never be opened.
    for (const slug of ["portfolio", "exposures", "views"]) expect(threatDraftSchema.safeParse({ ...base(), slug }).success).toBe(false);
    expect(threatDraftSchema.safeParse({ ...base(), rules: [rule, rule] }).success).toBe(false);
    expect(threatDraftSchema.safeParse({ ...base(), safeChecks: ["nuclei.anything"] }).success).toBe(false);
    expect(threatDraftSchema.safeParse({ ...base(), sources: [{ kind: "vendor", url: "http://x.test", title: "t" }] }).success).toBe(false);
    expect(threatDraftSchema.safeParse({ ...base(), sources: [{ kind: "blog", url: "https://www.exploit-db.com/x", title: "t" }] }).success).toBe(false);
    expect(threatDraftSchema.safeParse({ ...base(), disclosedAt: "2026-02-31" }).success).toBe(false);
    expect(threatDraftSchema.safeParse({ ...base(), extra: 1 }).success).toBe(false);
  });
});

describe("publishProblems", () => {
  it("is empty for a complete draft and lists every gap otherwise", () => {
    expect(publishProblems(base())).toEqual([]);
    const empty = { ...base(), summary: "", affectedText: "", fixText: "", cves: [], sources: [] };
    expect(publishProblems(empty)).toHaveLength(5);
  });
});

describe("buildSnapshot", () => {
  it("is a frozen deep copy the draft can't reach", () => {
    const draft = base();
    const snap = buildSnapshot(draft, { version: 2, publishedAt: "2026-12-14T00:00:00Z", changeNote: "  KB list  " });
    expect(snap).toMatchObject({ schema: 1, version: 2, changeNote: "KB list", slug: "nemesiis", cves: ["CVE-2026-142748"] });
    expect(snap.guidance.fix).toEqual([{ text: "Install it", linkUrl: "https://msrc.microsoft.com/x" }]);
    expect(snap.guidance.afterPatch).toEqual([{ text: "Check for intruders", linkUrl: null }]);
    draft.summary = "edited later";
    draft.cves.push("CVE-2099-1");
    expect(snap.summary).toBe("A flaw in .NET Framework.");
    expect(snap.cves).toEqual(["CVE-2026-142748"]);
    expect(Object.isFrozen(snap)).toBe(true);
    expect(Object.isFrozen(snap.guidance.fix[0])).toBe(true);
    expect(() => {
      (snap as { name: string }).name = "x";
    }).toThrow();
    expect(buildSnapshot(draft, { version: 1, publishedAt: "x" }).changeNote).toBeNull();
  });

  it("reads back only snapshots this code understands", () => {
    const snap = buildSnapshot(base(), { version: 1, publishedAt: "2026-12-14T00:00:00Z" });
    expect(readSnapshot(JSON.parse(JSON.stringify(snap)))).toMatchObject({ slug: "nemesiis" });
    expect(readSnapshot(null)).toBeNull();
    expect(readSnapshot({ schema: 2 })).toBeNull();
    expect(readSnapshot({ schema: 1, slug: "x" })).toBeNull();
  });
});

describe("KEV drafts", () => {
  const addition: KevAddition = {
    cveId: "CVE-2026-140097",
    vendorProject: "Vite",
    product: "Vite",
    vulnerabilityName: "Vite Improper Encoding or Escaping of Output Vulnerability",
    dateAdded: "2026-12-11",
    ransomware: false,
  };
  const ranges: CveTechRanges = {
    cveId: addition.cveId,
    byTech: new Map([
      ["Apache", [{ source: "nvd", startIncluding: "2.4.0", endExcluding: "2.4.62" }, { source: "nvd", exact: "2.2.1", conditional: true }]],
      ["IIS", [{ source: "nvd" }]],
    ]),
  };

  it("builds one web_tech rule per technology from the E-68 ranges, dropping boundless ones", () => {
    const rules = rulesFromRanges(ranges);
    expect(rules).toHaveLength(1);
    expect(rules[0]).toMatchObject({
      id: "web-apache",
      source: "web_tech",
      product: "Apache",
      vulnerable_if: { version_in: [{ startIncluding: "2.4.0", endExcluding: "2.4.62" }, { exact: "2.2.1", conditional: true }] },
      verdict_when_vulnerable: "exposed",
      confidence: "medium",
    });
    expect(rulesFromRanges(null)).toEqual([]);
  });

  it("drafts a threat with the KEV fields, a CISA source and a severity from ransomware use", () => {
    const d = kevDraft(addition, ranges, "2026-12-14");
    expect(d.threat).toMatchObject({ slug: kevDraftSlug(addition.cveId), name: addition.vulnerabilityName, severity: "high", origin: "kev_auto", status: "draft" });
    expect(d.threat.slug).toBe("kev-cve-2026-140097");
    expect(d.cve).toEqual({ cve_id: addition.cveId, kev_date_added: "2026-12-11", kev_ransomware: false });
    expect(d.source).toMatchObject({ kind: "cisa", retrieved_at: "2026-12-14" });
    expect(d.rules).toHaveLength(1);
    const ransom = kevDraft({ ...addition, ransomware: true, vulnerabilityName: null, vendorProject: null, product: null }, null, "2026-12-14");
    expect(ransom.threat).toMatchObject({ severity: "critical", name: addition.cveId, affected_text: "" });
  });
});

describe("starter threats", () => {
  it("all validate; the published ones are ready to publish; IIS2Bleed stays a draft", () => {
    for (const s of STARTER_THREATS) {
      const d = threatDraftSchema.parse(s.draft);
      if (s.publish) expect(publishProblems(d)).toEqual([]);
      expect(d.sources.every((src) => !isExploitLink(src.url))).toBe(true);
    }
    expect(STARTER_THREATS.map((s) => [s.draft.slug, s.publish])).toEqual([
      ["nemesiis", true],
      ["java4shell", true],
      ["iis2bleed", false],
    ]);
  });

  it("never tells a customer they are safe", () => {
    const text = JSON.stringify(STARTER_THREATS);
    expect(text).not.toMatch(/\bsafe\b|\bsecure\b/i);
  });
});

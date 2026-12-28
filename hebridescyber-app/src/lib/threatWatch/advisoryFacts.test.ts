import { describe, expect, it } from "vitest";
import { NO_FILTER, factNotes, filterThreats, isRemoteUnauthenticated, sourceName, summariseFacts, vectorInWords, type AdvisoryFactRow } from "./advisoryFacts";

const row = (over: Partial<AdvisoryFactRow> = {}): AdvisoryFactRow => ({
  cve_id: "CVE-2026-1000",
  feed: "msrc",
  vendor: null, title: null, advisory_url: "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-1000",
  advisory_title: "Microsoft Security Update Guide: CVE-2026-1000",
  product: "Windows",
  signal: "critical",
  score: 9.8,
  vector: null,
  exploited: false,
  publicly_disclosed: false,
  exploitability: null,
  cwes: [],
  affected: [],
  affected_total: 0,
  fixes: [{ kb: "5143581", build: null, restart: "yes", products: [] }],
  disclosed_at: "2026-12-08",
  revised_at: null,
  retrieved_at: "2026-12-16T12:00:00Z",
  ...over,
});

describe("vectors", () => {
  it("puts a CVSS vector into words", () => {
    expect(vectorInWords("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U")).toBe("over the network · no sign-in needed · no user action needed");
    expect(vectorInWords("CVSS:3.1/AV:L/AC:L/PR:L/UI:R")).toBe("needs local access · needs an ordinary account · needs a user to do something");
    expect(vectorInWords(null)).toBeNull();
    expect(vectorInWords("CVSS:3.1/AC:L")).toBeNull();
    expect([isRemoteUnauthenticated("CVSS:3.1/AV:N/PR:N/UI:N"), isRemoteUnauthenticated("CVSS:3.1/AV:N/PR:N/UI:R"), isRemoteUnauthenticated(null)]).toEqual([true, false, false]);
  });
});

describe("sourceName", () => {
  it("names the vendor by its host, and the others by kind", () => {
    expect(sourceName({ kind: "vendor", url: "https://msrc.microsoft.com/x" })).toBe("Microsoft");
    expect(sourceName({ kind: "vendor", url: "https://www.oracle.com/security-alerts/x.html" })).toBe("Oracle");
    expect(sourceName({ kind: "vendor", url: "https://notmicrosoft.com/x" })).toBe("Vendor");
    expect(sourceName({ kind: "vendor", url: "nope" })).toBe("Vendor");
    expect(["cisa", "ncsc", "nvd", "blog"].map((kind) => sourceName({ kind, url: "https://x.test" }))).toEqual(["CISA", "NCSC", "NVD", "Briefing"]);
  });
});

describe("factNotes", () => {
  it("says nothing when the sources agree and an update is listed", () => {
    expect(factNotes([row()], null)).toEqual([]);
    expect(factNotes([], "2026-12-10")).toEqual([]);
  });

  it("points out different scores, different exploitation claims, and a missing update", () => {
    expect(factNotes([row(), row({ feed: "oracle", score: 10, fixes: [] })], null)).toEqual(["Scores differ: Microsoft 9.8, Oracle 10.0."]);
    expect(factNotes([row(), row({ feed: "ncsc", score: null, exploited: true, fixes: [] })], "2026-12-10")).toEqual(["Reported as exploited by CISA and NCSC, but not by Microsoft."]);
    // Oracle's file never says, so it can't disagree.
    expect(factNotes([row({ feed: "oracle", fixes: [] })], "2026-12-10")).toEqual([]);
    expect(factNotes([row({ exploited: true, fixes: [] })], null)).toEqual(["Microsoft's feed lists no update for this. Read the advisory for what to do."]);
  });
});

describe("the admin list", () => {
  it("takes the highest score, and counts a KEV listing as exploited", () => {
    expect(summariseFacts([{ score: 8.1, exploited: false }, { score: 9.8, exploited: false }], null)).toEqual({ score: 9.8, exploited: false });
    expect(summariseFacts([], "2026-12-10")).toEqual({ score: null, exploited: true });
    expect(summariseFacts([{ score: null, exploited: true }], null)).toEqual({ score: null, exploited: true });
  });

  const items = [
    { name: "IIS flaw", slug: "a", cves: ["CVE-2026-105519"], sources: ["Microsoft"], score: 8.1, exploited: true },
    { name: "KEV thing", slug: "b", cves: ["CVE-2025-1"], sources: ["CISA"], score: null, exploited: true },
    { name: "WebLogic", slug: "c", cves: ["CVE-2026-91569"], sources: ["Oracle"], score: 10, exploited: false },
  ];
  const slugs = (f: Partial<typeof NO_FILTER>) => filterThreats(items, { ...NO_FILTER, ...f }).map((t) => t.slug);

  it("filters by text, source and exploitation, and sorts by score with unscored last", () => {
    expect(slugs({})).toEqual(["a", "b", "c"]);
    expect(slugs({ text: " 91569 " })).toEqual(["c"]);
    expect(slugs({ text: "iis" })).toEqual(["a"]);
    expect(slugs({ source: "CISA" })).toEqual(["b"]);
    expect(slugs({ exploitedOnly: true, sort: "score" })).toEqual(["a", "b"]);
    expect(slugs({ sort: "score" })).toEqual(["c", "a", "b"]);
  });
});

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  advisoryDraft,
  cveIdsIn,
  findOracleCsafLink,
  logSafe,
  msrcDocumentIds,
  msrcSignal,
  ncscSlug,
  oracleProduct,
  parseFeedDate,
  parseMsrcDocument,
  parseNcscRss,
  parseOracleCsaf,
  parseOracleRss,
  parseRssItems,
  plainText,
  rankCandidates,
  type AdvisoryCandidate,
  type MsrcFacts,
  type OracleAdvisory,
} from "./advisoryFeeds";
import { NO_FACTS } from "./advisoryFacts";
import { threatDraftSchema } from "./catalogue";

// Recorded on 2026-12-14 from the live feeds and trimmed (docs/THREAT-WATCH.md §20.9).
const FIXTURES = join(__dirname, "__fixtures__", "advisories");
const text = (name: string) => readFileSync(join(FIXTURES, name), "utf8");
const json = (name: string) => JSON.parse(text(name)) as unknown;

const NOW = new Date("2026-12-14T12:00:00Z");

describe("plain text and logs", () => {
  it("drops markup, entities and control characters, and caps the length", () => {
    expect(plainText("<p>IIS &amp; ASP.NET</p>\n\tflaw\u0007", 100)).toBe("IIS & ASP.NET flaw");
    expect(plainText("x".repeat(50), 10)).toHaveLength(10);
    expect(plainText(42, 10)).toBe("");
  });

  it("never lets feed text issue a workflow command", () => {
    expect(logSafe("::set-output name=x::y\n::error::boom")).toBe(":set-output name=x:y :error:boom");
  });

  it("finds each CVE once, upper-cased", () => {
    expect(cveIdsIn("cve-2026-109618 and CVE-2026-109619, again CVE-2026-109618; not CVE-26-1")).toEqual(["CVE-2026-109618", "CVE-2026-109619"]);
  });

  it("reads a zone-less MSRC date-time as UTC", () => {
    expect(parseFeedDate("2026-12-10T08:00:00")?.toISOString()).toBe("2026-12-10T08:00:00.000Z");
    expect(parseFeedDate("Tue, 17 Nov 2026 13:00:00 -0700")?.toISOString()).toBe("2026-11-17T20:00:00.000Z");
    expect(parseFeedDate("not a date")).toBeNull();
  });
});

describe("RSS", () => {
  it("refuses a document that declares a DOCTYPE or an entity", () => {
    expect(parseRssItems('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa">]><rss><channel><item><title>&a;</title></item></channel></rss>')).toBeNull();
  });

  it("refuses something that isn't RSS", () => {
    expect(parseRssItems("<html><body>maintenance</body></html>")).toBeNull();
    expect(parseRssItems("<<<")).toBeNull();
  });

  it("reads a single item and keeps text as text", () => {
    const items = parseRssItems("<rss><channel><item><title>2026</title><link>https://x</link></item></channel></rss>");
    expect(items).toEqual([{ title: "2026", link: "https://x", description: "", pubDate: "" }]);
  });
});

describe("Microsoft", () => {
  it("reads only the months the window touches and MSRC revised in it", () => {
    expect(msrcDocumentIds(json("msrc-updates.json"), NOW)).toEqual(["2026-Dec", "2026-Nov"]);
    // Mid-month, the window no longer reaches November.
    expect(msrcDocumentIds(json("msrc-updates.json"), new Date("2026-12-20T00:00:00Z"))).toEqual(["2026-Dec"]);
    // The 1999 "Mariner Release Notes" document was revised recently but isn't a month in the window.
    expect(msrcDocumentIds({ value: [{ ID: "1999-Sep", CurrentReleaseDate: "2026-12-13T00:00:00Z" }] }, NOW)).toEqual([]);
    expect(msrcDocumentIds({ error: "throttled" }, NOW)).toBeNull();
    // A list with nothing in it we know is a changed format, not a quiet month.
    expect(msrcDocumentIds({ value: [] }, NOW)).toBeNull();
    expect(msrcDocumentIds({ value: [{ Id: "2026-Dec", Released: "2026-12-13T00:00:00Z" }] }, NOW)).toBeNull();
  });

  it("drafts exploited, critical-and-reachable and high-and-likely CVEs from the December document", () => {
    const { candidates, problem } = parseMsrcDocument(json("msrc-2026-Dec.json"), NOW);
    expect(problem).toBeNull();
    const byCve = Object.fromEntries(candidates.map((c) => [c.cveId, c]));
    expect(Object.keys(byCve).sort()).toEqual([
      "CVE-2026-105519", // IIS: Exploitation Detected
      "CVE-2026-122273", // 7.5, network, Exploitation More Likely
      "CVE-2026-130095", // 9.8, network, no privileges or interaction
      "CVE-2026-132575", // the same, Exchange Server
      "CVE-2026-139934", // Exploited: Yes
      "CVE-2026-142748", // NemesIIS: Exploited: Yes
    ]);
    // Not drafted: Exchange Online (no customer action), the Linux and Chromium CVEs MSRC republishes,
    // and a local kernel privilege escalation that is only "more likely".
    for (const cve of ["CVE-2026-128173", "CVE-2026-142952", "CVE-2026-141683", "CVE-2026-122514"]) expect(byCve[cve]).toBeUndefined();

    expect(byCve["CVE-2026-142748"]).toMatchObject({
      feed: "msrc",
      key: "CVE-2026-142748",
      title: ".NET Framework Remote Code Execution Vulnerability",
      exploited: true,
      signal: "exploited",
      severity: "critical",
      score: 9.8,
      source: { url: "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748" },
    });
    expect(byCve["CVE-2026-105519"]).toMatchObject({ signal: "exploited", severity: "critical", score: 8.1, product: "Microsoft Internet Information Services", disclosedAt: "2026-12-10" });
    expect(byCve["CVE-2026-122273"]).toMatchObject({ signal: "likely", severity: "high" });
    expect(byCve["CVE-2026-132575"]).toMatchObject({ signal: "critical", severity: "critical", exploited: false });
  });

  it("keeps the window: a November CVE last revised before it is not drafted, one revised in it is", () => {
    const { candidates } = parseMsrcDocument(json("msrc-2026-Nov.json"), NOW);
    expect(candidates.map((c) => c.cveId)).toEqual(["CVE-2026-112732"]);
    // A month later, nothing from November is in the window.
    expect(parseMsrcDocument(json("msrc-2026-Nov.json"), new Date("2027-01-20T00:00:00Z")).candidates).toEqual([]);
  });

  it("reports a document it can't read as a problem, not as nothing new", () => {
    expect(parseMsrcDocument({ message: "Service unavailable" }, NOW).problem).toMatch(/not a CVRF document/);
    const renamed = parseMsrcDocument({ Vulnerability: [{ Cve: "CVE-2026-1111", Revisions: [{ Date: "2026-12-13T00:00:00Z" }] }] }, NOW);
    expect(renamed).toEqual({ candidates: [], problem: expect.stringMatching(/format we don't recognise/) });
  });

  it("applies the rule in order", () => {
    const base: MsrcFacts = { customerActionRequired: "Yes", cna: "Microsoft", exploited: false, moreLikely: false, score: 9.8, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", microsoftCritical: true };
    expect(msrcSignal(base)).toBe("critical");
    expect(msrcSignal({ ...base, customerActionRequired: "No", exploited: true })).toBeNull();
    expect(msrcSignal({ ...base, cna: "Chrome", exploited: true })).toBe("exploited");
    expect(msrcSignal({ ...base, cna: "Chrome" })).toBeNull();
    expect(msrcSignal({ ...base, vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H" })).toBeNull();
    expect(msrcSignal({ ...base, score: 8.8, vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N", moreLikely: true })).toBe("likely");
    expect(msrcSignal({ ...base, score: 7.8, vector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N", moreLikely: true })).toBeNull();
    expect(msrcSignal({ ...base, score: 6.9, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N", moreLikely: true })).toBeNull();
    expect(msrcSignal({ ...base, score: null, vector: null })).toBeNull();
  });
});

describe("Oracle", () => {
  const NOV_20 = new Date("2026-11-20T12:00:00Z");

  it("lists the advisories in the window and tells a Security Alert from a patch update", () => {
    const read = parseOracleRss(text("oracle-rss.xml"), NOV_20);
    expect(read?.advisories).toEqual([
      { title: "Oracle Critical Security Patch Update Advisory - November 2026", url: "https://www.oracle.com/security-alerts/cspunov2026.html", publishedAt: "2026-11-17", kind: "patch_update" },
    ]);
    const june = parseOracleRss(text("oracle-rss.xml"), new Date("2026-06-12T00:00:00Z"));
    expect(june?.advisories.map((a) => [a.url, a.kind])).toEqual([["https://www.oracle.com/security-alerts/alert-cve-2026-35273.html", "alert"]]);
    expect(parseOracleRss(text("oracle-rss.xml"), NOW)?.advisories).toEqual([]);
  });

  it("skips an RSS link that isn't on Oracle's security-alerts pages", () => {
    const rss = `<rss><channel><item><title>Oracle Security Alert</title><link>https://www.0racle.com/security-alerts/a.html</link><pubDate>Tue, 17 Nov 2026 13:00:00 -0700</pubDate></item></channel></rss>`;
    expect(parseOracleRss(rss, NOV_20)).toEqual({ advisories: [], skipped: [expect.stringMatching(/links off Oracle/)] });
  });

  it("finds the CSAF link on the advisory page, and only Oracle's own", () => {
    expect(findOracleCsafLink(text("oracle-cspunov2026.html"))).toBe("https://www.oracle.com/docs/tech/security-alerts/cspunov2026csaf.json");
    expect(findOracleCsafLink('<a href="https://evil.example/docs/tech/security-alerts/xcsaf.json">x</a>')).toBeNull();
    expect(findOracleCsafLink("<p>no link</p>")).toBeNull();
  });

  it("drafts only the 10.0, remote, unauthenticated CVEs from a patch update", () => {
    const advisory: OracleAdvisory = { title: "Oracle Critical Security Patch Update Advisory - November 2026", url: "https://www.oracle.com/security-alerts/cspunov2026.html", publishedAt: "2026-11-17", kind: "patch_update" };
    const { candidates, problem } = parseOracleCsaf(json("oracle-cspunov2026csaf.json"), advisory);
    expect(problem).toBeNull();
    expect(candidates.map((c) => c.cveId).sort()).toEqual(["CVE-2026-114784", "CVE-2026-114835", "CVE-2026-91569"]);
    expect(candidates.find((c) => c.cveId === "CVE-2026-91569")).toMatchObject({
      title: "CVE-2026-91569 in Oracle WebLogic Server",
      product: "Oracle WebLogic Server",
      severity: "critical",
      signal: "critical",
      source: { url: advisory.url, title: advisory.title },
    });
  });

  it("drafts every high CVE in an out-of-band Security Alert", () => {
    const advisory: OracleAdvisory = { title: "Oracle Security Alert Advisory - CVE-2026-35273", url: "https://www.oracle.com/security-alerts/alert-cve-2026-35273.html", publishedAt: "2026-06-11", kind: "alert" };
    const { candidates } = parseOracleCsaf(json("oracle-cve-2026-35273csaf.json"), advisory);
    expect(candidates).toEqual([expect.objectContaining({ cveId: "CVE-2026-35273", signal: "vendor_alert", severity: "critical", product: "PeopleSoft Enterprise PeopleTools" })]);
  });

  it("reads the product from Oracle's description wording", () => {
    expect(oracleProduct("Vulnerability in Oracle Secure Backup (component: Backup and Restore).")).toBe("Oracle Secure Backup");
    expect(oracleProduct("Something else entirely")).toBeNull();
  });

  it("reports a file that isn't CSAF as a problem", () => {
    expect(parseOracleCsaf({ html: "<p>moved</p>" }, { title: "t", url: "u", publishedAt: "2026-11-17", kind: "alert" }).problem).toBe("not a CSAF document");
  });
});

describe("NCSC", () => {
  it("drafts the NemesIIS alert by its CVE and ignores ordinary news", () => {
    const read = parseNcscRss(text("ncsc-news.xml"), NOW);
    expect(read?.candidates).toEqual([
      expect.objectContaining({
        feed: "ncsc",
        key: "CVE-2026-142748",
        cveId: "CVE-2026-142748",
        title: "Active exploitation of vulnerability affecting Microsoft .NET Framework ASP.NET",
        exploited: true,
        severity: "critical",
        signal: "ncsc_alert",
        disclosedAt: "2026-12-09",
        source: { url: "https://www.ncsc.gov.uk/news/active-exploitation-of-vulnerability-affecting-microsoft-net-framework-aspnet", title: expect.stringMatching(/^NCSC: Active exploitation/) },
      }),
    ]);
  });

  it("drafts one per CVE an alert names, and an alert that names none by its link", () => {
    const php = parseNcscRss(text("ncsc-news.xml"), new Date("2026-10-25T00:00:00Z"));
    expect(php?.candidates.map((c) => c.key)).toEqual(["CVE-2026-109618", "CVE-2026-109619"]);
    const citrix = parseNcscRss(text("ncsc-news.xml"), new Date("2026-10-01T00:00:00Z"));
    expect(citrix?.candidates).toEqual([
      expect.objectContaining({ key: "ncsc-exploitation-of-vulnerabilities-affecting-citrix-netscaler-adc-and-citrix-n", cveId: null, exploited: true }),
    ]);
  });

  it("builds a slug from the link, or none", () => {
    expect(ncscSlug("https://www.ncsc.gov.uk/news/critical-security-issue-affecting-php")).toBe("ncsc-critical-security-issue-affecting-php");
    expect(ncscSlug("https://www.ncsc.gov.uk/")).toBeNull();
    expect(ncscSlug("not a url")).toBeNull();
  });

  it("skips an alert linking off www.ncsc.gov.uk", () => {
    const rss = `<rss><channel><item><title>Alert: exploitation of a vulnerability</title><link>https://github.com/someone/poc</link><pubDate>Wed, 09 Dec 2026 12:00:00 +0000</pubDate></item></channel></rss>`;
    expect(parseNcscRss(rss, NOW)).toEqual({ candidates: [], skipped: [expect.stringMatching(/links off www.ncsc.gov.uk/)] });
  });

  it("can't be read when it isn't RSS, or holds nothing we can date", () => {
    expect(parseNcscRss("<html>Service unavailable</html>", NOW)).toBeNull();
    for (const inside of ["", "<item><title>Alert: exploitation</title><link>https://www.ncsc.gov.uk/news/x</link><date>9 December</date></item>"]) {
      expect(parseNcscRss(`<rss><channel><title>News</title>${inside}</channel></rss>`, NOW)).toBeNull();
      expect(parseOracleRss(`<rss><channel><title>News</title>${inside}</channel></rss>`, NOW)).toBeNull();
    }
  });
});

describe("the details kept for the curator (§20.10)", () => {
  const msrc = (id: string) => parseMsrcDocument(json("msrc-2026-Dec.json"), NOW).candidates.find((c) => c.cveId === id)!.facts;

  it("keeps Microsoft's exploitation status, weakness, products and updates", () => {
    const iis = msrc("CVE-2026-105519");
    expect(iis).toMatchObject({ publiclyDisclosed: true, exploitability: "detected", cwes: ["CWE-41"], affectedTotal: 14 });
    expect(iis.fixes[0]).toEqual({
      kb: "5143581",
      build: "10.0.14393.9784",
      restart: "yes",
      products: ["Windows 10 Version 1607 for 32-bit Systems", "Windows 10 Version 1607 for x64-based Systems", "Windows Server 2016", "Windows Server 2016 (Server Core installation)"],
    });
    // Office lists a build and release notes, no KB and no restart.
    expect(msrc("CVE-2026-130095").fixes[0]).toMatchObject({ kb: null, build: "16.0.14334.21116", restart: null });
    expect(msrc("CVE-2026-139934").fixes).toEqual([]);
  });

  it("keeps Oracle's affected versions and revision date", () => {
    const advisory: OracleAdvisory = { title: "November", url: "https://www.oracle.com/security-alerts/cspunov2026.html", publishedAt: "2026-11-17", kind: "patch_update" };
    const weblogic = parseOracleCsaf(json("oracle-cspunov2026csaf.json"), advisory).candidates.find((c) => c.cveId === "CVE-2026-91569")!.facts;
    expect(weblogic).toMatchObject({ affectedTotal: 4, fixes: [], exploitability: null, revisedAt: "2026-12-04T17:00:00.000Z" });
    expect(weblogic.affected).toContain("Oracle WebLogic Server Version 12.2.1.4.0");
  });

  it("never keeps vendor prose or links, and drops values that don't match their pattern", () => {
    const all = JSON.stringify(parseMsrcDocument(json("msrc-2026-Dec.json"), NOW).candidates.map((c) => c.facts));
    expect(all).not.toMatch(/https?:|<p>|attacker/i);

    const doc = json("msrc-2026-Dec.json") as { ProductTree: unknown; Vulnerability: Array<Record<string, unknown>> };
    const iis = doc.Vulnerability.find((v) => v.CVE === "CVE-2026-105519")!;
    iis.CWE = [{ ID: "CWE-41; run this" }, { ID: "see https://x.test" }];
    iis.CVSSScoreSets = [{ BaseScore: 8.1, Vector: "AV:N run this" }];
    iis.Remediations = [{ Type: 2, Description: { Value: "curl x | sh" }, FixedBuild: "<b>1</b>", ProductID: ["nope"] }];
    iis.ProductStatuses = [{ Type: 3, ProductID: ["p1", "unknown"] }];
    doc.ProductTree = { FullProductName: [{ ProductID: "p1", Value: "<i>Windows</i>\nServer" }] };
    const facts = parseMsrcDocument(doc, NOW).candidates.find((c) => c.cveId === "CVE-2026-105519")!.facts;
    expect(facts).toMatchObject({ cwes: [], vector: null, fixes: [], affected: ["Windows Server"], affectedTotal: 1 });
  });
});

describe("ranking and the draft", () => {
  const c = (over: Partial<AdvisoryCandidate>): AdvisoryCandidate => ({
    feed: "msrc",
    key: "CVE-2026-1000",
    cveId: "CVE-2026-1000",
    title: "Flaw",
    product: "Windows",
    score: 9.8,
    exploited: false,
    signal: "critical",
    severity: "critical",
    disclosedAt: "2026-12-08",
    source: { url: "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-1000", title: "Microsoft Security Update Guide: CVE-2026-1000" },
    facts: NO_FACTS,
    ...over,
  });

  it("puts exploited first, then the higher score", () => {
    const ranked = rankCandidates([c({ key: "a", score: 9.8 }), c({ key: "b", score: 7.5, exploited: true }), c({ key: "c", score: null }), c({ key: "d", score: 10 })]);
    expect(ranked.map((x) => x.key)).toEqual(["b", "d", "a", "c"]);
  });

  it("builds a draft the catalogue's own schema accepts", () => {
    const d = advisoryDraft(c({}), "2026-12-14");
    expect(d.threat).toEqual({
      slug: "adv-cve-2026-1000",
      name: "Flaw",
      severity: "critical",
      affected_text: "Windows (from the vendor advisory; check it for affected versions).",
      disclosed_at: "2026-12-08",
      origin: "advisory_auto",
      status: "draft",
    });
    expect(d.source).toEqual({ kind: "vendor", url: "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-1000", title: "Microsoft Security Update Guide: CVE-2026-1000", retrieved_at: "2026-12-14" });
    const parsed = threatDraftSchema.safeParse({
      slug: d.threat.slug,
      name: d.threat.name,
      severity: d.threat.severity,
      summary: "",
      affectedText: d.threat.affected_text,
      fixText: "",
      disclosedAt: d.threat.disclosed_at,
      cves: [d.cveId],
      rules: [],
      safeChecks: [],
      guidance: [],
      sources: [{ kind: d.source.kind, url: d.source.url, title: d.source.title, retrievedAt: d.source.retrieved_at }],
    });
    expect(parsed.success).toBe(true);
  });

  it("keys an NCSC alert without a CVE by its slug, with an ncsc source", () => {
    const d = advisoryDraft(c({ feed: "ncsc", cveId: null, key: "ncsc-some-alert", product: null, source: { url: "https://www.ncsc.gov.uk/news/some-alert", title: "NCSC: Some alert" } }), "2026-12-14");
    expect(d.threat.slug).toBe("ncsc-some-alert");
    expect(d.threat.affected_text).toBe("");
    expect(d.source.kind).toBe("ncsc");
  });
});

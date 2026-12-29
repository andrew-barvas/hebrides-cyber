import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { advisoryDraft } from "./advisoryFeeds";
import { NVD_VENDORS, nvdQueryUrl, parseNvdPage, unknownNvdVendors, type NvdVendor } from "./nvdFeed";
import { kindOf } from "./vulnKinds";

// Recorded from NVD on 2026-12-27, without the descriptions, which we never read.
const recorded = JSON.parse(readFileSync(join(__dirname, "__fixtures__", "advisories", "nvd.json"), "utf8")) as Record<string, { vulnerabilities: Array<{ cve: Record<string, unknown> }> }>;
const NOW = new Date("2026-12-27T12:00:00Z");
const vendor = (source: string): NvdVendor => NVD_VENDORS.find((v) => v.source === source)!;
const read = (source: string, now = NOW) => parseNvdPage(recorded[source], vendor(source), now);

/** One made-up record, changed as the test needs. */
const record = (over: Record<string, unknown> = {}) => ({
  id: "CVE-2026-1000", published: "2026-12-20T10:00:00.000", lastModified: "2026-12-21T10:00:00.000", vulnStatus: "Analyzed",
  metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.8, vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" } }] },
  affected: [{ affectedData: [{ product: "Widget", versions: [{ version: "1.0", lessThan: "1.5", status: "affected" }] }] }],
  weaknesses: [], references: [], ...over,
});
const parse = (...cves: unknown[]) => parseNvdPage({ totalResults: cves.length, vulnerabilities: cves.map((cve) => ({ cve })) }, vendor("psirt@cisco.com"), NOW);
const score = (baseScore: number, vectorString: string) => ({ cvssMetricV31: [{ cvssData: { baseScore, vectorString } }] });

describe("the recorded answers", () => {
  it("reads a flaw being exploited, on CISA's word", () => {
    const [c] = read("psirt@fortinet.com").candidates;
    expect(c).toMatchObject({ feed: "nvd", vendor: "Fortinet", cveId: "CVE-2026-142383", title: "Fortinet FortiWeb Path Traversal Vulnerability", score: 9.8, exploited: true, signal: "exploited", severity: "critical", disclosedAt: "2026-12-09" });
    // "Up to" doesn't say which version has the fix, so none is claimed.
    expect(c.facts.fixes).toEqual([]);
    expect(c.facts.affected).toContain("Fortinet FortiWeb 8.0.2 to 8.0.5");
  });

  it("reads a critical one nobody has reported being used, and leaves out a lesser one", () => {
    const page = read("PSIRT@sonicwall.com");
    expect(page.read).toBe(2);
    expect(page.candidates.map((c) => [c.cveId, c.signal, c.source.url])).toEqual([["CVE-2026-152654", "critical", "https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0024"]]);
  });

  it("finds the fixed versions however the maker lists them", () => {
    const builds = (source: string) => read(source).candidates[0].facts.fixes.map((f) => f.build);
    expect(builds("security@vmware.com")).toContain("9.1.2");
    expect(builds("f5sirt@f5.com")).toEqual(expect.arrayContaining(["21.1.0.4.0.48.3-EHF", "17.5.1.11.0.177.12-EHF"]));
    expect(builds("security@mozilla.org")).toEqual(["162"]);
  });

  it("names the maker once", () => {
    expect(read("product-security@apple.com").candidates[0].product).toBe("Apple iOS and iPadOS, macOS");
    expect(read("security@wordfence.com").candidates[0]).toMatchObject({ vendor: "WordPress plugins", product: expect.stringMatching(/\(WordPress plugin\)$/) });
  });
});

describe("makers added on 2026-12-29", () => {
  const NOW_29 = new Date("2026-12-29T12:00:00Z");
  it("reads the critical IBM flaw that was missed", () => {
    expect(read("psirt@us.ibm.com", NOW_29).candidates[0]).toMatchObject({ vendor: "IBM", cveId: "CVE-2026-13261", title: expect.stringMatching(/^IBM /), signal: "critical", source: { url: "https://www.ibm.com/support/pages/node/7301977" } });
  });

  it("calls HPE by its short name in a title, and by CISA's in the filter", () => {
    const [c] = read("security-alert@hpe.com", NOW_29).candidates;
    expect(c.vendor).toBe("Hewlett Packard Enterprise (HPE)");
    expect(c.title).toMatch(/^HPE (?!.*HPE)/);
    const two = [{ affectedData: ["Widget", "Gadget"].map((product) => ({ product, versions: [{ version: "1.0", status: "affected" }] })) }];
    expect(parseNvdPage({ totalResults: 1, vulnerabilities: [{ cve: record({ affected: two }) }] }, vendor("security-alert@hpe.com"), NOW).candidates[0].product).toBe("HPE Widget, Gadget");
  });

  it("links NVD when the maker has one page for every advisory, so each flaw gets its own draft", () => {
    expect(read("cve@jetbrains.com", NOW_29).candidates[0]).toMatchObject({ vendor: "JetBrains", source: { url: "https://nvd.nist.gov/vuln/detail/CVE-2026-136858" } });
  });

  it("lists each source once", () => {
    expect(new Set(NVD_VENDORS.map((v) => v.source.toLowerCase())).size).toBe(NVD_VENDORS.length);
  });
});

describe("a range with an end we can't use", () => {
  it("is never written as if it were one version", () => {
    const affected = [{ affectedData: [{ product: "Widget", versions: [{ status: "affected", version: "7.0.1", lessThanOrEqual: "7.0.*" }, { status: "affected", version: "8.0", lessThan: "*" }, { status: "affected", version: "9.1.2" }] }] }];
    const [c] = parse(record({ affected, metrics: score(9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") })).candidates;
    expect(c.facts.affected).toEqual(["Cisco Widget from 7.0.1", "Cisco Widget from 8.0", "Cisco Widget 9.1.2"]);
  });
});

describe("parseNvdPage", () => {
  it("wants a critical score that needs no sign-in and no click", () => {
    const why = (metrics: unknown) => parse(record({ metrics })).candidates.map((c) => c.signal);
    expect(why(score(9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))).toEqual(["critical"]);
    expect(why(score(9.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H"))).toEqual([]);
    expect(why(score(9.3, "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"))).toEqual([]);
    expect(why(score(8.9, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"))).toEqual([]);
    expect(why({})).toEqual([]);
  });

  it("takes only CISA's word that something is being exploited", () => {
    const ssvc = (role: string, exploitation: string) => ({ ssvcV203: [{ ssvcData: { role, options: [{ exploitation }] } }] });
    const why = (over: Record<string, unknown>) => parse(record(over)).candidates.map((c) => c.signal);
    expect(why({ metrics: ssvc("CISA Coordinator", "active") })).toEqual(["exploited"]);
    expect(why({ metrics: ssvc("CISA Coordinator", "poc") })).toEqual([]);
    expect(why({ metrics: ssvc("Someone", "active") })).toEqual([]);
    expect(why({ metrics: {}, cisaExploitAdd: "2026-12-20" })).toEqual(["exploited"]);
  });

  it("leaves out an old flaw that was only edited, and a rejected one", () => {
    expect(parse(record({ published: "2022-04-15T10:00:00.000" }), record({ vulnStatus: "Rejected" }))).toMatchObject({ candidates: [], read: 2, problem: null });
  });

  it("links only to the maker's own site, and otherwise to NVD", () => {
    const from = (...urls: string[]) => {
      const c = parse(record({ references: urls.map((url) => ({ url })) })).candidates[0];
      return [c.source.url, advisoryDraft(c, "2026-12-27").source.kind];
    };
    const own = "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-x";
    expect(from("https://blog.example/how-it-works", own)).toEqual([own, "vendor"]);
    const nvd = ["https://nvd.nist.gov/vuln/detail/CVE-2026-1000", "nvd"];
    expect(from("https://sec.cloudapps.cisco.com.evil.example/x")).toEqual(nvd);
    expect(from("http://sec.cloudapps.cisco.com/x")).toEqual(nvd);
    expect(from("javascript:alert(1)")).toEqual(nvd);
  });

  it("keeps names and versions as plain text", () => {
    const [c] = parse(record({ affected: [{ affectedData: [{ product: "<b>Wid</b>get\n::error::x", versions: [{ version: "<i>1</i>", lessThan: "<script>", status: "affected" }] }] }] })).candidates;
    expect(JSON.stringify(c)).not.toMatch(/[<>]|\\n/);
    expect(c.facts.fixes).toEqual([]);
  });

  it("leaves out a product that is only listed as safe", () => {
    const [c] = parse(record({ affected: [{ affectedData: [{ product: "Safe", defaultStatus: "unaffected", versions: [{ version: "1", status: "unaffected" }] }, { product: "Widget", defaultStatus: "affected" }] }] })).candidates;
    expect(c.product).toBe("Cisco Widget");
  });

  it("says when the answer isn't one it knows", () => {
    expect(parseNvdPage(undefined, NVD_VENDORS[0], NOW).problem).toBe("not a list of CVEs");
    expect(parse({ nothing: true }).problem).toMatch(/format/);
    expect(parse().problem).toBeNull();
  });

  it("gives every weakness it names a kind the filters know", () => {
    for (const id of [89, 78, 94, 502, 79, 918, 22, 434, 798, 121, 787, 125, 416, 843, 306, 269, 862, 200, 400]) {
      const [c] = parse(record({ weaknesses: [{ description: [{ value: `CWE-${id}` }] }] })).candidates;
      expect([id, kindOf(c.title).id]).not.toEqual([id, "other"]);
    }
  });
});

describe("the request", () => {
  it("asks for one maker's changes in the last fortnight", () => {
    const p = new URL(nvdQueryUrl(vendor("psirt@cisco.com"), NOW)).searchParams;
    expect(Object.fromEntries(p)).toEqual({ sourceIdentifier: "psirt@cisco.com", lastModStartDate: "2026-12-13T12:00:00.000Z", lastModEndDate: "2026-12-27T12:00:00.000Z" });
  });
  it("knows a maker by any of its names, whatever the case", () => {
    expect(unknownNvdVendors({ sources: [{ sourceIdentifiers: NVD_VENDORS.map((v) => v.source.toUpperCase()) }] })).toEqual([]);
    expect(unknownNvdVendors({ sources: [] })).toHaveLength(NVD_VENDORS.length);
    expect(unknownNvdVendors({ error: "x" })).toBeNull();
  });
});

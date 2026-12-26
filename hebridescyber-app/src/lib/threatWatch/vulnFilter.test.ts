import { describe, expect, it } from "vitest";
import { activeFilters, filterFromParams, filterItems, filterToQuery, groupByDay, LIKELIHOOD_OPTIONS, NO_VULN_FILTER, searchItems, withinSlips, type ListItem, type VulnFilter } from "./vulnFilter";
import { kindOf } from "./vulnKinds";

const item = (key: string, vendor: string, product: string, name: string, over: Partial<ListItem> = {}): ListItem => ({
  key, href: `/threats/${key.toLowerCase()}`, cves: [key], vendor, product, name, kind: kindOf(name).id, date: "2026-12-18", exploited: true, ransomware: false, critical: false, score: null, cwes: [], epss: null, sources: ["cisa"], ...over,
});
const ITEMS = [
  item("CVE-2026-118158", "Microsoft", "Microsoft Exchange Server", "Microsoft Exchange Server Remote Code Execution Vulnerability", { exploited: false, critical: true, score: 9.8, sources: ["msrc"], date: "2026-12-08" }),
  item("CVE-2026-146857", "Mitel", "Mitel MiCollab", "Mitel MiCollab SQL Injection Vulnerability"),
  item("CVE-2025-29927", "Vercel", "Vercel Next.js", "Vercel Next.js Improper Authorization Vulnerability", { date: "2026-12-22" }),
  item("CVE-2026-1111", "F5", "F5 BIG-IP", "F5 BIG-IP Path Traversal Vulnerability", { ransomware: true }),
  item("CVE-2026-2222", "Cisco", "Cisco IOS", "Cisco IOS OS Command Injection Vulnerability"),
];
const find = (q: string) => {
  const r = searchItems(ITEMS, q);
  return [r.items.map((i) => i.vendor).join(), r.close];
};

describe("searchItems", () => {
  it.each([
    ["exchange", "Microsoft"], ["ms exchange", "Microsoft"], ["EXCH", "Microsoft"], ["146857", "Mitel"], ["cve-2026-146857", "Mitel"],
    ["nextjs", "Vercel"], ["next.js", "Vercel"], ["bigip", "F5"], ["big-ip", "F5"], ["sqli", "Mitel"], ["rce", "Microsoft"], ["ip", "F5"],
  ])("finds %s as typed", (q, vendor) => expect(find(q)).toEqual([vendor, false]));

  it.each([["exchagne", "Microsoft"], ["micorsoft", "Microsoft"], ["mitle", "Mitel"], ["micolab", "Mitel"], ["travrsal", "F5"], ["microsft exchnge", "Microsoft"]])("forgives the spelling of %s, and says so", (q, vendor) =>
    expect(find(q)).toEqual([vendor, true])
  );

  it("never guesses at a number, a very short word, or something unrelated", () => {
    for (const q of ["146858", "cve-2026-146851", "f6", "wordpress"]) expect(find(q)).toEqual(["", false]);
  });
  it("returns everything for a blank search", () => expect(searchItems(ITEMS, " - ").items).toHaveLength(5));
  it("counts a swap as one slip", () => {
    expect(withinSlips("abdc", "abcd", 1)).toBe(true);
    expect(withinSlips("abcd", "abxy", 1)).toBe(false);
    expect(withinSlips("ab", "abcd", 1)).toBe(false);
  });
});

describe("filterItems", () => {
  const by = (f: Partial<VulnFilter>) => filterItems(ITEMS, { ...NO_VULN_FILTER, ...f }, "2026-12-23").items.map((i) => i.vendor);
  it.each([
    [{ source: "msrc" }, ["Microsoft"]],
    [{ status: "exploited", q: "microsoft" }, []],
    [{ status: "ransomware" }, ["F5"]],
    [{ status: "critical" }, ["Microsoft"]],
    [{ kind: "sql-injection" }, ["Mitel"]],
    [{ vendor: "Cisco" }, ["Cisco"]],
    [{ days: "1" }, ["Vercel"]],
    [{ days: "7", vendor: "Mitel" }, ["Mitel"]],
  ])("%j", (f, vendors) => expect(by(f)).toEqual(vendors));
});

describe("the address", () => {
  it("round-trips, and ignores what it doesn't know", () => {
    const f = { ...NO_VULN_FILTER, q: "big-ip & co", days: "7", sort: "name" };
    const query = filterToQuery(f);
    const p = new URLSearchParams(query);
    expect(filterFromParams((k) => p.get(k))).toEqual(f);
    expect(filterToQuery(NO_VULN_FILTER)).toBe("");
    expect(filterFromParams((k) => (k === "days" ? "-5" : undefined))).toEqual(NO_VULN_FILTER);
    expect(activeFilters(f)).toBe(2);
  });
});

describe("groupByDay", () => {
  it("puts the newest day first, one group per product: ransomware, then exploited, then by name", () => {
    const days = groupByDay([...ITEMS, item("CVE-2026-3", "Mitel", "Mitel MiCollab", "x"), item("CVE-2026-4", "A", "A quiet one", "x", { exploited: false })]);
    expect(days.map((d) => [d.date, d.count, d.groups.map((g) => `${g.product}:${g.items.length}`)])).toEqual([
      ["2026-12-22", 1, ["Vercel Next.js:1"]],
      ["2026-12-18", 5, ["F5 BIG-IP:1", "Cisco IOS:1", "Mitel MiCollab:2", "A quiet one:1"]],
      ["2026-12-08", 1, ["Microsoft Exchange Server:1"]],
    ]);
  });
});

describe("weakness and likelihood filters", () => {
  const items = [
    item("CVE-2026-1", "A", "A", "A", { cwes: ["CWE-79", "CWE-89"], epss: 0.6 }),
    item("CVE-2026-2", "B", "B", "B", { cwes: [], epss: null }),
    item("CVE-2026-3", "C", "C", "C", { cwes: ["CWE-89"], epss: 0.05 }),
  ];
  const keys = (f: Partial<VulnFilter>) => filterItems(items, { ...NO_VULN_FILTER, ...f }, "2026-12-24").items.map((i) => i.key);

  it("leaves out an entry whose weakness or score nobody has stated", () => {
    expect(keys({})).toHaveLength(3);
    expect(keys({ cwe: "CWE-89" })).toEqual(["CVE-2026-1", "CVE-2026-3"]);
    expect(LIKELIHOOD_OPTIONS.map((o) => keys({ likelihood: o.value }))).toEqual([["CVE-2026-1"], ["CVE-2026-1"], ["CVE-2026-1", "CVE-2026-3"]]);
  });
});

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fakeSupabase, type FakeCall, type FakeResult } from "../kitWatch/testFixtures";
import { clearAdvisoryCache, type PublicAdvisory } from "./publicAdvisories";
import { allVulnLinks, autoListEnabled, listIsLate, listVulns, loadVuln, mergeVulns, reviewedByCve, vulnItem } from "./publicVulns";

const kev = { cve_id: "CVE-2026-10001", vendor: "Mitel", product: "Mitel MiCollab", name: "Mitel MiCollab SQL Injection Vulnerability", description: "D", date_added: "2026-12-18", ransomware: false, vendor_links: null };
const fact = (over: Record<string, unknown> = {}) => ({
  cve_id: "CVE-2026-118158",
  feed: "msrc" as const, vendor: null,
  title: "Microsoft Exchange Server Remote Code Execution Vulnerability",
  advisory_url: "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-118158",
  product: "Microsoft Exchange Server",
  score: 9.8,
  vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  exploited: false,
  exploitability: "less_likely" as const,
  affected: ["Exchange SE RTM"],
  affected_total: 2,
  fixes: [{ kb: "5133455", build: "15.2", restart: "yes" as const, products: ["Exchange SE RTM"] }],
  disclosed_at: "2026-12-08",
  created_at: "2026-12-20T00:00:00Z",
  ...over,
});
const run = (c: FakeCall) => c.filters.find(([, col]) => col === "job")?.[2];
const db = (over: Record<string, FakeResult> = {}) =>
  fakeSupabase((c) => {
    if (over[c.table]) return over[c.table];
    if (c.table === "threat_watch_runs") return { data: run(c) === "exploited_list" ? { job: "exploited_list", last_success_at: "2026-12-23T18:00:00Z", last_error: null } : null };
    return { data: c.table === "threat_advisory_facts" ? [fact()] : [kev] };
  });
const missing = { error: { code: "42P01", message: "no table" } };
const down = { error: { message: "down" } };

beforeEach(() => {
  clearAdvisoryCache();
  vi.useFakeTimers({ now: new Date("2026-12-23T20:00:00Z") });
});
afterEach(() => {
  vi.useRealTimers();
});

describe("mergeVulns", () => {
  it("joins CISA's entry and the vendor's facts for the same CVE", () => {
    const [v, ...rest] = mergeVulns([{ ...kev, vendor_links: ["https://vendor.test/a", "https://same.test/x"] }], [fact({ cve_id: kev.cve_id, advisory_url: "https://same.test/x", score: "8.1" })]);
    expect(rest).toEqual([]);
    expect(v).toMatchObject({ cveId: "CVE-2026-10001", vendor: "Mitel", kind: "sql-injection", date: "2026-12-18", exploited: true, score: 8.1, sources: ["cisa", "msrc"], vendorLinks: ["https://vendor.test/a"] });
    expect(v.vendorFacts[0]).toMatchObject({ remote: true, affectedTotal: 2 });
  });
  it("takes the maker's name from NVD, and puts NVD after a maker's own advisory", () => {
    const nvd = fact({ feed: "nvd", vendor: "Fortinet", product: "Fortinet FortiWeb", title: "Fortinet FortiWeb Path Traversal Vulnerability", affected: ["Fortinet FortiWeb 8.0.2 to 8.0.5", "Fortinet FortiWeb before 7.6.9", "Fortinet FortiProxy up to 7.2"] });
    const [v] = mergeVulns([], [nvd]);
    expect(v).toMatchObject({ vendor: "Fortinet", kind: "path-traversal", sources: ["nvd"] });
    expect(vulnItem(v).also).toBe("Fortinet FortiWeb Fortinet FortiProxy");
    expect(mergeVulns([], [fact({ feed: "ncsc" }), nvd, fact()])[0].sources).toEqual(["msrc", "nvd", "ncsc"]);
  });
  it("keeps a vendor's entry on its own, exploited only if the vendor says so", () => {
    expect(mergeVulns([], [fact()])[0]).toMatchObject({ vendor: "Microsoft", kind: "code-execution", date: "2026-12-08", exploited: false, sources: ["msrc"], description: null });
    expect(mergeVulns([], [fact({ exploited: true, disclosed_at: null })])[0]).toMatchObject({ exploited: true, date: "2026-12-20" });
  });
  it("names an entry whose title only repeats the CVE after its product, and prefers the vendor to the NCSC", () => {
    const oracle = fact({ feed: "oracle", title: "CVE-2026-118158 in Oracle WebLogic Server", product: "Oracle WebLogic Server" });
    const ncsc = fact({ feed: "ncsc", title: null, product: null, score: null, vector: null });
    expect(mergeVulns([], [ncsc, oracle] as never)[0]).toMatchObject({ name: "Oracle WebLogic Server vulnerability", vendor: "Oracle", kind: "other", sources: ["oracle", "ncsc"] });
    expect(mergeVulns([], [ncsc] as never)[0]).toMatchObject({ vendor: null, product: "the software it names", score: null });
  });
});

describe("autoListEnabled", () => {
  it.each(["threat_watch.public_pages", "threat_watch.auto_list"])("is off when %s is off", async (name) => {
    expect(await autoListEnabled(fakeSupabase(() => ({ data: [{ tool_name: name, disabled: true }] })).client, { THREAT_WATCH_ENABLED: "true" })).toBe(false);
  });
  it("needs the flag and readable switches", async () => {
    const on = fakeSupabase(() => ({ data: [] })).client;
    expect(await autoListEnabled(on, { THREAT_WATCH_ENABLED: "true" })).toBe(true);
    expect(await autoListEnabled(on, {})).toBe(false);
    expect(await autoListEnabled(fakeSupabase(() => down).client, { THREAT_WATCH_ENABLED: "true" })).toBe(false);
  });
});

describe("listVulns", () => {
  it("lists both sources newest first, inside the window, with the last check", async () => {
    const r = await listVulns(db({ threat_advisory_facts: { data: [fact(), fact({ cve_id: "CVE-2026-1", disclosed_at: "2026-09-01" })] } }).client);
    expect(r.ok && r.value.vulns.map((v) => v.cveId)).toEqual(["CVE-2026-10001", "CVE-2026-118158"]);
    expect(r).toMatchObject({ value: { lastCheckedAt: "2026-12-23T18:00:00Z", lastCheckFailed: false } });
  });
  it("reports a failed vendor check too", async () => {
    const { client } = fakeSupabase((c) => (c.table === "threat_watch_runs" ? { data: { last_success_at: "2026-12-23T18:00:00Z", last_error: run(c) === "vendor_advisories" ? "Oracle: timed out" : null } } : { data: [] }));
    expect(await listVulns(client)).toMatchObject({ ok: true, value: { lastCheckFailed: true } });
  });
  it("leaves out a table that isn't there yet, but any failed read is an error, never an empty list", async () => {
    expect(await listVulns(db({ exploited_vulnerabilities: missing }).client)).toMatchObject({ ok: true, value: { vulns: [{ cveId: "CVE-2026-118158" }] } });
    for (const table of ["exploited_vulnerabilities", "threat_advisory_facts", "threat_watch_runs"]) {
      clearAdvisoryCache();
      expect(await listVulns(db({ [table]: down }).client)).toMatchObject({ ok: false });
    }
  });
});

describe("loadVuln", () => {
  it("looks up a CVE address, and asks nothing for any other slug", async () => {
    const found = db({ threat_advisory_facts: { data: [] } });
    expect(await loadVuln(found.client, "cve-2026-10001")).toMatchObject({ ok: true, value: { cveId: "CVE-2026-10001" } });
    expect(found.calls[0].filters).toContainEqual(["eq", "cve_id", "CVE-2026-10001"]);
    const none = db();
    expect(await loadVuln(none.client, "nemesiis")).toEqual({ ok: true, value: null });
    expect(none.calls).toEqual([]);
  });
  it("is null when nothing is held, and an error when a read fails", async () => {
    expect(await loadVuln(db({ exploited_vulnerabilities: missing, threat_advisory_facts: { data: [] } }).client, "cve-2026-10002")).toEqual({ ok: true, value: null });
    expect(await loadVuln(db({ threat_advisory_facts: down }).client, "cve-2026-10002")).toEqual({ ok: false, error: "down" });
  });
});

describe("allVulnLinks", () => {
  const paged = (over: Record<string, FakeResult> = {}) =>
    fakeSupabase((c) => {
      if (over[c.table]) return over[c.table];
      if (c.filters.some(([k]) => k === "gt")) return { data: [] };
      return { data: c.table === "threat_advisory_facts" ? [{ id: "1", ...fact() }, { id: "2", ...fact({ cve_id: kev.cve_id }) }] : [{ id: "1", ...kev }] };
    }).client;
  it("lists each CVE once, on CISA's date where there is one", async () => {
    expect(await allVulnLinks(paged())).toEqual({ ok: true, value: [{ cveId: "CVE-2026-118158", date: "2026-12-08" }, { cveId: "CVE-2026-10001", date: "2026-12-18" }] });
  });
  it("copes with a missing table, and fails as a whole on a failed read", async () => {
    expect(await allVulnLinks(paged({ exploited_vulnerabilities: missing }))).toMatchObject({ ok: true });
    clearAdvisoryCache();
    expect(await allVulnLinks(paged({ exploited_vulnerabilities: down }))).toEqual({ ok: false, error: "down" });
  });
});

describe("vulnItem, reviewedByCve and listIsLate", () => {
  it("links to our published advisory for the CVE when there is one", () => {
    const a = (slug: string, status: string, cveId: string) => ({ slug, status, cves: [{ cveId }] }) as unknown as PublicAdvisory;
    const reviewed = reviewedByCve([a("exchange", "published", "CVE-2026-118158"), a("old", "retired", "CVE-2026-10001")]);
    const [k, m] = mergeVulns([kev], [fact()]);
    expect(vulnItem(m, reviewed)).toMatchObject({ href: "/threats/exchange", critical: true });
    expect(vulnItem(k, reviewed)).toMatchObject({ href: "/threats/cve-2026-10001", critical: false, exploited: true });
  });
  it("warns after a failed check, no check, or 12 hours without one", () => {
    const late = (lastCheckedAt: string | null, lastCheckFailed = false) => listIsLate({ lastCheckedAt, lastCheckFailed }, new Date("2026-12-23T20:00:00Z"));
    expect([late("2026-12-23T14:00:00Z"), late("2026-12-23T14:00:00Z", true), late("2026-12-23T08:00:00Z"), late(null)]).toEqual([false, true, true, true]);
  });
});

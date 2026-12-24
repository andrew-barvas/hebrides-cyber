import { describe, expect, it } from "vitest";
import { fakeSupabase, has } from "../kitWatch/testFixtures";
import { NO_FACTS } from "./advisoryFacts";
import type { AdvisoryCandidate } from "./advisoryFeeds";
import { factRows, loadAdvisoryFacts, loadListFacts, storeAdvisoryFacts } from "./advisoryFactsStore";

const NOW = new Date("2026-12-16T12:00:00Z");
const candidate = (over: Partial<AdvisoryCandidate> = {}): AdvisoryCandidate => ({
  feed: "oracle",
  key: "CVE-2026-91569",
  cveId: "CVE-2026-91569",
  title: "CVE-2026-91569 in Oracle WebLogic Server",
  product: "Oracle WebLogic Server",
  score: 10,
  exploited: false,
  signal: "critical",
  severity: "critical",
  disclosedAt: "2026-12-15",
  source: { url: "https://www.oracle.com/security-alerts/cspudec2026.html", title: "Oracle advisory" },
  facts: { ...NO_FACTS, revisedAt: "2026-12-15T20:00:00.000Z" },
  ...over,
});
const missing = { error: { code: "42P01", message: 'relation "threat_advisory_facts" does not exist' } };

describe("factRows", () => {
  it("keeps the later revision when one feed names a CVE twice, and skips an alert without a CVE", () => {
    const rows = factRows([candidate(), candidate({ score: 9.8, facts: { ...NO_FACTS, revisedAt: "2026-12-16T01:00:00.000Z" } }), candidate({ score: 1, facts: NO_FACTS }), candidate({ feed: "ncsc", cveId: null })], NOW);
    expect(rows.map((r) => [r.cve_id, r.feed, r.score])).toEqual([["CVE-2026-91569", "oracle", 9.8]]);
  });
});

describe("storeAdvisoryFacts", () => {
  it("refreshes by CVE and feed", async () => {
    const sb = fakeSupabase();
    expect(await storeAdvisoryFacts(sb.client, [candidate()], NOW)).toEqual({ stored: 1, migrationPending: false, error: null });
    expect(sb.calls.find((c) => c.op === "upsert")).toMatchObject({ table: "threat_advisory_facts", op: "upsert", options: { onConflict: "cve_id,feed" } });
  });

  it("does nothing before migration 102, and reports any other failure", async () => {
    expect(await storeAdvisoryFacts(fakeSupabase(() => missing).client, [candidate()], NOW)).toEqual({ stored: 0, migrationPending: true, error: null });
    expect(await storeAdvisoryFacts(fakeSupabase(() => ({ error: { message: "down" } })).client, [candidate()], NOW)).toEqual({ stored: 0, migrationPending: false, error: "could not compare the fix advice: down" });
  });
});

describe("loading", () => {
  it("reads each CVE once, with the score as a number", async () => {
    const sb = fakeSupabase(() => ({ data: [{ cve_id: "CVE-2026-1", feed: "msrc", score: "9.8", exploited: false }] }));
    expect((await loadListFacts(sb.client, ["CVE-2026-1", "CVE-2026-1"])).rows[0].score).toBe(9.8);
    expect(has(sb.calls[0], "in", "cve_id", ["CVE-2026-1"])).toBe(true);
    expect((await loadAdvisoryFacts(sb.client, [])).rows).toEqual([]);
  });

  it("says why there are none, rather than showing nothing known", async () => {
    expect((await loadAdvisoryFacts(fakeSupabase(() => missing).client, ["CVE-2026-1"])).note).toMatch(/Migration 102/);
    expect(await loadListFacts(fakeSupabase(() => ({ error: { message: "down" } })).client, ["CVE-2026-1"])).toEqual({ rows: [], note: "The advisory details couldn't be read: down" });
  });
});

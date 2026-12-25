import { describe, expect, it, vi } from "vitest";
import { addPoint, movement, MAX_POINTS, readMovements, recordLikelihood, type Point } from "./likelihood";
import { movedText } from "./likelihoodText";
import { refreshLikelihood } from "./exploitedList";
import { loadVuln } from "./publicVulns";
import { clearAdvisoryCache } from "./publicAdvisories";
import { memoryDb } from "./testDb";

const NOW = new Date("2026-12-25T10:00:00Z");
const CVE = "CVE-2026-1001";

describe("addPoint", () => {
  it("keeps a score only when it has moved by a whole point, one a day", () => {
    const start: Point[] = [["2026-12-01", 0.02]];
    expect(addPoint([], 0.02, "2026-12-01")).toEqual(start);
    expect(addPoint(start, 0.025, "2026-12-02")).toBeNull();
    expect(addPoint(start, 0.03, "2026-12-02")).toEqual([...start, ["2026-12-02", 0.03]]);
    expect(addPoint([...start, ["2026-12-02", 0.03]], 0.3, "2026-12-02")).toEqual([...start, ["2026-12-02", 0.3]]);
  });
  it("holds a fixed number, dropping the oldest", () => {
    const many = Array.from({ length: MAX_POINTS }, (_, i): Point => [`2025-01-${String(i).padStart(2, "0")}`, i / 100]);
    const next = addPoint(many, 0.99, "2026-12-01")!;
    expect(next).toHaveLength(MAX_POINTS);
    expect(next.at(-1)).toEqual(["2026-12-01", 0.99]);
  });
});

describe("movement", () => {
  it("compares with the score in force 30 days ago", () => {
    const points: Point[] = [["2026-09-01", 0.02], ["2026-11-20", 0.05], ["2026-12-10", 0.34]];
    expect(movement(points, 0.34, NOW)).toEqual({ from: 0.05, since: "2026-11-25" });
  });
  it("or with the first one we recorded, when that is later", () => {
    expect(movement([["2026-12-10", 0.4], ["2026-12-20", 0.1]], 0.1, NOW)).toEqual({ from: 0.4, since: "2026-12-10" });
  });
  it("says nothing when it hasn't moved, or there is nothing to compare", () => {
    expect(movement([["2026-12-10", 0.4]], 0.4, NOW)).toBeNull();
    expect(movement([["2026-12-10", 0.401]], 0.404, NOW)).toBeNull();
    expect(movement([], 0.4, NOW)).toBeNull();
    expect(movement([["2026-12-10", 0.4]], null, NOW)).toBeNull();
  });
  it("in words", () => {
    expect(movedText(0.34, { from: 0.004, since: "2026-11-25" })).toBe("Up from under 1% on 25 Nov 2026 to 34% now.");
    expect(movedText(0.1, { from: 0.4, since: "2026-12-10" })).toBe("Down from 40% on 10 Dec 2026 to 10% now.");
    expect(movedText(null, { from: 0.4, since: "2026-12-10" })).toBeNull();
    expect(movedText(0.1, null)).toBeNull();
  });
});

describe("recording and reading", () => {
  const feed = () => ({ exploited_vulnerabilities: [{ id: "k1", cve_id: CVE, vendor: null, product: "MiCollab", name: null, description: null, date_added: "2026-12-01", ransomware: false, vendor_links: [], cwes: [], epss: 0.02 }], threat_advisory_facts: [], cve_likelihood: [] as Record<string, unknown>[] });

  it("the six-hourly refresh records each step, and writes nothing when the score stands still", async () => {
    const db = memoryDb(feed());
    const run = (epss: number, at: string) => refreshLikelihood(db.client, async () => new Map([[CVE, { epss, percentile: 1 }]]), new Date(at));
    expect(await run(0.02, "2026-12-01T00:00:00Z")).toBeNull();
    await run(0.021, "2026-12-02T00:00:00Z");
    await run(0.34, "2026-12-03T00:00:00Z");
    expect(db.rows("cve_likelihood")).toMatchObject([{ cve_id: CVE, points: [["2026-12-01", 0.02], ["2026-12-03", 0.34]] }]);
    expect(db.writes.cve_likelihood).toBe(2);
  });

  it("the flaw's page says how it has moved", async () => {
    clearAdvisoryCache();
    vi.useFakeTimers({ now: NOW, toFake: ["Date"] });
    const db = memoryDb({ ...feed(), cve_likelihood: [{ id: "l1", cve_id: CVE, points: [["2026-12-01", 0.4], ["2026-12-03", 0.02]] }] });
    const r = await loadVuln(db.client, CVE.toLowerCase());
    vi.useRealTimers();
    expect(r.ok && r.value?.epssMoved).toEqual({ from: 0.4, since: "2026-12-01" });
  });

  it("a failed read never overwrites the history, and never breaks a page", async () => {
    const err = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const db = memoryDb({ cve_likelihood: [{ id: "l1", cve_id: CVE, points: [["2026-12-01", 0.4]] }] });
    db.fail({ table: "cve_likelihood", op: "select", message: "down" });
    expect(await recordLikelihood(db.client, new Map([[CVE, 0.1]]), NOW)).toMatch(/down/);
    expect(db.rows("cve_likelihood")[0].points).toEqual([["2026-12-01", 0.4]]);
    expect(await readMovements(db.client, new Map([[CVE, 0.1]]), NOW)).toEqual(new Map());
    expect(err).toHaveBeenCalled();
    err.mockRestore();
  });

  it("does nothing before the migration", async () => {
    const db = memoryDb({});
    db.fail({ table: "cve_likelihood", op: "*", message: "no table", code: "42P01" });
    expect(await recordLikelihood(db.client, new Map([[CVE, 0.1]]), NOW)).toBeNull();
    expect(await readMovements(db.client, new Map([[CVE, 0.1]]), NOW)).toEqual(new Map());
  });
});

// A team member sees their own scans and the team owner's, perhaps of the same
// site. Comparing one account's scan with another's shows findings as new or
// fixed that never were. And a failed read isn't an empty history.
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { MemoryDb } from "./threatWatch/testDb";

const db = vi.hoisted(() => ({ current: null as unknown as MemoryDb }));
vi.mock("./supabaseClient", () => ({ supabase: { from: (table: string) => db.current.client.from(table) } }));

import { findCategoryHistoryClient, findComplianceHistoryClient, findFullScoreHistoryClient, findPreviousFindingsClient, findScanForDiff, findScoreHistoryClient, findSpeedHistoryClient, listCompletedScansForTarget } from "./clientScanHistory";
import { memoryDb } from "./threatWatch/testDb";

const SITE = "https://shop.example/";
const day = (n: number) => `2026-12-${String(n).padStart(2, "0")}T03:00:00.000Z`;
const finding = (checkId: string) => ({ checkId, severity: "high", title: checkId, detail: "d" });
const scan = (id: string, owner: string, at: number, score: number, checkId: string, url = SITE) => ({
  id, owner, target_url: url, status: "completed", created_at: day(at), scan_results: [{ score, created_at: day(at), results: { findings: [finding(checkId)] } }],
});

beforeEach(() => {
  db.current = memoryDb({
    scans: [scan("mine-1", "me", 1, 50, "tls.old"), scan("team-2", "boss", 2, 90, "headers.other"), scan("mine-3", "me", 3, 60, "tls.new", "http://SHOP.example"), scan("mine-other", "me", 2, 10, "x", "https://other.example")],
    scan_results: [{ id: "r1", scan_id: "mine-1", created_at: day(1), results: { findings: [finding("tls.old")] } }],
  });
});

const ALL: Array<[string, () => Promise<unknown>]> = [
  ["the previous scan", () => findPreviousFindingsClient("mine-3", SITE, day(3))],
  ["the score trend", () => findScoreHistoryClient("mine-3", SITE, 60, day(3))],
  ["the compliance trend", () => findComplianceHistoryClient("mine-3", SITE, [], day(3))],
  ["the speed trend", () => findSpeedHistoryClient("mine-3", SITE, 900, day(3))],
  ["the comparison list", () => listCompletedScansForTarget(SITE, "mine-3")],
  ["the full score history", () => findFullScoreHistoryClient(SITE, "me")],
  ["the category history", () => findCategoryHistoryClient(SITE, "me")],
];

describe("one account's scans of one site", () => {
  it("compares a scan with that account's own last one", async () => {
    expect(await findPreviousFindingsClient("mine-3", SITE, day(3))).toEqual([finding("tls.old")]);
    expect(await findPreviousFindingsClient("team-2", SITE, day(2))).toBeNull();
  });

  it("draws trends from that account's scans, oldest first", async () => {
    expect((await findScoreHistoryClient("mine-3", SITE, 60, day(3))).map((p) => p.score)).toEqual([50, 60]);
    expect((await findComplianceHistoryClient("mine-3", SITE, [], day(3))).map((p) => p.date)).toEqual([day(1), day(3)]);
    expect((await findFullScoreHistoryClient(SITE, "me")).map((p) => p.score)).toEqual([50, 60]);
    expect((await findCategoryHistoryClient(SITE, "me")).map((p) => p.date)).toEqual([day(1), day(3)]);
  });

  it("finds a site's scans behind hundreds of another site's", async () => {
    const others = Array.from({ length: 600 }, (_, i) => ({ ...scan(`o${i}`, "me", 3, 10, "x", "https://other.example"), created_at: `2026-12-03T04:00:00.${String(i).padStart(3, "0")}Z` }));
    db.current.tables.scans.push(...others, scan("now", "me", 5, 70, "x"));
    expect(await findPreviousFindingsClient("now", SITE, day(5))).toEqual([finding("tls.new")]);
    expect((await findFullScoreHistoryClient(SITE, "me")).map((p) => p.score)).toEqual([50, 60, 70]);
  });

  it("draws the speed of one page: not another page's, and not a scan that didn't time it", async () => {
    const timed = (id: string, owner: string, at: number, ms: number | null, url = SITE) => ({ ...scan(id, owner, at, 50, "x", url), scan_results: [{ ms, created_at: day(at) }] });
    db.current = memoryDb({ scans: [timed("a", "me", 1, 1200), timed("b", "me", 2, null), timed("c", "me", 3, 5000, "https://shop.example/basket"), timed("d", "boss", 3, 7000), timed("e", "me", 4, 1500), timed("now", "me", 5, 900), timed("later", "me", 6, 100)] });
    expect(await findSpeedHistoryClient("now", SITE, 900, day(5))).toEqual([{ date: day(1), ms: 1200 }, { date: day(4), ms: 1500 }, { date: day(5), ms: 900 }]);
  });

  it("offers that account's scans to compare, newest first", async () => {
    expect((await listCompletedScansForTarget(SITE, "mine-3")).map((s) => s.id)).toEqual(["mine-3", "mine-1"]);
  });

  it("has nothing for an address it can't read", async () => {
    expect(await findPreviousFindingsClient("mine-3", "nonsense", day(3))).toBeNull();
    expect(await findScoreHistoryClient("mine-3", "nonsense", 60, day(3))).toEqual([]);
    expect(await findComplianceHistoryClient("mine-3", "nonsense", [], day(3))).toEqual([]);
  });
});

describe("when a read fails", () => {
  it.each(ALL)("%s says so", async (_name, load) => {
    db.current.fail({ table: "scans", op: "select", message: "timeout" });
    await expect(load()).rejects.toThrow(/timeout/);
  });

  it("a scan to compare isn't one with no findings", async () => {
    expect((await findScanForDiff("mine-1"))?.findings).toHaveLength(1);
    expect(await findScanForDiff("gone")).toBeNull();
    db.current.fail({ table: "scan_results", op: "select", message: "timeout" });
    await expect(findScanForDiff("mine-1")).rejects.toThrow(/timeout/);
  });
});

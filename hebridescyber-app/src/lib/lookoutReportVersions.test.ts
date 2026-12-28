// @vitest-environment node
import type { SupabaseClient } from "@supabase/supabase-js";
import { beforeEach, expect, it, vi } from "vitest";
import { fakeDb } from "@/__tests__/helpers/fakeDb";

const m = vi.hoisted(() => ({ lookalikes: vi.fn(), breaches: vi.fn(), trends: vi.fn(), awareness: vi.fn(), threats: vi.fn(), last: vi.fn() }));
vi.mock("./lookoutLookalikes", () => ({ loadReportLookalikes: m.lookalikes }));
vi.mock("./lookoutBreaches", () => ({ loadReportBreaches: m.breaches }));
vi.mock("./reportTrends", () => ({ loadReportTrends: m.trends }));
vi.mock("./phishing/awarenessEvidence", () => ({ loadAwarenessEvidence: m.awareness }));
vi.mock("./threatWatch/fixReport", () => ({ loadFixReport: m.threats }));
vi.mock("./lookoutLastReport", () => ({ loadLastReport: m.last }));
import { keepLookoutVersion, loadLookoutReport } from "./lookoutReportVersions";

const now = new Date("2026-12-25T10:00:00Z");
const client = (db: ReturnType<typeof fakeDb>) => db as unknown as SupabaseClient;
const seeded = (status = "published") =>
  fakeDb({
    lookout_reports: [{ id: "r1", customer: "c1", period_start: "2026-11-25", period_end: "2026-12-25", status, summary: "As sent", published_at: "2026-12-25T09:00:00Z", acknowledged_at: null }],
    lookout_report_items: [
      { id: "i1", report_id: "r1", host: "a.test", check_id: "x", severity: "high", title: "Weak TLS", priority: 1, analyst_note: "", business_impact: "", fix_owner: "customer", included: true },
      { id: "i2", report_id: "r1", host: "a.test", check_id: "y", severity: "low", title: "Left out", priority: 2, analyst_note: "private remark", business_impact: "", fix_owner: "customer", included: false },
    ],
    scans: [{ id: "s1", owner: "c1", status: "completed", created_at: "2026-12-20T00:00:00Z" }],
  });

beforeEach(() => {
  m.lookalikes.mockReset().mockResolvedValue({ available: true, newInPeriod: [], totalKnown: 1 });
  m.breaches.mockReset().mockResolvedValue({ available: false, sites: [] });
  m.trends.mockReset().mockResolvedValue({ available: false, sites: [], average: [] });
  m.awareness.mockReset().mockResolvedValue(null);
  m.last.mockReset().mockResolvedValue(null);
  m.threats.mockReset().mockResolvedValue({ ok: true, threats: ["one open"] });
});

const read = async (db: ReturnType<typeof fakeDb>) => {
  const r = await loadLookoutReport(client(db), "r1");
  if (!r.ok || !r.data) throw new Error("no report");
  return r.data;
};

it("shows a published report as it was sent, whatever has changed since", async () => {
  const db = seeded();
  expect(await keepLookoutVersion(client(db), "r1", "admin", { now })).toMatchObject({ ok: true, data: { version: 1 } });
  m.threats.mockResolvedValue({ ok: true, threats: ["one open", "found later"] });
  db.tables.lookout_reports[0].summary = "Quietly rewritten";
  db.tables.lookout_report_items[0].title = "Something else";

  const got = await read(db);
  expect(got.keptVersion).toBe(1);
  expect(got.content).toMatchObject({ summary: "As sent", items: [{ title: "Weak TLS" }], threats: { ok: true, threats: ["one open"] }, galleryScanId: "s1" });
});

it("never puts a finding the engineer left out, or their note on it, in the copy", async () => {
  const db = seeded();
  await keepLookoutVersion(client(db), "r1", "admin", { now });
  expect(String(db.tables.lookout_report_versions[0].content)).not.toMatch(/Left out|private remark/);
  expect(db.tables.lookout_report_versions[0]).toMatchObject({ customer: "c1", created_by: "admin", published_at: "2026-12-25T10:00:00.000Z" });
});

it("shows drafts, and reports published before copies were kept, from today's data", async () => {
  const draft = seeded("draft");
  draft.tables.lookout_report_versions = [{ report_id: "r1", version: 1, content: "{}", sha256: "old" }];
  expect(await read(draft)).toMatchObject({ keptVersion: null, content: { summary: "As sent" } });
  expect(await read(seeded())).toMatchObject({ keptVersion: null, content: { summary: "As sent" } });
});

it("keeps the next version after a correction, and no second copy when nothing changed", async () => {
  const db = seeded();
  await keepLookoutVersion(client(db), "r1", "admin", { now });
  expect(await keepLookoutVersion(client(db), "r1", "admin", { now, onlyIfChanged: true })).toMatchObject({ ok: true, data: { version: 1 } });
  expect(db.tables.lookout_report_versions).toHaveLength(1);
  db.tables.lookout_reports[0].summary = "Corrected";
  expect(await keepLookoutVersion(client(db), "r1", "admin", { now, onlyIfChanged: true })).toMatchObject({ ok: true, data: { version: 2 } });
  expect((await read(db)).content.summary).toBe("Corrected");
});

it.each([
  ["Threat Watch", () => m.threats.mockResolvedValue({ ok: false })],
  ["lookalike domains", () => m.lookalikes.mockResolvedValue({ available: false, failed: true, newInPeriod: [], totalKnown: 0 })],
  ["data breaches", () => m.breaches.mockResolvedValue({ available: false, failed: true, sites: [] })],
  ["score history", () => m.trends.mockResolvedValue({ available: false, failed: true, sites: [], average: [] })],
  ["the previous report", () => m.last.mockResolvedValue({ ok: false })],
  ["staff training", () => m.awareness.mockRejectedValue(new Error("down"))],
])("won't keep a copy with a section missing because %s couldn't be read", async (name, breakIt) => {
  breakIt();
  const db = seeded();
  const kept = await keepLookoutVersion(client(db), "r1", "admin", { now });
  expect(kept).toMatchObject({ ok: false, error: { message: expect.stringContaining(name) } });
  expect(db.tables.lookout_report_versions ?? []).toHaveLength(0);
});

it("says a read failed instead of showing today's data as the report that was sent", async () => {
  const db = seeded();
  db.failing.lookout_report_versions = { message: "down" };
  expect(await loadLookoutReport(client(db), "r1")).toMatchObject({ ok: false });
  const altered = seeded();
  altered.tables.lookout_report_versions = [{ report_id: "r1", version: 1, content: "{}", sha256: "not it" }];
  expect(await loadLookoutReport(client(altered), "r1")).toMatchObject({ ok: false });
  for (const table of ["lookout_reports", "lookout_report_items", "scans"]) {
    const broken = seeded("draft");
    broken.failing[table] = { message: "down" };
    expect(await loadLookoutReport(client(broken), "r1"), table).toMatchObject({ ok: false });
  }
  expect(await loadLookoutReport(client(fakeDb()), "r1")).toEqual({ ok: true, data: null });
});

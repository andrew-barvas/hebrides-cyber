// @vitest-environment node
import type { SupabaseClient } from "@supabase/supabase-js";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fakeDb } from "@/__tests__/helpers/fakeDb";

const m = vi.hoisted(() => ({ load: vi.fn(), json: vi.fn() }));
vi.mock("./engagementReportPdf", () => ({ loadEngagementReportForPdf: m.load }));
vi.mock("./engagementReportJson", () => ({ engagementReportJson: m.json }));
import { keepReportVersion, listReportVersions, openReportVersion, sha256Hex, versionOf } from "./engagementReportVersions";

const now = new Date("2026-12-24T10:00:00Z");
const client = (db: ReturnType<typeof fakeDb>) => db as unknown as SupabaseClient;

beforeEach(() => {
  m.load.mockReset().mockResolvedValue({ engagementId: "e1", owner: "o1" });
  m.json.mockReset().mockReturnValue({ title: "First" });
});

it("hands back version 1 unchanged after version 2 is published", async () => {
  const db = fakeDb();
  const first = await keepReportVersion(client(db), "r1", "admin", { now });
  m.json.mockReturnValue({ title: "Corrected" });
  expect(await keepReportVersion(client(db), "r1", "admin", { now })).toMatchObject({ ok: true, data: { version: 2 } });
  const content = JSON.stringify({ title: "First" }, null, 2);
  expect(await openReportVersion(client(db), "r1", 1)).toEqual({ ok: true, data: { content, sha256: sha256Hex(content) } });
  expect(first).toEqual({ ok: true, data: { version: 1, sha256: sha256Hex(content) } });
  const list = await listReportVersions(client(db), "r1");
  expect(list.ok && list.data.map((v) => v.version)).toEqual([2, 1]);
  expect(JSON.stringify(list)).not.toContain("Corrected");
});

it("takes the next number when another tab published first, and gives up after a second clash", async () => {
  const db = fakeDb({ engagement_report_versions: [{ report_id: "r1", version: 1 }] });
  let clashes = 1;
  const racing = {
    from: (t: string) => {
      const q = db.from(t);
      const insert = q.insert as (p: object) => unknown;
      return { ...q, insert: (p: object) => (clashes-- > 0 ? (db.tables[t].push({ report_id: "r1", version: 2 }), Promise.resolve({ error: { code: "23505", message: "taken" } })) : insert(p)) };
    },
  } as unknown as SupabaseClient;
  expect(await keepReportVersion(racing, "r1", "admin", { now })).toMatchObject({ ok: true, data: { version: 3 } });
  clashes = 2;
  expect(await keepReportVersion(racing, "r1", "admin", { now })).toMatchObject({ ok: false });
});

it("never claims a copy it couldn't make", async () => {
  const db = fakeDb();
  m.load.mockResolvedValueOnce(null);
  expect((await keepReportVersion(client(db), "r1", "admin", { now })).ok).toBe(false);
  m.load.mockRejectedValueOnce(new Error("down"));
  expect(await keepReportVersion(client(db), "r1", "admin", { now })).toEqual({ ok: false, error: { message: "down" } });
  db.failing.engagement_report_versions = { message: "down" };
  expect((await keepReportVersion(client(db), "r1", "admin", { now })).ok).toBe(false);
  expect((await listReportVersions(client(db), "r1")).ok).toBe(false);
  expect((await openReportVersion(client(db), "r1", 1)).ok).toBe(false);
});

describe("saying which version a download is", () => {
  const live = {} as Parameters<typeof versionOf>[2];
  const content = (over: object = {}) => ({ generated_at: "2026-12-24", report: { status: "published", summary: "S", published_at: "2026-12-24T10:00:00.000Z", acknowledged_at: null }, findings: [{ retest: "none" }], defences: null, ...over });
  const kept = async () => {
    const db = fakeDb();
    m.json.mockReturnValue(content());
    await keepReportVersion(client(db), "r1", "admin", { now });
    return db;
  };

  it("matches the newest copy, whenever it is downloaded and once it is acknowledged", async () => {
    const db = await kept();
    m.json.mockReturnValue(content({ generated_at: "2027-01-01", report: { status: "acknowledged", summary: "S", published_at: "2026-12-24T10:00:00+00:00", acknowledged_at: "2026-12-30" } }));
    expect(await versionOf(client(db), "r1", live)).toEqual({ ok: true, data: { version: 1, sha256: expect.any(String), matches: true } });
  });

  it("says when answers or results have changed since", async () => {
    const db = await kept();
    for (const over of [{ defences: { noticed: 1 } }, { findings: [{ retest: "fixed" }] }]) {
      m.json.mockReturnValue(content(over));
      expect(await versionOf(client(db), "r1", live)).toMatchObject({ ok: true, data: { version: 1, matches: false } });
    }
  });

  it("can't say once the copy is deleted, has none before one is kept, and fails when it can't be read", async () => {
    const db = await kept();
    Object.assign(db.tables.engagement_report_versions[0], { content: null, content_deleted_at: "2027-12-01" });
    expect(await versionOf(client(db), "r1", live)).toMatchObject({ ok: true, data: { version: 1, matches: null } });
    expect(await versionOf(client(fakeDb()), "r1", live)).toEqual({ ok: true, data: null });
    db.failing.engagement_report_versions = { message: "down" };
    expect(await versionOf(client(db), "r1", live)).toMatchObject({ ok: false });
  });
});

it("refuses a copy that no longer matches its fingerprint, and has none once deleted", async () => {
  const db = fakeDb({ engagement_report_versions: [{ report_id: "r1", version: 1, content: "altered", sha256: sha256Hex("original") }, { report_id: "r1", version: 2, content: null, sha256: "x" }] });
  expect(await openReportVersion(client(db), "r1", 1)).toMatchObject({ ok: false });
  expect(await openReportVersion(client(db), "r1", 2)).toEqual({ ok: true, data: null });
  expect(await openReportVersion(client(db), "r1", 9)).toEqual({ ok: true, data: null });
});

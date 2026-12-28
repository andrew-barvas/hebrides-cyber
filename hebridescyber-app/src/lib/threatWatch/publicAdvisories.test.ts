import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fakeSupabase, has, type FakeCall, type FakeResult } from "../kitWatch/testFixtures";
import { buildSnapshot, threatDraftSchema } from "./catalogue";
import { toCard } from "./board";
import { STARTER_THREATS } from "./starters";
import {
  advisoryCacheSize,
  clearAdvisoryCache,
  listAdvisoriesFirstPublishedBetween,
  listPublicAdvisories,
  loadPublicAdvisory,
  publicAdvisoriesEnabled,
  toPublicAdvisory,
} from "./publicAdvisories";

const snapshot = (version = 1, publishedAt = "2026-12-14T00:00:00Z", over: Record<string, unknown> = {}) =>
  JSON.parse(
    JSON.stringify(
      buildSnapshot(threatDraftSchema.parse({ ...STARTER_THREATS[0].draft, ...over }), { version, publishedAt, changeNote: "internal note: tuned the IIS rule" } as never)
    )
  );

type Row = { id: string; slug: string; published_at: string; current_version: number; status: string; retired_at: string | null };
const row = (id: string, slug: string, over: Partial<Row> = {}): Row => ({ id, slug, published_at: "2026-12-10T00:00:00Z", current_version: 1, status: "published", retired_at: null, ...over });

function db(rows: Row[], versions: Record<string, unknown>, over: Record<string, FakeResult> = {}) {
  return fakeSupabase((c: FakeCall) => {
    if (c.table in over) return over[c.table];
    if (c.table === "threats") {
      const slug = c.filters.find(([k, col]) => k === "eq" && col === "slug")?.[2];
      const statuses = (c.filters.find(([k, col]) => k === "in" && col === "status")?.[2] as string[] | undefined) ?? [];
      const matching = rows.filter((r) => statuses.includes(r.status) && (slug === undefined || r.slug === slug));
      return { data: slug === undefined ? matching : (matching[0] ?? null) };
    }
    if (c.table === "threat_versions") return { data: rows.map((r) => ({ threat_id: r.id, version: r.current_version, published_at: r.published_at, snapshot: versions[r.id] })) };
    if (c.table === "threat_cves") return { data: [] };
    if (c.table === "tool_kill_switches") return { data: [] };
    return { data: [] };
  });
}

beforeEach(() => {
  clearAdvisoryCache();
});
afterEach(() => {
  vi.useRealTimers();
});

describe("toPublicAdvisory", () => {
  it("never carries detection logic, owner status or authors", () => {
    const snap = snapshot(1);
    expect(snap.rules.length).toBeGreaterThan(0);
    const card = { ...toCard({ id: "t1", slug: "nemesiis", published_at: "2026-12-10T00:00:00Z", current_version: 1 }, snap, []), yourStatus: { exposed: 3 } as never };
    const json = JSON.stringify(toPublicAdvisory(card, "published", null));
    for (const key of ['"rules"', '"safeChecks"', '"changeNote"', '"yourStatus"', '"created_by"', '"published_by"', '"blogPath"']) expect(json).not.toContain(key);
    expect(json).not.toContain("internal note");
    expect(toPublicAdvisory(card, "published", null).checks).toEqual(["web_host", "service", "device"]);
  });
});

describe("the change log", () => {
  const versions = (result: FakeResult) => (c: FakeCall): FakeResult => {
    if (c.table === "threats") return { data: row("a", "nemesiis", { current_version: 2 }) };
    if (c.table === "threat_versions" && c.columns?.includes("published_at")) return result;
    if (c.table === "threat_versions") return { data: [{ threat_id: "a", version: 2, snapshot: snapshot(2, "2026-12-14T00:00:00Z") }] };
    return { data: [] };
  };

  it("comes with one advisory, never past its current version, and never with the curator's note", async () => {
    const sb = fakeSupabase(versions({ data: [{ version: 1, published_at: "2026-12-10T00:00:00Z", snapshot: snapshot(1, "2026-12-10T00:00:00Z", { fixText: "Old." }) }, { version: 2, published_at: "2026-12-14T00:00:00Z", snapshot: snapshot(2) }, { version: 3, published_at: "2026-12-15T00:00:00Z", snapshot: snapshot(3, "2026-12-15T00:00:00Z", { fixText: "Never shown." }) }] }));
    const result = await loadPublicAdvisory(sb.client, "nemesiis");
    expect(result.ok && result.value?.changeLog?.map((e) => e.date)).toEqual(["2026-12-14", "2026-12-10"]);
    expect(JSON.stringify(result)).not.toContain("internal note");
  });

  it("is left out when the versions can't be read, rather than shown short", async () => {
    const result = await loadPublicAdvisory(fakeSupabase(versions({ error: { message: "down" } })).client, "nemesiis");
    expect(result.ok && result.value).toMatchObject({ slug: "nemesiis", changeLog: null });
  });
});

describe("publicAdvisoriesEnabled", () => {
  it('is false unless the env flag is "true" and the switch is on', async () => {
    const on = fakeSupabase(() => ({ data: [] })).client;
    expect(await publicAdvisoriesEnabled(on, {})).toBe(false);
    expect(await publicAdvisoriesEnabled(on, { THREAT_WATCH_ENABLED: "true" })).toBe(true);
    const off = fakeSupabase(() => ({ data: [{ tool_name: "threat_watch.public_pages", disabled: true }] })).client;
    expect(await publicAdvisoriesEnabled(off, { THREAT_WATCH_ENABLED: "true" })).toBe(false);
    const broken = fakeSupabase(() => ({ error: { message: "down" } })).client;
    expect(await publicAdvisoriesEnabled(broken, { THREAT_WATCH_ENABLED: "true" })).toBe(false);
  });
});

describe("listPublicAdvisories", () => {
  it("asks only for published and retired threats, published first then retired", async () => {
    const rows = [
      row("a", "older", { current_version: 1 }),
      row("b", "newer", { current_version: 2 }),
      row("r1", "gone-early", { status: "retired", retired_at: "2026-11-01T00:00:00Z" }),
      row("r2", "gone-late", { status: "retired", retired_at: "2026-12-01T00:00:00Z" }),
      row("d", "a-draft", { status: "draft" }),
    ];
    const sb = db(rows, {
      a: snapshot(1, "2026-12-01T00:00:00Z"),
      b: snapshot(2, "2026-12-15T00:00:00Z"),
      r1: snapshot(1, "2026-10-01T00:00:00Z"),
      r2: snapshot(1, "2026-10-02T00:00:00Z"),
      d: snapshot(1),
    });
    const result = await listPublicAdvisories(sb.client);
    expect(has(sb.calls.find((c) => c.table === "threats")!, "in", "status", ["published", "retired"])).toBe(true);
    expect(result.ok && result.value.map((a) => [a.slug, a.status])).toEqual([
      ["newer", "published"],
      ["older", "published"],
      ["gone-late", "retired"],
      ["gone-early", "retired"],
    ]);
    expect(result.ok && result.value[2].retiredAt).toBe("2026-12-01T00:00:00Z");
  });

  it("passes on a database error instead of an empty list", async () => {
    const result = await listPublicAdvisories(db([], {}, { threats: { error: { message: "boom" } } }).client);
    expect(result.ok).toBe(false);
  });
});

describe("loadPublicAdvisory", () => {
  it("returns null for a malformed slug without querying", async () => {
    for (const slug of ["../x", "A", ""]) {
      const sb = db([], {});
      expect(await loadPublicAdvisory(sb.client, slug)).toEqual({ ok: true, value: null });
      expect(sb.calls).toHaveLength(0);
    }
  });

  it("returns null for a draft, and the advisory for a retired threat", async () => {
    const rows = [row("d", "a-draft", { status: "draft" }), row("r", "retired-one", { status: "retired", retired_at: "2026-12-20T00:00:00Z" })];
    const versions = { d: snapshot(1), r: snapshot(1) };
    expect(await loadPublicAdvisory(db(rows, versions).client, "a-draft")).toEqual({ ok: true, value: null });
    const retired = await loadPublicAdvisory(db(rows, versions).client, "retired-one");
    expect(retired.ok && retired.value).toMatchObject({ slug: "retired-one", status: "retired", retiredAt: "2026-12-20T00:00:00Z" });
  });
});

describe("listAdvisoriesFirstPublishedBetween", () => {
  it("keys on first publish, not the version date, and leaves retired threats out", async () => {
    const rows = [
      row("in", "first-in-window", { published_at: "2026-12-18T09:00:00Z", current_version: 3 }),
      row("old", "republished", { published_at: "2026-11-01T00:00:00Z", current_version: 2 }),
      row("ret", "retired-in-window", { published_at: "2026-12-18T10:00:00Z", status: "retired", retired_at: "2026-12-18T20:00:00Z" }),
    ];
    const sb = fakeSupabase((c) => {
      if (c.table === "threats") {
        expect(has(c, "gte", "published_at", "2026-12-18T00:00:00.000Z")).toBe(true);
        expect(has(c, "lt", "published_at", "2026-12-19T00:00:00.000Z")).toBe(true);
        expect(has(c, "eq", "status", "published")).toBe(true);
        return { data: rows.filter((r) => r.status === "published" && r.published_at >= "2026-12-18" && r.published_at < "2026-12-19") };
      }
      if (c.table === "threat_versions") return { data: [{ threat_id: "in", version: 3, snapshot: snapshot(3, "2026-12-18T12:00:00Z", { summary: "First sentence. Second." }) }] };
      return { data: [] };
    });
    const result = await listAdvisoriesFirstPublishedBetween(sb.client, "2026-12-18T00:00:00.000Z", "2026-12-19T00:00:00.000Z");
    expect(result).toEqual({
      ok: true,
      value: [{ slug: "first-in-window", name: "NemesIIS", summary: "First sentence. Second.", firstPublishedAt: "2026-12-18T09:00:00Z" }],
    });
  });
});

describe("cache", () => {
  it("keeps results for five minutes, and never caches a failure", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-23T10:00:00Z"));
    const sb = db([row("a", "one")], { a: snapshot(1) });
    await listPublicAdvisories(sb.client);
    vi.setSystemTime(new Date("2026-12-23T10:04:00Z"));
    await listPublicAdvisories(sb.client);
    expect(sb.calls.filter((c) => c.table === "threats")).toHaveLength(1);
    vi.setSystemTime(new Date("2026-12-23T10:06:00Z"));
    await listPublicAdvisories(sb.client);
    expect(sb.calls.filter((c) => c.table === "threats")).toHaveLength(2);

    clearAdvisoryCache();
    const broken = db([], {}, { threats: { error: { message: "boom" } } });
    await listPublicAdvisories(broken.client);
    await listPublicAdvisories(broken.client);
    expect(broken.calls.filter((c) => c.table === "threats")).toHaveLength(2);
  });
});

describe("not found", () => {
  it("is never cached, so an advisory appears as soon as it is published", async () => {
    expect(await loadPublicAdvisory(db([], {}).client, "nemesiis")).toEqual({ ok: true, value: null });
    expect(advisoryCacheSize()).toBe(0);
  });
});

describe("cache size", () => {
  it("drops expired entries, so windows that change on every request can't grow it without limit", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-23T10:00:00Z"));
    const sb = db([], {});
    for (let i = 0; i < 5; i++) await listAdvisoriesFirstPublishedBetween(sb.client, `2026-11-2${i}T00:00:00.000Z`, "2026-12-23T10:00:00.000Z");
    expect(advisoryCacheSize()).toBe(5);
    vi.setSystemTime(new Date("2026-12-23T10:06:00Z"));
    await listAdvisoriesFirstPublishedBetween(sb.client, "2026-11-30T00:00:00.000Z", "2026-12-23T10:06:00.000Z");
    expect(advisoryCacheSize()).toBe(1);
  });
});

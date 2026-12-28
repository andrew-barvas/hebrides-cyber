import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";

const { syncMock, auditMock } = vi.hoisted(() => ({ syncMock: vi.fn(), auditMock: vi.fn() }));
vi.mock("./assetRegister/store", () => ({ syncMonitoredHosts: syncMock }));
vi.mock("./audit", () => ({ logAuditEvent: auditMock }));

import { chooseSites, startMonitoring } from "./startMonitoring";

type Row = Record<string, unknown> & { id: string };

/** Just enough of Supabase: filters, paging by id, insert with the (owner, target_url) rule, delete. */
function fakeDb(seed: { plan?: string; source?: string; status?: string; proofs?: Array<{ domain: string; daysAgo?: number; lapsed?: boolean; pending?: boolean }>; targets?: string[]; marks?: [string, string][] }) {
  const at = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString();
  let next = 0;
  const id = () => `id-${String(++next).padStart(4, "0")}`;
  const tables: Record<string, Row[]> = {
    subscriptions: seed.plan ? [{ id: id(), owner: "o1", plan: seed.plan, source: seed.source ?? "stripe", status: seed.status ?? "active" }] : [],
    verifications: (seed.proofs ?? []).map((p) => ({ id: id(), owner: "o1", domain: p.domain, verified_at: p.pending ? null : at(-(p.daysAgo ?? 1)), expires_at: p.pending ? null : at(p.lapsed ? -1 : 60) })),
    monitored_targets: (seed.targets ?? []).map((t, i) => ({ id: id(), owner: "o1", target_url: t, created_at: at(-100 + i) })),
  };
  tables.assets = (seed.marks ?? []).map(([asset_key, ownership_mark]) => ({ id: id(), owner: "o1", kind: "web_host", asset_key, ownership_mark }));
  const fail: { on?: string; beforeInsert?: () => void } = {};
  const from = (table: string) => {
    let op: "select" | "insert" | "delete" = "select";
    let payload: Record<string, unknown> = {};
    const filters: Array<(r: Row) => boolean> = [];
    const run = () => {
      if (fail.on === `${op}:${table}`) return { data: null, error: { message: "boom" } };
      if (op === "insert") {
        fail.beforeInsert?.();
        if (tables[table].some((r) => r.owner === payload.owner && r.target_url === payload.target_url)) return { data: null, error: { code: "23505", message: "duplicate" } };
        const row = { id: id(), created_at: new Date().toISOString(), ...payload } as Row;
        tables[table].push(row);
        return { data: [row], error: null };
      }
      const hit = tables[table].filter((r) => filters.every((f) => f(r)));
      if (op === "delete") tables[table] = tables[table].filter((r) => !hit.includes(r));
      return { data: hit.sort((a, b) => a.id.localeCompare(b.id)), error: null };
    };
    const one = async () => {
      const { data, error } = run();
      return { data: data?.[0] ?? null, error };
    };
    const b = {
      select: () => b,
      insert: (p: Record<string, unknown>) => ((op = "insert"), (payload = p), b),
      delete: () => ((op = "delete"), b),
      eq: (c: string, v: unknown) => (filters.push((r) => r[c] === v), b),
      in: (c: string, v: unknown[]) => (filters.push((r) => v.includes(r[c])), b),
      gt: (c: string, v: string) => (filters.push((r) => String(r[c]) > v), b),
      order: () => b,
      limit: () => b,
      single: one,
      maybeSingle: one,
      then: (resolve: (v: unknown) => void) => resolve(run()),
    };
    return b;
  };
  return { sb: { from } as unknown as SupabaseClient, tables, fail, urls: () => tables.monitored_targets.map((t) => t.target_url) };
}

beforeEach(() => {
  syncMock.mockReset().mockResolvedValue(true);
  auditMock.mockReset().mockResolvedValue(undefined);
});

describe("startMonitoring", () => {
  it("adds one site on a trial, though the plan covers three", async () => {
    const db = fakeDb({ plan: "pro", source: "trial", proofs: [{ domain: "a.test" }, { domain: "b.test" }] });
    expect(await startMonitoring(db.sb, "o1", { via: "trial", domain: "a.test" })).toMatchObject({ status: "monitored", added: ["a.test"], limit: 1 });
    expect(await startMonitoring(db.sb, "o1", { via: "proof", domain: "b.test" })).toMatchObject({ status: "at_limit", added: [] });
  });

  it.each(["third_party", "excluded"])("never starts a proved site marked %s", async (mark) => {
    const db = fakeDb({ plan: "pro", proofs: [{ domain: "shop.test" }, { domain: "cafe.test" }], marks: [["shop.test", mark], ["cafe.test", "ours"]] });
    await startMonitoring(db.sb, "o1", { via: "checkout" });
    expect(db.urls()).toEqual(["https://cafe.test"]);
  });

  it("throws when the marks can't be read, rather than starting a site that may be off limits", async () => {
    const db = fakeDb({ plan: "pro", proofs: [{ domain: "shop.test" }] });
    db.fail.on = "select:assets";
    await expect(startMonitoring(db.sb, "o1", { via: "checkout" })).rejects.toThrow("boom");
    expect(db.urls()).toEqual([]);
  });

  it("monitors a site proved after paying", async () => {
    const db = fakeDb({ plan: "basic", proofs: [{ domain: "shop.test" }] });
    expect(await startMonitoring(db.sb, "o1", { via: "proof", domain: "shop.test" })).toEqual({ status: "monitored", added: ["shop.test"], limit: 1 });
    expect(db.urls()).toEqual(["https://shop.test"]);
    expect(syncMock).toHaveBeenCalledWith(db.sb, "o1", ["shop.test"]);
    expect(auditMock).toHaveBeenCalledWith(db.sb, expect.objectContaining({ action: "monitored_target.added", metadata: { domain: "shop.test", via: "proof" } }));
  });

  it("monitors sites proved before paying, and does nothing when the event is replayed", async () => {
    const db = fakeDb({ plan: "pro", proofs: [{ domain: "a.test" }, { domain: "b.test" }] });
    expect((await startMonitoring(db.sb, "o1", { via: "checkout" })).added).toHaveLength(2);
    expect(await startMonitoring(db.sb, "o1", { via: "checkout" })).toEqual({ status: "monitored", added: [], limit: 3 });
    expect(db.urls()).toHaveLength(2);
    expect(auditMock).toHaveBeenCalledTimes(2);
  });

  it("stops at the plan's limit, newest proof first", async () => {
    const db = fakeDb({ plan: "basic", proofs: [{ domain: "old.test", daysAgo: 30 }, { domain: "new.test", daysAgo: 1 }] });
    expect(await startMonitoring(db.sb, "o1", { via: "checkout" })).toEqual({ status: "at_limit", added: ["new.test"], limit: 1 });
    expect(db.urls()).toEqual(["https://new.test"]);
  });

  it("doesn't call a paused site monitored", async () => {
    const db = fakeDb({ plan: "basic", proofs: [{ domain: "a.test" }], targets: ["https://a.test"] });
    db.tables.monitored_targets[0].paused_at = "2027-01-01T00:00:00Z";
    expect(await startMonitoring(db.sb, "o1", { via: "proof", domain: "a.test" })).toEqual({ status: "at_limit", added: [], limit: 1 });
  });

  it("adds nothing when the plan is full, and leaves the customer's own sites alone", async () => {
    const db = fakeDb({ plan: "basic", proofs: [{ domain: "b.test" }], targets: ["https://a.test"] });
    expect(await startMonitoring(db.sb, "o1", { via: "proof", domain: "b.test" })).toEqual({ status: "at_limit", added: [], limit: 1 });
    expect(db.urls()).toEqual(["https://a.test"]);
  });

  it.each([{ lapsed: true }, { pending: true }])("never monitors a site without a current proof (%o)", async (proof) => {
    const db = fakeDb({ plan: "pro", proofs: [{ domain: "a.test", ...proof }] });
    expect((await startMonitoring(db.sb, "o1", { via: "checkout" })).status).toBe("not_proved");
    expect(db.urls()).toEqual([]);
  });

  it.each([[undefined, undefined], ["pro", "past_due"], ["pro", "cancelled"]])("does nothing without an active plan (%s, %s)", async (plan, status) => {
    const db = fakeDb({ plan, status, proofs: [{ domain: "a.test" }] });
    expect((await startMonitoring(db.sb, "o1", { via: "proof", domain: "a.test" })).status).toBe("no_plan");
    expect(db.urls()).toEqual([]);
  });

  it.each(["lookout_essentials", "lookout_assured"])("leaves %s to the onboarding call", async (plan) => {
    const db = fakeDb({ plan, proofs: [{ domain: "a.test" }] });
    expect((await startMonitoring(db.sb, "o1", { via: "checkout" })).status).toBe("by_arrangement");
    expect(db.urls()).toEqual([]);
  });

  it("gives way when another call takes the last place first", async () => {
    const db = fakeDb({ plan: "basic", proofs: [{ domain: "a.test" }] });
    db.fail.beforeInsert = () => db.tables.monitored_targets.push({ id: "id-other", owner: "o1", target_url: "https://other.test", created_at: "2020-01-01T00:00:00.000Z" });
    expect(await startMonitoring(db.sb, "o1", { via: "proof", domain: "a.test" })).toEqual({ status: "at_limit", added: [], limit: 1 });
    expect(db.urls()).toEqual(["https://other.test"]);
    expect(auditMock).not.toHaveBeenCalled();
  });

  it("treats the same site added at the same moment as done", async () => {
    const db = fakeDb({ plan: "pro", proofs: [{ domain: "a.test" }] });
    db.fail.beforeInsert = () => db.tables.monitored_targets.push({ id: "id-other", owner: "o1", target_url: "https://a.test", created_at: "2020-01-01T00:00:00.000Z" });
    expect(await startMonitoring(db.sb, "o1", { via: "proof", domain: "a.test" })).toEqual({ status: "monitored", added: [], limit: 3 });
    expect(db.urls()).toEqual(["https://a.test"]);
  });

  it.each(["select:subscriptions", "select:verifications", "select:monitored_targets", "insert:monitored_targets"])("throws when %s fails, so it isn't mistaken for done", async (on) => {
    const db = fakeDb({ plan: "pro", proofs: [{ domain: "a.test" }] });
    db.fail.on = on;
    await expect(startMonitoring(db.sb, "o1", { via: "checkout" })).rejects.toThrow("boom");
  });
});

describe("chooseSites", () => {
  it("counts www and the bare domain as one site when both are proved", () => {
    expect(chooseSites(["www.a.test", "a.test", "b.test"], new Set(), 2)).toEqual({ add: ["www.a.test", "b.test"], atLimit: false });
  });
  it("adds the proved one when only its unproved twin is monitored", () => {
    expect(chooseSites(["www.a.test"], new Set(["a.test"]), 1)).toEqual({ add: ["www.a.test"], atLimit: false });
  });
  it("looks at one site when asked to", () => {
    expect(chooseSites(["a.test", "b.test"], new Set(), 5, "b.test")).toEqual({ add: ["b.test"], atLimit: false });
  });
});

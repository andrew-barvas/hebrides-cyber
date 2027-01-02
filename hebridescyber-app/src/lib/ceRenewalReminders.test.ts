import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";

const { sendEmail, recordNotice } = vi.hoisted(() => ({ sendEmail: vi.fn(), recordNotice: vi.fn() }));
vi.mock("./email", async (original) => ({ ...(await original<typeof import("./email")>()), sendEmail }));
vi.mock("./notices", () => ({ recordNotice }));

import { renewalStage, sendCeRenewalReminders } from "./ceRenewalReminders";

const now = new Date("2027-01-15T08:00:00Z");
const day = (n: number) => new Date(now.getTime() + n * 86_400_000).toISOString().slice(0, 10);
type Row = { id: string; owner: string; certificate_expires_on: string | null; renewal_notice: string | null };
const row = (over: Partial<Row> = {}): Row => ({ id: "p1", owner: "o1", certificate_expires_on: day(50), renewal_notice: null, ...over });

/** A small table that really filters, so the query is tested and not only the maths after it. */
function database(rows: Row[], readError?: { message: string; code?: string }) {
  const from = (table: string) => {
    const tests: Array<(r: Record<string, unknown>) => boolean> = [];
    let patch: Record<string, unknown> | null = null;
    const run = () => {
      if (table === "users") return { data: { email: "owner@one.test" }, error: null };
      if (readError && !patch) return { data: null, error: readError };
      const hit = (rows as unknown as Record<string, unknown>[]).filter((r) => tests.every((t) => t(r)));
      const data = hit.map((r) => ({ ...r }));
      if (patch) for (const r of hit) Object.assign(r, patch);
      return { data, error: null };
    };
    const b: Record<string, unknown> = {
      select: () => b,
      order: () => b,
      limit: () => b,
      update: (p: Record<string, unknown>) => ((patch = p), b),
      eq: (c: string, v: unknown) => (tests.push((r) => r[c] === v), b),
      is: (c: string, v: unknown) => (tests.push((r) => r[c] === v), b),
      gt: (c: string, v: string) => (tests.push((r) => String(r[c]) > v), b),
      gte: (c: string, v: string) => (tests.push((r) => r[c] !== null && String(r[c]) >= v), b),
      lte: (c: string, v: string) => (tests.push((r) => r[c] !== null && String(r[c]) <= v), b),
      maybeSingle: async () => run(),
      then: (ok: (v: unknown) => unknown) => Promise.resolve(run()).then(ok),
    };
    return b;
  };
  return { from } as unknown as SupabaseClient;
}

beforeEach(() => {
  sendEmail.mockReset().mockResolvedValue({ ok: true });
  recordNotice.mockReset();
});

describe("how close a certificate is to running out", () => {
  it.each([[61, null], [60, "early"], [15, "early"], [14, "soon"], [0, "soon"], [-1, "ended"]])("%i days ahead is %s", (days, stage) => {
    expect(renewalStage(day(days as number), now)).toBe(stage);
  });
});

describe("reminders to renew", () => {
  it("writes 60 days before, 14 days before and once it has run out, once each", async () => {
    const rows = [row()];
    const db = database(rows);
    const subjects: string[] = [];
    for (const later of [0, 1, 40, 41, 51, 52]) {
      sendEmail.mockClear();
      await sendCeRenewalReminders(db, { now: new Date(now.getTime() + later * 86_400_000) });
      subjects.push(...sendEmail.mock.calls.map(([m]) => m.subject));
    }
    expect(subjects).toEqual([
      "Your Cyber Essentials certificate runs out on 6 March 2027",
      "Your Cyber Essentials certificate runs out on 6 March 2027",
      "Your Cyber Essentials certificate ran out on 6 March 2027",
    ]);
    expect(recordNotice).toHaveBeenCalledWith(db, { owner: "o1", kind: "ce-renewal", title: subjects[0], path: "/dashboard/cyber-essentials" });
  });

  it("leaves alone dates that are far off, long gone or not given", async () => {
    const db = database([row({ certificate_expires_on: day(70) }), row({ id: "p2", certificate_expires_on: day(-31) }), row({ id: "p3", certificate_expires_on: null })]);
    expect(await sendCeRenewalReminders(db, { now })).toEqual({ due: 0, sent: 0, errors: [] });
  });

  it("tries again tomorrow when the email doesn't go, without naming anyone in the log", async () => {
    sendEmail.mockResolvedValue({ ok: false, error: "refused owner@one.test" });
    const rows = [row()];
    const out = await sendCeRenewalReminders(database(rows), { now });
    expect(out).toMatchObject({ sent: 0 });
    expect(out.errors).toHaveLength(1);
    expect(out.errors.join()).not.toContain("owner@one");
    expect(rows[0].renewal_notice).toBeNull();
    expect(recordNotice).not.toHaveBeenCalled();
  });

  it("does nothing before the migration, and fails loudly when it can't read", async () => {
    expect(await sendCeRenewalReminders(database([], { code: "42P01", message: "relation does not exist" }), { now })).toEqual({ due: 0, sent: 0, errors: [] });
    await expect(sendCeRenewalReminders(database([], { message: "timeout" }), { now })).rejects.toThrow(/could not read/i);
  });
});

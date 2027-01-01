import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";

const { sendEmail, recordNotice } = vi.hoisted(() => ({ sendEmail: vi.fn(), recordNotice: vi.fn() }));
vi.mock("./email", async (original) => ({ ...(await original<typeof import("./email")>()), sendEmail }));
vi.mock("./notices", () => ({ recordNotice }));

import { keyEndState, keyEndsAt } from "./apiKeyExpiry";
import { sendApiKeyReminders } from "./apiKeyReminders";

const now = new Date("2027-01-15T08:00:00Z");
const inDays = (n: number) => new Date(now.getTime() + n * 86_400_000).toISOString();
type Key = { id: string; owner: string; name: string; expires_at: string | null; expiry_notice: string | null; revoked_at: string | null };
const key = (over: Partial<Key>): Key => ({ id: "k1", owner: "o1", name: "Build", expires_at: inDays(10), expiry_notice: null, revoked_at: null, ...over });

/** A small table that really filters, so the query is tested and not only the maths after it. */
function database(keys: Key[], opts: { readError?: { message: string; code?: string }; emails?: Record<string, string | null> } = {}) {
  const emails = opts.emails ?? { o1: "owner@one.test", o2: "owner@two.test" };
  const from = (table: string) => {
    const tests: Array<(r: Record<string, unknown>) => boolean> = [];
    let patch: Record<string, unknown> | null = null;
    let max = Infinity;
    const run = () => {
      if (table === "users") {
        const rows = Object.entries(emails).map(([id, email]) => ({ id, email })).filter((r) => tests.every((t) => t(r)));
        return { data: rows[0] ?? null, error: null };
      }
      if (opts.readError && !patch) return { data: null, error: opts.readError };
      const hit = (keys as unknown as Record<string, unknown>[]).filter((r) => tests.every((t) => t(r))).sort((a, b) => String(a.id).localeCompare(String(b.id))).slice(0, max);
      const data = hit.map((r) => ({ ...r }));
      if (patch) for (const r of hit) Object.assign(r, patch);
      return { data, error: null };
    };
    const b: Record<string, unknown> = {
      select: () => b,
      order: () => b,
      limit: (n: number) => ((max = n), b),
      update: (p: Record<string, unknown>) => ((patch = p), b),
      eq: (c: string, v: unknown) => (tests.push((r) => r[c] === v), b),
      is: (c: string, v: unknown) => (tests.push((r) => r[c] === v), b),
      gt: (c: string, v: string) => (tests.push((r) => r[c] !== null && String(r[c]) > v), b),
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

describe("a key's end date", () => {
  it("is none, ahead, soon or past, and an unreadable one counts as past", () => {
    expect(keyEndState(null, now)).toBe("none");
    expect(keyEndState(undefined, now)).toBe("none");
    expect(keyEndState(inDays(15), now)).toBe("ahead");
    expect(keyEndState(inDays(14), now)).toBe("soon");
    expect(keyEndState(now.toISOString(), now)).toBe("ended");
    expect(keyEndState("nonsense", now)).toBe("ended");
  });

  it("is counted in days from now", () => {
    expect(keyEndsAt(90, now)).toBe(inDays(90));
    expect(keyEndsAt(null, now)).toBeNull();
  });
});

describe("reminders about keys that end", () => {
  it("writes once before a key ends and once when it has", async () => {
    const keys = [key({})];
    const db = database(keys);
    expect(await sendApiKeyReminders(db, { now })).toEqual({ keys: 1, sent: 1, errors: [] });
    expect(sendEmail).toHaveBeenCalledWith(expect.objectContaining({ to: "owner@one.test", subject: 'Your API key "Build" stops working on 25 January 2027' }));
    expect(recordNotice).toHaveBeenCalledWith(db, { owner: "o1", kind: "api-key-ending", title: 'Your API key "Build" stops working on 25 January 2027', path: "/dashboard/integrations" });
    expect((await sendApiKeyReminders(db, { now: new Date(inDays(1)) })).sent).toBe(0);

    expect((await sendApiKeyReminders(db, { now: new Date(inDays(11)) })).sent).toBe(1);
    expect(sendEmail).toHaveBeenLastCalledWith(expect.objectContaining({ subject: 'Your API key "Build" has stopped working' }));
    expect((await sendApiKeyReminders(db, { now: new Date(inDays(12)) })).sent).toBe(0);
  });

  it("puts one account's keys in one email, and never another's", async () => {
    const db = database([key({}), key({ id: "k2", name: "<b>Reports</b>", expires_at: inDays(-1) }), key({ id: "k3", owner: "o2", name: "Other" })]);
    expect(await sendApiKeyReminders(db, { now })).toEqual({ keys: 3, sent: 2, errors: [] });
    const [first] = sendEmail.mock.calls.map(([m]) => m).filter((m) => m.to === "owner@one.test");
    expect(first.subject).toBe("2 of your API keys are ending or have ended");
    expect(first.html).toContain("Build");
    expect(first.html).toContain("&lt;b&gt;Reports&lt;/b&gt;");
    expect(first.html).not.toContain("Other");
  });

  it("leaves alone keys that are revoked, have no end, end later, or ended long ago", async () => {
    const db = database([
      key({ id: "a", revoked_at: "2027-01-01T00:00:00Z" }),
      key({ id: "b", expires_at: null }),
      key({ id: "c", expires_at: inDays(20) }),
      key({ id: "d", expires_at: inDays(-40) }),
    ]);
    expect(await sendApiKeyReminders(db, { now })).toEqual({ keys: 0, sent: 0, errors: [] });
  });

  it("tries again tomorrow when the email doesn't go, without naming anyone in the log", async () => {
    sendEmail.mockResolvedValue({ ok: false, error: "refused owner@one.test" });
    const keys = [key({})];
    const out = await sendApiKeyReminders(database(keys), { now });
    expect(out.sent).toBe(0);
    expect(out.errors).toHaveLength(1);
    expect(out.errors.join()).not.toMatch(/owner@one|Build/);
    expect(keys[0].expiry_notice).toBeNull();
    expect(recordNotice).not.toHaveBeenCalled();
  });

  it("does nothing before the migration, and fails loudly when it can't read", async () => {
    expect(await sendApiKeyReminders(database([], { readError: { code: "42703", message: "column does not exist" } }), { now })).toEqual({ keys: 0, sent: 0, errors: [] });
    await expect(sendApiKeyReminders(database([], { readError: { message: "timeout" } }), { now })).rejects.toThrow(/could not read the API keys/i);
  });
});

import { describe, it, expect } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { freeScansUsed, isFreeTierExhausted, FREE_SCAN_ATTEMPTS, FREE_SCANS_ALLOWED, FREE_TIER_EXHAUSTED_MESSAGE } from "./freeTier";

// Minimal chainable Supabase query-builder stub. Every chain method
// (select/eq/neq) returns itself; the chain resolves to `result` whether
// the caller ends with .maybeSingle() or just `await`s the chain directly
// (freeTier.ts's scan-count query does the latter, via its `{ count }`
// destructure with no .maybeSingle() call).
function makeQueryBuilder(result: unknown) {
  const builder: Record<string, unknown> = {
    select: () => builder,
    // None of these accounts' scans failed; withScans() below covers those that did.
    eq: (column?: string, value?: string) => (column === "status" && value === "failed" ? makeQueryBuilder({ count: 0 }) : builder),
    neq: () => builder,
    is: () => builder,
    maybeSingle: () => Promise.resolve(result),
    then: (resolve: (value: unknown) => void) => Promise.resolve(result).then(resolve),
  };
  return builder;
}

function makeSupabaseMock(tables: Record<string, unknown>): SupabaseClient {
  return {
    // No scan was deleted; freeTier.deletedScans.test.ts covers those.
    from: (table: string) => makeQueryBuilder(tables[table] ?? { count: 0 }),
  } as unknown as SupabaseClient;
}

describe("isFreeTierExhausted", () => {
  it("is never exhausted for an admin, regardless of subscription or scan count", async () => {
    const supabase = makeSupabaseMock({
      users: { data: { is_admin: true } },
    });

    await expect(isFreeTierExhausted(supabase, "owner-1")).resolves.toBe(false);
  });

  it("is not exhausted when the owner has an active subscription", async () => {
    const supabase = makeSupabaseMock({
      users: { data: { is_admin: false } },
      subscriptions: { data: { status: "active" } },
    });

    await expect(isFreeTierExhausted(supabase, "owner-1")).resolves.toBe(false);
  });

  it("is not exhausted with no subscription and zero non-pending scans", async () => {
    const supabase = makeSupabaseMock({
      users: { data: null },
      subscriptions: { data: null },
      scans: { count: 0 },
    });

    await expect(isFreeTierExhausted(supabase, "owner-1")).resolves.toBe(false);
  });

  it(`is exhausted once the non-pending scan count reaches FREE_SCANS_ALLOWED (${FREE_SCANS_ALLOWED})`, async () => {
    const supabase = makeSupabaseMock({
      users: { data: { is_admin: false } },
      subscriptions: { data: { status: "past_due" } },
      scans: { count: FREE_SCANS_ALLOWED },
    });

    await expect(isFreeTierExhausted(supabase, "owner-1")).resolves.toBe(true);
  });

  it("is exhausted for an owner with a cancelled subscription who has already scanned", async () => {
    const supabase = makeSupabaseMock({
      users: { data: { is_admin: false } },
      subscriptions: { data: { status: "cancelled" } },
      scans: { count: 5 },
    });

    await expect(isFreeTierExhausted(supabase, "owner-1")).resolves.toBe(true);
  });

  it("treats a null scan count as zero rather than throwing", async () => {
    const supabase = makeSupabaseMock({
      users: { data: null },
      subscriptions: { data: null },
      scans: { count: null },
    });

    await expect(isFreeTierExhausted(supabase, "owner-1")).resolves.toBe(false);
  });

  // Counts the rows the query's own filters match.
  const withScans = (statuses: string[]) =>
    ({
      from: (table: string) => {
        if (table !== "scans") return makeQueryBuilder({ data: null });
        let rows = statuses;
        const builder: Record<string, unknown> = {
          select: () => builder,
          eq: (column: string, value: string) => {
            if (column === "status") rows = rows.filter((s) => s === value);
            return builder;
          },
          neq: (_column: string, value: string) => {
            rows = rows.filter((s) => s !== value);
            return builder;
          },
          then: (resolve: (v: unknown) => void) => Promise.resolve({ count: rows.length }).then(resolve),
        };
        return builder;
      },
    }) as unknown as SupabaseClient;

  it.each([
    [["pending"], false],
    [["failed"], false],
    [["failed", "failed"], false],
    [["running"], true],
    [["queued"], true],
    [["failed", "completed"], true],
    [Array<string>(FREE_SCAN_ATTEMPTS).fill("failed"), true],
  ])("with scans %j, exhausted is %s: a failed scan gave them nothing, up to a limit", async (statuses, exhausted) => {
    await expect(isFreeTierExhausted(withScans(statuses), "owner-1")).resolves.toBe(exhausted);
  });
});

describe("freeScansUsed", () => {
  it.each([
    [0, 0, 0],
    [1, 0, 1],
    [1, 1, 0],
    [2, 2, 0],
    [2, 1, 1],
    [FREE_SCAN_ATTEMPTS, FREE_SCAN_ATTEMPTS, FREE_SCANS_ALLOWED],
  ])("%i started and %i failed counts as %i used", (started, failed, used) => {
    expect(freeScansUsed(started, failed)).toBe(used);
  });

  it("doesn't tell someone whose scans all failed that they've had their free scan", () => {
    expect(FREE_TIER_EXHAUSTED_MESSAGE).not.toMatch(/used your free scan/i);
    expect(FREE_TIER_EXHAUSTED_MESSAGE).toMatch(/contact us/i);
  });
});

describe("isFreeTierExhausted when the database can't be read", () => {
  const down = { data: null, count: null, error: { message: "connection reset" } };
  const used = { data: null, count: FREE_SCANS_ALLOWED, error: null };

  it.each([
    ["the account", { users: down, subscriptions: { data: null, error: null }, scans: used }],
    ["the subscription", { users: { data: null, error: null }, subscriptions: down, scans: used }],
    ["the scan count", { users: { data: null, error: null }, subscriptions: { data: null, error: null }, scans: down }],
  ])("throws, rather than telling a paying customer to subscribe, when %s is unreadable", async (_what, tables) => {
    await expect(isFreeTierExhausted(makeSupabaseMock(tables), "owner-1")).rejects.toThrow(/connection reset/);
  });
});

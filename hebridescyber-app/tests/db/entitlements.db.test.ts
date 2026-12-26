// The database keeps its own copy of each plan's site limit, because row
// security uses it (monitored_targets_cap). This fails when that copy and
// src/lib/entitlements.ts disagree: change both, with a migration.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { randomUUID } from "node:crypto";
import { DB_TESTS_ENABLED, asActor, attempt, createTestDb, type TestDb } from "./harness";
import { ENTITLEMENTS } from "../../src/lib/entitlements";
import { SUBSCRIPTION_PLANS } from "../../src/lib/planAccess";

describe.skipIf(!DB_TESTS_ENABLED)("plan limits in the database", () => {
  let db: TestDb;
  beforeAll(async () => {
    db = await createTestDb();
  }, 120_000);
  afterAll(async () => {
    await db?.drop();
  });

  const customer = async (plan: string, status: string) => {
    const owner = randomUUID();
    await db.pool.query("insert into auth.users (id, email) values ($1, $2)", [owner, `${owner}@example.test`]);
    await db.pool.query("insert into subscriptions (owner, plan, status) values ($1, $2, $3) on conflict (owner) do update set plan = excluded.plan, status = excluded.status", [owner, plan, status]);
    return owner;
  };
  const cap = async (plan: string, status: string) =>
    (await db.pool.query("select public.monitored_targets_cap($1) as cap", [await customer(plan, status)])).rows[0].cap;

  it.each(SUBSCRIPTION_PLANS)("allows %s the sites the plan table says, and none once it lapses", async (plan) => {
    expect(await cap(plan, "active")).toBe(ENTITLEMENTS[plan].monitoredSites);
    expect(await cap(plan, "past_due")).toBe(0);
  });

  // Added as the signed-in customer, so row security decides, as it does for the dashboard.
  it.each([["lookout_essentials", 3], ["lookout_assured", 10]] as const)("lets %s add %i sites and refuses the next", async (plan, limit) => {
    const uid = await customer(plan, "active");
    await asActor(db, { role: "authenticated", uid }, async (c) => {
      const add = (n: number) => attempt(c, "insert into monitored_targets (owner, target_url) values ($1, $2)", [uid, `https://site-${n}.test`]);
      for (let n = 1; n <= limit; n++) expect(await add(n), `site ${n}`).toMatchObject({ ok: true });
      expect(await add(limit + 1)).toEqual({ ok: false, code: "42501" });
    });
  });

  it("lets a customer scan a site less often than their plan, and refuses any other interval", async () => {
    const uid = await customer("lookout_assured", "active");
    await asActor(db, { role: "authenticated", uid }, async (c) => {
      const add = (n: number, every: number | null) => attempt(c, "insert into monitored_targets (owner, target_url, scan_every_days) values ($1, $2, $3)", [uid, `https://every-${n}.test`, every]);
      for (const every of [null, 3, 7]) expect(await add(every ?? 0, every)).toMatchObject({ ok: true });
      for (const every of [0, 1, 30]) expect(await add(every + 100, every)).toEqual({ ok: false, code: "23514" });
    });
  });

  it("refuses a lapsed Lookout customer's first site", async () => {
    const uid = await customer("lookout_assured", "past_due");
    const first = await asActor(db, { role: "authenticated", uid }, (c) => attempt(c, "insert into monitored_targets (owner, target_url) values ($1, 'https://site-1.test')", [uid]));
    expect(first).toEqual({ ok: false, code: "42501" });
  });
});

// The database keeps its own copy of each plan's site limit, because row
// security uses it (monitored_targets_cap). This fails when that copy and
// src/lib/entitlements.ts disagree: change both, with a migration.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { randomUUID } from "node:crypto";
import { DB_TESTS_ENABLED, createTestDb, type TestDb } from "./harness";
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

  const cap = async (plan: string, status: string) => {
    const owner = randomUUID();
    await db.pool.query("insert into auth.users (id, email) values ($1, $2)", [owner, `${owner}@example.test`]);
    await db.pool.query("insert into subscriptions (owner, plan, status) values ($1, $2, $3) on conflict (owner) do update set plan = excluded.plan, status = excluded.status", [owner, plan, status]);
    return (await db.pool.query("select public.monitored_targets_cap($1) as cap", [owner])).rows[0].cap;
  };

  it.each(SUBSCRIPTION_PLANS)("allows %s the sites the plan table says, and none once it lapses", async (plan) => {
    expect(await cap(plan, "active")).toBe(ENTITLEMENTS[plan].monitoredSites);
    expect(await cap(plan, "past_due")).toBe(0);
  });
});

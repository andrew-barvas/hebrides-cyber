// Every plan the site sells must be one the database will store. The two lists
// live apart (planAccess.ts and a CHECK constraint), and when they drift a
// customer pays, the Stripe webhook's write is refused, and they have no plan.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { randomUUID } from "node:crypto";
import { SUBSCRIPTION_PLANS } from "../../src/lib/planAccess";
import { DB_TESTS_ENABLED, createTestDb, type TestDb } from "./harness";

describe.skipIf(!DB_TESTS_ENABLED)("subscriptions.plan (real Postgres)", () => {
  let db: TestDb;

  beforeAll(async () => {
    db = await createTestDb();
  });

  afterAll(async () => {
    await db?.drop();
  });

  const save = async (plan: string) => {
    const owner = randomUUID();
    await db.pool.query("insert into auth.users (id, email) values ($1, $2)", [owner, `${owner}@example.test`]);
    await db.pool.query("insert into subscriptions (owner, plan, status) values ($1, $2, 'active')", [owner, plan]);
  };

  it.each([...SUBSCRIPTION_PLANS])("stores the %s plan", async (plan) => {
    await expect(save(plan)).resolves.toBeUndefined();
  });

  it("still refuses a plan nobody sells", async () => {
    await expect(save("platinum")).rejects.toThrow(/subscriptions_plan_check/);
  });
});

// @vitest-environment node
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, createTestDb, readMigration, type TestDb } from "./harness";

const OWNER = "aaaaaaaa-0000-0000-0000-000000000001";
const ADMIN = "aaaaaaaa-0000-0000-0000-000000000003";
const ENGAGEMENT = "e1000000-0000-0000-0000-000000000001";

describe.skipIf(!DB_TESTS_ENABLED)("tickets that follow a finding (migration 202, real Postgres)", () => {
  let db: TestDb;
  const q = async (sql: string, args: unknown[] = []) => (await db.pool.query(sql, args)).rows;

  beforeAll(async () => {
    db = await createTestDb();
    await q("insert into auth.users (id, email) values ($1, 'owner@example.test')", [OWNER]);
    await q("insert into engagements (id, owner, reference, created_by) values ($1, $2, 'one', $3)", [ENGAGEMENT, OWNER, ADMIN]);
    await q("insert into engagement_finding_work (engagement_id, owner, host, check_id) values ($1, $2, 'a.example', 'manual:1')", [ENGAGEMENT, OWNER]);
  });
  afterAll(async () => {
    await db?.drop();
  });

  it("is off for every test, and nothing has been asked for or seen", async () => {
    expect(await q("select auto_tickets from engagements")).toEqual([{ auto_tickets: false }]);
    expect(await q("select ticket_claimed_at a, ticket_failed_at b, ticket_checked_at c, ticket_closed_at d, ticket_result e from engagement_finding_work")).toEqual([{ a: null, b: null, c: null, d: null, e: null }]);
  });

  it("lets only the server read or change the choice", async () => {
    const as = (sql: string) => asActor(db, { role: "authenticated", uid: OWNER }, (c) => c.query(sql));
    await expect(as("select auto_tickets from engagements")).rejects.toThrow(/permission denied/);
    // No policy lets them change one or see the other, so no row answers.
    expect((await as("update engagements set auto_tickets = true")).rowCount).toBe(0);
    expect((await as("select ticket_closed_at from engagement_finding_work")).rowCount).toBe(0);
  });

  it("can be run again without losing a choice", async () => {
    await q("update engagements set auto_tickets = true");
    await q(readMigration("202_finding_tickets.sql"));
    expect(await q("select auto_tickets from engagements")).toEqual([{ auto_tickets: true }]);
  });
});

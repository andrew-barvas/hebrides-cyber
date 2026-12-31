// @vitest-environment node
// Migration 196: when each member was last here, for the server alone, and a
// review that always has both how often and when it's next due.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, createTestDb, readMigration, type TestDb } from "./harness";

const [OWNER, STILL_IN, SIGNED_OUT, NEVER, STRANGER] = [1, 2, 3, 4, 5].map((n) => `aaaaaaaa-0000-4000-8000-0000000002e${n}`);

describe.skipIf(!DB_TESTS_ENABLED)("a team's access review (real Postgres)", () => {
  let db: TestDb;
  let team: string;
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);

  beforeAll(async () => {
    db = await createTestDb();
    await q(readMigration("196_team_access_review.sql")); // again: it must be safe to re-run
    for (const [i, id] of [OWNER, STILL_IN, SIGNED_OUT, NEVER, STRANGER].entries()) await q("insert into auth.users (id, email) values ($1, $2)", [id, `p${i}@review.test`]);
    team = (await q("insert into teams (owner_id, name) values ($1, 't') returning id", [OWNER])).rows[0].id;
    for (const m of [STILL_IN, SIGNED_OUT, NEVER]) await q("insert into team_members (team_id, user_id) values ($1, $2)", [team, m]);
    await q("update auth.users set last_sign_in_at = '2026-12-01T09:00:00Z' where id = any($1::uuid[])", [[STILL_IN, SIGNED_OUT, STRANGER]]);
    // Two sign-ins at once: the newer counts, and both must not double the row.
    await q("insert into auth.sessions (user_id, created_at, refreshed_at) values ($1, '2026-12-01T09:00:00Z', '2026-12-20 10:00:00'), ($1, '2026-12-05T09:00:00Z', null)", [STILL_IN]);
  });
  afterAll(async () => {
    await db?.drop();
  });

  it("says when each member was last here, signed out or not, and only this team's", async () => {
    const { rows } = await asActor(db, { role: "service_role" }, (c) => c.query("select * from team_members_last_active($1) order by user_id", [team]));
    expect(rows.map((r) => [r.user_id, r.last_active?.toISOString() ?? null])).toEqual([
      [STILL_IN, "2026-12-20T10:00:00.000Z"],
      [SIGNED_OUT, "2026-12-01T09:00:00.000Z"],
      [NEVER, null],
    ]);
  });

  it("can't be asked from a browser", async () => {
    await expect(asActor(db, { role: "authenticated", uid: STILL_IN }, (c) => c.query("select * from team_members_last_active($1)", [team]))).rejects.toThrow(/permission denied/);
  });

  it("keeps how often and when next together", async () => {
    await expect(q("update teams set access_review_months = 6")).rejects.toThrow(/teams_access_review_check/);
    await expect(q("update teams set access_review_months = 5, access_review_due_on = '2027-05-01'")).rejects.toThrow(/teams_access_review_check/);
    await q("update teams set access_review_months = 6, access_review_due_on = '2027-06-30'");
    await q("update teams set access_review_months = null, access_review_due_on = null");
  });
});

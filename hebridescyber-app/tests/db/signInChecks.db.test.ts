// @vitest-environment node
// Migration 206 on a real Postgres: only the server reads it, and which sign-ins the sweep is given.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { asActor, attempt, createTestDb, DB_TESTS_ENABLED, readMigration, type TestDb } from "./harness";

const ANN = "aaaaaaaa-0000-4000-8000-0000000004e1";
const BOB = "bbbbbbbb-0000-4000-8000-0000000004e1";
const S = (n: number) => `cccccccc-0000-4000-8000-00000000000${n}`;

describe.skipIf(!DB_TESTS_ENABLED)("which browser a sign-in came from (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
  const signIn = (id: string, user: string, ago: string, aal = "aal1") => q("insert into auth.sessions (id, user_id, created_at, user_agent, aal) values ($1, $2, now() - $3::interval, 'curl/8', $4)", [id, user, ago, aal]);

  beforeAll(async () => {
    db = await createTestDb();
    await q(readMigration("206_sign_in_checks.sql")); // again
    await q("insert into auth.users (id, email) values ($1, 'ann@signins.test'), ($2, 'bob@signins.test')", [ANN, BOB]);
    await signIn(S(1), ANN, "3 days"); // before we knew any of Ann's browsers
    await q("insert into sign_in_checks (session_id, user_id, seen_at) values ($1, $2, now() - interval '2 days')", [S(2), ANN]);
    await signIn(S(2), ANN, "1 day"); // already dealt with
    await signIn(S(3), ANN, "2 hours");
    await signIn(S(4), ANN, "5 minutes"); // its page may still be opening
    await signIn(S(5), BOB, "2 hours"); // none of Bob's browsers are known
  });
  afterAll(async () => {
    await db?.drop();
  });

  it("gives the sweep only a new sign-in that hasn't opened our site", async () => {
    const sweep = async () => (await q("select session_id, user_id, user_agent, stopped from unchecked_sign_ins()")).rows;
    expect(await sweep()).toEqual([{ session_id: S(3), user_id: ANN, user_agent: "curl/8", stopped: false }]);
    await q("insert into auth.mfa_factors (user_id, status) values ($1, 'verified')", [ANN]);
    expect((await sweep())[0].stopped).toBe(true);
    await q("update auth.sessions set aal = 'aal2' where id = $1", [S(3)]);
    expect((await sweep())[0].stopped).toBe(false);
  });

  it.each([["the person", { role: "authenticated", uid: ANN }], ["a visitor", { role: "anon" }]] as const)("can't be read or changed directly by %s", async (_who, actor) => {
    await asActor(db, actor, async (c) => {
      for (const sql of ["select * from sign_in_checks", "delete from sign_in_checks", "select * from unchecked_sign_ins()"]) expect((await attempt(c, sql)).code, sql).toBe("42501");
    });
  });

  it("keeps only a hash, and goes with the account", async () => {
    await expect(q("insert into sign_in_checks (session_id, user_id, browser_hash) values ($1, $2, 'plain')", [S(6), ANN])).rejects.toMatchObject({ code: "23514" });
    await q("delete from auth.users where id = $1", [ANN]);
    expect((await q("select 1 from sign_in_checks")).rowCount).toBe(0);
  });
});

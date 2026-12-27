// Migration 156 against real Postgres: each account counted once, the first time;
// our own accounts and empty checkouts left out; and nobody but the server can read it.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, attempt, createTestDb, type TestDb } from "./harness";

const id = (n: number) => `cccccccc-0000-0000-0000-00000000000${n}`;
const WEEK = ["2026-06-01T00:00:00Z", "2026-06-08T00:00:00Z"];

describe.skipIf(!DB_TESTS_ENABLED)("weekly totals (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, params: unknown[] = []) => db.pool.query(sql, params);
  const funnel = async (from = WEEK[0], to = WEEK[1]) => {
    const r = (await q("select * from weekly_funnel($1, $2)", [from, to])).rows[0];
    return Object.fromEntries(Object.entries(r).map(([k, v]) => [k, v === null ? null : Number(v)]));
  };
  const log = (account: number, action: string, at: string, metadata: object = {}, column = "owner") =>
    q(`insert into audit_logs (${column}, action, resource_type, created_at, metadata) values ($1, $2, 'x', $3, $4)`, [id(account), action, at, metadata]);

  beforeAll(async () => {
    db = await createTestDb();
    for (const [n, at] of [[1, "2026-06-02"], [2, "2026-06-07T23:59:59Z"], [3, "2026-06-08"], [4, "2026-05-01"], [5, "2026-06-03"]] as const) {
      await q("insert into auth.users (id, email) values ($1, $2)", [id(n), `u${n}@funnel.test`]);
      await q("update users set created_at = $2, is_admin = $3 where id = $1", [id(n), at, n === 5]);
    }
  }, 60_000);
  afterAll(async () => {
    await db?.drop();
  });

  it("counts an account once, the first time it proves a site or pays", async () => {
    const proved = "domain_verification.succeeded";
    const paid = "stripe.checkout.completed";
    await log(1, proved, "2026-06-03");
    await log(1, proved, "2026-06-04"); // its second site
    await log(4, proved, "2026-05-02");
    await log(4, proved, "2026-06-04"); // proved before this week
    await log(5, proved, "2026-06-04"); // ours
    await log(2, "domain_verification.failed", "2026-06-04");
    await log(1, paid, "2026-06-05", { plan: "basic" }, "actor"); // older entries name only who did it
    await log(4, paid, "2026-06-05", { plan: "pro", subscription_ended: true });
    await log(2, paid, "2026-06-08", { plan: "pro" }); // next week
    expect(await funnel()).toMatchObject({ sign_ups: 2, first_proofs: 1, first_payments: 1 });
    expect(await funnel("2026-06-08T00:00:00Z", "2026-06-15T00:00:00Z")).toMatchObject({ sign_ups: 1, first_proofs: 0, first_payments: 1 });
  });

  it("counts free checks by day, and says null for a week before counting began", async () => {
    expect((await funnel()).free_checks).toBeNull();
    await q("select count_free_check()");
    await q("select count_free_check()");
    expect((await q("select checks from free_check_days")).rows).toEqual([{ checks: 2 }]);
    await q("insert into free_check_days values ('2026-05-31', 5), ('2026-06-01', 7), ('2026-06-07', 8), ('2026-06-08', 9)");
    expect((await funnel()).free_checks).toBe(15);
  });

  it("is for the server alone", async () => {
    for (const actor of [{ role: "anon" }, { role: "authenticated", uid: id(1) }] as const) {
      expect(await asActor(db, actor, (c) => attempt(c, "select count_free_check()"))).toMatchObject({ ok: false, code: "42501" });
      expect(await asActor(db, actor, (c) => attempt(c, "select * from weekly_funnel(now() - interval '7 days', now())"))).toMatchObject({ ok: false, code: "42501" });
      expect((await asActor(db, actor, (c) => attempt(c, "select * from free_check_days"))).rows ?? []).toEqual([]);
    }
    expect(await asActor(db, { role: "service_role" }, (c) => attempt(c, "select count_free_check()"))).toMatchObject({ ok: true });
  });
});

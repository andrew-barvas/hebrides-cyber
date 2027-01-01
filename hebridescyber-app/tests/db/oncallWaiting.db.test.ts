// @vitest-environment node
// Migration 210: pages waiting for an on-call service are the server's alone, one
// for each problem, and go with the connection or the account they belong to.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, createTestDb, readMigration, type TestDb } from "./harness";

const OWNER = "aaaaaaaa-0000-4000-8000-0000000002f3";

describe.skipIf(!DB_TESTS_ENABLED)("pages waiting to be sent (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
  const keep = (id: string, action = "open", page: string | null = "{}") =>
    q("insert into oncall_waiting (owner, integration_id, dedup_key, action, page, expires_at) values ($1, $2, 'k', $3, $4, now() + interval '1 day') on conflict (integration_id, dedup_key) do update set action = excluded.action, page = excluded.page", [OWNER, id, action, page]);
  const connect = async (provider: string) => (await q("insert into ticket_integrations (owner, provider) values ($1, $2) returning id", [OWNER, provider])).rows[0].id as string;
  const actions = async () => (await q("select action from oncall_waiting")).rows.map((r) => r.action);
  beforeAll(async () => {
    db = await createTestDb();
    await q(readMigration("210_oncall_waiting.sql")); // again: it must be safe to re-run
    await q("insert into auth.users (id, email) values ($1, 'o@paging.test')", [OWNER]);
  });
  afterAll(async () => {
    await db?.drop();
  });

  it("keeps the latest word on each problem, and refuses a page with nothing in it", async () => {
    const id = await connect("pagerduty");
    await keep(id);
    await keep(id, "close", null);
    expect(await actions()).toEqual(["close"]);
    await expect(keep(id, "open", null)).rejects.toThrow(/check constraint/);
  });

  it("can't be read or changed from a browser, even by its owner", async () => {
    for (const sql of ["select * from oncall_waiting", "delete from oncall_waiting"]) {
      await expect(asActor(db, { role: "authenticated", uid: OWNER }, (c) => c.query(sql))).rejects.toThrow(/permission denied/);
    }
    expect((await asActor(db, { role: "service_role" }, (c) => c.query("select 1 from oncall_waiting"))).rowCount).toBe(1);
  });

  it("lets the owner see why paging fails, and not change it", async () => {
    await q("update ticket_integrations set last_error = 'PagerDuty 400'");
    const as = { role: "authenticated", uid: OWNER } as const;
    expect((await asActor(db, as, (c) => c.query("select last_error, failing_since from ticket_integrations"))).rows).toEqual([{ last_error: "PagerDuty 400", failing_since: null }]);
    expect((await asActor(db, as, (c) => c.query("update ticket_integrations set last_error = null"))).rowCount).toBe(0);
  });

  it("goes when the connection is removed, and when the account is", async () => {
    await q("delete from ticket_integrations where owner = $1", [OWNER]);
    expect(await actions()).toEqual([]);
    await keep(await connect("opsgenie"));
    await q("delete from auth.users where id = $1", [OWNER]);
    expect(await actions()).toEqual([]);
  });
});

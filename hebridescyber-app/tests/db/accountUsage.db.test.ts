// Migration 164 against real Postgres: a month's figures agree with the rows
// they come from, months don't overlap, and a retry isn't a second scan.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { randomUUID } from "node:crypto";
import { DB_TESTS_ENABLED, asActor, attempt, createTestDb, type TestDb } from "./harness";

describe.skipIf(!DB_TESTS_ENABLED)("account usage (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, params: unknown[] = []) => db.pool.query(sql, params);
  const account = async () => {
    const id = randomUUID();
    await q("insert into auth.users (id, email) values ($1, $2)", [id, `${id}@usage.test`]);
    return id;
  };
  const usage = async (owner: string, month: string) => {
    const { rows } = await q("select scans::int, scan_seconds::int, api_calls::int, ai_calls::int from account_usage($1, $2)", [owner, month]);
    expect(rows).toHaveLength(1);
    return rows[0];
  };
  /** A scan and its job. `seconds` null: it never finished. */
  const scan = async (owner: string, at: string, seconds: number | null, status = seconds === null ? "failed" : "completed") => {
    const { rows } = await q(
      "insert into scans (owner, target_url, status, created_at, started_at, completed_at) values ($1, 'https://u.test', $2, $3::timestamptz, $3::timestamptz, $3::timestamptz + make_interval(secs => $4)) returning id",
      [owner, status, at, seconds],
    );
    await q("insert into scan_jobs (owner, target_url, status, scan_id, attempts, created_at) values ($1, 'https://u.test', 'completed', $2, 1, $3)", [owner, rows[0].id, at]);
    return rows[0].id as string;
  };

  beforeAll(async () => {
    db = await createTestDb();
  }, 120_000);
  afterAll(async () => {
    await db?.drop();
  });

  it("puts a scan in the month it was made, in UTC, whatever the session's time zone", async () => {
    const ann = await account();
    await scan(ann, "2026-05-31T23:59:59Z", 60);
    await scan(ann, "2026-06-01T00:00:00Z", 120);
    await scan(ann, "2026-06-30T23:59:59Z", 180);
    await scan(ann, "2026-07-01T00:00:00Z", 240);
    const client = await db.pool.connect();
    try {
      for (const zone of ["UTC", "Europe/London", "Pacific/Auckland"]) {
        await client.query("select set_config('timezone', $1, false)", [zone]);
        const { rows } = await client.query("select scans::int, scan_seconds::int from account_usage($1, '2026-06-15')", [ann]);
        expect(rows, zone).toEqual([{ scans: 2, scan_seconds: 300 }]);
      }
    } finally {
      await client.query("reset timezone");
      client.release();
    }
    expect(await usage(ann, "2026-05-01")).toMatchObject({ scans: 1, scan_seconds: 60 });
    expect(await usage(ann, "2026-07-01")).toMatchObject({ scans: 1, scan_seconds: 240 });
  });

  it("counts a scan once however often it is tried, and a deleted one still", async () => {
    const [ann, bob] = [await account(), await account()];
    const at = "2026-06-10T10:00:00Z";
    const retried = await scan(ann, at, 100);
    await q("update scan_jobs set attempts = 3, retry_count = 2 where scan_id = $1", [retried]);
    await q("insert into scan_jobs (owner, target_url, status, scan_id, attempts, created_at) values ($1, 'https://u.test', 'completed', $2, 1, $3)", [ann, retried, at]);
    await scan(ann, at, null);
    const deleted = await scan(ann, at, 50);
    await q("delete from scans where id = $1", [deleted]);
    // Neither of these has run.
    await q("insert into scans (owner, target_url, status, created_at) values ($1, 'https://u.test', 'pending', $2)", [ann, at]);
    await q("insert into scan_jobs (owner, target_url, created_at) values ($1, 'https://u.test', $2)", [ann, at]);
    await scan(bob, at, 999);
    expect(await usage(ann, "2026-06-01")).toMatchObject({ scans: 3, scan_seconds: 100 });

    const raw = await q("select count(*)::int as n, sum(extract(epoch from completed_at - started_at))::int as s from scans where owner = $1 and started_at is not null", [ann]);
    const gone = await q("select count(*)::int as n from scan_jobs where owner = $1 and scan_id is null and attempts > 0", [ann]);
    expect(raw.rows[0]).toEqual({ n: 2, s: 100 });
    expect(gone.rows[0].n).toBe(1);
  });

  it("counts every call made at once, for that account only", async () => {
    const [ann, bob] = [await account(), await account()];
    await Promise.all(Array.from({ length: 20 }, () => q("select count_usage($1, 'api_call')", [ann])));
    await q("select count_usage($1, 'ai_call')", [ann]);
    const month = (await q("select (now() at time zone 'utc')::date::text as d")).rows[0].d;
    expect(await usage(ann, month)).toMatchObject({ api_calls: 20, ai_calls: 1 });
    expect(await usage(bob, month)).toMatchObject({ api_calls: 0, ai_calls: 0 });
    // A month that ended before we began counting isn't a zero.
    expect(await usage(ann, "2026-06-01")).toMatchObject({ api_calls: null, ai_calls: null });
    await q("delete from auth.users where id = $1", [ann]);
    expect((await q("select 1 from usage_monthly where owner = $1", [ann])).rowCount).toBe(0);
  });

  it("is for the server only, and refuses a kind it doesn't know", async () => {
    const ann = await account();
    for (const actor of [{ role: "anon" } as const, { role: "authenticated", uid: ann } as const]) {
      for (const sql of ["select count_usage($1, 'api_call')", "select * from account_usage($1, '2026-06-01')"]) {
        expect(await asActor(db, actor, (c) => attempt(c, sql, [ann])), sql).toEqual({ ok: false, code: "42501" });
      }
    }
    await expect(q("select count_usage($1, 'other')", [ann])).rejects.toThrow();
  });
});

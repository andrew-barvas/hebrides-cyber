// @vitest-environment node
// The work list's penetration-test queries (src/lib/workList.ts) against the real
// tables, so a wrong column or conflict key fails here and not in production.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { loadTestFindings, saveTestWork } from "@/lib/workList";
import { DB_TESTS_ENABLED, createTestDb, type TestDb } from "./harness";

const OWNER = "aaaaaaaa-0000-0000-0000-000000000001";
const OTHER = "aaaaaaaa-0000-0000-0000-000000000002";
const ENGAGEMENT = "e1000000-0000-0000-0000-000000000001";
const REPORT = "e3000000-0000-0000-0000-000000000001";

type Row = Record<string, unknown>;

/** The few supabase-js calls those queries make, as SQL. */
function sqlClient(db: TestDb): SupabaseClient {
  const from = (table: string) => {
    const where: string[] = [];
    const params: unknown[] = [];
    const bind = (v: unknown) => {
      params.push(v);
      return "$" + params.length;
    };
    let head = "";
    let tail = "";
    const run = async () => {
      const sql = head + (where.length ? " where " + where.join(" and ") : "") + tail;
      try {
        return { data: (await db.pool.query(sql, params)).rows, error: null };
      } catch (err) {
        return { data: null, error: { message: (err as Error).message, code: (err as { code?: string }).code } };
      }
    };
    const q = {
      select(columns: string) {
        head = "select " + columns + " from " + table;
        return q;
      },
      upsert(row: Row, o: { onConflict: string }) {
        head = "insert into " + table + " (" + Object.keys(row).join(", ") + ") values (" + Object.values(row).map(bind).join(", ") + ") on conflict (" + o.onConflict + ") do nothing";
        return q;
      },
      update(row: Row) {
        head = "update " + table + " set " + Object.entries(row).map(([k, v]) => k + " = " + bind(v)).join(", ");
        return q;
      },
      eq(c: string, v: unknown) {
        where.push(c + " = " + bind(v));
        return q;
      },
      is(c: string, v: null) {
        where.push(c + " is " + v);
        return q;
      },
      gt(c: string, v: unknown) {
        where.push(c + " > " + bind(v));
        return q;
      },
      in(c: string, v: unknown[]) {
        where.push(c + "::text = any(" + bind(v) + "::text[])");
        return q;
      },
      order(c: string) {
        tail = " order by " + c;
        return q;
      },
      limit(n: number) {
        tail += " limit " + n;
        return q;
      },
      then(ok: (r: unknown) => unknown, bad?: (e: unknown) => unknown) {
        return run().then(ok, bad);
      },
    };
    return q;
  };
  return { from } as unknown as SupabaseClient;
}

describe.skipIf(!DB_TESTS_ENABLED)("penetration-test findings on the work list (real Postgres)", () => {
  let db: TestDb;
  let sb: SupabaseClient;

  beforeAll(async () => {
    db = await createTestDb();
    sb = sqlClient(db);
    await db.pool.query("insert into auth.users (id, email) values ($1, 'owner@example.test'), ($2, 'other@example.test')", [OWNER, OTHER]);
    await db.pool.query("insert into engagements (id, owner, reference, created_by, state) values ($1, $2, 'one', $2, 'in_window')", [ENGAGEMENT, OWNER]);
    await db.pool.query("insert into engagement_findings (engagement_id, owner, source, host, check_id, severity, title, status) values ($1, $2, 'manual', 'a.test', 'manual:1', 'high', 'Live', 'confirmed'), ($1, $2, 'manual', 'a.test', 'manual:2', 'high', 'Draft', 'draft')", [ENGAGEMENT, OWNER]);
  });
  afterAll(async () => {
    await db?.drop();
  });

  it("follows one finding from the live test, through the report, to a retest that confirms it", async () => {
    const at = { owner: OWNER, engagementId: ENGAGEMENT, host: "a.test", checkId: "manual:1", by: OWNER };
    expect(await saveTestWork(sb, { ...at, change: { assignee: OWNER, due_on: "2027-01-05" } })).toEqual({ ok: true });
    expect(await saveTestWork(sb, { ...at, change: { status: "fixed" } })).toEqual({ ok: true });
    expect(await loadTestFindings(sb, OWNER)).toMatchObject([{ title: "Live", retest: "not_retested", work: { assignee: OWNER, status: "fixed" } }]);

    await db.pool.query("insert into engagement_reports (id, engagement_id, owner, status) values ($1, $2, $3, 'published')", [REPORT, ENGAGEMENT, OWNER]);
    await db.pool.query("insert into engagement_report_items (report_id, host, check_id, severity, title, priority, included, outcome) values ($1, 'a.test', 'manual:1', 'high', 'Reported', 1, true, 'confirmed')", [REPORT]);
    expect(await loadTestFindings(sb, OWNER)).toMatchObject([{ title: "Reported", retest: "not_retested", work: { assignee: OWNER, status: "fixed" } }]);

    await db.pool.query("update engagement_report_items set retest_status = 'fixed', retested_at = now()");
    expect(await loadTestFindings(sb, OWNER)).toMatchObject([{ retest: "fixed" }]);
    expect(await loadTestFindings(sb, OTHER)).toEqual([]);
  });
});
